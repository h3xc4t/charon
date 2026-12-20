use super::*;

use core::net::SocketAddr;
use core::time::Duration;
use std::time::Instant;

use quinn_proto::crypto::{HandshakeTokenKey as _, HmacKey as _};
use quinn_proto::{
    Connection, ConnectionError, ConnectionHandle, DatagramEvent, Endpoint, EndpointConfig, Event,
    HashedConnectionIdGenerator,
};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

fn provider() -> CryptoProvider {
    tls_provider()
}

/// P-256 fixture chain (CA and `localhost` leaf, valid until 2126) made
/// with the `openssl` CLI, so the tests need no certificate builder.
const CA_DER: &[u8] = include_bytes!("fixtures/ca.der");
const LEAF_DER: &[u8] = include_bytes!("fixtures/leaf.der");
const LEAF_KEY_PKCS8: &[u8] = include_bytes!("fixtures/leaf.key.der");

/// TLS configurations for a server named `localhost` and a client that
/// trusts only the fixture CA.
fn configs() -> (Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>) {
    let provider = Arc::new(provider());
    let chain = vec![CertificateDer::from(LEAF_DER)];
    let private = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(LEAF_KEY_PKCS8));
    let mut server = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_no_client_auth()
        .with_single_cert(chain, private)
        .expect("server certificate");
    server.alpn_protocols = vec![b"fixture".to_vec()];
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(CA_DER)).expect("root");
    let mut client = rustls::ClientConfig::builder_with_provider(Arc::new(tls_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.alpn_protocols = vec![b"fixture".to_vec()];
    (Arc::new(server), Arc::new(client))
}

/// Two endpoints exchanging datagrams in memory on a synthetic clock.
struct Fixture {
    now: Instant,
    client: Endpoint,
    server: Endpoint,
    client_handle: ConnectionHandle,
    client_connection: Connection,
    server_connection: Option<(ConnectionHandle, Connection)>,
    client_address: SocketAddr,
    server_address: SocketAddr,
    /// Drop every client datagram sent before this instant.
    drop_until: Instant,
    /// Answer the first connection attempt with a Retry.
    retry: bool,
    retried: bool,
    validated: bool,
}

impl Fixture {
    /// `lose_first_flight` drops every datagram the client sends before
    /// the clock first moves.
    #[expect(
        clippy::disallowed_methods,
        reason = "quinn-proto's test session boxes its configuration"
    )]
    fn new(lose_first_flight: bool, retry: bool) -> Self {
        let (server_tls, client_tls) = configs();
        let provider = provider();
        let mut endpoint =
            EndpointConfig::new(Arc::new(HmacKey::new(&provider, &[9; 32]).expect("reset key")));
        endpoint.supported_versions(vec![QUIC_V1]);
        endpoint.cid_generator(|| Box::new(HashedConnectionIdGenerator::from_key(0)));
        let endpoint = Arc::new(endpoint);
        let server_config = quinn_proto::ServerConfig::new(
            Arc::new(ServerConfig::new(server_tls).expect("server TLS")),
            Arc::new(TokenKey::new(&provider, &[7; 32]).expect("token key")),
        );
        let server = Endpoint::new(
            Arc::clone(&endpoint),
            Some(Arc::new(server_config)),
            false,
            Some([1; 32]),
        );
        let mut client = Endpoint::new(endpoint, None, false, Some([2; 32]));
        let now = Instant::now();
        let server_address: SocketAddr = "127.0.0.1:4433".parse().expect("address");
        let client_config = quinn_proto::ClientConfig::new(Arc::new(
            ClientConfig::new(client_tls).expect("client TLS"),
        ));
        let (client_handle, client_connection) =
            client.connect(now, client_config, server_address, "localhost").expect("connect");
        Self {
            now,
            client,
            server,
            client_handle,
            client_connection,
            server_connection: None,
            client_address: "127.0.0.1:5000".parse().expect("address"),
            server_address,
            drop_until: if lose_first_flight {
                now.checked_add(Duration::from_nanos(1)).expect("clock")
            } else {
                now
            },
            retry,
            retried: false,
            validated: false,
        }
    }

    fn client_to_server(&mut self) {
        let mut buf = Vec::new();
        while let Some(transmit) = self.client_connection.poll_transmit(self.now, 1, &mut buf) {
            let datagram = BytesMut::from(buf.get(..transmit.size).expect("transmit fits"));
            buf.clear();
            if self.now < self.drop_until {
                continue;
            }
            self.deliver_to_server(datagram);
        }
    }

    fn deliver_to_server(&mut self, datagram: BytesMut) {
        let mut response = Vec::new();
        match self.server.handle(self.now, self.client_address, None, None, datagram, &mut response)
        {
            Some(DatagramEvent::NewConnection(incoming)) if self.retry && !self.retried => {
                self.send_retry(incoming);
            }
            Some(DatagramEvent::NewConnection(incoming)) => {
                self.validated = incoming.remote_address_validated();
                let accepted = self.server.accept(incoming, self.now, &mut response, None);
                self.server_connection = Some(accepted.expect("accept"));
            }
            Some(DatagramEvent::ConnectionEvent(_, event)) => {
                self.server_connection.as_mut().expect("server connection").1.handle_event(event);
            }
            Some(DatagramEvent::Response(transmit)) => {
                self.deliver_to_client(BytesMut::from(
                    response.get(..transmit.size).expect("response fits"),
                ));
            }
            None => {}
        }
    }

    fn client_datagram(&mut self, payload: &'static [u8]) -> BytesMut {
        let mut packet = Vec::new();
        self.client_connection.datagrams().send(payload.into(), false).expect("queue datagram");
        let transmit = self
            .client_connection
            .poll_transmit(self.now, 1, &mut packet)
            .expect("datagram transmit");
        BytesMut::from(packet.get(..transmit.size).expect("transmit fits"))
    }

    fn deliver_to_client(&mut self, datagram: BytesMut) {
        let mut ignored = Vec::new();
        if let Some(DatagramEvent::ConnectionEvent(_, event)) =
            self.client.handle(self.now, self.server_address, None, None, datagram, &mut ignored)
        {
            self.client_connection.handle_event(event);
        }
    }

    fn send_retry(&mut self, incoming: quinn_proto::Incoming) {
        self.retried = true;
        let mut response = Vec::new();
        let retry = self.server.retry(incoming, &mut response).expect("Retry");
        let packet = BytesMut::from(response.get(..retry.size).expect("Retry fits"));
        let mut ignored = Vec::new();
        let event =
            self.client.handle(self.now, self.server_address, None, None, packet, &mut ignored);
        let Some(DatagramEvent::ConnectionEvent(_, event)) = event else {
            panic!("the client must accept a valid Retry");
        };
        self.client_connection.handle_event(event);
    }

    fn server_to_client(&mut self) {
        let Some((_, server)) = self.server_connection.as_mut() else {
            return;
        };
        let mut buf = Vec::new();
        while let Some(transmit) = server.poll_transmit(self.now, 1, &mut buf) {
            let datagram = BytesMut::from(buf.get(..transmit.size).expect("transmit fits"));
            buf.clear();
            let mut ignored = Vec::new();
            if let Some(DatagramEvent::ConnectionEvent(_, event)) = self.client.handle(
                self.now,
                self.server_address,
                None,
                None,
                datagram,
                &mut ignored,
            ) {
                self.client_connection.handle_event(event);
            }
        }
    }

    /// Advance the clock to the earliest timer of either connection.
    fn advance(&mut self) {
        let server = self.server_connection.as_mut().and_then(|(_, server)| server.poll_timeout());
        let Some(next) = self.client_connection.poll_timeout().into_iter().chain(server).min()
        else {
            self.now = self.now.checked_add(Duration::from_millis(1)).expect("clock");
            return;
        };
        self.now = self.now.max(next);
        self.client_connection.handle_timeout(self.now);
        if let Some((_, server)) = self.server_connection.as_mut() {
            server.handle_timeout(self.now);
        }
    }

    /// Run until both sides report `Connected`, or fail with the events.
    fn connect(&mut self) -> Duration {
        let start = self.now;
        let (mut client_up, mut server_up) = (false, false);
        for _ in 0..64 {
            self.client_to_server();
            self.server_to_client();
            client_up |= connected(&mut self.client_connection);
            if let Some((_, server)) = self.server_connection.as_mut() {
                server_up |= connected(server);
            }
            if client_up && server_up {
                return self.now.duration_since(start);
            }
            self.advance();
        }
        panic!("no handshake after 64 rounds");
    }
}

/// Drain `connection`'s events: whether it reported `Connected`.
fn connected(connection: &mut Connection) -> bool {
    let mut up = false;
    while let Some(event) = connection.poll() {
        assert!(
            !matches!(event, Event::ConnectionLost { .. }),
            "{:?}: {event:?}",
            connection.side()
        );
        up |= matches!(event, Event::Connected);
    }
    up
}

#[test]
fn handshake_completes_through_the_tls_provider() {
    let mut fixture = Fixture::new(false, false);
    let elapsed = fixture.connect();
    assert!(
        elapsed < Duration::from_millis(100),
        "a lossless handshake waits for no PTO: {elapsed:?}"
    );
    let (_, server) = fixture.server_connection.as_mut().expect("server connection");
    let data = server.crypto_session().handshake_data().expect("handshake data");
    let data = data.downcast::<HandshakeData>().expect("HandshakeData");
    assert_eq!(data.protocol.as_deref(), Some(&b"fixture"[..]));
    assert_eq!(data.server_name.as_deref(), Some("localhost"));
    let chain = fixture.client_connection.crypto_session().peer_identity().expect("peer chain");
    assert_eq!(chain.downcast::<Vec<CertificateDer<'static>>>().expect("chain").len(), 1);
}

#[test]
fn a_lost_first_flight_is_resent_after_the_probe_timeout() {
    let mut fixture = Fixture::new(true, false);
    let elapsed = fixture.connect();
    // RFC 9002 §6.2: the first PTO is at least three times the 333 ms
    // initial RTT estimate.
    assert!(elapsed >= Duration::from_millis(999), "resent after {elapsed:?}");
}

#[test]
fn retry_validates_the_client_address() {
    let mut fixture = Fixture::new(false, true);
    fixture.connect();
    assert!(fixture.retried);
    assert!(fixture.validated, "the second Initial must carry a valid token");
}

#[test]
fn reordered_packets_preserve_datagram_boundaries() {
    let mut fixture = Fixture::new(false, false);
    fixture.connect();
    fixture.client_to_server();
    fixture.server_to_client();

    let first = fixture.client_datagram(b"first");
    let second = fixture.client_datagram(b"second datagram");
    fixture.deliver_to_server(second);
    fixture.deliver_to_server(first);

    let (_, server) = fixture.server_connection.as_mut().expect("server connection");
    let mut datagrams = server.datagrams();
    assert_eq!(datagrams.recv().as_deref(), Some(b"second datagram".as_slice()));
    assert_eq!(datagrams.recv().as_deref(), Some(b"first".as_slice()));
    assert_eq!(datagrams.recv(), None);
}

#[test]
fn key_update_accepts_reordering_then_retires_the_old_phase() {
    let mut fixture = Fixture::new(false, false);
    fixture.connect();
    fixture.client_to_server();
    fixture.server_to_client();

    let late = fixture.client_datagram(b"late");
    let expired = fixture.client_datagram(b"expired");
    fixture.client_connection.force_key_update();
    let current = fixture.client_datagram(b"current");
    fixture.deliver_to_server(current);
    fixture.deliver_to_server(late);
    let (_, server) = fixture.server_connection.as_mut().expect("server");
    assert_eq!(server.datagrams().recv().as_deref(), Some(b"current".as_slice()));
    assert_eq!(server.datagrams().recv().as_deref(), Some(b"late".as_slice()));
    server.datagrams().send(b"reply".as_slice().into(), false).expect("reply");
    fixture.server_to_client();
    assert_eq!(fixture.client_connection.datagrams().recv().as_deref(), Some(b"reply".as_slice()));

    // Beyond three probe timeouts on this in-memory path, within the idle timeout.
    fixture.now += Duration::from_secs(5);
    fixture.server_connection.as_mut().expect("server").1.handle_timeout(fixture.now);
    fixture.deliver_to_server(expired);
    let fresh = fixture.client_datagram(b"fresh");
    fixture.deliver_to_server(fresh);
    let (_, server) = fixture.server_connection.as_mut().expect("server");
    assert_eq!(server.datagrams().recv().as_deref(), Some(b"fresh".as_slice()));
    assert_eq!(server.datagrams().recv(), None);
}

#[test]
fn an_idle_connection_closes_on_its_timer() {
    let mut fixture = Fixture::new(false, false);
    fixture.connect();
    fixture.client_to_server();
    fixture.server_to_client();
    let start = fixture.now;
    for _ in 0..64 {
        fixture.advance();
        while let Some(event) = fixture.client_connection.poll() {
            if let Event::ConnectionLost { reason } = event {
                assert_eq!(reason, ConnectionError::TimedOut);
                assert!(fixture.now.duration_since(start) >= Duration::from_secs(30));
                return;
            }
        }
    }
    panic!("no idle timeout after 64 timer turns");
}

#[test]
fn a_restarted_endpoint_resets_its_old_connection() {
    let mut fixture = Fixture::new(false, false);
    fixture.connect();
    fixture.client_to_server();
    fixture.server_to_client();
    while let Some(event) = fixture.client_connection.poll_endpoint_events() {
        if let Some(reply) = fixture.client.handle_event(fixture.client_handle, event) {
            fixture.client_connection.handle_event(reply);
        }
    }
    let endpoint = Arc::new(fixture.server.config().clone());
    fixture.server = Endpoint::new(endpoint, None, false, Some([3; 32]));
    let packet = fixture.client_datagram(b"sent after server restart");
    fixture.deliver_to_server(packet);
    assert!(
        core::iter::from_fn(|| fixture.client_connection.poll())
            .any(|event| matches!(event, Event::ConnectionLost { reason: ConnectionError::Reset }))
    );
}

/// RFC 9001 Appendix A.4: the Retry for original destination connection
/// ID 0x8394c8f03e515708.
#[test]
fn retry_tag_matches_rfc_9001() {
    let odcid = ConnectionId::new(&[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08]);
    let packet = [
        0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5,
        0x74, 0x6f, 0x6b, 0x65, 0x6e,
    ];
    let tag = [
        0x04, 0xa2, 0x65, 0xba, 0x2e, 0xff, 0x4d, 0x82, 0x90, 0x58, 0xfb, 0x3f, 0x0f, 0x24, 0x96,
        0xba,
    ];
    assert_eq!(retry_tag(&odcid, &[&packet]), Some(tag));
    assert_eq!(retry_tag(&odcid, &[&packet[..7], &packet[7..]]), Some(tag));
    let mut wrong = packet;
    wrong[19] ^= 1;
    assert_ne!(retry_tag(&odcid, &[&wrong]), Some(tag));
}

#[test]
fn reset_hmac_verifies_only_its_own_signature() {
    let key = HmacKey::new(&provider(), &[3; 32]).expect("reset key");
    let mut signature = [0_u8; HMAC_LEN];
    key.sign(b"connection id", &mut signature);
    let suite = Suites::find(&provider(), CipherSuite::TLS13_AES_128_GCM_SHA256).expect("suite");
    let expected = suite
        .hkdf_provider
        .hmac_sign(&rustls::crypto::tls13::OkmBlock::new(&[3; 32]), b"connection id");
    assert_eq!(signature.as_slice(), expected.as_ref());
    assert!(key.verify(b"connection id", &signature).is_ok());
    assert!(key.verify(b"connection iD", &signature).is_err());
    assert!(key.verify(b"connection id", &signature[..31]).is_err());
    let other = HmacKey::new(&provider(), &[4; 32]).expect("reset key");
    assert!(other.verify(b"connection id", &signature).is_err());
}

#[test]
fn token_keys_seal_and_refuse_tampering() {
    let key = TokenKey::new(&provider(), &[5; 32]).expect("token key");
    let aead = key.aead_from_hkdf(b"random");
    let mut sealed = b"token".to_vec();
    aead.seal(&mut sealed, b"aad").expect("seal");
    assert_eq!(sealed.len(), 5 + TAG_LEN);
    // Compare the migrated endpoint primitive against the independent TLS provider.
    let suites = Suites::from_provider(&provider()).expect("suites");
    let expander = suites.initial.suite.hkdf_provider.extract_from_secret(None, &[5; 32]);
    let mut previous_key = [0_u8; 32];
    expander.expand_slice(&[b"random"], &mut previous_key).expect("derive");
    let previous_suite =
        Suites::find(&provider(), CipherSuite::TLS13_AES_256_GCM_SHA384).expect("suite");
    let previous =
        previous_suite.quic.expect("QUIC").packet_key(previous_key.into(), [0; 12].into());
    let mut previous_body = b"token".to_vec();
    let previous_tag = previous.encrypt_in_place(0, b"aad", &mut previous_body).expect("seal");
    previous_body.extend_from_slice(previous_tag.as_ref());
    assert_eq!(sealed, previous_body);
    let mut copy = sealed.clone();
    assert_eq!(aead.open(&mut copy, b"aad").expect("open"), b"token");
    let mut copy = sealed.clone();
    assert!(aead.open(&mut copy, b"AAD").is_err());
    assert_eq!(&copy[..5], &[0; 5]);
    assert!(key.aead_from_hkdf(b"other").open(&mut sealed, b"aad").is_err());
}

#[test]
fn configurations_quic_cannot_use_are_refused() {
    let (server, client) = configs();
    let mut early = (*server).clone();
    early.max_early_data_size = 1024;
    assert!(ServerConfig::new(Arc::new(early)).is_none());
    let mut without_aes256 = provider();
    without_aes256
        .cipher_suites
        .retain(|suite| suite.suite() != CipherSuite::TLS13_AES_256_GCM_SHA384);
    assert!(TokenKey::new(&without_aes256, &[0; 32]).is_err());
    assert!(accept_version(0xff00_001d).is_err());
    let config = Arc::new(ClientConfig::new(client).expect("client TLS"));
    let params = TransportParameters::read(Side::Client, &mut &[][..]).expect("default parameters");
    assert!(
        crypto::ClientConfig::start_session(Arc::clone(&config), 2, "localhost", &params).is_err()
    );
    assert!(crypto::ClientConfig::start_session(config, QUIC_V1, "not a name!", &params).is_err());
}

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
    digits
        .chunks(2)
        .map(|pair| {
            u8::from_str_radix(core::str::from_utf8(pair).expect("ASCII"), 16).expect("hex")
        })
        .collect()
}

/// RFC 9001 Appendix A.3: the server Initial packet, protected with the
/// provider's own QUIC packet and header keys. Both endpoints of the
/// in-memory fixtures share one provider, so only a known answer catches
/// a key that is wrong the same way on both sides.
#[test]
fn initial_protection_matches_rfc_9001() {
    let provider = provider();
    let suite = provider
        .cipher_suites
        .iter()
        .filter_map(rustls::SupportedCipherSuite::tls13)
        .find(|suite| suite.common.suite == CipherSuite::TLS13_AES_128_GCM_SHA256)
        .expect("AES-128-GCM suite");
    let quic = suite.quic.expect("QUIC keys for AES-128-GCM");
    let keys = tls::Keys::initial(
        Version::V1,
        suite,
        quic,
        &hex("8394c8f03e515708"),
        rustls::Side::Server,
    );
    let header = hex("c1000000010008f067a5502a4262b50040750001");
    let mut payload = hex("02000000000600405a020000560303ee fce7f7b37ba1d1632e96677825ddf739
         88cfc79825df566dc5430b9a045a1200 130100002e00330024001d00209d3c94
         0d89690b84d08a60993c144eca684d10 81287c834d5311bcf32bb9da1a002b00
         020304");
    let tag = keys.local.packet.encrypt_in_place(1, &header, &mut payload).expect("seal");
    payload.extend_from_slice(tag.as_ref());
    let sample = payload.get(2..18).expect("sample").to_vec();
    assert_eq!(sample, hex("2cd0991cd25b0aac406a5816b6394100"));
    // Two masks from one header key: a key that carries state between
    // calls protects only the first packet correctly.
    for _ in 0..2 {
        let mut protected = header.clone();
        let (first, rest) = protected.split_first_mut().expect("header");
        let pn = rest.get_mut(17..).expect("packet number");
        keys.local.header.encrypt_in_place(&sample, first, pn).expect("mask");
        protected.extend_from_slice(&payload);
        assert_eq!(
            protected,
            hex("cf000000010008f067a5502a4262b500 4075c0d95a482cd0991cd25b0aac406a
                 5816b6394100f37a1c69797554780bb3 8cc5a99f5ede4cf73c3ec2493a1839b3
                 dbcba3f6ea46c5b7684df3548e7ddeb9 c3bf9c73cc3f3bded74b562bfb19fb84
                 022f8ef4cdd93795d77d06edbb7aaf2f 58891850abbdca3d20398c276456cbc4
                 2158407dd074ee")
        );
    }
}

/// RFC 9001 Appendix A.5. Independent payload and header-protection keys.
#[test]
fn chacha_packet_and_repeated_masks_match_rfc_9001() {
    use rustls::crypto::cipher::{AeadKey as TlsKey, Iv};
    let suite = Suites::find(&tls_provider(), CipherSuite::TLS13_CHACHA20_POLY1305_SHA256)
        .expect("ChaCha20");
    let algorithm = suite.quic.expect("QUIC keys");
    let key = |s| TlsKey::from(<[u8; 32]>::try_from(hex(s)).expect("key"));
    let packet = PacketKey(algorithm.packet_key(
        key("c6d98ff3441c3fe1b2182094f69caa2ed4b716b65488960a7a984979fb23e1c8"),
        Iv::from(<[u8; 12]>::try_from(hex("e0459b3474bdd0e44a41c144")).expect("iv")),
    ));
    let hp = algorithm.header_protection_key(key(
        "25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4",
    ));
    let header = hex("4200bff4");
    let mut payload = [1];
    let tag = packet.0.encrypt_in_place(654_360_564, &header, &mut payload).expect("seal");
    let mut sealed = BytesMut::from(payload.as_slice());
    sealed.extend_from_slice(tag.as_ref());
    assert_eq!(sealed.as_ref(), hex("655e5cd55c41f69080575d7999c25a5bfb"));
    for _ in 0..2 {
        let mut protected = header.clone();
        let (first, pn) = protected.split_first_mut().expect("header");
        hp.encrypt_in_place(sealed.get(1..).expect("sample"), first, pn).expect("mask");
        assert_eq!(protected, hex("4cfe4189"));
    }
    let mut bad = sealed.clone();
    assert!(crypto::PacketKey::decrypt(&packet, 654_360_565, &header, &mut bad).is_err());
    assert!(bad.iter().all(|byte| *byte == 0));
    crypto::PacketKey::decrypt(&packet, 654_360_564, &header, &mut sealed).expect("open");
    assert_eq!(sealed.as_ref(), &[1]);
}
