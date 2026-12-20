use super::crypto::tls_provider;
use rustls::{SignatureScheme, pki_types::PrivatePkcs8KeyDer};

const MSG: &[u8] = b"charon provider known answer";

fn verifies(key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    tls_provider()
        .signature_verification_algorithms
        .all
        .iter()
        .any(|algorithm| algorithm.verify_signature(key, message, signature).is_ok())
}

#[test]
fn verify_matches_openssl() {
    let cases = [
        (&include_bytes!("fixtures/p256.pub")[..], &include_bytes!("fixtures/p256.sig")[..]),
        (&include_bytes!("fixtures/p384.pub")[..], &include_bytes!("fixtures/p384.sig")[..]),
        (&include_bytes!("fixtures/p256.pub")[..], &include_bytes!("fixtures/p256-sha384.sig")[..]),
        (&include_bytes!("fixtures/p384.pub")[..], &include_bytes!("fixtures/p384-sha256.sig")[..]),
        (
            &include_bytes!("fixtures/rsa.pub")[..],
            &include_bytes!("fixtures/rsa-pss-sha256.sig")[..],
        ),
        (
            &include_bytes!("fixtures/rsa.pub")[..],
            &include_bytes!("fixtures/rsa-pkcs1-sha256.sig")[..],
        ),
        (
            &include_bytes!("fixtures/rsa.pub")[..],
            &include_bytes!("fixtures/rsa-pss-sha384.sig")[..],
        ),
        (
            &include_bytes!("fixtures/rsa.pub")[..],
            &include_bytes!("fixtures/rsa-pss-sha512.sig")[..],
        ),
        (
            &include_bytes!("fixtures/rsa.pub")[..],
            &include_bytes!("fixtures/rsa-pkcs1-sha384.sig")[..],
        ),
        (
            &include_bytes!("fixtures/rsa.pub")[..],
            &include_bytes!("fixtures/rsa-pkcs1-sha512.sig")[..],
        ),
    ];
    for (public, signature) in cases {
        assert!(verifies(public, MSG, signature));
        assert!(!verifies(public, b"another message", signature));
        assert!(!verifies(&[], MSG, signature));
    }
}

/// Signatures from loaded PKCS#8 keys verify against the pinned verifier.
#[test]
fn signatures_verify() {
    let cases = [
        (
            &include_bytes!("fixtures/leaf.key.der")[..],
            &include_bytes!("fixtures/p256.pub")[..],
            SignatureScheme::ECDSA_NISTP256_SHA256,
        ),
        (
            &include_bytes!("fixtures/p384.key.der")[..],
            &include_bytes!("fixtures/p384.pub")[..],
            SignatureScheme::ECDSA_NISTP384_SHA384,
        ),
        (
            &include_bytes!("fixtures/rsa.key.der")[..],
            &include_bytes!("fixtures/rsa.pub")[..],
            SignatureScheme::RSA_PSS_SHA256,
        ),
        (
            &include_bytes!("fixtures/rsa.key.der")[..],
            &include_bytes!("fixtures/rsa.pub")[..],
            SignatureScheme::RSA_PSS_SHA512,
        ),
    ];
    let provider = tls_provider();
    for (pkcs8, public, scheme) in cases {
        let key = provider
            .key_provider
            .load_private_key(PrivatePkcs8KeyDer::from(pkcs8).into())
            .expect("PKCS#8");
        let signer = key.choose_scheme(&[scheme]).expect("scheme");
        let signature = signer.sign(MSG).expect("signature");
        assert!(verifies(public, MSG, &signature));
    }
    assert!(
        provider.key_provider.load_private_key(PrivatePkcs8KeyDer::from(&[][..]).into()).is_err()
    );
}

#[test]
fn groups_reject_invalid_public_keys() {
    for group in tls_provider().kx_groups {
        let exchange = group.start().expect("ephemeral key");
        assert!(exchange.complete(&[]).is_err());
    }
}
