# Implement remaining system socket families

The [family catalogue](../sockets.md#remaining-system-socket-families)
records the native contracts and initial probes. Each slice must ship with a
positive native fixture or precise refusal, typed target gating and current coverage.

- [ ] Apple kernel events: use a receive-only `SYSPROTO_EVENT` raw socket
  with explicit `kev_request` filter; read back the selected filter. Decode
  `kern_event_msg` length, vendor, class, subclass, ID and code as integers;
  reject truncation before interpreting payload. Preserve one-message
  semantics; test kqueue receipt from a controlled event, no-event
  cancellation, wrong type, malformed headers, exhaustion and teardown.
- [ ] Apple kernel controls: resolve a bounded, NUL-free controller name
  with `CTLIOCGINFO`; encode `sockaddr_ctl` with zeroed reserved fields.
  Separate stream and datagram contracts and scope controller-specific
  requests. Keep connect/attachment and callbacks off Inline; admit only
  routes with a bounded completion/teardown contract. Test unknown names,
  unprivileged refusal and an isolated supported control (e.g. utun),
  including release of any created interface.
- [ ] Apple NDRV: encode the interface name and validated Ethernet demux
  description, with raw frames and independent attachment ownership.
  Test EPERM without privilege, root on an isolated interface, malformed
  demux, bounded frames, cancellation and detach on teardown.
- [ ] Linux TIPC: typed service, service range and socket identities;
  define scope, stream, datagram, sequenced-packet and reliable-datagram
  routes (`SOCK_RDM` is a distinct socket type). Test loopback services and
  two isolated nodes on a CONFIG_TIPC kernel, wrong scope/type, message
  boundaries, topology notification, cancellation and peer shutdown.
- [ ] Linux IEEE 802.15.4: typed PAN, short and extended addresses and
  datagram/raw protocols; separate configuration via Netlink. Test
  mac802154_hwsim before physical radios; distinguish unavailable modules,
  raw privilege, truncation, peer addressing and shutdown.
- [ ] Linux AF_ALG compatibility: document concrete consumers before
  enabling an explicit kernel mechanism. Start with hash and known-answer
  tests; separately validate accepted operation socket ownership,
  algorithm allowlists and unavailable or administratively disabled
  algorithms. AEAD requires reviewed key/IV and ancillary header layouts,
  authentication-failure wiping and cancellation. Do not silently route
  explicit AF_ALG requests to software. Reflect upstream deprecation and
  restriction policy in the API and quirks catalogue.
- [ ] For every slice keep native socket/module probing off Inline when it
  can block, preserve original operation on rejection, test cancellation
  and verify no descriptor or interface leak. Record privilege, kernel,
  fixture and result under [native verification](../native-kernel-verification.md)
  and #42. Update architecture, coverage, quirks and sockets as each ships.
