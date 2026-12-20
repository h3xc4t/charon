# QUIC provider and kTLS native profiles

Extend the [QUIC support matrix](../quic.md#crypto-and-trust) from
[#119](https://github.com/h3xc4t/charon/pull/119). Track results in
[native verification](../native-kernel-verification.md) and #42.

- [ ] Run the QUIC feature gates on native x86-64 Windows, macOS and FreeBSD.
  Check explicit roots and platform trust, Retry, reordering across key
  updates, idle shutdown and interoperability with an independent UDP peer.
  Keep emulated, cross-compiled and native results separate.
- [ ] For each additional hosted target, verify the MSRV, AWS-LC C and
  assembly build, entropy, trust store, UDP message operations and timers
  before enabling the feature. Start with NetBSD and illumos. Check OpenBSD
  and DragonFly BSD when their toolchains meet the MSRV. Keep targets
  without a verifier gated until an explicit-roots profile is tested.
- [ ] On Linux and FreeBSD with TLS-capable NICs, test TX-only, RX-only and
  bidirectional TCP offload with a software peer. Record direction-specific
  device counters, installation failures, software fallback, partial
  records, cancellation and last close. Compare against
  `ktls_independent_directional_fallback_and_offload`. Kernel software
  TLS alone cannot establish hardware offload. QUIC stays on UDP.

Replace this plan with per-target evidence and update feature gates,
dependency declarations and the support matrix together.
