# Extend TLS and QUIC protocol routing

## Implementation and acceptance

- [ ] Inventory caller-visible gaps beyond the current TLS 1.3 record and QUIC routes. Define provider capabilities and fallback semantics per direction.
- [ ] Verify kTLS, software AEAD and QUIC endpoint behavior before adding routes. Preserve explicit provider and feature gates.
- [ ] Check mixed capability directions, authentication failure, partial records, cancellation, shutdown and native interoperability on each advertised provider.

Update the affected coverage and quirks with the implementation. Record native evidence in [the native checklist](../native-kernel-verification.md) separately from cross-target checks.
