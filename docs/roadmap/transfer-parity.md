# Complete vectored, stream and file transfers

## Implementation and acceptance

- [ ] Fill Windows buffered vectored I/O and compatible scatter/gather routes. Audit CopyFileRange, Splice, Tee, TransmitFile, TransmitPackets and EVFILT_SENDFILE against their buffer, offset and copy guarantees.
- [ ] Use bounded stream admission for READ_MULTISHOT and remaining accept and receive multishot routes. Account for each shot, buffer release and final termination.
- [ ] Exercise EOF, short results, partial failure, stalled peers, exhaustion, cancellation and reuse. Mark incompatible mechanisms absent or refused.

Update the affected coverage and quirks with the implementation. Record native evidence in [the native checklist](../native-kernel-verification.md) separately from cross-target checks.
