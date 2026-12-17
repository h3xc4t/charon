# Add typed process, pipe and synchronization operations

## Implementation and acceptance

- [ ] Define an owned child handle and wait outcome before spawn. Cover WAITID, pidfd, process filters, pdfork and NT handles or jobs. Separate observing exit from reaping.
- [ ] Give pipe creation two owned endpoints and explicit inheritance. Require stable owned wait words and defined ordering for FutexWait, FutexWake and wait sets.
- [ ] Test duplicate waits, process identity reuse, exit races, inherited endpoints, waiter cancellation, wake counts and teardown.

Update the affected coverage and quirks with the implementation. Record native evidence in [the native checklist](../native-kernel-verification.md) separately from cross-target checks.
