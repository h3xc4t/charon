# Classify remaining system socket families

## Implementation and acceptance

- [ ] Evaluate Apple AF_SYSTEM and AF_NDRV and Linux AF_TIPC, AF_IEEE802154 and AF_ALG against concrete caller needs. Record unsupported families individually.
- [ ] For each admitted family define address, protocol, valid operations, typed controls and privilege checks. Keep module loading and device attachment off Inline.
- [ ] Verify invalid pairs at compile time, runtime probe refusal and side effects, message boundaries and shutdown on each applicable host.

Update the affected coverage and quirks with the implementation. Record native evidence in [the native checklist](../native-kernel-verification.md) separately from cross-target checks.
