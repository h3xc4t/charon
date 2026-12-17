# Complete BSD handle passing and notifier verification

## Implementation and acceptance

- [ ] Finish SCM_RIGHTS routes on OpenBSD, NetBSD and DragonFly. Check atomic close-on-exec and cleanup on truncated, surplus or rejected records.
- [ ] Exercise kqueue notifier saturation, lost wakeups, shared worker traffic and non-IP descriptor identity. Check restored modes across duplicates.
- [ ] Count descriptors across cancellation and teardown. Stress simultaneous engines and link native results and MSRV limitations to [the native checklist](../native-kernel-verification.md).

Update the affected coverage and quirks with the implementation. Record native evidence in [the native checklist](../native-kernel-verification.md) separately from cross-target checks.
