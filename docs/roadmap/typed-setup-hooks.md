# Remaining typed setup and listener steering

Complete setup where the engine already owns the resource. Coordinate Windows connect with its socket registration plan and Linux TCP connect with PR #19.

## Implementation and acceptance

- [ ] Inventory unused Socket, Accept and Connect fields by platform and by application phase. Add tests for accepted-socket inheritance, option rejection before side effects, and setup failure after creation or connection.
- [ ] Design the typed SetOption subset for registered resources with explicit effects and mode guards. Stage bounded, verifiable options first. Keep setup routing and capability reporting in sync.
- [ ] Define Linux reuseport map validation, listener insertion/removal and load-counter ownership. Use an isolated native fixture for attach, refusal and teardown; check shared port behavior where the platform promises it.

Update the affected architecture, coverage and quirks alongside the route.
Record native execution separately from cross-target checks.

[Options](../options.md) · [Quirks](../quirks.md) · [Architecture](../architecture.md)
