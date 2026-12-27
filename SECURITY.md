# Security policy

## Reporting a vulnerability

Report it privately through GitHub:
[Report a vulnerability](https://github.com/h3xc4t/charon/security/advisories/new).
Do not open a public issue, pull request or discussion for it.

Please include:

- the commit of charon and the features and `--cfg` options you built with;
- the operating system, kernel version and architecture;
- which [quirks](docs/quirks.md#opt-ins) or `unsafe` functions the program uses;
- what an attacker needs and what they gain;
- a small reproducer, if you have one.

A report without a reproducer is still welcome.

One person maintains charon in their spare time, so there is no fixed
response time. You get an answer as soon as possible. Please agree on a
publication date with the maintainer before you publish details. The
advisory credits you unless you ask not to be named.

## Supported versions

Nothing is released yet. Fixes go to `main` only.

## What counts

| Report privately | Open a normal issue |
|---|---|
| Memory unsafety or a data race reachable from safe code, in the default build or with a safe opt-in | A panic or wrong result that no untrusted party can cause |
| Memory the kernel still uses is freed, reused or handed back to the program | An effect that the chosen [opt-in](docs/quirks.md#opt-ins) documents |
| Untrusted input, such as network data or a received descriptor, that crashes the process, exhausts its resources past a configured limit or exposes memory | Undefined behaviour after a caller broke the documented contract of an `unsafe` function |
| A flaw in how charon uses TLS, QUIC or its other cryptography | A missing feature or an unsupported platform |

If you are not sure, report it privately.

The same rules cover the [language bindings](README.md#language-bindings)
and [`xdp-timestamps`](xdp-timestamps/README.md).

## Bugs in other projects

Report a vulnerability in an operating system or a dependency to that
project first. If charon makes it reachable or could work around it, also
report it here privately, and say what you agreed with the other project
about publication.
