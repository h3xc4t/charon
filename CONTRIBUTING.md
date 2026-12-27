# Contributing to charon

Bug reports, test results from systems we cannot run, documentation fixes
and code are all welcome.

Report vulnerabilities privately, as [SECURITY.md](SECURITY.md) describes.

## Reporting a bug

Open an [issue](https://github.com/h3xc4t/charon/issues) with:

- the commit of charon, the features you enabled and the output of `rustc -vV`;
- the operating system, kernel version and architecture;
- what you expected and what happened, with the exact error;
- the smallest program or test that shows it;
- how often it fails, if it does not always fail.

Test results help too, above all from systems that
[native runs](docs/native-runs.md) does not list. Report the same details
and the commands you ran.

## Before you write code

Send small changes, such as bug fixes, tests and documentation, directly as
a pull request. Open an issue first for a new feature, a change to the
public API or to documented behaviour, or a new dependency. That way you
do not spend time on something that cannot be merged.

Issues labelled
[`good first issue`](https://github.com/h3xc4t/charon/labels/good%20first%20issue)
or [`help wanted`](https://github.com/h3xc4t/charon/labels/help%20wanted)
are good places to start.

Read these before a larger change:

| Document | Content |
|---|---|
| [Architecture](docs/architecture.md) | How operations, engines and backends fit together |
| [AGENTS.md](AGENTS.md) | The rules for all code, whoever writes it, and the full list of checks |
| [Rust guidelines](docs/rust-guidelines.md) | The reasons and details behind those rules |
| [OS quirks and opt-ins](docs/quirks.md) | Kernel behaviour charon works around |
| [Binding languages](docs/coding_guidelines/README.md) | Style for the language bindings |

## Checks

Run at least these on your system:

```sh
cargo fmt --check
cargo clippy --all-targets
cargo test
cargo doc --no-deps
```

All must finish without warnings. [AGENTS.md](AGENTS.md#commands) lists the
other checks, such as Miri, Kani and the feature builds. Run the ones your
change affects, if you can. In the pull request, name the commands you ran,
the system you ran them on, and what you could not run. The maintainer
starts CI and arranges the missing platforms.

A bug fix needs a test that fails without it. A change in behaviour also
updates the documents and comments that describe it.

## Pull requests

1. Fork the repository and branch from `main`.
2. Keep each pull request to one subject, and explain why the change is
   needed.
3. [Sign your commits](https://docs.github.com/en/authentication/managing-commit-signature-verification).
   GitHub must show them as verified, or they cannot be merged.
4. Open the pull request as a draft, and mark it ready when it is finished.
5. Resolve every review thread. Pull requests are merged with a merge
   commit, so keep the history readable.

The maintainer sets labels and milestones. The
[GitHub workflow](docs/github-workflow.md) describes how the repository is
run; its parts on stacks and agents do not concern outside contributors.

## AI tools

You may use AI tools. Say in the pull request which one you used and for
what. You are responsible for the change: understand it, test it, and
answer review questions yourself. The same applies to issues: check that a
bug is real before you report it.

## License

Contributions are licensed as the README
[states](README.md#contribution): MIT or Apache-2.0, at the user's option.
Changes to [`xdp-timestamps`](xdp-timestamps/README.md) are under the GPL,
version 2 or later, like that crate.
