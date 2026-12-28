# Releasing

How a version of `charon-io` goes from `main` to crates.io. The package is
`charon-io` because `charon` on crates.io belongs to an unrelated crate;
the library is still imported as `charon`.

## Pipeline

| Workflow | Trigger | Does |
|---|---|---|
| `ci.yml` | manual dispatch: `gh workflow run ci.yml --ref <branch>` | The AGENTS.md "Commands" list: fmt, clippy, `check-targets`, tests in both profiles, docs, nightly doctests, Miri, loom; plus the MSRV, `cargo deny` and a publish dry run |
| `release.yml` | a tag `vX.Y.Z` or `vX.Y.Z-pre` | Checks that the tag matches `Cargo.toml`, is on `main` and has a changelog section; requires a successful CI run on `main` for the tagged commit; packages the crate; creates a GitHub Release with the changelog notes and the `.crate` (pre-release when the version has a `-`) |
| `publish.yml` | by hand, with a tag | Checks that the GitHub Release exists, dry-runs, then uploads to crates.io through trusted publishing |

One check stays off hosted runners and runs on development machines
instead: `cargo kani --lib`, whose proofs need more memory than a runner
has; each commit names the proofs it ran. Run all of them before tagging
a release.

A tag never uploads to crates.io by itself: a published version cannot be
deleted, only yanked.

## One-time setup (GitHub and crates.io)

None of this is in the repository; set it in the web interfaces.

1. **Environment.** Settings → Environments → New environment `crates-io`.
   Add yourself as a required reviewer and limit deployments to tags
   (`v*`). `publish.yml` runs in it.
2. **Branch protection** for `main`: require pull requests where supported.
   CI runs only when dispatched. Review local test evidence, or a run
   dispatched on the PR branch, before merging. A branch rule must not
   require this workflow, which never starts by itself.
3. **Tag protection** (Settings → Rules → Rulesets): only maintainers may
   create `v*` tags.
4. **First publish, by hand.** crates.io's trusted publishing works only
   for a crate that already exists ("initial publish requires an API
   token", crates.io docs). Create a token with the `publish-new` scope at
   <https://crates.io/settings/tokens>, then, from a clean checkout of the
   release tag:

   ```sh
   cargo login            # paste the token
   cargo publish --locked --dry-run
   cargo publish --locked
   ```

   Revoke the token afterwards.
5. **Trusted publisher.** On crates.io: `charon-io` → Settings → Trusted
   Publishing → Add → GitHub. Owner `h3xc4t`, repository `charon`,
   workflow `publish.yml`, environment `crates-io`. From then on,
   `publish.yml` publishes without a stored token.
6. **Private vulnerability reporting.** Settings → Security → Private
   vulnerability reporting → Enable. GitHub offers it only for a public
   repository, and the link in [SECURITY.md](../SECURITY.md) needs it.

## Cutting a release

1. On a branch, set `version` in `Cargo.toml`, run `cargo update -p
   charon-io --offline` so `Cargo.lock` follows, and rename the changelog's
   `[Unreleased]` section to `## [X.Y.Z] - YYYY-MM-DD` (add a new empty
   `[Unreleased]` above it). Raising `rust-version` gets its own changelog
   line.
2. Check that the `X.Y.Z` milestone has no open items
   (`gh api repos/h3xc4t/charon/milestones --jq '.[] | select(.title=="X.Y.Z") | .open_issues'`
   prints `0`; see [GitHub workflow](github-workflow.md#coordinating-agents)).
   Run the AGENTS.md command list locally, merge the pull request, then dispatch
   CI on `main` (`gh workflow run ci.yml --ref main`) and wait for it.
3. Tag the merge commit and push the tag:

   ```sh
   git switch main && git pull
   git tag -s vX.Y.Z -m "charon-io X.Y.Z"
   git push origin vX.Y.Z
   ```

4. `release.yml` creates the GitHub Release. Read it.
5. Publish: the first version by hand (setup step 4), later ones with the
   workflow. Start it from the tag, because the environments refuse
   deployments from a branch, and approve the `crates-io` deployment:

   ```sh
   gh workflow run publish.yml --ref vX.Y.Z -f tag=vX.Y.Z
   ```
6. Upload the packages of the bindings to npm, PyPI, RubyGems and NuGet, and
   approve the four deployments together. Name one registry instead of `all`
   to upload to that one only:

   ```sh
   gh workflow run packages.yml --ref vX.Y.Z -f registry=all
   ```

   npm then holds the version back until you approve it with two factors,
   under Staged Packages on npmjs.com or with `npm stage list charon-io` and
   `npm stage approve <stage-id>`.

## Packages of the bindings

[`bindings/package.py`](../bindings/package.py) builds each package and tries it in an empty
directory. The workflow `packages.yml` does so on Linux (glibc and musl), macOS and Windows, each on
x86-64 and ARM64, and uploads to the registry it is told, by default to none. The jobs that upload have not run yet.

The first release has Rust, C, C++, Go, Swift and Zig. The others follow later and can be built
from a checkout until then:

| Binding | Why later |
|---|---|
| Python, Node | PyPI and npm need accounts of their own |
| C# | 0.1.0 had no libraries for Windows, where many of its users are |
| Java, Kotlin | Maven Central also needs a GPG signature on each file |
| Ruby | The gem compiles charon on installation, which needs Rust and libclang |

| Binding | Package | Registry | Sign-in |
|---|---|---|---|
| Rust | `charon-io` | crates.io | GitHub |
| Python | `charon-io` | PyPI | Name and password, two factors |
| Node | `charon-io` | npm | Name and password, two factors |
| Ruby | `charon-io`, compiled on installation | RubyGems | Name and password, two factors |
| C# | `Charon.IO` and `Charon.IO.Interop` | NuGet | Microsoft account, two factors |
| Java, Kotlin | `io.github.h3xc4t:charon` and `charon-kotlin` | Maven Central | GitHub or Google |
| Go | `github.com/h3xc4t/charon/bindings/go` | None: the tag `bindings/go/vX.Y.Z` | None |
| Swift | `Charon` | None: the tag `vX.Y.Z` | None |
| Zig | `charon-zig-X.Y.Z.tar.gz` | None: `zig fetch` takes the URL of a release file | None |
| C, C++ | `charon-c-X.Y.Z-SYSTEM.tar.gz` | None: a release file | None |

`charon` belongs to others on crates.io, PyPI, npm, RubyGems and NuGet. A name is free until its
first upload, and nothing reserves it before.

The version stands in `VERSION` of `package.py`, `Cargo.toml` of `c`, `node`, `python` and `ruby`,
`package.json`, `pyproject.toml`, `charon-io.gemspec`, `Directory.Build.props`, `build.zig.zon` and
`CMakeLists.txt`. Change all of them with that of `charon-io`, and update the lock files.

- A Microsoft account can use GitHub as a way to sign in, once the two are linked.
- PyPI and RubyGems take a pending trusted publisher, so their first upload can come from the
  workflow. Name the repository, `packages.yml`, and the environment `pypi` or `rubygems`.
- npm takes a trusted publisher only for a package that exists. Upload the first version by hand:
  `npm login`, then `npm publish charon-io-X.Y.Z.tgz` with the file of the workflow. The publisher
  must upload within two days of its creation, or it expires.
- NuGet needs a trusted publishing policy, and the variable `NUGET_USER` in the repository.
- Maven Central gives `io.github.NAME` to who signs in with the GitHub account NAME. Each file needs
  a GPG signature, whose public key is on a key server. `SIGN=1 package.py pack java` signs the
  bundle, which the portal takes as an upload.
- Attach the files of C and Zig by hand: `gh release upload vX.Y.Z charon-c-*.tar.gz
  charon-zig-*.tar.gz`, from the artifact `packages` of the workflow. Go and Zig programs get the C
  library there. Then follow the quickstarts with the published files:
  `PUBLISHED=1 package.py guide rust c cpp go swift zig`.
- SwiftPM takes the package from the repository, by the release tag. `Package.swift` is at the top,
  because SwiftPM reads no other, and programs get the C library like those in Go.
- The C library for other systems comes from their own machines, because hosted runners have none.
  Run `package.py natives` there, or `cargo build --release --locked` in `bindings/c` where Python
  is missing, copy the libraries to `bindings/target/natives/SYSTEM` and run `package.py pack c`:

  | System | Architectures | Notes |
  | --- | --- | --- |
  | FreeBSD 15.2 | x86-64, ARM64 | |
  | OpenBSD 8.0 snapshot | x86-64, ARM64 | Its libraries change with each release, so build again there |
  | NetBSD 11.1, illumos (OmniOS r151060) | x86-64 | |
  | DragonFly BSD 6.4 | x86-64 | The packaged Rust 1.98 needs `RUSTC_BOOTSTRAP=1`, `--ignore-rust-version` and `#![feature(box_vec_non_null)]`, which Rust 1.100 made stable |
  | Redox | x86-64 | Only `libcharon_c.a`, cross-compiled. Files, timers and computations work. The engine cannot register stream sockets, and refuses locks and child processes with a directory or pipes |

- Packages for the languages exist for Linux, macOS and Windows. The Ruby gem and the sources of the
  Python package build on systems that have no library in the package. The gem does not support
  Windows.

## Wiki

[`docs/wiki.py`](wiki.py) writes the pages of the GitHub wiki from `docs/`, so the wiki has no text
of its own. Turn the wiki on in Settings → General → Features, restrict editing to collaborators,
and create its first page in the browser, because the wiki has no repository before that. After a
change to a page:

```sh
git clone https://github.com/h3xc4t/charon.wiki.git
python3 docs/wiki.py charon.wiki
cd charon.wiki && git add -A && git commit -m "Update from docs" && git push
```

## Before the first release

- Follow the quickstarts with `python3 bindings/package.py guide`, and replace their steps for a
  checkout with those of the registries.

- Fill in the changelog's notes for the version.
- Check the README against what is built.
- Review the [native kernel verification checklist](native-kernel-verification.md)
  for hosted and guest coverage.
