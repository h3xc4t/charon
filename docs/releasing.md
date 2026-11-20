# Releasing

How a version of `charon-io` goes from `main` to crates.io. The package is
`charon-io` because `charon` on crates.io belongs to an unrelated crate;
the library is still imported as `charon`.

## Pipeline

| Workflow | Trigger | Does |
|---|---|---|
| `ci.yml` | push to `main`, pull requests, by hand, called by `release.yml` | The AGENTS.md "Commands" list: fmt, clippy, `check-targets`, tests in both profiles (one test skipped, see below), docs, nightly doctests, Miri, loom; plus the MSRV, `cargo deny` and a publish dry run |
| `release.yml` | a tag `vX.Y.Z` or `vX.Y.Z-pre` | Checks that the tag matches `Cargo.toml`, is on `main` and has a changelog section; runs CI; packages the crate; creates a GitHub Release with the changelog notes and the `.crate` (pre-release when the version has a `-`) |
| `publish.yml` | by hand, with a tag | Checks that the GitHub Release exists, dry-runs, then uploads to crates.io through trusted publishing |

Two checks stay off hosted runners and run on development machines
instead: `cargo kani --lib` (the proofs need more memory than a runner
has; each commit names the proofs it ran) and
`engine::tests::teardown_waits_for_zero_copy_release_by_default`, which
never returns on a runner. Run both before tagging a release.

A tag never uploads to crates.io by itself: a published version cannot be
deleted, only yanked.

## One-time setup (GitHub and crates.io)

None of this is in the repository; set it in the web interfaces.

1. **Environment.** Settings → Environments → New environment `crates-io`.
   Add yourself as a required reviewer and limit deployments to tags
   (`v*`). `publish.yml` runs in it.
2. **Branch protection** for `main`: require pull requests and the CI
   checks (`fmt`, `clippy`, `check-targets`, `test (dev)`,
   `test (release)`, `doc`, `doctest-nightly`, `miri`, `loom`,
   `msrv`, `deny`, `package`).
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

## Cutting a release

1. On a branch, set `version` in `Cargo.toml`, run `cargo update -p
   charon-io --offline` so `Cargo.lock` follows, and rename the changelog's
   `[Unreleased]` section to `## [X.Y.Z] - YYYY-MM-DD` (add a new empty
   `[Unreleased]` above it). Raising `rust-version` gets its own changelog
   line.
2. Run the AGENTS.md command list locally, merge the pull request, and wait
   for CI on `main`.
3. Tag the merge commit and push the tag:

   ```sh
   git switch main && git pull
   git tag -s vX.Y.Z -m "charon-io X.Y.Z"
   git push origin vX.Y.Z
   ```

4. `release.yml` creates the GitHub Release. Read it.
5. Publish: the first version by hand (setup step 4), later ones with
   Actions → Publish → Run workflow, tag `vX.Y.Z`, and approve the
   `crates-io` deployment.

## Before the first release

- Fill in the changelog's notes for the version.
- Check the README against what is built.
- Decide whether macOS, FreeBSD and Windows get CI jobs that run the tests;
  today kqueue and IOCP are type-checked only.
