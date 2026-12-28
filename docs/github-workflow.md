# GitHub workflow

How agents and people share work on `h3xc4t/charon` through GitHub. The
rules in [AGENTS.md](../AGENTS.md) §16 point here. Commands use `gh`
2.108 or newer. Push and fetch over HTTPS when the SSH remote is not
reachable: `git -c url.https://github.com/.insteadOf=git@github.com: push`.

## Repository rules

| Rule | Effect |
|---|---|
| `Pull requests and conversation resolution on non-feature branches` | Every branch except `feature/*` and `dependabot/**/*`, `main` included, changes only through a merged pull request with every review thread resolved. A `fix/*` branch therefore refuses direct pushes; use `feature/<slug>`. |
| `Protect branch history on non-feature branches` | No force push and no deletion outside `feature/*` and `dependabot/**/*`, and every commit reaching these branches must show as verified (`required_signatures`). |
| `Protect version tags` | `v*` tags are never moved or deleted. |
| Merge settings | Merge commits only (no squash or rebase merges). GitHub deletes the head branch after a merge; nobody deletes branches by hand, except a merged `dependabot/` branch that is left over. Auto-merge is off. |

The rulesets leave out `dependabot/**/*` because Dependabot force-pushes its
branches to rebase them. Nobody else pushes there.

Nobody bypasses the rulesets. Rewriting `main` (for example, to re-sign
history) means disabling the two branch rulesets for that push, pushing
with `--force-with-lease=main:<old sha>`, and enabling them again. The
repository owner decides on that.

## Signed commits

Every commit is signed (`commit.gpgsign = true`) with a key registered on
the author's GitHub account, so GitHub shows it as verified. Check before
asking for review:

```sh
gh api repos/h3xc4t/charon/commits/<sha> --jq '.commit.verification | "\(.verified) \(.reason)"'
git log --format='%h %G? %s' origin/main..HEAD   # G = good signature, N = none
```

An agent whose environment cannot sign stops and reports it; it never
pushes unsigned commits. Merge commits GitHub creates carry GitHub's own
signature. Commits GitHub rewrites when it restacks after a stacked merge
do not: they keep the author, take the account's `users.noreply` address
as committer and lose the signature, so `main` refuses them until they
are re-signed (see [after a merge](#pull-request-stacks)).

## Pull request stacks

Dependent work forms one GitHub stack: each pull request's base is the
branch of the one below it, and the bottom one targets `main`. The
[roadmap](roadmap/README.md) lists the stack and the order of its work.

A pull request that cannot merge for an external reason, such as missing
hardware, leaves that stack for the hardware stack and is deferred. Rebase
its commits onto `main` or the hardware pull request below it, so neither
stack depends on the other; recreate both stacks without the gap. Label it
`status:needs-hardware` (or `status:blocked`) and add its checklist line to
#161. It merges from the hardware stack, or rejoins the main stack, once the
blocker clears. GitHub stacks need two pull requests; a lone hardware pull
request stays an unstacked draft based on `main`.

- **Read the stack:** `gh api repos/h3xc4t/charon/stacks --jq '.[] | {number, prs: [.pull_requests[].number]}'`.
- **Create:** `gh api -X POST repos/h3xc4t/charon/stacks --input -` with
  `{"pull_requests":[bottom, …, top]}`. Each base must equal the head
  branch of the pull request before it.
- **Dissolve:** `gh api -X POST repos/h3xc4t/charon/stacks/<n>/unstack`.
  There is no endpoint that removes one pull request; dissolve, change
  bases, and create the stack again.
- **Bases:** GitHub refuses a base change on a stacked pull request.
- **Merge:** stacked pull requests refuse `gh pr merge` and the plain merge
  endpoint. Use the asynchronous one and poll it:

  ```sh
  gh api -X PUT repos/h3xc4t/charon/pulls/<n>/merge-async \
    -f merge_method=merge -f merge_action=direct_merge -f sha=<head sha>
  gh api repos/h3xc4t/charon/pulls/<n>/merge-async/<uuid> --jq .status   # until "merged"
  ```

  A stacked merge also merges every open pull request below it, and fails
  if one below is a draft or closed. Mark the lower ones ready, or merge
  bottom-up.
- **After a merge:** GitHub retargets the next pull request to `main` and
  rebases the branches above it, so their heads change. Fetch, then point
  every local branch of the stack at its new remote head before
  committing (`git reset --keep origin/<branch>` on a clean tree). Compare
  `git rev-parse <old>^{tree}` with the new head's tree: evidence gathered
  on the old head carries over only when the trees match. Re-sign the
  restacked commits before the next merge: check out the top branch, run
  `git rebase --force-rebase --update-refs origin/main` with signing on,
  check that the trees are unchanged, and push every branch with
  `--force-with-lease=<branch>:<restacked head>`.
- **Position line:** each body starts with
  `**Stack position i/n** · Base #<below> (or main) · Next #<above> (or Final PR) · [Roadmap](…)`.

## Coordinating agents

| Feature | Use |
|---|---|
| Draft pull requests | Open every pull request as a draft. Mark it ready only when every command in AGENTS.md passes and native evidence is in the body. |
| Assignees | An agent or person assigns itself to the pull request or issue it works on, and unassigns when it stops. Do not push to a branch someone else is assigned to; comment instead. |
| Deferred work | A check that a guest, a local machine or a hosted runner can do becomes a box with an ID in #42. One that needs other hardware becomes a line in #161. Name the pull request it came from and the fixture it needs. |
| Review threads | Conversation resolution is required: answer and resolve each thread, or leave it open for the owner. |
| Labels | Label every issue and pull request when it is opened, by the [label taxonomy](#labels). |
| Milestones | One milestone per planned release (`0.x.0`). Assign each pull request in the stack to the release it ships in; `docs/releasing.md` checks that the milestone is empty before tagging. |
| Projects | A project board tracks the stack across agents: one item per pull request or issue, with Status (Planned, In progress, Needs native run, Ready, Merged) and Platform fields. Agents need the `project` token scope (`gh auth refresh -s project`). |
| Issues and sub-issues | Record work that is not yet a branch, and bugs found during review, as issues. Split large plans into sub-issues and link blockers with issue dependencies (blocked by / blocking) instead of prose. |
| Undiagnosed and upstream bugs | Record both in #154. For a bug without a known cause, give the test, platform, failure rate and message, and class a spurious failure as a race condition until evidence shows otherwise. For a bug in a dependency or an operating system, give the version, evidence, workaround and whether a reproducer without Charon exists. Record every [T4](quirks.md) finding there too, and say for each whether an upstream fix is worth proposing. |
| Waiting | Use `gh event listen --resource <pull request URL> --event com.github.pull_request.state.changed.v1` to wait for a merge or review instead of polling. |
| CI | CI runs only when dispatched: `gh workflow run ci.yml --ref <branch>`. Link the run in the pull request body. |

## Labels

Every issue and pull request, open or closed, carries exactly one `type:`
label and every other label that applies. Labels describe the change, not
its files: a pull request that only adds a test for `kqueue` is
`type:test`, `backend:kqueue` and the platforms that test runs on. The
set below is the whole taxonomy; add a label here in the same pull
request that creates it, and never create a synonym.

| Group | Labels | Rule |
|---|---|---|
| Type (exactly one) | `type:feature`, `type:bug`, `type:refactor`, `type:docs`, `type:plan`, `type:test`, `type:build`, `type:dependencies`, `type:chore`, `type:question` | `type:plan` is a roadmap plan with no shipped code; a plan that also ships code is `type:feature`. `type:build` covers CI, release, lints, toolchain and targets. `type:chore` is repository housekeeping with no effect on code or docs. |
| Area | `area:engine`, `area:buffers`, `area:graph`, `area:fs`, `area:net`, `area:process`, `area:memory`, `area:device`, `area:crypto`, `area:task`, `area:api` | Every subsystem whose behaviour or contract changes. `area:engine` is routing, admission, slots, completion, teardown and the blocking pool; `area:crypto` includes TLS, kTLS and QUIC; `area:api` is the public surface and language bindings. |
| Backend | `backend:io_uring`, `backend:epoll`, `backend:kqueue`, `backend:iocp`, `backend:ioring`, `backend:rio`, `backend:kernel-aio`, `backend:pool` | Every driver whose code or contract changes. `backend:kernel-aio` is Linux native AIO and POSIX AIO on FreeBSD, NetBSD and macOS; `backend:pool` is the blocking pool and the pool-only engine. |
| Platform | `platform:linux`, `platform:windows`, `platform:apple`, `platform:bsd`, `platform:illumos`, `platform:redox` | Every OS family whose behaviour changes or that must run the change natively. Portable changes with no platform-specific effect carry none, including portable `backend:pool` work. Every other `backend:` label implies its platforms. `platform:illumos` includes Solaris. |
| Status | `status:parked`, `status:blocked`, `status:needs-native-run`, `status:needs-hardware` | Open items only; remove the label when it stops applying. `status:needs-native-run` means a guest or runner must still run the change; `status:needs-hardware` means only a physical fixture can finish it. |
| Resolution | `resolution:superseded`, `resolution:duplicate`, `resolution:withdrawn`, `resolution:wontfix`, `resolution:invalid` | Exactly one on every issue or pull request closed without merging. Name the replacement in a comment when superseded. |
| Contributors | `good first issue`, `help wanted` | GitHub's own names, kept for contributor discovery. |

Dependabot applies `type:dependencies` through `.github/dependabot.yml`.
Add labels with `gh api -X POST repos/h3xc4t/charon/issues/<n>/labels -f
'labels[]=type:feature'`; the endpoint adds and keeps existing labels.
