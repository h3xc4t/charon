# GitHub workflow

How agents and people share work on `h3xc4t/charon` through GitHub. The
rules in [AGENTS.md](../AGENTS.md) §16 point here. Commands use `gh`
2.108 or newer. Push and fetch over HTTPS when the SSH remote is not
reachable: `git -c url.https://github.com/.insteadOf=git@github.com: push`.

## Repository rules

| Rule | Effect |
|---|---|
| `Pull requests and conversation resolution on non-feature branches` | Every branch except `feature/*`, `main` included, changes only through a merged pull request with every review thread resolved. A `fix/*` branch therefore refuses direct pushes; use `feature/<slug>`. |
| `Protect branch history on non-feature branches` | No force push and no deletion outside `feature/*`. |
| `Protect version tags` | `v*` tags are never moved or deleted. |
| Merge settings | Merge commits only (no squash or rebase merges). GitHub deletes the head branch after a merge; nobody deletes branches by hand. Auto-merge is off. |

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
pushes unsigned commits. Commits GitHub creates (merges, restacks) carry
GitHub's own signature.

## Pull request stacks

Dependent work forms one GitHub stack: each pull request's base is the
branch of the one below it, and the bottom one targets `main`. The
[roadmap](roadmap/README.md) lists the stack and the order of its work.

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
  on the old head carries over only when the trees match.
- **Position line:** each body starts with
  `**Stack position i/n** · Base #<below> (or main) · Next #<above> (or Final PR) · [Roadmap](…)`.

## Coordinating agents

| Feature | Use |
|---|---|
| Draft pull requests | Open every pull request as a draft. Mark it ready only when every command in AGENTS.md passes and native evidence is in the body. |
| Assignees | An agent or person assigns itself to the pull request or issue it works on, and unassigns when it stops. Do not push to a branch someone else is assigned to; comment instead. |
| Deferred work | Work no local machine or guest can verify becomes a checklist line in the native sign-off pull request (#42), naming the pull request it came from and what hardware it needs. |
| Review threads | Conversation resolution is required: answer and resolve each thread, or leave it open for the owner. |
| Labels | Mark pull requests and issues by platform (`platform:linux`, `platform:windows`, `platform:bsd`, `platform:apple`, `platform:illumos`) and by `needs-hardware` when only a physical fixture can finish them. Create a missing label with `gh label create` rather than inventing a synonym. |
| Milestones | One milestone per planned release (`0.x.0`). Assign each pull request in the stack to the release it ships in; `docs/releasing.md` checks that the milestone is empty before tagging. |
| Projects | A project board tracks the stack across agents: one item per pull request or issue, with Status (Planned, In progress, Needs native run, Ready, Merged) and Platform fields. Agents need the `project` token scope (`gh auth refresh -s project`). |
| Issues and sub-issues | Record work that is not yet a branch, and bugs found during review, as issues. Split large plans into sub-issues and link blockers with issue dependencies (blocked by / blocking) instead of prose. |
| Waiting | Use `gh event listen --resource <pull request URL> --event com.github.pull_request.state.changed.v1` to wait for a merge or review instead of polling. |
| CI | CI runs only when dispatched: `gh workflow run ci.yml --ref <branch>`. Link the run in the pull request body. |
