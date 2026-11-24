# Agent Setup and Token Minimisation Handbook

How to set up coding-agent CLIs so that each turn costs fewer tokens without
losing signal. Part 1 covers what is common to all of them. Parts 2 to 5 are one
section per CLI:

- Part 2: Claude Code (`claude`)
- Part 3: Codex CLI (`codex`)
- Part 4: Antigravity CLI (`agy`)
- Part 5: GitHub Copilot CLI (`copilot`)

Nothing in this handbook depends on one repository or one machine. Where a
command's flags vary between versions, the text says so. Check `<tool> --help`
before running it.

*Last checked against:* `claude` 2.1.330, `codex` 0.171.0, `agy` 1.5.15,
`copilot` 1.0.114, `rtk` 1.2.1, `symposium` 0.7.0, `rust-analyzer` 1.100.0, on
Linux; and `claude` 2.1.331, `codex` 0.172.0, `agy` 1.5.16, `serena-agent`
2.1.0, `superlocalmemory` 4.2.34, `context-mode` 2.2.2, caveman 4.2.0,
ponytail 5.3.3, on macOS (arm64). Steps marked **(unverified)** were taken from
upstream documentation and were not run here.

---

## Part 1 — Common ground

### 1.1 Where the tokens go

Every turn re-sends the system prompt, the standing rules files, every tool
schema the session has loaded, and the conversation so far. The savings come
from four places, in this order:

1. **Tool output entering context.** Build logs, test runs, `git` output and
   web pages are the largest single cost. Compress them at the shell
   (layer 1) or keep them in a sandbox (layer 5).
2. **Tool schemas.** Each active MCP server adds its tool definitions to every
   turn. Fewer servers, or servers whose tools load on demand, cost less. An
   LSP plugin costs almost nothing, because it adds one tool rather than a
   server's schema.
3. **Re-discovery.** Re-reading files and re-deriving decisions that an
   earlier session already settled. Fix this with semantic navigation
   (layer 3) and project memory (layer 4).
4. **Standing text.** Rules files (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`,
   `copilot-instructions.md`) load on every turn. Keep the global ones under
   about 40 lines and put detail in files the agent reads only when needed.

### 1.2 Layers, and one choice per layer

Install **at most one tool per layer**. Two tools in the same layer double the
schema cost and give the agent two sources of truth.

| Layer | Default | Alternative | Do not combine with |
|---|---|---|---|
| Install scope | Global (user level) | Project-local | — |
| 1. Shell output compression | **RTK** (`rtk-ai/rtk`) | Skip | — |
| 2. Language and crate skills | **Symposium** (Rust) | Skip | — |
| 3. Semantic navigation | **A:** a native LSP plugin where the CLI has one, otherwise an LSP-bridge MCP server | **B:** **Serena** MCP everywhere (multi-language) | A and B together |
| 4. Project memory | **A:** **atlas** (`bloodfeast/atlas`; Markdown vaults, a plugin with hooks on Claude Code, MCP elsewhere) | **B:** **SuperLocalMemory** (`slm`, Mode A, local only) | A and B together; the CLI's own cloud memory as a second store |
| 5. Tool output sandboxing | Skip | **Context Mode** (`mksglu/context-mode`, Node ≥ 24.15) | — |
| 6. Prose and code minimalism | Skip | **Caveman** (`JuliusBrussee/caveman`, terse prose), **Ponytail** (`DietrichGebert/ponytail`, YAGNI code) | — |

The layer choice can differ per CLI, for example LSP on Claude Code and Serena
on Codex, as long as each CLI has only one per layer. Memory is the exception:
if two CLIs work on the same repository, give them the **same** memory store,
or each will miss the other's decisions.

### 1.3 Operating rules (for a human or an agent doing the setup)

1. **Confirm the choices once.** Show the table in 1.2 with the defaults, then
   proceed.
2. **Back up before editing.** Copy every config file you will touch into a
   timestamped folder:
   ```bash
   BACKUP_DIR="$HOME/.agent-setup-backups/$(date +%Y%m%d-%H%M%S)"
   mkdir -p "$BACKUP_DIR"
   ```
3. **Merge, never overwrite.** JSON and TOML configs keep every existing key,
   hook and server. Edit with a script that loads, changes and dumps the file,
   not with a heredoc that replaces it.
4. **Check the flags on the installed version first** (`--help`). Agent CLIs
   change their flags often.
5. **Do not block on a TUI.** If a step opens an interactive screen, use its
   non-interactive flags. If it has none, ask the user to run that one command.
6. **Validate after editing:**
   - JSON: `python3 -m json.tool <file> >/dev/null`
   - TOML: `python3 -c 'import tomllib,sys; tomllib.load(open(sys.argv[1],"rb"))' <file>`

### 1.4 Preflight

```bash
uname -a
for c in claude codex agy copilot cargo rustup rust-analyzer node npm uv pipx brew git rtk symposium serena slm context-mode; do
  printf "%-14s %s\n" "$c" "$(command -v "$c" || echo MISSING)"
done
node -v 2>/dev/null
```

### 1.5 Shared tools (install once, wire per CLI)

| Tool | Install | Check |
|---|---|---|
| RTK | `brew install rtk`, or the `install.sh` from `rtk-ai/rtk`, or `winget install rtk-ai.rtk`. Do **not** run `cargo install rtk`: that is an unrelated crate. | `rtk --version`, `rtk gain` |
| Symposium | `cargo binstall symposium`, or `cargo install symposium` | `symposium --version` |
| rust-analyzer | `rustup component add rust-analyzer` | `rust-analyzer --version` |
| Serena (option B) | `uv tool install -p 3.14 serena-agent`, then `serena init`. The PyPI package named `serena` is unrelated and ships no executable. `serena-agent` needs Python 3.11–3.14; `-p` lets uv supply one when the system Python is newer. `pipx install serena-agent` **(unverified)**. | `~/.local/bin/serena --version` |
| atlas (option A) | Installed as a Claude Code plugin (2.4). The other CLIs use its MCP binary. | MCP `list` in each CLI |
| SuperLocalMemory (option B) | `npm install -g --allow-scripts=superlocalmemory superlocalmemory`, then `slm mode a`, `slm restart` and `slm warmup` (downloads the embedding model). Wire each CLI with its own command (Parts 3 to 5). | `slm doctor` |
| Context Mode (layer 5) | `npm i -g context-mode` (Node ≥ 24.15) for every CLI but Claude Code, which uses the plugin (1.7) | `context-mode --version`, `context-mode doctor` |
| Caveman, Ponytail (layer 6) | Per CLI, as plugins or through Caveman's installer (1.7) | Each CLI's plugin list |

**Paths.** `uv tool` installs into `~/.local/bin`, which is not always on
`PATH`. Register `serena` by absolute path in every MCP config, or run
`uv tool update-shell` once.

**SLM's runtime.** Recent npm (11.20 here) skips install scripts unless
allowed, and SLM's `postinstall` builds its private Python runtime
(`.slm-venv` inside the package, from PyPI). Without `--allow-scripts`, run
`npm rebuild -g --allow-scripts=superlocalmemory superlocalmemory`. It needs
Python 3.12–3.14 reachable as `python3.14`, `python3.13`, `python3.12` or
`python3`.

**Do not run `slm init` when another tool owns Claude Code's memory.** Both
forms install SLM's hooks into Claude Code: `slm init --auto` whenever
`~/.claude` exists, and the interactive form always (and it also connects every
IDE it detects). With atlas on Claude Code, use `slm mode a` and the per-CLI
commands instead.

**Wiring by CLI.** The first column is the RTK flag (`rtk init --help` lists
the current set). "native" means the CLI loads the layer as a plugin or LSP
rather than as an MCP server.

| Tool | Claude Code | Codex | agy | Copilot |
|---|---|---|---|---|
| RTK | `rtk init -g` (hook) | `rtk init -g --codex` (hook) | `rtk init -g --agent antigravity` (plugin: rule + `PreToolUse` hook) | `rtk init -g --copilot` |
| Symposium | `--add-agent claude` | `--add-agent codex` **(unverified)** | `--add-agent antigravity` | `--add-agent copilot` |
| Semantic navigation (A) | native LSP plugin | MCP bridge | MCP bridge | native LSP (`/lsp`) |
| Serena (B) | MCP | MCP | MCP | MCP |
| atlas (A) | native plugin | MCP | MCP | MCP |
| Context Mode | native plugin | `context-mode setup` | **not supported** | `context-mode setup` |
| Caveman | native plugin | installer (skills + hook) | installer (agy plugin) | installer (skills + hook) |
| Ponytail | native plugin | native plugin | native plugin | native plugin |

Symposium is set up for several CLIs in one call:
`symposium init --add-agent <a> --add-agent <b> --hook-scope global`. After
that, run `symposium sync` in each Rust workspace.

### 1.6 Pointing other CLIs at atlas

atlas ships as a Claude Code plugin. The other CLIs reach the same vault through
its MCP binary:

1. Read the plugin's `.mcp.json` under `~/.claude/plugins/cache/atlas/atlas/<version>/`
   to get the exact command, arguments and environment.
2. The cache path changes with each version. Point the other CLIs at a stable
   symlink rather than the versioned path, and refresh the symlink after each
   plugin update:
   ```bash
   ln -sfn "$(ls -d ~/.claude/plugins/cache/atlas/atlas/*/ | sort -V | tail -1)bin/atlas" ~/.local/bin/atlas-mcp
   ```
3. Register `~/.local/bin/atlas-mcp` with each CLI's MCP command (Parts 3 to 5).
4. **Do not** import atlas into `agy` with `agy plugin import claude`. Its
   nested `hooks/hooks.json` and `${CLAUDE_PLUGIN_ROOT}` break agy's hook
   loader. Wire the MCP binary only.
5. CLIs without atlas's hooks need the recall habit spelled out in their rules
   file. Add this block once:
   ```markdown
   ## Token & Memory Hygiene
   - At task start, query the `atlas` MCP server for relevant rules, decisions and recent handoffs before scanning the repo.
   - Prefer semantic LSP/symbol lookups over reading whole files.
   - Keep responses concise; do not restate unchanged code.
   - At task end, record durable decisions or a handoff note in `atlas`.
   ```

### 1.7 Optional layers 5 and 6

Both layers default to **Skip** (1.2). Install them only when asked. Both
change every session: Context Mode keeps large tool output out of the context,
and Caveman makes every reply terse. Checked on 2026-11-24 with Context Mode
2.2.2, Caveman 4.2.0 and Ponytail 5.3.3. Run `--help` or `--dry-run` first
(1.3, rule 4), because these tools move quickly.

**Context Mode** (`mksglu/context-mode`, layer 5). agy is not supported.

- **Claude Code:**
  ```bash
  claude plugin marketplace add mksglu/context-mode
  claude plugin install context-mode@context-mode
  ```
- **Codex and Copilot** use the npm setup tool. It writes the MCP server,
  hooks and skills, verifies them (an MCP handshake and one hook call), and
  rolls back an agent whose check fails. On Codex it also records the hooks as
  trusted, so no `/hooks` step is needed:
  ```bash
  npm i -g context-mode
  context-mode setup --list                           # supported agents
  context-mode setup --dry-run --agents codex,copilot-cli --no-input
  context-mode setup --agents codex,copilot-cli -y --no-input
  ```
  Do not also add the Codex plugin from the README. It registers a second
  MCP server for the same tool. Name the agents with `--agents`: bare
  `context-mode setup` configures every agent it detects, Gemini CLI
  included. On Codex its `PreToolUse` hook also matches `Bash`, after RTK's
  rewrite; the two coexist, being different layers.
- **Verify:** restart the CLI, then run `/ctx-doctor` (`$ctx-doctor` on Codex)
  or `context-mode doctor`.
- **Undo:** `claude plugin uninstall context-mode@context-mode`;
  `context-mode setup --remove`, then `npm rm -g context-mode`.

**Caveman** (`JuliusBrussee/caveman`, layer 6: terse prose).

- **Telemetry is on by default** in Caveman's CLI and installer: content-free
  usage events. Turn it off for the install, and for the `skills` helper the
  installer calls:
  ```bash
  export DO_NOT_TRACK=1 CAVEMAN_TELEMETRY=0 DISABLE_TELEMETRY=1
  ```
  The Claude Code plugin's hooks send nothing.
- **Install the voice only.** Do not use `npx @caveman-ai/cli` or the
  `install.sh` one-liner for this layer: they add a model-routing proxy and
  tool-output compression that overlaps layers 1 and 5. Pin the tag
  (`#v4.2.0`); a bare `github:` spec fetches the default branch.
- **Claude Code:**
  ```bash
  claude plugin marketplace add JuliusBrussee/caveman
  claude plugin install caveman@caveman
  ```
- **Codex, Copilot and agy** use the installer, pinned to a release tag:
  ```bash
  npx -y github:JuliusBrussee/caveman#v4.2.0 -- --dry-run --only codex --only copilot --only antigravity-cli
  npx -y github:JuliusBrussee/caveman#v4.2.0 -- --only codex --only copilot --only antigravity-cli
  ```
  - **Codex:** skills plus a SessionStart hook in `~/.codex/hooks.json`.
  - **Copilot:** skills plus `~/.copilot/hooks/caveman.json`.
  - **agy:** a `caveman` plugin in `~/.gemini/config/plugins/`.
  - It also copies its skills into `~/.agents/skills`, which several CLIs
    read.
  - **Codex** runs the hook only after you trust it: open `codex`, run
    `/hooks`. If `codex features list` shows hooks off, set
    `[features] hooks = true` in `config.toml`.
- **Verify:** a new session starts in caveman mode. Say "stop caveman" to turn
  it off for one session, or run `agy plugin disable caveman` on agy.
- **Undo:** `claude plugin uninstall caveman@caveman`;
  `npx -y github:JuliusBrussee/caveman -- --uninstall`. The uninstaller also
  removes the Claude plugin.

**Ponytail** (`DietrichGebert/ponytail`, layer 6: minimal code). Use this
repository. Copies such as `TheYan3/ponytail-skills` are archived early
repackagings. Never copy its `AGENTS.md` into a repository that already has
one.

- **Install:**
  ```bash
  claude  plugin marketplace add DietrichGebert/ponytail && claude  plugin install ponytail@ponytail
  codex   plugin marketplace add DietrichGebert/ponytail && codex   plugin add     ponytail@ponytail
  copilot plugin marketplace add DietrichGebert/ponytail && copilot plugin install ponytail@ponytail
  agy plugin install https://github.com/DietrichGebert/ponytail
  ```
- **Hooks and settings:**
  - **Codex:** trust its two lifecycle hooks in `/hooks`.
  - **Copilot and agy:** no lifecycle hooks, so the level does not persist
    between sessions.
  - **Claude Code:** four optional settings, shown by
    `/plugin configure ponytail@ponytail`.
  - **Default level:** `PONYTAIL_DEFAULT_MODE` (`lite`, `full`, `ultra` or
    `off`), or `defaultMode` in `~/.config/ponytail/config.json`.
- **Verify:** `/ponytail` with no argument reports the level
  (`/ponytail:ponytail` on Copilot).
- **Undo:**
  - **Claude Code:** first run `node scripts/uninstall.js` from the plugin
    folder (it removes the statusline entry and its state files), then
    `claude plugin uninstall ponytail@ponytail`.
  - **Codex:** `codex plugin remove ponytail@ponytail`.
  - **Copilot:** `copilot plugin uninstall ponytail`.
  - **agy:** `agy plugin uninstall ponytail`.

### 1.8 Habits that save more than any tool

- Start a fresh context for each unrelated task (`/clear` or a new session).
- Compact with a focus before the window fills (`/compact <what matters>`),
  around 40–60% used, not at the limit.
- Look at what the context holds (`/context` where the CLI has it) and remove
  servers you never call.
- Match reasoning effort to the task: medium for routine edits, higher only for
  design or debugging.
- Ask for symbols, line ranges or `grep` hits, not whole files.
- Do not let a session ingest a full build or test log. Filter it (RTK) or
  ask for the failing lines only.

### 1.9 Verification and rollback

Each Part ends with its own checks. These apply to every CLI:

- Every edited config validates (1.3, rule 6).
- Each layer is **exercised**, not only installed:
  - an RTK-condensed command output appears in a session;
  - an LSP or Serena query returns symbols;
  - a memory recall returns a record.
- Rollback: copy the files back from `$BACKUP_DIR`. `rtk init --uninstall`
  and `symposium init --remove-agent <a>` remove those tools' changes.

---

## Part 2 — Claude Code (`claude`)

### 2.1 Configuration locations

| What | Where |
|---|---|
| User settings, hooks, env | `~/.claude/settings.json` |
| Project settings | `.claude/settings.json`, `.claude/settings.local.json` |
| User MCP servers, per-project state | `~/.claude.json` |
| Plugins | `~/.claude/plugins/`, managed with `claude plugin ...` |
| Rules | `~/.claude/CLAUDE.md` (global), `CLAUDE.md` in the repository (it can `@include` `AGENTS.md`) |
| Project skills | `.claude/skills/` |

### 2.2 Layer 1: RTK

`rtk init -g` adds a `PreToolUse` hook on `Bash` (`rtk hook claude`) and an
`RTK.md` that the global `CLAUDE.md` includes. The hook rewrites commands to
`rtk <cmd>`.

- **Auto mode:** the rewrite happens after auto mode has reviewed the call, so
  a few rewritten calls come back unreviewed with "a hook changed this call's
  input". Issuing the same call again, exactly as rewritten, lets it pass. If
  this happens often, use `rtk init --hook-only` or set a narrower hook
  matcher.

### 2.3 Layers 2 and 3: Symposium and LSP

```bash
symposium init --add-agent claude --hook-scope global
symposium sync                       # in each Rust workspace
claude plugin marketplace add anthropics/claude-plugins-official   # if not yet registered
claude plugin install rust-analyzer-lsp@claude-plugins-official
```

- Symposium adds hooks for `SessionStart`, `UserPromptSubmit`, `PreToolUse`,
  `PostToolUse` and `Stop`, and puts crate skills in `.claude/skills/symposium`.
- The LSP plugin gives the session an `LSP` tool that loads on demand. It adds
  no MCP schema to each turn.
- rust-analyzer starts when the tool is first used and indexes the workspace
  first, so queries in the first few seconds return "no symbols". Retry a
  `findReferences` on a known symbol before concluding it does not work.
- Language-server plugins for languages the repository does not use cost
  nothing until a file of that language is opened. You can keep them.
- With option B, register Serena instead and do not install the LSP plugin:
  ```bash
  claude mcp add --scope user serena -- serena start-mcp-server --context claude-code --project-from-cwd
  ```

### 2.4 Layer 4: Memory

```bash
claude plugin marketplace add bloodfeast/atlas
claude plugin install atlas@atlas
```

atlas brings its own hooks: recall at session start, a checkpoint before
compaction, and context caps. Load its skill (`atlas:atlas`) before the first
journal or handoff entry.

With option B, use
`claude plugin marketplace add qualixar/superlocalmemory` and then
`claude plugin install superlocalmemory@qualixar`.

### 2.5 Schema audit

- Run `claude mcp list` and remove servers you do not use. MCP tools load on
  demand, but each server still adds its instructions to every turn.
- **claude.ai connectors** (Gmail, Calendar, Drive, Docs and the like) load
  into every Claude Code session from your account. To stop that without
  disconnecting them from claude.ai, set this in `~/.claude/settings.json`:
  ```json
  "disableClaudeAiConnectors": true
  ```
  The environment variable `ENABLE_CLAUDEAI_MCP_SERVERS=false` does the same
  for one shell. Remove the key to turn them back on.

### 2.6 Habits

- Use `/clear` between tasks.
- Use `/compact <focus>` before the window fills.
- Use `/context` and `/mcp` to find what is taking room.
- Set `/effort` per task, and use `/model` for cheaper checks.
- When delegating, give subagents short briefs. Each subagent starts with an
  empty context and re-reads what it needs.

### 2.7 Verification

```bash
rtk --version && rtk gain
symposium --version && symposium sync
rust-analyzer --version
claude plugin list          # rust-analyzer-lsp, atlas (or slm), symposium skills dir
claude mcp list             # only the servers you mean to have
python3 -m json.tool ~/.claude/settings.json >/dev/null && echo settings-ok
```

In a session, confirm that:

- a `cargo` or `git` command returns condensed output;
- an `LSP findReferences` on a known function returns results;
- an atlas `recall` returns a record.

---

## Part 3 — Codex CLI (`codex`)

### 3.1 Configuration locations

| What | Where |
|---|---|
| Config, model, MCP servers, features | `~/.codex/config.toml` |
| Hooks | `~/.codex/hooks.json` (the `hooks` feature: `codex features list`) |
| Rules | `~/.codex/AGENTS.md` (global), `AGENTS.md` in the repository |
| Plugins | `codex plugin ...` (the `plugins` feature) |
| Health | `codex doctor` |

### 3.2 Layers 1 and 2

```bash
rtk init -g --codex                       # PreToolUse hook + AGENTS.md + RTK.md
symposium init --add-agent codex --hook-scope global   # (unverified) check `symposium init --help`
```

### 3.3 Layer 3: Semantic navigation

Codex has no native LSP plugin, so both options go through MCP.

- **Option A**, an LSP bridge:
  ```bash
  cargo install r3bl-rust-analyzer-mcp-server
  codex mcp add rust-analyzer -- r3bl-rust-analyzer-mcp-server
  ```
- **Option B**, Serena: `serena setup codex`. It runs
  `codex mcp add serena -- serena start-mcp-server --context=codex --project-from-cwd`
  with the bare command `serena`. If `~/.local/bin` is not on Codex's `PATH`,
  re-register it by absolute path:
  ```bash
  codex mcp remove serena
  codex mcp add serena -- "$HOME/.local/bin/serena" start-mcp-server --context=codex --project-from-cwd
  ```

### 3.4 Layer 4: Memory

- **atlas:** `codex mcp add atlas -- ~/.local/bin/atlas-mcp` (1.6), and add the
  hygiene block from 1.6 to `~/.codex/AGENTS.md`.
- **SuperLocalMemory:** `slm connect codex` (the MCP server in `config.toml`)
  and then `slm codex install` (skills, subagents, and four hooks in
  `hooks.json`; trust them once with `/hooks`). Both take `--dry-run`. The
  alternative is
  `codex plugin marketplace add qualixar/superlocalmemory --ref main` followed
  by `codex plugin add superlocalmemory-codex@qualixar`.
- Leave the `memories` feature off if you use either of these, so that there
  is one store.

### 3.5 Tuning

- In `config.toml`, set `model_reasoning_effort = "medium"` for daily work and
  raise it per session when needed.
- List servers with `codex mcp list`, and remove unused ones with
  `codex mcp remove <name>`.

### 3.6 Habits

- Start a fresh session for each unrelated task.
- Use `codex resume --last` only to continue the same task.
- Use `codex fork` to try an alternative without polluting the main thread.
- Use `codex exec` for one-shot non-interactive work, which starts with a
  minimal context.

### 3.7 Verification

```bash
codex --version && codex doctor
codex mcp list
codex features list | grep -E 'hooks|plugins|memories'
python3 -c 'import tomllib,os; tomllib.load(open(os.path.expanduser("~/.codex/config.toml"),"rb")); print("toml-ok")'
python3 -m json.tool ~/.codex/hooks.json >/dev/null && echo hooks-ok
```

---

## Part 4 — Antigravity CLI (`agy`)

### 4.1 Configuration locations

| What | Where |
|---|---|
| MCP servers | `~/.gemini/config/mcp_config.json` (or `agy mcp add/list/enable/disable`) |
| Hooks | `~/.gemini/config/hooks.json` |
| Plugins | `~/.gemini/config/plugins/` (`agy plugin list/install/enable/disable/validate`) |
| Rules | `~/.gemini/GEMINI.md` (global), `GEMINI.md` or `AGENTS.md` in the repository |
| Per-session settings | `agy --settings '<json or file>'`, never saved |

Older builds used `~/.gemini/antigravity/` or `~/.gemini/settings.json`.
`agy mcp list` shows which configuration is active.

### 4.2 Layers 1 and 2

```bash
rtk init -g --agent antigravity          # installs an `rtk` agy plugin: a rule and a PreToolUse hook
symposium init --add-agent antigravity --hook-scope global
```

RTK 1.2.1 installs a plugin with a `PreToolUse` hook (`rtk hook antigravity`)
and a rule. Older RTK wrote the rule only, which agy follows less reliably than
a hook; with those, repeat it in `GEMINI.md` if you see uncompressed builds.
agy checks permissions after the hook rewrites a command, so a command
allowlist must permit `rtk` commands (`command(rtk *)`).

### 4.3 Layer 3: Semantic navigation

- **Option A**, an LSP bridge. Add to `mcp_config.json` under `"mcpServers"`
  (with an absolute path if `~/.cargo/bin` is not on agy's `PATH`):
  ```json
  "rust-analyzer": { "command": "r3bl-rust-analyzer-mcp-server", "args": [] }
  ```
- **Option B**, Serena:
  ```bash
  agy mcp add serena "$HOME/.local/bin/serena" start-mcp-server --context antigravity --open-web-dashboard false
  ```
  `agy mcp add` takes `<name> <command> [args...]`, with no `--`.
  agy may not pass the working directory to Serena. Add one line to
  `GEMINI.md`: "At session start, activate the current workspace directory in
  Serena before running symbol queries."

### 4.4 Layer 4: Memory

- **atlas:** add `"atlas": { "command": "<abs path>/atlas-mcp", "args": [] }`
  under `"mcpServers"`, and add the hygiene block from 1.6 to `GEMINI.md`.
  **Never** use `agy plugin import claude` for atlas (1.6, item 4).
- **SuperLocalMemory:**
  `agy plugin install "$(npm root -g)/superlocalmemory/antigravity-plugin"`.
  For a Python install, clone the repository to a lasting location and install
  its `antigravity-plugin` folder. The plugin brings the MCP server and four
  lifecycle hooks (5–15 s timeouts).

### 4.5 Tuning and habits

- Set reasoning effort and model per session with `agy --effort <level>` and
  `--model <id>`, or `/effort` and `/model` inside a session.
- Use `/compact`, `/rewind`, and `/fork` for dead-end threads.
- Use `agy -p` (print mode) for one-shot checks. It starts lean.
- Use `agy mcp disable <name>` for servers you keep but rarely use.

### 4.6 Verification

```bash
agy --version
agy mcp list
agy plugin list
python3 -m json.tool ~/.gemini/config/mcp_config.json >/dev/null && echo mcp-ok
python3 -m json.tool ~/.gemini/config/hooks.json >/dev/null && echo hooks-ok
```

---

## Part 5 — GitHub Copilot CLI (`copilot`)

### 5.1 Configuration locations

| What | Where |
|---|---|
| User settings (including inline `hooks`) | `~/.copilot/settings.json`, edited with `copilot config <key> <value>` |
| Repository settings | `.github/copilot/settings.json`, `settings.local.json` (`copilot config --repo`/`--local`) |
| MCP servers | `~/.copilot/mcp-config.json` (user); `.mcp.json` or `.github/mcp.json` (workspace); plugins |
| Hooks | `.github/hooks/*.json` (repository), or `hooks` in a settings file; `disableAllHooks` turns them all off |
| Rules | `copilot init`; `.github/copilot-instructions.md`, `AGENTS.md` (`copilot instruction` lists the sources) |
| Skills and agents | `.github/skills`, `.github/agents`; `copilot skill ...` |
| Plugins | `copilot plugin ...` (default marketplace `github/awesome-copilot`) |
| Language servers | `copilot lsp list`; `/lsp` inside a session |

### 5.2 Layers 1 and 2

```bash
rtk init -g --copilot            # Copilot integration (VS Code + CLI)
symposium init --add-agent copilot --hook-scope global
```

### 5.3 Layer 3: Semantic navigation

- **Option A:** Copilot loads language servers natively, from its own
  configuration or from plugins. Check `copilot lsp list`. If rust-analyzer is
  missing, add it through `/lsp` or a plugin that ships it.
  **(unverified:** the exact settings key; see `copilot help config`.)
- **Option B:** add Serena as an MCP server (5.4).

### 5.4 Layer 4 and MCP servers

Add servers with `copilot mcp add` (check `copilot mcp add --help` for the
flags), or merge them into `~/.copilot/mcp-config.json`
**(unverified schema; compare with `copilot mcp get <name>` after an add)**:

```json
{
  "mcpServers": {
    "atlas":  { "type": "local", "command": "/abs/path/atlas-mcp", "args": [], "tools": ["*"] },
    "serena": { "type": "local", "command": "serena", "args": ["start-mcp-server", "--context", "ide"], "tools": ["*"] }
  }
}
```

Then add the hygiene block from 1.6 to `.github/copilot-instructions.md` or the
global instructions.

**Memory is two stores by default.** Copilot's `memory` setting is on by default
and keeps repository memories **on GitHub**, shared with everyone who uses
Copilot Memory in that repository. If atlas or SLM is your memory layer, turn it
off so that there is one store and nothing leaves the machine:

```bash
copilot config memory false      # or /memory off
```

### 5.5 Schema audit and tuning

- **Built-in GitHub MCP.** By default it loads a subset of tools. Narrow it
  with `--add-github-mcp-tool <tool>`, or drop it with
  `--disable-builtin-mcps` in sessions that do not need GitHub.
- **Per-session limits:**
  - `--disable-mcp-server <name>` drops one server;
  - `--available-tools`, `--excluded-tools` and `--deny-tool` limit the
    tool list.
- **Server instructions:** `--allow-all-mcp-server-instructions` is off by
  default. Keep it off: it pastes every server's instructions into the system
  prompt.
- **Reasoning and model:** use `--reasoning-effort <level>` and
  `--model <id>`. The `auto` model, together with
  `autoTier: "efficiency"`, lets Copilot pick a cheaper model for simple turns.
- **Large pastes:** keep `compactPaste` on (the default). It collapses large
  pasted content.

### 5.6 Habits

- `/context` breaks usage down into system prompt, custom instructions,
  system tools, MCP tools and messages. Check it after any setup change.
- Use `/compact <focus>` before the window fills, `/clear` between tasks, and
  `/usage` for session metrics.
- Use `copilot -p` for one-shot scripted runs. They start with memory off and a
  lean context.

### 5.7 Verification

```bash
copilot --version
copilot mcp list
copilot lsp list
copilot instruction --help      # then list the sources it loads
copilot config --list
python3 -m json.tool ~/.copilot/mcp-config.json >/dev/null && echo mcp-ok
```

---

## Appendix — Pitfalls seen in practice

- **`cargo install rtk`** installs a different crate. Use brew, the install
  script or winget.
- **`uv tool install serena`** installs an unrelated PyPI package with no
  executable, and uv removes it again. The MCP server is `serena-agent`
  (Python 3.11–3.14).
- **`slm init`** installs SLM's hooks into Claude Code even when atlas owns
  memory there. Use `slm mode a` and the per-CLI commands.
- **A skipped npm `postinstall`** leaves SLM without its Python runtime. Allow
  it with `--allow-scripts=superlocalmemory`, after reading
  `scripts/postinstall.js`.
- **Caveman's CLI installer** (`npx @caveman-ai/cli`) is more than the voice: a
  proxy, model routing and tool-output compression. Use the per-agent routes
  for layer 6 (1.7).
- **The Codex Context Mode plugin plus `context-mode setup`** registers its MCP
  server twice. Use the setup tool only (1.7).
- **agy's configuration directory** has moved between builds. Trust
  `agy mcp list`, not a hard-coded path.
- **atlas into agy through `plugin import claude`** breaks agy's hook loader.
  Use the MCP binary only.
- **A versioned plugin cache path** in another CLI's MCP config stops working at
  the next plugin update. Use a symlink.
- **An LSP with an empty answer straight after start-up** is still indexing.
  Retry before reconfiguring.
- **Two memory stores:** for example atlas plus Copilot Memory, or SLM plus
  Codex `memories`. Recall then splits between them and decisions go missing.
- **Account connectors** (claude.ai, the GitHub MCP) load in every session
  unless switched off per CLI. They are the most common invisible schema cost.
