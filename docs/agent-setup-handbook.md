# Agent setup

Start in the checkout with [the contributor instructions](../AGENTS.md). The tools below are optional workstation integrations. Install only the ones you intend to use.

## Configure a CLI

Back up the existing configuration, then merge the required entries. Check flags with the installed tool’s `--help`. Validate JSON with `python3 -m json.tool FILE` and TOML with `python3 -c 'import sys,tomllib; tomllib.load(open(sys.argv[1],"rb"))' FILE`. Restart the CLI after changing hooks or servers.

| CLI | User configuration | RTK shell hook | Rust navigation |
|---|---|---|---|
| Claude Code | `~/.claude/settings.json`, MCP in `~/.claude.json` | `rtk init -g` | `rust-analyzer-lsp@claude-plugins-official` |
| Codex | `~/.codex/config.toml`, hooks in `~/.codex/hooks.json` | `rtk init -g --codex` | Serena or a rust-analyzer MCP bridge |
| Antigravity | `~/.gemini/config/`, check with `agy mcp list` | `rtk init -g --agent antigravity` | Serena or a rust-analyzer MCP bridge |
| GitHub Copilot CLI | `~/.copilot/settings.json`, servers in `~/.copilot/mcp-config.json` | `rtk init -g --copilot` | Native LSP, inspect with `copilot lsp list` |

Install RTK with `brew install rtk` or `winget install rtk-ai.rtk`. The Cargo package named `rtk` is unrelated. Verify a condensed command in the CLI and inspect `rtk gain`. Antigravity evaluates command permissions after the hook rewrites a command.

For Rust navigation, install `rustup component add rust-analyzer` and choose one integration per CLI. A fresh language server needs time to index. Verify by finding references to a known symbol.

- **Claude Code.** Register `anthropics/claude-plugins-official` with `claude plugin marketplace add`, then run `claude plugin install rust-analyzer-lsp@claude-plugins-official`.
- **Codex or Antigravity.** Install the bridge with `cargo install r3bl-rust-analyzer-mcp-server`. Register its executable with the CLI. For Codex use `codex mcp add rust-analyzer -- r3bl-rust-analyzer-mcp-server`.
- **Serena.** Use `uv tool install -p 3.14 serena-agent` and `serena init`. Register an absolute executable path if the CLI cannot see the uv bin directory. For Codex use `serena setup codex`. For Antigravity use `agy mcp add serena "$HOME/.local/bin/serena" start-mcp-server --context antigravity --open-web-dashboard false`, then activate the workspace.
- **Symposium crate skills.** Install with `cargo install symposium`. Check supported agents with `symposium init --help`, register each with `symposium init --add-agent NAME --hook-scope global`, then run `symposium sync` in the Rust workspace.

## Optional output tools

Use symbol queries and narrow file ranges. Filter build logs to errors and failing tests. Disable unused MCP servers. Start a fresh session for an unrelated task.

| Tool | Setup | Check |
|---|---|---|
| Context Mode | Claude plugin `context-mode@context-mode` from `mksglu/context-mode`. On Codex or Copilot use `npm i -g context-mode` with Node ≥24.15, then `context-mode setup --dry-run --agents codex,copilot-cli --no-input`. Select the intended agents and run setup with `-y` instead of `--dry-run`. Use one registration per CLI. | `context-mode doctor` |
| Caveman | Claude plugin `caveman@caveman` from `JuliusBrussee/caveman`. For other supported CLIs, preview the voice-only installer with `npx -y github:JuliusBrussee/caveman#v4.2.0 -- --dry-run --only codex`. Choose the intended CLI before installing. To disable installer telemetry, set `DO_NOT_TRACK=1 CAVEMAN_TELEMETRY=0 DISABLE_TELEMETRY=1`. | Inspect the plugin or session hooks. |
| Ponytail | Register `DietrichGebert/ponytail` in the CLI marketplace and install `ponytail@ponytail`. Antigravity accepts `agy plugin install https://github.com/DietrichGebert/ponytail`. Preserve the repository’s AGENTS.md. | Inspect the plugin list and configured level. |

In Codex, inspect new hooks with `/hooks`. Check active servers with the CLI’s `mcp list`. To roll back, use the integration’s uninstall command or restore the backed-up configuration. RTK provides `rtk init --uninstall`, Symposium provides `symposium init --remove-agent NAME`, and Context Mode provides `context-mode setup --remove`.
