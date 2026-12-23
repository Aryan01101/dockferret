# Changelog

## 1.0.0 (2026-12-23)

### Licence
- Now Apache License 2.0 with a `NOTICE` file that must be kept in redistributions and derivative works. Versions up to 0.3.0 stay under MIT.

### Security
- Tests and `setup` can no longer reach your real agent config: agent CLIs run with `HOME` and `USERPROFILE` on the target home, without `CLAUDE_CONFIG_DIR` or `CODEX_HOME`, and the tests never start an agent CLI.
- The hook no longer lets an install through in silence when its target can't be checked; the agent and you get a note.
- Install detection covers package runners (`npx`, `bunx`, `npm exec`, `pnpm dlx`, `yarn dlx`), `claude mcp add-json`, plugin marketplaces, `gemini extensions install`, Python installers (reported as not checked), wrappers (`sudo`, `env`, `cmd /c`, `bash -c`, `pwsh -Command`), quotes, `.cmd`/`.exe` names, Windows paths and `git clone` flags. `dockferret@npm:…` aliases are checked.
- The Claude Code hook also covers the PowerShell tool. The approval code also works as a trailing `# DOCKFERRET_OK=<code>` comment, which PowerShell accepts.
- The scanner never follows links or junctions, reads bundled `node_modules` in registry packages, bounds every regex so a crafted line can't stall it, and adds rules for PowerShell and Windows persistence, invisible Unicode text, and agent config that runs commands on its own.
- macOS sandbox: hides `/Users`, `/Volumes`, the temp folder, Cargo credentials and npm logs; no shared memory; device writes limited to `/dev/null` and similar; `PATH` folders in the home folder open only their own files.
- The sandbox snapshot never follows links. The run report no longer claims a quiet tool did nothing.
- MCP `check` rejects option-like targets and caps target length.
- Dependencies updated: `@modelcontextprotocol/sdk` 1.32.3 and `zod` 4.6.7 (`npm audit --omit=dev` is clean).

### Added
- `dockferret run` on Linux (bubblewrap) and on any OS with Docker running. `DOCKFERRET_SANDBOX` picks a backend.
- `check --format sarif|sigma|yara`, and ATT&CK ids on findings. The MCP `check` tool takes `format`.
- `run` exit codes (0 ok, 1 failed or timed out, 2 blocked or left running).
- CI on Ubuntu, macOS and Windows with Node 20 and 22.

### Fixed
- Windows: `setup` no longer adds a duplicate hook on every run, and `--uninstall` removes it. Agent CLIs that are `.cmd` shims now start, agents are found without `which`, MCP servers start through `cmd /c npx`, and the MCP server env no longer gets a broken `PATH`.
- Windows: npm packages can be checked (npm runs through node, not `npm.cmd`).
- `setup` reports an agent whose CLI step failed instead of printing a tick. Cursor uninstall works when `hooks.json` has no `hooks`.
- `--timeout` is validated, unknown flags give a one-line error, and a missing local folder says so.

## 0.3.0
- Security fixes for the scanner, sandbox, hook and MCP connector.

## 0.2.0
- `dockferret setup` and automatic install checks for Claude Code, Codex, Cursor and Gemini CLI.

## 0.1.1
- Tells agents when to use dockferret; clearer `--net` report.

## 0.1.0
- Static check, macOS sandbox run, MCP connector.
