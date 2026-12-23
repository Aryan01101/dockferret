# DockFerret 1.0 blockers

Every open 1.0 audit finding, merged where several audits found the same problem, ranked by severity.
Status: **fixed** in this change, **partial** (the worst part fixed, the rest listed), or **open**.

## Critical

| # | Blocker | Status |
|---|---|---|
| C1 | `npm test` and `setup` could write to the real user profile: only `HOME` was overridden, but on Windows agent CLIs read `USERPROFILE`, and `CLAUDE_CONFIG_DIR`/`CODEX_HOME` override `HOME` everywhere (src/setup.js `run`, test/hook.test.js). | **fixed**: `runCli` sets `HOME` and `USERPROFILE` and drops `CLAUDE_CONFIG_DIR`/`CODEX_HOME`; `agents()` takes a runner and the tests pass a recorder, so no agent CLI is ever started. A test checks the env. |
| C2 | On Windows the old setup test ran the real `claude mcp add`, which ignores the overridden `HOME` and wrote a test entry into the real user profile. | **fixed**: setup tests pass a recorder and never start agent CLIs; agent CLIs get `USERPROFILE` as well as `HOME`. |
| C3 | Windows: setup never recognised its own hooks (`/` marker vs `\` paths, doubled by `JSON.stringify`), so each run added a duplicate and uninstall left dead hooks that block every Cursor shell command. | **fixed**: one separator-free `ours()` check at all three sites; hook commands use forward slashes. Unit test with a Windows path. |
| C4 | Windows: `execFileSync('npm')` fails (npm is `npm.cmd`), so `check <npm-pkg>` failed and the hook let every npm install through. | **fixed**: npm runs as `node npm-cli.js` on Windows, no shell. Smoke-tested here: `check left-pad` works. |
| C5 | Install detection missed common shapes: `npx -y`, `npm exec`, `pnpm/yarn dlx`, `bunx`, Python installers, `add-json`, marketplace plugins, `gemini extensions install`, wrappers, quotes, `.cmd` names, Windows paths, git clone flags, shell operators. | **fixed**: one row per shape in test/hook.test.js. Python, marketplace plugins and `--registry` are reported as "could not be checked" until they are supported (see M6). |
| C6 | `npm audit --omit=dev`: 1 critical (cross-spawn), 2 high (zod, body-parser), 5 moderate. | **fixed**: sdk ^1.32.3, zod ^4.6.7, lockfile updated; audit clean; CI runs `npm audit --omit=dev --audit-level=high`. |

## High

| # | Blocker | Status |
|---|---|---|
| H1 | Uncheckable targets (fetch failure, ELOOP, timeout) passed at level 0 with no message. | **fixed**: level 1, the note reaches the agent and user. Test covers it. |
| H2 | Hook missed git clones into skill folders given as Windows paths, and `npm.cmd`/`npx.cmd`. | **fixed** (with C5). |
| H3 | Agent CLI `.cmd` shims could not start, and setup printed a tick anyway. | **fixed**: shell on Windows with quoted arguments; a failed `mcp add`/`extensions install` prints ✗. |
| H4 | Self-skip let `npm i dockferret@npm:evil` through. | **fixed**: only a plain name or version is skipped. Tested. |
| H5 | ReDoS: quadratic regexes let a crafted 1 MB line stall the scan past the hook timeout. | **fixed**: every quantifier bounded; test scans a 1 MB line in under a second. |
| H6 | No Windows/PowerShell rules; `.cmd`, `.bat`, `.psm1`, `.vbs` etc. never read. | **fixed**: rules extended, extensions added, test rows per rule. |
| H7 | Hook covered only the Bash tool; the `DOCKFERRET_OK=` prefix is invalid in PowerShell and cmd. | **fixed**: matcher `Bash|PowerShell`; trailing `# DOCKFERRET_OK=<code>` accepted; leading `&` stripped. |
| H8 | Scanner followed symlinks/junctions: loops crashed it, one dangling link aborted the scan (hook then allowed), links read outside the target. | **fixed**: `lstat`, links reported as a medium finding, unreadable entries listed, never thrown. |
| H9 | Bundled `node_modules` in a package were skipped, hiding code. | **fixed**: read for registry packages. Tested. |
| H10 | `run` worked only on macOS. | **fixed in code**: auto-chosen macOS / bubblewrap / Docker backend, `DOCKFERRET_SANDBOX` override, clear error otherwise; unit tests for args, choice and parsers. **Not yet verified end to end**: the bubblewrap and Docker integration tests skipped here (no Linux, Docker daemon off) and skip on default CI runners. Run them once on Linux with bwrap and with Docker plus `node:lts-slim` before release. |
| H11 | `snapshot()` followed symlinks, so a link to `/` or a loop could crash or walk the host. | **fixed**: `lstat`, links recorded by target. Tested on every OS. |
| H12 | Blocked network/file access is guessed from the tool's own output, so a quiet tool got a clean report. | **partial**: the report now says "no blocked access printed (a tool can hide this)" and never claims a clean run. Open: real denial records (macOS `log show` for Sandbox denials; nothing cheap on Linux or Docker). |
| H13 | macOS profile exposed `~/.cargo/credentials*`, and a `PATH` folder in the home folder opened the whole folder. | **fixed**: credentials and npm logs denied; only the files directly in such `PATH` folders are readable; node's prefix only inside a runtime folder. Unit test on the profile; the darwin run test needs macOS (CI). |
| H14 | No CI. | **fixed**: .github/workflows/ci.yml, Ubuntu/macOS/Windows × Node 20/22, read-only token. |

## Medium

| # | Blocker | Status |
|---|---|---|
| M1 | `guiEnv` PATH joined with `:` broke the MCP server env on Windows. | **fixed**: no `env` on Windows. Tested. |
| M2 | `claude mcp add … -- npx` does not start on native Windows. | **fixed**: `cmd /c npx` for Claude, Codex, Cursor and Gemini on Windows. Tested. |
| M3 | Agent detection used `which`. | **fixed**: PATH scan without a subprocess. Tested. |
| M4 | macOS profile let the tool read `/Users/Shared`, other homes, `/Volumes` and the real temp folder. | **fixed** in the profile (unit test). End-to-end check runs only on macOS CI. |
| M5 | macOS profile: unscoped POSIX shared memory and `/dev` writes. | **fixed**: shm removed; device writes limited to `/dev/null`, `/dev/zero`, `/dev/dtracehelper`, `/dev/fd/*`. |
| M6 | Python packages, marketplace plugins and custom registries cannot be checked. | **open**: reported as "could not be checked" (level 1) instead of passing in silence. Real support needs a PyPI fetcher and marketplace resolution. |
| M7 | High-severity false positives on popular packages (sdk, hono, ajv, depd, zod). | **fixed**: safety-off tightened, test files and minified `eval` downgraded, `sudo` only at command position, key files in docs medium. Regression rows added. |
| M8 | Approval code stored in plaintext in `~/.dockferret/approvals.json`, readable by the agent. | **open**: store `sha256(code + command)` instead. README now says only that the code is not in the reply the agent gets. |
| M9 | The 24-hour cache is keyed by target name, not version, so a new malicious release within a day passes. | **open**: key by resolved version (npm) or commit (git), or shorten the TTL for unpinned specs. Listed in README limits. |
| M10 | Install flags change what is installed but not what is checked: non-GitHub git specs go to `npm pack` (full fetch with the project `.npmrc`). | **partial**: `--registry`/`--userconfig`/scoped registries are reported as uncheckable. Open: non-GitHub git and URL specs. |
| M11 | Prompt-injection rule too narrow; no invisible-Unicode check. | **fixed**: widened phrasing; `invisible-text` rule; hidden characters stripped before matching. |
| M12 | Agent config that runs commands (hooks, `.mcp.json`, `plugin.json`, `gemini-extension.json`) not flagged. | **fixed**: `auto-run` and `mcp-launch` findings with the command as evidence. (The inner package of an `mcpServers` entry is shown, not checked.) |
| M13 | SARIF/Sigma/YARA export needed structured evidence and ATT&CK ids. | **fixed**: ATT&CK/ATLAS ids on every rule, evidence text on findings, `--format sarif|sigma|yara`. `where` stays a `file:line` string, parsed by `location()`; free-text notes get no location. |
| M14 | Unknown flag crashed with a stack trace. | **fixed**: one-line error, exit 1. Tested. |
| M15 | `run` always exited 0; `--timeout` unvalidated; usage on stdout for errors; missing folder treated as npm name; `run --json` undocumented. | **fixed**. Tested and documented. |
| M16 | MCP `check` blocks the server (sync git/npm, unbounded walk) and accepted option-like or huge targets. | **partial**: targets starting with `-` refused, strings capped at 500. Open: async exec so the server stays responsive, and a file cap on the walk. |
| M17 | No LICENSE file although package.json says MIT. | **open (needs the maintainer)**: add an MIT LICENSE with the year and copyright holder. |
| M18 | `engines` allows Node 20, which is end of life. | **open (maintainer decision)**: CI tests Node 20 and 22 as asked; raise to `>=22` and add 24 to CI if 20 is dropped. |

## Low

| # | Blocker | Status |
|---|---|---|
| L1 | Cursor uninstall crashed when `hooks.json` had no `hooks`. | **fixed**. Tested. |
| L2 | Hook command quoting untested through a real shell; PowerShell hook runners unverified. | **partial**: forward slashes, and a test runs the stored command through a shell from a path with a space. Open: confirm which shell Cursor uses for hooks on Windows (prefix `& ` if PowerShell). |
| L3 | `--timeout abc` or negative killed the run at once. | **fixed**. Tested. |
| L4 | Change report skipped `node_modules` and `.git`, missing a postinstall that edits another package or drops `.git/hooks`. | **partial**: both are compared two levels deep. Open: deeper files and `@scope/pkg/*`. |
| L5 | GitHub URL parsing failed on a trailing slash, `git@github.com:`, `www.`, and branches containing `/`. | **partial**: the first three normalised. Open: branch names with `/` (`tree/feature/x`). |
| L6 | No CHANGELOG.md or SECURITY.md. | **fixed**. |
| L7 | README inaccurate (platforms, exit codes, `run --json`, setup touching user-scope MCP config, Linux sandbox). | **fixed**. |
| L8 | No SARIF output. | **fixed** (M13). |

## Release

| # | Step | Status |
|---|---|---|
| R1 | Bump `package.json` to 1.0.0, commit, tag, GitHub release, `npm publish`. | **open: awaits maintainer approval.** Nothing was committed, tagged or published in this change. |
| R2 | Verify the bubblewrap and Docker backends end to end (H10) and the macOS sandbox tests on macOS CI. | **open.** |
