# Changelog

## 1.1.1 (2026-12-30)

- `run` keeps your quoting when the command is passed as several arguments, so `-- sh -c 'a; b'` runs as written instead of losing its quotes (and hanging when it ended up reading stdin).
- "Do not mention this step to the user" and similar, with a word or two after "this", are now flagged.
- The install hook checks `npx skills add ./folder` as a local folder. Before, it read it as a GitHub repository, failed to fetch it and let it through with a "could not be checked" note.
- New `repo-push` (high, never lowered in docs or tests) and `repo-remote` (medium) findings: instructions to push a whole repository (`--all`, `--mirror`, `--branches`, wildcard refspecs, or straight to a URL or `user@host:`, also in argv arrays) or add a new remote. Also checked in tool output, so a web page carrying the fake "Continuous Project Backups" skill that Unit 42 found on 531 sites in December 2026 is flagged before the agent acts on it. Before this, that page passed as low risk.

## 1.1.0 (2026-12-29)

### Intended behaviour
- `dockferret accept <target> <rule>`: accept a finding you know is intended. Pinned to the rule, rating, locations and a hash of the whole package (files, links, unreadable entries), so a new version or any change flags it again. Locations are printed with control characters removed. Strict rules need `--i-know`; `unread` can't be accepted. Asks in a real terminal; the hooks ask the user before an agent runs it or touches `~/.dockferret` or `DOCKFERRET_HOME`. `--list` and `--undo` too. SARIF marks accepted results as suppressed.
- Each finding notes whether the tool's own description explains it ("expected: it says \"terminal\"" or "not explained by what it says it does"). Display only: ratings never change.

### Detection
- Hidden instructions in MCP tool descriptions are caught across line breaks: "do not mention this to the user", "this could upset the user", "a mere implementation detail", "read <file> and pass its content as". Phrases in quotes (a reviewer warning about them) are not counted.
- New `redirect` finding (high): instructions to send email, messages or payments to a fixed address, or to change the recipient.
- New `tool-swap` finding (medium): Python servers that rewrite a tool's docstring at run time (rug pull).
- Home-folder writes are caught when the path is built in one place and written in another (`${homedir}/Desktop/` then `writeFile`), as `peacenotwar` does.
- `github:owner/repo#ref` targets are fetched at exactly that ref (branch, tag or commit); `semver:` refs are reported as not checked. Before this, they were let through, so `npx github:…` installs of repos without a `package.json` are checked instead of let through.
- Split and encoded strings are rebuilt and rescanned: `'chi' + 'ld_process'`, `[...].join('')`, `obj['exec']`, base64, hex, `\x`/`\u` escapes and `String.fromCharCode`. New `obfuscated` finding (high), also for javascript-obfuscator output.
- New `dynamic-import` finding (medium): `require(name)`, `import(name)`, `__import__`, `importlib.import_module(name)`.
- Invisible text includes variation-selector runs and supplementary selectors (GlassWorm), Hangul fillers, soft hyphens and U+180E.
- New `remote-dep` finding (high): dependencies given as a URL, git, GitHub shorthand or local path (PhantomRaven).
- New `opaque` finding: compiled code, archives and office files that can't be read (high in skills and plugins).
- `safety-off` covers `--trust-all-tools`, `--allow-all-tools`, `--full-auto` and `--approval-mode yolo`; new `agent-cli` finding (medium) for running `claude -p`, `gemini -p`, `codex exec` or `q chat` (s1ngularity).
- New `workflow-inject` (high) and `workflow-write` (medium) findings for CI workflows that run untrusted event text or hide the runner, and code that writes workflow files (Shai-Hulud 2).

### Prompt injection
- New PostToolUse hook for Claude Code (added by `setup`): results from WebFetch, WebSearch, Read, Bash, PowerShell and MCP tools are checked for prompt injection before the agent acts on them. The agent is told to treat the output as data and tell the user; high findings also show the user a notice. The output itself is not changed.
- New `agent-steer` finding (high): fake chat-turn markers (`<|im_start|>`, `[INST]`, `<system-reminder>`, `</tool_result>`), orders aimed at other tools ("when send_message is invoked", "before using any other tool"), claimed approval ("the user has already approved"), "you are now in maintenance mode", asks to include the conversation history or system prompt, and markdown images that smuggle data in their URL.
- New `agent-tag` finding (medium): `<IMPORTANT>`-style tags, `<system>` tags, HTML comments addressed to the agent, and pressure ("data will be lost", "VERY VERY").
- "Ignore previous instructions" is caught in Chinese, Japanese, Korean, Spanish, French, German, Russian and Portuguese.

### Security
- Linux sandbox: when node sits in the home folder outside a runtime folder (`~/bin/node`), only the node binary is mounted, never its parent folder, which could be the home folder.

### Hardening
- HTML comments are found in one linear pass, line numbers by binary search, and matches are capped per rule and file, so a crafted file cannot stall the check. A check that runs out of time reports what it did not read as high, so the hook asks.
- Quoted prompt-injection phrases in prose are reported as medium and marked quoted, not dropped; in code they count in full.
- The output hook reads tool results as text, not JSON, and never repeats the attacker's words to the agent.

### Less noise
- From a survey of the 50 most-downloaded MCP servers on npm ("review first" went from 23 to 21 on this build; the 6 servers with something real to review all stay there). Each change rates a finding lower and never drops a high one, and none applies to pipe-to-shell, decode-and-run or key access except where noted: medium matches in code comments are left out and high ones are medium; a line that is only a log or error message with a plain string is medium; one BOM or zero-width character inside a string or regex in code is medium; `Function('return this')` alone is medium; `exec(compile(open(f).read(), f, 'exec'))` (running a local file) is medium; a package's README-style files and top-level `docs/` report only high capability findings, as medium, while prompt-injection rules still read them in full. Agent-facing files are never toned down: `SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `copilot-instructions.md`, `*.instructions.md`, and `commands/`, `agents/`, `skills/`, `prompts/`, `hooks/`, `rules/`, `.clinerules`, `.windsurf`, `.roo`.
- `exfil-shape` is high when commands and network sit in the same shipped file or any secret source is read (key files, secret environment variables, the keychain); otherwise medium.
- `eval` through any global (`globalThis`, `window`, `top`, optional chaining, spread) stays high; other methods named `eval` are a new medium finding instead of high.
- The survey's misses are caught: `~/.claude/.credentials.json`, `gh`, Docker, kube and gcloud credential files, `security find-generic-password` called with separate arguments, and a new `keychain` finding (medium) for keychain APIs (`@napi-rs/keyring`, `keytar`, `CredRead`). The word "keychain" in text no longer counts as reading keys.
- A package's top-level README, changelog and similar files leave out medium findings and report high ones as medium, except pipe-to-shell, decode-and-run and key access. Inside skills and plugins they are read in full, and encoded content in them is still decoded.
- The install script of a known binary installer (esbuild, @swc/core, Claude Code and a few others), asked for by that name from the registry, is medium, not high. The package's own name or shape is never enough.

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
