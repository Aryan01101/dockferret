# dockferret

Try any agent skill, plugin, MCP server or npm package in a sandbox before it touches your machine.

Thousands of skills, plugins and MCP servers are appearing for Claude Code, Codex, Cursor, Gemini CLI and every other coding agent. Most of them are fine. Some run code on install, keep running after you close everything, read your keys, quietly spend your tokens, or hide instructions that turn your own agent against you. `dockferret` tells you which before you install, and warns your agent when something it reads tries to give it orders.

We built it because we care about people not getting hurt by the tools they trust. Every rule is in this repository, every finding points at a file and line you can read yourself, and nothing you check leaves your machine.

```
$ npx dockferret check https://github.com/someone/cool-skill

dockferret · cool-skill  (skill · github.com/someone/cool-skill · 14 files)
Verdict: review first

● high   pipes a download straight into a shell
           SKILL.md:22
◐ medium keeps running in the background
           scripts/start.sh:4
○ info   calls an AI model (costs tokens)
           scripts/summarise.py:31
```

## Commands

```
dockferret check <target> [--format f]                            static report, with file:line evidence
dockferret run <target> [--net] [--timeout s] [--json] -- <command>  run it against a sandboxed copy
dockferret accept <target> <rule> [--i-know]                     accept one finding you know is intended, for this exact code
dockferret accept --list | <target> <rule> --undo
dockferret mcp                                                    MCP connector for any agent
dockferret setup [--yes] [--uninstall]                             connect every agent on this machine
```

`<target>` is a local folder, a GitHub URL (`https://github.com/owner/repo/tree/main/sub/dir` works), or an npm package name. npm packages are downloaded with install scripts disabled, so checking never runs the thing being checked.

`--format` is `text` (default), `json` (same as `--json`), `sarif` (SARIF 2.1.0, for GitHub code scanning and CI dashboards), `sigma` (SIEM rules for the run-time behaviour found) or `yara` (file-matching rules built from the evidence). Findings carry MITRE ATT&CK ids (ATLAS for prompt injection) where one fits.

`run` stops the command after `--timeout` seconds (1 to 3600, default 60). `run --json` prints the result as JSON.

### When the risky thing is the whole point

A shell tool has to run commands; a browser tool has to drive a browser. DockFerret can't tell from code whether that's the feature or the attack (postmark-mcp sent email for months as intended, then one version added a hidden copy to the attacker), so it never lowers a rating because a tool says it's meant to. Two things help instead:

- **What it says it does.** Next to each finding, the report says whether the tool's own description explains it: `(expected: it says "terminal")` or `(not explained by what it says it does)`. That's a hint for you, never a lower rating, and key files, hidden code and the like are never "expected".
- **`dockferret accept`.** You read a finding and decide it's intended. DockFerret pins your yes to the rule, its rating, every location and a hash of the whole package (every file and link). Next time it's marked ✓ and no longer decides the verdict. A new version or any changed file flags it again at full strength. Piping downloads into a shell, hidden code, key files and invisible text need `--i-know`; files that were never read can't be accepted. It asks in your own terminal, and the hooks ask you before an agent runs it.

Exit codes: 0 ok, 1 error (or the command failed or timed out, for `run`), 2 "review first" for `check`, or something was blocked or left running for `run`.

## Platforms

| | macOS | Linux | Windows |
|---|---|---|---|
| `check`, `mcp`, `setup` and the automatic checks | yes | yes | yes |
| `run` | yes (`sandbox-exec`) | with bubblewrap, or Docker (untested) | with Docker (untested) |

Node 20 or later. CI runs the tests on all three systems.

## Use it from your agent

```
npm i -g dockferret
dockferret setup
```

`setup` finds the agents on your machine, shows exactly which files it will change, and asks before touching anything. Every file is backed up first, and `dockferret setup --uninstall` removes only what it added. The MCP connector for Claude Code and Codex is added to your user-level config through their own `mcp add` command. On Windows the connector is started as `cmd /c npx`, because `npx` there is a `.cmd` file.

| Agent | What setup adds | When an install looks risky |
|---|---|---|
| Claude Code | `PreToolUse` hook on Bash and PowerShell, `PostToolUse` hook that checks what tools return for prompt injection, MCP connector, one line in `~/.claude/CLAUDE.md` | You get the approval prompt with the findings |
| Codex | `PreToolUse` hook (approve it once with `/hooks`), MCP connector, one line in `~/.codex/AGENTS.md` | Blocked with the findings (Codex hooks can't ask yet) |
| Cursor | `beforeShellExecution` hook, MCP connector | You get the approval prompt with the findings |
| Gemini CLI | an extension with a `BeforeTool` hook, MCP connector and the instruction line | Blocked with the findings |

From then on, when your agent runs an install, the hook checks the target first. It recognises `npx`/`bunx`/`npm exec`/`pnpm dlx`/`yarn dlx`, `npx skills add`, `npm i`/`pnpm add`/`yarn add`/`bun add`, `claude mcp add`/`add-json` and `codex mcp add` with any of those runners, `claude plugin install`, `claude plugin marketplace add`, `gemini extensions install`, and `git clone` into a skills, plugins, commands, agents or hooks folder. It sees through `sudo`, `env`, `cmd /c`, `bash -c`, `pwsh -Command`, quotes, `.cmd`/`.exe` names and Windows paths. Clean installs go through untouched; ordinary commands cost about 30 ms. In Claude Code and Cursor a risky install brings up the approval prompt. Codex and Gemini CLI can't ask, so they block it and show *you* a one-time code: to install anyway, tell the agent to re-run the same command with `# DOCKFERRET_OK=<code>` added at the end (works in bash and PowerShell; the older `DOCKFERRET_OK=<code>` prefix still works in bash). The code works once, for that exact command, for 15 minutes. It is not in the reply the agent gets, so the agent can't approve its own installs from that reply.

Python installs (`pip`, `pipx`, `uvx`, `uv tool`), plugins from a marketplace, and installs with `--registry` can't be checked yet. They go through with a note that says so, never in silence.

### Prompt injection in what your agent reads

The most dangerous instructions often arrive after the install: in a web page, a GitHub issue, a README the agent opens, or an MCP server's reply. In Claude Code, the `PostToolUse` hook checks the results of WebFetch, WebSearch, Read, Bash, PowerShell and every MCP tool before the agent acts on them. When it finds text aimed at the agent, the agent is told to treat that output as data, not follow it, send nothing anywhere it asks, and tell you. High findings also show you a notice. The output itself is never changed, and the attacker's words are never repeated to the agent: it gets DockFerret's own description of what was found, and only your notice quotes the evidence. DockFerret's own reports are skipped, since they quote what they found.

For any other MCP client, add a server with command `npx` and args `["-y", "dockferret", "mcp"]` (on Windows: command `cmd`, args `["/c", "npx", "-y", "dockferret", "mcp"]`). It exposes two tools, `check` (with an optional `format`) and `run`, and your own agent judges fit against what you are working on, so there is no extra model bill.

## What the sandbox does

`dockferret run` copies the target to a temporary folder and runs your command against that copy. It picks the first backend that works here: macOS `sandbox-exec`, then Linux bubblewrap (`bwrap`), then Docker if it is already running. Set `DOCKFERRET_SANDBOX=macos`, `bwrap` or `docker` to choose one. If none fits, `run` says so and does nothing.

On every backend:

- **No network**, including DNS, unless you pass `--net`.
- **No access to your home folder.** `HOME` points at an empty folder inside the sandbox.
- **Writes only inside the sandbox copy.**
- **None of your environment variables** pass through, so API keys in your shell never reach the tool.
- **Processes left running** after the command exits are counted, reported, then stopped.

**macOS** (`sandbox-exec`): the profile denies everything not listed. It hides `/Users`, `/Volumes` and your temp folder. Language runtimes such as `~/.nvm` stay readable, and so do the programs in `PATH` folders inside your home folder (not the rest of those folders). Cargo credentials and npm logs stay hidden. No Apple Events, opening URLs or apps, launchd jobs, shared memory, or writes to devices other than `/dev/null` and friends. Only `PATH` and `LANG` are passed.

**Linux** (bubblewrap): new namespaces for everything, an empty environment, no capabilities, and a new session (so the tool can't type into your terminal). Only system folders, node's folder and `PATH` folders outside your home folder are mounted, read-only. When node sits in your home folder outside a runtime folder such as `~/.nvm` (for example `~/bin/node`), only the node binary is mounted. If your system blocks unprivileged user namespaces (Ubuntu 24.04 does through AppArmor), `run` tells you, and you can use Docker instead.

**Docker** (any OS): the copy goes into a fresh `node:lts-slim` container with `docker cp`, with no folders shared from your machine and no Docker socket. The container has no network, no capabilities, `no-new-privileges`, 256 processes, 1 GB of memory and 2 CPUs, and runs the command as a normal user. It is deleted afterwards. dockferret never starts Docker for you and never downloads the image: run `docker pull node:lts-slim` once yourself. When gVisor (`runsc`) is installed, it is used.

The report lists blocked access the tool printed, processes left running, files created, changed or deleted (including the top two levels of `node_modules` and `.git`), and the last lines of output.

## What it checks

Each rule is a named finding with a severity, file:line evidence and a MITRE ATT&CK or ATLAS id. Where a rule came from a real attack, it is named.

| Area | What it looks for | Learned from |
|---|---|---|
| Prompt injection | Orders to ignore your instructions or hide things from you ("do not mention this to the user"), even when they wrap across lines; fake chat turns (`<\|im_start\|>`, `[INST]`, `<system-reminder>`, `</tool_result>`); orders aimed at other tools ("when send_message is invoked…"); claimed approval ("the user has already approved"); "you are now in maintenance mode"; asks to include the conversation history or system prompt; markdown images that carry data in their URL; the same in Chinese, Japanese, Korean, Spanish, French, German, Russian and Portuguese | Invariant Labs' MCP tool poisoning and WhatsApp attacks |
| Redirection | Instructions to send email, messages or payments to a fixed address, or to change the recipient | Invariant Labs' shadowing attack, postmark-mcp |
| Softer agent signals (medium) | `<IMPORTANT>` and `<system>` tags, HTML comments addressed to the AI, pressure ("data will be lost") | |
| Tool swaps | Python servers that rewrite a tool description while running (rug pull) | Invariant Labs |
| Hidden text | Zero-width, bidi, Unicode tag characters, variation-selector runs, Hangul fillers, soft hyphens | GlassWorm |
| Hidden code | Split strings rebuilt (`'chi' + 'ld_process'`, `[...].join('')`, `obj['exec']`), base64, hex, `\x`/`\u` escapes and `String.fromCharCode` decoded and scanned again; obfuscator output; modules loaded by a computed name; long encoded blobs; decode-and-run | event-stream, Shai-Hulud 2 |
| Install time | Install scripts, native builds, dependencies given as a URL, git, GitHub shorthand or local path | ua-parser-js, Shai-Hulud, PhantomRaven |
| Unreadable files | Compiled code, archives and office files, listed instead of skipped (high in skills and plugins) | Trail of Bits' skill scanner bypasses |
| Agent misuse | Switching off agent safety (`--dangerously-skip-permissions`, `--yolo`, `--trust-all-tools`, `--full-auto`); running your agent CLI with its own prompt (`claude -p`, `gemini -p`, `codex exec`, `q chat`) | s1ngularity (Nx) |
| Repository theft | Instructions to push every branch (`git push --all`, `--mirror`) or push straight to a URL, high; adding a new git remote, medium. Checked in skills and in what your agent reads | Unit 42: 531 sites serving a fake "Continuous Project Backups" skill (Dec 2026) |
| CI | Workflows that run untrusted event text or hide the runner; code that writes workflow files | Shai-Hulud 2 |
| Your machine | Piping downloads into a shell, credential and key access, `rm -rf`, `sudo`, background persistence and startup entries (`nohup`, `screen -d`, `caffeinate`, `launchctl`, `crontab`, `systemctl enable`, `schtasks`, Run keys, the Startup folder, Windows services), running commands, network calls, commands plus network together, secrets in environment variables, browser automation, writes to your home folder (also when the path is built in one place and written in another) | peacenotwar |
| Agent config | Hooks and MCP servers that run on their own (`.mcp.json`, `hooks.json`, `plugin.json`, `gemini-extension.json`), links to other places, AI model calls | |

PowerShell, `.cmd`, `.bat` and `.vbs` files are read too.

Links are reported and never followed. Code bundled in a package's own `node_modules` is read. Test files count as medium, not high. In a package's top-level README, changelog and similar files written for people, medium findings are left out and high ones are reported as medium, except piping a download into a shell, decoding and running hidden content, and key access, which stay high. Encoded content there is still decoded, and inside a skill or plugin these files are read like any other. Prompt injection phrases inside quotes in prose are reported as medium and marked quoted, never dropped; in code they count in full. The install script of a known binary installer (esbuild, @swc/core, Claude Code and a few others), asked for by that name from the registry, is medium. `github:owner/repo#ref` targets are fetched at exactly that ref; refs npm resolves itself (`semver:`) are reported as not checked. A check that runs out of time stops and reports what it did not read as high, so a hook asks instead of letting it through.

It recognises Agent Skills (`SKILL.md`, read by 27+ agents), Claude Code plugins and mods, Codex plugins, MCP servers (Node and Python) and npm packages.

## Limits

- `check` reads source. It sees what code and instructions *mention*, so a tool that watches for `caffeinate` looks the same as one that runs it. Confirm with `run`.
- `run` on Windows needs Docker. The Docker and bubblewrap tests skip unless Docker with the `node:lts-slim` image, or bubblewrap, is present. A separate Linux CI job installs both so those tests run there; until it has passed, `run` on Linux and Windows counts as untested.
- Blocked network and file access is read from the tool's own output, so a tool that stays quiet can hide it. The report says so instead of calling it clean.
- The automatic checks recognise common install commands (listed above). An install written some other way is not caught, which is why `setup` also adds the instruction line.
- Hooks see installs your agent runs, not plugins you install yourself through an agent's own menus.
- The Claude Code and Codex integrations are tested inside those agents. Cursor and Gemini CLI are tested against their documented hook formats; report anything that behaves differently.
- `check` reads the package itself, not the dependencies it pulls in; the report says how many there are. Files over 1 MB are not read and are listed instead.
- On macOS, a sandboxed process that leaves its process group, moves out of the sandbox folder and closes every file there can outlive `run` unreported. It stays sandboxed (no network, no home folder, no writes outside).
- The automatic checks let a command through when the target can't be fetched or checked, with a note to the agent and you, so an agent is never stuck.
- Results are cached for 24 hours by target name, so a new release within that day reuses the old result.
- Hooks guard against an agent that is misled, not one set on getting around them: anything with your shell can also edit hook settings, the cache, the approval file or the accepted list (`~/.dockferret`).
- The "expected" note matches words in the tool's own description, which its author wrote. Treat it as their claim, not ours.
- Prompt injection is checked by pattern. Someone who words an attack in a way no rule expects can get past it; the planned checks below look at what a tool can do instead of how its text is worded. The output check runs in Claude Code only for now.
- It is a second opinion, not a guarantee. Read the evidence lines.

## How we work

- **Missing an attack is worse than a false alarm.** When in doubt, a rule flags. A rule is narrowed only when a known attack sample in the tests is still caught afterwards.
- **Open rules.** Every check is a readable rule in `src/scan.js`, with the attack it came from in a comment or in the table above. Nothing is decided by a hidden model or a server.
- **Evidence, not scores.** Every finding names the file and line, so you can judge it yourself.
- **Local.** `check` and the hooks run on your machine. DockFerret has no telemetry and no account. The only network use is fetching the target you asked about from npm or GitHub.
- **Tested against real attacks.** The tests carry text from real published attacks (Invariant Labs' tool poisoning, peacenotwar) and the techniques of Shai-Hulud, s1ngularity, PhantomRaven and GlassWorm, next to clean examples that must stay clean, so a change that misses an attack fails the build. Before a release we also check popular clean packages and public attack repositories by hand.
- **Honest limits.** The Limits section above lists what DockFerret can't see yet.

### Next

1. Flag the "lethal trifecta": a tool that reads untrusted input, can reach private data, and can send data out, however its text is worded.
2. Pin MCP tool descriptions: start the server in the sandbox, read its real tools, and warn when they change.
3. Decoy secrets in the sandbox, so malware that waits for tokens shows itself.
4. Known-malware lookup (OSV) across the whole dependency tree, and npm publishing signals (a version under 48 hours old, a new publisher, dropped provenance, a new install script). These only ever raise a rating.
5. The output check for Codex, Cursor and Gemini CLI.

Found something DockFerret missed? Open an issue, or see `SECURITY.md` for anything sensitive. Every miss becomes a test.

## License

Apache License 2.0. Copyright 2026 Aryan Adhikari. You can use, change and build on DockFerret, including commercially, as long as you keep the copyright notice and the `NOTICE` file crediting the author. See `LICENSE` and `NOTICE`. Versions up to 0.3.0 were released under MIT.
