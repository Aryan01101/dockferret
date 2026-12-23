# dockferret

Try any agent skill, plugin, MCP server or npm package in a sandbox before it touches your machine.

Thousands of skills, plugins and MCP servers are appearing for Claude Code, Codex, Cursor, Gemini CLI and every other coding agent. Most of them are fine. Some run code on install, keep running after you close everything, read your keys, or quietly spend your tokens. `dockferret` tells you which before you install.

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
dockferret mcp                                                    MCP connector for any agent
dockferret setup [--yes] [--uninstall]                             connect every agent on this machine
```

`<target>` is a local folder, a GitHub URL (`https://github.com/owner/repo/tree/main/sub/dir` works), or an npm package name. npm packages are downloaded with install scripts disabled, so checking never runs the thing being checked.

`--format` is `text` (default), `json` (same as `--json`), `sarif` (SARIF 2.1.0, for GitHub code scanning and CI dashboards), `sigma` (SIEM rules for the run-time behaviour found) or `yara` (file-matching rules built from the evidence). Findings carry MITRE ATT&CK ids (ATLAS for prompt injection) where one fits.

`run` stops the command after `--timeout` seconds (1 to 3600, default 60). `run --json` prints the result as JSON.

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
| Claude Code | `PreToolUse` hook on Bash and PowerShell, MCP connector, one line in `~/.claude/CLAUDE.md` | You get the approval prompt with the findings |
| Codex | `PreToolUse` hook (approve it once with `/hooks`), MCP connector, one line in `~/.codex/AGENTS.md` | Blocked with the findings (Codex hooks can't ask yet) |
| Cursor | `beforeShellExecution` hook, MCP connector | You get the approval prompt with the findings |
| Gemini CLI | an extension with a `BeforeTool` hook, MCP connector and the instruction line | Blocked with the findings |

From then on, when your agent runs an install, the hook checks the target first. It recognises `npx`/`bunx`/`npm exec`/`pnpm dlx`/`yarn dlx`, `npx skills add`, `npm i`/`pnpm add`/`yarn add`/`bun add`, `claude mcp add`/`add-json` and `codex mcp add` with any of those runners, `claude plugin install`, `claude plugin marketplace add`, `gemini extensions install`, and `git clone` into a skills, plugins, commands, agents or hooks folder. It sees through `sudo`, `env`, `cmd /c`, `bash -c`, `pwsh -Command`, quotes, `.cmd`/`.exe` names and Windows paths. Clean installs go through untouched; ordinary commands cost about 30 ms. In Claude Code and Cursor a risky install brings up the approval prompt. Codex and Gemini CLI can't ask, so they block it and show *you* a one-time code: to install anyway, tell the agent to re-run the same command with `# DOCKFERRET_OK=<code>` added at the end (works in bash and PowerShell; the older `DOCKFERRET_OK=<code>` prefix still works in bash). The code works once, for that exact command, for 15 minutes. It is not in the reply the agent gets, so the agent can't approve its own installs from that reply.

Python installs (`pip`, `pipx`, `uvx`, `uv tool`), plugins from a marketplace, and installs with `--registry` can't be checked yet. They go through with a note that says so, never in silence.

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

**Linux** (bubblewrap): new namespaces for everything, an empty environment, no capabilities, and a new session (so the tool can't type into your terminal). Only system folders, node's folder and `PATH` folders outside your home folder are mounted, read-only. If your system blocks unprivileged user namespaces (Ubuntu 24.04 does through AppArmor), `run` tells you, and you can use Docker instead.

**Docker** (any OS): the copy goes into a fresh `node:lts-slim` container with `docker cp`, with no folders shared from your machine and no Docker socket. The container has no network, no capabilities, `no-new-privileges`, 256 processes, 1 GB of memory and 2 CPUs, and runs the command as a normal user. It is deleted afterwards. dockferret never starts Docker for you and never downloads the image: run `docker pull node:lts-slim` once yourself. When gVisor (`runsc`) is installed, it is used.

The report lists blocked access the tool printed, processes left running, files created, changed or deleted (including the top two levels of `node_modules` and `.git`), and the last lines of output.

## What it checks

Install scripts · piping downloads into a shell · disabling safety flags · hidden or encoded code · prompt instructions that try to override yours · credential and key access · `rm -rf` · `sudo` · background persistence and startup entries (`nohup`, `screen -d`, `caffeinate`, `launchctl`, `crontab`, `systemctl enable`, `schtasks`, Run keys, the Startup folder, Windows services) · running commands · network calls · secrets in environment variables · browser automation · writes to your home folder · AI model calls · text hidden with invisible Unicode characters · agent config that runs commands on its own (hooks, MCP servers in `.mcp.json`, `plugin.json`, `gemini-extension.json`) · links to other places · long encoded blobs. PowerShell, `.cmd`, `.bat` and `.vbs` files are read too.

Links are reported and never followed. Code bundled in a package's own `node_modules` is read. Test files count as medium, not high.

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
- Hooks guard against an agent that is misled, not one set on getting around them: anything with your shell can also edit hook settings, the cache or the approval file (`~/.dockferret`).
- It is a second opinion, not a guarantee. Read the evidence lines.

## License

Apache License 2.0. Copyright 2026 Aryan Adhikari. You can use, change and build on DockFerret, including commercially, as long as you keep the copyright notice and the `NOTICE` file crediting the author. See `LICENSE` and `NOTICE`. Versions up to 0.3.0 were released under MIT.
