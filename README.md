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
dockferret check <target> [--json]                         static report, with file:line evidence
dockferret run <target> [--net] [--timeout s] -- <command>  run it against a sandboxed copy
dockferret mcp                                             MCP connector for any agent
dockferret setup [--yes] [--uninstall]                      connect every agent on this machine
```

`<target>` is a local folder, a GitHub URL (`https://github.com/owner/repo/tree/main/sub/dir` works), or an npm package name. npm packages are downloaded with install scripts disabled, so checking never runs the thing being checked.

`check` exits with code 2 when the verdict is "review first", so you can use it in scripts and CI.

## Use it from your agent

```
npm i -g dockferret
dockferret setup
```

`setup` finds the agents on your machine, shows exactly which files it will change, and asks before touching anything. Every file is backed up first, and `dockferret setup --uninstall` removes only what it added.

| Agent | What setup adds | When an install looks risky |
|---|---|---|
| Claude Code | `PreToolUse` hook, MCP connector, one line in `~/.claude/CLAUDE.md` | You get the approval prompt with the findings |
| Codex | `PreToolUse` hook (approve it once with `/hooks`), MCP connector, one line in `~/.codex/AGENTS.md` | Blocked with the findings (Codex hooks can't ask yet) |
| Cursor | `beforeShellExecution` hook, MCP connector | You get the approval prompt with the findings |
| Gemini CLI | an extension with a `BeforeTool` hook, MCP connector and the instruction line | Blocked with the findings |

From then on, when your agent runs an install (`npx skills add`, `npm i`/`pnpm add`/`yarn add`/`bun add`, `claude mcp add … npx pkg`, `codex mcp add … npx pkg`, `claude plugin install pkg@npm`, or `git clone` into a skills or plugins folder), the hook checks the target first. Clean installs go through untouched; ordinary commands cost about 30 ms. In Claude Code and Cursor a risky install brings up the approval prompt. Codex and Gemini CLI can't ask, so they block it and show *you* a one-time code: to install anyway, tell the agent to re-run the command prefixed with `DOCKFERRET_OK=<code>`. The code works once, for that exact command, for 15 minutes, and the agent never sees it, so it can't approve its own installs.

For any other MCP client, add a server with command `npx` and args `["-y", "dockferret", "mcp"]`. It exposes two tools, `check` and `run`, and your own agent judges fit against what you are working on, so there is no extra model bill.

## What the sandbox does

`dockferret run` copies the target to a temporary folder and runs your command under macOS `sandbox-exec`, with a profile that denies everything not listed here:

- **No network**, including DNS, unless you pass `--net`.
- **No reading your home folder** (keys, browser profiles, other projects). Language runtimes such as `~/.nvm`, and folders on your `PATH`, stay readable.
- **No reaching other apps or system services**: no Apple Events, no opening URLs or apps, no launchd jobs.
- **Writes only inside the sandbox.** `HOME` and `TMPDIR` point at empty folders in it.
- **None of your environment variables** except `PATH` and `LANG`, so API keys in your shell never reach the tool.
- **Processes left running** after the command exits are reported, then stopped, including ones that leave the process group while still holding files in the sandbox.

The report lists blocked network and file access, files created or changed, and the last lines of output.

## What it checks

Install scripts · piping downloads into a shell · disabling safety flags · hidden or encoded code · prompt instructions that try to override yours · credential and key access · `rm -rf` · `sudo` · background persistence (`nohup`, `screen -d`, `caffeinate`, `launchctl`, `crontab`) · running commands · network calls · secrets in environment variables · browser automation · writes to your home folder · AI model calls.

It recognises Agent Skills (`SKILL.md`, read by 27+ agents), Claude Code plugins and mods, Codex plugins, MCP servers (Node and Python) and npm packages.

## Limits

- `check` reads source. It sees what code and instructions *mention*, so a tool that watches for `caffeinate` looks the same as one that runs it. Confirm with `run`.
- The sandbox runs on macOS only for now. Linux (bubblewrap) and Docker are next.
- The automatic checks recognise common install commands (listed above). An install written some other way is not caught, which is why `setup` also adds the instruction line.
- Hooks see installs your agent runs, not plugins you install yourself through an agent's own menus.
- The Claude Code and Codex integrations are tested inside those agents. Cursor and Gemini CLI are tested against their documented hook formats; report anything that behaves differently.
- The automatic checks run anywhere Node 20+ runs; only `run` needs macOS today.
- `check` reads the package itself, not the dependencies it pulls in; the report says how many there are. Files over 1 MB are not read and are listed instead.
- A sandboxed process that leaves its process group, moves out of the sandbox folder and closes every file there can outlive `run` unreported. It stays sandboxed (no network, no home folder, no writes outside).
- The automatic checks let a command through when the target can't be fetched or checked, so an agent is never stuck.
- Hooks guard against an agent that is misled, not one set on getting around them: anything with your shell can also edit hook settings or the approval file.
- It is a second opinion, not a guarantee. Read the evidence lines.

## License

MIT
