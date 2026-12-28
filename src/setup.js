// `dockferret setup`: wires the install hook, the MCP connector and a one-line instruction into each agent found.
import { execFileSync, execSync } from 'node:child_process'
import { copyFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { delimiter, dirname, isAbsolute, join } from 'node:path'
import { createInterface } from 'node:readline/promises'
import { fileURLToPath } from 'node:url'

const SRC = dirname(fileURLToPath(import.meta.url)) // .pathname would keep %20 for spaces
const WIN = process.platform === 'win32'
// Ours whatever the separators: Windows paths, or backslashes doubled by JSON.stringify.
const ours = s => /\.dockferret[\\/]+runtime[\\/]+hook\.js/.test(String(s))
const LINE = 'Before installing or recommending any skill, plugin, MCP server or package, check it with dockferret first.'
const BLOCK = `\n<!-- dockferret -->\n${LINE}\n<!-- /dockferret -->\n`

// PATH lookup with no subprocess: `which` is missing on Windows and on some minimal Linux images.
const has = cmd => (process.env.PATH ?? '').split(delimiter).some(d => d && ['', '.exe', '.cmd'].some(x => existsSync(join(d, cmd + x))))
// Windows: the absolute path from PATH, because cmd.exe would first run a claude.cmd sitting in the current folder.
const winPath = cmd => isAbsolute(cmd) ? cmd : (process.env.PATH ?? '').split(delimiter).flatMap(d => d ? ['.exe', '.cmd', '.bat'].map(x => join(d, cmd + x)) : []).find(existsSync)
// Agent CLIs find their config through the home folder, so every home variable points at the one we edit.
// On Windows most agent CLIs are npm .cmd shims, which start only through cmd.exe. Every argument is quoted there, so
// & | < > ^ ( ) are plain text; " and % cannot be made safe in cmd.exe, so an argument holding one is refused.
export function runCli(cmd, args, home, stdio = 'ignore') {
  const env = { ...process.env, HOME: home, USERPROFILE: home }
  delete env.CLAUDE_CONFIG_DIR; delete env.CODEX_HOME
  try {
    const exe = WIN ? winPath(cmd) : cmd
    if (!exe) return false
    if (!WIN || /\.exe$/i.test(exe)) execFileSync(exe, args, { stdio, env })
    else if ([exe, ...args].some(a => /["%\r\n]/.test(a))) return false
    else execSync([exe, ...args].map(a => `"${a}"`).join(' '), { stdio, env })
    return true
  } catch { return false }
}
const readJson = (p, fallback) => { try { return JSON.parse(readFileSync(p, 'utf8')) } catch { return fallback } }

function backup(p) {
  if (existsSync(p) && !existsSync(`${p}.dockferret-backup`)) copyFileSync(p, `${p}.dockferret-backup`)
}
function writeJson(p, data) {
  backup(p); mkdirSync(dirname(p), { recursive: true }); writeFileSync(p, `${JSON.stringify(data, null, 2)}\n`)
}
function editText(p, fn) {
  const before = existsSync(p) ? readFileSync(p, 'utf8') : ''
  const after = fn(before.replace(BLOCK, '').replace(/\n<!-- dockferret -->[\s\S]*?<!-- \/dockferret -->\n/, ''))
  if (after === before) return
  backup(p); mkdirSync(dirname(p), { recursive: true }); writeFileSync(p, after)
}

// Claude Code and Codex share this hooks shape; ours is recognised by the runtime path in its command.
export function withHook(settings, event, entry) {
  const hooks = { ...settings.hooks }
  hooks[event] = (hooks[event] ?? []).filter(g => !ours(JSON.stringify(g)))
  if (entry) hooks[event].push(entry)
  if (!hooks[event].length) delete hooks[event]
  if (!Object.keys(hooks).length) { const { hooks: _, ...rest } = settings; return rest }
  return { ...settings, hooks }
}

// `run` starts the agent CLIs; tests pass a recorder so no real CLI ever touches a real profile.
export function agents(home, version, run = runCli) {
  const cli = (cmd, args, stdio) => run(cmd, args, home, stdio)
  const must = (cmd, args, stdio) => { if (!cli(cmd, args, stdio)) throw new Error(`could not run \`${cmd} ${args.slice(0, 2).join(' ')}\``) }
  const runtime = join(home, '.dockferret', 'runtime')
  const fwd = p => p.replace(/\\/g, '/') // Node takes forward slashes on Windows, and no shell treats them as escapes
  const hookCmd = agent => `"${fwd(process.execPath)}" "${fwd(join(runtime, 'hook.js'))}" ${agent}`
  const mcpArgs = ['-y', `dockferret@${version}`, 'mcp']
  // npx is npx.cmd on Windows, which MCP clients can only start through cmd. Windows GUI apps already get the user PATH.
  const npx = WIN ? ['cmd', '/c', 'npx'] : ['npx']
  const launch = WIN ? { command: 'cmd', args: ['/c', 'npx', ...mcpArgs] }
    : { command: 'npx', args: mcpArgs, env: { PATH: `${dirname(process.execPath)}:/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin` } } // GUI apps lack the shell PATH
  const shellHook = (agent, extra = {}) => ({ matcher: 'Bash|PowerShell', hooks: [{ type: 'command', command: hookCmd(agent), timeout: 120, ...extra }] })

  return [
    {
      name: 'Claude Code',
      found: has('claude') || existsSync(join(home, '.claude')),
      changes: ['~/.claude/settings.json: PreToolUse hook on shell commands', '~/.claude/settings.json: PostToolUse hook that checks tool results for prompt injection', 'MCP server "dockferret" (user scope)', '~/.claude/CLAUDE.md: one instruction line'],
      install() {
        const p = join(home, '.claude', 'settings.json')
        // PostToolUse: tool results (pages, issues, files, MCP replies) are checked for prompt injection before the agent acts on them.
        const outputHook = { matcher: 'WebFetch|WebSearch|Read|Bash|PowerShell|mcp__.*', hooks: [{ type: 'command', command: hookCmd('claude'), timeout: 30 }] }
        writeJson(p, withHook(withHook(readJson(p, {}), 'PreToolUse', shellHook('claude')), 'PostToolUse', outputHook))
        editText(join(home, '.claude', 'CLAUDE.md'), t => t + BLOCK)
        cli('claude', ['mcp', 'remove', '--scope', 'user', 'dockferret'])
        must('claude', ['mcp', 'add', '--scope', 'user', 'dockferret', '--', ...npx, ...mcpArgs])
      },
      uninstall() {
        const p = join(home, '.claude', 'settings.json')
        if (existsSync(p)) writeJson(p, withHook(withHook(readJson(p, {}), 'PreToolUse', null), 'PostToolUse', null))
        cli('claude', ['mcp', 'remove', '--scope', 'user', 'dockferret'])
        editText(join(home, '.claude', 'CLAUDE.md'), t => t)
      },
    },
    {
      name: 'Codex',
      found: has('codex') || existsSync(join(home, '.codex')),
      changes: ['~/.codex/hooks.json: PreToolUse hook on shell commands (approve it once with /hooks)', 'MCP server "dockferret"', '~/.codex/AGENTS.md: one instruction line'],
      install() {
        const p = join(home, '.codex', 'hooks.json')
        writeJson(p, withHook(readJson(p, {}), 'PreToolUse', shellHook('codex', { statusMessage: 'DockFerret: checking install' })))
        editText(join(home, '.codex', 'AGENTS.md'), t => t + BLOCK)
        cli('codex', ['mcp', 'remove', 'dockferret'])
        must('codex', ['mcp', 'add', 'dockferret', '--', ...npx, ...mcpArgs])
      },
      uninstall() {
        const p = join(home, '.codex', 'hooks.json')
        if (existsSync(p)) writeJson(p, withHook(readJson(p, {}), 'PreToolUse', null))
        cli('codex', ['mcp', 'remove', 'dockferret'])
        editText(join(home, '.codex', 'AGENTS.md'), t => t)
      },
    },
    {
      name: 'Cursor',
      found: existsSync(join(home, '.cursor')),
      changes: ['~/.cursor/hooks.json: beforeShellExecution hook', '~/.cursor/mcp.json: MCP server "dockferret"'],
      install() {
        const h = join(home, '.cursor', 'hooks.json')
        const cfg = readJson(h, { version: 1, hooks: {} })
        const list = (cfg.hooks?.beforeShellExecution ?? []).filter(x => !ours(x.command))
        writeJson(h, { version: 1, ...cfg, hooks: { ...cfg.hooks, beforeShellExecution: [...list, { command: hookCmd('cursor') }] } })
        const m = join(home, '.cursor', 'mcp.json')
        const mcp = readJson(m, {})
        writeJson(m, { ...mcp, mcpServers: { ...mcp.mcpServers, dockferret: launch } })
      },
      uninstall() {
        const h = join(home, '.cursor', 'hooks.json')
        if (existsSync(h)) {
          const cfg = readJson(h, { version: 1, hooks: {} })
          cfg.hooks = { ...cfg.hooks, beforeShellExecution: (cfg.hooks?.beforeShellExecution ?? []).filter(x => !ours(x.command)) }
          writeJson(h, cfg)
        }
        const m = join(home, '.cursor', 'mcp.json')
        if (existsSync(m)) { const mcp = readJson(m, {}); delete mcp.mcpServers?.dockferret; writeJson(m, mcp) }
      },
    },
    {
      name: 'Gemini CLI',
      found: has('gemini'),
      changes: ['a "dockferret" extension: BeforeTool hook on shell commands, MCP server, one instruction line'],
      install() {
        const ext = join(home, '.dockferret', 'gemini-extension')
        mkdirSync(join(ext, 'hooks'), { recursive: true })
        writeFileSync(join(ext, 'gemini-extension.json'), JSON.stringify({
          name: 'dockferret', version, contextFileName: 'GEMINI.md',
          mcpServers: { dockferret: launch },
        }, null, 2))
        writeFileSync(join(ext, 'hooks', 'hooks.json'), JSON.stringify({
          hooks: { BeforeTool: [{ matcher: 'run_shell_command', hooks: [{ name: 'dockferret', type: 'command', command: hookCmd('gemini') }] }] },
        }, null, 2))
        writeFileSync(join(ext, 'GEMINI.md'), `${LINE}\n`)
        cli('gemini', ['extensions', 'uninstall', 'dockferret'])
        must('gemini', ['extensions', 'install', ext], 'inherit')
      },
      uninstall() { cli('gemini', ['extensions', 'uninstall', 'dockferret']) },
    },
  ]
}

export function installRuntime(home) {
  const runtime = join(home, '.dockferret', 'runtime')
  mkdirSync(runtime, { recursive: true })
  for (const f of ['hook.js', 'scan.js']) copyFileSync(join(SRC, f), join(runtime, f))
  writeFileSync(join(runtime, 'package.json'), '{ "type": "module" }\n')
}

export async function setup({ version, yes = false, uninstall = false, home = homedir() }) {
  const found = agents(home, version).filter(a => a.found)
  if (!found.length) {
    console.log('No supported agents found (Claude Code, Codex, Cursor, Gemini CLI). For any other MCP client, add a server with command `npx` and args `-y dockferret mcp`.')
    return
  }
  console.log(uninstall ? 'DockFerret will be removed from:\n' : 'DockFerret will set up:\n')
  for (const a of found) {
    console.log(`  ${a.name}`)
    if (!uninstall) for (const c of a.changes) console.log(`    · ${c}`)
  }
  console.log(uninstall ? '' : '\nEvery file is backed up as <file>.dockferret-backup before its first change. Undo with: dockferret setup --uninstall\n')

  if (!yes) {
    if (!process.stdin.isTTY) { console.log('Run in a terminal to confirm, or add --yes.'); return }
    const rl = createInterface({ input: process.stdin, output: process.stdout })
    const answer = await rl.question(uninstall ? 'Remove? [y/N] ' : 'Go ahead? [y/N] ')
    rl.close()
    if (!/^y(es)?$/i.test(answer.trim())) { console.log('Nothing changed.'); return }
  }

  if (!uninstall) installRuntime(home)
  for (const a of found) {
    try {
      uninstall ? a.uninstall() : a.install()
      console.log(`✓ ${a.name}`)
    } catch (e) {
      console.log(`✗ ${a.name}: ${e.message.split('\n')[0]}`)
    }
  }
  if (uninstall) rmSync(join(home, '.dockferret', 'runtime'), { recursive: true, force: true })
  else if (found.some(a => a.name === 'Codex')) console.log('\nCodex: open Codex and run /hooks once to approve the DockFerret hook.')
  console.log(uninstall ? '\nDone.' : '\nDone. Restart any agent that is already open.')
}
