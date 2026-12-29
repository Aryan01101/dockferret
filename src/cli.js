#!/usr/bin/env node
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { createInterface } from 'node:readline/promises'
import { parseArgs } from 'node:util'

import { FORMATS, render } from './export.js'
import { formatRun, runSandboxed } from './sandbox.js'
import { ACCEPTED, STRICT, loadAccepted, printable, resolveTarget, scanDir } from './scan.js'

const { version } = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'))
const HELP = `dockferret ${version}: try it in a sandbox before it touches your machine

  dockferret check <target> [--format f]       What it can do, with file:line evidence
                                             f: text, json, sarif, sigma or yara (--json = --format json)
  dockferret run <target> [--net] [--timeout s] [--json] -- <command>
                                             Run a command against a sandboxed copy
  dockferret accept <target> <rule> [--i-know] Accept one finding you know is intended, for this exact code
                                             (a new version or changed code flags it again)
  dockferret accept --list | <target> <rule> --undo
  dockferret mcp                               Start the MCP connector (stdio)
  dockferret setup [--yes] [--uninstall]       Connect every agent on this machine

  <target> is a local folder, a GitHub URL, or an npm package name.

  Connect your agents (Claude Code, Codex, Cursor, Gemini CLI):
    dockferret setup

  Exit codes: 0 ok, 1 error, 2 review first (check) or something was blocked or left running (run).`

const dash = process.argv.indexOf('--')
const argv = process.argv.slice(2, dash === -1 ? undefined : dash)
// One argument is a shell line, passed as is. Several are already split by the user's shell, so each is quoted again for the
// sandbox's sh; otherwise `-- sh -c 'a; b'` loses its quotes.
const quote = a => (/^[\w@%+=:,./-]+$/.test(a) ? a : `'${a.replaceAll("'", `'\\''`)}'`)
const rest = dash === -1 ? [] : process.argv.slice(dash + 1)
const command = rest.length > 1 ? rest.map(quote).join(' ') : (rest[0] ?? '')

try {
  const { values, positionals } = parseArgs({
    args: argv, allowPositionals: true,
    options: { yes: { type: 'boolean', short: 'y' }, uninstall: { type: 'boolean' }, json: { type: 'boolean' }, format: { type: 'string' }, net: { type: 'boolean' }, 'i-know': { type: 'boolean' }, list: { type: 'boolean' }, undo: { type: 'boolean' }, timeout: { type: 'string' }, help: { type: 'boolean', short: 'h' }, version: { type: 'boolean', short: 'v' } },
  })
  const [cmd, target] = positionals
  const format = values.format ?? (values.json ? 'json' : 'text')
  if (!FORMATS.includes(format)) throw new Error(`--format must be one of: ${FORMATS.join(', ')}`)
  const timeout = Number(values.timeout ?? 60)
  if (!(timeout >= 1 && timeout <= 3600)) throw new Error('--timeout must be seconds between 1 and 3600')
  if (values.version) console.log(version)
  else if (cmd === 'mcp') await (await import('./mcp.js')).serve(version)
  else if (cmd === 'setup') await (await import('./setup.js')).setup({ version, yes: values.yes, uninstall: values.uninstall })
  else if (cmd === 'accept') await accept(target, positionals[2], values)
  else if (cmd === 'check' && target) {
    const { dir, source, registry, cleanup } = resolveTarget(target)
    try {
      const r = scanDir(dir, { registry, target })
      console.log(render(format, target, source, r).replace(/\n$/, ''))
      process.exitCode = r.verdict === 'review first' ? 2 : 0
    } finally { cleanup() }
  } else if (cmd === 'run' && target && command) {
    const { dir, cleanup } = resolveTarget(target)
    try {
      const r = await runSandboxed(dir, command, { network: values.net, timeoutMs: timeout * 1000 })
      console.log(values.json ? JSON.stringify(r, null, 2) : formatRun(r))
      process.exitCode = r.timedOut || r.exitCode !== 0 ? 1 : r.blockedNetwork?.length || r.blockedFiles?.length || r.leftovers ? 2 : 0
    } finally { cleanup() }
  } else {
    if (values.help) console.log(HELP)
    else { console.error(HELP); process.exitCode = 1 }
  }
} catch (e) {
  console.error(`dockferret: ${e.message}`)
  process.exitCode = 1
}

// Accepting is the user's call, so it asks in a real terminal: an agent's shell has none, and its hook asks the user too.
async function accept(target, rule, { list, undo, 'i-know': iKnow }) {
  const all = loadAccepted()
  const save = a => {
    mkdirSync(dirname(ACCEPTED), { recursive: true })
    writeFileSync(ACCEPTED, JSON.stringify(a, null, 2) + '\n', { mode: 0o600 })
    rmSync(join(dirname(ACCEPTED), 'cache.json'), { force: true }) // the install hook's cached verdicts
  }
  if (list || !target) {
    console.log(all.length ? all.map(a => printable(`${a.target}${a.version ? `@${a.version}` : ''}  ${a.id}  (${a.severity}, accepted ${String(a.at).slice(0, 10)})`)).join('\n') : 'Nothing accepted yet.')
    return
  }
  if (!rule) throw new Error('name the rule to accept, for example: dockferret accept <target> exec')
  if (undo) {
    const left = all.filter(a => !(a.target === target && a.id === rule))
    save(left)
    console.log(`Removed ${all.length - left.length} accepted finding(s).`)
    return
  }
  if (!process.stdin.isTTY) throw new Error('run this in your own terminal: accepting a finding is your decision, not your agent\'s')
  if (rule === 'unread') throw new Error('files that were never read cannot be accepted')
  const { dir, registry, cleanup } = resolveTarget(target)
  let f, version
  try {
    const r = scanDir(dir, { registry, target, fingerprints: true })
    f = r.findings.find(x => x.id === rule)
    if (!f) throw new Error(`no "${rule}" finding in ${target}. Its findings: ${r.findings.map(x => x.id).join(', ') || 'none'}`)
    try { version = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8')).version } catch {}
  } finally { cleanup() }
  if (STRICT.has(rule) && !iKnow) throw new Error(`"${rule}" is how real attacks work, so it is never accepted by default. Read every location first, then add --i-know.`)
  console.log(`${f.severity} · ${f.what}${f.purpose ? ` (${f.purpose})` : ''}`)
  for (const w of f.where.slice(0, 10)) console.log(`  ${printable(w)}`)
  if (f.where.length > 10) console.log(`  …and ${f.where.length - 10} more (dockferret check ${target} --json lists them)`)
  console.log('\nThis accepts only this exact code. A new version, a changed file or a new location will flag it again.')
  const rl = createInterface({ input: process.stdin, output: process.stdout })
  const typed = (await rl.question(`Type "${rule}" to accept it: `)).trim()
  rl.close()
  if (typed !== rule) { console.log('Not accepted.'); return }
  save([...all.filter(a => !(a.target === target && a.id === rule)), { target, ...(version ? { version } : {}), id: rule, severity: f.severity, fp: f.fingerprint, at: new Date().toISOString() }])
  console.log(`Accepted. dockferret check ${target} will mark it ✓ until the code changes.`)
}
