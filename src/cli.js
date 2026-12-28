#!/usr/bin/env node
import { readFileSync } from 'node:fs'
import { parseArgs } from 'node:util'

import { FORMATS, render } from './export.js'
import { formatRun, runSandboxed } from './sandbox.js'
import { resolveTarget, scanDir } from './scan.js'

const { version } = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'))
const HELP = `dockferret ${version}: try it in a sandbox before it touches your machine

  dockferret check <target> [--format f]       What it can do, with file:line evidence
                                             f: text, json, sarif, sigma or yara (--json = --format json)
  dockferret run <target> [--net] [--timeout s] [--json] -- <command>
                                             Run a command against a sandboxed copy
  dockferret mcp                               Start the MCP connector (stdio)
  dockferret setup [--yes] [--uninstall]       Connect every agent on this machine

  <target> is a local folder, a GitHub URL, or an npm package name.

  Connect your agents (Claude Code, Codex, Cursor, Gemini CLI):
    dockferret setup

  Exit codes: 0 ok, 1 error, 2 review first (check) or something was blocked or left running (run).`

const dash = process.argv.indexOf('--')
const argv = process.argv.slice(2, dash === -1 ? undefined : dash)
const command = dash === -1 ? '' : process.argv.slice(dash + 1).join(' ')

try {
  const { values, positionals } = parseArgs({
    args: argv, allowPositionals: true,
    options: { yes: { type: 'boolean', short: 'y' }, uninstall: { type: 'boolean' }, json: { type: 'boolean' }, format: { type: 'string' }, net: { type: 'boolean' }, timeout: { type: 'string' }, help: { type: 'boolean', short: 'h' }, version: { type: 'boolean', short: 'v' } },
  })
  const [cmd, target] = positionals
  const format = values.format ?? (values.json ? 'json' : 'text')
  if (!FORMATS.includes(format)) throw new Error(`--format must be one of: ${FORMATS.join(', ')}`)
  const timeout = Number(values.timeout ?? 60)
  if (!(timeout >= 1 && timeout <= 3600)) throw new Error('--timeout must be seconds between 1 and 3600')
  if (values.version) console.log(version)
  else if (cmd === 'mcp') await (await import('./mcp.js')).serve(version)
  else if (cmd === 'setup') await (await import('./setup.js')).setup({ version, yes: values.yes, uninstall: values.uninstall })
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
