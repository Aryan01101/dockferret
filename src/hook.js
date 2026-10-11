#!/usr/bin/env node
// One pre-command hook for every agent: spots install commands, checks the target, answers in that agent's format.
// Stdlib only (via scan.js), so it runs from a plain copy with no node_modules.
import { randomBytes } from 'node:crypto'
import { mkdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { resolveTarget, scanDir } from './scan.js'

const SKILL_DIR = /(^|\/)(\.?claude|\.?codex|\.?cursor|\.?gemini|\.agents?)\/(skills|plugins|extensions)(\/|$)|(^|\/)skills(\/|$)/
// An override needs a one-time code shown only to the user, so the agent cannot wave its own install through.
const OK_PREFIX = /^\s*DOCKFERRET_OK=([a-f0-9]{8})\s+/

// Pulls what an install command would bring in. Heuristic on purpose: unknown shapes pass through unchecked.
export function installTargets(command) {
  const targets = []
  for (const part of command.split(/&&|\|\||;|\n/)) {
    const w = part.trim().split(/\s+/).filter(Boolean).filter(x => !/^[A-Z_]+=/.test(x))
    const args = (from) => w.slice(from).filter(x => !x.startsWith('-'))
    const npmLike = /^(npm|pnpm|yarn|bun)$/.test(w[0])
    if (npmLike && /^(i|install|add)$/.test(w[1])) targets.push(...args(2).filter(x => !/^\.{0,2}\//.test(x)))
    else if ((w[0] === 'npx' || w[0] === 'bunx') && w.includes('skills') && w.includes('add')) {
      const t = args(w.indexOf('add') + 1)[0]
      if (t) targets.push(/^[\w.-]+\/[\w.-]+$/.test(t) ? `github.com/${t}` : t)
    } else if ((w[0] === 'claude' || w[0] === 'codex') && w[1] === 'mcp' && w[2] === 'add') {
      const npx = w.findIndex(x => x === 'npx' || x === 'bunx')
      if (npx !== -1) { const pkg = args(npx + 1)[0]; if (pkg) targets.push(pkg) }
    } else if (w[0] === 'claude' && w[1] === 'plugin' && /^(install|i)$/.test(w[2])) {
      const p = args(3)[0]
      if (p?.endsWith('@npm')) targets.push(p.slice(0, -4))
    } else if (w[0] === 'git' && w[1] === 'clone') {
      const [url, dest = ''] = args(2)
      if (url && (SKILL_DIR.test(dest) || SKILL_DIR.test(url))) targets.push(url)
    }
  }
  // dockferret checking itself would be a loop of no value
  return [...new Set(targets)].filter(t => !/^dockferret(@|$)/.test(t))
}

const HOME = process.env.DOCKFERRET_HOME ?? join(homedir(), '.dockferret')
const CACHE = join(HOME, 'cache.json')
const APPROVALS = join(HOME, 'approvals.json')
const DAY = 86_400_000
const APPROVAL_TTL = 15 * 60_000

const readJson = p => { try { return JSON.parse(readFileSync(p, 'utf8')) } catch { return {} } }
const writeJson = (p, data) => { try { mkdirSync(HOME, { recursive: true }); writeFileSync(p, JSON.stringify(data), { mode: 0o600 }) } catch {} }

// Remembers a blocked command under a fresh code; the code works once, for that exact command, for 15 minutes.
export function approvalCode(command) {
  const code = randomBytes(4).toString('hex')
  const live = Object.fromEntries(Object.entries(readJson(APPROVALS)).filter(([, a]) => Date.now() - a.at < APPROVAL_TTL))
  writeJson(APPROVALS, { ...live, [code]: { command: command.trim(), at: Date.now() } })
  return code
}

function useApproval(code, command) {
  const all = readJson(APPROVALS), a = all[code]
  if (!a || Date.now() - a.at >= APPROVAL_TTL || a.command !== command.trim()) return false
  delete all[code]
  writeJson(APPROVALS, all)
  return true
}

function check(target) {
  const cache = readJson(CACHE)
  const hit = cache[target]
  if (hit && Date.now() - hit.at < DAY) return hit.r
  const { dir, registry, cleanup } = resolveTarget(target)
  try {
    const { verdict, findings } = scanDir(dir, { registry })
    const r = { verdict, findings: findings.filter(f => f.severity !== 'info').map(f => `${f.what} (${f.where[0]})`) }
    cache[target] = { at: Date.now(), r }
    writeJson(CACHE, cache)
    return r
  } finally { cleanup() }
}

const RANK = { 'low risk': 0, 'check before installing': 1, 'review first': 2 }

export function decide(command) {
  const ok = command.match(OK_PREFIX)
  if (ok && useApproval(ok[1], command.slice(ok[0].length))) return { level: 0, text: '' }
  const targets = installTargets(command)
  if (!targets.length) return null
  let level = 0
  const lines = []
  for (const t of targets) {
    try {
      const r = check(t)
      level = Math.max(level, RANK[r.verdict])
      lines.push(`${t}: ${r.verdict}${r.findings.length ? ` — ${r.findings.slice(0, 4).join('; ')}` : ''}`)
    } catch (e) {
      lines.push(`${t}: could not be checked (${e.message.split('\n')[0].slice(0, 100)})`)
    }
  }
  return { level, text: `DockFerret checked this install. ${lines.join(' | ')}` }
}

// Each agent's own answer format (see its hooks docs). Level 2 stops the command; level 1 lets it run with a note.
// Codex and Gemini cannot ask, so they deny: the agent gets the findings, only the user-facing message carries the code.
export function respond(agent, d) {
  const toAgent = `${d.text}. Blocked: tell the user, and do not try to get around it.`
  const toUser = `${d.text}. To install anyway, tell your agent to re-run the same command prefixed with DOCKFERRET_OK=${d.code} (works once, for 15 minutes).`
  if (agent === 'cursor') {
    if (d.level === 2) return { permission: 'ask', user_message: d.text, agent_message: d.text }
    return { permission: 'allow', ...(d.level ? { agent_message: d.text } : {}) }
  }
  if (agent === 'gemini') {
    if (d.level === 2) return { decision: 'deny', reason: toAgent, systemMessage: toUser }
    return { decision: 'allow', ...(d.level ? { systemMessage: d.text } : {}) }
  }
  const out = { hookEventName: 'PreToolUse' }
  if (agent === 'codex') {
    // Codex parses "ask" but does not support it yet, so a risky install is denied with a way through.
    if (d.level < 2) return d.level ? { systemMessage: d.text } : {}
    return { systemMessage: toUser, hookSpecificOutput: { ...out, permissionDecision: 'deny', permissionDecisionReason: toAgent } }
  }
  // claude
  if (d.level === 2) return { hookSpecificOutput: { ...out, permissionDecision: 'ask', permissionDecisionReason: d.text } }
  return d.level ? { hookSpecificOutput: { ...out, additionalContext: d.text } } : {}
}

async function main() {
  const agent = process.argv[2] ?? 'claude'
  let input = ''
  for await (const chunk of process.stdin) input += chunk
  let e = {}
  try { e = JSON.parse(input) } catch {}
  const command = e.tool_input?.command ?? e.command ?? ''
  const d = command ? decide(command) : null
  if (d?.level === 2 && (agent === 'codex' || agent === 'gemini')) d.code = approvalCode(command)
  // Nothing to say: Cursor and Gemini expect an explicit allow, the others take silence.
  const answer = d ? respond(agent, d) : respond(agent, { level: 0, text: '' })
  process.stdout.write(JSON.stringify(answer))
}

// Never break the agent: on any failure, answer "allow" in its format (Cursor blocks on missing or invalid output).
const isMain = () => { try { return fileURLToPath(import.meta.url) === realpathSync(process.argv[1]) } catch { return false } }
if (isMain()) {
  main().catch(() => process.stdout.write(JSON.stringify(respond(process.argv[2] ?? 'claude', { level: 0, text: '' }))))
}
