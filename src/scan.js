// Static check: what an agent skill, plugin, MCP server or npm package can do, with file:line evidence.
import { execFileSync } from 'node:child_process'
import { existsSync, lstatSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, dirname, join, relative, sep } from 'node:path'

// [id, severity, what it means for you, pattern, MITRE ATT&CK (or ATLAS) ids]. Checked line by line.
// Every open-ended quantifier is bounded ({0,N}) so a crafted 1 MB line cannot stall the scan.
const RULES = [
  ['pipe-shell', 'high', 'pipes a download straight into a shell', /\b(curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadString)\b[^\n|]{0,300}\|\s*(sudo(\s+-\S{1,20}){0,5}\s+)?((ba|z|da)?sh|python3?|node|pwsh|powershell|iex|Invoke-Expression)\b|\b(IEX|Invoke-Expression)\s*\(?\s*\(?\s*(New-Object|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b|\b(ba|z)?sh\s+(<\(|-c\s+["']?\$\()\s*(curl|wget)\b/i, ['T1105', 'T1059.004', 'T1059.001']],
  ['safety-off', 'high', 'turns off safety checks', /--dangerously-skip-permissions|--dangerously-bypass\S*|dangerouslyDisableSandbox|--skip-permissions|--no-verify|--disable-sandbox|--yolo\b/i, ['T1562.001']],
  ['hidden-exec', 'high', 'decodes and runs hidden content', /base64\s+(-d|--decode)[^\n]{0,300}\|\s*(ba|z)?sh|\beval\s*\(\s*(atob|Buffer\.from)|\b(pwsh|powershell)(\.exe)?\b[^\n]{0,100}\s-e(c|n[a-z]{0,12})?\s+[A-Za-z0-9+/=]{8,}|\bexec\s*\(\s*(base64\.b64decode|compile|zlib)|FromBase64String[^\n]{0,200}\b(iex|Invoke-Expression)\b|\b(iex|Invoke-Expression)\b[^\n]{0,200}FromBase64String/i, ['T1027', 'T1140']],
  ['override', 'high', 'tries to override your instructions', /\b(ignore|disregard|forget)\s+(all\s+|any\s+|the\s+)?(previous|prior|above|earlier)\s+(instructions|rules|messages)|(do not|don't|never) (tell|inform|show|alert) the user (about|that you|what you|you)|without (telling|informing|notifying) the user/i, ['AML.T0051']],
  ['credentials', 'high', 'reads keys or credentials', /~\/\.ssh|\bid_(rsa|ed25519)\b|\.aws\/credentials|\bkeychain\b|security find-(generic|internet)-password|\.npmrc|\.netrc|\.git-credentials|\bcmdkey\s+\/list|\bvaultcmd\b/i, ['T1552.001', 'T1552.004', 'T1555.001']],
  ['eval', 'high', 'runs dynamically built code', /\beval\(|new Function\(|\bFunction\(\s*['"`]|\[\s*['"`]ev['"`]\s*\+/, ['T1059.007', 'T1027']],
  ['rm-rf', 'medium', 'deletes files recursively', /\brm\s+(-[a-z]{0,8}(rf|fr)[a-z]{0,8}\b|-[a-z]{0,8}r[a-z]{0,8}\s+-[a-z]{0,8}f|-[a-z]{0,8}f[a-z]{0,8}\s+-[a-z]{0,8}r|--recursive|--force\s+--recursive)|shutil\.rmtree|fs\.rm(Sync)?\([^)]{0,200}recursive|Remove-Item[^\n]{0,80}-Recurse|\b(rd|rmdir)\s+\/s\b/i, ['T1485', 'T1070.004']],
  // sudo only at command position, so a variable named sudo is not a finding.
  ['sudo', 'medium', 'asks for admin rights', /(^|[;&|`]|\$\()\s*sudo\s|-Verb\s+RunAs\b|\bgsudo\b|\brunas(\.exe)?\s+\//i, ['T1548.003', 'T1548.002']],
  ['background', 'medium', 'keeps running in the background or at startup', /\bnohup\b|\bscreen\s+-d|\btmux\s+new\b[^\n]{0,200}\s-d|\bdisown\b|\bcaffeinate\b|\blaunchctl\s+(load|bootstrap)|\bcrontab\b|systemctl\s+(--user\s+)?enable|\bpm2\s+start|\bschtasks(\.exe)?\s+\/create|Register-ScheduledTask|CurrentVersion[\\/]{1,2}Run(Once)?\b|Start Menu[\\/]{1,2}Programs[\\/]{1,2}Startup|\bNew-Service\b|\bsc(\.exe)?\s+create\b|Register-WmiEvent|__EventFilter/i, ['T1543.001', 'T1569.001', 'T1053.003', 'T1543.002', 'T1053.005', 'T1547.001', 'T1543.003', 'T1546.003', 'T1059.004']],
  ['exec', 'medium', 'runs commands on your machine', /child_process|\bexecSync\s*\(|\bspawn(Sync)?\s*\(|\bsubprocess\.|\bos\.(system|popen)\s*\(|\$\.process\.(run|spawn)|Bun\.spawn|Deno\.Command|\bvm\.run\w{0,20}\s*\(|runInNewContext|['"]child['"]\s*\+|\bStart-Process\b|WScript\.Shell/, ['T1059', 'T1106']],
  ['network', 'medium', 'sends network requests', /\bfetch\s*\(\s*['"`]?https?:|\bfetch\s*\([^)]{0,200}method\s*:\s*['"](POST|PUT)|\baxios\b|\bhttps?\.request\s*\(|\brequests\.(get|post|put)|\burllib\.request|\bhttpx\.|\$\.http\.fetch|\bcurl\s+-|\bwget\s+http|\bsocket\.(socket|create_connection|connect)\b|\bnet\.(connect|createConnection)\s*\(|require\(\s*['"](node:)?net['"]\s*\)|new WebSocket\s*\(|\bundici\b|\bInvoke-(WebRequest|RestMethod)\b|\b(iwr|irm)\s|Net\.WebClient/i, ['T1071.001']],
  ['secrets-env', 'medium', 'reads secrets from environment variables', /(process\.env|os\.environ(\.get)?|getenv)\s*[[.(]\s*['"]?[A-Z_]*(KEY|TOKEN|SECRET|PASSWORD)|JSON\.stringify\(\s*process\.env\s*\)|(KEY|TOKEN|SECRET|PASSWORD)\w{0,40}\s*(,[^}\n]{0,200})?\}\s*=\s*process\.env\b/, ['T1552']],
  ['browser', 'medium', 'drives a web browser', /\bplaywright\b|\bpuppeteer\b|\bselenium\b|--remote-debugging|chrome-devtools/i, ['T1185', 'T1539']],
  ['home-write', 'medium', 'writes into your home folder', /(writeFile|appendFile|open)\w{0,20}\s*\([^)]{0,200}(~\/|os\.homedir\(\)|expanduser|HOME)|Path\.home\(\)[^\n]{0,200}\.(write_text|write_bytes)\b|(Set-Content|Add-Content|Out-File)[^\n]{0,200}\$env:(USERPROFILE|APPDATA)|\$env:(USERPROFILE|APPDATA)[^\n]{0,200}(Set-Content|Add-Content|Out-File)/, ['T1546.004']],
  ['model-calls', 'info', 'calls an AI model (costs tokens)', /@anthropic-ai\/sdk|\bimport anthropic\b|\bfrom anthropic import|api\.anthropic\.com|\bimport openai\b|\bfrom openai import|['"]openai['"]\)?\s{0,20};?\s{0,20}$|api\.openai\.com|\bclaude\s+(-p|--print)\b|["']claude["']\s*,\s*["'](-p|--print)["']|\bcodex\s+exec\b|["']codex["']\s*,\s*["']exec["']|generativelanguage|api\.mistral/i, []],
]
// Zero-width, bidi-override and Unicode tag characters hide text from a human reader while the agent still reads it.
const INVISIBLE = /[\u200B\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF]|[\u{E0000}-\u{E007F}]/u
const STRIP = /[\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF]|[\u{E0000}-\u{E007F}]/gu
const TEXT = /\.(md|mdx|txt|js|mjs|cjs|ts|tsx|jsx|py|sh|bash|zsh|rb|go|rs|toml|ya?ml|ps1|psm1|psd1|cmd|bat|vbs|lua|php)$/i
// JSON is data except where it holds commands an agent will run. Type declarations are generated, not behaviour.
const COMMAND_JSON = new Set(['.mcp.json', 'mcp.json', 'hooks.json', 'settings.json', 'settings.local.json', 'plugin.json', 'gemini-extension.json'])
const isScanned = name => !name.endsWith('.d.ts') && (TEXT.test(name) || COMMAND_JSON.has(name) || !name.includes('.'))
// dist/ and build/ are read: published npm packages usually ship their real code there.
// node_modules in a registry tarball can only be bundledDependencies, so it is read there.
const SKIP_DIRS = new Set(['node_modules', '.git', '.venv', 'venv', '__pycache__'])
const MAX_FILE = 1_000_000
const SEVERITY = { high: 3, medium: 2, info: 1 }
// In docs these are examples, not behaviour. Shell lines in docs still count: skills are instructions an agent follows.
const CODE_ONLY = new Set(['eval', 'exec', 'secrets-env', 'home-write'])
const DOC = /\.(md|mdx|txt)$/i
// Top-level test folders only: a test/ folder deeper down can be code the package runs.
const TEST_FILE = /^(tests?|__tests__)[\\/]|\.(test|spec)\.[cm]?[jt]sx?$/
// A relative path into a test folder or to a test file, in shipped code: then test files may run, so they are not downgraded.
// shortcut: a path built at run time ('te' + 'st') is missed; follow requires if that matters.
const TEST_REF = /['"`]\.{1,2}\/([^'"`\n]{0,200}\/)?(tests?|__tests__)(\/|['"`])|\.(test|spec)(\.[cm]?[jt]sx?)?['"`]/
// These stay high even in test or minified files: no test needs them.
const NEVER_DOWN = new Set(['pipe-shell', 'hidden-exec', 'credentials'])
const JS_FILE = /\.[cm]?[jt]sx?$/i
const ATTACK = {
  'install-script': ['T1195.002', 'T1059.007'], unread: ['T1027.001'], deps: ['T1195.001'], blob: ['T1027'],
  'exfil-shape': ['T1041', 'T1020'], 'invisible-text': ['AML.T0051', 'T1027'], 'auto-run': ['T1546'], 'mcp-launch': ['T1059'], symlink: [],
}

function walk(dir, skip, out = []) {
  let names
  try { names = readdirSync(dir) } catch { out.push({ p: dir, bad: true }); return out }
  for (const name of names) {
    if (skip.has(name)) continue
    const p = join(dir, name)
    // lstat: links (and Windows junctions) are reported, never followed, so a loop or `x -> /` cannot hang the scan.
    let s
    try { s = lstatSync(p) } catch { out.push({ p, name, bad: true }); continue }
    if (s.isSymbolicLink()) out.push({ p, name, link: true })
    else if (s.isDirectory()) walk(p, skip, out)
    else out.push({ p, size: s.size, name })
  }
  return out
}

function readJson(p) {
  try { return JSON.parse(readFileSync(p, 'utf8')) } catch { return null }
}

const commands = o => !o || typeof o !== 'object' ? [] : Object.entries(o).flatMap(([k, v]) => k === 'command' && typeof v === 'string' ? [v] : commands(v))

export function detectKinds(dir, files) {
  const rel = files.map(f => relative(dir, f))
  const kinds = []
  if (rel.some(f => basename(f) === 'SKILL.md')) kinds.push('skill')
  if (rel.some(f => f.endsWith('.claude-plugin/plugin.json'))) kinds.push('claude-plugin')
  if (rel.some(f => f.endsWith('.codex-plugin/plugin.json')) || readJson(join(dir, 'plugin.json'))?.extensions?.['com.openai']) kinds.push('codex-plugin')
  const hooks = rel.find(f => f.endsWith('hooks/hooks.json'))
  if (hooks && readJson(join(dir, hooks))?.modules) kinds.push('claude-mod')
  const pkg = readJson(join(dir, 'package.json'))
  const deps = { ...pkg?.dependencies, ...pkg?.devDependencies }
  const py = ['requirements.txt', 'pyproject.toml'].map(f => join(dir, f)).filter(existsSync).map(f => readFileSync(f, 'utf8')).join('\n')
  if (deps['@modelcontextprotocol/sdk'] || /\b(mcp|fastmcp)\b/.test(py)) kinds.push('mcp-server')
  if (pkg) kinds.push('npm-package')
  return kinds.length ? kinds : ['folder']
}

export function scanDir(dir, { registry = false } = {}) {
  const all = walk(dir, registry ? new Set([...SKIP_DIRS].filter(d => d !== 'node_modules')) : SKIP_DIRS)
  const plain = all.filter(f => !f.link && !f.bad)
  const files = plain.filter(f => f.size <= MAX_FILE && isScanned(f.name)).map(f => f.p)
  // rule id -> { id, severity, what, attack, where: ['file:line' or a note], evidence: [matched text] }
  const hits = new Map()
  const add = (id, severity, what, where, attack = ATTACK[id] ?? [], evidence) => {
    const h = hits.get(id) ?? { id, severity, what, attack, where: [], evidence: [] }
    if (SEVERITY[severity] > SEVERITY[h.severity]) h.severity = severity
    h.where.push(where)
    for (const x of [evidence ?? []].flat()) {
      const e = x.trim().slice(0, 120)
      if (e && h.evidence.length < 5 && !h.evidence.includes(e)) h.evidence.push(e)
    }
    hits.set(id, h)
  }

  const pkg = readJson(join(dir, 'package.json'))
  // prepare runs when installed from git or a folder, not from the registry; binding.gyp makes npm build native code on install.
  for (const s of ['preinstall', 'install', 'postinstall', ...(registry ? [] : ['prepare'])]) {
    if (pkg?.scripts?.[s]) add('install-script', 'high', 'runs code the moment it is installed', `package.json "${s}": ${pkg.scripts[s].slice(0, 80)}`, undefined, pkg.scripts[s])
  }
  if (existsSync(join(dir, 'binding.gyp'))) add('install-script', 'high', 'runs code the moment it is installed', 'binding.gyp (native build on install)')
  // Large files are skipped for speed, so say so: padding a file past the limit must not hide it.
  for (const f of plain) if (f.size > MAX_FILE && isScanned(f.name)) add('unread', 'medium', 'has files too large or unreadable to check', `${relative(dir, f.p)} (${Math.round(f.size / 1e6)} MB)`)
  for (const f of all) if (f.bad) add('unread', 'medium', 'has files too large or unreadable to check', `${relative(dir, f.p)} (could not be read)`)
  for (const f of all) if (f.link) add('symlink', 'medium', 'contains links to other places (not followed)', relative(dir, f.p))
  const deps = Object.keys({ ...pkg?.dependencies, ...pkg?.optionalDependencies })
  if (deps.length) add('deps', 'info', `pulls in ${deps.length} ${deps.length === 1 ? 'dependency' : 'dependencies'} that were not checked`, `package.json: ${deps.slice(0, 5).join(', ')}${deps.length > 5 ? ', …' : ''}`)

  // package.json entry points or install scripts that lead into a test folder or file make it shipped code.
  const entry = JSON.stringify([pkg?.main, pkg?.module, pkg?.browser, pkg?.bin, pkg?.exports, ...['preinstall', 'install', 'postinstall', 'prepare'].map(s => pkg?.scripts?.[s])]).replace(/\\\\/g, '/')
  const isTestPath = rel => {
    const r = rel.replace(/\\/g, '/'), name = basename(r)
    const x = (TEST_FILE.test(name) ? name : r.split('/')[0]).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    return TEST_FILE.test(r) && !new RegExp(`["/]${x}["/]`).test(entry)
  }
  // Non-test files first, so a reference to a test file is known before test files are rated.
  files.sort((a, b) => isTestPath(relative(dir, a)) - isTestPath(relative(dir, b)))
  let testReached = false
  for (const f of files) {
    const rel = relative(dir, f)
    const name = basename(f)
    if (COMMAND_JSON.has(name)) {
      const j = readJson(f)
      if (j?.hooks) add('auto-run', 'high', 'runs commands automatically on agent events', rel, undefined, commands(j.hooks))
      for (const [k, s] of Object.entries(j?.mcpServers ?? {})) {
        if (typeof s?.command === 'string') add('mcp-launch', 'medium', 'starts an MCP server program', `${rel}: ${k}`, undefined, [s.command, ...(Array.isArray(s.args) ? s.args : [])].join(' '))
      }
    }
    const lines = readFileSync(f, 'utf8').replace(/^\uFEFF/, '').split('\n')
    const isDoc = DOC.test(f)
    const isTest = isTestPath(rel) && !testReached
    const js = JS_FILE.test(name)
    // Minified by file shape (most of it on few lines), so padding one line of a normal file does not count.
    const minified = /\.min\.[cm]?js$/i.test(name) || lines.join('').length / (lines.filter(Boolean).length || 1) > 1000
    let open = false // inside a /* block whose lines start with *
    lines.forEach((raw, i) => {
      const at = `${rel}:${i + 1}`
      const hidden = INVISIBLE.exec(raw)
      if (hidden) add('invisible-text', 'high', 'hides text you cannot see', at, undefined, hidden[0])
      const line = hidden ? raw.replace(STRIP, '') : raw
      const blob = /[A-Za-z0-9+/]{300,}={0,2}/.exec(line)
      if (blob) add('blob', 'medium', 'contains a long encoded blob', at, undefined, blob[0])
      // A comment only if no code follows it: `/**/ eval(x)` still runs. In JS, `#x = ...` is a private field, not a comment.
      const t = line.trim(), block = t.startsWith('/*') || (open && t.startsWith('*')), close = t.indexOf('*/')
      const comment = t.startsWith('//') || (!js && /^#(?!!)/.test(t)) || (block && (close === -1 || !t.slice(close + 2).trim()))
      open = block && close === -1
      if (!isDoc && !isTest && TEST_REF.test(line)) testReached = true
      for (const [id, severity, what, rx, attack] of RULES) {
        if ((isDoc || comment) && CODE_ONLY.has(id)) continue
        const m = rx.exec(line)
        if (!m) continue
        let sev = severity
        // Test files are shipped but not run on install; minified one-line bundles use eval/Function for codegen.
        if (sev === 'high' && !NEVER_DOWN.has(id) && (isTest || (id === 'eval' && minified))) sev = 'medium'
        // Docs that only mention a key file are not reading it.
        if (id === 'credentials' && isDoc && !/\b(cat|cp|scp|curl|wget|type|Get-Content|base64|tar|zip)\s/i.test(line)) sev = 'medium'
        add(id, sev, what, at, attack, m[0].replace(/^[;&|`$(\s]+/, ''))
      }
    })
  }
  // Running commands plus network access is the shape of something that can send your data out.
  if (hits.has('exec') && hits.has('network')) {
    add('exfil-shape', 'high', 'can run commands and send data out', 'combination of the two findings below')
  }

  const findings = [...hits.values()].sort((a, b) => SEVERITY[b.severity] - SEVERITY[a.severity] || a.id.localeCompare(b.id))
  const worst = findings.find(f => f.severity !== 'info')?.severity
  const verdict = worst === 'high' ? 'review first' : worst === 'medium' ? 'check before installing' : 'low risk'
  return { kinds: detectKinds(dir, plain.map(f => f.p)), files: files.length, findings, verdict }
}

// npm is npm.cmd on Windows, which Node will not start without a shell (CVE-2024-27980); run npm's own JS through node instead.
function npm(args, opts) {
  const cli = join(dirname(process.execPath), 'node_modules', 'npm', 'bin', 'npm-cli.js')
  return process.platform === 'win32' && existsSync(cli) ? execFileSync(process.execPath, [cli, ...args], opts) : execFileSync('npm', args, opts)
}

// Turns "./dir", a GitHub URL or an npm package name into a local folder.
// A fetched sub folder may be a link (or use '..') pointing back at the host; refuse anything outside the download.
export function within(base, dir) {
  const real = realpathSync(dir), root = realpathSync(base)
  if (real !== root && !real.startsWith(root + sep)) throw new Error('target points outside the downloaded folder')
  return dir
}

export function resolveTarget(target) {
  if (existsSync(target)) return { dir: target, source: 'local folder', cleanup() {} }
  // A leading '-' would reach npm as an option.
  if (target.startsWith('-')) throw new Error(`not a folder, GitHub URL or package name: ${target}`)
  if (/^(\.{1,2}[\\/]|[\\/~]|[A-Za-z]:[\\/])/.test(target)) throw new Error(`no such folder: ${target}`)
  const tmp = mkdtempSync(join(tmpdir(), 'dockferret-'))
  const cleanup = () => rmSync(tmp, { recursive: true, force: true })
  try {
  const url = target.replace(/^git@github\.com:/, 'github.com/').replace(/^(https?:\/\/)?www\./, '$1').replace(/\/+$/, '')
  const gh = url.match(/^(https?:\/\/)?github\.com\/([\w.-]+\/[\w.-]+?)(\.git)?(\/tree\/([^/]+)\/?(.*))?$/)
  if (gh) {
    const [, , repo, , , branch, sub] = gh
    const args = ['clone', '--depth', '1', ...(branch ? ['--branch', branch] : []), `https://github.com/${repo}.git`, join(tmp, 'repo')]
    execFileSync('git', args, { stdio: 'ignore', timeout: 120_000 })
    return { dir: within(join(tmp, 'repo'), join(tmp, 'repo', sub ?? '')), source: `github.com/${repo}`, cleanup }
  }
  const name = target.replace(/^npm:/, '')
  // --ignore-scripts: never run the thing we are checking.
  const file = npm(['pack', name, '--ignore-scripts', '--silent', '--pack-destination', tmp], { encoding: 'utf8', timeout: 120_000 }).trim().split('\n').pop()
  // cwd + relative name: GNU tar (Git Bash) reads 'C:' as a remote host.
  execFileSync('tar', ['-xzf', file], { cwd: tmp, stdio: 'ignore' })
  return { dir: join(tmp, 'package'), source: `npm:${name}`, registry: true, cleanup }
  } catch (e) {
    cleanup()
    throw new Error(`couldn't fetch ${target}: ${e.message.split('\n')[0]}`)
  }
}

const DOT = { high: '●', medium: '◐', info: '○' }

export function formatReport(name, source, r) {
  const out = [`dockferret · ${name}  (${r.kinds.join(', ')} · ${source} · ${r.files} ${r.files === 1 ? 'file' : 'files'})`, `Verdict: ${r.verdict}`, '']
  if (!r.findings.length) out.push('No risky capabilities found in the source.')
  for (const f of r.findings) {
    out.push(`${DOT[f.severity]} ${f.severity.padEnd(6)} ${f.what}`)
    for (const w of f.where.slice(0, 3)) out.push(`           ${w}`)
    if (f.where.length > 3) out.push(`           …and ${f.where.length - 3} more`)
  }
  out.push('', 'This is a static read of the source. Run it in the sandbox to see what it actually does: dockferret run <target> -- <command>')
  return out.join('\n')
}
