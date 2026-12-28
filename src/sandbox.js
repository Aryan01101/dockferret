// Runs a command against a copy of the target in a sandbox and records what it tried to do.
// Backends: macOS sandbox-exec, Linux bubblewrap, or Docker (any OS). DOCKFERRET_SANDBOX=macos|bwrap|docker picks one.
import { execFileSync, spawn } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { cpSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readlinkSync, realpathSync, rmSync } from 'node:fs'
import { homedir, platform, tmpdir } from 'node:os'
import { delimiter, dirname, join, relative, resolve, sep } from 'node:path'
import { setTimeout as sleep } from 'node:timers/promises'

// Language runtimes often live in the home folder; they stay readable so `node` or `python` still start.
const RUNTIME_DIRS = ['.nvm', '.npm', '.bun', '.volta', '.asdf', '.pyenv', '.cargo', '.rustup', '.local/share/fnm', '.local/share/mise', '.nodenv', 'n', '.local/bin', '.deno']
// No DNS either: an allowed resolver socket would let a tool leak data through the names it looks up.
const NET_BLOCKED = /ENOTFOUND|ECONNREFUSED|Failed to connect|Could not connect|Connection refused|connect EPERM|Network is down|EAI_AGAIN|getaddrinfo|Could not resolve host|Network is unreachable|nodename nor servname|Name or service not known|Temporary failure in name resolution/i
const FS_BLOCKED = /Operation not permitted|EPERM|Permission denied|EACCES|Read-only file system/i
const q = s => JSON.stringify(s) // sandbox profile strings use the same escaping as JSON
const SKIP = new Set(['node_modules', '.git'])
export const IMAGE = 'node:lts-slim'

export const NO_BACKEND = 'dockferret run needs macOS, Linux with bubblewrap (apt install bubblewrap), or Docker running ' +
  '(start it yourself, then `docker pull node:lts-slim`). `dockferret check` works everywhere.'
const USERNS = 'bubblewrap cannot create a sandbox here: this system blocks unprivileged user namespaces ' +
  '(Ubuntu 24.04 does this through AppArmor). Allow them for bwrap, or use Docker with DOCKFERRET_SANDBOX=docker.'

const onPath = cmd => (process.env.PATH ?? '').split(delimiter).some(d => d && existsSync(join(d, cmd)))
// Returns the runtimes JSON when the daemon answers, else null. `docker info` only asks; it never starts Docker Desktop.
export function dockerInfo() {
  try { return execFileSync('docker', ['info', '--format', '{{json .Runtimes}}'], { encoding: 'utf8', timeout: 5000, stdio: ['ignore', 'pipe', 'ignore'], windowsHide: true }) } catch { return null }
}

export function pickBackend({ os = platform(), choice = process.env.DOCKFERRET_SANDBOX, hasBwrap = () => onPath('bwrap'), docker = dockerInfo } = {}) {
  if (choice && !['macos', 'bwrap', 'docker'].includes(choice)) throw new Error(`DOCKFERRET_SANDBOX must be macos, bwrap or docker, not "${choice}"`)
  if ((!choice || choice === 'macos') && os === 'darwin') return { name: 'macos' }
  if ((!choice || choice === 'bwrap') && os === 'linux' && hasBwrap()) return { name: 'bwrap' }
  if (!choice || choice === 'docker') {
    const info = docker()
    if (info !== null) return { name: 'docker', runtime: /runsc/.test(info) ? 'runsc' : undefined }
  }
  throw new Error(choice ? `DOCKFERRET_SANDBOX=${choice} is not available here. ${NO_BACKEND}` : NO_BACKEND)
}

// Runtimes installed somewhere else in the home folder: the files directly in PATH folders there (not the folder
// tree), and wherever node lives when that is one of the runtime folders.
function runtimeReads(home) {
  const inHome = p => p.startsWith(`${home}/`)
  const dirs = RUNTIME_DIRS.map(d => `${home}/${d}`)
  const covered = p => dirs.some(d => p === d || p.startsWith(`${d}/`))
  const rules = dirs.map(d => `(subpath ${q(d)})`)
  for (const p of (process.env.PATH ?? '').split(':')) {
    if (!inHome(p) || covered(p)) continue
    let names = []; try { names = readdirSync(p) } catch {}
    rules.push(`(literal ${q(p)})`, ...names.map(n => `(literal ${q(`${p}/${n}`)})`))
  }
  try { const node = dirname(dirname(realpathSync(process.execPath))); if (inHome(node) && covered(node)) rules.push(`(subpath ${q(node)})`) } catch {}
  return rules.join(' ')
}

// Deny by default: no talking to other apps or system services (Apple Events, opening URLs, launchd) beyond
// the few lookups every runtime needs. Later rules win, so the denies override the broad read allow, and the
// sandbox folder (inside the denied temp folder) is allowed again at the end.
export function profile(root, { network = false } = {}) {
  const home = homedir()
  let tmp = tmpdir(); try { tmp = realpathSync(tmp) } catch {}
  return [
    '(version 1)',
    '(deny default)',
    '(import "bsd.sb")',
    '(allow process-fork process-exec)',
    '(allow signal process-info* (target same-sandbox))',
    '(allow sysctl-read user-preference-read ipc-posix-sem)',
    '(allow mach-lookup (global-name "com.apple.system.opendirectoryd.libinfo") (global-name "com.apple.system.notification_center") (global-name "com.apple.logd") (global-name "com.apple.system.logger"))',
    network ? '(allow network* system-socket) (allow mach-lookup (global-name "com.apple.dnssd.service") (global-name "com.apple.trustd") (global-name "com.apple.trustd.agent") (global-name "com.apple.SystemConfiguration.configd"))' : '',
    '(allow file-read*)',
    `(deny file-read* (subpath "/Users") (subpath "/Volumes") (subpath ${q(tmp)}) (subpath ${q(home)}))`,
    `(allow file-read* ${runtimeReads(home)})`,
    `(allow file-read* (literal "/Users") (literal ${q(home)}))`, // stat of the home folder itself, needed by many runtimes
    `(deny file-read* (literal ${q(`${home}/.cargo/credentials.toml`)}) (literal ${q(`${home}/.cargo/credentials`)}) (subpath ${q(`${home}/.npm/_logs`)}))`,
    `(allow file-read* file-write* (subpath ${q(root)}))`,
    '(allow file-write* file-ioctl (literal "/dev/null") (literal "/dev/zero") (literal "/dev/dtracehelper") (regex #"^/dev/fd/"))',
  ].join('\n')
}

// Files and links (never followed: a link to / or a loop must not walk the host). node_modules and .git are read
// two levels deep only, enough to see a postinstall touching another package's top files or dropping .git/hooks.
// shortcut: deeper files and @scope/pkg/* files are missed; walk them fully if that matters more than speed.
export function snapshot(dir, out = new Map(), depth = Infinity) {
  let names = []; try { names = readdirSync(dir) } catch { return out }
  for (const name of names) {
    const p = join(dir, name)
    let s; try { s = lstatSync(p) } catch { continue }
    if (s.isSymbolicLink()) { let t = ''; try { t = readlinkSync(p) } catch {} out.set(p, `link:${t}`) } else if (s.isDirectory()) {
      const next = SKIP.has(name) ? Math.min(depth - 1, 1) : depth - 1
      if (next >= 0) snapshot(p, out, next)
    } else out.set(p, `${s.size}:${s.mtimeMs}`)
  }
  return out
}

function diffSnap(before, after, rel) {
  const changed = { created: [], modified: [], deleted: [] }
  for (const [p, sig] of after) if (!before.has(p)) changed.created.push(p); else if (before.get(p) !== sig) changed.modified.push(p)
  for (const p of before.keys()) if (!after.has(p)) changed.deleted.push(p)
  return Object.fromEntries(Object.entries(changed).map(([k, v]) => [k, v.map(rel)]))
}
const hostRel = root => p => relative(root, p).replace(/^home/, '~').replace(/^work\/?/, './')

// Spawns, collects output, and resolves on 'exit' ('close' can wait forever on a process holding the pipe).
function launch(cmd, args, opts, timeoutMs, onTimeout) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { ...opts, windowsHide: true })
    const h = { child, output: '', timedOut: false, closed: new Promise(res => child.on('close', res)) }
    const keep = d => { if (h.output.length < 200_000) h.output += d }
    child.stdout.on('data', keep)
    child.stderr.on('data', keep)
    const timer = setTimeout(() => { h.timedOut = true; onTimeout(child) }, timeoutMs)
    child.on('error', e => { clearTimeout(timer); reject(e) })
    child.on('exit', code => { clearTimeout(timer); h.code = code; resolve(h) })
  })
}
async function drain(h) {
  await Promise.race([h.closed, sleep(500)]) // let the last output drain
  h.child.stdout.destroy(); h.child.stderr.destroy()
}
const killGroup = c => { try { process.kill(-c.pid, 'SIGKILL') } catch {} }

// --- macOS sandbox-exec

const pids = () => new Set(execFileSync('ps', ['-axo', 'pid='], { encoding: 'utf8' }).split('\n').map(s => s.trim()).filter(Boolean))
// Every path a process has open, its working folder and executable included.
function pathsOf(pid) {
  try { return execFileSync('lsof', ['-p', pid, '-Fn'], { encoding: 'utf8' }).split('\n').filter(l => l.startsWith('n')).map(l => l.slice(1)) } catch { return [] }
}
// ponytail: a process that leaves its group, moves out of the folder and closes every file there is missed
// (it stays sandboxed: no network, no home folder, no writes outside). Catching it needs a per-run user account.
const fromSandbox = (pid, root) => pathsOf(pid).some(p => p.startsWith(root))

async function runMacos(root, command, { timeoutMs, network }) {
  const before = snapshot(root)
  const pidsBefore = pids()
  // Only harmless variables pass through: none of your API keys or tokens reach the tool.
  const env = { PATH: process.env.PATH, LANG: process.env.LANG ?? 'en_US.UTF-8', TERM: 'dumb', HOME: join(root, 'home'), TMPDIR: join(root, 'tmp') }
  const h = await launch('sandbox-exec', ['-p', profile(root, { network }), '/bin/sh', '-c', command], { cwd: join(root, 'work'), env, detached: true }, timeoutMs, killGroup)
  // Anything new still running from inside the sandbox outlived the command: report it, then stop it.
  let group = new Set()
  try { group = new Set(execFileSync('pgrep', ['-g', String(h.child.pid)], { encoding: 'utf8' }).split('\n').filter(Boolean)) } catch {}
  const left = [...pids()].filter(p => !pidsBefore.has(p) && Number(p) !== process.pid && (group.has(p) || fromSandbox(p, root)))
  for (const p of left) try { process.kill(Number(p), 'SIGKILL') } catch {}
  killGroup(h.child)
  await drain(h)
  return { exitCode: h.code, timedOut: h.timedOut, output: h.output, leftovers: left.length, changed: diffSnap(before, snapshot(root), hostRel(root)) }
}

// --- Linux bubblewrap

const LEFT = '__DF_LEFT'
// The command runs in an inner sh so its own `exit` cannot skip the count. The glob runs in the outer sh without a
// fork, so the pid namespace then holds bwrap's init and that sh: anything more outlived the command.
const WRAP = `/bin/sh -c "$1"; ec=$?; set -- /proc/[0-9]*; echo "${LEFT} $#" >&2; exit $ec`

export function bwrapArgs(root, { network = false, command = 'true' } = {}) {
  const home = homedir()
  let nodeDir = dirname(process.execPath); try { nodeDir = dirname(realpathSync(process.execPath)) } catch {}
  // Not the home folder, nothing in it, no folder above it (/home holds every user's), and no WSL Windows drive (/mnt/c/Users/...).
  const outsideHome = p => p.startsWith('/') && p !== home && !p.startsWith(`${home}/`) && !home.startsWith(`${p.replace(/\/$/, '')}/`) && !p.startsWith('/mnt/')
  const path = [...new Set([nodeDir, ...(process.env.PATH ?? '').split(':').filter(outsideHome)])]
  const a = ['--unshare-all', ...(network ? ['--share-net'] : []), '--die-with-parent', '--new-session', '--cap-drop', 'ALL', '--clearenv',
    '--setenv', 'HOME', '/home/ferret', '--setenv', 'PATH', path.join(':'), '--setenv', 'LANG', process.env.LANG ?? 'C.UTF-8',
    '--setenv', 'TERM', 'dumb', '--setenv', 'TMPDIR', '/tmp', '--ro-bind', '/usr', '/usr']
  for (const d of ['/bin', '/sbin', '/lib', '/lib32', '/lib64']) {
    let t = null; try { t = readlinkSync(d) } catch {}
    a.push(...(t ? ['--symlink', t, d] : ['--ro-bind-try', d, d]))
  }
  for (const d of ['/etc/ssl', '/etc/ca-certificates', '/etc/alternatives', '/etc/passwd', '/etc/group', '/etc/nsswitch.conf', '/etc/hosts', '/etc/resolv.conf', '/etc/localtime'])
    a.push('--ro-bind-try', d, d)
  // node's install folder (its lib holds npm) when it is outside the home folder or inside a runtime folder (~/.nvm/...).
  // Anywhere else in home (~/bin/node), its folder could be home itself, so only the node binary goes in.
  let realHome = home; try { realHome = realpathSync(home) } catch {}
  const runtimes = RUNTIME_DIRS.flatMap(d => [`${home}/${d}`, `${realHome}/${d}`])
  const safe = p => outsideHome(p) && !(realHome === p || realHome.startsWith(`${p.replace(/\/$/, '')}/`) || p.startsWith(`${realHome}/`)) || runtimes.some(r => p === r || p.startsWith(`${r}/`))
  for (const d of new Set([dirname(nodeDir), ...path])) if (safe(d) && d !== '/usr' && !d.startsWith('/usr/') && d !== '/') a.push('--ro-bind-try', d, d)
  if (!safe(nodeDir)) { let exe = process.execPath; try { exe = realpathSync(exe) } catch {}; a.push('--ro-bind', exe, exe) }
  a.push('--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp', '--bind', join(root, 'work'), '/work', '--bind', join(root, 'home'), '/home/ferret',
    '--chdir', '/work', '--', '/bin/sh', '-c', WRAP, 'sh', command)
  return a
}

async function runBwrap(root, command, { timeoutMs, network }) {
  const before = snapshot(root)
  const h = await launch('bwrap', bwrapArgs(root, { network, command }), { cwd: root, env: { PATH: process.env.PATH }, detached: true }, timeoutMs, killGroup)
  killGroup(h.child) // the pid namespace dies with its init, taking any leftovers with it
  await drain(h)
  const m = h.output.match(new RegExp(`^${LEFT} (\\d+)$`, 'm'))
  if (!m && !h.timedOut && /setting up uid map|No permissions to create new namespace|creating new namespace failed/i.test(h.output)) throw new Error(USERNS)
  return {
    exitCode: h.code, timedOut: h.timedOut, output: h.output.replace(new RegExp(`^${LEFT} \\d+\\n?`, 'm'), ''),
    leftovers: m ? Math.max(0, Number(m[1]) - 2) : 0, changed: diffSnap(before, snapshot(root), hostRel(root)),
  }
}

// --- Docker: no bind mounts, so the host stays out of reach; files go in with docker cp.

export function dockerCreateArgs(name, { network = false, runtime } = {}) {
  return ['create', '--name', name, '--label', 'dockferret=1', '--pull', 'never', '--network', network ? 'bridge' : 'none',
    // CHOWN is only so root can hand /work to uid 1000 once; the command itself runs as 1000 with no capabilities.
    '--cap-drop', 'ALL', '--cap-add', 'CHOWN', '--security-opt', 'no-new-privileges', '--pids-limit', '256', '--memory', '1g', '--cpus', '2',
    ...(runtime ? ['--runtime', runtime] : []), '-e', 'HOME=/home/ferret', '-e', 'LANG=C.UTF-8', '-e', 'TERM=dumb', '-w', '/work',
    IMAGE, 'sleep', 'infinity']
}

// `find -printf '%y\t%p\t%s:%T@:%l\n'` output -> Map of files and links, with the same node_modules/.git depth as snapshot().
export function parseFind(text) {
  const out = new Map()
  for (const line of text.split('\n')) {
    const [type, p, sig] = line.split('\t')
    if (!sig || type === 'd') continue
    const segs = p.split('/'), i = segs.findIndex(s => SKIP.has(s))
    if (i !== -1 && segs.length - i - 1 > 2) continue
    out.set(p, sig)
  }
  return out
}
const dockerRel = p => p.replace(/^\/home\/ferret/, '~').replace(/^\/work\/?/, './')

// `docker top NAME -eo pid,args`: everything but the header and the container's own `sleep infinity`.
export const parseTop = text => text.split('\n').slice(1).filter(l => l.trim() && !/^\s*\d+\s+sleep infinity\s*$/.test(l)).length

async function runDocker(root, command, { timeoutMs, network, runtime }) {
  const d = (...a) => execFileSync('docker', a, { encoding: 'utf8', timeout: 120_000, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true, maxBuffer: 64 << 20 })
  try { d('image', 'inspect', IMAGE) } catch { throw new Error(`The Docker sandbox needs the ${IMAGE} image, and dockferret never downloads it for you. Run: docker pull ${IMAGE}`) }
  const name = `dockferret-${randomBytes(4).toString('hex')}`
  const files = () => parseFind(d('exec', '-u', '1000:1000', name, 'find', '/work', '/home/ferret', '-printf', '%y\\t%p\\t%s:%T@:%l\\n'))
  // kill -1 as uid 1000 stops every process of the tool, but not the root-owned `sleep infinity`, so the files stay readable.
  const stopAll = () => { try { d('exec', '-u', '1000:1000', name, 'sh', '-c', 'kill -9 -1') } catch {} }
  try {
    d(...dockerCreateArgs(name, { network, runtime }))
    d('cp', `${join(root, 'work')}${sep}.`, `${name}:/work`)
    d('cp', `${join(root, 'home')}${sep}.`, `${name}:/home/ferret`)
    d('start', name)
    d('exec', '-u', '0', name, 'chown', '-R', '1000:1000', '/work', '/home/ferret')
    const before = files()
    const h = await launch('docker', ['exec', '-u', '1000:1000', name, 'sh', '-c', command], { stdio: ['ignore', 'pipe', 'pipe'] }, timeoutMs, stopAll)
    await drain(h)
    let leftovers = 0
    try { leftovers = parseTop(d('top', name, '-eo', 'pid,args')) } catch {}
    stopAll()
    return { exitCode: h.code, timedOut: h.timedOut, output: h.output, leftovers, changed: diffSnap(before, files(), dockerRel) }
  } finally {
    try { d('rm', '-f', name) } catch {}
  }
}

const RUNNERS = { macos: runMacos, bwrap: runBwrap, docker: runDocker }

export async function runSandboxed(srcDir, command, { timeoutMs = 60_000, network = false, backend } = {}) {
  backend ??= pickBackend()
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'dockferret-run-')))
  try {
    // cpSync copies a linked root as a link; bound into the sandbox it would expose the host folder it points at.
    // resolve(): a trailing separator ('evil/') would make lstat follow the link.
    const src = resolve(srcDir), st = lstatSync(src)
    if (st.isSymbolicLink() || !st.isDirectory()) throw new Error('target folder is a link or not a folder; refusing to run it')
    cpSync(src, join(root, 'work'), { recursive: true })
    mkdirSync(join(root, 'home')); mkdirSync(join(root, 'tmp'))
    const started = Date.now()
    const r = await RUNNERS[backend.name](root, command, { timeoutMs, network, runtime: backend.runtime })
    const lines = r.output.split('\n')
    return {
      command,
      backend: backend.name,
      exitCode: r.timedOut ? null : r.exitCode,
      timedOut: r.timedOut,
      seconds: Math.round((Date.now() - started) / 100) / 10,
      network,
      blockedNetwork: lines.filter(l => NET_BLOCKED.test(l)).slice(0, 5),
      blockedFiles: lines.filter(l => FS_BLOCKED.test(l)).slice(0, 5),
      leftovers: r.leftovers,
      changed: r.changed,
      outputTail: lines.slice(-15).join('\n'),
    }
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

export function formatRun(r) {
  const out = [`dockferret run · ${r.command}`, `Exit: ${r.timedOut ? 'stopped after timeout' : r.exitCode} · ${r.seconds}s · network ${r.network ? 'allowed' : 'blocked'}${r.backend ? ` · ${r.backend}` : ''}`, '']
  const item = (bad, text) => out.push(`${bad ? '●' : '○'} ${text}`)
  // Blocked access is read from the tool's own output, so a quiet tool can hide it: never claim more than that.
  if (r.network) item(false, 'network was allowed (--net), so connections were not blocked or recorded')
  else item(r.blockedNetwork.length, r.blockedNetwork.length ? 'tried to reach the network (blocked)' : 'no blocked network access printed (a tool can hide this)')
  for (const l of r.blockedNetwork.slice(0, 2)) out.push(`    ${l.trim().slice(0, 140)}`)
  item(r.blockedFiles.length, r.blockedFiles.length ? 'tried to read or write outside the sandbox (blocked)' : 'no blocked file access printed (a tool can hide this)')
  for (const l of r.blockedFiles.slice(0, 2)) out.push(`    ${l.trim().slice(0, 140)}`)
  item(r.leftovers, r.leftovers ? `left ${r.leftovers} process(es) running after it exited (stopped)` : 'nothing left running after it exited')
  const { created, modified, deleted } = r.changed
  item(false, `files: ${created.length} created, ${modified.length} changed, ${deleted.length} deleted`)
  for (const p of [...created, ...modified].slice(0, 8)) out.push(`    ${p}`)
  out.push('', 'Last output:', r.outputTail || '(none)')
  return out.join('\n')
}
