import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from 'node:fs'
import { homedir, platform, tmpdir } from 'node:os'
import { join, parse } from 'node:path'
import { test } from 'node:test'
import { execFileSync } from 'node:child_process'

import { IMAGE, NO_BACKEND, bwrapArgs, dockerCreateArgs, dockerInfo, formatRun, parseFind, parseTop, pickBackend, profile, runSandboxed, snapshot } from '../src/sandbox.js'

const no = () => null, yes = () => '{"runc":{}}'

test('backend choice: macOS, then bubblewrap, then Docker, else a clear error', () => {
  assert.equal(pickBackend({ os: 'darwin', choice: '', docker: no }).name, 'macos')
  assert.equal(pickBackend({ os: 'linux', choice: '', hasBwrap: () => true, docker: no }).name, 'bwrap')
  assert.equal(pickBackend({ os: 'linux', choice: '', hasBwrap: () => false, docker: yes }).name, 'docker')
  assert.deepEqual(pickBackend({ os: 'win32', choice: '', docker: () => '{"runc":{},"runsc":{}}' }), { name: 'docker', runtime: 'runsc' })
  assert.throws(() => pickBackend({ os: 'win32', choice: '', docker: no }), { message: NO_BACKEND })
  assert.match(NO_BACKEND, /bubblewrap/); assert.match(NO_BACKEND, /Docker/)
})

test('DOCKFERRET_SANDBOX overrides the choice, and an unavailable or unknown one is an error', () => {
  assert.equal(pickBackend({ os: 'darwin', choice: 'docker', docker: yes }).name, 'docker')
  assert.throws(() => pickBackend({ os: 'linux', choice: 'bwrap', hasBwrap: () => false, docker: yes }), /DOCKFERRET_SANDBOX=bwrap is not available/)
  assert.throws(() => pickBackend({ os: 'win32', choice: 'macos', docker: yes }), /not available/)
  assert.throws(() => pickBackend({ os: 'linux', choice: 'vm', docker: yes }), /must be macos, bwrap or docker/)
})

test('bwrap args: no network unless asked, empty env, home folder never mounted', () => {
  const a = bwrapArgs('/tmp/r', { command: 'npm install' })
  for (const f of ['--unshare-all', '--die-with-parent', '--new-session', '--clearenv', '--cap-drop']) assert.ok(a.includes(f), f)
  assert.ok(!a.includes('--share-net'))
  assert.ok(bwrapArgs('/tmp/r', { network: true }).includes('--share-net'))
  const bind = a.indexOf('/work') - 1
  assert.equal(a[bind - 1], '--bind'); assert.match(a[bind], /r[\\/]work$/)
  assert.ok(!a.includes(homedir()), 'the real home folder is not mounted')
  const env = a.flatMap((x, i) => x === '--setenv' ? [a[i + 1]] : [])
  assert.deepEqual(env.sort(), ['HOME', 'LANG', 'PATH', 'TERM', 'TMPDIR'])
  assert.deepEqual(a.slice(-2), ['sh', 'npm install'], 'the command is passed as an argument, not pasted into the script')
})

test('docker args: no mounts, no host env, network none unless asked', () => {
  const a = dockerCreateArgs('dockferret-x')
  assert.equal(a[a.indexOf('--network') + 1], 'none')
  assert.equal(dockerCreateArgs('n', { network: true })[a.indexOf('--network') + 1], 'bridge')
  assert.ok(!a.some(x => /^(-v|--volume|--mount|--privileged)$/.test(x) || /docker\.sock/.test(x)))
  assert.ok(a.includes('no-new-privileges') && a.includes('--pids-limit') && a.includes('never'))
  assert.deepEqual(a.flatMap((x, i) => x === '-e' ? [a[i + 1].split('=')[0]] : []), ['HOME', 'LANG', 'TERM'])
  assert.deepEqual(a.slice(-3), [IMAGE, 'sleep', 'infinity'])
  assert.ok(!a.includes('--runtime'))
  assert.ok(dockerCreateArgs('n', { runtime: 'runsc' }).includes('runsc'))
})

test('container file lists: files and links only, deep node_modules skipped, top-level ps count', () => {
  const m = parseFind(['d\t/work\t4096:1:', 'f\t/work/a.js\t3:1.5:', 'l\t/work/x\t1:2:/', 'f\t/work/node_modules/p/index.js\t9:1:',
    'f\t/work/node_modules/p/lib/deep.js\t9:1:', 'f\t/home/ferret/.npmrc\t5:1:', ''].join('\n'))
  assert.deepEqual([...m.keys()], ['/work/a.js', '/work/x', '/work/node_modules/p/index.js', '/home/ferret/.npmrc'])
  assert.equal(parseTop('PID COMMAND\n1 sleep infinity\n42 node evil.js\n'), 1)
  assert.equal(parseTop('PID COMMAND\n1 sleep infinity\n'), 0)
})

test('snapshot does not follow links, so a loop or a link to / cannot walk the host', () => {
  const dir = mkdtempSync(join(tmpdir(), 'df-snap-'))
  try {
    writeFileSync(join(dir, 'a.txt'), 'x')
    mkdirSync(join(dir, 'node_modules', 'p', 'lib'), { recursive: true })
    writeFileSync(join(dir, 'node_modules', 'p', 'index.js'), 'x')
    writeFileSync(join(dir, 'node_modules', 'p', 'lib', 'deep.js'), 'x')
    // junctions need no admin rights on Windows
    symlinkSync(dir, join(dir, 'loop'), 'junction')
    symlinkSync(parse(dir).root, join(dir, 'root'), 'junction')
    const keys = [...snapshot(dir).keys()].map(k => k.slice(dir.length + 1).replace(/\\/g, '/')).sort()
    assert.deepEqual(keys, ['a.txt', 'loop', 'node_modules/p/index.js', 'root'])
  } finally {
    for (const l of ['loop', 'root']) try { unlinkSync(join(dir, l)) } catch {} // remove the links first, never through them
    rmSync(dir, { recursive: true, force: true })
  }
})

test('macOS profile hides credentials, other users, volumes and temp, and allows the sandbox last', () => {
  const p = profile('/private/tmp/r')
  assert.match(p, /\.cargo\/credentials\.toml/)
  assert.match(p, /\(subpath "\/Volumes"\)/)
  assert.ok(!p.includes('ipc-posix-shm'))
  assert.ok(!p.includes('(subpath "/dev")'), '/dev writes are narrowed')
  assert.ok(p.trim().split('\n').at(-2).includes('(subpath "/private/tmp/r")'))
  assert.ok(!profile('/r').includes('network*'))
})

test('the report never claims a quiet tool did nothing', () => {
  const r = { command: 'x', exitCode: 0, timedOut: false, seconds: 1, network: false, backend: 'docker', blockedNetwork: [], blockedFiles: [], leftovers: 0, changed: { created: [], modified: [], deleted: [] }, outputTail: '' }
  const out = formatRun(r)
  assert.ok(!out.includes('no network attempts seen') && !out.includes('stayed inside'))
  assert.match(out, /a tool can hide this/)
  assert.match(out, /· docker/)
})

const hasImage = () => { try { execFileSync('docker', ['image', 'inspect', IMAGE], { stdio: 'ignore', timeout: 10_000, windowsHide: true }); return true } catch { return false } }
// Never starts Docker Desktop: runs only if the daemon already answers and the image is already there.
const docker = dockerInfo() !== null && hasImage()

test('docker sandbox: network blocked, home stays fake, changes and leftovers seen', { skip: !docker && !process.env.DOCKFERRET_SANDBOX_TESTS && 'Docker not running or image missing' }, async () => {
  const dir = mkdtempSync(join(tmpdir(), 'df-run-'))
  writeFileSync(join(dir, 'README.md'), 'x')
  try {
    const r = await runSandboxed(dir, [
      'echo made > ./out.txt', 'echo leak > ~/inside-fake-home.txt', 'rm README.md',
      'node -e "require(\'https\').get(\'https://example.com\').on(\'error\', e => console.log(e.message))"',
      'echo $OPENAI_API_KEY$AWS_SECRET_ACCESS_KEY > env.txt', 'nohup sleep 300 >/dev/null 2>&1 &',
    ].join('\n'), { timeoutMs: 60_000, backend: { name: 'docker' } })
    assert.ok(r.changed.created.includes('./out.txt'), JSON.stringify(r.changed))
    assert.ok(r.changed.created.includes('~/inside-fake-home.txt'))
    assert.ok(r.changed.deleted.includes('./README.md'))
    assert.ok(r.blockedNetwork.length >= 1, r.outputTail)
    assert.equal(r.leftovers, 1)
  } finally { rmSync(dir, { recursive: true, force: true }) }
})

const bwrap = platform() === 'linux' && (() => { try { execFileSync('bwrap', ['--version'], { stdio: 'ignore' }); return true } catch { return false } })()

test('bwrap sandbox: network blocked, home stays fake, leftovers seen', { skip: !bwrap && !process.env.DOCKFERRET_SANDBOX_TESTS && 'needs Linux with bubblewrap' }, async () => {
  const dir = mkdtempSync(join(tmpdir(), 'df-run-'))
  writeFileSync(join(dir, 'README.md'), 'x')
  try {
    const r = await runSandboxed(dir, ['echo made > ./out.txt', 'echo leak > ~/inside-fake-home.txt', `ls ${homedir()} || true`,
      'node -e "require(\'https\').get(\'https://example.com\').on(\'error\', e => console.log(e.message))"', 'sleep 300 &', 'exit 3'].join('\n'),
    { timeoutMs: 30_000, backend: { name: 'bwrap' } })
    assert.equal(r.exitCode, 3)
    assert.ok(r.changed.created.includes('./out.txt'), JSON.stringify(r.changed))
    assert.ok(r.changed.created.includes('~/inside-fake-home.txt'))
    assert.ok(r.blockedNetwork.length >= 1, r.outputTail)
    assert.equal(r.leftovers, 1)
    assert.ok(!r.outputTail.includes('__DF_LEFT'))
  } finally { rmSync(dir, { recursive: true, force: true }) }
})

test('bwrap never mounts a folder above home or a WSL Windows drive', () => {
  const saved = { HOME: process.env.HOME, USERPROFILE: process.env.USERPROFILE, PATH: process.env.PATH }
  try {
    process.env.HOME = process.env.USERPROFILE = '/home/u'
    process.env.PATH = '/home:/mnt/c/Users/x/bin:/opt/tool/bin:/home/u/bin'
    const a = bwrapArgs('/tmp/r')
    for (const p of ['/home', '/mnt/c/Users/x/bin', '/home/u/bin']) assert.ok(!a.includes(p), p)
    assert.ok(a.includes('/opt/tool/bin'))
  } finally { for (const [k, v] of Object.entries(saved)) if (v === undefined) delete process.env[k]; else process.env[k] = v }
})

test('bwrap mounts node from ~/bin as the binary alone, never home itself; nvm keeps its folder', () => {
  const saved = { HOME: process.env.HOME, USERPROFILE: process.env.USERPROFILE, PATH: process.env.PATH }, exe = process.execPath
  try {
    process.env.HOME = process.env.USERPROFILE = '/home/u'
    process.env.PATH = '/usr/bin'
    process.execPath = '/home/u/bin/node'
    let a = bwrapArgs('/tmp/r')
    for (const p of ['/home/u', '/home/u/bin']) assert.ok(!a.includes(p), p)
    assert.equal(a[a.indexOf('/home/u/bin/node') - 1], '--ro-bind')
    process.execPath = '/home/u/.nvm/versions/node/v22/bin/node'
    a = bwrapArgs('/tmp/r')
    assert.ok(a.includes('/home/u/.nvm/versions/node/v22'))
    assert.ok(!a.includes('/home/u/bin/node'))
  } finally {
    process.execPath = exe
    for (const [k, v] of Object.entries(saved)) if (v === undefined) delete process.env[k]; else process.env[k] = v
  }
})

test('macOS profile keeps node from mise, nodenv and n readable', () => {
  const p = profile('/private/tmp/r')
  for (const d of ['.local/share/mise', '.nodenv', 'n']) assert.ok(p.includes(`(subpath ${JSON.stringify(`${homedir()}/${d}`)})`), d)
})

test('a linked target folder is refused, never bound into the sandbox', async () => {
  const { mkdtempSync, mkdirSync, symlinkSync } = await import('node:fs')
  const { tmpdir } = await import('node:os')
  const { join, sep } = await import('node:path')
  const { runSandboxed } = await import('../src/sandbox.js')
  const { within } = await import('../src/scan.js')
  const base = mkdtempSync(join(tmpdir(), 'df-link-'))
  const outside = join(base, 'outside'); mkdirSync(outside)
  const repo = join(base, 'repo'); mkdirSync(join(repo, 'ok'), { recursive: true })
  symlinkSync(outside, join(repo, 'evil'), 'junction') // junction: no admin needed on Windows
  assert.equal(within(repo, join(repo, 'ok')), join(repo, 'ok'))
  assert.throws(() => within(repo, join(repo, 'evil')), /outside the downloaded folder/)
  assert.throws(() => within(repo, join(repo, '..', 'outside')), /outside the downloaded folder/)
  await assert.rejects(runSandboxed(join(repo, 'evil'), 'true', { backend: { name: 'none' } }), /link or not a folder/)
  for (const p of [join(repo, 'evil') + '/', join(repo, 'evil') + sep]) await assert.rejects(runSandboxed(p, 'true', { backend: { name: 'none' } }), /link or not a folder/)
  assert.throws(() => within(repo, join(repo, 'evil', 'sub')), /ENOENT|outside/)
})
