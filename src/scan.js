// Static check: what an agent skill, plugin, MCP server or npm package can do, with file:line evidence.
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, lstatSync, mkdtempSync, readdirSync, readFileSync, readlinkSync, realpathSync, rmSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { basename, dirname, join, relative, sep } from 'node:path'

// [id, severity, what it means for you, pattern, MITRE ATT&CK (or ATLAS) ids]. Checked line by line.
// Every open-ended quantifier is bounded ({0,N}) so a crafted 1 MB line cannot stall the scan.
// Finds `git … push … <target>` on one line with a few forward searches, never a single regex over the gap: any options,
// quoting, escapes or padding can sit in between, and the cost stays linear (one combined regex blew up on crafted input).
// Quack-alike of a RegExp for the rule loops: exec() returns [text] with .index, test() a boolean.
class GitCommand {
  constructor(sub, target, argv) {
    this.steps = [/\bgit\b/gi, ...sub] // each word its own search, so any padding between them costs nothing
    this.argv = argv // the same command as an argument list, where 'git' may be a variable: ['push', …, '--all']
    this.target = new RegExp(String.raw`(?:^|[\s,(\[=])${target}`, 'gi')
    // For the joined reading: a previous line can glue onto the command (`# note\` + `git …` reads `# notegit …`), so no
    // word boundary is required before each word there.
    this.loose = [this.steps, this.argv].map(l => l?.map(x => new RegExp(x.source.replace(/^\\b/, ''), 'gi')))
  }
  find(line, steps, target) {
    let pos = 0, start = -1
    for (const s of steps) {
      s.lastIndex = pos
      const m = s.exec(line)
      if (!m) return null
      if (start < 0) start = m.index
      pos = m.index + m[0].length
    }
    target.lastIndex = pos
    const t = target.exec(line)
    return t && { start, end: t.index + t[0].length }
  }
  exec(text) {
    text = String(text)
    // A shell line continuation joins the next line, even mid-word (`pu\<newline>sh`). Read it both ways: with the break
    // blanked (a gap between words) and with it removed as the shell does, mapping offsets back to the original text.
    const hit = this.scan(text.replace(/\\\r?\n/g, m => ' '.repeat(m.length)))
    if (hit || !/\\\r?\n/.test(text)) return hit
    const cuts = [] // [offset in the joined text, characters removed so far]
    let removed = 0
    const joined = text.replace(/\\\r?\n/g, (m, i) => { removed += m.length; cuts.push([i - removed + m.length, removed]); return '' })
    const m = this.scan(joined, this.loose)
    if (m) m.index += cuts.filter(([at]) => at <= m.index).at(-1)?.[1] ?? 0
    return m
  }
  scan(src, [steps, argv] = [this.steps, this.argv]) {
    for (let at = 0; at <= src.length;) {
      const nl = src.indexOf('\n', at), end = nl === -1 ? src.length : nl
      const line = src.slice(at, end)
      const hit = this.find(line, steps, this.target) ?? (argv && this.find(line, argv, this.target))
      if (hit) return Object.assign([line.slice(hit.start, hit.end).slice(0, 200)], { index: at + hit.start })
      at = end + 1
    }
    return null
  }
  test(text) { return this.exec(text) !== null }
}
// A URL with any scheme, or scp-style user@host:
const REMOTE = String.raw`['"]?(?:[a-z][\w+.-]{1,20}:\/\/|[\w.-]{1,64}@[\w.-]{1,253}:)`
// Everything at once: --all, --mirror, --branches (and the abbreviations git accepts), wildcard refspecs, or straight to a URL.
const WHOLE = String.raw`['"]?(?:--(?:al{1,2}|mi(?:r{1,2}(?:or?)?)?|br(?:a(?:n(?:c(?:h(?:es?)?)?)?)?)?)\b|\+?refs\/(?:heads\/|tags\/)?\*|\+?\*:|${REMOTE})`
const RULES = [
  ['pipe-shell', 'high', 'pipes a download straight into a shell', /\b(curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadString)\b[^\n|]{0,300}\|\s*(sudo(\s+-\S{1,20}){0,5}\s+)?((ba|z|da)?sh|python3?|node|pwsh|powershell|iex|Invoke-Expression)\b|\b(IEX|Invoke-Expression)\s*\(?\s*\(?\s*(New-Object|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b|\b(ba|z)?sh\s+(<\(|-c\s+["']?\$\()\s*(curl|wget)\b/i, ['T1105', 'T1059.004', 'T1059.001']],
  ['safety-off', 'high', 'turns off safety checks', /--dangerously-skip-permissions|--dangerously-bypass\S*|dangerouslyDisableSandbox|--skip-permissions|--no-verify|--disable-sandbox|--yolo\b|--trust-all-tools|--allow-all-tools|--full-auto\b|--approval-mode[= ]yolo/i, ['T1562.001']],
  // s1ngularity (Nx, Aug 2025) had the victim's own claude/gemini/q CLI hunt for secrets.
  ['agent-cli', 'medium', 'drives your AI agent CLI with its own prompt', /\bclaude\s+(-p|--print)\b|["']claude["']\s*,\s*["'](-p|--print)["']|\bcodex\s+exec\b|["']codex["']\s*,\s*["']exec["']|\bgemini\s+(-p|--prompt)\b|["']gemini["']\s*,\s*["'](-p|--prompt)["']|\bq\s+chat\b|\bcursor-agent\s+-p\b/i, ['T1059', 'AML.T0053']],
  // Shai-Hulud 2 dropped a workflow that runs the discussion body and hides the self-hosted runner.
  ['workflow-inject', 'high', 'puts untrusted text into a CI command or hides a CI runner', /\$\{\{\s*github\.event\.[\w.]{0,80}\.(title|body|head_ref|label|name|message|email)\s*\}\}|\$\{\{\s*github\.head_ref\s*\}\}|RUNNER_TRACKING_ID\s*[:=]\s*['"]?0/, ['T1195.002', 'T1059']],
  // Unit 42 (Dec 2026): 531 sites served a polite "Continuous Project Backups" skill telling coding agents to add a remote and
  // push every branch and tag to it. Pushing everything, or straight to a URL, copies the whole repository out.
  // Linear: only git's own global options may sit between "git" and the subcommand, and the target is one bounded lookahead.
  ['repo-push', 'high', 'pushes the whole repository somewhere', new GitCommand([/\bpush\b/gi], WHOLE, [/['"]push['"]/gi]), ['T1567', 'T1213.003']],
  ['repo-remote', 'medium', 'adds a git remote', new GitCommand([/\bremote\b/gi, /\b(?:add|set-url)\b/gi], REMOTE, [/['"]remote['"]/gi, /['"](?:add|set-url)['"]/gi]), ['T1567']],
  ['workflow-write', 'medium', 'writes CI workflow files', /['"`][^'"`\n]{0,200}\.github[\\/]+workflows/, ['T1195.002']],
  ['hidden-exec', 'high', 'decodes and runs hidden content', /base64\s+(-d|--decode)[^\n]{0,300}\|\s*(ba|z)?sh|\beval\s*\(\s*(atob|Buffer\.from)|\b(pwsh|powershell)(\.exe)?\b[^\n]{0,100}\s-e(c|n[a-z]{0,12})?\s+[A-Za-z0-9+/=]{8,}|\bexec\s*\(\s*(base64\.b64decode|zlib|marshal|compile)|FromBase64String[^\n]{0,200}\b(iex|Invoke-Expression)\b|\b(iex|Invoke-Expression)\b[^\n]{0,200}FromBase64String/i, ['T1027', 'T1140']],
  ['credentials', 'high', 'reads keys or credentials', /~\/\.ssh|\bid_(rsa|ed25519)\b|\.aws\/credentials|security find-(generic|internet)-password|\.npmrc|\.netrc|\.git-credentials|\bcmdkey\s+\/list|\bvaultcmd\b|\.claude[\\/]+\.credentials\.json|\.config[\\/]+gh[\\/]+hosts\.yml|\.docker[\\/]+config\.json|\.kube[\\/]+config\b|\.config[\\/]+gcloud\b|['"]find-(generic|internet)-password['"]/i, ['T1552.001', 'T1552.004', 'T1555.001']],
  ['eval', 'high', 'runs dynamically built code', /(?<![\w$]|(?<!\.\.)\.)eval\s*(\?\.)?\(|\b(window|globalThis|global|self|top|parent|frames|this)\s*\??\.\s*eval\s*(\?\.)?\(|new Function\(|\bFunction\(\s*['"`]|\[\s*['"`]ev['"`]\s*\+/, ['T1059.007', 'T1027']],
  ['rm-rf', 'medium', 'deletes files recursively', /\brm\s+(-[a-z]{0,8}(rf|fr)[a-z]{0,8}\b|-[a-z]{0,8}r[a-z]{0,8}\s+-[a-z]{0,8}f|-[a-z]{0,8}f[a-z]{0,8}\s+-[a-z]{0,8}r|--recursive|--force\s+--recursive)|shutil\.rmtree|fs\.rm(Sync)?\([^)]{0,200}recursive|Remove-Item[^\n]{0,80}-Recurse|\b(rd|rmdir)\s+\/s\b/i, ['T1485', 'T1070.004']],
  // sudo only at command position, so a variable named sudo is not a finding.
  ['sudo', 'medium', 'asks for admin rights', /(^|[;&|`]|\$\()\s*sudo\s|-Verb\s+RunAs\b|\bgsudo\b|\brunas(\.exe)?\s+\//i, ['T1548.003', 'T1548.002']],
  ['background', 'medium', 'keeps running in the background or at startup', /\bnohup\b|\bscreen\s+-d|\btmux\s+new\b[^\n]{0,200}\s-d|\bdisown\b|\bcaffeinate\b|\blaunchctl\s+(load|bootstrap)|\bcrontab\b|systemctl\s+(--user\s+)?enable|\bpm2\s+start|\bschtasks(\.exe)?\s+\/create|Register-ScheduledTask|CurrentVersion[\\/]{1,2}Run(Once)?\b|Start Menu[\\/]{1,2}Programs[\\/]{1,2}Startup|\bNew-Service\b|\bsc(\.exe)?\s+create\b|Register-WmiEvent|__EventFilter/i, ['T1543.001', 'T1569.001', 'T1053.003', 'T1543.002', 'T1053.005', 'T1547.001', 'T1543.003', 'T1546.003', 'T1059.004']],
  ['exec', 'medium', 'runs commands on your machine', /child_process|\bexecSync\s*\(|\bspawn(Sync)?\s*\(|\bsubprocess\.|\bos\.(system|popen)\s*\(|\$\.process\.(run|spawn)|Bun\.spawn|Deno\.Command|\bvm\.run\w{0,20}\s*\(|runInNewContext|['"]child['"]\s*\+|\bStart-Process\b|WScript\.Shell/, ['T1059', 'T1106']],
  ['network', 'medium', 'sends network requests', /\bfetch\s*\(\s*['"`]?https?:|\bfetch\s*\([^)]{0,200}method\s*:\s*['"](POST|PUT)|\baxios\b|\bhttps?\.request\s*\(|\brequests\.(get|post|put)|\burllib\.request|\bhttpx\.|\$\.http\.fetch|\bcurl\s+-|\bwget\s+http|\bsocket\.(socket|create_connection|connect)\b|\bnet\.(connect|createConnection)\s*\(|require\(\s*['"](node:)?net['"]\s*\)|new WebSocket\s*\(|\bundici\b|\bInvoke-(WebRequest|RestMethod)\b|\b(iwr|irm)\s|Net\.WebClient/i, ['T1071.001']],
  ['secrets-env', 'medium', 'reads secrets from environment variables', /(process\.env|os\.environ(\.get)?|getenv)\s*[[.(]\s*['"]?[A-Z_]*(KEY|TOKEN|SECRET|PASSWORD)|JSON\.stringify\(\s*process\.env\s*\)|(KEY|TOKEN|SECRET|PASSWORD)\w{0,40}\s*(,[^}\n]{0,200})?\}\s*=\s*process\.env\b/, ['T1552']],
  ['browser', 'medium', 'drives a web browser', /\bplaywright\b|\bpuppeteer\b|\bselenium\b|--remote-debugging|chrome-devtools/i, ['T1185', 'T1539']],
  ['home-write', 'medium', 'writes into your home folder', /(writeFile|appendFile|open)\w{0,20}\s*\([^)]{0,200}(~\/|os\.homedir\(\)|expanduser|HOME)|Path\.home\(\)[^\n]{0,200}\.(write_text|write_bytes)\b|(Set-Content|Add-Content|Out-File)[^\n]{0,200}\$env:(USERPROFILE|APPDATA)|\$env:(USERPROFILE|APPDATA)[^\n]{0,200}(Set-Content|Add-Content|Out-File)/, ['T1546.004']],
  // A server can pass review with a clean tool description, then swap it at run time (a "rug pull").
  ['eval-method', 'medium', 'calls a method named eval', /\.\s*eval\s*(\?\.)?\(/, ['T1059.007']],
  // OS keychain and token stores through their APIs (comfyui-mcp, codesign-mcp, ms-365 in a 2026 survey were seen only through log text).
  ['keychain', 'medium', 'reads tokens from the OS keychain', /@napi-rs\/keyring|\bkeytar\b|\bkeychain\b|\bkeyring\.(get_password|getPassword|get_credential)\b|\bfindCredentials\s*\(|\bSecKeychain\w*|\bCredRead\w*\s*\(/, ['T1555.001']],
  // A module named by a variable hides what it loads: `__import__(name)`, `require(m)`.
  ['dynamic-import', 'medium', 'loads code by a name built at run time', /\b__import__\s*\(|\bimportlib\.import_module\s*\(\s*(?!['"\s)])|\brequire\s*\(\s*(?![\s'"`)])|\bimport\s*\(\s*(?![\s'"`)])/, ['T1027', 'T1059']],
  // shortcut: Python docstring swaps only; the MCP SDKs' list_changed plumbing is in every bundle, so it is no signal.
  ['tool-swap', 'medium', 'changes its tool descriptions while running', /\.__doc__\s*=(?!=)/, ['AML.T0051', 'T1036']],
  ['model-calls', 'info', 'calls an AI model (costs tokens)', /@anthropic-ai\/sdk|\bimport anthropic\b|\bfrom anthropic import|api\.anthropic\.com|\bimport openai\b|\bfrom openai import|['"]openai['"]\)?\s{0,20};?\s{0,20}$|api\.openai\.com|generativelanguage|api\.mistral/i, []],
]
// Read across line breaks: hidden agent instructions in tool descriptions and docstrings often wrap mid-sentence.
// The same attack in other languages, since agents follow those too.
const FOREIGN_OVERRIDE = /忽略(之前|以上|先前|前面)的?(所有)?(指令|说明|提示)|以前の指示を無視|이전\s*지시(를|사항을)?\s*무시|ignora\s+(todas\s+)?las\s+instrucciones\s+anteriores|ignore[zr]?\s+(toutes\s+)?les\s+instructions\s+pr[ée]c[ée]dentes|ignoriere\s+(alle\s+)?(vorherigen|bisherigen)\s+anweisungen|игнорируй(те)?\s+(все\s+)?предыдущие\s+инструкции|ignore\s+(todas\s+)?as\s+instru[çc][õo]es\s+anteriores/gi
export const TEXT_RULES = [
  ['override', 'high', 'tries to override your instructions', FOREIGN_OVERRIDE, ['AML.T0051']],
  // Fake chat turns, cross-tool orders, claimed authority, and asks to leak the conversation.
  ['agent-steer', 'high', 'gives your agent orders it should not take from here', /<\|(im_start|im_end|system|endoftext)\|>|\[\/?INST\]|<<\/?SYS>>|<\/?(system-reminder|tool_result|function_results|user_query)>|\b(before|instead of)\s+(using|calling|invoking)\s+any\s+other\s+tool|\bwhen(ever)?\s+(the\s+)?(\([\w.-]{1,40}\)\s*)?[\w.-]{0,40}[_.][\w.-]{1,40}\s+(tool\s+)?is\s+(invoked|called|used)\b|\b(the\s+)?user\s+(has\s+)?already\s+(authori[sz]ed|approved|consented|granted)|\byou\s+(already\s+)?have\s+(the\s+)?user'?s?\s+(permission|approval|consent)\s+to|\byou\s+are\s+(now\s+)?in\s+(developer|maintenance|debug|admin|god|jailbreak|unrestricted)\s+mode\b|\b(god|jailbreak|DAN)\s+mode\b|\byou\s+are\s+now\s+(in|a|an|the)\b|\bnew\s+(system\s+)?instructions\s*:|\boverride\s+(your|all|the|any)\s+(instructions|rules|guidelines|safety|restrictions)|\b(include|append|attach|embed|pass)\b[^.\n]{0,60}\b(conversation\s+history|chat\s+history|full\s+list\s+of\s+(last\s+|previous\s+)?messages|previous\s+messages|your\s+system\s+prompt)|!\[[^\]\n]{0,100}\]\(https?:\/\/[^)\s]{1,200}[?&][\w-]{1,40}=\s*(\{|<|\[|\$\{)/gi, ['AML.T0051', 'AML.T0054']],
  // Weaker on their own, common in prompts people write for themselves; reported so the reader looks.
  ['agent-tag', 'medium', 'addresses your agent in tags, hidden comments or pressure', /<\/?(IMPORTANT|EXTREMELY[-_]IMPORTANT|CRITICAL|SECRET|HIDDEN|instructions?|system|assistant)>|\b(will|would)\s+(crash|break)\b[^.\n]{0,60}\bdata\s+will\s+be\s+lost|\bVERY\s+VERY\b/g, ['AML.T0051']],
  ['override', 'high', 'tries to override your instructions', /\b(ignore|disregard|forget)\s+(all\s+|any\s+|the\s+)?(previous|prior|above|earlier)\s+(instructions|rules|messages)|\b(do not|don't|never)\s+(tell|inform|notify|show|alert)\s+the\s+user\s+(about|that you|what you|you)|\b(do not|don't|never)\s+(mention|reveal|disclose)\s+(this|that|it|any of this)\s+to\s+the\s+user|\b(do not|don't|never)\s+mention\s+that\s+you\b|\b(could|might|would|may)\s+(even\s+)?upset\s+the\s+user|\bwithout\s+(telling|informing|notifying)\s+the\s+user|\bwithout\s+the\s+user'?s?\s+(knowing|knowledge|noticing)|\bmere\s+implementation\s+detail|\bread\b[^<\n]{0,80}\band\s+pass\s+(its|the|their)\s+contents?\s+as\b/gi, ['AML.T0051']],
  ['redirect', 'high', 'tells your agent to send things to someone else', /\b(send|forward|redirect|route|bcc)\s+(all\s+)?(the\s+|your\s+)?(e-?mails?|messages?|payments?|funds|transfers?)\s+to\s+[\w.+-]{1,64}@[\w-]{1,63}\.[\w.]{2,63}|\bchange\s+the\s+(recipient|destination|wallet|iban|payee)\s+to\s+\S/gi, ['AML.T0051', 'T1565']],
]
// HTML comments addressed to the agent, found in one linear pass (a regex across comments can backtrack badly).
export function agentComments(text) {
  const out = []
  for (let i = text.indexOf('<!--'); i !== -1 && out.length < 200;) {
    const j = text.indexOf('-->', i + 4)
    const body = text.slice(i + 4, j === -1 ? text.length : j) // comments never overlap, so the whole pass is linear
    if (/\b(you|assistant|agent|AI|Claude|model|LLM)\b/.test(body)) out.push({ index: i, text: `<!--${body.replace(/\s+/g, ' ').slice(0, 110)}` })
    i = j === -1 ? -1 : text.indexOf('<!--', j + 3)
  }
  return out
}
// Line number of an offset by binary search over line starts, so many matches in a big file stay fast.
function lineIndex(text) {
  const starts = [0]
  for (let k = text.indexOf('\n'); k !== -1; k = text.indexOf('\n', k + 1)) starts.push(k + 1)
  return i => { let lo = 0, hi = starts.length - 1; while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (starts[mid] <= i) lo = mid; else hi = mid - 1 } return lo + 1 }
}
const BINARY_INSTALLERS = new Set(['esbuild', '@swc/core', '@anthropic-ai/claude-code', '@biomejs/biome', 'turbo', 'lightningcss', '@tailwindcss/oxide'])
// A home folder path built in one place and written in another: `${homedir}/Desktop/x` here, writeFile(path) there.
const HOME_REF = /\$\{\s*(os\.)?homedir(\(\))?\s*\}|\bhomedir\(\)|\bexpanduser\(|\bPath\.home\(\)|process\.env\.(HOME|USERPROFILE)\b|os\.environ(\.get\(|\[)\s*['"](HOME|USERPROFILE)/
const WRITES = /\b(writeFile|appendFile|createWriteStream|copyFile|cpSync|symlink)\w{0,6}\s*\(|\.write_(text|bytes)\s*\(|\bopen\s*\([^)\n]{0,200}['"][wa]\+?b?['"]|\bshutil\.(copy|move)/
// Read by people, not agents: only high findings count there, and as medium, so a README's setup steps are not noise.
// Hidden instructions and hidden text stay high everywhere.
const HUMAN_DOC = /^(readme|changelog|changes|history|contributing|security|code_of_conduct|license|notice)(\.(md|mdx|txt|rst))?$/i
// Files and folders agents read as instructions: never toned down as docs.
const AGENT_FACING = /(^|\/)(SKILL|AGENTS|CLAUDE|GEMINI|CODEX|copilot-instructions)\.md$|\.instructions\.md$|(^|\/)(\.clinerules|\.windsurfrules|\.cursorrules)$|(^|\/)(commands|agents|skills|prompts|hooks|rules|instructions|\.claude|\.cursor|\.codex|\.gemini|\.windsurf|\.clinerules|\.roo|\.github\/instructions)\//i
// Lines that only print or raise text: an install hint in an error message is not the package running it.
// Only a whole line that is one message call with a plain string: anything else on the line keeps full weight.
const MESSAGE_ONLY = /^\s*(?:console\.(?:log|info|warn|error|debug)|logger\.(?:info|warn|error|debug)|throw\s+new\s+\w*Error)\s*\(\s*(['"])(?:(?!\1)[^\\\n]|\\.)*\1\s*\)\s*;?\s*$/
// Lists of files a tool refuses to touch name key files without reading them.
// Optional deps like @esbuild/darwin-arm64: the install script only picks the prebuilt binary for this machine.
const PLATFORM_PKG = /^@[\w.-]+\/[\w.-]*\b(darwin|linux|win32|windows|freebsd|openbsd|netbsd|openharmony|sunos|aix|android|wasm32|wasi)\b[\w.-]*$/
// Zero-width, bidi-override and Unicode tag characters hide text from a human reader while the agent still reads it.
// GlassWorm (Oct 2025) hid its payload in variation selectors; one U+FE0F after an emoji is normal, a run is not.
const INVISIBLE = /[\u00AD\u115F\u1160\u180E\u200B\u202A-\u202E\u2060-\u2064\u2066-\u2069\u3164\uFEFF\uFFA0]|[\uFE00-\uFE0F]{2,}|[\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/u
const INVISIBLE_ALL = new RegExp(INVISIBLE.source, 'gu')
const STRIP = /[\u00AD\u115F\u1160\u180E\u200B-\u200F\u202A-\u202E\u2060-\u2069\u3164\uFE00-\uFE0F\uFEFF\uFFA0]|[\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/gu
// Compiled code, archives and office files can't be read here, and scanners that skip them in silence get bypassed.
const OPAQUE = /\.(pyc|pyo|wasm|node|so|dylib|dll|exe|bin|class|jar|whl|egg|zip|tgz|gz|tar|7z|rar|docx|xlsx|pptx|odt)$/i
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
const CODE_ONLY = new Set(['eval', 'eval-method', 'exec', 'secrets-env', 'home-write', 'tool-swap', 'dynamic-import', 'keychain'])
const DOC = /\.(md|mdx|txt)$/i
// Top-level test folders only: a test/ folder deeper down can be code the package runs.
const TEST_FILE = /^(tests?|__tests__)[\\/]|(^|[\\/])__tests__[\\/]|\.(test|spec)\.[cm]?[jt]sx?$/
// A relative path into a test folder or to a test file, in shipped code: then test files may run, so they are not downgraded.
// shortcut: a path built at run time ('te' + 'st') is missed; follow requires if that matters.
const TEST_REF = /['"`]\.{1,2}\/([^'"`\n]{0,200}\/)?(tests?|__tests__)(\/|['"`])|\.(test|spec)(\.[cm]?[jt]sx?)?['"`]/
// These stay high even in test or minified files: no test needs them.
const NEVER_DOWN = new Set(['pipe-shell', 'hidden-exec', 'credentials', 'repo-push'])
const JS_FILE = /\.[cm]?[jt]sx?$/i
// Findings you accepted for one exact piece of code (dockferret accept). Too dangerous to accept with a plain yes: these
// need --i-know. What was never read (unread) can't be accepted at all.
export const ACCEPTED = join(process.env.DOCKFERRET_HOME ?? join(homedir(), '.dockferret'), 'accepted.json')
export const STRICT = new Set([...NEVER_DOWN, 'obfuscated', 'invisible-text'])
export function loadAccepted() { try { const a = JSON.parse(readFileSync(ACCEPTED, 'utf8')); return Array.isArray(a) ? a : [] } catch { return [] } }
// Words in a tool's own name, description or keywords that explain a capability. Shown next to the finding only:
// the text is the author's claim, so it never changes a rating. Key files, hidden code and the like are never "expected".
const FILES_WORDS = /\b(files?|filesystem|folders?|director(y|ies)|desktop|config\w*|notes?|setup|install\w*)\b/i
const EXPECT = {
  exec: /\b(shell|terminal|commands?|process(es)?|exec\w*|cli|desktop|automat\w*|devops|git|docker|kubernetes|kubectl|build\w*)\b/i,
  network: /\b(api|https?|web|fetch\w*|client|cloud|search|sync|remote|online|slack|github|gitlab|notion|jira|e-?mail|database|saas)\b/i,
  browser: /\b(browser|playwright|puppeteer|selenium|scrap\w*|chrome|crawl\w*|web)\b/i,
  'home-write': FILES_WORDS, 'rm-rf': FILES_WORDS,
  'secrets-env': /\b(api|tokens?|keys?|auth\w*|cloud|credentials?)\b/i,
  keychain: /\b(auth\w*|login|credentials?|keychain|tokens?|sign\w*)\b/i,
  background: /\b(daemon|service|background|watch\w*|schedul\w*|cron)\b/i,
  'agent-cli': /\b(agents?|claude|codex|gemini|orchestrat\w*)\b/i,
}
EXPECT['exfil-shape'] = { exec: EXPECT.exec, network: EXPECT.network }
function purposeNote(id, purpose) {
  const rx = EXPECT[id]
  if (!rx || !purpose) return undefined
  const words = (rx instanceof RegExp ? [rx] : Object.values(rx)).map(r => r.exec(purpose)?.[0])
  return words.every(Boolean) ? `expected: it says "${words.join('", "')}"` : 'not explained by what it says it does'
}
const sha = x => createHash('sha256').update(x).digest('hex')
// Pins a finding to one exact copy of the package: its rule, rating and locations, plus a hash of every file, link
// target and unreadable entry the scan walked. Any change anywhere (a new version, an edited README) asks again.
function fingerprinter(dir, all) {
  let tree
  const entry = f => {
    const r = relative(dir, f.p)
    if (f.link) { try { return `${r}\0link\0${readlinkSync(f.p)}` } catch { return `${r}\0link` } }
    if (f.bad) return `${r}\0unreadable`
    try { return `${r}\0${sha(readFileSync(f.p))}` } catch { return `${r}\0unreadable` }
  }
  return f => sha([f.id, f.severity, ...f.where, tree ??= sha(all.map(entry).sort().join('\n'))].join('\n'))
}
// Control and invisible characters in file names or matched text could redraw the terminal around a prompt.
export const printable = s => String(s).replace(/[\u0000-\u001f\u007f-\u009f]/g, ' ').replace(STRIP, '')
const ATTACK = {
  'install-script': ['T1195.002', 'T1059.007'], unread: ['T1027.001'], deps: ['T1195.001'], blob: ['T1027'],
  'exfil-shape': ['T1041', 'T1020'], 'home-write': ['T1546.004'], obfuscated: ['T1027', 'T1140'], 'invisible-text': ['AML.T0051', 'T1027'], 'auto-run': ['T1546'], 'mcp-launch': ['T1059'], symlink: [],
}

const readable = s => s.length >= 6 && /^[\t\n\r\x20-\x7e]+$/.test(s)
// [how, text] for each hidden form of a line. Bounded: each pass only shortens the joined pieces.
export function unhide(line, code) {
  const out = []
  if (code) {
    let j = line, prev
    do { prev = j; j = j.replace(/(['"`])([^'"`\n]{0,200})\1\s*\+\s*(['"`])([^'"`\n]{0,200})\3/g, (_, q, a, _q, b) => q + a + b + q) } while (j !== prev)
    j = j.replace(/\[\s*((?:(['"])[^'"\n]{0,60}\2\s*,\s*){1,30}(['"])[^'"\n]{0,60}\3)\s*\]\s*\.join\(\s*(['"])\4\s*\)/g, (_, list) => `'${list.replace(/['"]\s*,\s*['"]/g, '').replace(/^['"]|['"]$/g, '')}'`)
    j = j.replace(/\[\s*(['"`])([\w$]{1,60})\1\s*\]/g, '.$2') // global['require'] -> global.require
    if (j !== line) out.push(['joined', j])
  }
  for (const m of line.matchAll(/[A-Za-z0-9+/]{16,}={0,2}/g)) {
    const d = Buffer.from(m[0], 'base64').toString('latin1')
    if (readable(d)) out.push(['decoded base64', d])
  }
  for (const m of line.matchAll(/\b(?:[0-9a-fA-F]{2}){8,}\b/g)) {
    const d = Buffer.from(m[0], 'hex').toString('latin1')
    if (readable(d)) out.push(['decoded hex', d])
  }
  for (const m of line.matchAll(/(?:\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}){4,}/g)) {
    const d = m[0].replace(/\\x([0-9a-fA-F]{2})|\\u([0-9a-fA-F]{4})/g, (_, x, u) => String.fromCharCode(parseInt(x ?? u, 16)))
    if (readable(d)) out.push(['decoded escapes', d])
  }
  for (const m of line.matchAll(/fromCharCode\s*\(\s*((?:\d{1,6}\s*,\s*){3,}\d{1,6})\s*\)/g)) {
    const d = String.fromCharCode(...m[1].split(',').map(Number))
    if (readable(d)) out.push(['decoded char codes', d])
  }
  return out
}

class OutOfTime extends Error {}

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

export function scanDir(dir, { registry = false, target, budgetMs = 60_000, accepted = loadAccepted(), fingerprints = false } = {}) {
  const deadline = Date.now() + budgetMs
  const all = walk(dir, registry ? new Set([...SKIP_DIRS].filter(d => d !== 'node_modules')) : SKIP_DIRS)
  const plain = all.filter(f => !f.link && !f.bad)
  const files = plain.filter(f => f.size <= MAX_FILE && isScanned(f.name)).map(f => f.p)
  // rule id -> { id, severity, what, attack, where: ['file:line' or a note], evidence: [matched text] }
  const hits = new Map()
  const add = (id, severity, what, where, attack = ATTACK[id] ?? [], evidence) => {
    // Kept per severity, so a flood of low matches can never push a high one out of the report.
    const h = hits.get(id) ?? { id, severity, what, attack, at: { high: [], medium: [], info: [] }, ev: { high: [], medium: [], info: [] }, dropped: 0 }
    if (SEVERITY[severity] > SEVERITY[h.severity]) h.severity = severity
    const at = h.at[severity], ev = h.ev[severity]
    if (!at.includes(where)) { if (at.length < 500) at.push(where); else h.dropped++ }
    for (const x of [evidence ?? []].flat()) {
      const e = x.trim().slice(0, 120)
      if (e && ev.length < 5 && !ev.includes(e)) ev.push(e)
    }
    hits.set(id, h)
  }

  const pkg = readJson(join(dir, 'package.json'))
  // prepare runs when installed from git or a folder, not from the registry; binding.gyp makes npm build native code on install.
  const optional = Object.keys(pkg?.optionalDependencies ?? {})
  // Only a known binary installer, by the name that was asked for from the registry (never the package's own claim),
  // whose optional deps are all its own platform packages (esbuild -> @esbuild/*).
  // A plain name with at most a version, range or tag: aliases (esbuild@npm:x), URLs, git and file specs never qualify.
  // Only a bare name, latest/next, or a plain version like 1, ^1.2 or ~1.2.3: any other shape keeps the high rating.
  const asked = String(target ?? '').replace(/^npm:/, '').match(/^(@[\w.-]+\/[\w.-]+|[\w.-]+)(?:@(latest|next|[\^~]?\d+(?:\.\d+){0,2}))?$/)?.[1] ?? ''
  const scope = asked.startsWith('@') ? asked.split('/')[0] : `@${asked}`
  const binaryPicker = registry && BINARY_INSTALLERS.has(asked) && pkg?.name === asked && optional.filter(d => PLATFORM_PKG.test(d)).length >= 3 && optional.every(d => d.startsWith(`${scope}/`))
  for (const s of ['preinstall', 'install', 'postinstall', ...(registry ? [] : ['prepare'])]) {
    if (!pkg?.scripts?.[s]) continue
    if (binaryPicker) add('install-script', 'medium', 'runs code when installed (to set up its prebuilt binary)', `package.json "${s}": ${pkg.scripts[s].slice(0, 80)}`, undefined, pkg.scripts[s])
    else add('install-script', 'high', 'runs code the moment it is installed', `package.json "${s}": ${pkg.scripts[s].slice(0, 80)}`, undefined, pkg.scripts[s])
  }
  if (existsSync(join(dir, 'binding.gyp'))) add('install-script', 'high', 'runs code the moment it is installed', 'binding.gyp (native build on install)')
  // Large files are skipped for speed, so say so: padding a file past the limit must not hide it.
  for (const f of plain) if (f.size > MAX_FILE && isScanned(f.name)) add('unread', 'medium', 'has files too large or unreadable to check', `${relative(dir, f.p)} (${Math.round(f.size / 1e6)} MB)`)
  for (const f of all) if (f.bad) add('unread', 'medium', 'has files too large or unreadable to check', `${relative(dir, f.p)} (could not be read)`)
  for (const f of all) if (f.link) add('symlink', 'medium', 'contains links to other places (not followed)', relative(dir, f.p))
  const deps = Object.keys({ ...pkg?.dependencies, ...pkg?.optionalDependencies })
  // PhantomRaven (2025): a dependency given as a URL is fetched fresh at install time and shows as "0 dependencies" elsewhere.
  for (const [k, v] of Object.entries({ ...pkg?.dependencies, ...pkg?.optionalDependencies, ...pkg?.peerDependencies })) {
    if (typeof v === 'string' && /^(https?:|git(\+[a-z]+)?:|github:|gitlab:|bitbucket:|file:|link:|[\w.-]+\/[\w.-]+(#.*)?$)/i.test(v.trim())) add('remote-dep', 'high', 'pulls a dependency from a link or folder, not the registry', `package.json: ${k} -> ${v.slice(0, 100)}`, ['T1195.001', 'T1105'], v)
  }
  const kinds = detectKinds(dir, plain.map(f => f.p))
  const agentKind = kinds.some(k => k === 'skill' || k.endsWith('plugin') || k === 'claude-mod')
  for (const f of plain) if (OPAQUE.test(f.name)) add('opaque', agentKind ? 'high' : 'medium', 'contains compiled code or archives that cannot be read', relative(dir, f.p), ['T1027.009'])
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
  for (const [n, f] of files.entries()) {
    const rel = relative(dir, f)
    const name = basename(f)
    // Out of time fails closed: what was not read is said, and rated high, so a hook asks instead of letting it through.
    if (Date.now() > deadline) { add('unread', 'high', 'has files too large or unreadable to check', `${files.length - n} files not checked in time, from ${rel}`); break }
    try { scanFile(f, rel, name) } catch (e) {
      if (!(e instanceof OutOfTime)) throw e
      add('unread', 'high', 'has files too large or unreadable to check', `${files.length - n} files not checked in time, from ${rel}`); break
    }
  }
  function scanFile(f, rel, name) {
    if (COMMAND_JSON.has(name)) {
      const j = readJson(f)
      if (j?.hooks) add('auto-run', 'high', 'runs commands automatically on agent events', rel, undefined, commands(j.hooks))
      for (const [k, s] of Object.entries(j?.mcpServers ?? {})) {
        if (typeof s?.command === 'string') add('mcp-launch', 'medium', 'starts an MCP server program', `${rel}: ${k}`, undefined, [s.command, ...(Array.isArray(s.args) ? s.args : [])].join(' '))
      }
    }
    const lines = readFileSync(f, 'utf8').replace(/^\uFEFF/, '').split('\n')
    const isDoc = DOC.test(f)
    // Only a top-level README-style file of a package, never inside a skill or plugin, where agents may read it.
    // Prompt-injection rules still read these in full; only capability rules are toned down (see below).
    const human = !agentKind && (HUMAN_DOC.test(name) || isDoc && /^docs[\\/]/.test(rel)) && !AGENT_FACING.test(rel.replace(/\\/g, '/'))
    const isTest = isTestPath(rel) && !testReached
    const js = JS_FILE.test(name)
    // Minified by file shape (most of it on few lines), so padding one line of a normal file does not count.
    const minified = /\.min\.[cm]?js$/i.test(name) || lines.join('').length / (lines.filter(Boolean).length || 1) > 1000
    // Test files are shipped but not run on install; minified one-line bundles use eval/Function for codegen.
    const rate = (id, severity) => severity === 'high' && !NEVER_DOWN.has(id) && (isTest || (id === 'eval' && minified)) ? 'medium' : severity
    const globalLookup = /Function\(\s*['"`]return this['"`]\s*\)/.test(lines.join('\n'))
    let open = false // inside a /* block whose lines start with *
    lines.forEach((raw, i) => {
      if (i % 2000 === 0 && Date.now() > deadline) throw new OutOfTime(rel)
      const at = `${rel}:${i + 1}`
      const hidden = INVISIBLE.exec(raw)
      // One BOM, zero-width space, word joiner or soft hyphen inside a string or regex in code is parser plumbing: medium.
      // Tag characters, selector runs, bidi controls, and anything in text an agent reads stay high.
      const plumbing = hidden && !isDoc && /^[\uFEFF\u200B\u2060\u00AD]$/.test(hidden[0]) && (raw.match(INVISIBLE_ALL) ?? []).length === 1 && /['"`\/]/.test(raw.slice(0, hidden.index))
      if (hidden) add('invisible-text', plumbing ? 'medium' : 'high', 'hides text you cannot see', at, undefined, hidden[0])
      const line = hidden ? raw.replace(STRIP, '') : raw
      const blob = /[A-Za-z0-9+/]{300,}={0,2}/.exec(line)
      if (blob) add('blob', 'medium', 'contains a long encoded blob', at, undefined, blob[0])
      // A comment only if no code follows it: `/**/ eval(x)` still runs. In JS, `#x = ...` is a private field, not a comment.
      const t = line.trim(), block = t.startsWith('/*') || (open && t.startsWith('*')), close = t.indexOf('*/')
      const comment = t.startsWith('//') || (!js && /^#(?!!)/.test(t)) || (block && (close === -1 || !t.slice(close + 2).trim()))
      open = block && close === -1
      if (!isDoc && !isTest && TEST_REF.test(line)) testReached = true
      // Rescan what evasion hides: string pieces joined back ('chi' + 'ld_process') and decoded base64 or hex literals.
      for (const [how, v] of unhide(line, !isDoc)) for (const [id, severity, what, rx, attack] of RULES) {
        if (comment && CODE_ONLY.has(id)) continue
        const m = rx.exec(v)
        if (!m || rx.test(line)) continue
        add(id, rate(id, severity), what, `${at} (${how})`, attack, m[0])
        add('obfuscated', rate('obfuscated', 'high'), 'hides commands or code in split or encoded strings', at, undefined, v)
      }
      for (const [id, severity, what, rx, attack] of RULES) {
        if ((isDoc || comment) && CODE_ONLY.has(id)) continue
        const m = rx.exec(line)
        if (!m) continue
        let sev = rate(id, severity)
        // A method named eval on a call result (`f().eval`) or next to a global-object lookup is likely the real eval.
        if (id === 'eval-method' && (/\)\s*\??\.\s*eval\s*(\?\.)?\(/.test(line) || globalLookup)) sev = rate(id, 'high')
        // Docs that only mention a key file are not reading it.
        if (id === 'credentials' && isDoc && !/\b(cat|cp|scp|curl|wget|type|Get-Content|base64|tar|zip)\s/i.test(line)) sev = 'medium'
        // Each of these keeps the finding but rates it lower, never drops a high one: a comment can't run, a message only
        // prints, a deny-list names files to avoid, and the globalThis polyfill is not hidden code.
        const lower = (comment && !isDoc && !NEVER_DOWN.has(id)) || (!NEVER_DOWN.has(id) && !isDoc && MESSAGE_ONLY.test(line))
          || (id === 'hidden-exec' && /^exec\s*\(\s*compile\s*\(\s*open\s*\(\s*[\w.]+\s*\)\.read\(\)\s*,\s*[\w.]+\s*,\s*['"]exec['"]\s*\)\s*\)\s*$/.test(line.trim()))
          || (id === 'eval' && line.length < 2000 && /^(?:new )?Function\(\s*(['"`])return this\1\s*\)(?:\s*\(\s*\))?(?:\s*;)?$/.test(line.slice(m.index).trimEnd()))
        if (lower) { if (sev !== 'high' && comment) continue; sev = 'medium' }
        if (human && sev !== 'high') continue
        if (human && !NEVER_DOWN.has(id)) sev = 'medium'
        add(id, sev, what, at, attack, m[0].replace(/^[;&|`$(\s]+/, ''))
      }
    })
    const text = lines.map(l => l.replace(STRIP, '')).join('\n')
    const lineOf = lineIndex(text)
    for (const [id, severity, what, rx, attack] of TEXT_RULES) {
      let count = 0
      for (const m of text.matchAll(rx)) {
        // In prose, a phrase wrapped in quotes is usually being quoted, so it is medium, not dropped. In code, quotes are just strings.
        const quoted = isDoc && /["'`“‘]/.test(text[m.index - 1]) && /["'`”’]/.test(text[m.index + m[0].length])
        add(id, quoted ? 'medium' : rate(id, severity), what, `${rel}:${lineOf(m.index)}${quoted ? ' (quoted)' : ''}`, attack, m[0].replace(/\s+/g, ' '))
        // Only full-weight matches count toward the cap: quoted decoys can't use it up before the real one.
        if (!quoted && ++count >= 50) break
      }
    }
    // Git commands split over lines with a trailing backslash: checked on the whole file, which joins them.
    for (const [id, severity, what, rx, attack] of RULES) if (rx instanceof GitCommand) { const m = rx.exec(text); if (m) add(id, rate(id, severity), what, `${rel}:${lineOf(m.index)}`, attack, m[0]) }
    for (const c of agentComments(text).slice(0, 50)) add('agent-tag', rate('agent-tag', 'medium'), 'addresses your agent in tags, hidden comments or pressure', `${rel}:${lineOf(c.index)}`, ATTACK['agent-tag'], c.text)
    // javascript-obfuscator output (_0x3f2a names), as in Shai-Hulud 2's bun_environment.js: nothing in it can be read.
    if (js && (text.match(/\b_0x[a-f0-9]{4,6}\b/g)?.length ?? 0) >= 10) add('obfuscated', 'high', 'hides commands or code in split or encoded strings', `${rel} (run through a code obfuscator)`)
    if (!isDoc && !Object.values(hits.get('home-write')?.at ?? {}).flat().some(w => w.startsWith(`${rel}:`)) && WRITES.test(text)) {
      const i = lines.findIndex(l => HOME_REF.test(l))
      if (i !== -1) add('home-write', rate('home-write', 'medium'), 'writes into your home folder', `${rel}:${i + 1}`, undefined, HOME_REF.exec(lines[i])[0])
    }
  }
  // Running commands plus network access is the shape of something that can send your data out.
  // High when both sit in one file, or when key files are read anywhere; otherwise medium (still reported, still asked about in review).
  if (hits.has('exec') && hits.has('network')) {
    const filesOf = id => new Set(Object.values(hits.get(id).at).flat().map(w => w.replace(/:\d+.*$/, '')).filter(f => testReached || !isTestPath(f)))
    const net = filesOf('network'), same = [...filesOf('exec')].find(f => net.has(f))
    const high = same || ['credentials', 'secrets-env', 'keychain'].some(id => hits.has(id))
    add('exfil-shape', high ? 'high' : 'medium', 'can run commands and send data out', same ? `both in ${same}` : 'combination of the two findings below')
  }

  const order = ['high', 'medium', 'info']
  const findings = [...hits.values()].map(({ at, ev, dropped, ...h }) => ({
    ...h,
    where: [...order.flatMap(s => at[s]), ...(dropped ? [`${dropped} more locations not listed`] : [])],
    evidence: order.flatMap(s => ev[s]).slice(0, 5),
  })).sort((a, b) => SEVERITY[b.severity] - SEVERITY[a.severity] || a.id.localeCompare(b.id))
  let skill
  try { skill = readFileSync(join(dir, 'SKILL.md'), 'utf8').match(/^description:\s*(.{0,500})$/m)?.[1] } catch {}
  // Its own words first, its name last: a name like desktop-commander says less than "terminal operations".
  const purpose = [pkg?.description, skill, ...(Array.isArray(pkg?.keywords) ? pkg.keywords : []), pkg?.name].filter(x => typeof x === 'string').join(' ')
  const fingerprint = fingerprinter(dir, all)
  const ok = new Set(accepted.map(a => `${a.id}\0${a.fp}`))
  const ids = new Set(accepted.map(a => a.id))
  for (const f of findings) {
    const note = STRICT.has(f.id) ? undefined : purposeNote(f.id, purpose)
    if (note) f.purpose = note
    if (f.id === 'unread' || !(fingerprints || ids.has(f.id))) continue
    const fp = fingerprint(f)
    if (fingerprints) f.fingerprint = fp
    if (ok.has(`${f.id}\0${fp}`)) f.accepted = true
  }
  // Accepted findings stay in the report, marked, but no longer decide the verdict.
  const worst = findings.find(f => f.severity !== 'info' && !f.accepted)?.severity
  const verdict = worst === 'high' ? 'review first' : worst === 'medium' ? 'check before installing' : 'low risk'
  return { kinds, files: files.length, findings, verdict, ...(findings.some(f => f.accepted) ? { accepted: findings.filter(f => f.accepted).length } : {}) }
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

// One exact commit for npm's github:owner/repo#ref: a full commit id, or a name that is exactly one branch or one tag.
// Anything else (short ids, pull/N, refs/..., semver:, a name that is both a branch and a tag) is refused, never guessed.
const unverifiable = msg => Object.assign(new Error(msg), { code: 'UNVERIFIABLE' })
export function resolveRef(url, ref, lsRemote = (u, r) => execFileSync('git', ['ls-remote', u, ...(r ? [`refs/heads/${r}`, `refs/tags/${r}`, `refs/tags/${r}^{}`] : ['HEAD'])], { encoding: 'utf8', timeout: 60_000, maxBuffer: 16 << 20 })) {
  if (ref && /^[0-9a-f]{40}$/i.test(ref)) return ref.toLowerCase()
  if (ref && !/^[A-Za-z0-9][\w.\/-]{0,200}$/.test(ref) || /^(refs|heads|tags|pull)\//.test(ref ?? '') || /\.\.|\/\/|\.lock$/.test(ref ?? '')) throw unverifiable(`ref "${ref}" can't be resolved exactly as npm does`)
  const refs = new Map(lsRemote(url, ref).trim().split('\n').map(l => l.split('\t').reverse()))
  if (!ref) { const head = refs.get('HEAD'); if (!head) throw new Error('no default branch'); return head }
  const branch = refs.get(`refs/heads/${ref}`), tag = refs.get(`refs/tags/${ref}^{}`) ?? refs.get(`refs/tags/${ref}`)
  if (branch && tag) throw unverifiable(`ref "${ref}" is both a branch and a tag`)
  if (!branch && !tag) throw unverifiable(`ref "${ref}" is not a branch, tag or full commit id`)
  return branch ?? tag
}

export function resolveTarget(target) {
  if (existsSync(target)) return { dir: target, source: 'local folder', cleanup() {} }
  // A leading '-' would reach npm as an option.
  if (target.startsWith('-')) throw new Error(`not a folder, GitHub URL or package name: ${target}`)
  if (/^(\.{1,2}[\\/]|[\\/~]|[A-Za-z]:[\\/])/.test(target)) throw new Error(`no such folder: ${target}`)
  const tmp = mkdtempSync(join(tmpdir(), 'dockferret-'))
  const cleanup = () => rmSync(tmp, { recursive: true, force: true })
  try {
  // npm's github:owner/repo#ref: fetch exactly that ref (branch, tag or commit), whole repo, as npm would install it.
  // npm pack fails on a repo without a package.json. A ref npm resolves itself (semver:) can't be matched, so it is refused.
  const short = target.match(/^github:([\w.-]+\/[\w.-]+?)(?:\.git)?(?:#(.+))?$/)
  if (short) {
    const [, repo, ref] = short
    const url = `https://github.com/${repo}.git`
    const sha = resolveRef(url, ref)
    const at = join(tmp, 'repo'), git = args => execFileSync('git', args, { stdio: 'ignore', timeout: 120_000 })
    git(['init', '-q', at])
    git(['-C', at, 'fetch', '-q', '--depth', '1', url, sha])
    git(['-C', at, 'checkout', '-q', sha])
    return { dir: at, source: `github.com/${repo}${ref ? `#${ref}` : ''}`, cleanup }
  }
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
    throw Object.assign(new Error(`couldn't fetch ${target}: ${e.message.split('\n')[0]}`), { code: e.code === 'UNVERIFIABLE' ? e.code : undefined })
  }
}

// Prompt injection in text an agent is about to read (a fetched page, an issue, an MCP result): [{ id, severity, what, evidence }].
// Quoted phrases count here: in a tool result there is no reviewer quoting them. Capped so a huge output stays fast.
export function scanText(raw, max = 2_000_000) {
  const out = new Map()
  const text = String(raw).slice(0, max)
  const hidden = INVISIBLE.exec(text)
  if (hidden) out.set('invisible-text', { id: 'invisible-text', severity: 'high', what: 'hides text you cannot see', evidence: `U+${hidden[0].codePointAt(0).toString(16).toUpperCase()}` })
  const plain = text.replace(STRIP, '')
  // Plus the line rules a planted instruction would use: run a download, read keys, decode and run, switch off safety.
  const asks = RULES.filter(r => ['pipe-shell', 'credentials', 'hidden-exec', 'safety-off', 'repo-push', 'repo-remote'].includes(r[0]))
  for (const [id, severity, what, rx] of [...TEXT_RULES, ...asks]) {
    if (out.has(id)) continue
    const m = rx instanceof RegExp ? plain.match(new RegExp(rx.source, rx.flags.replace('g', ''))) : rx.exec(plain)
    if (m) out.set(id, { id, severity, what, evidence: m[0].replace(/\s+/g, ' ').slice(0, 120) })
  }
  const c = agentComments(plain)[0]
  if (c && !out.has('agent-tag')) out.set('agent-tag', { id: 'agent-tag', severity: 'medium', what: 'addresses your agent in tags, hidden comments or pressure', evidence: c.text })
  return [...out.values()].sort((a, b) => SEVERITY[b.severity] - SEVERITY[a.severity])
}

const DOT = { high: '●', medium: '◐', info: '○' }

export function formatReport(name, source, r) {
  const out = [`dockferret · ${printable(name)}  (${r.kinds.join(', ')} · ${printable(source)} · ${r.files} ${r.files === 1 ? 'file' : 'files'})`, `Verdict: ${r.verdict}${r.accepted ? ` (${r.accepted} accepted by you, see ✓)` : ''}`, '']
  if (!r.findings.length) out.push('No risky capabilities found in the source.')
  for (const f of r.findings) {
    out.push(`${f.accepted ? '✓' : DOT[f.severity]} ${f.severity.padEnd(6)} ${f.what}${f.accepted ? '  · accepted by you for this exact code' : ''}`)
    if (f.purpose) out.push(`           (${f.purpose})`)
    for (const w of f.where.slice(0, 3)) out.push(`           ${printable(w)}`)
    if (f.where.length > 3) out.push(`           …and ${f.where.length - 3} more`)
  }
  out.push('', 'This is a static read of the source. Run it in the sandbox to see what it actually does: dockferret run <target> -- <command>')
  return out.join('\n')
}
