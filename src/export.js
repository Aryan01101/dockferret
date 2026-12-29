// Turns a scan result into text, JSON, SARIF 2.1.0 (code scanning), Sigma (SIEM) or YARA (file matching).
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'

import { formatReport } from './scan.js'

const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'))
export const FORMATS = ['text', 'json', 'sarif', 'sigma', 'yara']

export function render(format, target, source, r) {
  if (format === 'json') return JSON.stringify({ target, source, ...r }, null, 2)
  if (format === 'sarif') return JSON.stringify(toSarif(r), null, 2)
  if (format === 'sigma') return toSigma(target, r)
  if (format === 'yara') return toYara(target, r)
  return formatReport(target, source, r)
}

const helpUri = id => !id ? pkg.homepage : id.startsWith('AML.') ? `https://atlas.mitre.org/techniques/${id}`
  : `https://attack.mitre.org/techniques/${id.replace('.', '/')}/`

// 'file:line', or a note that starts with a file name ('package.json "postinstall": …'), or no file at all.
export function location(w) {
  const m = /^(.+?):(\d+)$/.exec(w)
  if (m) return { file: m[1], line: Number(m[2]) }
  const t = w.split(/[\s:]/)[0]
  return t === w || /[./\\]/.test(t) ? { file: t } : null
}

const LEVEL = { high: 'error', medium: 'warning', info: 'note' }
const SCORE = { high: '8.0', medium: '5.0', info: '2.0' }

export function toSarif(r) {
  const rules = r.findings.map(f => ({
    id: f.id,
    shortDescription: { text: f.what },
    helpUri: helpUri(f.attack[0]),
    defaultConfiguration: { level: LEVEL[f.severity] },
    properties: { tags: ['security', ...f.attack], 'security-severity': SCORE[f.severity] },
  }))
  const results = r.findings.flatMap((f, ruleIndex) => f.where.map(w => {
    const loc = location(w)
    return {
      ruleId: f.id, ruleIndex, level: LEVEL[f.severity], message: { text: `${f.what}: ${w}` },
      ...(f.accepted && { suppressions: [{ kind: 'external', justification: 'accepted with dockferret accept for this exact code' }] }),
      ...(loc && { locations: [{ physicalLocation: { artifactLocation: { uri: encodeURI(loc.file.replace(/\\/g, '/')) }, ...(loc.line && { region: { startLine: loc.line } }) } }] }),
    }
  }))
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{ tool: { driver: { name: 'dockferret', version: pkg.version, informationUri: pkg.homepage, rules } }, results }],
  }
}

// Behaviours that show up as a command line or a file write at run time. Code-level findings (eval, exec) have no log shape.
const SIGMA_PROC = new Set(['pipe-shell', 'hidden-exec', 'safety-off', 'credentials', 'rm-rf', 'sudo', 'background', 'install-script', 'mcp-launch', 'auto-run'])
const RC_FILES = ['.bashrc', '.zshrc', '.profile', '.bash_profile', '.zprofile']
const q = s => JSON.stringify(s) // a JSON string is a valid YAML double-quoted scalar
const uuid = s => createHash('sha1').update(s).digest('hex').replace(/^(.{8})(.{4})(.{4})(.{4})(.{12}).*/, '$1-$2-$3-$4-$5')

export function toSigma(target, r) {
  const date = new Date().toISOString().slice(0, 10)
  return r.findings.flatMap(f => {
    const proc = SIGMA_PROC.has(f.id) && f.evidence.length
    if (!proc && f.id !== 'home-write') return []
    const [category, field, values] = proc ? ['process_creation', 'CommandLine|contains', f.evidence] : ['file_event', 'TargetFilename|endswith', RC_FILES]
    return [[
      `title: ${q(`dockferret: ${f.what}`)}`,
      `id: ${uuid(`${target}\0${f.id}`)}`,
      'status: experimental',
      `description: ${q(`Behaviour dockferret found in ${target}: ${f.what}.`)}`,
      'author: dockferret',
      `date: ${date}`,
      'tags:',
      ...f.attack.filter(a => /^T\d{4}/.test(a)).map(a => `  - attack.${a.toLowerCase()}`),
      'logsource:',
      `  category: ${category}`,
      'detection:',
      '  selection:',
      `    ${field}:`,
      ...values.map(v => `      - ${q(v)}`),
      '  condition: selection',
      'falsepositives:',
      '  - Documented setup steps of the checked tool',
      `level: ${f.severity === 'info' ? 'informational' : f.severity}`,
    ].join('\n')]
  }).join('\n---\n') + '\n'
}

// YARA text strings: printable ASCII as is, everything else as \xNN bytes.
const yaraStr = s => [...Buffer.from(s, 'utf8')].map(b => b === 0x22 ? '\\"' : b === 0x5c ? '\\\\' : b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : `\\x${b.toString(16).padStart(2, '0')}`).join('')

export function toYara(target, r) {
  return r.findings.filter(f => f.evidence.length).map(f => [
    `rule dockferret_${f.id.replace(/\W/g, '_')}`,
    '{',
    '    meta:',
    `        description = "${yaraStr(f.what)}"`,
    `        attack = "${f.attack.join(', ')}"`,
    `        severity = "${f.severity}"`,
    `        source = "${yaraStr(target)}"`,
    '    strings:',
    ...f.evidence.map((e, i) => `        $s${i} = "${yaraStr(e)}"`),
    '    condition:',
    '        any of them',
    '}',
  ].join('\n')).join('\n\n') + '\n'
}
