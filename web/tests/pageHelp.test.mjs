import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'

// Every page and every tab has a "?" that says what it is for, what it does,
// which rules apply and how to use it (components/PageHelp), in en and az.
const src = new URL('../src/', import.meta.url)
const read = (p) => readFileSync(new URL(p, src), 'utf8')
const help = { en: JSON.parse(read('i18n/locales/en/helpPages.json')), az: JSON.parse(read('i18n/locales/az/helpPages.json')) }
const PARTS = ['purpose', 'does', 'rules', 'how']
const at = (obj, key) => key.split('.').reduce((o, k) => (o && typeof o === 'object' ? o[k] : undefined), obj)

function complete(key) {
  const problems = []
  for (const lang of ['en', 'az']) {
    const entry = at(help[lang], key)
    for (const part of PARTS) {
      const text = entry?.[part]
      if (typeof text !== 'string' || text.trim().length < 10) problems.push(`${lang} ${key}.${part}`)
    }
  }
  return problems
}

// The tab ids of each page, read from the source that defines them, and the
// helpPages prefix its TabBar names.
const TABS = [
  { file: 'lib/firewallTabs.ts', list: 'FIREWALL_TABS', prefix: 'firewall.tabs' },
  { file: 'lib/firewallTabs.ts', list: 'ADVANCED_SECTIONS', prefix: 'firewall.advanced' },
  { file: 'pages/Networks/NetworkDetail.tsx', list: 'NETWORK_TABS', prefix: 'network.tabs' },
  { file: 'pages/Server/ServerPage.tsx', list: 'TABS', prefix: 'server.tabs' },
  { file: 'pages/Fail2Ban/Fail2Ban.tsx', list: 'TABS', prefix: 'fail2ban.tabs' },
  { file: 'pages/Settings/SettingsPage.tsx', list: 'SETTINGS_TABS', prefix: 'settings.tabs' },
]

function tabIds(file, list) {
  const m = read(file).match(new RegExp(`const ${list} = \\[([^\\]]*)\\] as const`))
  assert.ok(m, `${file}: ${list} not found`)
  return [...m[1].matchAll(/'([^']+)'/g)].map((x) => x[1])
}

test('every tab has a complete help text in en and az', () => {
  const problems = []
  for (const { file, list, prefix } of TABS) {
    const ids = tabIds(file, list)
    assert.ok(ids.length >= 3, `${file} ${list}: ${ids.join(' ')}`)
    for (const id of ids) problems.push(...complete(`${prefix}.${id}`))
    // No help text for a tab that is gone.
    const extra = Object.keys(at(help.en, prefix) ?? {}).filter((k) => !ids.includes(k))
    assert.deepEqual(extra, [], `${prefix}: help for unknown tabs`)
  }
  assert.deepEqual(problems, [])
})

const pages = readdirSync(src, { recursive: true })
  .filter((f) => f.endsWith('.tsx'))
  .map((f) => ({ f: join(f).replaceAll('\\', '/'), text: readFileSync(new URL(join(f).replaceAll('\\', '/'), src), 'utf8') }))

test('every tab strip names its help prefix', () => {
  const missing = []
  const prefixes = new Set()
  for (const { f, text } of pages) {
    for (const [block] of text.matchAll(/<TabBar\b[\s\S]*?\/>/g)) {
      const m = block.match(/help="([^"]+)"/)
      if (!m) missing.push(f)
      else prefixes.add(m[1])
    }
  }
  assert.deepEqual(missing, [])
  assert.deepEqual([...prefixes].sort(), TABS.map((t) => t.prefix).sort())
})

test('every page header names a help text that exists', () => {
  const problems = []
  let headers = 0
  for (const { f, text } of pages) {
    if (f === 'components/Layout.tsx') continue
    for (const [tag] of text.matchAll(/<PageHeader\b[\s\S]*?>/g)) {
      headers++
      const m = tag.match(/help="([^"]+)"/)
      if (!m) problems.push(`${f}: a PageHeader without help`)
      else problems.push(...complete(m[1]))
    }
    for (const [, key] of text.matchAll(/<PageHelp k="([^"]+)"/g)) problems.push(...complete(key))
  }
  assert.ok(headers >= 12, `page headers found: ${headers}`)
  assert.deepEqual(problems, [])
})

test('the four parts have their headings in both languages', () => {
  for (const lang of ['en', 'az']) {
    for (const part of PARTS) assert.equal(typeof help[lang].parts?.[part], 'string', `${lang} parts.${part}`)
    assert.match(help[lang].button, /\{\{title\}\}/)
  }
})
