import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { NAV_GROUPS, navActive } from '../src/lib/navigation.ts'

const read = (p) => readFileSync(new URL(p, import.meta.url), 'utf8')
const entries = NAV_GROUPS.flatMap((g) => g.items)

test('the menu lists every top-level page once', () => {
  // The pages of the layout in App.tsx, without detail pages and the fallback.
  const routes = [...read('../src/App.tsx').matchAll(/<Route path="([a-z0-9]+)" element/g)].map((m) => `/${m[1]}`)
  assert.ok(routes.length >= 10, `routes found: ${routes.join(' ')}`)
  assert.deepEqual([...entries.map((e) => e.href)].sort(), [...routes].sort())
})

test('every entry and group heading has a text in en and az, and an icon', () => {
  const layout = read('../src/components/Layout.tsx')
  for (const lang of ['en', 'az']) {
    const t = JSON.parse(read(`../src/i18n/locales/${lang}/layout.json`))
    const text = (key) => key.split('.').reduce((o, k) => o?.[k], t)
    for (const e of entries) assert.equal(typeof text(e.labelKey), 'string', `${lang} ${e.labelKey}`)
    for (const g of NAV_GROUPS) if (g.labelKey) assert.equal(typeof text(g.labelKey), 'string', `${lang} ${g.labelKey}`)
  }
  for (const e of entries) assert.ok(layout.includes(`'${e.href}':`), `icon for ${e.href}`)
})

test('an entry stays active on the pages under it', () => {
  assert.ok(navActive('/networks', '/networks'))
  assert.ok(navActive('/networks/11111111-2222', '/networks'))
  assert.ok(navActive('/nodes/abc', '/nodes'))
  assert.ok(!navActive('/networksx', '/networks'))
  assert.ok(!navActive('/nodes/abc', '/networks'))
  assert.ok(!navActive('/dashboard', '/nodes'))
})

test('the sidebar has no network selector', () => {
  // It looked global but changed only the Devices page; that page has its own.
  const layout = read('../src/components/Layout.tsx')
  assert.ok(!layout.includes('layout-network-select'))
  assert.ok(!layout.includes('setCurrentNetworkId'))
})
