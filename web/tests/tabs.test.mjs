import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { tabFromParam, withTab } from '../src/lib/tabs.ts'

const TABS = ['overview', 'devices', 'access']

test('the address names the open tab; anything else opens the first', () => {
  assert.equal(tabFromParam('devices', TABS, 'overview'), 'devices')
  assert.equal(tabFromParam(null, TABS, 'overview'), 'overview')
  assert.equal(tabFromParam('', TABS, 'overview'), 'overview')
  assert.equal(tabFromParam('gone', TABS, 'overview'), 'overview')
})

test('the first tab needs no parameter and other parameters stay', () => {
  assert.equal(withTab('', 'tab', 'devices', 'overview'), 'tab=devices')
  assert.equal(withTab('tab=devices', 'tab', 'overview', 'overview'), '')
  assert.equal(withTab('tab=advanced&sub=live', 'sub', 'nft', 'nft'), 'tab=advanced')
  assert.equal(withTab('network=abc', 'tab', 'access', 'overview'), 'network=abc&tab=access')
})

// Every page with tabs keeps the open one in the address and draws them with
// the shared TabBar: a reload stays on the tab, and tabs look and work the
// same everywhere (three home-made tab strips did not).
const src = new URL('../src/', import.meta.url)
const pages = readdirSync(src, { recursive: true })
  .filter((f) => f.endsWith('.tsx'))
  .map((f) => ({ f, text: readFileSync(new URL(join(f).replaceAll('\\', '/'), src), 'utf8') }))

test('pages draw tabs with the shared TabBar', () => {
  // TrafficHistoryCard's 24h / 7d / 30d switch chooses a range inside a card; it is no page tab.
  const homeMade = pages
    .filter(({ f, text }) => /role="tablist"/.test(text) && !/TabBar\.tsx$|TrafficHistoryCard\.tsx$/.test(f))
    .map((p) => p.f)
  assert.deepEqual(homeMade, [])
})

test('pages with a TabBar keep the tab in the address', () => {
  const stateOnly = pages
    .filter(({ text }) => /<TabBar\b/.test(text) && !/useTabParam\(/.test(text))
    .map((p) => p.f)
  assert.deepEqual(stateOnly, [])
})

test('a tab or filter in the address does not rebuild the page', () => {
  // The page boundary in the layout is keyed by the path. Keyed by
  // location.key it remounted the page on every ?tab= change: the chosen
  // jail, an open dialog and typed text were lost.
  const layout = readFileSync(new URL('components/Layout.tsx', src), 'utf8')
  assert.ok(layout.includes('<ErrorBoundary key={location.pathname}>'))
  assert.ok(!layout.includes('key={location.key}'))
})
