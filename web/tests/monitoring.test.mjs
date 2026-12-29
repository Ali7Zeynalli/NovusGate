import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'
import { test } from 'node:test'
import { METRICS_PATH, prometheusConfig, readState, SILENT_AFTER_MS } from '../src/lib/monitoring.ts'

const file = (rel) => new URL(rel, import.meta.url)
const read = (rel) => readFileSync(file(rel), 'utf8')
const locale = (lang, ns) => JSON.parse(read(`../src/i18n/locales/${lang}/${ns}.json`))

test('the configuration names the hub, the API port and the token', () => {
  const text = prometheusConfig('10.10.0.1', 'ngm_abc')
  assert.ok(text.includes("- targets: ['10.10.0.1:8080']"))
  assert.ok(text.includes("credentials: 'ngm_abc'"))
  assert.ok(text.includes(`metrics_path: ${METRICS_PATH}`))
  assert.ok(prometheusConfig('10.10.0.1', '').includes("credentials: '<token>'"), 'a token that is gone')
})

test('the state says whether reads arrive', () => {
  const now = Date.parse('2026-12-29T12:00:00Z')
  const on = { prometheus_enabled: true }
  const at = (ms) => new Date(now - ms).toISOString()
  assert.equal(readState({ prometheus_enabled: false, last_read_at: at(0) }, now), 'off')
  assert.equal(readState(on, now), 'waiting')
  assert.equal(readState({ ...on, last_read_at: at(60_000) }, now), 'reading')
  assert.equal(readState({ ...on, last_read_at: at(SILENT_AFTER_MS + 1) }, now), 'silent')
  assert.equal(readState({ ...on, last_read_at: at(60_000), last_refused: 'token' }, now), 'refused')
  assert.equal(readState({ ...on, last_refused: 'token', last_failure: 'x' }, now), 'failed')
})

test('every state and refusal has words in both languages', () => {
  for (const lang of ['en', 'az']) {
    const m = locale(lang, 'settings').monitoring
    for (const s of ['off', 'waiting', 'reading', 'silent', 'refused', 'failed']) assert.ok(m.state[s], `${lang} state ${s}`)
    for (const s of ['waiting', 'reading', 'silent', 'failed']) assert.ok(m.status[s], `${lang} status ${s}`)
    for (const s of ['not_vpn', 'token']) assert.ok(m.refused[s], `${lang} refused ${s}`)
    assert.ok(locale(lang, 'apiErrors').monitoring_token_required)
  }
})

const rest = '../../server/internal/controlplane/api/rest/'
const missing = existsSync(file(`${rest}metrics_collect.go`)) ? false : 'server tree not present'

test('the panel and the server agree on the path and the refusals', { skip: missing }, () => {
  const go = read(`${rest}monitoring_handlers.go`)
  assert.ok(go.includes(`metricsPath = "${METRICS_PATH}"`))
  assert.deepEqual([...go.matchAll(/^\trefused\w+ += "(\w+)"/gm)].map((m) => m[1]).sort(), ['not_vpn', 'token'])
})

// A renamed metric would leave an empty graph nobody notices.
test('the dashboard asks only for metrics the server has, and shows every one', { skip: missing }, () => {
  const has = new Set([...read(`${rest}metrics_collect.go`).matchAll(/(?:gauge|counter)\("(novusgate_\w+)"/g)].map((m) => m[1]))
  const dashboard = JSON.parse(read('../public/grafana-novusgate.json'))
  const asked = new Set()
  for (const p of dashboard.panels)
    for (const t of p.targets ?? []) for (const m of t.expr.matchAll(/novusgate_\w+/g)) asked.add(m[0])
  for (const v of dashboard.templating.list) for (const m of JSON.stringify(v).matchAll(/novusgate_\w+/g)) asked.add(m[0])
  assert.deepEqual([...asked].filter((m) => !has.has(m)), [], 'not on the server')
  assert.deepEqual([...has].filter((m) => !asked.has(m)), [], 'not on the dashboard')
  // The server list comes from "up" of the job in the panel's configuration: a
  // server that has been silent for long must stay on it.
  const job = prometheusConfig('10.0.0.1', '').match(/job_name: (\w+)/)[1]
  const servers = dashboard.templating.list.find((v) => v.name === 'server')
  assert.equal(servers.definition, `label_values(up{job="${job}"}, instance)`)
  assert.ok(!JSON.stringify(dashboard).includes('__rate_interval'), 'too short for one read a minute')
})
