import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'
import { test } from 'node:test'
import {
  logService,
  METRICS_PATH,
  newHeaders,
  numbersService,
  prometheusConfig,
  pushState,
  readState,
  SILENT_AFTER_MS,
  serviceChanged,
} from '../src/lib/monitoring.ts'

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

test('the state says whether a module sends', () => {
  const sent = { enabled: true, sentAt: '2026-12-29T12:00:00Z' }
  assert.equal(pushState({ enabled: false, failure: 'x' }), 'off')
  assert.equal(pushState({ enabled: true }), 'waiting')
  assert.equal(pushState(sent), 'sending')
  assert.equal(pushState({ ...sent, failure: 'x' }), 'failed')
})

test('the numbers and the log keep their settings apart', () => {
  const answer = {}
  for (const [prefix, n] of [['otlp', 1], ['logs', 2]])
    Object.assign(answer, {
      [`${prefix}_enabled`]: n === 1,
      [`${prefix}_url`]: `https://${n}.example`,
      [`${prefix}_headers_set`]: n === 2,
      [`${prefix}_header_names`]: n === 2 ? ['X-Scope-OrgID'] : null,
      [`${prefix}_last_sent_at`]: `sent ${n}`,
      [`${prefix}_last_failed_at`]: `failed ${n}`,
      [`${prefix}_last_failure`]: `why ${n}`,
    })
  assert.deepEqual(numbersService(answer), {
    enabled: true, url: 'https://1.example', headersSet: false, headerNames: [],
    sentAt: 'sent 1', failedAt: 'failed 1', failure: 'why 1',
  })
  assert.deepEqual(logService(answer), {
    enabled: false, url: 'https://2.example', headersSet: true, headerNames: ['X-Scope-OrgID'],
    sentAt: 'sent 2', failedAt: 'failed 2', failure: 'why 2',
  })
})

test('a form is saved only when something changed, and headers are kept unless told', () => {
  const stored = { enabled: true, url: 'https://a.example', headersSet: true, headerNames: ['api-key'] }
  const form = { enabled: true, url: ' https://a.example ', headers: ' ', removeHeaders: false }
  assert.equal(serviceChanged(form, stored), false)
  for (const change of [{ enabled: false }, { url: 'https://b.example' }, { headers: 'api-key: x' }, { removeHeaders: true }])
    assert.equal(serviceChanged({ ...form, ...change }, stored), true, JSON.stringify(change))
  assert.equal(newHeaders(form), undefined)
  assert.equal(newHeaders({ ...form, headers: 'api-key: x' }), 'api-key: x')
  assert.equal(newHeaders({ ...form, headers: 'api-key: x', removeHeaders: true }), '')
})

test('every state and refusal has words in both languages', () => {
  for (const lang of ['en', 'az']) {
    const m = locale(lang, 'settings').monitoring
    for (const s of ['off', 'waiting', 'reading', 'silent', 'refused', 'failed']) assert.ok(m.state[s], `${lang} state ${s}`)
    for (const s of ['waiting', 'reading', 'silent', 'failed']) assert.ok(m.status[s], `${lang} status ${s}`)
    for (const s of ['not_vpn', 'token']) assert.ok(m.refused[s], `${lang} refused ${s}`)
    for (const s of ['off', 'waiting', 'sending', 'failed']) assert.ok(m.service.state[s], `${lang} service ${s}`)
    for (const s of ['waiting', 'sending', 'failed'])
      for (const module of ['otlp', 'logs']) assert.ok(m[module].status[s], `${lang} ${module} status ${s}`)
    const errors = locale(lang, 'apiErrors')
    for (const code of [
      'monitoring_token_required',
      'otlp_url_required',
      'invalid_otlp_url',
      'invalid_otlp_headers',
      'otlp_headers_required',
      'logs_url_required',
      'invalid_logs_url',
      'invalid_logs_headers',
      'logs_headers_required',
    ])
      assert.ok(errors[code], `${lang} ${code}`)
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
  // The server list also holds "up" of the job in the panel's configuration: a
  // server that has been silent for long must stay on it.
  const job = prometheusConfig('10.0.0.1', '').match(/job_name: (\w+)/)[1]
  const servers = dashboard.templating.list.find((v) => v.name === 'server')
  assert.equal(servers.definition, `label_values({__name__=~"up|novusgate_build_info", job="${job}"}, instance)`)
  // A server that sends its numbers goes by the same job.
  const go = read('../../server/internal/controlplane/otlp/encode.go')
  assert.ok(go.includes(`const ServiceName = "${job}"`))
  assert.ok(!JSON.stringify(dashboard).includes('__rate_interval'), 'too short for one read a minute')
  // Without a present number a tile says "No data": the last known one would
  // go on showing devices as online for a day after the server fell silent.
  for (const p of dashboard.panels.filter((p) => p.type === 'stat')) {
    const { expr } = p.targets[0]
    if (/or vector\(0\)$|increase\(.*\[24h\]\)\)$/.test(expr)) continue // always present
    assert.match(expr, / or vector\(NaN\)$/, p.title)
    assert.deepEqual(p.options.reduceOptions.calcs, ['last'], p.title)
  }
})

// A reworded line would leave a tile at 0 nobody wonders about.
test('the log dashboard asks only for lines the server writes', { skip: missing }, () => {
  const server = '../../server/internal/controlplane/'
  const go = ['api/rest/audit_handlers.go', 'notify/watchers.go', 'quota/tracker.go'].map((f) => read(server + f)).join('\n')
  const written = new Map([...go.matchAll(/slog\.\w+\("([^"]+)"(.*)/g)].map((m) => [m[1], m[2]]))
  written.set('change', go.match(/attrs := \[\]any\{(.*)\}/)[1]) // its fields are collected first
  const dashboard = JSON.parse(read('../public/grafana-novusgate-logs.json'))
  const asked = new Set()
  const service = read(`${server}otlp/encode.go`).match(/const ServiceName = "(\w+)"/)[1]
  for (const p of dashboard.panels)
    for (const { expr } of p.targets) {
      assert.ok(expr.includes(`{service_name="${service}"} | service_instance_id=~"$server"`), p.title)
      assert.ok(!/\b(detected_)?level\b/.test(expr), `${p.title}: Loki 3.0 and 3.7 name it differently`)
      for (const [, text] of expr.matchAll(/`\^\(?([^`)]+)\)? /g)) for (const m of text.split('|')) asked.add(m)
      const [, by] = expr.match(/sum by \((user|ip)\)/) ?? []
      if (by) {
        assert.ok(written.get(expr.match(/`\^([\w ]+) `/)[1])?.includes(`"${by}"`), `${p.title}: no ${by} in the line`)
        // Grafana makes one table of the answer: a bar per row, each named by its label.
        assert.equal(p.options.reduceOptions.values, true, `${p.title}: one bar for all`)
        assert.equal(p.fieldConfig.defaults.displayName, `\${__data.fields.${by}}`, `${p.title}: bars without a name`)
      }
    }
  assert.deepEqual([...asked].filter((m) => !written.has(m)), [], 'not written by the server')
  assert.deepEqual(
    ['login', 'login failed', 'change', 'fail2ban ban', 'device online', 'device offline', 'traffic quota'].filter((m) => !asked.has(m)),
    [],
    'not on the dashboard'
  )
})

// The width of a title in Grafana's font (Inter, 14 px), a little on the wide side.
const titleWidth = (title) =>
  [...title].reduce((sum, c) => {
    if (/[ ,.ijlI]/.test(c)) return sum + 4
    if (/[frt()"-]/.test(c)) return sum + 5.5
    if (/[mwMW]/.test(c)) return sum + 12.5
    return sum + (/[A-Z]/.test(c) ? 10 : 8.3)
  }, 0)

// Measured in Grafana 13 on the narrowest screens: 1280 px with its menu open
// and a scroll bar (the dashboard is 847 px wide), and a phone of 360 px, where
// every panel takes the whole width.
for (const name of ['grafana-novusgate', 'grafana-novusgate-logs'])
  test(`no title and no name is cut off on ${name}`, () => {
    for (const p of JSON.parse(read(`../public/${name}.json`)).panels) {
      const width = titleWidth(p.title)
      if (p.type === 'row') {
        assert.ok((width * 16) / 14 < 229, `${p.title}: too long for a phone`)
        continue
      }
      const { w } = p.gridPos
      const room = Math.min(w * 27.6 + (w - 1) * 8 - 78, 217) - (p.description ? 28 : 0) // its "i"
      assert.ok(width < room, `${p.title}: ${Math.round(width)} px, there are ${Math.round(room)}`)
      // Beside its bar a name gets 40 % of the width, too little for IPv6.
      if (p.type === 'bargauge') assert.equal(p.options.namePlacement, 'top', p.title)
      // There the start of a long name is cut: the server comes first, what the
      // bar is about last.
      if (p.type === 'state-timeline') {
        assert.equal(w, 24, p.title)
        for (const t of p.targets) assert.match(t.legendFormat, /^\{\{instance\}\} · .*\w$/, p.title)
      }
      if (p.type === 'table') assert.equal(p.fieldConfig.defaults.custom.cellOptions.wrapText, true, p.title)
    }
  })

test('an empty panel of devices names the switch that fills it', () => {
  const { devices } = locale('en', 'settings').monitoring
  const { panels } = JSON.parse(read('../public/grafana-novusgate.json'))
  const ofDevices = panels.filter((p) => p.targets?.some((t) => t.expr.includes('novusgate_device_')))
  assert.equal(ofDevices.length, 2)
  for (const p of ofDevices) {
    const [, name] = p.fieldConfig.defaults.noValue.match(/"(.+)"/)
    assert.ok(devices.startsWith(name), `${p.title}: ${name}`)
  }
  // The same text would stand in the cell of a device that never connected.
  const [table] = ofDevices.filter((p) => p.type === 'table')
  const seen = table.fieldConfig.overrides.find((o) => o.matcher.options === 'Last seen ago')
  assert.equal(seen.properties.find((x) => x.id === 'noValue').value, 'never')
})
