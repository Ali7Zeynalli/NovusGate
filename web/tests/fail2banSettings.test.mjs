import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { banSequence, parseSeconds } from '../src/lib/fail2ban.ts'

// The settings form says in one sentence what the values would do, so it
// reads times as the server does (f2b.ParseSeconds) and counts bans as
// Fail2Ban does (measured against 1.0.2: 5 s, 10 s, 20 s).

test('parseSeconds reads seconds, units and the permanent ban', () => {
  for (const [text, want] of [
    ['3600', 3600],
    [' 600 ', 600],
    ['10m', 600],
    ['1h', 3600],
    ['1d', 86400],
    ['1w', 604800],
    ['1d12h', 129600],
    ['1H', 3600],
    ['-1', -1],
  ]) {
    assert.equal(parseSeconds(text), want, text)
  }
  for (const bad of ['', 'banana', '1x', '1.5h', '-5', 'h', '1h; reboot']) {
    assert.equal(parseSeconds(bad), null, bad)
  }
})

test('banSequence doubles growing bans up to the longest one', () => {
  assert.deepEqual(banSequence(3600, true, 20000, 5), [3600, 7200, 14400, 20000, 20000])
  assert.deepEqual(banSequence(5, true, null, 3), [5, 10, 20])
  assert.deepEqual(banSequence(3600, false, 604800, 3), [3600, 3600, 3600])
  assert.deepEqual(banSequence(-1, true, 604800, 3), [])
  assert.deepEqual(banSequence(null, true, 604800, 3), [])
})

// The server names a problem by a code; the panel must have a sentence for
// each code in both languages (codes: internal/controlplane/f2b/checks.go).
test('every protection problem the server can report has a sentence in en and az', () => {
  let source
  try {
    source = readFileSync('../server/internal/controlplane/f2b/checks.go', 'utf8')
  } catch {
    return // the web folder alone: nothing to compare with
  }
  const codes = [...source.matchAll(/add\(Level\w+, "([a-z_]+)"/g)].map((m) => m[1])
  assert.ok(codes.length >= 10, `only ${codes.length} codes found in checks.go`)
  for (const lang of ['en', 'az']) {
    const texts = JSON.parse(readFileSync(`src/i18n/locales/${lang}/fail2ban.json`, 'utf8')).checks
    for (const code of codes) {
      assert.ok(typeof texts[code] === 'string' && texts[code].length > 20, `${lang}: checks.${code}`)
    }
    // Every {{param}} a sentence uses must be one the server sends.
    const sent = { no_action: ['jail'], port_mismatch: ['ssh_ports', 'jail_ports'], whitelist_off: ['addresses'], admin_not_whitelisted: ['network'],
      overridden: ['jail', 'settings'], recidive_blind: ['log'], recidive_never: ['bans', 'needed', 'window'] }
    for (const [code, text] of Object.entries(texts)) {
      for (const m of text.matchAll(/\{\{(\w+)\}\}/g)) {
        assert.ok((sent[code] ?? []).includes(m[1]), `${lang}: checks.${code} uses {{${m[1]}}}, which the server does not send`)
      }
    }
  }
})

// Every error code the Fail2Ban routes answer with has a sentence too.
test('fail2ban error codes are translated in en and az', () => {
  const codes = ['invalid_jail', 'invalid_value', 'fail2ban_rejected', 'fail2ban_not_installed', 'fail2ban_failed', 'recidive_no_log', 'whitelist_not_managed', 'ban_refused']
  for (const lang of ['en', 'az']) {
    const tree = JSON.parse(readFileSync(`src/i18n/locales/${lang}/apiErrors.json`, 'utf8'))
    for (const code of codes) assert.ok(typeof tree[code] === 'string' && tree[code].length > 20, `${lang}: ${code}`)
  }
})
