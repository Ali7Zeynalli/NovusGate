import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'
import { test } from 'node:test'
import { groupSecret, loginOutcome, recoveryCodesText } from '../src/lib/loginStep.ts'

test('the login page asks for a code only when the server says so', () => {
  assert.equal(loginOutcome(200, undefined), 'signed_in')
  assert.equal(loginOutcome(401, 'two_factor_required'), 'need_code')
  assert.equal(loginOutcome(401, 'invalid_two_factor_code'), 'wrong_code')
  assert.equal(loginOutcome(401, 'invalid_credentials'), 'error')
  assert.equal(loginOutcome(429, 'too_many_attempts'), 'error')
  assert.equal(loginOutcome(500, undefined), 'error')
  // The code name alone, with another status, is no reason to ask for a code.
  assert.equal(loginOutcome(403, 'two_factor_required'), 'error')
})

test('a secret is shown in groups of four', () => {
  assert.equal(groupSecret('GEZDGNBVGY3TQOJQ'), 'GEZD GNBV GY3T QOJQ')
  assert.equal(groupSecret('ABCDE'), 'ABCD E')
  assert.equal(groupSecret(''), '')
})

test('the recovery codes file names the account and lists every code', () => {
  const text = recoveryCodesText('NovusGate recovery codes', 'admin', ['aaaaa-bbbbb', 'ccccc-ddddd'])
  assert.equal(text, 'NovusGate recovery codes (admin)\n\naaaaa-bbbbb\nccccc-ddddd\n')
})

// The API client signs out on every 401. The backend therefore answers a
// wrong code with 400 on the panel's own routes (two_factor.go); only the
// login answers 401. This keeps the two sides in step. Skipped when the
// server tree is absent.
const rest = new URL('../../server/internal/controlplane/api/rest/', import.meta.url)
const noServer = existsSync(new URL('two_factor.go', rest)) ? false : 'server tree not present'

test('the panel never signs a user out for a wrong code inside the panel', { skip: noServer }, () => {
  const go = readFileSync(new URL('two_factor.go', rest), 'utf8')
  assert.match(go, /secondStepOK\(w, r, user, tf, req\.Code, http\.StatusBadRequest\)/)
  const login = readFileSync(new URL('handlers.go', rest), 'utf8')
  assert.match(login, /secondStepOK\(w, r, user, tf, req\.Code, http\.StatusUnauthorized\)/)
  const client = readFileSync(new URL('../src/api/client.ts', import.meta.url), 'utf8')
  assert.match(client, /status === 401/)
})
