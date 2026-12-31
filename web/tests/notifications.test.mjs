import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { notificationUpdate, passwordNeeded, portFor, recipients } from '../src/lib/notifications.ts'

const base = {
  enabled: true,
  chat_id: ' -1001234 ',
  bot_token: '',
  email_enabled: false,
  smtp_host: '',
  smtp_port: '587',
  smtp_security: 'starttls',
  smtp_username: '',
  smtp_password: '',
  email_from: '',
  email_to: '',
  webhook_enabled: false,
  webhook_url: '',
  webhook_secret: '',
  webhook_format: 'json',
  removeWebhookSecret: false,
  heartbeat_enabled: false,
  heartbeat_url: '',
  node_offline: true,
  node_expired: false,
  fail2ban_ban: true,
  firewall_change: false,
  quota_exceeded: true,
  disk_full: true,
  memory_high: true,
  cpu_high: false,
  reboot_required: true,
  security_updates: true,
  wireguard_down: true,
  web_down: true,
  disk_threshold: '85',
  memory_threshold: '90',
  cpu_threshold: ' 95 ',
}
const none = { token_set: false, smtp_password_set: false, smtp_host: '', webhook_host: '', heartbeat_host: '' }
const token = { ...none, token_set: true }

const mail = {
  ...base,
  enabled: false,
  email_enabled: true,
  smtp_host: ' mail.example.com ',
  smtp_username: 'bot',
  smtp_password: ' p4ss ',
  email_from: 'vpn@example.com',
  email_to: 'a@example.com, b@example.com;c@example.com',
}

// The error is a key of the "settings" namespace; it must exist in every language.
const locale = (lang) =>
  JSON.parse(readFileSync(new URL(`../src/i18n/locales/${lang}/settings.json`, import.meta.url), 'utf8'))
const lookup = (tree, key) => key.split('.').reduce((o, k) => o?.[k], tree)
const refused = (form, stored, name, channel) => {
  const got = notificationUpdate(form, stored)
  assert.equal(got.error, `notifications.errors.${name}`)
  assert.equal(got.channel, channel)
  for (const lang of ['en', 'az']) {
    assert.equal(typeof lookup(locale(lang), got.error), 'string', `${lang}: ${got.error}`)
  }
}

test('an untouched secret is left out so the stored one is kept', () => {
  const { request, error } = notificationUpdate(base, token)
  assert.equal(error, undefined)
  assert.equal(request.chat_id, '-1001234')
  for (const secret of ['bot_token', 'smtp_password', 'webhook_url', 'webhook_secret', 'heartbeat_url']) {
    assert.equal(secret in request, false, secret)
  }
  assert.equal('removeWebhookSecret' in request, false)
})

test('a new token is trimmed and sent', () => {
  assert.equal(notificationUpdate({ ...base, bot_token: ' 123:abc ' }, none).request.bot_token, '123:abc')
})

test('every event switch and limit is sent', () => {
  const { request } = notificationUpdate(base, token)
  for (const [key, value] of Object.entries(base)) {
    if (typeof value === 'boolean' && key !== 'removeWebhookSecret') assert.equal(request[key], value, key)
  }
  assert.deepEqual([request.disk_threshold, request.memory_threshold, request.cpu_threshold], [85, 90, 95])
})

test('Telegram needs a chat and a token (new or stored)', () => {
  refused({ ...base, chat_id: ' ' }, token, 'chatIdRequired', 'telegram')
  refused(base, none, 'botTokenRequired', 'telegram')
  assert.equal(notificationUpdate({ ...base, enabled: false }, none).error, undefined)
})

test('email is sent complete', () => {
  const { request, error } = notificationUpdate(mail, none)
  assert.equal(error, undefined)
  assert.equal(request.smtp_host, 'mail.example.com')
  assert.equal(request.smtp_port, 587)
  assert.equal(request.smtp_password, ' p4ss ', 'a password may have spaces')
  assert.deepEqual(request.email_to, ['a@example.com', 'b@example.com', 'c@example.com'])
})

test('email that cannot work is refused with the reason', () => {
  refused({ ...mail, smtp_host: '' }, none, 'smtpHostRequired', 'email')
  refused({ ...mail, email_from: ' ' }, none, 'fromRequired', 'email')
  refused({ ...mail, email_to: ' , ' }, none, 'toRequired', 'email')
  refused({ ...mail, smtp_port: '0' }, none, 'port', 'email')
  refused({ ...mail, smtp_port: '58x' }, none, 'port', 'email')
  refused({ ...mail, smtp_username: '' }, none, 'usernameRequired', 'email')
  refused({ ...mail, smtp_security: 'none' }, none, 'loginUnencrypted', 'email')
  refused({ ...mail, smtp_password: '' }, none, 'passwordRequired', 'email')
})

test('a stored password belongs to its mail server', () => {
  const stored = { ...none, smtp_password_set: true, smtp_host: 'mail.example.com' }
  assert.equal(notificationUpdate({ ...mail, smtp_password: '' }, stored).error, undefined)
  refused({ ...mail, smtp_password: '', smtp_host: 'other.example.com' }, stored, 'passwordRequired', 'email')
  assert.equal(passwordNeeded(' MAIL.example.com', stored), false)
  assert.equal(passwordNeeded('mail.example.com', none), true)
})

test('the webhook: address needed, secret kept, replaced or removed', () => {
  const hook = { ...base, enabled: false, webhook_enabled: true }
  refused(hook, none, 'webhookUrlRequired', 'webhook')
  assert.equal(notificationUpdate(hook, { ...none, webhook_host: 'hooks.example.com' }).error, undefined)
  const { request } = notificationUpdate({ ...hook, webhook_url: ' https://h.example.com/x ', webhook_secret: 's' }, none)
  assert.equal(request.webhook_url, 'https://h.example.com/x')
  assert.equal(request.webhook_secret, 's')
  assert.equal(notificationUpdate({ ...base, removeWebhookSecret: true }, token).request.webhook_secret, '')
  assert.equal(
    notificationUpdate({ ...base, removeWebhookSecret: true, webhook_secret: 'new' }, token).request.webhook_secret,
    'new'
  )
})

test('the sign of life: address needed, stored one kept', () => {
  const beat = { ...base, enabled: false, heartbeat_enabled: true }
  refused(beat, none, 'heartbeatUrlRequired', 'heartbeat')
  assert.equal(notificationUpdate(beat, { ...none, heartbeat_host: 'hc-ping.com' }).error, undefined)
  const { request } = notificationUpdate({ ...beat, heartbeat_url: ' https://hc-ping.com/x ' }, none)
  assert.deepEqual([request.heartbeat_enabled, request.heartbeat_url], [true, 'https://hc-ping.com/x'])
})

test('limits are whole numbers from 50 to 99', () => {
  for (const bad of ['', '49', '100', '80.5', 'x', '-60']) {
    refused({ ...base, disk_threshold: bad }, token, 'threshold', undefined)
  }
})

test('the port follows the encryption until one is typed', () => {
  assert.equal(portFor('tls', '587'), '465')
  assert.equal(portFor('none', '465'), '25')
  assert.equal(portFor('starttls', ''), '587')
  assert.equal(portFor('tls', '2525'), '2525')
})

test('recipients are split at commas, semicolons, spaces and lines', () => {
  assert.deepEqual(recipients(' a@x.az;b@x.az\nc@x.az  d@x.az, '), ['a@x.az', 'b@x.az', 'c@x.az', 'd@x.az'])
  assert.deepEqual(recipients(' '), [])
})

// The control plane looks for this to know that the panel answers
// (panelMark in server/internal/controlplane/notify/panel.go).
test('the page has the mark the server looks for', () => {
  assert.match(readFileSync('index.html', 'utf8').slice(0, 64 * 1024), /id="root"/)
})

// Codes PUT /notifications/settings and the test message answer with.
test('notification error codes are translated in en and az', () => {
  for (const lang of ['en', 'az']) {
    const tree = JSON.parse(readFileSync(`src/i18n/locales/${lang}/apiErrors.json`, 'utf8'))
    for (const code of [
      'invalid_chat_id', 'invalid_bot_token', 'notifications_incomplete', 'invalid_smtp_server', 'smtp_username_required',
      'smtp_login_unencrypted', 'smtp_password_required', 'invalid_email_address', 'invalid_webhook_url',
      'invalid_webhook_secret', 'invalid_threshold', 'invalid_heartbeat_url',
    ]) {
      assert.ok(tree[code]?.length > 10, `${lang}: ${code}`)
    }
  }
})
