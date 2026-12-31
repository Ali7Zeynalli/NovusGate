// Notification form (P8; email, webhook and server events 2026-12-28): what
// the panel sends to PUT /api/v1/notifications/settings. Kept free of
// imports so it runs under `node --experimental-strip-types` in web/tests.

// heartbeat carries no messages: it is the sign of life an outside monitor
// waits for. It is set up, tested and reported like the others.
export type NotificationChannel = 'telegram' | 'email' | 'webhook' | 'heartbeat'

export interface NotificationEvents {
  node_offline: boolean
  node_expired: boolean
  fail2ban_ban: boolean
  firewall_change: boolean
  quota_exceeded: boolean // P9c: 80% and 100% of a traffic quota
  disk_full: boolean
  memory_high: boolean
  cpu_high: boolean
  reboot_required: boolean
  security_updates: boolean
  wireguard_down: boolean
  web_down: boolean
}

export type NotificationThreshold = 'disk_threshold' | 'memory_threshold' | 'cpu_threshold'

interface NotificationPlain extends NotificationEvents {
  enabled: boolean // Telegram
  chat_id: string
  email_enabled: boolean
  smtp_host: string
  smtp_security: string
  smtp_username: string
  email_from: string
  webhook_enabled: boolean
  webhook_format: string
  heartbeat_enabled: boolean
}

// The form keeps numbers and the list of recipients as typed. A secret is
// empty until one is typed; removeWebhookSecret drops the stored one.
export interface NotificationForm extends NotificationPlain, Record<NotificationThreshold, string> {
  bot_token: string
  smtp_port: string
  smtp_password: string
  email_to: string
  webhook_url: string
  webhook_secret: string
  removeWebhookSecret: boolean
  heartbeat_url: string
}

export interface NotificationSettingsRequest
  extends NotificationPlain,
    Record<NotificationThreshold, number> {
  bot_token?: string
  smtp_port: number
  smtp_password?: string
  email_to: string[]
  webhook_url?: string
  webhook_secret?: string
  heartbeat_url?: string
}

// What the server says about the secrets it holds, and the mail server the
// stored password belongs to.
export interface StoredSecrets {
  token_set: boolean
  smtp_password_set: boolean
  smtp_host: string
  webhook_host: string
  heartbeat_host: string
}

export interface NotificationUpdate {
  request: NotificationSettingsRequest
  // error is a key in the "settings" locale namespace; the caller translates it.
  error?: string
  // The channel the error belongs to, so the card can open it.
  channel?: NotificationChannel
}

// The port that goes with each kind of encryption.
export const SMTP_PORTS: Record<string, string> = { starttls: '587', tls: '465', none: '25' }

// portFor follows the encryption while the port is still the usual one; a
// port somebody typed stays.
export function portFor(security: string, port: string): string {
  const usual = port.trim() === '' || Object.values(SMTP_PORTS).includes(port.trim())
  return usual ? (SMTP_PORTS[security] ?? port) : port
}

export function recipients(text: string): string[] {
  return text.split(/[\s,;]+/).filter((a) => a !== '')
}

// passwordNeeded: the stored mail password goes only to the server it was
// entered for.
export function passwordNeeded(host: string, stored: StoredSecrets): boolean {
  return !stored.smtp_password_set || host.trim().toLowerCase() !== stored.smtp_host.toLowerCase()
}

const wholeNumber = (text: string, min: number, max: number) => {
  const t = text.trim()
  const n = /^\d{1,5}$/.test(t) ? Number(t) : Number.NaN
  return n >= min && n <= max ? n : undefined
}

// notificationUpdate trims the form and leaves an untouched secret out, so
// the server keeps the stored one. A channel that is on must be complete.
export function notificationUpdate(
  form: NotificationForm,
  stored: StoredSecrets
): NotificationUpdate {
  const port = wholeNumber(form.smtp_port, 1, 65535)
  const limits = {
    disk_threshold: wholeNumber(form.disk_threshold, 50, 99),
    memory_threshold: wholeNumber(form.memory_threshold, 50, 99),
    cpu_threshold: wholeNumber(form.cpu_threshold, 50, 99),
  }
  const request: NotificationSettingsRequest = {
    enabled: form.enabled,
    chat_id: form.chat_id.trim(),
    email_enabled: form.email_enabled,
    smtp_host: form.smtp_host.trim(),
    smtp_port: port ?? 0,
    smtp_security: form.smtp_security,
    smtp_username: form.smtp_username.trim(),
    email_from: form.email_from.trim(),
    email_to: recipients(form.email_to),
    webhook_enabled: form.webhook_enabled,
    webhook_format: form.webhook_format,
    heartbeat_enabled: form.heartbeat_enabled,
    node_offline: form.node_offline,
    node_expired: form.node_expired,
    fail2ban_ban: form.fail2ban_ban,
    firewall_change: form.firewall_change,
    quota_exceeded: form.quota_exceeded,
    disk_full: form.disk_full,
    memory_high: form.memory_high,
    cpu_high: form.cpu_high,
    reboot_required: form.reboot_required,
    security_updates: form.security_updates,
    wireguard_down: form.wireguard_down,
    web_down: form.web_down,
    disk_threshold: limits.disk_threshold ?? 0,
    memory_threshold: limits.memory_threshold ?? 0,
    cpu_threshold: limits.cpu_threshold ?? 0,
  }
  const token = form.bot_token.trim()
  if (token !== '') request.bot_token = token
  if (form.smtp_password !== '') request.smtp_password = form.smtp_password
  const url = form.webhook_url.trim()
  if (url !== '') request.webhook_url = url
  if (form.webhook_secret !== '') request.webhook_secret = form.webhook_secret
  else if (form.removeWebhookSecret) request.webhook_secret = ''
  const monitor = form.heartbeat_url.trim()
  if (monitor !== '') request.heartbeat_url = monitor

  const fail = (error: string, channel?: NotificationChannel) => ({
    request,
    error: `notifications.errors.${error}`,
    channel,
  })
  if (form.enabled && request.chat_id === '') return fail('chatIdRequired', 'telegram')
  if (form.enabled && token === '' && !stored.token_set) return fail('botTokenRequired', 'telegram')
  if (port === undefined) return fail('port', 'email')
  if (request.smtp_username === '' && form.smtp_password !== '')
    return fail('usernameRequired', 'email')
  if (request.smtp_username !== '' && form.smtp_security === 'none')
    return fail('loginUnencrypted', 'email')
  if (form.email_enabled) {
    if (request.smtp_host === '') return fail('smtpHostRequired', 'email')
    if (request.email_from === '') return fail('fromRequired', 'email')
    if (request.email_to.length === 0) return fail('toRequired', 'email')
    if (
      request.smtp_username !== '' &&
      form.smtp_password === '' &&
      passwordNeeded(form.smtp_host, stored)
    )
      return fail('passwordRequired', 'email')
  }
  if (form.webhook_enabled && url === '' && stored.webhook_host === '')
    return fail('webhookUrlRequired', 'webhook')
  if (form.heartbeat_enabled && monitor === '' && stored.heartbeat_host === '')
    return fail('heartbeatUrlRequired', 'heartbeat')
  if (Object.values(limits).some((v) => v === undefined)) return fail('threshold')
  return { request }
}
