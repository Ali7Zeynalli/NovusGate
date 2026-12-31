import { Bell, ChevronDown } from 'lucide-react'
import { type ReactNode, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  useNotificationSettings,
  useNotificationStatus,
  useTestNotification,
  useUpdateNotificationSettings,
} from '@/api/client'
import { serverText } from '@/api/errors'
import { HelpTip } from '@/components/HelpTip'
import { Badge, Button, Card, Input, Select } from '@/components/ui'
import { formatDateTime } from '@/i18n'
import {
  type NotificationChannel,
  type NotificationEvents,
  type NotificationForm,
  type NotificationThreshold,
  notificationUpdate,
  passwordNeeded,
  portFor,
} from '@/lib/notifications'
import type { NotificationChannelStatus, NotificationSettings } from '@/types'

// Each event's label is settings:notifications.events.<key>.
const DEVICE_EVENTS: (keyof NotificationEvents)[] = [
  'node_offline',
  'node_expired',
  'quota_exceeded',
  'fail2ban_ban',
  'firewall_change',
]

const SERVER_EVENTS: { event: keyof NotificationEvents; threshold?: NotificationThreshold }[] = [
  { event: 'wireguard_down' },
  { event: 'web_down' },
  { event: 'disk_full', threshold: 'disk_threshold' },
  { event: 'memory_high', threshold: 'memory_threshold' },
  { event: 'cpu_high', threshold: 'cpu_threshold' },
  { event: 'reboot_required' },
  { event: 'security_updates' },
]

const toForm = (s: NotificationSettings): NotificationForm => ({
  ...s,
  smtp_port: String(s.smtp_port),
  email_to: s.email_to.join(', '),
  disk_threshold: String(s.disk_threshold),
  memory_threshold: String(s.memory_threshold),
  cpu_threshold: String(s.cpu_threshold),
  bot_token: '',
  smtp_password: '',
  webhook_url: '',
  webhook_secret: '',
  removeWebhookSecret: false,
  heartbeat_url: '',
})

// ChannelSection: one way to receive the messages, or the sign of life for
// an outside monitor, closed until it is opened or switched on. Its state is
// said in words, and the last failed delivery with the reason. The sign of
// life has wording of its own (<key>_heartbeat in the locale).
const ChannelSection = ({
  channel,
  open,
  onToggle,
  on,
  active,
  onSwitch,
  complete,
  dirty,
  status,
  testing,
  onTest,
  children,
}: {
  channel: NotificationChannel
  open: boolean
  onToggle: () => void
  on: boolean // in the form
  active: boolean // saved
  onSwitch: (on: boolean) => void
  complete: boolean // saved with everything it needs
  dirty: boolean
  status?: NotificationChannelStatus
  testing: boolean
  onTest: () => void
  children: ReactNode
}) => {
  const { t } = useTranslation('settings')
  const failed = !!status?.last_error_at
  const context = channel === 'heartbeat' ? 'heartbeat' : undefined
  return (
    <section className="rounded-lg border border-gray-200 dark:border-gray-700">
      <h4>
        <button
          type="button"
          aria-expanded={open}
          aria-controls={`notify-${channel}`}
          onClick={onToggle}
          className="flex w-full items-center gap-3 rounded-lg px-4 py-3 text-left focus:outline-none focus:ring-2 focus:ring-blue-500"
        >
          <span className="min-w-0 flex-1">
            <span className="block text-sm font-semibold">
              {t(`notifications.channels.${channel}.title`)}
            </span>
            <span className="block text-sm text-gray-500 dark:text-gray-400">
              {t(`notifications.channels.${channel}.description`)}
            </span>
          </span>
          <Badge variant={!active ? 'default' : failed ? 'danger' : 'success'}>
            {t(`notifications.state.${!active ? 'off' : failed ? 'failed' : 'on'}`, { context })}
          </Badge>
          <ChevronDown
            className={`h-4 w-4 shrink-0 transition-transform ${open ? 'rotate-180' : ''}`}
            aria-hidden="true"
          />
        </button>
      </h4>
      {open && (
        <div id={`notify-${channel}`} className="space-y-4 px-4 pb-4">
          <div className="flex items-center gap-2">
            <input
              data-help="helpSettings:notifications.enabled"
              type="checkbox"
              id={`notify-${channel}-enabled`}
              checked={on}
              onChange={(e) => onSwitch(e.target.checked)}
              className="rounded"
            />
            <label htmlFor={`notify-${channel}-enabled`} className="text-sm font-medium">
              {t(`notifications.channels.${channel}.enabled`)}
            </label>
            {context ? (
              <HelpTip k="helpSettings:notifications.heartbeat" />
            ) : (
              <HelpTip k="helpSettings:notifications.enabled" />
            )}
          </div>
          {children}
          {failed && (
            <p className="break-words text-sm text-red-600 dark:text-red-400">
              {t('notifications.lastError', {
                context,
                time: formatDateTime(status?.last_error_at),
                error: serverText(status?.last_error ?? ''),
              })}
            </p>
          )}
          {!failed && status?.last_sent_at && (
            <p className="text-sm text-gray-500 dark:text-gray-400">
              {t('notifications.lastSent', {
                context,
                time: formatDateTime(status.last_sent_at),
              })}
            </p>
          )}
          <div className="flex flex-wrap items-center gap-3">
            <Button
              type="button"
              variant="secondary"
              loading={testing}
              disabled={!complete || dirty}
              onClick={onTest}
            >
              {t('notifications.sendTest', { context })}
            </Button>
            {(!complete || dirty) && (
              <span className="text-sm text-gray-500 dark:text-gray-400">
                {t(dirty ? 'notifications.saveFirst' : 'notifications.fillFirst', { context })}
              </span>
            )}
          </div>
        </div>
      )}
    </section>
  )
}

// NotificationsCard: where messages go (Telegram, email, webhook), what is
// reported, and the outside monitor for a server that is down (P8;
// 2026-12-28). Secrets are write-only: the server never
// returns them, and an empty field keeps the stored one.
export const NotificationsCard = () => {
  const { t } = useTranslation('settings')
  const { data, isLoading } = useNotificationSettings()
  const { data: statuses } = useNotificationStatus()
  const save = useUpdateNotificationSettings()
  const test = useTestNotification()
  const beat = useTestNotification(true)
  const [form, setForm] = useState<NotificationForm>()
  const [open, setOpen] = useState<Partial<Record<NotificationChannel, boolean>>>({})
  // error holds a settings locale key from notificationUpdate.
  const [error, setError] = useState('')

  useEffect(() => {
    if (data) setForm(toForm(data))
  }, [data])

  if (isLoading || !data || !form) {
    return (
      <Card padding="lg" className="lg:col-span-2">
        <p className="text-sm text-gray-500 dark:text-gray-400">{t('common:state.loading')}</p>
      </Card>
    )
  }

  const set = (change: Partial<NotificationForm>) => setForm({ ...form, ...change })
  const dirty = JSON.stringify(form) !== JSON.stringify(toForm(data))
  const on: Record<NotificationChannel, boolean> = {
    telegram: form.enabled,
    email: form.email_enabled,
    webhook: form.webhook_enabled,
    heartbeat: form.heartbeat_enabled,
  }
  const active: Record<NotificationChannel, boolean> = {
    telegram: data.enabled,
    email: data.email_enabled,
    webhook: data.webhook_enabled,
    heartbeat: data.heartbeat_enabled,
  }
  const complete: Record<NotificationChannel, boolean> = {
    telegram: data.token_set && data.chat_id !== '',
    email:
      data.smtp_host !== '' &&
      data.email_from !== '' &&
      data.email_to.length > 0 &&
      (data.smtp_username === '' || data.smtp_password_set),
    webhook: data.webhook_host !== '',
    heartbeat: data.heartbeat_host !== '',
  }

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    const { request, error: invalid, channel } = notificationUpdate(form, data)
    setError(invalid ?? '')
    if (channel) setOpen({ ...open, [channel]: true })
    if (invalid) return
    // Not left to the effect above: a new secret alone changes nothing in the
    // answer, and the typed one would stay in the form.
    save.mutate(request, { onSuccess: (saved) => setForm(toForm(saved)) })
  }

  const section = (channel: NotificationChannel, onSwitch: (on: boolean) => void) => ({
    channel,
    open: open[channel] ?? on[channel],
    onToggle: () => setOpen({ ...open, [channel]: !(open[channel] ?? on[channel]) }),
    on: on[channel],
    active: active[channel],
    onSwitch: (value: boolean) => {
      setOpen({ ...open, [channel]: true })
      onSwitch(value)
    },
    complete: complete[channel],
    dirty,
    status: statuses?.find((s) => s.channel === channel),
    testing:
      channel === 'heartbeat' ? beat.isPending : test.isPending && test.variables === channel,
    onTest: () => (channel === 'heartbeat' ? beat : test).mutate(channel),
  })

  const stored = t('notifications.tokenStored')
  const eventRow = (ev: keyof NotificationEvents) => (
    <div className="flex items-center gap-2">
      <input
        data-help="helpSettings:notifications.events"
        type="checkbox"
        id={`notify-${ev}`}
        checked={form[ev]}
        onChange={(e) => set({ [ev]: e.target.checked })}
        className="rounded"
      />
      <label htmlFor={`notify-${ev}`} className="text-sm">
        {t(`notifications.events.${ev}`)}
      </label>
    </div>
  )

  return (
    <Card padding="lg" className="lg:col-span-2">
      <div className="mb-4 flex items-start gap-2">
        <Bell className="mt-0.5 h-5 w-5 shrink-0 text-blue-500" />
        <div>
          <h3 className="text-lg font-semibold">{t('notifications.title')}</h3>
          <p className="text-sm text-gray-500 dark:text-gray-400">
            {t('notifications.description')}
          </p>
        </div>
      </div>
      <form onSubmit={submit} className="space-y-6" noValidate>
        <div className="space-y-3">
          <ChannelSection {...section('telegram', (enabled) => set({ enabled }))}>
            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              <Input
                label={t('notifications.chatId')}
                help="helpSettings:notifications.chatId"
                placeholder={t('notifications.chatIdPlaceholder')}
                value={form.chat_id}
                onChange={(e) => set({ chat_id: e.target.value })}
              />
              <Input
                label={t('notifications.botToken')}
                help="helpSettings:notifications.botToken"
                type="password"
                autoComplete="off"
                placeholder={data.token_set ? stored : '123456789:ABC…'}
                value={form.bot_token}
                onChange={(e) => set({ bot_token: e.target.value })}
              />
            </div>
          </ChannelSection>

          <ChannelSection {...section('email', (email_enabled) => set({ email_enabled }))}>
            <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
              <Input
                label={t('notifications.smtpHost')}
                help="helpSettings:notifications.smtpHost"
                placeholder={t('notifications.examples.smtpHost')}
                value={form.smtp_host}
                onChange={(e) => set({ smtp_host: e.target.value })}
              />
              <Select
                label={t('notifications.smtpSecurity')}
                help="helpSettings:notifications.smtpSecurity"
                value={form.smtp_security}
                onChange={(e) =>
                  set({
                    smtp_security: e.target.value,
                    smtp_port: portFor(e.target.value, form.smtp_port),
                  })
                }
                options={['starttls', 'tls', 'none'].map((value) => ({
                  value,
                  label: t(`notifications.security.${value}`),
                }))}
              />
              <Input
                label={t('notifications.smtpPort')}
                help="helpSettings:notifications.smtpPort"
                inputMode="numeric"
                value={form.smtp_port}
                onChange={(e) => set({ smtp_port: e.target.value })}
              />
            </div>
            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              <Input
                label={t('notifications.smtpUsername')}
                help="helpSettings:notifications.smtpUsername"
                autoComplete="off"
                value={form.smtp_username}
                onChange={(e) => set({ smtp_username: e.target.value })}
              />
              <Input
                label={t('notifications.smtpPassword')}
                help="helpSettings:notifications.smtpPassword"
                type="password"
                autoComplete="new-password"
                placeholder={passwordNeeded(form.smtp_host, data) ? '' : stored}
                value={form.smtp_password}
                onChange={(e) => set({ smtp_password: e.target.value })}
              />
              <Input
                label={t('notifications.emailFrom')}
                help="helpSettings:notifications.emailFrom"
                type="email"
                placeholder={t('notifications.examples.emailFrom')}
                value={form.email_from}
                onChange={(e) => set({ email_from: e.target.value })}
              />
              <Input
                label={t('notifications.emailTo')}
                help="helpSettings:notifications.emailTo"
                placeholder={t('notifications.examples.emailTo')}
                value={form.email_to}
                onChange={(e) => set({ email_to: e.target.value })}
              />
            </div>
          </ChannelSection>

          <ChannelSection {...section('webhook', (webhook_enabled) => set({ webhook_enabled }))}>
            <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
              <div className="md:col-span-2">
                <Input
                  label={t('notifications.webhookUrl')}
                  help="helpSettings:notifications.webhookUrl"
                  autoComplete="off"
                  placeholder={
                    data.webhook_host
                      ? t('notifications.urlStored', { host: data.webhook_host })
                      : 'https://hooks.example.com/…'
                  }
                  value={form.webhook_url}
                  onChange={(e) => set({ webhook_url: e.target.value })}
                />
              </div>
              <Select
                label={t('notifications.webhookFormat')}
                help="helpSettings:notifications.webhookFormat"
                value={form.webhook_format}
                onChange={(e) => set({ webhook_format: e.target.value })}
                options={['json', 'slack', 'discord'].map((value) => ({
                  value,
                  label: t(`notifications.format.${value}`),
                }))}
              />
            </div>
            <Input
              label={t('notifications.webhookSecret')}
              help="helpSettings:notifications.webhookSecret"
              type="password"
              autoComplete="new-password"
              placeholder={
                data.webhook_secret_set && !form.removeWebhookSecret
                  ? stored
                  : t('notifications.optional')
              }
              value={form.webhook_secret}
              onChange={(e) => set({ webhook_secret: e.target.value })}
            />
            {data.webhook_secret_set && (
              <div className="flex items-center gap-2">
                <input
                  data-help="helpSettings:notifications.webhookSecretRemove"
                  type="checkbox"
                  id="notify-secret-remove"
                  checked={form.removeWebhookSecret}
                  onChange={(e) => set({ removeWebhookSecret: e.target.checked })}
                  className="rounded"
                />
                <label htmlFor="notify-secret-remove" className="text-sm">
                  {t('notifications.webhookSecretRemove')}
                </label>
                <HelpTip k="helpSettings:notifications.webhookSecretRemove" />
              </div>
            )}
          </ChannelSection>
        </div>

        <div className="grid grid-cols-1 gap-6 md:grid-cols-2">
          <fieldset className="space-y-2">
            <legend className="mb-1 text-sm font-medium">
              {t('notifications.notifyWhen')}
              <HelpTip k="helpSettings:notifications.events" />
            </legend>
            {DEVICE_EVENTS.map((ev) => (
              <div key={ev}>{eventRow(ev)}</div>
            ))}
          </fieldset>
          <fieldset className="space-y-2">
            <legend className="mb-1 text-sm font-medium">
              {t('notifications.serverEvents')}
              <HelpTip k="helpSettings:notifications.serverEvents" />
            </legend>
            {SERVER_EVENTS.map(({ event, threshold }) => (
              <div key={event} className="flex flex-wrap items-center gap-x-2 gap-y-1">
                {eventRow(event)}
                {threshold && (
                  <span className="inline-flex items-center gap-1 text-sm">
                    <input
                      data-help="helpSettings:notifications.threshold"
                      type="text"
                      inputMode="numeric"
                      aria-label={t(`notifications.thresholds.${threshold}`)}
                      disabled={!form[event]}
                      value={form[threshold]}
                      onChange={(e) => set({ [threshold]: e.target.value })}
                      className="w-12 rounded border border-gray-300 px-2 py-0.5 text-right text-sm focus:outline-none focus:ring-2 focus:ring-blue-500 disabled:opacity-50 dark:border-gray-600 dark:bg-gray-800"
                    />
                    %
                    <HelpTip k="helpSettings:notifications.threshold" />
                  </span>
                )}
              </div>
            ))}
          </fieldset>
        </div>

        <ChannelSection
          {...section('heartbeat', (heartbeat_enabled) => set({ heartbeat_enabled }))}
        >
          <ol className="list-decimal space-y-1 pl-5 text-sm">
            {['service', 'address', 'alert'].map((step) => (
              <li key={step}>{t(`notifications.heartbeatSteps.${step}`)}</li>
            ))}
          </ol>
          <Input
            label={t('notifications.heartbeatUrl')}
            help="helpSettings:notifications.heartbeatUrl"
            autoComplete="off"
            placeholder={
              data.heartbeat_host
                ? t('notifications.urlStored', { host: data.heartbeat_host })
                : 'https://hc-ping.com/…'
            }
            value={form.heartbeat_url}
            onChange={(e) => set({ heartbeat_url: e.target.value })}
          />
        </ChannelSection>

        {error && (
          <p role="alert" className="text-sm text-red-600 dark:text-red-400">
            {t(error)}
          </p>
        )}
        <Button type="submit" loading={save.isPending} disabled={!dirty}>
          {t('common:actions.save')}
        </Button>
      </form>
    </Card>
  )
}
