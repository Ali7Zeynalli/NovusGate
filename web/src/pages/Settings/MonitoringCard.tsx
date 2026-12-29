import { Activity, Copy, Download } from 'lucide-react'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  useMonitoring,
  useNetworks,
  useNewPrometheusToken,
  useTestOTLP,
  useUpdateMonitoring,
} from '@/api/client'
import { useConfirm } from '@/components/Confirm'
import { HelpTip } from '@/components/HelpTip'
import { Button, Card, Input, Select } from '@/components/ui'
import { formatDateTime } from '@/i18n'
import {
  type PushState,
  prometheusConfig,
  pushState,
  type ReadState,
  readState,
} from '@/lib/monitoring'
import { hubAddress, isAdminInterface, networkLabel } from '@/lib/networkDisplay'
import { ModuleStatus, MonitoringSection } from './MonitoringSection'

const BADGE: Record<ReadState | PushState, 'default' | 'success' | 'warning' | 'danger'> = {
  off: 'default',
  waiting: 'warning',
  reading: 'success',
  silent: 'warning',
  refused: 'danger',
  failed: 'danger',
  sending: 'success',
}

const DASHBOARD = '/grafana-novusgate.json'

const CopyButton = ({ text }: { text: string }) => {
  const { t } = useTranslation('settings')
  const [copied, setCopied] = useState(false)
  return (
    <Button
      type="button"
      variant="secondary"
      size="sm"
      onClick={async () => {
        await navigator.clipboard?.writeText(text)
        setCopied(true)
        setTimeout(() => setCopied(false), 2000)
      }}
    >
      <Copy className="mr-1 h-4 w-4" aria-hidden="true" />
      {t(copied ? 'common:actions.copied' : 'common:actions.copy')}
    </Button>
  )
}

// MonitoringCard: the server's numbers in the user's own monitoring system.
// Prometheus comes and reads them; to an OpenTelemetry service the server
// sends them. One form, because the modules share the switch for the numbers
// of single devices.
export const MonitoringCard = () => {
  const { t } = useTranslation('settings')
  const ask = useConfirm()
  const { data } = useMonitoring()
  const { data: networks } = useNetworks()
  const save = useUpdateMonitoring()
  const newToken = useNewPrometheusToken()
  const test = useTestOTLP()
  const [open, setOpen] = useState<{ prometheus?: boolean; otlp?: boolean }>({})
  const [on, setOn] = useState(false)
  const [devices, setDevices] = useState(false)
  const [otlp, setOtlp] = useState(false)
  const [url, setUrl] = useState('')
  const [headers, setHeaders] = useState('') // write-only: the server returns the names
  const [removeHeaders, setRemoveHeaders] = useState(false)
  const [token, setToken] = useState('') // shown once, right after it was made
  const [networkId, setNetworkId] = useState('')
  const enabled = data?.prometheus_enabled
  const deviceMetrics = data?.device_metrics
  const otlpEnabled = data?.otlp_enabled
  const otlpUrl = data?.otlp_url
  useEffect(() => {
    if (enabled !== undefined) setOn(enabled)
    if (deviceMetrics !== undefined) setDevices(deviceMetrics)
    if (otlpEnabled !== undefined) setOtlp(otlpEnabled)
    if (otlpUrl !== undefined) setUrl(otlpUrl)
  }, [enabled, deviceMetrics, otlpEnabled, otlpUrl])
  if (!data) return null

  const reads = readState(data, Date.now())
  const pushes = pushState(data)
  const storedHeaders = (data.otlp_header_names ?? []).join(', ')
  const dirty =
    on !== data.prometheus_enabled ||
    devices !== data.device_metrics ||
    otlp !== data.otlp_enabled ||
    url.trim() !== data.otlp_url ||
    headers.trim() !== '' ||
    removeHeaders
  const usable = (networks ?? []).filter((n) => hubAddress(n.cidr))
  // Prometheus needs no access to the panel: any network but the admin one is
  // the better first choice.
  const network =
    usable.find((n) => n.id === networkId) ??
    usable.find((n) => !isAdminInterface(n.interface_name)) ??
    usable[0]
  const config = prometheusConfig(hubAddress(network?.cidr ?? ''), token)

  const makeToken = async () => setToken((await newToken.mutateAsync()).token)

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    try {
      // The module needs a token before it can be switched on.
      if (on && !data.prometheus_token_set) await makeToken()
      const saved = await save.mutateAsync({
        prometheus_enabled: on,
        device_metrics: devices,
        otlp_enabled: otlp,
        otlp_url: url.trim(),
        ...(removeHeaders ? { otlp_headers: '' } : headers.trim() && { otlp_headers: headers }),
      })
      setUrl(saved.otlp_url) // completed by the server
      setHeaders('')
      setRemoveHeaders(false)
    } catch {
      // the failed call shows its own message
    }
  }

  const replaceToken = async () => {
    if (data.prometheus_token_set && !(await ask(t('monitoring.replaceConfirm'), { danger: true })))
      return
    makeToken().catch(() => {}) // the failed call shows its own message
  }

  const toggle = (module: 'prometheus' | 'otlp') => setOpen((o) => ({ ...o, [module]: !o[module] }))

  return (
    <Card padding="lg" className="lg:col-span-2">
      <div className="mb-4 space-y-1">
        <div className="flex flex-wrap items-center gap-2">
          <Activity className="h-5 w-5 shrink-0 text-blue-500" aria-hidden="true" />
          <h3 className="text-lg font-semibold">{t('monitoring.title')}</h3>
        </div>
        <p className="text-sm text-gray-500 dark:text-gray-400">{t('monitoring.description')}</p>
      </div>

      <form onSubmit={submit} className="space-y-4">
        <MonitoringSection
          id="monitoring-prometheus"
          title={t('monitoring.prometheus.title')}
          description={t('monitoring.prometheus.description')}
          badge={BADGE[reads]}
          badgeText={t(`monitoring.state.${reads}`)}
          open={!!open.prometheus}
          onToggle={() => toggle('prometheus')}
        >
          <div className="flex items-center gap-2">
            <input
              data-help="helpSettings:monitoring.enabled"
              type="checkbox"
              id="monitoring-enabled"
              checked={on}
              onChange={(e) => setOn(e.target.checked)}
              className="rounded"
            />
            <label htmlFor="monitoring-enabled" className="text-sm font-medium">
              {t('monitoring.enabled')}
            </label>
            <HelpTip k="helpSettings:monitoring.enabled" />
          </div>
          {data.prometheus_enabled && (
            <>
              <ModuleStatus bad={BADGE[reads] === 'danger'}>
                {reads === 'refused'
                  ? t(`monitoring.refused.${data.last_refused}`, {
                      time: formatDateTime(data.last_refused_at ?? ''),
                      from: data.refused_from,
                    })
                  : t(`monitoring.status.${reads}`, {
                      time: formatDateTime(
                        (reads === 'failed' ? data.last_failed_at : data.last_read_at) ?? ''
                      ),
                      from: data.last_read_from,
                      error: data.last_failure,
                    })}
              </ModuleStatus>

              <ol className="list-decimal space-y-5 pl-5 text-sm marker:font-semibold">
                <li className="space-y-2">
                  <p className="font-medium">{t('monitoring.steps.connect')}</p>
                  <p className="text-gray-500 dark:text-gray-400">
                    {t('monitoring.steps.connectHint')}
                  </p>
                  <div className="max-w-md">
                    <Select
                      label={t('monitoring.network')}
                      help="helpSettings:monitoring.network"
                      value={network?.id ?? ''}
                      onChange={(e) => setNetworkId(e.target.value)}
                      options={usable.map((n) => ({
                        value: n.id,
                        label: `${networkLabel(n, t).name} (${n.cidr})`,
                      }))}
                    />
                  </div>
                </li>
                <li className="space-y-2">
                  <p className="font-medium">{t('monitoring.steps.config')}</p>
                  <p className="text-gray-500 dark:text-gray-400">
                    {token
                      ? t('monitoring.tokenOnce')
                      : t('monitoring.tokenHidden', {
                          time: formatDateTime(data.prometheus_token_at ?? ''),
                        })}
                  </p>
                  <pre className="overflow-x-auto rounded-lg bg-gray-100 p-3 font-mono text-xs dark:bg-gray-900">
                    {config}
                  </pre>
                  <div className="flex flex-wrap gap-2">
                    <CopyButton text={config} />
                    <Button
                      type="button"
                      variant="secondary"
                      size="sm"
                      loading={newToken.isPending}
                      onClick={replaceToken}
                    >
                      {t('monitoring.newToken')}
                    </Button>
                  </div>
                </li>
                <li className="space-y-2">
                  <p className="font-medium">{t('monitoring.steps.dashboard')}</p>
                  <p className="text-gray-500 dark:text-gray-400">
                    {t('monitoring.steps.dashboardHint')}
                  </p>
                  <a
                    href={DASHBOARD}
                    download="novusgate-dashboard.json"
                    className="inline-flex items-center rounded-lg bg-gray-200 px-3 py-1.5 text-sm font-medium text-gray-900 hover:bg-gray-300 focus:outline-none focus:ring-2 focus:ring-gray-500 dark:bg-gray-700 dark:text-gray-100 dark:hover:bg-gray-600"
                  >
                    <Download className="mr-1 h-4 w-4" aria-hidden="true" />
                    {t('monitoring.dashboard')}
                  </a>
                </li>
              </ol>
            </>
          )}
        </MonitoringSection>

        <MonitoringSection
          id="monitoring-otlp"
          title={t('monitoring.otlp.title')}
          description={t('monitoring.otlp.description')}
          badge={BADGE[pushes]}
          badgeText={t(`monitoring.otlp.state.${pushes}`)}
          open={!!open.otlp}
          onToggle={() => toggle('otlp')}
        >
          <div className="flex items-center gap-2">
            <input
              data-help="helpSettings:monitoring.otlpEnabled"
              type="checkbox"
              id="monitoring-otlp-enabled"
              checked={otlp}
              onChange={(e) => setOtlp(e.target.checked)}
              className="rounded"
            />
            <label htmlFor="monitoring-otlp-enabled" className="text-sm font-medium">
              {t('monitoring.otlp.enabled')}
            </label>
            <HelpTip k="helpSettings:monitoring.otlpEnabled" />
          </div>
          <Input
            label={t('monitoring.otlp.url')}
            help="helpSettings:monitoring.otlpUrl"
            autoComplete="off"
            placeholder={t('monitoring.otlp.urlPlaceholder')}
            required={otlp}
            value={url}
            onChange={(e) => setUrl(e.target.value)}
          />
          <div className="space-y-1">
            <div className="flex items-center gap-1">
              <label htmlFor="monitoring-otlp-headers" className="text-sm font-medium">
                {t('monitoring.otlp.headers')}
              </label>
              <HelpTip k="helpSettings:monitoring.otlpHeaders" />
            </div>
            <textarea
              data-help="helpSettings:monitoring.otlpHeaders"
              id="monitoring-otlp-headers"
              rows={3}
              autoComplete="off"
              spellCheck={false}
              disabled={removeHeaders}
              placeholder={
                storedHeaders
                  ? t('monitoring.otlp.headersStored', { names: storedHeaders })
                  : t('monitoring.otlp.headersPlaceholder')
              }
              value={headers}
              onChange={(e) => setHeaders(e.target.value)}
              className="w-full rounded-lg border border-gray-300 bg-white px-3 py-2 font-mono text-xs text-gray-900 focus:outline-none focus:ring-2 focus:ring-blue-500 disabled:opacity-50 dark:border-gray-600 dark:bg-gray-800 dark:text-gray-100"
            />
          </div>
          {data.otlp_headers_set && (
            <div className="flex items-center gap-2">
              <input
                data-help="helpSettings:monitoring.otlpHeadersRemove"
                type="checkbox"
                id="monitoring-otlp-headers-remove"
                checked={removeHeaders}
                onChange={(e) => {
                  setRemoveHeaders(e.target.checked)
                  setHeaders('')
                }}
                className="rounded"
              />
              <label htmlFor="monitoring-otlp-headers-remove" className="text-sm">
                {t('monitoring.otlp.headersRemove')}
              </label>
              <HelpTip k="helpSettings:monitoring.otlpHeadersRemove" />
            </div>
          )}
          <p className="text-sm text-gray-500 dark:text-gray-400">
            {t('monitoring.otlp.hint', { name: data.server_name })}
          </p>
          {pushes !== 'off' && (
            <ModuleStatus bad={pushes === 'failed'}>
              {t(`monitoring.otlp.status.${pushes}`, {
                time: formatDateTime(
                  (pushes === 'failed' ? data.otlp_last_failed_at : data.otlp_last_sent_at) ?? ''
                ),
                error: data.otlp_last_failure,
              })}
            </ModuleStatus>
          )}
          <div className="flex flex-wrap items-center gap-3">
            <Button
              type="button"
              variant="secondary"
              loading={test.isPending}
              disabled={!data.otlp_url || dirty}
              onClick={() => test.mutate()}
            >
              {t('monitoring.otlp.test')}
            </Button>
            {(!data.otlp_url || dirty) && (
              <span className="text-sm text-gray-500 dark:text-gray-400">
                {t('monitoring.otlp.saveFirst')}
              </span>
            )}
          </div>
        </MonitoringSection>

        <div className="flex items-center gap-2">
          <input
            data-help="helpSettings:monitoring.devices"
            type="checkbox"
            id="monitoring-devices"
            checked={devices}
            onChange={(e) => setDevices(e.target.checked)}
            className="rounded"
          />
          <label htmlFor="monitoring-devices" className="text-sm font-medium">
            {t('monitoring.devices')}
          </label>
          <HelpTip k="helpSettings:monitoring.devices" />
        </div>
        <Button type="submit" disabled={!dirty} loading={save.isPending}>
          {t('monitoring.save')}
        </Button>
      </form>
    </Card>
  )
}
