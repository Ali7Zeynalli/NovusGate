import { Activity, Copy, Download } from 'lucide-react'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  useMonitoring,
  useNetworks,
  useNewPrometheusToken,
  useUpdateMonitoring,
} from '@/api/client'
import { useConfirm } from '@/components/Confirm'
import { HelpTip } from '@/components/HelpTip'
import { Badge, Button, Card, Select } from '@/components/ui'
import { formatDateTime } from '@/i18n'
import { prometheusConfig, type ReadState, readState } from '@/lib/monitoring'
import { hubAddress, isAdminInterface, networkLabel } from '@/lib/networkDisplay'

const BADGE: Record<ReadState, 'default' | 'success' | 'warning' | 'danger'> = {
  off: 'default',
  waiting: 'warning',
  reading: 'success',
  silent: 'warning',
  refused: 'danger',
  failed: 'danger',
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

// MonitoringCard: Prometheus reads the server's numbers, Grafana draws them.
// The card switches that on, makes the token, writes the text Prometheus
// needs and says whether the reads arrive.
export const MonitoringCard = () => {
  const { t } = useTranslation('settings')
  const ask = useConfirm()
  const { data } = useMonitoring()
  const { data: networks } = useNetworks()
  const save = useUpdateMonitoring()
  const newToken = useNewPrometheusToken()
  const [on, setOn] = useState(false)
  const [devices, setDevices] = useState(false)
  const [token, setToken] = useState('') // shown once, right after it was made
  const [networkId, setNetworkId] = useState('')
  const enabled = data?.prometheus_enabled
  const deviceMetrics = data?.device_metrics
  useEffect(() => {
    if (enabled !== undefined) setOn(enabled)
    if (deviceMetrics !== undefined) setDevices(deviceMetrics)
  }, [enabled, deviceMetrics])
  if (!data) return null

  const state = readState(data, Date.now())
  const dirty = on !== data.prometheus_enabled || devices !== data.device_metrics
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
      await save.mutateAsync({ prometheus_enabled: on, device_metrics: devices })
    } catch {
      // the failed call shows its own message
    }
  }

  const replaceToken = async () => {
    if (data.prometheus_token_set && !(await ask(t('monitoring.replaceConfirm'), { danger: true })))
      return
    makeToken().catch(() => {}) // the failed call shows its own message
  }

  return (
    <Card padding="lg" className="lg:col-span-2">
      <div className="mb-4 space-y-1">
        <div className="flex flex-wrap items-center gap-2">
          <Activity className="h-5 w-5 shrink-0 text-blue-500" aria-hidden="true" />
          <h3 className="text-lg font-semibold">{t('monitoring.title')}</h3>
          <Badge variant={BADGE[state]}>{t(`monitoring.state.${state}`)}</Badge>
        </div>
        <p className="text-sm text-gray-500 dark:text-gray-400">{t('monitoring.description')}</p>
      </div>

      <form onSubmit={submit} className="space-y-3">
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

      {data.prometheus_enabled && (
        <div className="mt-5 space-y-5 border-t border-gray-200 pt-5 dark:border-gray-700">
          <p
            aria-live="polite"
            className={`break-words text-sm ${
              BADGE[state] === 'danger'
                ? 'text-red-700 dark:text-red-400'
                : 'text-gray-600 dark:text-gray-300'
            }`}
          >
            {state === 'refused'
              ? t(`monitoring.refused.${data.last_refused}`, {
                  time: formatDateTime(data.last_refused_at ?? ''),
                  from: data.refused_from,
                })
              : t(`monitoring.status.${state}`, {
                  time: formatDateTime(
                    (state === 'failed' ? data.last_failed_at : data.last_read_at) ?? ''
                  ),
                  from: data.last_read_from,
                  error: data.last_failure,
                })}
          </p>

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
        </div>
      )}
    </Card>
  )
}
