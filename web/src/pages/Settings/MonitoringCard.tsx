import { Activity, Copy } from 'lucide-react'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  useMonitoring,
  useNetworks,
  useNewPrometheusToken,
  useTestOTLP,
  useUpdateMonitoring,
} from '@/api/client'
import { serverText } from '@/api/errors'
import { useConfirm } from '@/components/Confirm'
import { HelpTip } from '@/components/HelpTip'
import { Button, Card, Input, Select } from '@/components/ui'
import { formatDateTime } from '@/i18n'
import {
  logService,
  newHeaders,
  numbersService,
  prometheusConfig,
  pushState,
  readState,
  type ServiceForm,
  serviceChanged,
} from '@/lib/monitoring'
import { hubAddress, isAdminInterface, networkLabel } from '@/lib/networkDisplay'
import { LogSection } from './LogSection'
import { DashboardLink, ModuleStatus, MonitoringSection } from './MonitoringSection'
import { ServiceHeaders, ServiceTest } from './ServiceFields'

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

// useServiceForm holds what is typed for a module that sends; it starts with
// what is stored.
function useServiceForm(enabled?: boolean, url?: string) {
  const [form, setForm] = useState<ServiceForm>({
    enabled: false,
    url: '',
    headers: '',
    removeHeaders: false,
  })
  const change = (c: Partial<ServiceForm>) => setForm((f) => ({ ...f, ...c }))
  useEffect(() => {
    if (enabled !== undefined && url !== undefined) setForm((f) => ({ ...f, enabled, url }))
  }, [enabled, url])
  return [form, change] as const
}

// MonitoringCard: the server's numbers and its log in the user's own
// monitoring system. Prometheus comes and reads the numbers; to an
// OpenTelemetry service the server sends them, and the log to Loki. One form,
// because the first two share the switch for the numbers of single devices.
export const MonitoringCard = () => {
  const { t } = useTranslation('settings')
  const ask = useConfirm()
  const { data } = useMonitoring()
  const { data: networks } = useNetworks()
  const save = useUpdateMonitoring()
  const newToken = useNewPrometheusToken()
  const test = useTestOTLP()
  const [open, setOpen] = useState<{ prometheus?: boolean; otlp?: boolean; logs?: boolean }>({})
  const [on, setOn] = useState(false)
  const [devices, setDevices] = useState(false)
  const [otlp, changeOtlp] = useServiceForm(data?.otlp_enabled, data?.otlp_url)
  const [logs, changeLogs] = useServiceForm(data?.logs_enabled, data?.logs_url)
  const [token, setToken] = useState('') // shown once, right after it was made
  const [networkId, setNetworkId] = useState('')
  const enabled = data?.prometheus_enabled
  const deviceMetrics = data?.device_metrics
  useEffect(() => {
    if (enabled !== undefined) setOn(enabled)
    if (deviceMetrics !== undefined) setDevices(deviceMetrics)
  }, [enabled, deviceMetrics])
  if (!data) return null

  const reads = readState(data, Date.now())
  const numbers = numbersService(data)
  const pushes = pushState(numbers)
  const dirty =
    on !== data.prometheus_enabled ||
    devices !== data.device_metrics ||
    serviceChanged(otlp, numbers) ||
    serviceChanged(logs, logService(data))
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
        otlp_enabled: otlp.enabled,
        otlp_url: otlp.url.trim(),
        otlp_headers: newHeaders(otlp),
        logs_enabled: logs.enabled,
        logs_url: logs.url.trim(),
        logs_headers: newHeaders(logs),
      })
      // The server completes the addresses.
      changeOtlp({ url: saved.otlp_url, headers: '', removeHeaders: false })
      changeLogs({ url: saved.logs_url, headers: '', removeHeaders: false })
    } catch {
      // the failed call shows its own message
    }
  }

  const replaceToken = async () => {
    if (data.prometheus_token_set && !(await ask(t('monitoring.replaceConfirm'), { danger: true })))
      return
    makeToken().catch(() => {}) // the failed call shows its own message
  }

  const toggle = (module: keyof typeof open) => setOpen((o) => ({ ...o, [module]: !o[module] }))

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
          state={reads}
          stateText={t(`monitoring.state.${reads}`)}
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
              <ModuleStatus bad={reads === 'refused' || reads === 'failed'}>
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
                      error: serverText(data.last_failure ?? ''),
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
                  <DashboardLink file="grafana-novusgate.json" name="novusgate-dashboard.json" />
                </li>
              </ol>
            </>
          )}
        </MonitoringSection>

        <MonitoringSection
          id="monitoring-otlp"
          title={t('monitoring.otlp.title')}
          description={t('monitoring.otlp.description')}
          state={pushes}
          stateText={t(`monitoring.service.state.${pushes}`)}
          open={!!open.otlp}
          onToggle={() => toggle('otlp')}
        >
          <div className="flex items-center gap-2">
            <input
              data-help="helpSettings:monitoring.otlpEnabled"
              type="checkbox"
              id="monitoring-otlp-enabled"
              checked={otlp.enabled}
              onChange={(e) => changeOtlp({ enabled: e.target.checked })}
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
            required={otlp.enabled}
            value={otlp.url}
            onChange={(e) => changeOtlp({ url: e.target.value })}
          />
          <ServiceHeaders
            id="monitoring-otlp-headers"
            form={otlp}
            onChange={changeOtlp}
            stored={numbers}
          />
          <p className="text-sm text-gray-500 dark:text-gray-400">
            {t('monitoring.otlp.hint', { name: data.server_name })}
          </p>
          {pushes !== 'off' && (
            <ModuleStatus bad={pushes === 'failed'}>
              {t(`monitoring.otlp.status.${pushes}`, {
                time: formatDateTime(
                  (pushes === 'failed' ? numbers.failedAt : numbers.sentAt) ?? ''
                ),
                error: serverText(numbers.failure ?? ''),
              })}
            </ModuleStatus>
          )}
          <ServiceTest
            text={t('monitoring.otlp.test')}
            ready={!!numbers.url && !dirty}
            loading={test.isPending}
            onTest={() => test.mutate()}
          />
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

        <LogSection
          data={data}
          form={logs}
          onChange={changeLogs}
          dirty={dirty}
          open={!!open.logs}
          onToggle={() => toggle('logs')}
        />

        <Button type="submit" disabled={!dirty} loading={save.isPending}>
          {t('monitoring.save')}
        </Button>
      </form>
    </Card>
  )
}
