import { useTranslation } from 'react-i18next'
import { useTestLogs } from '@/api/client'
import { serverText } from '@/api/errors'
import { HelpTip } from '@/components/HelpTip'
import { Input } from '@/components/ui'
import { formatDateTime } from '@/i18n'
import { logService, pushState, type ServiceForm } from '@/lib/monitoring'
import type { MonitoringSettings } from '@/types'
import { DashboardLink, ModuleStatus, MonitoringSection } from './MonitoringSection'
import { ServiceHeaders, ServiceTest } from './ServiceFields'

// LogSection: the server sends the lines of its log to Loki or another log
// service that takes OpenTelemetry.
export const LogSection = ({
  data,
  form,
  onChange,
  dirty,
  open,
  onToggle,
}: {
  data: MonitoringSettings
  form: ServiceForm
  onChange: (change: Partial<ServiceForm>) => void
  dirty: boolean
  open: boolean
  onToggle: () => void
}) => {
  const { t } = useTranslation('settings')
  const test = useTestLogs()
  const stored = logService(data)
  const state = pushState(stored)
  return (
    <MonitoringSection
      id="monitoring-logs"
      title={t('monitoring.logs.title')}
      description={t('monitoring.logs.description')}
      state={state}
      stateText={t(`monitoring.service.state.${state}`)}
      open={open}
      onToggle={onToggle}
    >
      <div className="flex items-center gap-2">
        <input
          data-help="helpSettings:monitoring.logsEnabled"
          type="checkbox"
          id="monitoring-logs-enabled"
          checked={form.enabled}
          onChange={(e) => onChange({ enabled: e.target.checked })}
          className="rounded"
        />
        <label htmlFor="monitoring-logs-enabled" className="text-sm font-medium">
          {t('monitoring.logs.enabled')}
        </label>
        <HelpTip k="helpSettings:monitoring.logsEnabled" />
      </div>
      <Input
        label={t('monitoring.logs.url')}
        help="helpSettings:monitoring.logsUrl"
        autoComplete="off"
        placeholder={t('monitoring.logs.urlPlaceholder')}
        required={form.enabled}
        value={form.url}
        onChange={(e) => onChange({ url: e.target.value })}
      />
      <ServiceHeaders
        id="monitoring-logs-headers"
        form={form}
        onChange={onChange}
        stored={stored}
      />
      <p className="text-sm text-gray-500 dark:text-gray-400">
        {t('monitoring.logs.hint', { name: data.server_name })}
      </p>
      {state !== 'off' && (
        <ModuleStatus bad={state === 'failed'}>
          {[
            t(`monitoring.logs.status.${state}`, {
              time: formatDateTime((state === 'failed' ? stored.failedAt : stored.sentAt) ?? ''),
              error: serverText(stored.failure ?? ''),
            }),
            // A few lines always wait for the next message; that is no news.
            state === 'failed' &&
              data.logs_waiting > 0 &&
              t('monitoring.logs.waiting', { count: data.logs_waiting }),
            data.logs_lost > 0 && t('monitoring.logs.lost', { count: data.logs_lost }),
          ]
            .filter(Boolean)
            .join(' ')}
        </ModuleStatus>
      )}
      <ServiceTest
        text={t('monitoring.logs.test')}
        ready={!!stored.url && !dirty}
        loading={test.isPending}
        onTest={() => test.mutate()}
      />
      {stored.enabled && (
        <div className="space-y-2 text-sm">
          <p className="text-gray-500 dark:text-gray-400">{t('monitoring.logs.dashboardHint')}</p>
          <DashboardLink file="grafana-novusgate-logs.json" name="novusgate-log-dashboard.json" />
        </div>
      )}
    </MonitoringSection>
  )
}
