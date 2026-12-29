import { useTranslation } from 'react-i18next'
import { HelpTip } from '@/components/HelpTip'
import { Button } from '@/components/ui'
import type { Service, ServiceForm } from '@/lib/monitoring'

// What the monitoring modules that send have in common: the headers with the
// key of the service, and the button that tries the saved settings.

export const ServiceHeaders = ({
  id,
  form,
  onChange,
  stored,
}: {
  id: string
  form: ServiceForm
  onChange: (change: Partial<ServiceForm>) => void
  stored: Service
}) => {
  const { t } = useTranslation('settings')
  return (
    <>
      <div className="space-y-1">
        <div className="flex items-center gap-1">
          <label htmlFor={id} className="text-sm font-medium">
            {t('monitoring.service.headers')}
          </label>
          <HelpTip k="helpSettings:monitoring.serviceHeaders" />
        </div>
        <textarea
          data-help="helpSettings:monitoring.serviceHeaders"
          id={id}
          rows={3}
          autoComplete="off"
          spellCheck={false}
          disabled={form.removeHeaders}
          placeholder={
            stored.headerNames.length > 0
              ? t('monitoring.service.headersStored', { names: stored.headerNames.join(', ') })
              : t('monitoring.service.headersPlaceholder')
          }
          value={form.headers}
          onChange={(e) => onChange({ headers: e.target.value })}
          className="w-full rounded-lg border border-gray-300 bg-white px-3 py-2 font-mono text-xs text-gray-900 focus:outline-none focus:ring-2 focus:ring-blue-500 disabled:opacity-50 dark:border-gray-600 dark:bg-gray-800 dark:text-gray-100"
        />
      </div>
      {stored.headersSet && (
        <div className="flex items-center gap-2">
          <input
            data-help="helpSettings:monitoring.serviceHeadersRemove"
            type="checkbox"
            id={`${id}-remove`}
            checked={form.removeHeaders}
            onChange={(e) => onChange({ removeHeaders: e.target.checked, headers: '' })}
            className="rounded"
          />
          <label htmlFor={`${id}-remove`} className="text-sm">
            {t('monitoring.service.headersRemove')}
          </label>
          <HelpTip k="helpSettings:monitoring.serviceHeadersRemove" />
        </div>
      )}
    </>
  )
}

export const ServiceTest = ({
  text,
  ready,
  loading,
  onTest,
}: {
  text: string
  ready: boolean // an address is saved, and nothing on the page is unsaved
  loading: boolean
  onTest: () => void
}) => {
  const { t } = useTranslation('settings')
  return (
    <div className="flex flex-wrap items-center gap-3">
      <Button
        type="button"
        variant="secondary"
        loading={loading}
        disabled={!ready}
        onClick={onTest}
      >
        {text}
      </Button>
      {!ready && (
        <span className="text-sm text-gray-500 dark:text-gray-400">
          {t('monitoring.service.saveFirst')}
        </span>
      )}
    </div>
  )
}
