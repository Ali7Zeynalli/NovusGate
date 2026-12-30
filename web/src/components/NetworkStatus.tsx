import { Activity, Globe, RotateCw } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useAllowed, useRestartNetworkInterface } from '@/api/client'
import { serverText } from '@/api/errors'
import { dnsState, interfaceState } from '@/lib/networkDisplay'
import type { Network } from '@/types'

// NetworkInterfaceStatus: whether the network's hub interface runs on the
// server, as the server reports it. When it is down it says why and offers
// a restart (operators and admins); the server also retries every 30 s.
export const NetworkInterfaceStatus = ({ network }: { network: Network }) => {
  const { t } = useTranslation('networks')
  const canEdit = useAllowed('networks', 'edit')
  const restart = useRestartNetworkInterface()
  const { state, reason: said } = interfaceState(network)
  const reason = serverText(said)
  const tone = {
    up: 'text-green-600 dark:text-green-400',
    down: 'text-red-600 dark:text-red-400',
    unknown: 'text-gray-500 dark:text-gray-400',
  }[state]
  return (
    <div className="space-y-2 text-sm">
      <div className="flex items-center justify-between gap-2">
        <span className="flex items-center gap-2 text-gray-500 dark:text-gray-400">
          <Activity className="h-4 w-4" aria-hidden="true" />
          {t('common:fields.status')}
        </span>
        <span className={`font-medium ${tone}`}>{t(`status.${state}`)}</span>
      </div>
      {state === 'down' && (
        <div className="rounded-lg bg-red-50 p-2 text-xs text-red-800 dark:bg-red-900/20 dark:text-red-200">
          <p>{t('status.downHint')}</p>
          {reason && (
            <p className="mt-1 line-clamp-[8] break-words font-mono" title={reason}>
              {reason}
            </p>
          )}
          {canEdit && (
            <button
              type="button"
              onClick={() => restart.mutate(network.id)}
              disabled={restart.isPending}
              className="mt-2 inline-flex items-center gap-1 rounded-md bg-red-600 px-2 py-1 font-medium text-white hover:bg-red-700 disabled:opacity-50"
            >
              <RotateCw
                className={`h-3 w-3 ${restart.isPending ? 'animate-spin' : ''}`}
                aria-hidden="true"
              />
              {restart.isPending ? t('status.restarting') : t('status.restart')}
            </button>
          )}
        </div>
      )}
    </div>
  )
}

// NetworkDNSStatus: whether the hub answers DNS for this network at the
// address device configs name (server-side routing P3). When it cannot,
// configs name the DNS servers directly, and it says why (operators and
// admins); the server tries to listen again every 30 s.
export const NetworkDNSStatus = ({ network }: { network: Network }) => {
  const { t } = useTranslation('networks')
  const { state, hub, reason: said } = dnsState(network)
  const reason = serverText(said)
  const tone = {
    served: 'text-green-600 dark:text-green-400',
    direct: 'text-amber-600 dark:text-amber-400',
    unknown: 'text-gray-500 dark:text-gray-400',
  }[state]
  return (
    <div className="space-y-2 text-sm">
      <div className="flex items-center justify-between gap-2">
        <span className="flex items-center gap-2 text-gray-500 dark:text-gray-400">
          <Globe className="h-4 w-4" aria-hidden="true" />
          {t('dnsStatus.label')}
        </span>
        <span className={`font-medium ${tone}`}>{t(`dnsStatus.${state}`, { hub })}</span>
      </div>
      {state === 'direct' && (
        <div className="rounded-lg bg-amber-50 p-2 text-xs text-amber-900 dark:bg-amber-900/20 dark:text-amber-100">
          <p>{t('dnsStatus.directHint', { hub })}</p>
          {reason && (
            <p className="mt-1 line-clamp-3 break-words font-mono" title={reason}>
              {reason}
            </p>
          )}
        </div>
      )}
    </div>
  )
}
