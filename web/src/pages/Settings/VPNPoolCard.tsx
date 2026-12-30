import { Cloud, Route } from 'lucide-react'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useSetVPNSettings, useVPNSettings } from '@/api/client'
import { useConfirm } from '@/components/Confirm'
import { HelpTip } from '@/components/HelpTip'
import { Button, Card } from '@/components/ui'

// The pool of new installations (store.DefaultVPNPool in the server). Clouds
// use 10.x for the private networks of the servers that join the VPN.
const cloudSafePool = '100.64.0.0/10'

// VPNPoolCard: the address pool every device config routes (server-side
// routing, P1). Networks are made inside it, so new networks change no
// config. After a change old configs still reach the networks of before; a
// network made in the new pool needs the config downloaded once more.
export const VPNPoolCard = () => {
  const { t } = useTranslation('settings')
  const ask = useConfirm()
  const { data } = useVPNSettings()
  const save = useSetVPNSettings()
  const [pool, setPool] = useState('')
  useEffect(() => {
    if (data?.pool) setPool(data.pool)
  }, [data?.pool])
  const changed = !!data && pool.trim() !== data.pool
  // The pool in use now, or the one just typed.
  const collidesWithClouds = [data?.pool, pool.trim()].some((p) => p?.startsWith('10.'))

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!changed) return
    if (!(await ask(t('vpnPool.confirm', { pool: pool.trim() }), { danger: true }))) return
    save.mutate(pool.trim())
  }

  return (
    <Card padding="lg" className="lg:col-span-2">
      <div className="mb-4 flex items-start gap-2">
        <Route className="mt-0.5 h-5 w-5 text-blue-500" />
        <div>
          <h3 className="text-lg font-semibold">{t('vpnPool.title')}</h3>
          <p className="text-sm text-gray-500 dark:text-gray-400">{t('vpnPool.description')}</p>
        </div>
      </div>
      <form onSubmit={submit} className="flex flex-wrap items-end gap-3">
        <div className="min-w-[14rem] flex-1">
          <label htmlFor="vpn-pool" className="mb-1 block text-sm font-medium">
            {t('vpnPool.label')}
            <HelpTip k="helpSettings:vpnPool" />
          </label>
          <input
            data-help="helpSettings:vpnPool"
            id="vpn-pool"
            type="text"
            value={pool}
            onChange={(e) => setPool(e.target.value)}
            className="w-full rounded-lg border px-3 py-2 font-mono dark:border-gray-600 dark:bg-gray-700"
            placeholder={cloudSafePool}
          />
        </div>
        <Button type="submit" disabled={!changed} loading={save.isPending}>
          {t('vpnPool.save')}
        </Button>
      </form>
      {data?.next_cidr && (
        <p className="mt-2 text-xs text-gray-500 dark:text-gray-400">
          {t('vpnPool.next', { next: data.next_cidr })}
        </p>
      )}
      <p className="mt-2 text-xs text-amber-700 dark:text-amber-300">{t('vpnPool.warning')}</p>
      {collidesWithClouds && (
        <div className="mt-3 flex items-start gap-2 rounded-lg bg-blue-50 p-3 text-sm text-blue-800 dark:bg-blue-900/20 dark:text-blue-200">
          <Cloud className="mt-0.5 h-4 w-4 shrink-0" />
          <div>
            <p>{t('vpnPool.cloud', { pool: cloudSafePool })}</p>
            <button
              type="button"
              onClick={() => setPool(cloudSafePool)}
              className="mt-1 font-medium underline"
            >
              {t('vpnPool.useCloud', { pool: cloudSafePool })}
            </button>
          </div>
        </div>
      )}
    </Card>
  )
}
