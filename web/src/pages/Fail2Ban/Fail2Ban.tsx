import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Activity,
  AlertTriangle,
  Ban,
  CheckCircle,
  Clock,
  History,
  List,
  Plus,
  RefreshCw,
  RotateCcw,
  Save,
  Settings,
  Shield,
  ShieldOff,
  Trash2,
  Unlock,
  XCircle,
} from 'lucide-react'
import React, { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { api, useCan, useFail2BanLogs, useFail2BanStatus, useUnbanIP } from '@/api/client'
import { useConfirm } from '@/components/Confirm'
import { HelpTip } from '@/components/HelpTip'
import { PageHeader } from '@/components/Layout'
import { Badge, Button, Card } from '@/components/ui'
import { useTabParam } from '@/components/useTabParam'
import i18n from '@/i18n'
import { banSequence, jailSaveResult, parseSeconds } from '@/lib/fail2ban'
import { TabBar, type TabItem } from '@/pages/Firewall/TabBar'
import { useAppStore } from '@/store'
import type { Fail2BanProblem } from '@/types'
import { formatBantime } from './formatBantime'

// Hooks
const useManualBan = () => {
  const qc = useQueryClient()
  return useMutation({
    meta: { errorTitle: 'fail2ban:toasts.banFailed', successTitle: 'fail2ban:toasts.banned' },
    mutationFn: (data: { jail: string; ip: string; permanent: boolean }) =>
      api.banIP(data.jail, data.ip, data.permanent),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['fail2ban'] })
      qc.invalidateQueries({ queryKey: ['permanent-bans'] })
    },
  })
}

const useJailSettings = (jail: string) =>
  useQuery({
    queryKey: ['jail-settings', jail],
    queryFn: () => api.getJailSettings(jail),
    enabled: !!jail,
  })

const useUpdateJailSettings = () => {
  const qc = useQueryClient()
  return useMutation({
    meta: { errorTitle: 'fail2ban:toasts.settingsFailed' },
    mutationFn: (data: {
      jail: string
      bantime?: string
      maxretry?: string
      findtime?: string
      increment?: boolean
      maxtime?: string
      enabled?: boolean
    }) => api.updateJailSettings(data.jail, data),
    onSuccess: (res) => {
      // 206: Fail2Ban refused some values; say which instead of "saved".
      const result = jailSaveResult(res)
      useAppStore.getState().addNotification(
        result.ok
          ? { type: 'success', title: i18n.t('fail2ban:toasts.settingsSaved') }
          : {
              type: 'warning',
              title: i18n.t('fail2ban:toasts.settingsPartial'),
              message: result.errors.join('; '),
            }
      )
      qc.invalidateQueries({ queryKey: ['jail-settings'] })
      qc.invalidateQueries({ queryKey: ['fail2ban'] })
      qc.invalidateQueries({ queryKey: ['fail2ban-checks'] })
    },
  })
}

const useWhitelist = (jail: string) =>
  useQuery({
    queryKey: ['whitelist', jail],
    queryFn: () => api.getWhitelist(jail),
    enabled: !!jail,
  })

const useUpdateWhitelist = () => {
  const qc = useQueryClient()
  return useMutation({
    meta: {
      errorTitle: 'fail2ban:toasts.whitelistFailed',
      successTitle: 'fail2ban:toasts.whitelistUpdated',
    },
    mutationFn: (data: { jail: string; action: 'add' | 'remove'; ip: string }) =>
      api.updateWhitelist(data.jail, data.action, data.ip),
    onSuccess: (_, v) => qc.invalidateQueries({ queryKey: ['whitelist', v.jail] }),
  })
}

const usePermanentBans = () =>
  useQuery({ queryKey: ['permanent-bans'], queryFn: () => api.getPermanentBans() })

const useRemovePermanentBan = () => {
  const qc = useQueryClient()
  return useMutation({
    meta: {
      errorTitle: 'fail2ban:toasts.permanentRemoveFailed',
      successTitle: 'fail2ban:toasts.permanentRemoved',
    },
    mutationFn: (ip: string) => api.removePermanentBan(ip),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['permanent-bans'] }),
  })
}

const useReloadFail2Ban = () => {
  const qc = useQueryClient()
  return useMutation({
    meta: { errorTitle: 'fail2ban:toasts.reloadFailed', successTitle: 'fail2ban:toasts.reloaded' },
    mutationFn: (jail?: string) => api.reloadFail2Ban(jail),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['fail2ban'] }),
  })
}

const useFail2BanPing = () =>
  useQuery({
    queryKey: ['fail2ban-ping'],
    queryFn: () => api.pingFail2Ban(),
    refetchInterval: 30000,
  })
// What keeps Fail2Ban from protecting the server (GET .../checks).
const useFail2banChecks = () =>
  useQuery({
    queryKey: ['fail2ban-checks'],
    queryFn: () => api.getFail2banChecks(),
    refetchInterval: 60000,
  })
const useBanHistory = () =>
  useQuery({ queryKey: ['ban-history'], queryFn: () => api.getBanHistory(undefined, 100) })

// Pairs every item with a key built from its own data. Identical items get
// an occurrence suffix, so the key stays stable when the list refreshes.
function withKeys<T>(items: T[], id: (item: T) => string): { key: string; item: T }[] {
  const seen = new Map<string, number>()
  return items.map((item) => {
    const base = id(item)
    const n = seen.get(base) ?? 0
    seen.set(base, n + 1)
    return { key: n === 0 ? base : `${base}#${n}`, item }
  })
}

const TABS = [
  'overview',
  'banned',
  'whitelist',
  'settings',
  'permanent',
  'history',
  'logs',
] as const
type ActiveTabProps = (typeof TABS)[number]

export const Fail2BanPage = () => {
  const { t } = useTranslation('fail2ban')
  const ask = useConfirm()
  const [activeTab, setActiveTab] = useTabParam(TABS, 'overview')
  const [selectedJail, setSelectedJail] = useState<string>('sshd')
  const [showBanModal, setShowBanModal] = useState(false)
  const [banForm, setBanForm] = useState({ ip: '', permanent: false })
  const [settingsForm, setSettingsForm] = useState({
    bantime: '',
    maxretry: '',
    findtime: '',
    increment: false,
    maxtime: '',
  })
  const [newWhitelistIP, setNewWhitelistIP] = useState('')

  const { data: status, isLoading: statusLoading, refetch: refetchStatus } = useFail2BanStatus()
  const { data: logs, refetch: refetchLogs } = useFail2BanLogs(100)
  const { data: jailSettings, refetch: refetchSettings } = useJailSettings(selectedJail)
  const { data: recidiveSettings } = useJailSettings('recidive')
  const { data: checks, refetch: refetchChecks } = useFail2banChecks()
  const { data: whitelist, refetch: refetchWhitelist } = useWhitelist(selectedJail)
  const { data: permanentBans, refetch: refetchPermanentBans } = usePermanentBans()
  const { data: pingStatus } = useFail2BanPing()
  const { data: banHistory, refetch: refetchHistory } = useBanHistory()

  // Fail2Ban changes are admin-only (P9a).
  const isAdmin = useCan('admin')
  const unbanMutation = useUnbanIP()
  const banMutation = useManualBan()
  const updateSettingsMutation = useUpdateJailSettings()
  const updateWhitelistMutation = useUpdateWhitelist()
  const removePermanentBanMutation = useRemovePermanentBan()
  const reloadMutation = useReloadFail2Ban()

  const handleRefresh = () => {
    refetchStatus()
    refetchLogs()
    refetchSettings()
    refetchWhitelist()
    refetchPermanentBans()
    refetchHistory()
    refetchChecks()
  }

  // Set default jail when status loads
  React.useEffect(() => {
    const jails = status?.jails ?? []
    if (jails.length > 0 && !jails.find((j) => j.name === selectedJail)) {
      setSelectedJail(jails[0].name)
    }
  }, [status, selectedJail])

  // Load settings when jail changes
  React.useEffect(() => {
    if (jailSettings) {
      setSettingsForm({
        bantime: jailSettings.bantime || '',
        maxretry: jailSettings.maxretry || '',
        findtime: jailSettings.findtime || '',
        increment: jailSettings.increment ?? false,
        maxtime: jailSettings.maxtime || '',
      })
    }
  }, [jailSettings])

  const currentJail = status?.jails?.find((j) => j.name === selectedJail)

  // Duration in the panel's language, e.g. "10 min" or "Permanent".
  const duration = (s: string) => {
    const { unit, count } = formatBantime(s)
    return t(`duration.${unit}`, { count })
  }

  // A problem in the panel's language; times arrive in seconds.
  const problemText = (p: Fail2BanProblem) => {
    const params = { ...(p.params ?? {}) }
    for (const key of ['needed', 'window']) {
      if (params[key]) params[key] = duration(params[key])
    }
    // Setting names as the form calls them, not as Fail2Ban does.
    if (params.settings) {
      params.settings = params.settings
        .split(', ')
        .map((name) => t(`settings.${name}`, { defaultValue: name }))
        .join(', ')
    }
    return t(`checks.${p.code}`, { ...params, defaultValue: p.code })
  }

  const problems = checks?.problems ?? []
  const recidiveOn = recidiveSettings?.enabled === true

  // What the form would do, in one sentence, while it is being typed.
  const formBan = parseSeconds(settingsForm.bantime)
  const formWindow = parseSeconds(settingsForm.findtime)
  const formMax = parseSeconds(settingsForm.maxtime)
  const formSequence = banSequence(formBan, settingsForm.increment, formMax, 4)
  const settingsSummary =
    formBan === null || formWindow === null || !/^\d+$/.test(settingsForm.maxretry.trim())
      ? t('settings.summaryInvalid')
      : formBan === -1
        ? t('settings.summaryPermanent', {
            maxretry: settingsForm.maxretry.trim(),
            findtime: duration(String(formWindow)),
          })
        : t(settingsForm.increment ? 'settings.summaryGrowing' : 'settings.summary', {
            maxretry: settingsForm.maxretry.trim(),
            findtime: duration(String(formWindow)),
            // Bans of one length need no list: "for 2 hours".
            sequence: (settingsForm.increment ? formSequence : formSequence.slice(0, 1))
              .map((n) => duration(String(n)))
              .join(' → '),
          })

  if (statusLoading)
    return (
      <div className="flex items-center justify-center h-64">
        <RefreshCw className="w-8 h-8 animate-spin text-blue-500" />
      </div>
    )

  if (!status?.installed)
    return (
      <div className="space-y-6">
        <PageHeader
          help="fail2ban.page"
          title="Fail2Ban"
          description={t('notInstalled.description')}
        />
        <Card className="text-center py-12">
          <ShieldOff className="w-16 h-16 mx-auto text-gray-400 mb-4" />
          <h2 className="text-xl font-semibold mb-2">{t('notInstalled.title')}</h2>
          <p className="text-gray-500 dark:text-gray-400">{t('notInstalled.hint')}</p>
        </Card>
      </div>
    )

  const tabs: TabItem<ActiveTabProps>[] = [
    { id: 'overview', label: t('tabs.overview'), icon: Shield },
    {
      id: 'banned',
      label: t('tabs.banned'),
      icon: Ban,
      count: currentJail?.banned_count ?? undefined,
    },
    { id: 'whitelist', label: t('tabs.whitelist'), icon: CheckCircle },
    { id: 'settings', label: t('tabs.settings'), icon: Settings },
    {
      id: 'permanent',
      label: t('tabs.permanent'),
      icon: Ban,
      count: permanentBans?.count ?? undefined,
    },
    { id: 'history', label: t('tabs.history'), icon: History },
    { id: 'logs', label: t('tabs.logs'), icon: List },
  ]

  return (
    <div className="space-y-6">
      <PageHeader help="fail2ban.page" title={t('title')} description={t('description')} />

      {/* Status Bar */}
      <Card className="p-4">
        <div className="flex items-center justify-between flex-wrap gap-4">
          {/* Wraps on a phone: the jail names make this row wider than the screen. */}
          <div className="flex flex-wrap items-center gap-4">
            <Badge variant={status.running ? 'success' : 'danger'} size="md">
              {status.running ? (
                <>
                  <CheckCircle className="w-4 h-4 mr-1" /> {t('common:status.running')}
                </>
              ) : (
                <>
                  <XCircle className="w-4 h-4 mr-1" /> {t('common:status.stopped')}
                </>
              )}
            </Badge>
            {pingStatus?.alive && (
              <Badge variant="default" size="md">
                <Activity className="w-4 h-4 mr-1" /> {t('responsive')}
              </Badge>
            )}

            {/* Jail Selector */}
            <div className="flex min-w-0 items-center gap-2">
              <span className="text-sm text-gray-500 dark:text-gray-400">{t('jailLabel')}</span>
              <HelpTip k="helpFail2ban:jail.select" />
              <select
                data-help="helpFail2ban:jail.select"
                value={selectedJail}
                onChange={(e) => setSelectedJail(e.target.value)}
                className="min-w-0 max-w-full px-3 py-1.5 text-sm border rounded-lg dark:bg-gray-700 dark:border-gray-600 font-medium"
              >
                {status.jails?.map((jail) => (
                  <option key={jail.name} value={jail.name}>
                    {jail.name}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {isAdmin && (
              <Button variant="danger" size="sm" onClick={() => setShowBanModal(true)}>
                <Ban className="w-4 h-4 mr-1" /> {t('actions.banIp')}
              </Button>
            )}
            {isAdmin && (
              <Button
                variant="secondary"
                size="sm"
                onClick={() => reloadMutation.mutate(undefined)}
                loading={reloadMutation.isPending}
              >
                <RotateCcw className="w-4 h-4 mr-1" /> {t('actions.reload')}
              </Button>
            )}
            <Button variant="secondary" size="sm" onClick={handleRefresh}>
              <RefreshCw className="w-4 h-4 mr-1" /> {t('common:actions.refresh')}
            </Button>
          </div>
        </div>
      </Card>

      {/* Tab Navigation */}
      <TabBar
        tabs={tabs}
        active={activeTab}
        onChange={setActiveTab}
        label={t('title')}
        idPrefix="fail2ban"
        help="fail2ban.tabs"
      />

      {/* Overview Tab */}
      {activeTab === 'overview' && (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
          {/* What keeps Fail2Ban from protecting the server */}
          <div id="f2b-checks" className="md:col-span-2 lg:col-span-4">
            <Card className="p-4">
              <h3 className="font-semibold mb-3">{t('checks.title')}</h3>
              {checks && problems.length === 0 && (
                <p className="flex items-center gap-2 text-sm text-green-700 dark:text-green-400">
                  <CheckCircle className="w-4 h-4 shrink-0" /> {t('checks.ok')}
                </p>
              )}
              {problems.length > 0 && (
                <ul className="space-y-2">
                  {problems.map((p) => (
                    <li
                      key={p.code + JSON.stringify(p.params ?? {})}
                      className={`flex items-start gap-2 text-sm rounded-lg p-3 ${
                        p.level === 'critical'
                          ? 'bg-red-50 text-red-800 dark:bg-red-900/20 dark:text-red-200'
                          : 'bg-amber-50 text-amber-800 dark:bg-amber-900/20 dark:text-amber-200'
                      }`}
                    >
                      <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                      <span>{problemText(p)}</span>
                    </li>
                  ))}
                </ul>
              )}
            </Card>
          </div>
          <Card className="p-4">
            <div className="flex items-center gap-3">
              <div className="w-12 h-12 rounded-lg bg-red-100 dark:bg-red-900/30 flex items-center justify-center">
                <Ban className="w-6 h-6 text-red-600 dark:text-red-400" />
              </div>
              <div>
                <p className="text-sm text-gray-500 dark:text-gray-400">
                  {t('stats.currentlyBanned')}
                </p>
                <p className="text-2xl font-bold text-red-600 dark:text-red-400">
                  {currentJail?.banned_count || 0}
                </p>
              </div>
            </div>
          </Card>
          <Card className="p-4">
            <div className="flex items-center gap-3">
              <div className="w-12 h-12 rounded-lg bg-orange-100 dark:bg-orange-900/30 flex items-center justify-center">
                <AlertTriangle className="w-6 h-6 text-orange-600 dark:text-orange-400" />
              </div>
              <div>
                <p className="text-sm text-gray-500 dark:text-gray-400">
                  {t('stats.failedAttempts')}
                </p>
                <p className="text-2xl font-bold text-orange-600">
                  {currentJail?.failed_count || 0}
                </p>
              </div>
            </div>
          </Card>
          <Card className="p-4">
            <div className="flex items-center gap-3">
              <div className="w-12 h-12 rounded-lg bg-blue-100 dark:bg-blue-900/30 flex items-center justify-center">
                <Shield className="w-6 h-6 text-blue-600 dark:text-blue-400" />
              </div>
              <div>
                <p className="text-sm text-gray-500 dark:text-gray-400">{t('stats.totalBanned')}</p>
                <p className="text-2xl font-bold text-blue-600 dark:text-blue-400">
                  {currentJail?.total_banned || 0}
                </p>
              </div>
            </div>
          </Card>
          <Card className="p-4">
            <div className="flex items-center gap-3">
              <div className="w-12 h-12 rounded-lg bg-purple-100 dark:bg-purple-900/30 flex items-center justify-center">
                <Ban className="w-6 h-6 text-purple-600 dark:text-purple-400" />
              </div>
              <div>
                <p className="text-sm text-gray-500 dark:text-gray-400">
                  {t('stats.permanentBans')}
                </p>
                <p className="text-2xl font-bold text-purple-600 dark:text-purple-400">
                  {permanentBans?.count || 0}
                </p>
              </div>
            </div>
          </Card>

          {/* Quick Info */}
          <Card className="p-4 md:col-span-2">
            <h3 className="font-semibold mb-3">
              {t('overview.currentSettings', { jail: selectedJail })}
            </h3>
            <div className="grid grid-cols-3 gap-4">
              <div className="text-center p-3 bg-gray-50 dark:bg-gray-700/50 rounded-lg">
                <p className="text-xs text-gray-500 dark:text-gray-400 mb-1">
                  {t('settings.bantime')}
                </p>
                <p className="font-bold">{duration(jailSettings?.bantime || '0')}</p>
              </div>
              <div className="text-center p-3 bg-gray-50 dark:bg-gray-700/50 rounded-lg">
                <p className="text-xs text-gray-500 dark:text-gray-400 mb-1">
                  {t('settings.maxretry')}
                </p>
                <p className="font-bold">{jailSettings?.maxretry || '0'}</p>
              </div>
              <div className="text-center p-3 bg-gray-50 dark:bg-gray-700/50 rounded-lg">
                <p className="text-xs text-gray-500 dark:text-gray-400 mb-1">
                  {t('settings.findtime')}
                </p>
                <p className="font-bold">{duration(jailSettings?.findtime || '0')}</p>
              </div>
            </div>
          </Card>

          <Card className="p-4 md:col-span-2">
            <h3 className="font-semibold mb-3">{t('overview.allJails')}</h3>
            <div className="space-y-2">
              {status.jails?.map((jail) => (
                <div
                  key={jail.name}
                  className="flex items-center justify-between p-2 bg-gray-50 dark:bg-gray-700/50 rounded-lg"
                >
                  <div className="flex items-center gap-2">
                    <Shield className="w-4 h-4 text-blue-500" />
                    <span className="font-medium">{jail.name}</span>
                  </div>
                  <div className="flex items-center gap-2">
                    {(jail.banned_count || 0) > 0 && (
                      <Badge variant="danger">
                        {t('overview.bannedCount', { count: jail.banned_count ?? 0 })}
                      </Badge>
                    )}
                    <Badge variant="default">
                      {t('overview.failedCount', { count: jail.failed_count || 0 })}
                    </Badge>
                  </div>
                </div>
              ))}
            </div>
          </Card>
        </div>
      )}

      {/* Banned IPs Tab */}
      {activeTab === 'banned' && (
        <Card>
          <div className="p-4 border-b border-gray-200 dark:border-gray-700">
            <h3 className="font-semibold">{t('banned.title', { jail: selectedJail })}</h3>
            <p className="text-sm text-gray-500 dark:text-gray-400">{t('banned.subtitle')}</p>
          </div>
          <div className="p-4">
            {currentJail?.banned_ips && currentJail.banned_ips.length > 0 ? (
              <div className="space-y-2">
                {currentJail.banned_ips.map((ip: string) => (
                  <div
                    key={ip}
                    className="flex items-center justify-between p-3 bg-red-50 dark:bg-red-900/20 rounded-lg"
                  >
                    <div className="flex items-center gap-3">
                      <Ban className="w-5 h-5 text-red-500" />
                      <span className="font-mono font-medium">{ip}</span>
                    </div>
                    {isAdmin && (
                      <Button
                        variant="secondary"
                        size="sm"
                        onClick={async () => {
                          if (await ask(t('banned.confirmUnban', { ip }), { danger: true }))
                            unbanMutation.mutate({ jail: selectedJail, ip })
                        }}
                        loading={unbanMutation.isPending}
                      >
                        <Unlock className="w-4 h-4 mr-1" /> {t('actions.unban')}
                      </Button>
                    )}
                  </div>
                ))}
              </div>
            ) : (
              <div className="text-center py-12 text-gray-500 dark:text-gray-400">
                <CheckCircle className="w-12 h-12 mx-auto mb-3 text-green-500" />
                <p className="font-medium">{t('banned.emptyTitle')}</p>
                <p className="text-sm">{t('banned.emptyHint', { jail: selectedJail })}</p>
              </div>
            )}
          </div>
        </Card>
      )}

      {/* Whitelist Tab */}
      {activeTab === 'whitelist' && (
        <Card>
          <div className="p-4 border-b border-gray-200 dark:border-gray-700">
            <h3 className="font-semibold">{t('whitelist.title', { jail: selectedJail })}</h3>
            <p className="text-sm text-gray-500 dark:text-gray-400">{t('whitelist.subtitle')}</p>
          </div>
          <div className="p-4 space-y-4">
            <div className="flex gap-2">
              <input
                data-help="helpFail2ban:whitelist.ip"
                type="text"
                placeholder={t('whitelist.placeholder')}
                value={newWhitelistIP}
                onChange={(e) => setNewWhitelistIP(e.target.value)}
                className="min-w-0 flex-1 px-4 py-2 border rounded-lg dark:bg-gray-700 dark:border-gray-600"
              />
              <HelpTip k="helpFail2ban:whitelist.ip" />
              {isAdmin && (
                <Button
                  variant="primary"
                  onClick={() => {
                    if (newWhitelistIP) {
                      updateWhitelistMutation.mutate({
                        jail: selectedJail,
                        action: 'add',
                        ip: newWhitelistIP,
                      })
                      setNewWhitelistIP('')
                    }
                  }}
                  loading={updateWhitelistMutation.isPending}
                >
                  <Plus className="w-4 h-4 mr-1" /> {t('common:actions.add')}
                </Button>
              )}
            </div>

            {whitelist?.whitelist && whitelist.whitelist.length > 0 ? (
              <div className="space-y-2">
                {whitelist.whitelist.map((ip: string) => (
                  <div
                    key={ip}
                    className="flex items-center justify-between p-3 bg-green-50 dark:bg-green-900/20 rounded-lg"
                  >
                    <div className="flex items-center gap-3">
                      <CheckCircle className="w-5 h-5 text-green-500" />
                      <span className="font-mono font-medium">{ip}</span>
                    </div>
                    {isAdmin && (
                      <Button
                        variant="ghost"
                        size="sm"
                        onClick={async () => {
                          if (await ask(t('whitelist.confirmRemove', { ip }), { danger: true }))
                            updateWhitelistMutation.mutate({
                              jail: selectedJail,
                              action: 'remove',
                              ip,
                            })
                        }}
                      >
                        <Trash2 className="w-4 h-4 text-red-500" />
                      </Button>
                    )}
                  </div>
                ))}
              </div>
            ) : (
              <div className="text-center py-8 text-gray-500 dark:text-gray-400">
                <p>{t('whitelist.empty')}</p>
              </div>
            )}
          </div>
        </Card>
      )}

      {/* Settings Tab */}
      {activeTab === 'settings' && (
        <div className="space-y-6">
          <Card>
            <div className="p-4 border-b border-gray-200 dark:border-gray-700">
              <h3 className="font-semibold">{t('settings.title', { jail: selectedJail })}</h3>
              <p className="text-sm text-gray-500 dark:text-gray-400">{t('settings.subtitle')}</p>
            </div>
            <div className="p-4 space-y-6">
              {jailSettings && !jailSettings.saved && (
                <p className="text-sm text-amber-700 dark:text-amber-300 bg-amber-50 dark:bg-amber-900/20 rounded-lg p-3">
                  {t('settings.notSaved')}
                </p>
              )}
              <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
                <div>
                  <label htmlFor="f2b-maxretry" className="block text-sm font-medium mb-2">
                    {t('settings.maxretry')}
                    <HelpTip k="helpFail2ban:jail.maxretry" />
                  </label>
                  <input
                    id="f2b-maxretry"
                    data-help="helpFail2ban:jail.maxretry"
                    type="text"
                    inputMode="numeric"
                    placeholder="3"
                    value={settingsForm.maxretry}
                    onChange={(e) => setSettingsForm({ ...settingsForm, maxretry: e.target.value })}
                    className="w-full px-4 py-2 border rounded-lg dark:bg-gray-700 dark:border-gray-600"
                  />
                  <p className="text-xs text-gray-500 dark:text-gray-400 mt-1">
                    {t('settings.maxretryHint')}
                  </p>
                </div>
                <div>
                  <label htmlFor="f2b-findtime" className="block text-sm font-medium mb-2">
                    {t('settings.findtime')}
                    <HelpTip k="helpFail2ban:jail.findtime" />
                  </label>
                  <input
                    id="f2b-findtime"
                    data-help="helpFail2ban:jail.findtime"
                    type="text"
                    placeholder="600"
                    value={settingsForm.findtime}
                    onChange={(e) => setSettingsForm({ ...settingsForm, findtime: e.target.value })}
                    className="w-full px-4 py-2 border rounded-lg dark:bg-gray-700 dark:border-gray-600"
                  />
                  <p className="text-xs text-gray-500 dark:text-gray-400 mt-1">
                    {t('settings.findtimeHint')}
                  </p>
                </div>
                <div>
                  <label htmlFor="f2b-bantime" className="block text-sm font-medium mb-2">
                    {t('settings.bantime')}
                    <HelpTip k="helpFail2ban:jail.bantime" />
                  </label>
                  <input
                    id="f2b-bantime"
                    data-help="helpFail2ban:jail.bantime"
                    type="text"
                    placeholder="3600"
                    value={settingsForm.bantime}
                    onChange={(e) => setSettingsForm({ ...settingsForm, bantime: e.target.value })}
                    className="w-full px-4 py-2 border rounded-lg dark:bg-gray-700 dark:border-gray-600"
                  />
                  <p className="text-xs text-gray-500 dark:text-gray-400 mt-1">
                    {t('settings.bantimeHint')}
                  </p>
                </div>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
                <div className="md:col-span-2">
                  <label
                    htmlFor="f2b-increment"
                    className="flex items-center gap-2 text-sm font-medium"
                  >
                    <input
                      id="f2b-increment"
                      data-help="helpFail2ban:jail.increment"
                      type="checkbox"
                      checked={settingsForm.increment}
                      onChange={(e) =>
                        setSettingsForm({ ...settingsForm, increment: e.target.checked })
                      }
                      className="w-4 h-4"
                    />
                    {t('settings.increment')}
                    <HelpTip k="helpFail2ban:jail.increment" />
                  </label>
                  <p className="text-xs text-gray-500 dark:text-gray-400 mt-1">
                    {t('settings.incrementHint')}
                  </p>
                </div>
                {settingsForm.increment && (
                  <div>
                    <label htmlFor="f2b-maxtime" className="block text-sm font-medium mb-2">
                      {t('settings.maxtime')}
                      <HelpTip k="helpFail2ban:jail.maxtime" />
                    </label>
                    <input
                      id="f2b-maxtime"
                      data-help="helpFail2ban:jail.maxtime"
                      type="text"
                      placeholder="604800"
                      value={settingsForm.maxtime}
                      onChange={(e) =>
                        setSettingsForm({ ...settingsForm, maxtime: e.target.value })
                      }
                      className="w-full px-4 py-2 border rounded-lg dark:bg-gray-700 dark:border-gray-600"
                    />
                    <p className="text-xs text-gray-500 dark:text-gray-400 mt-1">
                      {t('settings.maxtimeHint')}
                    </p>
                  </div>
                )}
              </div>
              <p
                id="f2b-summary"
                className="text-sm bg-gray-50 dark:bg-gray-700/50 rounded-lg p-3"
                aria-live="polite"
              >
                {settingsSummary}
              </p>
              <div className="flex justify-end">
                {isAdmin && (
                  <Button
                    variant="primary"
                    onClick={() =>
                      updateSettingsMutation.mutate({
                        jail: selectedJail,
                        bantime: settingsForm.bantime,
                        maxretry: settingsForm.maxretry,
                        findtime: settingsForm.findtime,
                        increment: settingsForm.increment,
                        maxtime: settingsForm.increment ? settingsForm.maxtime : undefined,
                      })
                    }
                    loading={updateSettingsMutation.isPending}
                  >
                    <Save className="w-4 h-4 mr-1" /> {t('settings.save')}
                  </Button>
                )}
              </div>
            </div>
          </Card>

          {/* Repeat offenders: the recidive jail */}
          <Card>
            <div className="p-4 border-b border-gray-200 dark:border-gray-700 flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 className="font-semibold flex items-center gap-2">
                  {t('recidive.title')}
                  <Badge variant={recidiveOn ? 'success' : 'default'}>
                    {recidiveOn ? t('recidive.on') : t('recidive.off')}
                  </Badge>
                </h3>
                <p className="text-sm text-gray-500 dark:text-gray-400">{t('recidive.subtitle')}</p>
              </div>
              {isAdmin && (
                <Button
                  variant={recidiveOn ? 'secondary' : 'primary'}
                  onClick={() =>
                    updateSettingsMutation.mutate({ jail: 'recidive', enabled: !recidiveOn })
                  }
                  loading={updateSettingsMutation.isPending}
                >
                  {recidiveOn ? t('recidive.disable') : t('recidive.enable')}
                </Button>
              )}
            </div>
            <div className="p-4 space-y-2 text-sm">
              <p id="f2b-recidive-rule">
                {t('recidive.rule', {
                  bans: recidiveSettings?.maxretry || '3',
                  window: duration(recidiveSettings?.findtime || '86400'),
                  ban: duration(recidiveSettings?.bantime || '604800'),
                })}
              </p>
              <p className="text-gray-500 dark:text-gray-400">
                {recidiveOn ? t('recidive.editHint') : t('recidive.offHint')}
              </p>
            </div>
          </Card>
        </div>
      )}

      {/* Permanent Bans Tab */}
      {activeTab === 'permanent' && (
        <Card>
          <div className="p-4 border-b border-gray-200 dark:border-gray-700">
            <h3 className="font-semibold">{t('permanent.title')}</h3>
            <p className="text-sm text-gray-500 dark:text-gray-400">{t('permanent.subtitle')}</p>
          </div>
          <div className="p-4">
            {permanentBans?.permanent_bans && permanentBans.permanent_bans.length > 0 ? (
              <div className="space-y-2">
                {permanentBans.permanent_bans.map((ban) => (
                  <div
                    key={ban.ip}
                    className="flex flex-wrap items-center justify-between gap-2 p-3 bg-red-50 dark:bg-red-900/20 rounded-lg border border-red-200 dark:border-red-800"
                  >
                    <div className="flex items-center gap-3">
                      <div className="w-10 h-10 rounded-full bg-red-100 dark:bg-red-900/50 flex items-center justify-center">
                        <Ban className="w-5 h-5 text-red-600" />
                      </div>
                      <div>
                        <span className="font-mono font-medium">{ban.ip}</span>
                        <p className="text-xs text-gray-500 dark:text-gray-400">
                          {t('permanent.ruleInfo', {
                            line: ban.line_number,
                            protocol: ban.protocol,
                          })}
                        </p>
                      </div>
                    </div>
                    {isAdmin && (
                      <Button
                        variant="danger"
                        size="sm"
                        onClick={async () => {
                          if (
                            await ask(t('permanent.confirmRemove', { ip: ban.ip }), {
                              danger: true,
                            })
                          )
                            removePermanentBanMutation.mutate(ban.ip)
                        }}
                        loading={removePermanentBanMutation.isPending}
                      >
                        <Unlock className="w-4 h-4 mr-1" /> {t('actions.unblock')}
                      </Button>
                    )}
                  </div>
                ))}
              </div>
            ) : (
              <div className="text-center py-12 text-gray-500 dark:text-gray-400">
                <CheckCircle className="w-12 h-12 mx-auto mb-3 text-green-500" />
                <p className="font-medium">{t('permanent.emptyTitle')}</p>
                <p className="text-sm">{t('permanent.emptyHint')}</p>
              </div>
            )}
          </div>
        </Card>
      )}

      {/* History Tab */}
      {activeTab === 'history' && (
        <Card>
          <div className="p-4 border-b border-gray-200 dark:border-gray-700 flex items-center justify-between">
            <div>
              <h3 className="font-semibold">{t('history.title')}</h3>
              <p className="text-sm text-gray-500 dark:text-gray-400">{t('history.subtitle')}</p>
            </div>
            <Button variant="ghost" size="sm" onClick={() => refetchHistory()}>
              <RefreshCw className="w-4 h-4" />
            </Button>
          </div>
          <div className="p-4">
            {banHistory?.history && banHistory.history.length > 0 ? (
              <div className="space-y-2 max-h-96 overflow-y-auto">
                {withKeys(
                  banHistory.history,
                  (e) => `${e.timestamp}|${e.jail}|${e.ip}|${e.action}|${e.raw}`
                ).map(({ key, item: entry }) => (
                  <div
                    key={key}
                    className={`flex flex-wrap items-center justify-between gap-2 p-3 rounded-lg ${entry.action === 'ban' ? 'bg-red-50 dark:bg-red-900/20' : 'bg-green-50 dark:bg-green-900/20'}`}
                  >
                    <div className="flex flex-wrap items-center gap-3">
                      <Badge variant={entry.action === 'ban' ? 'danger' : 'success'}>
                        {entry.action?.toUpperCase()}
                      </Badge>
                      <span className="font-mono">{entry.ip}</span>
                      {entry.jail && <Badge variant="default">{entry.jail}</Badge>}
                    </div>
                    {entry.timestamp && (
                      <span className="text-xs text-gray-500 dark:text-gray-400">
                        <Clock className="w-3 h-3 inline mr-1" />
                        {entry.timestamp}
                      </span>
                    )}
                  </div>
                ))}
              </div>
            ) : (
              <div className="text-center py-12 text-gray-500 dark:text-gray-400">
                <History className="w-12 h-12 mx-auto mb-3" />
                <p>{t('history.empty')}</p>
              </div>
            )}
          </div>
        </Card>
      )}

      {/* Logs Tab */}
      {activeTab === 'logs' && (
        <Card>
          <div className="p-4 border-b border-gray-200 dark:border-gray-700 flex items-center justify-between">
            <div>
              <h3 className="font-semibold">{t('logs.title')}</h3>
              <p className="text-sm text-gray-500 dark:text-gray-400">{t('logs.subtitle')}</p>
            </div>
            <Button variant="ghost" size="sm" onClick={() => refetchLogs()}>
              <RefreshCw className="w-4 h-4" />
            </Button>
          </div>
          <div className="p-4">
            {logs?.logs && logs.logs.length > 0 ? (
              <div className="space-y-1 max-h-96 overflow-y-auto font-mono text-xs">
                {withKeys(logs.logs, (l) => `${l.timestamp}|${l.action}|${l.raw}`).map(
                  ({ key, item: log }) => (
                    <div
                      key={key}
                      className={`p-2 rounded ${log.action === 'ban' ? 'bg-red-50 dark:bg-red-900/20 text-red-700 dark:text-red-300' : log.action === 'unban' ? 'bg-green-50 dark:bg-green-900/20 text-green-700 dark:text-green-300' : 'bg-gray-50 dark:bg-gray-700/50 text-gray-600 dark:text-gray-400'}`}
                    >
                      {log.timestamp && (
                        <span className="text-gray-500 dark:text-gray-400 mr-2">
                          {log.timestamp}
                        </span>
                      )}
                      {log.action && (
                        <Badge variant={log.action === 'ban' ? 'danger' : 'success'} size="sm">
                          {log.action.toUpperCase()}
                        </Badge>
                      )}
                      <span className="ml-2 break-all">{log.raw}</span>
                    </div>
                  )
                )}
              </div>
            ) : (
              <div className="text-center py-12 text-gray-500 dark:text-gray-400">
                <List className="w-12 h-12 mx-auto mb-3" />
                <p>{t('logs.empty')}</p>
              </div>
            )}
          </div>
        </Card>
      )}

      {/* Ban Modal */}
      {showBanModal && (
        <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-50">
          <div className="bg-white dark:bg-gray-800 rounded-lg p-6 w-full max-w-md shadow-xl">
            <h3 className="text-lg font-semibold mb-4 flex items-center gap-2">
              <Ban className="w-5 h-5 text-red-500" /> {t('banModal.title')}
            </h3>
            <div className="space-y-4">
              <div>
                <label htmlFor="f2b-ban-ip" className="block text-sm font-medium mb-2">
                  {t('common:fields.ipAddress')}
                  <HelpTip k="helpFail2ban:ban.ip" />
                </label>
                <input
                  id="f2b-ban-ip"
                  data-help="helpFail2ban:ban.ip"
                  type="text"
                  placeholder={t('banModal.ipPlaceholder')}
                  value={banForm.ip}
                  onChange={(e) => setBanForm({ ...banForm, ip: e.target.value })}
                  className="w-full px-4 py-2 border rounded-lg dark:bg-gray-700 dark:border-gray-600"
                />
              </div>
              <div>
                <label htmlFor="f2b-ban-jail" className="block text-sm font-medium mb-2">
                  {t('banModal.jail')}
                  <HelpTip k="helpFail2ban:ban.jail" />
                </label>
                <select
                  id="f2b-ban-jail"
                  data-help="helpFail2ban:ban.jail"
                  value={selectedJail}
                  onChange={(e) => setSelectedJail(e.target.value)}
                  className="w-full px-4 py-2 border rounded-lg dark:bg-gray-700 dark:border-gray-600"
                >
                  {status.jails?.map((jail) => (
                    <option key={jail.name} value={jail.name}>
                      {jail.name}
                    </option>
                  ))}
                </select>
              </div>
              <div className="flex items-center gap-2">
                <input
                  data-help="helpFail2ban:ban.permanent"
                  type="checkbox"
                  id="permanent"
                  checked={banForm.permanent}
                  onChange={(e) => setBanForm({ ...banForm, permanent: e.target.checked })}
                  className="rounded"
                />
                <label htmlFor="permanent" className="text-sm">
                  {t('banModal.permanent')}
                  <HelpTip k="helpFail2ban:ban.permanent" />
                </label>
              </div>
              {banForm.permanent && (
                <div className="p-3 bg-yellow-50 dark:bg-yellow-900/20 rounded-lg text-sm text-yellow-700 dark:text-yellow-300 flex items-start gap-2">
                  <AlertTriangle className="w-4 h-4 mt-0.5 flex-shrink-0" />
                  <span>{t('banModal.permanentWarning')}</span>
                </div>
              )}
            </div>
            <div className="flex justify-end gap-2 mt-6">
              <Button variant="secondary" onClick={() => setShowBanModal(false)}>
                {t('common:actions.cancel')}
              </Button>
              <Button
                variant="danger"
                onClick={() => {
                  if (banForm.ip) {
                    banMutation.mutate({
                      jail: selectedJail,
                      ip: banForm.ip,
                      permanent: banForm.permanent,
                    })
                    setBanForm({ ip: '', permanent: false })
                    setShowBanModal(false)
                  }
                }}
                loading={banMutation.isPending}
              >
                <Ban className="w-4 h-4 mr-1" /> {t('actions.banIp')}
              </Button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}

export default Fail2BanPage
