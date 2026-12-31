import { ArrowRight, Cpu, Network, Shield } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { Card } from '@/components/ui'
import type { FirewallTab } from '@/lib/firewallTabs'
import type { EngineMode } from '@/lib/firewallV2'

interface OverviewTabProps {
  blockedIPs: number
  openPorts: number
  vpnRuleCount: number
  engine: EngineMode
  onGo: (tab: FirewallTab) => void
}

// OverviewTab: the firewall in plain words (what the server lets in, what
// passes between networks, which engine runs). Each card opens its tab; the
// actions themselves are on those tabs only, not repeated here.
export const OverviewTab = ({
  blockedIPs,
  openPorts,
  vpnRuleCount,
  engine,
  onGo,
}: OverviewTabProps) => {
  const { t } = useTranslation('firewall')
  const summary = [
    {
      tab: 'server' as const,
      icon: Shield,
      tone: 'bg-blue-100 text-blue-600 dark:bg-blue-900/30 dark:text-blue-400',
      title: t('overview.serverTitle'),
      line: `${t('overview.openPortsCount', { count: openPorts })}, ${t('overview.blockedIpsCount', { count: blockedIPs })}`,
      hint: t('overview.serverHint'),
    },
    {
      tab: 'networks' as const,
      icon: Network,
      tone: 'bg-purple-100 text-purple-600 dark:bg-purple-900/30 dark:text-purple-400',
      title: t('overview.networksTitle'),
      line: t('overview.vpnRulesCount', { count: vpnRuleCount }),
      hint: t('overview.networksHint'),
    },
    {
      tab: 'advanced' as const,
      icon: Cpu,
      tone:
        engine === 'iptables'
          ? 'bg-amber-100 text-amber-600 dark:bg-amber-900/30 dark:text-amber-400'
          : 'bg-green-100 text-green-600 dark:bg-green-900/30 dark:text-green-400',
      title: t('overview.engineTitle'),
      line: t(`overview.engine.${engine}`),
      hint: t(`overview.engineHint.${engine}`),
    },
  ]
  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
        {summary.map((s) => (
          <Card key={s.tab} className="p-4">
            <div className="flex items-start gap-3">
              <div
                className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-lg ${s.tone}`}
              >
                <s.icon className="h-5 w-5" />
              </div>
              <div className="min-w-0 flex-1">
                <p className="text-sm text-gray-500 dark:text-gray-400">{s.title}</p>
                <p className="font-semibold text-gray-900 dark:text-white">{s.line}</p>
                <p className="mt-1 text-sm text-gray-500 dark:text-gray-400">{s.hint}</p>
                <button
                  type="button"
                  onClick={() => onGo(s.tab)}
                  className="mt-2 inline-flex items-center gap-1 text-sm font-medium text-blue-600 hover:underline dark:text-blue-400"
                >
                  {t('overview.view')} <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </div>
            </div>
          </Card>
        ))}
      </div>
    </div>
  )
}
