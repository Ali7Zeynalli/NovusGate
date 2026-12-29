import { Server, UserCog, Users } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useCan } from '@/api/client'
import { PageHeader } from '@/components/Layout'
import { useTabParam } from '@/components/useTabParam'
import { TabBar, type TabItem } from '@/pages/Firewall/TabBar'
import { BackupsCard } from './BackupsCard'
import { ChangePasswordCard } from './ChangePasswordCard'
import { EndpointHostCard } from './EndpointHostCard'
import { MonitoringCard } from './MonitoringCard'
import { NotificationsCard } from './NotificationsCard'
import { RolesCard } from './RolesCard'
import { SecurityCard } from './SecurityCard'
import { SessionsCard } from './SessionsCard'
import { TwoFactorCard } from './TwoFactorCard'
import { UserManagementCard } from './UserManagementCard'
import { VPNPoolCard } from './VPNPoolCard'

// Three tabs in place of eight cards on one long page: what is the person's
// own (password, sessions), who may use the panel (users, roles), and how the
// server is set up (address pool, server address, backups, notifications, monitoring).
const SETTINGS_TABS = ['account', 'users', 'system'] as const
type SettingsTab = (typeof SETTINGS_TABS)[number]

export const SettingsPage: React.FC = () => {
  const { t } = useTranslation('settings')
  // Users, roles and the system settings are admin-only (P9a); every role
  // sees its own password and sessions (an admin sees everyone's sessions).
  const isAdmin = useCan('admin')
  const [wanted, setTab] = useTabParam(SETTINGS_TABS, 'account')
  const tab: SettingsTab = isAdmin ? wanted : 'account'
  const tabs: TabItem<SettingsTab>[] = [
    { id: 'account', label: t('tabs.account'), icon: UserCog },
    { id: 'users', label: t('tabs.users'), icon: Users },
    { id: 'system', label: t('tabs.system'), icon: Server },
  ]
  return (
    <div className="space-y-6">
      <PageHeader help="settings.page" title={t('title')} description={t('description')} />

      {isAdmin && (
        <TabBar
          tabs={tabs}
          active={tab}
          onChange={setTab}
          label={t('tabs.label')}
          idPrefix="settings"
          help="settings.tabs"
        />
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-8">
        {tab === 'account' && (
          <>
            <ChangePasswordCard />
            <TwoFactorCard />
            <SessionsCard />
          </>
        )}
        {tab === 'users' && (
          <>
            <UserManagementCard />
            <RolesCard />
          </>
        )}
        {tab === 'system' && (
          <>
            <SecurityCard />
            <VPNPoolCard />
            <EndpointHostCard />
            <BackupsCard />
            <NotificationsCard />
            <MonitoringCard />
          </>
        )}
      </div>
    </div>
  )
}
