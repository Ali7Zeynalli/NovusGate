import { useQueryClient } from '@tanstack/react-query'
import { clsx } from 'clsx'
import {
  Activity,
  ClipboardList,
  Flame,
  GitFork,
  HardDrive,
  LogOut,
  type LucideIcon,
  Menu,
  Network,
  Server,
  Settings,
  Shield,
  Users,
  X,
} from 'lucide-react'
import type React from 'react'
import { useEffect } from 'react'
import { useTranslation } from 'react-i18next'
import { Link, Outlet, useLocation } from 'react-router-dom'
import { TWO_FACTOR_REQUIRED_EVENT, useMe } from '@/api/client'
import { LANGUAGES, setLanguage } from '@/i18n'
import { NAV_GROUPS, navActive } from '@/lib/navigation'
import { navVisible } from '@/lib/roles'
import { TwoFactorGate } from '@/pages/Settings/TwoFactorCard'
import { useAppStore, useSidebarOpen } from '@/store'
import { Branding } from './Branding'
import { ErrorBoundary } from './ErrorBoundary'
import { HelpTip } from './HelpTip'
import { PageHelp } from './PageHelp'
import { Toaster } from './Toaster'
import { FirewallPendingNotice } from './Tunnel'
import { UserMenu, useLogout } from './UserMenu'

// One icon per menu entry (the entries and their groups are in lib/navigation).
const NAV_ICONS: Record<string, LucideIcon> = {
  '/dashboard': Activity,
  '/networks': Network,
  '/nodes': Server,
  '/groups': Users,
  '/topology': GitFork,
  '/firewall': Flame,
  '/fail2ban': Shield,
  '/server': HardDrive,
  '/audit': ClipboardList,
  '/settings': Settings,
}

export const Layout = () => {
  const { t, i18n } = useTranslation('layout')
  const location = useLocation()
  const sidebarOpen = useSidebarOpen()
  const { toggleSidebar, setSidebarOpen } = useAppStore()
  // Entries the role cannot see are hidden (roles); the API refuses them anyway.
  const { data: me } = useMe()
  const logout = useLogout()
  // The mobile drawer closes once a page is chosen; on lg it is always shown.
  const closeDrawer = () => setSidebarOpen(false)
  // Two-step login became required while this user was signed in: read the
  // account again, so the setup shows instead of error messages.
  const queryClient = useQueryClient()
  useEffect(() => {
    const refresh = () => queryClient.invalidateQueries({ queryKey: ['me'] })
    window.addEventListener(TWO_FACTOR_REQUIRED_EVENT, refresh)
    return () => window.removeEventListener(TWO_FACTOR_REQUIRED_EVENT, refresh)
  }, [queryClient])

  return (
    <div className="min-h-screen bg-gray-50 dark:bg-gray-900">
      {/* Mobile sidebar backdrop */}
      {sidebarOpen && (
        <button
          type="button"
          tabIndex={-1}
          aria-hidden="true"
          className="fixed inset-0 z-40 bg-black/50 lg:hidden"
          onClick={toggleSidebar}
        />
      )}

      {/* Sidebar */}
      <aside
        className={clsx(
          'fixed inset-y-0 left-0 z-50 w-64 bg-white dark:bg-gray-800 border-r border-gray-200 dark:border-gray-700 transform transition-transform duration-200 ease-in-out lg:translate-x-0 flex flex-col',
          sidebarOpen ? 'translate-x-0' : '-translate-x-full'
        )}
      >
        {/* Logo */}
        <div className="flex items-center justify-between h-16 px-4 border-b dark:border-gray-700">
          <Link to="/" className="flex items-center gap-2">
            <div className="w-8 h-8 bg-blue-600 rounded-lg flex items-center justify-center">
              <Network className="w-5 h-5 text-white" />
            </div>
            <span className="text-lg font-semibold text-gray-900 dark:text-white">NovusGate</span>
          </Link>
          <button
            type="button"
            onClick={toggleSidebar}
            aria-label={t('closeMenu')}
            className="lg:hidden text-gray-500 dark:text-gray-400"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Navigation */}
        <nav className="p-4 space-y-4 flex-1 overflow-y-auto">
          {NAV_GROUPS.map((group) => {
            const items = group.items.filter((item) => navVisible(me, item.href))
            if (items.length === 0) return null
            return (
              <div key={group.labelKey ?? 'top'} className="space-y-1">
                {group.labelKey && (
                  <p className="px-3 pb-1 text-xs font-semibold uppercase tracking-wider text-gray-500 dark:text-gray-400">
                    {t(group.labelKey)}
                  </p>
                )}
                {items.map((item) => {
                  const isActive = navActive(location.pathname, item.href)
                  const Icon = NAV_ICONS[item.href]
                  return (
                    <Link
                      key={item.href}
                      to={item.href}
                      onClick={closeDrawer}
                      aria-current={isActive ? 'page' : undefined}
                      className={clsx(
                        'flex items-center gap-3 px-3 py-2 rounded-lg text-sm font-medium transition-colors',
                        isActive
                          ? 'bg-blue-50 dark:bg-blue-900/50 text-blue-600 dark:text-blue-400'
                          : 'text-gray-700 dark:text-gray-300 hover:bg-gray-100 dark:hover:bg-gray-700'
                      )}
                    >
                      <Icon className="w-5 h-5" />
                      {t(item.labelKey)}
                    </Link>
                  )
                })}
              </div>
            )
          })}
        </nav>

        {/* Footer Actions */}
        <div className="p-4 border-t dark:border-gray-700">
          <Branding className="mb-4" />
          <label className="mb-3 flex items-center justify-between gap-2 px-3 text-xs text-gray-500 dark:text-gray-400">
            <span className="inline-flex items-center">
              {t('language')}
              <HelpTip k="helpGeneral:layout.language" />
            </span>
            <select
              data-help="helpGeneral:layout.language"
              value={i18n.language}
              onChange={(e) => setLanguage(e.target.value)}
              className="rounded-md bg-gray-100 px-2 py-1 text-sm text-gray-900 dark:bg-gray-700 dark:text-white"
            >
              {LANGUAGES.map((l) => (
                <option key={l.code} value={l.code}>
                  {l.label}
                </option>
              ))}
            </select>
          </label>
          <button
            type="button"
            onClick={logout}
            className="flex items-center gap-3 px-3 py-2 w-full rounded-lg text-sm font-medium text-red-600 hover:bg-red-50 dark:text-red-400 dark:hover:bg-red-900/20 transition-colors"
          >
            <LogOut className="w-5 h-5" />
            {t('logout')}
          </button>
        </div>

        {/* Version */}
        <div className="px-4 pb-4">
          <p className="text-xs text-gray-500 dark:text-gray-400">NovusGate v{__APP_VERSION__}</p>
        </div>
      </aside>

      {/* Main content: the sidebar is always shown on lg, so the offset is too */}
      <div className="lg:ml-64">
        {/* Top bar */}
        <header className="sticky top-0 z-30 h-16 bg-white dark:bg-gray-800 border-b border-gray-200 dark:border-gray-700">
          <div className="flex items-center justify-between h-full px-4">
            <button
              type="button"
              onClick={toggleSidebar}
              aria-expanded={sidebarOpen}
              aria-label={t('openMenu')}
              className="lg:hidden text-gray-500 dark:text-gray-400 hover:text-gray-700 dark:hover:text-gray-200"
            >
              <Menu className="w-6 h-6" />
            </button>

            <div className="ml-auto flex items-center gap-4">
              {/* VPN Status Indicator */}
              {(() => {
                const isVpnSecure = window.location.hostname === '10.99.0.1'
                const isLocalhost =
                  window.location.hostname === 'localhost' ||
                  window.location.hostname === '127.0.0.1'

                if (isVpnSecure) {
                  return (
                    <div className="hidden md:flex items-center gap-2 px-3 py-1 rounded-full bg-green-100 dark:bg-green-900/30 text-green-700 dark:text-green-400 text-xs font-medium">
                      <div className="w-2 h-2 rounded-full bg-green-500 animate-pulse" />
                      {t('connection.vpn')}
                    </div>
                  )
                } else if (isLocalhost) {
                  return (
                    <div className="hidden md:flex items-center gap-2 px-3 py-1 rounded-full bg-blue-100 dark:bg-blue-900/30 text-blue-700 dark:text-blue-400 text-xs font-medium">
                      {t('connection.dev')}
                    </div>
                  )
                } else {
                  return (
                    <div
                      className="hidden md:flex items-center gap-2 px-3 py-1 rounded-full bg-red-100 dark:bg-red-900/30 text-red-700 dark:text-red-400 text-xs font-medium"
                      title={t('connection.insecureHint')}
                    >
                      <div className="w-2 h-2 rounded-full bg-red-500" />
                      {t('connection.insecure')}
                    </div>
                  )
                }
              })()}

              <UserMenu />
            </div>
          </div>
        </header>

        {/* Page content */}
        <main className="p-6">
          {/* A firewall change that waits for confirmation is rolled back
              after a minute: the confirm bar shows on every page, so it is
              not missed after going elsewhere. */}
          <FirewallPendingNotice className="mb-6" />
          {/* Keyed by the page, not by every navigation: a new page clears a
              crash screen, while a tab or filter in the address (?tab=) must
              not rebuild the page and lose what was typed or chosen. */}
          <ErrorBoundary key={location.pathname}>
            {/* Two-step login is required and this user has none yet: its
                setup stands in for every page until it is done. */}
            {me?.two_factor_required && !me.two_factor_enabled ? <TwoFactorGate /> : <Outlet />}
          </ErrorBoundary>
        </main>
      </div>
      <Toaster />
    </div>
  )
}

// Page header component
interface PageHeaderProps {
  title: string
  description?: string
  actions?: React.ReactNode
  // helpPages key of the page ("firewall.page"): shows the "?" that explains
  // what the page is for (components/PageHelp).
  help?: string
}

export const PageHeader: React.FC<PageHeaderProps> = ({ title, description, actions, help }) => {
  return (
    <div className="mb-6 flex flex-wrap items-start justify-between gap-3">
      <div className="min-w-0">
        <div className="flex items-center gap-2">
          <h1 className="text-2xl font-bold text-gray-900 dark:text-white">{title}</h1>
          {help && <PageHelp k={help} title={title} />}
        </div>
        {description && (
          <p className="mt-1 text-sm text-gray-500 dark:text-gray-400">{description}</p>
        )}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  )
}
