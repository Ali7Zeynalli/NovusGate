// The sidebar menu: what it lists, in which group, and which entry is
// active. Kept free of imports and JSX (the icons are in Layout.tsx), so
// tests/navigation.test.mjs runs it in Node.

export interface NavEntry {
  labelKey: string // layout:nav.*
  href: string
}

export interface NavGroup {
  labelKey?: string // layout:navGroup.*; the first group has no heading
  items: NavEntry[]
}

// Grouped by what the pages are for: the VPN itself, protecting it, and the
// server and panel around it. Ten entries in one flat list read as ten
// unrelated things.
export const NAV_GROUPS: NavGroup[] = [
  { items: [{ labelKey: 'nav.overview', href: '/dashboard' }] },
  {
    labelKey: 'navGroup.vpn',
    items: [
      { labelKey: 'nav.networks', href: '/networks' },
      { labelKey: 'nav.nodes', href: '/nodes' },
      { labelKey: 'nav.groups', href: '/groups' },
      { labelKey: 'nav.topology', href: '/topology' },
    ],
  },
  {
    labelKey: 'navGroup.security',
    items: [
      { labelKey: 'nav.firewall', href: '/firewall' },
      { labelKey: 'nav.fail2ban', href: '/fail2ban' },
    ],
  },
  {
    labelKey: 'navGroup.system',
    items: [
      { labelKey: 'nav.server', href: '/server' },
      { labelKey: 'nav.audit', href: '/audit' },
      { labelKey: 'nav.settings', href: '/settings' },
    ],
  },
]

// navActive: an entry is active on its own page and on the pages under it,
// so a network's or a device's page keeps Networks or Devices highlighted.
export function navActive(pathname: string, href: string): boolean {
  return pathname === href || pathname.startsWith(`${href}/`)
}
