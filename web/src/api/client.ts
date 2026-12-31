import axios, { type AxiosError, type AxiosInstance } from 'axios'
import type { components } from '@/api/openapi'
import type {
  AccessCheckResult,
  AccessSide,
  AllowIPRequest,
  AuditEntry,
  BlockIPRequest,
  ClosePortRequest,
  ClosePortResponse,
  CreateNetworkForm,
  CreateServerRequest,
  CreateServerResponse,
  DeleteRuleRequest,
  DeleteRuleResponse,
  Fail2BanBanResponse,
  Fail2BanChecks,
  Fail2BanHistory,
  Fail2BanJailSettings,
  Fail2BanLogs,
  Fail2BanPing,
  Fail2BanReload,
  Fail2BanStatus,
  Fail2BanUpdateSettings,
  Fail2BanWhitelist,
  FirewallPolicyMatrix,
  FirewallStatus,
  FirewallV2Change,
  FirewallV2ForwardRequest,
  FirewallV2HistoryEntry,
  FirewallV2IPRuleRequest,
  FirewallV2Live,
  FirewallV2Preview,
  FirewallV2ServiceRequest,
  FirewallV2State,
  ImportRulesRequest,
  IPRuleResponse,
  LimitProfile,
  LimitProfileRequest,
  LimitProfilesResponse,
  MeResponse,
  Network,
  Node,
  NodeGroup,
  NodeGroupsResponse,
  OpenPortRequest,
  OpenPortResponse,
  PanelUser,
  PermanentBans,
  Role,
  RoleRequest,
  RolesResponse,
  SecuritySettings,
  SessionInfo,
  StatsOverview,
  StatusMessage,
  SystemInfo,
  TunnelChange,
  TwoFactorEnabled,
  TwoFactorSetup,
  UserRole,
  VPNFirewallRule,
  VPNFirewallRuleRequest,
  VPNSettings,
} from '@/types'
import { errorBodyCode, unpackErrorBody } from './errors'

// The old host firewall calls ask for the confirm step, as the v2 calls do by
// default: the change is applied and waits for "Confirm change" (the bar on
// every page), else it is rolled back. So a port opened on the Server
// protection tab behaves like one opened on the Advanced tab. The iptables
// engine has no such step and ignores the parameter.
const WITH_CONFIRM = { params: { confirm: 'true' } }

// Fired when the server refuses a request because two-step login must be
// set up first.
export const TWO_FACTOR_REQUIRED_EVENT = 'novusgate:two-factor-required'

// Audit log page size (GET /audit allows up to 500).
const AUDIT_PAGE = 100

class ApiClient {
  private client: AxiosInstance

  constructor() {
    // Same origin: the panel's nginx proxies /api and adds the API key
    // (Vite's dev server proxies /api to localhost:8080).
    this.client = axios.create({
      baseURL: '/api/v1',
      headers: {
        'Content-Type': 'application/json',
      },
    })

    // Add auth interceptor
    this.client.interceptors.request.use((config) => {
      const token = localStorage.getItem('auth_token')
      if (token) {
        config.headers.Authorization = `Bearer ${token}`
      }
      return config
    })

    // Add error interceptor
    this.client.interceptors.response.use(
      (response) => response,
      async (error: AxiosError) => {
        if (error.response?.status === 401) {
          localStorage.removeItem('auth_token')
          window.location.href = '/login'
        }
        await unpackErrorBody(error)
        // Two-step login became required while this user was signed in:
        // the layout shows the setup instead of the page (Layout.tsx).
        if (errorBodyCode(error) === 'two_factor_setup_required') {
          window.dispatchEvent(new Event(TWO_FACTOR_REQUIRED_EVENT))
        }
        throw error
      }
    )
  }

  // Networks
  async getNetworks(): Promise<Network[]> {
    const { data } = await this.client.get<Network[]>('/networks')
    return data
  }

  async getNetwork(id: string): Promise<Network> {
    const { data } = await this.client.get<Network>(`/networks/${id}`)
    return data
  }

  async createNetwork(network: CreateNetworkForm): Promise<Network> {
    const { data } = await this.client.post<Network>('/networks', network)
    return data
  }

  async deleteNetwork(id: string): Promise<void> {
    await this.client.delete(`/networks/${id}`)
  }

  // Re-adds the WireGuard peers of the network's active nodes that the hub lost.
  async syncPeers(networkId: string): Promise<components['schemas']['SyncPeersResponse']> {
    const { data } = await this.client.post<components['schemas']['SyncPeersResponse']>(
      `/networks/${networkId}/sync`
    )
    return data
  }

  // Nodes
  async getNodes(networkId: string): Promise<Node[]> {
    const { data } = await this.client.get<Node[]>(`/networks/${networkId}/nodes`)
    return data
  }

  async getNode(id: string): Promise<Node> {
    const { data } = await this.client.get<Node>(`/nodes/${id}`)
    return data
  }

  async deleteNode(id: string): Promise<void> {
    await this.client.delete(`/nodes/${id}`)
  }

  // A new key pair: the old config stops working; download the new one.
  async rotateNodeKey(id: string): Promise<Node> {
    const { data } = await this.client.post<Node>(`/nodes/${id}/rotate-key`)
    return data
  }

  async updateNode(
    id: string,
    data: {
      name?: string
      expires_at?: string | null
      status?: string
      node_info?: { os: string; arch: string; hostname: string }
    }
  ): Promise<Node> {
    const { data: res } = await this.client.put<Node>(`/nodes/${id}`, data)
    return res
  }

  async createServerWithConfig(
    networkId: string,
    data: CreateServerRequest
  ): Promise<CreateServerResponse> {
    const { data: res } = await this.client.post<CreateServerResponse>(
      `/networks/${networkId}/servers`,
      data
    )
    return res
  }

  async getNodeConfig(nodeId: string): Promise<string> {
    const { data } = await this.client.get(`/nodes/${nodeId}/config`, {
      responseType: 'text',
    })
    return data
  }

  // Each call issues a new one-time enrollment token inside the script.
  async getNodeInstallScript(nodeId: string): Promise<string> {
    const { data } = await this.client.get(`/nodes/${nodeId}/install.sh`, {
      responseType: 'text',
    })
    return data
  }

  async getNodeQrCode(nodeId: string): Promise<Blob> {
    const { data } = await this.client.get(`/nodes/${nodeId}/qrcode`, {
      responseType: 'blob',
    })
    return data
  }

  async logout(): Promise<void> {
    await this.client.post('/auth/logout')
  }

  // User Management
  // Changes the logged-in user's password; the server takes the user from the session.
  async updatePassword(oldPass: string, newPass: string): Promise<void> {
    await this.client.put('/auth/password', {
      oldPassword: oldPass,
      newPassword: newPass,
    })
  }

  async getUsers(): Promise<PanelUser[]> {
    const { data } = await this.client.get<PanelUser[]>('/users')
    return data
  }

  async createUser(username: string, password: string, role?: UserRole): Promise<PanelUser> {
    const { data } = await this.client.post<PanelUser>('/users', { username, password, role })
    return data
  }

  // Panel roles (P9a)
  async getMe(): Promise<MeResponse> {
    const { data } = await this.client.get<MeResponse>('/auth/me')
    return data
  }

  // Two-step login of the own account: setup shows the secret, enable
  // confirms it with a code and returns the recovery codes (once).
  async twoFactorSetup(password: string): Promise<TwoFactorSetup> {
    const { data } = await this.client.post<TwoFactorSetup>('/auth/2fa/setup', { password })
    return data
  }

  async twoFactorEnable(code: string): Promise<TwoFactorEnabled> {
    const { data } = await this.client.post<TwoFactorEnabled>('/auth/2fa/enable', { code })
    return data
  }

  async twoFactorDisable(password: string, code: string): Promise<void> {
    await this.client.post('/auth/2fa/disable', { password, code })
  }

  // An admin turns the second step off for a user who lost the phone.
  async resetUserTwoFactor(id: string): Promise<void> {
    await this.client.delete(`/users/${id}/2fa`)
  }

  async setSecuritySettings(settings: SecuritySettings): Promise<SecuritySettings> {
    const { data } = await this.client.put<SecuritySettings>('/settings/security', settings)
    return data
  }

  // A built-in role, or 'custom' with the custom role's id.
  async setUserRole(id: string, role: UserRole | 'custom', roleId?: string): Promise<void> {
    await this.client.put(`/users/${id}/role`, roleId ? { role, role_id: roleId } : { role })
  }

  async getRoles(): Promise<RolesResponse> {
    const { data } = await this.client.get<RolesResponse>('/roles')
    return data
  }

  async createRole(body: RoleRequest): Promise<Role> {
    const { data } = await this.client.post<Role>('/roles', body)
    return data
  }

  async updateRole(id: string, body: RoleRequest): Promise<Role> {
    const { data } = await this.client.put<Role>(`/roles/${id}`, body)
    return data
  }

  async deleteRole(id: string): Promise<void> {
    await this.client.delete(`/roles/${id}`)
  }

  // Node groups (P9a)
  async getGroups(): Promise<NodeGroupsResponse> {
    const { data } = await this.client.get<NodeGroupsResponse>('/groups')
    return data
  }

  async createGroup(req: { name: string; description: string }): Promise<NodeGroup> {
    const { data } = await this.client.post<NodeGroup>('/groups', req)
    return data
  }

  async updateGroup(id: string, req: { name: string; description: string }): Promise<NodeGroup> {
    const { data } = await this.client.put<NodeGroup>(`/groups/${id}`, req)
    return data
  }

  async deleteGroup(id: string): Promise<void> {
    await this.client.delete(`/groups/${id}`)
  }

  async setGroupMembers(id: string, nodeIds: string[]): Promise<NodeGroup> {
    const { data } = await this.client.put<NodeGroup>(`/groups/${id}/members`, {
      node_ids: nodeIds,
    })
    return data
  }

  // Limit profiles (P9b)
  async getLimits(): Promise<LimitProfilesResponse> {
    const { data } = await this.client.get<LimitProfilesResponse>('/limits')
    return data
  }

  async createLimit(req: LimitProfileRequest): Promise<LimitProfile> {
    const { data } = await this.client.post<LimitProfile>('/limits', req)
    return data
  }

  async updateLimit(id: string, req: LimitProfileRequest): Promise<LimitProfile> {
    const { data } = await this.client.put<LimitProfile>(`/limits/${id}`, req)
    return data
  }

  // Start a node's traffic quota count again and lift its block (P9c).
  async resetQuota(nodeId: string): Promise<void> {
    await this.client.post(`/nodes/${nodeId}/quota/reset`)
  }

  async deleteLimit(id: string): Promise<void> {
    await this.client.delete(`/limits/${id}`)
  }

  async setLimitBindings(id: string, nodeIds: string[], groupIds: string[]): Promise<LimitProfile> {
    const { data } = await this.client.put<LimitProfile>(`/limits/${id}/bindings`, {
      node_ids: nodeIds,
      group_ids: groupIds,
    })
    return data
  }

  async deleteUser(id: string): Promise<void> {
    await this.client.delete(`/users/${id}`)
  }

  // Health check
  async healthCheck(): Promise<{ status: string; version: string }> {
    const { data } = await this.client.get('/health')
    return data
  }

  // System Info
  async getSystemInfo(): Promise<SystemInfo> {
    const { data } = await this.client.get('/system/info')
    return data
  }

  // Fail2Ban
  async getFail2BanStatus(): Promise<Fail2BanStatus> {
    const { data } = await this.client.get('/system/fail2ban/status')
    return data
  }

  async getFail2BanLogs(lines: number = 100): Promise<Fail2BanLogs> {
    const { data } = await this.client.get(`/system/fail2ban/logs?lines=${lines}`)
    return data
  }

  async unbanIP(jail: string, ip: string): Promise<void> {
    await this.client.post('/system/fail2ban/unban', { jail, ip })
  }

  // Fail2Ban - Manual Ban
  async banIP(jail: string, ip: string, permanent: boolean = false): Promise<Fail2BanBanResponse> {
    const { data } = await this.client.post<Fail2BanBanResponse>('/system/fail2ban/ban', {
      jail,
      ip,
      permanent,
    })
    return data
  }

  // Fail2Ban - Jail Settings
  async getJailSettings(jail: string = 'sshd'): Promise<Fail2BanJailSettings> {
    const { data } = await this.client.get<Fail2BanJailSettings>(
      `/system/fail2ban/jail/settings?jail=${jail}`
    )
    return data
  }

  async updateJailSettings(
    jail: string,
    settings: {
      bantime?: string
      maxretry?: string
      findtime?: string
      increment?: boolean
      maxtime?: string
      enabled?: boolean
    }
  ): Promise<Fail2BanUpdateSettings> {
    const { data } = await this.client.put<Fail2BanUpdateSettings>(
      '/system/fail2ban/jail/settings',
      { jail, ...settings }
    )
    return data
  }

  // Fail2Ban - what keeps it from protecting the server
  async getFail2banChecks(): Promise<Fail2BanChecks> {
    const { data } = await this.client.get<Fail2BanChecks>('/system/fail2ban/checks')
    return data
  }

  // Fail2Ban - Whitelist
  async getWhitelist(jail: string = 'sshd'): Promise<Fail2BanWhitelist> {
    const { data } = await this.client.get<Fail2BanWhitelist>(
      `/system/fail2ban/whitelist?jail=${jail}`
    )
    return data
  }

  async updateWhitelist(
    jail: string,
    action: 'add' | 'remove',
    ip: string
  ): Promise<StatusMessage> {
    const { data } = await this.client.put<StatusMessage>('/system/fail2ban/whitelist', {
      jail,
      action,
      ip,
    })
    return data
  }

  // Fail2Ban - Permanent Bans (iptables)
  async getPermanentBans(): Promise<PermanentBans> {
    const { data } = await this.client.get<PermanentBans>('/system/fail2ban/permanent-bans')
    return data
  }

  async removePermanentBan(ip: string): Promise<StatusMessage> {
    const { data } = await this.client.delete<StatusMessage>('/system/fail2ban/permanent-bans', {
      data: { ip },
    })
    return data
  }

  // Fail2Ban - Jail Control
  async controlJail(jail: string, action: 'start' | 'stop'): Promise<StatusMessage> {
    const { data } = await this.client.post<StatusMessage>('/system/fail2ban/jail/control', {
      jail,
      action,
    })
    return data
  }

  // Fail2Ban - Reload
  async reloadFail2Ban(jail?: string): Promise<Fail2BanReload> {
    const url = jail ? `/system/fail2ban/reload?jail=${jail}` : '/system/fail2ban/reload'
    const { data } = await this.client.post<Fail2BanReload>(url)
    return data
  }

  // Fail2Ban - Ping (health check)
  async pingFail2Ban(): Promise<Fail2BanPing> {
    const { data } = await this.client.get<Fail2BanPing>('/system/fail2ban/ping')
    return data
  }

  // Fail2Ban - Ban History
  async getBanHistory(jail?: string, limit: number = 100): Promise<Fail2BanHistory> {
    let url = `/system/fail2ban/ban-history?limit=${limit}`
    if (jail) url += `&jail=${jail}`
    const { data } = await this.client.get<Fail2BanHistory>(url)
    return data
  }

  // Stats Overview (all networks)
  async getStatsOverview(): Promise<StatsOverview> {
    const { data } = await this.client.get('/stats/overview')
    return data
  }

  // =====================
  // Host Firewall Methods
  // =====================

  // Get all iptables rules (optionally filtered by chain)
  async getFirewallRules(chain?: string): Promise<FirewallStatus> {
    const params = chain ? { chain } : {}
    const { data } = await this.client.get<FirewallStatus>('/firewall/host/rules', { params })
    return data
  }

  // Open a port in the firewall
  async openPort(request: OpenPortRequest): Promise<OpenPortResponse> {
    const { data } = await this.client.post<OpenPortResponse>(
      '/firewall/host/port/open',
      request,
      WITH_CONFIRM
    )
    return data
  }

  // Close a port in the firewall
  async closePort(request: ClosePortRequest): Promise<ClosePortResponse> {
    const { data } = await this.client.post<ClosePortResponse>(
      '/firewall/host/port/close',
      request,
      WITH_CONFIRM
    )
    return data
  }

  // Block an IP address
  async blockIP(request: BlockIPRequest): Promise<IPRuleResponse> {
    const { data } = await this.client.post<IPRuleResponse>(
      '/firewall/host/ip/block',
      request,
      WITH_CONFIRM
    )
    return data
  }

  // Allow an IP address
  async allowIP(request: AllowIPRequest): Promise<IPRuleResponse> {
    const { data } = await this.client.post<IPRuleResponse>(
      '/firewall/host/ip/allow',
      request,
      WITH_CONFIRM
    )
    return data
  }

  // Delete a firewall rule
  async deleteFirewallRule(request: DeleteRuleRequest): Promise<DeleteRuleResponse> {
    const { data } = await this.client.post<DeleteRuleResponse>(
      '/firewall/host/rules/delete',
      request,
      WITH_CONFIRM
    )
    return data
  }

  // Export firewall rules (iptables-save format)
  async exportFirewallRules(): Promise<string> {
    const { data } = await this.client.get('/firewall/host/export', {
      responseType: 'text',
    })
    return data
  }

  // Import firewall rules (iptables-restore format)
  async importFirewallRules(request: ImportRulesRequest): Promise<StatusMessage> {
    const { data } = await this.client.post<StatusMessage>('/firewall/host/import', request)
    return data
  }

  // Reset firewall to default NovusGate configuration
  async resetFirewall(): Promise<StatusMessage> {
    const { data } = await this.client.post<StatusMessage>(
      '/firewall/host/reset',
      undefined,
      WITH_CONFIRM
    )
    return data
  }

  // ====================
  // VPN Firewall Methods
  // ====================

  // Get all VPN firewall rules
  async getAuditLog(cursor?: AuditCursor): Promise<{ entries: AuditEntry[] }> {
    const { data } = await this.client.get<{ entries: AuditEntry[] }>('/audit', {
      params: { limit: AUDIT_PAGE, before: cursor?.before, before_id: cursor?.beforeId },
    })
    return data
  }

  async getSessions(): Promise<{ sessions: SessionInfo[] }> {
    const { data } = await this.client.get<{ sessions: SessionInfo[] }>('/auth/sessions')
    return data
  }

  async deleteSession(id: string): Promise<void> {
    await this.client.delete(`/auth/sessions/${id}`)
  }

  async getFirewallPolicyMatrix(): Promise<FirewallPolicyMatrix> {
    const { data } = await this.client.get<FirewallPolicyMatrix>('/firewall/policy-matrix')
    return data
  }

  async getVPNSettings(): Promise<VPNSettings> {
    const { data } = await this.client.get<VPNSettings>('/settings/vpn')
    return data
  }

  // A field left out is not changed.
  async setVPNSettings(body: { pool?: string; endpoint_host?: string }): Promise<VPNSettings> {
    const { data } = await this.client.put<VPNSettings>('/settings/vpn', body)
    return data
  }

  async getAccessCheck(from: AccessSide, to: AccessSide): Promise<AccessCheckResult> {
    const { data } = await this.client.get<AccessCheckResult>('/firewall/access-check', {
      params: { from_type: from.type, from_id: from.id, to_type: to.type, to_id: to.id },
    })
    return data
  }

  async getVPNFirewallRules(): Promise<VPNFirewallRule[]> {
    const { data } = await this.client.get<VPNFirewallRule[]>('/firewall/vpn/rules')
    return data
  }

  // Create a VPN firewall rule
  async createVPNFirewallRule(request: VPNFirewallRuleRequest): Promise<VPNFirewallRule> {
    const { data } = await this.client.post<VPNFirewallRule>('/firewall/vpn/rules', request)
    return data
  }

  // Update a VPN firewall rule
  async updateVPNFirewallRule(
    id: string,
    request: VPNFirewallRuleRequest
  ): Promise<VPNFirewallRule> {
    const { data } = await this.client.put<VPNFirewallRule>(`/firewall/vpn/rules/${id}`, request)
    return data
  }

  // Delete a VPN firewall rule
  async deleteVPNFirewallRule(id: string): Promise<void> {
    await this.client.delete(`/firewall/vpn/rules/${id}`)
  }

  // Apply all VPN firewall rules to iptables
  async applyVPNFirewallRules(): Promise<StatusMessage> {
    const { data } = await this.client.post<StatusMessage>('/firewall/vpn/apply')
    return data
  }

  // Manual backups (P8): database dump + WireGuard configs, kept on the server.
  async listBackups(): Promise<{ backups: BackupInfo[] }> {
    const { data } = await this.client.get('/backups')
    return data
  }

  async createBackup(): Promise<BackupInfo> {
    const { data } = await this.client.post<BackupInfo>('/backups')
    return data
  }

  async deleteBackup(name: string): Promise<void> {
    await this.client.delete(`/backups/${encodeURIComponent(name)}`)
  }

  async downloadBackup(name: string): Promise<Blob> {
    const { data } = await this.client.get(`/backups/${encodeURIComponent(name)}`, {
      responseType: 'blob',
    })
    return data
  }

  // DNS servers of a network's client configs (P10a); '' is the default.
  async setNetworkDNS(id: string, clientDNS: string): Promise<Network> {
    const { data } = await this.client.put<Network>(`/networks/${id}/dns`, {
      client_dns: clientDNS,
    })
    return data
  }

  // Hands a network to a user (admin); null leaves it without an owner. A
  // role limited to its own networks then sees it.
  async setNetworkOwner(id: string, userId: string | null): Promise<Network> {
    const { data } = await this.client.put<Network>(`/networks/${id}/owner`, { user_id: userId })
    return data
  }

  // Restarts a network's WireGuard interface (its systemd unit on the host)
  // and puts its peers back; a failure says why (500 interface_failed).
  async restartNetworkInterface(id: string): Promise<Network> {
    const { data } = await this.client.post<Network>(`/networks/${id}/restart`)
    return data
  }

  // Tunnel mode of a network or one node. In nftables mode the server
  // answers with a pending firewall change to confirm; in iptables mode it is
  // stored at once (pending absent).
  async setNetworkTunnel(id: string, mode: 'split' | 'full'): Promise<TunnelChange> {
    const { data } = await this.client.put<TunnelChange>(`/networks/${id}/tunnel`, {
      tunnel_mode: mode,
    })
    return data
  }

  async setNodeTunnel(id: string, override: '' | 'split' | 'full'): Promise<TunnelChange> {
    const { data } = await this.client.put<TunnelChange>(`/nodes/${id}/tunnel`, {
      tunnel_override: override,
    })
    return data
  }

  // Server administration (P10a). Changes answer 403 step_up_required until
  // stepUp has checked the password again (5 minutes).
  async stepUp(password: string): Promise<void> {
    await this.client.post('/auth/step-up', { password })
  }

  async getServerServices(): Promise<ServiceStatus[]> {
    const { data } = await this.client.get<{ services: ServiceStatus[] | null }>('/server/services')
    return data.services ?? []
  }

  async restartServerService(unit: string): Promise<void> {
    await this.client.post(`/server/services/${encodeURIComponent(unit)}/restart`)
  }

  async getSysctl(): Promise<SysctlSettings> {
    const { data } = await this.client.get<SysctlSettings>('/server/sysctl')
    return data
  }

  async setSysctl(values: Record<string, string>): Promise<SysctlChange> {
    const { data } = await this.client.put<SysctlChange>('/server/sysctl', { values })
    return data
  }

  async confirmSysctl(): Promise<void> {
    await this.client.post('/server/sysctl/confirm')
  }

  async getHostSystem(): Promise<HostSystem> {
    const { data } = await this.client.get<HostSystem>('/server/system')
    return data
  }

  async setHostname(hostname: string): Promise<HostSystem> {
    const { data } = await this.client.put<HostSystem>('/server/system/hostname', { hostname })
    return data
  }

  async setTimezone(timezone: string, ntp: boolean): Promise<HostSystem> {
    const { data } = await this.client.put<HostSystem>('/server/system/timezone', {
      timezone,
      ntp,
    })
    return data
  }

  async getUpgradablePackages(): Promise<UpgradablePackage[]> {
    const { data } = await this.client.get<{ packages: UpgradablePackage[] | null }>(
      '/server/packages'
    )
    return data.packages ?? []
  }

  async getUpgradeJob(): Promise<UpgradeJob> {
    const { data } = await this.client.get<UpgradeJob>('/server/packages/upgrade')
    return data
  }

  async startUpgrade(): Promise<void> {
    await this.client.post('/server/packages/upgrade', { confirm: 'upgrade' })
  }

  async rebootServer(): Promise<void> {
    await this.client.post('/server/reboot', { confirm: 'reboot' })
  }

  async getHostNetwork(): Promise<HostNetwork> {
    const { data } = await this.client.get<HostNetwork>('/server/network')
    return data
  }

  // Notifications (P8): Telegram, email and webhook.
  async getNotificationSettings(): Promise<NotificationSettings> {
    const { data } = await this.client.get<NotificationSettings>('/notifications/settings')
    return data
  }

  async updateNotificationSettings(
    req: NotificationSettingsRequest
  ): Promise<NotificationSettings> {
    const { data } = await this.client.put<NotificationSettings>('/notifications/settings', req)
    return data
  }

  async testNotification(channel: NotificationChannel): Promise<void> {
    await this.client.post('/notifications/test', { channel })
  }

  // Monitoring modules: the switches, and the token Prometheus reads with.
  async getMonitoring(): Promise<MonitoringSettings> {
    const { data } = await this.client.get<MonitoringSettings>('/monitoring/settings')
    return data
  }

  async updateMonitoring(req: MonitoringUpdate): Promise<MonitoringSettings> {
    const { data } = await this.client.put<MonitoringSettings>('/monitoring/settings', req)
    return data
  }

  async testOTLP(): Promise<void> {
    await this.client.post('/monitoring/otlp/test')
  }

  async testLogs(): Promise<void> {
    await this.client.post('/monitoring/logs/test')
  }

  async newPrometheusToken(): Promise<{ token: string }> {
    const { data } = await this.client.post<{ token: string }>('/monitoring/prometheus/token')
    return data
  }

  async getNotificationStatus(): Promise<NotificationChannelStatus[]> {
    const { data } = await this.client.get<NotificationChannelStatus[]>('/notifications/status')
    return data
  }

  // Traffic history of a node: bytes per interval over the range.
  async getNodeTraffic(
    id: string,
    range: TrafficRange
  ): Promise<{
    node_id: string
    range: TrafficRange
    bucket_seconds: number
    points: TrafficPoint[]
  }> {
    const { data } = await this.client.get(`/nodes/${id}/traffic`, { params: { range } })
    return data
  }

  // Firewall v2 (nftables engine). Changes wait for /confirm unless confirmed
  // within the deadline the response carries; otherwise the host rolls back.
  async getFirewallV2State(): Promise<FirewallV2State> {
    const { data } = await this.client.get<FirewallV2State>('/firewall/v2/state')
    return data
  }

  async getFirewallV2Preview(): Promise<FirewallV2Preview> {
    const { data } = await this.client.get<FirewallV2Preview>('/firewall/v2/preview')
    return data
  }

  async getFirewallV2Live(): Promise<FirewallV2Live> {
    const { data } = await this.client.get<FirewallV2Live>('/firewall/v2/live')
    return data
  }

  async getFirewallV2History(): Promise<{ entries: FirewallV2HistoryEntry[] }> {
    const { data } = await this.client.get<{ entries: FirewallV2HistoryEntry[] }>(
      '/firewall/v2/history'
    )
    return data
  }

  async restoreFirewallV2History(id: string): Promise<FirewallV2Change> {
    const { data } = await this.client.post<FirewallV2Change>(`/firewall/v2/history/${id}/restore`)
    return data
  }

  async createFirewallV2Service(req: FirewallV2ServiceRequest): Promise<FirewallV2Change> {
    const { data } = await this.client.post<FirewallV2Change>('/firewall/v2/services', req)
    return data
  }

  async deleteFirewallV2Service(id: string): Promise<FirewallV2Change> {
    const { data } = await this.client.delete<FirewallV2Change>(`/firewall/v2/services/${id}`)
    return data
  }

  async createFirewallV2IPRule(req: FirewallV2IPRuleRequest): Promise<FirewallV2Change> {
    const { data } = await this.client.post<FirewallV2Change>('/firewall/v2/ip-rules', req)
    return data
  }

  async deleteFirewallV2IPRule(id: string): Promise<FirewallV2Change> {
    const { data } = await this.client.delete<FirewallV2Change>(`/firewall/v2/ip-rules/${id}`)
    return data
  }

  async createFirewallV2Forward(req: FirewallV2ForwardRequest): Promise<FirewallV2Change> {
    const { data } = await this.client.post<FirewallV2Change>('/firewall/v2/forwards', req)
    return data
  }

  async deleteFirewallV2Forward(id: string): Promise<FirewallV2Change> {
    const { data } = await this.client.delete<FirewallV2Change>(`/firewall/v2/forwards/${id}`)
    return data
  }

  async setFirewallV2Egress(nodeId: string, enabled: boolean): Promise<FirewallV2Change> {
    const url = `/firewall/v2/egress/${nodeId}`
    const { data } = enabled
      ? await this.client.put<FirewallV2Change>(url)
      : await this.client.delete<FirewallV2Change>(url)
    return data
  }

  async confirmFirewallV2(id: string): Promise<{ status: string }> {
    const { data } = await this.client.post<{ status: string }>(`/firewall/v2/confirm/${id}`)
    return data
  }
}

export const api = new ApiClient()

// React Query hooks
import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { type AuditCursor, nextBefore } from '@/lib/audit'
import { engineState, retryFirewallV2 } from '@/lib/firewallV2'
import type { NotificationChannel, NotificationSettingsRequest } from '@/lib/notifications'
import { allowed, roleAtLeast, type Section } from '@/lib/roles'
import { retryServerQuery } from '@/lib/serverAdmin'
import type { TrafficPoint, TrafficRange } from '@/lib/traffic'
import type {
  BackupInfo,
  HostNetwork,
  HostSystem,
  MonitoringSettings,
  MonitoringUpdate,
  NotificationChannelStatus,
  NotificationSettings,
  ServiceStatus,
  SysctlChange,
  SysctlSettings,
  UpgradablePackage,
  UpgradeJob,
} from '@/types'

// Export hooks

// Network hooks
export function useNetworks() {
  return useQuery({
    queryKey: ['networks'],
    queryFn: () => api.getNetworks(),
  })
}

export function useNetwork(id: string) {
  return useQuery({
    queryKey: ['networks', id],
    queryFn: () => api.getNetwork(id),
    enabled: !!id,
  })
}

export function useCreateNetwork() {
  const queryClient = useQueryClient()
  return useMutation({
    meta: { inlineError: true, successTitle: 'toasts:networkCreated' },
    mutationFn: (data: CreateNetworkForm) => api.createNetwork(data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['networks'] })
      queryClient.invalidateQueries({ queryKey: ['settings', 'vpn'] }) // the next free /24
      queryClient.invalidateQueries({ queryKey: ['me'] }) // own networks: how many are left
    },
  })
}

export function useDeleteNetwork() {
  const queryClient = useQueryClient()
  return useMutation({
    meta: { errorTitle: 'toasts:failedToDeleteNetwork', successTitle: 'toasts:networkDeleted' },
    mutationFn: (id: string) => api.deleteNetwork(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['networks'] })
      queryClient.invalidateQueries({ queryKey: ['me'] })
    },
  })
}

// Node hooks
export function useNodes(networkId: string) {
  return useQuery({
    queryKey: ['nodes', networkId],
    queryFn: () => api.getNodes(networkId),
    enabled: !!networkId,
    refetchInterval: 30000, // Refresh every 30 seconds
  })
}

export function useNode(id: string) {
  return useQuery({
    queryKey: ['nodes', 'detail', id],
    queryFn: () => api.getNode(id),
    enabled: !!id,
  })
}

export function useBackups() {
  return useQuery({ queryKey: ['backups'], queryFn: () => api.listBackups() })
}

export function useCreateBackup() {
  const queryClient = useQueryClient()
  return useMutation({
    meta: { errorTitle: 'toasts:failedToCreateBackup', successTitle: 'toasts:backupCreated' },
    mutationFn: () => api.createBackup(),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['backups'] }),
  })
}

export function useDeleteBackup() {
  const queryClient = useQueryClient()
  return useMutation({
    meta: { errorTitle: 'toasts:failedToDeleteBackup', successTitle: 'toasts:backupDeleted' },
    mutationFn: (name: string) => api.deleteBackup(name),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['backups'] }),
  })
}

export function useNotificationSettings() {
  return useQuery({ queryKey: ['notifications'], queryFn: () => api.getNotificationSettings() })
}

export function useUpdateNotificationSettings() {
  const queryClient = useQueryClient()
  return useMutation({
    meta: {
      errorTitle: 'toasts:failedToSaveNotificationSettings',
      successTitle: 'toasts:notificationSettingsSaved',
    },
    mutationFn: (req: NotificationSettingsRequest) => api.updateNotificationSettings(req),
    onSuccess: (data) => queryClient.setQueryData(['notifications'], data),
  })
}

// How the last deliveries went; asked again while the settings are open.
export function useNotificationStatus() {
  return useQuery({
    queryKey: ['notifications', 'status'],
    queryFn: () => api.getNotificationStatus(),
    refetchInterval: 60 * 1000,
  })
}

// heartbeat: one sign of life to the outside monitor instead of a message.
export function useTestNotification(heartbeat = false) {
  const queryClient = useQueryClient()
  return useMutation({
    meta: heartbeat
      ? { errorTitle: 'toasts:signOfLifeNotSent', successTitle: 'toasts:signOfLifeSent' }
      : { errorTitle: 'toasts:testMessageNotSent', successTitle: 'toasts:testMessageSent' },
    mutationFn: (channel: NotificationChannel) => api.testNotification(channel),
    // The status line shows this delivery, also when it failed.
    onSettled: () => queryClient.invalidateQueries({ queryKey: ['notifications', 'status'] }),
  })
}

// How Prometheus' last reads went is part of it; asked again while open.
export function useMonitoring() {
  return useQuery({
    queryKey: ['monitoring'],
    queryFn: () => api.getMonitoring(),
    refetchInterval: 15 * 1000,
  })
}

export function useUpdateMonitoring() {
  const queryClient = useQueryClient()
  return useMutation({
    meta: {
      errorTitle: 'toasts:failedToSaveMonitoring',
      successTitle: 'toasts:monitoringSaved',
    },
    mutationFn: (req: MonitoringUpdate) => api.updateMonitoring(req),
    onSuccess: (data) => queryClient.setQueryData(['monitoring'], data),
  })
}

// Sends the numbers once to the saved OpenTelemetry service.
export function useTestOTLP() {
  const queryClient = useQueryClient()
  return useMutation({
    meta: { errorTitle: 'toasts:numbersNotSent', successTitle: 'toasts:numbersSent' },
    mutationFn: () => api.testOTLP(),
    // The status line shows this sending, also when it failed.
    onSettled: () => queryClient.invalidateQueries({ queryKey: ['monitoring'] }),
  })
}

// Sends a test line to the saved log service, after the lines that wait.
export function useTestLogs() {
  const queryClient = useQueryClient()
  return useMutation({
    meta: { errorTitle: 'toasts:linesNotSent', successTitle: 'toasts:linesSent' },
    mutationFn: () => api.testLogs(),
    onSettled: () => queryClient.invalidateQueries({ queryKey: ['monitoring'] }),
  })
}

export function useNewPrometheusToken() {
  const queryClient = useQueryClient()
  return useMutation({
    meta: { errorTitle: 'toasts:failedToCreateToken' },
    mutationFn: () => api.newPrometheusToken(),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['monitoring'] }),
  })
}

export function useNodeTraffic(id: string, range: TrafficRange) {
  return useQuery({
    queryKey: ['nodes', 'traffic', id, range],
    queryFn: () => api.getNodeTraffic(id, range),
    enabled: !!id,
    refetchInterval: 5 * 60 * 1000, // a new sample every 5 minutes
  })
}

export function useDeleteNode() {
  const queryClient = useQueryClient()
  return useMutation({
    meta: { errorTitle: 'toasts:failedToDeleteNode', successTitle: 'toasts:nodeDeleted' },
    mutationFn: (id: string) => api.deleteNode(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['nodes'] })
    },
  })
}

export function useRotateNodeKey() {
  const queryClient = useQueryClient()
  return useMutation({
    meta: { errorTitle: 'toasts:failedToRotateKey', successTitle: 'toasts:keyRotated' },
    mutationFn: (id: string) => api.rotateNodeKey(id),
    // Also on error: a key may have changed even if its new peer was not added.
    onSettled: (_, __, id) => {
      queryClient.invalidateQueries({ queryKey: ['node', id] })
      queryClient.invalidateQueries({ queryKey: ['nodes'] })
    },
  })
}

export function useCreateServerWithConfig() {
  const queryClient = useQueryClient()
  return useMutation({
    meta: { errorTitle: 'toasts:failedToCreatePeer' },
    mutationFn: (vars: { networkId: string; data: CreateServerRequest }) =>
      api.createServerWithConfig(vars.networkId, vars.data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['nodes'] })
    },
  })
}

export function useUpdateNode() {
  const queryClient = useQueryClient()
  return useMutation({
    meta: { errorTitle: 'toasts:failedToUpdateNode', successTitle: 'toasts:nodeUpdated' },
    mutationFn: (vars: {
      id: string
      data: {
        name?: string
        expires_at?: string | null
        status?: string
        node_info?: { os: string; arch: string; hostname: string }
      }
    }) => api.updateNode(vars.id, vars.data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['nodes'] })
    },
  })
}

// User Management hooks
export function useUpdatePassword() {
  return useMutation({
    meta: { inlineError: true },
    mutationFn: (data: { oldPass: string; newPass: string }) =>
      api.updatePassword(data.oldPass, data.newPass),
  })
}

// Two-step login: errors show in the form, not as a toast.
export function useTwoFactorSetup() {
  return useMutation({
    meta: { inlineError: true },
    mutationFn: (password: string) => api.twoFactorSetup(password),
  })
}

export function useTwoFactorEnable() {
  const queryClient = useQueryClient()
  return useMutation({
    meta: { inlineError: true },
    mutationFn: (code: string) => api.twoFactorEnable(code),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['users'] })
      queryClient.invalidateQueries({ queryKey: ['sessions'] })
    },
  })
}

export function useTwoFactorDisable() {
  const queryClient = useQueryClient()
  return useMutation({
    meta: { inlineError: true, successTitle: 'toasts:twoFactorOff' },
    mutationFn: (data: { password: string; code: string }) =>
      api.twoFactorDisable(data.password, data.code),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['me'] })
      queryClient.invalidateQueries({ queryKey: ['users'] })
    },
  })
}

export function useResetUserTwoFactor() {
  const queryClient = useQueryClient()
  return useMutation({
    meta: { errorTitle: 'toasts:failedToResetTwoFactor', successTitle: 'toasts:twoFactorReset' },
    mutationFn: (id: string) => api.resetUserTwoFactor(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['users'] })
      queryClient.invalidateQueries({ queryKey: ['sessions'] })
    },
  })
}

export function useSetSecuritySettings() {
  const queryClient = useQueryClient()
  return useMutation({
    meta: { errorTitle: 'toasts:failedToSaveSecurity', successTitle: 'toasts:securitySaved' },
    mutationFn: (settings: SecuritySettings) => api.setSecuritySettings(settings),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['me'] }),
  })
}

export function useUsers() {
  return useQuery({
    queryKey: ['users'],
    queryFn: () => api.getUsers(),
  })
}

// The signed-in user and role; the UI hides what the role cannot do (the
// backend refuses it anyway).
export function useMe() {
  return useQuery({ queryKey: ['me'], queryFn: () => api.getMe(), staleTime: 60000 })
}

// useAllowed reports whether the signed-in user may view or edit a section
// (custom roles; built-in roles report their levels too).
export function useAllowed(section: Section, level: 'view' | 'edit'): boolean {
  const { data } = useMe()
  return allowed(data, section, level)
}

// Custom roles (admin).
export function useRoles(enabled = true) {
  return useQuery({ queryKey: ['roles'], queryFn: () => api.getRoles(), enabled })
}

function useRoleMutation<T>(
  fn: (v: T) => Promise<unknown>,
  errorTitle: string,
  successTitle: string
) {
  const queryClient = useQueryClient()
  return useMutation({
    meta: { errorTitle, successTitle },
    mutationFn: fn,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['roles'] })
      queryClient.invalidateQueries({ queryKey: ['users'] })
      queryClient.invalidateQueries({ queryKey: ['me'] })
    },
  })
}

export const useCreateRole = () =>
  useRoleMutation(
    (b: RoleRequest) => api.createRole(b),
    'toasts:failedToSaveRole',
    'toasts:roleSaved'
  )
export const useUpdateRole = () =>
  useRoleMutation(
    (v: { id: string; body: RoleRequest }) => api.updateRole(v.id, v.body),
    'toasts:failedToSaveRole',
    'toasts:roleSaved'
  )
export const useDeleteRole = () =>
  useRoleMutation(
    (id: string) => api.deleteRole(id),
    'toasts:failedToDeleteRole',
    'toasts:roleDeleted'
  )

// useCan reports whether the signed-in role may do what need allows.
export function useCan(need: UserRole): boolean {
  const { data } = useMe()
  return roleAtLeast(data?.role, need)
}

export function useSetUserRole() {
  const queryClient = useQueryClient()
  return useMutation({
    meta: { errorTitle: 'toasts:failedToChangeRole', successTitle: 'toasts:roleChanged' },
    mutationFn: (v: { id: string; role: UserRole | 'custom'; roleId?: string }) =>
      api.setUserRole(v.id, v.role, v.roleId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['users'] })
      // An admin may have changed their own role.
      queryClient.invalidateQueries({ queryKey: ['me'] })
    },
  })
}

// enabled: false where the role cannot see groups (custom roles).
export function useGroups(enabled = true) {
  return useQuery({ queryKey: ['groups'], queryFn: () => api.getGroups(), enabled })
}

// Group changes also change the VPN rules that name the group.
function useGroupMutation<T>(
  fn: (v: T) => Promise<unknown>,
  errorTitle: string,
  successTitle: string
) {
  const queryClient = useQueryClient()
  return useMutation({
    meta: { errorTitle, successTitle },
    mutationFn: fn,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['groups'] })
      queryClient.invalidateQueries({ queryKey: ['firewall', 'vpn'] })
      // nft mode compiles groups into the host ruleset.
      queryClient.invalidateQueries({ queryKey: ['firewall', 'v2'] })
    },
  })
}

export const useCreateGroup = () =>
  useGroupMutation(
    (req: { name: string; description: string }) => api.createGroup(req),
    'toasts:failedToCreateGroup',
    'toasts:groupCreated'
  )
export const useUpdateGroup = () =>
  useGroupMutation(
    (v: { id: string; name: string; description: string }) =>
      api.updateGroup(v.id, { name: v.name, description: v.description }),
    'toasts:failedToUpdateGroup',
    'toasts:groupUpdated'
  )
export const useDeleteGroup = () =>
  useGroupMutation(
    (id: string) => api.deleteGroup(id),
    'toasts:failedToDeleteGroup',
    'toasts:groupDeleted'
  )
export const useSetGroupMembers = () =>
  useGroupMutation(
    (v: { id: string; nodeIds: string[] }) => api.setGroupMembers(v.id, v.nodeIds),
    'toasts:failedToSaveMembers',
    'toasts:membersSaved'
  )

export function useLimits(enabled = true) {
  return useQuery({ queryKey: ['limits'], queryFn: () => api.getLimits(), enabled })
}

// Limit changes are compiled into the host ruleset (nft mode): the firewall
// views and the matrix change with them.
function useLimitMutation<T>(
  fn: (v: T) => Promise<unknown>,
  errorTitle: string,
  successTitle: string
) {
  const queryClient = useQueryClient()
  return useMutation({
    meta: { errorTitle, successTitle },
    mutationFn: fn,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['limits'] })
      queryClient.invalidateQueries({ queryKey: ['firewall'] })
    },
  })
}

export const useCreateLimit = () =>
  useLimitMutation(
    (req: LimitProfileRequest) => api.createLimit(req),
    'toasts:failedToCreateLimit',
    'toasts:limitCreated'
  )
export const useUpdateLimit = () =>
  useLimitMutation(
    (v: { id: string; req: LimitProfileRequest }) => api.updateLimit(v.id, v.req),
    'toasts:failedToUpdateLimit',
    'toasts:limitUpdated'
  )
export const useDeleteLimit = () =>
  useLimitMutation(
    (id: string) => api.deleteLimit(id),
    'toasts:failedToDeleteLimit',
    'toasts:limitDeleted'
  )
export const useResetQuota = () =>
  useLimitMutation(
    (nodeId: string) => api.resetQuota(nodeId),
    'toasts:failedToResetQuota',
    'toasts:quotaReset'
  )
export const useSetLimitBindings = () =>
  useLimitMutation(
    (v: { id: string; nodeIds: string[]; groupIds: string[] }) =>
      api.setLimitBindings(v.id, v.nodeIds, v.groupIds),
    'toasts:failedToSaveBindings',
    'toasts:bindingsSaved'
  )

export function useCreateUser() {
  const queryClient = useQueryClient()
  return useMutation({
    meta: { inlineError: true, successTitle: 'toasts:userCreated' },
    mutationFn: (data: { username: string; password: string; role?: UserRole }) =>
      api.createUser(data.username, data.password, data.role),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['users'] })
    },
  })
}

export function useDeleteUser() {
  const queryClient = useQueryClient()
  return useMutation({
    meta: { errorTitle: 'toasts:failedToDeleteUser', successTitle: 'toasts:userDeleted' },
    mutationFn: (id: string) => api.deleteUser(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['users'] })
    },
  })
}

// System Info hooks
export function useSystemInfo() {
  return useQuery({
    queryKey: ['systemInfo'],
    queryFn: () => api.getSystemInfo(),
    refetchInterval: 30000, // Refresh every 30 seconds
  })
}

// Fail2Ban hooks
export function useFail2BanStatus() {
  return useQuery({
    queryKey: ['fail2ban', 'status'],
    queryFn: () => api.getFail2BanStatus(),
    refetchInterval: 30000,
  })
}

export function useFail2BanLogs(lines: number = 100) {
  return useQuery({
    queryKey: ['fail2ban', 'logs', lines],
    queryFn: () => api.getFail2BanLogs(lines),
  })
}

export function useUnbanIP() {
  const queryClient = useQueryClient()
  return useMutation({
    meta: { errorTitle: 'toasts:failedToUnbanIp', successTitle: 'toasts:ipUnbanned' },
    mutationFn: (data: { jail: string; ip: string }) => api.unbanIP(data.jail, data.ip),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['fail2ban'] })
    },
  })
}

// Stats Overview hook
export function useStatsOverview() {
  return useQuery({
    queryKey: ['stats', 'overview'],
    queryFn: () => api.getStatsOverview(),
    refetchInterval: 30000,
  })
}

// =====================
// Host Firewall Hooks
// =====================

export function useFirewallRules(chain?: string) {
  return useQuery({
    queryKey: ['firewall', 'host', 'rules', chain],
    queryFn: () => api.getFirewallRules(chain),
    refetchInterval: 30000,
  })
}

export function useOpenPort() {
  const queryClient = useQueryClient()
  return useMutation({
    meta: { errorTitle: 'toasts:failedToOpenPort', successTitle: 'toasts:portOpened' },
    mutationFn: (request: OpenPortRequest) => api.openPort(request),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['firewall', 'host'] })
      queryClient.invalidateQueries({ queryKey: ['firewall', 'v2', 'state'] })
    },
  })
}

export function useClosePort() {
  const queryClient = useQueryClient()
  return useMutation({
    meta: { errorTitle: 'toasts:failedToClosePort', successTitle: 'toasts:portClosed' },
    mutationFn: (request: ClosePortRequest) => api.closePort(request),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['firewall', 'host'] })
      queryClient.invalidateQueries({ queryKey: ['firewall', 'v2', 'state'] })
    },
  })
}

export function useBlockIP() {
  const queryClient = useQueryClient()
  return useMutation({
    meta: { errorTitle: 'toasts:failedToBlockIp', successTitle: 'toasts:ipBlocked' },
    mutationFn: (request: BlockIPRequest) => api.blockIP(request),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['firewall', 'host'] })
      queryClient.invalidateQueries({ queryKey: ['firewall', 'v2', 'state'] })
    },
  })
}

export function useAllowIP() {
  const queryClient = useQueryClient()
  return useMutation({
    meta: { errorTitle: 'toasts:failedToAllowIp', successTitle: 'toasts:ipAllowed' },
    mutationFn: (request: AllowIPRequest) => api.allowIP(request),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['firewall', 'host'] })
      queryClient.invalidateQueries({ queryKey: ['firewall', 'v2', 'state'] })
    },
  })
}

export function useDeleteFirewallRule() {
  const queryClient = useQueryClient()
  return useMutation({
    meta: { errorTitle: 'toasts:failedToDeleteRule', successTitle: 'toasts:ruleDeleted' },
    mutationFn: (request: DeleteRuleRequest) => api.deleteFirewallRule(request),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['firewall', 'host'] })
      queryClient.invalidateQueries({ queryKey: ['firewall', 'v2', 'state'] })
    },
  })
}

export function useImportFirewallRules() {
  const queryClient = useQueryClient()
  return useMutation({
    meta: { errorTitle: 'toasts:failedToImportRules', successTitle: 'toasts:rulesImported' },
    mutationFn: (request: ImportRulesRequest) => api.importFirewallRules(request),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['firewall', 'host'] })
    },
  })
}

export function useResetFirewall() {
  const queryClient = useQueryClient()
  return useMutation({
    meta: { errorTitle: 'toasts:failedToResetFirewall', successTitle: 'toasts:firewallReset' },
    mutationFn: () => api.resetFirewall(),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['firewall', 'host'] })
      queryClient.invalidateQueries({ queryKey: ['firewall', 'v2', 'state'] })
    },
  })
}

// ====================
// VPN Firewall Hooks
// ====================

// Audit log, newest first, one page of AUDIT_PAGE entries at a time.
export function useAuditLog() {
  return useInfiniteQuery({
    queryKey: ['audit'],
    queryFn: ({ pageParam }) => api.getAuditLog(pageParam),
    initialPageParam: undefined as AuditCursor | undefined,
    getNextPageParam: (last) => nextBefore(last.entries, AUDIT_PAGE),
  })
}

export function useSessions() {
  return useQuery({
    queryKey: ['sessions'],
    queryFn: () => api.getSessions(),
    refetchInterval: 60000,
  })
}

export function useDeleteSession() {
  const queryClient = useQueryClient()
  return useMutation({
    meta: { errorTitle: 'toasts:failedToEndSession', successTitle: 'toasts:sessionEnded' },
    mutationFn: (id: string) => api.deleteSession(id),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['sessions'] }),
  })
}

// Network policy matrix; VPN rule changes invalidate ['firewall', 'vpn'].
export function useFirewallPolicyMatrix(enabled: boolean) {
  return useQuery({
    queryKey: ['firewall', 'vpn', 'matrix'],
    queryFn: () => api.getFirewallPolicyMatrix(),
    enabled,
    refetchInterval: 30000,
  })
}

// The address pool every device config routes and the next network's /24.
export function useVPNSettings() {
  return useQuery({ queryKey: ['settings', 'vpn'], queryFn: () => api.getVPNSettings() })
}

export function useSetVPNSettings() {
  const queryClient = useQueryClient()
  return useMutation({
    meta: { errorTitle: 'toasts:failedToSavePool', successTitle: 'toasts:poolSaved' },
    mutationFn: (pool: string) => api.setVPNSettings({ pool }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['settings', 'vpn'] })
      // Every device's routes change: their "config outdated" marks do too.
      queryClient.invalidateQueries({ queryKey: ['nodes'] })
      queryClient.invalidateQueries({ queryKey: ['node'] })
    },
  })
}

// The name configs reach the hub by (P2); "" keeps the IP endpoint.
export function useSetEndpointHost() {
  const queryClient = useQueryClient()
  return useMutation({
    meta: { errorTitle: 'toasts:failedToSaveEndpoint', successTitle: 'toasts:endpointSaved' },
    mutationFn: (host: string) => api.setVPNSettings({ endpoint_host: host }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['settings', 'vpn'] })
      queryClient.invalidateQueries({ queryKey: ['nodes'] })
      queryClient.invalidateQueries({ queryKey: ['node'] })
    },
  })
}

// Who can reach whom; under ['firewall', 'vpn'] so rule changes refresh it.
export function useAccessCheck(from: AccessSide | null, to: AccessSide | null) {
  return useQuery({
    queryKey: ['firewall', 'vpn', 'access', from, to],
    queryFn: () => api.getAccessCheck(from as AccessSide, to as AccessSide),
    enabled: !!from && !!to,
  })
}

export function useVPNFirewallRules(enabled = true) {
  return useQuery({
    queryKey: ['firewall', 'vpn', 'rules'],
    queryFn: () => api.getVPNFirewallRules(),
    refetchInterval: 30000,
    enabled,
  })
}

export function useCreateVPNFirewallRule() {
  const queryClient = useQueryClient()
  return useMutation({
    meta: { errorTitle: 'toasts:failedToSaveVpnRule', successTitle: 'toasts:vpnRuleCreated' },
    mutationFn: (request: VPNFirewallRuleRequest) => api.createVPNFirewallRule(request),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['firewall', 'vpn'] })
    },
  })
}

export function useUpdateVPNFirewallRule() {
  const queryClient = useQueryClient()
  return useMutation({
    meta: { errorTitle: 'toasts:failedToSaveVpnRule', successTitle: 'toasts:vpnRuleUpdated' },
    mutationFn: (vars: { id: string; request: VPNFirewallRuleRequest }) =>
      api.updateVPNFirewallRule(vars.id, vars.request),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['firewall', 'vpn'] })
    },
  })
}

export function useDeleteVPNFirewallRule() {
  const queryClient = useQueryClient()
  return useMutation({
    meta: { errorTitle: 'toasts:failedToDeleteVpnRule', successTitle: 'toasts:vpnRuleDeleted' },
    mutationFn: (id: string) => api.deleteVPNFirewallRule(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['firewall', 'vpn'] })
    },
  })
}

export function useApplyVPNFirewallRules() {
  const queryClient = useQueryClient()
  return useMutation({
    meta: { errorTitle: 'toasts:failedToApplyVpnRules', successTitle: 'toasts:vpnRulesApplied' },
    mutationFn: () => api.applyVPNFirewallRules(),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['firewall', 'vpn'] })
    },
  })
}

// Firewall v2 (nftables). The state refreshes every 5 s while a change waits
// for confirmation, so the countdown and the rollback show without a reload.
export function useFirewallV2State(enabled = true) {
  return useQuery({
    queryKey: ['firewall', 'v2', 'state'],
    queryFn: () => api.getFirewallV2State(),
    enabled,
    retry: retryFirewallV2,
    // With the engine off (iptables mode) there is nothing to poll for.
    refetchInterval: (query) =>
      query.state.error && engineState(query.state.error) === 'disabled'
        ? false
        : query.state.data?.pending
          ? 5000
          : 30000,
  })
}

export function useFirewallV2Preview(enabled: boolean) {
  return useQuery({
    queryKey: ['firewall', 'v2', 'preview'],
    queryFn: () => api.getFirewallV2Preview(),
    enabled,
    retry: retryFirewallV2,
  })
}

// Live view: refreshed every 10 s while the tab is open.
export function useFirewallV2Live() {
  return useQuery({
    queryKey: ['firewall', 'v2', 'live'],
    queryFn: () => api.getFirewallV2Live(),
    refetchInterval: 10000,
  })
}

export function useFirewallV2History() {
  return useQuery({
    queryKey: ['firewall', 'v2', 'history'],
    queryFn: () => api.getFirewallV2History(),
    retry: retryFirewallV2,
  })
}

function useFirewallV2Mutation<T>(fn: (vars: T) => Promise<unknown>, errorTitle: string) {
  const queryClient = useQueryClient()
  return useMutation({
    meta: { errorTitle },
    mutationFn: fn,
    onSettled: () => {
      queryClient.invalidateQueries({ queryKey: ['firewall'] })
    },
  })
}

export const useCreateFirewallV2Service = () =>
  useFirewallV2Mutation(
    (req: FirewallV2ServiceRequest) => api.createFirewallV2Service(req),
    'toasts:failedToOpenService'
  )
export const useDeleteFirewallV2Service = () =>
  useFirewallV2Mutation(
    (id: string) => api.deleteFirewallV2Service(id),
    'toasts:failedToRemoveService'
  )
export const useCreateFirewallV2IPRule = () =>
  useFirewallV2Mutation(
    (req: FirewallV2IPRuleRequest) => api.createFirewallV2IPRule(req),
    'toasts:failedToAddIpRule'
  )
export const useDeleteFirewallV2IPRule = () =>
  useFirewallV2Mutation(
    (id: string) => api.deleteFirewallV2IPRule(id),
    'toasts:failedToRemoveIpRule'
  )
export const useCreateFirewallV2Forward = () =>
  useFirewallV2Mutation(
    (req: FirewallV2ForwardRequest) => api.createFirewallV2Forward(req),
    'toasts:failedToAddPortForward'
  )
export const useDeleteFirewallV2Forward = () =>
  useFirewallV2Mutation(
    (id: string) => api.deleteFirewallV2Forward(id),
    'toasts:failedToRemovePortForward'
  )
export const useSetFirewallV2Egress = () =>
  useFirewallV2Mutation(
    (v: { nodeId: string; enabled: boolean }) => api.setFirewallV2Egress(v.nodeId, v.enabled),
    'toasts:failedToChangeFullTunnel'
  )
// A confirmed change is stored only now; a tunnel change also changes what
// the network and node lists show.
export const useConfirmFirewallV2 = () => {
  const queryClient = useQueryClient()
  return useMutation({
    meta: { errorTitle: 'toasts:failedToConfirmChange' },
    mutationFn: (id: string) => api.confirmFirewallV2(id),
    onSettled: () => {
      queryClient.invalidateQueries({ queryKey: ['firewall'] })
      queryClient.invalidateQueries({ queryKey: ['networks'] })
      queryClient.invalidateQueries({ queryKey: ['nodes'] })
    },
  })
}

// Tunnel mode of a network or a node (admin).
function useTunnelMutation<T>(fn: (vars: T) => Promise<TunnelChange>) {
  const queryClient = useQueryClient()
  return useMutation({
    meta: { errorTitle: 'toasts:failedToChangeTunnel' },
    mutationFn: fn,
    onSettled: () => {
      queryClient.invalidateQueries({ queryKey: ['firewall'] })
      queryClient.invalidateQueries({ queryKey: ['networks'] })
      queryClient.invalidateQueries({ queryKey: ['nodes'] })
    },
  })
}
export const useSetNetworkTunnel = () =>
  useTunnelMutation((v: { id: string; mode: 'split' | 'full' }) =>
    api.setNetworkTunnel(v.id, v.mode)
  )
export const useSetNodeTunnel = () =>
  useTunnelMutation((v: { id: string; override: '' | 'split' | 'full' }) =>
    api.setNodeTunnel(v.id, v.override)
  )
export const useRestoreFirewallV2History = () =>
  useFirewallV2Mutation(
    (id: string) => api.restoreFirewallV2History(id),
    'toasts:failedToRestoreFirewallState'
  )

// Restart a network's interface (the "Restart" on a network that is down).
export function useRestartNetworkInterface() {
  const queryClient = useQueryClient()
  return useMutation({
    meta: {
      errorTitle: 'toasts:failedToRestartInterface',
      successTitle: 'toasts:interfaceRestarted',
    },
    mutationFn: (id: string) => api.restartNetworkInterface(id),
    onSettled: () => {
      queryClient.invalidateQueries({ queryKey: ['networks'] })
      queryClient.invalidateQueries({ queryKey: ['nodes'] })
    },
  })
}

// Network client DNS (P10a).
export function useSetNetworkDNS() {
  const queryClient = useQueryClient()
  return useMutation({
    meta: { errorTitle: 'toasts:failedToSaveDns', successTitle: 'toasts:dnsSaved' },
    mutationFn: (v: { id: string; clientDNS: string }) => api.setNetworkDNS(v.id, v.clientDNS),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['networks'] }),
  })
}

// Network owner (admin): who sees it under a role limited to its own networks.
export function useSetNetworkOwner() {
  const queryClient = useQueryClient()
  return useMutation({
    meta: { errorTitle: 'toasts:failedToSaveOwner', successTitle: 'toasts:ownerSaved' },
    mutationFn: (v: { id: string; userId: string | null }) => api.setNetworkOwner(v.id, v.userId),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['networks'] }),
  })
}

// Server administration (P10a, admin only). The mutations take a function
// that runs the change through withStepUp (pages/Server), so the password
// prompt can sit between the 403 and the retry.
export function useServerServices() {
  return useQuery({
    queryKey: ['server', 'services'],
    queryFn: () => api.getServerServices(),
    refetchInterval: 15000,
    retry: retryServerQuery,
  })
}

export function useSysctl() {
  return useQuery({
    queryKey: ['server', 'sysctl'],
    queryFn: () => api.getSysctl(),
    retry: retryServerQuery,
  })
}

export function useHostSystem() {
  return useQuery({
    queryKey: ['server', 'system'],
    queryFn: () => api.getHostSystem(),
    retry: retryServerQuery,
  })
}

export function useUpgradablePackages() {
  return useQuery({
    queryKey: ['server', 'packages'],
    queryFn: () => api.getUpgradablePackages(),
    retry: retryServerQuery,
  })
}

// The last upgrade; polled while one runs.
export function useUpgradeJob() {
  return useQuery({
    queryKey: ['server', 'upgrade'],
    queryFn: () => api.getUpgradeJob(),
    refetchInterval: (query) => (query.state.data?.running ? 2000 : false),
  })
}

export function useHostNetwork() {
  return useQuery({
    queryKey: ['server', 'network'],
    queryFn: () => api.getHostNetwork(),
    retry: retryServerQuery,
  })
}

export function useServerChange<T>(errorTitle: string, successTitle?: string) {
  const queryClient = useQueryClient()
  return useMutation({
    meta: { errorTitle, successTitle },
    mutationFn: (run: () => Promise<T>) => run(),
    onSettled: () => queryClient.invalidateQueries({ queryKey: ['server'] }),
  })
}
