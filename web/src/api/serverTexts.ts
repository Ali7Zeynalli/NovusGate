// What the server says in English about an error, by the name of its text in
// the serverTexts namespace. One error code can stand for several mistakes;
// the sentence tells which. A sentence stands here as in the Go source, with
// {{name}} for what the server fills in; {{why}} is a reason, looked up here
// as well. The first one that fits counts, so a sentence with a fixed ending
// stands before the one that ends with {{why}}. tests/serverTexts.test.mjs
// holds the list against the Go source.
export const SENTENCES: Record<string, string[]> = {
  // Forms
  fieldEmpty: [
    'username and password required',
    'jail and ip are required',
    'action and ip are required',
    'ip is required',
  ],
  nameEmpty: ['name is required'],
  nameLength: [
    'name is required (at most 100 characters)',
    'name must be 1-100 characters',
    'name must be 1 to 100 characters',
  ],
  cidr: ['invalid CIDR format: {{what}}'],
  ipAddress: ['invalid IP address'],
  address: ['invalid IP address or CIDR', 'invalid source IP/CIDR'],
  addressValue: ['invalid IP address "{{value}}"', 'invalid CIDR "{{value}}"'],
  sourceIpv4: ['invalid source_ip: must be an IPv4 address or CIDR'],
  destinationIpv4: ['invalid dest_ip: must be an IPv4 address or CIDR'],
  sourceEvery: ['source_ip 0.0.0.0/0 is every address: use source_type any'],
  destinationEvery: ['dest_ip 0.0.0.0/0 is every address: use dest_type any'],
  portNumber: ['invalid port number: must be between 1 and 65535', 'ports must be 1-65535'],
  port: ['invalid port "{{value}}"'],
  portOrder: ['invalid port range {{from}}-{{to}}'],
  portReserved: [
    'port {{port}} is reserved for VPN-only admin services',
    'service {{id}}: port {{port}} is reserved for VPN-only admin services',
  ],
  interfaceName: ['invalid interface "{{value}}"', 'service {{id}}: invalid interface "{{value}}"'],
  expiryPast: ['expires_at must be in the future'],

  // Port forwarding
  forwardTaken: ['conflict: {{protocol}} port {{port}} is already forwarded'],
  forwardReserved: ['forward {{id}}: public port {{port}} is reserved'],
  forwardWireguard: ['forward {{id}}: public port {{port}} is a WireGuard port'],
  forwardTarget: ['forward {{id}}: target {{address}} is not inside any VPN network'],
  forwardAddress: ['target_ip must be an IPv4 address of a VPN node'],

  // Why the firewall engine refuses a change
  blocksAdmin: [
    'IP rule {{id}} would block the current session from {{address}}',
    'blocked entry {{what}} would cut off the current session from {{address}}',
  ],
  allowUnderBlock: ['allow rule {{id}} ({{range}}) has no effect: {{blocked}} is blocked'],
  allowUnderRule: ['allow rule {{id}} ({{range}}) has no effect: block rule {{id2}} covers it'],
  sshPortUnknown: [
    'cannot detect SSH ports: neither `sshd -T` nor `ss -Htlnp` reported sshd, and ssh.socket is not listening',
    'no SSH port detected; refusing to apply firewall changes',
  ],
  sshPortClosed: ['ruleset does not keep SSH port {{port}} open'],
  internetInterface: [
    'ip route get: {{why}}',
    'no device in route output "{{why}}"',
    'unexpected interface name "{{why}}"',
  ],
  notSaved: [
    'firewall change applied but not saved (the stored state is re-applied shortly): {{why}}',
  ],
  tableUnread: [
    'list the nftables table: {{why}}',
    'list the nftables table as JSON: {{why}}',
    'parse nft JSON: {{why}}',
  ],

  // Stored entries the ruleset leaves out (warnings of the preview)
  networkNoInterface: ['network {{name}} has no interface'],
  networkInterface: ['network {{name}}: unsupported interface name "{{value}}"'],
  networkSkipped: ['network {{name}}: {{why}}'],
  ruleSource: ['rule {{name}} source: {{why}}'],
  ruleDestination: ['rule {{name}} destination: {{why}}'],
  ruleSkipped: ['rule {{name}}: {{why}}'],
  containersBothSides: ['containers can be on one side of a rule only'],
  containersPing: ['containers are reached on their published TCP and UDP ports, not with ping'],
  ipRuleSkipped: ['IP rule {{id}}: {{why}}'],
  serviceSkipped: ['service {{id}}: {{why}}'],
  forwardSkipped: ['forward {{id}}: {{why}}'],
  egressSkipped: ['egress node {{id}} not found', 'egress node {{id}} has no IPv4 address'],
  limitAddress: ['limit: node {{id}} has no usable IPv4 address "{{what}}"'],
  limitZone: ['limit profile {{name}}: unknown timezone "{{zone}}", not applied'],
  ipv6: [
    'IPv6 {{range}} is not supported for VPN networks and rules',
    'IPv4-mapped prefix {{range}} is too wide',
  ],

  // Deleted by someone else in the meantime
  groupGone: ['group not found'],
  networkGone: ['network not found'],
  deviceGone: ['node not found'],
  deviceNoAddress: ['node has no address'],
  chosenGroupGone: ['{{what}} group not found', 'unknown group "{{id}}"'],
  chosenNetworkGone: ['unknown network {{id}}'],
  chosenDeviceGone: ['unknown node "{{id}}"'],
  chosenTargetGone: ['{{what}} {{id}}: node or group not found'],
  chosenRoleGone: ['role_id must name a custom role'],

  // Limit profiles, the server page, roles
  connections: ['max_connections must be 1-{{most}}'],
  windowCount: ['at most {{most}} schedule windows'],
  windowEmpty: ['schedule window {{number}}: from and to are equal'],
  limitEmpty: ['a profile needs a speed limit, a connection limit, a schedule or a quota'],
  timeZone: [
    'unknown timezone "{{zone}}"',
    'unknown time zone "{{zone}}"',
    'time zone "{{zone}}" is not an IANA name',
  ],
  hostnameLength: ['hostname must be 1-253 characters'],
  hostname: ['hostname "{{value}}": labels are letters, digits and inner hyphens, at most 63'],
  sysctl: ['sysctl {{name}} = "{{value}}": not allowed'],
  roleNetworks: ['scope listed needs network_ids'],

  // Configs and connections of devices
  noPrivateKey: ['private key not found for this node', 'private key not found'],
  noServerKey: [
    'server public key not configured for this network',
    'server public key not configured',
  ],
  noWireguard: ['WireGuard manager not available for this network'],
  networkFull: ['no available IPs in network'],
  peerTaken: ['not adding {{name}}: {{address}} is already routed to another peer'],
  peerRefused: ['failed to add peer: {{why}}'],
  banFailed: ['failed to add permanent ban: {{why}}'],
  peerFailed: ['failed to add {{name}}: {{why}}'], // any other name is a device's

  // Why the WireGuard interface of a network, or the DNS of the hub, does not run
  wireguardMissing: [
    'WireGuard is not available for {{name}} (wireguard-tools missing on the host?)',
  ],
  unitFailed: ['systemctl {{action}} {{unit}} failed: {{why}}'],
  listenTaken: ['listen {{protocol}} {{address}}: bind: address already in use'],
  listenMissing: ['listen {{protocol}} {{address}}: bind: cannot assign requested address'],

  // What a role allows
  roleFullTunnel: ['your role ({{role}}) cannot create a full-tunnel network; it needs admin'],
  roleNeeds: ['your role ({{role}}) cannot do this; it needs {{need}}'],
  roleSection: ['your role ({{role}}) cannot {{what}} {{section}}'],
  roleNoCreate: ['your role ({{role}}) is limited to networks: it cannot create networks'],
  roleNoDelete: ['your role ({{role}}) is limited to networks: it cannot delete networks'],
  roleUnchecked: ['your role ({{role}}) is limited to networks: this device could not be checked'],
  roleOtherNetwork: ['your role ({{role}}) is limited to other networks'],
  roleUnread: ['your role could not be read'],
  adminOnly: ['only an admin can do this'],

  // Messages: email, Telegram, webhook, the outside monitor
  mailUnreachable: ['mail server unreachable: {{why}}'],
  mailSilent: ['no mail server answered (is the port and the encryption right?): {{why}}'],
  mailNoStarttls: [
    'the mail server does not offer STARTTLS; choose TLS (port 465) or another port',
  ],
  mailStarttls: ['STARTTLS: {{why}}'],
  mailNoLogin: ['the mail server does not accept a login on this port'],
  mailLogin: ['login refused: {{why}}'],
  mailSender: ['sender refused: {{why}}'],
  mailRecipient: ['recipient {{address}} refused: {{why}}'],
  mailRefused: ['mail refused: {{why}}'],
  mailPlain: ['a login needs an encrypted connection', 'unencrypted connection'],
  mailQuestion: ['unexpected question from the mail server'],
  telegramUnreachable: ['telegram unreachable: {{why}}'],
  telegramToken: ['telegram: Unauthorized', 'telegram: Not Found'],
  telegramChat: [
    'telegram: Bad Request: chat not found',
    "telegram: Forbidden: bot can't initiate conversation with a user",
  ],
  telegramRemoved: [
    'telegram: Forbidden: bot was blocked by the user',
    'telegram: Forbidden: bot was kicked from the {{what}} chat',
  ],
  telegramRefused: ['telegram: {{why}}'],
  webhookUnreachable: ['webhook unreachable: {{why}}'],
  webhookAnswered: ['webhook answered {{status}}'],
  monitorUnknown: ['outside monitor does not know this address (404): copy it again from there'],
  monitorUnreachable: ['outside monitor unreachable: {{why}}'],
  monitorAnswered: ['outside monitor answered {{status}}'],
  monitorWireguard: ['not sent on purpose: WireGuard does not run for any network'],
  monitorNetworks: ['networks not read: {{why}}'],

  // Addresses the server does not send to
  addressRefused: ['the address {{address}} is not allowed'],
  addressSelf: ['an address of the server itself (localhost) is not allowed'],
  addressHttp: ['http:// is allowed only for a private address; use https://'],
  addressForm: [
    'the URL must be https://host/path (http:// only for a private address), without a user name',
  ],

  // Numbers and log lines sent to another service
  exportLate: ['no answer in time: check the address and that a firewall lets the server out'],
  exportGrpc: [
    'the address does not answer in HTTP: a collector usually takes HTTP on port 4318, 4317 is for gRPC',
  ],
  exportUnreachable: ['not reachable: {{why}}'],
  exportKey: ['refused ({{status}}): check the key in the headers'],
  exportKeyWhy: ['refused ({{status}}): check the key in the headers: {{why}}'],
  exportLoki: [
    'nothing takes {{what}} at this address ({{status}}): check the address; Loki takes them from version 3.0 on, at /otlp/v1/logs',
  ],
  exportLokiWhy: [
    'nothing takes {{what}} at this address ({{status}}): check the address; Loki takes them from version 3.0 on, at /otlp/v1/logs: {{why}}',
  ],
  exportPath: ['nothing takes {{what}} at this address ({{status}}): check the address'],
  exportPathWhy: [
    'nothing takes {{what}} at this address ({{status}}): check the address: {{why}}',
  ],
  exportAnsweredWhy: ['answered {{status}}: {{why}}'],
  exportAnswered: ['answered {{status}}'],
  exportLeftWhy: ['{{number}} {{what}} were not accepted: {{why}}'],
  exportLeft: ['{{number}} {{what}} were not accepted'],
  exportHeaders: [
    "the stored headers cannot be opened with this server's master key: enter them again",
  ],

  // A page and a server of different versions; a reason only the log has
  otherVersion: ['no API endpoint at {{path}}', 'method {{method}} is not allowed for {{path}}'],
  seeLog: [
    '{{what}} failed; see the server log',
    'failed to create the backup; see the control-plane log',
  ],

  // The words of Go's network code
  dnsUnknown: [
    'dial tcp: lookup {{name}} on {{server}}: no such host',
    'dial tcp: lookup {{name}}: no such host',
  ],
  dnsSilent: ['dial tcp: lookup {{name}} on {{server}}: {{why}}'],
  dnsError: ['server misbehaving'],
  portClosed: ['dial tcp {{address}}: connect: connection refused'],
  silent: [
    'dial tcp {{address}}: i/o timeout',
    'read tcp {{own}}->{{address}}: i/o timeout',
    'read udp {{own}}->{{address}}: i/o timeout',
    'read tcp {{own}}->{{address}}: use of closed network connection',
  ],
  late: [
    'context deadline exceeded',
    'context deadline exceeded (Client.Timeout exceeded while awaiting headers)',
    'net/http: TLS handshake timeout',
    'i/o timeout',
  ],
  noRoute: [
    'dial tcp {{address}}: connect: no route to host',
    'dial tcp {{address}}: connect: network is unreachable',
  ],
  hangUp: ['EOF', 'unexpected EOF', 'read tcp {{own}}->{{server}}: read: connection reset by peer'],
  certUnknown: ['tls: failed to verify certificate: x509: certificate signed by unknown authority'],
  certName: [
    'tls: failed to verify certificate: x509: certificate is valid for {{names}}, not {{name}}',
  ],
  certExpired: [
    'tls: failed to verify certificate: x509: certificate has expired or is not yet valid: current time {{now}} is after {{until}}',
  ],
  certEarly: [
    'tls: failed to verify certificate: x509: certificate has expired or is not yet valid: current time {{now}} is before {{since}}',
  ],
  certRefused: ['tls: failed to verify certificate: {{why}}'],
  noTls: [
    'tls: first record does not look like a TLS handshake',
    'http: server gave HTTP response to HTTPS client',
  ],
  notMail: ['short response: {{why}}'],
}

// Words in front of a reason that only say where it comes from.
export const FRAMES = [
  'failed to {{what}}: {{why}}',
  'firewall change rejected: {{why}}',
  'host detection failed: {{why}}',
  'invalid port: {{why}}',
  'email: {{why}}',
  'webhook: {{why}}',
  'outside monitor: {{why}}',
  'dial tcp {{address}}: {{why}}',
]

export interface Sentence {
  key: string
  params: Record<string, string>
}

const NUMBERS = ['port', 'from', 'to', 'most', 'number']

// pattern turns a sentence into the expression that reads it: an id has no
// spaces, a number is one, anything else is what stands there.
function pattern(sentence: string): RegExp {
  const parts = sentence.split(/\{\{(\w+)\}\}/) // text, name, text, name, …
  const source = parts.map((part, i) => {
    if (i % 2 === 0) return part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    const form = NUMBERS.includes(part) ? '\\d+' : /^id/.test(part) ? '[\\w-]+' : '[\\s\\S]*?'
    return `(?<${part}>${form})`
  })
  return new RegExp(`^${source.join('')}$`)
}

const patterns = Object.entries(SENTENCES).flatMap(([key, forms]) =>
  forms.map((form) => ({ key, read: pattern(form) }))
)
const frames = FRAMES.map(pattern)

// findSentence names the text of a sentence and what the server filled in.
export function findSentence(said: string): Sentence | undefined {
  const text = said.trim()
  for (const { key, read } of patterns) {
    const m = read.exec(text)
    if (m) return { key, params: { ...m.groups } }
  }
  return undefined
}

// withoutFrame is the reason alone, or the sentence itself if it has no
// such words in front.
export function withoutFrame(said: string): string {
  for (const frame of frames) {
    const why = frame.exec(said.trim())?.groups?.why
    if (why) return why
  }
  return said
}
