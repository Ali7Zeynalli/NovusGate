import assert from 'node:assert/strict'
import { test } from 'node:test'
import { FRAMES, findSentence, SENTENCES, withoutFrame } from '../src/api/serverTexts.ts'
import { answers, goFiles, hasSentence, literalText, missing, sentence, sentencesOf } from './goErrors.mjs'
import { loadLocale } from './i18nScan.mjs'

// The panel shows an error in its own language: by the code of the answer
// (apiErrors) or, where one code stands for several mistakes, by the English
// sentence of the server (serverTexts). These tests hold both lists against
// the Go source, so that a new error, or a sentence that was reworded there,
// does not reach a person in English unnoticed.

const TEXTS = { en: loadLocale('en'), az: loadLocale('az') }
const files = missing ? [] : goFiles()
const source = files.map((f) => f.src).join('\n')
const found = (re) => [...source.matchAll(re)].map((m) => m[1])

const MODULES = ['otlp', 'logs']
const CHANNELS = ['telegram', 'email', 'webhook', 'heartbeat']

// Codes the server chooses at run time, by the Go expression that holds them.
const CHOSEN = {
  code: [...found(/status, code :?= http\.\w+, "(\w+)"/g), ...found(/return "(password_\w+)", "/g)],
  'bad.code': [
    ...found(/badSetting\{"(\w+)",/g),
    ...found(/badSetting\{"invalid_" \+ module \+ "(\w+)"/g).flatMap((end) => MODULES.map((m) => `invalid_${m}${end}`)),
    ...found(/badSetting\{module \+ "(\w+)"/g).flatMap((end) => MODULES.map((m) => m + end)),
  ],
  'module+"_url_required"': MODULES.map((m) => `${m}_url_required`),
  'module+"_failed"': MODULES.map((m) => `${m}_failed`),
  'req.Channel+"_failed"': CHANNELS.map((c) => `${c}_failed`),
}
const DEFAULT_CODES = Object.fromEntries(
  [...source.matchAll(/case (http\.Status\w+):\s*return "(\w+)"/g)].map((m) => [m[1], m[2]])
)

// The panel cannot cause these: it offers only values that are right, or
// does not ask for this at all.
const API_ONLY_CODES = {
  invalid_channel: 'the test button of a channel sends its own name',
  invalid_range: 'the traffic chart has three buttons',
  invalid_webhook_format: 'the format is chosen from a list',
  invalid_enrollment_token: 'for the installer on a device',
}

// Codes of the panel itself, for a request nobody answered.
const PANEL_CODES = ['no_connection', 'timeout', 'unavailable']

// One code, several mistakes: here the sentence says which.
const SHARED = ['bad_request', 'forbidden', 'conflict', 'invalid_role']

// Where a handler with such a code takes a sentence from that it does not
// write itself.
const PASSED_ON = {
  'a VPN rule': {
    by: ['handleVPNFirewallCreateRule', 'handleVPNFirewallUpdateRule'],
    from: ['firewall_handlers.go:validateVPNFirewallRule', 'groups_handlers.go:checkRuleGroups'],
  },
  'an address or a port of the host firewall': {
    by: ['handleFirewallIPRuleNft', 'handleFail2BanPermanentBanNft', 'handleFirewallV2CreateIPRule', 'handleFirewallV2CreateService'],
    from: [
      'firewall_v2_handlers.go:validateIPRule', 'firewall_v2_handlers.go:validateService',
      'firewall_engine.go:canonicalPrefix', 'build.go:ParsePorts',
    ],
  },
  'the firewall engine': {
    by: ['engineError'],
    from: [
      'firewall_v2_handlers.go:handleFirewallV2CreateForward', 'engine.go:desired', 'engine.go:shadowedAllows', 'engine.go:finish',
      'guard.go:CheckProtection', 'build.go:NetworksFromModels', 'build.go:vpnRulesWithGroups', 'build.go:endpoint',
      'build.go:ipv4Prefix', 'limits.go:LimitsFromModels', 'detect.go:DetectSSHPorts', 'detect.go:ParseRouteDevice',
      'preview.go:DetectHost', 'live.go:Live', 'live.go:ParseDropped', 'validate.go:Validate',
    ],
  },
  'a limit profile': {
    by: ['limitStoreError', 'decodeLimitRequest'],
    from: ['limits.go:SetLimitProfileBindings', 'limits.go:ValidateLimitProfile', 'limits.go:validateQuota'],
  },
  'the server page': {
    by: ['hostError', 'handleSetSysctl', 'handleSetHostname', 'handleSetTimezone'],
    from: ['hostadmin.go:Restart', 'hostadmin.go:ValidateSysctl', 'hostadmin.go:ValidHostname', 'hostadmin.go:ValidTimezone'],
  },
  'a role': {
    by: ['handleCreateRole', 'handleUpdateRole', 'roleMiddleware'],
    from: ['custom_roles.go:validRoleRequest', 'custom_roles.go:customAllows'],
  },
}

// Prometheus reads the answers of this one, not a person.
const NOT_FOR_PEOPLE = 'handleMetrics'

// Sentences the panel shows without an error answer: why the last message,
// the last numbers or the last start of a network did not work.
const SHOWN = [
  'email.go:Send', 'email.go:send', 'email.go:Start', 'email.go:Next', 'telegram.go:Send', 'webhook.go:Send',
  'webhook.go:outboundAddr', 'webhook.go:parseOutboundURL', 'dial.go:refuseAddr', 'heartbeat.go:Send', 'heartbeat.go:vpnRuns',
  'send.go:Send', 'send.go:refusal', 'peer_restore.go:restorePeers', 'interfaces.go:bringUp', 'manager.go:systemctl', 'manager.go:enable',
]

// Sentences no form of the panel can cause, with a sample for what the
// server fills in.
const API_ONLY = {
  'chosen from a list or with a switch': [
    "action must be 'add' or 'remove'", "action must be 'start' or 'stop'", 'jail and action are required',
    'action must be block or allow', 'protocol must be tcp or udp', 'protocol must be tcp, udp or empty',
    'invalid protocol: must be tcp, udp, or both', 'invalid protocol: must be tcp, udp, icmp, or all',
    'invalid action: must be accept, drop, or reject', 'invalid chain: must be INPUT, FORWARD, or OUTPUT',
    'invalid source_type: must be any, network, node, custom, group or containers', 'invalid dest_type: must be any, network, node, custom, group or containers',
    'x_type must be network, node or group', 'x_id must be a UUID', 'role must be admin, operator or viewer',
    'role must be admin, operator, viewer or custom (with role_id)', 'scope_mode must be all, listed or own',
    'quota_action must be block or throttle', 'service "x": not allowed', 'sysctl "x": not allowed', 'timezone is required', 'unknown endpoint type "x"',
    'unknown section x', 'x: level must be none, view or edit', 'x can only be viewed by a custom role',
  ],
  'sent by the button itself': [
    'confirm must be "reboot"', 'confirm must be "upgrade"', 'invalid line number: must be >= 1', 'you can only change your own password',
    'before must be an RFC 3339 time', 'before_id must be an entry id, given with before',
  ],
  'the form asks for it before it sends': [
    'source_group_id is required when source_type is group', 'dest_group_id is required when dest_type is group',
    'source_network_id is required when source_type is network', 'dest_network_id is required when dest_type is network',
    'source_node_id is required when source_type is node', 'dest_node_id is required when dest_type is node',
    'source_ip is required when source_type is custom', 'dest_ip is required when dest_type is custom',
    'port can only be specified for tcp or udp protocols', 'description must be at most 500 characters', 'no settings given',
    'x must be 1-7', 'schedule window 7: no days', 'schedule window 7: days must be distinct values 0-6',
    'schedule window 7: from must be HH:MM (00:00-23:59)', 'schedule window 7: to must be HH:MM or 24:00',
    'quota_mb must be 1-7', 'throttle_kbps is required when quota_action is throttle', 'throttle_kbps must be 1-7', 'quota_reset_day must be 1-28',
    'max_networks must be 1 to 1000', 'scope all takes no network_ids',
    "scope own takes no network_ids: its user's own networks are the scope", 'scope own needs networks: edit (its user creates the networks)',
  ],
  'the panel has no import of iptables rules': [
    'rules content is required', 'invalid iptables-save format: missing table declaration',
  ],
  'the last check of the ruleset; the same was checked when it was entered': [
    'at least one SSH port is required', 'invalid SSH port 0', 'invalid egress interface "x"', 'invalid network interface "x"',
    'network x: CIDR must be IPv4', 'invalid service id "x"', 'invalid blocked prefix', 'invalid forward id "x"', 'invalid group set name "x"',
    'duplicate group set "x"', 'group x: member x is not IPv4', 'invalid VPN rule id "x"', 'VPN rule x: unknown group set "x"',
    'VPN rule x: source and destination must be IPv4 prefixes', 'VPN rule x: ports are only allowed for tcp and udp',
    'VPN rule x: containers can be on one side only', 'VPN rule x: containers are reached on published tcp and udp ports, not with icmp',
    'VPN rule x: unknown protocol "x"', 'VPN rule x: invalid port range x', 'VPN rule x: unknown action "x"', 'invalid IP rule id "x"',
    'quota address x must be IPv4', 'egress address x must be IPv4', 'service x: protocol must be tcp or udp', 'service x: invalid port range x',
    'service x: invalid source', 'forward x: protocol must be tcp or udp', 'IP rule x: invalid prefix', 'IP rule x: action must be block or allow',
    'IP rule x: protocol must be tcp, udp or empty', 'IP rule x: ports need tcp or udp', 'IP rule x: invalid port range x',
    'IP rule x: whole-address blocks belong in the blocked set',
  ],
  'only in the server log': ['restart x: x', '[WG] x is up again (was: x)'],
  'put together from parts, each of them in the list': ['nothing takes x at this address (7): x: x'],
  'not shown by the panel': ['the boot-time ruleset was not written: x'],
  'the address was checked when it was saved': ['telegram: invalid request', 'webhook: invalid URL', 'outside monitor: invalid URL', 'invalid address'],
}
const apiOnly = new Set(Object.values(API_ONLY).flat())

// Sentences of others: the network code of Go, and Telegram. No file of the
// server holds them, so REAL below checks them against real failures.
const FOREIGN = [
  'telegramToken', 'telegramChat', 'telegramRemoved', 'dnsUnknown', 'dnsSilent', 'dnsError', 'portClosed', 'silent', 'late', 'noRoute',
  'hangUp', 'certUnknown', 'certName', 'certExpired', 'certEarly', 'certRefused', 'noTls', 'notMail', 'listenTaken', 'listenMissing',
]

// What the server's own senders said about servers that were broken on
// purpose, and the texts the panel puts together for it.
const REAL = [
  ['webhook unreachable: dial tcp: lookup no-such-host.invalid on 10.255.255.254:53: no such host', 'webhookUnreachable', 'dnsUnknown'],
  ['webhook unreachable: dial tcp 127.0.0.1:1: connect: connection refused', 'webhookUnreachable', 'portClosed'],
  ['webhook unreachable: dial tcp 10.255.255.1:80: i/o timeout', 'webhookUnreachable', 'silent'],
  ['webhook unreachable: context deadline exceeded', 'webhookUnreachable', 'late'],
  ['webhook unreachable: net/http: TLS handshake timeout', 'webhookUnreachable', 'late'],
  ['webhook unreachable: EOF', 'webhookUnreachable', 'hangUp'],
  ['webhook unreachable: http: server gave HTTP response to HTTPS client', 'webhookUnreachable', 'noTls'],
  ['webhook unreachable: tls: failed to verify certificate: x509: certificate signed by unknown authority', 'webhookUnreachable', 'certUnknown'],
  ['webhook answered 404 Not Found', 'webhookAnswered'],
  ['email: mail server unreachable: dial tcp: lookup smtp.no-such-host.invalid on 10.255.255.254:53: no such host', 'mailUnreachable', 'dnsUnknown'],
  ['email: mail server unreachable: dial tcp 10.255.255.1:587: i/o timeout', 'mailUnreachable', 'silent'],
  ['email: no mail server answered (is the port and the encryption right?): read tcp 127.0.0.1:46734->127.0.0.1:33993: use of closed network connection', 'mailSilent', 'silent'],
  ['email: no mail server answered (is the port and the encryption right?): short response: HTTP/1.1 400 Bad Request', 'mailSilent', 'notMail'],
  ['email: no mail server answered (is the port and the encryption right?): tls: first record does not look like a TLS handshake', 'mailSilent', 'noTls'],
  ['email: no mail server answered (is the port and the encryption right?): EOF', 'mailSilent', 'hangUp'],
  ['email: STARTTLS: tls: failed to verify certificate: x509: certificate is valid for other.example.com, not localhost', 'mailStarttls', 'certName'],
  ['email: STARTTLS: tls: failed to verify certificate: x509: certificate has expired or is not yet valid: current time 2026-12-30T13:23:52Z is after 2026-12-29T13:23:12Z', 'mailStarttls', 'certExpired'],
  ['email: sender refused: 550 5.7.1 sender not allowed', 'mailSender'],
  ['email: recipient b@example.com refused: 550 5.1.1 no such user', 'mailRecipient'],
  ['email: login refused: 535 5.7.8 authentication failed', 'mailLogin'],
  ['email: the mail server does not accept a login on this port', 'mailNoLogin'],
  ['email: the mail server does not offer STARTTLS; choose TLS (port 465) or another port', 'mailNoStarttls'],
  ['telegram: Unauthorized', 'telegramToken'],
  ['telegram unreachable: context deadline exceeded (Client.Timeout exceeded while awaiting headers)', 'telegramUnreachable', 'late'],
  ['listen udp 10.77.0.1:53: bind: cannot assign requested address', 'listenMissing'],
  ['listen udp 127.0.0.1:44811: bind: address already in use', 'listenTaken'],
]

// lookUp finds the sentence the way api/errors.ts does.
const lookUp = (said) => findSentence(said) ?? findSentence(withoutFrame(said))
const known = (said) => Boolean(lookUp(said)) || withoutFrame(said) !== said || apiOnly.has(said)
const placeholders = (s) => [...new Set([...s.matchAll(/\{\{(\w+)\}\}/g)].map((m) => m[1]))].sort()

const all = answers(files)
const passedOn = missing
  ? []
  : sentencesOf(files, [...new Set([...Object.values(PASSED_ON).flatMap((p) => p.from), ...SHOWN])])

test('every error code a person can meet has a text', { skip: missing }, () => {
  assert.ok(all.length > 300, `only ${all.length} error answers found in the server source`)
  const codes = new Set()
  const unread = []
  for (const { status, code, at, by } of all) {
    if (code === undefined && DEFAULT_CODES[status]) codes.add(DEFAULT_CODES[status])
    else if (/^"\w+"$/.test(code)) codes.add(code.slice(1, -1))
    else if (CHOSEN[code]) for (const c of CHOSEN[code]) codes.add(c)
    else if (by !== NOT_FOR_PEOPLE && by !== 'errorResponse') unread.push(`${at}: ${code ?? status}`)
  }
  assert.deepEqual(unread, [], 'codes this test cannot read: add the expression to CHOSEN')
  const texts = TEXTS.en.apiErrors
  const without = [...codes].filter((c) => !texts[c] && !API_ONLY_CODES[c])
  assert.deepEqual(without, [], 'codes without a text in apiErrors.json')
  // and no text is left of a code that is gone
  const unused = Object.keys(texts).filter((k) => !codes.has(k.replace(/_cause$/, '')) && !PANEL_CODES.includes(k))
  assert.deepEqual(unused, [], 'texts of codes the server does not send')
  assert.deepEqual(Object.keys(API_ONLY_CODES).filter((c) => !codes.has(c)), [], 'gone from the server')
})

test('every sentence of a shared code is known', { skip: missing }, () => {
  const strangers = []
  const handlers = Object.values(PASSED_ON).flatMap((p) => p.by)
  for (const { status, code, message, at, by } of all) {
    const name = code === undefined ? DEFAULT_CODES[status] : code.replace(/"/g, '')
    if (!SHARED.includes(name) && by !== 'engineError') continue // it chooses among codes
    const said = sentence(message)
    if (said === undefined ? !handlers.includes(by) : !known(said)) strangers.push(`${at} ${by}: ${said ?? message}`)
  }
  assert.deepEqual(strangers, [], 'add them to serverTexts.ts, or here with the reason why the panel cannot cause them')
})

test('every sentence that is passed on or shown is known', { skip: missing }, () => {
  assert.ok(passedOn.length > 100, `only ${passedOn.length} sentences found`)
  assert.deepEqual(passedOn.filter((s) => !known(s.said)).map((s) => `${s.at}: ${s.said}`), [])
})

test('no English words of the server are left inside a translated sentence', { skip: missing }, () => {
  // The samples for what the server fills in are "x" and 7: any other word in
  // such a place is one of the source that a sentence of the list ran over.
  // (The action of a systemctl command is the same in every language.)
  const left = []
  const look = (said, at) => {
    const hit = !apiOnly.has(said) && lookUp(said)
    if (!hit) return
    const shown = placeholders(TEXTS.en.serverTexts[hit.key]).filter((name) => name !== 'action')
    for (const [name, value] of Object.entries(hit.params)) {
      if (!shown.includes(name) || !/[a-z]{2}/i.test(value)) continue
      if (name === 'why' && lookUp(value)) look(value, at)
      else left.push(`${at} ${hit.key}: ${name} = ${value}`)
    }
  }
  for (const { message, at } of all) look(sentence(message) ?? '', at)
  for (const { said, at } of passedOn) look(said, at)
  assert.deepEqual(left, [])
})

test('the reasons real servers gave are known', () => {
  for (const [said, ...keys] of REAL) {
    const path = []
    for (let hit = lookUp(said); hit; hit = hit.params.why && lookUp(hit.params.why)) path.push(hit.key)
    assert.deepEqual(path, keys, said)
  }
})

test('every sentence of the list is still written in the server', { skip: missing }, () => {
  const text = literalText(files)
  const gone = Object.entries(SENTENCES)
    .filter(([key]) => !FOREIGN.includes(key))
    .flatMap(([key, forms]) => forms.filter((f) => !hasSentence(text, f)).map((f) => `${key}: ${f}`))
  assert.deepEqual(gone, [])
  assert.deepEqual(FRAMES.filter((f) => !f.startsWith('dial ') && !hasSentence(text, f)), [])
})

// What a text leaves out on purpose: an id nobody sees in the panel, or what
// the person knows anyway.
const UNSAID = ['id', 'id2', 'role', 'what', 'own', 'server', 'path', 'method']

test('every sentence has a text in both languages that repeats its details', () => {
  assert.deepEqual(Object.keys(TEXTS.en.serverTexts).sort(), Object.keys(SENTENCES).sort())
  for (const lang of ['en', 'az']) {
    for (const [key, forms] of Object.entries(SENTENCES)) {
      const said = placeholders(TEXTS[lang].serverTexts[key])
      for (const form of forms) {
        const given = placeholders(form)
        assert.deepEqual(said.filter((p) => !given.includes(p)), [], `${lang} ${key}: nothing fills these in ("${form}")`)
        assert.deepEqual(given.filter((p) => !said.includes(p) && !UNSAID.includes(p)), [], `${lang} ${key}: left out ("${form}")`)
      }
    }
    for (const [key, text] of Object.entries(TEXTS[lang].apiErrors)) {
      assert.deepEqual(placeholders(text), key.endsWith('_cause') ? ['cause'] : [], `${lang} apiErrors:${key}`)
    }
  }
})
