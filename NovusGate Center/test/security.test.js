const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const scripts = require('../lib/scripts');
const { GROUPS, LEVELS, parseFacts, assess, securityOf } = require('../lib/security');

// The security overview: what lib/security.js makes of the facts, and
// scripts/security-check.sh against stand-ins for the tools it asks. The
// same script was run against real firewalls and a real fail2ban
// (docs/runbooks/security-overview.md).

const GOOD_LINE = '[FACTS] installed=yes engine=nft fw4=on fw6=on fwboot=on f2b=on f2bboot=on jail=on ban=yes uncovered=- banned=0 updates=0 lists=0 reboot=no';
const line = (change = {}) => GOOD_LINE.replace(/(\w+)=(\S+)/g, (all, name) => (name in change ? `${name}=${change[name]}` : all));
const GOOD_SSH = { password: false, kbd: false, pubkey: true, root: 'prohibit-password', pending: false, centerAuth: 'key' };
const GOOD_SETUP = { updates: 'ok', time: 'ok', 'docker-logs': 'ok' };

// judge returns the checks by id for a well protected server with changes.
function judge(facts = {}, ssh = {}, setup = {}) {
  const checks = assess({
    facts: parseFacts(line(facts)),
    sshAccess: ssh && { ...GOOD_SSH, ...ssh },
    hostSetup: setup && { ...GOOD_SETUP, ...setup },
  });
  return Object.fromEntries(checks.map((c) => [c.id, c]));
}
const seen = (check) => check && [check.level, check.fix];

// ---------- the [FACTS] line ----------

test('parseFacts reads the last [FACTS] line', () => {
  const out = `[INFO] x\n${line({ engine: 'iptables' })}\r\n${line({ uncovered: '22,2222', updates: 'unknown', reboot: 'yes', banned: '7' })}\nbye\n`;
  assert.deepStrictEqual(parseFacts(out), {
    installed: true, engine: 'nft', fw4: 'on', fw6: 'on', fwboot: 'on', f2b: 'on', f2bboot: 'on', jail: 'on', ban: 'yes',
    uncovered: [22, 2222], banned: 7, updates: null, lists: 0, reboot: true,
  });
});

test('parseFacts takes nothing it does not know', () => {
  for (const out of [
    '', undefined, 'no facts', ` ${GOOD_LINE}`,
    GOOD_LINE.replace(' reboot=no', ''), // one is missing
    `${GOOD_LINE} extra=1`,
    line({ engine: 'pf' }), line({ fw4: 'na' }), line({ banned: '-1' }), line({ banned: 'unknown' }),
    line({ updates: '3<b>' }), line({ uncovered: '22;reboot' }),
    GOOD_LINE.replace('fw4=on', 'fw4'),
  ]) {
    assert.strictEqual(parseFacts(out), null, String(out));
  }
});

// ---------- the judgement ----------

test('a well protected server has nothing to fix', () => {
  const checks = judge();
  for (const check of Object.values(checks)) {
    assert.strictEqual(check.level, 'ok', check.id);
    assert.strictEqual(check.fix, null, check.id);
  }
  assert.deepStrictEqual([...new Set(Object.values(checks).map((c) => c.group))], GROUPS);
});

test('every check has a known group and level, a title and a text', () => {
  const worst = judge(
    { engine: 'iptables', fw4: 'off', fwboot: 'off', f2b: 'missing', f2bboot: 'na', jail: 'na', ban: 'na', updates: '9', lists: '30', reboot: 'yes' },
    { password: true, kbd: true, root: 'yes', centerAuth: 'password', pending: true },
    { updates: 'missing', time: 'missing' },
  );
  for (const check of Object.values(worst)) {
    assert.ok(GROUPS.includes(check.group) && LEVELS.includes(check.level) && check.title && check.text, JSON.stringify(check));
    assert.ok([null, 'update', 'firewall-engine', 'host-setup', 'ssh-access', 'terminal'].includes(check.fix), check.fix);
  }
  assert.strictEqual(assess({ facts: null }), null);
});

test('firewall: not loaded, not at boot, the older engine', () => {
  assert.deepStrictEqual(seen(judge({ fw4: 'off', fw6: 'off' }).firewall), ['bad', 'update']);
  assert.deepStrictEqual(seen(judge({ fwboot: 'off' })['firewall-boot']), ['bad', 'update']);
  // Not loaded now: that alone is the point, not also the reboot.
  assert.strictEqual(judge({ fw4: 'off', fwboot: 'off' })['firewall-boot'], undefined);
  assert.deepStrictEqual(seen(judge({ engine: 'iptables' })['firewall-engine']), ['warn', 'firewall-engine']);
  assert.strictEqual(judge()['firewall-engine'], undefined);
});

test('firewall: a public IPv6 address the iptables engine does not filter', () => {
  const open = judge({ engine: 'iptables', fw6: 'off' })['firewall-ipv6'];
  assert.deepStrictEqual(seen(open), ['bad', 'firewall-engine']);
  assert.match(open.text, /public IPv6 address/);
  assert.strictEqual(judge({ engine: 'iptables', fw6: 'na' })['firewall-ipv6'], undefined, 'no public IPv6: nothing to say');
});

test('fail2ban: every way in which it bans nobody', () => {
  for (const [facts, fix, text] of [
    [{ f2b: 'missing', f2bboot: 'na', jail: 'na', ban: 'na' }, 'terminal', /not installed/],
    [{ f2b: 'stopped', jail: 'na', ban: 'na' }, 'terminal', /does not run/],
    [{ jail: 'off', ban: 'na' }, null, /SSH jail is off/],
    [{ ban: 'no' }, 'terminal', /bans nobody/],
    [{ uncovered: '2222' }, 'update', /port 2222/],
  ]) {
    const withPasswords = judge(facts, { password: true }).fail2ban;
    assert.deepStrictEqual(seen(withPasswords), ['bad', fix], JSON.stringify(facts));
    assert.match(withPasswords.text, text);
    assert.strictEqual(judge(facts).fail2ban.level, 'warn', 'only keys get in: there is no password to guess');
    assert.strictEqual(judge(facts, { kbd: true }).fail2ban.level, 'bad', 'keyboard-interactive may ask for the password');
    assert.strictEqual(judge(facts, null).fail2ban.level, 'bad', 'SSH could not be read');
  }
  assert.match(judge({ banned: '1' }).fail2ban.text, /1 address\./);
  assert.match(judge({ banned: '3' }).fail2ban.text, /3 addresses\./);
  assert.deepStrictEqual(seen(judge({ f2bboot: 'off' })['fail2ban-boot']), ['warn', 'terminal']);
});

test('SSH: passwords, root and the login of the Center', () => {
  assert.deepStrictEqual(seen(judge({}, { password: true })['ssh-password']), ['warn', 'ssh-access']);
  assert.deepStrictEqual(seen(judge({}, { kbd: true })['ssh-password']), ['warn', 'ssh-access']);
  assert.deepStrictEqual(seen(judge({}, { password: true, root: 'yes' })['ssh-root']), ['warn', 'ssh-access']);
  assert.strictEqual(judge({}, { root: 'yes' })['ssh-root'].level, 'ok', 'without passwords root needs a key');
  assert.strictEqual(judge({}, { password: true, root: 'no' })['ssh-root'].level, 'ok');
  assert.deepStrictEqual(seen(judge({}, { centerAuth: 'password' })['ssh-center']), ['warn', 'ssh-access']);
  assert.strictEqual(judge({}, { pending: true })['ssh-pending'].level, 'info');
  assert.deepStrictEqual(seen(judge({}, null).ssh), ['info', 'ssh-access']);
});

test('updates: automatic, waiting, forgotten, reboot and clock', () => {
  assert.deepStrictEqual(seen(judge({}, {}, { updates: 'missing' })['updates-auto']), ['bad', 'host-setup']);
  // Waiting updates are normal while they install by themselves.
  assert.deepStrictEqual(seen(judge({ updates: '4' })['updates-waiting']), ['info', null]);
  assert.deepStrictEqual(seen(judge({ updates: '4' }, {}, { updates: 'missing' })['updates-waiting']), ['bad', 'terminal']);
  assert.match(judge({ updates: '1' })['updates-waiting'].text, /^1 security update waits\./);
  // "None" from an old list proves nothing.
  assert.deepStrictEqual(seen(judge({ lists: '7' })['updates-waiting']), ['warn', 'terminal']);
  assert.strictEqual(judge({ lists: '6' })['updates-waiting'].level, 'ok');
  assert.strictEqual(judge({ updates: 'unknown', lists: 'unknown' })['updates-waiting'].level, 'info');
  assert.deepStrictEqual(seen(judge({ reboot: 'yes' }).reboot), ['warn', 'terminal']);
  assert.deepStrictEqual(seen(judge({}, {}, { time: 'missing' }).time), ['warn', 'host-setup']);
  assert.deepStrictEqual(seen(judge({}, {}, { time: 'waiting' }).time), ['warn', 'host-setup']);
  assert.strictEqual(judge({}, {}, { time: 'na' }).time.level, 'ok');
});

// A server that only joined the VPN has no NovusGate: the windows that
// repair an installation are not offered there.
test('a server without NovusGate is set up in its terminal, not with Update or Server setup', () => {
  const checks = judge(
    { installed: 'no', engine: 'none', fw4: 'off', fw6: 'off', fwboot: 'unknown', f2b: 'missing', f2bboot: 'na', jail: 'na', ban: 'na' },
    { password: true }, { updates: 'missing', time: 'missing' },
  );
  for (const id of ['firewall', 'fail2ban', 'updates-auto', 'time']) {
    assert.strictEqual(checks[id].fix, 'terminal', id);
    assert.doesNotMatch(checks[id].text, /Update|Server setup|panel/, id);
  }
  assert.strictEqual(checks['ssh-password'].fix, 'ssh-access');
});

test('securityOf counts the levels and carries the time of the check', () => {
  assert.strictEqual(securityOf({}), null);
  const server = { security: { facts: parseFacts(line({ engine: 'iptables', reboot: 'yes' })), checkedAt: 'T', stale: true }, sshAccess: { ...GOOD_SSH, password: true }, hostSetup: { ...GOOD_SETUP, updates: 'missing' } };
  const result = securityOf(server);
  assert.deepStrictEqual([result.counts.bad, result.counts.warn, result.checkedAt, result.stale, result.installed], [1, 3, 'T', true, true]);
  // A setting changed in its own window shows without another check.
  server.sshAccess.password = false;
  assert.strictEqual(securityOf(server).counts.warn, 2);
});

// ---------- the script ----------

const unix = (p) => p.replace(/\\/g, '/');

// run runs the script on a server made of stand-ins: a well protected one
// with the nftables engine, changed by opts.
function run(t, opts = {}) {
  const o = {
    env: 'FIREWALL_ENGINE=nft\n', nftInput: 'type filter hook input priority filter - 10; policy drop;', nftOther: '',
    input4: '-P INPUT ACCEPT', input6: '-P INPUT ACCEPT', addr6: '', firewalld: 'inactive',
    enabled: ['novusgate-firewall.service', 'netfilter-persistent.service', 'fail2ban.service'],
    ruleset: 'table inet novusgate {}', rulesV4: ':INPUT DROP [0:0]\n',
    f2b: 'on', jail: true, actions: 'nftables-multiport', jailPorts: '22', banned: 0, sshPorts: ['22'],
    apt: '', aptFails: false, lists: true, listsDays: 0, rebootFlag: false, kernel: '6.1.0-10-amd64', kernels: [], ...opts,
  };
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'ng-sec-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const S = unix(root);
  const put = (name, text) => {
    fs.mkdirSync(path.dirname(path.join(root, name)), { recursive: true });
    fs.writeFileSync(path.join(root, name), text);
  };
  const stub = (name, body) => {
    put(`bin/${name}`, `#!/bin/bash\nS="${S}"\necho "${name} $*" >> "$S/calls.log"\n${body}\n`);
    fs.chmodSync(path.join(root, 'bin', name), 0o755);
  };
  if (o.env !== null) put('opt/server/deployments/docker/.env', o.env);
  if (o.ruleset) put('firewall.nft', o.ruleset);
  if (o.rulesV4) put('rules.v4', o.rulesV4);
  if (o.lists) put('lists/deb.example_dists_stable_InRelease', 'x');
  fs.mkdirSync(path.join(root, 'lists/partial'), { recursive: true });
  const looked = new Date(Date.now() - o.listsDays * 86400e3 - 60e3);
  fs.utimesSync(path.join(root, 'lists/partial'), looked, looked);
  if (o.rebootFlag) put('reboot-required', '');
  fs.mkdirSync(path.join(root, 'boot'));
  for (const kernel of o.kernels) put(`boot/vmlinuz-${kernel}`, '');
  put('apt.out', o.apt);
  put('nft.other', o.nftOther);
  stub('systemctl', `
case "$1" in
  is-enabled) case " ${o.enabled.join(' ')} " in *" $2 "*) echo enabled;; *) echo disabled; exit 1;; esac;;
  is-active) if [ "$2" = firewalld ]; then echo ${o.firewalld}; else echo inactive; fi;;
  *) echo "CHANGES SOMETHING: systemctl $*" >> "$S/changes.log";;
esac`);
  stub('nft', `
case "$*" in
  "list chain inet novusgate input") ${o.nftInput ? `echo '    ${o.nftInput}'` : 'exit 1'};;
  "list ruleset") cat "$S/nft.other";;
  *) echo "CHANGES SOMETHING: nft $*" >> "$S/changes.log";;
esac`);
  for (const [name, policy] of [['iptables', o.input4], ['ip6tables', o.input6]]) {
    stub(name, `if [ "$*" = "-S INPUT" ]; then echo '${policy}'; echo '-A INPUT -i lo -j ACCEPT'; else echo "CHANGES SOMETHING: ${name} $*" >> "$S/changes.log"; fi`);
  }
  stub('ip', `echo '${o.addr6}'`);
  if (o.f2b !== 'missing') {
    stub('fail2ban-client', `
case "$*" in
  ping) ${o.f2b === 'on' ? 'echo "Server replied: pong"' : 'exit 255'};;
  "status sshd") ${o.jail ? `printf 'Status for the jail: sshd\\n|- Filter\\n|  |- Currently failed:\\t4\\n\`- Actions\\n   |- Currently banned:\\t${o.banned}\\n   |- Total banned:\\t9\\n'` : 'exit 255'};;
  "get sshd actions") ${o.actions ? `printf 'The jail sshd has the following actions:\\n${o.actions}\\n'` : 'echo "No actions for jail sshd"'};;
  "get sshd action "*" port") echo '${o.jailPorts}';;
  *) echo "CHANGES SOMETHING: fail2ban-client $*" >> "$S/changes.log";;
esac`);
  }
  stub('sshd', `[ "$1" = -T ] && printf '${o.sshPorts.map((p) => `port ${p}\\n`).join('')}addressfamily any\\n'`);
  stub('apt-get', o.aptFails ? 'exit 100' : 'case " $* " in *" -s "*) cat "$S/apt.out";; *) echo "CHANGES SOMETHING: apt-get $*" >> "$S/changes.log";; esac');
  stub('uname', `echo ${o.kernel}`);
  put('check.sh', scripts.SECURITY_CHECK_SCRIPT);
  const result = spawnSync('bash', [unix(path.join(root, 'check.sh'))], {
    encoding: 'utf8',
    env: {
      PATH: `${path.join(root, 'bin')}${path.delimiter}${process.env.PATH}`,
      INSTALL_DIR: `${S}/opt`, NFT_RULESET: `${S}/firewall.nft`, RULES_V4: `${S}/rules.v4`, APT_LISTS: `${S}/lists`,
      REBOOT_REQUIRED: `${S}/reboot-required`, BOOT_DIR: `${S}/boot`,
    },
  });
  assert.strictEqual(result.status, 0, result.stderr);
  assert.strictEqual(result.stderr, '');
  assert.ok(!fs.existsSync(path.join(root, 'changes.log')), 'the check must not change anything');
  const facts = parseFacts(result.stdout);
  assert.ok(facts, `no facts in: ${result.stdout}`);
  return facts;
}
const pick = (facts, ...names) => names.map((name) => facts[name]);

const noBash = process.platform === 'win32' ? 'needs a Linux shell' : false;

test('script: a well protected server', { skip: noBash }, (t) => {
  assert.deepStrictEqual(run(t), {
    installed: true, engine: 'nft', fw4: 'on', fw6: 'na', fwboot: 'on', f2b: 'on', f2bboot: 'on', jail: 'on', ban: 'yes',
    uncovered: [], banned: 0, updates: 0, lists: 0, reboot: false,
  });
});

test('script: the nftables engine', { skip: noBash }, (t) => {
  const v6 = '2: eth0    inet6 2a01:4f8::1/64 scope global';
  assert.deepStrictEqual(pick(run(t, { addr6: v6 }), 'fw4', 'fw6'), ['on', 'on'], 'one table filters both');
  assert.deepStrictEqual(pick(run(t, { addr6: v6, nftInput: '' }), 'fw4', 'fw6'), ['off', 'off']);
  assert.strictEqual(run(t, { nftInput: 'type filter hook input priority 0; policy accept;' }).fw4, 'off');
  assert.strictEqual(run(t, { ruleset: '' }).fwboot, 'off');
  assert.strictEqual(run(t, { enabled: [] }).fwboot, 'off');
});

test('script: the iptables engine', { skip: noBash }, (t) => {
  const iptables = { env: 'FIREWALL_ENGINE="iptables" # older\n', input4: '-P INPUT DROP' };
  const v6 = '2: eth0    inet6 2a01:4f8::1/64 scope global';
  assert.deepStrictEqual(pick(run(t, iptables), 'engine', 'fw4', 'fw6', 'fwboot'), ['iptables', 'on', 'na', 'on']);
  assert.strictEqual(run(t, { ...iptables, env: '' }).engine, 'iptables', 'unset means iptables');
  assert.strictEqual(run(t, { ...iptables, addr6: v6 }).fw6, 'off');
  assert.strictEqual(run(t, { ...iptables, addr6: v6, input6: '-P INPUT DROP' }).fw6, 'on');
  assert.strictEqual(run(t, { ...iptables, addr6: '2: eth0 inet6 fd00:1::5/64 scope global' }).fw6, 'na', 'a private address');
  // The nft table of NovusGate says nothing here: iptables is what counts.
  assert.strictEqual(run(t, { ...iptables, input4: '-P INPUT ACCEPT' }).fw4, 'off');
  assert.strictEqual(run(t, { ...iptables, rulesV4: ':INPUT ACCEPT [0:0]\n' }).fwboot, 'off');
  assert.strictEqual(run(t, { ...iptables, enabled: ['fail2ban.service'] }).fwboot, 'off');
});

test('script: a server without NovusGate, with a firewall of its own or none', { skip: noBash }, (t) => {
  const none = { env: null };
  assert.deepStrictEqual(pick(run(t, none), 'installed', 'engine', 'fw4', 'fwboot'), [false, 'none', 'off', 'unknown']);
  assert.strictEqual(run(t, { ...none, input4: '-P INPUT DROP' }).fw4, 'on');
  assert.strictEqual(run(t, { ...none, firewalld: 'active' }).fw4, 'on');
  const chain = (family) => `table ${family} mine {\n  chain in {\n    type filter hook input priority 0; policy drop;\n  }\n}\n`;
  const v6 = '2: eth0    inet6 2a01:4f8::1/64 scope global';
  assert.deepStrictEqual(pick(run(t, { ...none, addr6: v6, nftOther: chain('inet') }), 'fw4', 'fw6'), ['on', 'on']);
  assert.deepStrictEqual(pick(run(t, { ...none, addr6: v6, nftOther: chain('ip') }), 'fw4', 'fw6'), ['on', 'off']);
  assert.strictEqual(run(t, { ...none, nftOther: chain('inet').replace('hook input', 'hook forward') }).fw4, 'off');
});

test('script: fail2ban', { skip: noBash }, (t) => {
  const facts = (opts) => pick(run(t, opts), 'f2b', 'jail', 'ban', 'uncovered', 'banned');
  assert.deepStrictEqual(facts({ f2b: 'missing' }), ['missing', 'na', 'na', [], 0]);
  assert.deepStrictEqual(facts({ f2b: 'stopped' }), ['stopped', 'na', 'na', [], 0]);
  assert.deepStrictEqual(facts({ jail: false }), ['on', 'off', 'na', [], 0]);
  assert.deepStrictEqual(facts({ actions: '' }), ['on', 'on', 'no', [], 0]);
  assert.deepStrictEqual(facts({ banned: 12 }), ['on', 'on', 'yes', [], 12]);
  assert.deepStrictEqual(facts({ sshPorts: ['22', '2222'] }), ['on', 'on', 'yes', [2222], 0]);
  assert.deepStrictEqual(facts({ sshPorts: ['22', '2222'], jailPorts: 'ssh,2222' }), ['on', 'on', 'yes', [], 0]);
  assert.deepStrictEqual(facts({ sshPorts: ['2222'], jailPorts: '0:65535' }), ['on', 'on', 'yes', [], 0]);
  assert.strictEqual(run(t, { enabled: [] }).f2bboot, 'off');
});

test('script: waiting updates and a waiting reboot', { skip: noBash }, (t) => {
  const apt = [
    'Reading package lists...',
    'Inst openssl [3.0.1] (3.0.2 Debian-Security:12/stable-security [amd64])',
    'Inst libsecurity-tool [1] (2 Debian:12.9/stable [amd64])',
    'Inst libc6 [2.39-8.13] (2.39-8.14 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])',
    'Conf openssl (3.0.2 Debian-Security:12/stable-security [amd64])', ''].join('\n');
  assert.strictEqual(run(t, { apt }).updates, 2);
  assert.deepStrictEqual(pick(run(t, { aptFails: true }), 'updates'), [null]);
  assert.deepStrictEqual(pick(run(t, { lists: false }), 'updates', 'lists'), [null, null], 'never looked: nothing is known');
  assert.strictEqual(run(t, { listsDays: 12 }).lists, 12);
  assert.strictEqual(run(t, { rebootFlag: true }).reboot, true);
  const kernel = '6.1.0-10-amd64';
  const reboot = (...kernels) => run(t, { kernel, kernels }).reboot;
  assert.strictEqual(reboot(kernel, '6.1.0-9-amd64'), false);
  assert.strictEqual(reboot(kernel, '6.1.0-11-amd64'), true);
  assert.strictEqual(reboot(kernel, '6.1.0-11-cloud-amd64'), false, 'another flavour');
  assert.strictEqual(reboot('6.1.0-11-amd64'), false, 'the server does not boot from this folder');
});
