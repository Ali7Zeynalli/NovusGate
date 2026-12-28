// ============ SECURITY OVERVIEW ============
//
// One list of what protects a server and what does not. It is put together
// from three checks: scripts/security-check.sh (firewall, fail2ban, waiting
// updates), the SSH access check and the Server setup check. Their results
// are remembered apart and judged here each time they are shown: a setting
// changed in one of those windows shows at once.
//
// The script ends with one line of facts:
//
//   [FACTS] installed=yes engine=nft fw4=on fw6=na ... reboot=no
//
// parseFacts reads it, assess turns everything into
//   { id, group, level, title, text, fix }
// level: bad (no protection), warn (weaker than it should be), info (worth
// knowing, or could not be found out), ok. fix names the place that repairs
// it: a window of the Center, one of its jobs, the terminal, or null.

const on = ['on', 'off'];
const number = /^\d{1,6}$/;
const numberOrUnknown = /^(unknown|\d{1,6})$/;
const FACTS = {
  installed: ['yes', 'no'],
  engine: ['nft', 'iptables', 'none'],
  fw4: on,
  fw6: [...on, 'na'],
  fwboot: [...on, 'unknown'],
  f2b: ['missing', 'stopped', 'on'],
  f2bboot: [...on, 'na'],
  jail: [...on, 'na'],
  ban: ['yes', 'no', 'na'],
  uncovered: /^(-|\d{1,5}(,\d{1,5})*)$/,
  banned: number,
  updates: numberOrUnknown,
  lists: numberOrUnknown,
  reboot: ['yes', 'no'],
};

const count = (value) => (value === 'unknown' ? null : Number(value));

// parseFacts returns the facts of the last [FACTS] line of output, or null
// when there is none, one is missing or a value is not known here.
function parseFacts(output) {
  const lines = String(output || '').split(/\r?\n/).filter((line) => line.startsWith('[FACTS] '));
  if (lines.length === 0) return null;
  const raw = {};
  for (const pair of lines[lines.length - 1].slice('[FACTS] '.length).trim().split(/\s+/)) {
    const at = pair.indexOf('=');
    if (at < 1) return null;
    raw[pair.slice(0, at)] = pair.slice(at + 1);
  }
  const names = Object.keys(FACTS);
  if (Object.keys(raw).length !== names.length) return null;
  for (const name of names) {
    const allowed = FACTS[name];
    const value = raw[name];
    if (value === undefined) return null;
    if (Array.isArray(allowed) ? !allowed.includes(value) : !allowed.test(value)) return null;
  }
  return {
    ...raw,
    installed: raw.installed === 'yes',
    uncovered: raw.uncovered === '-' ? [] : raw.uncovered.split(',').map(Number),
    banned: Number(raw.banned),
    updates: count(raw.updates),
    lists: count(raw.lists),
    reboot: raw.reboot === 'yes',
  };
}

const GROUPS = ['Firewall', 'Fail2ban', 'SSH', 'Updates'];
const LEVELS = ['bad', 'warn', 'info', 'ok'];
const LISTS_OLD_DAYS = 7;

// Update and Server setup repair a NovusGate installation. A server without
// one (it only joined the VPN, say) is set up in its terminal.
const BY_HAND = ' NovusGate is not installed here, so this is set up on the server itself';
const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;

function firewallChecks(facts, add) {
  const group = 'Firewall';
  const { installed, engine } = facts;
  const name = engine === 'nft' ? 'nftables' : 'iptables';
  if (facts.fw4 === 'on') {
    add(group, 'firewall', 'ok', 'Firewall', installed ? `On (${name}): only what a rule allows gets in.` : 'On: only what a rule allows gets in.');
  } else if (installed) {
    add(group, 'firewall', 'bad', 'Firewall', `Not loaded: every service of this server is open to whoever can reach it. Update loads the rules again.`, 'update');
  } else {
    add(group, 'firewall', 'bad', 'Firewall', `None found that drops what no rule allows.${BY_HAND}, for example with ufw (allow SSH first).`, 'terminal');
  }
  if (facts.fw6 === 'on') {
    add(group, 'firewall-ipv6', 'ok', 'Firewall for IPv6', 'On: this server has a public IPv6 address, and it is filtered as well.');
  } else if (facts.fw6 === 'off' && facts.fw4 === 'on') {
    const text = 'Off, and this server has a public IPv6 address: its services are open to whoever comes over IPv6.';
    if (engine === 'iptables') add(group, 'firewall-ipv6', 'bad', 'Firewall for IPv6', `${text} The iptables engine closes only the ports of NovusGate there; nftables filters both.`, 'firewall-engine');
    else add(group, 'firewall-ipv6', 'bad', 'Firewall for IPv6', text);
  }
  if (facts.fw4 === 'on' && facts.fwboot === 'off') {
    add(group, 'firewall-boot', 'bad', 'Firewall after a reboot', 'It does not come back by itself: after a reboot the server stands open. Update repairs this.', 'update');
  } else if (facts.fwboot === 'on') {
    add(group, 'firewall-boot', 'ok', 'Firewall after a reboot', 'It is loaded again at every boot.');
  }
  if (engine === 'iptables') {
    add(group, 'firewall-engine', 'warn', 'Firewall engine', 'iptables, the older one. With nftables every firewall change waits for your confirmation and undoes itself otherwise.', 'firewall-engine');
  }
}

function fail2banChecks(facts, ssh, add) {
  const group = 'Fail2ban';
  const title = 'Bans after wrong logins';
  // Without password login there is little left to guess.
  const level = ssh && !ssh.password && !ssh.kbd ? 'warn' : 'bad';
  if (facts.f2b === 'missing') {
    add(group, 'fail2ban', level, title, facts.installed
      ? 'Fail2ban is not installed: anyone can try passwords without end. In the terminal: apt install fail2ban, then run Update.'
      : 'Fail2ban is not installed: anyone can try passwords without end. In the terminal: apt install fail2ban.', 'terminal');
    return;
  }
  if (facts.f2b === 'stopped') {
    add(group, 'fail2ban', level, title, 'Fail2ban is installed but does not run. In the terminal: systemctl enable --now fail2ban; if it does not start, journalctl -u fail2ban says why.', 'terminal');
    return;
  }
  const restart = 'In the terminal: fail2ban-client reload --restart --all.';
  if (facts.jail !== 'on') {
    add(group, 'fail2ban', level, title, `Fail2ban runs, but its SSH jail is off: nobody is banned for wrong SSH logins.${facts.installed ? ' Switch it on in the panel (Fail2Ban).' : ''}`, facts.installed ? null : 'terminal');
  } else if (facts.ban !== 'yes') {
    add(group, 'fail2ban', level, title, `The SSH jail runs without a ban action: it counts wrong logins and bans nobody. ${restart}`, 'terminal');
  } else if (facts.uncovered.length > 0) {
    add(group, 'fail2ban', level, title, `The SSH jail does not ban on port ${facts.uncovered.join(', ')}, where SSH listens.${facts.installed ? ' Update repairs this.' : ''}`, facts.installed ? 'update' : 'terminal');
  } else {
    add(group, 'fail2ban', 'ok', title, `On: the SSH jail bans. ${facts.banned === 0 ? 'Nobody is banned now.' : `Banned now: ${plural(facts.banned, 'address', 'addresses')}.`}`);
  }
  if (facts.f2bboot === 'off') {
    add(group, 'fail2ban-boot', 'warn', 'Fail2ban after a reboot', 'It does not start by itself. In the terminal: systemctl enable fail2ban.', 'terminal');
  }
}

function sshChecks(ssh, add) {
  const group = 'SSH';
  if (!ssh) {
    add(group, 'ssh', 'info', 'SSH access', 'Could not be read.', 'ssh-access');
    return;
  }
  if (ssh.password) {
    add(group, 'ssh-password', 'warn', 'Password login', 'Allowed: whoever guesses the password of an account gets in. Keys cannot be guessed.', 'ssh-access');
  } else if (ssh.kbd) {
    add(group, 'ssh-password', 'warn', 'Password login', 'Off, but keyboard-interactive login is on: where it asks for the account password, a password still gets someone in. The Center does not change that setting.', 'ssh-access');
  } else {
    add(group, 'ssh-password', 'ok', 'Password login', 'Off: only keys get in.');
  }
  if (ssh.root === 'yes' && ssh.password) {
    add(group, 'ssh-root', 'warn', 'root login', 'root may log in with a password: the one account name every attacker knows. Turning password login off closes this too.', 'ssh-access');
  } else if (ssh.root === 'unknown') {
    add(group, 'ssh-root', 'info', 'root login', 'Could not be read.', 'ssh-access');
  } else {
    add(group, 'ssh-root', 'ok', 'root login', ssh.root === 'no' ? 'root cannot log in.' : 'root needs a key.');
  }
  if (ssh.centerAuth === 'key') add(group, 'ssh-center', 'ok', 'How the Center logs in', 'With a key.');
  else add(group, 'ssh-center', 'warn', 'How the Center logs in', 'With the password. With a key of its own, password login can be turned off.', 'ssh-access');
  if (ssh.pending) {
    add(group, 'ssh-pending', 'info', 'SSH change', 'A change waits for its confirmation; without one the old settings return by themselves within minutes.', 'ssh-access');
  }
}

function updateChecks(facts, setup, add) {
  const group = 'Updates';
  const fix = facts.installed ? 'host-setup' : 'terminal';
  const byHand = (command) => (facts.installed ? '' : `${BY_HAND}: ${command}.`);
  const automatic = !!setup && setup.updates === 'ok';
  if (!setup) {
    add(group, 'updates-auto', 'info', 'Automatic security updates', 'Could not be read.', fix);
  } else if (automatic) {
    add(group, 'updates-auto', 'ok', 'Automatic security updates', 'On: they install by themselves every day.');
  } else {
    add(group, 'updates-auto', 'bad', 'Automatic security updates', `Off: a hole that is fixed upstream stays open here until somebody updates by hand.${byHand('apt install unattended-upgrades')}`, fix);
  }
  const old = facts.lists !== null && facts.lists >= LISTS_OLD_DAYS;
  if (facts.updates === null) {
    add(group, 'updates-waiting', 'info', 'Waiting security updates', 'Could not be counted: this server has no apt, or apt does not answer.');
  } else if (facts.updates > 0) {
    const waiting = `${plural(facts.updates, 'security update waits', 'security updates wait')}.`;
    if (automatic) add(group, 'updates-waiting', 'info', 'Waiting security updates', `${waiting} The next automatic run installs what it can, usually within a day.`);
    else add(group, 'updates-waiting', 'bad', 'Waiting security updates', `${waiting} In the terminal: apt update && apt upgrade.`, 'terminal');
  } else if (old) {
    add(group, 'updates-waiting', 'warn', 'Waiting security updates', `None known, but the server last looked ${facts.lists} days ago. In the terminal: apt update.`, 'terminal');
  } else {
    add(group, 'updates-waiting', 'ok', 'Waiting security updates', 'None.');
  }
  if (facts.reboot) {
    add(group, 'reboot', 'warn', 'Reboot', 'An update that is installed already (often the kernel) takes effect only after a reboot. The VPN is down meanwhile. In the terminal: reboot.', 'terminal');
  } else {
    add(group, 'reboot', 'ok', 'Reboot', 'No update waits for one.');
  }
  if (setup) {
    if (setup.time === 'ok') add(group, 'time', 'ok', 'Clock', 'Kept right by a time service.');
    else if (setup.time === 'na') add(group, 'time', 'ok', 'Clock', 'Kept right by the machine this server runs on.');
    else if (setup.time === 'waiting') add(group, 'time', 'warn', 'Clock', 'A time service runs, but the clock is not synchronized yet.', fix);
    else add(group, 'time', 'warn', 'Clock', `No time service runs: the clock drifts, and two-step login codes stop matching.${byHand('timedatectl set-ntp true')}`, fix);
  }
}

// assess judges what the three checks found; null when the server was never
// checked. The list is in the order of the groups.
function assess({ facts, sshAccess, hostSetup }) {
  if (!facts) return null;
  const checks = [];
  const add = (group, id, level, title, text, fix = null) => checks.push({ id, group, level, title, text, fix });
  firewallChecks(facts, add);
  fail2banChecks(facts, sshAccess, add);
  sshChecks(sshAccess, add);
  updateChecks(facts, hostSetup, add);
  return checks;
}

// Actions after which the remembered facts may be wrong. (SSH access and
// Server setup report their new state themselves.)
const CHANGED_BY = ['install', 'reinstall', 'update', 'uninstall', 'firewall-engine'];

// securityOf is what the page gets for a saved server: { checks, counts,
// checkedAt, stale }, or null when it was never checked.
function securityOf(server) {
  const saved = server.security;
  if (!saved) return null;
  const checks = assess({ facts: saved.facts, sshAccess: server.sshAccess, hostSetup: server.hostSetup });
  if (!checks) return null;
  const counts = Object.fromEntries(LEVELS.map((level) => [level, checks.filter((c) => c.level === level).length]));
  return { installed: saved.facts.installed, checks, counts, checkedAt: saved.checkedAt, stale: !!saved.stale };
}

module.exports = { GROUPS, LEVELS, CHANGED_BY, parseFacts, assess, securityOf };
