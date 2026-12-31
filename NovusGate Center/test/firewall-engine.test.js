const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const scripts = require('../lib/scripts');

// scripts/firewall-engine.sh moves a server from the iptables firewall
// engine to nftables. It runs here against stand-ins for nft, iptables,
// systemd, docker and fail2ban that keep their state in files, so every
// path can be walked: the checks, the switch, each failure and the way back.

const RULESET = (ports) => `table inet novusgate
delete table inet novusgate
table inet novusgate {
	set ssh_ports {
		type inet_service
		elements = { ${ports} }
	}
	chain input {
		type filter hook input priority filter - 10; policy drop;
		tcp dport @ssh_ports accept
	}
}
`;

// A stand-in command: its body sees $S (the state folder) and logs its call.
function stub(dir, name, body) {
  fs.writeFileSync(path.join(dir, name), `#!/bin/bash\nS="${dir.replace(/\\/g, '/')}/.."\necho "${name} $*" >> "$S/calls.log"\n${body}\n`, { mode: 0o755 });
}

// sandbox builds a server: an installed NovusGate on iptables that is ready
// to switch. opts turn single things wrong.
function sandbox(t, opts = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'ng-fw-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const bin = path.join(root, 'bin');
  const install = path.join(root, 'opt');
  const docker = path.join(install, 'server', 'deployments', 'docker');
  const state = path.join(root, 'state');
  const actions = path.join(root, 'action.d');
  for (const d of [bin, docker, state, actions, path.join(root, 'etc')]) fs.mkdirSync(d, { recursive: true });
  if (!opts.noNftActions) fs.writeFileSync(path.join(actions, 'nftables-multiport.conf'), '');
  const unix = (p) => p.replace(/\\/g, '/');
  const env = `DB_NAME=ng\nJWT_SECRET=abc\n${opts.engine === undefined ? '' : `FIREWALL_ENGINE=${opts.engine}\n`}ADMIN_CIDR=10.99.0.0/24\n`;
  fs.writeFileSync(path.join(docker, '.env'), env);
  // setup-firewall.sh: records which engine it saw and what the plane was.
  fs.writeFileSync(path.join(docker, 'setup-firewall.sh'),
    `#!/bin/bash\necho "setup-firewall engine=$(grep -E '^FIREWALL_ENGINE=' "${unix(docker)}/.env" | cut -d= -f2-) plane=$(cat "${unix(root)}/plane" 2>/dev/null)" >> "${unix(root)}/calls.log"\nif grep -q '^FIREWALL_ENGINE=nft' "${unix(docker)}/.env"; then exit ${opts.setupFails ? 1 : 0}; fi\nrm -f "${unix(root)}/nft-table"\necho running > "${unix(root)}/plane"\nexit 0\n`, { mode: 0o755 });
  fs.writeFileSync(path.join(root, 'plane'), opts.planeDown ? 'stopped' : 'running');
  fs.writeFileSync(path.join(root, 'ruleset'), RULESET(opts.rulesetPorts ?? '22, 2222'));
  if (opts.engine === 'nft' && opts.tableLoaded !== false) fs.writeFileSync(path.join(root, 'nft-table'), '22');

  stub(bin, 'nft', `
case "$*" in
  --version) echo "nftables v${opts.nftVersion ?? '1.0.9'} (Old Doc Yak #3)";;
  "-c -f -") cat > /dev/null; ${opts.kernelRefuses ? 'echo "Error: syntax error" >&2; exit 1' : 'exit 0'};;
  "list table inet novusgate") [ -f "$S/nft-table" ];;
  "list set inet novusgate ssh_ports") echo "elements = { $(cat "$S/nft-table") }";;
esac`);
  stub(bin, 'iptables', `[ "$1" = -V ] && echo "iptables v1.8.10 (${opts.legacyIptables ? 'legacy' : 'nf_tables'})"`);
  stub(bin, 'systemctl', `
case "$1 $2" in
  "is-enabled novusgate-firewall.service") echo ${opts.bootUnitOff ? 'disabled; exit 1' : 'enabled'};;
  "is-active novusgate-fw-engine-rollback.timer") [ -f "$S/timer" ] && echo active || { echo inactive; exit 3; };;
  "stop novusgate-fw-engine-rollback.timer") rm -f "$S/timer";;
esac`);
  stub(bin, 'systemd-run', `${opts.timerFails ? 'exit 1' : 'echo "$*" > "$S/timer"'}`);
  stub(bin, 'sshd', `echo "port 22"; echo "port 2222"; echo "addressfamily any"`);
  stub(bin, 'sleep', '');
  stub(bin, 'date', 'echo 2026-12-23T00:00:00Z');
  if (opts.fail2ban !== false) {
    stub(bin, 'fail2ban-client', `
case "$1 $3" in
  "status ") ${opts.jailDown ? 'exit 1' : 'exit 0'};;
  "get actions") ${opts.noBanAction ? 'echo "No actions for jail sshd"' : 'echo "The jail sshd has the following actions:"; echo nftables-multiport'};;
esac`);
  }
  // docker: the control plane container. "compose up" starts the new one,
  // which loads nftables (or says why it cannot) as .env tells it.
  stub(bin, 'docker', `
case "$1" in
  compose)
    [ "$2" = version ] && exit 0
    ${opts.composeFails ? 'exit 1' : ''}
    echo running > "$S/plane"
    if grep -q '^FIREWALL_ENGINE=nft' "${unix(docker)}/.env"; then
      ${opts.hostNotReady
        ? 'echo "[Firewall] startup failed: host not ready for FIREWALL_ENGINE=nft (iptables keeps enforcing): boot unit" > "$S/logs"'
        : opts.silentPlane
          ? 'echo "starting" > "$S/logs"'
          : `echo "[Firewall] iptables INPUT handed over to nftables (9 rules removed)" > "$S/logs"; echo "${opts.livePorts ?? '22, 2222'}" > "$S/nft-table"; ${opts.noPersist ? '' : `echo x > "${unix(root)}/etc/firewall.nft"`}`}
    fi;;
  inspect) [ "$(cat "$S/plane")" = running ] && echo true || echo false;;
  exec) ${opts.previewFails ? 'echo "database is down" >&2; exit 1' : 'cat "$S/ruleset"'};;
  logs) cat "$S/logs" 2>/dev/null;;
  stop) echo stopped > "$S/plane";;
  ps) printf '%s\\n' novusgate-control-plane novusgate-web ${opts.otherContainers ?? ''};;
esac`);

  const script = path.join(root, 'firewall-engine.sh');
  fs.writeFileSync(script, scripts.FIREWALL_ENGINE_SCRIPT);
  const run = (phase) => {
    const r = spawnSync('bash', [script, phase], {
      encoding: 'utf8',
      env: {
        PATH: `${bin}${path.delimiter}${process.env.PATH}`,
        INSTALL_DIR: unix(install),
        STATE_DIR: unix(state),
        NFT_RULESET: `${unix(root)}/etc/firewall.nft`,
        F2B_ACTION_DIR: unix(actions),
        HANDOVER_WAIT: '6',
      },
    });
    return { code: r.status, out: r.stdout + r.stderr };
  };
  const read = (name) => (fs.existsSync(path.join(root, name)) ? fs.readFileSync(path.join(root, name), 'utf8') : null);
  return {
    run,
    env: () => fs.readFileSync(path.join(docker, '.env'), 'utf8'),
    originalEnv: env,
    calls: () => (read('calls.log') || '').trim().split('\n'),
    timerArmed: () => fs.existsSync(path.join(root, 'timer')),
    timer: () => read('timer'),
    stateFiles: () => fs.readdirSync(state).sort(),
    statePath: (name) => path.join(state, name),
    tableLoaded: () => fs.existsSync(path.join(root, 'nft-table')),
  };
}

const changed = (s) => s.calls().filter((c) => /^(systemd-run|docker compose .* up|docker stop|setup-firewall)/.test(c));

test('the script renders without a placeholder left and is valid bash', () => {
  assert.doesNotMatch(scripts.FIREWALL_ENGINE_SCRIPT, /@@/);
  assert.match(scripts.FIREWALL_ENGINE_SCRIPT, /CONFIRM_SECONDS=300\b/);
  const r = spawnSync('bash', ['-n'], { input: scripts.FIREWALL_ENGINE_SCRIPT, encoding: 'utf8' });
  assert.strictEqual(r.status, 0, r.stderr);
});

test('check passes on a ready server and changes nothing', (t) => {
  const s = sandbox(t);
  const r = s.run('check');
  assert.strictEqual(r.code, 0, r.out);
  assert.match(r.out, /This server can switch/);
  assert.match(r.out, /SSH stays open on port 22,2222/);
  assert.strictEqual(s.env(), s.originalEnv);
  assert.deepStrictEqual(changed(s), []);
  assert.deepStrictEqual(s.stateFiles(), []);
});

test('check names every problem at once', (t) => {
  const s = sandbox(t, { nftVersion: '0.9.3', legacyIptables: true, bootUnitOff: true, planeDown: true });
  const r = s.run('check');
  assert.strictEqual(r.code, 1);
  for (const reason of [/older than 1\.0\.2/, /legacy backend/, /novusgate-firewall\.service is not enabled/, /control plane .* does not run/, /cannot switch yet: 4 problem/]) {
    assert.match(r.out, reason);
  }
  assert.deepStrictEqual(changed(s), []);
});

for (const [name, opts, reason] of [
  ['the kernel refuses the rules', { kernelRefuses: true }, /this kernel refuses the compiled firewall rules/],
  ['the rules cannot be compiled', { previewFails: true }, /could not compile its firewall rules: database is down/],
  ['an SSH port is missing from the rules', { rulesetPorts: '22' }, /would not open SSH port 2222: the switch would lock you out/],
  ['fail2ban cannot ban through nftables', { noNftActions: true }, /fail2ban here has no nftables actions/],
]) {
  test(`switch stops before any change when ${name}`, (t) => {
    const s = sandbox(t, opts);
    const r = s.run('switch');
    assert.strictEqual(r.code, 1);
    assert.match(r.out, reason);
    assert.match(r.out, /Nothing was changed/);
    assert.strictEqual(s.env(), s.originalEnv);
    assert.deepStrictEqual(changed(s), []);
    assert.strictEqual(s.timerArmed(), false);
  });
}

test('check warns about other containers but does not stop', (t) => {
  const s = sandbox(t, { otherContainers: 'dockgate-control-panel my-app' });
  const r = s.run('check');
  assert.strictEqual(r.code, 0, r.out);
  assert.match(r.out, /\[WARN\] other containers run here \(dockgate-control-panel,my-app\)/);
});

test('switch arms the way back first, switches, and waits for the confirmation', (t) => {
  const s = sandbox(t);
  const r = s.run('switch');
  assert.strictEqual(r.code, 0, r.out);
  assert.match(s.env(), /^FIREWALL_ENGINE=nft$/m);
  assert.strictEqual(s.env().replace('FIREWALL_ENGINE=nft\n', ''), s.originalEnv, 'nothing else in .env changed');
  // The order: timer, then the control plane, then fail2ban, then the
  // timer again with the full time for the confirmation. The first timer is
  // longer than the switch may take (wait 6 s here), so it cannot fire in
  // the middle of it.
  const steps = changed(s);
  assert.match(steps[0], /^systemd-run --unit=novusgate-fw-engine-rollback --on-active=306s .* bash .*fw-engine-rollback\.sh$/);
  assert.match(steps[1], /^docker compose -f server\/deployments\/docker\/docker-compose\.yml up -d control-plane$/);
  assert.strictEqual(steps[2], 'setup-firewall engine=nft plane=running');
  assert.match(steps[3], /^systemd-run --unit=novusgate-fw-engine-rollback --on-active=300s /);
  assert.strictEqual(steps.length, 4);
  // Still armed: only a confirmation keeps the switch.
  assert.strictEqual(s.timerArmed(), true);
  assert.deepStrictEqual(s.stateFiles(), ['fw-engine-rollback.sh', 'fw-engine.env']);
  assert.strictEqual(fs.readFileSync(s.statePath('fw-engine.env'), 'utf8'), s.originalEnv);
  assert.match(r.out, /returns to iptables by itself within 300 seconds/);
});

test('a server without FIREWALL_ENGINE in .env switches too', (t) => {
  const s = sandbox(t);
  assert.doesNotMatch(s.originalEnv, /FIREWALL_ENGINE/);
  assert.strictEqual(s.run('switch').code, 0);
  assert.match(s.env(), /^FIREWALL_ENGINE=nft$/m);
  const t2 = sandbox(t, { engine: 'iptables' });
  assert.strictEqual(t2.run('switch').code, 0);
  assert.strictEqual((t2.env().match(/FIREWALL_ENGINE/g) || []).length, 1);
});

// Whatever fails after the timer is armed, the server ends on iptables with
// its old .env, and the timer does not fire a second rollback later.
for (const [name, opts, reason] of [
  ['the control plane cannot be restarted', { composeFails: true }, /could not be restarted/],
  ['the host is not ready for nftables', { hostNotReady: true }, /did not take the firewall over/],
  ['the control plane says nothing', { silentPlane: true }, /no answer from the control plane within 6 seconds/],
  ['SSH is not open in the loaded rules', { livePorts: '22' }, /SSH port 2222 is not open in the new rules/],
  ['the rules are not saved for the next boot', { noPersist: true }, /would not come back after a reboot/],
  ['setup-firewall.sh fails in nftables mode', { setupFails: true }, /setup-firewall\.sh failed in nftables mode/],
  ['the fail2ban SSH jail is down afterwards', { jailDown: true }, /fail2ban SSH jail does not run after the switch/],
  ['the fail2ban SSH jail has no ban action afterwards', { noBanAction: true }, /has no ban action after the switch: it would ban nobody/],
]) {
  test(`switch goes back to iptables when ${name}`, (t) => {
    const s = sandbox(t, opts);
    const r = s.run('switch');
    assert.strictEqual(r.code, 1, r.out);
    assert.match(r.out, reason);
    assert.match(r.out, /back on the iptables engine/);
    assert.strictEqual(s.env(), s.originalEnv, '.env is as it was');
    assert.strictEqual(s.timerArmed(), false, 'the timer is stopped');
    assert.strictEqual(s.tableLoaded(), false, 'the nftables table is gone');
    assert.deepStrictEqual(s.stateFiles(), [], 'no rollback script or .env copy is left');
    // The way back: the control plane stops, then setup-firewall.sh with the old engine.
    const steps = changed(s);
    assert.strictEqual(steps[steps.length - 2], 'docker stop novusgate-control-plane');
    assert.match(steps[steps.length - 1], /^setup-firewall engine=(iptables)? plane=stopped$/);
  });
}

test('nothing is switched when the way back cannot be armed', (t) => {
  const s = sandbox(t, { timerFails: true });
  const r = s.run('switch');
  assert.strictEqual(r.code, 1);
  assert.match(r.out, /could not be armed, so nothing was changed/);
  assert.strictEqual(s.env(), s.originalEnv);
  assert.deepStrictEqual(s.stateFiles(), []);
  assert.deepStrictEqual(changed(s).filter((c) => !c.startsWith('systemd-run')), []);
});

test('confirm keeps the switch and removes the way back', (t) => {
  const s = sandbox(t);
  assert.strictEqual(s.run('switch').code, 0);
  const r = s.run('confirm');
  assert.strictEqual(r.code, 0, r.out);
  assert.match(r.out, /Confirmed/);
  assert.strictEqual(s.timerArmed(), false);
  assert.deepStrictEqual(s.stateFiles(), []);
  assert.match(s.env(), /^FIREWALL_ENGINE=nft$/m);
  // A second confirmation has nothing to do.
  assert.strictEqual(s.run('confirm').code, scripts.EXIT_NOTHING_TO_CONFIRM);
});

// Nobody confirms: the timer runs the rollback script, without this session.
test('the rollback script alone brings iptables back', (t) => {
  const s = sandbox(t);
  assert.strictEqual(s.run('switch').code, 0);
  const armed = s.timer();
  const rollback = armed.slice(armed.indexOf('bash ') + 5).trim();
  const r = spawnSync('bash', [rollback], { encoding: 'utf8', env: { PATH: `${path.dirname(s.statePath('x')).replace(/state$/, 'bin')}${path.delimiter}${process.env.PATH}` } });
  assert.strictEqual(r.status, 0, r.stdout + r.stderr);
  assert.strictEqual(s.env(), s.originalEnv);
  assert.strictEqual(s.tableLoaded(), false);
  const steps = changed(s);
  assert.strictEqual(steps[steps.length - 2], 'docker stop novusgate-control-plane');
  assert.match(steps[steps.length - 1], /^setup-firewall engine= plane=stopped$/);
  // The .env copy held secrets: it is gone.
  assert.ok(!fs.existsSync(s.statePath('fw-engine.env')));
  // Run a second time (the timer and a failing switch could both call it):
  // it does nothing.
  const before = s.calls().length;
  const twice = spawnSync('bash', [rollback], { encoding: 'utf8', env: { PATH: process.env.PATH } });
  assert.strictEqual(twice.status, 0);
  assert.match(twice.stdout, /nothing to undo/);
  assert.strictEqual(s.calls().length, before);
  assert.strictEqual(s.env(), s.originalEnv);
  // A confirmation that comes too late says so.
  fs.rmSync(path.join(path.dirname(s.statePath('x')), '..', 'timer'), { force: true });
  const late = s.run('confirm');
  assert.strictEqual(late.code, scripts.EXIT_NOTHING_TO_CONFIRM);
  assert.match(late.out, /the switch was undone already/);
});

test('a server already on nftables is left alone', (t) => {
  const s = sandbox(t, { engine: 'nft' });
  for (const phase of ['check', 'switch']) {
    const r = s.run(phase);
    assert.strictEqual(r.code, scripts.EXIT_ALREADY_NFT, r.out);
    assert.match(r.out, /already uses the nftables engine/);
  }
  assert.deepStrictEqual(changed(s), []);
});

test('a second switch waits while the first is not confirmed', (t) => {
  const s = sandbox(t);
  assert.strictEqual(s.run('switch').code, 0);
  // .env says nft and the table is loaded, so it reports "already": no second run.
  assert.strictEqual(s.run('switch').code, scripts.EXIT_ALREADY_NFT);
  assert.strictEqual(s.timerArmed(), true);
});
