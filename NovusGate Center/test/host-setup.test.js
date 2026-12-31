const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const scripts = require('../lib/scripts');

// scripts/host-setup.sh sets up what a server needs besides NovusGate:
// automatic security updates, time sync and the Docker log limit. It runs
// here against stand-ins for apt, systemd, the clock and Docker that keep
// their state in files, so every path can be walked: what the check finds,
// each set-up, each failure and each way back. The same script was run
// against real apt (Debian 12, Ubuntu 22.04 and 24.04) and a real Docker
// daemon; docs/runbooks/host-setup.md has those results.

const unix = (p) => p.replace(/\\/g, '/');
const NOVUSGATE = ['novusgate-control-plane', 'novusgate-postgres', 'novusgate-web'];

// sandbox builds a server that was installed earlier: NovusGate runs, none
// of the three is set up. opts turn single things another way.
function sandbox(t, opts = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'ng-hs-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const S = unix(root);
  const bin = path.join(root, 'bin');
  for (const d of ['bin', 'apt.d', 'docker', 'containers', 'logs', 'opt']) fs.mkdirSync(path.join(root, d), { recursive: true });
  const put = (name, text) => fs.writeFileSync(path.join(root, name), text);
  const stub = (name, body) => fs.writeFileSync(path.join(bin, name), `#!/bin/bash\nS="${S}"\necho "${name} $*" >> "$S/calls.log"\n${body}\n`, { mode: 0o755 });

  // The host as it starts.
  const timers = opts.timers ?? 'enabled running';
  put('unit-apt-daily.timer', timers);
  put('unit-apt-daily-upgrade.timer', opts.upgradeTimer ?? timers);
  if (opts.timeService) {
    put(`unit-${opts.timeService}`, 'enabled running');
    put('synced', 'yes');
  }
  if (opts.timesyncdInstalled !== false) put('pkg-systemd-timesyncd', '');
  put('docker-state', opts.dockerDown ? 'down' : 'up');
  put('driver', opts.driver ?? 'json-file');
  put('loaded-limit', opts.loadedLimit ?? '');
  for (const name of [...NOVUSGATE, 'other-app']) {
    put(`containers/${name}`, `json-file|${opts.loadedLimit ?? ''}\n`);
    put(`logs/${name}.log`, 'x'.repeat(2048));
  }
  if (opts.daemonJson !== undefined) put('docker/daemon.json', opts.daemonJson);
  for (const [name, text] of Object.entries(opts.aptFiles || {})) put(`apt.d/${name}`, text);
  if (opts.packageInstalled) {
    put('pkg-unattended-upgrades', '');
    put('apt.d/20auto-upgrades', 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n');
    put('apt.d/50unattended-upgrades', 'Unattended-Upgrade::Allowed-Origins:: "distro:stable-security";\n');
  }
  if (opts.rebootWaits) put('reboot-required', '');

  // apt-config dump [NAME]: the value of the file read last wins, as in apt.
  stub('apt-config', `
[ "$1" = dump ] || exit 0
cat "$S"/apt.d/* 2> /dev/null | awk -v want="$2" '
  /^[A-Za-z]/ { key = $1; val = $0; sub(/^[^ ]+ /, "", val); if (!(key in last)) order[++n] = key; last[key] = val }
  END { for (i = 1; i <= n; i++) if (want == "" || order[i] == want) print order[i] " " last[order[i]] }'`);
  stub('dpkg-query', `[ -f "$S/pkg-\${@: -1}" ] && printf 'install ok installed'`);
  stub('apt-get', `
case "$*" in
  *"install -y unattended-upgrades"*)
    ${opts.aptFails ? 'echo "E: Unable to locate package unattended-upgrades"; exit 100' : ''}
    touch "$S/pkg-unattended-upgrades"
    ${opts.packageWritesNothing ? '' : `printf 'APT::Periodic::Update-Package-Lists "1";\\nAPT::Periodic::Unattended-Upgrade "1";\\n' > "$S/apt.d/20auto-upgrades"`}
    ${opts.noOrigins ? '' : `echo 'Unattended-Upgrade::Allowed-Origins:: "distro:stable-security";' > "$S/apt.d/50unattended-upgrades"`};;
  *"install -y systemd-timesyncd"*) touch "$S/pkg-systemd-timesyncd";;
esac`);
  // systemctl: a unit file holds "enabled", "running", "masked" or nothing.
  // "restart docker" makes Docker load what daemon.json says now.
  stub('systemctl', `
unit() { cat "$S/unit-$1" 2> /dev/null; }
case "$1" in
  is-enabled)
    case "$(unit "$2")" in
      *masked*) echo masked; exit 1;;
      *enabled*) echo enabled;;
      *) if [ -f "$S/unit-$2" ]; then echo disabled; exit 1; else echo not-found; exit 4; fi;;
    esac;;
  is-active) case "$(unit "$2")" in *running*) echo active;; *) echo inactive; exit 3;; esac;;
  enable)
    shift; [ "$1" = --now ] && shift
    for u in "$@"; do
      case "$(unit "$u")" in *masked*) exit 1;; esac
      echo "enabled running" > "$S/unit-$u"
    done;;
  restart)
    limit="$(python3 -c 'import json,sys; print((json.load(open(sys.argv[1])).get("log-opts") or {}).get("max-size", ""))' "$S/docker/daemon.json" 2> /dev/null)"
    if [ -n "$limit" ] && [ "${opts.dockerRefusesLimit ? 1 : 0}" = 1 ]; then echo down > "$S/docker-state"; exit 1; fi
    if [ "${opts.dockerDiesOnRestart ? 1 : 0}" = 1 ]; then echo down > "$S/docker-state"; exit 1; fi
    echo "$limit" > "$S/loaded-limit"
    echo up > "$S/docker-state";;
esac`);
  stub('timedatectl', `
case "$*" in
  "show -p NTPSynchronized --value") cat "$S/synced" 2> /dev/null || echo no;;
  "show -p CanNTP --value") [ -f "$S/pkg-systemd-timesyncd" ] && echo yes || echo no;;
  "set-ntp true")
    [ -f "$S/pkg-systemd-timesyncd" ] || { echo "Failed to set ntp: NTP not supported"; exit 1; }
    ${opts.container ? 'exit 0' : `echo "enabled running" > "$S/unit-systemd-timesyncd"; ${opts.neverSyncs ? '' : 'echo yes > "$S/synced"'}`};;
esac`);
  stub('systemd-detect-virt', opts.container ? 'echo lxc' : 'echo none; exit 1');
  // docker: a container file holds "<log driver>|<max-size>". "compose up
  // --force-recreate" creates the NovusGate containers again with what
  // Docker has loaded.
  stub('docker', `
case "$1" in
  info)
    [ "$(cat "$S/docker-state")" = up ] || exit 1
    if [ "$2" = -f ]; then cat "$S/driver"; fi;;
  ps) ls "$S/containers";;
  inspect)
    name="\${@: -1}"
    case "$3" in
      *LogConfig.Type*) cat "$S/containers/$name";;
      *LogPath*) echo "$S/logs/$name.log";;
      *State.Running*) if [ "$name" = "${opts.containerStaysDown || ''}" ]; then echo false; else echo true; fi;;
    esac;;
  compose)
    [ "$2" = version ] && exit 0
    ${opts.composeFails ? 'echo "no configuration file provided: not found"; exit 1' : ''}
    for f in "$S"/containers/novusgate-*; do
      if [ "$(cat "$S/driver")" = json-file ]; then echo "json-file|$(cat "$S/loaded-limit")" > "$f"; else echo "$(cat "$S/driver")|" > "$f"; fi
    done;;
esac`);
  stub('dockerd', `
case "$*" in
  --help) echo "${opts.oldDocker ? 'Usage: dockerd [OPTIONS]' : '      --validate    Validate daemon configuration and exit'}";;
  *--validate*) ${opts.dockerRejectsFile ? 'echo "unable to configure the Docker daemon: the following directives are specified both as a flag and in the configuration file: log-opts"; exit 1' : 'echo "configuration OK"'};;
esac`);
  stub('pidof', 'exit 1');
  stub('sleep', '');

  const script = path.join(root, 'host-setup-run.sh');
  fs.writeFileSync(script, scripts.HOST_SETUP_SCRIPT);
  const env = {
    PATH: `${bin}${path.delimiter}${process.env.PATH}`,
    APT_DROPIN: `${S}/apt.d/52novusgate-auto-upgrades`,
    DOCKER_DAEMON_JSON: `${S}/docker/daemon.json`,
    REBOOT_REQUIRED: `${S}/reboot-required`,
    HS_INSTALL_DIR: `${S}/opt`,
    TIME_WAIT: '6',
    DOCKER_WAIT: '4',
  };
  const run = (...args) => {
    const r = spawnSync('bash', [script, ...args], { encoding: 'utf8', env });
    return { code: r.status, out: r.stdout + r.stderr };
  };
  const read = (name) => (fs.existsSync(path.join(root, name)) ? fs.readFileSync(path.join(root, name), 'utf8') : null);
  const calls = () => (read('calls.log') || '').trim().split('\n');
  return {
    root,
    script,
    env,
    run,
    read,
    calls,
    // What changed the server, in order.
    changes: () => calls().filter((c) => /^(apt-get .*install|systemctl (enable|restart)|timedatectl set-ntp|docker compose .* up)/.test(c)),
    daemonJson: () => (read('docker/daemon.json') === null ? null : JSON.parse(read('docker/daemon.json'))),
    container: (name) => read(`containers/${name}`).trim(),
  };
}

const stateOf = (out) => (out.match(/^\[STATE\] (.*)$/m) || [])[1];

test('the script renders without a placeholder left and is valid bash', () => {
  assert.doesNotMatch(scripts.HOST_SETUP_SCRIPT, /@@/);
  const r = spawnSync('bash', ['-n'], { input: scripts.HOST_SETUP_SCRIPT, encoding: 'utf8' });
  assert.strictEqual(r.status, 0, r.stderr);
});

test('without a known action the script only prints its usage', (t) => {
  const s = sandbox(t);
  for (const args of [[], ['nonsense'], ['apply']]) {
    const r = s.run(...args);
    assert.strictEqual(r.code, 2, r.out);
    assert.match(r.out, /usage:/);
  }
  assert.deepStrictEqual(s.changes(), []);
});

test('check says what is missing, with every reason, and changes nothing', (t) => {
  const s = sandbox(t);
  const r = s.run('check');
  assert.strictEqual(r.code, scripts.EXIT_SETUP_MISSING, r.out);
  assert.strictEqual(stateOf(r.out), 'updates=missing time=missing docker-logs=missing');
  assert.match(r.out, /\[MISSING\] Security updates: not automatic/);
  assert.match(r.out, /- the unattended-upgrades package is not installed/);
  assert.match(r.out, /- updates are not installed \(APT::Periodic::Unattended-Upgrade is off\)/);
  assert.match(r.out, /\[MISSING\] Time: no time service runs/);
  assert.match(r.out, /\[MISSING\] Docker log limit/);
  assert.match(r.out, /- new containers get no limit/);
  for (const name of NOVUSGATE) assert.match(r.out, new RegExp(`- ${name} has no limit; its log is \\S+ now`));
  assert.doesNotMatch(r.out, /other-app has no limit/, 'only NovusGate containers are its business');
  assert.deepStrictEqual(s.changes(), []);
  assert.strictEqual(s.daemonJson(), null);
  assert.strictEqual(s.read('apt.d/52novusgate-auto-upgrades'), null);
});

test('apply sets up all three, verifies them, and a second run changes nothing', (t) => {
  const s = sandbox(t);
  const r = s.run('apply', 'updates,time,docker-logs');
  assert.strictEqual(r.code, 0, r.out);
  assert.strictEqual(stateOf(r.out), 'updates=ok time=ok docker-logs=ok');
  assert.match(r.out, /\[OK\] Done: everything asked for is set up and verified\./);
  // The package switched the updates on by itself: no file of ours is needed.
  assert.strictEqual(s.read('apt.d/52novusgate-auto-upgrades'), null);
  assert.deepStrictEqual(s.daemonJson(), { 'log-opts': { 'max-size': '10m', 'max-file': '3' } });
  for (const name of NOVUSGATE) assert.strictEqual(s.container(name), 'json-file|10m');
  assert.strictEqual(s.container('other-app'), 'json-file|', 'other containers are not created again');
  assert.match(r.out, /Other containers .* keep an unlimited log until they are created again: other-app/);
  const first = s.changes();
  assert.strictEqual(first.filter((c) => c === 'systemctl restart docker').length, 1);
  assert.strictEqual(first.filter((c) => c.startsWith('docker compose')).length, 1);

  const again = s.run('apply', 'updates,time,docker-logs');
  assert.strictEqual(again.code, 0, again.out);
  assert.deepStrictEqual(s.changes(), first, 'what is set up already is left alone');

  const check = s.run('check');
  assert.strictEqual(check.code, 0, check.out);
  assert.match(check.out, /\[OK\] Everything is set up\./);
});

test('apply touches only what it was asked for, and still reports all three', (t) => {
  const s = sandbox(t);
  const r = s.run('apply', 'time');
  assert.strictEqual(r.code, 0, r.out);
  assert.strictEqual(stateOf(r.out), 'updates=missing time=ok docker-logs=missing');
  assert.deepStrictEqual(s.changes(), ['timedatectl set-ntp true']);
  assert.strictEqual(s.daemonJson(), null);
});

test('an unknown component is an error', (t) => {
  const s = sandbox(t);
  const r = s.run('apply', 'time,reboot');
  assert.strictEqual(r.code, 1, r.out);
  assert.match(r.out, /\[ERROR\] unknown component: reboot/);
  assert.match(stateOf(r.out), /time=ok/, 'the known one was still set up');
});

// ---------- updates ----------

test('updates: our file is written only when apt would still leave them off', (t) => {
  const s = sandbox(t, { packageWritesNothing: true });
  const r = s.run('apply', 'updates');
  assert.strictEqual(r.code, 0, r.out);
  const file = s.read('apt.d/52novusgate-auto-upgrades');
  assert.match(file, /^APT::Periodic::Update-Package-Lists "1";$/m);
  assert.match(file, /^APT::Periodic::Unattended-Upgrade "1";$/m);
  assert.doesNotMatch(file, /APT::Periodic::Enable/, 'nothing switched the periodic jobs off');
  assert.match(file, /^\/\/ NovusGate/, 'the file says who wrote it');
});

test('updates: periodic jobs switched off in an earlier file are switched on again', (t) => {
  const s = sandbox(t, { aptFiles: { '10periodic': 'APT::Periodic::Enable "0";\n' } });
  assert.match(s.run('check').out, /apt's periodic jobs are switched off \(APT::Periodic::Enable is 0\)/);
  const r = s.run('apply', 'updates');
  assert.strictEqual(r.code, 0, r.out);
  assert.match(s.read('apt.d/52novusgate-auto-upgrades'), /^APT::Periodic::Enable "1";$/m);
});

test('updates: a file apt reads later wins, and the error names it', (t) => {
  const s = sandbox(t, { aptFiles: { '99local': 'APT::Periodic::Unattended-Upgrade "0";\n' } });
  const r = s.run('apply', 'updates');
  assert.strictEqual(r.code, 1, r.out);
  assert.match(r.out, /\[ERROR\] Security updates: they are still not automatic/);
  assert.match(r.out, /A file that apt reads later wins, and this one switches them off: \S*99local/);
  assert.match(stateOf(r.out), /^updates=missing /);
});

test('updates: stopped timers are started, a masked one is reported', (t) => {
  const stopped = sandbox(t, { timers: '' });
  assert.match(stopped.run('check').out, /- the apt-daily\.timer timer is disabled/);
  const r = stopped.run('apply', 'updates');
  assert.strictEqual(r.code, 0, r.out);
  assert.ok(stopped.changes().includes('systemctl enable --now apt-daily.timer'));
  assert.ok(stopped.changes().includes('systemctl enable --now apt-daily-upgrade.timer'));

  const masked = sandbox(t, { upgradeTimer: 'masked' });
  const m = masked.run('apply', 'updates');
  assert.strictEqual(m.code, 1, m.out);
  assert.match(m.out, /- the apt-daily-upgrade\.timer timer is masked/);
});

test('updates: a failed package install is reported with what apt said', (t) => {
  const s = sandbox(t, { aptFails: true });
  const r = s.run('apply', 'updates');
  assert.strictEqual(r.code, 1, r.out);
  assert.match(r.out, /unattended-upgrades could not be installed: .*Unable to locate package/);
});

test('updates: an installed package without any allowed source is not enough', (t) => {
  const s = sandbox(t, { noOrigins: true });
  const r = s.run('apply', 'updates');
  assert.strictEqual(r.code, 1, r.out);
  assert.match(r.out, /- no update source is allowed/);
});

test('updates: a waiting reboot and automatic reboots are said, never changed', (t) => {
  const s = sandbox(t, { packageInstalled: true, rebootWaits: true, aptFiles: { '60reboot': 'Unattended-Upgrade::Automatic-Reboot "true";\n' } });
  const r = s.run('check');
  assert.match(r.out, /\[OK\] Security updates/);
  assert.match(r.out, /\[WARN\] A reboot is waiting/);
  assert.match(r.out, /\[WARN\] This server is set to reboot by itself after updates/);
  assert.deepStrictEqual(s.changes(), []);
});

// ---------- time ----------

test('time: a service that runs and is synchronized is left alone, whichever it is', (t) => {
  const s = sandbox(t, { timeService: 'chrony' });
  const r = s.run('apply', 'time');
  assert.strictEqual(r.code, 0, r.out);
  assert.match(r.out, /\[OK\] Time: the clock is kept right by chrony/);
  assert.deepStrictEqual(s.changes(), []);
});

test('time: without any time service installed, systemd-timesyncd is installed first', (t) => {
  const s = sandbox(t, { timesyncdInstalled: false });
  const r = s.run('apply', 'time');
  assert.strictEqual(r.code, 0, r.out);
  const changes = s.changes();
  assert.match(changes[0], /^apt-get .*install -y systemd-timesyncd$/);
  assert.strictEqual(changes[1], 'timedatectl set-ntp true');
  assert.match(stateOf(r.out), /time=ok/);
});

test('time: a service that runs but never synchronizes is not called set up', (t) => {
  const s = sandbox(t, { neverSyncs: true });
  const r = s.run('apply', 'time');
  assert.strictEqual(r.code, 1, r.out);
  assert.match(r.out, /\[ERROR\] Time: systemd-timesyncd runs, but the clock is still not synchronized after 6 seconds/);
  assert.match(r.out, /UDP port 123/);
  assert.match(stateOf(r.out), /time=waiting/);
  assert.match(s.run('check').out, /\[MISSING\] Time: systemd-timesyncd runs, but the clock is not synchronized yet/);
});

test('time: in a container the clock is the host\'s; that is said and is no failure', (t) => {
  const s = sandbox(t, { container: true });
  const r = s.run('apply', 'time');
  assert.strictEqual(r.code, 0, r.out);
  assert.match(r.out, /\[WARN\] Time: this server is a container \(lxc\)/);
  assert.match(stateOf(r.out), /time=na/);
});

// ---------- docker-logs ----------

test('docker-logs: other settings in daemon.json stay, and the old file is kept', (t) => {
  const before = '{"debug": false, "max-concurrent-downloads": 2}';
  const s = sandbox(t, { daemonJson: before });
  const r = s.run('apply', 'docker-logs');
  assert.strictEqual(r.code, 0, r.out);
  assert.deepStrictEqual(s.daemonJson(), { debug: false, 'max-concurrent-downloads': 2, 'log-opts': { 'max-size': '10m', 'max-file': '3' } });
  assert.strictEqual(s.read('docker/daemon.json.novusgate.bak'), before);
});

test('docker-logs: a limit the admin chose is kept as it is', (t) => {
  const s = sandbox(t, { daemonJson: '{"log-opts": {"max-size": "50m"}}', loadedLimit: '50m' });
  const r = s.run('apply', 'docker-logs');
  assert.strictEqual(r.code, 0, r.out);
  assert.match(r.out, /at most 50m per log file/);
  assert.deepStrictEqual(s.daemonJson(), { 'log-opts': { 'max-size': '50m' } });
  assert.deepStrictEqual(s.changes(), []);
});

test('docker-logs: a daemon.json that is not JSON is refused untouched', (t) => {
  const s = sandbox(t, { daemonJson: '{ "debug": ' });
  assert.match(s.run('check').out, /daemon\.json cannot be read as JSON/);
  const r = s.run('apply', 'docker-logs');
  assert.strictEqual(r.code, 1, r.out);
  assert.match(r.out, /is not valid JSON, or its log-opts have another form\. Nothing was changed\./);
  assert.strictEqual(s.read('docker/daemon.json'), '{ "debug": ');
  assert.strictEqual(s.read('docker/daemon.json.novusgate.bak'), null);
  assert.deepStrictEqual(s.changes(), []);
});

test('docker-logs: settings Docker itself refuses are taken back before any restart', (t) => {
  const s = sandbox(t, { dockerRejectsFile: true });
  const r = s.run('apply', 'docker-logs');
  assert.strictEqual(r.code, 1, r.out);
  assert.match(r.out, /Docker refuses the new settings, so nothing was changed: .*both as a flag and in the configuration file/);
  assert.strictEqual(s.daemonJson(), null, 'the file that was not there is gone again');
  assert.deepStrictEqual(s.changes(), []);
});

test('docker-logs: when Docker does not start with the limit, the old settings come back', (t) => {
  const before = '{"max-concurrent-downloads": 2}';
  const s = sandbox(t, { daemonJson: before, dockerRefusesLimit: true });
  const r = s.run('apply', 'docker-logs');
  assert.strictEqual(r.code, 1, r.out);
  assert.match(r.out, /Docker did not come back with the new settings\. Putting the old ones back/);
  assert.match(r.out, /Docker runs again with its old settings; the limit was not set/);
  assert.strictEqual(s.read('docker/daemon.json'), before);
  assert.strictEqual(s.read('docker-state').trim(), 'up');
  assert.deepStrictEqual(s.changes(), ['systemctl restart docker', 'systemctl restart docker']);
  for (const name of NOVUSGATE) assert.strictEqual(s.container(name), 'json-file|', 'no container was created again');
});

test('docker-logs: a Docker that does not start with its old settings either is said plainly', (t) => {
  const s = sandbox(t, { dockerDiesOnRestart: true });
  const r = s.run('apply', 'docker-logs');
  assert.strictEqual(r.code, 1, r.out);
  assert.match(r.out, /Docker does not start with its old settings either/);
  assert.strictEqual(s.daemonJson(), null, 'the old state of the file is back');
});

test('docker-logs: a limit that is written but was never loaded gets its restart', (t) => {
  const s = sandbox(t, { daemonJson: '{"log-opts": {"max-size": "20m", "max-file": "2"}}' });
  const check = s.run('check');
  assert.doesNotMatch(check.out, /new containers get no limit/);
  assert.match(check.out, /novusgate-web has no limit/);
  const r = s.run('apply', 'docker-logs');
  assert.strictEqual(r.code, 0, r.out);
  assert.match(r.out, /Docker has not loaded the limit .* yet; restarting Docker/);
  for (const name of NOVUSGATE) assert.strictEqual(s.container(name), 'json-file|20m');
  assert.strictEqual(s.changes().filter((c) => c === 'systemctl restart docker').length, 1);
});

test('docker-logs: another log driver is not changed; old containers are only created again', (t) => {
  const s = sandbox(t, { driver: 'local' });
  const r = s.run('apply', 'docker-logs');
  assert.strictEqual(r.code, 0, r.out);
  assert.match(r.out, /Docker logs through 'local' here, which is not changed/);
  assert.strictEqual(s.daemonJson(), null);
  assert.deepStrictEqual(s.changes().filter((c) => c.startsWith('systemctl')), []);
  for (const name of NOVUSGATE) assert.strictEqual(s.container(name), 'local|');
});

test('docker-logs: nothing is written while Docker does not answer', (t) => {
  const s = sandbox(t, { dockerDown: true });
  assert.match(s.run('check').out, /- Docker does not answer/);
  const r = s.run('apply', 'docker-logs');
  assert.strictEqual(r.code, 1, r.out);
  assert.match(r.out, /Docker does not answer, so nothing was changed/);
  assert.strictEqual(s.daemonJson(), null);
});

test('docker-logs: containers that cannot be created again, or do not run after it, fail the set-up', (t) => {
  const broken = sandbox(t, { composeFails: true });
  const b = broken.run('apply', 'docker-logs');
  assert.strictEqual(b.code, 1, b.out);
  assert.match(b.out, /the NovusGate containers could not be created again .*no configuration file provided/);

  const down = sandbox(t, { containerStaysDown: 'novusgate-web' });
  const d = down.run('apply', 'docker-logs');
  assert.strictEqual(d.code, 1, d.out);
  assert.match(d.out, /these containers do not run after they were created again: novusgate-web/);
});

test('docker-logs: a Docker too old to check its own settings still gets the limit', (t) => {
  const s = sandbox(t, { oldDocker: true });
  const r = s.run('apply', 'docker-logs');
  assert.strictEqual(r.code, 0, r.out);
  assert.ok(!s.calls().some((c) => c.includes('--validate')), 'dockerd --validate is not called');
});

// ---------- the installer ----------

// The installer does not carry the functions: the Center uploads the script
// as a file and the installer runs it.
const UPLOADED = '/tmp/novusgate-host-setup-0123456789ab.sh';
const installWith = (hostSetupPath) => scripts.GENERATE_INSTALL_SCRIPT({ hostSetupPath });
// hostSetupStep cuts the installer's host setup step out, to run it alone.
function hostSetupStep(install) {
  const from = install.indexOf('log_info "Setting up the host');
  const to = install.indexOf('# Generate Keys', from);
  assert.ok(from > 0 && to > from);
  return install.slice(from, to);
}
const STEP_HEAD = 'set -e\nlog_info() { echo "[INFO] $1"; }\nlog_warn() { echo "[WARN] $1"; }\n';

test('the installer runs the uploaded script before its umask and removes it in every case', () => {
  const install = installWith(UPLOADED);
  assert.ok(!install.includes('host_setup_apply() {'), 'the functions travel as a file, not inside the install script');
  assert.match(install, new RegExp(`^HOST_SETUP_SCRIPT='${UPLOADED}'$`, 'm'));
  const call = install.indexOf('bash "$HOST_SETUP_SCRIPT" apply updates,time,docker-logs || log_warn');
  assert.ok(call > 0, 'install must run the script, and go on when it fails');
  assert.ok(call > install.indexOf('apt_get install -y fail2ban'), 'after the packages: fail2ban brings python3');
  assert.ok(call < install.indexOf('umask 077'), 'before the umask: the files it writes are world-readable settings');
  assert.ok(call < install.indexOf('up -d --build'), 'before the containers: they are created with the limit');
  const trap = install.indexOf(`trap 'if [ -n "$HOST_SETUP_SCRIPT" ]; then rm -f "$HOST_SETUP_SCRIPT"; fi' EXIT`);
  assert.ok(trap > 0 && trap < install.indexOf('exit 3') && trap < install.indexOf('preflight ||'), 'also when the install stops early');
});

test('a host setup that fails does not stop the install', (t) => {
  // The installer's own lines, under its "set -e", on a host where every
  // component fails.
  const s = sandbox(t, { aptFails: true, neverSyncs: true, dockerDown: true });
  const script = `${STEP_HEAD}HOST_SETUP_SCRIPT='${unix(s.script)}'\n${hostSetupStep(installWith(UPLOADED))}echo "INSTALL GOES ON"\n`;
  const r = spawnSync('bash', ['-c', script], { encoding: 'utf8', env: s.env });
  assert.strictEqual(r.status, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /\[STATE\] updates=missing time=waiting docker-logs=missing\n/);
  assert.match(r.stdout, /\[WARN\] Some host setup is missing .*Center > Server setup can try again\.\nINSTALL GOES ON/);
});

test('an install without the uploaded script says that the step was skipped', (t) => {
  const s = sandbox(t);
  for (const install of [installWith(''), installWith(`${unix(s.root)}/not-uploaded.sh`)]) {
    const head = install.match(/^HOST_SETUP_SCRIPT=.*$/m)[0];
    const r = spawnSync('bash', ['-c', `${STEP_HEAD}${head}\n${hostSetupStep(install)}echo "INSTALL GOES ON"\n`], { encoding: 'utf8', env: s.env });
    assert.strictEqual(r.status, 0, r.stdout + r.stderr);
    assert.match(r.stdout, /\[WARN\] The host setup script was not uploaded, so this step is skipped\. Center > Server setup does it\.\nINSTALL GOES ON/);
  }
  assert.deepStrictEqual(s.changes(), []);
});

// The Center sends these scripts as one SSH command each. A server has to
// take a packet of 32768 bytes; more is its own choice (measured: ssh2's
// server refuses an exec of 36 KB with "Unable to exec").
test('every script sent as one SSH command stays below 32 KiB', () => {
  const long = { adminPassword: 'x'.repeat(200), dbPassword: 'y'.repeat(200), vpnDomain: 'vpn.example.com', hostSetupPath: UPLOADED };
  const sent = {
    install: scripts.GENERATE_INSTALL_SCRIPT(long),
    reinstall: scripts.GENERATE_REINSTALL_SCRIPT(long),
    update: scripts.UPDATE_SCRIPT,
    uninstall: scripts.UNINSTALL_SCRIPT,
    migrate: scripts.DATABASE_MIGRATE_SCRIPT,
  };
  for (const [name, script] of Object.entries(sent)) {
    assert.ok(Buffer.byteLength(script) < 32 * 1024, `${name}: ${Buffer.byteLength(script)} bytes`);
  }
});
