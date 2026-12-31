const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const scripts = require('../lib/scripts');
const { joinCommand } = require('../lib/join');
const {
  validContainerName,
  validImageRef,
  validVolumeName,
  validJailName,
  validBannedAddress,
} = require('../lib/validate');
const { sampleConfig } = require('./helpers');

// Audit 2026-10-15: findings of the Center review against the current hub.

// Join VPN on the hub itself would overwrite the hub's own wg0.conf (the
// admin VPN): the command refuses before it runs the node script.
test('joinCommand refuses to run on a NovusGate hub', () => {
  const cmd = joinCommand('/tmp/novusgate-join-ab12.sh');
  const guard = cmd.indexOf('[ -d /opt/NovusGate ]');
  assert.ok(guard >= 0 && guard < cmd.indexOf("bash '/tmp/novusgate-join-ab12.sh'"), cmd);
  assert.match(cmd, /rm -f '\/tmp\/novusgate-join-ab12\.sh'; exit 3/, 'the token file is removed on refusal too');
  assert.strictEqual(spawnSync('bash', ['-n', '-c', cmd]).status, 0, 'valid shell');
});

// Container names reach a shell over SSH: only docker's own name syntax.
test('validContainerName accepts docker names only', () => {
  for (const ok of ['novusgate-control-plane', 'novusgate_web.1', 'a1']) {
    assert.ok(validContainerName(ok), ok);
  }
  for (const bad of ['', undefined, 'x; rm -rf /', '$(id)', '`id`', '-f', 'a b', 'a|b', 'x'.repeat(200)]) {
    assert.ok(!validContainerName(bad), String(bad));
  }
});

test('the docker routes check the container name', () => {
  const server = fs.readFileSync(path.join(__dirname, '..', 'server.js'), 'utf8');
  for (const route of ["app.get('/api/servers/:id/docker/logs/stream'", "app.post('/api/servers/:id/docker/:action'"]) {
    const body = server.slice(server.indexOf(route), server.indexOf('\n});', server.indexOf(route)));
    assert.match(body, /validContainerName\(container\)/, route);
  }
});

// Image and volume names reach a shell over SSH too (docker rmi, volume rm).
test('validImageRef accepts image names, tags, digests and ids only', () => {
  for (const ok of [
    'postgres:16-alpine',
    'docker-control-plane:latest',
    'ghcr.io/org/app_x:v1.2',
    'localhost:5000/team/app:latest',
    '0123456789ab',
    `sha256:${'a'.repeat(64)}`,
    `alpine@sha256:${'b'.repeat(64)}`,
  ]) {
    assert.ok(validImageRef(ok), ok);
  }
  for (const bad of ['', undefined, ['a'], 'x; id', 'x$(id)', '`id`', '-f', '--help', 'a b', 'a|b', 'a&b', 'a\nid', 'app:<none>', "a'b", 'x'.repeat(600)]) {
    assert.ok(!validImageRef(bad), String(bad));
  }
});

test('validVolumeName accepts docker names only', () => {
  for (const ok of ['docker_pgdata', 'data.1', 'c'.repeat(64)]) {
    assert.ok(validVolumeName(ok), ok);
  }
  for (const bad of ['', undefined, 'x; id', '$(id)', '-f', 'a b', 'a/b', 'a\nid', 'x'.repeat(300)]) {
    assert.ok(!validVolumeName(bad), String(bad));
  }
});

test('validJailName and validBannedAddress accept what Fail2ban reports only', () => {
  for (const ok of ['sshd', 'recidive', 'nginx-http-auth']) assert.ok(validJailName(ok), ok);
  for (const bad of ['', undefined, 'sshd; id', '$(id)', '-x', 'a b', 'a\nid']) assert.ok(!validJailName(bad), String(bad));
  for (const ok of ['192.0.2.1', '2001:db8::1', '192.0.2.0/24', '2001:db8::/32']) assert.ok(validBannedAddress(ok), ok);
  for (const bad of ['', undefined, '192.0.2.1; id', '192.0.2.1/33', '192.0.2.1/', '192.0.2.1/24/1', '2001:db8::/129', 'fe80::1%eth0', 'host', '$(id)']) {
    assert.ok(!validBannedAddress(bad), String(bad));
  }
});

test('the image and volume routes check the name before the shell gets it', () => {
  const server = fs.readFileSync(path.join(__dirname, '..', 'server.js'), 'utf8').replace(/\r\n/g, '\n');
  for (const [route, check, command] of [
    ["app.delete('/api/servers/:id/images/:name'", 'validImageRef(name)', '`docker rmi -f ${name}`'],
    ["app.delete('/api/servers/:id/volumes/:name'", 'validVolumeName(name)', '`docker volume rm -f ${name}`'],
  ]) {
    const start = server.indexOf(route);
    const body = server.slice(start, server.indexOf('\n});', start));
    const checked = body.indexOf(check);
    assert.ok(checked >= 0, `${route}: no check`);
    assert.ok(body.indexOf(command) > checked, `${route}: the command uses the checked name`);
  }
});

// Prune runs "docker image prune -a": every image no container uses, on the
// whole server. The question must not promise dangling images only.
test('the prune question says what prune deletes', () => {
  const server = fs.readFileSync(path.join(__dirname, '..', 'server.js'), 'utf8');
  const page = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
  assert.match(server, /docker image prune -af/);
  const fn = page.slice(page.indexOf('async function pruneImages()'));
  const question = fn.slice(0, fn.indexOf('return;'));
  assert.doesNotMatch(question, /dangling/i);
  assert.match(question, /every image that no container uses/i);
  assert.match(question, /whole server/i);
});

// The Server page (P10a) leaves a managed sysctl file and maybe an armed
// rollback timer; uninstall removes both.
test('uninstall removes the P10a kernel settings', () => {
  const s = scripts.UNINSTALL_SCRIPT;
  assert.match(s, /systemctl stop novusgate-sysctl-rollback\.timer/);
  assert.match(s, /rm -f \/etc\/sysctl\.d\/90-novusgate\.conf/);
  assert.ok(s.indexOf('novusgate-sysctl-rollback.timer') < s.indexOf('rm -rf /etc/novusgate /var/lib/novusgate'),
    'the timer stops before its script is deleted');
});

test('install prints the https panel address and keeps VPN_IP for the credentials view', () => {
  const s = scripts.GENERATE_INSTALL_SCRIPT(sampleConfig);
  assert.match(s, /Admin Dashboard: https:\/\/\$VPN_IP:3007/);
  const env = s.slice(s.indexOf('docker/.env"'), s.indexOf('\nEOF', s.indexOf('docker/.env"')));
  assert.match(env, /^VPN_IP=\$VPN_IP$/m);
});

// A minimal Debian 12 has no curl: "curl | sh" without pipefail installed
// nothing and went on.
test('install has curl before it fetches Docker and fails when the fetch fails', () => {
  const s = scripts.GENERATE_INSTALL_SCRIPT(sampleConfig);
  assert.doesNotMatch(s, /curl -fsSL https:\/\/get\.docker\.com \| sh/);
  const ensure = s.indexOf('command -v curl');
  assert.ok(ensure >= 0 && ensure < s.indexOf('get.docker.com'), 'curl is installed first');
  assert.match(s, /curl -fsSL https:\/\/get\.docker\.com -o "\$DOCKER_SH"/);
});

// Debian 12 logs to the journal only: no /var/log/auth.log, so a logpath
// jail kept fail2ban from starting.
test('install and reinstall read sshd from the journal when there is no auth.log', () => {
  for (const s of [scripts.GENERATE_INSTALL_SCRIPT(sampleConfig), scripts.GENERATE_REINSTALL_SCRIPT(sampleConfig)]) {
    assert.doesNotMatch(s, /^logpath = \/var\/log\/auth\.log$/m, 'no fixed logpath');
    assert.match(s, /SSHD_SOURCE="backend = systemd"/);
    assert.match(s, /python3-systemd/);
    const fn = s.match(/sshd_source\(\) \{[\s\S]*?\n\}/);
    assert.ok(fn, 'sshd_source() missing');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ng-f2b-'));
    try {
      fs.writeFileSync(path.join(dir, 'apt-get'), '#!/bin/bash\nexit 0\n', { mode: 0o755 });
      const run = (authLog) => spawnSync('bash', ['-c', `apt_get() { :; }\n${fn[0]}\nAUTH_LOG=${authLog} sshd_source; echo "$SSHD_SOURCE"`],
        { env: { PATH: `${dir}:/usr/bin:/bin` } }).stdout.toString().trim();
      fs.writeFileSync(path.join(dir, 'auth.log'), '');
      assert.strictEqual(run(path.join(dir, 'auth.log')), `logpath = ${path.join(dir, 'auth.log')}`);
      assert.strictEqual(run(path.join(dir, 'none.log')), 'backend = systemd');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

// /health answers 200 also when degraded, and the web container was never
// looked at: the update says so instead of a plain "complete".
test('update reports a degraded hub and a stopped web container', () => {
  const s = scripts.UPDATE_SCRIPT;
  const fn = s.match(/report_health\(\) \{[\s\S]*?\n\}/);
  assert.ok(fn, 'report_health() missing');
  assert.ok(s.indexOf('report_health') < s.indexOf('UPDATE COMPLETE'));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ng-rh-'));
  try {
    fs.writeFileSync(path.join(dir, 'curl'), '#!/bin/bash\necho "$HEALTH_BODY"\n', { mode: 0o755 });
    fs.writeFileSync(path.join(dir, 'docker'), '#!/bin/bash\necho "$WEB_RUNNING"\n', { mode: 0o755 });
    const run = (body, web) => spawnSync('bash', ['-c', `${fn[0]}\nreport_health`],
      { env: { PATH: `${dir}:/usr/bin:/bin`, HEALTH_BODY: body, WEB_RUNNING: web } }).stdout.toString();
    const ok = run('{"status":"ok"}', 'true');
    assert.doesNotMatch(ok, /WARN/);
    assert.match(run('{"status":"degraded"}', 'true'), /WARN.*degraded/);
    assert.match(run('{"status":"ok"}', 'false'), /WARN.*novusgate-web/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// Without rsync the update copied over the old tree, so deleted files
// stayed and could end up in the build.
test('update installs rsync instead of copying over the old tree', () => {
  const s = scripts.UPDATE_SCRIPT;
  assert.match(s, /command -v rsync[^\n]*\|\| apt_get install -y rsync/);
  assert.doesNotMatch(s, /cp -r "\$TEMP_DIR"\/\* "\$INSTALL_DIR\/"/);
});

// The .env holds the DB password, API key and master key: reinstall keeps it
// root-only like install does, also its copy in /tmp.
test('reinstall keeps .env readable by root only', () => {
  const s = scripts.GENERATE_REINSTALL_SCRIPT(sampleConfig);
  assert.match(s, /chmod 600 server\/deployments\/docker\/\.env/);
  assert.ok(s.indexOf('chmod 600 server/deployments/docker/.env') > s.indexOf('cat <<EOF > server/deployments/docker/.env'),
    'after the file is written or restored');
  assert.doesNotMatch(s, /^\s*cp "\$INSTALL_DIR\/server\/deployments\/docker\/\.env" \/tmp/m, 'the /tmp copy keeps its mode (cp -p)');
});

// A colour variable that is not defined falls back to something that suits one
// theme only: the script pasted into Join VPN was dark on dark in light mode.
test('every CSS variable the page uses is defined', () => {
  const page = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
  const defined = new Set([...page.matchAll(/^\s*(--[a-z0-9-]+):/gm)].map((m) => m[1]));
  const used = new Set([...page.matchAll(/var\((--[a-z0-9-]+)/g)].map((m) => m[1]));
  assert.ok(used.size > 5, 'the page still uses variables');
  assert.deepStrictEqual([...used].filter((name) => !defined.has(name)), []);
});

// The update stopped and removed a container before building its new
// image, so the panel and the API were down for the whole build (minutes).
// Now the image is built while the old container runs, then swapped.
test('update builds the new images before it replaces the containers', () => {
  const s = scripts.UPDATE_SCRIPT;
  const rebuild = s.slice(s.indexOf('Rebuilding changed containers'), s.indexOf('[5/6]'));
  assert.doesNotMatch(rebuild, /compose[^\n]* (stop|rm -f) /, 'nothing is stopped before its image is built');
  assert.doesNotMatch(rebuild, /down --rmi local/, 'the stack is not taken down to rebuild it');
  for (const svc of ['control-plane web', 'control-plane', 'web']) {
    const build = rebuild.indexOf(`build --no-cache ${svc}\n`);
    const swap = rebuild.indexOf(`up -d --force-recreate --no-deps ${svc}\n`, build);
    assert.ok(build > -1 && swap > build, `${svc}: build, then swap`);
  }
  const all = rebuild.indexOf('build --no-cache\n');
  assert.ok(all > -1 && rebuild.indexOf('up -d --force-recreate --remove-orphans', all) > all,
    'a compose change rebuilds every image first, then recreates the stack');
});
