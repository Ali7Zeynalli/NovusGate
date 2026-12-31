const test = require('node:test');
const assert = require('node:assert');
const { newHostKey, startSshd } = require('./sshd');
const { needsDependencies, startCenterCopy } = require('./center');
const scripts = require('../lib/scripts');

// The Center's side of the security overview, against ssh2's own server:
// what it runs, that it does so over one login, what it remembers and what
// it says when a part gives no answer. The judgement and the script are
// tested in security.test.js.

const skip = needsDependencies;

const events = (body) => String(body).split('\n\n').filter((e) => e.startsWith('data: ')).map((e) => JSON.parse(e.slice(6)));
const doneOf = (body) => events(body).find((e) => e.done);
const byId = (security) => Object.fromEntries(security.checks.map((c) => [c.id, c.level]));

const ANSWERS = {
  'security-check': { code: 0, output: '[FACTS] installed=yes engine=iptables fw4=on fw6=na fwboot=on f2b=on f2bboot=on jail=on ban=yes uncovered=- banned=2 updates=0 lists=0 reboot=no\n' },
  'host-setup': { code: scripts.EXIT_SETUP_MISSING, output: '[STATE] updates=missing time=ok docker-logs=ok\n' },
  'ssh-access': { code: 0, output: '[STATE] password=on kbd=off pubkey=on root=yes ports=22 managed=no pending=no\n' },
};

// server starts a Center with one saved server that gives these answers.
async function server(t, answers = {}, username = 'root') {
  const center = await startCenterCopy(t);
  assert.strictEqual((await center.setup()).status, 200);
  const current = { ...ANSWERS, ...answers };
  const sshd = await startSshd(newHostKey(), 0, {
    exec: (command) => {
      const name = (command.match(/bash \/tmp\/novusgate-([a-z-]+)-[0-9a-f]{12}\.sh/) || [])[1];
      if (name === 'fw-engine') return { code: 0, output: '[OK] done\n' };
      return name && current[name];
    },
  });
  t.after(() => sshd.close());
  const added = await center.call('POST', '/api/servers', { name: 'sec', host: '127.0.0.1', port: sshd.port, username, password: 'ssh-pass' });
  const route = `/api/servers/${added.body.id}`;
  return {
    center, sshd, route, current,
    saved: async () => (await center.call('GET', '/api/servers')).body[0],
    check: async () => doneOf((await center.call('POST', `${route}/security-check`)).body),
  };
}

test('the check runs the three scripts over one login and remembers the result', { skip }, async (t) => {
  const s = await server(t);
  assert.strictEqual((await s.saved()).security, null, 'not checked yet');
  const done = await s.check();
  assert.strictEqual(done.success, true, done.message);
  assert.deepStrictEqual(byId(done.security), {
    firewall: 'ok', 'firewall-boot': 'ok', 'firewall-engine': 'warn', fail2ban: 'ok',
    'ssh-password': 'warn', 'ssh-root': 'warn', 'ssh-center': 'warn',
    'updates-auto': 'bad', 'updates-waiting': 'ok', reboot: 'ok', time: 'ok',
  });
  // One login does the work; the second connection only asks from outside
  // which login methods the server offers and sends no password.
  assert.strictEqual(s.sshd.seen.logins.filter((l) => l.method === 'password').length, 1);

  const files = Object.keys(s.sshd.seen.files);
  assert.strictEqual(files.length, 3);
  const text = (name) => s.sshd.seen.files[files.find((f) => f.includes(`/novusgate-${name}-`))];
  assert.strictEqual(text('security-check'), scripts.SECURITY_CHECK_SCRIPT);
  assert.strictEqual(text('host-setup'), scripts.HOST_SETUP_SCRIPT);
  assert.strictEqual(text('ssh-access'), scripts.SSH_ACCESS_SCRIPT);
  // Only the checks run, and every file is taken away again.
  const runs = s.sshd.seen.commands.map((c) => c.replace(/-[0-9a-f]{12}\.sh/g, '.sh'));
  assert.deepStrictEqual(runs, [
    'bash /tmp/novusgate-security-check.sh',
    'bash /tmp/novusgate-host-setup.sh check',
    "bash /tmp/novusgate-ssh-access.sh check 'root'",
    'rm -f /tmp/novusgate-security-check.sh /tmp/novusgate-host-setup.sh /tmp/novusgate-ssh-access.sh',
  ]);

  const saved = await s.saved();
  assert.deepStrictEqual(saved.security, done.security);
  // The two windows start from the same results.
  assert.strictEqual(saved.hostSetup.updates, 'missing');
  assert.strictEqual(saved.sshAccess.password, true);
  assert.strictEqual(saved.sshAccess.centerAuth, 'password');
  assert.deepStrictEqual((saved.history || []), [], 'a check is not an action on the server');
  assert.deepStrictEqual((await s.center.call('GET', `${s.route}/status`)).body.security, done.security);
});

test('a part without an answer leaves the overview as it was', { skip }, async (t) => {
  const s = await server(t);
  const first = await s.check();
  for (const name of Object.keys(ANSWERS)) {
    s.current[name] = { code: 127, output: 'bash: syntax error\n' };
    const done = await s.check();
    assert.strictEqual(done.success, false, name);
    assert.match(done.message, /The check did not finish/);
    assert.strictEqual((await s.saved()).security.checkedAt, first.security.checkedAt, name);
    s.current[name] = ANSWERS[name];
  }
});

test('a refused login is reported and not repeated', { skip }, async (t) => {
  const s = await server(t);
  s.sshd.lockOut();
  const done = await s.check();
  assert.strictEqual(done.success, false);
  assert.ok(done.message);
  assert.strictEqual(s.sshd.seen.logins.filter((l) => l.method === 'password').length, 1);
  assert.strictEqual((await s.saved()).security, null);
  // The job is over: the next one may start.
  assert.strictEqual((await s.center.call('POST', `${s.route}/security-check`)).status, 200);
});

test('a job that changes the server makes the last check old', { skip }, async (t) => {
  const s = await server(t);
  await s.check();
  assert.strictEqual((await s.saved()).security.stale, false);
  await s.center.call('POST', `${s.route}/firewall-engine`, { action: 'switch' });
  assert.strictEqual((await s.saved()).security.stale, true);
  await s.check();
  assert.strictEqual((await s.saved()).security.stale, false);
});

test('an account SSH access cannot name: the rest is still checked', { skip }, async (t) => {
  const s = await server(t, {}, 'we ird');
  const done = await s.check();
  assert.strictEqual(done.success, true, done.message);
  assert.strictEqual(byId(done.security).ssh, 'info');
  assert.strictEqual(byId(done.security).firewall, 'ok');
  assert.ok(!s.sshd.seen.commands.some((c) => c.includes('ssh-access')));
});

test('unknown servers and a locked Center', { skip }, async (t) => {
  const s = await server(t);
  assert.strictEqual((await s.center.call('POST', '/api/servers/no-such/security-check')).status, 404);
  await s.center.call('POST', '/api/vault/lock');
  assert.strictEqual((await s.center.call('POST', `${s.route}/security-check`)).status, 423);
});
