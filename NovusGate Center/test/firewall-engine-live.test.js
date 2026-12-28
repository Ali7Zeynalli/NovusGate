const test = require('node:test');
const assert = require('node:assert');
const { newHostKey, startSshd } = require('./sshd');
const { needsDependencies, startCenterCopy } = require('./center');
const scripts = require('../lib/scripts');

// The Center's side of the firewall engine switch, against ssh2's own
// server: what it uploads and runs, that it confirms only over a NEW login,
// and what it says when that login does not come. The script itself is
// tested in firewall-engine.test.js.

const skip = needsDependencies;

// events reads the "data: {...}" lines of an SSE answer.
const events = (body) => String(body).split('\n\n').filter((e) => e.startsWith('data: ')).map((e) => JSON.parse(e.slice(6)));
const logOf = (body) => events(body).map((e) => e.text || '').join('');
const doneOf = (body) => events(body).find((e) => e.done);
const passwordLogins = (sshd) => sshd.seen.logins.filter((l) => l.method === 'password').length;

// server starts a Center with one saved server whose commands answer as
// exec says (by the phase the script is called with).
async function server(t, exec) {
  const center = await startCenterCopy(t);
  assert.strictEqual((await center.setup()).status, 200);
  const sshd = await startSshd(newHostKey(), 0, {
    exec: (command) => {
      const phase = (command.match(/novusgate-fw-engine-\w+\.sh (check|switch|confirm)/) || [])[1];
      return phase ? exec(phase, sshd) : undefined;
    },
  });
  t.after(() => sshd.close());
  const added = await center.call('POST', '/api/servers', { name: 'fw', host: '127.0.0.1', port: sshd.port, username: 'root', password: 'ssh-pass' });
  const route = `/api/servers/${added.body.id}`;
  return { center, sshd, route, engine: (action) => center.call('POST', `${route}/firewall-engine`, { action }) };
}
const phases = (sshd) => sshd.seen.commands.map((c) => (c.match(/\.sh (check|switch|confirm)/) || [])[1]).filter(Boolean);

test('check uploads the script, runs it and removes it', { skip }, async (t) => {
  const s = await server(t, () => ({ code: 0, output: '[OK] This server can switch to the nftables engine.\n' }));
  const res = await s.engine('check');
  assert.strictEqual(res.status, 200);
  assert.match(logOf(res.body), /This server can switch/);
  assert.deepStrictEqual(doneOf(res.body), { done: true, success: true, message: '' });
  const [file] = Object.keys(s.sshd.seen.files);
  assert.match(file, /^\/tmp\/novusgate-fw-engine-[0-9a-f]{12}\.sh$/);
  assert.strictEqual(s.sshd.seen.files[file], scripts.FIREWALL_ENGINE_SCRIPT);
  const command = s.sshd.seen.commands.find((c) => c.includes(' check'));
  assert.strictEqual(command, `bash ${file} check; status=$?; rm -f ${file}; exit $status`);
  assert.deepStrictEqual(phases(s.sshd), ['check']);
});

test('a failed check is reported and changes nothing', { skip }, async (t) => {
  const s = await server(t, () => ({ code: 1, output: '[ERROR] nftables is not installed. Run Update first: it installs it.\n' }));
  const res = await s.engine('check');
  const done = doneOf(res.body);
  assert.strictEqual(done.success, false);
  assert.match(done.message, /cannot switch yet/);
  assert.match(logOf(res.body), /nftables is not installed/);
  assert.deepStrictEqual(phases(s.sshd), ['check']);
});

test('a switch is confirmed over a new SSH login', { skip }, async (t) => {
  const s = await server(t, (phase) => ({ code: 0, output: `[OK] ${phase} done\n` }));
  const before = passwordLogins(s.sshd);
  const res = await s.engine('switch');
  assert.deepStrictEqual(doneOf(res.body), { done: true, success: true, message: '' });
  assert.deepStrictEqual(phases(s.sshd), ['switch', 'confirm']);
  assert.strictEqual(passwordLogins(s.sshd) - before, 2, 'the confirmation must come over a login of its own');
  assert.match(logOf(res.body), /Logging in again over SSH to confirm the switch/);
  // The script stays on the server until the confirmation has run.
  const [file] = Object.keys(s.sshd.seen.files);
  const commands = s.sshd.seen.commands.filter((c) => c.includes('novusgate-fw-engine'));
  assert.strictEqual(commands[0], `bash ${file} switch; status=$?; [ $status -eq 0 ] || rm -f ${file}; exit $status`);
  assert.strictEqual(commands[1], `bash ${file} confirm; status=$?; rm -f ${file}; exit $status`);
  const history = (await s.center.call('GET', '/api/servers')).body[0].history;
  assert.strictEqual(history[0].action, 'firewall-engine');
  assert.strictEqual(history[0].success, true);
});

// The firewall closed SSH: the Center cannot log in again, never confirms,
// and tells the admin that the server undoes the switch by itself.
test('a switch that cuts SSH is not confirmed', { skip }, async (t) => {
  const s = await server(t, (phase, sshd) => {
    if (phase === 'switch') sshd.stopListening();
    return { code: 0, output: '[OK] The switch is made.\n' };
  });
  const res = await s.engine('switch');
  const done = doneOf(res.body);
  assert.strictEqual(done.success, false);
  assert.match(done.message, /cannot log in after the switch, so it was not confirmed/);
  assert.match(done.message, /returns to iptables by itself within 5 minutes/);
  assert.deepStrictEqual(phases(s.sshd), ['switch'], 'confirm must not run');
  assert.match(logOf(res.body), /Login 3 of 3 failed/);
  const history = (await s.center.call('GET', '/api/servers')).body[0].history;
  assert.strictEqual(history[0].success, false);
});

// The server answers but refuses the login. fail2ban counts each refusal, so
// a second try would only bring the Center closer to a ban.
test('a login refused after the switch is not repeated', { skip }, async (t) => {
  const s = await server(t, (phase, sshd) => {
    if (phase === 'switch') sshd.lockOut();
    return { code: 0, output: '[OK] The switch is made.\n' };
  });
  const before = passwordLogins(s.sshd);
  const res = await s.engine('switch');
  const done = doneOf(res.body);
  assert.strictEqual(done.success, false);
  assert.match(done.message, /cannot log in after the switch, so it was not confirmed/);
  assert.match(done.message, /returns to iptables by itself within 5 minutes/);
  assert.strictEqual(passwordLogins(s.sshd) - before, 2, 'the switch itself, then one refused login');
  assert.match(logOf(res.body), /The server refused the login/);
  assert.doesNotMatch(logOf(res.body), /Login \d of 3 failed/);
  assert.deepStrictEqual(phases(s.sshd), ['switch'], 'confirm must not run');
});

test('a failed switch is not confirmed either', { skip }, async (t) => {
  const s = await server(t, () => ({ code: 1, output: '[ERROR] The server is back on the iptables engine.\n' }));
  const before = passwordLogins(s.sshd);
  const res = await s.engine('switch');
  const done = doneOf(res.body);
  assert.strictEqual(done.success, false);
  assert.match(done.message, /stays on the iptables engine/);
  assert.deepStrictEqual(phases(s.sshd), ['switch']);
  assert.strictEqual(passwordLogins(s.sshd) - before, 1);
});

test('a server already on nftables needs no confirmation', { skip }, async (t) => {
  const s = await server(t, () => ({ code: scripts.EXIT_ALREADY_NFT, output: '[OK] this server already uses the nftables engine.\n' }));
  for (const action of ['check', 'switch']) {
    const res = await s.engine(action);
    assert.strictEqual(doneOf(res.body).success, true, action);
  }
  assert.deepStrictEqual(phases(s.sshd), ['check', 'switch']);
});

test('only check and switch are taken, and one at a time', { skip }, async (t) => {
  const s = await server(t, () => ({ code: 0 }));
  for (const action of [undefined, 'confirm', 'rollback', 'check; reboot']) {
    assert.strictEqual((await s.engine(action)).status, 400, String(action));
  }
  assert.deepStrictEqual(phases(s.sshd), []);
  assert.strictEqual((await s.center.call('POST', '/api/servers/no-such/firewall-engine', { action: 'check' })).status, 404);
});
