const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { newHostKey, startSshd } = require('./sshd');
const { MASTER_PASSWORD, needsDependencies, startCenterCopy } = require('./center');

// The real Center with the master password: what is in servers.json, what a
// locked Center answers, and that an unlocked one still logs in to a server
// with the saved password (ssh2's own server plays the server).

const SSH_PASSWORD = 'ssh-secret-password';
const SERVER_ROUTES = [
  ['GET', ''],
  ['GET', '/x/status'],
  ['GET', '/x/docker'],
  ['GET', '/x/credentials'],
  ['GET', '/x/vpn-config'],
  ['GET', '/x/jobs'],
  ['GET', '/x/fail2ban'],
  ['POST', '/x/command'],
  ['POST', '/x/install'],
  ['DELETE', '/x'],
  ['DELETE', '/x/hostkey'],
];

async function assertClosed(center, code) {
  for (const [method, route] of SERVER_ROUTES) {
    const res = await center.call(method, `/api/servers${route}`, method === 'GET' ? undefined : {});
    assert.strictEqual(res.status, 423, `${method} /api/servers${route}`);
    assert.strictEqual(res.body.code, code);
  }
}

test('the Center encrypts SSH secrets and waits for the master password', { skip: needsDependencies }, async (t) => {
  const center = await startCenterCopy(t);
  const sshd = await startSshd(newHostKey());
  t.after(() => sshd.close());
  const vaultState = async () => (await center.call('GET', '/api/vault')).body.state;

  // A new Center: nothing about servers before a master password is set.
  assert.strictEqual(await vaultState(), 'setup');
  await assertClosed(center, 'setup_required');
  assert.strictEqual((await center.call('POST', '/api/servers', { name: 'n', host: '127.0.0.1', username: 'root', password: 'x' })).status, 423);
  assert.strictEqual((await center.call('GET', '/api/health')).status, 200);
  assert.strictEqual((await center.call('POST', '/api/vault/lock', {})).status, 409);
  assert.strictEqual((await center.call('POST', '/api/vault/unlock', { password: MASTER_PASSWORD })).status, 409);

  const weak = await center.call('POST', '/api/vault/setup', { password: 'short' });
  assert.strictEqual(weak.status, 400);
  assert.strictEqual(weak.body.code, 'weak_password');
  assert.strictEqual((await center.setup()).status, 200);
  assert.strictEqual(await vaultState(), 'unlocked');
  assert.strictEqual((await center.setup()).status, 409);

  // A server with a password: not in the file, not in any answer.
  const added = await center.call('POST', '/api/servers', {
    name: 'test',
    host: '127.0.0.1',
    port: sshd.port,
    username: 'root',
    password: SSH_PASSWORD,
  });
  assert.strictEqual(added.status, 200);
  const route = `/api/servers/${added.body.id}`;
  assert.ok(!center.file().includes(SSH_PASSWORD), 'the SSH password is in servers.json as plain text');
  assert.ok(!center.file().includes(MASTER_PASSWORD), 'the master password is in servers.json');
  assert.deepStrictEqual(Object.keys(center.saved()[0].password), ['enc', 'data']);
  assert.ok(!JSON.stringify((await center.call('GET', '/api/servers')).body).includes(SSH_PASSWORD));
  // Nothing else in the data folder holds either password.
  for (const name of fs.readdirSync(path.join(center.dir, 'data'), { recursive: true })) {
    const full = path.join(center.dir, 'data', name);
    if (!fs.statSync(full).isFile()) continue;
    const content = fs.readFileSync(full, 'utf8');
    assert.ok(!content.includes(SSH_PASSWORD) && !content.includes(MASTER_PASSWORD), `${name} holds a password`);
  }

  // Unlocked: the Center logs in to the server with the saved password.
  assert.strictEqual((await center.call('GET', `${route}/status`)).status, 200);
  assert.ok(sshd.seen.logins.some((l) => l.password === SSH_PASSWORD));

  // Lock: closed again, and no connection is made.
  assert.strictEqual((await center.call('POST', '/api/vault/lock', {})).status, 200);
  assert.strictEqual(await vaultState(), 'locked');
  const loginsBefore = sshd.seen.logins.length;
  await assertClosed(center, 'locked');
  assert.strictEqual((await center.call('GET', `${route}/status`)).status, 423);
  assert.strictEqual(sshd.seen.logins.length, loginsBefore);
  assert.strictEqual((await center.call('POST', '/api/vault/password', { current: MASTER_PASSWORD, next: 'another password' })).status, 423);
  assert.strictEqual((await center.call('POST', '/api/vault/reset', { confirm: 'yes' })).status, 400);

  // A restart: the key was only in memory, so the Center comes up locked.
  await center.restart();
  assert.strictEqual(await vaultState(), 'locked');
  await assertClosed(center, 'locked');
  const wrong = await center.call('POST', '/api/vault/unlock', { password: 'not the password' });
  assert.strictEqual(wrong.status, 401);
  assert.strictEqual(wrong.body.code, 'wrong_password');
  assert.strictEqual(await vaultState(), 'locked');
  assert.strictEqual((await center.call('POST', '/api/vault/unlock', { password: MASTER_PASSWORD })).status, 200);
  assert.strictEqual((await center.call('GET', `${route}/status`)).status, 200);
  // Start over is not for an unlocked Center.
  assert.strictEqual((await center.call('POST', '/api/vault/reset', { confirm: 'DELETE' })).status, 409);

  // Change the master password: only the new one opens after a restart.
  const NEW_PASSWORD = 'a new master password';
  assert.strictEqual((await center.call('POST', '/api/vault/password', { current: 'not the password', next: NEW_PASSWORD })).status, 401);
  assert.strictEqual((await center.call('POST', '/api/vault/password', { current: MASTER_PASSWORD, next: 'short' })).status, 400);
  assert.strictEqual((await center.call('POST', '/api/vault/password', { current: MASTER_PASSWORD, next: NEW_PASSWORD })).status, 200);
  assert.ok(!center.file().includes(SSH_PASSWORD));
  assert.strictEqual((await center.call('GET', `${route}/status`)).status, 200);
  await center.restart();
  assert.strictEqual((await center.call('POST', '/api/vault/unlock', { password: MASTER_PASSWORD })).status, 401);
  assert.strictEqual((await center.call('POST', '/api/vault/unlock', { password: NEW_PASSWORD })).status, 200);
  assert.strictEqual((await center.call('GET', `${route}/status`)).status, 200);

  // A forgotten password: start over removes the servers and their job logs.
  const jobDir = path.join(center.dir, 'data', 'jobs', added.body.id);
  fs.mkdirSync(jobDir, { recursive: true });
  fs.writeFileSync(path.join(jobDir, '20260101-000000-install.log'), 'a log with a password');
  await center.restart();
  const reset = await center.call('POST', '/api/vault/reset', { confirm: 'DELETE' });
  assert.strictEqual(reset.status, 200);
  assert.strictEqual(reset.body.state, 'setup');
  assert.deepStrictEqual(JSON.parse(center.file()), { servers: [] });
  assert.ok(!fs.existsSync(jobDir), 'the job logs of a removed server stayed');
});

test('wrong master passwords are slowed down', { skip: needsDependencies }, async (t) => {
  const center = await startCenterCopy(t);
  await center.setup();
  await center.call('POST', '/api/vault/lock', {});
  for (let i = 0; i < 5; i++) {
    assert.strictEqual((await center.call('POST', '/api/vault/unlock', { password: `wrong password ${i}` })).status, 401);
  }
  // The right password too must wait now: a guesser learns nothing.
  const blocked = await center.call('POST', '/api/vault/unlock', { password: MASTER_PASSWORD });
  assert.strictEqual(blocked.status, 429);
  assert.strictEqual(blocked.body.code, 'too_many_attempts');
  assert.ok(blocked.body.retryAfter > 0 && blocked.body.retryAfter <= 30);
  assert.strictEqual((await center.call('GET', '/api/vault')).body.state, 'locked');
});

// A servers.json from before the vault: the first master password encrypts it.
test('the Center encrypts a servers.json from before the vault', { skip: needsDependencies }, async (t) => {
  const center = await startCenterCopy(t);
  const file = path.join(center.dir, 'data', 'servers.json');
  const legacy = { servers: [{ id: 'old1', name: 'Old', host: '192.0.2.9', port: 22, username: 'root', password: SSH_PASSWORD, status: 'unknown', history: [] }] };
  fs.writeFileSync(file, JSON.stringify(legacy, null, 2));
  await center.restart();
  assert.strictEqual((await center.call('GET', '/api/vault')).body.state, 'setup');
  assert.strictEqual((await center.call('GET', '/api/servers')).status, 423);
  // Untouched until the password is set.
  assert.deepStrictEqual(JSON.parse(center.file()), legacy);
  assert.strictEqual((await center.setup()).status, 200);
  assert.ok(!center.file().includes(SSH_PASSWORD));
  const list = (await center.call('GET', '/api/servers')).body;
  assert.deepStrictEqual(list.map((s) => [s.id, s.name, s.host]), [['old1', 'Old', '192.0.2.9']]);
});

// The auto-lock through the real Center: the setting, what counts as
// activity, and what a lock closes. The waiting itself is tested with a
// moved clock in autolock.test.js.
test('the auto-lock setting and the activity report', { skip: needsDependencies }, async (t) => {
  const center = await startCenterCopy(t);
  const info = async () => (await center.call('GET', '/api/vault')).body;

  // Nothing to lock before a master password exists.
  assert.deepStrictEqual(await info(), { state: 'setup', minLength: 10, autoLockMinutes: 15, locksIn: null, lockedBy: null });
  assert.strictEqual((await center.call('POST', '/api/vault/autolock', { minutes: 5 })).status, 423);

  const set = await center.setup();
  assert.strictEqual(set.body.state, 'unlocked');
  assert.strictEqual(set.body.locksIn, 15 * 60);

  for (const bad of [-1, 2.5, 1441, '5', null]) {
    const res = await center.call('POST', '/api/vault/autolock', { minutes: bad });
    assert.strictEqual(res.status, 400, `minutes ${bad}`);
    assert.strictEqual(res.body.code, 'invalid_minutes');
  }
  const saved = await center.call('POST', '/api/vault/autolock', { minutes: 5 });
  assert.strictEqual(saved.status, 200);
  assert.strictEqual(saved.body.autoLockMinutes, 5);
  assert.strictEqual(saved.body.locksIn, 5 * 60);
  assert.strictEqual(JSON.parse(center.file()).settings.autoLockMinutes, 5);

  // Time passes: the page's own refresh (GET) does not start it again...
  await new Promise((done) => setTimeout(done, 2100));
  await center.call('GET', '/api/servers');
  const waited = (await info()).locksIn;
  assert.ok(waited <= 298 && waited >= 290, `locksIn ${waited}`);
  // ...a person in the page does, and so does a change sent to the API.
  assert.strictEqual((await center.call('POST', '/api/vault/activity', {})).body.locksIn, 300);
  await new Promise((done) => setTimeout(done, 1100));
  assert.ok((await info()).locksIn <= 299);
  await center.call('DELETE', '/api/servers/no-such-server/hostkey');
  assert.strictEqual((await info()).locksIn, 300);

  // Never.
  assert.strictEqual((await center.call('POST', '/api/vault/autolock', { minutes: 0 })).body.locksIn, null);
  await center.call('POST', '/api/vault/autolock', { minutes: 5 });

  // Locked: no countdown, the setting stays and cannot be changed, and an
  // activity report does not unlock anything.
  await center.call('POST', '/api/vault/lock', {});
  assert.deepStrictEqual(await info(), { state: 'locked', minLength: 10, autoLockMinutes: 5, locksIn: null, lockedBy: 'user' });
  assert.strictEqual((await center.call('POST', '/api/vault/activity', {})).body.state, 'locked');
  assert.strictEqual((await center.call('POST', '/api/vault/autolock', { minutes: 60 })).status, 423);

  // The setting survives a restart; unlocking starts the full time.
  await center.restart();
  assert.strictEqual((await info()).autoLockMinutes, 5);
  const opened = await center.call('POST', '/api/vault/unlock', { password: MASTER_PASSWORD });
  assert.strictEqual(opened.body.locksIn, 300);
  assert.strictEqual(opened.body.lockedBy, null);
});
