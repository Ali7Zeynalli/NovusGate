const test = require('node:test');
const assert = require('node:assert');
const { newHostKey, startSshd } = require('./sshd');
const { needsDependencies, startCenterCopy } = require('./center');

// Real SSH connections: ssh2's client against ssh2's server. The unit tests
// in hostkey.test.js check the rule; these check that ssh2 really calls it
// before it sends the password, and that the Center keeps the key in
// servers.json and offers the way out.

const skip = needsDependencies;

const passwordsSeen = (sshd) => sshd.seen.logins.filter((l) => l.password === 'secret-password').length;

// listen starts a test SSH server that is closed when the test ends, also
// when it fails (an open server would keep the test run from ending).
async function listen(t, hostKey, port) {
  const sshd = await startSshd(hostKey, port);
  t.after(() => sshd.close());
  return sshd;
}

test('ssh2 refuses a changed host key before the password is sent', { skip }, async (t) => {
  const { connect, setHostKeyStore } = require('../lib/ssh');
  const keyA = newHostKey();
  const keyB = newHostKey();
  const server = { id: 's1', host: '127.0.0.1', username: 'root', password: 'secret-password' };
  setHostKeyStore((id, fp) => {
    assert.strictEqual(id, 's1');
    server.hostKey = fp;
  });
  t.after(() => setHostKeyStore(() => {}));

  // First connection: the key is remembered.
  let sshd = await listen(t, keyA);
  server.port = sshd.port;
  (await connect(server)).end();
  assert.strictEqual(server.hostKey, keyA.fingerprint);
  assert.strictEqual(passwordsSeen(sshd), 1);

  // The same key again: accepted.
  (await connect(server)).end();
  assert.strictEqual(passwordsSeen(sshd), 2);
  await sshd.close();

  // Another machine answers at the address: refused, and it learns nothing.
  sshd = await listen(t, keyB);
  server.port = sshd.port;
  await assert.rejects(connect(server), (err) => {
    assert.strictEqual(err.code, 'host_key_changed');
    assert.strictEqual(err.remembered, keyA.fingerprint);
    assert.strictEqual(err.presented, keyB.fingerprint);
    return true;
  });
  assert.deepStrictEqual(sshd.seen.logins, []);
  assert.strictEqual(server.hostKey, keyA.fingerprint);

  // The user forgot the old key (the server was reinstalled): accepted.
  delete server.hostKey;
  (await connect(server)).end();
  assert.strictEqual(server.hostKey, keyB.fingerprint);
  await sshd.close();
});

test('the Center remembers a host key, refuses another one and can forget it', { skip }, async (t) => {
  const center = await startCenterCopy(t);
  assert.strictEqual((await center.setup()).status, 200);
  const keyA = newHostKey();
  const keyB = newHostKey();

  let sshd = await listen(t, keyA);
  const sshPort = sshd.port;
  const added = await center.call('POST', '/api/servers', {
    name: 'test',
    host: '127.0.0.1',
    port: sshPort,
    username: 'root',
    password: 'secret-password',
  });
  assert.strictEqual(added.status, 200);
  const route = `/api/servers/${added.body.id}`;
  assert.strictEqual((await center.call('GET', '/api/servers')).body[0].hostKey, null);

  // First status check: connected, key remembered and shown.
  let status = await center.call('GET', `${route}/status`);
  assert.strictEqual(status.status, 200);
  assert.strictEqual(status.body.hostKey, keyA.fingerprint);
  assert.strictEqual(center.saved()[0].hostKey, keyA.fingerprint);
  assert.strictEqual((await center.call('GET', '/api/servers')).body[0].hostKey, keyA.fingerprint);
  assert.ok(sshd.seen.commands.length > 0);
  await sshd.close();

  // Another machine at the same address and port.
  sshd = await listen(t, keyB, sshPort);
  status = await center.call('GET', `${route}/status`);
  assert.strictEqual(status.status, 409);
  assert.strictEqual(status.body.code, 'host_key_changed');
  assert.strictEqual(status.body.remembered, keyA.fingerprint);
  assert.strictEqual(status.body.presented, keyB.fingerprint);
  assert.match(status.body.error, /Forget host key/);
  assert.deepStrictEqual(sshd.seen.logins, [], 'the password was sent to the unknown machine');
  assert.deepStrictEqual(sshd.seen.commands, []);
  assert.strictEqual(center.saved()[0].hostKey, keyA.fingerprint);

  // The other routes refuse it too, with the same explanation.
  const docker = await center.call('GET', `${route}/docker`);
  assert.notStrictEqual(docker.status, 200);
  assert.match(JSON.stringify(docker.body), /host key/i);
  assert.deepStrictEqual(sshd.seen.logins, []);

  // Forget, then the new key is remembered at the next connection.
  const forgot = await center.call('DELETE', `${route}/hostkey`);
  assert.strictEqual(forgot.status, 200);
  assert.strictEqual(center.saved()[0].hostKey, undefined);
  status = await center.call('GET', `${route}/status`);
  assert.strictEqual(status.status, 200);
  assert.strictEqual(status.body.hostKey, keyB.fingerprint);
  assert.strictEqual(center.saved()[0].hostKey, keyB.fingerprint);
  await sshd.close();

  assert.strictEqual((await center.call('DELETE', '/api/servers/no-such-server/hostkey')).status, 404);
});

// A wrong SSH password repeated by the page's 10-second refresh got the
// admin's own computer banned by the server's fail2ban. The Center now names
// the refused login, so the page can stop its refresh.
test('a refused SSH login is named, so the page can stop repeating it', { skip }, async (t) => {
  const center = await startCenterCopy(t);
  assert.strictEqual((await center.setup()).status, 200);
  const sshd = await startSshd(newHostKey(), 0, { password: 'the-right-password' });
  t.after(() => sshd.close());
  const added = await center.call('POST', '/api/servers', { name: 'wrong', host: '127.0.0.1', port: sshd.port, username: 'root', password: 'a-wrong-password' });
  const status = await center.call('GET', `/api/servers/${added.body.id}/status`);
  assert.strictEqual(status.status, 502);
  assert.strictEqual(status.body.code, 'ssh_auth_failed');
  assert.ok(!JSON.stringify(status.body).includes('a-wrong-password'));
  // One status check is one failed login on the server, not several.
  assert.strictEqual(sshd.seen.logins.filter((l) => l.method === 'password').length, 1);

  // The page: it stops the refresh for this answer and says why.
  const page = require('node:fs').readFileSync(require('node:path').join(center.dir, 'public', 'index.html'), 'utf8');
  const branch = page.slice(page.indexOf("err.detail.code === 'ssh_auth_failed'"));
  assert.match(branch.slice(0, 500), /clearInterval\(pollingInterval\)[\s\S]*renderLoginRefused\(\)[\s\S]*return false/);
  assert.match(page, /if \(keepRefreshing !== false\) pollingInterval = setInterval/);
});
