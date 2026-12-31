const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { EventEmitter } = require('node:events');
const { spawnSync } = require('node:child_process');
const { fingerprint, HostKeyError, createHostKeyCheck } = require('../lib/hostkey');
const { sshConfig, sshError, setHostKeyStore, connect } = require('../lib/ssh');

// The Center used to connect to whatever answered at a server's address and
// hand it the root password. It now remembers the server's host key at the
// first connection and refuses another key later.

const KEY_A = Buffer.from('host key a');
const KEY_B = Buffer.from('host key b');

test('fingerprint is written as OpenSSH writes it', () => {
  // SHA-256 of "abc", base64 without the padding.
  assert.strictEqual(fingerprint(Buffer.from('abc')), 'SHA256:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0');
});

function hasSsh2() {
  try {
    require.resolve('ssh2');
    return true;
  } catch {
    return false;
  }
}
const keygen = spawnSync('ssh-keygen', ['-?'], { encoding: 'utf8' });
const noKeygen = keygen.error ? 'ssh-keygen is not installed' : !hasSsh2() ? 'run npm install first' : false;

// The page tells the user to compare the fingerprint with ssh-keygen on the
// server: the two must agree for a real key.
test('fingerprint agrees with ssh-keygen for a real host key', { skip: noKeygen }, (t) => {
  const { utils } = require('ssh2');
  const pair = utils.generateKeyPairSync('ed25519');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ng-hostkey-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = path.join(dir, 'host.pub');
  fs.writeFileSync(file, `${pair.public}\n`);
  const out = spawnSync('ssh-keygen', ['-lf', file], { encoding: 'utf8' });
  assert.strictEqual(out.status, 0, out.stderr);
  // "256 SHA256:... comment (ED25519)"
  assert.strictEqual(fingerprint(utils.parseKey(pair.public).getPublicSSH()), out.stdout.split(' ')[1]);
});

test('the first key is remembered and accepted', () => {
  const remembered = [];
  const check = createHostKeyCheck({ host: 'h' }, (fp) => remembered.push(fp));
  assert.strictEqual(check.verify(KEY_A), true);
  assert.deepStrictEqual(remembered, [fingerprint(KEY_A)]);
  assert.strictEqual(check.error(), null);
});

test('the remembered key is accepted and not stored again', () => {
  const remembered = [];
  const check = createHostKeyCheck({ host: 'h', hostKey: fingerprint(KEY_A) }, (fp) => remembered.push(fp));
  assert.strictEqual(check.verify(KEY_A), true);
  assert.deepStrictEqual(remembered, []);
  assert.strictEqual(check.error(), null);
});

test('another key is refused, keeps the remembered one and says what to do', () => {
  const remembered = [];
  const check = createHostKeyCheck({ host: '203.0.113.7', hostKey: fingerprint(KEY_A) }, (fp) => remembered.push(fp));
  assert.strictEqual(check.verify(KEY_B), false);
  assert.deepStrictEqual(remembered, []);
  const err = check.error();
  assert.ok(err instanceof HostKeyError);
  assert.strictEqual(err.code, 'host_key_changed');
  assert.strictEqual(err.remembered, fingerprint(KEY_A));
  assert.strictEqual(err.presented, fingerprint(KEY_B));
  assert.match(err.message, /203\.0\.113\.7/);
  assert.match(err.message, /Forget host key/);
});

test('sshConfig checks the host key and remembers it under the server id', (t) => {
  const stored = [];
  setHostKeyStore((id, fp) => stored.push([id, fp]));
  t.after(() => setHostKeyStore(() => {}));

  const first = sshConfig({ id: 's1', host: 'h', username: 'root', password: 'x' });
  assert.strictEqual(typeof first.hostVerifier, 'function');
  // One argument: ssh2 then takes the returned true/false as the answer.
  assert.strictEqual(first.hostVerifier.length, 1);
  assert.strictEqual(first.hostVerifier(KEY_A), true);
  assert.deepStrictEqual(stored, [['s1', fingerprint(KEY_A)]]);

  const later = sshConfig({ id: 's1', host: 'h', username: 'root', password: 'x', hostKey: fingerprint(KEY_A) });
  assert.strictEqual(later.hostVerifier(KEY_A), true);
  assert.strictEqual(later.hostVerifier(KEY_B), false);
  assert.strictEqual(stored.length, 1);
  assert.strictEqual(sshError(later, new Error('Handshake failed')).code, 'host_key_changed');
});

test('sshError keeps other connection errors as they are', () => {
  const config = sshConfig({ id: 's1', host: 'h', username: 'root', password: 'x' });
  const err = new Error('connect ECONNREFUSED');
  assert.strictEqual(sshError(config, err), err);
});

// A client that gets another key than the remembered one, as ssh2 does it:
// it asks hostVerifier and fails the handshake on false.
class ChangedKeyClient extends EventEmitter {
  connect(config) {
    setImmediate(() => {
      if (config.hostVerifier(KEY_B)) this.emit('ready');
      else this.emit('error', new Error('Handshake failed: host fingerprint verification failed'));
    });
  }
  exec() {}
}

test('connect fails with the host key explanation, not with "Handshake failed"', async () => {
  const server = { id: 's1', host: 'h', username: 'root', password: 'x', hostKey: fingerprint(KEY_A) };
  await assert.rejects(connect(server, ChangedKeyClient), (err) => {
    assert.strictEqual(err.code, 'host_key_changed');
    assert.doesNotMatch(err.message, /Handshake failed/);
    return true;
  });
});

// Every connection must go through sshConfig: a config built by hand
// somewhere else would connect without the check (the log stream did).
test('only lib/ssh.js builds an SSH connection config', () => {
  const root = path.join(__dirname, '..');
  const files = ['server.js', ...fs.readdirSync(path.join(root, 'modules')).map((f) => path.join('modules', f))];
  for (const file of files) {
    const source = fs.readFileSync(path.join(root, file), 'utf8');
    assert.doesNotMatch(source, /readyTimeout|hostVerifier/, `${file} builds its own SSH config`);
    for (const call of source.match(/\bconn\.connect\(([^)]*)\)/g) || []) {
      assert.match(call, /conn\.connect\((config|terminalConfig)\)/, `${file}: ${call}`);
    }
  }
});
