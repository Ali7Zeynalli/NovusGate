const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vault = require('../lib/vault');
const { createStore } = require('../lib/store');

// The Center kept the SSH passwords and private keys of the servers as plain
// text in servers.json. They are now encrypted with a key made from the
// master password; the key is only in memory.

const PASSWORD = 'correct horse battery';

function tmpFile(content) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ng-vault-'));
  const file = path.join(dir, 'servers.json');
  if (content) fs.writeFileSync(file, JSON.stringify(content));
  return file;
}
const text = (file) => fs.readFileSync(file, 'utf8');
const SECRETS = { password: 'ssh-pass-!', privateKey: '-----BEGIN KEY-----\nabc\n-----END KEY-----', passphrase: 'key-phrase-?' };
const legacy = () => ({
  servers: [
    { id: 'a', name: 'A', host: '192.0.2.1', username: 'root', password: SECRETS.password, history: [] },
    { id: 'b', name: 'B', host: '192.0.2.2', username: 'ubuntu', privateKey: SECRETS.privateKey, passphrase: SECRETS.passphrase, history: [] },
  ],
});
function assertNoPlainSecret(file) {
  const content = text(file);
  for (const secret of Object.values(SECRETS)) {
    assert.ok(!content.includes(JSON.stringify(secret).slice(1, -1)), `servers.json still holds ${secret.slice(0, 8)}...`);
  }
}

// ---- lib/vault.js

test('a sealed value opens with its key and its bound only', async () => {
  const { key } = await vault.createVault(PASSWORD);
  const other = (await vault.createVault(PASSWORD)).key; // another salt: another key
  const sealed = vault.seal(key, 'secret text', 'server:a:password');
  assert.ok(vault.isSealed(sealed));
  assert.ok(!sealed.data.includes('secret'));
  assert.strictEqual(vault.open(key, sealed, 'server:a:password'), 'secret text');
  assert.throws(() => vault.open(other, sealed, 'server:a:password'), /cannot be opened/);
  // A value copied to another server or field does not open.
  assert.throws(() => vault.open(key, sealed, 'server:b:password'), /cannot be opened/);
  assert.throws(() => vault.open(key, sealed, 'server:a:passphrase'), /cannot be opened/);
});

test('a changed sealed value is refused', async () => {
  const { key } = await vault.createVault(PASSWORD);
  const sealed = vault.seal(key, 'secret text', 'x');
  const raw = Buffer.from(sealed.data, 'base64');
  raw[raw.length - 1] ^= 1;
  assert.throws(() => vault.open(key, { enc: 'v1', data: raw.toString('base64') }, 'x'), /cannot be opened/);
  assert.throws(() => vault.open(key, { enc: 'v1', data: 'AAAA' }, 'x'), /damaged/);
  assert.throws(() => vault.open(key, 'plain text', 'x'), /not encrypted/);
});

test('the same text is sealed differently every time', async () => {
  const { key } = await vault.createVault(PASSWORD);
  assert.notStrictEqual(vault.seal(key, 'same', 'x').data, vault.seal(key, 'same', 'x').data);
});

test('openVault tells the right master password from a wrong one', async () => {
  const { vault: record, key } = await vault.createVault(PASSWORD);
  assert.ok(!JSON.stringify(record).includes(PASSWORD));
  assert.deepStrictEqual(await vault.openVault(record, PASSWORD), key);
  assert.strictEqual(await vault.openVault(record, 'correct horse batterz'), null);
  assert.strictEqual(await vault.openVault(record, ''), null);
  assert.strictEqual(await vault.openVault(record, undefined), null);
});

// A damaged or edited file must not make the Center use gigabytes of memory.
test('openVault refuses a vault record with unusable settings', async () => {
  const { vault: record } = await vault.createVault(PASSWORD);
  await assert.rejects(vault.openVault({ ...record, N: 2 ** 30 }, PASSWORD), /damaged/);
  await assert.rejects(vault.openVault({ ...record, N: 1000 }, PASSWORD), /damaged/);
  await assert.rejects(vault.openVault({ ...record, kdf: 'none' }, PASSWORD), /damaged/);
  await assert.rejects(vault.openVault(null, PASSWORD), /damaged/);
});

test('a master password needs 10 to 200 characters', () => {
  assert.match(vault.passwordProblem('123456789'), /at least 10/);
  assert.match(vault.passwordProblem(undefined), /at least 10/);
  assert.match(vault.passwordProblem('x'.repeat(201)), /at most 200/);
  assert.strictEqual(vault.passwordProblem('1234567890'), null);
});

test('wrong passwords are slowed after five in a row', () => {
  let clock = 1000;
  const limiter = vault.createAttemptLimiter({ now: () => clock });
  for (let i = 0; i < 4; i++) limiter.fail();
  assert.strictEqual(limiter.blockedFor(), 0);
  limiter.fail();
  assert.strictEqual(limiter.blockedFor(), 30000);
  clock += 29000;
  assert.strictEqual(limiter.blockedFor(), 1000);
  clock += 1000;
  assert.strictEqual(limiter.blockedFor(), 0);
  // The next wrong one closes the door again at once.
  limiter.fail();
  assert.strictEqual(limiter.blockedFor(), 30000);
  limiter.reset();
  assert.strictEqual(limiter.blockedFor(), 0);
  limiter.fail();
  assert.strictEqual(limiter.blockedFor(), 0);
});

// ---- lib/store.js with the vault

test('a new store waits for a master password and refuses to save a plain secret', () => {
  const file = tmpFile();
  const store = createStore(file);
  assert.strictEqual(store.state(), 'setup');
  assert.throws(() => store.update((d) => d.servers.push({ id: 'a', password: SECRETS.password })), (err) => err.code === 'locked');
  assert.deepStrictEqual(store.load(), { servers: [] });
  assertNoPlainSecret(file);
});

test('setup encrypts the secrets a file from before the vault holds', async () => {
  const file = tmpFile(legacy());
  const store = createStore(file);
  assert.strictEqual(store.state(), 'setup');
  await store.setup(PASSWORD);
  assert.strictEqual(store.state(), 'unlocked');
  assertNoPlainSecret(file);
  assert.ok(!text(file).includes(PASSWORD));
  const [a, b] = store.load().servers;
  assert.strictEqual(a.password, SECRETS.password);
  assert.strictEqual(b.privateKey, SECRETS.privateKey);
  assert.strictEqual(b.passphrase, SECRETS.passphrase);
  // Everything else stays readable in the file.
  const saved = JSON.parse(text(file));
  assert.strictEqual(saved.servers[0].host, '192.0.2.1');
  assert.strictEqual(saved.vault.kdf, 'scrypt');
  // load() does not hand out the vault record.
  assert.strictEqual(store.load().vault, undefined);
});

test('setup refuses a short password and a second master password', async () => {
  const file = tmpFile(legacy());
  const store = createStore(file);
  await assert.rejects(store.setup('short'), (err) => err.code === 'weak_password');
  assert.strictEqual(store.state(), 'setup');
  await store.setup(PASSWORD);
  await assert.rejects(store.setup('another password'), (err) => err.code === 'already_set');
});

test('a locked store gives no secrets, a restarted one starts locked', async () => {
  const file = tmpFile(legacy());
  const store = createStore(file);
  await store.setup(PASSWORD);
  store.lock();
  assert.strictEqual(store.state(), 'locked');
  assert.throws(() => store.load(), (err) => err.code === 'locked');

  // A new process: the key was only in memory.
  const restarted = createStore(file);
  assert.strictEqual(restarted.state(), 'locked');
  assert.throws(() => restarted.load(), (err) => err.code === 'locked');
  assert.strictEqual(await restarted.unlock('wrong password !'), false);
  assert.strictEqual(restarted.state(), 'locked');
  assert.strictEqual(await restarted.unlock(PASSWORD), true);
  assert.strictEqual(restarted.load().servers[0].password, SECRETS.password);
});

// A job that ends after a lock still records its result.
test('a locked store still records history and host keys, secrets untouched', async () => {
  const file = tmpFile(legacy());
  const store = createStore(file);
  await store.setup(PASSWORD);
  const before = JSON.parse(text(file)).servers[0].password;
  store.lock();
  const updated = store.updateServer('a', (s) => {
    s.hostKey = 'SHA256:x';
    s.history = [{ action: 'install', success: true }];
  });
  assert.ok(vault.isSealed(updated.password), 'updateServer must not hand out a readable secret');
  assert.deepStrictEqual(JSON.parse(text(file)).servers[0].password, before);
  // ...but a new secret cannot be saved while locked.
  assert.throws(() => store.update((d) => d.servers.push({ id: 'c', password: 'new-plain-secret' })), (err) => err.code === 'locked');
  assert.ok(!text(file).includes('new-plain-secret'));
  await store.unlock(PASSWORD);
  const a = store.load().servers[0];
  assert.strictEqual(a.password, SECRETS.password);
  assert.strictEqual(a.hostKey, 'SHA256:x');
});

test('a server added while unlocked is saved encrypted', async () => {
  const file = tmpFile();
  const store = createStore(file);
  await store.setup(PASSWORD);
  // A password that looks like a sealed value is still a password.
  store.update((d) => d.servers.push({ id: 'n', password: SECRETS.password, privateKey: undefined, passphrase: '' }));
  store.update((d) => d.servers.push({ id: 'odd', password: 'enc:v1:not-really' }));
  assertNoPlainSecret(file);
  assert.ok(!text(file).includes('enc:v1:not-really'));
  const [n, odd] = store.load().servers;
  assert.strictEqual(n.password, SECRETS.password);
  assert.strictEqual(n.passphrase, '');
  assert.strictEqual(odd.password, 'enc:v1:not-really');
});

test('a sealed secret moved to another server in the file does not open', async () => {
  const file = tmpFile(legacy());
  const store = createStore(file);
  await store.setup(PASSWORD);
  const data = JSON.parse(text(file));
  data.servers[1].password = data.servers[0].password; // an attacker's edit
  fs.writeFileSync(file, JSON.stringify(data));
  assert.throws(() => store.load(), /cannot be opened/);
});

test('changing the master password encrypts everything again', async () => {
  const file = tmpFile(legacy());
  const store = createStore(file);
  await store.setup(PASSWORD);
  const before = JSON.parse(text(file));
  assert.strictEqual(await store.changePassword('wrong password !', 'a new master password'), false);
  await assert.rejects(store.changePassword(PASSWORD, 'short'), (err) => err.code === 'weak_password');
  assert.deepStrictEqual(JSON.parse(text(file)), before);

  assert.strictEqual(await store.changePassword(PASSWORD, 'a new master password'), true);
  const after = JSON.parse(text(file));
  assert.notStrictEqual(after.vault.salt, before.vault.salt);
  assert.notDeepStrictEqual(after.servers[0].password, before.servers[0].password);
  assertNoPlainSecret(file);
  // Still unlocked, with the same secrets.
  assert.strictEqual(store.load().servers[1].privateKey, SECRETS.privateKey);

  const restarted = createStore(file);
  assert.strictEqual(await restarted.unlock(PASSWORD), false);
  assert.strictEqual(await restarted.unlock('a new master password'), true);
  assert.strictEqual(restarted.load().servers[0].password, SECRETS.password);
});

test('reset removes the servers and the master password', async () => {
  const file = tmpFile(legacy());
  const store = createStore(file);
  await store.setup(PASSWORD);
  store.lock();
  assert.deepStrictEqual(store.reset(), ['a', 'b']);
  assert.strictEqual(store.state(), 'setup');
  assert.deepStrictEqual(JSON.parse(text(file)), { servers: [] });
  await store.setup('a fresh master password');
  assert.deepStrictEqual(store.load(), { servers: [] });
});

// Only the store may read servers.json: a second reader would see sealed
// values or skip the lock.
test('only lib/store.js reads servers.json', () => {
  const root = path.join(__dirname, '..');
  const files = ['server.js', ...['lib', 'modules'].flatMap((d) => fs.readdirSync(path.join(root, d)).map((f) => path.join(d, f)))];
  for (const f of files.filter((name) => name !== path.join('lib', 'store.js'))) {
    const source = fs.readFileSync(path.join(root, f), 'utf8');
    assert.doesNotMatch(source, /readFileSync\(\s*SERVERS_FILE|writeFileSync\(\s*SERVERS_FILE/, `${f} reads servers.json itself`);
  }
});
