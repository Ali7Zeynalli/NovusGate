const test = require('node:test');
const assert = require('node:assert');
const { newHostKey, startSshd } = require('./sshd');
const { needsDependencies, startCenterCopy } = require('./center');
const scripts = require('../lib/scripts');
const sshAccess = require('../lib/sshaccess');

// The Center's side of SSH access: what it reads out of the script's
// report, the key it makes for itself, and the route against ssh2's own
// server. That server plays a host the way scripts/ssh-access.sh leaves it
// (a model of its keys and of password login), so the tests can tell what
// the Center uploads and runs, that a change is kept only after a NEW login,
// and what happens when that login does not come. The script itself is
// tested in ssh-access.test.js.

const skip = needsDependencies;

const newPair = (comment = 'someone@laptop') => {
  const pair = sshAccess.newKeyPair(comment);
  return { privateKey: pair.privateKey, line: pair.publicKey, fingerprint: pair.fingerprint };
};

// ---- lib/sshaccess.js

const REPORT = [
  '[INFO] Checking SSH access (nothing is changed)...',
  '[WARN] Password login is on: whoever guesses the password of an account gets in.',
  '[KEY] SHA256:Jk8k/VDRjC62bJNjL3iuNt96c6G0cwxyd86Im0b+Igo ED25519 256 plain ali@laptop with space',
  '[KEY] SHA256:6SUEVKzUmilAn6ujL5v0rVDb/nc+CJH42DYNhtVCCi8 ECDSA 256 options ci',
  '[KEY] SHA256:cQ4EnSUcmlAA6kfpyDYLLXh4nKLW/CotqL/jlO5nYQI RSA 3072 plain ',
  '[STATE] password=on kbd=off pubkey=on root=prohibit-password ports=22,2222 managed=no pending=no',
].join('\n');

test('parseReport reads the settings and every key of a check', () => {
  assert.deepStrictEqual(sshAccess.parseReport(REPORT), {
    password: true,
    kbd: false,
    pubkey: true,
    root: 'prohibit-password',
    ports: [22, 2222],
    managed: false,
    pending: false,
    keys: [
      { fingerprint: 'SHA256:Jk8k/VDRjC62bJNjL3iuNt96c6G0cwxyd86Im0b+Igo', type: 'ED25519', bits: 256, options: false, comment: 'ali@laptop with space' },
      { fingerprint: 'SHA256:6SUEVKzUmilAn6ujL5v0rVDb/nc+CJH42DYNhtVCCi8', type: 'ECDSA', bits: 256, options: true, comment: 'ci' },
      { fingerprint: 'SHA256:cQ4EnSUcmlAA6kfpyDYLLXh4nKLW/CotqL/jlO5nYQI', type: 'RSA', bits: 3072, options: false, comment: '' },
    ],
  });
});

test('parseReport takes the last state line and refuses what it does not know', () => {
  const state = '[STATE] password=off kbd=off pubkey=on root=yes ports=22 managed=yes pending=yes';
  assert.strictEqual(sshAccess.parseReport(REPORT + '\r\n' + state + '\r\n').password, false);
  assert.strictEqual(sshAccess.parseReport(state).pending, true);
  assert.deepStrictEqual(sshAccess.parseReport(state.replace('ports=22', 'ports=unknown')).ports, []);
  for (const broken of [
    '',
    '[ERROR] sshd cannot read its configuration',
    state.replace('password=off', 'password=maybe'),
    state.replace(' pending=yes', ''),
    state.replace('ports=22', 'ports=22;reboot'),
    state.replace('root=yes', 'root=sometimes'),
  ]) {
    assert.strictEqual(sshAccess.parseReport(broken), null, broken);
  }
});

test('publicKey accepts one plain public key line and says why it refuses another text', { skip }, () => {
  const pair = newPair('ali@laptop');
  assert.deepStrictEqual(sshAccess.publicKey(`\r\n  ${pair.line}  \r\n\r\n`), { line: pair.line, fingerprint: pair.fingerprint });
  const [type, body] = pair.line.split(' ');
  assert.deepStrictEqual(sshAccess.publicKey(`${type} ${body}`), { line: `${type} ${body}`, fingerprint: pair.fingerprint }, 'a comment is not needed');
  const refused = [
    [undefined, /Paste a public key first/],
    ['   ', /Paste a public key first/],
    [pair.privateKey, /This is a PRIVATE key\. Never paste it anywhere/],
    [`${pair.line}\n${newPair().line}`, /one line; this text has 2/],
    [`from="1.2.3.4" ${pair.line}`, /must start with the key type/],
    [`${type} ${body.slice(0, 20)} cut`, /not a valid public key/],
    [`${type} not*base64 x`, /missing or damaged/],
    [`${pair.line} şəxsi`, /plain ASCII/],
    [`${type} ${'A'.repeat(9000)}`, /too long/],
  ];
  for (const [text, reason] of refused) assert.match(sshAccess.publicKey(text).problem, reason, String(text).slice(0, 40));
});

test('the Center\'s own key: a new one each time, with the fingerprint the server will list', { skip }, () => {
  const a = sshAccess.generateCenterKey();
  const b = sshAccess.generateCenterKey();
  assert.notStrictEqual(a.privateKey, b.privateKey);
  assert.match(a.privateKey, /^-----BEGIN OPENSSH PRIVATE KEY-----/);
  assert.match(a.publicKey, /^ssh-ed25519 [A-Za-z0-9+/=]+ novusgate-center$/);
  assert.match(a.fingerprint, sshAccess.FINGERPRINT);
  assert.strictEqual(sshAccess.keyFingerprint(a.publicKey), a.fingerprint, 'the private and the public half give one fingerprint');
  assert.strictEqual(sshAccess.publicKey(a.publicKey).fingerprint, a.fingerprint);
  // The same way a host key's fingerprint is counted (test/sshd.js).
  const host = newHostKey();
  assert.strictEqual(sshAccess.keyFingerprint(host.private), host.fingerprint);
  for (const none of [undefined, '', 'not a key']) assert.strictEqual(sshAccess.keyFingerprint(none), null);
});

// ssh2 1.17.0 now and then generates a pair with a shortened key that
// nothing can read. Here the generator is made to do that on purpose.
test('a key pair that cannot be read back is thrown away and another is made', { skip }, (t) => {
  const { utils } = require('ssh2');
  const real = utils.generateKeyPairSync;
  t.after(() => {
    utils.generateKeyPairSync = real;
  });
  const SHORT = { private: '-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n', public: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAH1w1vFgjuJVkZpYSgrhn9QqbFrUilQjN68RR0lf1q8o= c' };
  assert.strictEqual(sshAccess.keyFingerprint(SHORT.public), null, 'a key ssh2 really made: 31 bytes where 32 belong');
  let made = 0;
  utils.generateKeyPairSync = (...args) => {
    made += 1;
    return made <= 2 ? SHORT : real(...args);
  };
  const pair = sshAccess.generateCenterKey();
  assert.strictEqual(made, 3);
  assert.strictEqual(sshAccess.keyFingerprint(pair.privateKey), pair.fingerprint);
  assert.strictEqual(sshAccess.keyFingerprint(pair.publicKey), pair.fingerprint);
  // A generator that never gets it right ends in an error, not in a bad key.
  utils.generateKeyPairSync = () => SHORT;
  assert.throws(() => sshAccess.generateCenterKey(), /No usable SSH key could be generated/);
});

test('requestProblem and validUser let only known actions and plain names through', { skip }, () => {
  const pair = newPair();
  for (const action of sshAccess.ACTIONS.filter((a) => !['add-key', 'remove-key'].includes(a))) assert.strictEqual(sshAccess.requestProblem({ action }), '');
  assert.strictEqual(sshAccess.requestProblem({ action: 'add-key', publicKey: pair.line }), '');
  assert.strictEqual(sshAccess.requestProblem({ action: 'remove-key', fingerprint: pair.fingerprint }), '');
  assert.match(sshAccess.requestProblem(undefined), /action must be one of/);
  assert.match(sshAccess.requestProblem({ action: 'confirm' }), /action must be one of/, 'the confirmation is the Center\'s own step');
  assert.match(sshAccess.requestProblem({ action: 'add-key' }), /Paste a public key first/);
  for (const fingerprint of [undefined, 'SHA256:short', `${pair.fingerprint}; reboot`, ['x']]) {
    assert.match(sshAccess.requestProblem({ action: 'remove-key', fingerprint }), /fingerprint must be a key fingerprint/);
  }
  for (const name of ['root', 'deploy', 'www-data', 'svc_backup', 'a.b', 'Admin', 'machine$']) assert.ok(sshAccess.validUser(name), name);
  for (const name of ['', 'ro ot', 'root;id', '-rf', '$(id)', 'a'.repeat(40), undefined, 5]) assert.ok(!sshAccess.validUser(name), String(name));
});

// ---- the route

const events = (body) => String(body).split('\n\n').filter((e) => e.startsWith('data: ')).map((e) => JSON.parse(e.slice(6)));
const logOf = (body) => events(body).map((e) => e.text || '').join('');
const doneOf = (body) => events(body).find((e) => e.done);
const logins = (sshd, method) => sshd.seen.logins.filter((l) => l.method === method).length;
const PHASE = /novusgate-ssh-access-[0-9a-f]{12}\.sh (check|add-key|remove-key|password-off|password-on|confirm|undo)\b/;
const phases = (sshd) => sshd.seen.commands.map((c) => (c.match(PHASE) || [])[1]).filter(Boolean);

// host starts a Center with one saved server that behaves as the script
// leaves a real one. model: password (let in?), managed, pending, keys
// (public lines), acceptKeys (does a key log in?), stillOffers (passwords
// offered although the settings say off). on[phase](model, sshd) may answer
// instead.
async function host(t, { model: start = {}, on = {}, login = {} } = {}) {
  const center = await startCenterCopy(t);
  assert.strictEqual((await center.setup()).status, 200);
  const model = { password: true, managed: false, pending: false, keys: [], acceptKeys: true, stillOffers: false, ...start };
  const report = () => [
    ...model.keys.map((line) => `[KEY] ${sshAccess.keyFingerprint(line)} ED25519 256 plain ${line.split(' ').slice(2).join(' ')}`),
    `[STATE] password=${model.password ? 'on' : 'off'} kbd=off pubkey=on root=yes ports=22 managed=${model.managed ? 'yes' : 'no'} pending=${model.pending ? 'yes' : 'no'}`,
    '',
  ].join('\n');
  const steps = {
    check: () => ({ output: report() }),
    'add-key': (command) => {
      const file = command.match(/(\/tmp\/novusgate-ssh-key-[0-9a-f]{12}\.pub);/)[1];
      model.keys.push(sshd.seen.files[file].trim());
      return { output: '[OK] Added\n' };
    },
    'remove-key': (command) => {
      const fp = command.match(/'(SHA256:[^']+)'/)[1];
      model.keys = model.keys.filter((line) => sshAccess.keyFingerprint(line) !== fp);
      return { output: `[OK] Removed: ${fp}\n` };
    },
    'password-off': () => {
      Object.assign(model, { password: false, managed: true, pending: true });
      return { output: '[OK] Password login is off in the settings and the SSH service took them.\n' };
    },
    confirm: () => {
      model.pending = false;
      return { output: '[OK] Confirmed: password login stays off.\n' };
    },
    undo: () => {
      Object.assign(model, { password: true, managed: false, pending: false });
      return { output: '[ROLLBACK] done\n' };
    },
    'password-on': () => {
      Object.assign(model, { password: true, managed: false });
      return { output: '[OK] Password login is on again\n' };
    },
  };
  const sshd = await startSshd(newHostKey(), 0, {
    password: 'ssh-pass',
    keys: () => (model.acceptKeys ? model.keys : []),
    methods: () => (model.password || model.stillOffers ? ['publickey', 'password'] : ['publickey']),
    exec: (command) => {
      const phase = (command.match(PHASE) || [])[1];
      if (!phase) return undefined;
      return (on[phase] && on[phase](model, sshd, command)) || steps[phase](command);
    },
  });
  t.after(() => sshd.close());
  const added = await center.call('POST', '/api/servers', { name: 'ssh', host: '127.0.0.1', port: sshd.port, username: 'root', password: 'ssh-pass', ...login });
  const route = `/api/servers/${added.body.id}`;
  return { center, sshd, model, route, access: (body) => center.call('POST', `${route}/ssh-access`, body) };
}

test('check uploads the script, runs it for the saved account, asks for the login methods and removes it', { skip }, async (t) => {
  const other = newPair('ali@laptop');
  const s = await host(t, { model: { keys: [other.line] } });
  const res = await s.access({ action: 'check' });
  assert.strictEqual(res.status, 200);
  const done = doneOf(res.body);
  assert.strictEqual(done.success, true, logOf(res.body));
  const { checkedAt, ...state } = done.sshAccess;
  assert.ok(Date.now() - new Date(checkedAt).getTime() < 60000);
  assert.deepStrictEqual(state, {
    password: true,
    kbd: false,
    pubkey: true,
    root: 'yes',
    ports: [22],
    managed: false,
    pending: false,
    keys: [{ fingerprint: other.fingerprint, type: 'ED25519', bits: 256, options: false, comment: 'ali@laptop', center: false }],
    methods: ['publickey', 'password'],
    centerAuth: 'password',
    centerKey: null,
  });
  assert.match(logOf(res.body), /\[INFO\] Login methods this server offers the Center: publickey, password/);
  const [file] = Object.keys(s.sshd.seen.files);
  assert.match(file, /^\/tmp\/novusgate-ssh-access-[0-9a-f]{12}\.sh$/);
  assert.strictEqual(s.sshd.seen.files[file], scripts.SSH_ACCESS_SCRIPT);
  assert.deepStrictEqual(s.sshd.seen.commands, [`bash ${file} check 'root'`, `rm -f ${file}`]);
  // Asking for the methods sends no password: one login did, the question did not.
  assert.strictEqual(logins(s.sshd, 'password'), 1);
  // Remembered for the page; a check is not a line in the history.
  const [saved] = (await s.center.call('GET', '/api/servers')).body;
  assert.strictEqual(saved.sshAccess.checkedAt, checkedAt);
  assert.deepStrictEqual(saved.history, []);
  assert.strictEqual((await s.center.call('GET', `${s.route}/status`)).body.sshAccess.checkedAt, checkedAt);
});

test('a check whose report cannot be read is a failed check and remembers nothing', { skip }, async (t) => {
  const s = await host(t, { on: { check: () => ({ code: 1, output: '[ERROR] sshd cannot read its configuration: bad option\n' }) } });
  const done = doneOf((await s.access({ action: 'check' })).body);
  assert.strictEqual(done.success, false);
  assert.match(done.message, /The check did not finish/);
  assert.strictEqual(done.sshAccess, null);
  assert.strictEqual((await s.center.call('GET', '/api/servers')).body[0].sshAccess, null);
});

test('requests the route does not take are refused before anything reaches the server', { skip }, async (t) => {
  const s = await host(t);
  const pair = newPair();
  const refused = [
    [{ action: 'confirm' }, /action must be one of/],
    [{}, /action must be one of/],
    [{ action: 'add-key', publicKey: pair.privateKey }, /This is a PRIVATE key/],
    [{ action: 'remove-key', fingerprint: 'x' }, /fingerprint must be a key fingerprint/],
    [{ action: 'password-off' }, /The Center logs in to this server with a password: switch it to a key first, or it would lock itself out/],
  ];
  for (const [body, reason] of refused) {
    const res = await s.access(body);
    assert.strictEqual(res.status, 400, JSON.stringify(body));
    assert.match(res.body.error, reason);
  }
  assert.strictEqual((await s.center.call('POST', '/api/servers/nope/ssh-access', { action: 'check' })).status, 404);
  assert.deepStrictEqual(s.sshd.seen.logins, []);
  assert.deepStrictEqual(Object.keys(s.sshd.seen.files), []);
});

test('an account name with shell characters is not worked with', { skip }, async (t) => {
  const s = await host(t, { login: { username: 'root; id' } });
  const res = await s.access({ action: 'check' });
  assert.strictEqual(res.status, 400);
  assert.match(res.body.error, /login name of this server holds characters/);
  assert.deepStrictEqual(s.sshd.seen.logins, []);
});

test('add-key uploads the clean line as a file, the script adds it and the file is removed', { skip }, async (t) => {
  const pair = newPair('new person');
  const s = await host(t);
  const res = await s.access({ action: 'add-key', publicKey: `\n ${pair.line} \n` });
  const done = doneOf(res.body);
  assert.strictEqual(done.success, true, logOf(res.body));
  const keyFile = Object.keys(s.sshd.seen.files).find((f) => f.endsWith('.pub'));
  const script = Object.keys(s.sshd.seen.files).find((f) => f.endsWith('.sh'));
  assert.match(keyFile, /^\/tmp\/novusgate-ssh-key-[0-9a-f]{12}\.pub$/);
  assert.strictEqual(s.sshd.seen.files[keyFile], pair.line + '\n');
  assert.strictEqual(s.sshd.seen.commands[0], `bash ${script} add-key 'root' ${keyFile}; status=$?; rm -f ${keyFile}; exit $status`);
  assert.deepStrictEqual(done.sshAccess.keys.map((k) => [k.fingerprint, k.comment, k.center]), [[pair.fingerprint, 'new person', false]]);
  const [saved] = (await s.center.call('GET', '/api/servers')).body;
  assert.deepStrictEqual(saved.history.map((h) => [h.action, h.change, h.success]), [['ssh-access', 'add-key', true]]);
});

test('a key that is there already is no failure; a key the script refuses is', { skip }, async (t) => {
  const pair = newPair();
  const there = await host(t, { model: { keys: [pair.line] }, on: { 'add-key': () => ({ code: scripts.EXIT_SSH_NO_CHANGE, output: '[OK] This key is there already\n' }) } });
  assert.strictEqual(doneOf((await there.access({ action: 'add-key', publicKey: pair.line })).body).success, true);
  const refused = await host(t, { on: { 'add-key': () => ({ code: 1, output: '[ERROR] The keys of root are kept in /etc/ssh/keys/root, outside the home folder\n' }) } });
  const done = doneOf((await refused.access({ action: 'add-key', publicKey: pair.line })).body);
  assert.strictEqual(done.success, false);
  assert.match(done.message, /The key was not added/);
});

test('remove-key takes a key out by its fingerprint, but never the key the Center logs in with', { skip }, async (t) => {
  const own = newPair('center');
  const other = newPair('left the team');
  const s = await host(t, { model: { keys: [own.line, other.line] }, login: { password: undefined, privateKey: own.privateKey } });
  const refused = await s.access({ action: 'remove-key', fingerprint: own.fingerprint });
  assert.strictEqual(refused.status, 400);
  assert.match(refused.body.error, /This is the key the Center itself logs in with; it cannot be removed here/);
  assert.deepStrictEqual(s.sshd.seen.logins, []);

  const res = await s.access({ action: 'remove-key', fingerprint: other.fingerprint });
  const done = doneOf(res.body);
  assert.strictEqual(done.success, true, logOf(res.body));
  assert.ok(s.sshd.seen.commands[0].endsWith(`remove-key 'root' '${other.fingerprint}'`), s.sshd.seen.commands[0]);
  assert.deepStrictEqual(done.sshAccess.keys.map((k) => [k.fingerprint, k.center]), [[own.fingerprint, true]]);
  assert.strictEqual(done.sshAccess.centerAuth, 'key');
  assert.strictEqual(done.sshAccess.centerKey, own.fingerprint);
  assert.strictEqual(logins(s.sshd, 'password'), 0, 'a Center with a key sends no password');
});

test('center-key: a key of its own goes to the server, a login with nothing but the key proves it, then it is saved sealed', { skip }, async (t) => {
  const s = await host(t);
  const res = await s.access({ action: 'center-key' });
  const done = doneOf(res.body);
  assert.strictEqual(done.success, true, logOf(res.body));
  assert.deepStrictEqual(phases(s.sshd), ['add-key', 'check']);
  // The key is proven by a login of its own before anything is saved.
  assert.deepStrictEqual(s.sshd.seen.order.map((o) => (o === 'login' ? o : (o.match(PHASE) || ['', 'rm'])[1])), ['login', 'add-key', 'login', 'check', 'rm']);
  assert.strictEqual(s.model.keys.length, 1);
  assert.match(s.model.keys[0], /^ssh-ed25519 \S+ novusgate-center$/);
  const fingerprint = sshAccess.keyFingerprint(s.model.keys[0]);
  assert.strictEqual(done.sshAccess.centerAuth, 'key');
  assert.strictEqual(done.sshAccess.centerKey, fingerprint);
  assert.deepStrictEqual(done.sshAccess.keys.map((k) => [k.fingerprint, k.comment, k.center]), [[fingerprint, 'novusgate-center', true]]);
  assert.match(logOf(res.body), new RegExp(`The Center made a key of its own: ${fingerprint.replace(/[+/]/g, '\\$&')}`));
  // One login with the password, then one with the key: the proof.
  assert.strictEqual(logins(s.sshd, 'password'), 1);
  assert.ok(logins(s.sshd, 'publickey') >= 1);
  // In the file the key is sealed like the password, which stays.
  const [saved] = s.center.saved();
  assert.doesNotMatch(s.center.file(), /BEGIN OPENSSH PRIVATE KEY/);
  assert.strictEqual(typeof saved.privateKey, 'object');
  assert.strictEqual(typeof saved.password, 'object');
  assert.doesNotMatch(logOf(res.body), /PRIVATE KEY/);
  // From now on the Center logs in with the key, also after a restart and an unlock.
  const before = logins(s.sshd, 'password');
  assert.strictEqual(doneOf((await s.access({ action: 'check' })).body).success, true);
  assert.strictEqual(logins(s.sshd, 'password'), before);
  // A second key is not made.
  const again = await s.access({ action: 'center-key' });
  assert.strictEqual(again.status, 400);
  assert.match(again.body.error, /logs in to this server with a key already/);
  const [listed] = (await s.center.call('GET', '/api/servers')).body;
  assert.deepStrictEqual(listed.history.map((h) => [h.action, h.change, h.success]), [['ssh-access', 'center-key', true]]);
});

test('center-key: a server that does not let the new key in gets it taken out again, and the password stays in use', { skip }, async (t) => {
  const s = await host(t, { model: { acceptKeys: false } });
  const res = await s.access({ action: 'center-key' });
  const done = doneOf(res.body);
  assert.strictEqual(done.success, false);
  assert.match(done.message, /The server did not let the new key in, so the key was taken out again\. The Center keeps logging in with the password\./);
  assert.deepStrictEqual(phases(s.sshd), ['add-key', 'remove-key', 'check']);
  assert.deepStrictEqual(s.model.keys, []);
  assert.strictEqual(done.sshAccess.centerAuth, 'password');
  assert.match(logOf(res.body), /\[WARN\] The server refused the login: /);
  assert.doesNotMatch(logOf(res.body), /Login \d of 3 failed/, 'a refused login is not repeated');
  assert.strictEqual(s.center.saved()[0].privateKey, undefined);
  assert.strictEqual(doneOf((await s.access({ action: 'check' })).body).success, true, 'the password still works');
});

test('center-key: a key the script could not add is never logged in with', { skip }, async (t) => {
  const s = await host(t, { on: { 'add-key': () => ({ code: 1, output: '[ERROR] /root/.ssh could not be created.\n' }) } });
  const done = doneOf((await s.access({ action: 'center-key' })).body);
  assert.strictEqual(done.success, false);
  assert.match(done.message, /The key could not be put on the server/);
  assert.strictEqual(logins(s.sshd, 'publickey'), 0);
  assert.strictEqual(s.center.saved()[0].privateKey, undefined);
});

// A server the Center already logs in to with a key.
const keyed = (t, options = {}) => {
  const own = newPair('novusgate-center');
  return host(t, { ...options, model: { keys: [own.line], ...options.model }, login: { password: undefined, privateKey: own.privateKey } });
};

test('password-off is kept only after a NEW login with the key and after the server stopped offering passwords', { skip }, async (t) => {
  const s = await keyed(t);
  const res = await s.access({ action: 'password-off' });
  const done = doneOf(res.body);
  assert.strictEqual(done.success, true, logOf(res.body));
  assert.deepStrictEqual(phases(s.sshd), ['password-off', 'confirm', 'check']);
  assert.match(logOf(res.body), /\[INFO\] Logging in again with the key to confirm\.\.\.\n\[OK\] From outside, the server now offers: publickey\n\[OK\] Confirmed/);
  assert.strictEqual(done.sshAccess.password, false);
  assert.strictEqual(done.sshAccess.pending, false);
  assert.deepStrictEqual(done.sshAccess.methods, ['publickey']);
  // The confirmation went over another login than the change: an open
  // session proves nothing, sshd keeps it through a reload.
  const script = Object.keys(s.sshd.seen.files)[0];
  assert.deepStrictEqual(s.sshd.seen.order, [
    'login',
    `bash ${script} password-off 'root'`,
    'login',
    `bash ${script} confirm`,
    `bash ${script} check 'root'`,
    `rm -f ${script}`,
  ]);
  assert.strictEqual(logins(s.sshd, 'password'), 0);
  const [saved] = (await s.center.call('GET', '/api/servers')).body;
  assert.deepStrictEqual(saved.history.map((h) => [h.action, h.change, h.success]), [['ssh-access', 'password-off', true]]);
  assert.strictEqual(saved.sshAccess.password, false);
});

test('password-off: a refused new login is tried ONCE, and the change is put back over the session that is still open', { skip }, async (t) => {
  const s = await keyed(t, {
    on: {
      'password-off': (model, sshd) => {
        sshd.lockOut();
        return undefined;
      },
    },
  });
  const before = s.sshd.seen.logins.length;
  const res = await s.access({ action: 'password-off' });
  const done = doneOf(res.body);
  assert.strictEqual(done.success, false);
  assert.match(done.message, /The Center could not log in after the change, so the change was put back over the session that was still open\. No other login was tried/);
  assert.deepStrictEqual(phases(s.sshd), ['password-off', 'undo', 'check']);
  assert.match(logOf(res.body), /\[WARN\] The server refused the login: /);
  assert.doesNotMatch(logOf(res.body), /Login \d of 3 failed/);
  // The server's fail2ban counts refusals: after the one that failed, the
  // Center connects no more, not even to ask for the login methods.
  const connections = s.sshd.seen.logins.slice(before).filter((l) => l.method === 'none').length;
  assert.strictEqual(connections, 2, 'the login of the job and the one refused login');
  assert.strictEqual(done.sshAccess.methods, null);
  assert.strictEqual(s.model.password, true);
  assert.strictEqual(done.sshAccess.password, true);
  const [saved] = (await s.center.call('GET', '/api/servers')).body;
  assert.deepStrictEqual(saved.history.map((h) => [h.change, h.success]), [['password-off', false]]);
});

test('password-off: a server that does not answer is tried three times before the change is put back', { skip }, async (t) => {
  const s = await keyed(t, {
    on: {
      'password-off': (model, sshd) => {
        sshd.stopListening(); // the open session stays, new connections are refused
        return undefined;
      },
    },
  });
  const res = await s.access({ action: 'password-off' });
  const done = doneOf(res.body);
  assert.strictEqual(done.success, false);
  assert.match(logOf(res.body), /\[WARN\] Login 1 of 3 failed: connect ECONNREFUSED[\s\S]*\[WARN\] Login 3 of 3 failed: connect ECONNREFUSED/);
  assert.deepStrictEqual(phases(s.sshd), ['password-off', 'undo', 'check']);
  assert.strictEqual(s.model.password, true);
});

test('password-off: with the old session gone too, the Center confirms nothing and says the server undoes it by itself', { skip }, async (t) => {
  const s = await keyed(t, {
    on: {
      // As a firewall or a network that went away would: no new
      // connection, and the open session ends a moment after the answer.
      'password-off': (model, sshd) => {
        sshd.stopListening();
        setTimeout(() => sshd.drop(), 200);
        return undefined;
      },
    },
  });
  const res = await s.access({ action: 'password-off' });
  const done = doneOf(res.body);
  assert.strictEqual(done.success, false);
  const minutes = Math.round(scripts.SSH_ACCESS_CONFIRM_SECONDS / 60);
  assert.match(done.message, new RegExp(`The Center cannot log in after the change, so it was not confirmed\\. The server puts the old settings back by itself within ${minutes} minutes`));
  assert.deepStrictEqual(phases(s.sshd), ['password-off'], 'no confirmation was sent');
  assert.strictEqual(done.sshAccess, null);
  assert.strictEqual(s.model.pending, true, 'the timer on the server is what undoes it');
});

test('password-off: a server that still offers passwords is not confirmed; the old settings are put back', { skip }, async (t) => {
  const s = await keyed(t, { model: { stillOffers: true } });
  const res = await s.access({ action: 'password-off' });
  const done = doneOf(res.body);
  assert.strictEqual(done.success, false);
  assert.match(done.message, /Password login could not be seen to be off, so the old settings were put back\./);
  assert.match(logOf(res.body), /\[ERROR\] The server still offers password login after the change\./);
  assert.deepStrictEqual(phases(s.sshd), ['password-off', 'undo', 'check']);
  assert.strictEqual(s.model.pending, false);
});

test('password-off: what the script refuses or finds done already is not confirmed', { skip }, async (t) => {
  const refused = await keyed(t, { on: { 'password-off': () => ({ code: 1, output: '[ERROR] Password login stays on: 1 problem(s) above. Nothing was changed.\n' }) } });
  const failed = doneOf((await refused.access({ action: 'password-off' })).body);
  assert.strictEqual(failed.success, false);
  assert.match(failed.message, /Password login stays on\. See the log above\./);
  assert.deepStrictEqual(phases(refused.sshd), ['password-off', 'check']);

  const already = await keyed(t, { model: { password: false, managed: true }, on: { 'password-off': () => ({ code: scripts.EXIT_SSH_NO_CHANGE, output: '[OK] Password login is off already.\n' }) } });
  const done = doneOf((await already.access({ action: 'password-off' })).body);
  assert.strictEqual(done.success, true);
  assert.deepStrictEqual(phases(already.sshd), ['password-off', 'check']);
});

test('password-off: a confirmation that came too late is a failure, whatever the exit code says', { skip }, async (t) => {
  // The timer fired between the login and the confirmation.
  const s = await keyed(t, {
    on: {
      confirm: (model) => {
        Object.assign(model, { password: true, managed: false, pending: false });
        return { code: scripts.EXIT_SSH_NOTHING_TO_CONFIRM, output: '[ERROR] Nothing waits for a confirmation: the change was undone already.\n' };
      },
    },
  });
  const done = doneOf((await s.access({ action: 'password-off' })).body);
  assert.strictEqual(done.success, false);
  assert.match(done.message, /The change could not be confirmed/);
  assert.strictEqual(done.sshAccess.password, true);
});

test('password-on takes the setting away and the server offers passwords again', { skip }, async (t) => {
  const s = await keyed(t, { model: { password: false, managed: true } });
  const done = doneOf((await s.access({ action: 'password-on' })).body);
  assert.strictEqual(done.success, true);
  assert.deepStrictEqual(phases(s.sshd), ['password-on', 'check']);
  assert.strictEqual(done.sshAccess.password, true);
  assert.deepStrictEqual(done.sshAccess.methods, ['publickey', 'password']);

  const kept = await keyed(t, { model: { password: false }, on: { 'password-on': () => ({ code: 1, output: '[ERROR] Password login was turned off by this server\'s own configuration\n' }) } });
  const failed = doneOf((await kept.access({ action: 'password-on' })).body);
  assert.strictEqual(failed.success, false);
  assert.match(failed.message, /Password login was not turned on/);
});

test('one job at a time: SSH access waits for a job that runs on the server', { skip }, async (t) => {
  let release;
  const held = new Promise((resolve) => {
    release = resolve;
  });
  const s = await host(t);
  // The test server answers a command at once, so the first job is held
  // by starting the second while the first still connects.
  const first = s.access({ action: 'check' });
  const second = await s.access({ action: 'check' });
  release();
  await held;
  assert.strictEqual(second.status, 409);
  assert.match(second.body.error, /ssh-access-check is still running on ssh/);
  assert.strictEqual(doneOf((await first).body).success, true);
});
