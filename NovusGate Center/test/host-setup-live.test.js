const test = require('node:test');
const assert = require('node:assert');
const { newHostKey, startSshd } = require('./sshd');
const { needsDependencies, startCenterCopy } = require('./center');
const scripts = require('../lib/scripts');
const { parseState, componentsProblem } = require('../lib/hostsetup');

// The Center's side of Server setup, against ssh2's own server: what it
// uploads and runs, which requests it refuses, and that it remembers the
// state the server reported. The script itself is tested in
// host-setup.test.js.

const skip = needsDependencies;

// ---------- the [STATE] line and the request ----------

test('parseState reads the last [STATE] line', () => {
  const out = '[INFO] ...\n[STATE] updates=missing time=missing docker-logs=missing\n[OK] x\r\n[STATE] updates=ok time=na docker-logs=missing\n[OK] Done\n';
  assert.deepStrictEqual(parseState(out), { updates: 'ok', time: 'na', 'docker-logs': 'missing' });
  assert.deepStrictEqual(parseState('[STATE] updates=ok time=waiting docker-logs=ok'), { updates: 'ok', time: 'waiting', 'docker-logs': 'ok' });
});

test('parseState takes nothing it does not know', () => {
  for (const out of [
    '',
    undefined,
    'no state here',
    ' [STATE] updates=ok time=ok docker-logs=ok', // not at the start of a line
    '[STATE] updates=ok time=ok', // one is missing
    '[STATE] updates=ok time=ok docker-logs=great',
    '[STATE] updates=ok time=ok docker-logs=ok reboot=ok',
    '[STATE] updates time=ok docker-logs=ok',
  ]) {
    assert.strictEqual(parseState(out), null, String(out));
  }
});

test('componentsProblem accepts only the known names, each once', () => {
  assert.strictEqual(componentsProblem(['updates', 'time', 'docker-logs']), '');
  assert.strictEqual(componentsProblem(['time']), '');
  for (const list of [undefined, 'time', [], ['time', 'time'], ['reboot'], ['time; reboot'], [7], [['time']]]) {
    assert.notStrictEqual(componentsProblem(list), '', JSON.stringify(list));
  }
});

// ---------- the route ----------

// events reads the "data: {...}" lines of an SSE answer.
const events = (body) => String(body).split('\n\n').filter((e) => e.startsWith('data: ')).map((e) => JSON.parse(e.slice(6)));
const logOf = (body) => events(body).map((e) => e.text || '').join('');
const doneOf = (body) => events(body).find((e) => e.done);
const STATE = (updates, time, logs) => `[STATE] updates=${updates} time=${time} docker-logs=${logs}\n`;

// server starts a Center with one saved server; exec(args) answers the
// host-setup script by the arguments it is called with.
async function server(t, exec) {
  const center = await startCenterCopy(t);
  assert.strictEqual((await center.setup()).status, 200);
  const sshd = await startSshd(newHostKey(), 0, {
    exec: (command) => {
      const args = (command.match(/novusgate-host-setup-\w+\.sh ([a-z, -]+);/) || [])[1];
      return args ? exec(args, command) : undefined;
    },
  });
  t.after(() => sshd.close());
  const added = await center.call('POST', '/api/servers', { name: 'hs', host: '127.0.0.1', port: sshd.port, username: 'root', password: 'ssh-pass' });
  const route = `/api/servers/${added.body.id}`;
  const saved = async () => (await center.call('GET', '/api/servers')).body[0];
  return { center, sshd, route, saved, setup: (body) => center.call('POST', `${route}/host-setup`, body) };
}
const scriptRuns = (sshd) => sshd.seen.commands.filter((c) => c.includes('novusgate-host-setup'));

test('check uploads the script, runs it, removes it and remembers what it found', { skip }, async (t) => {
  const s = await server(t, () => ({ code: scripts.EXIT_SETUP_MISSING, output: '[MISSING] Time: no time service runs\n' + STATE('ok', 'missing', 'ok') }));
  const res = await s.setup({ action: 'check' });
  assert.strictEqual(res.status, 200);
  assert.match(logOf(res.body), /\[MISSING\] Time: no time service runs/);
  const done = doneOf(res.body);
  // Something missing is what a check is for: it worked.
  assert.strictEqual(done.success, true);
  assert.strictEqual(done.message, '');
  assert.deepStrictEqual({ ...done.hostSetup, checkedAt: 'x' }, { updates: 'ok', time: 'missing', 'docker-logs': 'ok', checkedAt: 'x' });
  assert.ok(Date.now() - Date.parse(done.hostSetup.checkedAt) < 60000);

  const [file] = Object.keys(s.sshd.seen.files);
  assert.match(file, /^\/tmp\/novusgate-host-setup-[0-9a-f]{12}\.sh$/);
  assert.strictEqual(s.sshd.seen.files[file], scripts.HOST_SETUP_SCRIPT);
  assert.deepStrictEqual(scriptRuns(s.sshd), [`export DEBIAN_FRONTEND=noninteractive; bash ${file} check; status=$?; rm -f ${file}; exit $status`]);

  const saved = await s.saved();
  assert.deepStrictEqual(saved.hostSetup, done.hostSetup, 'the list of servers carries it');
  assert.deepStrictEqual((saved.history || []).filter((h) => h.action === 'host-setup'), [], 'a check is not an action on the server');
  const status = await s.center.call('GET', `${s.route}/status`);
  assert.deepStrictEqual(status.body.hostSetup, done.hostSetup, 'the status carries it');
});

test('a check that ends without a state did not work, and the old state is kept', { skip }, async (t) => {
  let crash = false;
  const s = await server(t, () => (crash ? { code: 127, output: 'bash: line 3: syntax error\n' } : { code: 0, output: STATE('ok', 'ok', 'ok') }));
  const first = doneOf((await s.setup({ action: 'check' })).body);
  assert.strictEqual(first.success, true);
  crash = true;
  const second = doneOf((await s.setup({ action: 'check' })).body);
  assert.strictEqual(second.success, false);
  assert.match(second.message, /The check did not finish/);
  assert.strictEqual(second.hostSetup, null);
  assert.deepStrictEqual((await s.saved()).hostSetup, first.hostSetup);
});

test('apply runs the named components and records the result', { skip }, async (t) => {
  const s = await server(t, () => ({ code: 0, output: '[OK] Done\n' + STATE('ok', 'ok', 'missing') }));
  const res = await s.setup({ action: 'apply', components: ['updates', 'time'] });
  const done = doneOf(res.body);
  assert.strictEqual(done.success, true);
  assert.strictEqual(done.hostSetup['docker-logs'], 'missing');
  const [file] = Object.keys(s.sshd.seen.files);
  assert.deepStrictEqual(scriptRuns(s.sshd), [`export DEBIAN_FRONTEND=noninteractive; bash ${file} apply updates,time; status=$?; rm -f ${file}; exit $status`]);
  const saved = await s.saved();
  assert.strictEqual(saved.history[0].action, 'host-setup');
  assert.deepStrictEqual(saved.history[0].components, ['updates', 'time']);
  assert.strictEqual(saved.history[0].success, true);
  assert.deepStrictEqual(saved.hostSetup, done.hostSetup);
});

test('a set-up that failed says so, and still remembers where the server stands', { skip }, async (t) => {
  const s = await server(t, () => ({ code: 1, output: '[ERROR] Docker log limit: Docker refuses the new settings\n' + STATE('ok', 'ok', 'missing') }));
  const done = doneOf((await s.setup({ action: 'apply', components: ['docker-logs'] })).body);
  assert.strictEqual(done.success, false);
  assert.match(done.message, /Not everything could be set up/);
  const saved = await s.saved();
  assert.strictEqual(saved.history[0].success, false);
  assert.strictEqual(saved.hostSetup['docker-logs'], 'missing');
});

// A check that found something missing exits with EXIT_SETUP_MISSING; from
// apply the same exit code is a failure.
test('only exit 0 is a successful set-up', { skip }, async (t) => {
  const s = await server(t, () => ({ code: scripts.EXIT_SETUP_MISSING, output: STATE('ok', 'ok', 'ok') }));
  assert.strictEqual(doneOf((await s.setup({ action: 'apply', components: ['time'] })).body).success, false);
});

test('only check and apply with known components are taken', { skip }, async (t) => {
  const s = await server(t, () => ({ code: 0, output: STATE('ok', 'ok', 'ok') }));
  for (const body of [
    {},
    { action: 'confirm' },
    { action: 'check; reboot' },
    { action: 'apply' },
    { action: 'apply', components: [] },
    { action: 'apply', components: 'time' },
    { action: 'apply', components: ['time', 'reboot'] },
    { action: 'apply', components: ['time; reboot'] },
    { action: 'apply', components: ['time', 'time'] },
  ]) {
    assert.strictEqual((await s.setup(body)).status, 400, JSON.stringify(body));
  }
  assert.deepStrictEqual(scriptRuns(s.sshd), []);
  assert.deepStrictEqual(Object.keys(s.sshd.seen.files), []);
  assert.strictEqual((await s.center.call('POST', '/api/servers/no-such/host-setup', { action: 'check' })).status, 404);
});

// A fresh install sets the host up itself: the Center uploads the script for
// it, and the state the install prints is remembered, so the page shows it
// without a separate check.
test('a fresh install gets the script as a file and remembers the state it reports', { skip }, async (t) => {
  const center = await startCenterCopy(t);
  assert.strictEqual((await center.setup()).status, 200);
  const sshd = await startSshd(newHostKey(), 0, {
    exec: (command) => (/NovusGate (Server Installer|UPDATE)/i.test(command) ? { code: 0, output: 'working...\n' + STATE('ok', 'ok', 'ok') + 'done\n' } : undefined),
  });
  t.after(() => sshd.close());
  const added = await center.call('POST', '/api/servers', { name: 'new', host: '127.0.0.1', port: sshd.port, username: 'root', password: 'ssh-pass' });
  const route = `/api/servers/${added.body.id}`;

  // An update does not set the host up: nothing is uploaded, nothing remembered.
  const update = await center.call('POST', `${route}/install`, { source: 'server', update: true });
  assert.strictEqual(doneOf(update.body).success, true, logOf(update.body));
  assert.deepStrictEqual(Object.keys(sshd.seen.files), []);
  assert.strictEqual((await center.call('GET', '/api/servers')).body[0].hostSetup, null);

  const res = await center.call('POST', `${route}/install`, { source: 'server' });
  assert.strictEqual(doneOf(res.body).success, true, logOf(res.body));
  const [file] = Object.keys(sshd.seen.files);
  assert.match(file, /^\/tmp\/novusgate-host-setup-[0-9a-f]{12}\.sh$/);
  assert.strictEqual(sshd.seen.files[file], scripts.HOST_SETUP_SCRIPT);
  const install = sshd.seen.commands.find((c) => c.includes('NovusGate Server Installer'));
  assert.ok(install.includes(`HOST_SETUP_SCRIPT='${file}'`), 'the installer is told where the file is');
  const saved = (await center.call('GET', '/api/servers')).body[0];
  assert.deepStrictEqual({ ...saved.hostSetup, checkedAt: 'x' }, { updates: 'ok', time: 'ok', 'docker-logs': 'ok', checkedAt: 'x' });
});
