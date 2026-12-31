const test = require('node:test');
const assert = require('node:assert');
const { newHostKey, startSshd } = require('./sshd');
const { needsDependencies, startCenterCopy } = require('./center');

// Join VPN against a real SSH server: a script that stopped before it changed
// anything can go on with what the person decided.

const SCRIPT = '#!/bin/bash\n# NovusGate node installer. The enrollment token in it works once, for 15\necho hi\n';
const events = (body) => String(body).split('\n\n').filter((e) => e.startsWith('data: ')).map((e) => JSON.parse(e.slice(6)));

test('join-vpn offers to go on and passes the decision to the script', { skip: needsDependencies }, async (t) => {
  const center = await startCenterCopy(t);
  assert.strictEqual((await center.setup()).status, 200);
  const sshd = await startSshd(newHostKey(), 0, {
    exec: (command) => {
      if (!command.includes('novusgate-join-')) return undefined;
      if (!command.includes('--replace')) return { code: 40, output: 'STOPPED. Nothing on this server was changed.\n' };
      return command.includes('--ignore-routes') ? { code: 0 } : { code: 41 };
    },
  });
  t.after(() => sshd.close());
  const added = await center.call('POST', '/api/servers', { name: 'azure', host: '127.0.0.1', port: sshd.port, username: 'root', password: 'ssh-pass' });
  const join = async (options) => {
    const res = await center.call('POST', `/api/servers/${added.body.id}/join-vpn`, { script: SCRIPT, ...options });
    assert.strictEqual(res.status, 200);
    return { log: events(res.body).map((e) => e.text || '').join(''), done: events(res.body).find((e) => e.done) };
  };

  const first = await join({});
  assert.match(first.log, /STOPPED\. Nothing on this server was changed\./);
  assert.strictEqual(first.done.success, false);
  assert.strictEqual(first.done.next, 'replace');
  const second = await join({ replace: true });
  assert.deepStrictEqual([second.done.success, second.done.next], [false, 'ignoreRoutes']);
  const third = await join({ replace: true, ignoreRoutes: true });
  assert.deepStrictEqual([third.done.success, third.done.next, third.done.message], [true, undefined, '']);
  assert.strictEqual(Object.keys(sshd.seen.files).length, 3, 'the script is uploaded for every run and removed after it');
  assert.ok(Object.values(sshd.seen.files).every((text) => text === SCRIPT));
});
