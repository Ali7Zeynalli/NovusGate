const test = require('node:test');
const assert = require('node:assert');
const { listenHost, allowedHost, hostName } = require('../lib/listen');

const req = (host) => ({ headers: host === undefined ? {} : { host } });

// The Center has no login: started with `npm start` it listens on this
// computer only. In a container it must listen on every address (the
// published port decides), and HOST is the person's own choice.
test('listenHost: this computer by default, all addresses in a container, HOST wins', () => {
  assert.strictEqual(listenHost({}, false), '127.0.0.1');
  assert.strictEqual(listenHost({}, true), '0.0.0.0');
  assert.strictEqual(listenHost({ HOST: '192.168.1.5' }, false), '192.168.1.5');
  assert.strictEqual(listenHost({ HOST: '127.0.0.1' }, true), '127.0.0.1');
});

test('hostName takes the name out of a Host header', () => {
  assert.strictEqual(hostName('localhost:3017'), 'localhost');
  assert.strictEqual(hostName('LOCALHOST:3017'), 'localhost');
  assert.strictEqual(hostName('127.0.0.1'), '127.0.0.1');
  assert.strictEqual(hostName('[::1]:3017'), '[::1]');
  assert.strictEqual(hostName(''), '');
  assert.strictEqual(hostName(undefined), '');
});

test('allowedHost answers to local names and to CENTER_HOSTS only', () => {
  for (const ok of ['localhost:3017', '127.0.0.1:3017', '[::1]:3017', 'localhost']) {
    assert.strictEqual(allowedHost(req(ok), {}), true, ok);
  }
  // A rebinding page reaches 127.0.0.1 under its own name; a LAN address is
  // not answered either unless the person lists it.
  for (const bad of ['evil.example:3017', '192.168.1.5:3017', 'localhost.evil.example', '', undefined]) {
    assert.strictEqual(allowedHost(req(bad), {}), false, String(bad));
  }
  const env = { CENTER_HOSTS: 'center.lan, 192.168.1.5:3017' };
  assert.strictEqual(allowedHost(req('center.lan:3017'), env), true);
  assert.strictEqual(allowedHost(req('192.168.1.5:3017'), env), true);
  assert.strictEqual(allowedHost(req('evil.example'), env), false);
});
