const test = require('node:test');
const assert = require('node:assert');
const { needsDependencies, startCenterCopy } = require('./center');

// Starts the real Center and sends names to the routes that put them into a
// shell command. Reading the source is not enough: a check that was called
// but not imported passed the text tests and broke every container button.
// No SSH is involved: a bad name is refused first, and a good one ends at
// "Server not found", because the server id does not exist.

const NO_SERVER = '/api/servers/no-such-server';

// The routes answer only when the Center is unlocked, so the test sets a
// master password first (in a copy of the Center, see center.js).
async function startCenter(t) {
  const center = await startCenterCopy(t);
  assert.strictEqual((await center.setup()).status, 200);
  return async (method, route, body) => (await center.call(method, route, body)).status;
}

const enc = encodeURIComponent;
const BAD = 'x; touch /tmp/pwned';

test('names are checked before they reach a shell', { skip: needsDependencies }, async (t) => {
  const send = await startCenter(t);
  for (const [label, method, route, body, want] of [
    ['bad container', 'POST', '/docker/stop', { container: BAD }, 400],
    ['good container', 'POST', '/docker/stop', { container: 'novusgate-web' }, 404],
    ['bad log container', 'GET', `/docker/logs/stream?container=${enc(BAD)}`, undefined, 400],
    ['bad image', 'DELETE', `/images/${enc(BAD)}`, undefined, 400],
    ['encoded twice', 'DELETE', `/images/${enc(enc(BAD))}`, undefined, 400],
    ['option as image', 'DELETE', '/images/--help', undefined, 400],
    ['good image', 'DELETE', `/images/${enc('ghcr.io/org/app:v1')}`, undefined, 404],
    ['bad volume', 'DELETE', `/volumes/${enc(BAD)}`, undefined, 400],
    ['good volume', 'DELETE', '/volumes/docker_pgdata', undefined, 404],
    ['bad jail', 'POST', '/fail2ban/unban', { jail: BAD, ip: '192.0.2.1' }, 400],
    ['bad address', 'POST', '/fail2ban/unban', { jail: 'sshd', ip: '192.0.2.1; id' }, 400],
    ['good unban', 'POST', '/fail2ban/unban', { jail: 'sshd', ip: '192.0.2.1' }, 404],
  ]) {
    await t.test(label, async () => {
      assert.strictEqual(await send(method, NO_SERVER + route, body), want);
    });
  }
});
