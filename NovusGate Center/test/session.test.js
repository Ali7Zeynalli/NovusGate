const test = require('node:test');
const assert = require('node:assert');
const { createSessions, readCookie, sessionCookie, endedCookie } = require('../lib/session');
const { MASTER_PASSWORD, needsDependencies, startCenterCopy } = require('./center');

// The Center had no login: once it was unlocked, whoever reached its port
// could use it. Now only the browser that entered the master password can.

test('a session token is long, random and known only while it lives', () => {
  const sessions = createSessions();
  const a = sessions.create();
  const b = sessions.create();
  assert.notStrictEqual(a, b);
  assert.match(a, /^[A-Za-z0-9_-]{43}$/); // 32 random bytes
  assert.ok(sessions.has(a) && sessions.has(b));
  for (const bad of ['', 'x', a.slice(0, -1), `${a}x`, null, undefined, 42, {}]) assert.strictEqual(sessions.has(bad), false);
  sessions.remove(a);
  assert.ok(!sessions.has(a) && sessions.has(b));
  sessions.clear();
  assert.strictEqual(sessions.has(b), false);
  assert.strictEqual(sessions.count(), 0);
});

test('keepOnly ends every other session', () => {
  const sessions = createSessions();
  const [a, b, c] = [sessions.create(), sessions.create(), sessions.create()];
  sessions.keepOnly(b);
  assert.deepStrictEqual([a, b, c].map((token) => sessions.has(token)), [false, true, false]);
  // An unknown token keeps nothing (and does not become a session).
  sessions.keepOnly('not-a-session');
  assert.strictEqual(sessions.count(), 0);
  assert.strictEqual(sessions.has('not-a-session'), false);
});

test('readCookie finds one cookie among others', () => {
  assert.strictEqual(readCookie('a=1; ngc_session_3017=tok-en_1; b=2', 'ngc_session_3017'), 'tok-en_1');
  assert.strictEqual(readCookie('ngc_session_3017=abc', 'ngc_session_3017'), 'abc');
  // Another port's Center, a longer name, no cookie at all.
  assert.strictEqual(readCookie('ngc_session_3018=abc', 'ngc_session_3017'), null);
  assert.strictEqual(readCookie('xngc_session_3017=abc', 'ngc_session_3017'), null);
  assert.strictEqual(readCookie(undefined, 'ngc_session_3017'), null);
  assert.strictEqual(readCookie('garbage', 'ngc_session_3017'), null);
});

test('the cookie is hidden from scripts and from other sites', () => {
  assert.strictEqual(sessionCookie('n', 'tok'), 'n=tok; Path=/; HttpOnly; SameSite=Strict');
  assert.strictEqual(endedCookie('n'), 'n=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0');
});

// ---- The real Center, two browsers.

const SERVER_ROUTES = [
  ['GET', '/api/servers'],
  ['POST', '/api/servers'],
  ['GET', '/api/servers/x/status'],
  ['GET', '/api/servers/x/credentials'],
  ['GET', '/api/servers/x/jobs'],
  ['POST', '/api/servers/x/command'],
  ['DELETE', '/api/servers/x'],
];
async function assertClosed(call, label) {
  for (const [method, route] of SERVER_ROUTES) {
    const res = await call(method, route, method === 'GET' ? undefined : {});
    assert.strictEqual(res.status, 423, `${label}: ${method} ${route}`);
    assert.strictEqual(res.body.code, 'locked');
  }
}
const stateOf = async (call) => (await call('GET', '/api/vault')).body.state;

// terminalSays opens the terminal's socket as a browser does (Socket.IO over
// plain HTTP polling) and returns what the Center writes for start-session.
async function terminalSays(port, cookie) {
  const base = `http://127.0.0.1:${port}/socket.io/?EIO=4&transport=polling`;
  const headers = cookie ? { Cookie: cookie } : {};
  const get = async (url) => (await fetch(url, { headers, signal: AbortSignal.timeout(8000) })).text();
  const post = (url, body) => fetch(url, { method: 'POST', headers: { ...headers, 'Content-Type': 'text/plain;charset=UTF-8' }, body, signal: AbortSignal.timeout(8000) });
  const { sid } = JSON.parse((await get(base)).slice(1));
  const url = `${base}&sid=${sid}`;
  await post(url, '40');
  await get(url); // the namespace's "connected"
  await post(url, '42["start-session","no-such-server"]');
  const answer = await get(url);
  await post(url, '41');
  return answer;
}

test('only the browser that entered the master password can use the Center', { skip: needsDependencies }, async (t) => {
  const center = await startCenterCopy(t);
  const mine = center.call;
  const other = center.browser();

  const set = await center.setup();
  assert.strictEqual(set.status, 200);
  assert.strictEqual(set.body.state, 'unlocked');
  assert.strictEqual(set.setCookie.length, 1);
  assert.match(set.setCookie[0], new RegExp(`^ngc_session_${center.port}=[A-Za-z0-9_-]{43}; Path=/; HttpOnly; SameSite=Strict$`));
  // Sessions are in memory only.
  assert.ok(!center.file().includes(mine.cookie().split('=')[1]));

  // The Center is unlocked, but not for a browser without a session.
  assert.strictEqual((await mine('GET', '/api/servers')).status, 200);
  assert.strictEqual(await stateOf(other), 'locked');
  assert.strictEqual((await other('GET', '/api/vault')).body.locksIn, null);
  await assertClosed(other, 'no session');
  // A made-up cookie is no session.
  const guess = async (method, route, body) => {
    const res = await fetch(`http://127.0.0.1:${center.port}${route}`, {
      method,
      headers: { 'Content-Type': 'application/json', Cookie: `ngc_session_${center.port}=${'A'.repeat(43)}` },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    return { status: res.status, body: await res.json() };
  };
  await assertClosed(guess, 'forged cookie');

  // It cannot lock the Center, change its settings or its password, empty
  // it, or keep it awake.
  assert.strictEqual((await other('POST', '/api/vault/lock', {})).status, 423);
  assert.strictEqual((await other('POST', '/api/vault/autolock', { minutes: 0 })).status, 423);
  assert.strictEqual((await other('POST', '/api/vault/password', { current: MASTER_PASSWORD, next: 'another password' })).status, 423);
  assert.strictEqual((await other('POST', '/api/vault/reset', { confirm: 'DELETE' })).status, 409);
  await new Promise((done) => setTimeout(done, 1100));
  assert.strictEqual((await other('POST', '/api/vault/activity', {})).body.state, 'locked');
  assert.ok((await mine('GET', '/api/vault')).body.locksIn <= 899, 'a browser without a session kept the Center awake');
  assert.strictEqual(await stateOf(mine), 'unlocked');
  assert.strictEqual((await mine('GET', '/api/servers')).status, 200);

  // The terminal: only with a session.
  assert.match(await terminalSays(center.port, null), /The Center is locked/);
  assert.match(await terminalSays(center.port, `ngc_session_${center.port}=${'A'.repeat(43)}`), /The Center is locked/);
  assert.match(await terminalSays(center.port, mine.cookie()), /Server not found/);

  // The other browser signs in with the master password: a session of its own.
  assert.strictEqual((await other('POST', '/api/vault/unlock', { password: 'not the password' })).status, 401);
  assert.strictEqual(await stateOf(other), 'locked');
  const signedIn = await other('POST', '/api/vault/unlock', { password: MASTER_PASSWORD });
  assert.strictEqual(signedIn.status, 200);
  assert.strictEqual(signedIn.body.state, 'unlocked');
  assert.notStrictEqual(other.cookie(), mine.cookie());
  assert.strictEqual((await other('GET', '/api/servers')).status, 200);
  assert.strictEqual((await mine('GET', '/api/servers')).status, 200);

  // A new master password signs the other browsers out, not this one.
  const NEW_PASSWORD = 'a new master password';
  assert.strictEqual((await mine('POST', '/api/vault/password', { current: MASTER_PASSWORD, next: NEW_PASSWORD })).status, 200);
  assert.strictEqual((await mine('GET', '/api/servers')).status, 200);
  await assertClosed(other, 'after a password change');
  assert.strictEqual((await other('POST', '/api/vault/unlock', { password: MASTER_PASSWORD })).status, 401);
  assert.strictEqual((await other('POST', '/api/vault/unlock', { password: NEW_PASSWORD })).status, 200);

  // Lock signs every browser out and takes the cookie back.
  const oldCookie = other.cookie();
  const locked = await mine('POST', '/api/vault/lock', {});
  assert.strictEqual(locked.status, 200);
  assert.match(locked.setCookie[0], /Max-Age=0/);
  assert.strictEqual(mine.cookie(), null);
  await assertClosed(mine, 'after lock');
  await assertClosed(other, 'after lock, other browser');
  // One browser unlocks again: the other one's old cookie stays dead.
  assert.strictEqual((await mine('POST', '/api/vault/unlock', { password: NEW_PASSWORD })).status, 200);
  assert.strictEqual(other.cookie(), oldCookie);
  await assertClosed(other, 'old cookie after a new unlock');

  // A restart ends the sessions too.
  const beforeRestart = mine.cookie();
  await center.restart();
  assert.strictEqual(mine.cookie(), beforeRestart);
  await assertClosed(mine, 'after a restart');
});
