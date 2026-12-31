const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createAutoLock, validMinutes, DEFAULT_MINUTES } = require('../lib/autolock');
const { createJobLock } = require('../lib/jobs');
const { createStore } = require('../lib/store');

// An unlocked Center stayed unlocked until it was stopped. It now locks
// itself after a time without activity.

const MINUTE = 60000;

// world is a Center with a clock the test moves.
function world({ minutes = 15 } = {}) {
  const w = { clock: 1000000, minutes, unlocked: true, busy: false, locks: 0 };
  w.autoLock = createAutoLock({
    minutes: () => w.minutes,
    unlocked: () => w.unlocked,
    busy: () => w.busy,
    lock: () => {
      w.locks += 1;
      w.unlocked = false;
    },
    now: () => w.clock,
  });
  return w;
}

test('it locks when the time without activity is over, not before', () => {
  const w = world();
  w.clock += 15 * MINUTE - 1;
  assert.strictEqual(w.autoLock.check(), false);
  assert.strictEqual(w.autoLock.remaining(), 1);
  w.clock += 1;
  assert.strictEqual(w.autoLock.check(), true);
  assert.strictEqual(w.locks, 1);
  // Locked: nothing more to do.
  w.clock += 60 * MINUTE;
  assert.strictEqual(w.autoLock.check(), false);
  assert.strictEqual(w.locks, 1);
  assert.strictEqual(w.autoLock.remaining(), null);
});

test('activity starts the time again', () => {
  const w = world();
  w.clock += 14 * MINUTE;
  w.autoLock.touch();
  w.clock += 14 * MINUTE;
  assert.strictEqual(w.autoLock.check(), false);
  assert.strictEqual(w.autoLock.remaining(), MINUTE);
  w.clock += MINUTE;
  assert.strictEqual(w.autoLock.check(), true);
});

// An install takes longer than the lock time: it must not lock in the
// middle, and the user gets the full time after it ends.
test('a running job keeps the Center open, the full time starts when it ends', () => {
  const w = world({ minutes: 5 });
  w.busy = true;
  for (let i = 0; i < 12; i++) {
    w.clock += 5 * MINUTE;
    assert.strictEqual(w.autoLock.check(), false);
  }
  w.busy = false;
  assert.strictEqual(w.autoLock.remaining(), 5 * MINUTE);
  w.clock += 5 * MINUTE - 1;
  assert.strictEqual(w.autoLock.check(), false);
  w.clock += 1;
  assert.strictEqual(w.autoLock.check(), true);
});

test('never (0) does not lock; a new setting counts from the last activity', () => {
  const w = world({ minutes: 0 });
  w.clock += 24 * 60 * MINUTE;
  assert.strictEqual(w.autoLock.check(), false);
  assert.strictEqual(w.autoLock.remaining(), null);
  w.minutes = 5;
  assert.strictEqual(w.autoLock.check(), true);
});

test('start checks by itself every few seconds', (t) => {
  t.mock.timers.enable({ apis: ['setInterval'] });
  const w = world({ minutes: 5 });
  const timer = w.autoLock.start(5000);
  t.after(() => clearInterval(timer));
  w.clock += 5 * MINUTE - 1;
  t.mock.timers.tick(5000);
  assert.strictEqual(w.locks, 0);
  w.clock += 1;
  t.mock.timers.tick(4999);
  assert.strictEqual(w.locks, 0);
  t.mock.timers.tick(1);
  assert.strictEqual(w.locks, 1);
});

test('the setting is whole minutes up to a day, 0 for never', () => {
  for (const ok of [0, 1, 5, 15, 60, 1440]) assert.strictEqual(validMinutes(ok), true, String(ok));
  for (const bad of [-1, 1.5, 1441, '15', null, undefined, NaN, Infinity]) assert.strictEqual(validMinutes(bad), false, String(bad));
  assert.strictEqual(DEFAULT_MINUTES, 15);
});

test('anyRunning sees a job on any server until it is released', () => {
  const jobs = createJobLock();
  assert.strictEqual(jobs.anyRunning(), false);
  const releaseA = jobs.tryStart('a', 'install');
  const releaseB = jobs.tryStart('b', 'update');
  assert.strictEqual(jobs.anyRunning(), true);
  releaseA();
  assert.strictEqual(jobs.anyRunning(), true);
  releaseB();
  assert.strictEqual(jobs.anyRunning(), false);
});

test('settings are kept in servers.json, readable while locked, and survive a new master password', async () => {
  const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'ng-settings-')), 'servers.json');
  const store = createStore(file);
  assert.deepStrictEqual(store.settings(), {});
  await store.setup('a master password');
  store.setSettings({ autoLockMinutes: 30 });
  store.update((d) => d.servers.push({ id: 'a', password: 'ssh-pass' }));
  store.lock();
  assert.deepStrictEqual(store.settings(), { autoLockMinutes: 30 });
  await store.unlock('a master password');
  await store.changePassword('a master password', 'another master password');
  assert.deepStrictEqual(createStore(file).settings(), { autoLockMinutes: 30 });
  assert.strictEqual(store.load().servers[0].password, 'ssh-pass');
});
