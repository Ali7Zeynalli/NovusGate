// Auto-lock: the Center locks itself (lib/vault.js) after a time without
// activity, so an unlocked Center left open on a computer does not stay
// open. It runs on the server: a closed browser tab does not stop it.
//
// Activity is what a person does: moving in the page (the page reports it),
// a change sent to the API, typing in the terminal. The page's own refresh
// every 10 seconds is not activity. A long job (install, update ...) keeps
// the Center open while it runs, and the full time starts when it ends.

const DEFAULT_MINUTES = 15;
const MAX_MINUTES = 1440;

// validMinutes: whole minutes up to a day; 0 means never.
const validMinutes = (value) => Number.isInteger(value) && value >= 0 && value <= MAX_MINUTES;

// createAutoLock:
//  - minutes():  the setting (0: never);
//  - unlocked(): is there anything to lock;
//  - busy():     does a long job run;
//  - lock():     what to do when the time is over.
function createAutoLock({ minutes, unlocked, busy, lock, now = Date.now }) {
  let last = now();

  function touch() {
    last = now();
  }

  // remaining: milliseconds until the lock; null when it will not lock
  // (set to never, or nothing is unlocked).
  function remaining() {
    const setting = minutes();
    if (!unlocked() || !(setting > 0)) return null;
    return Math.max(0, last + setting * 60000 - now());
  }

  // check locks when the time is over; true when it did.
  function check() {
    if (!unlocked()) return false;
    if (busy()) {
      touch();
      return false;
    }
    if (remaining() !== 0) return false;
    lock();
    return true;
  }

  // start checks every few seconds; the timer does not keep the process alive.
  function start(intervalMs = 5000) {
    const timer = setInterval(check, intervalMs);
    timer.unref();
    return timer;
  }

  return { touch, remaining, check, start };
}

module.exports = { DEFAULT_MINUTES, validMinutes, createAutoLock };
