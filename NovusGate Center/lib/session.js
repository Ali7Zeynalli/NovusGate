const crypto = require('crypto');

// Sessions: who may use an unlocked Center. The master password unlocks the
// Center, but only the browser that entered it gets a session (a random
// token in an HttpOnly cookie). Another browser or program that reaches the
// port has no session and sees a locked Center, until it enters the master
// password itself. Sessions live in memory only: a lock, the auto-lock and
// a restart end all of them.

const TOKEN_BYTES = 32;
const digest = (token) => crypto.createHash('sha256').update(String(token)).digest('hex');

function createSessions() {
  // SHA-256 of each token: a dump of this set does not give a cookie away.
  const active = new Set();
  return {
    // create returns the token for a new session.
    create() {
      const token = crypto.randomBytes(TOKEN_BYTES).toString('base64url');
      active.add(digest(token));
      return token;
    },
    has: (token) => typeof token === 'string' && token !== '' && active.has(digest(token)),
    remove(token) {
      if (typeof token === 'string') active.delete(digest(token));
    },
    // keepOnly ends every session but this one (after a password change).
    keepOnly(token) {
      const keep = this.has(token);
      active.clear();
      if (keep) active.add(digest(token));
    },
    clear: () => active.clear(),
    count: () => active.size,
  };
}

// readCookie returns the value of one cookie from a Cookie header, or null.
function readCookie(header, name) {
  if (typeof header !== 'string') return null;
  for (const part of header.split(';')) {
    const at = part.indexOf('=');
    if (at > 0 && part.slice(0, at).trim() === name) return part.slice(at + 1).trim();
  }
  return null;
}

// sessionCookie is the Set-Cookie value. HttpOnly: page scripts cannot read
// it. SameSite=Strict: another site cannot make the browser send it. No
// Max-Age: it ends with the browser. No Secure: the Center is opened over
// plain http on localhost.
const sessionCookie = (name, token) => `${name}=${token}; Path=/; HttpOnly; SameSite=Strict`;
// endedCookie removes the cookie from the browser.
const endedCookie = (name) => `${name}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0`;

module.exports = { createSessions, readCookie, sessionCookie, endedCookie };
