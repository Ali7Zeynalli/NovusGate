const crypto = require('crypto');

// The vault: the SSH passwords, private keys and key passphrases of the saved
// servers are encrypted in servers.json with a key made from the master
// password. The password is asked in the page when the Center starts and the
// key stays in memory only, so a copy of the data folder (a backup, a zip of
// the project) does not give the servers' credentials away.
//
// Key: scrypt(master password, random salt). Each secret: AES-256-GCM with a
// random nonce, bound to its server and field, so a value copied to another
// server or field does not open.

const SECRET_FIELDS = ['password', 'privateKey', 'passphrase'];
// About 33 MB and a tenth of a second for each guess of the master password.
const KDF = { N: 32768, r: 8, p: 1 };
const KEY_BYTES = 32;
const NONCE_BYTES = 12;
const TAG_BYTES = 16;
const MIN_LENGTH = 10;
const MAX_LENGTH = 200;
const CHECK_TEXT = 'novusgate-center-vault';
const CHECK_BOUND = 'vault-check';

class VaultError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'VaultError';
    this.code = code;
  }
}

// passwordProblem says why a master password is not accepted; null when it is.
function passwordProblem(password) {
  if (typeof password !== 'string' || password.length < MIN_LENGTH) {
    return `The master password needs at least ${MIN_LENGTH} characters`;
  }
  if (password.length > MAX_LENGTH) return `The master password may have at most ${MAX_LENGTH} characters`;
  return null;
}

// validKdf refuses settings from a damaged or edited file that would make
// the Center use gigabytes of memory.
function validKdf(kdf) {
  const { N, r, p } = kdf || {};
  const powerOfTwo = Number.isInteger(N) && N >= 16384 && N <= 1048576 && (N & (N - 1)) === 0;
  return powerOfTwo && r === 8 && Number.isInteger(p) && p >= 1 && p <= 4;
}

function deriveKey(password, salt, kdf = KDF) {
  return new Promise((resolve, reject) => {
    const options = { N: kdf.N, r: kdf.r, p: kdf.p, maxmem: 256 * kdf.N * kdf.r };
    crypto.scrypt(password, salt, KEY_BYTES, options, (err, key) => (err ? reject(err) : resolve(key)));
  });
}

const isSealed = (value) => Boolean(value) && typeof value === 'object' && value.enc === 'v1' && typeof value.data === 'string';

// seal encrypts text; bound is what the value belongs to (not secret, but it
// must be the same when the value is opened).
function seal(key, text, bound) {
  const nonce = crypto.randomBytes(NONCE_BYTES);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce);
  cipher.setAAD(Buffer.from(bound, 'utf8'));
  const body = Buffer.concat([cipher.update(String(text), 'utf8'), cipher.final()]);
  return { enc: 'v1', data: Buffer.concat([nonce, cipher.getAuthTag(), body]).toString('base64') };
}

// open decrypts a sealed value; it throws for another key, another bound or
// changed data.
function open(key, sealed, bound) {
  if (!isSealed(sealed)) throw new VaultError('damaged', 'This value is not encrypted');
  const raw = Buffer.from(sealed.data, 'base64');
  if (raw.length < NONCE_BYTES + TAG_BYTES) throw new VaultError('damaged', 'The encrypted value is damaged');
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, raw.subarray(0, NONCE_BYTES));
    decipher.setAAD(Buffer.from(bound, 'utf8'));
    decipher.setAuthTag(raw.subarray(NONCE_BYTES, NONCE_BYTES + TAG_BYTES));
    return Buffer.concat([decipher.update(raw.subarray(NONCE_BYTES + TAG_BYTES)), decipher.final()]).toString('utf8');
  } catch {
    throw new VaultError('damaged', 'The encrypted value cannot be opened: wrong key or changed data');
  }
}

// createVault makes the record kept in servers.json for a new master
// password, and its key. The record holds no secret: the salt, the scrypt
// settings and a sealed known text that tells a right password from a wrong one.
async function createVault(password) {
  const salt = crypto.randomBytes(16);
  const key = await deriveKey(password, salt);
  const vault = { v: 1, kdf: 'scrypt', ...KDF, salt: salt.toString('base64'), check: seal(key, CHECK_TEXT, CHECK_BOUND) };
  return { vault, key };
}

// openVault returns the key for the master password, or null when the
// password is wrong.
async function openVault(vault, password) {
  if (!vault || vault.v !== 1 || vault.kdf !== 'scrypt' || !validKdf(vault) || typeof vault.salt !== 'string') {
    throw new VaultError('damaged', 'The vault record in servers.json is damaged');
  }
  if (typeof password !== 'string' || password.length === 0 || password.length > MAX_LENGTH) return null;
  const key = await deriveKey(password, Buffer.from(vault.salt, 'base64'), vault);
  try {
    return open(key, vault.check, CHECK_BOUND) === CHECK_TEXT ? key : null;
  } catch {
    return null;
  }
}

const boundOf = (server, field) => `server:${server.id}:${field}`;
const hasPlainSecret = (server) => SECRET_FIELDS.some((f) => typeof server[f] === 'string' && server[f] !== '');

// sealServer encrypts the secrets of a server that are still plain text
// (in place). Sealed ones are left as they are.
function sealServer(key, server) {
  for (const field of SECRET_FIELDS) {
    if (typeof server[field] === 'string' && server[field] !== '') {
      server[field] = seal(key, server[field], boundOf(server, field));
    }
  }
  return server;
}

// openServer returns a copy of a server with its secrets readable.
function openServer(key, server) {
  const copy = { ...server };
  for (const field of SECRET_FIELDS) {
    if (isSealed(copy[field])) copy[field] = open(key, copy[field], boundOf(server, field));
  }
  return copy;
}

// createAttemptLimiter slows guessing of the master password through the
// page: after `max` wrong passwords in a row every further wrong one closes
// the door for `wait` milliseconds. A right password starts the count again.
function createAttemptLimiter({ max = 5, wait = 30000, now = Date.now } = {}) {
  let failures = 0;
  let blockedUntil = 0;
  return {
    // Milliseconds still to wait; 0 when a try is allowed.
    blockedFor: () => Math.max(0, blockedUntil - now()),
    fail() {
      failures += 1;
      if (failures >= max) blockedUntil = now() + wait;
    },
    reset() {
      failures = 0;
      blockedUntil = 0;
    },
  };
}

module.exports = {
  SECRET_FIELDS,
  MIN_LENGTH,
  VaultError,
  passwordProblem,
  isSealed,
  seal,
  open,
  createVault,
  openVault,
  hasPlainSecret,
  sealServer,
  openServer,
  createAttemptLimiter,
};
