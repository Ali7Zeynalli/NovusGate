// ============ SSH ACCESS ============
//
// How people get into a server over SSH: whether passwords are accepted,
// and which keys the Center's account has (scripts/ssh-access.sh). The
// check ends with one line per key and one line for the settings:
//
//   [KEY] SHA256:... ED25519 256 plain ali@laptop
//   [STATE] password=on kbd=off pubkey=on root=yes ports=22 managed=no pending=no
//
// This module reads those lines, makes the Center's own key and checks what
// a request asks for.

const crypto = require('crypto');

const ACTIONS = ['check', 'center-key', 'add-key', 'remove-key', 'password-off', 'password-on'];
const FINGERPRINT = /^SHA256:[A-Za-z0-9+/]{43}$/;
// The comment the Center's own key carries in the server's key file.
const CENTER_KEY_COMMENT = 'novusgate-center';

const STATE_VALUES = {
  password: ['on', 'off'],
  kbd: ['on', 'off'],
  pubkey: ['on', 'off'],
  root: ['yes', 'no', 'prohibit-password', 'forced-commands-only', 'unknown'],
  managed: ['yes', 'no'],
  pending: ['yes', 'no'],
};

// parseReport returns { password, kbd, pubkey, root, ports, managed,
// pending, keys } from the output of a check, or null when the [STATE] line
// is missing or incomplete. on/off and yes/no become booleans, except root.
function parseReport(output) {
  const lines = String(output || '').split(/\r?\n/);
  const stateLines = lines.filter((line) => line.startsWith('[STATE] '));
  if (stateLines.length === 0) return null;
  const raw = {};
  for (const pair of stateLines[stateLines.length - 1].slice('[STATE] '.length).trim().split(/\s+/)) {
    const at = pair.indexOf('=');
    if (at < 1) return null;
    raw[pair.slice(0, at)] = pair.slice(at + 1);
  }
  for (const [name, allowed] of Object.entries(STATE_VALUES)) {
    if (!allowed.includes(raw[name])) return null;
  }
  if (!/^(unknown|\d{1,5}(,\d{1,5})*)$/.test(raw.ports || '')) return null;

  const keys = [];
  for (const line of lines) {
    const found = /^\[KEY\] (SHA256:[A-Za-z0-9+/]{43}) (\S+) (\d+) (plain|options) ?(.*)$/.exec(line);
    if (!found) continue;
    keys.push({ fingerprint: found[1], type: found[2], bits: Number(found[3]), options: found[4] === 'options', comment: found[5].trim() });
  }
  return {
    password: raw.password === 'on',
    kbd: raw.kbd === 'on',
    pubkey: raw.pubkey === 'on',
    root: raw.root,
    ports: raw.ports === 'unknown' ? [] : raw.ports.split(',').map(Number),
    managed: raw.managed === 'yes',
    pending: raw.pending === 'yes',
    keys,
  };
}

const fingerprintOf = (blob) => `SHA256:${crypto.createHash('sha256').update(blob).digest('base64').replace(/=+$/, '')}`;

// keyFingerprint returns the fingerprint of a private (or public) key as
// the server lists it, or null when the key cannot be read (a wrong
// passphrase, not a key).
function keyFingerprint(key, passphrase) {
  if (typeof key !== 'string' || key === '') return null;
  const { utils } = require('ssh2');
  const parsed = utils.parseKey(key, passphrase || undefined);
  if (parsed instanceof Error) return null;
  const one = Array.isArray(parsed) ? parsed[0] : parsed;
  return fingerprintOf(one.getPublicSSH());
}

// newKeyPair makes an ed25519 key pair: { privateKey, publicKey (one line),
// fingerprint }. ssh2 1.17.0's generator now and then returns a pair whose
// key is a byte or two short (measured: 7 of 3000); neither half of such a
// pair can be read, by ssh2 or by ssh-keygen. A pair is handed out only
// when both halves read back to the same key; otherwise another is made.
const KEY_ATTEMPTS = 10;
function newKeyPair(comment) {
  const { utils } = require('ssh2');
  for (let attempt = 0; attempt < KEY_ATTEMPTS; attempt++) {
    const pair = utils.generateKeyPairSync('ed25519', { comment });
    const fingerprint = keyFingerprint(pair.private);
    if (fingerprint && fingerprint === keyFingerprint(pair.public)) {
      return { privateKey: pair.private, publicKey: pair.public.trim(), fingerprint };
    }
  }
  throw new Error('No usable SSH key could be generated');
}

// generateCenterKey makes the key pair the Center logs in with after
// "Switch to a key": the private half goes into the vault, the public line
// into the server's key file.
const generateCenterKey = () => newKeyPair(CENTER_KEY_COMMENT);

const KEY_TYPES = [
  'ssh-ed25519',
  'ssh-rsa',
  'ecdsa-sha2-nistp256',
  'ecdsa-sha2-nistp384',
  'ecdsa-sha2-nistp521',
  'sk-ssh-ed25519@openssh.com',
  'sk-ecdsa-sha2-nistp256@openssh.com',
];
const MAX_KEY_LENGTH = 8192;

// publicKey checks a public key pasted into the page. It returns
// { line, fingerprint } with the key as one clean line, or { problem }.
function publicKey(text) {
  if (typeof text !== 'string' || text.trim() === '') return { problem: 'Paste a public key first' };
  if (/PRIVATE KEY/.test(text)) {
    return { problem: 'This is a PRIVATE key. Never paste it anywhere: the public half is in the .pub file beside it' };
  }
  const lines = text.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
  if (lines.length !== 1) return { problem: 'A public key is one line; this text has ' + lines.length };
  const line = lines[0];
  if (line.length > MAX_KEY_LENGTH) return { problem: 'This line is too long for a public key' };
  // Letters, digits and punctuation only: nothing a terminal or a page
  // could take for something else.
  if (!/^[\x20-\x7e]+$/.test(line)) return { problem: 'The key may hold plain ASCII characters only (also in its comment)' };
  const [type, body] = line.split(' ');
  if (!KEY_TYPES.includes(type)) {
    return { problem: 'The line must start with the key type (' + KEY_TYPES.slice(0, 3).join(', ') + ', ...): options before the key are not accepted' };
  }
  if (!body || !/^[A-Za-z0-9+/]+={0,3}$/.test(body)) return { problem: 'The key itself is missing or damaged' };
  const fingerprint = keyFingerprint(line);
  if (!fingerprint) return { problem: 'This is not a valid public key: it is damaged or cut off' };
  return { line, fingerprint };
}

// A login name as Linux accepts it: it is put into a shell command.
function validUser(name) {
  return typeof name === 'string' && /^[a-z_][a-z0-9_.-]{0,31}\$?$/i.test(name);
}

// requestProblem says what is wrong with a request body; '' when it is fine.
function requestProblem(body) {
  const action = body && body.action;
  if (!ACTIONS.includes(action)) return 'action must be one of: ' + ACTIONS.join(', ');
  if (action === 'add-key') return publicKey(body.publicKey).problem || '';
  if (action === 'remove-key' && !(typeof body.fingerprint === 'string' && FINGERPRINT.test(body.fingerprint))) {
    return 'fingerprint must be a key fingerprint (SHA256:...)';
  }
  return '';
}

module.exports = {
  ACTIONS,
  FINGERPRINT,
  CENTER_KEY_COMMENT,
  parseReport,
  keyFingerprint,
  newKeyPair,
  generateCenterKey,
  publicKey,
  validUser,
  requestProblem,
};
