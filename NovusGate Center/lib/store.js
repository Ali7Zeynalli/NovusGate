const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const vaultLib = require('./vault');

// createStore keeps servers.json. Every change re-reads the file and writes
// it atomically (temp file + rename), so a long job that changes one server
// at its end does not drop servers added or edited meanwhile, and a crash
// never leaves half a file. A file that is not valid JSON is never
// overwritten: load and update throw instead.
//
// The SSH secrets of the servers are encrypted in the file (lib/vault.js).
// The store is in one of three states:
//  - "setup":    no master password yet (a new Center, or a file from before
//                the vault with plain secrets);
//  - "locked":   a master password is set, its key is not in memory;
//  - "unlocked": the key is in memory, load() returns readable secrets.
// A plain secret is never written: without a key the write is refused.
function createStore(file) {
  // The vault key. Only here, never on disk.
  let key = null;

  if (!fs.existsSync(file)) {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    write({ servers: [] });
  }

  // read returns the file as it is: secrets sealed.
  function read() {
    let data;
    try {
      data = JSON.parse(fs.readFileSync(file, 'utf8'));
    } catch (err) {
      throw new Error(`servers.json cannot be read (${err.message}); fix or restore it`);
    }
    if (!data || !Array.isArray(data.servers)) data = { servers: [] };
    return data;
  }

  function write(data) {
    for (const server of data.servers) {
      if (!vaultLib.hasPlainSecret(server)) continue;
      if (!key) throw new vaultLib.VaultError('locked', 'SSH credentials cannot be saved before the Center is unlocked');
      vaultLib.sealServer(key, server);
    }
    const tmp = `${file}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(data, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, file);
  }

  function state() {
    if (!read().vault) return 'setup';
    return key ? 'unlocked' : 'locked';
  }

  // load returns the servers with readable secrets. Locked: it throws.
  // Without a vault (setup) the file is returned as it is.
  function load() {
    const { vault, ...data } = read();
    if (!vault) return data;
    if (!key) throw new vaultLib.VaultError('locked', 'The Center is locked');
    return { ...data, servers: data.servers.map((s) => vaultLib.openServer(key, s)) };
  }

  // update runs fn on the current data and saves it; fn's result is returned.
  // It is synchronous, so no other request can interleave in Node. fn sees
  // the data as it is in the file (secrets sealed); a plain secret it adds
  // is sealed by the write.
  function update(fn) {
    const data = read();
    const result = fn(data);
    write(data);
    return result;
  }

  // updateServer changes one server; null when it does not exist (anymore).
  // It works while locked too (a job that ends after a lock still records
  // its result): the sealed secrets are written back unchanged.
  function updateServer(id, fn) {
    const data = read();
    const server = data.servers.find((s) => s.id === id);
    if (!server) return null;
    fn(server);
    write(data);
    return server;
  }

  // setup sets the first master password and encrypts the secrets that are
  // in the file as plain text.
  async function setup(password) {
    const problem = vaultLib.passwordProblem(password);
    if (problem) throw new vaultLib.VaultError('weak_password', problem);
    if (read().vault) throw new vaultLib.VaultError('already_set', 'A master password is already set');
    const created = await vaultLib.createVault(password);
    // From here on synchronous: nothing else writes in between.
    const data = read();
    if (data.vault) throw new vaultLib.VaultError('already_set', 'A master password is already set');
    key = created.key;
    write({ vault: created.vault, ...data });
  }

  // unlock puts the key in memory; false for a wrong password.
  async function unlock(password) {
    const { vault } = read();
    if (!vault) throw new vaultLib.VaultError('setup_required', 'No master password is set yet');
    const opened = await vaultLib.openVault(vault, password);
    if (!opened) return false;
    // The password was changed while this one was being checked: not valid anymore.
    if (read().vault.salt !== vault.salt) return false;
    key = opened;
    return true;
  }

  function lock() {
    key = null;
  }

  // changePassword encrypts every secret again under a new master password;
  // false when the current one is wrong.
  async function changePassword(current, next) {
    const problem = vaultLib.passwordProblem(next);
    if (problem) throw new vaultLib.VaultError('weak_password', problem);
    const { vault } = read();
    if (!vault) throw new vaultLib.VaultError('setup_required', 'No master password is set yet');
    const oldKey = await vaultLib.openVault(vault, current);
    if (!oldKey) return false;
    const created = await vaultLib.createVault(next);
    // From here on synchronous.
    const data = read();
    if (!data.vault || data.vault.salt !== vault.salt) {
      throw new vaultLib.VaultError('changed', 'The master password was changed meanwhile; try again');
    }
    const servers = data.servers.map((s) => vaultLib.openServer(oldKey, s));
    key = created.key;
    write({ ...data, vault: created.vault, servers });
    return true;
  }

  // reset is the way out of a forgotten master password: the secrets cannot
  // be read anymore, so every saved server is removed and the Center starts
  // over without a master password. It returns the removed servers' ids.
  function reset() {
    const data = read();
    const ids = data.servers.map((s) => s.id);
    key = null;
    write({ servers: [] });
    return ids;
  }

  // settings are the Center's own options (nothing secret); they can be
  // read while locked.
  const settings = () => read().settings || {};
  function setSettings(patch) {
    update((data) => {
      data.settings = { ...data.settings, ...patch };
    });
  }

  return { load, update, updateServer, state, setup, unlock, lock, changePassword, reset, settings, setSettings };
}

module.exports = { createStore };
