const crypto = require('crypto');

// SSH host keys. A server proves who it is with its host key. The Center
// remembers the key's fingerprint at the first connection to a server
// ("trust on first use", as the ssh command does) and refuses to connect
// when a later connection shows another key: the root password or the
// private key must not be handed to whoever answers at that address.

// fingerprint returns a host key as OpenSSH prints it ("SHA256:" and the
// unpadded base64 of the key's SHA-256), so it can be compared with
// `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the server.
function fingerprint(key) {
  const digest = crypto.createHash('sha256').update(key).digest('base64');
  return `SHA256:${digest.replace(/=+$/, '')}`;
}

// HostKeyError: the server showed another key than the remembered one.
class HostKeyError extends Error {
  constructor(host, remembered, presented) {
    super(
      `The SSH host key of ${host} changed (remembered ${remembered}, now ${presented}). ` +
        'If you reinstalled this server, use "Forget host key" and connect again. ' +
        'If you did not, do not connect: someone may be between you and the server.'
    );
    this.name = 'HostKeyError';
    this.code = 'host_key_changed';
    this.remembered = remembered;
    this.presented = presented;
  }
}

// createHostKeyCheck returns the check for one connection to a server:
//  - verify(key): what ssh2 calls with the host's key. No key remembered
//    yet: remember it (remember(fingerprint)) and go on. The same key: go
//    on. Another key: stop.
//  - error(): the HostKeyError of a refused key, else null.
function createHostKeyCheck(server, remember = () => {}) {
  let refused = null;
  return {
    verify(key) {
      const presented = fingerprint(key);
      if (!server.hostKey) {
        remember(presented);
        return true;
      }
      if (server.hostKey === presented) return true;
      refused = new HostKeyError(server.host, server.hostKey, presented);
      return false;
    },
    error: () => refused,
  };
}

module.exports = { fingerprint, HostKeyError, createHostKeyCheck };
