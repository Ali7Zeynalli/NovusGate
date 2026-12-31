const { shellQuote } = require('./scripts');
const { createHostKeyCheck } = require('./hostkey');

// rememberHostKey stores the fingerprint a server showed at the first
// connection (server.js sets it to write servers.json).
let rememberHostKey = () => {};
function setHostKeyStore(remember) {
  rememberHostKey = remember;
}

// sshConfig is the ssh2 connect config for a saved server; installs, status
// checks, the log stream and the terminal all use it, so they authenticate
// the same way and all check the server's host key (lib/hostkey.js).
function sshConfig(server) {
  const config = {
    host: server.host,
    port: server.port || 22,
    username: server.username,
    readyTimeout: 30000,
  };
  if (server.privateKey) {
    config.privateKey = server.privateKey;
    if (server.passphrase) config.passphrase = server.passphrase;
  } else if (server.password) {
    config.password = server.password;
  }
  const check = createHostKeyCheck(server, (fp) => rememberHostKey(server.id, fp));
  config.hostVerifier = (key) => check.verify(key);
  // Not part of ssh2's config: sshError reads it to explain a refused key.
  Object.defineProperty(config, 'hostKeyCheck', { value: check, enumerable: false });
  return config;
}

// sshError is the error to show for a failed connection: a refused host key
// with its explanation, not ssh2's "Handshake failed".
function sshError(config, err) {
  return (config.hostKeyCheck && config.hostKeyCheck.error()) || err;
}

// asRoot runs a command as root: unchanged for root, otherwise through
// passwordless sudo (-n fails at once instead of waiting for a password).
function asRoot(server, command) {
  if (server.username === 'root') return command;
  return `sudo -n bash -c ${shellQuote(command)}`;
}

// ptyWindow validates a terminal size from the browser; null when unusable.
function ptyWindow(size) {
  if (!size) return null;
  const rows = Number(size.rows);
  const cols = Number(size.cols);
  const ok = (n) => Number.isInteger(n) && n > 0 && n <= 1000;
  if (!ok(rows) || !ok(cols)) return null;
  return { rows, cols, height: 0, width: 0 };
}

// connect opens an SSH connection whose exec runs every command as root
// (asRoot), so routes, modules and scripts need no sudo handling of their own.
function connect(server, ClientClass = require('ssh2').Client) {
  return new Promise((resolve, reject) => {
    const conn = new ClientClass();
    conn.on('ready', () => {
      const exec = conn.exec.bind(conn);
      conn.exec = (command, ...rest) => exec(asRoot(server, command), ...rest);
      resolve(conn);
    });
    const config = sshConfig(server);
    conn.on('error', (err) => reject(sshError(config, err)));
    conn.connect(config);
  });
}

// loginMethods asks a server which login methods it offers for the saved
// account ("publickey", "password", "keyboard-interactive"...) without
// trying to log in: the request names no method ("none") and the server
// answers with its list. No password and no key is sent. OpenSSH logs such
// a request as a disconnect before login, and fail2ban's sshd jail does not
// count it as a failed login. The exception: a server that refuses the
// account itself (AllowUsers and the like) logs that for every connection,
// and the jail counts each one, so nothing is asked after a refused login
// (both measured, docs/runbooks/ssh-access.md).
// It resolves with null when the server gave no list (not reachable,
// another host key).
function loginMethods(server, ClientClass = require('ssh2').Client) {
  return new Promise((resolve) => {
    const conn = new ClientClass();
    const config = sshConfig(server);
    delete config.password;
    delete config.privateKey;
    delete config.passphrase;
    config.readyTimeout = 15000;
    let asked = false;
    let methods = null;
    let answered = false;
    const answer = () => {
      if (answered) return;
      answered = true;
      resolve(methods);
    };
    config.authHandler = (left, _partial, next) => {
      if (!asked) {
        asked = true;
        return next('none');
      }
      methods = Array.isArray(left) ? left : null;
      return next(false); // the list is all that was wanted
    };
    // A server that lets "none" in asks for no login at all.
    conn.on('ready', () => {
      methods = ['none'];
      conn.end();
    });
    conn.on('error', answer);
    conn.on('close', answer);
    conn.connect(config);
  });
}

// uploadText writes text to a remote file with the given mode over SFTP.
function uploadText(conn, remotePath, text, mode) {
  return new Promise((resolve, reject) => {
    conn.sftp((err, sftp) => {
      if (err) return reject(err);
      sftp.writeFile(remotePath, text, { mode }, (writeErr) => {
        sftp.end();
        if (writeErr) reject(writeErr);
        else resolve();
      });
    });
  });
}

module.exports = { sshConfig, sshError, setHostKeyStore, asRoot, ptyWindow, connect, loginMethods, uploadText };
