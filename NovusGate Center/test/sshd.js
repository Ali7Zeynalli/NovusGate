const crypto = require('node:crypto');
const { newKeyPair } = require('../lib/sshaccess');

// A small SSH server for tests (ssh2's own Server): it shows the host key it
// is given, lets in whoever sends a password (or only the password given)
// and answers every command with exit code 0. With keys() it also lets in
// the holders of those public keys, and methods() is the list of login
// methods it offers to whoever was refused.
// seen lists what a client sent after the key exchange, so a test can tell
// whether a password ever left the Center. seen.order holds "login" for
// every login that got in and each command, in the order they came.

function newHostKey() {
  const { utils } = require('ssh2');
  // Not ssh2's generator directly: now and then it returns a pair nothing
  // can read (lib/sshaccess.js, newKeyPair), and a test failed with it.
  const pair = newKeyPair('');
  // The fingerprint as OpenSSH counts it: SHA-256 of the public key blob.
  const blob = utils.parseKey(pair.publicKey).getPublicSSH();
  const digest = crypto.createHash('sha256').update(blob).digest('base64').replace(/=+$/, '');
  return { private: pair.privateKey, public: pair.publicKey, fingerprint: `SHA256:${digest}` };
}

// startSshd listens on 127.0.0.1 (port 0: any free port) with the host key.
// password: when given, any other password is refused. exec(command) may
// return { code, output } for a command (default: exit 0, no output).
// Files written over SFTP are kept in seen.files. lockOut() refuses every
// later login, as a firewall that closed SSH would; stopListening() takes no new connection; drop() ends the open
// connections. keys() returns public key lines that may log in, methods()
// the methods offered after a refusal (default: password).
function startSshd(hostKey, port = 0, { password, exec, keys, methods } = {}) {
  const { Server, utils } = require('ssh2');
  const OK = utils.sftp.STATUS_CODE.OK;
  const seen = { logins: [], commands: [], files: {}, order: [] };
  let lockedOut = false;
  const clients = new Set();
  let closing = null;
  const sshd = new Server({ hostKeys: [hostKey.private] }, (client) => {
    clients.add(client);
    client.on('close', () => clients.delete(client));
    client.on('error', () => {});
    client.on('authentication', (ctx) => {
      seen.logins.push({ method: ctx.method, password: ctx.password });
      const offered = methods ? methods() : ['password'];
      if (lockedOut) return ctx.reject(offered);
      if (ctx.method === 'publickey' && keys) {
        const known = keys()
          .map((line) => utils.parseKey(line))
          .find((key) => key.type === ctx.key.algo && key.getPublicSSH().equals(ctx.key.data));
        if (!known) return ctx.reject(offered);
        // First the client asks whether the key would do, then it signs.
        if (!ctx.signature || known.verify(ctx.blob, ctx.signature, ctx.hashAlgo) === true) return ctx.accept();
        return ctx.reject(offered);
      }
      // A client first asks with "none": make it send its password.
      if (ctx.method === 'password' && offered.includes('password') && (password === undefined || ctx.password === password)) return ctx.accept();
      return ctx.reject(offered);
    });
    client.on('ready', () => {
      seen.order.push('login');
      client.on('session', (acceptSession) => {
        const session = acceptSession();
        session.on('exec', (acceptExec, _reject, info) => {
          seen.commands.push(info.command);
          seen.order.push(info.command);
          const answer = (exec && exec(info.command)) || {};
          const stream = acceptExec();
          if (answer.output) stream.write(answer.output);
          stream.exit(answer.code || 0);
          stream.end();
        });
        // SFTP: enough to take a file (open, write, set mode, close).
        session.on('sftp', (acceptSftp) => {
          const sftp = acceptSftp();
          const open = new Map();
          sftp.on('OPEN', (id, filename) => {
            const handle = Buffer.from(String(open.size + 1));
            open.set(handle.toString(), { filename, chunks: [] });
            sftp.handle(id, handle);
          });
          sftp.on('WRITE', (id, handle, _offset, data) => {
            open.get(handle.toString()).chunks.push(Buffer.from(data));
            sftp.status(id, OK);
          });
          sftp.on('FSETSTAT', (id) => sftp.status(id, OK));
          sftp.on('SETSTAT', (id) => sftp.status(id, OK));
          sftp.on('CLOSE', (id, handle) => {
            const file = open.get(handle.toString());
            seen.files[file.filename] = Buffer.concat(file.chunks).toString('utf8');
            sftp.status(id, OK);
          });
        });
      });
    });
  });
  return new Promise((resolve, reject) => {
    sshd.on('error', reject);
    sshd.listen(port, '127.0.0.1', () => {
      resolve({
        port: sshd.address().port,
        seen,
        lockOut: () => {
          lockedOut = true;
        },
        // stopListening refuses new connections and keeps the open ones.
        stopListening: () => new Promise((done) => sshd.close(done)),
        drop: () => {
          for (const client of clients) client.end();
        },
        // close ends open connections too; a second call waits for the first.
        close: () => {
          closing ??= new Promise((done) => {
            // Not listening anymore (stopListening): only the clients are left.
            if (sshd.listening === false) done();
            else sshd.close(done);
            for (const client of clients) client.end();
          });
          return closing;
        },
      });
    });
  });
}

module.exports = { newHostKey, startSshd };
