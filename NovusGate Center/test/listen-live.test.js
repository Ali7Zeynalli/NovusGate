const test = require('node:test');
const assert = require('node:assert');
const http = require('node:http');
const net = require('node:net');
const path = require('node:path');
const { spawn } = require('node:child_process');

// Starts the real Center and asks it under different names. The unit tests
// in listen.test.js check the rule; this checks that server.js applies it to
// the page, the API and the terminal's handshake.

const ROOT = path.join(__dirname, '..');

function hasDependencies() {
  try {
    require.resolve('express');
    require.resolve('socket.io');
    require.resolve('ssh2');
    return true;
  } catch {
    return false;
  }
}

function freePort() {
  return new Promise((resolve, reject) => {
    const probe = net.createServer();
    probe.on('error', reject);
    probe.listen(0, '127.0.0.1', () => {
      const { port } = probe.address();
      probe.close(() => resolve(port));
    });
  });
}

function get(port, route, host) {
  return new Promise((resolve, reject) => {
    const req = http.get({ host: '127.0.0.1', port, path: route, headers: { Host: host }, timeout: 3000 }, (res) => {
      res.resume();
      res.on('end', () => resolve(res.statusCode));
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', reject);
  });
}

test('the Center answers only to its own names', { skip: hasDependencies() ? false : 'run npm install first' }, async (t) => {
  const port = await freePort();
  const env = { ...process.env, PORT: String(port), HOST: '127.0.0.1', CENTER_HOSTS: 'center.lan' };
  const child = spawn(process.execPath, ['server.js'], { cwd: ROOT, env });
  t.after(() => child.kill());
  let out = '';
  await new Promise((resolve, reject) => {
    child.stdout.on('data', (d) => {
      out += String(d);
      if (out.includes('NovusGate Center:')) resolve();
    });
    child.on('exit', (code) => reject(new Error(`the Center stopped with code ${code}`)));
  });

  for (const [host, route, want] of [
    [`localhost:${port}`, '/', 200],
    [`127.0.0.1:${port}`, '/api/health', 200],
    [`center.lan:${port}`, '/api/health', 200],
    [`evil.example:${port}`, '/', 403],
    [`evil.example:${port}`, '/api/servers', 403],
    [`192.168.1.5:${port}`, '/api/servers', 403],
    [`evil.example:${port}`, '/socket.io/?EIO=4&transport=polling', 403],
    [`localhost:${port}`, '/socket.io/?EIO=4&transport=polling', 200],
  ]) {
    assert.strictEqual(await get(port, route, host), want, `${host} ${route}`);
  }
});

test('with HOST=127.0.0.1 other addresses of this computer are not served', { skip: hasDependencies() ? false : 'run npm install first' }, async (t) => {
  const port = await freePort();
  const child = spawn(process.execPath, ['server.js'], { cwd: ROOT, env: { ...process.env, PORT: String(port), HOST: '127.0.0.1' } });
  t.after(() => child.kill());
  await new Promise((resolve, reject) => {
    child.stdout.on('data', (d) => String(d).includes('NovusGate Center:') && resolve());
    child.on('exit', (code) => reject(new Error(`the Center stopped with code ${code}`)));
  });
  // The listening socket is bound to the loopback address only.
  const other = Object.values(require('node:os').networkInterfaces())
    .flat()
    .find((a) => a && a.family === 'IPv4' && !a.internal);
  if (!other) return t.skip('this machine has no other IPv4 address');
  await assert.rejects(
    new Promise((resolve, reject) => {
      const socket = net.connect({ host: other.address, port, timeout: 1500 }, () => {
        socket.destroy();
        resolve();
      });
      socket.on('timeout', () => socket.destroy(new Error('timeout')));
      socket.on('error', reject);
    }),
    `port ${port} must not answer on ${other.address}`
  );
});
