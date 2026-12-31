const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');

// Helpers for tests that start the real Center. It runs from a copy in a
// temp folder, so a test has its own servers.json and never touches the
// real one (a test sets a master password and adds servers). The packages
// come from the real folder's node_modules.

const ROOT = path.join(__dirname, '..');
const MASTER_PASSWORD = 'test master password';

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
const needsDependencies = hasDependencies() ? false : 'run npm install first';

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

// startCenterCopy returns:
//  - call(method, route, body): { status, body } of a request, as one
//    browser (it keeps the session cookie); browser() is another browser;
//  - file(): servers.json as text; saved(): its servers;
//  - restart(): stops the Center and starts it again on the same data;
//  - setup(): sets the master password (MASTER_PASSWORD) on a new Center.
async function startCenterCopy(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ng-center-'));
  for (const name of ['server.js', 'package.json', 'lib', 'modules', 'scripts', 'public']) {
    fs.cpSync(path.join(ROOT, name), path.join(dir, name), { recursive: true });
  }
  const port = await freePort();
  const env = { ...process.env, PORT: String(port), HOST: '127.0.0.1', NODE_PATH: path.join(ROOT, 'node_modules') };
  let child = null;

  async function start() {
    child = spawn(process.execPath, ['server.js'], { cwd: dir, env });
    let err = '';
    child.stderr.on('data', (d) => {
      err += String(d);
    });
    const running = child;
    await new Promise((resolve, reject) => {
      running.stdout.on('data', (d) => String(d).includes('NovusGate Center:') && resolve());
      running.on('exit', (code) => reject(new Error(`the Center stopped with code ${code}: ${err}`)));
    });
  }
  async function stop() {
    if (!child || child.exitCode !== null) return;
    const exited = new Promise((done) => child.once('exit', done));
    child.kill();
    await exited;
  }
  t.after(async () => {
    await stop();
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  });
  await start();

  // browser returns a call(method, route, body) that keeps its cookies as a
  // browser does: each one is a separate browser to the Center.
  function browser() {
    let cookie = null;
    const call = async (method, route, body) => {
      const headers = { 'Content-Type': 'application/json' };
      if (cookie) headers.Cookie = cookie;
      const res = await fetch(`http://127.0.0.1:${port}${route}`, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: AbortSignal.timeout(15000),
      });
      const setCookie = res.headers.getSetCookie();
      for (const line of setCookie) cookie = /Max-Age=0/i.test(line) ? null : line.split(';')[0];
      const text = await res.text();
      let parsed = text;
      try {
        parsed = JSON.parse(text);
      } catch {
        // not JSON (a stream): the text is returned
      }
      return { status: res.status, body: parsed, setCookie };
    };
    call.cookie = () => cookie;
    return call;
  }
  const call = browser();
  const file = () => fs.readFileSync(path.join(dir, 'data', 'servers.json'), 'utf8');
  return {
    call,
    file,
    dir,
    port,
    browser,
    saved: () => JSON.parse(file()).servers,
    restart: async () => {
      await stop();
      await start();
    },
    setup: () => call('POST', '/api/vault/setup', { password: MASTER_PASSWORD }),
  };
}

module.exports = { ROOT, MASTER_PASSWORD, needsDependencies, freePort, startCenterCopy };
