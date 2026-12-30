const express = require('express');
const { Client } = require('ssh2');
const { sameOrigin } = require('./lib/origin');
const { listenHost, allowedHost } = require('./lib/listen');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const logService = require('./modules/log_service'); // Import Log Service
const fail2banModule = require('./modules/fail2ban'); // Import Fail2ban Module
const {
  GENERATE_INSTALL_SCRIPT,
  GENERATE_REINSTALL_SCRIPT,
  UNINSTALL_SCRIPT,
  UPDATE_SCRIPT,
  DATABASE_MIGRATE_SCRIPT,
  EXIT_ALREADY_INSTALLED,
  FIREWALL_ENGINE_SCRIPT,
  EXIT_ALREADY_NFT,
  FIREWALL_CONFIRM_SECONDS,
  HOST_SETUP_SCRIPT,
  EXIT_SETUP_MISSING,
  SSH_ACCESS_SCRIPT,
  EXIT_SSH_NO_CHANGE,
  SSH_ACCESS_CONFIRM_SECONDS,
  SECURITY_CHECK_SCRIPT,
  shellQuote,
} = require('./lib/scripts');
const { parseState: parseHostSetup, componentsProblem } = require('./lib/hostsetup');
const sshAccess = require('./lib/sshaccess');
const security = require('./lib/security');
const { endWithError } = require('./lib/sse');
const { runScript, streamCommand, doneMessage } = require('./lib/run');
const { createJobLogs, teeSSE } = require('./lib/joblog');
const { validateInstallConfig, validContainerName, validImageRef, validVolumeName } = require('./lib/validate');
const { createStore } = require('./lib/store');
const { createJobLock } = require('./lib/jobs');
const { createProjectArchive } = require('./lib/archive');
const { resolveProjectRoot } = require('./lib/projectRoot');
const { connect: connectSSH, sshConfig, sshError, setHostKeyStore, ptyWindow, loginMethods, uploadText } = require('./lib/ssh');
const { validateJoinScript, normalizeScript, joinCommand, joinOptions, joinResult } = require('./lib/join');
const { centerStale } = require('./lib/selfcheck');
const { createAttemptLimiter, MIN_LENGTH: MASTER_PASSWORD_MIN } = require('./lib/vault');
const { createAutoLock, validMinutes, DEFAULT_MINUTES } = require('./lib/autolock');
const { createSessions, readCookie, sessionCookie, endedCookie } = require('./lib/session');

const app = express();
// The Center answers only to the names it is opened by (localhost, or the
// ones in CENTER_HOSTS): another site that points its own name at this
// computer must not reach the page, the API or the terminal.
app.use((req, res, next) => {
  if (!allowedHost(req)) return res.status(403).json({ error: 'This address is not allowed' });
  next();
});
// Only the Center's own page may call the API: another site open in the
// same browser must not drive installs or read job logs, also not through
// a signed-in browser.
app.use('/api', (req, res, next) => {
  if (!sameOrigin(req)) return res.status(403).json({ error: 'Cross-origin requests are not allowed' });
  next();
});
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// Project paths: the mounted /project_root in the container, the folder
// above the Center with `npm start` (lib/projectRoot.js).
const PROJECT_ROOT = resolveProjectRoot(__dirname);
// The Center's own folder inside the mounted project: newer files there mean
// this running Center is out of date (see lib/selfcheck.js).
const CENTER_LIVE_DIR = path.join(PROJECT_ROOT, 'NovusGate Center');
const CENTER_REBUILD = 'cd "NovusGate Center" && docker compose up -d --build';
const PORT = process.env.PORT || 3017;
const DATA_DIR = path.join(__dirname, 'data');
const SERVERS_FILE = path.join(DATA_DIR, 'servers.json');

// Ensure data directory exists
if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

// servers.json: the SSH secrets in it are encrypted with the master password
// (lib/vault.js); every change re-reads the file and writes it atomically, so a
// long job that records its result at the end keeps changes made meanwhile.
const store = createStore(SERVERS_FILE);
// Full output of every long operation, kept unmasked and unlimited (lib/joblog.js).
const jobLogs = createJobLogs(path.join(DATA_DIR, 'jobs'));
const loadServers = () => store.load();

// One long operation per server at a time. startJob answers 409 and returns
// null when another one runs; otherwise it returns the release function.
const jobs = createJobLock();
function startJob(res, server, action) {
  const release = jobs.tryStart(server.id, action);
  if (!release) {
    res.status(409).json({ error: `${jobs.running(server.id)} is still running on ${server.name}; wait for it to finish` });
  }
  return release;
}

// logJob keeps the output of a job that does not stream (uninstall, prune).
function logJob(server, action, result) {
  try {
    const log = jobLogs.start(server.id, action, server);
    log.append((result.stdout || '') + (result.stderr || ''));
    log.finish(result.code === 0, result.code);
  } catch (err) {
    console.error('Job log not written:', err.message);
  }
}

// addHistory records an action on a server (newest first, last 50 kept).
// After some of them the last security check no longer describes the server.
function addHistory(id, entry, change = () => {}) {
  return store.updateServer(id, (s) => {
    change(s);
    if (s.security && security.CHANGED_BY.includes(entry.action)) s.security.stale = true;
    s.history = [{ ...entry, timestamp: new Date().toISOString() }, ...(s.history || [])].slice(0, 50);
  });
}

function generateId() {
  return Date.now().toString(36) + Math.random().toString(36).substr(2);
}

// SSH Connection helper
// Commands run as root: a non-root SSH user goes through sudo -n (lib/ssh).
const createSSHConnection = (server) => connectSSH(server);
// The first connection to a server remembers its SSH host key; later ones
// must show the same key (lib/hostkey.js).
setHostKeyStore((id, fingerprint) => {
  store.updateServer(id, (s) => {
    s.hostKey = fingerprint;
  });
});

// Execute SSH command
function execSSH(conn, command) {
  return new Promise((resolve, reject) => {
    conn.exec(command, (err, stream) => {
      if (err) return reject(err);
      
      let stdout = '';
      let stderr = '';
      
      stream.on('close', (code) => {
        resolve({ code, stdout, stderr });
      });
      stream.on('data', (data) => { stdout += data.toString(); });
      stream.stderr.on('data', (data) => { stderr += data.toString(); });
    });
  });
}

// ============ API ENDPOINTS ============

// ---- The vault and the login: the master password protects the saved SSH
// secrets (lib/vault.js) and is the login of the Center (lib/session.js).
// vaultState: "setup" (no master password yet), "locked" or "unlocked".
const vaultState = () => store.state();
const unlockAttempts = createAttemptLimiter();

// The browser that entered the master password holds a session. The cookie
// carries the port in its name: two Centers on one computer keep apart.
const sessions = createSessions();
const SESSION_COOKIE = `ngc_session_${PORT}`;
const sessionToken = (req) => readCookie(req.headers.cookie, SESSION_COOKIE);
// startSession signs this browser in (a session it had before ends).
function startSession(req, res) {
  sessions.remove(sessionToken(req));
  res.setHeader('Set-Cookie', sessionCookie(SESSION_COOKIE, sessions.create()));
}
// stateFor is the Center as one browser sees it: an unlocked Center is
// "locked" for a browser without a session.
function stateFor(req) {
  const state = vaultState();
  if (state !== 'unlocked') return state;
  return sessions.has(sessionToken(req)) ? 'unlocked' : 'locked';
}

// Auto-lock (lib/autolock.js): minutes without activity, 0 for never.
function autoLockMinutes() {
  const saved = store.settings().autoLockMinutes;
  return validMinutes(saved) ? saved : DEFAULT_MINUTES;
}
// Why the Center is locked: "idle" when it locked itself, so the page can say so.
let lockedBy = null;

// lockCenter forgets the key, ends every session and the open terminals: a
// terminal is a root shell, it must not outlive the lock. Jobs that run go
// on (they hold their connection already and record their result without
// the key).
function lockCenter(reason) {
  store.lock();
  sessions.clear();
  lockedBy = reason;
  for (const socket of io.sockets.sockets.values()) {
    socket.emit('output', '\r\nThe Center was locked: this session is closed.\r\n');
    socket.disconnect(true);
  }
}

const autoLock = createAutoLock({
  minutes: autoLockMinutes,
  unlocked: () => vaultState() === 'unlocked',
  busy: () => jobs.anyRunning(),
  lock: () => {
    console.log(`Locked after ${autoLockMinutes()} min without activity.`);
    lockCenter('idle');
  },
});

// vaultInfo is what a browser needs to know about the lock. state is the
// one this browser sees (pass it when the request has just changed it).
function vaultInfo(req, state = stateFor(req)) {
  const left = state === 'unlocked' ? autoLock.remaining() : null;
  return {
    state,
    minLength: MASTER_PASSWORD_MIN,
    autoLockMinutes: autoLockMinutes(),
    locksIn: left === null ? null : Math.ceil(left / 1000), // seconds
    lockedBy: vaultState() === 'locked' ? lockedBy : null,
  };
}

// vaultFail answers for an error of the vault routes: the store's own
// refusals keep their message and code, anything else is a server error.
function vaultFail(res, err) {
  const status = { weak_password: 400, already_set: 409, setup_required: 409, changed: 409 }[err.code];
  if (status) return res.status(status).json({ error: err.message, code: err.code });
  console.error('Vault error:', err.message);
  res.status(500).json({ error: 'The vault could not be used: ' + err.message });
}

// tooManyAttempts answers 429 while wrong master passwords are being slowed.
function tooManyAttempts(res) {
  const wait = Math.ceil(unlockAttempts.blockedFor() / 1000);
  if (wait <= 0) return false;
  res.status(429).json({ error: `Too many wrong passwords. Try again in ${wait} seconds.`, code: 'too_many_attempts', retryAfter: wait });
  return true;
}

// notSignedIn answers 423 to a browser that may not use the Center (yet).
function notSignedIn(req, res) {
  const state = stateFor(req);
  if (state === 'unlocked') return false;
  if (state === 'setup') res.status(423).json({ error: 'Set a master password first', code: 'setup_required' });
  else res.status(423).json({ error: 'The Center is locked: enter the master password', code: 'locked' });
  return true;
}

// GET /api/vault - what the page must ask for
app.get('/api/vault', (req, res) => {
  res.json(vaultInfo(req));
});

// POST /api/vault/setup - the first master password; encrypts the secrets
// that a servers.json from before the vault holds as plain text. The
// browser that sets it is signed in.
app.post('/api/vault/setup', async (req, res) => {
  try {
    await store.setup(req.body && req.body.password);
    autoLock.touch();
    startSession(req, res);
    res.json(vaultInfo(req, 'unlocked'));
  } catch (err) {
    vaultFail(res, err);
  }
});

// POST /api/vault/unlock - the master password: it unlocks a locked Center
// and signs this browser in (also when another browser unlocked it before).
app.post('/api/vault/unlock', async (req, res) => {
  if (tooManyAttempts(res)) return;
  try {
    if (await store.unlock(req.body && req.body.password)) {
      unlockAttempts.reset();
      lockedBy = null;
      autoLock.touch();
      startSession(req, res);
      return res.json(vaultInfo(req, 'unlocked'));
    }
    unlockAttempts.fail();
    res.status(401).json({ error: 'Wrong master password', code: 'wrong_password' });
  } catch (err) {
    vaultFail(res, err);
  }
});

// POST /api/vault/lock - forget the key, end every session and terminal;
// every browser is asked for the password again. Jobs that run go on.
app.post('/api/vault/lock', (req, res) => {
  if (vaultState() === 'setup') return res.status(409).json({ error: 'No master password is set yet', code: 'setup_required' });
  if (notSignedIn(req, res)) return;
  lockCenter('user');
  res.setHeader('Set-Cookie', endedCookie(SESSION_COOKIE));
  res.json(vaultInfo(req));
});

// POST /api/vault/activity - the page reports that a person uses it; the
// time until the auto-lock starts again. Only a signed-in browser counts.
app.post('/api/vault/activity', (req, res) => {
  if (stateFor(req) === 'unlocked') autoLock.touch();
  res.json(vaultInfo(req));
});

// POST /api/vault/autolock - { minutes }: lock after so many minutes
// without activity; 0 for never.
app.post('/api/vault/autolock', (req, res) => {
  if (notSignedIn(req, res)) return;
  const minutes = req.body && req.body.minutes;
  if (!validMinutes(minutes)) {
    return res.status(400).json({ error: 'Give whole minutes from 1 to 1440, or 0 for never', code: 'invalid_minutes' });
  }
  store.setSettings({ autoLockMinutes: minutes });
  autoLock.touch();
  res.json(vaultInfo(req));
});

// POST /api/vault/password - change the master password. The other
// browsers are signed out: they must enter the new one.
app.post('/api/vault/password', async (req, res) => {
  if (notSignedIn(req, res)) return;
  if (tooManyAttempts(res)) return;
  const { current, next } = req.body || {};
  try {
    if (await store.changePassword(current, next)) {
      unlockAttempts.reset();
      sessions.keepOnly(sessionToken(req));
      autoLock.touch();
      return res.json(vaultInfo(req));
    }
    unlockAttempts.fail();
    res.status(401).json({ error: 'The current master password is wrong', code: 'wrong_password' });
  } catch (err) {
    vaultFail(res, err);
  }
});

// POST /api/vault/reset - a forgotten master password: the secrets cannot
// be read anymore, so every saved server and its job logs are removed and
// the Center starts over. Only while the Center itself is locked: while it
// is open in some browser nobody without the password may empty it.
app.post('/api/vault/reset', (req, res) => {
  if (vaultState() !== 'locked') {
    return res.status(409).json({ error: 'The Center is open in another browser: start over is only for a locked Center', code: 'not_locked' });
  }
  if (!req.body || req.body.confirm !== 'DELETE') return res.status(400).json({ error: 'Type DELETE to confirm', code: 'not_confirmed' });
  for (const id of store.reset()) {
    // Job logs may hold passwords: they go with their server.
    try {
      jobLogs.remove(id);
    } catch (err) {
      console.error(`[joblog] logs of ${id} not removed: ${err.message}`);
    }
  }
  unlockAttempts.reset();
  sessions.clear();
  lockedBy = null;
  res.json(vaultInfo(req));
});

// Everything about the saved servers (their SSH secrets, job logs, the
// routes that connect to them) is for a signed-in browser of an unlocked
// Center only.
app.use('/api/servers', (req, res, next) => {
  if (notSignedIn(req, res)) return;
  // A change sent to the API is a person at work; the page's own refresh
  // (GET) is not.
  if (req.method !== 'GET') autoLock.touch();
  next();
});

// GET /api/servers - List all servers
// GET /api/center/status - is this running Center older than its folder?
app.get('/api/center/status', (req, res) => {
  const files = centerStale(__dirname, CENTER_LIVE_DIR);
  res.json({ stale: files.length > 0, files: files.slice(0, 20), rebuild: CENTER_REBUILD });
});

app.get('/api/servers', (req, res) => {
  const data = loadServers();
  // Don't send passwords
  const servers = data.servers.map(s => ({
    id: s.id,
    name: s.name,
    host: s.host,
    port: s.port,
    username: s.username,
    status: s.status,
    lastCheck: s.lastCheck,
    installedAt: s.installedAt,
    hostKey: s.hostKey || null, // fingerprint of the remembered SSH host key
    hostSetup: s.hostSetup || null, // the last host setup check
    sshAccess: s.sshAccess || null, // the last SSH access check
    security: security.securityOf(s), // the security overview, judged from the last checks
    history: s.history
  }));
  res.json(servers);
});

// POST /api/servers - Add new server
app.post('/api/servers', (req, res) => {
  const { name, host, port, username, password, privateKey, passphrase } = req.body;
  
  if (!name || !host || !username) {
    return res.status(400).json({ error: 'Name, host, and username are required' });
  }
  
  const server = {
    id: generateId(),
    name,
    host,
    port: port || 22,
    username,
    password,
    privateKey,
    passphrase,
    status: 'unknown',
    lastCheck: null,
    installedAt: null,
    history: []
  };
  
  store.update((data) => data.servers.push(server));

  res.json({ id: server.id, message: 'Server added' });
});

// DELETE /api/servers/:id/hostkey - forget the remembered SSH host key, so
// the next connection remembers the key the server shows then (after a
// reinstall of the server).
app.delete('/api/servers/:id/hostkey', (req, res) => {
  const server = store.updateServer(req.params.id, (s) => {
    delete s.hostKey;
  });
  if (!server) return res.status(404).json({ error: 'Server not found' });
  res.json({ message: 'Host key forgotten' });
});

// DELETE /api/servers/:id
app.delete('/api/servers/:id', (req, res) => {
  store.update((data) => {
    data.servers = data.servers.filter(s => s.id !== req.params.id);
  });
  // Its job logs may hold its passwords: they go with it.
  try {
    jobLogs.remove(req.params.id);
  } catch (err) {
    console.error(`[joblog] logs of ${req.params.id} not removed: ${err.message}`);
  }
  res.json({ message: 'Server deleted' });
});

// GET /api/servers/:id/status - Check server status
app.get('/api/servers/:id/status', async (req, res) => {
  const data = loadServers();
  const server = data.servers.find(s => s.id === req.params.id);
  
  if (!server) {
    return res.status(404).json({ error: 'Server not found' });
  }
  
  try {
    const conn = await createSSHConnection(server);
    
    // Check NovusGate installation
    const NovusGateCheck = await execSSH(conn, 'test -d /opt/NovusGate && echo "installed" || echo "not_installed"');
    const isInstalled = NovusGateCheck.stdout.trim() === 'installed';
    
    // Check Docker containers
    const dockerPs = await execSSH(conn, 'docker ps --format "{{.Names}}|{{.Status}}|{{.Ports}}" 2>/dev/null | grep -i novusgate || true');
    const containers = dockerPs.stdout.trim().split('\n').filter(Boolean).map(line => {
      const [name, status, ports] = line.split('|');
      return { name, status, ports };
    });
    
    // Check disk space - total and used
    const diskCheck = await execSSH(conn, "df -h / | tail -1 | awk '{print $2\"|\"$3\"|\"$4\"|\"$5}'");
    const diskParts = diskCheck.stdout.trim().split('|');
    const totalDisk = diskParts[0] || 'N/A';
    const usedDisk = diskParts[1] || 'N/A';
    const freeSpace = diskParts[2] || 'N/A';
    const diskPercent = diskParts[3] || 'N/A';
    
    // Check memory - total, used, available
    const memCheck = await execSSH(conn, "free -h | grep Mem | awk '{print $2\"|\"$3\"|\"$7}'");
    const memParts = memCheck.stdout.trim().split('|');
    const totalMemory = memParts[0] || 'N/A';
    const usedMemory = memParts[1] || 'N/A';
    const freeMemory = memParts[2] || 'N/A';
    
    // Check CPU usage
    const cpuCheck = await execSSH(conn, "top -bn1 | grep 'Cpu(s)' | awk '{print $2}' | cut -d'%' -f1");
    const cpuUsage = cpuCheck.stdout.trim() || 'N/A';
    
    // Check uptime
    const uptimeCheck = await execSSH(conn, "uptime -p 2>/dev/null || uptime | awk -F'up ' '{print $2}' | awk -F',' '{print $1}'");
    const uptime = uptimeCheck.stdout.trim() || 'N/A';

    // Which firewall engine NovusGate uses here: iptables (the older one)
    // or nft. Unset in .env means iptables.
    let firewallEngine = null;
    if (isInstalled) {
      const engineCheck = await execSSH(conn, "grep -E '^FIREWALL_ENGINE=' /opt/NovusGate/server/deployments/docker/.env 2>/dev/null | tail -n1 | cut -d= -f2- | tr -d ' \"\r' | tr '[:upper:]' '[:lower:]'");
      firewallEngine = engineCheck.stdout.trim() === 'nft' ? 'nft' : 'iptables';
    }
    
    conn.end();
    
    // Update server status
    server.status = isInstalled ? 'installed' : 'not_installed';
    server.lastCheck = new Date().toISOString();
    store.updateServer(server.id, (s) => {
      s.status = server.status;
      s.lastCheck = server.lastCheck;
    });

    res.json({
      id: server.id,
      name: server.name,
      host: server.host,
      status: server.status,
      isInstalled,
      containers,
      // Disk info
      totalDisk,
      usedDisk,
      freeSpace,
      diskPercent,
      // Memory info
      totalMemory,
      usedMemory,
      freeMemory,
      // CPU & Uptime
      cpuUsage,
      uptime,
      firewallEngine,
      // What the last host setup check found (not asked again here).
      hostSetup: server.hostSetup || null,
      // What the last SSH access check found (not asked again here).
      sshAccess: server.sshAccess || null,
      // The security overview from the last checks (not asked again here).
      security: security.securityOf(server),
      lastCheck: server.lastCheck,
      // Read again: the first connection has just remembered it.
      hostKey: (loadServers().servers.find((s) => s.id === server.id) || {}).hostKey || null
    });
    
  } catch (err) {
    store.updateServer(server.id, (s) => {
      s.status = 'offline';
      s.lastCheck = new Date().toISOString();
    });

    // Another host key than the remembered one: say so with both
    // fingerprints, so the page can offer to forget the old one.
    if (err.code === 'host_key_changed') {
      return res.status(409).json({
        error: err.message,
        code: err.code,
        remembered: err.remembered,
        presented: err.presented
      });
    }
    // The server refused the login. The page stops its 10-second refresh
    // for this: a wrong password repeated that often gets this computer
    // banned by the server's fail2ban (3 failed logins).
    if (err.level === 'client-authentication') {
      return res.status(502).json({
        error: 'The server refused the SSH login: check the user name and the password or key',
        code: 'ssh_auth_failed'
      });
    }
    res.status(500).json({ error: 'Unable to connect to server: ' + err.message });
  }
});

// GET /api/servers/:id/docker - Get Docker containers
app.get('/api/servers/:id/docker', async (req, res) => {
  const data = loadServers();
  const server = data.servers.find(s => s.id === req.params.id);
  
  if (!server) {
    return res.status(404).json({ error: 'Server not found' });
  }
  
  try {
    const conn = await createSSHConnection(server);
    
    const result = await execSSH(conn, `
      docker ps -a --format '{"name":"{{.Names}}","status":"{{.Status}}","image":"{{.Image}}","ports":"{{.Ports}}"}' 2>/dev/null || echo "[]"
    `);
    
    conn.end();
    
    const containers = result.stdout.trim().split('\n').filter(Boolean).map(line => {
      try {
        return JSON.parse(line);
      } catch {
        return null;
      }
    }).filter(Boolean);
    
    res.json(containers);
    
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Stream Docker Logs (Live) - Add this BEFORE or AFTER generic docker actions
app.get('/api/servers/:id/docker/logs/stream', async (req, res) => {
  const { container } = req.query;
  if (!validContainerName(container)) return res.status(400).json({ error: 'A valid container name is required' });

  const data = loadServers();
  const server = data.servers.find(s => s.id === req.params.id);
  
  if (!server) return res.status(404).json({ error: 'Server not found' });
  
  await logService.streamContainerLogs(server, container, req, res);
});

// POST /api/servers/:id/docker/:action - Control Docker container
app.post('/api/servers/:id/docker/:action', async (req, res) => {
  const { container } = req.body;
  const action = req.params.action; // start, stop, restart, remove
  
  if (!['start', 'stop', 'restart', 'remove', 'logs'].includes(action)) {
    return res.status(400).json({ error: 'Invalid action' });
  }
  if (!validContainerName(container)) {
    return res.status(400).json({ error: 'A valid container name is required' });
  }
  
  const data = loadServers();
  const server = data.servers.find(s => s.id === req.params.id);
  
  if (!server) {
    return res.status(404).json({ error: 'Server not found' });
  }
  
  try {
    const conn = await createSSHConnection(server);
    
    let command;
    if (action === 'logs') {
      command = `docker logs --tail 100 ${container}`;
    } else if (action === 'remove') {
      command = `docker rm -f ${container}`;
    } else {
      command = `docker ${action} ${container}`;
    }
    
    const result = await execSSH(conn, command);
    conn.end();
    
    addHistory(server.id, { action: `docker_${action}`, container, success: result.code === 0 });
    
    if (action === 'logs') {
      res.json({ logs: result.stdout + result.stderr });
    } else {
      res.json({ 
        success: result.code === 0, 
        output: result.stdout + result.stderr 
      });
    }
    
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// GET /api/servers/:id/images - Get Docker images
app.get('/api/servers/:id/images', async (req, res) => {
  const data = loadServers();
  const server = data.servers.find(s => s.id === req.params.id);
  
  if (!server) {
    return res.status(404).json({ error: 'Server not found' });
  }
  
  try {
    const conn = await createSSHConnection(server);
    // Include ID for dangling images that have no repository/tag
    const result = await execSSH(conn, `docker images --format '{"id":"{{.ID}}","repository":"{{.Repository}}","tag":"{{.Tag}}","size":"{{.Size}}","created":"{{.CreatedSince}}"}' 2>/dev/null`);
    conn.end();
    
    const images = result.stdout.trim().split('\n').filter(Boolean).map(line => {
      try { return JSON.parse(line); } catch { return null; }
    }).filter(Boolean);
    
    res.json(images);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// POST /api/servers/:id/prune - Prune unused Docker resources
app.post('/api/servers/:id/prune', async (req, res) => {
  const { type = 'all' } = req.body; // images, containers, volumes, all
  
  const data = loadServers();
  const server = data.servers.find(s => s.id === req.params.id);
  
  if (!server) {
    return res.status(404).json({ error: 'Server not found' });
  }
  
  const release = startJob(res, server, 'prune');
  if (!release) return;
  try {
    const conn = await createSSHConnection(server);

    let command;
    switch (type) {
      case 'images':
        command = 'docker image prune -af';
        break;
      case 'containers':
        command = 'docker container prune -f';
        break;
      case 'volumes':
        command = 'docker volume prune -f';
        break;
      default:
        command = 'docker system prune -af --volumes';
    }
    
    const result = await execSSH(conn, command);
    conn.end();
    logJob(server, `prune-${type}`, result);

    addHistory(server.id, { action: `prune_${type}`, success: result.code === 0 });

    res.json({ success: result.code === 0, output: result.stdout + result.stderr });
  } catch (err) {
    res.status(500).json({ error: err.message });
  } finally {
    release();
  }
});

// DELETE /api/servers/:id/images/:name - Delete Docker image
app.delete('/api/servers/:id/images/:name', async (req, res) => {
  const { name } = req.params; // already decoded by Express
  if (!validImageRef(name)) {
    return res.status(400).json({ error: 'A valid image name or id is required' });
  }

  const data = loadServers();
  const server = data.servers.find(s => s.id === req.params.id);
  
  if (!server) {
    return res.status(404).json({ error: 'Server not found' });
  }
  
  try {
    const conn = await createSSHConnection(server);
    const result = await execSSH(conn, `docker rmi -f ${name}`);
    conn.end();
    
    res.json({ success: result.code === 0, output: result.stdout + result.stderr });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// GET /api/servers/:id/volumes - Get Docker volumes
app.get('/api/servers/:id/volumes', async (req, res) => {
  const data = loadServers();
  const server = data.servers.find(s => s.id === req.params.id);
  
  if (!server) {
    return res.status(404).json({ error: 'Server not found' });
  }
  
  try {
    const conn = await createSSHConnection(server);
    const result = await execSSH(conn, `docker volume ls --format '{"name":"{{.Name}}","driver":"{{.Driver}}"}' 2>/dev/null`);
    conn.end();
    
    const volumes = result.stdout.trim().split('\n').filter(Boolean).map(line => {
      try { return JSON.parse(line); } catch { return null; }
    }).filter(Boolean);
    
    res.json(volumes);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// DELETE /api/servers/:id/volumes/:name - Delete Docker volume
app.delete('/api/servers/:id/volumes/:name', async (req, res) => {
  const { name } = req.params;
  if (!validVolumeName(name)) {
    return res.status(400).json({ error: 'A valid volume name is required' });
  }

  const data = loadServers();
  const server = data.servers.find(s => s.id === req.params.id);
  
  if (!server) {
    return res.status(404).json({ error: 'Server not found' });
  }
  
  try {
    const conn = await createSSHConnection(server);
    const result = await execSSH(conn, `docker volume rm -f ${name}`);
    conn.end();
    
    res.json({ success: result.code === 0, output: result.stdout + result.stderr });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// GET /api/servers/:id/credentials - Get credentials from server's .env file
app.get('/api/servers/:id/credentials', async (req, res) => {
  const data = loadServers();
  const server = data.servers.find(s => s.id === req.params.id);
  
  if (!server) {
    return res.status(404).json({ error: 'Server not found' });
  }
  
  try {
    const conn = await createSSHConnection(server);
    
    // Read .env file from server
    const envResult = await execSSH(conn, 'cat /opt/NovusGate/server/deployments/docker/.env 2>/dev/null || echo "NOT_FOUND"');
    
    if (envResult.stdout.trim() === 'NOT_FOUND') {
      conn.end();
      return res.status(404).json({ error: 'NovusGate not installed or .env file not found' });
    }
    
    // Parse .env file
    const envContent = envResult.stdout;
    const parseEnv = (key) => {
      const match = envContent.match(new RegExp(`^${key}=(.*)$`, 'm'));
      return match ? match[1].trim() : null;
    };
    
    const credentials = {
      adminUser: parseEnv('ADMIN_USERNAME') || 'admin',
      adminPass: parseEnv('ADMIN_PASSWORD'),
      apiKey: parseEnv('API_KEY'),
      dbName: parseEnv('DB_NAME'),
      dbUser: parseEnv('DB_USER'),
      dbPass: parseEnv('DB_PASSWORD'),
      jwtSecret: parseEnv('JWT_SECRET'),
      vpnIp: parseEnv('VPN_IP') || '10.99.0.1'
    };
    
    conn.end();
    res.json(credentials);
    
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// GET /api/servers/:id/vpn-config - Get admin VPN config from server
app.get('/api/servers/:id/vpn-config', async (req, res) => {
  const data = loadServers();
  const server = data.servers.find(s => s.id === req.params.id);
  
  if (!server) {
    return res.status(404).json({ error: 'Server not found' });
  }
  
  try {
    const conn = await createSSHConnection(server);
    
    // Try to read admin VPN config - check multiple locations
    const configResult = await execSSH(conn, `
      if [ -f /tmp/admin-vpn.conf ]; then
        cat /tmp/admin-vpn.conf
      elif [ -f /opt/NovusGate/admin-vpn.conf ]; then
        cat /opt/NovusGate/admin-vpn.conf
      elif [ -f /root/admin-vpn.conf ]; then
        cat /root/admin-vpn.conf
      else
        echo "NOT_FOUND"
      fi
    `);
    
    conn.end();
    
    if (configResult.stdout.trim() === 'NOT_FOUND') {
      return res.status(404).json({ error: 'VPN config not found. It may have been deleted after installation.' });
    }
    
    res.json({ config: configResult.stdout.trim() });
    
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// POST /api/servers/:id/uninstall - Clean uninstall NovusGate
app.post('/api/servers/:id/uninstall', async (req, res) => {
  const data = loadServers();
  const server = data.servers.find(s => s.id === req.params.id);
  
  if (!server) {
    return res.status(404).json({ error: 'Server not found' });
  }
  
  const release = startJob(res, server, 'uninstall');
  if (!release) return;
  try {
    const conn = await createSSHConnection(server);
    const result = await execSSH(conn, UNINSTALL_SCRIPT);
    conn.end();
    logJob(server, 'uninstall', result);

    addHistory(server.id, { action: 'uninstall', success: result.code === 0 }, (s) => {
      s.status = 'not_installed';
    });

    res.json({ success: result.code === 0, output: result.stdout + result.stderr });
  } catch (err) {
    res.status(500).json({ error: err.message });
  } finally {
    release();
  }
});

// GET /api/servers/:id/jobs - the server's job logs, newest first
app.get('/api/servers/:id/jobs', (req, res) => {
  const server = loadServers().servers.find(s => s.id === req.params.id);
  if (!server) return res.status(404).json({ error: 'Server not found' });
  res.json({ jobs: jobLogs.list(server.id) });
});

// GET /api/servers/:id/jobs/:name - one job log as text (?download=1 saves it)
app.get('/api/servers/:id/jobs/:name', (req, res) => {
  if (!loadServers().servers.some(s => s.id === req.params.id)) {
    return res.status(404).json({ error: 'Server not found' });
  }
  const file = jobLogs.open(req.params.id, req.params.name);
  if (!file) return res.status(404).json({ error: 'Job log not found' });
  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  if (req.query.download) {
    res.setHeader('Content-Disposition', `attachment; filename="${req.params.name}"`);
  }
  fs.createReadStream(file).pipe(res);
});

// POST /api/servers/:id/install - Install NovusGate
app.post('/api/servers/:id/install', async (req, res) => {
  const { source = 'local', reinstall = false, update = false, migrateOnly = false } = req.body;
  
  const data = loadServers();
  const server = data.servers.find(s => s.id === req.params.id);
  
  if (!server) {
    return res.status(404).json({ error: 'Server not found' });
  }
  // Form values end up in shell scripts and the compose .env.
  const invalid = validateInstallConfig(req.body);
  if (invalid) {
    return res.status(400).json({ error: invalid });
  }
  const jobAction = migrateOnly ? 'migrate' : update ? 'update' : reinstall ? 'reinstall' : 'install';
  const release = startJob(res, server, jobAction);
  if (!release) return;

  // STREAM RESPONSE IMMEDIATELY
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders();
  teeSSE(res, jobLogs.start(server.id, jobAction, server));

  const sendLog = (text, isError = false) => {
    res.write(`data: ${JSON.stringify({ text: text + '\n', stderr: isError })}\n\n`);
  };

  // Declared outside the try so the catch below can clean up the archive
  // and close the SSH connection.
  let archivePath = null;
  let conn = null;
  try {
    sendLog('[INFO] Initializing installation...');
    // Install/Update run the scripts of this running Center: say so when the
    // folder has newer ones (after a git pull without rebuilding the Center).
    const stale = centerStale(__dirname, CENTER_LIVE_DIR);
    if (stale.length > 0) {
      sendLog(`[WARN] NovusGate Center is older than its folder (${stale.length} file(s) changed, e.g. ${stale.slice(0, 3).join(', ')}).`, true);
      sendLog(`[WARN] This run uses the old Center scripts. Rebuild the Center first: ${CENTER_REBUILD}`, true);
    }

    // 1. Create Archive (Local only)
    if (source === 'local') {
      sendLog('[INFO] Creating project archive...');
      try {
        archivePath = await createProjectArchive(PROJECT_ROOT);
        sendLog('[INFO] Archive created successfully.');
      } catch (err) {
        release();
        endWithError(res, new Error(`Failed to create archive: ${err.message}`));
        return;
      }
    }

    // 2. Connect SSH
    sendLog(`[INFO] Connecting to server ${server.host}...`);
    conn = await createSSHConnection(server);
    sendLog('[INFO] Connected!');

    // 3. Upload Archive
    if (archivePath) {
      sendLog('[INFO] Uploading archive to server (this may take a moment)...');
      try {
        await uploadFile(conn, archivePath, '/tmp/NovusGate.tar.gz');
        sendLog('[INFO] Upload complete.');
      } catch (uploadErr) {
        sendLog(`[ERROR] Upload failed: ${uploadErr.message}`, true);
        throw uploadErr; // Rethrow to trigger outer catch
      } finally {
         if (fs.existsSync(archivePath)) fs.unlinkSync(archivePath); // Cleanup local
      }
    }

    // 4. Prepare Config & Script
    const config = {
      adminUsername: req.body.adminUsername,
      adminPassword: req.body.adminPassword,
      networkName: req.body.networkName,
      networkCidr: req.body.networkCidr,
      vpnIp: req.body.vpnIp,
      vpnDomain: req.body.vpnDomain,
      dbName: req.body.dbName,
      dbUser: req.body.dbUser,
      dbPassword: req.body.dbPassword
    };

    // A fresh install also sets the host up (security updates, time sync,
    // Docker log limit): the script for it travels as a file of its own.
    const isInstall = !update && !reinstall && !migrateOnly;
    if (isInstall) {
      config.hostSetupPath = `/tmp/novusgate-host-setup-${crypto.randomBytes(6).toString('hex')}.sh`;
      await uploadText(conn, config.hostSetupPath, HOST_SETUP_SCRIPT, 0o700);
    }

    let script = GENERATE_INSTALL_SCRIPT(config);
    if (migrateOnly) script = DATABASE_MIGRATE_SCRIPT;
    else if (update) script = UPDATE_SCRIPT;
    else if (reinstall) script = GENERATE_REINSTALL_SCRIPT(config);

    const envs = `export DEBIAN_FRONTEND=noninteractive`;

    // 5. Execute Script
    sendLog('[INFO] Executing installation script...');
    
    // The API key is no longer copied into web/.env: since P4b the panel
    // calls the API through its own nginx, which adds the key.
    runScript(conn, `${envs}\n${script}`, res, (code, output) => {
      release();
      // A refused install on an already-installed server keeps its status.
      const alreadyInstalled = code === EXIT_ALREADY_INSTALLED && isInstall;
      const action = update ? 'update' : (reinstall ? 'reinstall' : 'install');
      // A fresh install sets the host up and says where it stands.
      const hostSetup = isInstall ? parseHostSetup(output) : null;
      addHistory(server.id, { action, source, success: code === 0 }, (s) => {
        if (!alreadyInstalled) {
          s.status = code === 0 ? 'installed' : 'error';
          s.installedAt = new Date().toISOString();
        }
        if (hostSetup) s.hostSetup = { ...hostSetup, checkedAt: new Date().toISOString() };
      });

      res.write(`data: ${JSON.stringify({ done: true, success: code === 0, message: doneMessage(code, { install: isInstall }) })}\n\n`);
      res.end();
    }, release);

  } catch (err) {
    release();
    try {
      if (archivePath && fs.existsSync(archivePath)) fs.unlinkSync(archivePath);
    } catch (cleanupErr) {
      console.error('Failed to remove archive:', cleanupErr);
    }
    if (conn) conn.end(); // an upload failure must not leave the SSH session open
    endWithError(res, err);
  }
});

// POST /api/servers/:id/command - Run custom command
app.post('/api/servers/:id/command', async (req, res) => {
  const { command } = req.body;
  
  if (!command) {
    return res.status(400).json({ error: 'Command is required' });
  }
  
  const data = loadServers();
  const server = data.servers.find(s => s.id === req.params.id);
  
  if (!server) {
    return res.status(404).json({ error: 'Server not found' });
  }
  
  try {
    const conn = await createSSHConnection(server);
    const result = await execSSH(conn, command);
    conn.end();
    
    res.json({
      success: result.code === 0,
      code: result.code,
      stdout: result.stdout,
      stderr: result.stderr
    });
    
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// POST /api/servers/:id/join-vpn - Join a server to the VPN (B10).
// Body: { script, replace?, ignoreRoutes? }: the node install script the
// panel generates (Devices → Connect → Linux → Generate install script). It
// is uploaded as a 0700 file (the enrollment token never shows in `ps`), run
// as root and removed; the output streams as SSE like an install. The script
// stops before it changes anything when the server has another VPN connection
// or the VPN takes its own network's addresses; next in the last event names
// the option to send for going on (lib/join.js).
app.post('/api/servers/:id/join-vpn', async (req, res) => {
  const data = loadServers();
  const server = data.servers.find(s => s.id === req.params.id);
  if (!server) {
    return res.status(404).json({ error: 'Server not found' });
  }
  const invalid = validateJoinScript(req.body && req.body.script);
  if (invalid) {
    return res.status(400).json({ error: invalid });
  }
  const release = startJob(res, server, 'join-vpn');
  if (!release) return;

  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders();
  teeSSE(res, jobLogs.start(server.id, 'join-vpn', server));
  const sendLog = (text) => res.write(`data: ${JSON.stringify({ text: text + '\n' })}\n\n`);

  let conn = null;
  try {
    sendLog(`[INFO] Connecting to ${server.host}...`);
    conn = await createSSHConnection(server);
    const remotePath = `/tmp/novusgate-join-${crypto.randomBytes(6).toString('hex')}.sh`;
    await uploadText(conn, remotePath, normalizeScript(req.body.script), 0o700);
    sendLog('[INFO] Running the node install script...');
    runScript(conn, joinCommand(remotePath, joinOptions(req.body)), res, (code) => {
      release();
      addHistory(server.id, { action: 'join-vpn', success: code === 0 });
      res.write(`data: ${JSON.stringify({ done: true, success: code === 0, ...joinResult(code) })}\n\n`);
      res.end();
    }, release);
  } catch (err) {
    release();
    if (conn) conn.end();
    endWithError(res, err);
  }
});

const RELOGIN_ATTEMPTS = 3;
const RELOGIN_DELAY_MS = 4000;
// loginAgain makes a NEW login after a change on the server; null when it
// did not get in. A server that does not answer is tried again (sshd or the
// firewall may be away for a moment). A login the server refuses is not: the
// server's fail2ban counts every refusal, and three of them ban this
// computer.
async function loginAgain(login, sendLog) {
  for (let attempt = 1; attempt <= RELOGIN_ATTEMPTS; attempt++) {
    try {
      return await login();
    } catch (err) {
      if (err.level === 'client-authentication') {
        sendLog(`[WARN] The server refused the login: ${err.message}`);
        return null;
      }
      sendLog(`[WARN] Login ${attempt} of ${RELOGIN_ATTEMPTS} failed: ${err.message}`);
      if (attempt < RELOGIN_ATTEMPTS) await new Promise((wait) => setTimeout(wait, RELOGIN_DELAY_MS));
    }
  }
  return null;
}

// POST /api/servers/:id/firewall-engine - { action: "check" | "switch" }.
// check looks whether the server can move from the iptables firewall engine
// to nftables and changes nothing. switch does it (scripts/firewall-engine.sh):
// the server arms a timer that puts iptables back by itself, switches, and
// the Center confirms only over a NEW SSH login. A firewall that cut SSH is
// never confirmed, so the timer undoes it.
app.post('/api/servers/:id/firewall-engine', async (req, res) => {
  const server = loadServers().servers.find(s => s.id === req.params.id);
  if (!server) {
    return res.status(404).json({ error: 'Server not found' });
  }
  const action = req.body && req.body.action;
  if (action !== 'check' && action !== 'switch') {
    return res.status(400).json({ error: 'action must be check or switch' });
  }
  const job = action === 'check' ? 'firewall-check' : 'firewall-engine';
  const release = startJob(res, server, job);
  if (!release) return;

  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders();
  teeSSE(res, jobLogs.start(server.id, job, server));
  const sendLog = (text) => res.write(`data: ${JSON.stringify({ text: text + '\n' })}\n\n`);
  const finish = (success, message) => {
    release();
    if (action === 'switch') addHistory(server.id, { action: 'firewall-engine', success });
    res.write(`data: ${JSON.stringify({ done: true, success, message })}\n\n`);
    res.end();
  };
  // runPhase runs one command and streams its output; the connection is
  // closed after it. It resolves with the exit code.
  const runPhase = (conn, command) => new Promise((resolve, reject) => runScript(conn, command, res, resolve, reject));
  const remotePath = `/tmp/novusgate-fw-engine-${crypto.randomBytes(6).toString('hex')}.sh`;
  const thenRemove = `status=$?; rm -f ${remotePath}; exit $status`;

  try {
    sendLog(`[INFO] Connecting to ${server.host}...`);
    const conn = await createSSHConnection(server);
    await uploadText(conn, remotePath, FIREWALL_ENGINE_SCRIPT, 0o700);

    if (action === 'check') {
      const code = await runPhase(conn, `bash ${remotePath} check; ${thenRemove}`);
      const fine = code === 0 || code === EXIT_ALREADY_NFT;
      return finish(fine, fine ? '' : 'This server cannot switch yet: see the [ERROR] lines above. Nothing was changed.');
    }

    // Keep the script when the switch is made: the confirmation needs it.
    const code = await runPhase(conn, `bash ${remotePath} switch; status=$?; [ $status -eq 0 ] || rm -f ${remotePath}; exit $status`);
    if (code === EXIT_ALREADY_NFT) return finish(true, '');
    if (code !== 0) return finish(false, 'The server stays on the iptables engine. See the log above.');

    // The proof that the new firewall did not cut SSH: a new login.
    sendLog('[INFO] Logging in again over SSH to confirm the switch...');
    const again = await loginAgain(() => createSSHConnection(server), sendLog);
    if (!again) {
      const minutes = Math.round(FIREWALL_CONFIRM_SECONDS / 60);
      return finish(false, `The Center cannot log in after the switch, so it was not confirmed. The server returns to iptables by itself within ${minutes} minutes; nothing else is needed.`);
    }
    const confirmed = await runPhase(again, `bash ${remotePath} confirm; ${thenRemove}`);
    finish(confirmed === 0, confirmed === 0 ? '' : 'The switch could not be confirmed. The server returns to iptables by itself.');
  } catch (err) {
    release();
    // runScript has answered already when the command could not be started.
    if (!res.writableEnded) endWithError(res, err);
  }
});

// POST /api/servers/:id/host-setup - { action: "check" } or
// { action: "apply", components: ["updates", "time", "docker-logs"] }.
// What a server needs besides NovusGate: automatic security updates, time
// sync and the Docker log limit (scripts/host-setup.sh). check changes
// nothing; apply sets up the named components where they are missing and
// verifies them. The state the script reports is remembered for the page.
app.post('/api/servers/:id/host-setup', async (req, res) => {
  const server = loadServers().servers.find(s => s.id === req.params.id);
  if (!server) {
    return res.status(404).json({ error: 'Server not found' });
  }
  const action = req.body && req.body.action;
  if (action !== 'check' && action !== 'apply') {
    return res.status(400).json({ error: 'action must be check or apply' });
  }
  const components = action === 'apply' ? req.body.components : [];
  if (action === 'apply') {
    const problem = componentsProblem(components);
    if (problem) return res.status(400).json({ error: problem });
  }
  const job = action === 'check' ? 'host-setup-check' : 'host-setup';
  const release = startJob(res, server, job);
  if (!release) return;

  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders();
  teeSSE(res, jobLogs.start(server.id, job, server));
  const remotePath = `/tmp/novusgate-host-setup-${crypto.randomBytes(6).toString('hex')}.sh`;
  // The names were checked against the fixed list above.
  const args = action === 'check' ? 'check' : `apply ${components.join(',')}`;

  let conn = null;
  try {
    res.write(`data: ${JSON.stringify({ text: `[INFO] Connecting to ${server.host}...\n` })}\n\n`);
    conn = await createSSHConnection(server);
    await uploadText(conn, remotePath, HOST_SETUP_SCRIPT, 0o700);
    runScript(conn, `export DEBIAN_FRONTEND=noninteractive; bash ${remotePath} ${args}; status=$?; rm -f ${remotePath}; exit $status`, res, (code, output) => {
      release();
      const state = parseHostSetup(output);
      const hostSetup = state ? { ...state, checkedAt: new Date().toISOString() } : null;
      // A check that found something missing is still a check that worked.
      const success = action === 'check' ? (code === 0 || code === EXIT_SETUP_MISSING) && !!state : code === 0;
      const remember = (s) => {
        if (hostSetup) s.hostSetup = hostSetup;
      };
      if (action === 'apply') addHistory(server.id, { action: 'host-setup', components, success }, remember);
      else store.updateServer(server.id, remember);
      let message = '';
      if (!success) {
        message = action === 'check'
          ? 'The check did not finish. See the log above.'
          : 'Not everything could be set up: see the [ERROR] lines above.';
      }
      res.write(`data: ${JSON.stringify({ done: true, success, message, hostSetup })}\n\n`);
      res.end();
    }, release);
  } catch (err) {
    // The login or the upload failed; runScript answers for itself.
    release();
    if (conn) conn.end();
    if (!res.writableEnded) endWithError(res, err);
  }
});

// readSshAccess asks a server how it lets people in: the report of
// ssh-access.sh (run(args) runs it) and, from outside, the login methods the
// server offers. as is the saved server with the login in use. After a
// refused login the question from outside is left out (outside = false):
// where the server refuses the account itself, it counts that question as
// well. null when the script gave no report.
async function readSshAccess(run, as, sendLog, outside = true) {
  const report = sshAccess.parseReport((await run(`check ${shellQuote(as.username)}`)).output);
  if (!report) return null;
  const centerKey = sshAccess.keyFingerprint(as.privateKey, as.passphrase);
  const methods = outside ? await loginMethods(as) : null;
  if (methods) sendLog(`[INFO] Login methods this server offers the Center: ${methods.join(', ') || 'none'}`);
  return {
    ...report,
    keys: report.keys.map((key) => ({ ...key, center: key.fingerprint === centerKey })),
    methods,
    centerAuth: as.privateKey ? 'key' : 'password',
    centerKey,
    checkedAt: new Date().toISOString(),
  };
}

// POST /api/servers/:id/security-check - asks a server everything the
// security overview shows (lib/security.js): firewall, fail2ban, SSH access,
// updates. Three checks over one login; nothing is changed. What they find
// is remembered, also for the SSH access and Server setup windows.
app.post('/api/servers/:id/security-check', async (req, res) => {
  const server = loadServers().servers.find(s => s.id === req.params.id);
  if (!server) {
    return res.status(404).json({ error: 'Server not found' });
  }
  const release = startJob(res, server, 'security-check');
  if (!release) return;

  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders();
  teeSSE(res, jobLogs.start(server.id, 'security-check', server));
  const sendLog = (text) => res.write(`data: ${JSON.stringify({ text: text + '\n' })}\n\n`);
  const uploaded = [];
  let conn = null;
  let failure = null;
  const found = { facts: null, sshAccess: null, hostSetup: null };
  // The Center cannot name such an account to a script; the rest is asked.
  const sshReadable = sshAccess.validUser(server.username);
  try {
    sendLog(`[INFO] Connecting to ${server.host}...`);
    conn = await createSSHConnection(server);
    // script uploads one check and returns the function that runs it.
    const script = async (name, text) => {
      const remotePath = `/tmp/novusgate-${name}-${crypto.randomBytes(6).toString('hex')}.sh`;
      uploaded.push(remotePath);
      await uploadText(conn, remotePath, text, 0o700);
      return (args) => streamCommand(conn, `bash ${remotePath} ${args}`.trim(), res);
    };
    found.facts = security.parseFacts((await (await script('security-check', SECURITY_CHECK_SCRIPT))('')).output);
    const setup = parseHostSetup((await (await script('host-setup', HOST_SETUP_SCRIPT))('check')).output);
    if (setup) found.hostSetup = { ...setup, checkedAt: new Date().toISOString() };
    if (sshReadable) {
      found.sshAccess = await readSshAccess(await script('ssh-access', SSH_ACCESS_SCRIPT), server, sendLog);
    }
  } catch (err) {
    failure = err;
  }
  if (conn) {
    await execSSH(conn, `rm -f ${uploaded.join(' ')}`).catch(() => {});
    conn.end();
  }
  release();
  if (failure) return endWithError(res, failure);

  // A part that gave no answer leaves the overview as it was: old and new
  // results must not be shown as one check.
  const complete = !!found.facts && !!found.hostSetup && (!!found.sshAccess || !sshReadable);
  const saved = store.updateServer(server.id, (s) => {
    if (found.hostSetup) s.hostSetup = found.hostSetup;
    if (found.sshAccess) s.sshAccess = found.sshAccess;
    if (complete) s.security = { facts: found.facts, checkedAt: new Date().toISOString() };
  });
  res.write(`data: ${JSON.stringify({
    done: true,
    success: complete,
    message: complete ? '' : 'The check did not finish. Its log is under Job logs on the page of the server.',
    security: saved ? security.securityOf(saved) : null,
  })}\n\n`);
  res.end();
});

// POST /api/servers/:id/ssh-access - how people get into the server over
// SSH (scripts/ssh-access.sh). { action }:
//   check         the settings and the keys of the account the Center logs
//                 in with. Changes nothing.
//   center-key    the Center makes a key of its own, puts it on the server,
//                 logs in with it and uses it from then on.
//   add-key       { publicKey }: one more key for that account.
//   remove-key    { fingerprint }: takes a key out, never the Center's own.
//   password-off  no password login anymore. The server arms a timer that
//                 puts the old settings back; the Center confirms only over
//                 a NEW login with its key, and only when the server stopped
//                 offering passwords. Otherwise the old settings return.
//   password-on   takes that setting away again.
// Every action ends with a fresh check; what it finds is remembered for the
// page (sshAccess).
const OLD_SESSION_WAIT_MS = 20000; // how long the session from before a change may take to answer
app.post('/api/servers/:id/ssh-access', async (req, res) => {
  const server = loadServers().servers.find(s => s.id === req.params.id);
  if (!server) {
    return res.status(404).json({ error: 'Server not found' });
  }
  const problem = sshAccess.requestProblem(req.body);
  if (problem) return res.status(400).json({ error: problem });
  const action = req.body.action;
  if (!sshAccess.validUser(server.username)) {
    return res.status(400).json({ error: 'The login name of this server holds characters SSH access cannot work with' });
  }
  if (action === 'center-key' && server.privateKey) {
    return res.status(400).json({ error: 'The Center logs in to this server with a key already' });
  }
  if (action === 'password-off' && !server.privateKey) {
    return res.status(400).json({ error: 'The Center logs in to this server with a password: switch it to a key first, or it would lock itself out' });
  }
  if (action === 'remove-key' && req.body.fingerprint === sshAccess.keyFingerprint(server.privateKey, server.passphrase)) {
    return res.status(400).json({ error: 'This is the key the Center itself logs in with; it cannot be removed here' });
  }
  const job = action === 'check' ? 'ssh-access-check' : 'ssh-access';
  const release = startJob(res, server, job);
  if (!release) return;

  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders();
  teeSSE(res, jobLogs.start(server.id, job, server));
  const sendLog = (text) => res.write(`data: ${JSON.stringify({ text: text + '\n' })}\n\n`);
  const token = () => crypto.randomBytes(6).toString('hex');
  const remotePath = `/tmp/novusgate-ssh-access-${token()}.sh`;
  const user = shellQuote(server.username);
  const run = (conn, args) => streamCommand(conn, `bash ${remotePath} ${args}`, res);
  const unchanged = (code) => code === 0 || code === EXIT_SSH_NO_CHANGE;

  // Every login of this job; all are closed at its end.
  const logins = [];
  const login = async (as) => {
    const conn = await createSSHConnection(as);
    logins.push(conn);
    return conn;
  };
  const relogin = (as) => loginAgain(() => login(as), sendLog);
  // readState asks the server where it stands now.
  const readState = (conn, as, outside = true) => readSshAccess((args) => run(conn, args), as, sendLog, outside);
  // putKey uploads one public key line and adds it to the account's keys.
  const putKey = async (conn, line) => {
    const keyPath = `/tmp/novusgate-ssh-key-${token()}.pub`;
    await uploadText(conn, keyPath, line + '\n', 0o600);
    const added = await streamCommand(conn, `bash ${remotePath} add-key ${user} ${keyPath}; status=$?; rm -f ${keyPath}; exit $status`, res);
    return unchanged(added.code);
  };

  // steps does the work and returns { success, message, state }; conn is
  // the login the result is read over (the last one that works).
  let conn = null;
  const steps = {
    check: async () => {
      const state = await readState(conn, server);
      return { success: !!state, message: state ? '' : 'The check did not finish. See the log above.', state };
    },

    'add-key': async () => {
      const key = sshAccess.publicKey(req.body.publicKey);
      const added = await putKey(conn, key.line);
      const state = await readState(conn, server);
      const there = !!state && state.keys.some((k) => k.fingerprint === key.fingerprint);
      return { success: added && there, message: added && there ? '' : 'The key was not added. See the log above.', state };
    },

    'remove-key': async () => {
      const removed = unchanged((await run(conn, `remove-key ${user} ${shellQuote(req.body.fingerprint)}`)).code);
      const state = await readState(conn, server);
      const gone = !!state && !state.keys.some((k) => k.fingerprint === req.body.fingerprint);
      return { success: removed && gone, message: removed && gone ? '' : 'The key was not removed. See the log above.', state };
    },

    'center-key': async () => {
      const made = sshAccess.generateCenterKey();
      sendLog(`[INFO] The Center made a key of its own: ${made.fingerprint}`);
      if (!(await putKey(conn, made.publicKey))) {
        return { success: false, message: 'The key could not be put on the server. The Center keeps logging in with the password.', state: await readState(conn, server) };
      }
      // The proof that the key works: a login that has nothing but the key.
      const withKey = { ...server, password: undefined, privateKey: made.privateKey, passphrase: undefined };
      sendLog('[INFO] Logging in again with the new key and no password...');
      const again = await relogin(withKey);
      const takeOut = () => run(again || conn, `remove-key ${user} ${shellQuote(made.fingerprint)}`);
      if (!again) {
        await takeOut();
        return {
          success: false,
          message: 'The server did not let the new key in, so the key was taken out again. The Center keeps logging in with the password.',
          state: await readState(conn, server),
        };
      }
      try {
        store.updateServer(server.id, (s) => {
          s.privateKey = made.privateKey;
          delete s.passphrase;
        });
      } catch (err) {
        await takeOut();
        return {
          success: false,
          message: `The key could not be saved in the Center (${err.message}), so it was taken out of the server again. The Center keeps logging in with the password.`,
          state: await readState(conn, server),
        };
      }
      conn = again;
      sendLog('[OK] The Center now logs in to this server with its own key. The saved password stays in the vault and is not used anymore.');
      const state = await readState(conn, withKey);
      return { success: !!state, message: state ? '' : 'The key works, but the check after it did not finish. See the log above.', state };
    },

    'password-off': async () => {
      const off = await run(conn, `password-off ${user}`);
      if (off.code !== 0) {
        const state = await readState(conn, server);
        const already = off.code === EXIT_SSH_NO_CHANGE && !!state;
        return { success: already, message: already ? '' : 'Password login stays on. See the log above.', state };
      }
      // An open session proves nothing: sshd keeps it through a reload.
      sendLog('[INFO] Logging in again with the key to confirm...');
      const before = conn;
      const again = await relogin(server);
      const minutes = Math.round(SSH_ACCESS_CONFIRM_SECONDS / 60);
      if (!again) {
        // The session from before the change is usually still open: the
        // old settings come back at once. If it is gone, the timer does it.
        try {
          await Promise.race([
            run(before, 'undo'),
            new Promise((_, late) => setTimeout(() => late(new Error('no answer')), OLD_SESSION_WAIT_MS)),
          ]);
          // No further login is tried here: one more refusal could get
          // this computer banned. "Check again" is the next login, and the
          // person at the page decides about it.
          return {
            success: false,
            message: 'The Center could not log in after the change, so the change was put back over the session that was still open. No other login was tried, so that refusals do not add up at the server\'s fail2ban: press Check again to see that the Center gets in.',
            state: await readState(before, server, false),
          };
        } catch {
          return { success: false, message: `The Center cannot log in after the change, so it was not confirmed. The server puts the old settings back by itself within ${minutes} minutes; nothing else is needed.`, state: null };
        }
      }
      conn = again;
      const methods = await loginMethods(server);
      if (!methods || methods.includes('password')) {
        sendLog(methods ? '[ERROR] The server still offers password login after the change.' : '[ERROR] The server did not say which login methods it offers.');
        await run(conn, 'undo');
        return { success: false, message: 'Password login could not be seen to be off, so the old settings were put back.', state: await readState(conn, server) };
      }
      sendLog(`[OK] From outside, the server now offers: ${methods.join(', ')}`);
      const confirmed = await run(conn, 'confirm');
      const state = await readState(conn, server);
      const kept = confirmed.code === 0 && !!state && !state.password;
      return { success: kept, message: kept ? '' : 'The change could not be confirmed. The server puts the old settings back by itself.', state };
    },

    'password-on': async () => {
      const on = unchanged((await run(conn, `password-on ${user}`)).code);
      const state = await readState(conn, server);
      const allowed = on && !!state && state.password;
      return { success: allowed, message: allowed ? '' : 'Password login was not turned on. See the log above.', state };
    },
  };

  let result;
  try {
    sendLog(`[INFO] Connecting to ${server.host}...`);
    conn = await login(server);
    await uploadText(conn, remotePath, SSH_ACCESS_SCRIPT, 0o700);
    result = await steps[action]();
  } catch (err) {
    result = { error: err };
  }
  // The script goes away over whichever login still works.
  if (conn) await execSSH(conn, `rm -f ${remotePath}`).catch(() => {});
  for (const open of logins) open.end();
  release();
  if (result.error) return endWithError(res, result.error);

  const { success, message, state } = result;
  const remember = (s) => {
    if (state) s.sshAccess = state;
  };
  if (action === 'check') store.updateServer(server.id, remember);
  else addHistory(server.id, { action: 'ssh-access', change: action, success }, remember);
  res.write(`data: ${JSON.stringify({ done: true, success, message, sshAccess: state || null })}\n\n`);
  res.end();
});

function uploadFile(conn, localPath, remotePath) {
  return new Promise((resolve, reject) => {
    conn.sftp((err, sftp) => {
      if (err) return reject(err);
      
      const readStream = fs.createReadStream(localPath);
      const writeStream = sftp.createWriteStream(remotePath);
      
      writeStream.on('close', resolve);
      writeStream.on('error', reject);
      readStream.pipe(writeStream);
    });
  });
}

// Health check; version is the NovusGate release (package.json), shown in
// the page footer.
const CENTER_VERSION = require('./package.json').version;
app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', version: CENTER_VERSION });
});

// Register Fail2ban routes
fail2banModule.registerRoutes(app, loadServers, createSSHConnection);

// Start server
// Start server
const http = require('http');
const { Server } = require("socket.io");

const server = http.createServer(app);
// The SSH terminal is for the Center's own page only: a WebSocket is not
// bound by CORS, so the origin is checked on every handshake.
const io = new Server(server, {
  allowRequest: (req, callback) => callback(null, allowedHost(req) && sameOrigin(req)),
});

// Socket.IO SSH Terminal Logic
io.on('connection', (socket) => {
  console.log('Client connected to terminal:', socket.id);
  let conn = null;
  let stream = null;
  let lastWindow = null; // latest valid size from the browser

  socket.on('start-session', async (serverId) => {
    try {
      // The terminal is for a signed-in browser of an unlocked Center.
      if (stateFor(socket.request) !== 'unlocked') {
        socket.emit('output', '\r\nThe Center is locked. Enter the master password in the page first.\r\n');
        return;
      }
      const data = loadServers();
      const serverConfig = data.servers.find(s => s.id === serverId);
      
      if (!serverConfig) {
        socket.emit('output', '\r\nServer not found.\r\n');
        return;
      }

      socket.emit('output', `\r\nConnecting to ${serverConfig.host}...\r\n`);
      
      conn = new Client();
      const terminalConfig = sshConfig(serverConfig);
      
      conn.on('ready', () => {
        socket.emit('output', '\r\nConnected! Opening shell...\r\n');
        
        // Open the shell at the browser's size; a resize sent before the
        // shell existed would otherwise be lost (80x24 until the next one).
        conn.shell({ term: 'xterm-256color', ...(lastWindow || {}) }, (err, s) => {
          if (err) {
            socket.emit('output', `\r\nShell error: ${err.message}\r\n`);
            return;
          }
          
          stream = s;
          
          // Data from server -> Client
          stream.on('data', (data) => {
            socket.emit('output', data.toString());
          });
          
          stream.on('close', () => {
            socket.emit('output', '\r\nConnection closed by remote host.\r\n');
            conn.end();
          });
          
        });
      });
      
      conn.on('error', (err) => {
        socket.emit('output', `\r\nConnection error: ${sshError(terminalConfig, err).message}\r\n`);
      });
      
      conn.on('close', () => {
        socket.emit('output', '\r\nDisconnected.\r\n');
      });

      // Same authentication as installs (the key passphrase and the host
      // key check included).
      conn.connect(terminalConfig);

    } catch (err) {
      socket.emit('output', `\r\nError: ${err.message}\r\n`);
    }
  });

  // Data from Client -> Server
  socket.on('input', (data) => {
    if (stream) {
      autoLock.touch(); // typing in an open terminal is activity
      stream.write(data);
    }
  });

  socket.on('resize', (size) => {
    const win = ptyWindow(size);
    if (!win) return;
    lastWindow = win;
    if (stream) {
      stream.setWindow(win.rows, win.cols, win.height, win.width);
    }
  });

  socket.on('disconnect', () => {
    if (conn) conn.end();
    console.log('Client disconnected:', socket.id);
  });
});

// One failed request must not take down installs running for other servers.
process.on('unhandledRejection', (reason) => {
  console.error('Unhandled promise rejection:', reason);
});

// Only this computer reaches the Center, unless HOST says otherwise
// (lib/listen.js). In Docker the published port decides.
const HOST = listenHost();
server.listen(PORT, HOST, () => {
  console.log(`NovusGate Center: http://localhost:${PORT}`);
  if (HOST !== '127.0.0.1') console.log(`Listening on ${HOST}: keep port ${PORT} away from other computers.`);
  console.log(`Server data: ${SERVERS_FILE}`);
  const state = vaultState();
  if (state === 'setup') console.log('No master password yet: open the page and set one.');
  else console.log('Locked: open the page and enter the master password.');
  autoLock.start();
});
