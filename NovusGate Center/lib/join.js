const { shellQuote } = require('./scripts');

// Join VPN runs the node install script the panel generates (Devices →
// Connect → Linux → Generate install script) on a saved server. The script
// carries a one-time, 15-minute enrollment token.
const SCRIPT_HEADER = '#!/bin/bash\n# NovusGate node installer.';
const MAX_SCRIPT_BYTES = 256 * 1024;

// validateJoinScript returns '' for a usable script, else the reason.
function validateJoinScript(script) {
  if (typeof script !== 'string' || script.trim() === '') {
    return 'Paste the install script from the panel (Devices → Connect → Linux → Generate install script).';
  }
  if (Buffer.byteLength(script) > MAX_SCRIPT_BYTES) {
    return 'The script is too large to be a NovusGate install script.';
  }
  if (!normalizeScript(script).startsWith(SCRIPT_HEADER)) {
    return 'This is not a NovusGate node install script. Generate it in the panel and paste it unchanged.';
  }
  return '';
}

// normalizeScript drops Windows line endings a paste may add.
function normalizeScript(script) {
  return script.replace(/\r\n/g, '\n');
}

// The script looks at the server first and stops before it changes anything
// (installScriptTemplate in the server, enrollment.go). next is what the
// person can decide: the page offers it as a button, and the same script
// runs again with that option (its token is not used up yet).
const STOPS = {
  3: { message: 'Nothing was changed: this server runs the NovusGate hub.' },
  40: { next: 'replace', message: 'Stopped, nothing was changed: this server already has a VPN connection. Read the reason above.' },
  41: { next: 'ignoreRoutes', message: "Stopped, nothing was changed: the VPN would take addresses of this server's own network. Read the reason above." },
  42: { message: 'Stopped, nothing was changed: the VPN cannot work on this server the way both are set up now. Read the reason above.' },
};

// joinResult says how the script ended: { message, next }.
function joinResult(code) {
  if (code === 0) return { message: '' };
  return STOPS[code] || { message: `The install script stopped with exit code ${code}. A used or expired token needs a new script from the panel.` };
}

// joinOptions reads the person's decisions from a request.
function joinOptions(body) {
  return { replace: body?.replace === true, ignoreRoutes: body?.ignoreRoutes === true };
}

// joinCommand runs the uploaded script and removes it whatever the result,
// so the token does not stay on disk; the script's exit code is kept. On a
// NovusGate hub it refuses (exit 3): the node script writes wg0.conf, which
// there is the hub's own admin VPN.
function joinCommand(remotePath, { replace = false, ignoreRoutes = false } = {}) {
  const p = shellQuote(remotePath);
  const options = `${replace ? ' --replace' : ''}${ignoreRoutes ? ' --ignore-routes' : ''}`;
  return `if [ -d /opt/NovusGate ]; then echo "This server runs the NovusGate hub: Join VPN is for other servers (it would replace the hub's wg0)." >&2; rm -f ${p}; exit 3; fi; ` +
    `bash ${p}${options}; rc=$?; rm -f ${p}; exit $rc`;
}

module.exports = { validateJoinScript, normalizeScript, joinCommand, joinOptions, joinResult };
