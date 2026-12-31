const fs = require('fs');

// Where the Center listens and by which names it may be opened. It has no
// login and holds the SSH passwords of every server, so by default only the
// computer it runs on can reach it.

// listenHost picks the address to listen on:
//  - HOST, when the person set it (their decision);
//  - inside a container all addresses, because there the published port
//    decides who reaches it (docker-compose.yml);
//  - otherwise this computer only.
function listenHost(env = process.env, inContainer = fs.existsSync('/.dockerenv')) {
  if (env.HOST) return env.HOST;
  return inContainer ? '0.0.0.0' : '127.0.0.1';
}

const LOCAL_NAMES = new Set(['localhost', '127.0.0.1', '[::1]']);

// hostName returns the name part of a Host header ("localhost:3017" ->
// "localhost", "[::1]:3017" -> "[::1]"), lower case; '' when there is none.
function hostName(header) {
  if (typeof header !== 'string' || header === '') return '';
  const host = header.trim().toLowerCase();
  if (host.startsWith('[')) return host.slice(0, host.indexOf(']') + 1);
  return host.split(':')[0];
}

// allowedHost reports whether a request names the Center by a name it
// answers to: localhost and the loopback addresses, plus the names listed in
// CENTER_HOSTS (comma separated) for someone who opens it another way on
// purpose. A page of another site that points its own name at 127.0.0.1
// (DNS rebinding) sends that name as Host and as Origin: the same-origin
// check alone would let it in.
function allowedHost(req, env = process.env) {
  const name = hostName(req.headers.host);
  if (name === '') return false;
  if (LOCAL_NAMES.has(name)) return true;
  const extra = (env.CENTER_HOSTS || '')
    .split(',')
    .map((h) => hostName(h))
    .filter(Boolean);
  return extra.includes(name);
}

module.exports = { listenHost, allowedHost, hostName };
