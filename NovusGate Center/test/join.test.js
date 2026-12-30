const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { validateJoinScript, joinCommand, joinOptions, joinResult } = require('../lib/join');
const { uploadText } = require('../lib/ssh');

const SCRIPT = '#!/bin/bash\n# NovusGate node installer. The enrollment token in it works once, for 15\necho hi\n';

// B10: join-vpn runs the install script the panel generates
// (Devices → Connect → Linux → Generate install script).
test('validateJoinScript accepts the panel install script', () => {
  assert.strictEqual(validateJoinScript(SCRIPT), '');
  assert.strictEqual(validateJoinScript(SCRIPT.replace(/\n/g, '\r\n')), '', 'pasted with Windows line endings');
});

test('validateJoinScript refuses anything else', () => {
  assert.match(validateJoinScript(''), /paste/i);
  assert.match(validateJoinScript(undefined), /paste/i);
  assert.match(validateJoinScript('#!/bin/bash\nrm -rf /\n'), /NovusGate node install script/);
  assert.match(validateJoinScript(SCRIPT + 'x'.repeat(300 * 1024)), /too large/);
});

test('joinCommand runs the uploaded file and removes it, keeping the exit code', () => {
  const cmd = joinCommand('/tmp/novusgate-join-ab12.sh');
  // After the hub guard (center-audit.test.js).
  assert.ok(cmd.endsWith("; bash '/tmp/novusgate-join-ab12.sh'; rc=$?; rm -f '/tmp/novusgate-join-ab12.sh'; exit $rc"), cmd);
});

// The script stops before it changes anything when the server has another VPN
// connection or the VPN takes its own network's addresses; the person decides
// and the same script runs again with that option.
test('what the person decided reaches the script as an option', () => {
  const run = (body) => joinCommand('/tmp/j.sh', joinOptions(body)).match(/bash '\/tmp\/j\.sh'([^;]*);/)[1];
  assert.strictEqual(run({}), '');
  assert.strictEqual(run(undefined), '');
  assert.strictEqual(run({ replace: true }), ' --replace');
  assert.strictEqual(run({ ignoreRoutes: true }), ' --ignore-routes');
  assert.strictEqual(run({ replace: true, ignoreRoutes: true }), ' --replace --ignore-routes');
  for (const value of ['true', 1, '; reboot', { toString: 'x' }]) {
    assert.strictEqual(run({ replace: value, ignoreRoutes: value }), '', 'only true counts');
  }
});

test('joinResult names the reason and what can be decided', () => {
  assert.deepStrictEqual(joinResult(0), { message: '' });
  assert.strictEqual(joinResult(40).next, 'replace');
  assert.strictEqual(joinResult(41).next, 'ignoreRoutes');
  for (const code of [3, 40, 41, 42]) assert.match(joinResult(code).message, /nothing was changed/i, String(code));
  for (const code of [1, 3, 42, null]) assert.strictEqual(joinResult(code).next, undefined, String(code));
  assert.match(joinResult(1).message, /exit code 1\. A used or expired token/);
});

// The panel makes the script: its exit codes and options are the ones above.
const source = path.join(__dirname, '..', '..', 'server', 'internal', 'controlplane', 'api', 'rest', 'enrollment.go');
test('the exit codes are those of the server\'s script', { skip: fs.existsSync(source) ? false : 'the server\'s source is not here' }, () => {
  const script = fs.readFileSync(source, 'utf8');
  assert.match(script, /exit 40 {2}the server has another VPN connection +go on with --replace/);
  assert.match(script, /exit 41 {2}the VPN takes addresses the server uses +go on with --ignore-routes/);
  assert.match(script, /exit 42 {2}the VPN cannot work/);
  assert.match(script, /\|\| CODE=41\n.*\|\| CODE=40\n.*\|\| CODE=42/);
});

test('uploadText writes the text with the given mode over SFTP', async () => {
  const written = {};
  const conn = {
    sftp(cb) {
      cb(null, {
        writeFile(p, data, opts, done) { Object.assign(written, { p, data, opts }); done(null); },
        end() { written.ended = true; },
      });
    },
  };
  await uploadText(conn, '/tmp/x.sh', 'abc', 0o700);
  assert.deepStrictEqual(written, { p: '/tmp/x.sh', data: 'abc', opts: { mode: 0o700 }, ended: true });
});
