const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const scripts = require('../lib/scripts');
const sshAccess = require('../lib/sshaccess');
const { needsDependencies } = require('./center');

// scripts/ssh-access.sh decides how people get into a server over SSH. It
// runs here with the real ssh-keygen against stand-ins for sshd, systemd and
// the account database that keep their state in files, so every path can be
// walked: what the check finds, each change, each refusal and each way
// back. The stand-in sshd reads its settings as the real one does (the
// first value wins, Include reads sshd_config.d in name order). The same
// script was run against real OpenSSH and real systemd timers;
// docs/runbooks/ssh-access.md has those results.

const skip = needsDependencies;
const unix = (p) => p.replace(/\\/g, '/');
const USER = os.userInfo().username;
const DROPIN = 'etc/ssh/sshd_config.d/00-novusgate.conf';
const KEYS = 'home/.ssh/authorized_keys';
const MAIN = 'Include /etc/ssh/sshd_config.d/*.conf\nKbdInteractiveAuthentication no\nUsePAM yes\n';

// newKey makes a real key: its public line and its fingerprint. A key
// ssh2's generator got wrong (lib/sshaccess.js, newKeyPair) is made again.
function newKey(comment, type = 'ed25519', options = {}) {
  const { utils } = require('ssh2');
  for (;;) {
    const line = utils.generateKeyPairSync(type, { comment, ...options }).public.trim();
    const fingerprint = sshAccess.keyFingerprint(line);
    if (fingerprint) return { line, fingerprint };
  }
}

// sandbox builds a server as it is rented: root logs in with a password and
// has no key. opts turn single things another way.
function sandbox(t, opts = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'ng-ssh-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const S = unix(root);
  const bin = path.join(root, 'bin');
  for (const d of ['bin', 'etc/ssh/sshd_config.d', 'home', 'state']) fs.mkdirSync(path.join(root, d), { recursive: true });
  const put = (name, text) => {
    fs.mkdirSync(path.dirname(path.join(root, name)), { recursive: true });
    fs.writeFileSync(path.join(root, name), text);
  };
  const stub = (name, body) => fs.writeFileSync(path.join(bin, name), `#!/bin/bash\nS="${S}"\necho "${name} $*" >> "$S/calls.log"\n${body}\n`, { mode: 0o755 });

  put('etc/ssh/sshd_config', opts.main ?? MAIN);
  for (const [name, text] of Object.entries(opts.dropins || {})) put(`etc/ssh/sshd_config.d/${name}`, text);
  if (opts.keys !== undefined) {
    put(KEYS, opts.keys);
    fs.chmodSync(path.join(root, 'home/.ssh'), 0o700);
    fs.chmodSync(path.join(root, KEYS), 0o600);
  }
  for (const flag of opts.flags || []) put(flag, '');

  // sshd -t checks the settings, sshd -T -C user=NAME prints what applies.
  stub('sshd', String.raw`
conf="$S/etc/ssh/sshd_config"; d="$S/etc/ssh/sshd_config.d"
lines() {
  while IFS= read -r l || [ -n "$l" ]; do
    case "$l" in [Ii]nclude*) cat "$d"/*.conf 2> /dev/null ;; *) printf '%s\n' "$l" ;; esac
  done < "$conf"
}
if lines | grep -qi '^NoSuchOption' || { [ -f "$S/refuse-dropin" ] && [ -f "$d/00-novusgate.conf" ]; }; then
  echo "sshd_config: line 1: Bad configuration option: NoSuchOption" >&2
  exit 255
fi
[ "$1" = -t ] && exit 0
lines | awk '
  BEGIN {
    n = split("port=22 passwordauthentication=yes kbdinteractiveauthentication=no pubkeyauthentication=yes permitrootlogin=without-password strictmodes=yes", defs, " ")
    for (i = 1; i <= n; i++) { split(defs[i], kv, "="); order[i] = kv[1]; val[kv[1]] = kv[2] }
    order[++n] = "authorizedkeysfile"; val["authorizedkeysfile"] = ".ssh/authorized_keys .ssh/authorized_keys2"
  }
  /^[ \t]*[A-Za-z]/ { k = tolower($1); $1 = ""; sub(/^ /, ""); if (!(k in seen)) { seen[k] = 1; if (k in val) val[k] = $0 } }
  END { for (i = 1; i <= n; i++) print order[i] " " val[order[i]] }'`);
  // systemctl: the SSH service runs and read its settings just now; the
  // timer file holds "armed" while the way back waits. A reload that the service refuses fails while the
  // Center's file is there.
  stub('systemctl', String.raw`
case "$1" in
  is-active)
    case "$2" in
      ssh.service) if [ -f "$S/no-ssh-unit" ]; then echo inactive; exit 3; fi; echo active ;;
      *.timer) if [ "$(cat "$S/timer" 2> /dev/null)" = armed ]; then echo active; else echo inactive; exit 3; fi ;;
      *) echo inactive; exit 3 ;;
    esac ;;
  show)
    # When the service last read its settings: now, unless a test says
    # earlier. Printed as systemd prints it.
    date -u -d "@$(cat "$S/read-at" 2> /dev/null || date +%s)" '+%a %Y-%m-%d %H:%M:%S UTC' ;;
  reload)
    if [ -f "$S/reload-fails-always" ]; then exit 1; fi
    if [ -f "$S/reload-fails" ] && [ -f "$S/etc/ssh/sshd_config.d/00-novusgate.conf" ]; then exit 1; fi
    echo reloaded >> "$S/reloads" ;;
  stop) case "$2" in *.timer) echo stopped > "$S/timer" ;; esac ;;
esac
exit 0`);
  if (!opts.noSystemdRun) {
    stub('systemd-run', String.raw`
if [ -f "$S/timer-fails" ]; then echo "Failed to start transient timer unit" >&2; exit 1; fi
echo armed > "$S/timer"
echo "$*" > "$S/timer-cmd"
echo "Running timer as unit: novusgate-ssh-access-rollback.timer" >&2`);
  }
  stub('getent', `[ "$1" = passwd ] && [ "$2" = "${USER}" ] && echo "$2:x:0:0::$S/home:/bin/bash"`);
  stub('ss', 'echo "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*"');
  stub('sleep', '');

  const script = path.join(root, 'ssh-access.sh');
  fs.writeFileSync(script, scripts.SSH_ACCESS_SCRIPT);
  const env = {
    ...process.env,
    PATH: `${bin}${path.delimiter}${process.env.PATH}`,
    SSHD_CONFIG: `${S}/etc/ssh/sshd_config`,
    SSHD_DROPIN_DIR: `${S}/etc/ssh/sshd_config.d`,
    STATE_DIR: `${S}/state`,
  };
  const exists = (name) => fs.existsSync(path.join(root, name));
  const read = (name) => (exists(name) ? fs.readFileSync(path.join(root, name), 'utf8') : null);
  const run = (...args) => {
    const r = spawnSync('bash', [script, ...args], { encoding: 'utf8', env });
    return { code: r.status, out: r.stdout + r.stderr };
  };
  const calls = () => (read('calls.log') || '').trim().split('\n');
  return {
    root,
    S,
    put,
    exists,
    read,
    run,
    calls,
    // A key file of its own to hand to add-key.
    keyFile: (text) => {
      put('upload.pub', text);
      return `${S}/upload.pub`;
    },
    // What changed the server, in order.
    changes: () => calls().filter((c) => /^(systemd-run|systemctl (reload|stop))/.test(c)).map((c) => c.split(' ').slice(0, 2).join(' ')),
    reloads: () => (read('reloads') || '').split('\n').filter(Boolean).length,
    timer: () => (read('timer') || '').trim(),
    stateDir: () => fs.readdirSync(path.join(root, 'state')),
    // fireTimer does what systemd does when nobody confirmed in time.
    fireTimer: () => {
      const rollback = read('timer-cmd').trim().split(' ').pop();
      fs.writeFileSync(path.join(root, 'timer'), 'fired\n');
      const r = spawnSync('bash', [rollback], { encoding: 'utf8', env });
      return { code: r.status, out: r.stdout + r.stderr };
    },
    mode: (name) => (fs.statSync(path.join(root, name)).mode & 0o777).toString(8),
  };
}

const stateOf = (out) => (out.match(/^\[STATE\] (.*)$/m) || [])[1];
const keyLines = (out) => out.split('\n').filter((l) => l.startsWith('[KEY] '));
const NO_CHANGE = scripts.EXIT_SSH_NO_CHANGE;

test('the script renders without a placeholder left and is valid bash', () => {
  assert.doesNotMatch(scripts.SSH_ACCESS_SCRIPT, /@@/);
  const r = spawnSync('bash', ['-n'], { input: scripts.SSH_ACCESS_SCRIPT, encoding: 'utf8' });
  assert.strictEqual(r.status, 0, r.stderr);
});

test('without a known command, a user or an argument the script only prints its usage', (t) => {
  const s = sandbox(t);
  for (const args of [[], ['nonsense'], ['check'], ['add-key', USER], ['remove-key', USER], ['remove-key', USER, 'SHA256:short']]) {
    const r = s.run(...args);
    assert.strictEqual(r.code, 2, `${args}: ${r.out}`);
    assert.match(r.out, /usage:/);
  }
  assert.deepStrictEqual(s.changes(), []);
});

test('check on a rented server: passwords are let in, root too, and nothing is changed', (t) => {
  const s = sandbox(t, { main: MAIN + 'PermitRootLogin yes\n' });
  const r = s.run('check', USER);
  assert.strictEqual(r.code, 0, r.out);
  assert.strictEqual(stateOf(r.out), 'password=on kbd=off pubkey=on root=yes ports=22 managed=no pending=no');
  assert.match(r.out, /\[WARN\] Password login is on/);
  assert.match(r.out, /\[WARN\] root may log in with a password\./);
  assert.match(r.out, new RegExp(`\\[INFO\\] Keys of ${USER}: 0`));
  assert.deepStrictEqual(keyLines(r.out), []);
  assert.deepStrictEqual(s.changes(), []);
  assert.strictEqual(s.exists(DROPIN), false);
  assert.strictEqual(s.exists(KEYS), false, 'a check creates no key file');
});

test('check reads what applies: the first value wins, without-password is shown as prohibit-password', (t) => {
  const s = sandbox(t, {
    main: 'Port 2222\nPort 22\n' + MAIN,
    dropins: { '10-own.conf': 'PasswordAuthentication no\n', '50-cloud-init.conf': 'PasswordAuthentication yes\n', '60-kbd.conf': 'KbdInteractiveAuthentication yes\n' },
  });
  const r = s.run('check', USER);
  // The stand-in keeps one port, as it keeps the first of every setting.
  assert.strictEqual(stateOf(r.out), 'password=off kbd=on pubkey=on root=prohibit-password ports=2222 managed=no pending=no');
  assert.match(r.out, new RegExp(`\\[OK\\] Password login is off \\(this server's own configuration: ${s.S}/etc/ssh/sshd_config.d/10-own.conf:1 `));
  assert.match(r.out, /\[WARN\] Keyboard-interactive login is on \(this server's own setting, left as it is\)/);
  assert.match(r.out, /\[OK\] root logs in with a key only\./);
});

test('check lists every key with its own name, also where ssh-keygen on a whole file would not', { skip }, (t) => {
  const named = newKey('ali@laptop with space');
  const limited = newKey('ci runner', 'ecdsa', { bits: 256 });
  const nameless = newKey('');
  const s = sandbox(t, {
    keys: `# team keys\r\n${named.line}\r\n\r\nfrom="10.0.0.0/8",no-pty ${limited.line}\r\ngarbage line\r\n${nameless.line}`,
  });
  const r = s.run('check', USER);
  assert.strictEqual(r.code, 0, r.out);
  assert.deepStrictEqual(keyLines(r.out), [
    `[KEY] ${named.fingerprint} ED25519 256 plain ali@laptop with space`,
    `[KEY] ${limited.fingerprint} ECDSA 256 options ci runner`,
    `[KEY] ${nameless.fingerprint} ED25519 256 plain `,
  ]);
  assert.match(r.out, /\[WARN\] 1 line\(s\) in the key file are neither a key nor a comment; they are left as they are\./);
  // What the Center reads out of it.
  const report = sshAccess.parseReport(r.out);
  assert.deepStrictEqual(report.keys.map((k) => [k.fingerprint, k.options, k.comment]), [
    [named.fingerprint, false, 'ali@laptop with space'],
    [limited.fingerprint, true, 'ci runner'],
    [nameless.fingerprint, false, ''],
  ]);
});

// Measured on real sshd (Debian 12): a home folder everybody can write
// makes it refuse the keys; one the user's own group can write does not.
test('check warns when sshd would ignore the key file (everybody can write the home folder)', { skip }, (t) => {
  const s = sandbox(t, { keys: newKey('a').line + '\n' });
  assert.doesNotMatch(s.run('check', USER).out, /sshd ignores/);
  fs.chmodSync(path.join(s.root, 'home'), 0o775);
  assert.doesNotMatch(s.run('check', USER).out, /sshd ignores/, 'write access for the group passes');
  fs.chmodSync(path.join(s.root, 'home'), 0o757);
  assert.match(s.run('check', USER).out, new RegExp(`\\[WARN\\] sshd ignores the keys in ${s.S}/${KEYS}: everybody can write ${s.S}/home \\(fix: chmod o-w ${s.S}/home\\)`));
});

test('a configuration sshd cannot read stops every command with sshd\'s own words', (t) => {
  const s = sandbox(t, { dropins: { '20-broken.conf': 'NoSuchOption yes\n' } });
  for (const command of ['check', 'password-off', 'password-on']) {
    const r = s.run(command, USER);
    assert.strictEqual(r.code, 1, r.out);
    assert.match(r.out, /\[ERROR\] sshd cannot read its configuration: .*Bad configuration option: NoSuchOption/);
  }
  assert.deepStrictEqual(s.changes(), []);
});

test('an account that does not exist is said so', (t) => {
  const s = sandbox(t);
  const r = s.run('check', 'nosuchuser');
  assert.strictEqual(r.code, 1);
  assert.match(r.out, /\[ERROR\] There is no account nosuchuser on this server\./);
});

// Uninstall removes NovusGate, not the way into the server.
test('uninstall leaves SSH access alone and says so', () => {
  const uninstall = scripts.UNINSTALL_SCRIPT;
  assert.match(uninstall, /SSH access is left as it is too: the keys, and password login if the Center turned it off \(\/etc\/ssh\/sshd_config\.d\/00-novusgate\.conf\)\./);
  assert.doesNotMatch(uninstall, /authorized_keys|rm [^\n]*sshd_config/);
});

// ---- keys

test('add-key creates the folder and the file for the user alone and the key is listed', { skip }, (t) => {
  const key = newKey('ali@laptop');
  const s = sandbox(t);
  const r = s.run('add-key', USER, s.keyFile(key.line + '\n'));
  assert.strictEqual(r.code, 0, r.out);
  assert.match(r.out, new RegExp(`\\[OK\\] Added to ${s.S}/${KEYS}: ${key.fingerprint.replace(/[+/]/g, '\\$&')}`));
  assert.strictEqual(s.read(KEYS), key.line + '\n');
  assert.strictEqual(s.mode('home/.ssh'), '700');
  assert.strictEqual(s.mode(KEYS), '600');
  assert.deepStrictEqual(keyLines(s.run('check', USER).out), [`[KEY] ${key.fingerprint} ED25519 256 plain ali@laptop`]);
  // Once more: nothing is written twice.
  const again = s.run('add-key', USER, s.keyFile(key.line + '\n'));
  assert.strictEqual(again.code, NO_CHANGE, again.out);
  assert.match(again.out, /\[OK\] This key is there already/);
  assert.strictEqual(s.read(KEYS), key.line + '\n');
});

test('add-key keeps what is in the file byte for byte, also a last line without a line end', { skip }, (t) => {
  const old = newKey('old');
  const key = newKey('new');
  const before = `# keys\r\n${old.line}`;
  const s = sandbox(t, { keys: before });
  fs.chmodSync(path.join(s.root, KEYS), 0o640);
  assert.strictEqual(s.run('add-key', USER, s.keyFile(`\n  \n${key.line}\r\n`)).code, 0);
  assert.strictEqual(s.read(KEYS), `${before}\n${key.line}\n`);
  assert.strictEqual(s.mode(KEYS), '640', 'the mode of a file that was there is not its business');
});

test('add-key refuses what is not exactly one plain public key, and writes nothing', { skip }, (t) => {
  const key = newKey('x');
  const s = sandbox(t, { keys: '' });
  const refused = [
    [`${key.line}\n${newKey('y').line}\n`, /A public key is exactly one line; this text has 2\./],
    [`from="1.2.3.4" ${key.line}\n`, /This is not a public key line: it must start with the key type/],
    ['ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAdamaged x\n', /This server's ssh-keygen does not accept the key/],
    ['\n', /A public key is exactly one line; this text has 0\./],
  ];
  for (const [text, reason] of refused) {
    const r = s.run('add-key', USER, s.keyFile(text));
    assert.strictEqual(r.code, 1, r.out);
    assert.match(r.out, reason);
  }
  const missing = s.run('add-key', USER, `${s.S}/not-uploaded.pub`);
  assert.strictEqual(missing.code, 1);
  assert.match(missing.out, /The key did not arrive on the server/);
  assert.strictEqual(s.read(KEYS), '');
});

test('add-key leaves a key file outside the home folder alone', { skip }, (t) => {
  const s = sandbox(t, { dropins: { '10-own.conf': 'AuthorizedKeysFile /etc/ssh/keys/%u\n' } });
  const r = s.run('add-key', USER, s.keyFile(newKey('x').line + '\n'));
  assert.strictEqual(r.code, 1, r.out);
  assert.match(r.out, new RegExp(`The keys of ${USER} are kept in /etc/ssh/keys/${USER}, outside the home folder`));
});

test('remove-key takes out that key only and keeps the file as it was beside it', { skip }, (t) => {
  const a = newKey('a');
  const b = newKey('b');
  const c = newKey('c');
  const before = `# keys\n${a.line}\ncommand="uptime" ${b.line}\ngarbage\n${c.line}\n`;
  const s = sandbox(t, { keys: before });
  const r = s.run('remove-key', USER, b.fingerprint);
  assert.strictEqual(r.code, 0, r.out);
  assert.strictEqual(s.read(KEYS), `# keys\n${a.line}\ngarbage\n${c.line}\n`);
  assert.strictEqual(s.read(KEYS + '.novusgate.bak'), before);
  assert.strictEqual(s.mode(KEYS), '600');
  assert.match(r.out, new RegExp(`\\[INFO\\] The file as it was: ${s.S}/${KEYS}\\.novusgate\\.bak`));
  // Gone already: said, and nothing is touched.
  const again = s.run('remove-key', USER, b.fingerprint);
  assert.strictEqual(again.code, NO_CHANGE, again.out);
  assert.match(again.out, /No key with this fingerprint is there \(anymore\)/);
});

test('remove-key refuses the last key while password login is off', { skip }, (t) => {
  const a = newKey('a');
  const b = newKey('b');
  const s = sandbox(t, { keys: `${a.line}\n${b.line}\n`, dropins: { '10-own.conf': 'PasswordAuthentication no\n' } });
  assert.strictEqual(s.run('remove-key', USER, a.fingerprint).code, 0, 'one of two may go');
  const r = s.run('remove-key', USER, b.fingerprint);
  assert.strictEqual(r.code, 1, r.out);
  assert.match(r.out, new RegExp(`This is the last key of ${USER} and password login is off: nobody could log in as ${USER} anymore\\. Nothing was changed\\.`));
  assert.strictEqual(s.read(KEYS), b.line + '\n');
});

test('with passwords let in, the last key may go', { skip }, (t) => {
  const a = newKey('a');
  const s = sandbox(t, { keys: a.line + '\n' });
  assert.strictEqual(s.run('remove-key', USER, a.fingerprint).code, 0);
  assert.strictEqual(s.read(KEYS), '');
});

// ---- password login

const withKey = (opts = {}) => ({ keys: newKey('center').line + '\n', ...opts });

test('password-off arms the way back first, writes one file, reloads and waits for a confirmation', { skip }, (t) => {
  const s = sandbox(t, withKey({ dropins: { '50-cloud-init.conf': 'PasswordAuthentication yes\n' } }));
  const r = s.run('password-off', USER);
  assert.strictEqual(r.code, 0, r.out);
  assert.deepStrictEqual(s.changes().filter((c) => c !== 'systemctl stop'), ['systemd-run --unit=novusgate-ssh-access-rollback', 'systemctl reload']);
  assert.match(s.read('timer-cmd').trim(), new RegExp(`--on-active=${scripts.SSH_ACCESS_CONFIRM_SECONDS}s .* bash ${s.S}/state/ssh-access-rollback\\.sh$`));
  assert.match(s.read(DROPIN), /^PasswordAuthentication no$/m);
  assert.strictEqual(s.mode(DROPIN), '644');
  assert.doesNotMatch(r.out, /Running timer as unit/, 'systemd-run\'s own lines are not shown');
  assert.match(r.out, /\[OK\] Password login is off in the settings and the SSH service took them\./);
  assert.match(r.out, new RegExp(`return by themselves within ${scripts.SSH_ACCESS_CONFIRM_SECONDS} seconds`));
  // The file sorts before the cloud image's, so it is read first.
  assert.strictEqual(stateOf(s.run('check', USER).out), 'password=off kbd=off pubkey=on root=prohibit-password ports=22 managed=yes pending=yes');

  const confirmed = s.run('confirm');
  assert.strictEqual(confirmed.code, 0, confirmed.out);
  assert.match(confirmed.out, /\[OK\] Confirmed: password login stays off\./);
  assert.strictEqual(s.timer(), 'stopped');
  assert.deepStrictEqual(s.stateDir(), []);
  assert.strictEqual(stateOf(s.run('check', USER).out), 'password=off kbd=off pubkey=on root=prohibit-password ports=22 managed=yes pending=no');
  assert.strictEqual(s.reloads(), 1);
});

test('without a confirmation the timer puts the old settings back and leaves nothing behind', { skip }, (t) => {
  const s = sandbox(t, withKey());
  assert.strictEqual(s.run('password-off', USER).code, 0);
  const fired = s.fireTimer();
  assert.strictEqual(fired.code, 0, fired.out);
  assert.match(fired.out, /\[ROLLBACK\] putting the SSH settings back\.\.\./);
  assert.strictEqual(s.exists(DROPIN), false);
  assert.strictEqual(s.reloads(), 2, 'the service read the old settings again');
  assert.deepStrictEqual(s.stateDir(), []);
  assert.strictEqual(stateOf(s.run('check', USER).out), 'password=on kbd=off pubkey=on root=prohibit-password ports=22 managed=no pending=no');
  // A late confirmation finds nothing to keep.
  const late = s.run('confirm');
  assert.strictEqual(late.code, scripts.EXIT_SSH_NOTHING_TO_CONFIRM, late.out);
  assert.match(late.out, /Nothing waits for a confirmation: the change was undone already\./);
});

test('undo puts the old settings back at once; a second undo has nothing to do', { skip }, (t) => {
  const s = sandbox(t, withKey());
  assert.strictEqual(s.run('password-off', USER).code, 0);
  const undone = s.run('undo');
  assert.strictEqual(undone.code, 0, undone.out);
  assert.strictEqual(s.exists(DROPIN), false);
  assert.strictEqual(s.timer(), 'stopped');
  assert.deepStrictEqual(s.stateDir(), []);
  const again = s.run('undo');
  assert.strictEqual(again.code, 0);
  assert.match(again.out, /\[INFO\] Nothing to undo\./);
  assert.strictEqual(s.reloads(), 2);
});

test('password-off refuses, with every reason, where it could lock everyone out or has no way back', { skip }, (t) => {
  const cases = [
    [{}, new RegExp(`${USER} has no key on this server: without passwords the Center could not log in\\.`)],
    [withKey({ dropins: { '10-own.conf': 'PubkeyAuthentication no\n' } }), /Key login is off on this server \(PubkeyAuthentication no\)/],
    [withKey({ noSystemdRun: true }), /systemd-run is missing: the automatic way back cannot be armed\./],
    [withKey({ flags: ['no-ssh-unit'] }), /The SSH service was not found: ssh\.service or sshd\.service has to be running\./],
  ];
  for (const [opts, reason] of cases) {
    const s = sandbox(t, opts);
    const r = s.run('password-off', USER);
    assert.strictEqual(r.code, 1, r.out);
    assert.match(r.out, reason);
    assert.match(r.out, /\[ERROR\] Password login stays on: 1 problem\(s\) above\. Nothing was changed\./);
    assert.deepStrictEqual(s.changes(), []);
    assert.strictEqual(s.exists(DROPIN), false);
    assert.deepStrictEqual(s.stateDir(), []);
  }
  // Two reasons are both said.
  const both = sandbox(t, { noSystemdRun: true }).run('password-off', USER);
  assert.match(both.out, /2 problem\(s\) above/);
});

// A reload makes sshd read everything that changed since it started, not
// only the Center's file: on a real server a forgotten "AllowUsers" line
// locked the Center out this way, and the way back could not undo it.
test('settings changed after the SSH service last read them: nothing is reloaded, and the files are named', { skip }, (t) => {
  const s = sandbox(t, withKey({ dropins: { '10-own.conf': 'AllowUsers deploy\n' } }));
  s.put('read-at', '1000\n'); // long before any file here was written
  const check = s.run('check', USER);
  assert.match(check.out, new RegExp(`\\[WARN\\] The SSH settings were changed after the SSH service last read them \\(${s.S}/etc/ssh/sshd_config ${s.S}/etc/ssh/sshd_config.d ${s.S}/etc/ssh/sshd_config.d/10-own.conf\\)`));
  const off = s.run('password-off', USER);
  assert.strictEqual(off.code, 1, off.out);
  assert.match(off.out, /\[ERROR\] The SSH settings were changed after the SSH service last read them \(.*10-own\.conf\)\. A reload would apply those changes too, and they could not be undone from here\. Reload the SSH service yourself first, make sure you can still log in, then try again\./);
  assert.match(off.out, /Password login stays on: 1 problem\(s\) above\. Nothing was changed\./);
  assert.deepStrictEqual(s.changes(), []);
  assert.strictEqual(s.exists(DROPIN), false);

  const managed = sandbox(t, withKey({ dropins: { '00-novusgate.conf': 'PasswordAuthentication no\n' } }));
  managed.put('read-at', '1000\n');
  const on = managed.run('password-on', USER);
  assert.strictEqual(on.code, 1, on.out);
  assert.match(on.out, /\[ERROR\] The SSH settings were changed after the SSH service last read them/);
  assert.strictEqual(managed.read(DROPIN), 'PasswordAuthentication no\n');
  assert.deepStrictEqual(managed.changes(), []);
});

test('password-off without the settings folder says so and changes nothing', { skip }, (t) => {
  const s = sandbox(t, withKey());
  fs.rmdirSync(path.join(s.root, 'etc/ssh/sshd_config.d'));
  const r = s.run('password-off', USER);
  assert.strictEqual(r.code, 1, r.out);
  assert.match(r.out, /sshd_config\.d does not exist: the sshd of this server reads no extra settings files\./);
  assert.deepStrictEqual(s.changes(), []);
});

test('when the timer cannot be armed nothing is changed', { skip }, (t) => {
  const s = sandbox(t, withKey({ flags: ['timer-fails'] }));
  const r = s.run('password-off', USER);
  assert.strictEqual(r.code, 1, r.out);
  assert.match(r.out, /Failed to start transient timer unit/);
  assert.match(r.out, /\[ERROR\] The automatic way back could not be armed, so nothing was changed\./);
  assert.strictEqual(s.exists(DROPIN), false);
  assert.strictEqual(s.reloads(), 0);
  assert.deepStrictEqual(s.stateDir(), []);
});

test('a setting that is read before the Center\'s file: undone, and the line is named', { skip }, (t) => {
  const s = sandbox(t, withKey({ main: 'PasswordAuthentication yes\n' + MAIN }));
  const r = s.run('password-off', USER);
  assert.strictEqual(r.code, 1, r.out);
  assert.match(r.out, new RegExp(`Password login is still on with the new file: another setting is read before it \\(${s.S}/etc/ssh/sshd_config:1\\)\\. Remove that line, then try again\\.`));
  assert.match(r.out, /\[ERROR\] The SSH settings are as they were before\. Nothing else was changed\./);
  assert.strictEqual(s.exists(DROPIN), false);
  assert.strictEqual(s.timer(), 'stopped');
  assert.deepStrictEqual(s.stateDir(), []);
});

test('a main file that does not include the settings folder: undone, and said', { skip }, (t) => {
  const s = sandbox(t, withKey({ main: 'UsePAM yes\n' }));
  const r = s.run('password-off', USER);
  assert.strictEqual(r.code, 1, r.out);
  assert.match(r.out, /sshd_config does not include .*sshd_config\.d\/\*\.conf\./);
  assert.strictEqual(s.exists(DROPIN), false);
});

test('settings sshd refuses, or a reload that fails: undone before anyone is locked out', { skip }, (t) => {
  const refused = sandbox(t, withKey({ flags: ['refuse-dropin'] }));
  const r = refused.run('password-off', USER);
  assert.strictEqual(r.code, 1, r.out);
  assert.match(r.out, /\[ERROR\] sshd refuses the new settings: .*Bad configuration option/);
  assert.strictEqual(refused.exists(DROPIN), false);
  assert.strictEqual(refused.reloads(), 1, 'only the way back reloaded');

  const noReload = sandbox(t, withKey({ flags: ['reload-fails'] }));
  const r2 = noReload.run('password-off', USER);
  assert.strictEqual(r2.code, 1, r2.out);
  assert.match(r2.out, /\[ERROR\] The SSH service could not take the new settings \(reload failed\)\./);
  assert.strictEqual(noReload.exists(DROPIN), false);
  assert.strictEqual(noReload.timer(), 'stopped');
  assert.deepStrictEqual(noReload.stateDir(), []);
});

test('a second password-off while one waits is refused, not reported as done', { skip }, (t) => {
  const s = sandbox(t, withKey());
  assert.strictEqual(s.run('password-off', USER).code, 0);
  for (const command of ['password-off', 'password-on']) {
    const r = s.run(command, USER);
    assert.strictEqual(r.code, 1, r.out);
    assert.match(r.out, /An earlier change still waits for its confirmation\./);
  }
  assert.strictEqual(s.timer(), 'armed');
  assert.strictEqual(s.exists(DROPIN), true);
});

test('password login that is off already needs no change and arms nothing', { skip }, (t) => {
  const s = sandbox(t, withKey({ dropins: { '60-own.conf': 'PasswordAuthentication no\n' } }));
  const r = s.run('password-off', USER);
  assert.strictEqual(r.code, NO_CHANGE, r.out);
  assert.match(r.out, /\[OK\] Password login is off already\./);
  assert.deepStrictEqual(s.changes(), []);
  assert.strictEqual(s.exists(DROPIN), false);
});

test('an earlier file of the Center that had no effect comes back as it was', { skip }, (t) => {
  const s = sandbox(t, withKey({ dropins: { '00-novusgate.conf': '# kept by hand\n' } }));
  assert.strictEqual(s.run('password-off', USER).code, 0);
  assert.match(s.read(DROPIN), /^PasswordAuthentication no$/m);
  s.fireTimer();
  assert.strictEqual(s.read(DROPIN), '# kept by hand\n');
});

test('password-on takes the Center\'s file away and the server\'s own setting applies again', { skip }, (t) => {
  const s = sandbox(t, withKey());
  s.run('password-off', USER);
  s.run('confirm');
  const r = s.run('password-on', USER);
  assert.strictEqual(r.code, 0, r.out);
  assert.match(r.out, /\[OK\] Password login is on again, as this server's own configuration has it\./);
  assert.strictEqual(s.exists(DROPIN), false);
  assert.strictEqual(s.reloads(), 2);
  assert.deepStrictEqual(s.stateDir(), []);
  const again = s.run('password-on', USER);
  assert.strictEqual(again.code, NO_CHANGE);
  assert.match(again.out, /\[OK\] Password login is on already\./);
  assert.strictEqual(s.reloads(), 2);
});

test('password-on does not touch what the server\'s own configuration turned off', { skip }, (t) => {
  const s = sandbox(t, withKey({ dropins: { '60-own.conf': 'PasswordAuthentication no\n' } }));
  const r = s.run('password-on', USER);
  assert.strictEqual(r.code, 1, r.out);
  assert.match(r.out, new RegExp(`Password login was turned off by this server's own configuration \\(${s.S}/etc/ssh/sshd_config.d/60-own.conf:1\\), not by the Center\\. It is left as it is\\.`));
  assert.deepStrictEqual(s.changes(), []);
});

test('password-on says when another file keeps passwords off after the Center\'s file is gone', { skip }, (t) => {
  const s = sandbox(t, withKey({ dropins: { '00-novusgate.conf': 'PasswordAuthentication no\n', '60-own.conf': 'PasswordAuthentication no\n' } }));
  const r = s.run('password-on', USER);
  assert.strictEqual(r.code, 1, r.out);
  assert.match(r.out, /The Center's file is removed, but password login is still off: it is also set in .*60-own\.conf:1\./);
  assert.strictEqual(s.exists(DROPIN), false);
});

test('password-on whose reload fails puts the file back: passwords stay off', { skip }, (t) => {
  const s = sandbox(t, withKey({ dropins: { '00-novusgate.conf': 'PasswordAuthentication no\n' }, flags: ['reload-fails-always'] }));
  const r = s.run('password-on', USER);
  assert.strictEqual(r.code, 1, r.out);
  assert.match(r.out, /The Center's file was put back; password login stays off\./);
  assert.strictEqual(s.read(DROPIN), 'PasswordAuthentication no\n');
  assert.deepStrictEqual(s.stateDir(), []);
});
