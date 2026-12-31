# NovusGate Center - Developer Guide

## Overview

**NovusGate Center** is a small Node.js application that runs on the operator's computer and manages NovusGate servers over SSH. It packs `server/` and `web/` from the project folder, uploads them, runs a bash script on the server and streams its output to the browser.

| Part | Technology |
|------|------------|
| Backend | Node.js 20, Express 4 |
| Browser page | one static file: HTML, CSS and plain JavaScript |
| SSH and SFTP | `ssh2` |
| Terminal | Socket.IO and xterm.js |
| Streaming | Server-Sent Events (SSE) |
| Tests | Node's built-in test runner |

## File Structure

```
NovusGate Center/
├── server.js              # Express routes, Socket.IO terminal
├── lib/
│   ├── archive.js         # packs server/ and web/ (tar)
│   ├── autolock.js        # locks the Center after a time without activity
│   ├── hostsetup.js       # Server setup: reads the script's [STATE] line, checks the requested components
│   ├── hostkey.js         # SSH host key: remembered at first use, checked later
│   ├── joblog.js          # full output of each job in data/jobs/
│   ├── jobs.js            # one long job per server
│   ├── join.js            # Join VPN: checks and runs the panel's script
│   ├── origin.js          # same-origin check
│   ├── run.js             # runs a script over SSH, explains its exit code
│   ├── scripts.js         # loads scripts/*.sh and fills @@NAME@@
│   ├── security.js        # Security overview: reads the script's [FACTS] line, judges the results of the three checks
│   ├── selfcheck.js       # is the running copy older than its folder?
│   ├── session.js         # login: the session of a browser that entered the master password
│   ├── sse.js             # SSE helpers
│   ├── ssh.js             # connection config, host key check, sudo for non-root users, asking a server for its login methods
│   ├── sshaccess.js       # SSH access: reads the script's [KEY] and [STATE] lines, makes the Center's own key, checks requests
│   ├── store.js           # data/servers.json; setup / locked / unlocked
│   ├── validate.js        # install form, Docker and Fail2ban names
│   └── vault.js           # master password: scrypt key, AES-256-GCM for SSH secrets
├── modules/
│   ├── fail2ban.js        # Fail2ban routes
│   └── log_service.js     # live container log
├── scripts/               # bash that runs on the server
├── public/index.html      # the whole page
├── test/                  # *.test.js
├── data/                  # created at run time, not in git
│   ├── servers.json       # the vault record, servers with encrypted SSH credentials and host key fingerprints
│   └── jobs/<server>/     # job logs (unmasked)
├── Dockerfile
└── docker-compose.yml     # mounts ../ as /project_root and ./data
```

## Running

```bash
cd "NovusGate Center"
docker compose up -d --build   # http://localhost:3017
```

For work on the page or for the tests:

```bash
npm install
npm start
npm test
```

With `npm start` the Center packs `server/` and `web/` from the folder above it, the project checkout; in the container it uses `/project_root`, the folder that compose mounts (`lib/projectRoot.js`: the first of the two that holds both `server/` and `web/`). The machine needs `tar`; under Git Bash on Windows its GNU tar works too.

The image contains a copy of the Center's own files, while `server/` and `web/` are read live from the mounted project folder. **After changing the Center itself, rebuild it.** `lib/selfcheck.js` compares the two copies, and the page warns when they differ.

Environment variables:

| Variable | Default | Meaning |
|----------|---------|---------|
| `PORT` | `3017` | the port |
| `HOST` | `127.0.0.1` with `npm start`, `0.0.0.0` in a container | the address to listen on (`lib/listen.js`). With `npm start` only this computer reaches it. In Docker the published port decides: publish it as `127.0.0.1:3017:3017` in `docker-compose.yml` to keep it local |
| `CENTER_HOSTS` | empty | extra host names the Center answers to, comma separated. Without it only `localhost`, `127.0.0.1` and `[::1]` are answered; any other `Host` gets 403 (a page of another site that points its name at this computer cannot use the Center) |

## API

Every `/api` request and the terminal's WebSocket handshake must come from the Center's own origin; a request without an `Origin` header, such as from curl, is allowed. The login (see **Vault**) does not replace this check: a signed-in browser would carry another site's request along.

| Method | Path | Purpose |
|--------|------|---------|
| GET | `/api/health` | Center's version and state |
| GET | `/api/center/status` | is the running copy out of date |
| GET | `/api/vault` | `state`: `setup` (no master password yet), `locked` or `unlocked`; `minLength`, `autoLockMinutes`, `locksIn` (seconds, `null` when it will not lock), `lockedBy` (`idle` or `user` while locked) |
| POST | `/api/vault/setup` | `{ password }`: the first master password; encrypts plain secrets of an older `servers.json` |
| POST | `/api/vault/unlock` | `{ password }`: unlocks the Center and signs this browser in (sets the session cookie); 401 `wrong_password`, 429 `too_many_attempts` after 5 wrong ones (30 s) |
| POST | `/api/vault/lock` | forget the key, end every session and terminal (signed-in browser only) |
| POST | `/api/vault/activity` | the page reports a person at work: the auto-lock time starts again |
| POST | `/api/vault/autolock` | `{ minutes }`: whole minutes 1 to 1440, 0 for never (unlocked only); kept in `servers.json` under `settings` |
| POST | `/api/vault/password` | `{ current, next }`: change it; every secret is encrypted again |
| POST | `/api/vault/reset` | `{ confirm: "DELETE" }`, only while locked: removes every server and its job logs |
| GET, POST | `/api/servers` | list, add |
| DELETE | `/api/servers/:id` | remove from the list, with its job logs |
| DELETE | `/api/servers/:id/hostkey` | forget the remembered SSH host key; the next connection remembers the key shown then |
| GET | `/api/servers/:id/status` | installed or not, containers, disk, memory, CPU, uptime, `hostKey`. A changed host key answers 409 with `code: "host_key_changed"`, `remembered` and `presented` |
| GET | `/api/servers/:id/credentials` | values from the server's `.env` |
| GET | `/api/servers/:id/vpn-config` | `admin-vpn.conf` |
| POST | `/api/servers/:id/install` | install, reinstall, update or migrate (SSE) |
| POST | `/api/servers/:id/uninstall` | remove NovusGate |
| POST | `/api/servers/:id/join-vpn` | run the panel's device install script (SSE) |
| POST | `/api/servers/:id/firewall-engine` | `{ action: "check" \| "switch" }` (SSE): look whether the server can move from the iptables firewall engine to nftables, or move it. A switch is confirmed over a new SSH login; without it the server undoes it by itself |
| POST | `/api/servers/:id/host-setup` | `{ action: "check" }` or `{ action: "apply", components: ["updates", "time", "docker-logs"] }` (SSE): automatic security updates, time sync and the Docker log limit. `check` changes nothing; `apply` sets up the named components where they are missing and verifies them. The state the script reports is kept as `hostSetup` of the server (the list and the status carry it) |
| POST | `/api/servers/:id/security-check` | (SSE) runs `security-check.sh`, `host-setup-run.sh check` and `ssh-access.sh check` over one login; changes nothing. The done event carries `security` (`checks`, `counts`, `checkedAt`, `stale`), also in the server list and status. The facts are stored and judged when they are read (`lib/security.js`) |
| POST | `/api/servers/:id/ssh-access` | `{ action }` (SSE): `check`, `center-key`, `add-key` (`publicKey`), `remove-key` (`fingerprint`), `password-off`, `password-on`. `check` changes nothing. `center-key` makes a key for the Center, proves it with a login that has nothing but the key, then saves it sealed. `password-off` is kept only after a new login with the key and after the server stopped offering passwords; otherwise the old settings come back. A refused login is not repeated. Every action ends with a check; its result is kept as `sshAccess` of the server (the list and the status route return it) |
| POST | `/api/servers/:id/command` | run one command |
| GET | `/api/servers/:id/jobs` | job logs |
| GET | `/api/servers/:id/jobs/:name` | one log; `?download=1` downloads it |
| GET | `/api/servers/:id/docker` | containers |
| POST | `/api/servers/:id/docker/:action` | `start`, `stop`, `restart`, `remove`, `logs` |
| GET | `/api/servers/:id/docker/logs/stream` | live log (SSE) |
| GET | `/api/servers/:id/images`, `/api/servers/:id/volumes` | images, volumes |
| DELETE | `/api/servers/:id/images/:name`, `/api/servers/:id/volumes/:name` | delete one |
| POST | `/api/servers/:id/prune` | `images`, `containers`, `volumes` or `all`, for the whole server |
| GET | `/api/servers/:id/fail2ban` | jails and banned addresses |
| POST | `/api/servers/:id/fail2ban/unban` | unban an address |

`/install` takes one of `reinstall`, `update` and `migrateOnly`; none of them means a fresh install. The form values are `adminUsername`, `adminPassword`, `vpnIp`, `vpnDomain`, `dbName`, `dbUser` and `dbPassword`. `lib/validate.js` accepts only characters that are safe both in the shell and in `.env`.

A second long job for the same server is answered with **409**.

### Streams

```
data: {"text":"[INFO] Connected!\n","stderr":false}
data: {"done":true,"success":true,"message":""}
```

A failed run sets `success: false`, and `message` says why (`doneMessage` in `lib/run.js`).

## Scripts

The bash lives in `scripts/*.sh` and is rendered by `lib/scripts.js`:

- `@@NAME@@` is a placeholder. A missing or unused one stops the Center at startup, so a typo never reaches a server.
- Every value from the form goes through `shellQuote`.
- CRLF is normalised to LF when a script is loaded.

| Script | Purpose |
|--------|---------|
| `install.sh` | fresh installation |
| `update.sh` | update with backup and automatic rollback |
| `reinstall.sh` | new code over the kept data |
| `migrate.sh` | database migrations only |
| `firewall-engine.sh` | `check`, `switch`, `confirm`: the iptables engine to nftables. `switch` checks, writes a rollback script and arms a systemd timer for it, sets `FIREWALL_ENGINE=nft`, waits for the control plane's "handed over to nftables", verifies (table loaded, SSH port open, ruleset saved for boot, fail2ban has a ban action) and arms the timer again for the confirmation (300 s). `confirm` stops the timer. Any failure after arming runs the rollback at once |
| `host-setup.sh` | functions: detect → set up → verify for automatic security updates (`unattended-upgrades`), time sync and the Docker log limit (`daemon.json`, validated by `dockerd --validate` with the options Docker runs with; a failed restart puts the old file back). Ends with one `[STATE] updates=… time=… docker-logs=…` line, read by `lib/hostsetup.js` |
| `host-setup-run.sh` | `check` and `apply <list>` around those functions. The Center uploads it as a file: for **Server setup**, and for a fresh install, whose `install.sh` runs it. It is not a part of `install.sh` because that one is sent as a single SSH command and has to stay below 32 KiB |
| `security-check.sh` | read-only: firewall (IPv4, IPv6, at boot), Fail2ban (runs, bans, ports), waiting security updates (`apt-get -s`), waiting reboot. Ends with one `[FACTS]` line |
| `ssh-access.sh` | `check`, `add-key`, `remove-key`, `password-off`, `confirm`, `undo`, `password-on` for the account the Center logs in with. Reads what applies with `sshd -T -C user=<account>`; lists the keys line by line (`ssh-keygen -lf -`). `password-off` refuses where it could lock everyone out (no key, key login off, settings changed since the SSH service last read them), writes a rollback script and arms a systemd timer for it, writes `sshd_config.d/00-novusgate.conf`, checks with `sshd -t` and the effective value, reloads and waits until sshd listens again. Ends a check with `[KEY]` lines and one `[STATE]` line |
| `uninstall.sh` | removes NovusGate |
| `preflight.sh` | checks the host before anything changes |
| `helpers.sh` | `compose`, `apt_get` and other shared functions |
| `already-installed-guard.sh`, `reinstall-db-guard.sh`, `clean-install-dir.sh`, `ensure-master-key.sh` | guards and shared blocks |

### Installation

1. `createProjectArchive` packs `server` and `web` without `.env`, `server/data`, `node_modules` and logs.
2. The archive goes to `/tmp/NovusGate.tar.gz` over SFTP.
3. The script checks that NovusGate is not installed yet and that the host is suitable. Only then it installs packages and Docker, writes `wg0.conf` and `.env`, runs `setup-firewall.sh` and starts the containers.
4. The page reads the credentials and the text between `BEGIN_VPN_CONFIG` and `END_VPN_CONFIG` from the output. Do not change these markers alone.

### Update

1. Compare the new files with `/opt/NovusGate`: `server/`, `web/`, compose. `.env` is ignored. No difference: stop.
2. Back up to `/var/backups/novusgate/update-<time>` (code with `.env`, WireGuard configs, database dump; five kept).
3. Copy the files and build the new images while the old containers run.
4. Swap the containers and run the migrations. `setup-firewall.sh` runs if the server or compose files changed.
5. Wait up to one minute for `/health`. On any failure restore the old code. The database is not restored.

## SSH

`lib/ssh.js` has one `connect` for everything. For a user other than `root` each command runs as `sudo -n bash -c '...'`, so routes and scripts need no `sudo` of their own. The terminal opens a normal shell of the SSH user.

Every connection (routes, the log stream, the terminal) takes its settings from `sshConfig(server)`; nothing else may build an ssh2 config (`test/hostkey.test.js` checks it). `sshConfig` sets ssh2's `hostVerifier` to the check in `lib/hostkey.js`:

- no `hostKey` on the server yet: the fingerprint (`SHA256:` and unpadded base64, as `ssh-keygen -lf` prints it) is written to `servers.json` and the connection goes on (trust on first use);
- the same fingerprint: the connection goes on;
- another one: ssh2 stops during the key exchange, before authentication, and `sshError(config, err)` returns a `HostKeyError` (`code: "host_key_changed"`) instead of ssh2's "Handshake failed".

A server has no edit route: host and port stay as added, so a remembered key always belongs to the same address. `test/hostkey-live.test.js` runs the whole path against ssh2's own server (`test/sshd.js`) from a copy of the Center with its own `data/`.

## Vault

`lib/vault.js` and `lib/store.js`. The master password is never stored; the key is `scrypt(password, salt)` (N=32768, r=8, p=1) and lives only in the store's memory. `servers.json`:

```json
{
  "vault": { "v": 1, "kdf": "scrypt", "N": 32768, "r": 8, "p": 1, "salt": "...", "check": { "enc": "v1", "data": "..." } },
  "servers": [{ "id": "...", "host": "...", "password": { "enc": "v1", "data": "..." } }]
}
```

- A secret (`password`, `privateKey`, `passphrase`) is AES-256-GCM with a random nonce; `data` is base64 of nonce, tag and ciphertext. It is bound to `server:<id>:<field>`, so a value copied to another server or field does not open. `check` is a sealed known text that tells a right password from a wrong one.
- A sealed secret is an object, a plain one a string, so a password that looks like ciphertext is still a password.
- `store.load()` returns readable secrets when unlocked and throws when locked. `update` and `updateServer` work on the file as it is (sealed), so a job that ends after a lock still records its result. A plain secret is never written: without the key the write is refused.
- While not unlocked, every `/api/servers...` route answers 423 (`setup_required` or `locked`) and the terminal refuses to start. `/api/health`, `/api/center/status` and `/api/vault...` stay open.
- Login (`lib/session.js`): `setup` and `unlock` give the browser a session, a random token in the cookie `ngc_session_<port>` (`HttpOnly`, `SameSite=Strict`, no `Max-Age`); the Center keeps only its SHA-256, in memory. Every route asks `stateFor(req)`, the Center as that browser sees it: an unlocked Center is `locked` for a browser without a session, so `/api/servers...`, `lock`, `autolock`, `password`, the activity report and the terminal's `start-session` are closed to it, and it signs in with `unlock`. A lock, the auto-lock and a restart end all sessions; a new master password ends the others. `reset` asks the Center's real state, not the browser's: nobody without the password may empty a Center that is open somewhere.
- Auto-lock (`lib/autolock.js`) runs on the server and checks every 5 seconds. Activity is: `POST /api/vault/activity` (the page sends it every 20 seconds when the mouse, keys, wheel or touch were used), any request under `/api/servers` that is not a GET, and terminal input. The page's 10-second refresh is a GET and does not count; `scroll` is not reported, because the refresh of a scrolled dashboard produces it. A running job (`jobs.anyRunning()`) keeps the Center open and the full time starts when it ends. `lockCenter` forgets the key and disconnects every terminal socket.
- Tests that start the real Center use `test/center.js`: a copy in a temp folder with its own `data/`, never the real one.

## Security Notes

1. `data/servers.json` keeps passwords, private keys and key passphrases encrypted (see **Vault**). Job logs are not masked and not encrypted. The files are created with mode 0600. Never commit `data/`.
2. The server listens on every interface of the computer it runs on. Do not expose the port.
3. New input that reaches a shell must be validated in `lib/validate.js` or quoted with `shellQuote`.
4. Secrets are generated on the server (`openssl rand`), not in the Center.

## Adding Things

- **A form field for the installation:** field in `public/index.html` with its **?** help text → `validate.js` → the `config` object in `server.js` → `scripts.js` → `@@NAME@@` in the script → a test.
- **A route:** use `startJob` if it takes long, and `teeSSE` or `logJob` so its output reaches the job logs.

## Troubleshooting

| Problem | Cause |
|---------|-------|
| Center does not start, message `no value for @@X@@` | placeholder without a value in `lib/scripts.js` |
| "Failed to create archive" | neither `/project_root` nor the folder above the Center holds `server/` and `web/`, or `tar` is missing |
| Changes in `scripts/` have no effect | the Docker image is older than the folder: rebuild |
| 403 from the API | the request comes from another origin |

## Support

Developed by [Ali Zeynalli](https://github.com/Ali7Zeynalli)
