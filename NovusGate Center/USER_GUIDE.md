# NovusGate Center - User Guide

## Introduction

NovusGate Center is a web page that runs on **your own computer** and manages NovusGate servers over SSH. It installs, updates, reinstalls and removes NovusGate, and shows the state of each server. Networks, devices and rules are managed in the web panel of the server itself, not here.

## Quick Start

### What the server needs

| Requirement | Value |
|-------------|-------|
| System | Ubuntu 22.04 or newer, or Debian 12 or newer, with systemd |
| CPU | x86_64 or aarch64 |
| Memory | about 1 GB; below 2 GB building the panel image is slow |
| Free disk | at least 3 GB |
| Free ports | TCP 3007, 5432, 8080, 8443 and UDP 51820 |
| SSH | `root`, or a user with passwordless `sudo`; password or private key |

The installation checks all of this before it changes anything and lists every problem at once.

If your hosting provider has its own firewall, allow the SSH port (TCP) and UDP 51820 there, plus the next UDP ports (51821, 51822, …) for further networks. Port 3007 does not need to be opened: the panel is reached through the Admin VPN.

### Starting NovusGate Center

You need Docker with Docker Compose on your computer. In the project folder run:

```bash
cd "NovusGate Center"
docker compose up -d --build
```

Open `http://localhost:3017`.

Starting it with `node server.js` is meant for development. Install, Update and Reinstall do not work that way, because they read the project from the folder that Docker mounts.

> **Keep port 3017 private.** The master password below is the Center's login, and it is the only thing between that port and your servers. Do not publish the port to other computers.

### Master password

The Center keeps the SSH passwords and private keys of your servers in `NovusGate Center/data/servers.json`. They are stored encrypted, and the master password is their key.

- **First start:** the page asks you to set a master password (at least 10 characters). Servers saved by an older Center are encrypted with it at that moment.
- **Every later start:** the page asks for it. Until then nothing about the servers is shown and no connection is made. The key is kept in memory only, so a restart of the Center or of your computer locks it again.
- **It is the login.** Only the browser in which you entered it can use the Center. Another browser, or a program on the same computer, sees a locked Center even while yours is open, and must enter the master password itself. Closing the browser signs it out.
- **🔒 Lock** (bottom left) locks the Center without stopping it and signs out every browser. Open terminals are closed; jobs that already run go on.
- **⏱️ Auto-lock** (bottom left): the Center locks itself after 15 minutes without activity, also when the page is closed. Click it to choose 5, 15, 30 minutes, 1 hour or Never. Moving in the page, a change you make and typing in the terminal count as activity; the page's own refresh does not. A running job (install, update ...) keeps the Center open until it ends. The lock can come up to 20 seconds later than the time you chose.
- **🔑 Master password** (bottom left) changes it: the current password, then the new one twice. Other browsers that were signed in must enter the new one.
- **After 5 wrong passwords** you wait 30 seconds before the next try.

**The master password cannot be recovered.** It is not saved anywhere. If you forget it, click **Forgot it?** on the lock screen and type `DELETE`: every saved server and its job logs are removed from the Center, you set a new master password and add the servers again. The servers themselves are not touched.

What it protects: a copy of the `data` folder (a backup, a zip of the project, a stolen disk) does not give your servers' passwords away. What it does not protect: job logs in `data/jobs/` are kept as plain text, and passwords that the installer prints appear there.

## Adding a Server

1. Click **+ New Server** in the sidebar.
2. Fill in the form:

| Field | Meaning |
|-------|---------|
| Server Name | a label for you, e.g. "Production VPN" |
| Host (IP Address) | IP address or DNS name of the server |
| SSH Port | usually 22 |
| Username | `root`, or a user with passwordless `sudo` |
| Authentication Method | **Password** or **SSH Key** (private key in PEM format, with an optional passphrase) |

3. Click **Add Server**.

Every field has a **?** that explains what it is, who needs it and what it changes.

## The Server Page

Select a server on the left. The page refreshes every 10 seconds and shows:

- installation status, number of containers, CPU, uptime, disk and memory;
- **Quick Actions**: Terminal, Credentials, Install, Update, Migrate, Reinstall, Join VPN, Uninstall, Remove;
- containers, Fail2ban (banned addresses, with unban), images and volumes;
- **History** (the latest actions) and **Job logs** (the full output of every job).

One long job runs per server at a time. A second one is refused until the first ends.

### SSH host key

A server proves who it is with its SSH host key. The Center remembers the key's fingerprint at the first connection to a server and shows it under **Resources** (`SHA256:...`). To check it, run this on the server and compare:

```bash
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

Every later connection (status, install, terminal, logs) must show the same key. If the server shows another one, the Center stops before it sends the password or the key and shows both fingerprints:

- you reinstalled the server or its system: click **Forget host key** and the next connection remembers the new key;
- you did not: do not connect. Another machine may answer at that address.

Servers added before this check get their key remembered at the next connection.

## Installing NovusGate

1. Select the server and click **📦 Install**.
2. Fill in the form:

| Field | Default | Meaning |
|-------|---------|---------|
| Admin Username | `admin` | login name of the web panel |
| Admin Password | generated if empty | password of the web panel |
| Admin VPN Gateway IP | `10.99.0.1` | the server's address inside the Admin VPN |
| Server domain | empty | optional, e.g. `vpn.example.com`. Device configs then name the domain, so moving the server to a new IP changes only the DNS record |
| Database Name | `NovusGate` | PostgreSQL database |
| Database User | `NovusGate` | PostgreSQL user |
| Database Password | generated if empty | PostgreSQL password |

   Own passwords must not contain spaces, quotes, `$`, `#` or backslashes. Database values allow only letters, digits and `. _ ~ -`.

3. Click **Start Installation 🚀** and watch the log.
4. At the end save the admin username and password, the API key and the VPN config.

Install refuses to run on a server that already has NovusGate. Use **Update** or **Reinstall** there.

### Opening the web panel

The panel answers only inside the Admin VPN:

1. Download `admin-vpn.conf` (the download button after the installation, or **🔑 Credentials** at any time).
2. Import it into the WireGuard app and connect.
3. Open `https://10.99.0.1:3007` (your own gateway IP if you changed it) and accept the self-signed certificate.

**🔑 Credentials** reads the values from the server's `.env`. If you change the admin password in the panel, this window still shows the first one.

## Operations

### 🚀 Update

Brings the server to the version in your project folder. The database, users, `.env`, WireGuard keys and devices stay.

1. The Center compares the files. If nothing changed it stops with "No changes detected".
2. It saves a backup to `/var/backups/novusgate/update-<time>`: code with `.env`, WireGuard configs, and a database dump. The five newest are kept.
3. New images are built while the old containers keep running; then the containers are swapped and the migrations run.
4. It checks the server's health for up to a minute. If something fails, the old code comes back by itself.

The automatic rollback restores the code, not the database. The dump is in the backup folder if you need it.

If you ran `git pull`, rebuild the Center itself first. When its own files are newer than the running copy, a warning with the command appears at the top of the page.

### 🗄️ Migrate

Runs only the database migrations. Files and images do not change. Update does this by itself.

### 🔄 Reinstall

For a broken installation whose data you want to keep. It installs the code again and keeps the database, `.env` and `admin-vpn.conf`. The panel is down meanwhile. It stops with an error if there is a database but no `.env`, because the database could not be opened without its password.

### 🔐 Join VPN

Connects **another** server to your VPN as a device:

1. In the web panel create the device, then open **Connect → Linux** and click **Generate install script**. The script works once and expires after 15 minutes.
2. In the Center select the server that should join, click **Join VPN**, paste the script unchanged and click **Run on server**.

The script looks at the server first and changes nothing when it finds a problem. Read the reason in the window; a button lets you go on with the same script:

- **Replace the old connection**: the server already has a VPN connection. If it belongs to this same NovusGate, you do not need a second one: to reach another network, add a VPN rule in the panel. The old configuration is kept as a copy in `/etc/wireguard`.
- **Join anyway**: the VPN would take addresses of the server's own network, as with a 10.x address pool and a server in Azure, AWS or Google Cloud. The better way is another pool in the panel (**Settings → System → VPN address pool**, `100.64.0.0/10`) and a new script.

Do not run it on the NovusGate server itself.

### 🧱 Firewall engine

NovusGate enforces the server's firewall with nftables. A server installed before that became the default still uses iptables; its page shows **Firewall engine: iptables (older)** with **Switch…**. Limits, the traffic quota and the Advanced firewall tab of the panel work only with nftables.

1. Run **Update** first, so the server has the current scripts.
2. **Switch… → Check only** looks at the server and changes nothing. It lists every reason at once when the server cannot switch (nftables too old, iptables on the legacy backend, the control plane not running, SSH port not in the new rules ...).
3. **Switch to nftables** runs the same checks, then switches. The safety net: the server arms a timer before it changes anything, and the Center must log in again over SSH afterwards. Only that new login keeps the switch. If the new firewall cut SSH, or the Center was closed, the server returns to iptables by itself within 5 minutes.

VPN connections stay up during the switch; the control plane restarts once. If other Docker containers run on the server, the check warns: with nftables, VPN devices and these containers reach each other only when a rule in the panel allows it (Firewall → Between networks → **VPN Rule** → **Containers on this server**).

The way back to iptables is not in the Center; it is done on the server and restarts Docker (`docs/runbooks/p3b2-firewall-cutover.md`).

### 🛡️ Security overview

One page for all servers: what protects each of them and what does not. Open it with **🛡️ Security overview** above the list of servers, or with **Security → Open…** on the page of a server.

1. **Check all servers** (or **Check** on one) asks about the four groups below. Nothing is changed on the server.
2. Start with the red lines. **Fix…**, **Switch…**, **Update…** or **Terminal…** opens the place that repairs the point, on the page of that server; that place shows its own warnings and asks before it changes anything.
3. **Check** again.

| Group | What is checked |
|---|---|
| **Firewall** | Is it loaded, for IPv4 and (when the server has a public address) IPv6; does it come back after a reboot; which engine. The iptables engine closes only the ports of NovusGate over IPv6; nftables filters both. |
| **Fail2ban** | Does it run, does its SSH jail really ban, and on every port SSH listens on; does it start after a reboot. |
| **SSH** | Password login, root login, and how the Center itself logs in. |
| **Updates** | Do security updates install by themselves, how many wait, does a reboot wait, is the clock kept right. |

Red (**not protected**) means there is no protection, yellow (**attention**) that something should be done, blue (**note**) is good to know. What is fine is folded away under **Show what is fine**.

What you should know:

- The page shows the last check and its time. It does not ask the servers by itself. After an install, update, uninstall or firewall switch it says that the server changed since.
- A change made in **SSH access** or **Server setup** shows here at once.
- "None" under waiting updates counts what the server knows from its last look. When that was a week ago or more, the page says so instead.
- It covers the server itself. Users of the panel, their two-step login and your VPN rules are in the panel.
- A server without NovusGate (one that only joined the VPN) can be checked too; what is missing there is set up in its terminal, and the line names the command.

### 🧩 Server setup

Three things a server needs to run for months without anyone looking at it. A new installation sets them up by itself. For a server installed earlier, its page shows **Server setup** with what the last check found (for example **2 of 3 set up**) and **Open…**.

| | What it is | What setting it up does |
|---|---|---|
| **Automatic security updates** | The system installs its own security updates every day (`unattended-upgrades`). | Installs the package and switches it on. Docker is not updated this way. Automatic reboots are not switched on: an update that needs a reboot waits for you, and the check says when one waits. |
| **Time sync** | A time service keeps the clock right. The panel's two-step login codes and sign-in sessions depend on it. | Switches on the time service that is installed (or installs `systemd-timesyncd`) and waits up to a minute until the clock is really synchronized. Needs outgoing UDP port 123. |
| **Docker log limit** | At most 10 MB per log file and 3 files per container, so that logs cannot fill the disk. | Writes the limit to `/etc/docker/daemon.json` (other settings stay; the old file is kept as `daemon.json.novusgate.bak`), **restarts Docker once** and creates the NovusGate containers again. Their old logs go with them. |

1. **Open…** asks the server where each one stands. Nothing is changed.
2. Tick what you want and press **Set up**. Only what is missing is touched, and each one is checked on the server afterwards. The log shows every step and every reason.

What you should know:

- Only the Docker log limit interrupts anything: every container on the server restarts once and the panel is away for a short time. If Docker does not start with the new settings, the old file is put back.
- Other containers on the server keep their unlimited logs until you create them again; the check names them.
- Your own settings win: a log limit you chose, another log driver or another time service is left as it is. If a file of yours in `/etc/apt/apt.conf.d/` switches updates off, **Set up** fails and names the file.
- In a container (LXC, OpenVZ) the clock belongs to the host; time sync is then shown as **not possible here**.
- **Uninstall** leaves all three as they are.

### 🔐 SSH access

How people get into the server over SSH: with passwords, which can be guessed, or only with keys. The server's page shows **SSH access** with what the last check found (for example **passwords allowed · Center: password**) and **Open…**.

| | What it is | What you can do |
|---|---|---|
| **How the Center logs in** | With the saved password, or with a key. | **Switch to a key**: the Center makes a key of its own, adds it to the account's keys, logs in once more with nothing but that key and uses it from then on. The secret half is kept in the Center's vault, encrypted like the passwords. If the server does not let the key in, it is taken out again. |
| **Password login** | Whether the server lets someone in who types the password of an account. | **Turn off** writes `/etc/ssh/sshd_config.d/00-novusgate.conf`; **Allow again** removes it. |
| **root login** | With a password, with a key only, or not at all. | Only shown. With password login off, root gets in with a key only. |
| **Keys of the account** | The public keys that may log in as the account the Center uses (its `authorized_keys`). | **Add** a public key (one line, like `ssh-ed25519 AAAA... name`); **Remove** one. |

The order that works:

1. **Open…** reads the settings and the keys and asks the server from outside which login methods it offers. Nothing is changed.
2. **Switch to a key**.
3. Add the key of everyone else who has to get in.
4. **Turn off** password login.

What **Turn off** does:

- The server arms a timer first: without a confirmation it puts the old settings back by itself within 5 minutes, also when the Center is gone.
- The settings file is written and the SSH service reads it. Open sessions stay.
- The Center logs in **again** with its key and asks the server which login methods it still offers. Only when that login works and passwords are no longer offered is the change kept. Otherwise the old settings come back.

What you should know:

- From then on **every account** of the server needs a key: whoever logs in with a password today cannot get in anymore. The console of your provider still takes the password.
- The Center never removes the key it logs in with, and the last key of the account cannot be removed while password login is off. After **Remove** the file as it was is kept beside it (`authorized_keys.novusgate.bak`).
- Your own settings win. Password login that your own configuration turned off is left as it is. If a line of yours is read before the Center's file, **Turn off** puts everything back and names the line.
- If the SSH settings were changed after the SSH service last read them (someone edited them and did not reload), **Turn off** and **Allow again** refuse and name the files: a reload would apply those changes too. Reload the SSH service yourself first (`systemctl reload ssh`), make sure you can still log in, then try again.
- A login the server refuses is tried once, not again and again: repeated refusals get the Center's computer banned by the server's Fail2ban.
- Keyboard-interactive login, where your own configuration has it on, is left as it is; the window says so.
- **Uninstall** does not touch the SSH settings or the keys.

### 🗑️ Uninstall

> **This cannot be undone.** Download a backup first if you may need the data.

It deletes `/opt/NovusGate` with the database, NovusGate's containers, images and volumes, its WireGuard interfaces, and the firewall and Fail2ban files it created. The server's incoming traffic is then **open to all**: set up your own firewall afterwards.

It leaves other containers, other WireGuard interfaces, `/var/backups/novusgate` and the server setup (automatic security updates, the time service, Docker's log limit).

### ❌ Remove

Removes the server from the Center's list together with its job logs. Nothing changes on the server.

## Docker Tools

| Button | Action |
|--------|--------|
| ▶ | start the container |
| ⏹ | stop the container |
| 🔄 | restart the container |
| 📋 | live log |
| 🗑️ | delete the container |

> **🧹 Prune affects the whole server.** It deletes every image that no container uses, including images of your other projects. The images and volumes lists also show everything on the server, not only NovusGate.

## Terminal and Job Logs

- **💻 Terminal** opens an SSH session in the browser.
- **🧾 Job logs** keeps the full output of each job on your computer in `NovusGate Center/data/jobs/`. These files are not masked: an installation log contains passwords and keys. They are deleted only when you remove the server from the list.

## Troubleshooting

| Problem | What to do |
|---------|------------|
| Center cannot connect | check the address, SSH port, and the server's or provider's firewall |
| "The server refused the SSH login" | the saved user, password or key is not accepted. The Center stops its automatic refresh for this server: every attempt is a failed login, and after 3 of them the server's Fail2Ban bans your computer. Remove the server and add it again with the right password; if you are banned, wait or unban your address in the panel (**Fail2Ban → Banned IPs**). If root login is disabled, use a user with passwordless `sudo` |
| The page asks for a master password | set one at the first start, enter it at every later start (see **Master password**) |
| "Wrong master password", and you do not remember it | **Forgot it?** on the lock screen: the saved servers are removed and you start over. It cannot be recovered |
| "The SSH host key of ... changed" | the server shows another key than the remembered one. After a reinstall of the server click **Forget host key**; otherwise do not connect (see **SSH host key** above) |
| `sudo: a password is required` | the user needs `NOPASSWD` in sudoers |
| Installation stops at the checks | the log lists what is missing (system version, memory, disk, busy ports). Nothing was changed |
| "Already installed" | use **Update** or **Reinstall** |
| A job is refused | another job is still running for this server |
| Update rolled back | open the job log: the reason is above the rollback message |
| VPN connects, panel does not open | open `https://10.99.0.1:3007`, not the public IP; check that the `web` container runs |
| VPN does not connect | allow UDP 51820 in the provider's firewall; check the server IP or domain in the config |

Without the Center, over SSH:

```bash
ssh root@your-server-ip
cd /opt/NovusGate/server/deployments/docker
docker compose ps
docker compose logs -f control-plane
```

## Security Checklist

1. Keep the Center on your own computer and do not publish port 3017. Started with `npm start` it listens on this computer only. With Docker, write the port in `docker-compose.yml` as `"127.0.0.1:3017:3017"`, otherwise other computers in your network can open it. It answers only to `localhost`; another name must be listed in `CENTER_HOSTS`.
2. Choose a master password that you do not use elsewhere, click **🔒 Lock** when you leave the computer, and keep **Auto-lock** on.
3. Protect the `NovusGate Center/data/` folder: the SSH credentials in it are encrypted, the job logs are not.
4. After you add a server, compare the SSH host key on its page with `ssh-keygen -lf` on the server. Never click **Forget host key** for a server you did not reinstall.
5. Keep `admin-vpn.conf` safe. It opens the way to the panel.
6. Change the admin password in the panel after the installation.
7. Download a backup in the panel (**Settings → System → Backups**) before large changes, and keep a copy of `.env` with it.

## Support

- **Developer:** [Ali Zeynalli](https://github.com/Ali7Zeynalli)
- **The web panel:** [web/USER_GUIDE.md](../web/USER_GUIDE.md)
- **Technical details:** [DEVELOPER_GUIDE.md](DEVELOPER_GUIDE.md)
