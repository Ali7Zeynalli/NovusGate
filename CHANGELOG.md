# Changelog

All notable changes to this project are documented in this file.

One release number covers the control plane, the web panel and NovusGate Center since 0.7.0. The entries 1.0.0 and 1.1.0 below are older: they are the former numbers of the Center alone (then called "Installer"), not newer releases.

## [Unreleased]

Changes since 0.7.0, made in October 2026.

### Upgrade notes
- **If Telegram notifications are on, new messages arrive after the update**: a WireGuard or a web panel that does not run, a full disk, high memory or CPU use, a waiting reboot and security updates that are not installed. Switch off what you do not want under **Settings → System → Notifications**.
- **New installations also set the host up**: automatic security updates, time sync and a size limit for Docker's logs. A server installed earlier gets them from Center → **Server setup → Open…**; nothing changes until you tick something there. Setting the Docker log limit restarts Docker once (every container on the server restarts), and the NovusGate containers are created again, so their old logs are gone.
- **New installations use the nftables firewall engine.** A server installed earlier stays on iptables until you move it: Center → **Update**, then **Firewall engine → Switch…**. The Center checks the server first, and the server returns to iptables by itself when the switch is not confirmed.
- **If you switched a server to nftables by hand before** (`FIREWALL_ENGINE=nft` in `.env`): its Fail2Ban SSH jail may run without a ban action and ban nobody. Run Center → **Update** once (or `fail2ban-client reload --restart --all` on the server). The panel's **Fail2Ban → Protection check** shows it.
- **Fail2Ban is stricter after the update.** The control plane writes `/etc/fail2ban/jail.d/novusgate-settings.local` at its first start: bans of the same address grow (1 h, 2 h, 4 h ... up to a week) and Repeat offenders is on. Your first ban, attempts and counting time stay as they are. Change or switch them off under **Fail2Ban → Settings**. An API client that relied on `206 partial` from `PUT /system/fail2ban/jail/settings` now gets 200, or 400/409 with nothing changed.
- **NovusGate Center asks for a master password at its first start** (at least 10 characters) and at every start after that. Servers you saved before are encrypted with it. The old file held the SSH passwords as plain text: if it may have been copied (backups, a shared project folder), change those passwords on the servers.
- **Networks are now isolated in iptables mode too.** Traffic between networks passes only where a VPN rule allows it. Check your rules before you update.
- **Do servers in a cloud (Azure, AWS, Google Cloud) join your VPN?** Their own private network is mostly 10.x, and an installation made before this version routes all of 10.x into the VPN: such a server loses the other parts of its own network. Set **Settings → System → VPN address pool** to `100.64.0.0/10` and run the install script on those servers once more. Other devices keep working with the config they have; they need it again only for networks made after the change.
- **Download device configs once more.** Older configs route single networks; new ones route the whole address pool. The panel marks affected devices with "Config outdated".
- WireGuard interfaces are now systemd units on the host (`wg-quick@wgN`). Existing interfaces are taken over.

### Added
- **Notifications by email and webhook** beside Telegram (Slack, Discord, Mattermost or your own program, with a signature). Each channel has its own test message and shows why the last delivery failed.
- **Notifications about the server itself**: a disk fills up, memory or CPU use stays high (you set the limits), an update waits for a reboot, security updates are not installed for two days. A problem is sent once, with a reminder if it lasts; disk, memory and CPU also report when they are fine again.
- **An alert when the whole server is down.** The server gives a sign of life every minute to an outside service (Healthchecks.io, or a "Push" monitor in your own Uptime Kuma on another server); when it stops, that service tells you. Set it up under **Settings → System → Notifications → If the server or the VPN goes down**. The signal also stops when WireGuard runs for no network at all.
- **A message when WireGuard of a network stops** and cannot be started again by itself, with the reason, and another when it runs again. The reason, here and on the network's card, is the command that failed and its error, not the general "failed" of systemd.
- **Monitoring with Prometheus and Grafana.** Prometheus can read the server's numbers (networks, devices online, traffic, DNS, Fail2Ban) and a ready dashboard draws them in Grafana, also for many servers together. Off by default; switch it on under **Settings → System → Monitoring**, which gives the text for `prometheus.yml` and the dashboard file and shows whether reads arrive. The numbers are read only from the VPN with a token of their own; device names are given only if you allow it.
- **Sending the numbers by OpenTelemetry**, for monitoring systems that cannot come into the VPN: Grafana Cloud, New Relic, an OpenTelemetry Collector or a Prometheus with its OTLP receiver. Off by default, under **Settings → System → Monitoring**: the address and the headers of the service, a button that sends at once, and the reason when the service does not take the numbers. The same Grafana dashboard fits both ways.
- **Sending the log to Loki**, or to another service that takes OpenTelemetry logs. Search in Grafana who logged in or failed to, who changed what, which address was banned and which device went offline, for one or many servers, with a ready dashboard. Off by default, under **Settings → System → Monitoring**. WireGuard keys, passwords and the addresses devices connect from are never sent; while the service is down, the lines wait. The server's own log (`docker logs`) now has these lines too.
- **A message when the web panel stops working** for 3 minutes, with the command that starts it again. The VPN goes on without the panel.
- NovusGate Center: **Security overview**, one page for all servers: firewall (IPv4, IPv6, after a reboot), Fail2ban (does it really ban), SSH access and updates, each point with a button that opens the place that fixes it. A check changes nothing on the server. It also finds what no other page showed: a public IPv6 address that the iptables engine leaves open.
- NovusGate Center: **SSH access** on a server's page. It shows whether the server accepts passwords, how root may log in and which keys the Center's account has. **Switch to a key** gives the Center a key of its own (proven by a login with nothing but the key, then kept encrypted in the vault); keys can be added and removed; **Turn off** closes password login. That change is kept only after the Center logged in again with its key and the server stopped offering passwords; otherwise the old settings come back, within 5 minutes by themselves even when the Center is gone. A login the server refuses is not repeated, so the Center does not get itself banned by Fail2ban.
- NovusGate Center: **Server setup** for automatic security updates (`unattended-upgrades`), time sync and the Docker log limit (10 MB × 3 files per container). It checks the server without changing anything, sets up only what is missing, and verifies each one on the server. Docker checks the new settings before it is restarted with them, and a failed restart puts the old file back. The installer does the same on a fresh server.
- NovusGate Center: **Firewall engine → Switch…** moves a server from the iptables engine to nftables. **Check only** says whether it can switch; **Switch** arms a timer on the server, switches, and keeps the switch only after a new SSH login from the Center. A login the server refuses is not repeated.
- Every page and every tab has a **?** that opens a short explanation in four parts: what it is for, what it does, its rules and how to use it (English and Azerbaijani).
- Two-step login for panel users: a code from an authenticator app (Google Authenticator, Microsoft Authenticator, Authy ...) after the password, ten one-time recovery codes, an admin reset for a lost phone, and a setting that requires it of every user.
- **VPN rules in five questions**, one-way or both ways, with the result in one plain sentence.
- **VPN rules for the Docker containers on the NovusGate server**: "Containers on this server" as one side of a rule opens the ports Docker publishes to the networks, devices or groups you choose, or lets the containers start connections to them. No device needs a new config. With nftables such containers were closed to the VPN, and the only way around it (Docker's own address range in a rule) cut off the containers of every other server that runs Docker.
- **One Docker container in the VPN, ready to paste.** The Docker tab of a device used to show a `docker run` line for a WireGuard container that no application used. It now gives the files that put your application itself into the VPN at the device's address: for a new application, for one that has its own `docker-compose.yml`, and for a config that must be renewed. Both containers come back by themselves after a restart of the server, nothing is opened to the internet, and the private key in the pasted text stays out of the shell's history.
- **"Who can reach whom?"** for two networks, devices or groups, with the rule that decides.
- **Custom roles**: hidden, view or change for each section; for every network, chosen networks, or only the networks a user creates, up to a limit.
- **VPN address pool** (`100.64.0.0/10` in new installations, which clouds and offices rarely use for themselves; `10.0.0.0/8` where networks already exist): networks get the next free `/24`, and a new network or rule needs no new device config.
- **Server address by domain**: configs name the domain, so a server move changes only DNS. NovusGate Center asks for it during the installation (optional).
- **DNS through the hub**: devices ask the server, which forwards to the network's DNS servers.
- **New key** for a device whose config leaked.
- **Network page** with devices, access and rules, groups and limits, and topology.
- Real interface status of each network (Running or Down with the reason) and a **Restart** button.

### Changed
- **The install script for Linux servers looks at the server before it changes anything.** It stops when the server already has another VPN connection (before, that connection was replaced without a word), and when the VPN would take addresses of the server's own network, its DNS server or your SSH connection. It says what to do; `--replace` replaces the old connection and keeps its configuration as a copy, `--ignore-routes` joins anyway. If the new connection does not start, the old one is put back. NovusGate Center → **Join VPN** offers both as a button.
- The menu is grouped (VPN, Security, System) and a network's or device's page keeps its menu entry highlighted. The network selector left the sidebar: the Devices page has its own Network field, and a network's page links to its devices and to "Create device".
- The open tab of a page is kept in the address (`?tab=`): a reload stays on it and the link can be shared. Server, Fail2Ban and Settings use the same tab strip as the other pages; Settings has three tabs instead of eight cards on one page.
- "Are you sure?" questions use the panel's own dialog instead of the browser's; deleting a network asks for its name. The device page shows its network, has Delete, and Back returns to where you came from.
- Firewall: every change in the panel waits for "Confirm change", also Open Port, Block IP and Allow IP on Server protection (API calls without `?confirm=true` still apply at once). The duplicate quick actions and the full tunnel section of Advanced are gone; tunnel mode is set on the network and on the device.
- New screenshots of the panel and NovusGate Center in the README, with demo data.
- WireGuard tools run on the host instead of inside the container.
- NovusGate Center uses the colours of the web panel.

### Fixed
- Fail2Ban stopped banning after the firewall engine changed: a plain reload left the SSH jail without a ban action. The firewall setup and Uninstall now restart the jails, and the panel's Protection check reports a jail without a ban action.
- After a restart of an Ubuntu 24.04 server the nftables engine did not start until somebody had logged in over SSH: the rules loaded at boot went on working, but a network or a rule made later never reached the firewall until the control plane was restarted. The SSH port is now also read from systemd, which listens for sshd there, and a start that fails is tried again until it works.
- In iptables mode a VPN rule that blocks a Docker container kept working only until Docker restarted, because Docker then puts its own rules first. NovusGate now puts its rules back to the top. The firewall page also no longer says that networks are open to each other with this engine: they are separate until a rule allows it.
- The hand-over to nftables did not finish on Debian 12 servers without Docker's `DOCKER-USER` chain (iptables 1.8.9 reports a missing chain as "incompatible").
- Passwords of panel users must be at least 8 characters (at most 72 bytes); before, any password such as `123` was accepted.
- A network, device or user name that is already taken, empty or too long gets a clear message instead of a server error, and a database message is no longer shown.
- The "confirm change" bar of a firewall change shows on every page, so a change is not rolled back unnoticed after going to another page.
- An unknown address shows "Page not found" instead of a blank page; the audit log names role, tunnel, owner, key and address pool changes instead of showing the API path.
- Audit log: the first step of a two-step login (right password, code not entered yet) no longer looks like a failed login. It has an entry of its own, “Code required”: if no login follows it, somebody else may know the password. Entries from before the update stay as they are.
- Monitoring: the titles and names on the Grafana dashboard are no longer cut off on small screens and phones, and empty device panels say which switch fills them. If you imported the dashboard before, download it again and choose **Import (Overwrite)** in Grafana.
- Light mode: grey text in the device list stays readable while the pointer is on its row, and the "—" marks and edit/delete icons are darker.
- NovusGate Center Join VPN names the panel's menu as it is now: Devices → Connect → Linux → Generate install script. The pasted script is readable in light mode too.
- Topology: device and network boxes no longer overlap, also in a network with many devices; the map zooms out far enough to show all of it.
- NovusGate Center started with `npm start` can install and update again: it packs the project from the folder above it, and the archive also works with GNU tar on Windows.
- Dark mode: text that stayed black or too dark on dark surfaces is readable (device count, audit events, headings, input fields, warnings and links).
- Dark mode: secondary grey text is lighter across the panel, and grey buttons stay readable while the pointer is on them.
- Phones: the Fail2Ban page fits the screen, the device list shows each status under the name, and the server's route table scrolls inside its card.
- Device list: "Last seen" stays on one line instead of breaking at every word, and the action buttons take the colour of the row under the pointer. In dark mode the IP, label badges and quota bar stay visible in that row. In light mode the row under the pointer is clearly grey, and the download figure is a darker green.
- Networks created in the panel stayed down on hosts with AppArmor profiles for `wg` and `wg-quick`.
- In iptables mode every network's WireGuard port is opened. Before, the 82nd network and later ones were unreachable.
- Errors are shown in the panel's language (English or Azerbaijani) and say what to do: at sign-in, in forms and messages, and for the reason why a network, a notification channel or a monitoring module does not work. Before, most of them were in English only. What a program or another server answers stays in its own words.
- An export of the firewall rules that fails says so; before, nothing happened.
- The Azerbaijani panel uses one name for the Viewer role.
- NovusGate Center: the container buttons (start, stop, restart, delete, live log) work again.
- NovusGate Center: the question before **Prune** says that every unused image on the whole server is deleted. A failed image or volume deletion is now reported.

### Security
- A damaged private key in a WireGuard config is hidden in the error that the log, the panel and the notifications show, also when it is cut or has a wrong character in it. WireGuard repeats such a key as it is.
- **Fail2Ban settings last.** Ban time, attempts, the counting time and the whitelist are saved on the server and stay after a Fail2Ban reload and a reboot; before, they changed the running jail only. Fail2Ban tests a change first, and a change it refuses is undone.
- **Longer ban each time** and **Repeat offenders**: every further ban of an address is twice as long (up to a week), and an address banned 3 times within a day is banned for a week on every port. Both are on after the update.
- **Protection check** on the Fail2Ban page: it says when Fail2Ban does not run, the SSH jail bans on another port than SSH listens on, another file on the server replaces your whitelist or values, or Repeat offenders cannot act.
- The admin VPN network is on the Fail2Ban whitelist from the start, and **Ban IP** refuses the server's own address, the admin VPN network and your own address, in every firewall mode.
- NovusGate Center stops its automatic refresh when a server refuses the SSH login: a wrong password repeated every 10 seconds got your own computer banned.
- NovusGate Center has a login: the master password. Only the browser in which it was entered can use the Center; another browser or a program on the same computer sees a locked Center, even while yours is open. Lock, the auto-lock and a restart sign every browser out. Before, an unlocked Center could be used by anything that reached its port.
- NovusGate Center encrypts the SSH passwords, private keys and key passphrases it saves (`data/servers.json`) with a **master password**. The password is asked when the Center starts and is kept nowhere; until it is entered the Center shows no servers and makes no connection. **Lock** and **Master password** (change) are at the bottom left. The Center also locks itself after 15 minutes without activity (**Auto-lock**: 5, 15, 30 minutes, 1 hour or never); a lock closes open terminals, running jobs go on. A forgotten master password cannot be recovered: **Forgot it?** removes the saved servers so you can start over.
- NovusGate Center checks the SSH host key of a server: it remembers the key's fingerprint at the first connection and shows it on the server page, and when a later connection shows another key it stops before the password or the private key is sent. **Forget host key** accepts the new key after a reinstall of the server. Before, the Center connected to whatever answered at the address.
- NovusGate Center started with `npm start` listens on this computer only (`HOST` changes it), and it answers only to `localhost` or the names in `CENTER_HOSTS`: a page of another site that points its name at your computer can no longer use it. With Docker, publish the port as `127.0.0.1:3017:3017`.
- Dependencies with known vulnerabilities are updated in the panel and the Center (`npm audit`: 0); React Router 7, i18next 27, Vite 8.
- NovusGate Center checks image, volume and Fail2ban jail names and addresses before they reach a shell on the server.

## [0.7.0] - 2026-10-16

The server, panel and Center were rebuilt in large parts.

### Upgrade notes
- The minimum system is Ubuntu 22.04 or Debian 12.
- All logins end: sessions replace the old tokens.
- PostgreSQL is published on the loopback address only. Use an SSH tunnel for direct access.
- API errors have the form `{"error": {"code", "message"}}`.
- Keep a copy of `.env`. It now holds `MASTER_KEY`, which seals the devices' private keys.

### Added
- **Firewall:** an optional nftables engine with confirm-or-rollback, change history and restore, live counters, services, port forwarding and a policy table. iptables stays the default.
- **Limits:** speed, connections, allowed times and monthly traffic quota per device or group (nftables engine).
- **Device groups** for rules and limits.
- **Roles** admin, operator and viewer.
- **Sessions** with logout, a list of active logins, and a limit on failed logins.
- **Audit log** of changes and login attempts, kept for 180 days.
- **Server page:** services, kernel settings, host name, time, package updates and reboot, after entering the password again.
- **Tunnel mode** per network (split or full tunnel), with an exception per device.
- **DNS servers** per network.
- **Traffic history** per device (30 days), **backups** from the panel, **Telegram notifications**.
- **Topology** page.
- **English and Azerbaijani** panel, and a "?" with an explanation on the inputs of the panel and the Center.
- **Linux install script** with a one-time token that expires after 15 minutes.
- **Reconciler** that restores lost WireGuard peers and removes expired ones.
- **OpenAPI document** generated from the code, component states in `/health`, structured logs.
- **NovusGate Center:** host checks before the installation, update with backup and automatic rollback, Join VPN, full job logs, and a warning when the Center itself is out of date.

### Changed
- The panel calls the API through its own nginx, which adds the API key. The key is no longer part of the JavaScript bundle.
- NovusGate Center builds new images before it swaps the containers, and uses Docker Compose v2.
- One release number for all parts.

### Fixed
- Active devices are restored after a restart, and all containers start again after a reboot.
- Reinstall keeps the database and the Admin VPN config. A fresh installation refuses to overwrite an existing one.
- Uninstall removes only what belongs to NovusGate.
- Closing a port matches rules exactly, and custom SSH ports stay open.
- VPN rules that block traffic take effect in iptables mode.

### Security
- Device private keys are stored encrypted and are no longer returned by the API.
- "Allow IP" never opens the panel, database or API ports.
- `/health` shows details only to authenticated callers.
- NovusGate Center accepts API and terminal requests only from its own page.
- `.env` files are no longer tracked in git. Installations that used the API key from the old `web/.env` should replace it.

## [1.1.0] - 2026-01-18 (NovusGate Center only)
### Added
- **Web Terminal**: Interactive SSH terminal directly in the browser using `xterm.js` and `socket.io`.
- **Server Dashboard**: Real-time server monitoring (CPU, RAM, Disk, Uptime) with auto-polling.
- **SSH Key Support**: Ability to add servers using SSH Private Keys (PEM format).
- **Passphrase Support**: Support for encrypted SSH keys (password-protected keys).
- **Quick Actions**: Compact buttons for common server tasks (Terminal, Credentials, Updates).
- **Version Indicator**: Added "v1.1" label to the footer.

### Changed
- **Rebranding**: Renamed "Installer" to **"NovusGate Center"** across the UI.
- **UI Improvements**: Modernized the "Add Server" modal and "Server Detail" view.
- **Backend**: Refactored `server.js` to support WebSocket connections (Socket.IO).

### Fixed
- **Duplicate UI Elements**: User interface cleanup (removed duplicate buttons).
- **SSH Connection**: Improved error handling for SSH connections.

## [1.0.0] - 2025-12-30 (Installer only)
### Added
- Initial Release of NovusGate Installer.
- Basic SSH Password Authentication.
- Docker Deployment Automation.
- WireGuard VPN Setup Automation.
