# NovusGate Web Panel - User Guide

## Introduction

The web panel manages your NovusGate server from a browser: networks, devices, access rules, limits, users and the server itself. It speaks English and Azerbaijani; the language switch is in the sidebar.

Almost every field has a **?** beside it. It says what the field is, who needs it, and what changing it does.

Every page has a larger **?** beside its title, and every row of tabs has one at its right end for the open tab. It opens a window with four parts: **What it is for**, **What it does**, **Rules** and **How to use it**.

## Getting Started

### Opening the panel

The panel answers only inside the **Admin VPN**:

1. Import `admin-vpn.conf` into the WireGuard app and connect. NovusGate Center gives you this file (**Credentials → Download admin-vpn.conf**).
2. Open `https://10.99.0.1:3007` (your own gateway address if you changed it during the installation).
3. Accept the warning about the self-signed certificate.
4. Sign in with the admin username and the password from the installation.

A login is valid for 24 hours. After 10 wrong passwords in 15 minutes the server refuses further attempts from your address for a while.

### First steps

1. Change your password: **Settings → My account → Change Password**.
2. Choose the **VPN address pool** and the **server address** in **Settings** before you hand out device configs.
3. Create a network, then the first device.
4. Take a backup: **Settings → System → Backups → Backup now**.

## The Menu

| Page | What it is for |
|------|----------------|
| **Overview** | server status (CPU, memory, disk, uptime), networks, expired devices |
| **Networks** | VPN networks and a page for each |
| **Devices** | the devices of one network; choose it at the top of the page |
| **Groups** | devices grouped for rules and limits |
| **Topology** | networks and devices as a picture |
| **Firewall** | protection of the server, access between networks, limits |
| **Fail2Ban** | banned addresses |
| **Audit log** | who did what in the panel |
| **Server** | services, kernel settings, updates, reboot (admins only) |
| **Settings** | password, sessions, users, roles, backups, notifications, VPN settings |

The menu is grouped: **Overview**, then **VPN** (Networks, Devices, Groups, Topology), **Security** (Firewall, Fail2Ban) and **System** (Server, Audit log, Settings). You see only the pages your role allows.

The tab you open on a page is kept in the address (`?tab=…`): a reload stays on it, and you can send the link to someone.

## Networks

Networks are separate from each other: devices of one network cannot reach another until a rule allows it.

**Creating one:** **Networks → Create Network**, enter a name. The address range may stay empty; the server then takes the next free `/24` of the address pool. A range you type must lie inside the pool.

The first network, **Admin VPN** (`wg0`), leads to the panel. Give its device configs only to administrators. It cannot be deleted.

**The network card** shows whether the network's interface runs:

| Status | Meaning |
|--------|---------|
| Running | devices can connect |
| Down | devices cannot connect; the reason is shown and **Restart** tries again |
| Unknown | the server gave no answer about it |

**The network page** (click a network) has five tabs:

| Tab | Content |
|-----|---------|
| Overview | addresses, port, DNS, tunnel mode, devices with the most traffic |
| Devices | status, last seen, traffic, groups and limits of each device |
| Access and rules | which networks it reaches, and which reach it |
| Groups and limits | groups and limit profiles that cover its devices |
| Topology | a picture of this network |

"Needs attention" counts outdated configs, devices that expire within 7 days, and expired ones.

### Tunnel mode

| Mode | What goes through the server |
|------|------------------------------|
| **VPN (split)** | only the VPN networks; the internet stays on the device's own connection |
| **Full tunnel** | all IPv4 traffic; the server is the way out to the internet |

An admin sets it per network with **Change**. One device can differ from its network. Devices switch only after they get their config again; the dialog says which ones.

### DNS

**Client DNS servers** takes up to 3 addresses. Devices ask the server, and the server forwards to these addresses. Changing them later needs no new config.

## Devices

### Adding a device

1. Open **Devices**, choose the network in the **Network** field at the top and click **Create device**. From a network's page, **Devices → Create device** does the same for that network.
2. Enter the **device name** and the **expiration**: forever, 1 hour, 1 day, 1 week or a date.
3. Click **Create & Download Config**. The **Connect** window opens.

### Connecting it

| Tab | How |
|-----|-----|
| **Config & QR** | scan the QR code in the phone's WireGuard app, or download the `.conf` file |
| **Windows**, **macOS** | install WireGuard, **Import tunnel(s) from file**, **Activate** |
| **Linux** | **Generate install script** and run it on the device as root, or install by hand. The script works once, within 15 minutes. It looks at the server first and changes nothing when the server already has a VPN connection (`--replace` replaces it and keeps a copy) or when the VPN would take addresses of the server's own network (`--ignore-routes` joins anyway) |
| **Docker** | puts one container into the VPN, not the whole server: see [One Docker container](#one-docker-container) |

A config contains the device's private key. Whoever has the file can connect as that device. Use one config per device.

### One Docker container

Use the **Docker** tab when one application (a database, Redis, an internal page) should be in the VPN and its server should not. The application gets the device's VPN address, and your other devices reach it there on the port it listens on itself; nothing is opened to the internet.

1. Create a device for the container, for example `redis`, and open its **Connect** window, tab **Docker**.
2. Choose how the application runs now:

| Your application | What the tab gives |
|------------------|--------------------|
| **New** | a text to paste into the server's shell. It makes a folder with the VPN config and a `docker-compose.yml` and starts both containers. Enter the Docker image first; add the environment and volumes the application needs to that file. If the folder exists already, nothing is changed |
| **It already has a docker-compose.yml** | a text that saves the VPN config beside your file, and the lines to add to it |
| **Already in the VPN: only renew the config** | a text that replaces the VPN config and restarts both containers, after **New key** or when the panel says **Config outdated**. The old config stays as `wg0.conf.old` |

- After a restart of the server both containers come back by themselves. If you restart them, restart both: `docker compose restart`. When only the VPN container restarts, the application has no network.
- To open a port on the server too, write `ports:` under `vpn`, not under the application. Docker opens it to the internet as well. If the device sends all its traffic through the VPN (full tunnel), such a port answers only on the server itself.
- Your other containers in the same `docker-compose.yml` reach the application by the name `vpn`.
- Docker Compose 2.17 or newer is needed (`docker compose version`).

Is the whole server in the VPN (Linux tab)? Then you do not need this: the ports its containers publish are reached at the server's VPN address. Containers on the NovusGate server itself are opened with a VPN rule, see [Between networks](#between-networks).

### Status

| Status | Meaning |
|--------|---------|
| Online | connected |
| Offline | not connected now |
| Pending | created, never connected |
| Expired | its access time is over; the server no longer accepts it |

### The device page

Click a device to see its network, traffic history (24 hours, 7 or 30 days), quota and limits, and these actions:

| Action | Purpose |
|--------|---------|
| Edit device | name, expiration, optional system information. An expired device works again after you extend it |
| Download config, QR code, Linux script | connect it once more |
| Restore connection | puts lost connections back on the server |
| Delete | removes the device; it is disconnected at once |
| New key | after a leaked config. The old config stops at once; download the new one. It does not work for the device you are connected through |

### When a device needs its config again

The badge **Config outdated** marks such devices. It appears when the address pool, the server address, the tunnel mode or the use of DNS changed. New networks and rules normally need no new config; the exception is a rule for an address range outside the pool.

## Groups

A group collects devices from any network. Use it in VPN rules and limit profiles, so that you change the members and not the rules. A group used by a rule cannot be deleted.

## Firewall

### Between networks

**VPN Rule** asks five questions:

1. **Who?** starts the connection: a network, one device, a group, the containers on this server, an IP address or anyone.
2. **To whom?**
3. **What?** Everything, or only certain services (web, SSH, remote desktop, file sharing, ping, or your own port).
4. **Direction:** one-way (the other side only answers) or both ways.
5. **Decision:** Allow, Block (silent) or Refuse (the sender is told).

The form repeats the rule in one plain sentence. Rules work at once; nothing has to be done on the devices. The order of rules matters, and you set it under **More**.

**Who can reach whom?** answers for two networks, devices or groups, in both directions, and names the rule that decides. **Network policies** shows the same for all networks in a table.

**Containers on this server** are the Docker containers on the server NovusGate runs on. With such a rule your devices use an application there over the VPN; they need no new config:

- Devices reach only the ports Docker publishes. For `ports: "9300:8000"` the address is the server's VPN address and port 9300, and 9300 is also the port of the rule.
- Docker opens a published port to the internet too. To keep it inside the VPN, publish it on the VPN address (`ports: "100.64.0.1:9300:8000"`) and run this once on the server, or after a restart the container can stay stopped, because Docker may start before the VPN:
  ```bash
  echo "net.ipv4.ip_nonlocal_bind = 1" | sudo tee /etc/sysctl.d/90-vpn-ports.conf
  sudo sysctl --system
  ```
- When a container starts the connection, the device sees it coming from the VPN address of the server.
- With nftables these containers are closed until a rule opens them. With the older iptables engine they are open to every VPN device, and only a block changes something.
- For a container on **another** server make the rule for that server, as **One device**.

### Server protection

Who may reach the server itself: host rules, open ports and blocked addresses, with **Open Port**, **Block IP** and **Allow IP**. Protected ports (SSH, WireGuard, the panel and the API) cannot be closed here, so that you do not lock yourself out. Changes are for admins.

### Limits

A limit profile can set download and upload speed, the number of open connections, allowed times, and a monthly traffic quota (then block or slow down). Bind it to devices or groups. Every device gets the limits for itself; they are not shared.

### Advanced

Services and port forwarding, **Live** (counters, refused addresses), **History** with restore, and **System Rules**.

> **Limits and Advanced need the nftables engine.** After an installation the server uses iptables. There you can create limit profiles, but they are not enforced. The tab explains how an admin turns nftables on.

With nftables a change must be confirmed: **Confirm change** within the countdown, otherwise the previous rules come back. This saves you if a rule cuts your own connection. The confirm bar shows at the top of every page, and it is the same for every firewall change, also for **Open Port**, **Block IP** and **Allow IP** on Server protection.

The open ports and addresses of Server protection and the **Services** and **IP rules** of Advanced are one list; the Advanced forms have every option (port range, sources, interface, expiry).

## Fail2Ban

Shows the addresses banned after failed SSH logins to the server. You can ban and unban addresses, keep a whitelist, change the ban settings, and read the history and the log. Changes are for admins.

- **Overview** starts with the **Protection check**: it says when something keeps Fail2Ban from protecting the server (it does not run, the SSH jail bans on another port than SSH listens on, another Fail2Ban file on the server replaces your whitelist or your values, Repeat offenders cannot act). A red line is a gap in the protection.
- **Settings** are saved on the server and stay after a reboot: failed attempts, the time they are counted in, the first ban, and **Longer ban each time** (every further ban of an address is twice as long, up to the longest ban). Times are seconds or `10m`, `1h`, `1d`, `1w`. Fail2Ban tests a change before it loads it; a change it refuses is undone. The sentence under the form says what the values do.
- **Repeat offenders** (on the Settings tab) bans an address that was banned 3 times within a day for a week, on every port. It is on from the start.
- The **Whitelist** is for every jail and is saved too. The admin VPN network is on it from the start, so an admin cannot be banned from SSH over the VPN.
- **Ban IP** refuses the server's own address, the admin VPN network and the address you are connected from.
- Unbanning an address by hand makes Fail2Ban forget its earlier bans: its next ban is the first ban again.

## Audit Log

Every change and every login attempt, with time, user and address. Entries are kept for 180 days.

With two-step login the right password has an entry of its own, **Code required**. If no successful login follows it, somebody else may know the password: change it.

## Server (admins)

| Tab | Content |
|-----|---------|
| Services | state and restart of Docker, Fail2Ban and the VPN interfaces |
| Network | interfaces and routes, read-only |
| Kernel | selected kernel settings; a change is undone unless you click **Keep the change** |
| System | host name, time zone, clock, package updates, reboot |

Every change asks for your password again; that lasts 5 minutes. A reboot disconnects all devices until the server is back.

## Settings

Three tabs: **My account** (password, sessions), **Users and roles** and **System** (address pool, server address, backups, notifications). The last two are for admins. A password must be at least 8 characters.

### Users and roles (admins)

**Users → Add User**: username, password and role.

| Role | May do |
|------|--------|
| **Admin** | everything |
| **Operator** | networks, devices, groups, VPN rules and limits; no users, backups or host firewall changes |
| **Viewer** | look only, and change the own password |

The last admin cannot be deleted or given a lower role. The panel also does not delete the user named `admin`.

**Roles → New role** makes your own role. For each section choose **Hidden**, **Can view** or **Can change**, then where it applies:

- **Every network**
- **Only chosen networks**
- **Only networks the user creates**, with a maximum number. The user sees none of the others.

Some things always stay with admins: the Server page, users and roles, backups, tunnel mode and host firewall changes.

### VPN address pool and server address (admins)

- **VPN address pool** (new installations: `100.64.0.0/10`, older ones: `10.0.0.0/8`): the block that every device config routes. Networks are made inside it. Choose it before you add devices. After a change the configs on your devices keep working for the networks you had; a network made in the new pool is reached only with the config downloaded again.
  - **Servers in a cloud** (Azure, AWS, Google Cloud): their own private network is mostly 10.x. With a 10.x pool such a server loses the other parts of its own network when it joins the VPN. Change the pool to `100.64.0.0/10` and run the install script on those servers once more.
- **Server address (domain)**: configs reach the server by this name, e.g. `vpn.example.com`. When the server moves to a new IP address, change only the DNS record.

### Backups (admins)

**Backup now** saves the database and the WireGuard configs. Backups are made only when you ask for one. Download it and keep it somewhere else. The file `.env` on the server is not part of it: keep a copy of that too, because it holds the key for the stored device keys. A backup is restored by hand on the server, see the [server guide](../server/USER_GUIDE.md).

### Notifications (admins)

Under **Settings → System → Notifications**. Open a channel, fill it in, switch it on and click **Save**. **Send test message** checks it; if it fails, the reason is shown under the channel. Several channels can be on at once.

- **Telegram**: the token of a bot you made with @BotFather, and the chat ID.
- **Email**: your mail server, its port and encryption (587 with STARTTLS or 465 with TLS), the login, the sender and up to 10 recipients. Gmail and Yahoo need an app password.
- **Webhook**: the address Slack, Discord or Mattermost gives you, or your own program (JSON). With a signing secret your program can check that the message is genuine: `X-NovusGate-Signature` is `sha256=` and the HMAC-SHA256 of `<X-NovusGate-Timestamp>.<body>`.

Then choose what is reported:

- **Devices and security**: a device goes offline or comes back, access expires, a quota reaches 80% or is used up, Fail2Ban bans an address, the firewall changes.
- **The server itself**: WireGuard of a network stops and cannot be started again by itself, the web panel does not answer for 3 minutes, a disk fills up, memory stays high for 5 minutes, CPU for 10 minutes (you set the limits), an update waits for a reboot, security updates are not installed for 2 days. Each problem is sent once, and again after a day (updates and reboot: a week) if it lasts. WireGuard, the web panel, disk, memory and CPU also send a message when they are fine again.

A server that is down cannot send anything. For that, set up **If the server or the VPN goes down** on the same card:

1. Make a check at an outside service: [Healthchecks.io](https://healthchecks.io) (period 1 minute, grace time 5 minutes), or a "Push" monitor in your own Uptime Kuma on another server (heartbeat interval 300 seconds).
2. Copy the address it gives you into the field, switch on **Send a sign of life every minute** and save. **Send a sign of life now** checks it.
3. Choose at that service how it tells you: email, Telegram, phone.

The server then calls that address once a minute, and the service tells you when the calls stop. They also stop when WireGuard runs for no network at all; if only one of several networks is down, you get the message above instead. Before you switch this off or shut the server down on purpose, pause the check there.

### Two-step login

Under **Settings → My account**. After the password the panel asks for a code from an authenticator app on your phone (Google Authenticator, Microsoft Authenticator, Authy and others).

1. Click **Turn on** and enter your password.
2. Scan the QR code with the app (or type the key by hand).
3. Type the six digits the app shows and click **Turn on**.
4. Save the ten **recovery codes**. Each one works once in place of the code, for when the phone is lost. They are shown only once.

At the next login the panel asks for the code after the password. A code works once and changes every 30 seconds; after five wrong codes you wait 15 minutes. To turn it off you need the password and a code.

Admins: **Users and roles** shows who has it, and the shield button turns it off for someone who lost the phone and the codes. **System → Login security** can require it of every user; a user without it then sees only its setup until it is on.

### Active sessions

Every login that is still valid. **End** signs that browser out.

## Appearance and Phones

The panel follows the light or dark setting of your system or browser. On a phone open the menu with **☰**. `Esc` closes a window.

## Troubleshooting

| Problem | What to do |
|---------|------------|
| The panel does not open | connect the Admin VPN; open `https://10.99.0.1:3007`, not the public IP |
| "Insecure Connection" in the sidebar | you opened the panel through a public address; use the Admin VPN |
| Login refused although the password is right | too many attempts: wait 15 minutes |
| No device of a network connects | check the network's status on its card, and allow its UDP port in your provider's firewall (51820 and up) |
| One device does not connect | check that it has not expired and its config is not outdated; give it a fresh config |
| Connected, but another network does not answer | check **Firewall → Between networks → Who can reach whom?** |
| Connected, but no internet | the device is in full tunnel: check the DNS servers and the tunnel mode of the network |
| "Needs the nftables engine" | the server runs iptables; see **Firewall → Limits** |

## Security Checklist

1. Change the first admin password.
2. Give everyone their own user, with the smallest role that is enough.
3. Keep Admin VPN configs for administrators.
4. Set an expiration for guests and temporary devices.
5. After a lost phone or a leaked file use **New key**, or delete the device.
6. Look at the audit log and the active sessions from time to time.

## Support

- **Developer:** [Ali Zeynalli](https://github.com/Ali7Zeynalli)
- **Installing and updating:** [NovusGate Center guide](../NovusGate%20Center/USER_GUIDE.md)
- **Technical details:** [DEVELOPER_GUIDE.md](DEVELOPER_GUIDE.md)
