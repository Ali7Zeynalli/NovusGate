# NovusGate

[![GitHub stars](https://img.shields.io/github/stars/Ali7Zeynalli/NovusGate?style=social)](https://github.com/Ali7Zeynalli/NovusGate/stargazers)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![WireGuard](https://img.shields.io/badge/Protocol-WireGuard-88171A.svg)](https://www.wireguard.com/)
[![VPN Type](https://img.shields.io/badge/VPN%20Type-Remote%20Access-blue.svg)](#-vpn-type)

🚀 **Build your own private VPN network — without SaaS lock-in or painful configurations.**

**NovusGate** is a modern, fully self-hosted **VPN control plane** built on top of the **WireGuard®** protocol.
It connects servers, cloud instances and personal devices through a clean **Hub-and-Spoke architecture**, all managed from a single web dashboard.

Whether you're running production infrastructure or simply want full ownership of your private network, **NovusGate gives you clarity, security, and control**.

![NovusGate Dashboard](web/public/novusgate_banner.png)

> 🇦🇿 **Azərbaycanca:** [README_AZ.md](./README_AZ.md)

---

## ⚠️ Important: What NovusGate Is (and Isn't)

**NovusGate is NOT a commercial "hide my IP" or "bypass geo-restrictions" VPN service.**

It is a **private network infrastructure tool** for:
- ✅ Secure server-to-server communication
- ✅ Remote access to internal services
- ✅ Connecting distributed infrastructure
- ✅ Building trusted private networks

**Traffic routing:**
- **Default — split tunnel:** only traffic for your VPN networks (e.g. `10.x.x.x`) goes through the tunnel; your normal internet traffic goes straight through your ISP.
- **Optional — full tunnel:** choose full tunnel for a network in the panel (a single device can have its own setting) and all internet traffic of its devices leaves through your server (DNS goes through the tunnel too).

---

## 🎯 The Problem NovusGate Solves

**Scenario:** You have a server somewhere (cloud, home, office) but:
- ❌ You don't have a static IP to reach it
- ❌ You don't want to expose its ports to the internet
- ❌ NAT/firewall makes direct connections impossible

**The NovusGate solution:**

```
┌─────────────────┐     ┌─────────────────┐     ┌─────────────────┐
│   Your Server   │     │  NovusGate Hub  │     │  Your Computer  │
│ (No Static IP)  │     │   (Cloud VPS)   │     │  (Home/Office)  │
│                 │     │                 │     │                 │
│   10.10.10.3    │────▶│   10.10.10.1    │◀────│   10.10.10.4    │
└─────────────────┘     └─────────────────┘     └─────────────────┘
         │                     ▲                     │
         └───────── Both connect to Hub ────────────┘
```

Once both devices are connected to NovusGate:
- ✅ They see each other as if on the **same local network**
- ✅ Your server becomes `10.10.10.3` — always reachable
- ✅ Your computer becomes `10.10.10.4` — SSH, RDP or any service
- ✅ No port forwarding and no static IP needed
- ✅ Works behind NAT and firewalls

(The hub takes the network's first address and the second is reserved; devices start at the third.)

**Real example:**
```bash
# From your computer (10.10.10.4), connect to your server:
ssh user@10.10.10.3

# Reach a web service running on your server:
curl http://10.10.10.3:8080
```

---

## ✨ Why NovusGate?

Most private networking solutions today are either:
- ❌ SaaS black boxes
- ❌ Hard to manage at scale
- ❌ Overly complex for small teams
- ❌ Or painful to self-host

**NovusGate is built to be different:** ownership over convenience, simplicity over complexity, transparency over abstraction.

You run it. You control it. Your network — your rules.

---

## 🚀 Key Features

**Networks and devices**
- **Multiple networks** — each with its own WireGuard interface (wg0, wg1…), subnet and UDP port; the panel shows whether the interface runs and can restart it.
- **Device (node) management** — QR code for mobile, `.conf` for desktop, a one-line install script for Linux (one-time, 15-minute token), ready files that put a single Docker container into the VPN. Access can expire on a date.
- **Tunnel mode** — split or full, chosen per network; a device follows its network or has its own setting.
- **Per-network client DNS** — devices ask the hub, and the hub forwards to the DNS servers you set.
- **Network page** — key numbers, devices, access and rules, groups and limits, topology of one network.
- **Topology map** of all networks and **traffic history** per device.

**Firewall and control**
- **VPN rules** — allow/block between networks, nodes, groups and IPs, by protocol and port, in priority order; a **network policy matrix** shows who can reach whom and why.
- **Node groups** — apply rules and limits to several nodes at once.
- **Host firewall** — open ports, block/allow IPs; the management ports are never open to the internet: the panel (3007) answers only on the Admin VPN, the API ports (8080, 8443) only on the VPN networks, PostgreSQL (5432) only on the server itself.
- **nftables engine** (optional, see below) — unlocks the **Advanced** tab: services, IP rules, port forwarding, **Live** (counters, conntrack) and **History** (change history, restore). Changes are rolled back unless confirmed within 60 seconds.
- **Limit profiles** (with the nftables engine) — speed limits, concurrent connection limits, schedules and a **monthly traffic quota** (block or slow down, 80%/100% notices).
- **Fail2Ban** — SSH protection, jail settings, whitelist, manual and permanent bans, ban history, logs.

**Administration and security**
- **Roles** — Admin, Operator, Viewer, plus **custom roles**: hidden / view / change per section, on every network, on chosen networks, or only on the networks the user creates (with a limit).
- **Two-step login** — a code from an authenticator app (Google Authenticator, Microsoft Authenticator, Authy …) after the password, ten one-time recovery codes, an admin reset for a lost phone, and a setting that requires it of every user. Passwords have at least 8 characters.
- **Sessions** — a sign-in lasts 24 hours; view and end active sessions; failed sign-ins are rate-limited.
- **Audit log** — changes made through the API and sign-in attempts.
- **Built-in help** — a **?** on every field, and one on every page and tab that says what it is for, what it does, its rules and how to use it.
- **Server page** (admin only, asks for the password again) — services (docker, fail2ban, WireGuard), host network, kernel settings (undone after 90 seconds unless kept), host name, time zone/NTP, package upgrades and reboot.
- **Backups** (made by hand with one button) and **notifications** by Telegram, email or webhook: devices, bans, and the server itself (WireGuard, the web panel, disk, memory, CPU, waiting reboot and security updates). A sign of life to an outside service (Healthchecks.io, Uptime Kuma) tells you when the server or the whole VPN is down.
- **Monitoring** (off by default) — networks, devices, traffic and Fail2Ban over time, from one or many servers, with a ready Grafana dashboard. Your Prometheus reads the numbers from the VPN with a token of its own, or the server sends them by OpenTelemetry (Grafana Cloud, New Relic, your own collector). The server's log — logins, changes, bans, devices that come and go — can go to Grafana Loki.
- **Panel in two languages** (English / Azerbaijani) and **a "?" beside every field** explaining what it is, who needs it and what changing it does.

**NovusGate Center**
- **Install and update** a server over SSH (backup first, automatic rollback on failure), reinstall, uninstall, **Join VPN** (connect another server as a node), web terminal, server monitoring and job logs.

---

## 📡 VPN Type

**NovusGate is a client-based Remote Access VPN.**

| VPN Type | NovusGate? | Description |
|----------|------------|-------------|
| ☁️ Cloud VPN | ⚠️ | Not a managed service like AWS/Azure VPN Gateway; runs on any cloud or on-prem server |
| 🔐 IPsec VPN | ❌ | Uses WireGuard instead of IPsec |
| 🌐 SSL VPN | ❌ | Not browser-based; needs a WireGuard client |
| 💻 **Client-based VPN** | ✅ | With the WireGuard client |
| 🏢 Site-to-Site VPN | ⚠️ | Possible by joining a Linux server as a node |
| 📡 **Remote Access VPN** | ✅ | The main use case |

- **Protocol:** WireGuard · **Architecture:** Hub-and-Spoke · **Tunnel:** split by default, full optional
- **Clients:** mobile (QR), desktop (.conf), Linux (script), Docker containers

---

## 👥 Who Is NovusGate For?

- **System administrators** — secure access between servers and data centres
- **DevOps engineers** — connecting infrastructure across environments
- **Developers** — internal or self-hosted platforms
- **Privacy-minded users** — full control over their own VPN

---

## 🧠 How It Works (Short)

1. A **central server (hub)** runs the control plane, the panel and PostgreSQL in Docker.
2. You create **separate networks**, each with its own subnet (e.g. `10.20.0.0/24`).
3. Devices get a config (QR, `.conf`, Linux script or files for a Docker container).
4. WireGuard tunnels come up; traffic is routed through the hub according to the firewall rules.

---

## 📂 System Architecture

```
+-------------------------------------------------------------+
|                     NovusGate Server (hub)                  |
|  +-------------+  +-------------+  +-------------+          |
|  |  Network 1  |  |  Network 2  |  |  Network N  |          |
|  |  wg0:51820  |  |  wg1:51821  |  |  wgN:518XX  |          |
|  | 10.99.0.0/24|  | 10.20.0.0/24|  | 10.XX.0.0/24|          |
|  +------+------+  +------+------+  +------+------+          |
|         |                |                |                 |
|  +------+----------------+----------------+------+          |
|  |  Control plane (Go, REST API) · PostgreSQL    |          |
|  |  Panel (React, nginx, HTTPS :3007)            |          |
|  +-----------------------------------------------+          |
+-------------------------------------------------------------+
                            |
              +-------------+-------------+
              |             |             |
         +----+----+   +----+----+   +----+----+
         |  Phone  |   | Laptop  |   | Server  |
         +---------+   +---------+   +---------+
```

| Part | Folder | Guides |
|------|--------|--------|
| **Server (backend)** — Go; WireGuard, firewall, PostgreSQL, REST API | `./server` | [Developer](./server/DEVELOPER_GUIDE.md) · [User](./server/USER_GUIDE.md) |
| **Web panel (frontend)** — React, TypeScript, Tailwind | `./web` | [Developer](./web/DEVELOPER_GUIDE.md) · [User](./web/USER_GUIDE.md) |
| **NovusGate Center** — install and manage over SSH, Node.js | `./NovusGate Center` | [Developer](./NovusGate%20Center/DEVELOPER_GUIDE.md) · [User](./NovusGate%20Center/USER_GUIDE.md) |

Technical documentation: [`docs/`](./docs) (API, data model, security, deployment, runbooks; mostly in Azerbaijani).

---

## ⚡ Quick Start

### Requirements

**On your own computer (for the Center):**
- Docker and Docker Compose

**The server (hub):**
- **Ubuntu 22.04 or newer** (24.04 and 26.04 checked) or **Debian 12 or newer** (13 checked)
- x86_64 or aarch64; at least 1 GB RAM (2 GB recommended), 3 GB free disk
- SSH access as root or as a user with passwordless `sudo`
- Ports open from the internet: **22/tcp** (SSH) and **51820/udp** (each new network takes the next port: 51821, 51822…). If your provider has its own firewall, open the UDP ports there too
- Do **not** open 3007 (panel), 5432 (DB), 8080 (API) or 8443 to the internet — the panel is for the Admin VPN, the API for the VPN networks, and the database stays on the server itself.

The Center checks the server first (OS version, CPU, RAM, disk, ports) and stops if it does not fit.

---

### Installation (step by step)

#### 1. Clone the repository
```bash
git clone https://github.com/Ali7Zeynalli/NovusGate.git
cd NovusGate
```

#### 2. Start NovusGate Center
```bash
cd "NovusGate Center"
docker compose up -d --build
```

#### 3. Open the Center
In your browser: `http://localhost:3017`

#### 4. Add your server
| Field | Description |
|-------|-------------|
| **Server Name** | Any name you like |
| **Host** | The server's IP address (e.g. `203.0.113.50`) |
| **SSH Port** | Default `22` |
| **Username** | `root` or a user with passwordless `sudo` |
| **Password / Private Key** | SSH password or a PEM key (a passphrase is supported) |

#### 5. Installation settings
| Setting | Description |
|---------|-------------|
| **Admin Username** | The panel's first admin user (default `admin`) |
| **Admin Password** | Leave empty to get a random one |
| **Admin VPN Gateway IP** | The hub's address on the admin VPN (default `10.99.0.1`, network `10.99.0.0/24`) |
| **Server domain** (optional) | The domain configs reach the server by (e.g. `vpn.example.com`); point its A record at the server first. Empty: the server IP |
| **Database Name / User / Password** | For PostgreSQL; an empty password is generated |

The **"?"** beside each field explains what it does.

#### 6. Install
The Center updates the system, installs Docker, WireGuard and Fail2Ban, uploads NovusGate to `/opt/NovusGate`, generates the secrets (DB password, API key, master key), builds and starts the containers and creates the **admin VPN** (`wg0`).

#### 7. Get the admin VPN config
When the install finishes, the Center shows the **admin VPN configuration**: **📥 Download admin-vpn.conf**. It is also kept on the server at `/opt/NovusGate/admin-vpn.conf`.

#### 8. Connect to the VPN
1. Install a WireGuard client (Windows, macOS, Linux, Android, iOS).
2. Import `admin-vpn.conf` and activate it.
3. Your VPN address will be `10.99.0.2`; `ping 10.99.0.1` should answer.

#### 9. Open the panel
```
https://10.99.0.1:3007
```
(If you changed the gateway IP, use that IP.)

- Type **`https://`** — `http://` does not work.
- The browser warns about the certificate (the panel uses a self-signed one): **Advanced → Proceed**.
- **User name and password:** in the Center select the server → **Server Credentials** (available at any time), or at the end of the install log under `ADMIN USER` / `ADMIN PASS`.

🎉 Done.

#### If the panel does not open
| Symptom | What to do |
|---------|-----------|
| The page does not load | Check "Latest handshake" in WireGuard; `ping 10.99.0.1` |
| You use the server's public IP, or you are connected to another VPN network | It will not work: the panel answers on the Admin VPN (`wg0`) only |
| The password is refused | After 10 failed sign-ins in 15 minutes sign-in is blocked for a while; wait, and take the password from Center → Server Credentials |

On the server:
```bash
docker ps --format '{{.Names}} {{.Status}}'
sudo wg show wg0 | head -12
curl -sk -o /dev/null -w '%{http_code}\n' https://10.99.0.1:3007
```

---

### After installation
- Create more VPN networks and add devices (QR, `.conf`, Linux script).
- **Settings → Users and roles**: give everyone the role they need (Admin / Operator / Viewer, or your own from **Settings → Users and roles → Roles**).
- Everyone who opens the panel needs a device on the **Admin VPN**: the panel does not answer on the other networks.
- Set up notifications (Telegram, email or webhook). Take backups with **Settings → System → Backups → Backup now** (there is no schedule) and keep a copy of the server's `.env`: the backup does not contain it, and restoring needs its master key.
- To join another Linux server as a node: panel → Devices → Connect → Linux → Generate install script; then Center → **Join VPN** (it refuses to run on the hub itself, where it would replace the hub's `wg0`). The script looks at the server first and changes nothing if the server already has a VPN connection or the VPN would take addresses of the server's own network; you decide whether to go on.

### nftables firewall engine
New installations use the **nftables** engine. **Limit profiles, the traffic quota and the Advanced firewall tab (port forwarding, Live, History etc.)** need it, and with it every firewall change in the panel waits for your confirmation and undoes itself otherwise.

A server installed earlier still runs the **iptables** engine. NovusGate Center shows this on the server's page (**Firewall engine: iptables (older)**) and moves it over:
1. Center → **Update** (brings the scripts the switch needs).
2. Center → **Firewall engine → Switch…** → **Check only** says whether the server can switch; nothing is changed.
3. **Switch to nftables**. The server arms a timer, switches, and the Center logs in again over SSH. Only that new login keeps the switch; without it the server returns to iptables by itself within 5 minutes.

On a server that runs other Docker containers: with nftables, VPN devices and these containers reach each other only when a rule allows it (panel → Firewall → Between networks → **VPN Rule** → **Containers on this server**). The check names them.

The way back to iptables is done on the server and restarts Docker: [`docs/runbooks/p3b2-firewall-cutover.md`](./docs/runbooks/p3b2-firewall-cutover.md), "Geri qayıdış".

### Security overview
Center → **🛡️ Security overview** shows for every server what protects it and what does not: firewall (IPv4 and IPv6), Fail2ban, SSH access and updates. **Check** changes nothing on the server; each point has a button that opens the place that fixes it. Details: [`NovusGate Center/USER_GUIDE.md`](./NovusGate%20Center/USER_GUIDE.md).

### Server setup
A new installation also sets up three things the server needs to run unattended: **automatic security updates**, **time sync** and a **size limit for Docker's logs** (10 MB × 3 files per container). For a server installed earlier: Center → the server's page → **Server setup → Open…**. The check changes nothing; **Set up** switches on only what you tick. The Docker log limit restarts Docker once. Details: [`NovusGate Center/USER_GUIDE.md`](./NovusGate%20Center/USER_GUIDE.md).

### SSH access
Center → the server's page → **SSH access → Open…** shows whether the server accepts passwords and which keys the Center's account has. **Switch to a key** gives the Center a key of its own; after that **Turn off** closes password login. The change is kept only when the Center can log in again with its key; otherwise the server puts the old settings back by itself. Details: [`NovusGate Center/USER_GUIDE.md`](./NovusGate%20Center/USER_GUIDE.md).

### Updating
The right order:
1. Get the new version onto your computer: `git checkout main && git pull`
2. Rebuild the Center itself: `cd "NovusGate Center" && docker compose up -d --build` (the Center's scripts live inside its image; when it is out of date the Center warns on its page and in the Update log).
3. Center → select the server → **Update**.

Center → **Update**: updates the code and keeps `.env`, the database and the VPN configs; a backup is taken first (`/var/backups/novusgate/`) and the previous version is restored automatically if the update fails. Database migrations run by themselves when the control plane starts. New images are built while the old containers keep running; the panel is down only for the few seconds of the swap. If nothing changed, Update stops ("up to date").

**Upgrading from an old version:** roles did not exist before, so all existing users become **Admin** — check the roles under Settings → Users and roles after the upgrade.

---

### What NovusGate Center does behind the scenes
1. **Preflight:** OS, CPU, RAM, disk, ports.
2. **Packages:** `apt-get update`, Docker (get.docker.com), WireGuard, Fail2Ban.
3. **Files:** `/opt/NovusGate`; the admin VPN config at `/opt/NovusGate/admin-vpn.conf`.
4. **Security:** generates the DB password, API key and master key (which encrypts node keys) and keeps them root-only in `server/deployments/docker/.env`; a Fail2Ban jail for SSH (3 failures = 1 hour ban; an already installed Fail2Ban keeps its own limits); the `wg0` admin VPN.
5. **Services:** `docker compose up -d` — PostgreSQL, control plane, panel.

---

### Local development / manual start
```bash
cd server/deployments/docker
cp .env.example .env     # set at least ADMIN_PASSWORD, API_KEY and MASTER_KEY (openssl rand -hex 32)
docker compose up -d --build
```
This starts PostgreSQL, the control plane (API, port 8080) and the panel (port 3007). Panel: `https://localhost:3007`.

> **Note:** full VPN functionality needs Linux with WireGuard. On Windows/macOS the UI and API work, but VPN functions may be limited.

Manual production setup: 👉 **[Server User Guide](./server/USER_GUIDE.md)**

---

## 🌐 Network Management

| Feature | Description |
|---------|-------------|
| **Separate subnets** | Each network gets a /24 from the VPN address pool automatically: 100.74.0.0/24, 100.75.0.0/24… (pool of new installations: `100.64.0.0/10`, of older ones: `10.0.0.0/8`); they may not overlap |
| **Own interface** | Assigned automatically: wg0, wg1, wg2… |
| **Own port** | Each network listens on the next free UDP port (51820, 51821…) |
| **Client DNS** | The DNS servers the hub asks (up to 3 IPv4 addresses); devices use the hub as DNS and the hub forwards |

**Create a network:** panel → **Networks** → new network → name (the CIDR may stay empty — the server takes the next free /24 of the pool). The interface and port are assigned automatically; open that port (UDP) to the internet.

### A config is handed out once — the server manages the rest
A device downloads its config once. None of these needs a new config on any device:
- a new network (configs route the whole address pool);
- VPN rules between your networks, groups, limits, quota, expiry (only the hub decides);
- other DNS servers for a network (devices use the hub as DNS, the hub forwards);
- a new server IP — when **Settings → System → Server address (domain)** is set, only the DNS record changes.

A new config is needed only when:
- the tunnel mode (split ↔ full), the address pool or the server domain changes;
- the key is renewed ("New key");
- a split-tunnel network gets DNS servers for the first time, or loses them;
- an allow rule names an address range outside the pool (e.g. an office LAN `192.168.1.0/24`): the devices on the rule's other end need the new route.

The device list then shows **"Config outdated"**.

---

## 🛡️ Security

* By default only SSH and WireGuard are open to the internet: the panel (3007) answers on the **Admin VPN only**, the API (8080, 8443) on the VPN networks, and PostgreSQL (5432) on the server itself only (from outside: `ssh -L 5432:127.0.0.1:5432 <server>`).
* The API key never reaches the browser: the panel's nginx adds it to each request itself.
* A sign-in lasts 24 hours; failed sign-ins are rate-limited; roles are checked on every request.
* Changes on the Server page ask for the password **again** (valid for 5 minutes).
* Node private keys are stored encrypted with the master key.
* Every API change is written to the audit log.
* **Fail2Ban** protects SSH (3 failures = 1 hour ban when the Center installed it).
* Keep the credentials shown at the end of the installation somewhere safe.

### Roles
| Role | What it may do |
|------|----------------|
| **Admin** | Everything |
| **Operator** | Networks, devices, groups and VPN rules; no users or host firewall |
| **Viewer** | Read only |
| **Custom** (Settings → Users and roles → Roles) | Hidden / Can view / Can change for each section |

A custom role also says **which networks** it covers:
- **every network**;
- **only chosen networks** — the user sees and changes only these, and cannot create or delete networks;
- **only networks the user creates** — the user sees none of the existing networks, creates their own up to the limit you set, and may delete only those. An admin can hand a network to another owner on the network page.

Server administration, users and roles, backups, tunnel changes and host firewall changes always stay with admins.

---

## 📊 Server Monitoring

The main dashboard shows **CPU** cores and load, **RAM** and **disk** usage and **uptime**, network and device statistics, and which devices are online.

---

## 🔒 Fail2Ban

| Feature | Description |
|---------|-------------|
| **Jail status and settings** | bantime, findtime, maxretry |
| **Banned IPs** | Per jail; unban with one click |
| **Manual and permanent bans** | Ban an IP by hand; permanent bans live in the firewall |
| **Whitelist** | IPs/CIDRs that are never banned |
| **History and logs** | Ban history, logs with a filter |

The **Fail2Ban** page in the panel.

---

## 🔥 Firewall

### Host firewall (tab "Server protection")
| Feature | Description |
|---------|-------------|
| **Open ports** | Open and close the server's ports |
| **Block / allow IPs** | IPs or CIDRs; the management ports are never opened to the internet |
| **Protected ports** | SSH, WireGuard and management ports are protected from accidental closing |
| **Export / Reset** | Download the rules, go back to the defaults |
| **Advanced tab** | With the nftables engine (see above): services, IP rules, port forwarding, 60-second confirm, Live (counters), History (changes and restore) |

### VPN firewall (tab "Between networks")
| Feature | Description |
|---------|-------------|
| **Isolation by default** | Networks cannot see each other (like VLANs), in both firewall modes; only what a rule allows passes |
| **Source / destination** | Network, device, group or a custom IP |
| **Direction** | One-way (A → B; B only answers) or both ways (A ⇄ B) |
| **Protocol and port** | TCP, UDP, ICMP or all; a port, a list or a range |
| **Priority** | Lower number first; the first matching rule decides |
| **Policy matrix** | Shows which network can reach which, and why |
| **Who can reach whom?** | Pick two networks, devices or groups — the answer in one sentence, with the reason and rule for each direction |
| **Rule form** | Five questions: Who? → To whom? → What? → Direction → Decision; common services (web, SSH, RDP, SMB, ping) and a plain-language result |

```
┌─────────────┐     ┌─────────────────┐     ┌─────────────┐
│ Source Node │ ──► │   VPN Server    │ ──► │  Dest Node  │
│ (10.10.0.3) │     │    VPN rules    │     │ (10.20.0.5) │
└─────────────┘     └─────────────────┘     └─────────────┘
```

All VPN traffic passes through the hub; the VPN rules decide which traffic may pass between networks.

**Examples:** let the office network reach the admin network, block development from production, allow only HTTP/HTTPS, isolate a guest network.

---

## 🐳 Docker Management

> **💡 Looking for an easy way to manage your Docker environment?**
>
> Use **[DockGate](https://github.com/Ali7Zeynalli/dockgate)** — a lightweight, self-hosted Docker management panel. Monitor containers, images, and volumes from a clean web interface without complex setup.
>
> 👉 **[View DockGate on GitHub](https://github.com/Ali7Zeynalli/dockgate)**

---

## 📸 Screenshots

### Web Dashboard
<div style="display: flex; flex-wrap: wrap; gap: 10px;">
  <img src="web/public/photo/web/0.png" alt="Sign in" title="Sign in" width="45%">
  <img src="web/public/photo/web/1.png" alt="Overview: server status, networks, devices and traffic" title="Overview: server status, networks, devices and traffic" width="45%">
  <img src="web/public/photo/web/2.png" alt="Networks with their tunnel mode and interface status" title="Networks with their tunnel mode and interface status" width="45%">
  <img src="web/public/photo/web/3.png" alt="Devices of a network: status, traffic, groups and quota" title="Devices of a network: status, traffic, groups and quota" width="45%">
  <img src="web/public/photo/web/4.png" alt="Device page with traffic history" title="Device page with traffic history" width="45%">
  <img src="web/public/photo/web/5.png" alt="Connect a device: config, QR code and guides for each system" title="Connect a device: config, QR code and guides for each system" width="45%">
  <img src="web/public/photo/web/6.png" alt="Network page: hub, traffic, devices, rules and limits" title="Network page: hub, traffic, devices, rules and limits" width="45%">
  <img src="web/public/photo/web/7.png" alt="Device groups" title="Device groups" width="45%">
  <img src="web/public/photo/web/8.png" alt="Topology: who may reach whom" title="Topology: who may reach whom" width="45%">
  <img src="web/public/photo/web/9.png" alt="Firewall, Between networks: &quot;Who can reach whom?&quot; and network policies" title="Firewall, Between networks: &quot;Who can reach whom?&quot; and network policies" width="45%">
  <img src="web/public/photo/web/10.png" alt="Firewall, Server protection: open ports and blocked addresses" title="Firewall, Server protection: open ports and blocked addresses" width="45%">
  <img src="web/public/photo/web/11.png" alt="Limit profiles: speed, connections, schedule and quota" title="Limit profiles: speed, connections, schedule and quota" width="45%">
  <img src="web/public/photo/web/12.png" alt="Fail2Ban" title="Fail2Ban" width="45%">
  <img src="web/public/photo/web/13.png" alt="Audit log" title="Audit log" width="45%">
  <img src="web/public/photo/web/14.png" alt="Server: services, network, kernel and system" title="Server: services, network, kernel and system" width="45%">
  <img src="web/public/photo/web/15.png" alt="Settings, Users and roles: accounts and custom roles" title="Settings, Users and roles: accounts and custom roles" width="45%">
  <img src="web/public/photo/web/16.png" alt="Two-step login: scan the QR code with an authenticator app" title="Two-step login: scan the QR code with an authenticator app" width="45%">
  <img src="web/public/photo/web/17.png" alt="Help window of a tab: what it is for, what it does, rules, how to use it" title="Help window of a tab: what it is for, what it does, rules, how to use it" width="45%">
</div>

### NovusGate Center
<div style="display: flex; flex-wrap: wrap; gap: 10px;">
  <img src="web/public/photo/installer/0.png" alt="Add a server" title="Add a server" width="45%">
  <img src="web/public/photo/installer/1.png" alt="Server page: actions, containers, Fail2ban, images and volumes" title="Server page: actions, containers, Fail2ban, images and volumes" width="45%">
  <img src="web/public/photo/installer/2.png" alt="Installation with live log and progress" title="Installation with live log and progress" width="45%">
  <img src="web/public/photo/installer/3.png" alt="Installation settings" title="Installation settings" width="45%">
  <img src="web/public/photo/installer/4.png" alt="Web terminal" title="Web terminal" width="45%">
  <img src="web/public/photo/installer/5.png" alt="Join a server to the VPN" title="Join a server to the VPN" width="45%">
</div>

> The screenshots show version 0.7.0 with demo data. The panel is also available in Azerbaijani and in dark mode.

---

## 🤝 Contributing

Contributions are welcome ❤️ Bug reports, feature ideas and pull requests are appreciated. Please read the **Developer Guides** before contributing.

---

## ⭐ Support the Project

* ⭐ Star the repository
* 🐛 Report bugs (Issues)
* 💡 Suggest new ideas
* 📣 Share it with others

---

## 🤝 Professional Support / Enterprise Support

> **Finding the installation difficult?** We can help!

### Paid services
| Service | Description |
|---------|-------------|
| 🛠️ **Full installation** | Complete NovusGate setup on your infrastructure |
| 🔧 **Server configuration** | Linux, Docker, firewall and security |
| 📞 **Technical support** | Troubleshooting and ongoing support |
| 📚 **Training** | NovusGate training for your team |

> 💰 **Pricing** depends on the scope and complexity of the work. Contact us for a free consultation.

### Contact
📧 **Email**: Ali.Z.Zeynalli@gmail.com  
💼 **LinkedIn**: [linkedin.com/in/ali7zeynalli](https://linkedin.com/in/ali7zeynalli)  
📱 **Phone**: +49 152 2209 4631 (whatsapp)

> 💼 SLA-backed support is available for enterprise customers.

### 🌍 Supported languages
| Language | Dil |
|----------|-----|
| 🇬🇧 English | İngilis |
| 🇦🇿 Azerbaijani | Azərbaycan |
| 🇩🇪 German | Alman |
| 🇷🇺 Russian | Rus |
| 🇹🇷 Turkish | Türk |

---

## 📄 License

This project is licensed under the **Apache License 2.0** — see [LICENSE](LICENSE).

**© 2025 Ali Zeynalli**

Apache 2.0 lets you:
- ✅ Use the software for any purpose (including commercial)
- ✅ Modify and distribute it
- ✅ Use contributors' patent rights

You must:
- 📋 Keep the original copyright notice
- 📋 Include the LICENSE and NOTICE files
- 📋 State significant changes you made
- 📋 Credit the original author

> 📜 See [NOTICE](NOTICE) for attribution requirements.

---

**Made by [Ali Zeynalli](https://github.com/Ali7Zeynalli)**  
*Project NovusGate*
