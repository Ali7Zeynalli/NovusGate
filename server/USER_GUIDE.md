# NovusGate Server - User Guide

## Introduction

**NovusGate Server** is the backbone of your VPN network. It runs quietly in the background, maintaining secure encrypted tunnels between your devices.

## Installation

*Note: We highly recommend using the **NovusGate Center** for automatic deployment.*

### Docker Deployment (Manual)

Use the compose file of the repository (`server/deployments/docker/docker-compose.yml`): it starts PostgreSQL, the control plane and the web panel with the host access they need. Do not write your own; the control plane runs WireGuard and the firewall on the host and does not work without `privileged`, `pid: host` and the host network.

Needs Ubuntu 22.04+ or Debian 12+. Run on the server as root:

1. **Install the host tools** (Docker first: https://docs.docker.com/engine/install/):
```bash
apt-get update
apt-get install -y wireguard fail2ban git
```

2. **Get the code** (the firewall script expects this folder):
```bash
git clone https://github.com/Ali7Zeynalli/NovusGate.git /opt/NovusGate
cd /opt/NovusGate/server/deployments/docker
```

3. **Create `.env`** and replace every `CHANGE_ME` value; the file explains each one:
```bash
cp .env.example .env && chmod 600 .env
openssl rand -hex 16   # DB_PASSWORD, API_KEY, JWT_SECRET (a new value for each)
openssl rand -hex 32   # MASTER_KEY
nano .env
```

4. **Create the Admin VPN interface** (the Center does this by itself). Skip it if `/etc/wireguard/wg0.conf` already exists. The address is the first one of `ADMIN_CIDR`:
```bash
umask 077
cat > /etc/wireguard/wg0.conf <<EOF
[Interface]
Address = 10.99.0.1/24
ListenPort = 51820
PrivateKey = $(wg genkey)
SaveConfig = false
EOF
systemctl enable --now wg-quick@wg0
```

5. **Set up the firewall, then start.** The script replaces the server's current iptables rules: SSH and WireGuard stay open, the other ports of the host are closed to the internet.
```bash
bash setup-firewall.sh
docker compose up -d --build
```

6. **Open the panel for the first time** through an SSH tunnel from your own computer (it is not reachable over the public IP):
```bash
ssh -L 3007:127.0.0.1:3007 root@YOUR_SERVER
```
Open `https://localhost:3007`, accept the self-signed certificate and sign in with `ADMIN_USERNAME` / `ADMIN_PASSWORD`.

7. **Create your admin device:** Devices → network **Admin VPN** → add a device, import its config into WireGuard. From then on open the panel at `https://10.99.0.1:3007` (the first address of `ADMIN_CIDR`).

## Configuration

### Environment Variables

Set in `server/deployments/docker/.env`; run `docker compose up -d` in that folder after a change.

| Variable | Description | Default |
|----------|-------------|---------|
| `DB_NAME` / `DB_USER` / `DB_PASSWORD` | PostgreSQL database | `novusgate` / `novusgate` / a public default: always set your own |
| `ADMIN_USERNAME` | First admin user (created only when there are no users) | `admin` |
| `ADMIN_PASSWORD` | Its password | Required |
| `API_KEY` | Key every API call carries; the panel's nginx adds it | A public default: always set your own |
| `MASTER_KEY` | Encrypts device private keys in the database (64 hex characters). Never change it once devices exist, and keep a copy | Empty: keys are stored unencrypted |
| `WG_SERVER_ENDPOINT` | Public IP or domain the clients connect to | `127.0.0.1`: always set your own |
| `ADMIN_CIDR` | Admin VPN subnet | `10.99.0.0/24` |
| `FIREWALL_ENGINE` | `iptables`, `shadow` or `nft`. The installer writes `nft`; an older server is moved with Center → **Firewall engine → Switch…** | `iptables` when unset |
| `WG_RECONCILER` | `off`, `shadow` or `enforce` (puts missing peers back) | `enforce` |
| `LOG_FORMAT` / `LOG_LEVEL` | `json` or `text` / `debug`, `info`, `warn`, `error` | `json` / `info` |
| `JWT_SECRET` | Not used at present (sign-ins are sessions in the database) | – |

### Data Storage

- **Database:** PostgreSQL files in `server/data/postgres/`
- **WireGuard Configs:** In `/etc/wireguard/` directory
- **Backup:** Settings → System → Backups → Backup now (database and WireGuard configs, in `/var/backups/novusgate/panel/`). Keep a copy of `.env` as well: the backup does not contain it, and a restore needs its `MASTER_KEY`. Restore steps: [deployment.md](../docs/deployment.md)

## Network Structure

NovusGate supports multiple VPN networks:

```
┌─────────────────────────────────────────────────────────────┐
│                    NovusGate Server                         │
├─────────────────────────────────────────────────────────────┤
│                                                             │
│  ┌─────────────────┐  ┌─────────────────┐                  │
│  │ Admin Network   │  │ Office Network  │                  │
│  │ wg0 (51820)     │  │ wg1 (51821)     │                  │
│  │ 10.99.0.0/24    │  │ 10.10.0.0/24    │                  │
│  │                 │  │                 │                  │
│  │ ● Admin Panel   │  │ ● Employee 1    │                  │
│  │ ● Monitoring    │  │ ● Employee 2    │                  │
│  └─────────────────┘  │ ● Server        │                  │
│                       └─────────────────┘                  │
│                                                             │
└─────────────────────────────────────────────────────────────┘
```

### Admin Network (wg0)
- **Purpose:** Secure access to admin panel
- **CIDR:** `10.99.0.0/24` (default)
- **Port:** 51820
- **Note:** Cannot be deleted

### Additional Networks (wg1, wg2, ...)
- Created from dashboard
- Each has its own CIDR range and UDP port
- Networks cannot reach each other until a VPN rule allows it
- The panel does not answer on them, only on the Admin Network

## API Endpoints

The most used endpoints. The full list is served by the control plane itself at `/api/v1/openapi.json`; details are in [docs/api.md](../docs/api.md) (in Azerbaijani).

### Authentication
| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/v1/auth/login` | POST | Sign in (returns a session token, valid for 24 hours) |
| `/api/v1/auth/logout` | POST | Sign out |
| `/api/v1/auth/me` | GET | The signed-in user, role and permissions |
| `/api/v1/auth/password` | PUT | Change password |

### Networks
| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/v1/networks` | GET | List networks |
| `/api/v1/networks` | POST | Create new network |
| `/api/v1/networks/{id}` | GET | Network details |
| `/api/v1/networks/{id}` | DELETE | Delete network |
| `/api/v1/networks/{id}/dns` | PUT | Set the DNS servers |
| `/api/v1/networks/{id}/tunnel` | PUT | Split or full tunnel |
| `/api/v1/networks/{id}/owner` | PUT | Give the network to a user |
| `/api/v1/networks/{id}/restart` | POST | Restart the WireGuard interface |

### Nodes (Peers)
| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/v1/networks/{id}/nodes` | GET | List nodes |
| `/api/v1/networks/{id}/servers` | POST | Create new peer |
| `/api/v1/nodes/{id}` | GET | Node details |
| `/api/v1/nodes/{id}` | PUT | Update node |
| `/api/v1/nodes/{id}` | DELETE | Delete node |
| `/api/v1/nodes/{id}/config` | GET | WireGuard config |
| `/api/v1/nodes/{id}/qrcode` | GET | QR code image |
| `/api/v1/nodes/{id}/rotate-key` | POST | New key (the old config stops working) |

### Users and Roles
| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/v1/users` | GET | List users |
| `/api/v1/users` | POST | Create new user |
| `/api/v1/users/{id}` | DELETE | Delete user |
| `/api/v1/users/{id}/role` | PUT | Change a user's role |
| `/api/v1/roles` | GET / POST | List / create custom roles |
| `/api/v1/roles/{id}` | PUT / DELETE | Change / delete a custom role |

### Host Firewall
| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/v1/firewall/host/rules` | GET | Get all firewall rules and status |
| `/api/v1/firewall/host/port/open` | POST | Open a port for incoming traffic |
| `/api/v1/firewall/host/port/close` | POST | Close an open port |
| `/api/v1/firewall/host/ip/block` | POST | Block an IP address or CIDR |
| `/api/v1/firewall/host/ip/allow` | POST | Allow an IP address or CIDR |
| `/api/v1/firewall/host/rules/delete` | POST | Delete a firewall rule |
| `/api/v1/firewall/host/reset` | POST | Reset firewall to default config |
| `/api/v1/firewall/host/export` | GET | Export firewall rules |

### VPN Firewall (Inter-Network Rules)
| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/v1/firewall/vpn/rules` | GET | List all VPN firewall rules |
| `/api/v1/firewall/vpn/rules` | POST | Create a new VPN rule |
| `/api/v1/firewall/vpn/rules/{id}` | PUT | Update a VPN rule |
| `/api/v1/firewall/vpn/rules/{id}` | DELETE | Delete a VPN rule |
| `/api/v1/firewall/vpn/apply` | POST | Apply the VPN rules again |
| `/api/v1/firewall/access-check` | GET | Who can reach whom, and why |

### Health
| Endpoint | Method | Description |
|----------|--------|-------------|
| `/health` | GET | Server status |

## Node Statuses

| Status | Description | Color |
|--------|-------------|-------|
| `pending` | Awaiting configuration | Yellow |
| `online` | Active connection | Green |
| `offline` | No connection | Gray |
| `expired` | Time expired | Red |

### Online Detection
Server determines online status using two methods:

1. **Traffic Activity** (~30-45 seconds)
   - Clients with PersistentKeepalive=25 send data every 25 seconds
   - Traffic in last 45 seconds = online

2. **Handshake Time** (~2.5 minutes)
   - WireGuard handshake timestamp
   - Handshake in last 150 seconds = online

## Troubleshooting

### "Clients cannot connect"
- Check that the network's **UDP port** (51820, 51821, …) is open in your provider's firewall too
- Check that `WG_SERVER_ENDPOINT` in `.env` (or Settings → System → Server address) is your real public IP or domain
- Networks page: the interface must be **Running**; if it is Down, the reason is shown and Restart tries again
- On the server: `wg show`, `systemctl status 'wg-quick@*'`

### "Server restart loop"
- Check logs: `docker logs novusgate-control-plane`
- Common causes:
  - PostgreSQL connection error
  - No access to `/etc/wireguard` directory
  - `MASTER_KEY` is not 64 hex characters, or differs from the one the keys were encrypted with
  - `API_KEY` has characters other than letters, digits and `. _ ~ -`

### "API 500 Error"
- Check database connection
- Look for error messages in server logs

### "Peers not visible"
- Check if WireGuard interface is UP: `ip link show wg0`
- Verify peer is added to WireGuard: `wg show wg0`
- Check if node exists in database

## Viewing Logs

```bash
cd /opt/NovusGate/server/deployments/docker

# All container logs
docker compose logs -f

# Control-plane only
docker logs -f novusgate-control-plane

# WireGuard status
wg show

# Network interfaces
ip addr show
```

## Security Best Practices

1. **Use strong passwords** - For `ADMIN_PASSWORD`, `DB_PASSWORD`, `API_KEY`
2. **Configure firewall** - Only open necessary ports
3. **Keep behind VPN** - Admin panel should only be accessible via wg0
4. **Regular backups** - From the panel, plus a copy of `.env`
5. **Monitor logs** - Watch for suspicious activity

## Ports

| Port | Protocol | Reachable from | Description |
|------|----------|----------------|-------------|
| 51820+ | UDP | Internet | WireGuard (one port per network) |
| 3007 | TCP | Admin VPN only | Web panel (HTTPS) |
| 8080 | TCP | VPN networks | REST API |
| 8443 | TCP | VPN networks | gRPC (future use, nothing listens yet) |
| 5432 | TCP | The server itself | PostgreSQL |

## Support

- **Developer:** [Ali Zeynalli](https://github.com/Ali7Zeynalli)
- **Issues:** Open an issue on GitHub repository
- **Documentation:** See DEVELOPER_GUIDE.md for technical details
