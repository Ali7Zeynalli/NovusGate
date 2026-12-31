# NovusGate Server - Developer Guide

## Overview

**NovusGate Server** (the control plane) manages WireGuard networks in a **hub-and-spoke** layout: every device connects to the server (the hub), and the server decides who reaches whom. It keeps networks, devices, users and rules in PostgreSQL, drives WireGuard and the firewall on the host, and serves the REST API that the web panel uses.

This guide is the map. The details live in `docs/` (in Azerbaijani) and are not repeated here:

| Topic | Document |
|-------|----------|
| Architecture and modules | [docs/architecture.md](../docs/architecture.md) |
| API endpoints | [docs/api.md](../docs/api.md) |
| Tables and migrations | [docs/data-model.md](../docs/data-model.md) |
| Authentication, roles, secrets | [docs/security.md](../docs/security.md) |
| Deployment, environment, firewall switch | [docs/deployment.md](../docs/deployment.md) |
| Packages, tests, tooling | [docs/dev.md](../docs/dev.md) |

## Tech Stack

| Component | Technology |
|-----------|------------|
| Language | Go 1.23 (module `github.com/novusgate/novusgate`) |
| Database | PostgreSQL 16 |
| VPN | WireGuard, one systemd unit `wg-quick@wgN` per network **on the host** |
| Firewall | iptables (default), shadow or nftables engine |
| API | REST/JSON over HTTP, described by a generated OpenAPI document |
| Authentication | Sessions (random token) + API key |
| Libraries | gorilla/mux (router), cobra and viper (CLI), `log/slog` (logs) |

## Directory Structure

```
server/
├── cmd/control-plane/        # main.go (serve, migrate, init, version),
│                             #   firewall_cmd.go, node_keys.go
├── internal/
│   ├── controlplane/
│   │   ├── api/rest/         # REST API: routes.go, middleware, handlers, DTOs
│   │   │   └── testdata/     # openapi.json and response snapshots (contract/)
│   │   ├── backup/           # panel backups (pg_dump + WireGuard configs)
│   │   ├── dnsfwd/           # DNS forwarder on the hub's VPN addresses
│   │   ├── firewall/         # engine: state, confirm/rollback, policy matrix
│   │   ├── hostadmin/        # Server page: services, sysctl, packages, reboot
│   │   ├── notify/           # Notifications: Telegram, email, webhook; server health; sign of life
│   │   ├── quota/            # monthly traffic quotas
│   │   ├── reconciler/       # keeps WireGuard peers equal to the database
│   │   ├── store/            # PostgreSQL access, migrations_sql/
│   │   └── traffic/          # traffic samples
│   ├── netctl/               # nft (ruleset compiler, executor), conntrack
│   ├── shared/               # logging, models, secretbox, version
│   └── wireguard/            # manager, config generator, install script, keys
├── deployments/docker/       # docker-compose.yml, .env.example,
│                             #   Dockerfile.control-plane, setup-firewall.sh
└── scripts/                  # test and contract scripts (see Tests)
```

## Request Path

`LoggingMiddleware` wraps the whole server. Inside the router the order is:

1. `RecoverMiddleware`: a panic becomes a 500 and a log line.
2. `APIKeyMiddleware`: checks `X-API-Key` against `novusgate_API_KEY`; an empty key turns the check off.
3. `authMiddleware`: checks `Authorization: Bearer <token>` and loads the session's user.
4. `roleMiddleware`: admin, operator, viewer, or a custom role by section and network.
5. `auditMiddleware`: records successful changes and every login attempt.
6. `firewallActorMiddleware` and `firewallChangeMiddleware`: who changed the firewall, and its history.

Without a session only `GET /health`, `POST /api/v1/auth/login` and a device's enrollment check-in with its one-time token are reachable. The API sends no CORS headers: the panel and the API share one origin.

### Authentication facts

- The session token is 32 random bytes. The database stores only its SHA-256. It is valid for 24 hours and is not extended.
- 10 failed logins in 15 minutes from one IP address are answered with 429.
- Server administration needs the password again (`POST /auth/step-up`). That lasts 5 minutes; 5 wrong passwords in 15 minutes lock it.
- Passwords are stored with bcrypt.
- Device private keys are sealed with `NOVUSGATE_MASTER_KEY` and never returned in JSON.

### Errors

Every error has one shape. Clients should react to `code`, not to the text:

```json
{"error": {"code": "cidr_outside_pool", "message": "..."}}
```

Use `errorResponse` or `errorWithCode`. Unknown `/api` paths are answered with JSON 404/405.

The panel shows errors in its own language. A new error, or a sentence you reword, needs its text there as well: see "Error texts" in `web/DEVELOPER_GUIDE.md`. `npm test` in `web/` names what is missing.

## API

The full, always current list is the OpenAPI document: `GET /api/v1/openapi.json`, or [testdata/openapi.json](internal/controlplane/api/rest/testdata/openapi.json) in the repository. The main groups under `/api/v1`:

| Group | Paths |
|-------|-------|
| Session | `/auth/login`, `/auth/logout`, `/auth/me`, `/auth/password`, `/auth/sessions`, `/auth/step-up` |
| Networks | `/networks`, `/networks/{id}`, `/networks/{id}/dns`, `/networks/{id}/tunnel`, `/networks/{id}/restart`, `/networks/{id}/owner` |
| Devices | `/networks/{networkId}/nodes`, `/networks/{networkId}/servers` (create), `/nodes/{id}`, `/nodes/{id}/config`, `/nodes/{id}/qrcode`, `/nodes/{id}/install.sh`, `/nodes/{id}/rotate-key`, `/nodes/{id}/traffic`, `/nodes/{id}/tunnel` |
| Groups and limits | `/groups`, `/groups/{id}/members`, `/limits`, `/limits/{id}/bindings` |
| VPN rules | `/firewall/vpn/rules`, `/firewall/vpn/rules/{id}`, `/firewall/vpn/apply`, `/firewall/policy-matrix`, `/firewall/access-check` |
| Host firewall | `/firewall/host/rules`, `/firewall/host/port/open`, `/firewall/host/port/close`, `/firewall/host/ip/block`, `/firewall/host/ip/allow`, `/firewall/host/rules/delete`, `/firewall/host/export`, `/firewall/host/import`, `/firewall/host/reset` |
| nftables engine | `/firewall/v2/...` |
| Users and roles | `/users`, `/users/{id}/role`, `/roles` |
| Settings | `/settings/vpn`, `/notifications/...`, `/backups` |
| Server | `/server/...`, `/system/info`, `/system/fail2ban/...`, `/stats/overview`, `/audit` |

### Adding or changing an endpoint

1. Register the route in `routes.go` with named request and response types (`dto_*.go`).
2. Give it a section in `routeSections` (`custom_roles.go`), or make it admin-only. Tests fail for a route without a section or without OpenAPI documentation.
3. Regenerate the contracts: `bash server/scripts/update-contracts.sh`. Review the diff of `testdata/`.
4. Regenerate the panel's types: `cd web && npm run gen:api`.
5. Update [docs/api.md](../docs/api.md).

## WireGuard

`internal/wireguard` runs `wg`, `wg-quick`, `ip` and `systemctl` **on the host** through `nsenter`, not inside the container. Each network is the host's unit `wg-quick@wgN`, so it starts at boot without the control plane.

| Method (`manager.go`) | Purpose |
|-----------------------|---------|
| `Init` | checks that the tools exist |
| `SetupInterface`, `Up`, `Restart`, `Down` | the interface and its unit |
| `CreateServerConfig`, `CreateServerConfigWithKey` | writes `/etc/wireguard/wgN.conf` |
| `AddPeer`, `UpdatePeerAllowedIPs`, `RemovePeer` | peers |
| `GetPeers` | peer states (returns the map and an error) |
| `GetPublicKey` | the hub's public key |

Things to know:

- **wg0 (Admin VPN)** is only recorded in the database by the control plane. Its `wg0.conf` must exist before the first start, because the control plane reads the hub's key from it. NovusGate Center's install script writes it; in a manual installation you write it by hand.
- **The reconciler** compares the peers with the database every 15 seconds: expired devices are removed, lost ones restored. `WG_RECONCILER` chooses `off`, `shadow` (log only) or `enforce`.
- **Interfaces** are checked every 30 seconds. The API reports `interface_up` and the reason when one is down.
- **Device configs** route the address pool, so a new network or rule changes no config. `config_outdated` marks a device that needs its config once more.

## Firewall

`FIREWALL_ENGINE` selects the engine:

| Value | Meaning |
|-------|---------|
| `iptables` | default; the control plane keeps its own iptables chains |
| `shadow` | compiles and checks the nftables ruleset, applies nothing |
| `nft` | nftables engine: confirm-or-rollback, history, limits, quotas, port forwards |

In every engine networks are isolated from each other until a VPN rule allows traffic. The switch to nftables has host steps; follow the [server user guide](USER_GUIDE.md) and [docs/deployment.md](../docs/deployment.md).

## Database

- SQL migrations are in `internal/controlplane/store/migrations_sql/` and are embedded in the binary. They run at every start, and with `migrate`.
- Migrations from 006 on have a counterpart in `migrations_rollback/`. Rollbacks are not embedded; run them by hand.
- To change the schema, add the next number in both folders and update [docs/data-model.md](../docs/data-model.md).

## Command Line

```bash
novusgate-server serve                       # start the control plane
novusgate-server migrate                     # run database migrations only
novusgate-server init --name "Office" --cidr "10.20.0.0/24"
novusgate-server firewall preview --check    # print and check the nftables ruleset
novusgate-server keys-to-labels              # only before rolling back node key encryption
novusgate-server version
```

`serve` takes `--listen` (default `:8080`) and `--database`; `--config` names a config file. `--grpc-listen` still exists, but nothing listens on that port.

## Environment Variables

| Variable | Meaning |
|----------|---------|
| `DATABASE_URL` | PostgreSQL connection string (required) |
| `novusgate_API_KEY` | API key; letters, digits and `. _ ~ -`; empty turns the check off |
| `NOVUSGATE_MASTER_KEY` | 64 hex characters; seals device private keys. Empty: stored unencrypted, with a warning |
| `ADMIN_USERNAME` | first admin (default `admin`) |
| `ADMIN_PASSWORD` | first admin's password (required at first start) |
| `ADMIN_CIDR` | range of the Admin VPN (required) |
| `WG_SERVER_ENDPOINT` | public IP address or domain put into device configs |
| `FIREWALL_ENGINE` | `iptables` (default), `shadow`, `nft` |
| `WG_RECONCILER` | `off`, `shadow`, `enforce`; compose sets `enforce` |
| `LOG_FORMAT`, `LOG_LEVEL` | compose sets `json` and `info` |
| `STATIC_FILES_PATH` | optional folder of static files |

Compose fills these from `deployments/docker/.env`; [.env.example](deployments/docker/.env.example) explains each line. `JWT_SECRET` is still passed but not used.

## Docker

[docker-compose.yml](deployments/docker/docker-compose.yml) starts three containers:

| Container | Notes |
|-----------|-------|
| `novusgate-postgres` | published on `127.0.0.1:5432` only |
| `novusgate-control-plane` | host network, `pid: host` and `privileged`: needed to run the host's tools with `nsenter` |
| `novusgate-web` | nginx with the panel on `:3007`, proxies `/api` and adds the API key |

## Tests

Run from the repository root. Docker is needed; Go is not. `SERVER_DIR` is the absolute path of the `server` folder as Docker sees it; set it, because the default is the path on the author's machine.

```bash
export SERVER_DIR="$PWD/server"
bash server/scripts/test-with-postgres.sh       # gofmt, vet, build and all Go tests,
                                                #   with a disposable PostgreSQL and a real nft
bash server/scripts/update-contracts.sh         # regenerate OpenAPI and snapshots
bash server/scripts/nft-versions-check.sh       # rulesets against the nft of every supported host
bash server/scripts/limits-functional-check.sh  # speed limits with real traffic
bash server/deployments/docker/tests/setup-firewall_test.sh
```

`test-in-docker.sh` is the part that runs inside the container; `test-with-postgres.sh` calls it.

The suites replace the host functions, so no WireGuard interface or firewall rule of your machine is touched. A build alone: `cd server && go build ./...`.

Do not start `serve` on your own workstation: it manages the WireGuard units and firewall rules of the host it runs on. Use a virtual machine.

## Troubleshooting

| Symptom | Where to look |
|---------|---------------|
| `ADMIN_CIDR environment variable is required` | the server does not start without it; set it in `.env` |
| A network shows "Down" | the reason on the network card; `systemctl status wg-quick@wgN` and `journalctl -u wg-quick@wgN` on the host |
| Component states | `GET /health` with the `X-API-Key` header (without it only status and version) |
| Firewall behaves unexpectedly | `docker exec novusgate-control-plane ./novusgate-server firewall preview --check` |
| Control plane log | `docker logs novusgate-control-plane` (JSON lines) |

## Contributing

1. Run `gofmt`; write comments in English.
2. Add a test that fails before your change and passes after it.
3. Ship every schema change with a rollback.
4. Keep the documents above in step with the code.

## Support

Developed by [Ali Zeynalli](https://github.com/Ali7Zeynalli)
