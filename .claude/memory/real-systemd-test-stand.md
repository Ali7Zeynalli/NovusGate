---
name: real-systemd-test-stand
description: "How to get a container with real systemd (timers, reload) and real sshd for testing Center scripts on this machine, and how to test monitoring (Prometheus, Loki, Grafana dashboards at several widths)"
metadata:
  node_type: memory
  type: reference
  originSessionId: bcc9961e-b715-4fc5-be7f-1bd4410e52b1
  modified: 2026-12-24T15:37:05.836Z
---

For scripts that need real systemd (systemd-run timers, `systemctl reload`, journald for fail2ban) a plain container is not enough. This works on this machine (WSL2 docker, cgroup v2), no Dockerfile needed:

```
docker run -d --rm --name <n> --privileged --cgroupns=private --tmpfs /run --tmpfs /run/lock \
  -v <scratch>:/m:ro <debian:12|ubuntu:22.04|ubuntu:24.04> bash /m/init.sh
```

`init.sh` installs `systemd systemd-sysv openssh-server sudo python3 iproute2` with apt and ends with `exec /lib/systemd/systemd`, so systemd becomes PID 1. Wait until `systemctl is-active ssh` says active (about a minute). The Center runs in a `node:22` container on the default bridge and reaches the stand by its container IP.

Used on 2026-12-24 for SSH access (`scripts/ssh-access.sh`): results in `docs/runbooks/ssh-access.md`.

Real `wg-quick@wgN` works there too (2026-12-28, Ubuntu 24.04): add `wireguard-tools iptables` in `init.sh`, share a volume on `/etc/wireguard` with the control plane container (`--network container:<n> --pid container:<n> --privileged`). A line `Broken = yes` in `wgN.conf` makes an interface that cannot come back.

Monitoring systems "in the VPN" (2026-12-29): a second privileged `ubuntu:24.04` container is the VPN device (`wg-quick up` with the config the API returns for a new device), and Prometheus (`--web.enable-otlp-receiver`), an OpenTelemetry Collector or Loki run with `--network container:<device>`, so they are reached at the device's VPN address. Grafana sits on the ordinary network with a published port and anonymous admin; its datasource proxy (`/api/datasources/proxy/uid/<uid>/api/v1/query`) answers PromQL from the host. For `https://` give the control plane a throwaway certificate with `-e SSL_CERT_FILE=/ca.pem`. The panel is tested with the local Playwright; its `filename` option reads only inside the workspace, so pass the code inline.

Loki in the stand (2026-12-29): `grafana/loki` has no shell, so test lines are pushed from a `python:3-alpine` container on the same network to `/loki/api/v1/push` (third element of a value = structured metadata). For a real ban `fail2ban-client set sshd banip 203.0.113.55`; the control plane reads `/var/log/novusgate/fail2ban.log`, a symlink to `/proc/1/root/var/log/fail2ban.log` does it. Import a changed dashboard again and look at it at 1280 px with Grafana's menu open: a tile with a description needs `w` 6 for a title of two words, and file and picture must be of the same version.

Looking at a dashboard (2026-12-30): a small Python exporter plays several servers (the `instance` label comes from `prometheus.yml`), and `promtool tsdb create-blocks-from openmetrics` loads 24 h of its history into the volume Prometheus starts with. In Playwright set `localStorage['grafana.navigation.docked']` and `['grafana.navigation.open']` to `'true'` to have the menu open, scroll in steps (panels outside the screen are not drawn) and compare `scrollWidth` with `clientWidth` of every `h2`. The room for a title and the letter widths are written down in `web/tests/monitoring.test.mjs`. Grafana 12 and 11 run beside it on other ports and take the same `POST /api/dashboards/import`. For a two-step login in the browser the code can be computed in the page with `crypto.subtle` (HMAC-SHA-1 over the 30-second counter).

**How to apply:** `--rm` plus `docker stop` cleans up without a removal command (see [[bash-safety-check-heredoc-removals]]). Scenario scripts go into files, not into `docker exec ... bash -c '...$(...)'` (see [[wsl-docker-shim-dollar-expansion]]): the shim expands `$` on the WSL host, and a command that looked like it ran in the container reported the host instead. With `MSYS_NO_PATHCONV=1` exported, `python /c/...` no longer finds its script: export it only for the docker calls. Windows Python cannot start `docker` (a bash shim): use `['wsl','-e','docker',...]`. A script with `/c/...` or `C:/...` paths is for Git Bash; started with `wsl -e bash` it fails, and a closing `| head` still reports exit 0, so read the output, not the code.
