# Deployment

## Konteynerlər (`server/deployments/docker/docker-compose.yml`)
- **`postgres`:** PostgreSQL 16.
- **`control-plane`:** host şəbəkəsində işləyir, `:8080`-də dinləyir. Firewall bu portu yalnız `wg+` interfeyslərindən buraxır.
- **`web`:** host şəbəkəsində nginx, `:3007`-də HTTPS (self-signed sertifikat image build zamanı yaradılır).

## Panel və API eyni origin-dədir (P4b)
- Panelin nginx-i (`web/nginx/default.conf.template`) `/api/` və `/health` sorğularını `http://127.0.0.1:8080`-ə proxy edir. Brauzer API-ni panelin öz ünvanında (`https://<hub>:3007/api/v1`) çağırır, ona görə mixed content (B23) və CORS yoxdur.
- **`X-API-Key`:** nginx onu `NOVUSGATE_API_KEY` env dəyişənindən əlavə edir. Compose bunu `.env`-dəki `API_KEY`-dən ötürür (`NOVUSGATE_API_KEY: ${API_KEY:-}`). Açar JS bundle-a düşmür.
- **Template:** nginx image-i konteyner başlayanda `/etc/nginx/templates/default.conf.template` faylını env dəyişənləri ilə render edib `conf.d/default.conf`-a yazır. Yalnız mövcud env dəyişənləri əvəz olunur, nginx-in `$host` kimi dəyişənləri toxunulmaz qalır.
- **`X-Real-IP`:** nginx client IP-sini bu başlıqla ötürür. Control-plane onu yalnız loopback-dən gələn sorğuda qəbul edir.
- **`web/.env` artıq istifadə olunmur:**
  - `VITE_API_URL` və `VITE_API_KEY` oxunmur;
  - `web/.dockerignore` `.env` fayllarını build-dən çıxarır;
  - compose faylı artıq onu web konteynerinə mount etmir.

  Center də artıq bu faylı yazmır.

## Yeni node-un qoşulması (P4b)
1. Paneldə node-un konfiqurasiya pəncərəsində **Linux → Generate install script** düyməsini basın.
2. Skripti kopyalayın və ya yükləyin, yeni serverdə root kimi işə salın (`bash install-<node>.sh`).
3. Skript 15 dəqiqə və bir dəfə işləyir. Vaxtı keçibsə, yenisini yaradın.

Skript əvvəlcə serverə baxır və problem görəndə heç nəyi dəyişmədən dayanır (token işlənmir, eyni skript davam etdirilə bilər). Səbəbi və nə etməli olduğunu yazır:

| Çıxış kodu | Səbəb | Davam etmək üçün |
|---|---|---|
| 40 | serverdə başqa VPN bağlantısı var (`wg0.conf` bu cihazın deyil). Eyni NovusGate-dirsə, ikinci qoşulma lazım deyil: başqa şəbəkəyə VPN qaydası kifayətdir | `--replace`: köhnə konfiq `wg0.conf.before-<vaxt>` kimi qalır |
| 41 | VPN serverin işlətdiyi ünvanları götürər: serverin öz ünvanı hovuzun içindədir (buludda qalan alt şəbəkələr itər), öz şəbəkəsinin bir hissəsi, DNS serveri və ya sizin SSH ünvanınız | düzgün yol: hovuzu dəyişmək (**Parametrlər → Sistem**); bu ünvanlar lazım deyilsə, `--ignore-routes` |
| 42 | VPN burada işləyə bilməz: eyni blok serverin öz şəbəkəsidir (məs. Docker-in `172.17.0.0/16`-sı VPN qaydasında), hub-ın VPN ünvanı serverin öz şəbəkəsindədir, VPN serverinin ünvanı hovuzdadır, `wg0`-ı başqa proqram yaradıb, və ya server hub-ın özüdür | yoxdur |

Eyni cihazın konfiqi təzələnəndə (eyni açar, ya da eyni ünvan və hub) heç nə soruşulmur. Yeni bağlantı qalxmasa, əvvəlki geri qoyulur.

Node checkin-i WireGuard qalxandan sonra VPN üzərindən edir, internetə heç bir port açılmır.

Bütün server yox, bir konteyner qoşulacaqsa: cihazın **Qoşul → Docker** tabı. Buludlardakı serverlərin qoşulması, əlamətlər cədvəli və nəyin yoxlanıldığı: `docs/runbooks/cloud-servers.md`.

## Master açar (P4c)
- **`.env`-dəki `MASTER_KEY`** (64 hex simvol) compose ilə control-plane-ə `NOVUSGATE_MASTER_KEY` kimi ötürülür və node private key-lərini şifrələyir.
- **Center:**
  - yeni quraşdırmada açarı özü yaradır (`openssl rand -hex 32`, `openssl` yoxdursa `/dev/urandom`);
  - reinstall və update `.env`-də açar yoxdursa və ya boşdursa əlavə edir; mövcud açarı heç vaxt dəyişmir.
- **Əl ilə quraşdırma:** `MASTER_KEY=$(openssl rand -hex 32)` sətrini `server/deployments/docker/.env`-ə əlavə edin.
- **Nümunə fayl:** `server/deployments/docker/.env.example` bütün dəyişənləri, icazə verilən dəyərləri və simvol qaydalarını izah edir: `cp .env.example .env && chmod 600 .env`, sonra hər `CHANGE_ME` dəyərini dəyişin. `DB_*` və `API_KEY` yalnız `A–Z a–z 0–9 . _ ~ -` ola bilər (`DB_PASSWORD` `DATABASE_URL`-in içinə düşür).
- **Açar dəyişdirilməməlidir:** dəyişsə, köhnə key-lər açılmır. Açarı `.env` ilə birlikdə yedəkləyin.
- **Rollback:** `docs/data-model.md`, 009 bölməsi.

## API açarının formatı
`API_KEY` (control-plane-də `novusgate_API_KEY`) yalnız hərf, rəqəm və `. _ ~ -` simvollarından ibarət ola bilər. Səbəb: açar panelin nginx konfiqurasiyasına dırnaq içində yazılır. Başqa simvol olsa, control-plane başlamır. Center açarı hex yaradır.

## Mövcud serverlərdə 2026-10-14 dəyişiklikləri
- **Postgres portu:** compose indi `127.0.0.1:5432` publish edir. Konteyner yenidən yaradılmalıdır: Center Update compose faylı dəyişdiyini görüb tam rebuild edir. Əl ilə: `docker compose up -d postgres`.
- **Admin port guard-ı (iptables rejimi):** `setup-firewall.sh` yenidən işə salınmalıdır. Center Update bunu server və ya compose faylları dəyişəndə edir (bu buraxılışda hər ikisi dəyişib). Docker-i qısa müddətə restart edir. Yoxlamaq üçün: `iptables -t mangle -S NOVUSGATE-ADMIN` və `ip6tables -t mangle -S NOVUSGATE-ADMIN`. nft rejimində guard kompilyatordadır, control-plane yenilənəndə tətbiq olunur.
- **`/health`:** monitorinq yalnız `status`-a baxırsa, heç nə dəyişmir. Detallar üçün `X-API-Key` göndərin.

## Yeniləmə qaydası (buraxılış qeydi)
- **Web və control-plane birlikdə yenilənməlidir:**
  - P2a-dan əvvəlki web köhnə xəta formasını gözləyir və yeni control-plane ilə `[object Object]` göstərə bilər;
  - P4b-dən sonra web API-ni öz nginx-i üzərindən çağırır.

  Ona görə hər ikisini birlikdə build edin (`docker compose up -d --build`). Sonra brauzerdə səhifəni yeniləyin (açıq qalmış köhnə tab köhnə JS-i işlədir).

## NovusGate Center əməliyyatları (P7)
- **Update:**
  - Dəyişiklik aşkarlansa, fayllar dəyişməzdən əvvəl backup alınır: `/var/backups/novusgate/update-<vaxt>/`. İçində `code.tar.gz` (`.env` ilə), `wireguard.tar.gz` və `db.sql` var; son 5 backup saxlanılır.
  - Hər hansı addım uğursuz olsa və ya control-plane `/health`-ə bir dəqiqə ərzində cavab verməsə, əvvəlki versiya avtomatik bərpa olunur və update 1 kodu ilə bitir.
  - DB avtomatik geri qaytarılmır, çünki miqrasiyalar yalnız genişləndirir. Lazım olsa `db.sql`-dən əl ilə bərpa edin.
- **Uninstall:**
  - Yalnız NovusGate silinir: onun konteynerləri, volume-ları, qurduğu image-lər, wg interfeysləri, INPUT qaydaları, nft cədvəli, boot unit və fail2ban jail faylı.
  - Docker-in şəbəkə qaydaları və başqa tətbiqlərin image və volume-ları qalır.
- **Join VPN:** paneldə Devices → Connect → Linux → "Generate install script" düyməsini basın, skripti Center-də Join VPN pəncərəsinə yapışdırın. Skript bir dəfə və 15 dəqiqə ərzində işləyir, serverdə root kimi icra olunur. Heç nəyi dəyişmədən dayananda (40, 41) pəncərədə davam düyməsi çıxır.
- **Non-root SSH istifadəçisi:** Center əmrləri `sudo -n` ilə işlədir, ona görə həmin istifadəçinin parolsuz sudo hüququ olmalıdır.
- **Eyni server üçün iki əməliyyat:** ikincisi 409 alır və birincinin bitməsini gözləməlidir.

## Center iş log-ları (2026-10-15)
Server səhifəsində **Job logs** kartı hər işin tam çıxışını göstərir (👁️ baxmaq, ⬇️ yükləmək). API: `GET /api/servers/:id/jobs`, `GET /api/servers/:id/jobs/:name`. Log-lar `data/jobs`-dadır, avtomatik silinmir; parollar maskalanmır (`docs/security.md`).

## Center ilkin yoxlaması (2026-10-15)
Center-in Install skripti hosta toxunmazdan əvvəl bunları yoxlayır və bütün problemləri birlikdə göstərir:
- Ubuntu 22.04+ və ya Debian 12+ (nft firewall, limitlər və kvota nftables 1.0.2+ tələb edir; 2026-10-15 qərarı: köhnə serverlər istifadə olunmur);
- x86_64 və ya aarch64;
- ən azı 1 GB RAM (2 GB-dan az olanda xəbərdarlıq);
- `/opt`-da 3 GB boş disk;
- TCP 3007/5432/8080/8443 və UDP 51820 boş olmalıdır;
- systemd.

Uyğun gəlməsə exit 5 ilə dayanır və heç nə dəyişmir. Reinstall və Update bu yoxlamanı işlətmir: o hostda NovusGate artıq qurulub.

## Panel backup-ları və restore (P8)
- **Yaratmaq:** Settings → Backups → "Backup now". Fayl `/var/backups/novusgate/panel/` qovluğundadır. Backup private açarları saxlayır; yüklənmiş faylı təhlükəsiz yerdə saxlayın.
- **Restore (əl ilə):**
  1. `tar -xzf novusgate-backup-....tar.gz -C /tmp/ng-restore`
  2. WireGuard: `cp /tmp/ng-restore/wireguard/*.conf /etc/wireguard/ && chmod 600 /etc/wireguard/*.conf`
  3. DB: `docker exec -i novusgate-postgres psql -U <DB_USER> -d <DB_NAME> < /tmp/ng-restore/db.sql`. Bunu boş bazaya edin (təzə install-dan sonra), çünki dump mövcud cədvəllərin üzərinə yazmır.
  4. `docker compose up -d --force-recreate control-plane`
- Restore üçün eyni `MASTER_KEY` lazımdır (`.env`): node açarları onunla şifrələnib. Backup-da `.env` yoxdur.

## VPN qaydaları iptables rejimində (2026-10-15 Update qeydi)
Update-dən sonra paneldə yaradılmış drop/reject VPN qaydaları iptables rejimində ilk dəfə trafiki kəsməyə başlayır: əvvəl wg ACCEPT-lərinin altında qalırdılar. Update-dən əvvəl Firewall → VPN Rules siyahısına və Network policies matrisinə baxın. Ətraflı: `docs/security.md`.

## Host quraşdırması: avtomatik yeniləmə, vaxt, Docker log limiti (2026-12-24)
- **Nə vaxt:** təmiz quraşdırmada quraşdırıcı özü (paketlərdən sonra, konteynerlərdən əvvəl); əvvəl quraşdırılmış serverdə Center → **Server setup → Open…** (`POST /api/servers/:id/host-setup`). Update və Reinstall buna toxunmur.
- **Skript:** `NovusGate Center/scripts/host-setup.sh` (funksiyalar) + `host-setup-run.sh` (`check` / `apply <siyahı>`). Center onu `/tmp/novusgate-host-setup-<12 hex>.sh` kimi yükləyir (0700) və işdən sonra silir; quraşdırıcıda `trap ... EXIT` silir. `install.sh`-ın içinə yerləşdirilmir: o, tək SSH əmri kimi gedir və 32 KiB-dan kiçik qalmalıdır (ölçülüb: 36 KB-lıq əmri ssh2 serveri "Unable to exec" ilə rədd edir).
- **Serverdə dəyişənlər (yalnız çatışmayan yerdə):**
  - `unattended-upgrades` paketi; `apt-daily.timer` və `apt-daily-upgrade.timer` (`enable --now`); `/etc/apt/apt.conf.d/52novusgate-auto-upgrades` — **yalnız** paketin öz `20auto-upgrades` faylı yeniləməni açmayıbsa yazılır. apt-da sonra oxunan fayl üstündür: `99…` faylı söndürürsə, qurulma uğursuz olur və faylın adını deyir.
  - vaxt: `timedatectl set-ntp true`; heç bir vaxt xidməti yoxdursa (`CanNTP=no`) `systemd-timesyncd` paketi. İşləyən başqa xidmətə (chrony, ntpsec ...) toxunulmur.
  - `/etc/docker/daemon.json` → `"log-opts": {"max-size": "10m", "max-file": "3"}` (digər açarlar qalır; köhnə fayl `daemon.json.novusgate.bak`), sonra `systemctl restart docker` və `compose up -d --force-recreate` (NovusGate konteynerləri; köhnə logları silinir).
- **Docker restart:** serverdəki **bütün** konteynerlər bir dəfə yenidən başlayır. Təmiz quraşdırmada bu, `setup-firewall.sh`-ın onsuz da etdiyi restartdan əlavə ikinci restartdır (NovusGate konteynerləri hələ yoxdur).
- **Geri dönüş:** `daemon.json.novusgate.bak`-ı geri köçürüb `systemctl restart docker` (fayl əvvəl yox idisə, `daemon.json`-ı silib restart); yeniləmələr üçün `52novusgate-auto-upgrades`-i silmək və ya `apt-get remove unattended-upgrades`; vaxt üçün `timedatectl set-ntp false`. Uninstall bunların heç birinə toxunmur.
- **Avtomatik reboot açılmır** (`Unattended-Upgrade::Automatic-Reboot` dəyişdirilmir); reboot gözləyən yeniləmə varsa (`/var/run/reboot-required`) yoxlama xəbərdarlıq edir.

## Bildirişlər (P8; 2026-12-28)
- Panel → Settings → System → **Notifications** bölməsində qurulur, env dəyişəni lazım deyil. Serverdən çıxış imkanı olmalıdır: `https://api.telegram.org`, poçt serverinin portu (587 və ya 465; 25-i çox hostinq bağlayır), webhook və kənar izləmə ünvanı (məsələn `https://hc-ping.com`).
- Miqrasiya `028_notification_channels.sql` yeniləmədə avtomatik tətbiq olunur. **Telegram artıq açıqdırsa**, yeni server hadisələri (WireGuard, veb panel, disk, yaddaş, CPU, reboot, yeniləmələr) yeniləmədən sonra ora gəlir; paneldə söndürülür. İlk yoxlama: `docs/runbooks/notifications.md`.
- **Server tam sönəndə xəbər** üçün həmin kartda **If the server or the VPN goes down** bölməsini qurun (miqrasiya `029_heartbeat.sql`). Serveri qəsdən uzun müddətə söndürməzdən və ya silməzdən əvvəl xidmətdəki yoxlamanı dayandırın.
- Miqrasiya `011_notification_settings.sql` yeniləmədə avtomatik tətbiq olunur.
- **Qeyd:** `/etc/fail2ban/fail2ban.local`-da operatorun öz `logtarget`-i varsa (məsələn SYSLOG), NovusGate drop-in-i onu əvəz edir. Uninstall log-u `/var/log/fail2ban.log`-a qaytarır, əvvəlki dəyərə yox.
- **Fail2Ban log-u (2026-10-15):** `setup-firewall.sh` fail2ban-ı `/var/log/novusgate/fail2ban.log`-a yazmağa yönləndirir. Yalnız NovusGate-in öz faylları yazılır:
  - `/etc/fail2ban/fail2ban.d/novusgate.local` (`logtarget`), recidive jail-i üçün isə `jail.d/novusgate.local`-da `logpath`;
  - **Firewall mühərriki (2026-12-23):** quraşdırıcı `.env`-ə `FIREWALL_ENGINE=nft` yazır, control plane təhvili gözlənilir, alınmasa `iptables`-ə qaytarılır. Köhnə server: Center → **Firewall engine → Switch…** (`scripts/firewall-engine.sh`: `/var/lib/novusgate/fw-engine-rollback.sh`, `/var/lib/novusgate/fw-engine.env` — `.env`-in müvəqqəti surəti, 0600, təsdiq və ya geri qaytarmadan sonra silinir; taymer `novusgate-fw-engine-rollback`). `setup-firewall.sh` fail2ban drop-in-i dəyişəndə jail-ləri yenidən başladır (`reload --restart --all`), dəyişməyəndə adi reload edir;
  - `/etc/fail2ban/jail.d/novusgate-settings.local` — panelin qalıcı ayarları (2026-12-23): bunu skript yox, **control plane** yazır (başlanğıcda standartlar, sonra paneldəki dəyişikliklər). Uninstall və köhnə versiyaya rollback onu silir;
  - öz logrotate faylı `/etc/logrotate.d/novusgate-fail2ban` (həftəlik, `fail2ban-client flushlogs`);
  - işləyən fail2ban-a `fail2ban-client set logtarget`.

  Compose bu qovluğu konteynerə mount edir. Qovluq mount edildiyi üçün rotasiyadan sonra yeni fayl görünür. Paketin `/etc/logrotate.d/fail2ban` faylına (dpkg conffile) toxunulmur; əvvəlki versiyanın əlavə etdiyi `copytruncate` oradan silinir. `/var/log/fail2ban.log` artıq yenilənmir. Center uninstall bu faylları silir və log-u köhnə yola qaytarır.

## Monitorinq (2026-12-29)
- Panel → Settings → System → **Monitoring**; standart olaraq sönülüdür, env dəyişəni, yeni port və yeni konteyner yoxdur. Miqrasiya `032_monitoring.sql` yeniləmədə avtomatik tətbiq olunur.
- Göndərən modullar (OpenTelemetry, miqrasiya `033_monitoring_otlp.sql`; log, miqrasiya `034_monitoring_logs.sql`) üçün serverdən xidmətin ünvanına çıxış olmalıdır (adətən 443, VPN-dəki Loki üçün 3100).
- Prometheus, Loki və Grafana başqa kompüterdə qurulur və VPN cihazı kimi qoşulur: `docs/runbooks/monitoring.md`.

## Limit profilləri və saat qurşağı (P9b)
- Boot unit-də (`novusgate-firewall.service`) `Environment=TZ=UTC` var. Center Update `setup-firewall.sh`-ı yenidən işlədir və unit yenilənir.
- Funksional yoxlama: `bash server/scripts/limits-functional-check.sh` (NET_ADMIN + SYS_ADMIN, `--privileged` yox; netns ilə real trafik: sürət, bağlantı limiti, cədvəl; konteyner Asia/Baku saat qurşağında işləyir).

## Server idarəsi (P10a)
- Panelin "Server" səhifəsi host komandalarını control-plane konteynerindən `nsenter -t 1` ilə icra edir; bu, konteynerin host PID namespace-i ilə işləməsini tələb edir (`docker-compose.yml`-də `pid: host`). İzolə test konteynerində (host PID-siz) host oxumaları 500 verir; bu gözlənilir.
- sysctl idarə faylı: `/etc/sysctl.d/90-novusgate.conf`; geri qaytarma skripti: `/var/lib/novusgate/sysctl-rollback.sh`; timer: `novusgate-sysctl-rollback`.
- Migration 019 control-plane başlayanda avtomatik tətbiq olunur.
- Node installer-i: konfiqdə `DNS =` varsa və `resolvconf` yoxdursa `resolvectl`-ə link yaradır (yoxdursa `openresolv` quraşdırır); wg-quick DNS-i bununla tətbiq edir.

## Center düzəlişləri (audit, 2026-10-15)
- **Join VPN** hub-un özündə (`/opt/NovusGate` olan serverdə) işləmir (exit 3): node skripti `wg0.conf`-u yazır, bu isə hub-da admin VPN-dir.
- **Uninstall** paneldəki Server səhifəsinin izlərini də silir: `novusgate-sysctl-rollback.timer` və `/etc/sysctl.d/90-novusgate.conf`. Bu faylın qoyduğu dəyərlər işləyən kernel-də növbəti reboot-a qədər qalır.
- **Install:**
  - `curl` yoxdursa quraşdırır; get.docker.com faylı endirilə bilmirsə install dayanır;
  - `/var/log/auth.log` yoxdursa (Debian 12) fail2ban `sshd` jail-i journal-dan oxuyur (`backend = systemd`, `python3-systemd`);
  - sonda panel ünvanını `https://…:3007` kimi göstərir;
  - `.env`-ə `VPN_IP` yazır (Credentials görünüşü üçün).
- **Update:**
  - `rsync` yoxdursa quraşdırır; köhnə kopyalama yolu silindi (silinmiş fayllar qalırdı);
  - hub "degraded" qalxırsa və ya `novusgate-web` işləmirsə xəbərdarlıq yazır, update saxlanılır.
- **Docker əməliyyatları:** konteyner adı yoxlanılır (`[A-Za-z0-9][A-Za-z0-9_.-]*`), çünki SSH ilə shell-ə gedir.

## WireGuard hostda (2026-10-17)
- Hostda `wireguard-tools` olmalıdır (installer wg0 üçün onsuz da quraşdırır). Control-plane hər şəbəkəni hostda `wg-quick@wgN` systemd unit-i kimi qaldırır və `enable` edir: interfeyslər reboot-dan, Update-dən və konteyner restartından sonra özləri qalxır.
- Yeni versiyaya keçəndə mövcud şəbəkələr control-plane-in ilk start-ında avtomatik unit-ə çevrilir (əl ilə qaldırılmış interfeys endirilib unit ilə qaldırılır). Peer-lər DB-dən qaytarılır.
- `WG_RECONCILER` compose default-u `enforce`-dur: itmiş peer-lər özbaşına qayıdır.
- Yoxlama: `systemctl list-units 'wg-quick@*'`, `wg show`; paneldə şəbəkə kartında vəziyyət və "Yenidən qaldır".

## Admin VPN konfiqi və ünvan hovuzu (2026-10-19)
Center `install.sh` admin konfiqinə `AllowedIPs = 100.64.0.0/10, <admin alt şəbəkəsi>` yazır (hub özü 100.64.0.0/10-dan olan ünvanla quraşdırılırsa, yalnız admin alt şəbəkəsini). Panel şəbəkələri bu hovuzda yaradır, ona görə yeni şəbəkələr üçün admin konfiqini dəyişmək lazım deyil. 2026-12-30-a qədər quraşdırılmış serverlərdə hovuz `10.0.0.0/8` qalır: buludda (Azure, AWS, Google Cloud) 10.x şəbəkəsi olan serverlər qoşulacaqsa, paneldə **Parametrlər → Sistem → VPN ünvan hovuzu** `100.64.0.0/10` edilir və skript həmin serverlərdə bir dəfə də işə salınır. Mövcud quraşdırmalarda köhnə `admin-vpn.conf` yalnız wg0-u görür — Admin VPN-də özünüzə cihaz yaradın.

## Server domeni quraşdırmada (2026-10-20)
Center quraşdırma formasında istəyə bağlı **Server domain** sahəsi (`vpnDomain`, RFC 1123 ad, http:// və port olmadan; yanlışsa 400). Verilsə admin konfiqi `Endpoint = <domen>:51820` alır və `.env`-də `WG_SERVER_ENDPOINT=<domen>` yazılır, ona görə yeni şəbəkələrin cihaz konfiqləri də domeni göstərir. Quraşdırmadan əvvəl domenin A yazısını serverə yönəldin. Boş qalsa server IP-si (əvvəlki kimi). Sonradan paneldə Settings → Server ünvanı.

## Şəbəkə sayı tavanı yoxdur (2026-10-20)
Hər şəbəkə ayrı WireGuard interfeysi və UDP portudur (51820, 51821, …). Əvvəllər iptables rejimində firewall yalnız 51820–51900 aralığını açırdı (81 şəbəkə). İndi control-plane `NOVUSGATE-WG` zəncirində hər şəbəkənin portunu özü açır (nft rejimində onsuz da belə idi). **Provayder firewall-u** (məs. Hetzner Cloud Firewall) varsa, orada da UDP aralığını genişləndirin, məsələn 51820–52819 (1000 şəbəkə).
