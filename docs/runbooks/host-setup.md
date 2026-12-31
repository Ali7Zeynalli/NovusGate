# Host quraşdırması: avtomatik yeniləmə, vaxt sinxronu, Docker log limiti

Skript: `NovusGate Center/scripts/host-setup.sh` + `host-setup-run.sh` (`check` / `apply <siyahı>`).
Center: serverin səhifəsi → **Server setup → Open…**; təmiz quraşdırmada quraşdırıcı özü çağırır.

## Ölçülmüş faktlar (2026-12-24)

| Fakt | Harada ölçülüb | Dizayna təsiri |
|---|---|---|
| `apt-get install unattended-upgrades` `20auto-upgrades` faylını özü yaradır, hər iki dəyər `"1"` | Debian 12, Ubuntu 22.04, Ubuntu 24.04 (rəsmi image-lər) | Öz faylımız (`52novusgate-auto-upgrades`) yalnız yekun dəyər hələ sönükdürsə yazılır |
| `apt.conf.d`-də sonra oxunan fayl üstündür (`99…` = `"0"` bizim `52…`-ni üstələyir) | eyni | Təsdiq `apt-config dump`-ın yekun dəyəri ilə aparılır; üstələyən faylın adı xətada göstərilir |
| `APT::Periodic::Enable "0"` bütün periodik işləri söndürür (Docker image-lərində var) | Ubuntu image-ləri | Aşkarlanır; lazım olanda faylımıza `Enable "1"` əlavə olunur |
| Docker log ayarını `SIGHUP` (reload) tətbiq etmir, yalnız restart | Docker 29.10.2 (iç-içə daemon) | `systemctl restart docker` |
| Mövcud konteyner yaradıldığı andakı log ayarını saxlayır; yalnız yenidən yaradılan limiti alır | eyni | NovusGate konteynerləri `compose up -d --force-recreate` ilə yenidən yaradılır; təsdiq hər konteynerin `HostConfig.LogConfig`-indən |
| `dockerd --validate` pozuq JSON-u və naməlum açarı tutur, səhv dəyəri (`max-size: banana`) tutmur | eyni | Yalnız öz sabit dəyərlərimizi yazırıq; mövcud dəyərə toxunmuruq |
| Eyni ayar həm işəsalma parametrində, həm faylda olsa Docker qalxmır; `--validate` bunu yalnız həmin parametrlərlə birlikdə çağırılanda tutur | eyni | Yoxlama işləyən `dockerd`-nin öz parametrləri ilə (`/proc/<pid>/cmdline`) aparılır |
| Limit həqiqətən kəsir: ~80 MB yazan konteyner — limitsiz 86 MB (1 fayl), limitli 29 MB (3 fayl) | eyni | `10m × 3` |
| 36 KB-lıq tək SSH `exec` əmri rədd edilir ("Unable to exec") | ssh2 test serveri | Skript `install.sh`-ın içində deyil, ayrıca fayl kimi yüklənir |

## Stend nəticələri

**apt hissəsi** — real `apt` və `unattended-upgrades`, hər üç sistemdə eyni nəticə (systemd və saat əvəzləyici skriptlərlə):

| Ssenari | Nəticə |
|---|---|
| Heç nə qurulmayıb → `check` | 3 komponent `missing`, hər səbəb ayrıca sətirdə, heç nə dəyişmir, exit 20 |
| `apply updates,time` | paket quraşdırılır, `[STATE] updates=ok time=ok`, exit 0; `unattended-upgrade --dry-run` exit 0 |
| Image-in öz "periodik söndür" faylı (`docker-disable-periodic-update`) | qurulma uğursuz, faylın adı göstərilir; fayl götürüləndən sonra `ok` |
| Sonra oxunan `99local-off` faylı | `check` → `missing`; `apply` → xəta, faylın adı ilə |
| Maskalanmış `apt-daily-upgrade.timer` | xəta: "timer is masked" |
| Saat heç vaxt sinxronlaşmır | xəta, `time=waiting`, UDP 123 göstərişi |
| Reboot gözləyir | `[WARN] A reboot is waiting`, heç nə dəyişmir |

**Docker hissəsi** — real `dockerd` 29.10.2 və real `docker compose` (hər ssenari təzə iç-içə daemon; `systemctl restart docker` əvəzləyicisi `dockerd`-ni həqiqətən dayandırıb qaldırır):

| Ssenari | Nəticə |
|---|---|
| A: limit yoxdur, 3 NovusGate + 1 başqa konteyner | fayl yazılır, Docker 1 dəfə restart, 3 konteyner `max-size 10m / max-file 3` alır və işləyir; başqa konteyner limitsiz qalır və adı çəkilir; ikinci `apply` heç nəyə toxunmur (restart sayı 1) |
| C: `daemon.json`-da başqa ayarlar | birləşdirilir, digər açarlar qalır, köhnə fayl `.novusgate.bak` |
| D: `daemon.json` JSON deyil | rədd edilir, fayl və Docker toxunulmaz |
| E1: Docker `--log-opt max-file=5` ilə işə salınıb | restartdan **əvvəl** rədd edilir (Docker-in öz xətası ilə), fayl yaradılmır |
| E2: Docker yeni faylla qalxmır | köhnə fayl geri qoyulur, Docker yenidən işləyir, konteynerlər toxunulmaz |
| E3: köhnə fayl da pozuqdur | açıq deyilir: "does not start with its old settings either" (Docker dayanmış qalır — fayl bizdən əvvəl pozuq idi) |
| F: limit faylda var, Docker heç vaxt yükləməyib | yenidən yaratma kifayət etmir → restart → limit alınır |
| H: sonradan başqa sürücü (`local`) seçilib | fayl və Docker dəyişmir, yalnız NovusGate konteynerləri yenidən yaradılır |
| I: limit Docker-in işəsalma parametrindədir | `ok` kimi tanınır, heç nə dəyişmir |
| N: təzə server, konteyner yoxdur (quraşdırıcının vəziyyəti) | fayl + restart; sonra yaradılan konteynerlər limiti birbaşa alır |

**Center:** `npm test` 263/263 (44 yeni: 42-si `host-setup*.test.js`, 2-si ümumi skript testləri); 11 qəsdən pozma hər biri ən azı bir testi yıxır. Səhifə real Center + saxta SSH serverlə brauzerdə yoxlanılıb (sətir, pəncərə, hər "?"-ın mətni, uğursuz qurulma və təkrar, tarixçə, 390 px, kilid).

## Real serverdə YOXLANILMAYIB

Stenddə systemd yox idi: real `apt-daily*.timer`, real `timedatectl set-ntp`, real `systemd-timesyncd` sinxronu, real `systemctl restart docker` (WireGuard, firewall qaydaları, Postgres ilə birlikdə), real NovusGate `docker-compose.yml` ilə yenidən yaratma, LXC/OpenVZ konteyneri.

### İlk real sınaq (vacib olmayan serverdə)

1. Center → server → **Server setup → Open…**: üç sətrin vəziyyəti və səbəblər məntiqlidirmi?
2. Əvvəl yalnız **Automatic security updates** və **Time sync** işarələyib **Set up**. Gözlənilən: hər ikisi `✓ set up`. Serverdə: `systemctl list-timers 'apt-daily*'`, `timedatectl` (`System clock synchronized: yes`).
3. Sonra **Docker log limit**. Gözlənilən: panel qısa müddət əlçatmaz, sonra qayıdır; `docker inspect -f '{{json .HostConfig.LogConfig}}' novusgate-control-plane` → `max-size: 10m`.
4. Restartdan sonra yoxlayın: VPN cihazları qoşuludur (`wg show`), panel açılır, Fail2Ban → Qoruma yoxlaması təmizdir, firewall qaydaları yerindədir (nft rejimi: `nft list table inet novusgate`).
5. Bir neçə gün sonra: `/var/log/unattended-upgrades/unattended-upgrades.log` yeniləmələrin gəldiyini göstərir.

## Geri dönüş

- Docker log limiti: `cp -p /etc/docker/daemon.json.novusgate.bak /etc/docker/daemon.json && systemctl restart docker` (əvvəl fayl yox idisə — `daemon.json`-dan `log-opts` blokunu çıxarıb restart). Limit konteynerlərdən yalnız onlar yenidən yaradılanda gedir.
- Avtomatik yeniləmə: `/etc/apt/apt.conf.d/52novusgate-auto-upgrades` faylını götürmək (varsa) və ya `apt-get remove unattended-upgrades`.
- Vaxt: `timedatectl set-ntp false`.
