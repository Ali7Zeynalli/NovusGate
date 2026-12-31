# NovusGate Server - İstifadəçi Təlimatı

## Giriş

**NovusGate Server**, VPN şəbəkənizin onurğa sütunudur. Arxa planda səssizcə işləyərək cihazlarınız arasındakı təhlükəsiz şifrələnmiş tunelləri idarə edir.

## Quraşdırma

*Qeyd: Avtomatik yerləşdirmə üçün **NovusGate Center** istifadə etməyiniz tövsiyə olunur.*

### Docker Yerləşdirməsi (Manual)

Repozitoriyanın öz compose faylını işlədin (`server/deployments/docker/docker-compose.yml`): o, PostgreSQL-i, control plane-i və veb paneli lazımi host icazələri ilə başladır. Özünüz ayrıca compose yazmayın; control plane WireGuard-ı və firewall-u hostda idarə edir, `privileged`, `pid: host` və host şəbəkəsi olmadan işləmir.

Ubuntu 22.04+ və ya Debian 12+ lazımdır. Serverdə root kimi icra edin:

1. **Host alətlərini quraşdırın** (əvvəlcə Docker: https://docs.docker.com/engine/install/):
```bash
apt-get update
apt-get install -y wireguard fail2ban git
```

2. **Kodu götürün** (firewall skripti məhz bu qovluğu gözləyir):
```bash
git clone https://github.com/Ali7Zeynalli/NovusGate.git /opt/NovusGate
cd /opt/NovusGate/server/deployments/docker
```

3. **`.env` yaradın** və bütün `CHANGE_ME` dəyərlərini dəyişin; hər birinin izahı faylın içindədir:
```bash
cp .env.example .env && chmod 600 .env
openssl rand -hex 16   # DB_PASSWORD, API_KEY, JWT_SECRET (hər biri üçün yeni dəyər)
openssl rand -hex 32   # MASTER_KEY
nano .env
```

4. **Admin VPN interfeysini yaradın** (Center bunu özü edir). `/etc/wireguard/wg0.conf` artıq varsa, bu addımı ötürün. Ünvan `ADMIN_CIDR`-in ilk ünvanıdır:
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

5. **Firewall-u qurun, sonra işə salın.** Skript serverin mövcud iptables qaydalarını əvəz edir: SSH və WireGuard açıq qalır, hostun qalan portları internetə bağlanır.
```bash
bash setup-firewall.sh
docker compose up -d --build
```

6. **Paneli ilk dəfə** öz kompüterinizdən SSH tuneli ilə açın (public IP ilə açılmır):
```bash
ssh -L 3007:127.0.0.1:3007 root@SERVERINIZ
```
`https://localhost:3007` ünvanını açın, öz imzalı sertifikatı qəbul edin və `ADMIN_USERNAME` / `ADMIN_PASSWORD` ilə daxil olun.

7. **Öz admin cihazınızı yaradın:** Cihazlar → **Admin VPN** şəbəkəsi → cihaz əlavə edin, konfiqini WireGuard-a idxal edin. Bundan sonra panel `https://10.99.0.1:3007` ünvanındadır (`ADMIN_CIDR`-in ilk ünvanı).

## Konfiqurasiya

### Mühit Dəyişənləri

`server/deployments/docker/.env` faylında yazılır; dəyişiklikdən sonra həmin qovluqda `docker compose up -d` icra edin.

| Dəyişən | Təsvir | Default |
|---------|--------|---------|
| `DB_NAME` / `DB_USER` / `DB_PASSWORD` | PostgreSQL bazası | `novusgate` / `novusgate` / hamıya məlum default: mütləq özünüzünkünü yazın |
| `ADMIN_USERNAME` | İlk admin istifadəçi (yalnız heç bir istifadəçi olmayanda yaradılır) | `admin` |
| `ADMIN_PASSWORD` | Onun parolu | Məcburi |
| `API_KEY` | Hər API sorğusunun daşıdığı açar; panelin nginx-i özü əlavə edir | Hamıya məlum default: mütləq özünüzünkünü yazın |
| `MASTER_KEY` | Cihazların private açarlarını bazada şifrələyir (64 hex simvol). Cihaz yaradandan sonra dəyişməyin və surətini saxlayın | Boş: açarlar şifrələnmədən saxlanılır |
| `WG_SERVER_ENDPOINT` | Müştərilərin qoşulduğu public IP və ya domen | `127.0.0.1`: mütləq özünüzünkünü yazın |
| `ADMIN_CIDR` | Admin VPN subnet-i | `10.99.0.0/24` |
| `FIREWALL_ENGINE` | `iptables`, `shadow` və ya `nft`. Quraşdırıcı `nft` yazır; köhnə server Center → **Firewall engine → Switch…** ilə keçirilir | yazılmayıbsa `iptables` |
| `WG_RECONCILER` | `off`, `shadow` və ya `enforce` (itmiş peer-ləri qaytarır) | `enforce` |
| `LOG_FORMAT` / `LOG_LEVEL` | `json` və ya `text` / `debug`, `info`, `warn`, `error` | `json` / `info` |
| `JWT_SECRET` | Hazırda işlədilmir (girişlər bazadakı sessiyalardır) | – |

### Məlumatların Saxlanması

- **Verilənlər Bazası:** PostgreSQL faylları `server/data/postgres/` qovluğundadır
- **WireGuard Konfiqurasiyaları:** `/etc/wireguard/` qovluğunda
- **Backup:** Parametrlər → Sistem → Ehtiyat nüsxələr → İndi ehtiyat nüsxə al (baza və WireGuard konfiqləri, `/var/backups/novusgate/panel/`). `.env` faylının surətini də saxlayın: nüsxənin içində o yoxdur, bərpa üçün isə `MASTER_KEY` lazımdır. Bərpa addımları: [deployment.md](../docs/deployment.md)

## Şəbəkə Strukturu

NovusGate çoxlu VPN şəbəkələrini dəstəkləyir:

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
│  │ ● Admin Panel   │  │ ● İşçi 1        │                  │
│  │ ● Monitoring    │  │ ● İşçi 2        │                  │
│  └─────────────────┘  │ ● Server        │                  │
│                       └─────────────────┘                  │
│                                                             │
└─────────────────────────────────────────────────────────────┘
```

### Admin Network (wg0)
- **Məqsəd:** Admin panelə təhlükəsiz giriş
- **CIDR:** `10.99.0.0/24` (default)
- **Port:** 51820
- **Xüsusiyyət:** Silinə bilməz

### Əlavə Şəbəkələr (wg1, wg2, ...)
- Dashboard-dan yaradılır
- Hər birinin öz CIDR aralığı və UDP portu var
- VPN qaydası icazə verməyincə şəbəkələr bir-birini görmür
- Panel bu şəbəkələrdən açılmır, yalnız Admin Network-dən açılır

## API Endpoint-ləri

Ən çox işlədilən endpoint-lər. Tam siyahını control plane özü `/api/v1/openapi.json` ünvanında verir; təfərrüatlar [docs/api.md](../docs/api.md) faylındadır.

### Autentifikasiya
| Endpoint | Metod | Təsvir |
|----------|-------|--------|
| `/api/v1/auth/login` | POST | Giriş (24 saat keçərli sessiya token-i qaytarır) |
| `/api/v1/auth/logout` | POST | Çıxış |
| `/api/v1/auth/me` | GET | Daxil olmuş istifadəçi, rolu və icazələri |
| `/api/v1/auth/password` | PUT | Parol dəyiş |

### Şəbəkələr
| Endpoint | Metod | Təsvir |
|----------|-------|--------|
| `/api/v1/networks` | GET | Şəbəkələri siyahıla |
| `/api/v1/networks` | POST | Yeni şəbəkə yarat |
| `/api/v1/networks/{id}` | GET | Şəbəkə detalları |
| `/api/v1/networks/{id}` | DELETE | Şəbəkəni sil |
| `/api/v1/networks/{id}/dns` | PUT | DNS serverlərini təyin et |
| `/api/v1/networks/{id}/tunnel` | PUT | Split və ya tam tunel |
| `/api/v1/networks/{id}/owner` | PUT | Şəbəkəni istifadəçiyə ver |
| `/api/v1/networks/{id}/restart` | POST | WireGuard interfeysini yenidən qaldır |

### Node-lar (Peer-lər)
| Endpoint | Metod | Təsvir |
|----------|-------|--------|
| `/api/v1/networks/{id}/nodes` | GET | Node-ları siyahıla |
| `/api/v1/networks/{id}/servers` | POST | Yeni peer yarat |
| `/api/v1/nodes/{id}` | GET | Node detalları |
| `/api/v1/nodes/{id}` | PUT | Node yenilə |
| `/api/v1/nodes/{id}` | DELETE | Node sil |
| `/api/v1/nodes/{id}/config` | GET | WireGuard konfiqurasiyası |
| `/api/v1/nodes/{id}/qrcode` | GET | QR kod şəkli |
| `/api/v1/nodes/{id}/rotate-key` | POST | Yeni açar (köhnə konfiq işləməz olur) |

### İstifadəçilər və Rollar
| Endpoint | Metod | Təsvir |
|----------|-------|--------|
| `/api/v1/users` | GET | İstifadəçiləri siyahıla |
| `/api/v1/users` | POST | Yeni istifadəçi yarat |
| `/api/v1/users/{id}` | DELETE | İstifadəçi sil |
| `/api/v1/users/{id}/role` | PUT | İstifadəçinin rolunu dəyiş |
| `/api/v1/roles` | GET / POST | Fərdi rolları siyahıla / yarat |
| `/api/v1/roles/{id}` | PUT / DELETE | Fərdi rolu dəyiş / sil |

### Host Firewall
| Endpoint | Metod | Təsvir |
|----------|-------|--------|
| `/api/v1/firewall/host/rules` | GET | Bütün firewall qaydalarını və statusunu al |
| `/api/v1/firewall/host/port/open` | POST | Gələn trafik üçün port aç |
| `/api/v1/firewall/host/port/close` | POST | Açıq portu bağla |
| `/api/v1/firewall/host/ip/block` | POST | IP ünvanı və ya CIDR-i blokla |
| `/api/v1/firewall/host/ip/allow` | POST | IP ünvanı və ya CIDR-ə icazə ver |
| `/api/v1/firewall/host/rules/delete` | POST | Firewall qaydasını sil |
| `/api/v1/firewall/host/reset` | POST | Firewall-u defolt konfiqurasiyaya sıfırla |
| `/api/v1/firewall/host/export` | GET | Firewall qaydalarını export et |

### VPN Firewall (Şəbəkələrarası Qaydalar)
| Endpoint | Metod | Təsvir |
|----------|-------|--------|
| `/api/v1/firewall/vpn/rules` | GET | Bütün VPN firewall qaydalarını siyahıla |
| `/api/v1/firewall/vpn/rules` | POST | Yeni VPN qaydası yarat |
| `/api/v1/firewall/vpn/rules/{id}` | PUT | VPN qaydasını yenilə |
| `/api/v1/firewall/vpn/rules/{id}` | DELETE | VPN qaydasını sil |
| `/api/v1/firewall/vpn/apply` | POST | VPN qaydalarını yenidən tətbiq et |
| `/api/v1/firewall/access-check` | GET | Kim kimi görür və niyə |

### Sağlamlıq
| Endpoint | Metod | Təsvir |
|----------|-------|--------|
| `/health` | GET | Server statusu |

## Node Statusları

| Status | Təsvir | Rəng |
|--------|--------|------|
| `pending` | Konfiqurasiya gözləyir | Sarı |
| `online` | Aktiv bağlantı var | Yaşıl |
| `offline` | Bağlantı yoxdur | Boz |
| `expired` | Vaxtı bitib | Qırmızı |

### Online Aşkarlaması
Server iki üsulla online statusu müəyyən edir:

1. **Trafik Aktivliyi** (~30-45 saniyə)
   - PersistentKeepalive=25 ilə client-lər hər 25 saniyədə data göndərir
   - Son 45 saniyədə trafik varsa = online

2. **Handshake Vaxtı** (~2.5 dəqiqə)
   - WireGuard handshake timestamp-i
   - Son 150 saniyədə handshake varsa = online

## Problemlərin Həlli

### "Müştərilər qoşula bilmir"
- Şəbəkənin **UDP portunun** (51820, 51821, …) provayderin firewall-unda da açıq olduğunu yoxlayın
- `.env`-də `WG_SERVER_ENDPOINT` (və ya Parametrlər → Sistem → Server ünvanı) real public IP və ya domen olmalıdır
- Şəbəkələr səhifəsi: interfeys **İşləyir** olmalıdır; Dayanıbsa, səbəb göstərilir və "Yenidən qaldır" düyməsi yenidən cəhd edir
- Serverdə: `wg show`, `systemctl status 'wg-quick@*'`

### "Server restart loop-da"
- Logları yoxlayın: `docker logs novusgate-control-plane`
- Ən çox rast gəlinən səbəblər:
  - PostgreSQL bağlantı xətası
  - `/etc/wireguard` qovluğuna giriş yoxdur
  - `MASTER_KEY` 64 hex simvol deyil və ya açarların şifrələndiyi açardan fərqlidir
  - `API_KEY`-də hərf, rəqəm və `. _ ~ -` xaricində simvol var

### "API 500 Error"
- Verilənlər bazası bağlantısını yoxlayın
- Server loglarında xəta mesajını axtarın

### "Peer-lər görünmür"
- WireGuard interfeysin UP olduğunu yoxlayın: `ip link show wg0`
- Peer-in WireGuard-a əlavə olunduğunu yoxlayın: `wg show wg0`
- Verilənlər bazasında node-un mövcud olduğunu yoxlayın

### "Network yaradıla bilmir"
- CIDR mövcud şəbəkələrlə üst-üstə düşməməli və ünvan hovuzunun (paneldə **Parametrlər → Sistem**) içində olmalıdır; boş buraxsanız server özü seçir
- WireGuard tools-un quraşdırıldığını yoxlayın: `which wg`

## Logları Görmək

```bash
cd /opt/NovusGate/server/deployments/docker

# Bütün konteynerlərin logları
docker compose logs -f

# Yalnız control-plane
docker logs -f novusgate-control-plane

# WireGuard statusu
wg show

# Şəbəkə interfeyslərini yoxla
ip addr show
```

## Təhlükəsizlik Tövsiyələri

1. **Güclü parollar istifadə edin** - `ADMIN_PASSWORD`, `DB_PASSWORD`, `API_KEY` üçün
2. **Firewall konfiqurasiya edin** - Yalnız lazımi portları açın
3. **VPN arxasında saxlayın** - Admin panel yalnız wg0 üzərindən əlçatan olmalıdır
4. **Müntəzəm yedəkləyin** - Paneldən, üstəlik `.env` faylının surətini
5. **Logları izləyin** - Şübhəli fəaliyyət üçün

## Portlar

| Port | Protokol | Haradan əlçatandır | Təsvir |
|------|----------|--------------------|--------|
| 51820+ | UDP | İnternet | WireGuard (hər şəbəkə üçün bir port) |
| 3007 | TCP | Yalnız Admin VPN | Veb panel (HTTPS) |
| 8080 | TCP | VPN şəbəkələri | REST API |
| 8443 | TCP | VPN şəbəkələri | gRPC (gələcək üçün, hələ heç nə dinləmir) |
| 5432 | TCP | Serverin özü | PostgreSQL |

## Dəstək

- **Developer:** [Ali Zeynalli](https://github.com/Ali7Zeynalli)
- **Problemlər:** GitHub repozitoriyasında issue açın
- **Sənədləşdirmə:** Texniki detallar üçün DEVELOPER_GUIDE_AZ.md-ə baxın
