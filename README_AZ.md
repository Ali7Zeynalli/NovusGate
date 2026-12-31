# NovusGate

[![GitHub stars](https://img.shields.io/github/stars/Ali7Zeynalli/NovusGate?style=social)](https://github.com/Ali7Zeynalli/NovusGate/stargazers)
[![Lisenziya](https://img.shields.io/badge/Lisenziya-Apache_2.0-blue.svg)](LICENSE)
[![WireGuard](https://img.shields.io/badge/Protocol-WireGuard-88171A.svg)](https://www.wireguard.com/)
[![VPN Type](https://img.shields.io/badge/VPN%20Tipi-Uzaqdan%20Giri%C5%9F-blue.svg)](#-vpn-tipi)

🚀 **Öz şəxsi VPN şəbəkənizi qurun — SaaS asılılığı və ya ağrılı konfiqurasiyalar olmadan.**

**NovusGate** — **WireGuard®** protokolu üzərində qurulmuş, müasir, tamamilə özünüzün idarə etdiyi (self-hosted) **VPN idarəetmə panelidir**.
Tək bir veb paneldən idarə olunan **Hub-and-Spoke (Mərkəz və Budaq) arxitekturası** ilə serverləri, bulud instansiyalarını və şəxsi cihazları təhlükəsiz şəkildə birləşdirir.

İstər istehsalat (production) infrastrukturunu idarə edin, istərsə də sadəcə şəxsi şəbəkənizə tam sahib olmaq istəyin — **NovusGate sizə aydınlıq, təhlükəsizlik və nəzarət verir**.

![NovusGate Dashboard](web/public/novusgate_banner.png)

> 🇺🇸 **English:** [README.md](./README.md)

---

## ⚠️ Vacib: NovusGate Nədir (və Nə Deyil)

**NovusGate "IP-ni gizlət" və ya "geo-məhdudiyyətləri keç" tipli kommersiya VPN xidməti DEYİL.**

Bu, aşağıdakılar üçün **şəxsi şəbəkə infrastruktur alətidir**:
- ✅ Serverlər arası təhlükəsiz əlaqə
- ✅ Daxili xidmətlərə uzaqdan giriş
- ✅ Paylanmış infrastrukturu birləşdirmək
- ✅ Etibarlı şəxsi şəbəkələr qurmaq

**Trafik yönləndirməsi:**
- **Defolt — Split Tunnel:** yalnız VPN şəbəkələrinə (məs. `10.x.x.x`) gedən trafik tuneldən keçir; adi internet trafikiniz birbaşa öz provayderinizdən gedir.
- **İstəyə görə — Full Tunnel:** paneldə şəbəkə üçün tam tunel seçsəniz (ayrıca bir cihaza öz rejimini də vermək olar), onun cihazlarının bütün internet trafiki sizin serveriniz üzərindən çıxır (DNS də tuneldən keçir).

---

## 🎯 NovusGate Hansı Problemi Həll Edir?

**Ssenari:** Bir yerdə serveriniz var (cloud, ev, ofis), amma:
- ❌ Ona qoşulmaq üçün statik IP-niz yoxdur
- ❌ Serverin portlarını birbaşa internetə açmaq istəmirsiniz
- ❌ NAT/Firewall birbaşa əlaqəni mümkünsüz edir

**NovusGate ilə həll:**

```
┌─────────────────┐     ┌─────────────────┐     ┌─────────────────┐
│   Sizin Server  │     │  NovusGate Hub  │     │ Sizin Kompüter  │
│ (Statik IP yox) │     │   (Cloud VPS)   │     │   (Ev/Ofis)     │
│                 │     │                 │     │                 │
│   10.10.10.3    │────▶│   10.10.10.1    │◀────│   10.10.10.4    │
└─────────────────┘     └─────────────────┘     └─────────────────┘
         │                     ▲                     │
         └──────── Hər ikisi Hub-a qoşulur ─────────┘
```

Hər iki cihaz NovusGate-ə qoşulduqdan sonra:
- ✅ Onlar bir-birini **eyni lokal şəbəkədə** kimi görür
- ✅ Serveriniz `10.10.10.3` olur — həmişə əlçatan
- ✅ Kompüteriniz `10.10.10.4` olur — SSH, RDP və ya istənilən xidmətə qoşula bilər
- ✅ Port yönləndirmə və statik IP lazım deyil
- ✅ NAT və firewall arxasında da işləyir

(Hub şəbəkənin ilk ünvanını götürür, ikinci ünvan ehtiyatda saxlanılır; cihazlar üçüncüdən başlayır.)

**Real nümunə:**
```bash
# Kompüterinizdən (10.10.10.4) serverə qoşulun:
ssh user@10.10.10.3

# Serverdə işləyən veb xidmətə daxil olun:
curl http://10.10.10.3:8080
```

---

## ✨ Niyə NovusGate?

Bu gün mövcud olan şəxsi şəbəkə həllərinin çoxu ya:
- ❌ "Qara qutu" kimi işləyən SaaS həlləridir
- ❌ Böyük miqyasda idarə etmək çətindir
- ❌ Kiçik komandalar üçün həddən artıq mürəkkəbdir
- ❌ Ya da öz serverində qurmaq (self-host) çox ağrılıdır

**NovusGate fərqli olmaq üçün yaradılıb:** rahatlıqdan öncə sahiblik, mürəkkəblikdən öncə sadəlik, mücərrədlikdən öncə şəffaflıq.

Onu siz işlədirsiniz. Siz idarə edirsiniz. Sizin şəbəkəniz — sizin qaydalarınız.

---

## 🚀 Əsas Xüsusiyyətlər

**Şəbəkə və cihazlar**
- **Çoxlu şəbəkə** — hər birinin öz WireGuard interfeysi (wg0, wg1…), subnet-i və UDP portu var; panel interfeysin işləyib-işləmədiyini göstərir və onu yenidən qaldıra bilir.
- **Cihaz (node) idarəsi** — mobil üçün QR kod, desktop üçün `.conf`, Linux üçün bir sətirlik quraşdırma skripti (birdəfəlik, 15 dəqiqəlik token ilə), tək bir Docker konteynerini VPN-ə qoşan hazır fayllar. Giriş müddəti (expiry) qoyula bilər.
- **Tunel rejimi** — split və ya tam, şəbəkə üzrə seçilir; cihaz şəbəkəsinin rejimini izləyir və ya öz rejimini alır.
- **Şəbəkə üzrə klient DNS** — cihazlar hubdan soruşur, hub sizin təyin etdiyiniz DNS serverlərinə ötürür.
- **Şəbəkə səhifəsi** — bir şəbəkənin əsas göstəriciləri, cihazları, giriş və qaydaları, qrup və limitləri, topologiyası.
- Bütün şəbəkələrin **topologiya xəritəsi** və hər cihaz üçün **trafik tarixçəsi**.

**Firewall və nəzarət**
- **VPN qaydaları** — şəbəkələr, node-lar, qruplar və IP-lər arasında icazə/blok, protokol və port ilə, prioritet sırası ilə; **şəbəkə siyasətləri matrisi** kimin kimə çata bildiyini göstərir.
- **Node qrupları** — qaydaları və limitləri bir neçə node-a birlikdə tətbiq etmək üçün.
- **Host firewall** — port açmaq, IP bloklamaq/icazə vermək; idarə portları internetə heç vaxt açılmır: panel (3007) yalnız Admin VPN-dən, API portları (8080, 8443) yalnız VPN şəbəkələrindən, PostgreSQL (5432) yalnız serverin özündən əlçatandır.
- **nftables mühərriki** (istəyə görə, aşağıya baxın) — **Təkmil** tabını açır: servislər, IP qaydaları, port yönləndirmə, **Canlı** (sayğaclar, conntrack) və **Tarixçə** (dəyişiklik tarixçəsi, bərpa). 60 saniyə ərzində təsdiqlənməyən dəyişiklik geri qaytarılır.
- **Limit profilləri** (nftables mühərriki ilə) — sürət limiti, eyni anda bağlantı limiti, vaxt cədvəli və **aylıq trafik kvotası** (blok və ya yavaşlatma, 80%/100% bildirişi).
- **Fail2Ban** — SSH qoruması, jail ayarları, ağ siyahı, əl ilə və daimi ban, ban tarixçəsi, loglar.

**İdarə və təhlükəsizlik**
- **Rollar** — Admin, Operator, İzləyici (viewer) və **fərdi rollar**: hər bölmə üçün gizli / baxa bilər / dəyişə bilər; bütün şəbəkələrdə, seçilmiş şəbəkələrdə və ya yalnız istifadəçinin özünün yaratdığı şəbəkələrdə (limitlə).
- **İki addımlı giriş** — paroldan sonra authenticator proqramından kod (Google Authenticator, Microsoft Authenticator, Authy …), on birdəfəlik ehtiyat kodu, itmiş telefon üçün admin sıfırlaması və onu bütün istifadəçilərdən tələb edən ayar. Parol ən azı 8 simvoldur.
- **Sessiyalar** — giriş 24 saat keçərlidir; aktiv sessiyalara baxmaq və bitirmək olar; səhv parol cəhdləri məhdudlaşdırılır.
- **Audit jurnalı** — API ilə edilən dəyişikliklər və giriş cəhdləri.
- **Daxili kömək** — hər sahədə **?**, hər səhifə və tabda isə onun nə üçün olduğunu, nə etdiyini, qaydalarını və necə işlədildiyini deyən **?**.
- **Server səhifəsi** (yalnız admin, parol yenidən soruşulur) — servislər (docker, fail2ban, WireGuard), host şəbəkəsi, kernel parametrləri (90 saniyə ərzində saxlanmasa geri qayıdır), host adı, saat qurşağı/NTP, paket yeniləmələri və reboot.
- **Ehtiyat nüsxələr** (backup, bir düymə ilə, əl ilə alınır) və Telegram, email və ya webhook ilə **bildirişlər**: cihazlar, banlar və serverin özü (WireGuard, veb panel, disk, yaddaş, CPU, gözləyən yenidən başlatma və təhlükəsizlik yeniləmələri). Server və ya bütün VPN dayananda isə kənar xidmət (Healthchecks.io, Uptime Kuma) xəbər verir: server ona hər dəqiqə siqnal göndərir.
- **Panel iki dildə** (Azərbaycan / English) və **hər sahənin yanında "?"** — sahənin nə olduğunu, kimə lazım olduğunu və dəyişdirəndə nə olacağını izah edir.

**NovusGate Center**
- SSH ilə serverə **quraşdırma, yeniləmə** (ehtiyat nüsxə + xətada avtomatik geri qaytarma), reinstall, uninstall, **Join VPN** (başqa serveri node kimi qoşmaq), veb terminal, server monitorinqi və iş logları.

---

## 📡 VPN Tipi

**NovusGate client əsaslı uzaqdan giriş VPN-dir (Remote Access VPN).**

| VPN Tipi | NovusGate? | Təsvir |
|----------|------------|--------|
| ☁️ Cloud VPN | ⚠️ | AWS/Azure VPN Gateway kimi idarə olunan xidmət deyil; istənilən cloud və ya yerli serverdə qurulur |
| 🔐 IPsec VPN | ❌ | IPsec əvəzinə WireGuard işlədir |
| 🌐 SSL VPN | ❌ | Brauzer əsaslı deyil, WireGuard client lazımdır |
| 💻 **Client əsaslı VPN** | ✅ | WireGuard client proqramı ilə |
| 🏢 Site-to-Site VPN | ⚠️ | Linux serveri node kimi qoşmaqla mümkündür |
| 📡 **Uzaqdan Giriş VPN** | ✅ | Əsas istifadə halı |

- **Protokol:** WireGuard · **Arxitektura:** Hub-and-Spoke · **Tunel:** defolt split, istəyə görə full
- **Client-lər:** mobil (QR), desktop (.conf), Linux (skript), Docker konteynerləri

---

## 👥 NovusGate Kimlər Üçündür?

- **Sistem adminləri** — serverlər və məlumat mərkəzləri arasında təhlükəsiz giriş üçün
- **DevOps mühəndisləri** — infrastrukturu müxtəlif mühitlər arasında birləşdirmək üçün
- **Proqramçılar** — daxili və ya self-hosted platformalar üçün
- **Məxfiliyə önəm verənlər** — öz VPN quruluşuna tam nəzarət üçün

---

## 🧠 Necə İşləyir? (Qısa)

1. **Mərkəzi server (hub)** idarəetmə rolunu oynayır (control plane + panel + PostgreSQL, Docker-də).
2. Öz subnet-i (məs. `10.20.0.0/24`) olan **ayrı şəbəkələr** yaradırsınız.
3. Cihazlar üçün konfiq yaradılır (QR, `.conf`, Linux skripti və ya Docker konteyneri üçün fayllar).
4. WireGuard tunelləri qurulur; trafik hub üzərindən, firewall qaydalarına görə yönləndirilir.

---

## 📂 Sistem Memarlığı

```
+-------------------------------------------------------------+
|                     NovusGate Server (hub)                  |
|  +-------------+  +-------------+  +-------------+          |
|  |  Şəbəkə 1   |  |  Şəbəkə 2   |  |  Şəbəkə N   |          |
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
         | Telefon |   |Noutbuk  |   | Server  |
         +---------+   +---------+   +---------+
```

| Hissə | Qovluq | Təlimatlar |
|-------|--------|-----------|
| **Server (backend)** — Go; WireGuard, firewall, PostgreSQL, REST API | `./server` | [Developer](./server/DEVELOPER_GUIDE_AZ.md) · [User](./server/USER_GUIDE_AZ.md) |
| **Veb panel (frontend)** — React, TypeScript, Tailwind | `./web` | [Developer](./web/DEVELOPER_GUIDE_AZ.md) · [User](./web/USER_GUIDE_AZ.md) |
| **NovusGate Center** — SSH ilə quraşdırma və idarə, Node.js | `./NovusGate Center` | [Developer](./NovusGate%20Center/DEVELOPER_GUIDE_AZ.md) · [User](./NovusGate%20Center/USER_GUIDE_AZ.md) |

Texniki sənədlər: [`docs/`](./docs) (API, data modeli, təhlükəsizlik, deployment, runbook-lar).

---

## ⚡ Tez Başlanğıc

### Tələblər

**Öz kompüterinizdə (Center üçün):**
- Docker və Docker Compose

**Server (hub):**
- **Ubuntu 22.04 və ya daha yeni** (24.04, 26.04 yoxlanılıb) və ya **Debian 12 və ya daha yeni** (13 yoxlanılıb)
- x86_64 və ya aarch64; ən azı 1 GB RAM (2 GB tövsiyə olunur), 3 GB boş disk
- Root və ya parolsuz `sudo` ilə SSH girişi
- İnternetdən açıq olmalı portlar: **22/tcp** (SSH) və **51820/udp** (hər yeni şəbəkə üçün növbəti port: 51821, 51822…). Provayderinizin öz firewall-u varsa, UDP portlarını orada da açın
- 3007 (panel), 5432 (DB), 8080 (API), 8443 portlarını internetə **açmayın** — panel Admin VPN üçündür, API VPN şəbəkələri üçün, verilənlər bazası isə serverin özündə qalır.

Center quraşdırmadan əvvəl serveri yoxlayır (OS versiyası, CPU, RAM, disk, portlar) və uyğun deyilsə dayanır.

---

### Quraşdırma (addım-addım)

#### 1. Repozitoriyanı klonlayın
```bash
git clone https://github.com/Ali7Zeynalli/NovusGate.git
cd NovusGate
```

#### 2. NovusGate Center-i başladın
```bash
cd "NovusGate Center"
docker compose up -d --build
```

#### 3. Center-i açın
Brauzerdə: `http://localhost:3017`

#### 4. Serveri əlavə edin
| Sahə | Təsvir |
|------|--------|
| **Server Name** | İstədiyiniz ad |
| **Host** | Serverin IP ünvanı (məs. `203.0.113.50`) |
| **SSH Port** | Defolt `22` |
| **Username** | `root` və ya parolsuz `sudo`-su olan istifadəçi |
| **Password / Private Key** | SSH parolu və ya PEM açarı (passphrase ilə də olar) |

#### 5. Quraşdırma parametrləri
| Parametr | Təsvir |
|----------|--------|
| **Admin Username** | Panelin ilk admin istifadəçisi (defolt `admin`) |
| **Admin Password** | Boş buraxsanız təsadüfi parol yaradılır |
| **Admin VPN Gateway IP** | Hub-ın admin VPN-dəki ünvanı (defolt `10.99.0.1`, şəbəkə `10.99.0.0/24`) |
| **Server domain** (istəyə bağlı) | Konfiqlərin serveri tapdığı domen (məs. `vpn.example.com`); əvvəlcə A yazısını serverə yönəldin. Boş: server IP-si |
| **Database Name / User / Password** | PostgreSQL üçün; parol boşdursa təsadüfi yaradılır |

Hər sahənin yanındakı **"?"** onun nə etdiyini izah edir.

#### 6. Install
Center: sistemi yeniləyir, Docker, WireGuard və Fail2Ban quraşdırır, NovusGate fayllarını `/opt/NovusGate`-ə yükləyir, gizli açarları (DB parolu, API key, master key) yaradır, konteynerləri qurub başladır və **admin VPN**-i (`wg0`) yaradır.

#### 7. Admin VPN konfiqini götürün
Install bitəndə Center **admin VPN konfiqurasiyasını** göstərir: **📥 Download admin-vpn.conf**. Konfiq serverdə də saxlanılır: `/opt/NovusGate/admin-vpn.conf`.

#### 8. VPN-ə qoşulun
1. WireGuard client-i quraşdırın (Windows, macOS, Linux, Android, iOS).
2. `admin-vpn.conf`-u import edin və aktivləşdirin.
3. Sizin VPN ünvanınız `10.99.0.2` olacaq; `ping 10.99.0.1` cavab verməlidir.

#### 9. Panelə daxil olun
```
https://10.99.0.1:3007
```
(Gateway IP-ni dəyişmisinizsə, o IP-ni yazın.)

- **`https://`** yazın — `http://` işləmir.
- Brauzer sertifikat xəbərdarlığı göstərəcək (panel öz imzalı sertifikat işlədir): **Advanced → Proceed / Davam et**.
- **İstifadəçi adı və parol:** Center-də serveri seçin → **Server Credentials** (istənilən vaxt yenidən baxmaq olar), və ya install log-unun sonunda `ADMIN USER` / `ADMIN PASS`.

🎉 Hazırdır.

#### Panel açılmırsa
| Əlamət | Nə etməli |
|--------|-----------|
| Səhifə açılmır | WireGuard-da "Latest handshake" yoxlayın; `ping 10.99.0.1` |
| Server public IP-si ilə açırsınız və ya başqa VPN şəbəkəsinə qoşulmusunuz | İşləməz: panel yalnız Admin VPN-dən (`wg0`) açılır |
| Parol qəbul olunmur | 15 dəqiqədə 10 səhv cəhddən sonra müvəqqəti blok; gözləyin və parolu Center → Server Credentials-dən götürün |

Serverdə yoxlama:
```bash
docker ps --format '{{.Names}} {{.Status}}'
sudo wg show wg0 | head -12
curl -sk -o /dev/null -w '%{http_code}\n' https://10.99.0.1:3007
```

---

### Quraşdırmadan sonra
- Yeni VPN şəbəkələri yaradın, cihaz əlavə edin (QR, `.conf`, Linux skripti).
- **Parametrlər → İstifadəçilər və rollar**: hər kəsə lazım olan rolu verin (Admin / Operator / İzləyici və ya **Parametrlər → İstifadəçilər və rollar → Rollar**-da yaratdığınız fərdi rol).
- Panelə girən hər kəsə **Admin VPN**-də cihaz lazımdır: panel başqa şəbəkələrdən açılmır.
- Bildirişləri qurun (Telegram, email və ya webhook). Ehtiyat nüsxəni **Parametrlər → Sistem → Ehtiyat nüsxələr → İndi ehtiyat nüsxə al** ilə alın (avtomatik cədvəl yoxdur) və serverdəki `.env` faylının surətini də saxlayın: nüsxənin içində o yoxdur, bərpa üçün isə oradakı master key lazımdır.
- Başqa Linux serveri node kimi qoşmaq üçün: panel → Cihazlar → Qoşul → Linux → Quraşdırma skriptini yarat; sonra Center → **Join VPN** (hub-ın özündə işləmir — orada hub-ın `wg0`-ını əvəz edərdi). Skript əvvəlcə serverə baxır: serverdə artıq VPN bağlantısı varsa və ya VPN serverin öz şəbəkəsinin ünvanlarını götürəcəksə, heç nəyi dəyişmir; davam edib-etməməyə siz qərar verirsiniz.

### nftables firewall mühərriki
Yeni quraşdırmalar **nftables** mühərrikini işlədir. **Limit profilləri, trafik kvotası və Təkmil firewall tabı (port yönləndirmə, Canlı, Tarixçə və s.)** ona ehtiyac duyur və onunla paneldəki hər firewall dəyişikliyi təsdiqinizi gözləyir, təsdiq olunmasa özü geri qayıdır.

Əvvəl quraşdırılmış server hələ **iptables** mühərriki ilə işləyir. NovusGate Center bunu serverin səhifəsində göstərir (**Firewall engine: iptables (older)**) və onu keçirir:
1. Center → **Update** (keçidə lazım olan skriptləri gətirir).
2. Center → **Firewall engine → Switch…** → **Check only** serverin keçə bilib-bilməyəcəyini deyir; heç nə dəyişmir.
3. **Switch to nftables**. Server taymer qurur, keçir və Center SSH ilə yenidən daxil olur. Keçidi yalnız həmin yeni giriş saxlayır; o olmasa server 5 dəqiqə ərzində özü iptables-ə qayıdır.

Başqa Docker konteynerləri olan serverdə: nftables ilə VPN cihazları və bu konteynerlər bir-birinə yalnız qayda icazə verəndə çatır (panel → Firewall → Şəbəkələr arası → **VPN qaydası** → **Bu serverdəki konteynerlər**). Yoxlama onların adını çəkir.

iptables-ə geri qayıdış serverdə edilir və Docker-i yenidən başladır: [`docs/runbooks/p3b2-firewall-cutover.md`](./docs/runbooks/p3b2-firewall-cutover.md), "Geri qayıdış".

### Təhlükəsizlik icmalı
Center → **🛡️ Security overview** hər server üçün nəyin qoruduğunu, nəyin qorumadığını göstərir: firewall (IPv4 və IPv6), Fail2ban, SSH girişi və yeniləmələr. **Check** serverdə heç nə dəyişmir; hər bəndin onu düzəldən yeri açan düyməsi var. Ətraflı: [`NovusGate Center/USER_GUIDE_AZ.md`](./NovusGate%20Center/USER_GUIDE_AZ.md).

### Server quraşdırması
Yeni quraşdırma serverin baxımsız işləməsi üçün lazım olan üç şeyi də qurur: **avtomatik təhlükəsizlik yeniləmələri**, **vaxt sinxronu** və **Docker logları üçün ölçü limiti** (hər konteynerə 10 MB × 3 fayl). Əvvəl quraşdırılmış server üçün: Center → serverin səhifəsi → **Server setup → Open…**. Yoxlama heç nə dəyişmir; **Set up** yalnız işarələdiyinizi qurur. Docker log limiti Docker-i bir dəfə yenidən başladır. Ətraflı: [`NovusGate Center/USER_GUIDE_AZ.md`](./NovusGate%20Center/USER_GUIDE_AZ.md).

### SSH girişi
Center → serverin səhifəsi → **SSH access → Open…** serverin parol qəbul edib-etmədiyini və Center-in hesabının hansı açarları olduğunu göstərir. **Switch to a key** Center-ə öz açarını verir; bundan sonra **Turn off** parolla girişi bağlayır. Dəyişiklik yalnız Center açarı ilə yenidən girə biləndə saxlanılır; əks halda server köhnə ayarları özü geri qoyur. Ətraflı: [`NovusGate Center/USER_GUIDE_AZ.md`](./NovusGate%20Center/USER_GUIDE_AZ.md).

### Yeniləmə
Düzgün sıra:
1. Yeniliyi kompüterinizə çəkin: `git checkout main && git pull`
2. Center-in özünü yenidən qurun: `cd "NovusGate Center" && docker compose up -d --build` (Center-in skriptləri onun image-inin içindədir; köhnə qalıbsa Center səhifədə və Update log-unda xəbərdarlıq göstərir).
3. Center → serveri seçin → **Update**.

Center → **Update**: kodu yeniləyir, `.env`, verilənlər bazası və VPN konfiqləri saxlanılır, əvvəlcə ehtiyat nüsxə alınır (`/var/backups/novusgate/`), uğursuz olsa əvvəlki versiya avtomatik bərpa olunur. Verilənlər bazası miqrasiyaları control plane başlayanda öz-özünə tətbiq olunur. Yeni image-lər köhnə konteynerlər işləyərkən qurulur, panel yalnız dəyişdirilmə anında bir neçə saniyə dayanır. Heç nə dəyişməyibsə Update dayanır ("up to date").

**Köhnə versiyadan yeniləyənlər üçün:** rollar əvvəl yox idi, ona görə mövcud istifadəçilərin hamısı **Admin** olur — yeniləmədən sonra Parametrlər → İstifadəçilər və rollar bölməsində rolları yoxlayın.

---

### NovusGate Center arxada nə edir?
1. **Yoxlama (preflight):** OS, CPU, RAM, disk, portlar.
2. **Paketlər:** `apt-get update`, Docker (get.docker.com), WireGuard, Fail2Ban.
3. **Fayllar:** `/opt/NovusGate`; admin VPN konfiqi `/opt/NovusGate/admin-vpn.conf`.
4. **Təhlükəsizlik:** DB parolu, API key, master key (node açarlarını şifrələyir) yaradılır və `server/deployments/docker/.env`-də yalnız root üçün saxlanılır; SSH üçün Fail2Ban jail-i (3 səhv cəhd = 1 saat ban; əvvəldən quraşdırılmış Fail2Ban öz limitlərini saxlayır); `wg0` admin VPN.
5. **Xidmətlər:** `docker compose up -d` — PostgreSQL, control plane, panel.

---

### Lokal inkişaf / manual işə salma
```bash
cd server/deployments/docker
cp .env.example .env     # ən azı ADMIN_PASSWORD, API_KEY və MASTER_KEY (openssl rand -hex 32) təyin edin
docker compose up -d --build
```
Bu PostgreSQL-i, control plane-i (API, port 8080) və paneli (port 3007) başladır. Panel: `https://localhost:3007`.

> **Qeyd:** tam VPN funksionallığı üçün WireGuard dəstəkli Linux lazımdır. Windows/macOS-da UI və API işləyir, VPN funksiyaları məhdud ola bilər.

Manual production quraşdırması: 👉 **[Server İstifadəçi Təlimatı](./server/USER_GUIDE_AZ.md)**

---

## 🌐 Şəbəkə İdarəsi

| Xüsusiyyət | Təsvir |
|------------|--------|
| **Ayrı subnet-lər** | Hər şəbəkə VPN ünvan hovuzundan avtomatik /24 alır: 100.74.0.0/24, 100.75.0.0/24… (yeni quraşdırmaların hovuzu `100.64.0.0/10`, köhnələrin `10.0.0.0/8`); üst-üstə düşə bilməz |
| **Öz interfeysi** | Avtomatik təyin olunur: wg0, wg1, wg2… |
| **Öz portu** | Hər şəbəkə növbəti boş UDP portunda dinləyir (51820, 51821…) |
| **Klient DNS** | Hubun soruşacağı DNS serverləri (ən çox 3 IPv4); cihazlar DNS kimi hubu işlədir, hub ötürür |

**Şəbəkə yaratmaq:** Panel → **Şəbəkələr** → yeni şəbəkə → ad (CIDR boş qala bilər — server hovuzdan növbəti boş /24-ü verir). İnterfeys və port avtomatik təyin olunur; o portu (UDP) internetə açın.

### Konfiq bir dəfə verilir — qalanını server idarə edir
Cihaz konfiqi bir dəfə yüklənir. Bunlar **heç bir cihazda yeni konfiq tələb etmir**:
- yeni şəbəkə (konfiq bütün ünvan hovuzunu marşrutlayır);
- şəbəkələriniz arasında VPN qaydaları, qruplar, limitlər, kvota, müddət (qərarı yalnız hub verir);
- şəbəkənin DNS serverlərini başqası ilə əvəz etmək (cihazlar DNS kimi hubu işlədir, hub ötürür);
- serverin yeni IP-si — **Parametrlər → Sistem → Server ünvanı (domen)** təyin olunubsa, yalnız DNS yazısı dəyişir.

Yeni konfiq yalnız bu hallarda lazımdır:
- tunel rejimi (split ↔ tam), ünvan hovuzu və ya server domeni dəyişəndə;
- açar yenilənəndə ("Yeni açar");
- split şəbəkəyə DNS serverləri ilk dəfə təyin ediləndə və ya tamam silinəndə;
- icazə qaydasında hovuzdan kənar ünvan aralığı olanda (məs. ofis LAN-ı `192.168.1.0/24`): qaydanın o biri tərəfindəki cihazlara yeni marşrut lazımdır.

Belə hallarda cihaz siyahıda **"Konfiq köhnədir"** göstərir.

---

## 🛡️ Təhlükəsizlik

* Defolt olaraq internetə yalnız SSH və WireGuard açıqdır: panel (3007) **yalnız Admin VPN-dən**, API (8080, 8443) VPN şəbəkələrindən, PostgreSQL (5432) isə yalnız serverin özündən əlçatandır (kənardan: `ssh -L 5432:127.0.0.1:5432 <server>`).
* API açarı brauzerə heç vaxt düşmür: panelin nginx-i onu sorğuya özü əlavə edir.
* Giriş sessiyası 24 saat keçərlidir; səhv parol cəhdləri məhdudlaşdırılır; rollar hər sorğuda yoxlanılır.
* Server səhifəsindəki dəyişikliklər üçün parol **yenidən** soruşulur (5 dəqiqəlik).
* Node private açarları verilənlər bazasında master key ilə şifrələnmiş saxlanılır.
* Hər API dəyişikliyi audit jurnalına yazılır.
* **Fail2Ban** SSH-ı qoruyur (onu Center quraşdırıbsa: 3 səhv cəhd = 1 saat ban).
* Quraşdırmanın sonunda göstərilən giriş məlumatlarını təhlükəsiz yerdə saxlayın.

### Rollar
| Rol | Nə edə bilər |
|-----|--------------|
| **Admin** | Hər şey |
| **Operator** | Şəbəkələr, cihazlar, qruplar və VPN qaydaları; istifadəçilər və host firewall yox |
| **İzləyici** | Yalnız baxış |
| **Fərdi** (Parametrlər → İstifadəçilər və rollar → Rollar) | Hər bölmə üçün Gizli / Baxa bilər / Dəyişə bilər |

Fərdi rolda **hansı şəbəkələrə** aid olduğu da seçilir:
- **bütün şəbəkələr**;
- **yalnız seçilmiş şəbəkələr** — istifadəçi yalnız onları görür və dəyişir, şəbəkə yarada və silə bilmir;
- **yalnız istifadəçinin yaratdığı şəbəkələr** — istifadəçi mövcud şəbəkələrin heç birini görmür, qoyduğunuz limitə qədər özü yaradır və yalnız onları silə bilir. Admin şəbəkə səhifəsində sahibi dəyişə bilər.

Server idarəsi, istifadəçilər və rollar, ehtiyat nüsxələr, tunel və host firewall dəyişiklikləri həmişə yalnız admin-dədir.

---

## 📊 Server Monitorinqi

Əsas paneldə: **CPU** nüvələri və yükü, **RAM** və **disk** istifadəsi, **uptime**; şəbəkə və cihaz statistikaları, cihazların onlayn/oflayn vəziyyəti.

---

## 🔒 Fail2Ban

| Xüsusiyyət | Təsvir |
|------------|--------|
| **Jail statusu və ayarları** | bantime, findtime, maxretry |
| **Ban edilmiş IP-lər** | Hər jail üzrə; bir kliklə ban-dan çıxarma |
| **Əl ilə və daimi ban** | IP-ni əl ilə ban etmək; daimi ban firewall-da saxlanılır |
| **Ağ siyahı** | Heç vaxt ban edilməyəcək IP/CIDR-lər |
| **Tarixçə və loglar** | Ban tarixçəsi, filtr ilə loglar |

Paneldə **Fail2Ban** səhifəsi.

---

## 🔥 Firewall

### Host firewall ("Server qorunması" tabı)
| Xüsusiyyət | Təsvir |
|------------|--------|
| **Açıq portlar** | Serverin portlarını açmaq və bağlamaq |
| **IP blok / icazə** | IP və ya CIDR; idarə portları heç vaxt internetə açılmır |
| **Qorunan portlar** | SSH, WireGuard və idarə portları təsadüfi bağlanmadan qorunur |
| **Export / Reset** | Qaydaları yükləmək, defolta qaytarmaq |
| **Təkmil tabı** | nftables mühərriki ilə (yuxarıya baxın): servislər, IP qaydaları, port yönləndirmə, 60 saniyəlik təsdiq, Canlı (sayğaclar), Tarixçə (dəyişikliklər və bərpa) |

### VPN firewall ("Şəbəkələr arası" tabı)
| Xüsusiyyət | Təsvir |
|------------|--------|
| **Standart təcrid** | Şəbəkələr bir-birini görmür (VLAN kimi), hər iki firewall rejimində; yalnız qayda icazə verəni keçir |
| **Mənbə / hədəf** | Şəbəkə, cihaz, qrup və ya xüsusi IP |
| **İstiqamət** | Bir tərəfli (A → B; B yalnız cavab verir) və ya qarşılıqlı (A ⇄ B) |
| **Protokol və port** | TCP, UDP, ICMP və ya hamısı; port, siyahı və ya aralıq |
| **Prioritet** | Kiçik rəqəm əvvəl; ilk uyğun gələn qayda qərar verir |
| **Siyasət matrisi** | Hansı şəbəkənin hansına çata bildiyini və səbəbini göstərir |
| **Kim kimi görür?** | İki şəbəkə, cihaz və ya qrup seçin — cavab bir cümlə ilə, hər istiqamət üçün səbəb və qayda |
| **Qayda forması** | 5 sual: Kim? → Kimə? → Nəyə? → İstiqamət → Qərar; hazır xidmətlər (Veb, SSH, RDP, SMB, Ping), altda adi dildə nəticə |

```
┌─────────────┐     ┌─────────────────┐     ┌─────────────┐
│ Mənbə Node  │ ──► │   VPN Server    │ ──► │ Hədəf Node  │
│ (10.10.0.3) │     │  VPN qaydaları  │     │ (10.20.0.5) │
└─────────────┘     └─────────────────┘     └─────────────┘
```

Bütün VPN trafiki hub üzərindən keçir; VPN qaydaları hansı trafikin şəbəkələr arasında keçə biləcəyini müəyyən edir.

**Nümunələr:** ofis şəbəkəsinə admin şəbəkəsinə giriş vermək, development-in production-a girişini bağlamaq, yalnız HTTP/HTTPS-ə icazə vermək, qonaq şəbəkəsini izolyasiya etmək.

---

## 📸 Ekran Görüntüləri

### Veb Panel
<div style="display: flex; flex-wrap: wrap; gap: 10px;">
  <img src="web/public/photo/web/0.png" alt="Giriş" title="Giriş" width="45%">
  <img src="web/public/photo/web/1.png" alt="İcmal: server vəziyyəti, şəbəkələr, cihazlar və trafik" title="İcmal: server vəziyyəti, şəbəkələr, cihazlar və trafik" width="45%">
  <img src="web/public/photo/web/2.png" alt="Şəbəkələr: tunel rejimi və interfeys vəziyyəti" title="Şəbəkələr: tunel rejimi və interfeys vəziyyəti" width="45%">
  <img src="web/public/photo/web/3.png" alt="Şəbəkənin cihazları: vəziyyət, trafik, qruplar və kvota" title="Şəbəkənin cihazları: vəziyyət, trafik, qruplar və kvota" width="45%">
  <img src="web/public/photo/web/4.png" alt="Cihaz səhifəsi və trafik tarixçəsi" title="Cihaz səhifəsi və trafik tarixçəsi" width="45%">
  <img src="web/public/photo/web/5.png" alt="Cihazı qoşmaq: konfiqurasiya, QR kod və hər sistem üçün təlimat" title="Cihazı qoşmaq: konfiqurasiya, QR kod və hər sistem üçün təlimat" width="45%">
  <img src="web/public/photo/web/6.png" alt="Şəbəkə səhifəsi: hub, trafik, cihazlar, qaydalar və limitlər" title="Şəbəkə səhifəsi: hub, trafik, cihazlar, qaydalar və limitlər" width="45%">
  <img src="web/public/photo/web/7.png" alt="Cihaz qrupları" title="Cihaz qrupları" width="45%">
  <img src="web/public/photo/web/8.png" alt="Topologiya: kim kimə çata bilər" title="Topologiya: kim kimə çata bilər" width="45%">
  <img src="web/public/photo/web/9.png" alt="Firewall, Şəbəkələr arası: &quot;Kim kimi görür?&quot; və &quot;Şəbəkə siyasətləri&quot;" title="Firewall, Şəbəkələr arası: &quot;Kim kimi görür?&quot; və &quot;Şəbəkə siyasətləri&quot;" width="45%">
  <img src="web/public/photo/web/10.png" alt="Firewall, Server qorunması: açıq portlar və bloklanmış ünvanlar" title="Firewall, Server qorunması: açıq portlar və bloklanmış ünvanlar" width="45%">
  <img src="web/public/photo/web/11.png" alt="Limit profilləri: sürət, qoşulma sayı, vaxt cədvəli və kvota" title="Limit profilləri: sürət, qoşulma sayı, vaxt cədvəli və kvota" width="45%">
  <img src="web/public/photo/web/12.png" alt="Fail2Ban" title="Fail2Ban" width="45%">
  <img src="web/public/photo/web/13.png" alt="Audit jurnalı" title="Audit jurnalı" width="45%">
  <img src="web/public/photo/web/14.png" alt="Server: xidmətlər, şəbəkə, kernel və sistem" title="Server: xidmətlər, şəbəkə, kernel və sistem" width="45%">
  <img src="web/public/photo/web/15.png" alt="Parametrlər, İstifadəçilər və rollar: hesablar və fərdi rollar" title="Parametrlər, İstifadəçilər və rollar: hesablar və fərdi rollar" width="45%">
  <img src="web/public/photo/web/16.png" alt="İki addımlı giriş: QR kodu authenticator proqramı ilə skan edin" title="İki addımlı giriş: QR kodu authenticator proqramı ilə skan edin" width="45%">
  <img src="web/public/photo/web/17.png" alt="Tabın kömək pəncərəsi: nə üçündür, nə edir, qaydalar, necə işlədilir" title="Tabın kömək pəncərəsi: nə üçündür, nə edir, qaydalar, necə işlədilir" width="45%">
</div>

### NovusGate Center
<div style="display: flex; flex-wrap: wrap; gap: 10px;">
  <img src="web/public/photo/installer/0.png" alt="Server əlavə etmək" title="Server əlavə etmək" width="45%">
  <img src="web/public/photo/installer/1.png" alt="Server səhifəsi: əməliyyatlar, konteynerlər, Fail2ban, image və volume-lar" title="Server səhifəsi: əməliyyatlar, konteynerlər, Fail2ban, image və volume-lar" width="45%">
  <img src="web/public/photo/installer/2.png" alt="Quraşdırma: canlı jurnal və gedişat" title="Quraşdırma: canlı jurnal və gedişat" width="45%">
  <img src="web/public/photo/installer/3.png" alt="Quraşdırma parametrləri" title="Quraşdırma parametrləri" width="45%">
  <img src="web/public/photo/installer/4.png" alt="Veb terminal" title="Veb terminal" width="45%">
  <img src="web/public/photo/installer/5.png" alt="Serveri VPN-ə qoşmaq" title="Serveri VPN-ə qoşmaq" width="45%">
</div>

> Şəkillərdə 0.7.0 versiyası demo məlumatla göstərilir. Panel azərbaycanca və qaranlıq rejimdə də işləyir.

---

## 🤝 Töhfə Vermək

Töhfələrinizi gözləyirik ❤️ Xəta hesabatları, yeni funksiya təklifləri və Pull Request-lər yüksək qiymətləndirilir. Töhfə verməzdən əvvəl **Developer təlimatlarını** oxuyun.

---

## ⭐ Layihəyə Dəstək

* ⭐ Repozitoriyaya ulduz verin
* 🐛 Xətalar barədə məlumat verin (Issues)
* 💡 Yeni ideyalar təklif edin
* 📣 Başqaları ilə paylaşın

---

## 🤝 Professional Dəstək / Enterprise Support

> **Quraşdırma çətin gəlir?** Biz kömək edə bilərik!

### Ödənişli xidmətlər
| Xidmət | Təsvir |
|--------|--------|
| 🛠️ **Tam quraşdırma** | NovusGate-in sizin infrastrukturda tam quraşdırılması |
| 🔧 **Server konfiqurasiyası** | Linux, Docker, firewall və təhlükəsizlik |
| 📞 **Texniki dəstək** | Problem həlli və davamlı dəstək |
| 📚 **Təlim** | Komandanız üçün NovusGate təlimi |

> 💰 **Qiymət** işin həcminə və mürəkkəbliyinə görə fərdi hesablanır. Pulsuz konsultasiya üçün əlaqə saxlayın.

### Əlaqə
📧 **Email**: Ali.Z.Zeynalli@gmail.com  
💼 **LinkedIn**: [linkedin.com/in/ali7zeynalli](https://linkedin.com/in/ali7zeynalli)  
📱 **Telefon**: +49 152 2209 4631 (whatsapp)

> 💼 Enterprise müştərilər üçün SLA ilə dəstək mövcuddur.

### 🌍 Dəstək dilləri
| Dil | Language |
|-----|----------|
| 🇦🇿 Azərbaycan | Azerbaijani |
| 🇬🇧 İngilis | English |
| 🇩🇪 Alman | German |
| 🇷🇺 Rus | Russian |
| 🇹🇷 Türk | Turkish |

---

## 📄 Lisenziya

Bu layihə **Apache License 2.0** altında lisenziyalanıb — ətraflı: [LICENSE](LICENSE).

**© 2025 Əli Zeynallı**

Apache 2.0 sizə imkan verir:
- ✅ Proqramı istənilən məqsəd üçün istifadə etmək (kommersiya daxil)
- ✅ Proqramı dəyişdirmək və paylamaq
- ✅ Töhfə edənlərin patent hüquqlarından istifadə etmək

Sizdən tələb olunur:
- 📋 Orijinal müəllif hüququ qeydini saxlamaq
- 📋 LICENSE və NOTICE fayllarını daxil etmək
- 📋 Edilən əhəmiyyətli dəyişiklikləri qeyd etmək
- 📋 Orijinal müəllifə istinad etmək

> 📜 Attribution tələbləri üçün [NOTICE](NOTICE) faylına baxın.

---

**[Ali Zeynalli](https://github.com/Ali7Zeynalli) tərəfindən hazırlanıb**  
*Project NovusGate*
