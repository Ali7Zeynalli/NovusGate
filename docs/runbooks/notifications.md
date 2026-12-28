# Bildirişlər: necə qurulur və necə yoxlanılıb

Panel: **Settings → System → Notifications**. Kod: `server/internal/controlplane/notify/` (kanallar və izləyicilər), `hostadmin/health.go` (hostdan oxunanlar).

## Real serverdə ilk yoxlama

1. Serveri yeniləyin (miqrasiya 028 özü tətbiq olunur) və kanalı doldurub **Save** basın.
2. **Send test message.** Xəta varsa, səbəb kanalın altında yazılır. Serverdə: `docker compose logs control-plane | grep "notification not sent"`.
3. Disk xəbərdarlığını yoxlamaq üçün diski doldurmaq lazım deyil: disk həddini indiki istifadədən aşağı qoyun (ən azı 50). Mesaj bir dəqiqə ərzində gəlməlidir. Sonra həddi qaytarın, "back to" mesajı gəlir.

| Əlamət | Səbəb |
|---|---|
| `mail server unreachable ... i/o timeout` | hostinq gedən 25-ci portu bağlayıb: 587 və ya 465 işlədin |
| `login refused: 535` | parol səhvdir; Gmail və Yahoo üçün tətbiq parolu lazımdır |
| `the mail server does not offer STARTTLS` | 465 portu STARTTLS yox, TLS istəyir |
| `webhook answered 400` | format səhv seçilib (Slack / Discord / JSON) |
| `an address of the server itself (localhost) is not allowed` | proqram eyni serverdədirsə, onun VPN ünvanını yazın |

## Nə vaxt mesaj gedir

| Hadisə | Şərt | Təkrar | "Düzəldi" mesajı |
|---|---|---|---|
| Disk (yer və ya inode) | hədd (85%) | 24 saat | həddən 5% aşağı düşəndə |
| Yaddaş | 5 dəqiqə ardıcıl hədd (90%) | 24 saat | var |
| CPU | 10 dəqiqə ardıcıl hədd (90%) | 24 saat | var |
| Yenidən başlatma | `/var/run/reboot-required` və ya daha yeni nüvə | 7 gün | yox |
| Təhlükəsizlik yeniləmələri | 48 saat ərzində sıfıra düşməyib (avtomatik yeniləmə bir gün ərzində quraşdırır) | 7 gün | yox |

- Vəziyyət yaddaşda saxlanılır: control plane yenidən başlasa, davam edən problem bir dəfə də bildirilir və 48 saatlıq sayğac sıfırdan başlayır. İlk yoxlama başlanğıcdan 2 dəqiqə sonradır.
- Heç bir kanal mesajı götürmədisə, hər dəqiqə yenidən cəhd edilir. Bir kanal götürübsə, qalanları üçün təkrar yoxdur (xəta paneldə görünür).
- Server tam sönəndə bunların heç biri gəlmir: bunun üçün aşağıdakı kənar izləmə var.

## Kənar izləmə: server tam sönəndə

Panel hər dəqiqə kənar xidmətə "işləyirəm" siqnalı göndərir. Siqnal kəsiləndə xəbəri **həmin xidmət** göndərir. Kod: `notify/heartbeat.go`.

| | Healthchecks.io | Uptime Kuma (öz serveriniz) |
|---|---|---|
| Nə yaratmalı | check: Period **1 minute**, Grace Time **5 minutes** | monitor type **Push**, Heartbeat Interval **300** |
| Paneldə yazılan ünvan | Ping URL (`https://hc-ping.com/…`) | Push URL (`https://…/api/push/…?status=up&msg=OK&ping=`) |
| Xəbərin yolu | Integrations: email, Telegram və s. | Notifications |

1. Ünvanı **If the whole server goes down** bölməsinə yazın, açarı qoşun, **Save**, sonra **Send a sign of life now**. Xidmətdə yoxlama "up" olmalıdır.
2. Real sınaq: serverdə `docker compose stop control-plane`. Təxminən 6 dəqiqəyə xəbər gəlməlidir. Sonra `docker compose start control-plane`.

- İzləyən xidmət **başqa** serverdə olmalıdır.
- Siqnal bu hallarda kəsilir: server sönüb, internet yoxdur, control plane və ya baza işləmir. WireGuard-ın və ya veb panelin öz nasazlığını tutmur.
- Gözləmə vaxtı yeniləmə və reboot üçündür: qısa olsa, hər yeniləmədə yalançı xəbər gəlir.
- Açarı bağlamazdan əvvəl xidmətdəki yoxlamanı dayandırın.
- `outside monitor does not know this address (404)` — ünvan səhvdir, ya da Kuma-da monitor dayandırılıb.

## Yoxlanılıb (2026-12-28)

**Stend:** panelin öz image-ləri; "server" — `--privileged` Ubuntu 24.04 konteyneri, control plane onun `pid` və şəbəkə namespace-lərində (`nsenter -t 1` real işləyir); mailpit (STARTTLS məcburi, giriş parolu ilə); imzanı yoxlayan webhook qəbuledicisi.

- Brauzerdə: boş kanal, səhv parol (`535`), düz parol, başqa poçt serveri saxlanılmış parolla (rədd), `https://127.0.0.1` (rədd), webhook imzası, yenidən yükləmədən sonra saxlanılanlar, az/en, tünd rejim, 390 px.
- Real disk (ext4) 96%-ə doldurulub → email; boşaldılıb → email və webhook "back to 1%"; `reboot-required` → email.
- Control plane log-unda parol, webhook ünvanı və imza sirri yoxdur.
- Yeniləmə skripti real Debian 12, Ubuntu 22.04, 24.04-də: `apt update`-dən əvvəl `unknown`, sonra 0 / 8 / 6 (`apt list --upgradable` ilə eyni); yeni nüvə və bayraq faylı tanınır.
- Miqrasiya 028: rollback və yenidən tətbiq.
- 22 qəsdən pozmanın hər biri ən azı bir testi yıxır.

**Kənar izləmə (2026-12-28)**, real Healthchecks və Uptime Kuma 1.x konteynerləri ilə (sınaq üçün gözləmə vaxtı 1 dəqiqə və 90 saniyə):

- Control plane dondurulub → Healthchecks 105 saniyə sonra "down", davam edəndən 5 saniyə sonra "up" xəbərini göndərib.
- Baza bağlanıb (control plane işləyir) → siqnal kəsilib, Kuma 69 saniyə sonra "Down", baza qayıdandan 26 saniyə sonra "Up".
- Serverin şəbəkəsi kəsilib → Kuma "Down".
- Paneldə: ünvansız qoşmaq və `https://127.0.0.1` rədd edilir, səhv ünvan 404 göstərir; az/en, tünd rejim, 390 px. Log-da ünvan yoxdur.
- Miqrasiya 029: rollback və yenidən tətbiq. 14 qəsdən pozmanın hamısı tutulur.

**Yoxlanılmayıb:** `hc-ping.com` (Healthchecks.io-nun öz serveri); real VPS; real poçt provayderi (Gmail, Microsoft 365), Slack, Discord və Telegram; bir neçə gün işləmə.
