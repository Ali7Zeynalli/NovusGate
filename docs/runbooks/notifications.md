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
| WireGuard (şəbəkənin interfeysi yoxdur və ya bağlıdır) | 2 ardıcıl yoxlama (1–2 dəqiqə) | 24 saat | var |
| Veb panel (`https://127.0.0.1:3007/` panelin səhifəsini vermir) | 3 ardıcıl yoxlama (2–3 dəqiqə) | 24 saat | var |
| Disk (yer və ya inode) | hədd (85%) | 24 saat | həddən 5% aşağı düşəndə |
| Yaddaş | 5 dəqiqə ardıcıl hədd (90%) | 24 saat | var |
| CPU | 10 dəqiqə ardıcıl hədd (90%) | 24 saat | var |
| Yenidən başlatma | `/var/run/reboot-required` və ya daha yeni nüvə | 7 gün | yox |
| Təhlükəsizlik yeniləmələri | 48 saat ərzində sıfıra düşməyib (avtomatik yeniləmə bir gün ərzində quraşdırır) | 7 gün | yox |

- WireGuard dayananda control plane onu 30 saniyə ərzində özü başladır, alınmasa 1, 2, 4 … 10 dəqiqədən bir təkrar edir. Özü düzələn qısa dayanma bildirilmir. Mesajda səbəb var: `wg-quick`-in dayandığı əmr və onun xətası (jurnalın son 10 sətrindən, yalnız son cəhd, ən çoxu 300 simvol; açar `[key]`, WireGuard-ın tanımadığı sətir `[hidden]` ilə əvəz olunur).
- Veb panel üçün control plane heç nə başlatmır (çökən konteyneri Docker özü qaldırır), mesajda əmr var: `docker restart novusgate-web`. Səbəb üçün: `docker logs novusgate-web`. `another page answers on its port` — 3007 portunu başqa proqram tutub.
- WireGuard və veb panel: hər nasazlıq bildirilir, əvvəlkindən bir neçə dəqiqə sonra olsa da. "Düzəldi" mesajı da eyni sayda ardıcıl uğurlu yoxlamadan sonra gedir. Disk, yaddaş və CPU-da eyni problem 30 dəqiqə ərzində bir dəfə göndərilir (hədd ətrafında sıçrayış).
- Vəziyyət yaddaşda saxlanılır: control plane yenidən başlasa, davam edən problem bir dəfə də bildirilir və 48 saatlıq sayğac sıfırdan başlayır. İlk yoxlama başlanğıcdan 2 dəqiqə sonradır.
- Heç bir kanal mesajı götürmədisə, hər dəqiqə yenidən cəhd edilir. Bir kanal götürübsə, qalanları üçün təkrar yoxdur (xəta paneldə görünür).
- Server tam sönəndə bunların heç biri gəlmir: bunun üçün aşağıdakı kənar izləmə var.

## Kənar izləmə: server və ya VPN tam dayananda

Panel hər dəqiqə kənar xidmətə "işləyirəm" siqnalı göndərir. Siqnal kəsiləndə xəbəri **həmin xidmət** göndərir. Kod: `notify/heartbeat.go`.

| | Healthchecks.io | Uptime Kuma (öz serveriniz) |
|---|---|---|
| Nə yaratmalı | check: Period **1 minute**, Grace Time **5 minutes** | monitor type **Push**, Heartbeat Interval **300** |
| Paneldə yazılan ünvan | Ping URL (`https://hc-ping.com/…`) | Push URL (`https://…/api/push/…?status=up&msg=OK&ping=`) |
| Xəbərin yolu | Integrations: email, Telegram və s. | Notifications |

1. Ünvanı **If the server or the VPN goes down** bölməsinə yazın, açarı qoşun, **Save**, sonra **Send a sign of life now**. Xidmətdə yoxlama "up" olmalıdır.
2. Real sınaq: serverdə `docker compose stop control-plane`. Təxminən 6 dəqiqəyə xəbər gəlməlidir. Sonra `docker compose start control-plane`.

- İzləyən xidmət **başqa** serverdə olmalıdır.
- Siqnal bu hallarda kəsilir: server sönüb, internet yoxdur, control plane və ya baza işləmir, **heç bir** şəbəkənin WireGuard-ı işləmir (paneldə səbəb yazılır).
- Bir neçə şəbəkədən yalnız biri dayanıbsa, siqnal kəsilmir: yoxsa xidmət serveri onsuz da "sönmüş" sayar və server sonra həqiqətən sönəndə xəbər verməzdi. Bu hal üçün `wireguard_down` mesajı var, ona görə ən azı bir kanal da qurun.
- Yalnız veb panel dayananda siqnal kəsilmir (VPN işləyir), bunun üçün `web_down` mesajı var. İnterfeys işləyir, amma UDP portu kənardan bağlıdırsa, bu da görünmür.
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

**WireGuard dayananda (2026-12-28)**, Ubuntu 24.04 konteynerində real systemd, real `wg-quick@wg0` və `wg1` ilə:

- `systemctl stop wg-quick@wg0` → 45 saniyə ərzində özü qalxıb, mesaj yoxdur.
- `wg0.conf` xarab edilib → 78 saniyəyə səbəblə mesaj; `wg1` işlədiyi üçün siqnal davam edib.
- `wg1.conf` də xarab edilib → onun mesajı, siqnal kəsilib, Healthchecks "down" deyib.
- İkisi də düzəldilib → iki "runs again" mesajı və Healthchecks "up".
- Miqrasiya 030: rollback və yenidən tətbiq.

**Veb panel dayananda (2026-12-28)**, eyni stenddə, panelin öz image-i ilə:

- Panel konteyneri dayandırılıb → 3 dəq 25 san-yə `connection refused` ilə mesaj; başladılıb → 3 dəqiqəyə "works again".
- Dərhal sonra səhifə faylı götürülüb → 3 dəqiqəyə yeni mesaj (`it answered 403`): təkrar nasazlıq susdurulmur.
- Bütün müddətdə kənar siqnal davam edib. Miqrasiya 031: rollback və yenidən tətbiq.
- Eyni qayda real WireGuard ilə: `wg0` iki dəfə dalbadal sındırılıb və düzəldilib. Düzələndən 2 dəqiqə sonra "runs again"; dərhal sonra yenə sındırılanda 2 dəqiqəyə yeni mesaj (əvvəl 30 dəqiqəyədək gecikirdi).

**Açarın gizlədilməsi (2026-12-28)**, eyni stenddə, altı şəbəkənin konfiqində altı fərqli xarab açarla (artıq simvol, kəsilmiş, içində yad simvol, səhv yazılmış `PrivatKey=`, adsız sətir, 25 simvol):

- `wg` xarab açarı olduğu kimi yazır: ``Key is not the correct length or format: `…'`` və ya ``Line unrecognized: `…'``. Əvvəlki qayda yalnız 40+ simvolluq bütöv açarı tanıyırdı, kəsilmiş və ya yad simvollu açarı yox.
- O vaxt control plane jurnalın son 5 sətrini oxuyurdu, açarlı sətir isə sondan 6-cıdır. Ona görə məhsulun öz kodu ilə açar heç yerə düşmədi, amma bu, gizlətməni sınamır.
- Gizlətməni sınamaq üçün yalnız stenddə 10 sətir oxunub: gizlətmə olmadan control plane log-unda 6 sətirdən 6-sında açar parçası, gizlətmə ilə 0. Webhook mesajlarının və paneldəki xətaların altısında da əsl səbəb `[key]` / `[hidden]` ilə görünür, açar parçası yoxdur.
- Serverin öz systemd jurnalında açar qalır (`wg-quick` yazır, NovusGate yox; oxumaq üçün root və ya jurnal hüququ lazımdır). Xarab açarı düzəldəndən sonra jurnalı kiməsə göndərməyin.

**Mesajda əsl səbəb (2026-12-29)**, Debian 12, Ubuntu 22.04 və 24.04-də real `wg-quick@wgN` ilə, hər birində 8 nasazlıq (kəsilmiş açar, tanınmayan sətir, tutulmuş port, səhv ünvan, iki cür `PostUp` xətası, olmayan fayl, açılmayan `Endpoint` adı):

- 5 sətirlə 8 növdən 4-ündə səbəb görünmürdü (yalnız "Configuration parsing error" və ya "Try iptables -h").
- Sadəcə 10 sətir kifayət etmədi: başlanğıc addımları 300 simvolu doldurur, səhv ünvanın səbəbi kəsilirdi. Ona görə `wireguard.cause` yalnız alınmayan əmri və xətasını saxlayır: 24 haldan 24-ündə səbəb tamdır.
- Məhsulun öz image-ləri ilə canlı: üç şəbəkə, üç nasazlıq — webhook mesajlarında və paneldə səbəb görünür, açar parçası mesajda və log-da yoxdur.

**Yoxlanılmayıb:** `hc-ping.com` (Healthchecks.io-nun öz serveri); real VPS; real poçt provayderi (Gmail, Microsoft 365), Slack, Discord və Telegram; bir neçə gün işləmə.
