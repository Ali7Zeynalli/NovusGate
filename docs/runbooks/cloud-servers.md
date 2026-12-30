# Müxtəlif buludlardakı serverlər və Docker konteynerləri: necə qoşulur və necə yoxlanılıb

Məqsəd: Hetzner, Azure və başqa yerlərdəki serverlər bir-birini, sizin kompüteriniz də onların içindəki tətbiqləri VPN ünvanı ilə görsün, internetə port açılmasın.

## Nə harada olanda necə qoşulur

| Vəziyyət | Yol | Tətbiqə hansı ünvanla çatılır |
|---|---|---|
| Bütün server VPN-də olsun | Cihaz yaradın → **Qoşul → Linux → Quraşdırma skriptini yarat**; ya da Center → server → **Join VPN** | serverin VPN ünvanı. Konteynerlərin açdığı portlar (`ports:`) da orada cavab verir |
| Server yox, yalnız bir konteyner VPN-də olsun | Cihaz yaradın → **Qoşul → Docker** | konteynerin öz VPN ünvanı, tətbiqin özünün dinlədiyi port (`ports:` lazım deyil) |
| Konteyner NovusGate-in öz serverindədir | Qoşulma lazım deyil: **Firewall → VPN qaydası → Bu serverdəki konteynerlər** (nftables-də qayda olmadan bağlıdır, iptables-də açıqdır) | hub-ın VPN ünvanı və Docker-in açdığı port |

## Real serverlərdə ilk yoxlama

Köhnə quraşdırmanın hovuzu `10.0.0.0/8`-dir. Buludların özəl şəbəkələri də çox vaxt 10.x-dir, ona görə belə server VPN-ə qoşulanda öz şəbəkəsinin qalan hissəsini (başqa alt şəbəkədəki verilənlər bazasını) itirir. Ona görə əvvəl hovuz dəyişir:

1. Center → **Update** (miqrasiya 035 və 036 özü tətbiq olunur; işləyən hovuza toxunmur).
2. Panel → **Parametrlər → Sistem → VPN ünvan hovuzu**: `100.64.0.0/10`, **Hovuzu saxla**. Mövcud şəbəkələr və cihazların ünvanları dəyişmir, cihazlar köhnə konfiqlə işləməyə davam edir.
3. Buluddakı hər server üçün **eyni cihazın** skriptini yenidən yaradın və serverdə işə salın. Heç nə soruşmamalıdır, VPN ünvanı eyni qalır.
4. Yoxlayın:
   - buluddakı serverdən öz şəbəkəsinin başqa alt şəbəkəsinə: `nc -vz <bazanın 10.x ünvanı> 5432`;
   - bir serverdən digərinə: `ping <VPN ünvanı>`, sonra tətbiqin portu;
   - `sudo reboot`, bir dəqiqədən sonra eyni yoxlama.
5. Bir konteyneri Docker tabı ilə qoşun və başqa cihazdan `curl http://<konteynerin VPN ünvanı>` icra edin.

| Əlamət | Səbəb və nə etməli |
|---|---|
| Skript `STOPPED` yazır (çıxış kodu 40, 41, 42) | Serverdə heç nə dəyişməyib, səbəb altında yazılıb. Kodlar: `docs/deployment.md`, "Yeni node-un qoşulması". Center-də davam etmək üçün düymə çıxır |
| Server VPN-dən sonra öz bazasını görmür | Hovuz hələ 10.x-dir və ya skript `--ignore-routes` ilə davam etdirilib: yuxarıdakı 2-ci və 3-cü addım |
| Docker: `Additional property restart is not allowed` | Docker Compose 2.17-dən köhnədir (`docker compose version`): Docker-i yeniləyin, sonra yaradılmış qovluqda `docker compose up -d` |
| Docker: `mkdir: cannot create directory … File exists` | Mətn bu serverdə artıq icra olunub, heç nə dəyişməyib. Yalnız konfiq üçün **Artıq VPN-dədir** seçimini işlədin |
| Docker: tətbiq cavab vermir | `docker compose exec vpn wg`: "latest handshake" yoxdursa, konfiq köhnədir (**Yeni açar**dan sonra) və ya hub-ın UDP portu bağlıdır |
| Docker: yalnız `vpn` yenidən başlayandan sonra tətbiq şəbəkəsizdir | `docker compose restart` (ikisi birlikdə) |
| Docker: serverdə açılan port internetdən cavab vermir | Cihaz tam tuneldədir: cavab VPN-dən gedir. Cihazda split tunel seçin |
| Hub restartından sonra bir server dərhal görünmür | Gözləyin: VPN-dən istifadə edən server saniyələrə, sakit duran server təxminən 2 dəqiqəyə özü qayıdır (WireGuard-ın öz qaydası), VPN DNS-i 30–40 saniyəyə |
| Hub-dakı konteyner restartdan sonra qalxmır: `cannot assign requested address` | Port hub-ın VPN ünvanında açılıb, Docker isə VPN-dən əvvəl qalxıb. Qayda pəncərəsindəki iki sətirlik əmr (`net.ipv4.ip_nonlocal_bind`) |
| Restartdan sonra yeni şəbəkə və ya qayda firewall-a düşmür (yalnız köhnə versiya, Ubuntu 24.04) | Yeniləyin: control plane SSH portunu indi `ssh.socket`-dən də oxuyur və mühərriki yenidən cəhdlə başladır |

## Yoxlanılıb (2026-12-30)

Bir kompüterdə qurulmuş laboratoriya: hub, öz internet ünvanı və Docker-i olan "Hetzner", NAT arxasında `10.0.0.0/24` + `10.0.1.0/24` alt şəbəkəli "Azure" və noutbuk. Hamısı systemd ilə işləyən Ubuntu 24.04 konteyneridir; WireGuard, Docker (29.1, Compose 2.40), nftables, iptables və control plane realdır.

- **Mövcud quraşdırmanın yolu:** hovuz `10.0.0.0/8` ikən Azure öz bazasını itirir; hovuz dəyişib eyni cihazın skripti bir dəfə işlədiləndə baza qayıdır, VPN ünvanı eynidir, konfiqi dəyişməyən noutbuk ona çatır, server restartından sonra da belədir.
- **Skriptin dayanması:** başqa bağlantı (40), hovuz serverin şəbəkəsini tutur (41), Docker-in `172.17.0.0/16`-sı ilə eyni blok və hub-ın ünvanı onun içində (42). Hər dayanmadan sonra `wg0.conf` və interfeysin ünvanı eyni qalıb. `--replace` köhnəsinin nüsxəsini saxlayıb.
- **Center:** real SSH, `sudo`-lu adi istifadəçi (Azure-un standartı) ilə: dayanma, səbəb, **Replace the old connection**, sonra **Join anyway**.
- **Docker tabı:** yeni tətbiq, öz `docker-compose.yml`-i olan tətbiq, yeni açar, split və tam tunel, konteyner adları (`db`), server restartı (üç konteyner özü qayıdıb), təkrar yapışdırma. Docker 26 ilə də başlama və restart. Fayl Compose 2.17.0 və 2.40.3 ilə oxunur, 2.16.0 ilə oxunmur.
- **Hub-dakı konteynerlər:** hər iki mühərriklə icazə, bloklama, hər iki istiqamət, Docker və hub restartı.
- **Hub restartı:** Ubuntu 24.04-də heç kim SSH ilə girmədən mühərrik başlayır, restartdan sonra yaradılan qayda işləyir. Ölçülən qayıdış vaxtı: işlək server 17 s, VPN DNS-i 36 s, sakit duran server 111 s.

**Yoxlanılmayıb:** real Hetzner və Azure serverləri, buludun öz firewall-u (NSG, Security Group) və daxili DNS-i, ARM serverlər, Podman, rootless Docker.
