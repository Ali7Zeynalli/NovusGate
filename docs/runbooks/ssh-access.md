# SSH giriş idarəsi: parolla giriş, Center-in açarı, hesabın açarları

Skript: `NovusGate Center/scripts/ssh-access.sh` (`check` / `add-key` / `remove-key` / `password-off` / `confirm` / `undo` / `password-on`).
Center: serverin səhifəsi → **SSH access → Open…**.

## Ölçülmüş faktlar (2026-12-24)

| Fakt | Harada ölçülüb | Dizayna təsiri |
|---|---|---|
| sshd bir ayar üçün **ilk** oxuduğu dəyəri saxlayır; `sshd_config` 12-ci sətirdə `Include /etc/ssh/sshd_config.d/*.conf` edir | Debian 12 (OpenSSH 9.2), Ubuntu 22.04 (8.9), Ubuntu 24.04 (9.6) | Faylımız `00-novusgate.conf` — `50-cloud-init.conf`-u üstələyir; `Include`-dan əvvəlki sətir isə bizi üstələyir → qüvvədə olan dəyərlə yoxlanılır, üstələyən sətir göstərilir |
| `sshd -T -C user=<hesab>` qismən spesifikasiya ilə işləyir və `Match User` bloklarını nəzərə alır | eyni | Ayarlar Center-in hesabı üçün oxunur |
| `prohibit-password` `sshd -T`-də `without-password` kimi çıxır | eyni | Skript onu `prohibit-password` kimi göstərir |
| Köhnə `ssh-keygen -lf <fayl>` şərhsiz açara əvvəlki açarın şərhini yazır | Debian 12, Ubuntu 22.04 | Açarlar sətir-sətir oxunur (`ssh-keygen -lf -`) |
| `systemctl reload ssh` açıq sessiyaları kəsmir | Debian 12, real systemd | Açıq sessiya sübut deyil — təsdiq yeni girişlə |
| Reload-dan dərhal sonra sshd bir an qoşulmanı rədd edir (`ECONNREFUSED`) | Debian 12 | Skript reload-dan sonra sshd dinləyənə qədər gözləyir (`ss`); Center cavab verməyən serveri 3 dəfə sınayır |
| "none" sorğusu serverin təklif etdiyi üsulları qaytarır; parol/açar göndərilmir | ssh2 1.17 ↔ real sshd | Parolun bağlandığı kənardan yoxlanılır |
| "none" sorğusu fail2ban sshd jail-də sayılmır (6 sorğu → 0), səhv parol sayılır (1 → 1) | fail2ban 1.0.2 (Debian 12, Ubuntu 24.04), 0.11.2 (Ubuntu 22.04) | Sorğu təhlükəsizdir |
| Rədd edilən açar girişi (ev qovluğunu hamı yaza bilir) sayılmır: 3 cəhddən sonra sayğac artmadı | fail2ban 1.0.2, Debian 12 | — |
| Hesab siyasətlə rədd ediləndə (`AllowUsers`) **hər** qoşulma sayılır, "none" sorğusu da (5 qoşulma → 5, ban) | fail2ban 1.0.2, Debian 12 | Rədd edilən giriş təkrarlanmır; rəddən sonra əlavə qoşulma edilmir (ölçü: 1) |
| Ev qovluğuna qrup-yazma icazəsi (g+w) açarı rədd etdirmir, "hamı yaza bilər" (o+w) etdirir | Debian 12, root, `StrictModes yes` | Xəbərdarlıq yalnız o+w və yad sahib üçün |
| systemd xidmətin son vəziyyət dəyişməsini (start/reload) saxlayır (`StateChangeTimestamp`); `--timestamp=unix` systemd 249-da yoxdur | systemd 249 (Ubuntu 22.04), 252, 255 | Vaxt `TZ=UTC` ilə alınıb `date -d` ilə saniyəyə çevrilir |
| Reload diskdəki **hər** dəyişikliyi qüvvəyə mindirir; oxunmamış `AllowUsers deploy` Center-i çöldə qoydu və geri qaytarma onu düzəldə bilmədi | Debian 12 | Dəyişiklikdən əvvəl "son oxumadan sonra dəyişən fayl" yoxlaması |
| ssh2 1.17.0 `generateKeyPairSync('ed25519')` 3000-dən 7-də açarı 1–2 bayt qısa yazır; cütün heç bir yarısı oxunmur | node 22, ssh2 1.17.0 | `newKeyPair` cütü geri oxuyub yoxlayır, pisini atır |
| Ubuntu 24.04 stendində `ssh.socket` və `ssh.service` ikisi də aktiv idi (stend `systemctl enable ssh` edir); `systemctl reload ssh` işlədi | Ubuntu 24.04, systemd 255 | Skript `ssh.service`-i işlədir |

## Stend nəticələri

**Stend:** real systemd (PID 1) və real OpenSSH olan konteynerlər — Debian 12, Ubuntu 22.04, Ubuntu 24.04; root parolla girir (`PermitRootLogin yes`); fail2ban quraşdırıcının qurduğu kimi (`maxretry = 3`). Center real kodla ayrıca konteynerdə.

**Skript birbaşa serverdə** (taymer 12 saniyəyə qısaldılıb; sistem göstərilməyən sətirlər yalnız Debian 12-də işlədilib):

| Ssenari | Nəticə |
|---|---|
| `password-off`, təsdiq yoxdur | 12 s sonra taymer faylı silir, sshd reload olunur, parol yenə açıqdır, state qovluğu boşdur (üç sistemdə) |
| `password-off` → `confirm` → `confirm` → `password-on` | saxlanılır; ikinci `confirm` exit 11; `password-on` faylı silir (üç sistemdə) |
| `Include`-dan əvvəl `PasswordAuthentication yes` | geri qaytarılır: "another setting is read before it (/etc/ssh/sshd_config:1)" (üç sistemdə) |
| `Include` sətri yoxdur | geri qaytarılır: "does not include …/*.conf" |
| `50-cloud-init.conf` `yes` deyir | `00-novusgate.conf` üstündür → bağlanır; `password-on` → yenə `yes` (üç sistemdə) |
| Hesabın açarı yoxdur / `PubkeyAuthentication no` | imtina, heç nə dəyişmir |
| Parol serverin öz faylı ilə bağlıdır | `check` faylı göstərir; `password-off` exit 10; `password-on` imtina edir |
| sudo istifadəçisi (`deploy`) | `~/.ssh` 700, `authorized_keys` 600, sahib `deploy` |
| Parol bağlı ikən son açarı silmək | imtina |
| Pozuq konfiqurasiya | hər əmr sshd-nin öz xəta mətni ilə dayanır |
| Təsdiq gözləyərkən ikinci `password-off` | imtina ("waits for its confirmation") |
| `undo` | dərhal geri; ikinci `undo` — "Nothing to undo" |
| CRLF-li fayl, seçimli açar, zibil sətir, sonu yeni sətirsiz | siyahı düzgündür; silmə yalnız həmin sətri götürür |
| Son oxumadan sonra dəyişən fayl | `password-off` imtina edir və faylları göstərir (üç sistemdə) |

**Center vasitəsilə** (sistem göstərilməyən sətirlər yalnız Debian 12-də işlədilib):

| Ssenari | Nəticə |
|---|---|
| `check` → `center-key` → `password-off` → kənardan səhv parol → `password-on` | hamısı uğurlu; kənardan parol rədd edilir (üç sistemdə) |
| Server açarı qəbul etmir (ev qovluğu o+w) | giriş bir dəfə sınanır, açar geri çıxarılır, Center parolda qalır |
| `Match Address` Center-in şəbəkəsinə parolu açıq saxlayır | kənardan sorğu `password` görür → geri qaytarılır |
| Dəyişiklik zamanı server hesabı rədd etməyə başlayır | bir rədd, dəyişiklik açıq sessiya ilə geri qaytarılır, fail2ban sayğacı +1 |
| Center yenidən başlayır | açarla girir (seyfdən) |
| sudo istifadəçisi | eyni yol (Ubuntu 24.04) |
| Brauzer | sətir, pəncərə, pəncərənin "?"-i, açara keçid, yanlış mətnin rədd edilməsi, açar əlavə/silmə (adında HTML olan açar mətn kimi göstərilir), bağlama/açma, tarixçə, 390 px, kilid |

## Yoxlanılmayıb

- Real server/VM: real şəbəkə gecikməsi, provayderin `cloud-init` faylları, real firewall ilə birlikdə.
- RHEL ailəsi (`sshd.service`) — skript ad baxımından dəstəkləyir, sınanmayıb (dəstəklənən hostlar Debian/Ubuntu).
- `AuthorizedKeysCommand`, LDAP/SSSD hesabları, `AuthenticationMethods` ilə çoxaddımlı giriş.
- Taymerin 5 dəqiqəlik real müddəti (stenddə 12 s).
- Ubuntu 24.04-ün standart halı: `ssh.service` enable edilməyib, yalnız `ssh.socket` ilə oyanır (stenddə xidmət enable idi).

## İlk real sınaq (vacib olmayan serverdə)

1. Provayderin konsoluna girişiniz olduğuna əmin olun (SSH bağlansa yeganə yol odur).
2. Center → server → **SSH access → Open…** — heç nə dəyişmir. Nəticəni oxuyun.
3. **Switch to a key**. Sonra **Check again**: "How the Center logs in" → "with a key".
4. Öz açarınızı **Add** edin və öz kompüterinizdən açarla girə bildiyinizi yoxlayın.
5. **Turn off**. Logda "From outside, the server now offers: publickey" və "Confirmed" olmalıdır.
6. Öz kompüterinizdən: açarla giriş işləyir, `ssh -o PubkeyAuthentication=no root@server` rədd edilir.

## Əl ilə geri yol (serverdə və ya konsolda)

```bash
systemctl stop novusgate-ssh-access-rollback.timer   # gözləyən taymer varsa
mv /etc/ssh/sshd_config.d/00-novusgate.conf /root/   # Center-in ayarını götür
sshd -t && systemctl reload ssh
```

Silinmiş açar: `~/.ssh/authorized_keys.novusgate.bak` faylın əvvəlki halıdır.
