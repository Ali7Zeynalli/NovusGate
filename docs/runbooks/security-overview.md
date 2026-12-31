# Təhlükəsizlik icmalı: nə yoxlanılır və necə ölçülüb

Skript: `NovusGate Center/scripts/security-check.sh` (yalnız oxuyur, `[FACTS]` sətri ilə bitir). Hökm: `NovusGate Center/lib/security.js`.
Center: **Security overview** → **Check** / **Check all servers**.

## Ölçülmüş faktlar (2026-12-28)

| Fakt | Harada ölçülüb | Dizayna təsiri |
|---|---|---|
| `/var/lib/apt/lists/*Release` faylının vaxtı deponun dərc vaxtıdır, `apt update` vaxtı deyil; `lists/partial` qovluğunun vaxtı isə yeni heç nə olmasa da hər `apt update`-də dəyişir | Ubuntu 24.04; 20 gün geri çəkilən `partial` → `apt update` → 0 gün: üç sistemdə | Siyahının yaşı `partial` qovluğundan oxunur |
| `apt-get -s --with-new-pkgs upgrade` çıxışında təhlükəsizlik mənbəyi mötərizədədir (`Ubuntu:24.04/noble-security`) | Ubuntu 22.04, 24.04 | Yalnız mötərizənin içi oxunur: adında "security" olan paket sayılmır |
| `fail2ban-client get sshd actions` hərəkət olmayanda "No actions for jail sshd" deyir, jail isə işləyir | fail2ban 0.11.2, 1.0.2 | Jail-in işləməsi kifayət sayılmır |
| `fail2ban-client get sshd action <ad> port` standart halda `ssh` qaytarır, nömrə yox | Ubuntu 22.04 | `ssh` = 22; aralıqlar da oxunur |

## Stend nəticələri

**Stend:** real systemd, OpenSSH, fail2ban, iptables və nftables olan konteynerlər — Debian 12, Ubuntu 22.04, Ubuntu 24.04. NovusGate-in özü qurulmayıb: `.env`, qayda faylı, cədvəl və boot unit əl ilə yaradılıb.

| Vəziyyət | `[FACTS]` |
|---|---|
| fail2ban dayandırılıb / jail bağlıdır / hərəkəti silinib / sshd 2222-də də dinləyir | `f2b=stopped` / `jail=off` / `ban=no` / `uncovered=2222` |
| NovusGate yoxdur: firewall yoxdur / öz nft cədvəli / yalnız IPv4 cədvəli və açıq IPv6 | `fw4=off` / `fw4=on` / `fw4=on fw6=off` |
| real ufw açıq / bağlı (Ubuntu 22.04, açıq IPv6 ilə) | `fw4=on fw6=on` / `fw4=off fw6=off` |
| IPv6: ünvan yoxdur və ya şəxsidir (`fd00::/8`) / açıqdır | `fw6=na` / `on` və ya `off` |
| iptables mühərriki: saxlanılmayıb / saxlanılıb / açıq IPv6 | `fwboot=off` / `fwboot=on` / `fw6=off` |
| nft mühərriki: yüklənməyib / boot unit yoxdur / var | `fw4=off` / `fwboot=off` / `fwboot=on` |
| `reboot-required` / daha yeni nüvə / başqa növ nüvə | `reboot=yes` / `yes` / `no` |

Skript 1,2–1,5 saniyə çəkir (Debian 12); dörd serverin birlikdə tam yoxlanması brauzerdə 5 saniyə çəkdi.

**Yoxlanılmayıb:** real server; real NovusGate quraşdırması ilə; firewalld (yalnız əvəzləyici ilə); RHEL ailəsi.

## İlk real sınaq

1. Center → **Security overview → Check all servers**.
2. Hər qırmızı sətri serverdə tutuşdur:
   - Firewall: `nft list chain inet novusgate input` və ya `iptables -S INPUT | head -1`; IPv6 üçün `ip6tables -S INPUT | head -1` və `ip -6 addr show scope global`.
   - Fail2ban: `fail2ban-client status sshd`, `fail2ban-client get sshd actions`.
   - Yeniləmələr: `apt list --upgradable | grep -i security`, `ls /var/run/reboot-required`.
3. **Job logs** kartında `security-check` işinin tam çıxışı var.
