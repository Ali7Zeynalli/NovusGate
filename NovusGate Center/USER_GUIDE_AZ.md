# NovusGate Center - İstifadəçi Təlimatı

## Giriş

NovusGate Center **öz kompüterinizdə** işləyən veb səhifədir və NovusGate serverlərini SSH ilə idarə edir. NovusGate-i quraşdırır, yeniləyir, yenidən quraşdırır, silir və hər serverin vəziyyətini göstərir. Şəbəkələr, cihazlar və qaydalar burada yox, serverin öz veb panelində idarə olunur.

Center-in interfeysi ingiliscədir, ona görə düymə adları aşağıda ekrandakı kimi yazılıb.

## Sürətli Başlanğıc

### Serverdən nə tələb olunur

| Tələb | Dəyər |
|-------|-------|
| Sistem | Ubuntu 22.04 və ya daha yeni, yaxud Debian 12 və ya daha yeni, systemd ilə |
| Prosessor | x86_64 və ya aarch64 |
| Yaddaş | təxminən 1 GB; 2 GB-dan az olanda panel image-inin yığılması yavaşdır |
| Boş disk | ən azı 3 GB |
| Boş portlar | TCP 3007, 5432, 8080, 8443 və UDP 51820 |
| SSH | `root` və ya parolsuz `sudo`-su olan istifadəçi; parol və ya özəl açar |

Quraşdırma heç nəyi dəyişməzdən əvvəl bunların hamısını yoxlayır və bütün problemləri birdəfəyə göstərir.

Hosting provayderinizin öz firewall-u varsa, orada SSH portuna (TCP) və UDP 51820-yə, əlavə şəbəkələr üçün isə növbəti UDP portlarına (51821, 51822, …) icazə verin. 3007 portunu açmaq lazım deyil: panelə Admin VPN ilə daxil olunur.

### NovusGate Center-i başlatmaq

Kompüterinizdə Docker və Docker Compose olmalıdır. Layihə qovluğunda icra edin:

```bash
cd "NovusGate Center"
docker compose up -d --build
```

`http://localhost:3017` ünvanını açın.

`node server.js` ilə işə salmaq inkişaf üçündür. Bu halda Install, Update və Reinstall işləmir, çünki onlar layihəni Docker-in mount etdiyi qovluqdan oxuyur.

> **3017 portunu başqalarına açmayın.** Aşağıdakı master parol Center-in girişidir və həmin portla serverləriniz arasında yeganə maneədir. Portu başqa kompüterlərə açmayın.

### Master parol

Center serverlərinizin SSH parollarını və özəl açarlarını `NovusGate Center/data/servers.json` faylında saxlayır. Onlar şifrələnmiş saxlanılır, master parol isə onların açarıdır.

- **İlk başlanğıc:** səhifə master parol qoymağı istəyir (ən azı 10 simvol). Köhnə Center-in saxladığı serverlər həmin anda bu parolla şifrələnir.
- **Sonrakı hər başlanğıc:** səhifə onu soruşur. O vaxta qədər serverlər haqqında heç nə göstərilmir və heç bir qoşulma edilmir. Açar yalnız yaddaşda saxlanılır, ona görə Center-in və ya kompüterin yenidən başlaması onu yenidən kilidləyir.
- **O, girişdir.** Center-i yalnız parolu daxil etdiyiniz brauzer işlədə bilər. Başqa brauzer və ya eyni kompüterdəki proqram sizinki açıq olsa belə kilidli Center görür və master parolu özü daxil etməlidir. Brauzeri bağlamaq onu sistemdən çıxarır.
- **🔒 Lock** (aşağıda solda) Center-i dayandırmadan kilidləyir və bütün brauzerləri sistemdən çıxarır. Açıq terminallar bağlanır; artıq gedən işlər davam edir.
- **⏱️ Auto-lock** (aşağıda solda): Center 15 dəqiqə fəaliyyət olmadıqda özü kilidlənir, səhifə bağlı olsa da. Üstünə basıb 5, 15, 30 dəqiqə, 1 saat və ya Never (heç vaxt) seçin. Səhifədə hərəkət, etdiyiniz dəyişiklik və terminalda yazmaq fəaliyyət sayılır; səhifənin öz yenilənməsi sayılmır. Gedən iş (install, update ...) bitənə qədər Center-i açıq saxlayır. Kilid seçdiyiniz vaxtdan 20 saniyəyə qədər gec gələ bilər.
- **🔑 Master password** (aşağıda solda) parolu dəyişir: cari parol, sonra iki dəfə yenisi. Daxil olmuş başqa brauzerlər yeni parolu daxil etməlidir.
- **5 səhv paroldan sonra** növbəti cəhddən əvvəl 30 saniyə gözləyirsiniz.

**Master parol bərpa edilə bilməz.** O heç yerdə saxlanılmır. Unutsanız, kilid ekranında **Forgot it?** basın və `DELETE` yazın: yadda saxlanılmış bütün serverlər və onların iş logları Center-dən silinir, yeni master parol qoyursunuz və serverləri yenidən əlavə edirsiniz. Serverlərin özünə toxunulmur.

Nəyi qoruyur: `data` qovluğunun surəti (ehtiyat nüsxə, layihənin zip-i, oğurlanmış disk) serverlərinizin parollarını vermir. Nəyi qorumur: `data/jobs/` altındakı iş logları açıq mətnlə saxlanılır və quraşdırıcının çap etdiyi parollar orada görünür.

## Server Əlavə Etmək

1. Yan menyuda **+ New Server** düyməsini basın.
2. Formanı doldurun:

| Sahə | Mənası |
|------|--------|
| Server Name | sizin üçün ad, məsələn, "Production VPN" |
| Host (IP Address) | serverin IP ünvanı və ya DNS adı |
| SSH Port | adətən 22 |
| Username | `root` və ya parolsuz `sudo`-su olan istifadəçi |
| Authentication Method | **Password** (parol) və ya **SSH Key** (PEM formatında özəl açar, istəyə bağlı passphrase ilə) |

3. **Add Server** düyməsini basın.

Hər sahənin yanındakı **?** onun nə olduğunu, kimə lazım olduğunu və nəyi dəyişdiyini izah edir.

## Server Səhifəsi

Soldan serveri seçin. Səhifə hər 10 saniyədə yenilənir və bunları göstərir:

- quraşdırma vəziyyəti, konteyner sayı, CPU, işləmə müddəti, disk və yaddaş;
- **Quick Actions**: Terminal, Credentials, Install, Update, Migrate, Reinstall, Join VPN, Uninstall, Remove;
- konteynerlər, Fail2ban (ban edilmiş ünvanlar və ban-ı götürmə), image-lər və volume-lar;
- **History** (son əməliyyatlar) və **Job logs** (hər işin tam çıxışı).

Hər serverdə eyni vaxtda bir uzun iş gedir. Birincisi bitməyənə qədər ikincisi rədd edilir.

### SSH host açarı

Server kim olduğunu SSH host açarı ilə sübut edir. Center serverə ilk qoşulmada açarın barmaq izini yadda saxlayır və **Resources** bölməsində göstərir (`SHA256:...`). Yoxlamaq üçün serverdə bu əmri icra edib müqayisə edin:

```bash
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

Sonrakı hər qoşulma (status, quraşdırma, terminal, loglar) eyni açarı göstərməlidir. Server başqa açar göstərsə, Center parolu və ya açarı göndərməzdən əvvəl dayanır və hər iki barmaq izini göstərir:

- serveri və ya onun sistemini yenidən quraşdırmısınızsa: **Forget host key** düyməsini basın, növbəti qoşulma yeni açarı yadda saxlayacaq;
- quraşdırmamısınızsa: qoşulmayın. Həmin ünvanda başqa maşın cavab verə bilər.

Bu yoxlamadan əvvəl əlavə edilmiş serverlərin açarı növbəti qoşulmada yadda saxlanılır.

## NovusGate-i Quraşdırmaq

1. Serveri seçin və **📦 Install** düyməsini basın.
2. Formanı doldurun:

| Sahə | Default | Mənası |
|------|---------|--------|
| Admin Username | `admin` | veb panelin giriş adı |
| Admin Password | boşdursa yaradılır | veb panelin parolu |
| Admin VPN Gateway IP | `10.99.0.1` | serverin Admin VPN daxilindəki ünvanı |
| Server domain | boş | istəyə bağlı, məsələn, `vpn.example.com`. Cihaz konfiqlərinə domen yazılır, ona görə server yeni IP-yə köçəndə yalnız DNS qeydi dəyişir |
| Database Name | `NovusGate` | PostgreSQL bazası |
| Database User | `NovusGate` | PostgreSQL istifadəçisi |
| Database Password | boşdursa yaradılır | PostgreSQL parolu |

   Öz parolunuzda boşluq, dırnaq, `$`, `#` və tərs çəpərli xətt (backslash) olmamalıdır. Baza dəyərlərində yalnız hərf, rəqəm və `. _ ~ -` olar.

3. **Start Installation 🚀** düyməsini basın və logu izləyin.
4. Sonda admin adını və parolunu, API açarını və VPN konfiqini saxlayın.

NovusGate artıq olan serverdə Install işləmir. Orada **Update** və ya **Reinstall** işlədin.

### Veb paneli açmaq

Panel yalnız Admin VPN daxilində cavab verir:

1. `admin-vpn.conf` faylını yükləyin (quraşdırmadan sonrakı düymə ilə və ya istənilən vaxt **🔑 Credentials** pəncərəsindən).
2. WireGuard tətbiqinə import edin və qoşulun.
3. `https://10.99.0.1:3007` ünvanını açın (gateway IP-ni dəyişmisinizsə, öz ünvanınızı) və özü imzalanmış sertifikatı qəbul edin.

**🔑 Credentials** dəyərləri serverin `.env` faylından oxuyur. Admin parolunu paneldə dəyişsəniz, bu pəncərə yenə ilk parolu göstərir.

## Əməliyyatlar

### 🚀 Update

Serveri layihə qovluğunuzdakı versiyaya gətirir. Baza, istifadəçilər, `.env`, WireGuard açarları və cihazlar qalır.

1. Center faylları müqayisə edir. Heç nə dəyişməyibsə, "No changes detected" yazıb dayanır.
2. `/var/backups/novusgate/update-<vaxt>` qovluğuna ehtiyat nüsxə yazır: `.env` ilə birlikdə kod, WireGuard konfiqləri və bazanın dump-ı. Ən yeni beşi saxlanılır.
3. Köhnə konteynerlər işləyərkən yeni image-lər yığılır; sonra konteynerlər əvəz olunur və miqrasiyalar icra olunur.
4. Serverin sağlamlığını bir dəqiqəyə qədər yoxlayır. Nəsə alınmasa, köhnə kod özü geri qayıdır.

Avtomatik geri qaytarma bazanı yox, kodu bərpa edir. Lazım olsa, dump ehtiyat nüsxə qovluğundadır.

`git pull` etmisinizsə, əvvəlcə Center-in özünü yenidən yığın. Onun qovluğundakı fayllar işləyən nüsxədən yenidirsə, səhifənin yuxarısında əmrlə birlikdə xəbərdarlıq çıxır.

### 🗄️ Migrate

Yalnız baza miqrasiyalarını icra edir. Fayllar və image-lər dəyişmir. Update bunu özü edir.

### 🔄 Reinstall

Quraşdırma xarab olub, amma məlumatlar qalmalıdırsa. Kodu yenidən quraşdırır, bazanı, `.env`-i və `admin-vpn.conf`-u saxlayır. Bu müddətdə panel işləmir. Baza var, `.env` yoxdursa, xəta ilə dayanır, çünki parolu olmadan bazanı açmaq mümkün deyil.

### 🔐 Join VPN

**Başqa** serveri cihaz kimi VPN-inizə qoşur:

1. Veb paneldə cihazı yaradın, sonra **Qoşul → Linux** bölməsində **Quraşdırma skriptini yarat** düyməsini basın. Skript bir dəfə işləyir və 15 dəqiqədən sonra etibarsız olur.
2. Center-də qoşulacaq serveri seçin, **Join VPN** düyməsini basın, skripti dəyişmədən yapışdırın və **Run on server** basın.

Skript əvvəlcə serverə baxır və problem görəndə heç nəyi dəyişmir. Səbəbi pəncərədə oxuyun; düymə ilə eyni skriptlə davam edə bilərsiniz:

- **Replace the old connection**: serverdə artıq VPN bağlantısı var. O, bu NovusGate-ə aiddirsə, ikinci bağlantı lazım deyil: başqa şəbəkəyə çatmaq üçün paneldə VPN qaydası əlavə edin. Köhnə konfiqin nüsxəsi `/etc/wireguard` qovluğunda qalır.
- **Join anyway**: VPN serverin öz şəbəkəsinin ünvanlarını götürər; məsələn, ünvan hovuzu 10.x-dir, server isə Azure, AWS və ya Google Cloud-dadır. Daha yaxşı yol paneldə başqa hovuz seçmək (**Parametrlər → Sistem → VPN ünvan hovuzu**, `100.64.0.0/10`) və yeni skript yaratmaqdır.

Bunu NovusGate serverinin özündə etməyin.

### 🧱 Firewall engine

NovusGate serverin firewall-unu nftables ilə idarə edir. Bu standart olmamışdan əvvəl quraşdırılmış server hələ iptables işlədir; onun səhifəsində **Firewall engine: iptables (older)** və **Switch…** görünür. Panelin limitləri, trafik kvotası və Təkmil firewall tabı yalnız nftables ilə işləyir.

1. Əvvəlcə **Update** edin ki, serverdə cari skriptlər olsun.
2. **Switch… → Check only** serverə baxır və heç nə dəyişmir. Server keçə bilmirsə, bütün səbəbləri bir dəfəyə sadalayır (nftables köhnədir, iptables legacy backend-dədir, control plane işləmir, SSH portu yeni qaydalarda yoxdur ...).
3. **Switch to nftables** eyni yoxlamaları edir, sonra keçir. Təhlükəsizlik toru: server nəyisə dəyişməzdən əvvəl taymer qurur, Center isə sonra SSH ilə yenidən daxil olmalıdır. Keçidi yalnız həmin yeni giriş saxlayır. Yeni firewall SSH-i kəsibsə və ya Center bağlanıbsa, server 5 dəqiqə ərzində özü iptables-ə qayıdır.

Keçid zamanı VPN bağlantıları qalır; control plane bir dəfə yenidən başlayır. Serverdə başqa Docker konteynerləri varsa, yoxlama xəbərdarlıq edir: nftables ilə VPN cihazları və bu konteynerlər bir-birinə yalnız paneldəki qayda icazə verəndə çatır (Firewall → Şəbəkələr arası → **VPN qaydası** → **Bu serverdəki konteynerlər**).

iptables-ə geri qayıdış Center-də yoxdur; serverdə edilir və Docker-i yenidən başladır (`docs/runbooks/p3b2-firewall-cutover.md`).

### 🛡️ Security overview

Bütün serverlər bir səhifədə: hər birini nə qoruyur, nə qorumur. Server siyahısının üstündəki **🛡️ Security overview** ilə və ya serverin səhifəsində **Security → Open…** ilə açılır.

1. **Check all servers** (və ya bir serverdə **Check**) aşağıdakı dörd qrupu soruşur. Serverdə heç nə dəyişmir.
2. Qırmızı sətirlərdən başlayın. **Fix…**, **Switch…**, **Update…** və ya **Terminal…** həmin serverin səhifəsində məsələni düzəldən yeri açır; həmin yer öz xəbərdarlıqlarını göstərir və dəyişməzdən əvvəl soruşur.
3. Yenidən **Check** edin.

| Qrup | Nə yoxlanılır |
|---|---|
| **Firewall** | IPv4 üçün və (serverin açıq ünvanı varsa) IPv6 üçün yüklənibmi; yenidən başlatmadan sonra qayıdırmı; hansı mühərrikdir. iptables mühərriki IPv6-da yalnız NovusGate-in portlarını bağlayır; nftables hər ikisini süzür. |
| **Fail2ban** | İşləyirmi, SSH jail-i həqiqətən ban edirmi və SSH-ın dinlədiyi hər portda; yenidən başlatmadan sonra işə düşürmü. |
| **SSH** | Parolla giriş, root girişi və Center-in özünün necə girdiyi. |
| **Updates** | Təhlükəsizlik yeniləmələri özü qurulurmu, neçəsi gözləyir, yenidən başlatma gözləyirmi, saat düzgün saxlanılırmı. |

Qırmızı (**not protected**) — qoruma yoxdur; sarı (**attention**) — nəsə edilməlidir; mavi (**note**) — bilmək yaxşıdır. Qaydasında olanlar **Show what is fine** altında yığılıb.

Bilməli olduğunuz:

- Səhifə sonuncu yoxlamanı və onun vaxtını göstərir, serverləri özü soruşmur. Quraşdırma, yeniləmə, silmə və ya firewall keçidindən sonra serverin dəyişdiyini yazır.
- **SSH access** və ya **Server setup**-da edilən dəyişiklik burada dərhal görünür.
- Gözləyən yeniləmələrdə "None" serverin sonuncu baxışda bildiyidir. Baxış bir həftə və daha əvvəl olubsa, səhifə bunu yazır.
- Serverin özünü əhatə edir. Panelin istifadəçiləri, onların iki addımlı girişi və VPN qaydalarınız paneldədir.
- NovusGate olmayan server də (yalnız VPN-ə qoşulmuş) yoxlanıla bilər; orada çatışmayan onun terminalında qurulur, sətir əmri göstərir.

### 🧩 Server setup

Serverin aylarla baxımsız işləməsi üçün lazım olan üç şey. Yeni quraşdırma bunları özü qurur. Əvvəl quraşdırılmış serverin səhifəsində **Server setup** sətri son yoxlamanın nəticəsini (məsələn **2 of 3 set up**) və **Open…** düyməsini göstərir.

| | Nədir | Qurulanda nə olur |
|---|---|---|
| **Automatic security updates** | Sistem öz təhlükəsizlik yeniləmələrini hər gün özü quraşdırır (`unattended-upgrades`). | Paket quraşdırılır və işə salınır. Docker bu yolla yenilənmir. Avtomatik reboot açılmır: reboot tələb edən yeniləmə sizi gözləyir və yoxlama bunu deyir. |
| **Time sync** | Vaxt xidməti saatı düz saxlayır. Panelin iki addımlı giriş kodları və giriş sessiyaları ondan asılıdır. | Quraşdırılmış vaxt xidməti işə salınır (yoxdursa `systemd-timesyncd` quraşdırılır) və saat həqiqətən sinxronlaşana qədər bir dəqiqəyədək gözlənilir. Çıxan UDP 123 portu lazımdır. |
| **Docker log limit** | Hər konteyner üçün ən çoxu 10 MB-lıq 3 log faylı — loglar diski doldura bilmir. | Limit `/etc/docker/daemon.json`-a yazılır (başqa ayarlar qalır; köhnə fayl `daemon.json.novusgate.bak` kimi saxlanılır), **Docker bir dəfə yenidən başlayır** və NovusGate konteynerləri yenidən yaradılır. Köhnə logları onlarla birlikdə gedir. |

1. **Open…** serverdən hər birinin vəziyyətini soruşur. Heç nə dəyişmir.
2. İstədiyinizi işarələyin və **Set up** basın. Yalnız çatışmayana toxunulur və hər biri sonra serverdə yoxlanılır. Log hər addımı və hər səbəbi göstərir.

Bilməli olduğunuz:

- Yalnız Docker log limiti nəyisə kəsir: serverdəki bütün konteynerlər bir dəfə yenidən başlayır və panel qısa müddət əlçatmaz olur. Docker yeni ayarlarla qalxmasa, köhnə fayl geri qoyulur.
- Serverdəki başqa konteynerlər yenidən yaradılana qədər limitsiz loglarını saxlayır; yoxlama onların adını çəkir.
- Öz ayarlarınız üstündür: seçdiyiniz log limiti, başqa log sürücüsü və ya başqa vaxt xidməti olduğu kimi qalır. `/etc/apt/apt.conf.d/`-dəki öz faylınız yeniləmələri söndürürsə, **Set up** uğursuz olur və faylın adını deyir.
- Konteynerdə (LXC, OpenVZ) saat host-a məxsusdur; vaxt sinxronu onda **not possible here** kimi göstərilir.
- **Uninstall** üçünə də toxunmur.

### 🔐 SSH access

Serverə SSH ilə necə girilir: təxmin edilə bilən parollarla, yoxsa yalnız açarlarla. Serverin səhifəsində **SSH access** sətri son yoxlamanın nəticəsini (məsələn **passwords allowed · Center: password**) və **Open…** düyməsini göstərir.

| | Nədir | Nə edə bilərsiniz |
|---|---|---|
| **How the Center logs in** | Center serverə saxlanılmış parolla, yoxsa açarla girir. | **Switch to a key**: Center özünə açar yaradır, onu hesabın açarlarına əlavə edir, yalnız həmin açarla bir dəfə də girir və bundan sonra onu işlədir. Gizli yarısı Center-in seyfində, parollar kimi şifrələnmiş saxlanılır. Server açarı qəbul etməsə, açar geri çıxarılır. |
| **Password login** | Server hesabın parolunu yazanı içəri buraxırmı. | **Turn off** `/etc/ssh/sshd_config.d/00-novusgate.conf` faylını yazır; **Allow again** onu silir. |
| **root login** | Parolla, yalnız açarla, yoxsa ümumiyyətlə yox. | Yalnız göstərilir. Parolla giriş bağlı olanda root yalnız açarla girir. |
| **Keys of the account** | Center-in işlətdiyi hesab kimi girə bilən açıq açarlar (`authorized_keys`). | Açıq açar **Add** edilir (bir sətir, məsələn `ssh-ed25519 AAAA... ad`); **Remove** ilə çıxarılır. |

İşləyən sıra:

1. **Open…** ayarları və açarları oxuyur və serverdən kənardan hansı giriş üsullarını təklif etdiyini soruşur. Heç nə dəyişmir.
2. **Switch to a key**.
3. Girməli olan hər kəsin açarını əlavə edin.
4. Parolla girişi **Turn off** edin.

**Turn off** nə edir:

- Server əvvəlcə taymer qurur: təsdiq gəlməsə, köhnə ayarları 5 dəqiqə ərzində özü geri qoyur — Center əlçatmaz olsa da.
- Ayar faylı yazılır və SSH xidməti onu oxuyur. Açıq sessiyalar qalır.
- Center açarı ilə **yenidən** girir və serverdən hələ hansı giriş üsullarını təklif etdiyini soruşur. Dəyişiklik yalnız bu giriş alınanda və parol artıq təklif olunmayanda saxlanılır. Əks halda köhnə ayarlar qayıdır.

Bilməli olduğunuz:

- Bundan sonra serverin **hər hesabına** açar lazımdır: bu gün parolla girən artıq girə bilməyəcək. Provayderinizin konsolu parolu yenə qəbul edir.
- Center öz girdiyi açarı heç vaxt silmir; parolla giriş bağlı olanda hesabın son açarı da silinmir. **Remove**-dan sonra faylın əvvəlki halı yanında saxlanılır (`authorized_keys.novusgate.bak`).
- Öz ayarlarınız üstündür. Öz konfiqurasiyanızın bağladığı parol girişinə toxunulmur. Sizin sətiriniz Center-in faylından əvvəl oxunursa, **Turn off** hər şeyi geri qoyur və həmin sətri göstərir.
- SSH ayarları SSH xidmətinin son oxumasından sonra dəyişibsə (kimsə redaktə edib, yenidən yükləməyib), **Turn off** və **Allow again** imtina edir və faylları göstərir: yenidən yükləmə o dəyişiklikləri də qüvvəyə mindirərdi. Əvvəlcə SSH xidmətini özünüz yenidən yükləyin (`systemctl reload ssh`), hələ də girə bildiyinizə əmin olun, sonra təkrar cəhd edin.
- Serverin rədd etdiyi giriş bir dəfə sınanır, təkrar-təkrar yox: təkrarlanan rədlər Center-in kompüterini serverin Fail2ban-ında ban etdirir.
- Öz konfiqurasiyanızda açıq olan keyboard-interactive girişinə toxunulmur; pəncərə bunu deyir.
- **Uninstall** SSH ayarlarına və açarlara toxunmur.

### 🗑️ Uninstall

> **Bunu geri qaytarmaq olmur.** Məlumatlar lazım ola bilərsə, əvvəlcə ehtiyat nüsxə yükləyin.

`/opt/NovusGate`-i baza ilə birlikdə, NovusGate-in konteynerlərini, image-lərini və volume-larını, WireGuard interfeyslərini, yaratdığı firewall və Fail2ban fayllarını silir. Bundan sonra serverin daxil olan trafiki **hamıya açıqdır**: öz firewall-unuzu qurun.

Başqa konteynerlərə, başqa WireGuard interfeyslərinə, `/var/backups/novusgate`-ə və server quraşdırmasına (avtomatik təhlükəsizlik yeniləmələri, vaxt xidməti, Docker log limiti) toxunmur.

### ❌ Remove

Serveri iş logları ilə birlikdə Center-in siyahısından çıxarır. Serverin özündə heç nə dəyişmir.

## Docker Alətləri

| Düymə | Əməliyyat |
|-------|-----------|
| ▶ | konteyneri başlat |
| ⏹ | konteyneri dayandır |
| 🔄 | konteyneri yenidən başlat |
| 📋 | canlı log |
| 🗑️ | konteyneri sil |

> **🧹 Prune bütün serverə təsir edir.** Heç bir konteynerin işlətmədiyi bütün image-ləri, o cümlədən başqa layihələrinizin image-lərini silir. Image və volume siyahıları da yalnız NovusGate-i yox, serverdəki hər şeyi göstərir.

## Terminal və İş Logları

- **💻 Terminal** brauzerdə SSH sessiyası açır.
- **🧾 Job logs** hər işin tam çıxışını kompüterinizdə `NovusGate Center/data/jobs/` qovluğunda saxlayır. Bu fayllar maskalanmır: quraşdırma logunda parollar və açarlar var. Yalnız serveri siyahıdan çıxaranda silinirlər.

## Problemlərin Həlli

| Problem | Nə etməli |
|---------|-----------|
| Center qoşula bilmir | ünvanı, SSH portunu, serverin və ya provayderin firewall-unu yoxlayın |
| "The server refused the SSH login" | yadda saxlanılmış istifadəçi, parol və ya açar qəbul edilmir. Center bu server üçün avtomatik yenilənməni dayandırır: hər cəhd uğursuz girişdir və 3 cəhddən sonra serverin Fail2Ban-ı kompüterinizi ban edir. Serveri silib düzgün parolla yenidən əlavə edin; ban edilmisinizsə, gözləyin və ya paneldə ünvanınızı ban-dan çıxarın (**Fail2Ban → Ban edilmiş IP-lər**). Root girişi bağlıdırsa, parolsuz `sudo`-su olan istifadəçi işlədin |
| Səhifə master parol soruşur | ilk başlanğıcda parol qoyun, sonrakı hər başlanğıcda onu daxil edin (bax: **Master parol**) |
| "Wrong master password" və parolu xatırlamırsınız | kilid ekranında **Forgot it?**: yadda saxlanılmış serverlər silinir və yenidən başlayırsınız. Parol bərpa edilə bilməz |
| "The SSH host key of ... changed" | server yadda saxlanılandan başqa açar göstərir. Serveri yenidən quraşdırmısınızsa **Forget host key** basın; əks halda qoşulmayın (yuxarıda **SSH host açarı**) |
| `sudo: a password is required` | istifadəçiyə sudoers-də `NOPASSWD` lazımdır |
| Quraşdırma yoxlamalarda dayanır | log nəyin çatmadığını göstərir (sistem versiyası, yaddaş, disk, tutulmuş portlar). Heç nə dəyişdirilməyib |
| "Already installed" | **Update** və ya **Reinstall** işlədin |
| İş rədd edilir | bu serverdə başqa iş hələ gedir |
| Update geri qaytarıldı | iş logunu açın: səbəb geri qaytarma mesajından yuxarıdadır |
| VPN qoşulur, panel açılmır | ictimai IP-ni yox, `https://10.99.0.1:3007` ünvanını açın; `web` konteynerinin işlədiyini yoxlayın |
| VPN qoşulmur | provayderin firewall-unda UDP 51820-yə icazə verin; konfiqdəki server IP-sini və ya domeni yoxlayın |

Center olmadan, SSH ilə:

```bash
ssh root@server-ip-unvani
cd /opt/NovusGate/server/deployments/docker
docker compose ps
docker compose logs -f control-plane
```

## Təhlükəsizlik Siyahısı

1. Center-i öz kompüterinizdə saxlayın və 3017 portunu xaricə açmayın. `npm start` ilə o yalnız bu kompüterdə dinləyir. Docker ilə `docker-compose.yml`-də portu `"127.0.0.1:3017:3017"` kimi yazın, əks halda şəbəkənizdəki başqa kompüterlər onu aça bilər. O yalnız `localhost` adına cavab verir; başqa ad `CENTER_HOSTS`-da göstərilməlidir.
2. Başqa yerdə işlətmədiyiniz master parol seçin, kompüterdən uzaqlaşanda **🔒 Lock** basın və **Auto-lock**-u açıq saxlayın.
3. `NovusGate Center/data/` qovluğunu qoruyun: oradakı SSH məlumatları şifrələnib, iş logları isə yox.
4. Server əlavə etdikdən sonra onun səhifəsindəki SSH host açarını serverdəki `ssh-keygen -lf` nəticəsi ilə müqayisə edin. Yenidən quraşdırmadığınız server üçün **Forget host key** düyməsini heç vaxt basmayın.
5. `admin-vpn.conf` faylını təhlükəsiz saxlayın. O, panelə yol açır.
6. Quraşdırmadan sonra admin parolunu paneldə dəyişin.
7. Böyük dəyişikliklərdən əvvəl paneldən ehtiyat nüsxə yükləyin (**Parametrlər → Sistem → Ehtiyat nüsxələr**) və `.env`-in nüsxəsini də onunla saxlayın.

## Dəstək

- **Developer:** [Ali Zeynalli](https://github.com/Ali7Zeynalli)
- **Veb panel:** [web/USER_GUIDE_AZ.md](../web/USER_GUIDE_AZ.md)
- **Texniki detallar:** [DEVELOPER_GUIDE_AZ.md](DEVELOPER_GUIDE_AZ.md)
