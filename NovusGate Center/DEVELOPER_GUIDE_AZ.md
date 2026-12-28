# NovusGate Center - Developer Təlimatı

## İcmal

**NovusGate Center** operatorun kompüterində işləyən kiçik Node.js tətbiqidir və NovusGate serverlərini SSH ilə idarə edir. Layihə qovluğundan `server/` və `web/`-i arxivləyir, serverə yükləyir, orada bash skripti icra edir və çıxışı brauzerə axıdır.

| Hissə | Texnologiya |
|-------|-------------|
| Backend | Node.js 20, Express 4 |
| Brauzer səhifəsi | bir statik fayl: HTML, CSS və sadə JavaScript |
| SSH və SFTP | `ssh2` |
| Terminal | Socket.IO və xterm.js |
| Axın | Server-Sent Events (SSE) |
| Testlər | Node-un daxili test aləti |

## Fayl Strukturu

```
NovusGate Center/
├── server.js              # Express marşrutları, Socket.IO terminalı
├── lib/
│   ├── archive.js         # server/ və web/-i arxivləyir (tar)
│   ├── autolock.js        # fəaliyyət olmadıqda Center-i kilidləyir
│   ├── hostsetup.js       # Server setup: skriptin [STATE] sətrini oxuyur, istənilən komponentləri yoxlayır
│   ├── session.js         # giriş: master parolu daxil etmiş brauzerin sessiyası
│   ├── hostkey.js         # SSH host açarı: ilk qoşulmada yadda saxlanılır, sonra yoxlanılır
│   ├── joblog.js          # hər işin tam çıxışı, data/jobs/
│   ├── jobs.js            # hər serverdə bir uzun iş
│   ├── join.js            # Join VPN: panelin skriptini yoxlayır və icra edir
│   ├── origin.js          # eyni origin yoxlaması
│   ├── run.js             # skripti SSH ilə icra edir, çıxış kodunu izah edir
│   ├── scripts.js         # scripts/*.sh-i yükləyir və @@NAME@@ yerlərini doldurur
│   ├── security.js        # Security overview: skriptin [FACTS] sətrini oxuyur, üç yoxlamanın nəticəsini qiymətləndirir
│   ├── selfcheck.js       # işləyən nüsxə öz qovluğundan köhnədirmi?
│   ├── sse.js             # SSE köməkçiləri
│   ├── ssh.js             # qoşulma konfiqi, host açarı yoxlaması, root olmayan istifadəçi üçün sudo, serverdən giriş üsullarını soruşma
│   ├── sshaccess.js       # SSH access: skriptin [KEY] və [STATE] sətirlərini oxuyur, Center-in öz açarını yaradır, sorğuları yoxlayır
│   ├── store.js           # data/servers.json; setup / locked / unlocked halları
│   ├── validate.js        # quraşdırma forması, Docker və Fail2ban adları
│   └── vault.js           # master parol: scrypt açar, SSH sirləri üçün AES-256-GCM
├── modules/
│   ├── fail2ban.js        # Fail2ban marşrutları
│   └── log_service.js     # konteynerin canlı logu
├── scripts/               # serverdə işləyən bash
├── public/index.html      # bütün səhifə
├── test/                  # *.test.js
├── data/                  # işləyərkən yaranır, git-də yoxdur
│   ├── servers.json       # vault qeydi, şifrələnmiş SSH məlumatları və host açarı barmaq izləri ilə serverlər
│   └── jobs/<server>/     # iş logları (maskasız)
├── Dockerfile
└── docker-compose.yml     # ../-i /project_root kimi və ./data-nı mount edir
```

## İşə Salmaq

```bash
cd "NovusGate Center"
docker compose up -d --build   # http://localhost:3017
```

Səhifə üzərində iş və ya testlər üçün:

```bash
npm install
npm start
npm test
```

`npm start` ilə Center `server/` və `web/` qovluqlarını özündən bir üst qovluqdan, yəni layihənin checkout-undan götürür; konteynerdə isə compose-un mount etdiyi `/project_root`-dan (`lib/projectRoot.js`: ikisindən hansında həm `server/`, həm `web/` varsa, birincisi). Kompüterdə `tar` olmalıdır; Windows-da Git Bash-in GNU tar-ı da işləyir.

Image-də Center-in öz fayllarının nüsxəsi var, `server/` və `web/` isə mount olunmuş layihə qovluğundan canlı oxunur. **Center-in özünü dəyişəndən sonra onu yenidən yığın.** `lib/selfcheck.js` iki nüsxəni müqayisə edir, fərq olanda səhifə xəbərdarlıq göstərir.

Mühit dəyişənləri:

| Dəyişən | Default | Mənası |
|---------|---------|--------|
| `PORT` | `3017` | port |
| `HOST` | `npm start` ilə `127.0.0.1`, konteynerdə `0.0.0.0` | dinlənilən ünvan (`lib/listen.js`). `npm start` ilə ona yalnız bu kompüter çatır. Docker-də bunu dərc olunan port müəyyən edir: lokal saxlamaq üçün `docker-compose.yml`-də `127.0.0.1:3017:3017` yazın |
| `CENTER_HOSTS` | boş | Center-in cavab verdiyi əlavə host adları, vergüllə. Onsuz yalnız `localhost`, `127.0.0.1` və `[::1]` qəbul olunur; başqa `Host` 403 alır (öz adını bu kompüterə yönəldən yad sayt Center-i işlədə bilmir) |

## API

Bütün `/api` sorğuları və terminalın WebSocket handshake-i Center-in öz origin-indən gəlməlidir; `Origin` başlığı olmayan sorğuya (məsələn, curl) icazə verilir. Giriş (bax: **Vault**) bu yoxlamanı əvəz etmir: daxil olmuş brauzer başqa saytın sorğusunu da özü ilə aparardı.

| Metod | Yol | Məqsəd |
|-------|-----|--------|
| GET | `/api/health` | Center-in versiyası və vəziyyəti |
| GET | `/api/center/status` | işləyən nüsxə köhnədirmi |
| GET | `/api/vault` | `state`: `setup` (hələ master parol yoxdur), `locked` və ya `unlocked`; `minLength`, `autoLockMinutes`, `locksIn` (saniyə; kilidlənməyəcəksə `null`), `lockedBy` (kilidli halda `idle` və ya `user`) |
| POST | `/api/vault/setup` | `{ password }`: ilk master parol; köhnə `servers.json`-dakı açıq sirləri şifrələyir |
| POST | `/api/vault/unlock` | `{ password }`: Center-i açır və bu brauzeri daxil edir (sessiya cookie-si qoyur); 401 `wrong_password`, 5 səhvdən sonra 429 `too_many_attempts` (30 s) |
| POST | `/api/vault/lock` | açarı unutmaq, bütün sessiyaları və terminalları bağlamaq (yalnız daxil olmuş brauzer) |
| POST | `/api/vault/activity` | səhifə insanın işlədiyini bildirir: avtomatik kilid vaxtı yenidən başlayır |
| POST | `/api/vault/autolock` | `{ minutes }`: tam dəqiqə, 1–1440, heç vaxt üçün 0 (yalnız açıq halda); `servers.json`-da `settings` altında saxlanılır |
| POST | `/api/vault/password` | `{ current, next }`: dəyişmək; hər sirr yenidən şifrələnir |
| POST | `/api/vault/reset` | `{ confirm: "DELETE" }`, yalnız kilidli halda: bütün serverləri və iş loglarını silir |
| GET, POST | `/api/servers` | siyahı, əlavə etmə |
| DELETE | `/api/servers/:id` | iş logları ilə birlikdə siyahıdan çıxarma |
| DELETE | `/api/servers/:id/hostkey` | yadda saxlanılmış SSH host açarını unutmaq; növbəti qoşulma o vaxt göstərilən açarı yadda saxlayır |
| GET | `/api/servers/:id/status` | quraşdırılıb ya yox, konteynerlər, disk, yaddaş, CPU, işləmə müddəti, `hostKey`. Dəyişmiş host açarında cavab 409: `code: "host_key_changed"`, `remembered` və `presented` |
| GET | `/api/servers/:id/credentials` | serverin `.env`-indəki dəyərlər |
| GET | `/api/servers/:id/vpn-config` | `admin-vpn.conf` |
| POST | `/api/servers/:id/install` | quraşdırma, yenidən quraşdırma, yeniləmə və ya miqrasiya (SSE) |
| POST | `/api/servers/:id/uninstall` | NovusGate-i silmə |
| POST | `/api/servers/:id/join-vpn` | panelin cihaz quraşdırma skriptini icra etmə (SSE) |
| POST | `/api/servers/:id/firewall-engine` | `{ action: "check" \| "switch" }` (SSE): serverin iptables firewall mühərrikindən nftables-ə keçə bilib-bilmədiyinə baxır və ya keçirir. Keçid yeni SSH girişi ilə təsdiqlənir; o olmasa server onu özü geri qaytarır |
| POST | `/api/servers/:id/host-setup` | `{ action: "check" }` və ya `{ action: "apply", components: ["updates", "time", "docker-logs"] }` (SSE): avtomatik təhlükəsizlik yeniləmələri, vaxt sinxronu və Docker log limiti. `check` heç nə dəyişmir; `apply` adı çəkilən komponentləri çatışmayan yerdə qurur və yoxlayır. Skriptin bildirdiyi vəziyyət serverin `hostSetup` sahəsində saxlanılır (siyahı və status onu qaytarır) |
| POST | `/api/servers/:id/security-check` | (SSE) `security-check.sh`, `host-setup-run.sh check` və `ssh-access.sh check` bir girişlə işləyir; heç nə dəyişmir. Son hadisədə `security` (`checks`, `counts`, `checkedAt`, `stale`) gəlir, server siyahısında və statusda da var. Faktlar saxlanılır və oxunanda qiymətləndirilir (`lib/security.js`) |
| POST | `/api/servers/:id/ssh-access` | `{ action }` (SSE): `check`, `center-key`, `add-key` (`publicKey`), `remove-key` (`fingerprint`), `password-off`, `password-on`. `check` heç nə dəyişmir. `center-key` Center üçün açar yaradır, yalnız açarla edilən girişlə sübut edir, sonra şifrələnmiş saxlayır. `password-off` yalnız açarla yeni girişdən və server parol təklif etməyi dayandırdıqdan sonra saxlanılır; əks halda köhnə ayarlar qayıdır. Rədd edilən giriş təkrarlanmır. Hər əməliyyat yoxlama ilə bitir; nəticə serverin `sshAccess` sahəsində saxlanılır (siyahı və status marşrutu onu qaytarır) |
| POST | `/api/servers/:id/command` | bir əmr icra etmə |
| GET | `/api/servers/:id/jobs` | iş logları |
| GET | `/api/servers/:id/jobs/:name` | bir log; `?download=1` onu yükləyir |
| GET | `/api/servers/:id/docker` | konteynerlər |
| POST | `/api/servers/:id/docker/:action` | `start`, `stop`, `restart`, `remove`, `logs` |
| GET | `/api/servers/:id/docker/logs/stream` | canlı log (SSE) |
| GET | `/api/servers/:id/images`, `/api/servers/:id/volumes` | image-lər, volume-lar |
| DELETE | `/api/servers/:id/images/:name`, `/api/servers/:id/volumes/:name` | birini silmə |
| POST | `/api/servers/:id/prune` | `images`, `containers`, `volumes` və ya `all`, bütün server üzrə |
| GET | `/api/servers/:id/fail2ban` | jail-lər və ban edilmiş ünvanlar |
| POST | `/api/servers/:id/fail2ban/unban` | ünvanın ban-ını götürmə |

`/install` `reinstall`, `update` və `migrateOnly`-dən birini qəbul edir; heç biri yoxdursa, təmiz quraşdırmadır. Forma dəyərləri: `adminUsername`, `adminPassword`, `vpnIp`, `vpnDomain`, `dbName`, `dbUser` və `dbPassword`. `lib/validate.js` yalnız həm shell-də, həm də `.env`-də təhlükəsiz olan simvolları qəbul edir.

Eyni serverdə ikinci uzun işə **409** cavabı verilir.

### Axınlar

```
data: {"text":"[INFO] Connected!\n","stderr":false}
data: {"done":true,"success":true,"message":""}
```

Uğursuz işdə `success: false` olur, səbəbi `message` deyir (`lib/run.js`-də `doneMessage`).

## Skriptlər

Bash `scripts/*.sh` fayllarındadır və `lib/scripts.js` tərəfindən doldurulur:

- `@@NAME@@` doldurulacaq yerdir. Dəyəri olmayan və ya işlədilməyən ad Center-i başlanğıcda dayandırır, ona görə yazı səhvi serverə çatmır.
- Formadan gələn hər dəyər `shellQuote`-dan keçir.
- Skript yüklənəndə CRLF LF-ə çevrilir.

| Skript | Məqsəd |
|--------|--------|
| `install.sh` | təmiz quraşdırma |
| `update.sh` | ehtiyat nüsxə və avtomatik geri qaytarma ilə yeniləmə |
| `reinstall.sh` | saxlanılan məlumatların üstünə yeni kod |
| `migrate.sh` | yalnız baza miqrasiyaları |
| `firewall-engine.sh` | `check`, `switch`, `confirm`: iptables mühərrikindən nftables-ə. `switch` yoxlayır, geri qaytarma skriptini yazır və onun üçün systemd taymeri qurur, `FIREWALL_ENGINE=nft` yazır, control plane-in "handed over to nftables" sətrini gözləyir, yoxlayır (cədvəl yüklənib, SSH portu açıqdır, qaydalar boot üçün saxlanılıb, fail2ban-ın ban hərəkəti var) və təsdiq üçün taymeri yenidən qurur (300 s). `confirm` taymeri dayandırır. Taymerdən sonrakı hər xəta geri qaytarmanı dərhal işə salır |
| `host-setup.sh` | funksiyalar: avtomatik təhlükəsizlik yeniləmələri (`unattended-upgrades`), vaxt sinxronu və Docker log limiti (`daemon.json`; Docker-in işlədiyi parametrlərlə birlikdə `dockerd --validate` ilə yoxlanılır; restart alınmasa köhnə fayl geri qoyulur) üçün aşkarla → qur → təsdiqlə. Bir `[STATE] updates=… time=… docker-logs=…` sətri ilə bitir, onu `lib/hostsetup.js` oxuyur |
| `host-setup-run.sh` | həmin funksiyaların ətrafında `check` və `apply <siyahı>`. Center onu fayl kimi yükləyir: **Server setup** üçün və təmiz quraşdırma üçün (`install.sh` onu çağırır). `install.sh`-ın içində deyil, çünki o, tək SSH əmri kimi göndərilir və 32 KiB-dan kiçik qalmalıdır |
| `security-check.sh` | yalnız oxuyur: firewall (IPv4, IPv6, boot-da), Fail2ban (işləyir, ban edir, portlar), gözləyən təhlükəsizlik yeniləmələri (`apt-get -s`), gözləyən yenidən başlatma. Bir `[FACTS]` sətri ilə bitir |
| `ssh-access.sh` | Center-in girdiyi hesab üçün `check`, `add-key`, `remove-key`, `password-off`, `confirm`, `undo`, `password-on`. Qüvvədə olan dəyəri `sshd -T -C user=<hesab>` ilə oxuyur; açarları sətir-sətir sadalayır (`ssh-keygen -lf -`). `password-off` hamını çöldə qoya biləcəyi yerdə imtina edir (açar yoxdur, açarla giriş bağlıdır, ayarlar SSH xidmətinin son oxumasından sonra dəyişib), geri qaytarma skriptini yazır və onun üçün systemd taymeri qurur, `sshd_config.d/00-novusgate.conf` yazır, `sshd -t` və qüvvədə olan dəyərlə yoxlayır, yenidən yükləyir və sshd yenidən dinləyənə qədər gözləyir. Yoxlama `[KEY]` sətirləri və bir `[STATE]` sətri ilə bitir |
| `uninstall.sh` | NovusGate-i silir |
| `preflight.sh` | heç nə dəyişməzdən əvvəl host-u yoxlayır |
| `helpers.sh` | `compose`, `apt_get` və başqa ortaq funksiyalar |
| `already-installed-guard.sh`, `reinstall-db-guard.sh`, `clean-install-dir.sh`, `ensure-master-key.sh` | qoruyucular və ortaq bloklar |

### Quraşdırma

1. `createProjectArchive` `server` və `web`-i `.env`, `server/data`, `node_modules` və loglar olmadan arxivləyir.
2. Arxiv SFTP ilə `/tmp/NovusGate.tar.gz`-ə yüklənir.
3. Skript NovusGate-in hələ quraşdırılmadığını və host-un uyğun olduğunu yoxlayır. Yalnız bundan sonra paketləri və Docker-i quraşdırır, `wg0.conf` və `.env`-i yazır, `setup-firewall.sh`-ı icra edir və konteynerləri işə salır.
4. Səhifə giriş məlumatlarını və `BEGIN_VPN_CONFIG` ilə `END_VPN_CONFIG` arasındakı mətni çıxışdan oxuyur. Bu işarələri təkbaşına dəyişməyin.

### Yeniləmə

1. Yeni fayllar `/opt/NovusGate` ilə müqayisə olunur: `server/`, `web/`, compose. `.env` nəzərə alınmır. Fərq yoxdursa, dayanır.
2. `/var/backups/novusgate/update-<vaxt>`-a ehtiyat nüsxə yazılır (`.env` ilə kod, WireGuard konfiqləri, baza dump-ı; beşi saxlanılır).
3. Fayllar köçürülür və köhnə konteynerlər işləyərkən yeni image-lər yığılır.
4. Konteynerlər əvəz olunur, miqrasiyalar icra olunur. Server və ya compose faylları dəyişibsə, `setup-firewall.sh` işləyir.
5. `/health` bir dəqiqəyə qədər gözlənilir. İstənilən xətada köhnə kod bərpa olunur. Baza bərpa olunmur.

## SSH

`lib/ssh.js`-də hər şey üçün bir `connect` var. `root` olmayan istifadəçidə hər əmr `sudo -n bash -c '...'` kimi işləyir, ona görə marşrutlara və skriptlərə ayrıca `sudo` lazım deyil. Terminal SSH istifadəçisinin adi shell-ini açır.

Hər qoşulma (marşrutlar, log axını, terminal) parametrlərini `sshConfig(server)`-dən alır; başqa heç bir yer ssh2 konfiqi qurmamalıdır (`test/hostkey.test.js` bunu yoxlayır). `sshConfig` ssh2-nin `hostVerifier`-inə `lib/hostkey.js`-dəki yoxlamanı qoyur:

- serverdə hələ `hostKey` yoxdur: barmaq izi (`SHA256:` və doldurmasız base64, `ssh-keygen -lf`-in yazdığı kimi) `servers.json`-a yazılır və qoşulma davam edir (ilk istifadədə etibar);
- eyni barmaq izi: qoşulma davam edir;
- başqası: ssh2 açar mübadiləsində, autentifikasiyadan əvvəl dayanır və `sshError(config, err)` ssh2-nin "Handshake failed" mesajı əvəzinə `HostKeyError` (`code: "host_key_changed"`) qaytarır.

Serverin redaktə marşrutu yoxdur: host və port əlavə edildiyi kimi qalır, ona görə yadda saxlanılmış açar həmişə eyni ünvana aiddir. `test/hostkey-live.test.js` bütün yolu ssh2-nin öz serverinə (`test/sshd.js`) qarşı, Center-in ayrıca `data/`-sı olan surətindən yoxlayır.

## Vault

`lib/vault.js` və `lib/store.js`. Master parol heç vaxt saxlanılmır; açar `scrypt(parol, salt)`-dır (N=32768, r=8, p=1) və yalnız store-un yaddaşında yaşayır. `servers.json`:

```json
{
  "vault": { "v": 1, "kdf": "scrypt", "N": 32768, "r": 8, "p": 1, "salt": "...", "check": { "enc": "v1", "data": "..." } },
  "servers": [{ "id": "...", "host": "...", "password": { "enc": "v1", "data": "..." } }]
}
```

- Sirr (`password`, `privateKey`, `passphrase`) təsadüfi nonce ilə AES-256-GCM-dir; `data` nonce, tag və şifrəli mətnin base64-üdür. O, `server:<id>:<sahə>`-yə bağlıdır, ona görə başqa serverə və ya sahəyə köçürülmüş dəyər açılmır. `check` düzgün parolu səhvdən ayıran, şifrələnmiş məlum mətndir.
- Şifrələnmiş sirr obyektdir, açıq sirr sətirdir, ona görə şifrəli mətnə oxşayan parol yenə də paroldur.
- `store.load()` açıq halda oxuna bilən sirləri qaytarır, kilidli halda xəta atır. `update` və `updateServer` faylla olduğu kimi (şifrəli) işləyir, ona görə kiliddən sonra bitən iş nəticəsini yenə yazır. Açıq sirr heç vaxt yazılmır: açar yoxdursa yazma rədd edilir.
- Açıq olmayan halda hər `/api/servers...` marşrutu 423 qaytarır (`setup_required` və ya `locked`), terminal isə başlamır. `/api/health`, `/api/center/status` və `/api/vault...` açıq qalır.
- Giriş (`lib/session.js`): `setup` və `unlock` brauzerə sessiya verir — `ngc_session_<port>` cookie-sində təsadüfi token (`HttpOnly`, `SameSite=Strict`, `Max-Age` yoxdur); Center yalnız onun SHA-256-sını, yaddaşda saxlayır. Hər marşrut `stateFor(req)`-dən soruşur — Center-in həmin brauzerə görünən halı: açıq Center sessiyası olmayan brauzer üçün `locked`-dur, ona görə `/api/servers...`, `lock`, `autolock`, `password`, fəaliyyət bildirişi və terminalın `start-session`-u ona bağlıdır, o isə `unlock` ilə daxil olur. Kilid, avtomatik kilid və yenidən başlama bütün sessiyaları bitirir; yeni master parol digərlərini bitirir. `reset` brauzerin yox, Center-in real halına baxır: haradasa açıq olan Center-i parolsuz heç kim boşalda bilməz.
- Avtomatik kilid (`lib/autolock.js`) serverdə işləyir və hər 5 saniyədə yoxlayır. Fəaliyyət: `POST /api/vault/activity` (siçan, klaviatura, təkər və ya toxunuş işlədilibsə səhifə onu hər 20 saniyədə göndərir), `/api/servers` altında GET olmayan hər sorğu və terminala yazı. Səhifənin 10 saniyəlik yenilənməsi GET-dir və sayılmır; `scroll` bildirilmir, çünki sürüşdürülmüş panelin yenilənməsi onu özü yaradır. Gedən iş (`jobs.anyRunning()`) Center-i açıq saxlayır və tam vaxt iş bitəndə başlayır. `lockCenter` açarı unudur və bütün terminal soketlərini ayırır.
- Real Center-i işə salan testlər `test/center.js`-dən istifadə edir: müvəqqəti qovluqda, öz `data/`-sı olan surət; əsl qovluğa toxunulmur.

## Təhlükəsizlik Qeydləri

1. `data/servers.json` parolları, özəl açarları və açar passphrase-lərini şifrələnmiş saxlayır (bax: **Vault**). İş logları maskalanmır və şifrələnmir. Fayllar 0600 icazəsi ilə yaradılır. `data/`-nı heç vaxt commit etməyin.
2. Server işlədiyi kompüterin bütün interfeyslərində dinləyir. Portu xaricə açmayın.
3. Shell-ə çatan hər yeni giriş `lib/validate.js`-də yoxlanmalı və ya `shellQuote` ilə dırnağa alınmalıdır.
4. Sirlər Center-də yox, serverdə yaradılır (`openssl rand`).

## Yeni Şey Əlavə Etmək

- **Quraşdırma formasına sahə:** `public/index.html`-də **?** izahı ilə sahə → `validate.js` → `server.js`-dəki `config` obyekti → `scripts.js` → skriptdə `@@NAME@@` → test.
- **Marşrut:** uzun çəkirsə `startJob`, çıxışı iş loglarına düşsün deyə `teeSSE` və ya `logJob` işlədin.

## Problemlərin Həlli

| Problem | Səbəb |
|---------|-------|
| Center başlamır, mesaj `no value for @@X@@` | `lib/scripts.js`-də dəyəri olmayan yer |
| "Failed to create archive" | nə `/project_root`-da, nə Center-dən bir üst qovluqda `server/` və `web/` yoxdur, ya da `tar` yoxdur |
| `scripts/`-dəki dəyişiklik təsir etmir | Docker image-i qovluqdan köhnədir: yenidən yığın |
| API-dən 403 | sorğu başqa origin-dən gəlir |

## Dəstək

Developer: [Ali Zeynalli](https://github.com/Ali7Zeynalli)
