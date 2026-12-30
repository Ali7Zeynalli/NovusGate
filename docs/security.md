# Təhlükəsizlik

## Panel auth (P4a)
- **Sessiyalar:** hər login `sessions` cədvəlində bir sətir yaradır. Token (32 təsadüfi bayt, hex) yalnız client-ə qaytarılır. DB-də onun SHA-256 hash-i saxlanılır, ona görə DB oğurlansa belə tokenlər oxunmur.
- **Ömür:** login-dən 24 saat (`sessionTTL`, `server/internal/controlplane/api/rest/auth.go`). `last_used_at` dəqiqədə ən çox bir dəfə yenilənir və yalnız məlumat üçündür.
- **Ləğv:**
  - logout cari sessiyanı silir;
  - istifadəçi silinəndə bütün sessiyaları da silinir (`ON DELETE CASCADE`);
  - parol dəyişəndə həmin istifadəçinin digər sessiyaları silinir.
- **Vaxtı bitmiş sessiyalar** hər uğurlu login-də təmizlənir.
- **Parol qaydası (2026-12-23):** istifadəçi yaratmada və parol dəyişmədə ən azı 8 simvol, ən çoxu 72 bayt (bcrypt həddi); əvvəl heç bir hədd yox idi (`123` qəbul olunurdu).
- **Parol dəyişmə** yalnız sessiya istifadəçisinin parolunu dəyişir. Əvvəl body-dəki `username` istənilən hesabı seçə bilirdi.
- **Login limiti:** IP üzrə 15 dəqiqədə 10 uğursuz cəhd, sonra 429. Sayğac yaddaşdadır. Panelin nginx-i arxasında IP `X-Real-IP`-dən götürülür, yalnız loopback-dən gələndə (P4b).
- **Auth-suz yollar:** yalnız `/health` və `/api/v1/auth/login`, dəqiq uyğunluqla.
- **`X-API-Key`:** `novusgate_API_KEY` təyin olunubsa, Bearer-dən əlavə tələb olunur. Panel üçün onu nginx əlavə edir (P4b).

## Məlum açıq məsələlər (P4b/P4c)
- **Node private key-ləri:** P4c-də həll olundu (aşağıya bax).
- **`install.sh` və `checkin`:** P4b-də həll olundu (aşağıya bax).
- **`web/.env`:** P4b-dən sonra build onu oxumur, amma fayl hələ git-dədir (aşağıya bax).

## Node enrollment və proxy (P4b)
- **Enrollment tokeni:** 32 təsadüfi bayt. DB-də (`enrollment_tokens`) yalnız SHA-256-sı saxlanılır. Bir node üçündür, 15 dəqiqə və bir dəfəlik keçərlidir. İşlənməsi bir `UPDATE … WHERE used_at IS NULL` əmri ilə olur, ona görə paralel iki checkin eyni tokeni işlədə bilmir.
- **Public port açılmır:** skript paneldən kopyalanır. Checkin WireGuard qalxandan sonra VPN üzərindən gedir (8080 yalnız `wg+` interfeyslərində açıqdır).
- **Checkin label filtri:** `wireguard_*` açarları node-dan qəbul olunmur.
- **Etibarlı proxy:** `X-Real-IP` yalnız loopback-dən (panelin nginx-i) gələn sorğuda nəzərə alınır. Başqa client bu başlıqla öz IP-sini seçə bilmir. Bu IP-dən istifadə edənlər: login limiti, firewall-un operatoru kilidləməyə qarşı qoruması və firewall audit log-u.
- **API açarı:** `X-API-Key`-i panelin nginx-i env-dən (`NOVUSGATE_API_KEY`) əlavə edir. Açar yalnız `[A-Za-z0-9._~-]` simvollarından ibarət olmalıdır, əks halda control-plane başlamır (nginx konfiqurasiyası sınmasın). Açar artıq JS bundle-a düşmür. `web/.dockerignore` `.env` fayllarını image-dən çıxarır.
- **İstifadəçinin qərarı:** `web/.env` hələ git-də izlənir. Əvvəlki bundle-lar açarı daşıyıb, ona görə açarı dəyişmək və faylı git-dən çıxarmaq tövsiyə olunur.

## Node private key-ləri və audit (P4c)
- **Saxlanma:** node-un WireGuard private key-i artıq `labels`-də deyil, `nodes.private_key_enc` sütunundadır.
  - **Format:** `v2:<base64(nonce|ciphertext)>`, AES-256-GCM ilə şifrələnir. Node-un ID-si AES-GCM-ə əlavə (autentifikasiya olunan) data kimi verilir, ona görə dəyər başqa node-un sətrinə köçürülsə açılmır.
  - **Köhnə format:** ilk P4c build-in yazdığı `v1:` dəyərləri (node-a bağlanmamış) hələ də açılır və növbəti startup-da `v2:` kimi yenidən şifrələnir.
  - **Master açar:** `NOVUSGATE_MASTER_KEY` (64 hex simvol, compose-da `.env`-dəki `MASTER_KEY`-dən).
  - **Açar yoxdursa:** dəyər `plain:` prefiksi ilə saxlanılır və server startup-da xəbərdarlıq verir. Açar sonradan təyin olunsa, növbəti startup bu dəyərləri şifrələyir.
  - **Açar səhvdirsə** (uzunluq və ya hex xətası): server başlamır.
  - **Açar dəyişib və ya silinibsə** (mövcud şifrələnmiş key-ləri aça bilmirsə): server startup-da xəta ilə dayanır.
- **API:**
  - node cavablarında key yoxdur;
  - `has_config` yalnız serverin key-i saxlayıb-saxlamadığını göstərir;
  - key yalnız `config`, `qrcode` və `install.sh` cavablarının içində çıxır (konfiqurasiyanın özüdür).
- **Startup miqrasiyası:** `serve` hər başlayanda köhnə `labels.wireguard_private_key` dəyərlərini sütuna köçürür və label-dən silir, hər node üçün bir SQL əmri ilə. Əməliyyat idempotentdir.
- **Master açarın itməsi:** şifrələnmiş key-lər açılmır. Həmin node-ların config-i yenidən yaradılmalıdır. Açarı `.env` ilə birlikdə yedəkləyin.
- **Audit:** `firewall_audit_log.user_id` dəyişikliyi edən panel istifadəçisidir (`ON DELETE SET NULL`). `user_ip` real client IP-sidir (`clientIP`).
- **Hələ şifrələnmir:** `networks.server_private_key` (spec-də yoxdur; JSON-da gizlidir). Növbəti addım kimi qeyd olunub.

## Sonrakı sərtləşdirmələr (təxirə salınmış məsələlərin bağlanması)
- **Login:**
  - parol dəyişməsi ilə digər sessiyaların ləğvi bir tranzaksiyada gedir;
  - mövcud olmayan istifadəçi adı da bcrypt-dən keçir, ona görə cavab vaxtı adın olub-olmadığını göstərmir;
  - limiter IPv6-nı `/64` üzrə sayır, ən çox 10000 açar saxlayır;
  - uğurlu login yalnız öz cəhdini silir, əvvəlki uğursuz cəhdlər sayılmağa davam edir.
- **Enrollment:**
  - token yalnız checkin qəbul ediləndən sonra işlənir, ona görə pis body tokeni yandırmır;
  - skript tokeni `ps`-də görünməyən 0600 icazəli faylla ötürür;
  - JSON-a yalnız təhlükəsiz simvollar düşür;
  - 401 alanda skript dərhal dayanır;
  - köhnə tokenlər yeni token yaradılanda təmizlənir.

## Final review düzəlişləri (2026-10-14)
- **Checkin:**
  - body autentifikasiyadan əvvəl 64 KiB ilə məhdudlaşdırılır;
  - token əvvəlcə yalnız yoxlanır və node yadda saxlanandan sonra işlənir, ona görə uğursuz yeniləmə tokeni yandırmır;
  - token yoxlaması mövcud olmayan node üçün də DB-də aparılır, ona görə cavab vaxtı node ID-lərini göstərmir.
- **Peer bərpası:** başqa peer yalnız node-un tam eyni `/32`-sini saxlayırsa, node əlavə olunmur. Exit gateway-in `0.0.0.0/0`-u və ya sayt subnet-i bunu bloklamır: WireGuard daha dəqiq prefiksi seçir.
- **Login limiti:** ən çox 10000 açar saxlanılır, doluda ən köhnəsi atılır. Çoxlu IPv6 `/64` idarə edən hücumçu (məsələn bütöv `/48`) öz sayğaclarını bu yolla sıfırlaya bilər. Bu, yaddaşı məhdudlaşdırmağın qəbul olunmuş qiymətidir.
- **HEAD `install.sh`:** enrollment tokeni yaratmır.

## Port və gizli faylların sərtləşdirilməsi (2026-10-14)
- **PostgreSQL yalnız loopback-dədir:** compose portu `127.0.0.1:5432:5432` kimi publish edir. Docker-in publish etdiyi port iptables `INPUT` qaydalarından keçmir (DNAT `FORWARD`-a gedir). Ona görə əvvəlki `5432:5432` iptables rejimində bazanı internetə açırdı.
  - Control-plane host şəbəkəsindədir və `localhost:5432` ilə qoşulur, onun üçün heç nə dəyişmir.
  - Admin VPN (wg0) üzərindən birbaşa DB-yə qoşulma artıq mümkün deyil. Lazım olsa SSH tuneli istifadə edin: `ssh -L 5432:127.0.0.1:5432 <server>`.
  - Qüvvəyə minməsi üçün: `docker compose up -d postgres`.
- **`.env` faylları git-də deyil:** `web/.env` və `NovusGate Center/.env` indeksdən çıxarıldı, `.gitignore`-lar `.env`-i (server: `deployments/docker/.env`) ignore edir. `web/.env` git tarixçəsində qalır, ona görə `API_KEY` dəyişdirilməlidir.

## Bildirişlər (P8; email və webhook 2026-12-28)
- Bot token, SMTP parolu, webhook ünvanı və imza sirri DB-də node private key-ləri kimi `NOVUSGATE_MASTER_KEY` ilə möhürlənir. Hər möhürün konteksti öz sütunudur, ona görə başqa sirr bu sütuna köçürülsə açılmır.
- Token API cavablarında, log-da və xəta mesajlarında görünmür. Telegram xətasında yalnız Telegram-ın `description` mətni qalır, URL (tokenlə birlikdə) atılır.
- Endpoint-lər panel sessiyası və ya API açarı tələb edir.
- Control-plane `api.telegram.org`-a, qurulubsa poçt serverinə və webhook ünvanına çıxış edir. Mesajlarda serverin adı, node adları, şəbəkə adları və ban olunan IP-lər var; bunlar həmin xidmətlərdən keçir.
- **Webhook ünvanı sirr sayılır** (Slack və Discord ünvanını bilən ora yaza bilər): API yalnız host adını qaytarır, xəta mesajında ünvan yoxdur.
- **SMTP:** STARTTLS məcburidir (server təklif etmirsə, xəta; açıq göndərişə keçid yoxdur), sertifikat yoxlanılır, TLS 1.2+. Şifrələmə olmadan giriş mümkün deyil. Poçt serverinin adı dəyişəndə saxlanılmış parol işlədilmir, yenidən yazılmalıdır: oğurlanmış sessiya parolu öz serverinə göndərə bilməz. Mövzu və mətn kodlanır, cihaz adı başlıq əlavə edə bilmir.
- **SSRF:** webhook serverin özünə (loopback), link-local (`169.254.169.254` — bulud metadata) və multicast ünvanlara getmir; `http://` yalnız şəxsi ünvana icazəlidir. Yoxlama qoşulma anında, adın açıldığı ünvan üzərindədir (DNS sonradan dəyişsə də). Yönləndirmələrə keçilmir, cavabın mətni göstərilmir. Şəxsi (VPN, LAN) ünvanlara icazə var — admin öz proqramına göndərə bilsin deyə; SMTP üçün loopback-ə də icazə var.
- **Kənar izləmənin ünvanı da sirrdir** (onu bilən sönmüş serveri işlək göstərə bilər): möhürlənir, API yalnız host adını qaytarır, xətada görünmür. Ünvan qaydaları webhook-unku ilə eynidir. Sorğuda server haqqında məlumat yoxdur (boş `GET`, `User-Agent: NovusGate`); xidmət serverin IP ünvanını və işlədiyi vaxtları görür.
- **Veb panelin yoxlanması:** dəqiqədə bir dəfə `https://127.0.0.1:3007/`-a açarsız `GET`. Sertifikat özü imzalıdır, ona görə yoxlanılmır; sorğu serverdən çıxmır və sirr daşımır.
- **WireGuard xətalarında açar:** `wg` qəbul etmədiyi açarı və ya sətri olduğu kimi yazır. `wireguard.HideKeys` onu xəta yarananda gizlədir (`[key]`, `[hidden]`), ona görə control plane log-una, panelə və mesajlara açar düşmür. Serverin öz systemd jurnalında qalır.
- Hostdan yalnız oxunur (`df`, `/proc`, `apt-get -s`); heç nə dəyişmir.

## Monitorinq: rəqəmlərin oxunması (2026-12-29)
- `GET /api/v1/metrics` `publicPaths`-dədir (panel sessiyası və API açarı istəmir), handler özü üç şərti yoxlayır: modul yandırılıb (standart: yox) → sorğu VPN şəbəkəsindən və ya serverin özündən gəlir (`clientIP`; 8080 internetə onsuz da bağlıdır) → token düzgündür (sabit vaxtlı müqayisə).
- Token (`ngm_…`) bazada yalnız SHA-256 kimidir, bir dəfə göstərilir, başqa heç nəyi açmır; yenisi köhnəni dərhal ləğv edir. Onu Prometheus-un konfiq faylını oxuya bilən hər kəs görür.
- Bağlantı HTTP-dir, amma WireGuard tunelinin içindədir.
- Cavabda açar və ünvan yoxdur. Cihaz adları yalnız admin **device_metrics**-i yandıranda verilir.
- **Göndərmə (OpenTelemetry):** başlıqlar (xidmətin açarı) bazada möhürlüdür, API yalnız adlarını qaytarır. Xidmət (sxem və host) dəyişəndə başlıqlar yenidən istənilir: ələ keçmiş sessiya saxlanılmış açarı öz serverinə göndərə bilməz. Ünvan webhook qaydaları ilə qoşulma anında yoxlanılır (serverin özü və link-local qadağan, `http://` yalnız daxili ünvana, yönləndirmə izlənmir). Xidmətin cavabından yalnız OTLP formasındakı səbəb göstərilir, qısaldılıb və açar `[key]` ilə gizlədilib.
- **Log-un göndərilməsi (Loki):** standart sönülü; ünvan və başlıq qaydaları yuxarıdakı kimidir (Loki-nin `text/plain` cavabı da göstərilir). Göndərilən serverin öz log-udur: içində istifadəçi və cihaz adları, girişin edildiyi IP və banlanan IP var. Göndərilməmişdən əvvəl WireGuard açarına oxşayan hər mətn `[key]` olur; sorğu sətirləri (yalnız 5xx göndərilir) göndərənin ünvanı olmadan gedir.
- **Uğursuz girişdə ad:** bazada olmayan ad log-a `unknown` yazılır, çünki insanlar ad sahəsinə səhvən parol yazır. Paneldəki audit jurnalında cəhd edilən ad əvvəlki kimi görünür.
- Rədd edilən oxunma paneldə səbəbi və ünvanı ilə görünür. Uğurlu oxunmalar log-a `debug` səviyyəsində yazılır (dəqiqədə bir sətir jurnalı doldurmasın), token heç vaxt yazılmır.

## VPN qaydaları iptables rejimində (2026-10-15)
- **Əvvəl:** VPN qaydaları `iptables -A FORWARD` ilə əlavə olunurdu, yəni WireGuard `PostUp`-un `-A FORWARD -i wgX -j ACCEPT` sətirlərindən sonraya düşürdü. Ona görə drop və reject qaydaları **heç vaxt işləmirdi**.
- **İndi:**
  - qaydalar `NOVUSGATE-VPN` zəncirindədir və FORWARD-ın başından `-i wg+ -j NOVUSGATE-VPN` ilə çağırılır;
  - zəncirin ilk sətri `ESTABLISHED,RELATED -j RETURN`-dür, ona görə icazə verilmiş bağlantıların cavabları bloklanmır;
  - qaydalar priority sırası ilə yazılır.
- Paket testi ilə yoxlanıb (iki network namespace): köhnə üsulla drop qaydası keçirdi, yeni zəncirdə bloklayır.
- **Diqqət:** Update-dən sonra paneldə yaradılmış drop/reject VPN qaydaları ilk dəfə trafiki kəsməyə başlayır.
- Yeni qayda yaradılanda (əvvəl yalnız update və delete edirdi) bütün qaydalar yenidən sinxronlaşdırılır. Bu nft rejimində yeni qaydanın dərhal tətbiq olunmamasını da düzəldir.
- **Sıra (2026-12-30):** hər sinxronda bizim sətirlər FORWARD-ın əvvəlinə qaytarılır. Docker hər başlayanda öz sətirlərini onların üstünə qoyurdu və açdığı portlara trafiki özü buraxırdı: VPN cihazından konteynerə bloklama Docker yenidən başlayandan sonra işləmirdi.

## VPN qaydasında bu serverdəki konteynerlər (2026-12-30)
- **Nə açılır:** yalnız Docker-in açdığı (publish etdiyi) portlar; konteynerin qalan portları və ping bağlı qalır. nft-də uyğunluq: `ct status dnat`, çıxış interfeysi bridge-dir və internet interfeysi deyil, port isə `ct original proto-dst` (cihazın istədiyi port). iptables-də eyni şərt `--ctstate DNAT` və `--ctorigdstport` ilədir.
- **Default:** nftables-də qayda olmasa bağlıdır (hər iki istiqamət). iptables mühərrikində əvvəlki kimi açıqdır, orada yalnız bloklama nəyisə dəyişir; panel bunu qaydanın yanında yazır.
- **PostgreSQL (5432)** bu qaydalardan əvvəl yoxlanılır: konteyner kimi açıla bilməz, yalnız admin şəbəkəsindən çatılır.
- **Cihazların konfiqi dəyişmir.** Əvvəl nft-də yeganə yol Docker-in aralığını (`172.17.0.0/16`) qaydaya yazmaq idi: bu aralıq bütün cihazların marşrutuna düşürdü və öz Docker-i olan server konteynerlərini itirirdi. Panel indi belə ünvanda xəbərdarlıq edir.
- **Kim görünür:** konteyner başlayan əlaqə cihaza serverin VPN ünvanından gəlir (Docker masquerade edir), cihaz konteynerləri bir-birindən ayıra bilmir.
- **Əhatə etmir:** Docker-in açdığı port internetə də açıqdır — NovusGate-in firewall-u onu bağlamır. Portu VPN-də saxlamaq üçün VPN ünvanında açılır (`100.64.0.1:9300:8000`) və hostda bir dəfə `net.ipv4.ip_nonlocal_bind = 1` qoyulur: Docker VPN-dən əvvəl qalxsa, onsuz konteyner "cannot assign requested address" ilə sönülü qalır və özü qalxmır (laboratoriyada ölçülüb). `network_mode: host` konteyneri INPUT-dan keçir: onu Server qorunması idarə edir.
- **Yoxlanılıb:** real paketlərlə (`server/scripts/limits-functional-check.sh`), nft 1.0.2 / 1.0.6 / 1.0.9 ilə və laboratoriyada hər iki mühərriklə (real Docker, real WireGuard, serverin yenidən başladılması). **Yoxlanılmayıb:** real internet serveri.

## Bir konteyner VPN-də: Docker tabı (2026-12-30)
- **Nə qoşulur:** tətbiq WireGuard konteynerinin şəbəkəsini paylaşır (`network_mode: service:vpn`), yəni VPN-də yalnız bu konteyner cihazdır, server deyil. `NET_ADMIN` yalnız `vpn` konteynerindədir, `privileged` və hostun şəbəkəsi işlədilmir.
- **İnternetə heç nə açılmır:** VPN-dən gələn trafik tunelin içində qalır, `ports:` lazım deyil. Kimin çatacağını hub-dakı VPN qaydaları həll edir.
- **Özəl açar:** `wg_confs/wg0.conf`-dadır, qovluq yalnız sahibinə açıqdır (0700), konteynerə yalnız oxumaq üçün verilir. Yapışdırılan mətn boşluqla başlayır: bash onu (içindəki açarla) `~/.bash_history`-yə yazmır. Bu, `HISTCONTROL`-un standart ayarıdır (Ubuntu 22.04/24.04 və Debian 12 istifadəçisi ilə yoxlanılıb); Debian-da root üçün bu ayar yoxdur.
- **Image:** `linuxserver/wireguard`, versiyası bərkidilməyib. İstifadəçi istəsə, faylda versiya yaza bilər.

## Center iş log-ları (2026-10-15)
- Hər uzun işin tam çıxışı `NovusGate Center/data/jobs/<server>/<vaxt>-<iş>.log`-da saxlanılır: install, update, reinstall, migrate, join-vpn, uninstall, prune.
- **İstifadəçi qərarı ilə çıxış maskalanmır və silinmir.** Install-ın çap etdiyi `ADMIN PASS`, `API_KEY` və `DB_PASSWORD` log-da açıq qalır.
- Qovluqlar 0700, fayllar 0600 icazə ilə yaradılır. `data/` git-ə düşmür (`.gitignore`) və install arxivinə daxil edilmir. Center konteynerində `./data` volume-dadır.
- `servers.json` kimi, bu qovluq da Center-in olduğu maşında sirr saxlayır.

## Panel rolları (P9a, 2026-10-15)
- Hər sessiya sorğusu `roleMiddleware`-dən keçir. Siyahıda olmayan dəyişiklik və ya GET avtomatik olaraq admin tələb edir (default-deny).
- Yalnız API açarı ilə giriş yoxdur: sessiya həmişə tələb olunur.
- Private key verən endpoint-lər (`config`, `qrcode`) və enrollment token yaradan `install.sh` viewer-ə bağlıdır. Backup yükləmə, debug, istifadəçilər və sessiyalar yalnız admin üçündür.
- Son admin rolunu itirə və ya silinə bilməz. Paralel sorğularda bu, sətir kilidi ilə qorunur.
- Son admin yoxlaması ID-ni UUID kimi normallaşdırır: böyük hərfli və ya `{...}` formalı ID ilə yeganə admini aşağı salmaq/silmək mümkün deyil (review düzəlişi).
- UI rola görə düymələri gizlədir və ya deaktiv edir (Settings, Nodes, Networks, Groups, VPN qaydaları, host firewall, Advanced, History, Fail2Ban), amma qərarı yalnız backend verir.

## Limit profilləri (P9b, 2026-10-15)
- Limitlər nft `forward` zəncirində `ct state established`-dən əvvəldədir: mövcud bağlantılara da tətbiq olunur. Hər tətbiq cədvəli əvəz edir və sayğac set-lərini boşaldır; bağlantı sayı hər paketdə götürülür, ona görə açıq bağlantılar növbəti paketləri ilə yenidən sayılır (real trafiklə yoxlanılıb). Sürət sayğacları isə tətbiqdən sonra dolu bucket ilə başlayır.
- Sürət policing ilə məhdudlaşdırılır (`limit rate over … burst max(rate/4, 64 KiB)`). Ölçülüb: 8 Mbit/s limit → 7.88, 4 Mbit/s → 3.90 (iperf3, ilk 2 s atılmaqla). TCP üçün policing shaping qədər hamar deyil.
- Vaxt cədvəli UTC-yə çevrilir. nft `meta hour`-u prosesin saat qurşağı ilə çevirir (ölçülüb), ona görə control-plane-in işlətdiyi hər nft, rollback timer-i (`systemd-run --setenv=TZ=UTC`) və boot unit-i (`Environment=TZ=UTC`) UTC ilə işləyir. Yay/qış vaxtı keçidində ruleset avtomatik yenidən qurulur.
- iptables rejimində limitlər **tətbiq olunmur**; panel bunu açıq yazır.

## Trafik kvotası (P9c, 2026-10-15)
- Kvotanı aşan node `block` rejimində `quota_v4` set-inə düşür: forward-da VPN trafiki hər iki istiqamətdə atılır, handshake (input) qalır. `throttle` rejimində node profilin "<id>:quota" surətinə keçir (`throttle_kbps`, digər limitlər saxlanılır).
- Blok istifadənin **cari** kvota ilə müqayisəsindən asılıdır: kvota artırılanda blok dərhal götürülür, azaldılanda qoyulur.
- Dövrün sonu (`period_end`) dövr başlayanda sabitlənir; sıfırlama günü və ya saat qurşağı dövr ortasında dəyişsə, yeni dəyər növbəti dövrdən tətbiq olunur. Dövr bitəndə engine o anda yenidən yüklənir (blok götürülür); tracker sayğacı ən gec 5 dəqiqə sonra sıfırlayır, nümunə gəlməsə və ya sampler xəta versə belə.
- Tracker yalnız oxuduğu sətir dəyişməyibsə yazır, ona görə paneldən edilən paralel "sıfırla" itmir.
- Məlum məhdudiyyətlər: control-plane dövr sərhədində işləməyibsə, son nümunədən sonrakı trafik yeni dövrə yazılır; WireGuard sayğacı sıfırlanıb əvvəlki dəyəri keçibsə, fərq az sayıla bilər (trafik tarixçəsindəki ilə eyni qayda).
- iptables rejimində kvota tətbiq olunmur (limitlər kimi).

## Audit jurnalı və Center log-ları (2026-10-15, review düzəlişləri)
- Rate limit-ə düşən login (429) audit-ə yazılmır: parol yoxlanmadan cavab verilir, yazılsaydı hər kəs cədvəli pulsuz böyüdə bilərdi. Audit yazıları 180 gün saxlanılır (6 saatdan bir təmizlənir).
- **İki addımlı girişdə düzgün parolun öz qeydi var (2026-12-30):** kodsuz gələn sorğu `code_asked` ilə yazılır və paneldə "Kod istənildi" kimi görünür. Ardınca uğurlu giriş yoxdursa, parolu başqası da bilə bilər. Əvvəl bu qeyd səhv paroldan seçilmirdi; köhnə qeydlər elə də qalır.
- Center iş log-ları server silinəndə silinir (parolları ola bilər); silinmiş serverin log-u 404 verir. Log yazılmasa (disk dolu) iş davam edir.
- Center-in girişi master paroldur (2026-12-23-dən, aşağıda). CORS açıq deyil (2026-10-15-dən, `lib/origin.js`): `/api` və SSH terminalının (Socket.IO) handshake-i yalnız Center-in öz səhifəsindən gələn `Origin`-i qəbul edir, başqa sayt 403 alır, `Access-Control-*` başlığı göndərilmir. `Origin` göndərməyən klient (curl, lokal proqram) keçir.
- **Center yalnız lokal (2026-12-23, `lib/listen.js`):** `npm start` ilə `127.0.0.1`-də dinləyir (`HOST` ilə dəyişir); konteynerdə `0.0.0.0` — orada dərc olunan port qərar verir, `docker-compose.yml` hələ `3017:3017`-dir və **`127.0.0.1:3017:3017` edilməlidir** (fayl mənim üçün bloklanıb, istifadəçi dəyişir). Yalnız `localhost`/`127.0.0.1`/`[::1]` və `CENTER_HOSTS`-dakı adlar qəbul olunur, başqa `Host` 403 alır: DNS rebinding (yad sayt öz adını 127.0.0.1-ə yönəldir; `Origin` = `Host` olduğu üçün same-origin yoxlaması keçirdi) bağlandı.
- **Paketlər (2026-12-23):** `npm audit` panel və Center-də 0 (əvvəl 8 və 9: axios, react-router, lodash, form-data, ws, engine.io, proxy-addr və s.); react-router 6→7, i18next 23→27, react-i18next 15→18, vite 5→8.
- **Center SSH host açarını yoxlayır (2026-12-23, `lib/hostkey.js`):** ilk qoşulmada serverin host açarının barmaq izi (`SHA256:...`, `ssh-keygen -lf` formatı) `servers.json`-da `hostKey` kimi yadda saxlanılır (ilk istifadədə etibar); sonrakı hər qoşulma — marşrutlar, log axını, terminal, hamısı `sshConfig` vasitəsilə — eyni açarı tələb edir. Başqa açarda ssh2 açar mübadiləsində, **parol/açar göndərilməzdən əvvəl** dayanır (canlı testdə saxta server heç bir autentifikasiya cəhdi görmür), status 409 `host_key_changed` + hər iki barmaq izi; çıxış yolu `DELETE /api/servers/:id/hostkey` (səhifədə **Forget host key**, təsdiq ilə). Məhdudiyyət: **ilk** qoşulma yoxlanılmır — istifadəçi barmaq izini serverdəki `ssh-keygen -lf` ilə özü müqayisə etməlidir; əvvəldən əlavə edilmiş serverlərin açarı növbəti qoşulmada yadda saxlanılır.
- **Center SSH sirlərini şifrələyir (2026-12-23, `lib/vault.js`, istifadəçi qərarı: master parol):** `servers.json`-da `password`/`privateKey`/`passphrase` AES-256-GCM ilə şifrələnir; açar `scrypt(master parol, salt)` (N=32768, r=8, p=1), yalnız yaddaşda. Hər sirr `server:<id>:<sahə>`-yə bağlıdır. Center `setup` → `locked` → `unlocked` hallarındadır: açıq olmayanda bütün `/api/servers...` 423 qaytarır və terminal başlamır; 5 səhv paroldan sonra 30 saniyə 429. Köhnə açıq fayl ilk parol qoyulanda şifrələnir. Unudulmuş parol bərpa olunmur — `POST /api/vault/reset` (yalnız kilidli halda, `DELETE` təsdiqi ilə) bütün serverləri və iş loglarını silir. **Məhdudiyyətlər:** açar və açılmış sirlər proses yaddaşındadır; köhnə açıq faylın izləri diskdə və köhnə ehtiyat nüsxələrdə qala bilər (fayl sıza bilibsə SSH parollarını dəyişin).
- **Center avtomatik kilidlənir (2026-12-23, `lib/autolock.js`):** fəaliyyət olmadıqda (standart 15 dəqiqə; 5/15/30/60/heç vaxt, `settings.autoLockMinutes`) server özü kilidlənir — səhifə bağlı olsa da. Fəaliyyət: səhifənin `POST /api/vault/activity` bildirişi (yalnız real siçan/klaviatura/təkər/toxunuş olubsa, 20 saniyədən bir), `/api/servers` altında GET olmayan sorğu, terminala yazı; 10 saniyəlik avtomatik yenilənmə sayılmır. Gedən iş kilidi təxirə salır. **Kilid (əl ilə və avtomatik) açıq terminal sessiyalarını bağlayır** — əvvəl əl ilə Lock başqa tabdakı root shell-i açıq qoyurdu. "Never" seçimi onu söndürür.
- **Center-ə giriş (2026-12-23, `lib/session.js`, istifadəçi qərarı: master parolla, ayrıca istifadəçi adı yox):** `setup`/`unlock` brauzerə sessiya verir — 32 baytlıq təsadüfi token, `ngc_session_<port>` cookie-si (`HttpOnly`, `SameSite=Strict`, brauzer bağlananda bitir); serverdə yalnız SHA-256-sı, yaddaşda. Sessiyası olmayan brauzer və ya proqram üçün açıq Center də `locked`-dur: `/api/servers...` 423, terminal başlamır, `lock`/`autolock`/`password` 423, fəaliyyət bildirişi sayılmır. Kilid, avtomatik kilid, yenidən başlama bütün sessiyaları bitirir; parol dəyişmə digər brauzerləri çıxarır. **Məhdudiyyətlər:** cookie `Secure` deyil (Center `http://localhost`-da açılır) — port şəbəkəyə açılsa sessiya və parol açıq gedər, ona görə port lokal qalmalıdır; `reset` kilidli Center-də parolsuz işləyir (unudulmuş parol axını) — porta çatan hər kəs kilidli Center-in server siyahısını silə bilər, sirləri isə oxuya bilməz; ikinci faktor yoxdur.
- Məlum, dəyişməyən: Center iş loglarında (`data/jobs/`) parollar maskalanmır və şifrələnmir (istifadəçi qərarı, 2026-10-15).

## Təhlükəsizlik icmalı: bütün serverlər bir səhifədə (2026-12-28)
- **Nə edir:** Center → **Security overview**. `POST /api/servers/:id/security-check` bir girişlə üç yoxlama işlədir: `scripts/security-check.sh` (firewall IPv4/IPv6/boot, fail2ban, gözləyən yeniləmələr, reboot), `host-setup-run.sh check`, `ssh-access.sh check`. Serverdə heç nə dəyişmir (test: əvəzləyicilər dəyişən hər əmri tutur). Düzəliş səhifədə edilmir — mövcud pəncərə, iş və ya terminal açılır, öz təsdiqi ilə.
- **Saxlanılan faktdır, hökm deyil:** `servers.json`-da `security.facts`; səviyyə (`bad`/`warn`/`info`/`ok`) hər oxunuşda `lib/security.js` `assess` ilə çıxarılır, ona görə SSH access / Server setup-dakı dəyişiklik dərhal görünür. install/reinstall/update/uninstall/firewall-engine işlərindən sonra nəticə "dəyişib" sayılır (`stale`). Bir hissə cavab verməsə əvvəlki nəticə qalır.
- **Tapdığı real boşluq — iptables mühərriki və IPv6:** `setup-firewall.sh` `ip6tables`-də yalnız admin portlarını (3007, 5432, 8080, 8443) bağlayır, IPv6 INPUT siyasəti `ACCEPT` qalır. Serverin açıq IPv6 ünvanı varsa qalan xidmətlər IPv6-dan açıqdır. nftables mühərriki (`table inet`) hər ikisini süzür. İcmal bunu qırmızı göstərir və keçidi təklif edir; iptables rejiminin özü dəyişdirilməyib.
- **fail2ban:** yalnız "işləyir" yox — ban hərəkəti varmı və SSH-ın hər portunu əhatə edirmi. Parolla giriş bağlıdırsa çatışmazlıq qırmızı yox, sarıdır.
- **Giriş yoxlaması:** `[FACTS]` sətri sabit adlar və dəyərlərdən ibarətdir, tanınmayan dəyər bütün nəticəni rədd edir; server adı və mesajlar səhifəyə yalnız mətn kimi yazılır. Rədd edilən giriş təkrarlanmır.
- **Əhatə etmir:** Docker-in dərc etdiyi portlar (INPUT-dan keçmir), panelin istifadəçiləri və 2FA-sı, VPN qaydaları, `Match` ilə başqa hesablara açılan parol girişi. Ölçü və stend: `docs/runbooks/security-overview.md`.

## SSH giriş idarəsi: Center-də, yeni girişlə təsdiq (2026-12-24)
- **Qərar (istifadəçi):** Center-də (paneldə yox) — Center SSH girişini özü sınaya bilir.
- **Nə edir:** serverin səhifəsində **SSH access** — parolla giriş (açıq/bağlı), root girişi, Center-in hesabının açarları; Center-i açara keçirmək, açar əlavə etmək/silmək, parolla girişi bağlamaq/açmaq. Skript: `NovusGate Center/scripts/ssh-access.sh`; marşrut: `POST /api/servers/:id/ssh-access`.
- **Center özünü çöldə qoymur (invariantlar):** (1) parol yalnız Center açarla girəndən sonra bağlanır (400 əks halda); (2) dəyişiklikdən əvvəl serverdə systemd taymeri qurulur — təsdiq gəlməsə köhnə ayarlar 5 dəqiqəyə özü qayıdır; (3) təsdiq yalnız **yeni** SSH girişi ilə (açıq sessiya sübut deyil: sshd reload-da sessiyaları saxlayır — ölçülüb); (4) Center kənardan serverin təklif etdiyi giriş üsullarını soruşur ("none" sorğusu, parol/açar göndərilmir) — `password` hələ təklif olunursa dəyişiklik geri qaytarılır; (5) Center öz açarını silmir (400), skript isə parol bağlı ikən hesabın son açarını silmir.
- **Center-in öz açarı:** ed25519, Center-də yaradılır; gizli yarı seyfdə (`privateKey`, AES-256-GCM), heç vaxt loga və ya səhifəyə getmir; açıq yarı fayl kimi yüklənir (shell arqumenti deyil). Yalnız "yalnız açarla giriş" alındıqdan sonra saxlanılır; alınmasa açar serverdən geri çıxarılır. Saxlanılmış parol seyfdə qalır, işlədilmir.
- **Tapılan kitabxana xətası:** ssh2 1.17.0-ın ed25519 generatoru ~430 açardan birində açarı 1–2 bayt qısa yazır (ölçü: 3000-dən 7) — nə ssh2, nə `ssh-keygen` onu oxuyur. `lib/sshaccess.js` `newKeyPair` hər cütü geri oxuyub yoxlayır, pisini atır.
- **fail2ban ilə toqquşmamaq:** serverin rədd etdiyi giriş **təkrarlanmır** (yalnız cavab verməyən server 3 dəfə sınanır) və rəddən sonra əlavə qoşulma edilmir. Ölçü: hesab siyasətlə rədd ediləndə (`AllowUsers`) hər qoşulma — "none" sorğusu da — sshd jail-də sayılır; ilk variantda 5 sayılıb ban verdi, düzəlişdən sonra 1.
- **Yad dəyişikliyi qüvvəyə mindirməmək:** reload sshd-yə diskdəki **hər** dəyişikliyi oxudur. `password-off`/`password-on` əvvəlcə konfiqurasiya fayllarının (və `sshd_config.d` qovluğunun) dəyişmə vaxtını xidmətin son vəziyyət dəyişməsi ilə müqayisə edir; sonra dəyişən varsa imtina edir və faylları göstərir.
- **Admin ayarı üstündür:** yalnız `sshd_config.d/00-novusgate.conf` yazılır (`PasswordAuthentication no`); əsas `sshd_config`-ə toxunulmur. sshd ilk oxuduğu dəyəri saxlayır: bizdən əvvəl oxunan sətir varsa dəyişiklik geri qaytarılır və sətir göstərilir. Serverin öz konfiqurasiyası ilə bağlanmış parol girişi açılmır. `KbdInteractiveAuthentication` dəyişdirilmir (2FA ola bilər) — açıqdırsa pəncərə xəbərdarlıq edir.
- **Giriş yoxlaması:** `action` sabit siyahıdan; açıq açar — bir sətir, yalnız ASCII, tanınan tip, seçimsiz (`from=`, `command=` rədd), gizli açar rədd; barmaq izi `^SHA256:[A-Za-z0-9+/]{43}$`; hesab adı `shellQuote` + sadə ad qaydası. Açarın şərhi (istifadəçi mətni) səhifədə yalnız `textContent` ilə göstərilir.
- **Məhdudiyyətlər:** real serverdə sınanmayıb (real OpenSSH + real systemd konteynerləri: Debian 12, Ubuntu 22.04, 24.04) — `docs/runbooks/ssh-access.md`. `Match` blokları yalnız Center-in hesabı üçün oxunur (`sshd -T -C user=`); başqa hesaba/ünvana parol açan `Match` yalnız Center-in öz ünvanından görünürsə tutulur. Fayl vaxtı yoxlaması fayl dəyişmədən baş verən dəyişikliyi (məs. qrup üzvlüyü) görmür. Port, `PermitRootLogin`, `AllowUsers` idarə olunmur.

## Host quraşdırması: avtomatik yeniləmə, vaxt, Docker log limiti (2026-12-24)
- **Qərar (istifadəçi):** yeni quraşdırmada quraşdırıcı qurur; mövcud serverlərdə Center-də **Server setup** düyməsi ilə (aşkarla → qur → təsdiqlə).
- **Niyə:** (1) yamaqlanmayan server — düzəldilmiş boşluq əl ilə yenilənənə qədər açıq qalır; (2) səhv saat — panelin 2FA kodları (TOTP), JWT sessiya müddətləri, fail2ban pəncərələri və log vaxtları pozulur; (3) limitsiz konteyner logu diski doldurur → Postgres dayanır → panel işləmir (əlçatanlıq).
- **Təsdiq prinsipi:** hər komponent qurulduqdan sonra serverin özündən soruşulur — `apt-config dump`-ın **yekun** dəyəri (fayl yazmaq kifayət deyil: sonra oxunan fayl üstündür), `systemctl is-enabled/is-active` taymerlər, `timedatectl NTPSynchronized` (xidmətin işləməsi kifayət deyil), konteynerin öz `HostConfig.LogConfig`-i (daemon.json-da olması kifayət deyil: Docker onu yalnız başlayanda oxuyur, konteyner isə yaradıldığı andakı ayarı saxlayır — ölçülüb).
- **Docker dayanmasın deyə:** yeni `daemon.json` restartdan əvvəl `dockerd --validate` ilə, **Docker-in öz işəsalma parametrləri ilə birlikdə** yoxlanılır (flag + fayl ziddiyyəti Docker-i qaldırmır — ölçülüb); restart alınmasa köhnə fayl geri qoyulub yenidən restart edilir. JSON olmayan fayla toxunulmur.
- **Bilərəkdən edilməyən:** avtomatik reboot (VPN hub-ı xəbərsiz sönməsin); Docker-in özünün avtomatik yenilənməsi (standart mənbələrdə yoxdur, biz də əlavə etmirik — Docker yenilənəndə konteynerlər restart olur); başqasının seçdiyi log sürücüsünü, limitini və ya vaxt xidmətini dəyişmək; `live-restore`.
- **Giriş yoxlaması:** `components` yalnız sabit siyahıdan (`updates`, `time`, `docker-logs`), hər biri bir dəfə — shell əmrinə yalnız bu adlar düşür; skript təsadüfi adla `/tmp`-ə 0700 yüklənir.
- **Məhdudiyyətlər:** real serverdə sınanmayıb (real apt: Debian 12, Ubuntu 22.04/24.04 konteynerləri; real Docker 29.10: iç-içə daemon; systemd və saat əvəzləyici ilə) — `docs/runbooks/host-setup.md`. `unattended-upgrades` nəyi quraşdıracağını sistemin öz siyahısından götürür (Debian-da stabil yeniləmələr də daxildir).

## nftables standartdır; köhnə serverlər Center-dən keçirilir (2026-12-23)
- **Qərar (istifadəçi):** yeni quraşdırmalar `FIREWALL_ENGINE=nft`; mövcud serverlər yeniləmədə özü keçmir — Center-də **Firewall engine → Switch…** düyməsi ilə, yoxlamalardan sonra.
- **Niyə:** təsdiq + avtomatik geri qaytarma, "öz ünvanını bloklama" qoruması, limitlər/kvota/Təkmil tab yalnız nft mühərrikindədir; iptables rejimi bunlarsız qalırdı.
- **Keçidin təhlükəsizliyi (`scripts/firewall-engine.sh`, dockgate prinsipi):** (1) yoxlamalar heç nə dəyişmədən: nft ≥ 1.0.2, iptables nf_tables backend, boot unit, control plane işləyir, qaydalar `firewall preview` ilə yığılır və bu nüvənin `nft -c`-sindən keçir, **bütün SSH portları qaydalardadır**, fail2ban-ın nftables hərəkətləri var; (2) `.env` surəti + geri qaytarma skripti yazılır və **systemd taymeri** qurulur (keçid müddəti + 300 s) — sessiya ölsə də işləyir; (3) keçid, sonra serverdən yoxlama (cədvəl yüklənib, SSH portu canlı setdədir, qaydalar boot üçün saxlanılıb, fail2ban jail-inin ban hərəkəti var); hər xətada geri qaytarma dərhal; (4) taymer 300 s-ə yenidən qurulur və Center **yeni SSH girişi** ilə `confirm` edir. Yeni giriş alınmasa (firewall SSH-i kəsib, Center bağlanıb) taymer iptables-i qaytarır. Cavab verməyən server 3 dəfə sınanır; serverin **rədd etdiyi** giriş təkrarlanmır (fail2ban hər rəddi sayır, 3 rədd Center-i ban edər).
- **Yeni quraşdırma:** control plane iptables bazasından təhvil alır; 120 s ərzində almasa (köhnə nft, legacy iptables ...) quraşdırıcı `.env`-i `iptables`-ə qaytarır və xəbərdarlıq edir — `.env` ilə real vəziyyət ziddiyyətdə qalmır.
- **Yol boyu tapılan iki real xəta (stenddə, real alətlərlə):** `iptables 1.8.9` (Debian 12) olmayan zəncir üçün "is incompatible, use 'nft' tool" yazır → təhvil `DOCKER-USER` olmayan hostda bitmirdi; `banaction` dəyişəndən sonra adi `fail2ban reload` jail-i **hərəkətsiz** qoyur (işləyir, heç kimi ban etmir; sonrakı reload-lar düzəltmir) → `setup-firewall.sh` və `uninstall.sh` indi jail-ləri yenidən başladır, panelin qoruma yoxlaması isə `no_action` problemini göstərir. **README-dəki köhnə təlimatla nft-ə keçmiş serverlərdə fail2ban ban etməyə bilər** — Center → Update (skript yenidən işləyir) və ya `fail2ban-client reload --restart --all` düzəldir; panel → Fail2Ban → Qoruma yoxlaması bunu göstərəcək.
- **Məhdudiyyətlər:** real serverdə sınanmayıb (yalnız konteyner stendi: real nft/iptables/fail2ban/control plane, systemd və docker əvəzləyici ilə); geri keçid (nft → iptables) Center-də yoxdur, serverdə edilir və Docker-i yenidən başladır; nft rejimində VPN cihazları və başqa konteynerlər bir-birinə yalnız qayda ilə çatır (M8, 2026-12-30-dan `containers` tipi) — yoxlama başqa konteynerləri sadalayır; `recidive` nft rejimində də `iptables-allports` ilə ban edir (işləyir — stenddə ölçülüb).

## Fail2ban: qalıcı və yoxlanılan qoruma (2026-12-23)
- **Əvvəl:** panel ban müddətini, cəhd sayını və ağ siyahını `fail2ban-client set ...` ilə yalnız işləyən jail-də dəyişirdi — reload və ya reboot hamısını geri qaytarırdı; `recidive` söndürülmüşdü (ban həmişə 1 saat); `ignoreip` yalnız localhost idi; qorumanın həqiqətən işlədiyi heç yerdə yoxlanılmırdı.
- **İndi (`internal/controlplane/f2b`):** ayarlar NovusGate-in öz faylındadır (`/etc/fail2ban/jail.d/novusgate-settings.local`; `setup-firewall.sh`-ın `novusgate.local` faylından əvvəl oxunur, açarları fərqlidir). Yazma sırası: dəyərlərin yoxlanması → fayl → `fail2ban-client -t` → `reload`; test və ya reload uğursuzdursa köhnə fayl geri qoyulur və yenidən yüklənir. **Ölçülüb (fail2ban 1.0.2):** `-t` yalnız sintaksisi və olmayan log faylını tutur, `bantime = banana`-nı xəbərdarlıqla keçirir — ona görə dəyər yoxlaması paneldədir (`Settings.Validate`); `reload` banları saxlayır.
- **Standartlar (control plane başlayanda, fayl yoxdursa bir dəfə):** `ADMIN_CIDR` ağ siyahıda; `sshd` üçün `bantime.increment` (ban hər dəfə 2× uzanır, ən çoxu 1 həftə); `recidive` aktiv (1 gündə 3 ban → bütün portlarda 1 həftə), yalnız fail2ban log faylına yazırsa. Serverin öz ilk ban/cəhd/pəncərə dəyərləri dəyişdirilmir. Adminin sonrakı ayarları növbəti başlanğıcda əvəz olunmur.
- **Yoxlama (`GET /system/fail2ban/checks`, Overview-da kart, başlanğıcda log):** fail2ban işləmir; `sshd` jail-i yoxdur; jail SSH-in dinlədiyi portu banlamır; ağ siyahı başqa faylla əvəz olunub; admin şəbəkəsi ağ siyahıda deyil; işləyən dəyərlər saxlanılandan fərqlidir; `recidive` işləmir / səhv log oxuyur / heç vaxt işə düşə bilməz (N ban üçün lazım olan vaxt ≥ pəncərə).
- **Özünü banlamaqdan qoruma:** `POST .../ban` loopback, `ADMIN_CIDR` və sorğu göndərənin ünvanını rədd edir (409 `ban_refused`) — iptables rejimində və jail banlarında da (əvvəl yalnız nft mühərrikində idi).
- **Girişin yoxlanması:** jail adı əmr sətrinə və fayl bölməsinə gedir — regex + fail2ban-ın öz bölmə adları qadağandır; müddətlər 1 dəqiqə–1 il və ya -1; cəhd 1–100; log yolu sətir sonu/boşluq qəbul etmir. Cavablarda alətin çıxışı yoxdur.
- **Center:** rədd edilmiş SSH girişi (`ssh_auth_failed`) üçün səhifə 10 saniyəlik yenilənməni dayandırır — səhv parolun təkrarlanması adminin öz IP-sini banlatdırırdı.
- **Uninstall / köhnə versiyaya rollback** ayar faylını log qovluğundan əvvəl silir: `recidive`-in log faylı yoxdursa fail2ban başlamır (ölçülüb).
- **Məhdudiyyətlər:** ictimai IP (Center-in ünvanı) avtomatik ağ siyahıya yazılmır — dinamik ev IP-sini daimi etibarlı etmək onun sonrakı sahibinə SSH-i açıq qoyardı; əl ilə ban-dan çıxarma fail2ban-ın həmin ünvan haqqındakı tarixçəsini silir (artan ban sıfırlanır); `dbpurgeage` (standart 1 gün) dəyişdirilməyib — uzun fasilə ilə qayıdan ünvanı `recidive` (log əsasında) tutur, `increment` yox; fayl əl ilə redaktə olunsa paneldəki növbəti dəyişiklik onu əvəz edir.

## Server idarəsi (P10a, 2026-10-15)
- Yalnız admin; hər dəyişiklik step-up istəyir (parol yenidən, 5 dəqiqə). Oğurlanmış sessiya tokeni parolu bilmədən hosta toxuna bilmir; parol təxmini istifadəçi başına 15 dəqiqədə 5 cəhdlə məhduddur (429).
- Komandalar allow-list ilə: yalnız docker, fail2ban, `wg-quick@wgN` restart; yalnız 5 sysctl açarı dəyər yoxlaması ilə; host adı RFC 1123; saat qurşağı zoneinfo-dan. Arqumentlər shell-dən keçmir.
- sysctl dəyişikliyi 90 s ərzində təsdiqlənməsə systemd timer köhnə dəyərləri və köhnə faylı bərpa edir (bağlantını kəsən dəyişiklik özü geri qayıdır). Reboot və upgrade üçün sözün yazılması lazımdır.
- 500 cavabları host alətinin çıxışını göstərmir (yalnız log).
- Yanlış formatlı step-up body-si təxmin sayılmır.
- Klient DNS yalnız IPv4 ünvanları qəbul edir, ona görə konfiqə və install skriptinə təhlükəsiz yazılır.

## Kömək mətnləri yoxlamasında tapılanlar (2026-10-15)
- Center reinstall yeni `.env`-i default icazə ilə yazırdı, köhnəsini isə `/tmp`-ə icazəsiz kopyalayırdı: indi `chmod 600` və `cp -p`.
- iptables rejimində `8000-9000` port aralığı olan VPN qaydası saxlanılırdı, amma tətbiq olunmurdu (iptables `a:b` istəyir): indi iptables-ə `8000:9000` gedir.

## Fərdi rollar (2026-10-20)
- Admin rol yaradır: hər bölmə üçün `none` / `view` / `edit` (bölmələr: dashboard, networks, devices, configs, groups, vpn_rules, limits, host_firewall, fail2ban, audit) və istəyə görə şəbəkələr (`network_ids`).
- Fərdi rol **operatordan çox ala bilməz**: `edit` yalnız operatorun dəyişə bildiyi bölmələrdə (networks, devices, groups, vpn_rules, limits); configs, host_firewall, fail2ban, audit, dashboard yalnız `view`. Server idarəsi, istifadəçilər, rollar, backup, tunel dəyişikliyi, host firewall dəyişiklikləri həmişə admin.
- Yoxlama serverdədir (`roleMiddleware` → `customAllows`): hər API yolu `routeSections` xəritəsindədir; xəritədə olmayan yol fərdi rola bağlıdır (test bunu tamlığına görə yoxlayır).
- Şəbəkə ilə məhdud rol: yalnız networks/devices/configs bölmələri; `/networks/{id}`, `{networkId}`, `/nodes/{id}` yollarında resursun şəbəkəsi rolun şəbəkələrində olmalıdır (403); şəbəkə yaratmaq/silmək olmaz; `GET /networks` filtrlənir.
- Rol dəyişikliyi dərhal tətbiq olunur (hər sorğuda rol oxunur). İstifadəçisi olan rol silinmir (409 `role_in_use`).
- Review düzəlişləri (2026-10-20): `devices: edit` olub `configs` olmayan rol cihaz yaradanda cavabda konfiq (private açar) gəlmir; sahəsi olan rolda yoxlana bilməyən cihaz ID-si 403 (fail closed); silinmiş şəbəkə rolun siyahısında qalır (boş siyahı = bütün şəbəkələr olduğundan avtomatik çıxarılmır), admin onu redaktorda özü götürür; 025 rollback-i fərdi rollu istifadəçilər olanda da işləyir (real Postgres-də yoxlanıb).
- Öz şəbəkələri (`scope_mode: own`, 2026-10-20): istifadəçi mövcud şəbəkələrin heç birini görmür; yalnız özü yaratdıqlarını (`owner_user_id`) görür və idarə edir. Limit (`max_networks`) tranzaksiyada istifadəçi sətri kilidlənərək sayılır — eyni anda iki sorğu limiti keçə bilmir. Sahibi yalnız admin dəyişir (`PUT /networks/{id}/owner`); sahib sorğu gövdəsindən götürülmür.

## Center: shell-ə gedən adlar (2026-12-21)
- Konteyner, image, volume və jail adları, ban ünvanı `lib/validate.js`-də yoxlanır; uyğun gəlməyənə server axtarılmadan və SSH açılmadan 400 qaytarılır.

## İki addımlı giriş (2026-12-23)
- TOTP (RFC 6238: HMAC-SHA1, 6 rəqəm, 30 s, ±1 dövr) — `internal/shared/totp`, yalnız standart kitabxana; RFC test vektorları ilə yoxlanılır.
- Sirr `users.totp_secret_enc`-də master açarla möhürlənir (`secretbox`, kontekst = istifadəçi id-si), node private key-ləri kimi. `NOVUSGATE_MASTER_KEY` yoxdursa `plain:` kimi saxlanılır (node key-ləri ilə eyni davranış).
- Kod bir dəfə işləyir: `totp_last_step` qəbul olunmuş son dövrü saxlayır, eyni və ya əvvəlki dövrün kodu rədd olunur (atomik `UPDATE ... WHERE totp_last_step < $2`).
- 10 ehtiyat kodu yalnız aktivləşdirmədə göstərilir, SHA-256 hash-i saxlanılır, hər biri bir dəfə işləyir.
- Qurulma və söndürmə parol istəyir (açıq qalmış sessiya ikinci addımı dəyişə bilməsin); söndürmə kodu da istəyir.
- Yanlış kodlar istifadəçi başına 15 dəqiqədə 5 ilə məhduddur; login-in IP limiti də qüvvədədir. Kodsuz ilk sorğu (parol düzgün) uğursuz cəhd sayılmır.
- Yanlış parol hələ də `invalid_credentials` qaytarır — ikinci addımın olub-olmadığı yalnız düzgün paroldan sonra bilinir.
- Admin başqasının ikinci addımını sıfırlaya bilir (itmiş telefon); bu, həmin istifadəçinin sessiyalarını bağlayır və audit-ə yazılır.
- "Hamı üçün məcburi" ayarı (`security_settings`) 15 saniyə keşlənir; onu yalnız özündə ikinci addım açıq olan admin aça bilir.
- Məlum məhdudiyyət: 2FA yalnız paneli qoruyur — Center-ə giriş tək master parolladır (2026-12-23). Server əməliyyatlarının step-up-ı hələ yalnız parol soruşur.
