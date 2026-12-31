# Monitorinq: Prometheus, Grafana, OpenTelemetry, Loki

Panel: **Settings → System → Monitoring**. Üç modul var, hamısı standart olaraq sönülüdür və birlikdə işləyə bilər:

| Modul | Kim başlayır | Nə vaxt |
|---|---|---|
| **Prometheus reads the numbers** | Prometheus VPN-dən gəlib oxuyur | öz Prometheus-unuz var |
| **Send the numbers (OpenTelemetry)** | server dəqiqədə bir dəfə göndərir | bulud xidməti (Grafana Cloud, New Relic) və ya öz kollektorunuz; sistem VPN-ə gələ bilmir |
| **Send the log (Loki)** | server yeni sətirləri 5 saniyədən bir göndərir | kim daxil olub, kim nəyi dəyişib, nə banlanıb: bir yerdə axtarmaq üçün |

İlk iki modulun rəqəmləri eynidir. Bir neçə NovusGate serveri bir Grafana səhifəsində görünür. Eyni server eyni Prometheus-a hər iki yolla verilməməlidir: iki ayrı server kimi sayılar.

Kod: `server/internal/controlplane/metrics/` (rəqəmlərin ümumi forması, sonrakı modullar üçün də), `api/rest/metrics_collect.go` (yığılması), `api/rest/monitoring_handlers.go` (ayarlar, token, oxunma), `api/rest/monitoring_push.go` və `controlplane/otlp/` (göndərmə), `controlplane/logs/` və `api/rest/monitoring_logs.go` (log), `web/public/grafana-novusgate.json` və `grafana-novusgate-logs.json` (dashboard-lar).

## Prometheus: qurulma

Prometheus və Grafana **başqa kompüterdə** olmalıdır: sönmüş server öz sönməsini göstərə bilmir.

1. Həmin kompüteri paneldə şəbəkələrdən birinə cihaz kimi əlavə edin. Admin VPN lazım deyil: rəqəmlər hər şəbəkənin hub ünvanından oxunur.
2. Paneldə **Let Prometheus read the numbers of this server** → **Save**. Token yaranır və yalnız bir dəfə göstərilir.
3. Göstərilən mətni `prometheus.yml`-ə yapışdırın, Prometheus-u yenidən başladın. Bir dəqiqə ərzində kartda **Is read** yazılmalıdır.
4. **Download the dashboard** → Grafana-da Dashboards → New → Import.

**Dashboard-un yeni variantı** (NovusGate yeniləməsindən sonra) Grafana-ya özü düşmür: faylı paneldən yenidən yükləyib eyni yolla idxal edin və **Import (Overwrite)** basın. Köhnənin yerinə yazılır. Orada özünüz etdiyiniz dəyişikliklər də əvəz olunur, əvvəlki variant Grafana-nın versiya siyahısında qalır. Log dashboard-u üçün də belədir.

**Bir neçə server:** hər serverin öz tokeni var, ona görə hər biri üçün ayrıca `scrape_configs` bəndi lazımdır. Prometheus eyni `job_name`-i iki dəfə qəbul etmir, dashboard isə `job="novusgate"` axtarır. Bəndlərə fərqli ad verib etiketi geri qaytarın:

```yaml
scrape_configs:
  - job_name: novusgate-berlin
    scrape_interval: 60s
    metrics_path: /api/v1/metrics
    authorization:
      credentials: '<token>'
    static_configs:
      - targets: ['10.10.0.1:8080']
    relabel_configs:
      - { target_label: job, replacement: novusgate }
      - { target_label: instance, replacement: berlin }
```

`instance` sətri istəyə bağlıdır: dashboard-da ünvan əvəzinə ad görünür. Adı dəyişəndə köhnə və yeni ad bir neçə dəqiqə birlikdə sayılır.

**CPU, yaddaş və disk qrafikləri** bu modulda yoxdur: onlar üçün serverdə Prometheus-un öz `node_exporter`-i var. Portunu (9100) yalnız VPN-ə açın. Disk, yaddaş və CPU haqqında *mesaj* üçün `notifications.md`.

## OpenTelemetry: qurulma

1. Xidmətdə OpenTelemetry (OTLP) ünvanını və açarı götürün. Protokol **OTLP/HTTP, protobuf** olmalıdır (gRPC yox).
2. Paneldə **Send the numbers (OpenTelemetry)** bölməsini açın, ünvanı və başlıqları yazıb **Save** basın. Sonda `/v1/metrics` yoxdursa, əlavə olunur.
3. **Send now.** Xəta varsa, səbəb orada yazılır.

| Xidmət | Ünvan | Başlıq |
|---|---|---|
| Grafana Cloud | `https://otlp-gateway-<region>.grafana.net/otlp` | stack-in **OpenTelemetry** bölməsinin verdiyi `OTEL_EXPORTER_OTLP_HEADERS` sətri; olduğu kimi yapışdırılır (`export` və dırnaqla da) |
| New Relic | `https://otlp.nr-data.net` (EU: `https://otlp.eu01.nr-data.net`) | `api-key: <license key>` |
| Dynatrace | `https://<environment-id>.live.dynatrace.com/api/v2/otlp` | `Authorization: Bearer <platform token>` |
| Öz Prometheus (3.x) | `http://<VPN ünvanı>:9090/api/v1/otlp`; Prometheus `--web.enable-otlp-receiver` ilə başladılmalıdır | lazım deyil |
| Öz OpenTelemetry Collector | `http://<VPN ünvanı>:4318` | kollektorun ayarına görə |

Ünvanlar xidmətlərin öz sənədlərindən götürülüb (2026-12-29); bulud xidmətlərinin özündə sınanmayıb.

- **Datadog birbaşa uyğun deyil:** onun ünvanı sayğacları yalnız "delta" formasında götürür, bizim yığılan sayğacları isə uğur cavabı verib atır. Araya `cumulativetodelta` prosessorlu OpenTelemetry Collector qoyun. **Dynatrace** üçün bu tələbin olub-olmadığı onun sənədində tapılmadı: trafik qrafiki boşdursa, eyni yolu işlədin.
- **Grafana səhifəsi:** eyni fayl (**Prometheus reads the numbers** bölməsində yüklənir) Prometheus-a və Grafana Cloud-a göndərilən rəqəmlərlə də işləyir. Server orada hostun adı ilə görünür (kartda yazılıb); hər serverin host adı fərqli olmalıdır.
- **Həcm (ölçülüb):** cihaz rəqəmləri açıq olanda 100 cihaz 35 KB (gzip ilə 1.3 KB), 1000 cihaz 344 KB (33 KB) bir göndərişdə. New Relic-in limiti sıxılmamış 1 MB-dır, təxminən 2900 cihaz.
- **Başqa master açarla bərpa olunmuş bazada** başlıqlar açılmır: kartda səbəb yazılır, onları yenidən daxil edin. Prometheus modulu işləməyə davam edir.
- **Göndərilmə alınmayanda** növbəti dəqiqə təkrar olunur. Sayğaclar yığılan olduğuna görə trafik itmir, yalnız aradakı nöqtələr boş qalır.
- **Sönmüş server** göndərmir: Grafana səhifəsində 5 dəqiqədən sonra **Servers silent** artır, başqa server yoxdursa, qutularda **No data** yazılır; server siyahıda bir gün qalır. Mesaj üçün: `notifications.md`, kənar izləmə.

## Log (Loki): qurulma

1. Loki **3.0 və ya daha yeni** olmalıdır və başqa kompüterdə (Grafana ilə bir yerdə ola bilər). Həmin kompüteri VPN-ə cihaz kimi əlavə edin.
2. Paneldə **Send the log (Loki)** bölməsinə ünvanı yazın, məsələn `http://10.10.0.5:3100`, **Save** basın. `/otlp/v1/logs` yazılmayıbsa, əlavə olunur (köhnə `/loki/api/v1/push` ünvanı da çevrilir).
3. **Send a test line.** Xəta varsa, səbəb orada yazılır.
4. Grafana-da Loki-ni məlumat mənbəyi kimi əlavə edin, bölmədən yüklənən faylı Dashboards → New → Import ilə idxal edin.

| Xidmət | Ünvan | Başlıq |
|---|---|---|
| Öz Loki | `http://<VPN ünvanı>:3100` | lazım deyil; `auth_enabled: true` olan Loki üçün `X-Scope-OrgID: <tenant>` |
| Öz Loki başqa portda və ya https proksisi arxasında | sonunda `/otlp` ilə: `https://loki.example.com/otlp` | proksinin ayarına görə |
| Grafana Cloud, New Relic, Dynatrace | rəqəmlərin göndərildiyi ünvan (yuxarıdakı cədvəl) | eyni; Dynatrace tokeninə `openpipeline:logs:ingest` icazəsi də lazımdır |
| Öz OpenTelemetry Collector | `http://<VPN ünvanı>:4318` | kollektorun ayarına görə |

**Nə göndərilir.** Serverin öz log-u, yəni `docker logs novusgate-control-plane` ilə görünən sətirlər. Hər sətir mətndir, sahələri ayrıca da ötürülür:

| Sətir | Nə vaxt |
|---|---|
| `login user=… ip=…` | giriş |
| `login failed user=… ip=… status=…` | uğursuz giriş. Bazada olmayan ad `unknown` yazılır: insanlar o sahəyə səhvən parol yazır |
| `change what="…" user=… ip=… action=… path=…` | paneldə və ya API ilə edilən hər dəyişiklik |
| `fail2ban ban ip=… jail=…` | Fail2Ban ünvan bağlayıb |
| `device online` / `device offline` `node=… network=…` | cihaz qoşulub / 5 dəqiqədir səssizdir |
| `traffic quota node=… text="…"` | trafik kvotasının 80%-i və ya hamısı |
| `notification sent kind=… text="…"` | göndərilmiş bildiriş. Disk, yaddaş və CPU xəbərdarlıqları log-a yalnız belə düşür, yəni bildirişlər açıqdırsa |
| qalanları | proqramın öz sətirləri: firewall, WireGuard, DNS, xətalar |

**Nə göndərilmir:** panelə gələn hər sorğunun sətri (yalnız 5xx xətaları, ünvansız), `debug` sətirləri, WireGuard açarları (`[key]` yazılır), parollar, cihazların VPN-ə qoşulduğu ünvanlar. Hostun jurnalı (SSH) və nginx log-u da yox: onlar üçün serverdə Grafana Alloy qurun.

- **Sətirlərdə adlar və ünvanlar var:** istifadəçi və cihaz adları, girişin edildiyi IP, banlanan IP. Loki-ni görən hər kəs onları görür.
- **Axtarış (LogQL):** `{service_name="novusgate"} |~ "^login failed "`; bir istifadəçi: `{service_name="novusgate"} | user="admin"`; bir server: `{service_name="novusgate"} | service_instance_id="vpn1"`.
- **Loki cavab verməyəndə** sətirlər yaddaşda gözləyir: 4 MB (təxminən 10 000 sətir), ən çoxu 3 gün; artıq gələndə ən köhnələri atılır və kartda sayılır. Xəta olandan sonra növbəti cəhd bir dəqiqə sonradır.
- **Control plane dayananda** son sətirlər göndərilir (5 saniyəyə qədər). O anda Loki cavab vermirsə, gözləyən sətirlər itir, amma `docker logs`-da qalır.
- Modul açılandan əvvəlki sətirlər göndərilmir. `LOG_LEVEL=warn` və ya `error` olsa da, `info` sətirləri göndərilir.

## Nə verilir (rəqəmlər)

| Göstərici | Mənası |
|---|---|
| `novusgate_build_info{version}` | həmişə 1; etiket NovusGate versiyasıdır |
| `novusgate_network_up`, `novusgate_network_dns_up` | şəbəkənin WireGuard interfeysi / hub DNS-i işləyir |
| `novusgate_network_devices{status}` | cihazların sayı: `online`, `offline`, `pending`, `expired` |
| `novusgate_network_receive_bytes_total`, `novusgate_network_transmit_bytes_total` | interfeysin sayğacları (interfeys yenidən qalxanda sıfırlanır) |
| `novusgate_fail2ban_up`, `novusgate_fail2ban_banned{jail}`, `novusgate_fail2ban_bans_total{jail}` | Fail2Ban |
| `novusgate_firewall_up` | yalnız nftables mühərrikində: paneldəki firewall serverdə yüklənib |
| `novusgate_peers_in_sync` | interfeyslərdəki cihazlar paneldəki kimidir |
| `novusgate_device_up`, `novusgate_device_receive_bytes_total`, `novusgate_device_transmit_bytes_total`, `novusgate_device_last_seen_timestamp_seconds` | cihaz üzrə, `device` etiketi ilə; yalnız **Also give the numbers of every device** açıqdırsa |

Şəbəkə göstəricilərində `network` və `interface` etiketi var. Açar, cihaz ünvanı və bloklanmış ünvan verilmir. Rəqəm oxunmayanda cavab 500-dür: köhnə və ya sıfır rəqəm göndərilmir.

## Problem olanda

| Kartda | Səbəb |
|---|---|
| Not accepted, `refused (401)` / `(403)` | açar səhvdir və ya başlığın adı düz deyil |
| Not accepted, `nothing takes metrics at this address (404)` | ünvan səhvdir və ya Prometheus `--web.enable-otlp-receiver`-siz işləyir |
| Not accepted, `not reachable: …` və ya `no answer in time` | ünvan cavab vermir və ya hostinq serverdən çıxışı bağlayıb; `http://` yalnız daxili ünvana icazəlidir |
| Not accepted, `the address does not answer in HTTP` | port səhvdir: kollektorda HTTP üçün 4318-dir, 4317 gRPC-dir |
| Not accepted, `N numbers were not accepted: …` | xidmət bir hissəsini götürməyib, səbəb onun sözləridir |
| Not accepted, `nothing takes logs at this address (404)` | Loki 3.0-dan köhnədir və ya ünvan səhvdir. Loki 3100-dən başqa portdadırsa, ünvanın sonunda `/otlp` olmalıdır |
| Not accepted, `answered 503 …` / `answered 500 …` (`empty ring`) | Loki yenicə başlayır: sətirlər gözləyir, bir dəqiqədən sonra göndərilir |
| Not accepted, `answered 400 …` (`entry too far behind`) | Loki eyni serverdən gələn, bir saatdan köhnə sətri götürmür: adətən serverin saatı irəli gedib geri qayıdanda. Həmin sətirlər itir, yeniləri göndərilir |
| `N lines did not get through` | növbəyə sığmayan və ya xidmətin qəbul etmədiyi sətirlər, control plane başlayandan və ya ayar dəyişəndən bəri |
| Not accepted, `the stored headers cannot be opened …` | baza başqa master açarla bərpa olunub: başlıqları yenidən yazın |
| Not sent yet | control plane yenicə başlayıb: ilk göndərilmə bir dəqiqədən sonradır |
| Nobody reads yet | Prometheus hələ gəlməyib: VPN bağlantısını və `targets` ünvanını yoxlayın. Oxunmalar yaddaşdadır, control plane yenidən başlayanda bir dəqiqə bu yazı görünür |
| Reads stopped | əvvəl oxunurdu, sonra kəsildi: Prometheus və ya onun VPN-i dayanıb |
| Read refused, "not in the VPN" | sorğu VPN-dən kənar ünvandan gəlib |
| Read refused, "token" | token köhnədir: **New token**, sonra mətni yenidən yapışdırın |
| Reading failed | server rəqəmləri yığa bilməyib, səbəb yanında yazılır |

Prometheus tərəfdə: `http://<prometheus>:9090/targets`.

**Söndürmək:** açarı götürüb **Save**: ünvan dərhal 404 verir. Token yalnız **New token** ilə ləğv olunur.

## Yoxlanılıb: rəqəmlər dashboard-unun görünüşü (2026-12-30)

Grafana 13.4.1, 12.4.18 və 11.6.16, real Prometheus. Rəqəmlər sınaq proqramından: üç server, 24 saat, uzun adlar, biri susur, bir şəbəkə sönükdür.

- heç bir panelin və bölmənin başlığı kəsilmir: üç versiyada menyu açıq 1280 və 1440 px, 390 və 360 px; 13.4.1-də 1920 və 768 px də. Əvvəl 1280 və 1440 px-də altı qutunun altısının başlığı kəsilirdi;
- 13.4.1-də bir serverlə, məlumat olmayanda və cihaz rəqəmləri sönülü olanda da; cihaz panelləri boş olanda hansı açarın yandırılmalı olduğunu yazır;
- sorğular dəyişməyib (köhnə faylla tutuşdurulub);
- paneldən yüklənən fayl köhnə dashboard-un üstünə Grafana-nın öz Import səhifəsindən idxal edildi: ikinci surət yaranmadı.

**Məhdudiyyət:** menyu açıq 1280 px-də üç kiçik qrafikin altındakı siyahıda uzun adlar sürüşdürüləndə görünür. **WireGuard and DNS** və **Protection** zolaqlarının yanında çox uzun server adının əvvəli kəsilir, şəbəkənin adı qalır. Grafana 11-də telefonda üç sətrə bükülən ad cədvəl xanasından daşır (12 və 13-də yox).

## Yoxlanılıb: log modulu (2026-12-29)

Məhsul image-ləri, real WireGuard, VPN cihazı kimi ayrıca konteynerdə Loki 3.7.11, kirayəçi (tenant) tələb edən ikinci Loki, OpenTelemetry Collector contrib 0.167.0, Grafana 13.4.1:

- **sətirlər serverin öz log-u ilə tutuşduruldu** (vaxt, səviyyə, sıra): Loki dayandırılıb-başladılanda 25, VPN bağlantısı 4 dəqiqə kəsiləndə 11, control plane yenidən başlayanda 53 sətir; itən və təkrarlanan yoxdur;
- Loki qayıdandan təxminən bir dəqiqə sonra gözləyən sətirlər özü getdi;
- control plane dayananda son `Server stopped` sətri də çatdı;
- real hadisələr: giriş, uğursuz giriş, olmayan ad (`unknown`), cihazın yaradılması və silinməsi, `fail2ban-client` ilə real ban (13 saniyəyə), cihazın ayrılması və qayıtması;
- Loki-dəki 195 sətirdə WireGuard açarı, parol, səhvən ad sahəsinə yazılan mətn, başlıqdakı açar və cihazın VPN-dən kənar ünvanı yoxdur; bazanın dump-ında başlıqların açarı açıq görünmür;
- kartda aydın səbəb: səhv açar, kirayəçisiz sorğu, gRPC portu, `http`/`https` qarışıqlığı, bağlı port, olmayan cihaz, Loki olmayan xidmət;
- başqa xidmətin ünvanı başlıqlar yenidən yazılmadan saxlanılmadı; serverin öz ünvanı rədd edildi;
- OpenTelemetry Collector-dan keçən sətirlər Loki-yə eyni sahələrlə çatdı;
- dəstəklənən ən köhnə versiyaya, Loki 3.0.0-a da göndəriş işləyir;
- dashboard: bütün sorğular Loki 3.7.11 və 3.0.0-da; Grafana-da bir neçə serverlə, bir serverlə və məlumat olmayanda; 390, 1280 (menyu açıq), 1440 və 1920 px-də kəsilən başlıq və ünvan yoxdur;
- miqrasiya 034-ün rollback-i bazanın surətində: log sütunları silindi, digər iki modulun ayarları qaldı;
- kart: az/en, işıqlı və qaranlıq, 1280 və 390 px.

**Yoxlanılmayıb:** bulud xidmətlərinin özü (Grafana Cloud, New Relic, Dynatrace, Datadog); real internet serveri; günlərlə işləmə; növbənin 4 MB həddi canlı serverdə (testdə yoxlanılıb).

## Yoxlanılıb: OpenTelemetry modulu (2026-12-29)

Məhsul image-ləri, real WireGuard, VPN cihazı kimi ayrıca konteynerdə OpenTelemetry Collector contrib 0.167.0 (açar tələb edir) və Prometheus (`--web.enable-otlp-receiver`), Grafana 13.4.1:

- göndərilən baytlar rəsmi `opentelemetry-proto` kitabxanasının yazdığı ilə eynidir; kollektor adları, etiketləri və sayğacların növünü düzgün oxudu;
- server hər dəqiqə özü göndərir; Prometheus bütün adları dəyişmədən saxladı (`job=novusgate`, `instance` = hostun adı); dashboard-un bütün sorğuları göndərilən rəqəmlərlə cavab verdi;
- `https://` kollektor host adı ilə; tanınmayan və ya başqa ada aid sertifikat rədd edildi;
- kartda aydın səbəb: səhv açar, gRPC portu, `http`/`https` qarışıqlığı, susan xidmət (12 saniyədən sonra); xidmət qayıdanda server özü bərpa oldu, log-da bir xəbərdarlıq və bir bərpa sətri;
- `export OTEL_EXPORTER_OTLP_HEADERS="…"` sətri olduğu kimi yapışdırıldı və qəbul olundu; log-da açar yoxdur;
- başqa xidmətin ünvanı başlıqlar yenidən yazılmadan saxlanılmadı; serverin öz ünvanı rədd edildi;
- control plane dayandırıldı: 5 dəqiqədən sonra **Servers silent** 1, qutularda **No data**, server siyahıda "No"; geri qayıdanda hamısı bərpa olundu;
- Datadog üçün tövsiyə olunan `cumulativetodelta` prosessoru sayğacları "delta"ya çevirdi (kollektorda, Datadog-un özündə yox);
- miqrasiya 033-ün rollback-i bazanın surətində: OpenTelemetry sütunları silindi, Prometheus modulunun ayarları qaldı;
- kart: az/en, işıqlı və qaranlıq, 1280 və 390 px.

**Yoxlanılmayıb:** bulud xidmətlərinin özü (Grafana Cloud, New Relic, Dynatrace, Datadog); real internet serveri; günlərlə işləmə.

## Yoxlanılıb: Prometheus modulu (2026-12-29)

Məhsul image-ləri, real WireGuard (Ubuntu 24.04 systemd konteyneri), ayrıca konteynerdə VPN cihazı kimi Prometheus (`latest`) və Grafana 13.4.1:

- paneldəki mətn dəyişmədən Prometheus-a verildi, oxunma işlədi; `promtool check metrics` təmizdir (adında `"` olan cihazla da);
- dashboard-un bütün panelləri məlumat göstərdi; söndürülmüş şəbəkə, cavab verməyən server və yeni bloklar göründü;
- düzgün token VPN-dən kənardan 403 aldı (`X-Real-IP` ilə VPN ünvanı iddia edəndə də); səhv token 401; token başqa endpoint-i açmadı; log-da token yoxdur;
- kart: az/en, işıqlı və qaranlıq, 1280 və 390 px;
- nftables mühərriki (host `setup-firewall.sh` ilə hazırlanıb): VPN-dən oxunma 200, kənardan 8080 bağlı, `novusgate_firewall_up` 1; host hazır olmayanda 0;
- yuxarıdakı "bir neçə server" nümunəsi real Prometheus-da: hər iki server dashboard-da öz adı ilə.

**Yoxlanılmayıb:** real internet serveri; bir neçə real server bir Grafana-da; uzun müddətli (günlərlə) işləmə; çoxlu cihazla (yüzlərlə) oxunma vaxtı.
