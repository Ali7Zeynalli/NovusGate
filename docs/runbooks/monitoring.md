# Monitorinq: Prometheus və Grafana

Panel: **Settings → System → Monitoring**. Standart olaraq sönülüdür. Prometheus serverin rəqəmlərini dəqiqədə bir dəfə oxuyub tarixçəsini saxlayır, Grafana onları qrafikdə göstərir. Bir neçə NovusGate serveri bir Grafana səhifəsində görünür.

Kod: `server/internal/controlplane/metrics/` (rəqəmlərin ümumi forması, sonrakı modullar üçün də), `api/rest/metrics_collect.go` (yığılması), `api/rest/monitoring_handlers.go` (ayarlar, token, oxunma), `web/public/grafana-novusgate.json` (dashboard).

## Qurulma

Prometheus və Grafana **başqa kompüterdə** olmalıdır: sönmüş server öz sönməsini göstərə bilmir.

1. Həmin kompüteri paneldə şəbəkələrdən birinə cihaz kimi əlavə edin. Admin VPN lazım deyil: rəqəmlər hər şəbəkənin hub ünvanından oxunur.
2. Paneldə **Let Prometheus read the numbers of this server** → **Save**. Token yaranır və yalnız bir dəfə göstərilir.
3. Göstərilən mətni `prometheus.yml`-ə yapışdırın, Prometheus-u yenidən başladın. Bir dəqiqə ərzində kartda **Is read** yazılmalıdır.
4. **Download the dashboard** → Grafana-da Dashboards → New → Import.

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

## Nə verilir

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
| Nobody reads yet | Prometheus hələ gəlməyib: VPN bağlantısını və `targets` ünvanını yoxlayın. Oxunmalar yaddaşdadır, control plane yenidən başlayanda bir dəqiqə bu yazı görünür |
| Reads stopped | əvvəl oxunurdu, sonra kəsildi: Prometheus və ya onun VPN-i dayanıb |
| Read refused, "not in the VPN" | sorğu VPN-dən kənar ünvandan gəlib |
| Read refused, "token" | token köhnədir: **New token**, sonra mətni yenidən yapışdırın |
| Reading failed | server rəqəmləri yığa bilməyib, səbəb yanında yazılır |

Prometheus tərəfdə: `http://<prometheus>:9090/targets`.

**Söndürmək:** açarı götürüb **Save**: ünvan dərhal 404 verir. Token yalnız **New token** ilə ləğv olunur.

## Yoxlanılıb (2026-12-29)

Məhsul image-ləri, real WireGuard (Ubuntu 24.04 systemd konteyneri), ayrıca konteynerdə VPN cihazı kimi Prometheus (`latest`) və Grafana 13.4.1:

- paneldəki mətn dəyişmədən Prometheus-a verildi, oxunma işlədi; `promtool check metrics` təmizdir (adında `"` olan cihazla da);
- dashboard-un bütün panelləri məlumat göstərdi; söndürülmüş şəbəkə, cavab verməyən server və yeni bloklar göründü;
- düzgün token VPN-dən kənardan 403 aldı (`X-Real-IP` ilə VPN ünvanı iddia edəndə də); səhv token 401; token başqa endpoint-i açmadı; log-da token yoxdur;
- kart: az/en, işıqlı və qaranlıq, 1280 və 390 px;
- nftables mühərriki (host `setup-firewall.sh` ilə hazırlanıb): VPN-dən oxunma 200, kənardan 8080 bağlı, `novusgate_firewall_up` 1; host hazır olmayanda 0;
- yuxarıdakı "bir neçə server" nümunəsi real Prometheus-da: hər iki server dashboard-da öz adı ilə.

**Yoxlanılmayıb:** real internet serveri; bir neçə real server bir Grafana-da; uzun müddətli (günlərlə) işləmə; çoxlu cihazla (yüzlərlə) oxunma vaxtı.
