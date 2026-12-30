# Data modeli

Migration-lar `server/internal/controlplane/store/migrations_sql/` qovluğundadır. Ardıcıl tətbiq olunur, tətbiq olunanlar `schema_migrations` cədvəlində qeyd edilir. Rollback faylları `store/migrations_rollback/` qovluğundadır və `psql` ilə əl ilə işə salınır.

## `sessions` (007, P4a)
| Sütun | Tip | Qeyd |
|---|---|---|
| `id` | UUID PK | `gen_random_uuid()` |
| `token_hash` | TEXT UNIQUE NOT NULL | bearer tokenin SHA-256 hex-i; token özü saxlanılmır |
| `user_id` | UUID NOT NULL | `users(id)`, `ON DELETE CASCADE` |
| `created_at` | TIMESTAMPTZ | login vaxtı |
| `expires_at` | TIMESTAMPTZ NOT NULL | `created_at + 24h` |
| `last_used_at` | TIMESTAMPTZ | son istifadə (dəqiqədə ən çox bir yenilənmə) |

- **İndekslər:** `idx_sessions_user (user_id)`, `idx_sessions_expires (expires_at)`.
- **Rollback:** `migrations_rollback/007_sessions.down.sql`. Bütün istifadəçilər logout olur. Köhnə binary bu cədvəli oxumur.

## `enrollment_tokens` (008, P4b)
| Sütun | Tip | Qeyd |
|---|---|---|
| `id` | UUID PK | `gen_random_uuid()` |
| `node_id` | UUID NOT NULL | `nodes(id)`, `ON DELETE CASCADE` |
| `token_hash` | TEXT UNIQUE NOT NULL | install skriptindəki tokenin SHA-256 hex-i |
| `created_at` | TIMESTAMPTZ | skriptin yaradıldığı vaxt |
| `expires_at` | TIMESTAMPTZ NOT NULL | `created_at + 15 dəq` |
| `used_at` | TIMESTAMPTZ NULL | checkin-də doldurulur; doludursa token keçərsizdir |

- **İndeks:** `idx_enrollment_tokens_node (node_id)`.
- **Rollback:** `migrations_rollback/008_enrollment_tokens.down.sql`. İşlənməmiş install skriptləri işləməz olur.

## 009 (P4c): node key-ləri və audit istifadəçisi
- **`nodes.private_key_enc` TEXT NULL:** node-un WireGuard private key-i. Format: `v1:…` (AES-GCM) və ya `plain:…` (master açar yoxdursa). Node JSON-da əvəzinə `has_config` (`private_key_enc IS NOT NULL`) qaytarılır.
- **`firewall_audit_log.user_id` UUID NULL:** `users(id)`, `ON DELETE SET NULL`.
- **Rollback (sıra vacibdir):**
  1. control-plane dayandırılır (`docker compose stop control-plane`), əks halda restart olanda 009 yenidən tətbiq olunur;
  2. yeni image və eyni `MASTER_KEY` ilə key-lər label-ə geri yazılır: `docker compose run --rm control-plane keys-to-labels`;
  3. `migrations_rollback/009_node_keys_and_audit_user.down.sql` psql ilə işə salınır, sonra köhnə image başladılır.

  Down faylı key-lər yalnız sütunda olduqca işləməkdən imtina edir.

## `node_traffic_samples` (010, P8)
Node-ların trafik tarixçəsi. Control-plane hər 5 dəqiqədən bir hər node-un kumulyativ WireGuard sayğaclarını yazır və 30 gündən köhnə nümunələri silir.

| Sütun | Tip | Qeyd |
|---|---|---|
| `node_id` | UUID | `nodes(id)`, `ON DELETE CASCADE` |
| `sampled_at` | TIMESTAMPTZ | nümunə vaxtı |
| `rx_bytes`, `tx_bytes` | BIGINT | hub-un bu peer üçün saydığı kumulyativ baytlar |

- PK `(node_id, sampled_at)`, indeks `sampled_at` (retention üçün).
- Sayğac interfeys yenidən qalxanda sıfırlanır; API azalmanı sıfırdan başlayan say kimi hesablayır.
- Rollback: `migrations_rollback/010_node_traffic_samples.down.sql`.

## `notification_settings` (011, P8; 028)
Bildiriş ayarları. Cədvəldə tək sətir var (`id = 1`, `CHECK`).

| Sütun | Tip | Qeyd |
|---|---|---|
| `enabled` | BOOLEAN | default `false`; Telegram kanalının açarı |
| `chat_id` | TEXT | default `''` |
| `bot_token_enc` | TEXT NULL | `NOVUSGATE_MASTER_KEY` ilə möhürlənir, kontekst `notification_settings.bot_token`. Master açar yoxdursa `plain:` prefiksi ilə saxlanılır. |
| `node_offline`, `node_expired`, `fail2ban_ban`, `firewall_change` | BOOLEAN | default `true` |
| `updated_at` | TIMESTAMPTZ | |

- Sətir yoxdursa API default-ları qaytarır: söndürülüb, bütün hadisələr açıqdır, token yoxdur.
- **028 (2026-12-28)** əlavə edir:
  - email: `email_enabled`, `smtp_host`, `smtp_port` (587), `smtp_security` (`starttls`/`tls`/`none`), `smtp_username`, `smtp_password_enc`, `email_from`, `email_to` (vergüllə);
  - webhook: `webhook_enabled`, `webhook_url_enc`, `webhook_secret_enc`, `webhook_format` (`json`/`slack`/`discord`);
  - hadisələr: `disk_full`, `memory_high`, `cpu_high`, `reboot_required`, `security_updates` (default `true`) və `disk_threshold` (85), `memory_threshold`, `cpu_threshold` (90), `CHECK` 50–99.
  - `_enc` sütunları token kimi möhürlənir, hər birinin konteksti öz sütunudur (`notification_settings.smtp_password` və s.).
- **029 (2026-12-28)** kənar izləmə üçün `heartbeat_enabled` (default `false`) və `heartbeat_url_enc` (kontekst `notification_settings.heartbeat_url`) əlavə edir.
- **030 (2026-12-28)** `wireguard_down` hadisəsini əlavə edir (default `true`).
- **031 (2026-12-28)** `web_down` hadisəsini əlavə edir (default `true`).
- Rollback: `migrations_rollback/031_web_down.down.sql`, `migrations_rollback/030_wireguard_down.down.sql`, `migrations_rollback/029_heartbeat.down.sql` (ünvan itir), `migrations_rollback/028_notification_channels.down.sql` (email və webhook sirləri itir, Telegram qalır), `migrations_rollback/011_notification_settings.down.sql`.

## `monitoring_settings` (032, 2026-12-29)
Monitorinq modulları. Cədvəldə tək sətir var (`id = 1`, `CHECK`); sətir yoxdursa hər şey sönülüdür.

| Sütun | Tip | Qeyd |
|---|---|---|
| `prometheus_enabled` | BOOLEAN | default `false` |
| `prometheus_token_hash` | TEXT | tokenin SHA-256-sı, `''` token yoxdur; tokenin özü saxlanılmır |
| `prometheus_token_at` | TIMESTAMPTZ NULL | token nə vaxt yaradılıb |
| `device_metrics` | BOOLEAN | default `false`; cihaz üzrə rəqəmlər, adları ilə |
| `updated_at` | TIMESTAMPTZ | |

- **033 (2026-12-29)** OpenTelemetry modulu üçün `otlp_enabled` (default `false`), `otlp_url` (default `''`, sirr deyil) və `otlp_headers_enc` (TEXT NULL; `NOVUSGATE_MASTER_KEY` ilə möhürlənir, kontekst `monitoring_settings.otlp_headers`) əlavə edir. Rollback: `migrations_rollback/033_monitoring_otlp.down.sql` (ünvan və açarlar itir, Prometheus modulu qalır).
- **034 (2026-12-29)** log modulu üçün eyni üç sütun: `logs_enabled` (default `false`), `logs_url` (default `''`) və `logs_headers_enc` (kontekst `monitoring_settings.logs_headers`). Sətirlərin özü bazaya yazılmır. Rollback: `migrations_rollback/034_monitoring_logs.down.sql` (ünvan və açarlar itir, qalan modullar qalır).
- Rollback: `migrations_rollback/032_monitoring.down.sql` ayarları və tokeni silir, boş cədvəl qalır (köhnə versiya ondan istifadə etmir).

## `fw_history` (012, P3c)
Firewall dəyişiklik tarixçəsi. Hər tətbiq olunmuş dəyişiklikdən sonrakı engine vəziyyəti bir sətirdə saxlanılır.

| Sütun | Tip | Qeyd |
|---|---|---|
| `id` | UUID | PK (tətbiq yaradır) |
| `created_at` | TIMESTAMPTZ | indeks `created_at DESC` |
| `user_id` | UUID NULL | `users(id)`, `ON DELETE SET NULL` |
| `action` | TEXT | `METHOD path`, `baseline` və ya `restore <vaxt>` |
| `state` | JSONB | `{"services","ip_rules","forwards","egress_node_ids"}` |

- Ən yeni 200 sətir saxlanılır, köhnələri insert ilə eyni transaksiyada silinir.
- İlk yazıdan əvvəl `baseline` sətri əlavə olunur: dəyişiklikdən əvvəlki vəziyyət.
- Təsdiq gözləyən dəyişiklik yalnız Confirm-dən sonra yazılır, rollback olunan dəyişiklik heç vaxt yazılmır.
- Rollback: `migrations_rollback/012_fw_history.down.sql`.

## `node_groups`, `node_group_members` (013, P9a)
| Cədvəl | Sütunlar | Qeyd |
|---|---|---|
| `node_groups` | `id` UUID PK, `name` VARCHAR(100) UNIQUE, `description` TEXT, `created_at` TIMESTAMPTZ | |
| `node_group_members` | `group_id` → `node_groups` (CASCADE), `node_id` → `nodes` (CASCADE) | PK `(group_id, node_id)`, indeks `node_id` |

- `firewall_rules.source_group_id` / `dest_group_id` → `node_groups(id)` `ON DELETE RESTRICT`: qayda istifadə etdiyi qrupu silməyə imkan vermir.
- `source_type`/`dest_type` CHECK-ə `group` əlavə olunub.
- **036 (2026-12-30):** eyni CHECK-lərə `containers` (bu serverdəki Docker konteynerləri) əlavə olunub; ayrıca sütun yoxdur. Rollback: `migrations_rollback/036_container_rules.down.sql` (belə qaydaları **silir**, köhnə sxem onları saxlaya bilmir).
- Rollback: `migrations_rollback/013_node_groups.down.sql`.

## `users.role` (014, P9a)
- `role` TEXT NOT NULL DEFAULT `'admin'`, CHECK `admin`/`operator`/`viewer`. Mövcud istifadəçilər admin olaraq qalır.
- Son admin qorunur: `SetUserRole` və `DeleteUserKeepingAdmin` admin sətirlərini `FOR UPDATE` ilə kilidləyir.
- Rollback: `migrations_rollback/014_user_roles.down.sql`.

## `limit_profiles` (015, P9b)
| Sütun | Tip | Qeyd |
|---|---|---|
| `id` | UUID | PK |
| `name` | VARCHAR(100) | UNIQUE |
| `down_kbps`, `up_kbps` | INTEGER NULL | kbit/s, `> 0`; NULL = limitsiz |
| `max_connections` | INTEGER NULL | `> 0`; NULL = limitsiz |
| `schedule` | JSONB | `[{"days":[1..5],"from":"08:00","to":"18:00"}]`, boş = həmişə |
| `timezone` | TEXT | IANA adı, default `UTC` |
| `created_at` | TIMESTAMPTZ | |

- `nodes.limit_profile_id`, `node_groups.limit_profile_id` → `limit_profiles(id)` `ON DELETE RESTRICT`.
- Qüvvədə olan profil: node-un öz profili, yoxdursa profili olan ilk qrupun (ad sırası ilə) profili (`store.ListNodeLimits`).
- Rollback: `migrations_rollback/015_limit_profiles.down.sql` (profillər və bağlamalar silinir).

## Trafik kvotası (016, P9c)
- `limit_profiles`: `quota_mb` INTEGER NULL (`> 0`), `quota_action` TEXT (`block`/`throttle`), `throttle_kbps` INTEGER NULL, `quota_reset_day` SMALLINT (1–28).
- `node_quota_state`: `node_id` PK → `nodes` (CASCADE), `period_start`, `used_bytes`, `last_rx`/`last_tx` (son nümunənin WireGuard sayğacları), `warned_at`, `exceeded_at`, `updated_at`.
- Sayğac artımla aparılır: hər 5 dəqiqəlik nümunədə rx+tx fərqi əlavə olunur (sayğac azalanda sıfırdan sayılır). Nümunələrdən cəmlənmir, çünki nümunələr 30 gün saxlanılır, dövr isə 31 gün ola bilər.
- `notification_settings.quota_exceeded` BOOLEAN DEFAULT TRUE.
- Rollback: `migrations_rollback/016_traffic_quota.down.sql`.
- 017: `node_quota_state.period_end` (dövr başlayanda sabitlənir; mövcud sətirlərdə `period_start + 1 ay`), `updated_at` optimistik yazma üçün işlənir. Kvotası olmayan node-un sətri silinir. Rollback: `migrations_rollback/017_quota_period_end.down.sql`.

## 019 (P10a): step-up və klient DNS
- `sessions.elevated_until` TIMESTAMPTZ NULL: step-up-ın bitmə vaxtı (5 dəqiqə).
- `networks.client_dns` TEXT NOT NULL DEFAULT `''`: klient konfiqlərinin DNS serverləri (`"a, b"`, ən çox 3 IP); boş = default.
- Rollback: `migrations_rollback/019_server_admin.down.sql`.

## 020: şəbəkənin tunel rejimi (2026-10-16)
- `networks.tunnel_mode` TEXT NOT NULL DEFAULT `'split'`, CHECK `split`/`full`: şəbəkənin cihazları hub-dan nəyi keçirir — `split` yalnız VPN şəbəkələrini, `full` bütün IPv4 trafiki (hub onların internet çıxışıdır).
- `nodes.tunnel_override` TEXT NULL, CHECK `split`/`full`: yalnız bu cihaz üçün; NULL = şəbəkənin rejimi.
- Hub-un internet çıxışı olan cihazlar (`ListEgressNodeIDs`, firewall state-də `egress_node_ids`) indi hesablanır: `COALESCE(n.tunnel_override, w.tunnel_mode) = 'full'`.
- `fw_egress` cədvəli silindi; onun sətirləri `tunnel_override = 'full'` oldu. History bərpası tunel ayarlarına toxunmur (snapshot şəbəkələrin rejimini və sonradan yaradılan cihazları bilmir). Migration təkrar işə düşsə də xəta vermir (`fw_egress` yoxdursa çevirmə atlanır).
- Rollback: `migrations_rollback/020_tunnel_mode.down.sql` — `fw_egress` yenidən yaradılır və effektiv tam tunel cihazları ilə doldurulur, sonra iki sütun silinir.

## 021: cihaza verilən konfiqin marşrutu (2026-10-19)
- `nodes.config_routes` TEXT NOT NULL DEFAULT `''`: cihaza sonuncu verilən konfiqin `AllowedIPs`-i (konfiq, QR, install.sh, yaradılma). Hazırkı ilə fərqlidirsə (və ya `''`) API `config_outdated: true` qaytarır.
- Rollback: `migrations_rollback/021_config_routes.down.sql`.

## 022: qarşılıqlı VPN qaydası (2026-10-19)
- `firewall_rules.bidirectional` BOOLEAN NOT NULL DEFAULT `false`: `true` olanda qayda hər iki istiqamətdə tətbiq olunur (nft və iptables). Köhnə qaydalar bir tərəfli qalır.
- Rollback: `migrations_rollback/022_rule_bidirectional.down.sql`.

## 023: VPN ünvan hovuzu (2026-10-19, server tərəfli marşrut P1)
- `vpn_settings` (tək sətir, `id = 1`): `pool` TEXT NOT NULL DEFAULT `10.0.0.0/8`, `updated_at`. Hər cihaz konfiqi `AllowedIPs`-də bu bloku marşrutlayır (tam tunel: `0.0.0.0/0`); hovuzdan kənar köhnə şəbəkələr və qaydaların kənar aralıqları əlavə yazılır.
- Rollback: `migrations_rollback/023_vpn_settings.down.sql` (konfiqlər yenidən hər şəbəkəni adla yazır; cihazlar bir dəfə yükləməlidir).
- **035 (2026-12-30):** `pool` default-u `100.64.0.0/10` oldu: buludların özəl şəbəkələri əsasən 10.x-dir. Heç bir şəbəkəsi olmayan (yeni) quraşdırmada saxlanılmış `10.0.0.0/8` də ona dəyişir; şəbəkəsi olan quraşdırma hovuzunu saxlayır. Rollback: `migrations_rollback/035_pool_new_installs.down.sql` (yalnız default qayıdır, işlənən hovuz qalır).

## 024: server ünvanı (2026-10-19, P2)
- `vpn_settings.endpoint_host` TEXT NOT NULL DEFAULT `''`: konfiqlərin `Endpoint`-də işlətdiyi domen və ya IPv4 (port şəbəkədən). Boş: şəbəkənin saxlanmış endpoint-i. `nodes.config_routes` indi `<AllowedIPs> @ <Endpoint>` saxlayır — endpoint dəyişəndə də "konfiq köhnədir".
- Rollback: `migrations_rollback/024_endpoint_host.down.sql`.

## 025: fərdi rollar (2026-10-20)
- `roles`: `id` UUID, `name` UNIQUE, `description`, `permissions` JSONB (bölmə → none|view|edit), `network_ids` UUID[] (boş: hamısı), `created_at`, `updated_at`.
- `users.role_id` UUID → `roles(id)` ON DELETE RESTRICT; `role` dəyərləri + `custom`; CHECK: `role = custom` ⇔ `role_id` dolu.
- Rollback: `migrations_rollback/025_custom_roles.down.sql` (fərdi rollu istifadəçilər viewer olur).

## 026: şəbəkə sahibi və rol sahəsi (2026-10-20)
- `networks.owner_user_id` UUID → `users(id)` ON DELETE SET NULL (+ indeks): şəbəkəni yaradan istifadəçi; köhnə şəbəkələrdə NULL.
- `roles.scope_mode` TEXT NOT NULL DEFAULT `all`, CHECK `all|listed|own`; mövcud `network_ids` dolu rollar `listed` olur.
- `roles.max_networks` INTEGER NOT NULL DEFAULT 0, CHECK 0–1000: `own` rolunda hər istifadəçinin yarada biləcəyi şəbəkə sayı.
- Rollback: `migrations_rollback/026_network_owner.down.sql` (əvvəl `own` rolların icazələri sıfırlanır: sütunsuz boş `network_ids` "hamısı" deməkdir).

## İki addımlı giriş (027, 2026-12-23)
- **`users`** yeni sütunlar: `totp_secret_enc TEXT NULL` (möhürlənmiş sirr), `totp_pending_enc TEXT NULL` (göstərilmiş, hələ təsdiqlənməmiş sirr), `totp_enabled_at TIMESTAMPTZ NULL` (NULL = bağlı), `totp_last_step BIGINT NOT NULL DEFAULT 0` (qəbul olunmuş son 30 saniyəlik dövr).
- **`user_recovery_codes`**: `user_id UUID` → `users(id) ON DELETE CASCADE`, `code_hash TEXT` (SHA-256), `used_at TIMESTAMPTZ NULL`; PK `(user_id, code_hash)`.
- **`security_settings`**: tək sətir (`id = 1`), `require_two_factor BOOLEAN NOT NULL DEFAULT FALSE`, `updated_at`.
- Rollback: `migrations_rollback/027_two_factor.down.sql` — hamı üçün ikinci addımı söndürür.
