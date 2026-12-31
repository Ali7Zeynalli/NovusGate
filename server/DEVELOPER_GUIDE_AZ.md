# NovusGate Server - Developer Təlimatı

## İcmal

**NovusGate Server** (control plane) WireGuard şəbəkələrini **hub-and-spoke** quruluşunda idarə edir: hər cihaz serverə (hub-a) qoşulur, kimin kimə çatacağına server qərar verir. Şəbəkələri, cihazları, istifadəçiləri və qaydaları PostgreSQL-də saxlayır, host-dakı WireGuard-ı və firewall-u idarə edir, veb panelin işlətdiyi REST API-ni təqdim edir.

Bu təlimat xəritədir. Təfərrüatlar `docs/` qovluğundadır və burada təkrarlanmır:

| Mövzu | Sənəd |
|-------|-------|
| Arxitektura və modullar | [docs/architecture.md](../docs/architecture.md) |
| API endpoint-ləri | [docs/api.md](../docs/api.md) |
| Cədvəllər və miqrasiyalar | [docs/data-model.md](../docs/data-model.md) |
| Autentifikasiya, rollar, sirlər | [docs/security.md](../docs/security.md) |
| Yerləşdirmə, mühit dəyişənləri, firewall keçidi | [docs/deployment.md](../docs/deployment.md) |
| Paketlər, testlər, alətlər | [docs/dev.md](../docs/dev.md) |

## Texnologiya Yığını

| Komponent | Texnologiya |
|-----------|-------------|
| Dil | Go 1.23 (modul `github.com/novusgate/novusgate`) |
| Verilənlər bazası | PostgreSQL 16 |
| VPN | WireGuard, hər şəbəkə üçün **host-da** bir systemd unit-i: `wg-quick@wgN` |
| Firewall | iptables (default), shadow və ya nftables mühərriki |
| API | HTTP üzərindən REST/JSON, avtomatik yaradılan OpenAPI sənədi ilə |
| Autentifikasiya | Sessiyalar (təsadüfi token) + API açarı |
| Kitabxanalar | gorilla/mux (router), cobra və viper (CLI), `log/slog` (loglar) |

## Qovluq Strukturu

```
server/
├── cmd/control-plane/        # main.go (serve, migrate, init, version),
│                             #   firewall_cmd.go, node_keys.go
├── internal/
│   ├── controlplane/
│   │   ├── api/rest/         # REST API: routes.go, middleware, handler-lər, DTO-lar
│   │   │   └── testdata/     # openapi.json və cavab snapshot-ları (contract/)
│   │   ├── backup/           # panel ehtiyat nüsxələri (pg_dump + WireGuard konfiqləri)
│   │   ├── dnsfwd/           # hub-ın VPN ünvanlarında DNS yönləndirici
│   │   ├── firewall/         # mühərrik: vəziyyət, təsdiq/geri qaytarma, siyasət matrisi
│   │   ├── hostadmin/        # Server səhifəsi: servislər, sysctl, paketlər, reboot
│   │   ├── notify/           # Bildirişlər: Telegram, email, webhook; serverin vəziyyəti; "işləyirəm" siqnalı
│   │   ├── quota/            # aylıq trafik kvotaları
│   │   ├── reconciler/       # WireGuard peer-lərini baza ilə eyni saxlayır
│   │   ├── store/            # PostgreSQL girişi, migrations_sql/
│   │   └── traffic/          # trafik ölçmələri
│   ├── netctl/               # nft (qayda kompilyatoru, icraçı), conntrack
│   ├── shared/               # logging, models, secretbox, version
│   └── wireguard/            # manager, konfiq generatoru, quraşdırma skripti, açarlar
├── deployments/docker/       # docker-compose.yml, .env.example,
│                             #   Dockerfile.control-plane, setup-firewall.sh
└── scripts/                  # test və kontrakt skriptləri (bax: Testlər)
```

## Sorğunun Yolu

`LoggingMiddleware` bütün serveri əhatə edir. Router daxilində ardıcıllıq belədir:

1. `RecoverMiddleware`: panic 500 cavabına və log sətrinə çevrilir.
2. `APIKeyMiddleware`: `X-API-Key`-i `novusgate_API_KEY` ilə yoxlayır; boş açar yoxlamanı söndürür.
3. `authMiddleware`: `Authorization: Bearer <token>`-i yoxlayır və sessiyanın istifadəçisini tapır.
4. `roleMiddleware`: admin, operator, viewer və ya bölmə və şəbəkə üzrə xüsusi rol.
5. `auditMiddleware`: uğurlu dəyişiklikləri və hər giriş cəhdini yazır.
6. `firewallActorMiddleware` və `firewallChangeMiddleware`: firewall-u kimin dəyişdiyi və onun tarixçəsi.

Sessiyasız yalnız `GET /health`, `POST /api/v1/auth/login` və cihazın birdəfəlik token ilə qeydiyyat check-in-i əlçatandır. API CORS başlığı göndərmir: panel və API eyni origin-dədir.

### Autentifikasiya faktları

- Sessiya token-i 32 təsadüfi baytdır. Bazada yalnız onun SHA-256-sı saxlanılır. 24 saat etibarlıdır və uzadılmır.
- Bir IP ünvanından 15 dəqiqədə 10 uğursuz girişdən sonra cavab 429 olur.
- Server idarəetməsi parolu yenidən istəyir (`POST /auth/step-up`). Təsdiq 5 dəqiqə qüvvədədir; 15 dəqiqədə 5 səhv parol onu kilidləyir.
- Parollar bcrypt ilə saxlanılır.
- Cihazların özəl açarları `NOVUSGATE_MASTER_KEY` ilə möhürlənir və JSON-da heç vaxt qaytarılmır.

### Xətalar

Bütün xətaların bir forması var. Klient mətnə yox, `code`-a baxmalıdır:

```json
{"error": {"code": "cidr_outside_pool", "message": "..."}}
```

`errorResponse` və ya `errorWithCode` işlədin. Naməlum `/api` yollarına JSON 404/405 qaytarılır.

Panel xətaları öz dilində göstərir. Yeni xətanın və ya dəyişdirdiyiniz cümlənin mətni orada da yazılmalıdır: `web/DEVELOPER_GUIDE_AZ.md`, "Xəta mətnləri". `web/` qovluğunda `npm test` çatışmayanı göstərir.

## API

Tam və həmişə aktual siyahı OpenAPI sənədidir: `GET /api/v1/openapi.json`, repozitoriyada isə [testdata/openapi.json](internal/controlplane/api/rest/testdata/openapi.json). `/api/v1` altındakı əsas qruplar:

| Qrup | Yollar |
|------|--------|
| Sessiya | `/auth/login`, `/auth/logout`, `/auth/me`, `/auth/password`, `/auth/sessions`, `/auth/step-up` |
| Şəbəkələr | `/networks`, `/networks/{id}`, `/networks/{id}/dns`, `/networks/{id}/tunnel`, `/networks/{id}/restart`, `/networks/{id}/owner` |
| Cihazlar | `/networks/{networkId}/nodes`, `/networks/{networkId}/servers` (yaratma), `/nodes/{id}`, `/nodes/{id}/config`, `/nodes/{id}/qrcode`, `/nodes/{id}/install.sh`, `/nodes/{id}/rotate-key`, `/nodes/{id}/traffic`, `/nodes/{id}/tunnel` |
| Qruplar və limitlər | `/groups`, `/groups/{id}/members`, `/limits`, `/limits/{id}/bindings` |
| VPN qaydaları | `/firewall/vpn/rules`, `/firewall/vpn/rules/{id}`, `/firewall/vpn/apply`, `/firewall/policy-matrix`, `/firewall/access-check` |
| Host firewall | `/firewall/host/rules`, `/firewall/host/port/open`, `/firewall/host/port/close`, `/firewall/host/ip/block`, `/firewall/host/ip/allow`, `/firewall/host/rules/delete`, `/firewall/host/export`, `/firewall/host/import`, `/firewall/host/reset` |
| nftables mühərriki | `/firewall/v2/...` |
| İstifadəçilər və rollar | `/users`, `/users/{id}/role`, `/roles` |
| Parametrlər | `/settings/vpn`, `/notifications/...`, `/backups` |
| Server | `/server/...`, `/system/info`, `/system/fail2ban/...`, `/stats/overview`, `/audit` |

### Endpoint əlavə etmək və ya dəyişmək

1. Marşrutu `routes.go`-da adlandırılmış sorğu və cavab tipləri ilə (`dto_*.go`) qeydiyyatdan keçirin.
2. Ona `routeSections`-da (`custom_roles.go`) bölmə verin və ya yalnız admin üçün edin. Bölməsi və ya OpenAPI təsviri olmayan marşrutda testlər uğursuz olur.
3. Kontraktları yenidən yaradın: `bash server/scripts/update-contracts.sh`. `testdata/` fərqinə baxın.
4. Panelin tiplərini yenidən yaradın: `cd web && npm run gen:api`.
5. [docs/api.md](../docs/api.md) faylını yeniləyin.

## WireGuard

`internal/wireguard` `wg`, `wg-quick`, `ip` və `systemctl` əmrlərini konteynerin içində yox, `nsenter` ilə **host-da** icra edir. Hər şəbəkə host-un `wg-quick@wgN` unit-idir, ona görə server açılanda control plane-siz də qalxır.

| Metod (`manager.go`) | Məqsəd |
|----------------------|--------|
| `Init` | alətlərin olduğunu yoxlayır |
| `SetupInterface`, `Up`, `Restart`, `Down` | interfeys və onun unit-i |
| `CreateServerConfig`, `CreateServerConfigWithKey` | `/etc/wireguard/wgN.conf` faylını yazır |
| `AddPeer`, `UpdatePeerAllowedIPs`, `RemovePeer` | peer-lər |
| `GetPeers` | peer vəziyyətləri (map və xəta qaytarır) |
| `GetPublicKey` | hub-ın açıq açarı |

Bilmək lazımdır:

- **wg0 (Admin VPN)** control plane tərəfindən yalnız bazaya yazılır. Onun `wg0.conf` faylı ilk işə salmadan əvvəl mövcud olmalıdır, çünki control plane hub-ın açarını oradan oxuyur. Faylı NovusGate Center-in quraşdırma skripti yazır; əl ilə quraşdırmada siz yazırsınız.
- **Reconciler** hər 15 saniyədə peer-ləri baza ilə tutuşdurur: müddəti bitən cihazlar silinir, itənlər bərpa olunur. `WG_RECONCILER` rejimi seçir: `off`, `shadow` (yalnız log) və ya `enforce`.
- **İnterfeyslər** hər 30 saniyədə yoxlanılır. API `interface_up`-ı və interfeys dayanıbsa səbəbini qaytarır.
- **Cihaz konfiqləri** ünvan hovuzunu yönləndirir, ona görə yeni şəbəkə və ya qayda konfiqi dəyişmir. `config_outdated` konfiqi bir dəfə yenidən yükləməli olan cihazı göstərir.

## Firewall

Mühərriki `FIREWALL_ENGINE` seçir:

| Dəyər | Mənası |
|-------|--------|
| `iptables` | default; control plane öz iptables zəncirlərini idarə edir |
| `shadow` | nftables qaydalarını yaradır və yoxlayır, heç nə tətbiq etmir |
| `nft` | nftables mühərriki: təsdiq və ya geri qaytarma, tarixçə, limitlər, kvotalar, port yönləndirmə |

Bütün mühərriklərdə VPN qaydası icazə verməyənə qədər şəbəkələr bir-birindən təcrid olunub. nftables-ə keçidin host tərəfində addımları var; [server istifadəçi təlimatına](USER_GUIDE_AZ.md) və [docs/deployment.md](../docs/deployment.md) faylına əməl edin.

## Verilənlər Bazası

- SQL miqrasiyaları `internal/controlplane/store/migrations_sql/` qovluğundadır və binary-yə daxil edilir. Hər işə salmada və `migrate` əmri ilə icra olunur.
- 006-dan başlayaraq miqrasiyaların `migrations_rollback/` qovluğunda qarşılığı var. Rollback-lər binary-yə daxil deyil; əl ilə icra edin.
- Sxemi dəyişmək üçün hər iki qovluğa növbəti nömrəni əlavə edin və [docs/data-model.md](../docs/data-model.md) faylını yeniləyin.

## Əmr Sətri

```bash
novusgate-server serve                       # control plane-i işə salır
novusgate-server migrate                     # yalnız baza miqrasiyaları
novusgate-server init --name "Office" --cidr "10.20.0.0/24"
novusgate-server firewall preview --check    # nftables qaydalarını göstərir və yoxlayır
novusgate-server keys-to-labels              # yalnız açar şifrələməsini geri qaytarmazdan əvvəl
novusgate-server version
```

`serve` `--listen` (default `:8080`) və `--database` qəbul edir; `--config` konfiq faylını göstərir. `--grpc-listen` hələ də var, amma həmin portda heç nə dinləmir.

## Mühit Dəyişənləri

| Dəyişən | Mənası |
|---------|--------|
| `DATABASE_URL` | PostgreSQL qoşulma sətri (məcburi) |
| `novusgate_API_KEY` | API açarı; hərf, rəqəm və `. _ ~ -`; boş olsa yoxlama sönür |
| `NOVUSGATE_MASTER_KEY` | 64 hex simvol; cihazların özəl açarlarını möhürləyir. Boş olsa: şifrələnmədən saxlanılır, xəbərdarlıq verilir |
| `ADMIN_USERNAME` | ilk admin (default `admin`) |
| `ADMIN_PASSWORD` | ilk adminin parolu (ilk işə salmada məcburi) |
| `ADMIN_CIDR` | Admin VPN-in aralığı (məcburi) |
| `WG_SERVER_ENDPOINT` | cihaz konfiqlərinə yazılan ictimai IP ünvanı və ya domen |
| `FIREWALL_ENGINE` | `iptables` (default), `shadow`, `nft` |
| `WG_RECONCILER` | `off`, `shadow`, `enforce`; compose `enforce` verir |
| `LOG_FORMAT`, `LOG_LEVEL` | compose `json` və `info` verir |
| `STATIC_FILES_PATH` | statik faylların qovluğu (istəyə bağlı) |

Compose bunları `deployments/docker/.env`-dən doldurur; hər sətri [.env.example](deployments/docker/.env.example) izah edir. `JWT_SECRET` hələ də ötürülür, amma istifadə olunmur.

## Docker

[docker-compose.yml](deployments/docker/docker-compose.yml) üç konteyner işə salır:

| Konteyner | Qeyd |
|-----------|------|
| `novusgate-postgres` | yalnız `127.0.0.1:5432`-də açılır |
| `novusgate-control-plane` | host şəbəkəsi, `pid: host` və `privileged`: host-un alətlərini `nsenter` ilə işlətmək üçün lazımdır |
| `novusgate-web` | `:3007`-də panel ilə nginx; `/api`-ni ötürür və API açarını əlavə edir |

## Testlər

Repozitoriyanın kökündən işə salın. Docker lazımdır, Go lazım deyil. `SERVER_DIR` `server` qovluğunun Docker-in gördüyü mütləq yoludur; onu təyin edin, çünki default müəllifin kompüterindəki yoldur.

```bash
export SERVER_DIR="$PWD/server"
bash server/scripts/test-with-postgres.sh       # gofmt, vet, build və bütün Go testləri,
                                                #   müvəqqəti PostgreSQL və real nft ilə
bash server/scripts/update-contracts.sh         # OpenAPI-ni və snapshot-ları yenidən yaradır
bash server/scripts/nft-versions-check.sh       # qaydaları dəstəklənən hər host-un nft-si ilə yoxlayır
bash server/scripts/limits-functional-check.sh  # sürət limitləri real trafik ilə
bash server/deployments/docker/tests/setup-firewall_test.sh
```

`test-in-docker.sh` konteynerin içində işləyən hissədir; onu `test-with-postgres.sh` çağırır.

Testlər host funksiyalarını əvəz edir, ona görə kompüterinizin WireGuard interfeyslərinə və firewall qaydalarına toxunulmur. Yalnız build: `cd server && go build ./...`.

`serve`-i öz iş kompüterinizdə işə salmayın: o, işlədiyi host-un WireGuard unit-lərini və firewall qaydalarını idarə edir. Virtual maşın işlədin.

## Problemlərin Həlli

| Əlamət | Hara baxmalı |
|--------|--------------|
| `ADMIN_CIDR environment variable is required` | onsuz server işə düşmür; `.env`-də təyin edin |
| Şəbəkə "Dayanıb" göstərir | səbəb şəbəkə kartındadır; host-da `systemctl status wg-quick@wgN` və `journalctl -u wg-quick@wgN` |
| Komponentlərin vəziyyəti | `X-API-Key` başlığı ilə `GET /health` (onsuz yalnız status və versiya) |
| Firewall gözlənilməz davranır | `docker exec novusgate-control-plane ./novusgate-server firewall preview --check` |
| Control plane logu | `docker logs novusgate-control-plane` (JSON sətirləri) |

## Töhfə Vermək

1. `gofmt` işlədin; şərhləri ingiliscə yazın.
2. Dəyişiklikdən əvvəl uğursuz, sonra uğurlu olan test əlavə edin.
3. Hər sxem dəyişikliyini rollback ilə verin.
4. Yuxarıdakı sənədləri kodla uyğun saxlayın.

## Dəstək

Developer: [Ali Zeynalli](https://github.com/Ali7Zeynalli)
