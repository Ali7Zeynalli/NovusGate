# NovusGate Veb Panel - Developer Təlimatı

## İcmal

Veb panel React ilə yazılmış tək səhifəli tətbiqdir. O, yalnız öz origin-indəki control plane REST API-si ilə danışır. Bu təlimat panelin kodundan bəhs edir; API [server developer təlimatında](../server/DEVELOPER_GUIDE_AZ.md) və avtomatik yaradılan [OpenAPI sənədində](../server/internal/controlplane/api/rest/testdata/openapi.json) təsvir olunub.

## Texnologiya Yığını

| Texnologiya | Versiya | Məqsəd |
|-------------|---------|--------|
| React | 18 | interfeys |
| TypeScript | 5, strict | tiplər |
| Vite | 5 | inkişaf serveri və build |
| Tailwind CSS | 3 | görünüş |
| TanStack React Query | 5 | server məlumatları |
| Zustand | 4 | klient vəziyyəti |
| React Router | 6 | marşrutlar |
| Axios | 1 | HTTP |
| i18next, react-i18next | 23, 15 | ingiliscə və azərbaycanca |
| React Flow | 11 | topologiya |
| Recharts | 2 | qrafiklər |
| Biome | 2 | lint və format |

## Qovluq Strukturu

```
web/
├── src/
│   ├── api/
│   │   ├── client.ts          # Axios klienti, API metodları, React Query hook-ları
│   │   ├── errors.ts          # {error:{code,message}} oxuyur, panelin dilində deyir
│   │   ├── serverTexts.ts     # serverin ingiliscə cümlələri və mətnlərinin adları
│   │   └── openapi.d.ts       # avtomatik yaradılır, əl ilə dəyişməyin
│   ├── components/            # Layout, ui.tsx, HelpTip, Tunnel, modallar, ...
│   ├── i18n/
│   │   ├── index.ts
│   │   └── locales/<az|en>/   # hər namespace üçün bir JSON faylı
│   ├── lib/                   # React-siz məntiq, testlərlə örtülüb
│   ├── pages/                 # hər səhifə üçün qovluq: Audit, Dashboard, Fail2Ban,
│   │                          #   Firewall, Groups, Networks, Nodes, Server,
│   │                          #   Settings, Topology
│   ├── store/index.ts         # Zustand store
│   ├── types/index.ts         # yaradılan API tiplərinin alias-ları
│   ├── App.tsx                # marşrutlar, giriş səhifəsi, query client
│   └── main.tsx
├── tests/                     # *.test.mjs, i18nScan.mjs, helpScan.mjs
├── nginx/default.conf.template
├── Dockerfile
├── biome.json
└── vite.config.ts
```

## İnkişaf

Docker image-i Node.js 20 işlədir.

```bash
cd web
npm install
npm run dev          # http://localhost:3000
```

Vite `/api`-ni `http://localhost:8080`-ə ötürür, ona görə orada control plane cavab verməlidir. Panelə mühit dəyişəni lazım deyil. İnkişaf proxy-si API açarı əlavə etmir: həmin control plane-i `novusgate_API_KEY` olmadan işə salın.

| Əmr | Məqsəd |
|-----|--------|
| `npm run dev` | inkişaf serveri |
| `npm run build` | tip yoxlaması və `dist/`-ə produksiya build-i |
| `npm test` | `tests/`-dəki testlər |
| `npm run lint` | Biome yoxlaması |
| `npm run format` | Biome formatı və təhlükəsiz düzəlişlər |
| `npm run gen:api` | `src/api/openapi.d.ts`-i yenidən yaradır |

Testlər Node-un `--experimental-strip-types` seçimini işlədir, ona görə `npm test` üçün bu seçimi olan Node lazımdır (22.6 və ya daha yeni).

## API Qatı

`src/api/client.ts`-də `baseURL: '/api/v1'` olan bir Axios nümunəsi, hər endpoint üçün metodu olan sinif və onun üzərində React Query hook-ları var.

- **Token:** `localStorage.auth_token`, `Authorization: Bearer` kimi göndərilir. Bu, serverin yaratdığı sessiya token-idir, JWT deyil. 24 saat etibarlıdır.
- **401:** token silinir və brauzer `/login`-ə keçir. Buna görə səhv *köhnə* və ya *step-up* parolu 401 yox, 400 qaytarır.
- **API açarı:** nginx əlavə edir. JavaScript bundle-da heç vaxt olmur.

### Tiplər

API tipləri serverdən gəlir:

```
Go DTO-ları → update-contracts.sh → testdata/openapi.json → npm run gen:api → openapi.d.ts → types/index.ts
```

API tipini əl ilə yazmayın. Yaradılan fayl köhnə olanda `tests/openapi.test.mjs` uğursuz olur.

### Hook-lar və mesajlar

```typescript
const { data: networks = [], isLoading } = useNetworks()
const create = useCreateNetwork()
```

Toast-lar mərkəzləşdirilib: mutation mətnlərini `meta`-da adlandırır, `App.tsx`-dəki query client onları göstərir.

```typescript
useMutation({
  mutationFn: (id: string) => api.deleteNetwork(id),
  meta: { errorTitle: 'toasts:failedToDeleteNetwork', successTitle: 'toasts:networkDeleted' },
  onSuccess: () => queryClient.invalidateQueries({ queryKey: ['networks'] }),
})
```

Xətanı forma özü göstərirsə, `meta.inlineError: true` verin. Mətn üçün həmişə `apiErrorMessage(err, fallback)` işlədin, `err.message` yox.

### Xəta mətnləri

Server ingiliscə danışır və kodları dəyişmir; xətanı panel öz dilinə çevirir:

| Harada | Nə saxlayır | Nümunə |
|---|---|---|
| `apiErrors:<kod>` | xəta kodunun mətni | `group_in_use` |
| `apiErrors:<kod>_cause` | eyni mətn, sonunda serverin öz sözləri — panel onları tanımayanda (proqramın çıxışı, başqa serverin cavabı) | `firewall_rejected_cause` |
| `src/api/serverTexts.ts` + `serverTexts:<açar>` | serverin cümlələri: bir kodun çox səhvi bildirdiyi hallar (`bad_request`, `forbidden`, `conflict` …) və səhifədə göstərilən səbəblər üçün | `port {{port}} is reserved …` |

Əvvəl tanınan cümlə, sonra kodun mətni işləyir. `serverText(mətn)` adi cavabda gələn səbəbi (`interface_error`, `last_error`, xəbərdarlıqlar) tərcümə edir, qalan hər şeyi olduğu kimi saxlayır.

Go kodunda yeni xəta yaradanda burada mətni də yazılmalıdır. `tests/serverTexts.test.mjs` Go mənbəyini oxuyur: kodun və ya cümlənin mətni yoxdursa, cümlə dəyişibsə və ya mətn təfərrüatı buraxıbsa, test qırılır. Xətanı panel ümumiyyətlə yarada bilmirsə, onu həmin testdə səbəbi ilə yazın.

## Vəziyyət

Kömək mətnləri: sahə üçün `HelpTip` (`what` / `who` / `effect`, `tests/helpTips.test.mjs` yoxlayır); səhifə və tab üçün `PageHelp` (`helpPages:<açar>.purpose` / `does` / `rules` / `how`, `tests/pageHelp.test.mjs` yoxlayır). `PageHeader` `help="<səhifə>.page"`, `TabBar` `help="<səhifə>.tabs"` alır; yeni səhifə və ya tab üçün `en` və `az` mətni lazımdır.

Zustand store Cihazlar səhifəsinin göstərdiyi şəbəkəni (o səhifədə seçilir, yan paneldə yox), mobil menyunu və toast-ları saxlayır. `localStorage`-də (`novusgate-storage`) yalnız seçilmiş şəbəkə və theme sahəsi qalır. Server məlumatlarının yeri store yox, React Query-dir. Serverdə WebSocket marşrutu yoxdur; siyahıları React Query yeniləyir.

## Rollar

`GET /auth/me` rolu və hər bölmə üçün səviyyəni (`none`, `view`, `edit`) qaytarır. `src/lib/roles.ts`-dəki köməkçiləri işlədin:

- bölmələr üçün `allowed(me, 'devices', 'edit')`;
- adminə məxsus işlər üçün `roleAtLeast(me?.role, 'admin')`;
- menyu üçün `navVisible(me, href)`.

Düyməni gizlətmək yalnız rahatlıqdır. Qərarı server verir.

## Mətnlər və Tərcümə

Görünən hər mətn `src/i18n/locales`-dən gəlir. Koda birbaşa yazılmış mətn testləri uğursuz edir.

```tsx
const { t } = useTranslation('networks')
<h1>{t('title')}</h1>
<span>{t('common:status.online')}</span>
```

Hər iki dildə eyni açarlar olmalıdır. Yeni JSON faylı özü yüklənir. Tarix və rəqəmlər üçün `src/i18n`-dəki `formatDateTime` və `locale()` işlədilir.

### Hər sahə üçün izah

Hər sahənin yanında **?** olmalıdır. Ortaq `Input` və `Select` komponentləri açarı `help="helpNetworks:form.name"` kimi qəbul edir. Adi `input`, `select` və ya `textarea` üçün `HelpTip` və `data-help` atributu lazımdır:

```tsx
<label htmlFor="net-name">
  {t('form.name')}
  <HelpTip k="helpNetworks:form.name" />
</label>
<input id="net-name" data-help="helpNetworks:form.name" />
```

Mətn hər iki dildə üç hissədən ibarətdir: `what` (nədir), `who` (kimə və niyə lazımdır) və `effect` (dəyişəndə nə olur). Bunu `tests/helpTips.test.mjs` yoxlayır.

Ayrı-ayrı faylları yoxlamaq üçün: `node tests/i18nScan.mjs <fayllar>` və `node tests/helpScan.mjs <fayllar>`.

## Görünüş

- Tailwind sinifləri, qaranlıq rejim üçün `dark:` variantları ilə. `index.html`-dəki kiçik skript `dark` sinfini sistem parametrinə görə qoyur. Paneldə hələ keçid düyməsi yoxdur.
- Ortaq hissələr `src/components/ui.tsx`-dədir: `Button`, `Card`, `Badge`, `StatusIndicator`, `Input`, `Select`, `Modal`, `Table`, `StatCard`, `EmptyState`.
- Hər səhifəni telefon enində yoxlayın.

## Səhifə Əlavə Etmək

1. `src/pages/`-də qovluq yaradın və marşrutu `App.tsx`-ə əlavə edin.
2. Menyu bəndini `components/Layout.tsx`-ə, bölmələrini `lib/roles.ts`-ə əlavə edin.
3. Mətnləri və izahları hər iki dildə yazın.
4. Test olunmalı məntiqi `src/lib/`-ə çıxarın və `tests/`-də yoxlayın.
5. `npm test`, `npm run lint` və `npm run build` işə salın.

## Produksiya

`Dockerfile` paneli Node 20 ilə yığır və nginx ilə təqdim edir. Özü imzalanmış sertifikat image yığılanda yaradılır.

`nginx/default.conf.template` konteyner başlayanda doldurulur:

- 3007 portunda HTTPS;
- `/api/` və `/health` `http://127.0.0.1:8080`-ə ötürülür;
- `/api/` üçün `X-API-Key` `NOVUSGATE_API_KEY`-dən qoyulur;
- qalan bütün yollar `index.html`-ə düşür.

Konteyner host şəbəkəsini işlədir. 3007 portu yalnız Admin VPN ilə əlçatandır, çünki serverin firewall-u onu başqa yerdən bağlayır.

## Dəstək

Developer: [Ali Zeynalli](https://github.com/Ali7Zeynalli)
