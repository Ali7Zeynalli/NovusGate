# NovusGate Web Panel - Developer Guide

## Overview

The web panel is a React single-page application. It talks only to the control plane's REST API on its own origin. This guide covers the panel's code; the API is described in the [server developer guide](../server/DEVELOPER_GUIDE.md) and in the generated [OpenAPI document](../server/internal/controlplane/api/rest/testdata/openapi.json).

## Tech Stack

| Technology | Version | Purpose |
|------------|---------|---------|
| React | 18 | UI |
| TypeScript | 5, strict | types |
| Vite | 5 | development server and build |
| Tailwind CSS | 3 | styling |
| TanStack React Query | 5 | server data |
| Zustand | 4 | client state |
| React Router | 6 | routing |
| Axios | 1 | HTTP |
| i18next, react-i18next | 23, 15 | English and Azerbaijani |
| React Flow | 11 | topology |
| Recharts | 2 | charts |
| Biome | 2 | lint and format |

## Directory Structure

```
web/
├── src/
│   ├── api/
│   │   ├── client.ts          # Axios client, API methods, React Query hooks
│   │   ├── errors.ts          # reads {error:{code,message}}, says it in the panel's language
│   │   ├── serverTexts.ts     # the server's English sentences and the names of their texts
│   │   └── openapi.d.ts       # generated, do not edit
│   ├── components/            # Layout, ui.tsx, HelpTip, Tunnel, modals, ...
│   ├── i18n/
│   │   ├── index.ts
│   │   └── locales/<az|en>/   # one JSON file per namespace
│   ├── lib/                   # logic without React, covered by tests
│   ├── pages/                 # one folder per page: Audit, Dashboard, Fail2Ban,
│   │                          #   Firewall, Groups, Networks, Nodes, Server,
│   │                          #   Settings, Topology
│   ├── store/index.ts         # Zustand store
│   ├── types/index.ts         # aliases of the generated API types
│   ├── App.tsx                # routes, login page, query client
│   └── main.tsx
├── tests/                     # *.test.mjs, i18nScan.mjs, helpScan.mjs
├── nginx/default.conf.template
├── Dockerfile
├── biome.json
└── vite.config.ts
```

## Development

Node.js 20 is what the Docker image uses.

```bash
cd web
npm install
npm run dev          # http://localhost:3000
```

Vite proxies `/api` to `http://localhost:8080`, so a control plane must answer there. The panel needs no environment variables. The development proxy adds no API key: start that control plane without `novusgate_API_KEY`.

| Command | Purpose |
|---------|---------|
| `npm run dev` | development server |
| `npm run build` | type check and production build into `dist/` |
| `npm test` | tests in `tests/` |
| `npm run lint` | Biome check |
| `npm run format` | Biome format and safe fixes |
| `npm run gen:api` | regenerate `src/api/openapi.d.ts` |

The tests use Node's `--experimental-strip-types`, so `npm test` needs a Node version with that option (22.6 or newer).

## API Layer

`src/api/client.ts` holds one Axios instance with `baseURL: '/api/v1'`, a class with a method per endpoint, and the React Query hooks built on it.

- **Token:** `localStorage.auth_token`, sent as `Authorization: Bearer`. It is a session token made by the server, not a JWT. It is valid for 24 hours.
- **401:** the token is removed and the browser goes to `/login`. That is why a wrong *old* or *step-up* password is answered with 400, not 401.
- **API key:** added by nginx. It is never in the JavaScript bundle.

### Types

API types come from the server:

```
Go DTOs → update-contracts.sh → testdata/openapi.json → npm run gen:api → openapi.d.ts → types/index.ts
```

Do not write an API type by hand. `tests/openapi.test.mjs` fails when the generated file is out of date.

### Hooks and messages

```typescript
const { data: networks = [], isLoading } = useNetworks()
const create = useCreateNetwork()
```

Toasts are central: a mutation names its texts in `meta`, and the query client in `App.tsx` shows them.

```typescript
useMutation({
  mutationFn: (id: string) => api.deleteNetwork(id),
  meta: { errorTitle: 'toasts:failedToDeleteNetwork', successTitle: 'toasts:networkDeleted' },
  onSuccess: () => queryClient.invalidateQueries({ queryKey: ['networks'] }),
})
```

Set `meta.inlineError: true` when the form shows the error itself. Use `apiErrorMessage(err, fallback)` for the text, never `err.message`.

### Error texts

The server speaks English and its codes do not change; the panel puts an error into its own language:

| Where | What it holds | Example |
|---|---|---|
| `apiErrors:<code>` | the text of an error code | `group_in_use` |
| `apiErrors:<code>_cause` | the same with the server's own words, when the panel does not know them (output of a program, answer of another server) | `firewall_rejected_cause` |
| `src/api/serverTexts.ts` + `serverTexts:<key>` | sentences of the server, for codes that stand for many mistakes (`bad_request`, `forbidden`, `conflict` …) and for reasons shown on a page | `port {{port}} is reserved …` |

A known sentence comes first, then the text of the code. `serverText(text)` translates a reason that arrives in a normal answer (`interface_error`, `last_error`, warnings) and leaves everything else as it is.

A new error in the Go code needs a text here. `tests/serverTexts.test.mjs` reads the Go source and fails when a code or a sentence has no text, when a sentence was reworded, or when a text forgets a detail. If the panel cannot cause an error at all, name it in that test with the reason.

## State

Help texts: a field has `HelpTip` (`what` / `who` / `effect`, checked by `tests/helpTips.test.mjs`); a page and a tab have `PageHelp` (`helpPages:<key>.purpose` / `does` / `rules` / `how`, checked by `tests/pageHelp.test.mjs`). `PageHeader` takes `help="<page>.page"`, `TabBar` takes `help="<page>.tabs"`; a new page or tab needs its entry in `en` and `az`.

The Zustand store keeps the network the Devices page shows (chosen on that page, not in the sidebar), the mobile menu and the toasts. Only the selected network and the theme field are saved in `localStorage` (`novusgate-storage`). Server data belongs in React Query, not in the store. The server has no WebSocket route; React Query refreshes the lists.

## Roles

`GET /auth/me` returns the role and a level (`none`, `view`, `edit`) for every section. Use the helpers in `src/lib/roles.ts`:

- `allowed(me, 'devices', 'edit')` for sections;
- `roleAtLeast(me?.role, 'admin')` for things that stay with admins;
- `navVisible(me, href)` for the menu.

Hiding a button is only convenience. The server decides.

## Texts and Translation

Every visible text comes from `src/i18n/locales`. A hard-coded text fails the tests.

```tsx
const { t } = useTranslation('networks')
<h1>{t('title')}</h1>
<span>{t('common:status.online')}</span>
```

Both languages must have the same keys. A new JSON file is loaded by itself. Dates and numbers use `formatDateTime` and `locale()` from `src/i18n`.

### Help for every input

Every field needs a **?**. The shared `Input` and `Select` components take the key as `help="helpNetworks:form.name"`. A plain `input`, `select` or `textarea` needs a `HelpTip` and the attribute `data-help`:

```tsx
<label htmlFor="net-name">
  {t('form.name')}
  <HelpTip k="helpNetworks:form.name" />
</label>
<input id="net-name" data-help="helpNetworks:form.name" />
```

The text has three parts, in both languages: `what` (what it is), `who` (who needs it and why) and `effect` (what changing it does). `tests/helpTips.test.mjs` checks this.

To check single files: `node tests/i18nScan.mjs <files>` and `node tests/helpScan.mjs <files>`.

## Styling

- Tailwind classes, with `dark:` variants for the dark mode. A small script in `index.html` sets the `dark` class from the system setting. There is no switch in the panel yet.
- Shared parts are in `src/components/ui.tsx`: `Button`, `Card`, `Badge`, `StatusIndicator`, `Input`, `Select`, `Modal`, `Table`, `StatCard`, `EmptyState`.
- Check every page at phone width.

## Adding a Page

1. Create a folder in `src/pages/` and add the route in `App.tsx`.
2. Add the menu entry in `components/Layout.tsx` and its sections in `lib/roles.ts`.
3. Put texts and help texts in both languages.
4. Move logic worth testing to `src/lib/` and test it in `tests/`.
5. Run `npm test`, `npm run lint` and `npm run build`.

## Production

`Dockerfile` builds the panel with Node 20 and serves it with nginx. The self-signed certificate is made when the image is built.

`nginx/default.conf.template` is filled at container start:

- HTTPS on port 3007;
- `/api/` and `/health` go to `http://127.0.0.1:8080`;
- `X-API-Key` is set from `NOVUSGATE_API_KEY` for `/api/`;
- every other path falls back to `index.html`.

The container uses the host network. Port 3007 is reachable only through the Admin VPN, because the server's firewall closes it elsewhere.

## Support

Developed by [Ali Zeynalli](https://github.com/Ali7Zeynalli)
