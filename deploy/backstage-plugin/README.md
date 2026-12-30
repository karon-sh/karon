# Karon Live Backstage Entity Card Plugin

`@karon-sh/backstage-plugin-karon` embeds live production runtime intelligence from `karon-server` directly into your Backstage Service Entity pages:

- Active CISA KEV counts and Critical / High CVEs (with in-memory `Confirmed Loaded` badges)
- Live running runtimes, EOL status, and sanitized served directories
- Live blast-radius attack paths (for example `internet -> checkout-gateway -> warehouse-erp-legacy`)
- Hygiene score, risk tier, host/process footprint, and a direct "Open in Karon" deep link

All requests are read-only (`GET`) and proxied server-side through Backstage so API keys never reach the browser.

## 3-Step Backstage Integration

### 1. Install the plugin in your Backstage frontend app

```bash
yarn --cwd packages/app add @karon-sh/backstage-plugin-karon
```

Or reference the local workspace copy from this repository (`deploy/backstage-plugin`).

### 2. Configure the Backstage proxy in `app-config.yaml`

Copy [`app-config.example.yaml`](./app-config.example.yaml) into your Backstage `app-config.yaml`:

```yaml
proxy:
  endpoints:
    '/karon':
      target: ${KARON_SERVER_URL}
      changeOrigin: true
      allowedMethods: ['GET']
      headers:
        X-API-Key: ${KARON_API_KEY}

karon:
  baseUrl: ${KARON_PUBLIC_URL}
```

### 3. Add `<EntityKaronRuntimeCard />` to `EntityPage.tsx` and import `catalog-info.yaml`

In `packages/app/src/components/catalog/EntityPage.tsx`:

```tsx
import {
  EntityKaronRuntimeCard,
  isKaronAvailable,
} from '@karon-sh/backstage-plugin-karon';

// Inside overviewContent:
<EntitySwitch>
  <EntitySwitch.Case if={isKaronAvailable}>
    <Grid item md={6} xs={12}>
      <EntityKaronRuntimeCard />
    </Grid>
  </EntitySwitch.Case>
</EntitySwitch>
```

Export a ready-to-import `catalog-info.yaml` directly from Karon (includes `karon.io/app-id`, `karon.io/environment`, `karon.io/criticality`, and `karon.io/has-eol` annotations):

```bash
curl -H "X-API-Key: $KARON_API_KEY" \
  "$KARON_SERVER_URL/api/v1/apps/warehouse-erp-legacy%3A%3Aprod/backstage" \
  -o catalog-info.yaml
```

## Local Live Preview (Zero Dependencies)

Preview the Backstage Service Entity Page locally against a running `karon-server` (for example `karon-server --seed-demo`):

```bash
node deploy/backstage-plugin/demo/server.mjs --karon http://127.0.0.1:8080 --port 17007
```

Then open `http://127.0.0.1:17007` in your browser to switch between live discovered applications, inspect the live Karon Runtime & Security Card, and view each service's generated `catalog-info.yaml`.

## Running Unit Tests

```bash
node --test deploy/backstage-plugin/test/api.test.mjs
```
