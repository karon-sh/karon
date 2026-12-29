# Karon — Runtime Architecture & Code Analysis

Generated and verified with **Archify v3.5.0** against [`karon-sh/karon`](https://github.com/karon-sh/karon).

---

## 1. High-Level Runtime Architecture

Pinned to commit [`32cd65fc2f16a4a908789827fdbd0f3b7c47d7ac`](https://github.com/karon-sh/karon/commit/32cd65fc2f16a4a908789827fdbd0f3b7c47d7ac) (50 source-range citations verified across Go agent, Go server, and React web console).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./karon-runtime-architecture.dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="./karon-runtime-architecture.light.svg" />
  <img alt="Karon Runtime Architecture — Discovery, Ingestion, Enrichment & Trust Boundaries" src="./karon-runtime-architecture.light.svg" />
</picture>

- **Interactive offline diagram:** [`karon-runtime-architecture.html`](./karon-runtime-architecture.html) *(click any component or arrow to inspect verified source links, trust guards, and supporting detail cards)*
- **Archify IR source & governance configs:**
  - [`karon-runtime-architecture.json`](./karon-runtime-architecture.json) — Archify runtime IR
  - [`overlay-map.json`](./overlay-map.json) — Explicit Go module-to-IR component mapping (`0` unmapped, `0` ambiguous, `0` off-diagram, `0` undeclared edges)
  - [`analysis.config.go.json`](./analysis.config.go.json) — 5-layer Go boundary policy (`kernel`, `agent`, `server`, `pkg`, `cmd`) with `cgo: false`
  - [`analysis.config.ts.json`](./analysis.config.ts.json) — 4-layer TypeScript boundary policy (`lib`, `utils`, `hooks`, `ui`)
  - [`CI_RATCHET.md`](./CI_RATCHET.md) — Ready-to-enable GitHub Actions ratchet workflow spec
- **Primary path:** `Target Workloads` → `karon-agent` *(read-only inspect & redact)* → `karon-server API` *(gzipped mTLS snapshot)* → `Inventory Store` *(transactional `IngestSnapshot`)* ↔ `CVE & EOL Engine` *(deduplicated PURLs → OSV.dev/Grype/KEV/EPSS)* → `Web Console` *(RBAC-scoped landscape JSON)*.
- **Trust boundaries:**
  1. **Read-Only Agent Isolation** — Zero host mutation, zero `ptrace`, on-host `RedactCmdline` scrubbing, optional local Syft, bounded 10-snapshot disk spool for transient `5xx`/`429` outages.
  2. **`karon-server` Trust Boundary** — `ingestSem` concurrency cap, Bearer/X.509 mTLS, OIDC SSO + instant SCIM revocation, CSRF Origin validation, RBAC `AccessContext` + PostgreSQL 16 RLS, and SHA-256 hash-chained SIEM audit logging.
  3. **External Dependencies** — OIDC/SCIM IdP, Ecosystem & AI Tools (Slack, Teams, ServiceNow, Jira, PagerDuty, Renovate, MCP), and optional Intel Feeds (OSV.dev, CISA KEV, EPSS, `endoflife.date`, Anchore Grype) with full offline fallback.

---

## 2. Archify Code Analysis — Post-Remediation Scorecard

Verified via Archify v3.5.0 `code-analysis check` across both primary language roots with enforced layer boundaries and explicit IR overlay mapping (`testenv/` Python helpers — 2 `.py` files — sit outside single-adapter Go/TS runs):

| Scope | Adapter | Errors | Cycles | Boundary Violations | Complexity Warnings (`CC >= 25` / `depth >= 6`) | Oversized Files (`>1,500 LOC`) | Remaining Structural Warnings |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **Go Backend & Agent** (`/`) | `go-parser@1.27.3` | **0** | **0** | **0** *(5 layers)* | **0** *(down from 66; max CC 24, max depth 5)* | **0** *(down from 3; max 1,198 LOC)* | **1** (`COUP-43e91a14da11`: `internal/server` single-package concentration, 66% of Go LOC) |
| **TypeScript Web Console** (`web/`) | `typescript@5.9.3` | **0** | **0** *(down from 1)* | **0** *(4 layers)* | **0** *(down from 20; max CC 23, max depth 2)* | **0** | **1** (`COUP-adc52f8c5e0f`: `src/pages` top-level folder groups `pages/console` + `pages/marketing`, 63% of TS LOC) |

### Key Architectural Improvements Completed

- **Go Agent (`internal/agent/`):** Eliminated all **27** complexity and nesting warnings (`classifyProcess`, `Crawl`, `inspectJarMetadata` nesting 10 → ≤ 3, `AuditProcessPosture`, `SBOMCollector.Collect`, `BuildK8sTopologyIndex`, `ParseConntrackTable`, `LoadConfig`, `ExtractCBOMComponents`, `extractNuGetDeps`, and cloud/mainframe collectors) with zero extra hot-path allocations and 5/5 zero-CGO cross-platform builds passing.
- **Go Server (`internal/server/`):** Split `db.go` (2,510 LOC → 5 files), `policies.go` (1,613 LOC → 3 files), and `seed.go` (1,959 LOC → 3 files) inside `package server` and eliminated all **39** complexity and nesting warnings (`evaluatePredicateMatch`, `EvaluatePoliciesForAccess`, `getAIRadarWithData`, `buildComplianceEvaluators`, `getCBOMReportWithData`, `discoverLiveCampaignTargets`, `GetServiceTopology`, `rebindSQL`, `handleSCIMPatchUser`, etc.).
- **TypeScript Web Console (`web/src/`):** Eliminated the `src ↔ src/components` dependency cycle by moving `api.ts`, `routes.ts`, and `types.ts` into leaf kernel `web/src/lib/`, separated `web/src/pages/console/`, `web/src/pages/marketing/`, `web/src/components/ui/`, and `web/src/components/layout/`, and eliminated all **20** complexity warnings (`IntegrationsPage`, `AppDetailPage`, `AIRadarPage`, `CampaignsPage`, `DependencyGraph`, `CBOMPage`, `VulnerabilitiesPage`, `RuntimeBadge`, `App`, `useKaronNavigation`, `filterVulnerabilities`, etc.).

### Reproduce Locally

```bash
# Go Code Analysis with enforced 5-layer boundaries + IR overlay map
node ~/.agents/skills/archify/bin/archify.mjs code-analysis check . \
  --language go \
  --config docs/architecture/analysis.config.go.json \
  --ir docs/architecture/karon-runtime-architecture.json \
  --map docs/architecture/overlay-map.json \
  --out /tmp/karon-archify-go --fail-on error --json

# TypeScript Web Console Code Analysis with enforced 4-layer boundaries
node ~/.agents/skills/archify/bin/archify.mjs code-analysis check ./web \
  --language ts \
  --config docs/architecture/analysis.config.ts.json \
  --out /tmp/karon-archify-ts --fail-on error --json

# Interactive Go Code Analysis Atlas (aligned with Runtime Architecture IR)
node ~/.agents/skills/archify/bin/archify.mjs start . \
  --ir docs/architecture/karon-runtime-architecture.json \
  --map docs/architecture/overlay-map.json \
  --config docs/architecture/analysis.config.go.json \
  --language go --locale en --quality showcase
```
