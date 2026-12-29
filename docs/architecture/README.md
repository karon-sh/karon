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
- **Archify IR source:** [`karon-runtime-architecture.json`](./karon-runtime-architecture.json)
- **Primary path:** `Target Workloads` → `karon-agent` *(read-only inspect & redact)* → `karon-server API` *(gzipped mTLS snapshot)* → `Inventory Store` *(transactional `IngestSnapshot`)* ↔ `CVE & EOL Engine` *(deduplicated PURLs → OSV.dev/Grype/KEV/EPSS)* → `Web Console` *(RBAC-scoped landscape JSON)*.
- **Trust boundaries:**
  1. **Read-Only Agent Isolation** — Zero host mutation, zero `ptrace`, on-host `RedactCmdline` scrubbing, optional local Syft, bounded 10-snapshot disk spool for transient `5xx`/`429` outages.
  2. **`karon-server` Trust Boundary** — `ingestSem` concurrency cap, Bearer/X.509 mTLS, OIDC SSO + instant SCIM revocation, CSRF Origin validation, RBAC `AccessContext` + PostgreSQL 16 RLS, and SHA-256 hash-chained SIEM audit logging.
  3. **External Dependencies** — OIDC/SCIM IdP, Ecosystem & AI Tools (Slack, Teams, ServiceNow, Jira, PagerDuty, Renovate, MCP), and optional Intel Feeds (OSV.dev, CISA KEV, EPSS, `endoflife.date`, Anchore Grype) with full offline fallback.

---

## 2. Archify Code Analysis — Coupling, Cycles & Hotspots

Static architecture analysis run via Archify Code Analysis across both primary language roots (captured from the local working tree on 2026-12-29; `testenv/` Python helpers — 2 `.py` files — excluded from single-adapter runs):

### Summary by Language

| Scope | Adapter | Analyzed Files | Errors | Warnings | Info | Dependency Cycles |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| **Go Backend & Agent** (`/`) | `go-parser@1.27.3` | 85 *(83 test/generated excluded)* | **0** | 61 | 89 | **0 cycles** (`coupling/cycle = 0`, `coupling/import-cycle = 0`) |
| **TypeScript Web Console** (`web/`) | `typescript@5.9.3` | 40 *(9 test/generated excluded)* | **0** | 16 | 17 | **1 warning** (`src → src/components → src`, deferred/conditional/type-only edges at `web/src/App.tsx:31`) |

### Module Coupling & Concentration

- **Go (`github.com/karon-sh/karon`):**
  - **Acyclic package graph:** Zero package or file import cycles across all 8 Go modules.
  - **Shared kernels (healthy `info`):** `internal/model` (depended on by 6/7 other modules, 86% reach, 0 outgoing internal deps) and `internal/version` (5/7 modules, 71% reach, 0 outgoing internal deps).
  - **Package concentration (`warning`):** `internal/server` holds **64%** of analyzed Go LOC (24,862 / 39,118 lines across 49 files).
  - **Large-file concentration (`warning`, threshold 1,500 LOC):**
    - `internal/server/db.go` — **2,503 lines**
    - `internal/server/policies.go` — **1,613 lines**
    - `internal/server/seed.go` — **1,504 lines**
- **TypeScript (`web/`):**
  - **Package cycle (`warning`):** 4 modules form a cycle component `src → src/components → src` involving deferred/conditional or type-only imports (`web/src/App.tsx:31`).
  - **Shared kernel (`info`):** `src/data` (4/7 modules depend on it, 0 outgoing internal deps).
  - **Directory concentration (`warning`):** `src/components` holds **65%** of analyzed TS LOC (9,087 / 13,948 lines across 27 files).

### Top Complexity Hotspots (Maintenance Signals, Not Defects)

| Language | Symbol | Location | Cyclomatic Complexity | Lines |
| :--- | :--- | :--- | :---: | :---: |
| Go | `evaluatePredicateMatch` | `internal/server/policies.go:933` | **136** | 320 |
| Go | `*Store.getAIRadarWithData` | `internal/server/ai_radar.go:141` | **111** | 603 |
| Go | `LoadConfig` | `internal/agent/config.go:110` | **48** | 180 |
| Go | `*ProcessCrawler.detectCompiledRust` | `internal/agent/languages.go:61` | **46** *(nesting 6)* | 113 |
| Go | `BuildK8sTopologyIndex` | `internal/agent/k8s_mapper.go:267` | **41** *(nesting 8)* | 187 |
| TypeScript | `AppDetailPage` | `web/src/components/AppDetailPage.tsx:22` | **125** | 855 |
| TypeScript | `RuntimeBadge` | `web/src/components/Badges.tsx` | **73** | 99 |
| TypeScript | `App` | `web/src/App.tsx` | **67** | 606 |

### Reproduce Locally

```bash
# Interactive Go Code Analysis Atlas (aligned with the Runtime Architecture IR)
node ~/.agents/skills/archify/bin/archify.mjs start . \
  --ir docs/architecture/karon-runtime-architecture.json \
  --language go --locale en --quality showcase

# Interactive TypeScript Web Console Code Analysis Atlas
node ~/.agents/skills/archify/bin/archify.mjs start ./web \
  --language ts --locale en
```
