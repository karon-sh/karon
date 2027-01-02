---
title: "Real API quirks we hit wiring live Grafana 11, Dependency-Track 4.14, DefectDojo 3.6, and Jira Cloud"
subtitle: "Concrete schema, query, and auth edge cases from testing Karon's Go integrations against real containers and cloud sandboxes."
published: false
description: "Engineering notes from verifying Karon's Prometheus/Grafana 11.4.0 dashboard, OWASP Dependency-Track 4.14.8, DefectDojo 3.6.300, Jira Cloud, Linear GraphQL, and PagerDuty EU integrations against live instances."
tags: devsecops, golang, grafana, security
canonical_url: https://karon.hashnode.dev/real-api-quirks-we-hit-wiring-live-grafana-11-dependency-track-414-defectdojo-36-and-jira-cloud
---

`httptest.NewServer` verifies that your Go client sends the JSON you expected to send. It does not tell you when Grafana 11 rejects a dual `instant` and `range` query flag on a Stat panel, when OWASP Dependency-Track's Java enum throws an `IllegalArgumentException` on a valid CycloneDX 1.6 component type, or when Jira Cloud returns HTTP `410 Gone` on `/rest/api/2/search`.

For [Karon](https://github.com/karon-sh/karon) (`karon-server`, Apache-2.0, zero-CGO Go), we enforce a strict rule before marking any third-party integration as live-verified: spin up the real container or real free-tier sandbox, push real runtime inventory payloads twice to verify idempotency, and fix every schema or protocol mismatch directly in the codebase. Below are the concrete quirks we hit across six live targets (`grafana/grafana:11.4.0`, `dependencytrack/apiserver:4.14.8`, DefectDojo `3.6.300`, Jira Cloud, Linear, and PagerDuty EU) and the exact Go fixes that resolved them.

## Grafana 11.4.0 and dual instant/range flags on Stat panels

Karon exports 25 Prometheus metric families on `GET /metrics`, and we ship a drop-in dashboard in `deploy/grafana/karon-dashboard.json` (published as Grafana Labs Dashboard ID `26317`). In unit tests, the JSON parsed fine and every PromQL expression matched an exported metric name.

When we booted `prom/prometheus` alongside `grafana/grafana:11.4.0` in Docker scraping 28 live series, 16 Stat panels had both `"instant": true` and `"range": true` set on the same Prometheus target:

```json
{
  "editorMode": "code",
  "expr": "karon_kev_vulnerabilities_total",
  "instant": true,
  "range": true,
  "refId": "A"
}
```

Grafana 11 treats `instant` and `range` as separate execution modes. Enabling both on a single target causes the Prometheus datasource plugin to issue both an instant query and a range query and return duplicate frames, which breaks sparkline Stat panels configured with `"graphMode": "area"` and `"reduceOptions": {"calcs": ["lastNotNull"]}`.

The fix in `deploy/grafana/karon-dashboard.json` split targets cleanly by panel type:

- All 16 Stat panels with area sparklines use `"instant": false` and `"range": true`.
- The Bar gauge panel (`Vulnerabilities by Severity`, panel 17) uses `"instant": true` and `"range": false` across its four `severity` label queries (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`).
- The five Time series panels omit both flags and let Grafana run standard range queries.

One operational detail also surfaced during GitOps provisioning tests: Grafana's UI import dialog resolves `"uid": "${DS_PROMETHEUS}"` via the `__inputs` block, but file-based provisioning under `/etc/grafana/provisioning/dashboards/` does not expand `__inputs`. If you commit a dashboard JSON for ConfigMap provisioning, document the exact substitution step (`sed 's/\${DS_PROMETHEUS}/prometheus/g'`).

## OWASP Dependency-Track 4.14.8 validation rejections

Dependency-Track accepts base64-encoded CycloneDX JSON on `PUT /api/v1/bom` with an `X-Api-Key` header. Running `POST /api/v1/integrations/dependency-track/sync` against a real `dependencytrack/apiserver:4.14.8` container immediately turned up two strict validation rejections that never showed up in mock tests.

### 1. cryptographic-asset breaks the 4.x Classifier enum

Karon emits CycloneDX 1.6 CBOM entries with `"type": "cryptographic-asset"` and `cryptoProperties` for negotiated TLS curves, certificates, and `liboqs` shared libraries. Dependency-Track `4.14.8` still maps `component.type` onto its 4.x `Classifier` Java enum, which does not accept `cryptographic-asset` and aborts BOM ingestion with an `IllegalArgumentException`.

Rather than stripping CBOM assets before upload, `ensureDependencyTrackRuntimeProps` in `internal/server/oss_appsec_sync.go` preserves the original CycloneDX type as a custom property and normalizes the component type to `"library"`:

```go
if strings.EqualFold(comp.Type, "cryptographic-asset") {
	comp.Type = "library"
	comp.CryptoProperties = nil
	if comp.GetProperty("karon:original_cdx_type") == "" {
		comp.Properties = append(comp.Properties, model.CycloneDXProperty{
			Name:  "karon:original_cdx_type",
			Value: "cryptographic-asset",
		})
	}
} else if strings.TrimSpace(comp.Type) == "" {
	comp.Type = "library"
}
```

Clearing `CryptoProperties` alongside the type swap keeps the normalized `library` component valid under the CycloneDX schema, where `cryptoProperties` belongs only on `cryptographic-asset` entries.

### 2. Compound SPDX strings cannot go in license.id

Earlier Karon code placed any raw manifest license string directly into `licenses[].license.id`. Dependency-Track validates `license.id` strictly against the SPDX license list. Compound expressions such as `MIT OR Apache-2.0` and custom strings such as `Proprietary` fail validation unless placed in `expression` or `license.name`.

We updated `MakeLicenseChoices` in `internal/model/types.go` to route each string into the exact CycloneDX slot:

```go
func MakeLicenseChoices(raw string) []CycloneDXLicenseChoice {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	upper := strings.ToUpper(trimmed)
	if strings.Contains(upper, " OR ") ||
		strings.Contains(upper, " AND ") ||
		strings.Contains(upper, " WITH ") ||
		strings.ContainsAny(trimmed, "()") {
		return []CycloneDXLicenseChoice{{Expression: trimmed}}
	}
	if !isLikelySPDXLicenseID(trimmed) {
		return []CycloneDXLicenseChoice{{License: &CycloneDXLicense{Name: trimmed}}}
	}
	return []CycloneDXLicenseChoice{{License: &CycloneDXLicense{ID: trimmed}}}
}
```

With both changes in place, `19/19` CycloneDX 1.6 projects synced and indexed cleanly into Dependency-Track `4.14.8` with `karon:serving_now=true`, `karon:source_dir`, and `karon:quantum_status` preserved on components.

## Importing SARIF 2.1.0 into OWASP DefectDojo 3.6.300

DefectDojo exposes `POST /api/v2/import-scan/` for scan ingestion. Unlike most modern REST APIs, DefectDojo API v2 expects `Authorization: Token <api-key>` rather than `Bearer`, and requires multipart form-data even when the payload is JSON SARIF.

In `internal/server/oss_appsec_sync.go`, `writeDefectDojoFormFields` sends four form fields (`scan_type=SARIF`, integer `engagement`, `active=true`, `verified=true`) plus a file part named `file` with filename `karon.sarif`.

Getting DefectDojo `3.6.300` (and GitHub Code Scanning) to map severity, tags, and deduplication consistently depends on three details inside `internal/server/sarif.go`:

1. Set both `defaultConfiguration.level` (`error`, `warning`, `note`) and `properties["security-severity"]` as a decimal string (`"9.5"` for Critical, `"8.0"` for High, `"5.5"` for Medium, `"3.0"` for Low, or formatted CVSS score when available).
2. Populate `rule.properties.tags` with flat strings (`"security"`, `"karon-runtime"`, `"cisa-kev"`, `"confirmed-loaded"`). DefectDojo indexes those tags onto imported findings so AppSec teams can filter for in-memory loaded CVEs immediately.
3. Include a normalized relative `artifactLocation.uri`, a 1-based `region.startLine: 1`, and a deterministic SHA-256 `partialFingerprints.primaryLocationLineHash` on every result.

Against live DefectDojo `3.6.300`, `20/20` SARIF 2.1.0 findings (`6` Critical, `11` High, `3` Medium, including `CONFIRMED LOADED` `CVE-2021-44228`) imported cleanly and returned the created `test` ID. Note also that Karon's outbound SSRF guard blocks RFC1918 and loopback URLs by default, so self-hosted Dependency-Track or DefectDojo instances inside a VPC require explicit opt-in via `KARON_DTRACK_ALLOW_PRIVATE_NET=true` or `KARON_DEFECTDOJO_ALLOW_PRIVATE_NET=true`.

## Jira Cloud 410 Gone search errors and Epic rejections

Wiring Karon's idempotent remediation ticket sync (`internal/server/connectors.go`) against a real Jira Cloud site surfaced two breaking differences from legacy Jira Server documentation.

First, Atlassian removed `GET /rest/api/2/search` on Jira Cloud and now returns HTTP `410 Gone`. Queries must go to `GET /rest/api/3/search/jql` with `jql`, `maxResults`, and `fields`. Because Karon also targets on-prem Jira Data Center / Server instances that only expose v2, `jiraSearchExistingKey` queries v3 first and falls back to v2 strictly on HTTP `404`:

```go
func jiraSearchExistingKey(ctx context.Context, client *http.Client, cfg JiraConfig, base, projectKey, label string) string {
	q := url.Values{}
	q.Set("jql", fmt.Sprintf(`project = "%s" AND labels = "%s" AND statusCategory != Done`, escapeJQLString(projectKey), escapeJQLString(label)))
	q.Set("maxResults", "1")
	q.Set("fields", "key")
	encoded := q.Encode()

	key, status := jiraQuerySearchEndpoint(ctx, client, cfg, base+"/rest/api/3/search/jql?"+encoded)
	if key != "" || status != http.StatusNotFound {
		return key
	}
	key, _ = jiraQuerySearchEndpoint(ctx, client, cfg, base+"/rest/api/2/search?"+encoded)
	return key
}
```

Checking `status != http.StatusNotFound` prevents auth failures (`401`/`403`) or rate limits (`429`) on Jira Cloud from triggering a wasted second call against a `410` endpoint.

Second, default team-managed Jira Cloud boards often reject `"issuetype": {"name": "Epic"}` on `POST /rest/api/2/issue` with HTTP `400` and an error body referencing `issuetype` or `issue type`. In `jiraPushSingleIssue`, when the operator did not explicitly pin `KARON_JIRA_ISSUE_TYPE` and initial creation returns HTTP `400` matching `isJiraInvalidIssueTypeError`, Karon clones the payload with `"Task"` and retries once. Against a live Jira Cloud project (`KAN`), Pass 1 created 17 issues (`KAN-4` to `KAN-20`) and Pass 2 updated all 17 in place with zero duplicates.

## Linear GraphQL auth headers and PagerDuty EU hosts

Two smaller quirks rounded out the live verification run across `internal/server/linear_sync.go` and `internal/server/connectors.go`.

### Linear Personal API Keys and HTML comment dedup

Linear's GraphQL endpoint (`https://api.linear.app/graphql`) expects raw `Authorization: <API_KEY>` for Personal API Keys. Prepending `Bearer ` returns an authentication error, even though Linear OAuth tokens do use `Bearer`. We implemented the client directly with Go's standard `net/http` and `encoding/json` with zero third-party GraphQL libraries.

For idempotent sync without pre-creating workspace label UUIDs, `buildLinearIssuePreview` puts an HTML comment marker on line 1 of each issue description:

```markdown
<!-- karon-dedup: karon-app-checkout-api-prod -->
```

Before creating issues, `linearFetchActiveIssues` pulls open issues for the target team (`filter: { state: { type: { nin: ["completed", "canceled"] } } }`, `first: 250`) and matches existing issues by `DedupMarker` first, falling back to case-insensitive title match, then updates them via `issueUpdate`. Pass 1 against a live Linear workspace created 17 issues (`KAR-2` to `KAR-18`) and Pass 2 updated all 17 with zero duplicates. One honest limitation to note: `first: 250` assumes fewer than 250 open issues on the target team; larger boards will need `pageInfo { hasNextPage endCursor }` cursor pagination.

### PagerDuty EU Events API v2 endpoint

PagerDuty accounts provisioned in the European service region (`*.eu.pagerduty.com`) reject Events API v2 payloads sent to the default US host `https://events.pagerduty.com/v2/enqueue`. Exposing `KARON_PAGERDUTY_EVENTS_URL` so EU teams can point at `https://events.eu.pagerduty.com/v2/enqueue`, paired with deterministic `dedup_key` values (`karon-kev::<app>::<cve>`), verified cleanly against a live PagerDuty EU service (Pass 1 triggered 6 P1 CISA KEV incidents; Pass 2 deduplicated with zero duplicates).

## Quick reference table

| Target | Quirk encountered live | Fix in Karon |
| --- | --- | --- |
| Grafana `11.4.0` | Dual `"instant": true` + `"range": true` on 16 Stat panels | Split Stat (`range: true`), Bar gauge (`instant: true`), Time series (range) in `deploy/grafana/karon-dashboard.json` |
| Dependency-Track `4.14.8` | `cryptographic-asset` fails 4.x `Classifier` enum; compound SPDX fails `license.id` | Map to `library` + `karon:original_cdx_type` in `oss_appsec_sync.go`; split `expression`/`license.name`/`license.id` in `types.go` |
| DefectDojo `3.6.300` | `Authorization: Token`, multipart `file` + `scan_type=SARIF`, string `security-severity` | Multipart form upload in `oss_appsec_sync.go` + SARIF 2.1.0 builder in `sarif.go` |
| Jira Cloud | `/rest/api/2/search` returns `410 Gone`; team-managed boards `400` on `"Epic"` | Query `/rest/api/3/search/jql` with `404`-only v2 fallback; auto-retry `"Task"` when unpinned in `connectors.go` |
| Linear GraphQL | Personal API Key rejects `Bearer ` prefix | Raw `Authorization: <API_KEY>` header + `<!-- karon-dedup: ... -->` marker in `linear_sync.go` |
| PagerDuty EU | US enqueue URL rejects EU routing keys | Configurable `KARON_PAGERDUTY_EVENTS_URL=https://events.eu.pagerduty.com/v2/enqueue` |

## What we did not mark as live-verified

Two connectors in Karon remain unit-tested rather than live-sandbox-verified: ServiceNow Personal Developer Instance provisioning was paused externally during holiday maintenance, and DX (`getdx.com`) has no free sandbox tier. We keep both explicitly out of live-verified claims in `docs/BACKLOG.md` until we can run the same two-pass verification against real instances.

All six live-verified connectors and the Grafana dashboard live in the Apache-2.0 repository:

- Dependency-Track & DefectDojo sync: [`internal/server/oss_appsec_sync.go`](https://github.com/karon-sh/karon/blob/main/internal/server/oss_appsec_sync.go) and [`internal/server/sarif.go`](https://github.com/karon-sh/karon/blob/main/internal/server/sarif.go)
- CycloneDX license serializer: [`internal/model/types.go`](https://github.com/karon-sh/karon/blob/main/internal/model/types.go)
- Jira Cloud, PagerDuty & Linear connectors: [`internal/server/connectors.go`](https://github.com/karon-sh/karon/blob/main/internal/server/connectors.go) and [`internal/server/linear_sync.go`](https://github.com/karon-sh/karon/blob/main/internal/server/linear_sync.go)
- Grafana Labs Dashboard ID `26317`: [`deploy/grafana/karon-dashboard.json`](https://github.com/karon-sh/karon/blob/main/deploy/grafana/karon-dashboard.json)
