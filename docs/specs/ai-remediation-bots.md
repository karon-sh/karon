---
title: Karon — Guardrailed AI Security & Remediation Bots (PRD & Architecture Spec)
status: implemented-v2.1.0
owner: product-lead
target_releases:
  - v2.1.0 (Apache-2.0 Open Core — Implemented)
  - v2.2.0 / Karon Cloud (Proposed Commercial — Founder Gate Required)
updated: 2026-12-29
tags:
  - karon
  - spec
  - prd
  - ai-bots
  - compliance
  - open-core
---

# Guardrailed AI Security & Remediation Bots — Product & Architecture Specification

> **Status:** Implemented in `v2.1.0` (Apache-2.0 Open Core) · `v2.2.0` / Karon Cloud Remains Founder-Gated  
> **Scope:** Control-plane (`karon-server`), SDLC (GitHub/GitLab), and SOC (Slack/MS Teams/Jira/ServiceNow) workflows only. **Zero host-side agent mutation.**  
> **Related Docs:** [`docs/BACKLOG.md`](../BACKLOG.md) · [`docs/SLACK_SETUP.md`](../SLACK_SETUP.md) · [`docs/INTEGRATIONS.md`](../INTEGRATIONS.md)

---

## 1. Executive Summary & Explicit Non-Goals

### 1.1 Strategic Objective

Security and platform teams are overwhelmed by static scanner noise and ungrounded AI remediation tools that open low-value PRs or hallucinate severity on unreachable libraries. Karon's unfair advantage is **runtime truth** — passive, low-overhead observation of what is actually loaded in memory and exposed on the network in production:

1. **In-Memory Reachability (`CONFIRMED LOADED`)**: Passive `/proc/<pid>/maps` and `/proc/<pid>/fd` verification (`internal/agent/reachability.go`).
2. **Live Attack Paths**: Real-time TCP/conntrack and Kubernetes `Service`/`Ingress` topology (`internal/server/topology.go`).
3. **Blast-Radius Prioritization ("Top-3 Fixes")**: RBAC-scoped package-upgrade impact simulation ranking fixes by CISA KEVs eliminated, `CONFIRMED LOADED` CVEs removed, and live Attack Paths broken (`internal/server/impact_simulator.go`).

This specification defines **Guardrailed AI Security & Remediation Bots** operating exclusively on the **SDLC and SOC side** (`karon-server` and developer/analyst integrations). Every workflow runs **deterministically and offline-first** (zero LLM required for air-gapped enclaves), with strictly opt-in BYO-LLM / local Ollama enrichment (`KARON_LLM_*`).

### 1.2 Hard Non-Goals (Non-Negotiable Invariants)

| Non-Goal | Rationale & Violated Invariant |
| --- | --- |
| **No Host-Side Active Cyber-Defense Bots** (no killing processes, blocking IPs/iptables, quarantining containers, editing files on hosts, or hot-patching memory) | Directly violates Karon's #1 trust invariant (**100% Read-Only Agent**, `<10 MiB RAM`, `GOMAXPROCS(1)`, zero `ptrace`). Mutating hosts moves Karon into the noisy EDR/XDR category with unacceptable false-positive outage liability on mission-critical Java, AIX, Windows IIS, and IBM Z COBOL/mainframe estates. |
| **No Autonomous PR Auto-Merge in Community Edition** | Every remediation PR opened by Karon requires explicit human review and merge (human-in-the-loop). |
| **No Auto-Activated VEX Suppressions** | AI/bot-drafted OpenVEX `not_affected` statements must **never** auto-suppress alerts, policies, or CVE counts without explicit RBAC-authorized human sign-off (fail-closed VEX governance). |
| **No Mandatory Cloud LLM / Phone-Home Telemetry** | Community Edition must remain 100% functional in air-gapped environments with zero phone-home telemetry. External LLM endpoints are strictly opt-in and customer-supplied. |
| **No Secret or Raw Host IP Leakage** | Bot prompts, PR descriptions, Slack/Teams cards, Jira/ServiceNow tickets, and MCP tool payloads must never expose host environment secrets, tokens, raw process command-line credentials, or raw internal host IP addresses. |

---

## 2. Architecture & Security Guardrails

```mermaid
flowchart LR
    subgraph Prod["Production Hosts (100% Read-Only Zone)"]
        Agent["karon-agent (<10 MiB, Zero-CGO, Read-Only)"]
    end

    subgraph ControlPlane["karon-server (Guardrailed Bot Plane)"]
        Truth["Runtime Truth Store\n(CONFIRMED LOADED + Attack Paths + Top-3 Fixes)"]
        MCP["Read-Only MCP Server\n(internal/server/mcp.go)"]
        PRBot["Workflow A: PR Bot\n(internal/server/autofix.go)"]
        SOCBot["Workflow B: SOC Responder\n(internal/server/connectors.go)"]
        VEXBot["Workflow C: Draft-Only VEX & Compliance\n(vex.go + compliance.go)"]
        LLM["Optional BYO-LLM / Local Ollama\n(KARON_LLM_*, Opt-In, Sanitized)"]
        Audit["SHA-256 Hash-Chained AuditLogger\n(internal/server/audit.go)"]
        RBAC["RBAC AccessContext + Tenant RLS\n(rbac_scope.go + tenant.go)"]
    end

    subgraph External["SDLC & SOC Surfaces (Human-in-the-Loop)"]
        Git["GitHub / GitLab PRs\n(Human Merge Required)"]
        Chat["Slack / MS Teams\n+ Jira / ServiceNow Drafts"]
        AppSec["AppSec / Auditor UI\n(Human VEX Sign-Off)"]
    end

    Agent -->|"mTLS Read-Only Telemetry"| Truth
    Truth --> RBAC
    RBAC --> MCP
    RBAC --> PRBot
    RBAC --> SOCBot
    RBAC --> VEXBot
    PRBot -.->|"Optional Sanitized Prompt"| LLM
    SOCBot -.->|"Optional Sanitized Summary"| LLM
    VEXBot -.->|"Optional Sanitized Draft"| LLM
    PRBot -->|"Safe Outbound HTTP"| Git
    SOCBot -->|"Safe Outbound HTTP"| Chat
    VEXBot -->|"Draft State Only"| AppSec
    PRBot --> Audit
    SOCBot --> Audit
    VEXBot --> Audit
    MCP --> Audit
```

### 2.1 Mandatory Security & Operational Controls

1. **Read-Only Agent Preservation (`karon-agent`)**:
   - Zero changes to `cmd/karon-agent/` or `internal/agent/` runtime inspection privileges. `karon-agent` remains a single static zero-CGO Go binary operating under `<10 MiB RAM` (`GOMAXPROCS(1)`), with zero host mutation and zero `ptrace`.
2. **Offline-First Deterministic Engine + Opt-In BYO-LLM (`KARON_LLM_*`)**:
   - Every workflow executes a deterministic, template- and AST/manifest-driven path first.
   - Optional BYO-LLM enhancement (OpenAI-compatible API, including local **Ollama** / vLLM / Azure OpenAI) is disabled by default and enabled only when `KARON_LLM_BASE_URL` and `KARON_LLM_MODEL` are explicitly configured (`KARON_LLM_API_KEY` optional for local Ollama, `KARON_LLM_TIMEOUT` defaulting to `15s`).
   - If the LLM endpoint times out, returns invalid output, or fails schema validation, the bot **must** fall back cleanly to deterministic output without failing the workflow.
3. **SSRF, Redirect & Egress Hardening**:
   - All outbound HTTP calls (GitHub/GitLab APIs, Slack/MS Teams APIs, Jira/ServiceNow, and optional `KARON_LLM_BASE_URL`) must use `newSafeOutboundHTTPClient` (`internal/server/security_helpers.go`), enforcing strict timeouts, disabling cross-origin redirects, and blocking cloud IMDS/link-local IPs (`169.254.0.0/16`, `fd00:ec2::254`).
   - Optional `KARON_LLM_ALLOW_PRIVATE_NET=true` flag is required if operators point `KARON_LLM_BASE_URL` at an internal/localhost Ollama instance, while keeping IMDS/link-local blocked unconditionally.
4. **RBAC & Multi-Tenant Isolation**:
   - All MCP calls, SOC queries, PR generation requests, and VEX drafts execute inside a verified `AccessContext` (`internal/server/rbac_scope.go`) and tenant RLS boundary (`internal/server/tenant.go`).
   - Slack/MS Teams channel bindings map explicitly to a Karon RBAC role/team scope; unbound channels default to **deny** (fail-closed).
5. **Strict Data Sanitization (Zero Secrets / Zero Raw IPs)**:
   - Reuse and enforce the sanitization contract from `GenerateAIFixKit` (`internal/server/autofix.go`) and `mcp.go`: strip/omit host IP addresses, raw `cmdline` flags containing secrets/tokens, environment variable values, and internal filesystem paths outside sanitized relative `served_dir` metadata before constructing any outbound PR, chat card, ticket, or LLM prompt.
6. **Inbound Webhook Authentication & Anti-Abuse Limits**:
   - Slack endpoints must verify `X-Slack-Signature` (HMAC-SHA256) with a `<= 5 minute` replay window (`X-Slack-Request-Timestamp`).
   - MS Teams endpoints must verify HMAC-SHA256 / Bot Framework JWT signatures.
   - Enforce per-repo PR concurrency limits (default `max 3 open karon/* PRs per repo`), alert/event cooldowns, and rate limits (`internal/server/ratelimit.go`) to prevent PR storms or chat-bot DoS.
7. **Tamper-Evident SHA-256 SIEM Audit Trail**:
   - Every bot action emits an immutable hash-chained `AuditEvent` via `AuditLogger` (`internal/server/audit.go`) with explicit `action` names (e.g., `bot.pr.opened`, `bot.pr.dry_run`, `bot.soc.query`, `bot.soc.ticket_drafted`, `bot.vex.draft_created`, `bot.vex.draft_approved`, `bot.vex.draft_rejected`, `mcp.tool.call`), actor/bot identity, RBAC role, target `app_id`/`cve_id`, status, and sanitized metadata.

---

## 3. Milestone `v2.1.0` — Apache-2.0 Community Open Core (Bot-Ready & Guardrailed Action)

All `v2.1.0` capabilities remain **Apache-2.0 Open Core** in `karon-sh/karon`.

### 3.1 Capability 1: MCP Server `v2.0.0` Runtime-Truth Tool Expansion

**Target Component:** `internal/server/mcp.go`  
**Purpose:** Upgrade Karon's built-in read-only Model Context Protocol (MCP) server so AI coding assistants (Claude Code, GitHub Copilot, Cursor) and customer-built internal SOC agents consume Karon's `v2.0.0` runtime-truth signals directly.

#### New Read-Only MCP Tools

| Tool Name | Underlying Engine | Parameters | Returned Payload (Sanitized) |
| --- | --- | --- | --- |
| `karon_get_top_fixes` | `SimulateRemediationImpact` (`impact_simulator.go`) | `limit` (int, 1–25, default 5), `team` (opt), `env` (opt) | Ranked package upgrades with `cves_eliminated`, `kev_eliminated`, `confirmed_loaded_eliminated`, `attack_paths_broken`, `affected_apps`, and `upgrade_command`. |
| `karon_get_loaded_cves` | `ListVulnerabilities` + `karon:loaded_in_memory` reachability filter | `app_id` (opt), `kev_only` (bool), `severity` (opt) | Split summary comparing `confirmed_loaded` vs `on_disk_only` counts, plus detailed list of `CONFIRMED LOADED` CVEs, PURLs, fixed versions, and attack-path exposure flag. |
| `karon_get_sbom_diff` | `sbom_diff.go` (`GET /api/v1/apps/{id}/sbom-diff`) | `app_id` (required), `from_snapshot` (opt), `to_snapshot` (opt) | Added, removed, and upgraded CycloneDX components between two snapshots, including newly introduced CVEs or high-risk licenses. |
| `karon_get_ai_mlbom` | AI/LLM ML-BOM + posture store (`ai_runtime.go` / `posture.go`) | `app_id` (opt), `team` (opt) | Discovered AI/LLM runtimes (Ollama, vLLM, Triton, TGI, llama.cpp, LiteLLM), vector DBs, CycloneDX 1.5 ML-BOM model components, and `shadow-ai-exposed` / `unsafe-ml-pickle` posture findings. |

#### Acceptance Criteria (`v2.1.0` — MCP Expansion)

- **AC-MCP-01:** `tools/list` returns all 7 existing tools plus the 4 new tools with valid JSON Schema `inputSchema` definitions.
- **AC-MCP-02:** All 4 tools are 100% read-only (zero DB mutations, zero outbound network calls) and respect the caller's RBAC `AccessContext` and tenant isolation.
- **AC-MCP-03:** Output serialization strips all host IP addresses, credentials, and raw `cmdline` strings (verified by unit/oracle tests with planted canary secrets and IPv4/IPv6 addresses).
- **AC-MCP-04:** Every `tools/call` invocation logs an `AuditEvent` (`mcp.tool.call`) to `AuditLogger`.

---

### 3.2 Capability 2: Workflow A — Guardrailed Autonomous Remediation PR Bot

**Target Component:** Extends `internal/server/autofix.go` + new PR provider adapter (`internal/server/pr_bot.go`) + UI trigger in `web/src/`  
**Purpose:** Turn Karon's **Top-3 Fixes Impact Simulator** and App Detail Fix Kit into scoped, verifiable GitHub or GitLab Pull Requests — prioritizing fixes that break live Attack Paths and eliminate `CONFIRMED LOADED` CISA KEVs.

#### Workflow & Triggers

1. **Manual 1-Click Trigger**: Authorized user (`operator`, `appsec`, `admin`) clicks **"Open Remediation PR"** (or **"Preview PR Diff"** dry-run) from the Top-3 Fixes Impact Simulator or App Detail Fix Kit (`POST /api/v1/remediation/pr`).
2. **Optional Event-Driven Trigger**: Disabled by default (`KARON_PR_BOT_AUTO_TRIGGER=false`). When enabled by policy, triggers **only** for newly observed `CONFIRMED LOADED` CISA KEVs or Critical CVEs on an active Attack Path, subject to per-repo cooldown (`default 24h`) and open-PR cap (`default 3`).
3. **Deterministic Patch Engine (Phase 1 — Zero LLM Required)**:
   - Fetches target manifest/config from GitHub/GitLab default branch via least-privilege token.
   - Applies minimal, deterministic version bumps for supported ecosystems: `go.mod`, `package.json`, `pom.xml`, `requirements.txt`/`pyproject.toml`, `Dockerfile` base-image tags, or commits a production-grounded `renovate.json` / hardening config snippet.
   - Embeds in the PR body: runtime evidence (`CONFIRMED LOADED` status, affected app/env, Attack Paths broken), Top-3 Fixes blast-radius score, and a copyable local/CI verification command (`karon-agent --scan-image <ref>` or ecosystem test command).
4. **Optional BYO-LLM Enhancement (`KARON_LLM_*`)**:
   - Only invoked when deterministic patching cannot cleanly update complex config/code snippets (e.g., posture hardening or breaking major upgrade notes), or to append concise migration notes.
   - Receives strictly sanitized manifest + CVE metadata (never host IPs or secrets). Any generated patch must pass syntax/diff validation before branch creation; otherwise falls back to deterministic Renovate/advisory PR body.

#### Guardrails & Authentication

- **Least-Privilege Credentials**: Supports GitHub App installation tokens (`contents:write`, `pull_requests:write` on explicitly allowed repos) or scoped GitLab Project Access Tokens (`api` / `write_repository`).
- **Idempotency**: Deterministic branch naming (`karon/fix-<app-slug>-<pkg-or-cve>`). If an open PR already exists for that branch, updates the existing PR instead of opening duplicates.
- **Human-in-the-Loop Merge**: Never enables auto-merge; never approves its own PR; never pushes directly to `main`/`master`/default branch.
- **Dry-Run Support**: `dry_run: true` returns the exact unified diff, target branch, and PR body without making any Git write calls.

#### Acceptance Criteria (`v2.1.0` — PR Bot)

- **AC-PR-01:** `POST /api/v1/remediation/pr` with `dry_run=true` generates a valid deterministic patch and PR body offline with zero external LLM calls and zero GitHub/GitLab write API calls.
- **AC-PR-02:** GitHub and GitLab adapters execute against mock HTTP servers in unit/integration tests using `newSafeOutboundHTTPClient`, proving branch creation, file commit, PR creation, and idempotent re-run behavior (no duplicate PRs).
- **AC-PR-03:** Repo allowlist enforcement blocks PR creation for repositories not matching `KARON_PR_BOT_ALLOWED_REPOS` (fail-closed if unconfigured for auto-trigger).
- **AC-PR-04:** Enforces RBAC (read-only `viewer` role receives `403 Forbidden`), per-repo open-PR cap, and emits `bot.pr.opened` / `bot.pr.dry_run` / `bot.pr.denied` events to `AuditLogger`.
- **AC-PR-05:** PR body and optional BYO-LLM prompt contain zero raw host IPs, credentials, or unredacted environment variables (canary-tested).

---

### 3.3 Capability 3: Workflow B — Interactive Zero-Day SOC Responder Bot (Slack / MS Teams)

**Target Component:** Extends `internal/server/mcp.go` + `internal/server/connectors.go` + inbound handler (`internal/server/soc_bot.go`)  
**Purpose:** Give SOC analysts and incident commanders instant, runtime-grounded zero-day triage inside Slack and Microsoft Teams without leaving their war room.

#### Supported Commands & Proactive Alerts

1. **Interactive Queries** (`@karon` mention or `/karon` slash command):
   - `@karon are we exposed to CVE-2026-XXXX?` / `/karon cve CVE-2026-XXXX`
   - `@karon blast radius <package-or-runtime>` (e.g., `log4j`, `openssl`, `spring-core`)
   - `@karon top fixes [team]`
   - `@karon attack paths [app]`
   - `@karon draft incident CVE-2026-XXXX` (generates a scoped Jira/ServiceNow incident preview or creates a deduplicated ticket when explicitly confirmed by an authorized role)
2. **Proactive Zero-Day KEV Alert**:
   - When OSV/KEV sync detects a newly matched CISA KEV that is **`CONFIRMED LOADED`**, posts a structured Slack Block Kit / MS Teams Adaptive Card 1.4 alert to the team-mapped channel.
3. **Noise-vs-Signal Separation (Mandatory Output Format)**:
   - Every CVE/blast-radius response **must** explicitly stratify results into three buckets:
     1. **Tier-1 Urgent (`CONFIRMED LOADED` + Internet-Exposed / Active Attack Path)**
     2. **Active In-Memory (`CONFIRMED LOADED`, Internal Only)**
     3. **On-Disk Only / Unloaded Noise** (candidates for OpenVEX triage rather than P1 paging)
4. **Deterministic Parser + Optional BYO-LLM Summary**:
   - Built-in deterministic intent parser handles CVE IDs (`CVE-\d{4}-\d{4,7}`), package names, and command verbs with zero LLM dependency.
   - Optional `KARON_LLM_*` may summarize natural-language questions into a read-only MCP tool call (strictly allowlisted to read-only MCP tools) and render a 2-sentence executive summary alongside the deterministic data card.

#### Guardrails

- **Strictly Read-Only Inventory Access**: The SOC bot can never mutate Karon inventory, suppress VEX records, or invoke host actions. Incident creation in Jira/ServiceNow defaults to **draft preview** unless explicitly confirmed via interactive action by a user with `operator`/`appsec`/`admin` mapping.
- **Channel-to-Team RBAC Scoping**: Inbound Slack workspace/channel IDs and MS Teams conversation IDs map via configuration (`KARON_SOC_BOT_CHANNEL_SCOPES`) to explicit Karon teams/roles. Unmapped channels are denied.
- **Cryptographic Signature Verification**: Rejects unsigned or replayed Slack/Teams webhook payloads (`401 Unauthorized`).
- **Zero Sensitive Data in Chat**: Strips raw host IPs, credentials, and raw `cmdline` strings from all Slack blocks, Teams Adaptive Cards, and Jira/ServiceNow drafts.

#### Acceptance Criteria (`v2.1.0` — SOC Responder Bot)

- **AC-SOC-01:** Deterministic intent parser accurately resolves CVE lookup, package blast radius, top fixes, attack paths, and incident draft commands offline with zero LLM configured.
- **AC-SOC-02:** Response cards explicitly separate `CONFIRMED LOADED + Attack Path`, `CONFIRMED LOADED (Internal)`, and `On-Disk Only` counts/apps.
- **AC-SOC-03:** Slack HMAC-SHA256 signature verification rejects tampered signatures and timestamps older than 5 minutes; MS Teams HMAC/JWT verification rejects invalid tokens.
- **AC-SOC-04:** Channel-scoped RBAC prevents a Team-A channel from seeing Team-B applications or vulnerabilities.
- **AC-SOC-05:** Draft Jira/ServiceNow payloads reuse `connectors.go` deduplication labels (`karon-cve-*` / `karon-app-*`) and emit `bot.soc.query` / `bot.soc.ticket_drafted` audit records.

---

### 3.4 Capability 4: Workflow C — Draft-Only OpenVEX & Compliance Triage Assistant

**Target Component:** Extends `internal/server/vex.go` + `internal/server/compliance.go` + API/UI approval queue  
**Purpose:** Eliminate manual triage toil for unloaded CVEs and recurring regulatory audit gaps while preserving strict auditor-grade human accountability.

#### Workflow 1: Draft OpenVEX `not_affected` Proposals

- Scans active vulnerabilities where:
  - The host supports passive in-memory reachability (`/proc/<pid>/maps` verified),
  - `karon:loaded_in_memory == false` continuously across a configurable minimum observation window (proposed default: `7 days` / `>= 3` consecutive snapshots — **Founder Gate**),
  - No active `CONFIRMED LOADED` instance exists for that `(app_id, cve_id)` pair, and
  - No active VEX statement already exists.
- Produces a **Draft VEX Proposal** (`status: "draft"`, `proposed_vex_status: "not_affected"`, `justification: "vulnerable_code_not_in_execute_path"`) containing structured runtime evidence: observed process count, observation window timestamps, snapshot count, and PURL.
- **Fail-Closed Guarantee**: Drafts are persisted separately from active VEX records (or gated by `approval_state = 'draft'`) and **excluded from `ActiveVEXMap`**. They have **zero effect** on vulnerability counts, CISA KEV policies, Hygiene Scores, or compliance pass/fail status until an authorized human (`appsec` or `admin`) explicitly clicks **Approve & Activate** (or edits/rejects).

#### Workflow 2: Compliance Gap Remediation Drafting

- Consumes `EvaluateCompliance(ctx, framework)` (`dora`, `pci-dss`, `iso27001`, `nis2`) for any `WARN` or `FAIL` control.
- Generates deterministic, auditor-ready remediation notes linking:
  - Failing control article & metric,
  - Specific affected apps (RBAC-scoped),
  - Mapped Top-3 Fixes or posture hardening actions needed to turn the control `PASS`,
  - Optional BYO-LLM plain-English executive narrative (clearly watermarked `AI-Assisted Draft — Human Review Required`).

#### Acceptance Criteria (`v2.1.0` — Draft-Only VEX & Compliance Assistant)

- **AC-VEX-01:** Generating VEX drafts **never** alters `ActiveVEXMap`, policy evaluation outcomes, hygiene scores, or OpenVEX export output until explicitly approved by a human user.
- **AC-VEX-02:** A CVE with `CONFIRMED LOADED == true` on any active process of an application is **never** proposed as `not_affected` (invariant tested with property/oracle tests).
- **AC-VEX-03:** Promoting a draft to active VEX enforces `appsec`/`admin` RBAC, records the approving human `author` (never `"karon-bot"` as final approver), enforces mandatory `expires_at` if changed to `risk_accepted`, and writes `bot.vex.draft_created`, `bot.vex.draft_approved`, or `bot.vex.draft_rejected` to `AuditLogger`.
- **AC-VEX-04:** Compliance gap drafts work 100% deterministically offline for all 4 built-in frameworks (`dora`, `pci-dss`, `iso27001`, `nis2`), contain zero raw host IPs/secrets, and clearly distinguish machine-verified metrics from draft narrative notes.

---

## 4. Milestone `v2.2.0` / Karon Cloud — Proposed Commercial Differentiator

> **Founder Escalation Gate Required:** The open-core boundary below is a **proposed commercial split** aligned with Karon's open-core charter. **Do not implement or gate `v2.2.0` Cloud features until the Founder explicitly approves the Community vs. Cloud/Enterprise boundary and packaging.**

### Proposed Karon Cloud Capabilities (`karon-sh/karon-cloud`, Private Companion Repo)

| Capability | Description | Why Cloud / Enterprise Boundary |
| --- | --- | --- |
| **Managed Autonomous Remediation Workers** | Continuous multi-repo PR orchestration across an entire org, monitoring CI/test webhook checks and iterating fixes within bounded retry budgets (still respecting org merge policies). | Requires stateful multi-tenant background workers, durable job queues, and cross-repo fleet coordination beyond single-server OSS footprint. |
| **Org-Wide Bot Budgets & Approval Policies** | Centralized governance over max PRs/week per team, mandatory AppSec approval gates for Tier-1/CDE repos, BYO-LLM token/cost budgets, and KMS-backed GitHub App credential vaulting. | Enterprise multi-tenant governance, KMS PKI/secrets custody, and org policy management. |
| **Scheduled Continuous VEX & Compliance Drafting** | Automated nightly/weekly VEX draft queues and pre-audit DORA/PCI-DSS/ISO 27001/NIS2 gap dossiers archived in tamper-evident WORM evidence vaults with SSO/SCIM reviewer assignment. | Continuous multi-tenant scheduling, WORM evidence vaults, and SSO/SCIM reviewer workflows. |

---

## 5. Regulatory Compliance Alignment

All three guardrailed bot workflows directly strengthen audit readiness across Karon's core regulatory frameworks while preserving strict separation of duties and non-repudiation.

| Regulation | Control / Article | How Karon Guardrailed Bots Satisfy the Control | Audit Evidence Artifact |
| --- | --- | --- | --- |
| **EU DORA** | **Art. 8 & 9** (ICT Risk Identification, Protection & Prevention) | Runtime-truth prioritization (`CONFIRMED LOADED` + Attack Paths + Top-3 Fixes) ensures vulnerability patching targets active production risk rather than static noise, without introducing host-mutating agent instability. | Top-3 Fixes snapshot JSON + PR links with embedded runtime reachability evidence. |
| **EU DORA** | **Art. 10 & 17** (Detection, Anomaly Triage & ICT Incident Classification) | Interactive SOC Responder Bot provides sub-minute blast-radius determination for zero-day CVEs/KEVs and drafts scoped Jira/ServiceNow incidents distinguishing Tier-1 exposed services from unloaded binaries. | Timestamped `bot.soc.query` & `bot.soc.ticket_drafted` SHA-256 hash-chained SIEM logs. |
| **EU DORA** | **Art. 24–25** (Digital Operational Resilience Testing & Patch Verification) | Remediation PR Bot embeds deterministic `karon-agent --scan-image` / CI verification commands in every PR before deployment. | CI verification command output + SBOM Drift Diff (`karon_get_sbom_diff`) before/after deploy. |
| **PCI-DSS 4.0** | **Req. 6.3.1 & 6.3.3** (Identify & Patch Security Vulnerabilities Within SLA) | Event-triggered & 1-click Remediation PR Bot accelerates patching of high-risk/KEV CVEs in CDE apps while preserving human code review (Req. 6.5.1 change control). | Scoped GitHub/GitLab PR history + human merge approval + `bot.pr.opened` SIEM record. |
| **PCI-DSS 4.0** | **Req. 10.2 & 10.3** (Immutable Audit Logs & Access Accountability) | Every bot action, MCP query, and VEX draft approval is logged to Karon's SHA-256 hash-chained `AuditLogger` with actor identity and RBAC role. | Exportable JSONL SIEM audit stream with verifiable `prev_hash` / `entry_hash` chain. |
| **ISO 27001:2022** | **A.8.8** (Management of Technical Vulnerabilities) | Continuous mapping from live runtime SBOM/ML-BOM to prioritized PRs and evidence-backed OpenVEX triage reduces mean-time-to-remediate (MTTR) and documents formal risk treatment. | OpenVEX v0.2.0 export (human-approved only) + compliance gap remediation dossier. |
| **ISO 27001:2022** | **A.8.32 & A.5.3** (Change Management & Segregation of Duties) | Hard guardrail prohibiting host-side mutation, PR auto-merge, and VEX auto-activation guarantees strict segregation between automated discovery/drafting and human change approval. | RBAC access logs + separate `draft_created` (bot) and `draft_approved` (human) audit entries. |
| **NIS2 Directive** | **Art. 21(2)(a),(b),(e)** (Risk Analysis, Incident Handling & Vulnerability Disclosure/Handling) | Rapid zero-day SOC triage for KEVs, supply-chain SBOM/ML-BOM visibility via MCP, and structured draft-only compliance reporting support 24h early-warning and 72h incident assessment timelines. | SOC incident brief export + SHA-256 digested Compliance Report (`internal/server/compliance.go`). |

---

## 6. Decision Gates Status (`v2.1.0` Resolved vs. `v2.2.0` Founder-Gated)

1. **Open-Core vs. Karon Cloud Boundary (`v2.1.0` Shipped / `v2.2.0` Founder Gate Still Open)**:
   - **Shipped under Apache-2.0 in `v2.1.0`**: MCP `v2.0.0` runtime-truth tools (`karon_get_top_fixes`, `karon_get_loaded_cves`, `karon_get_sbom_diff`, `karon_get_ai_mlbom`), single-server 1-click/opt-in Remediation PR Bot (`POST /api/v1/remediation/pr`), two-way Slack/MS Teams Interactive SOC Responder Bot (`/api/v1/bots/slack/*`, `/api/v1/bots/teams/events`), and Draft-Only OpenVEX/Compliance Assistant (`/api/v1/vex/drafts/*`, `/api/v1/compliance/draft-notes`).
   - **Still Founder-Gated (`v2.2.0` / `karon-sh/karon-cloud`)**: Multi-repo autonomous CI-loop workers, org-wide bot budgets, and WORM-backed scheduled drafting require explicit Founder approval before implementation.
2. **Database & API Schema Additions (`v2.1.0` Implemented)**:
   - SQLite + PostgreSQL 16 (with RLS `tenant_id`) tables `vex_drafts` (isolated from active `vex_statements`) and `bot_actions` (PR cooldown/idempotency tracking), plus REST endpoints (`/api/v1/remediation/pr`, `/api/v1/bots/status`, `/api/v1/bots/slack/{events,commands,interactions,test-alert}`, `/api/v1/bots/teams/events`, `/api/v1/vex/drafts/*`, `/api/v1/compliance/draft-notes`).
3. **Zero New External Go Modules Gate (`v2.1.0` Verified)**:
   - Implemented with **Go standard library only** (`net/http`, `crypto/hmac`, `encoding/json`) for GitHub, GitLab, Slack, MS Teams, and OpenAI-compatible BYO-LLM / Ollama adapters — preserving zero-CGO static builds.
4. **OpenVEX Draft Observation Window Default (`v2.1.0` Implemented)**:
   - Configurable defaults: `--vex-draft-min-days=7` (`KARON_VEX_DRAFT_MIN_DAYS`) and `--vex-draft-min-snapshots=3` (`KARON_VEX_DRAFT_MIN_SNAPSHOTS`) of continuous unloaded `/proc/<pid>/maps`-verified observation with zero loaded hits.
5. **BYO-LLM Opt-In Policy (`v2.1.0` Implemented)**:
   - `KARON_LLM_*` is **disabled by default** and strictly opt-in; deterministic offline-first execution always runs first with clean fallback and explicit `AI-Assisted Draft — Human Review Required` watermarking.
