---
title: Karon — Founder & Engineering Backlog
tags:
  - karon
  - backlog
  - roadmap
  - gtm
status: active
release: v2.2.0
updated: 2026-12-30
---

# Karon — Dual Backlog (Obsidian Edition)

> [!info] Live Production & Launch Surface
> - **Homepage, 11 Engineering Guides & Installers**: <https://karon.sh> (`install.sh`, `install.ps1`, `legacy-probe.sh`)
> - **Live Interactive Console**: <https://demo.karon.sh/>
> - **GitHub Org & Releases**: <https://github.com/karon-sh/karon> (`v2.0.0` live / `v2.1.0` + `v2.2.0` Open-Core ready on `main`, Cosign-signed binaries/packages/images/OCI Helm chart + CycloneDX 1.5 SBOM) · Homebrew Tap: <https://github.com/karon-sh/homebrew-tap> · Public Multi-Cloud Lab: <https://github.com/karon-sh/karon-cloud-lab>
> - **Public GHCR Packages**: `ghcr.io/karon-sh/karon-server:2.0.0`, `ghcr.io/karon-sh/karon-agent:2.0.0`, `oci://ghcr.io/karon-sh/charts/karon`
> - **Social & Brand Channels**: YouTube <https://www.youtube.com/@karon-sh> (Public demo: <https://youtu.be/n-Yz0zpFmKU> · Live 3-Cloud+Mainframe Proof [Public, AI-Voiced]: <https://youtu.be/ekjd72LrMoQ>) · LinkedIn <https://www.linkedin.com/company/karon-sh/> · X <https://x.com/get_karon_sh> (`23 Following`) · Email: `hello@karon.sh` / `security@karon.sh`

> [!tip] Versioning & Release Discipline
> - Stick strictly to disciplined **patch (`v2.0.1`, `v2.1.1`)** and **minor (`v2.1.0`, `v2.2.0`)** releases — reserve major bumps exclusively for breaking schema/API changes.
> - **Part 1** is everything requiring your human click, live cloud test approval, workspace signup, or stakeholder outreach.
> - **Part 1B** tracks live end-to-end integration verification (`hello@karon.sh` sandboxes) and AI-voiced proof videos one by one.
> - **Part 2** is the queued engineering backlog you can hand back to your coding agent anytime (e.g., *"pick up `v2.2.0` from `docs/BACKLOG.md`"*).

---

## Part 1 — Founder Checklist (Your Queue) `#founder`

### 1. Live Multi-Cloud Proof, Slack Live Verification & Public Launch `#cloud` `#gtm` `#founder`

- [ ] **Run Live `v2.0.0` / `v2.1.0` 3-Cloud Proof (`karon-cloud-lab`)** — tear up AWS + GCP/GKE + Azure (`make up-aws`, `make up-gcp ENABLE_GKE=true`, `make deploy-gke`, `make up-azure`, `make verify-aws`, `make trigger-drift`), visually confirm Kafka/ES EOL, Ollama/vLLM ML-BOM, `CONFIRMED LOADED` Log4Shell, Top-3 Fixes, Deep Hardening (`linux-sshd-weak-config` / `linux-systemd-hardening` / IIS), and SBOM Drift Diff live, then tear down back to `$0.00/hr` 📅 2026-12-18 ⏫ #founder #cloud
- [x] **Create New Slack Workspace & Smoke-Test Live Karon SOC/Fix Bot** — verified live in `karon-ops.slack.com` / `#karon-secops` using [`docs/SLACK_SETUP.md`](./SLACK_SETUP.md) & `deploy/slack/karon-slack-app-manifest.yaml` across proactive `CONFIRMED LOADED` CISA KEV alerts (`POST /api/v1/bots/slack/test-alert`), `/karon cve`, **Preview Fix PR**, and **Draft Incident** ✅ 2026-12-30 #founder #integrations
- [ ] **Record & Publish AI-Voiced Karon Slack Bot Live Demo Video** — record a focused walkthrough in the branded `karon-ops.slack.com` workspace with the `Karon` Slack App showing live proactive `CONFIRMED LOADED` CISA KEV alerts in `#karon-secops`, `/karon cve`, `/karon top-fixes`, `/karon attack-paths`, interactive **Preview Fix PR / Open Fix PR / Draft OpenVEX / Draft Incident** buttons, and fail-closed channel RBAC isolation in `#karon-checkout`; ship with ElevenLabs founder voiceover normalized to `-14 LUFS` (+ `ffmpeg volumedetect` non-silent check), custom `1280×720` thumbnail, synced English `.srt` captions, and timestamped chapters for YouTube (`@karon-sh`), LinkedIn, and X ⏫ #founder #youtube #gtm #integrations
- [ ] **Add `HOMEBREW_TAP_TOKEN` Repo Secret** on `karon-sh/karon` (*Settings → Secrets → Actions*, PAT with `contents:write` on `karon-sh/homebrew-tap`) so `v2.1.0` and future tag releases auto-sync `Formula/karon-agent.rb` hands-free 🔼 #founder #github #release
- [ ] **Publish Public Launch Posts (once live cloud proof is verified)**:
  - [x] LinkedIn launch post published on **Karon** Company Page (<https://www.linkedin.com/feed/update/urn:li:share:7539021155924348928>) + Day 2 AI-voiced 3-Cloud/Mainframe proof update (<https://www.linkedin.com/feed/update/urn:li:share:7539402729757216769>) 🔼 #founder #gtm
  - [x] X launch post published & pinned on **`@get_karon_sh`** (<https://x.com/get_karon_sh/status/2133257441336832134>) + Day 2 AI-voiced proof update (<https://x.com/get_karon_sh/status/2133637395505619028>) 🔼 #founder #gtm
  - [ ] *Show HN* post (`Show HN: Karon – Open-source runtime, SBOM, AI ML-BOM & CVE atlas from K8s to IBM Z`) 📅 2026-12-18 ⏫ #founder #gtm
  - [ ] Reddit `r/devops`, `r/kubernetes`, `r/netsec` live cloud walkthrough post 📅 2026-12-18 🔼 #founder #gtm
  - [x] Republish AI-voiced 1080p YouTube Live Proof Video as Public (<https://youtu.be/ekjd72LrMoQ>) with ElevenLabs founder voiceover, custom thumbnail & synced captions ✅ 2026-12-17 #founder #youtube #gtm
  - [ ] *(Next Cut)* Record updated AI-voiced `v2.1.0` cloud & Slack Fix Bot proof video showing Kafka/ES EOL, Ollama/vLLM ML-BOM, `CONFIRMED LOADED` Log4Shell, Top-3 Fixes PR Bot & Interactive Slack SOC Responder 📅 2026-12-18 🔼 #founder #youtube #gtm
- [ ] *(Optional — Talking-Head Intro/Outro)* Test **HeyGen** (using your ElevenLabs voice + 2-minute webcam clip) for a 15-second founder intro/outro on future release videos 🔽 #founder #youtube

### 2. Internal CISO / CIO / CTO Pilot Prep `#pilot` `#founder`

- [ ] **Review Updated Executive & Security Pack** before sharing internally:
  - [`docs/EXECUTIVE_BRIEF.md`](./EXECUTIVE_BRIEF.md) (1-page CISO/CTO overview)
  - [`SECURITY.md`](../SECURITY.md) (read-only guarantee, mTLS, RBAC, Cosign supply-chain verification)
  - Live Console <https://demo.karon.sh/> (try **Top-3 Fixes Impact Simulator**, **RBAC Role Preview** dropdown + **Boardroom Brief** PDF/HTML & Time-Travel Diff export) ⏫ #founder #pilot
- [ ] **Select 2 Low-Friction Pilot Targets** for a 10-minute read-only proof:
  - 1 non-prod Linux/VMware host (`karon-agent --once --dry-run` — zero writes, zero network egress)
  - 1 staging Kubernetes cluster (`helm install karon oci://ghcr.io/karon-sh/charts/karon`) ⏫ #founder #pilot
- [ ] **Validate Internal 3rd-Party Integration Priorities** with platform/security leads (confirm which of Slack, MS Teams, Jira, PagerDuty, ServiceNow CMDB, GetDX, or Entra ID / Google SSO + SCIM to connect first in pilot) 🔼 #founder #pilot

### 3. Commercial / Karon Cloud & Legal Foundations `#cloud` `#gtm` `#founder`

- [ ] **Decide Commercial Licensing & Entity Structure** once 3–5 external teams express Cloud/Enterprise interest (keep `karon-sh/karon` Apache-2.0 Open Core; keep private `karon-sh/karon-cloud` repo for multi-tenant SaaS control plane, Stripe billing, & managed onboarding; check UK trademark / Ltd registration) 🔽 #founder #cloud

---

## Part 1B - Live Integration Verification & Proof Video Backlog (`hello@karon.sh`) `#integrations` `#founder` `#agent`

> [!important] Live-Proof Policy (Founder Rule)
> Never claim an integration works live unless we actually created a real account or sandbox (`hello@karon.sh`), verified it end-to-end live, and recorded an AI-voiced proof video about it (ElevenLabs founder voiceover normalized to `-14 LUFS`, non-silent `ffmpeg volumedetect` gate, custom `1280x720` thumbnail, and synced `.srt` captions), one by one.

- [x] **1. Slack Interactive SOC & Fix Bot** (`karon-ops.slack.com` / `#karon-secops`) - Live verified (proactive `CONFIRMED LOADED` KEV alert, `/karon cve`, `/karon top-fixes`, **Preview Fix PR**, **Draft Incident**); AI-voiced 1080p demo video produced (`karon-slack-fix-bot-1080p.mp4`). Next: wire permanently to `https://demo.karon.sh`. ✅ 2026-12-30 #integrations #founder #youtube
- [ ] **2. Atlassian Jira Cloud (Free OSS / 10-User Tier as `hello@karon.sh`)** - Set up `karon-sh.atlassian.net`, apply for Atlassian Open Source license, live-verify existing `POST /api/v1/integrations/jira/sync` idempotent Remediation Epics (embedding Renovate + Claude/Copilot prompts), and publish AI-voiced proof video. ⏫ #integrations #founder #youtube
- [ ] **3. PagerDuty (Free Tier as `hello@karon.sh`)** - Set up PagerDuty Free account (Events API v2), live-verify existing `POST /api/v1/integrations/pagerduty/trigger` deduplicated `karon-kev::<app>::<cve>` P1 KEV escalations, and publish AI-voiced proof video. ⏫ #integrations #founder #youtube
- [ ] **4. ServiceNow Personal Developer Instance (PDI as `hello@karon.sh`)** - Provision free ServiceNow PDI (`developer.servicenow.com`), live-verify bidirectional CMDB (`cmdb_ci_appl`) + Incident auto-resolve sync, and publish AI-voiced proof video. 🔼 #integrations #founder #youtube
- [ ] **5. GitHub Code Scanning / SARIF 2.1.0 (NEW High-ROI OSS Build)** - Build `GET /api/v1/apps/{id}/sarif` + GitHub Action uploading `CONFIRMED LOADED` CVEs & runtime hardening straight into GitHub's native Security -> Code Scanning tab (100% free on public repos), live-verify on `karon-sh/karon`, and publish AI-voiced proof video. ⏫ #integrations #agent #youtube
- [ ] **6. OWASP Dependency-Track & DefectDojo Native Sync (NEW High-ROI OSS Build)** - Build native push of Karon's runtime-verified CycloneDX 1.5/1.6 SBOMs (`karon:loaded_in_memory=true`) into self-hosted OWASP Dependency-Track and DefectDojo (100% OSS), live-verify in Docker, and publish AI-voiced proof video. ⏫ #integrations #agent #youtube
- [ ] **7. Drop-In Grafana Dashboard JSON + Prometheus `/metrics` (NEW High-ROI OSS Build)** - Ship `deploy/grafana/karon-dashboard.json` visualizing Karon's 20+ `/metrics` gauges, live-verify with Prometheus + Grafana in Docker, publish to `grafana.com/grafana/dashboards`, and publish AI-voiced proof video. 🔼 #integrations #agent #youtube
- [ ] **8. Linear Issue Sync (Free Tier as `hello@karon.sh` + NEW GraphQL Build)** - Set up Linear Free workspace, build 1-click Linear Remediation Issue sync (GraphQL API) from Top-3 Fixes / Slack, live-verify, and publish AI-voiced proof video. 🔼 #integrations #agent #founder #youtube
- [ ] **9. Backstage Live Entity Card Plugin (NEW High-ROI OSS Build)** - Upgrade static `catalog-info.yaml` export into a live Backstage entity card surfacing KEVs, EOL status, and Attack Paths inside Backstage service pages, live-verify in local Backstage, and publish AI-voiced proof video. 🔼 #integrations #agent #youtube

> [!note] Excluded From Live Sandbox Verification: DX (`getdx.com`)
> **DX (`getdx.com`)** has no free tier or open-source sandbox (~$15k+/yr enterprise only), so it is kept as a unit-tested enterprise API connector and explicitly excluded from live-verified sandbox claims.

---

## Part 2 — Agent / Engineering Backlog — What's Next (AI Queue) `#agent`

> [!todo] Ready to Hand Off
> All `v2.0.1` demo/guide engineering items, all 8 `v2.1.0` capabilities, and both Apache-2.0 Open-Core `v2.2.0` capabilities (10k-host scale rollups & OTel traffic correlation) are complete. Next up in Apache-2.0 Open Core are the 6 community-sourced `v2.3.0` items below, alongside the live 3-cloud verification run (awaiting Founder trigger) and the Founder-gated `karon-sh/karon-cloud` SaaS items.

### Milestone `v2.0.1` / `v2.1.0` — Live Multi-Cloud Field Verification (Pending Founder Cloud Trigger) `#v2-0-1` `#agent`

- [ ] **Execute & Verify Live 3-Cloud Run (`karon-cloud-lab`)** — tear up AWS + GCP/GKE + Azure (`36e42d8`), verify every `v2.0.0` + `v2.1.0` capability against real infrastructure with `KARON_SEED_DEMO=false` (`CONFIRMED LOADED` Log4Shell, Kafka 3.5.1 + Elasticsearch 7.17.10 EOL & hardening, Ollama + vLLM ML-BOM & `unsafe-ml-pickle`, K8s `/version` EOL + `nginx:latest` Policy #8, `make trigger-drift` SBOM Drift Diff, Top-3 Fixes Impact Simulator, Deep Hardening rules, 1-Click mTLS Enrollment, `--net-conntrack`), fix any field edge cases discovered, and tear down cleanly to `$0.00/hr` 📅 2026-12-18 ⏫ #agent #v2-0-1 #cloud

### Milestone `v2.2.0` — Enterprise Fleet Scale, OTel Correlation & Karon Cloud Launch `#v2-2` `#cloud` `#agent`

- [x] **10,000-Host Live PostgreSQL 16 Stress & Materialized Rollups** — shipped default-on materialized rollups (`--enable-materialized-rollups` / `KARON_ENABLE_MATERIALIZED_ROLLUPS=true`, `fleet_overview_rollups`, `app_summary_rollups`, `topology_rollups`, admin APIs `GET/POST /api/v1/admin/rollups/{status,refresh}`), composite tenant-scoped indexes, PgBouncer transaction-pooling bundle (`deploy/pgbouncer/pgbouncer.ini` + `deploy/pgbouncer/README.md`, compatible with PostgreSQL 16 RLS `SET LOCAL app.current_tenant`), and `make bench-scale` (`KARON_RUN_10K_SCALE_TEST=1`) verifying `< 150 ms` p99 at 10,000 live hosts & 250,000 SBOM components (`GetOverview` `p99 = 71.9 µs`, `ListApps` `p99 = 1.29 ms`, `GetServiceTopology` `p99 = 901.6 µs`) ✅ 2026-12-30 #agent #v2-2 #perf
- [x] **OpenTelemetry Service & Request-Rate Correlation (Optional)** — shipped `POST /api/v1/otel/metrics` (accepting standard OTLP/HTTP JSON `resourceMetrics` or concise Karon JSON batch), RBAC-scoped `GET /api/v1/otel/services` (`--otel-metrics-ttl=1h`), live `TopologyNode` / `AttackPath` traffic enrichment ranking internet-exposed high-traffic services ahead of idle endpoints, Topology UI traffic badges, and `./scripts/test-otel-correlation.sh` verification ✅ 2026-12-30 #agent #v2-2 #topology
- [ ] **Karon Cloud Private SaaS Control Plane (`karon-sh/karon-cloud` — Founder Gate Required)** — once 3–5 external design partners sign up via Discussions, bootstrap the thin commercial SaaS wrapper importing `github.com/karon-sh/karon/internal/server` with PostgreSQL 16 RLS tenant isolation, org signup, and Stripe metering (zero OSS forks) 🔽 #agent #v2-2 #cloud
- [ ] **Managed Autonomous Remediation & Continuous Triage Workers (Karon Cloud — Founder Gate Required)** — multi-repo PR orchestration with automated CI/test verification loops, org-wide bot budgets & approval policies, and scheduled continuous OpenVEX/compliance drafting backed by WORM evidence vaults in `karon-sh/karon-cloud`; final OSS vs. Cloud feature gating requires explicit Founder sign-off before implementation (see [PRD](./specs/ai-remediation-bots.md)) 🔽 #agent #v2-2 #cloud #ai

### Milestone `v2.3.0` — Community-Sourced Runtime Depth, AI & PQC Intelligence (Apache-2.0 Open Core) `#v2-3` `#community` `#agent`

- [ ] **Entrypoint-to-Symbol Reachability for Pure-JS/Python & Go (`@elvismei627` feedback)** — extend passive `/proc/<pid>/maps` + `/proc/<pid>/fd` artifact-level loaded proof (`internal/agent/reachability.go`) with read-only static import-graph reachability from the live process entrypoint (catching pure-JS `node_modules` and pure-Python packages closed immediately after `require()`/`import`, plus Go symbol-level call-graph reachability) while strictly preserving `<10 MiB` RAM (`GOMAXPROCS(1)`), zero-CGO, and 100% read-only agent guarantees ⏫ #agent #v2-3 #community #reachability
- [ ] **Live VRAM-Loaded Model Probing for Ollama & vLLM (`@Killa_RunaX` feedback)** — add opt-in, strictly read-only loopback inspection (`GET http://127.0.0.1:11434/api/ps` on Ollama, `GET /v1/models` on local vLLM/TGI/LiteLLM in `internal/agent/ai_runtime.go`, with strict loopback-only SSRF guard and bounded response caps) to distinguish models actively loaded in GPU/CPU RAM and serving traffic from dormant weights pulled on disk, enriching CycloneDX 1.5 ML-BOM components with `karon:serving_now=true` ⏫ #agent #v2-3 #community #ai
- [ ] **Post-Quantum FFI / `liboqs` Runtime CBOM Detection (`@appseclab` feedback)** — extend CycloneDX 1.6 CBOM (`internal/server/cbom.go` + `internal/agent/reachability.go`) to detect `liboqs.so` / `oqs-provider` via `/proc/<pid>/maps` + read-only ELF `DT_NEEDED` inspection and FFI wrappers (`liboqs-python`, `oqs-rs`, `pqcrypto`) in lockfiles so ML-KEM / ML-DSA usage across Rust/Python FFI boundaries is accurately scored for PQC readiness 🔼 #agent #v2-3 #community #cbom
- [ ] **IPv6 IMDS (`fd00:ec2::254`) & ECS Task Metadata (`169.254.170.2`) Socket Detection (`@ironfisto` feedback)** — extend passive `/proc/net/tcp6` + conntrack runtime posture checks (`internal/agent/net_conntrack.go` + `internal/agent/posture.go`) to flag unexpected metadata-service egress to IPv6 AWS IMDS (`fd00:ec2::254`) and ECS Task Metadata (`169.254.170.2`) from non-cloud-SDK or sandboxed AI/workload processes 🔼 #agent #v2-3 #community #security
- [ ] **Negotiated TLS Key-Exchange, Trust-Anchor Chain, East-West Hop & Fallback Verification (`@Auqib92` feedback):** extend read-only TLS probing and CycloneDX 1.6 CBOM scoring (`internal/agent/tls_scanner.go` + `internal/server/cbom.go`) beyond single loopback leaf-cert/cipher checks to record negotiated TLS 1.3 key-exchange groups (such as `X25519MLKEM768` vs classical `X25519`/`P-256` via Go stdlib `crypto/tls`), verify full `PeerCertificates` chains against system/configured trust anchors, test opt-in legacy TLS 1.0/1.1 and non-PQC fallback paths, and cover observed east-west service hops / non-standard internal TLS ports within `<10 MiB` RAM & zero-CGO bounds ⏫ #agent #v2-3 #community #cbom
- [ ] **Linux `sshd` Effective-Config Completeness Beyond `Include` First-Match-Wins (`@MrDineshPatro` feedback):** build on existing `v2.1.0` read-only `Include /etc/ssh/sshd_config.d/*.conf` lexical first-match-wins parsing (`internal/agent/deep_hardening.go:parseSSHDConfig`) to also evaluate `sshd -o Key=Value` CLI overrides from `/proc/<pid>/cmdline`, upstream OpenSSH implicit defaults when directives are omitted (e.g., default `PasswordAuthentication yes`), `KbdInteractiveAuthentication` / `ChallengeResponseAuthentication` and `PermitEmptyPasswords`, and high-risk conditional `Match` blocks (such as `Match User root` or `Match Address 0.0.0.0/0`) strictly in pure Go without spawning `sshd -T` 🔼 #agent #v2-3 #community #security

---

## Part 3 — Completed (`v1.0.0` – `v2.1.0`) `#done`

### Completed in `v2.1.0` & `v2.0.1` Engineering

- [x] **Air-Gapped Offline Vulnerability & EOL Bundle Export/Import (`v2.1.0`)** — Shipped Ed25519-signed gzipped offline intel bundles (`--intel-keygen`, `--export-intel-bundle`, `--import-intel-bundle`, `--import-intel-only`, `--offline`, plus admin APIs `/api/v1/admin/intel-bundle/{status,import,export}`) containing OSV advisories, CISA KEV, EPSS baselines, and `endoflife.date` lifecycles for zero-internet enclaves ✅ 2026-12-29
- [x] **Custom Regulatory Compliance Frameworks via YAML (`--compliance-file`, `v2.1.0`)** — Shipped fail-fast YAML custom compliance packs (`KARON_COMPLIANCE_FILE` / `GET /api/v1/compliance/frameworks`) enabling UK FCA/PRA Operational Resilience, SOC 2 Type II, and FedRAMP Moderate packs alongside built-in EU DORA, PCI-DSS 4.0, ISO 27001, and NIS2 ✅ 2026-12-29
- [x] **MCP Server `v2.0.0` Runtime-Truth Tool Expansion (`v2.1.0`)** — Added strictly read-only, RBAC-scoped, sanitized `karon_get_top_fixes`, `karon_get_loaded_cves`, `karon_get_sbom_diff`, and `karon_get_ai_mlbom` tools to `internal/server/mcp.go` (14 total read-only MCP tools + 3 resources, all SIEM-audited; see [PRD](./specs/ai-remediation-bots.md)) ✅ 2026-12-29
- [x] **Guardrailed Autonomous Remediation PR Bot — GitHub & GitLab (`v2.1.0`)** — Shipped `POST /api/v1/remediation/pr` (`internal/server/pr_bot.go`) with deterministic manifest/Dockerfile/Renovate patching, dry-run diff previews, opt-in BYO-LLM / local Ollama migration notes (`KARON_LLM_*`), fail-closed repo allowlist (`KARON_PR_BOT_ALLOWED_REPOS`), per-repo open-PR caps & cooldowns (`bot_actions`), idempotent `karon/fix-*` branches, embedded `karon-agent --scan-image` CI verification commands, and strict human-merge-only enforcement ✅ 2026-12-29
- [x] **Interactive Zero-Day SOC Responder Bot — Slack & MS Teams (`v2.1.0`)** — Shipped `internal/server/soc_bot.go` (`/api/v1/bots/slack/{events,commands,interactions,test-alert}`, `/api/v1/bots/teams/events`, `/api/v1/bots/status`) with HMAC-SHA256 + 5-min replay verification, fail-closed channel-to-team RBAC (`KARON_SOC_BOT_CHANNEL_SCOPES`), 3-bucket Noise-vs-Signal triage (`CONFIRMED LOADED + Attack Path` vs. `Active In-Memory` vs. `On-Disk Only`), interactive Slack action buttons (**Preview Fix PR**, **Open Fix PR**, **Draft OpenVEX**, **Draft Incident**), proactive `CONFIRMED LOADED` KEV alerts, MS Teams Adaptive Cards 1.4, and 3-minute live guide [`docs/SLACK_SETUP.md`](./SLACK_SETUP.md) ✅ 2026-12-29
- [x] **Draft-Only OpenVEX & Compliance Triage Assistant (`v2.1.0`)** — Shipped `internal/server/vex_assistant.go` (`/api/v1/vex/drafts/*`, `/api/v1/compliance/draft-notes`, `--vex-draft-min-days=7`, `--vex-draft-min-snapshots=3`) proposing evidence-backed `not_affected` OpenVEX drafts for continuously unloaded CVEs and deterministic compliance gap notes; strictly fail-closed in isolated `vex_drafts` table (zero suppression until explicit human AppSec sign-off, rejects `CONFIRMED LOADED` CVEs with `409 Conflict`, full SHA-256 SIEM audit) ✅ 2026-12-29
- [x] **Windows IIS & Linux Service Deep Hardening Checks (`v2.1.0`)** — Shipped strictly read-only passive posture checks (`internal/agent/deep_hardening.go`): Windows IIS `iis-custom-errors-off` (streaming `web.config` while skipping `<connectionStrings>`/`<appSettings>`), `iis-elevated-apppool` (`applicationHost.config` without parsing passwords), `iis-weak-tls-schannel` (SCHANNEL TLS 1.0/1.1 + IIS `sslFlags`), and Linux `linux-sshd-weak-config` (`PermitRootLogin yes` / exposed `PasswordAuthentication yes`) + `linux-systemd-hardening` (missing `NoNewPrivileges`/`ProtectSystem`/`PrivateTmp` sandboxing) ✅ 2026-12-29
- [x] **Historical Fleet Snapshot Time-Travel & CSV/PDF Executive Diff (`v2.1.0`)** — Shipped `GET /api/v1/briefing/diff` (JSON/HTML print-to-PDF/CSV) enabling `Last 7d` / `Last 30d` / custom-range comparisons of org hygiene, KEVs, EOL counts, and attack paths inside Scorecards & Boardroom Briefings ✅ 2026-12-29
- [x] **Refresh Demo Seed Data (`internal/server/seed.go`) for `v2.0.0`+ Public Showcase (`v2.0.1`)** — Enriched `--seed-demo` (`https://demo.karon.sh/`) with Kafka & Elasticsearch brokers, Ollama/vLLM AI inference workloads emitting CycloneDX 1.5 ML-BOM components, `karon:loaded_in_memory=true` on Log4Shell, and historical snapshots so **CONFIRMED LOADED**, **SBOM Drift Diff**, **AI ML-BOM**, **Top-3 Fixes**, and **Time-Travel Diff** are populated out of the box ✅ 2026-12-29
- [x] **Expand `scripts/verify-guides.sh` Clean-Box Guide CI (`v2.0.1`)** — Extended clean-box endpoint & guide verification to cover `/api/v1/remediation/impact`, `/api/v1/apps/{id}/sbom-diff`, and `?severity=LOADED` ✅ 2026-12-29

### Completed in `v1.0.0` – `v2.0.0`

- [x] **`v2.0.0` Signed Release, Marketing & 3-Cloud Lab Prep** — Shipped Cosign-signed `v2.0.0` binaries/packages/SBOM, GHCR images, OCI Helm chart, synced `karon-sh/homebrew-tap`, refreshed <https://karon.sh> landing page + 11 engineering how-to guides + Executive Brief, and prepped [`karon-sh/karon-cloud-lab`](https://github.com/karon-sh/karon-cloud-lab) (`36e42d8`) for live `v2.0.0` verification ✅ 2026-12-17
- [x] **SBOM Drift Diff Viewer & "Top-3 Fixes" Blast-Radius Impact Simulator** — `GET /api/v1/apps/{id}/sbom-diff` side-by-side Added/Removed/Upgraded tab + RBAC-scoped `GET /api/v1/remediation/impact` Top-3 Fixes simulator with copyable upgrade commands ✅ 2026-12-17
- [x] **In-Memory Loaded Reachability, AI/LLM ML-BOM & Managed Cloud PaaS** — Passive Linux `/proc/<pid>/maps` & `/proc/<pid>/fd` `CONFIRMED LOADED` verification, AI/LLM Shadow AI discovery (Ollama, vLLM, Triton, TGI, llama.cpp, LiteLLM, Qdrant/Milvus/Weaviate/ChromaDB + CycloneDX 1.5 ML-BOM + `shadow-ai-exposed` & `unsafe-ml-pickle`), and agentless AWS/GCP/Azure managed PaaS (`--aws-paas`, `--gcp-paas`, `--azure-paas`) + K8s `/version` EOL ✅ 2026-12-17
- [x] **First-Class Backend Infrastructure, Brokers & 30-Product EOL Radar** — Passive detectors & hardening checks (`kafka-plaintext`, `search-unauthenticated`, `infra-control-exposed`) for Kafka, ZooKeeper, RabbitMQ, ActiveMQ, Redpanda, NATS, Pulsar, Elasticsearch, OpenSearch, ClickHouse, Cassandra, Valkey, Memcached, etcd, Traefik, Kong, Caddy, Varnish, Vault, Consul, Keycloak, Jenkins, Spark/Flink, Prometheus/Grafana/OTel + live `endoflife.date` sync (`--eol-sync-interval`) ✅ 2026-12-17
- [x] **Autonomous Ops, Deep Topology, Connectors & Commercial Open-Core Foundations (`v1.3`–`v2.0`)** — Container image supply-chain checks & Policy #8, real-time drift/expiry alerts (`--alert-cooldown`), HA advisory-locked DX/ServiceNow syncs, bidirectional ServiceNow CMDB + Teams Adaptive Cards + Jira Epics + PagerDuty, K8s `Service`/`Ingress` topology + `--net-conntrack` + interactive graph filters/BFS/SVG/PNG, Postgres 16 RLS, 1-Click Agent mTLS Enrollment & auto-rotation, Multi-Enclave Federation, SCIM 2.0, Playwright demo recorder, and nightly 500-proc overhead (`0.00 MB` heap delta) + 10k-host scale CI ✅ 2026-12-17
- [x] **`v1.2.1` Live Multi-Cloud, Mainframe & Polyglot Verification + Field Hardening** — Built & published [`karon-sh/karon-cloud-lab`](https://github.com/karon-sh/karon-cloud-lab) (15 live hosts across AWS, GCP, Managed GKE, Azure, Windows IIS, RHEL 9 SELinux, IBM Z `s390x` COBOL, IBM z/OS 2.4, and 21 real runtimes — zero demo data), caught & shipped 9 real-world fixes, and published AI-voiced 1080p live proof walkthrough (<https://youtu.be/ekjd72LrMoQ>) ✅ 2026-12-17
- [x] **`v1.2.0` `karon.sh` Launch, Brand Kit & Socials** — Custom apex domain <https://karon.sh>, <https://demo.karon.sh/>, Cosign-signed OCI Helm chart, GitHub org avatar/social preview/Discussions, `hello@karon.sh` + `security@karon.sh` email forwarding, YouTube channel (`@karon-sh`), LinkedIn company page, X (`@get_karon_sh`), and Homebrew tap ✅ 2026-12-16
- [x] **`v1.0.0` – `v1.1.0` Core Platform & 3-Wave Red-Team Hardening** — Cross-platform agent (`linux/{amd64,arm64,s390x,ppc64le}`, `aix/ppc64`, `windows/amd64`, `darwin/arm64`), top 10+ languages + COBOL/IIS/SPA, CycloneDX 1.5 SBOMs, OSV.dev + Grype + KEV + EPSS + OpenVEX, DORA/PCI-DSS/ISO 27001/NIS2 compliance packs, Mend Renovate & read-only MCP Server, OIDC SSO + RBAC, PostgreSQL 16 + SQLite parity, agent LPE elimination, CSRF/SSRF/SIEM hardening ✅ 2026-12-15
