# 3-Minute Guide: Create a New Slack Workspace & Test Karon Live (Alerts + Interactive Fixes)

Connect Karon `v2.1.0`'s **two-way Interactive Zero-Day SOC & Remediation Fix Bot** to a brand-new Slack workspace in under 3 minutes. You will receive live **`CONFIRMED LOADED` CISA KEV alerts** with interactive buttons and run `/karon` slash commands to triage zero-days, preview deterministic PR diffs, open human-reviewed GitHub/GitLab Fix PRs, draft fail-closed OpenVEX records, and draft deduplicated Jira/ServiceNow incidents — directly inside Slack.

> **100% Read-Only Production Guarantee:** Karon's Slack bot operates exclusively on the `karon-server` control plane and SDLC/SOC surfaces. `karon-agent` never mutates hosts, filesystems, or running processes (`<10 MiB RAM`, zero-CGO, `GOMAXPROCS(1)`).

---

## Step 1 — Create a Dedicated Slack Workspace & Two Test Channels (45 sec)

1. Go to **<https://slack.com/create>** and create a free dedicated workspace (for example, `karon-ops.slack.com`).
2. Create two channels to test both full-fleet SecOps access and strict team-scoped RBAC:
   - **`#karon-secops`** — Admin / all-teams SecOps war room
   - **`#karon-checkout`** — Team-scoped channel restricted to the `checkout` engineering team
3. Copy each channel's **Channel ID** (click the channel name at the top → scroll to the bottom of the **About** modal, e.g. `C01SECOPS01` and `C02CHECKOUT`).

---

## Step 2 — Create the Karon Slack App in 1 Click via Manifest (30 sec)

1. Open **<https://api.slack.com/apps>** and click **Create New App → From a manifest**.
2. Select your new `karon-ops` workspace and click **Next**.
3. Switch the manifest tab to **YAML** and paste the contents of [`deploy/slack/karon-slack-app-manifest.yaml`](../deploy/slack/karon-slack-app-manifest.yaml).
4. Keep this browser tab open — you will paste your HTTPS Karon URL in Step 3.

> The manifest configures all three Karon Slack endpoints automatically:
> - **Events API (`app_mention`)**: `POST /api/v1/bots/slack/events`
> - **Slash Command (`/karon`)**: `POST /api/v1/bots/slack/commands`
> - **Interactive Buttons**: `POST /api/v1/bots/slack/interactions`

---

## Step 3 — Expose Local `karon-server` Over HTTPS (or Use Your Deployed Server) (30 sec)

Slack requires a publicly reachable HTTPS endpoint for Events, Slash Commands, and Interactive Components.

- **Local testing (quickest):** Start an ephemeral Cloudflare Quick Tunnel pointing at your local `karon-server` (no account required):
  ```bash
  cloudflared tunnel --url http://localhost:8080
  ```
  Copy the generated HTTPS URL (for example, `https://autumn-pine-1234.trycloudflare.com`).
- **Deployed server:** Use your existing HTTPS Karon server URL (for example, `https://karon.your-org.com`).

Now finish creating and installing the Slack App:

1. In the Slack App Manifest editor (Step 2), replace every occurrence of `REPLACE_WITH_YOUR_KARON_URL` with your **hostname** (for example, `autumn-pine-1234.trycloudflare.com` or `karon.your-org.com`, since the manifest URLs already include the `https://` prefix), then click **Next → Create**.
2. Under **Settings → Basic Information → App Credentials**, copy the **Signing Secret** (`KARON_SLACK_SIGNING_SECRET`).
3. Under **Features → OAuth & Permissions**, click **Install to Workspace**, authorize it, and copy the **Bot User OAuth Token** starting with `xoxb-` (`KARON_SLACK_BOT_TOKEN`).
4. *(Optional, for Incoming Webhook alerts)* Under **Features → Incoming Webhooks**, toggle **On**, click **Add New Webhook to Workspace** for `#karon-secops`, and copy the webhook URL (`KARON_SLACK_WEBHOOK_URL`).
5. In Slack, invite the bot into both channels:
   ```text
   /invite @karon
   ```

---

## Step 4 — Configure `karon-server` Environment Variables & Start (30 sec)

Export your Slack, channel RBAC, and optional Git PR / BYO-LLM environment variables, then launch `karon-server` (using `--seed-demo` if you want realistic `CONFIRMED LOADED` Log4Shell, Attack Paths, and Top-3 Fixes populated immediately):

```bash
# --- Required for Interactive Slack Bot ---
export KARON_SLACK_SIGNING_SECRET="<your-slack-signing-secret>"
export KARON_SLACK_BOT_TOKEN="xoxb-<your-bot-user-oauth-token>"
export KARON_SLACK_WEBHOOK_URL="https://hooks.slack.com/services/T.../B.../..."   # optional if using Bot Token + channel
export KARON_CONSOLE_URL="https://<your-karon-url>"

# --- Fail-Closed Channel-to-Team RBAC (replace with your real Channel IDs from Step 1) ---
# Compact syntax: "<channel_id>=<role>:<team1>|<team2>"  (JSON object format is also supported)
export KARON_SOC_BOT_CHANNEL_SCOPES="C01SECOPS01=admin:*,C02CHECKOUT=team_member:checkout"

# --- Optional: Enable Live GitHub / GitLab Remediation PRs from Slack Buttons ---
export KARON_PR_BOT_ALLOWED_REPOS="your-org/order-fulfilment-api,your-org/*"
export KARON_GITHUB_TOKEN="${GITHUB_TOKEN}"          # least-privilege GitHub App token or scoped PAT (contents:write, pull_requests:write)
# export KARON_GITLAB_TOKEN="${GITLAB_TOKEN}"        # optional for GitLab Merge Requests
# export KARON_PR_BOT_MAX_OPEN_PRS="3"               # default: 3 open karon/* PRs per repo
# export KARON_PR_BOT_COOLDOWN="24h"                 # default: 24h cooldown per package/repo

# --- Optional: Opt-In BYO-LLM / Local Ollama (disabled by default; deterministic offline-first) ---
# export KARON_LLM_BASE_URL="http://127.0.0.1:11434/v1"
# export KARON_LLM_MODEL="llama3.1:8b"
# export KARON_LLM_ALLOW_PRIVATE_NET="true"          # required for localhost/private Ollama (IMDS stays blocked)
# export KARON_LLM_API_KEY=""                        # optional for local Ollama; required for hosted OpenAI-compatible APIs

./bin/karon-server --addr=:8080 --db=/tmp/karon-slack-demo.db --web-dir=web/dist --seed-demo
```

> **Note:** After `karon-server` is running, Slack's Events API (`POST /api/v1/bots/slack/events`) will automatically pass the `url_verification` challenge with HMAC-SHA256 verification. Check `GET /api/v1/bots/status` to confirm all bot subsystems report ready.

---

## Step 5 — Verify Locally First (Zero Slack Network Required) (30 sec)

Before sending live traffic from Slack, run Karon's deterministic local Slack integration test suite. It automatically builds/reuses `./bin/karon-server`, spins up an ephemeral `--seed-demo` instance on a free localhost port, and verifies the entire Slack flow end-to-end:

```bash
./scripts/test-slack-integration.sh

# Optional: also verify live outbound Slack webhook delivery in the same run
# KARON_SLACK_WEBHOOK_URL="https://hooks.slack.com/services/..." ./scripts/test-slack-integration.sh
```

This script verifies end-to-end:
- **HMAC-SHA256 signature verification** (`X-Slack-Signature`) and **5-minute replay window rejection** (`X-Slack-Request-Timestamp` → `401 Unauthorized`).
- **Slash commands** (`/karon cve`, `/karon blast`, `/karon top-fixes`, `/karon attack-paths`, `/karon fix`, `/karon draft-vex`, `/karon draft-incident`).
- **Interactive button callbacks** (`karon_preview_pr`, `karon_open_pr`, `karon_draft_vex`, `karon_draft_incident`).
- **Fail-closed RBAC denials** (unmapped channels receive `403 Forbidden`; team-scoped channels cannot view other teams' apps; read-only roles cannot open live PRs).

---

## Step 6 — Test LIVE in Slack (Alerts + Queries + 1-Click Fixes)

### A. Trigger a Live Proactive `CONFIRMED LOADED` CISA KEV Alert

Send a live interactive Block Kit alert into `#karon-secops` using either the API or the Karon Console:

- **Via API (`curl`)**:
  ```bash
  # Deliver via KARON_SLACK_WEBHOOK_URL:
  curl -fsS -X POST "http://localhost:8080/api/v1/bots/slack/test-alert" \
    -H "Content-Type: application/json" \
    -d '{"send": true}' | jq '{sent, kev_count, confirmed_loaded_count, delivery_note}'

  # Or deliver to a specific channel via KARON_SLACK_BOT_TOKEN (chat.postMessage):
  curl -fsS -X POST "http://localhost:8080/api/v1/bots/slack/test-alert" \
    -H "Content-Type: application/json" \
    -d '{"send": true, "channel": "C01SECOPS01"}' | jq '{sent, kev_count, confirmed_loaded_count, delivery_note}'
  ```
- **Via Karon Console UI**: Open `/app` → **Integrations → Slack Interactive SOC & Fix Bot** and click **Send Live KEV Test Alert**.

A rich Block Kit card appears in `#karon-secops` with **`CONFIRMED LOADED`** runtime evidence and four interactive action buttons.

### B. Query Runtime Truth & Trigger Fixes Directly from Slack

Run these commands inside `#karon-secops` (or `@Karon <command>`):

| Command | What Karon Returns |
|---|---|
| `/karon cve CVE-2021-44228` | 3-bucket Noise-vs-Signal triage: **Tier-1 Urgent (`CONFIRMED LOADED` + Attack Path)**, **Active In-Memory (Internal)**, and **On-Disk Only (Unloaded Noise)** + interactive buttons |
| `/karon blast log4j` | Live blast radius across all workloads running `log4j`, separated into loaded vs. unloaded noise |
| `/karon top-fixes` | Ranked **Top-3 Fixes Blast-Radius Simulator** showing CISA KEVs eliminated, `CONFIRMED LOADED` CVEs removed, and Attack Paths broken, with per-fix PR buttons |
| `/karon attack-paths` | Active internet-exposed / KEV-to-Tier-1 service topology attack paths in the channel's RBAC scope |
| `/karon fix order-fulfilment-api log4j-core` | Deterministic **dry-run** unified diff & `karon/fix-*` branch preview (append `--live` to open an actual PR on an allowlisted repo) |
| `/karon draft-vex <app> <cve>` | Creates a fail-closed **Draft OpenVEX** record awaiting human AppSec approval in Karon Console (rejects `CONFIRMED LOADED` CVEs with `409 Conflict`) |
| `/karon draft-incident CVE-2021-44228` | Builds a deduplicated (`karon-cve-*` / `karon-app-*`) Jira & ServiceNow incident draft without mutating external trackers |

### C. Click the Interactive Action Buttons Right Inside Slack

On any proactive KEV alert or `/karon` triage card, click:

1. **Preview Fix PR** (`karon_preview_pr`) — Returns an ephemeral deterministic unified diff, manifest path, and `karon/fix-*` branch preview with **zero Git write calls**.
2. **Open Fix PR** (`karon_open_pr`) — Opens (or idempotently updates) a scoped GitHub PR or GitLab MR on an allowlisted repo (`KARON_PR_BOT_ALLOWED_REPOS`), embedding `CONFIRMED LOADED` evidence and a `karon-agent --scan-image` CI verification command. **Human review and merge are always required.**
3. **Draft OpenVEX** (`karon_draft_vex`) — Queues a fail-closed OpenVEX `not_affected` draft for unloaded CVEs (never auto-suppresses CVEs or alerts; requires human AppSec sign-off in Karon Console).
4. **Draft Incident** (`karon_draft_incident`) — Produces a deduplicated Jira/ServiceNow incident payload ready for war-room escalation.

### D. Verify Channel-Scoped RBAC Isolation

- Run `/karon top-fixes` inside **`#karon-checkout`** → Karon only returns `checkout` team applications and blocks cross-team queries (`/karon top-fixes payments` is denied).
- Invite `@Karon` into any **unmapped** channel (not listed in `KARON_SOC_BOT_CHANNEL_SCOPES`) and run `/karon help` → Karon denies the request (`403 Forbidden`, fail-closed).

---

## Security Guardrails & Enterprise Trust Controls

| Guardrail | Enforcement Mechanism |
|---|---|
| **HMAC-SHA256 + 5-Min Replay Window** | Every request to `/api/v1/bots/slack/{events,commands,interactions}` verifies `X-Slack-Signature` (`v0=HMAC_SHA256(secret, "v0:<ts>:<body>")`) using constant-time comparison and rejects timestamps outside `±5 minutes` (`401 Unauthorized`). |
| **Fail-Closed Channel-to-Team RBAC** | `KARON_SOC_BOT_CHANNEL_SCOPES` maps each Slack channel ID to an explicit Karon role (`admin`, `appsec`, `operator`, `team_member`, `security_auditor`) and team allowlist. Unmapped channels default to **deny (`403 Forbidden`)**; read-only roles cannot open live PRs or draft VEX records. |
| **Human-Merge-Only Remediation PRs** | Live PRs enforce `KARON_PR_BOT_ALLOWED_REPOS` (fail-closed), per-repo open-PR caps (`KARON_PR_BOT_MAX_OPEN_PRS`, default `3`), and cooldowns (`KARON_PR_BOT_COOLDOWN`, default `24h`). Karon creates idempotent `karon/fix-*` branches, never pushes to `main`/`master`, and never enables auto-merge. |
| **Fail-Closed OpenVEX Drafts** | VEX drafts are stored in an isolated `vex_drafts` table excluded from `ActiveVEXMap`. They have **zero effect** on CVE counts, hygiene scores, or policy gates until an authorized human (`appsec`/`admin`) clicks **Approve & Activate**. `CONFIRMED LOADED` CVEs are blocked from `not_affected` drafting (`409 Conflict`). |
| **Zero Host Mutation** | Neither Slack commands nor interactive buttons can signal, restart, quarantine, or edit files on production hosts. `karon-agent` remains 100% read-only. |
| **Zero Raw IPs or Secrets in Slack** | All Slack Block Kit payloads, PR descriptions, incident drafts, and optional BYO-LLM prompts pass through Karon's strict bot sanitizer — stripping raw host IP addresses, credentials, environment variables, and unredacted command-line flags. |
| **Tamper-Evident SIEM Audit Trail** | Every query, button click, PR preview/creation, VEX draft, and RBAC denial emits a SHA-256 hash-chained `AuditEvent` (`bot.soc.query`, `bot.soc.action`, `bot.soc.ticket_drafted`, `bot.pr.*`, `bot.vex.draft_created`) to `--audit-log` and `GET /api/v1/audit?format=jsonl`. |

---

## Related Documentation

- [Third-Party Integrations & Automation Cookbook](./INTEGRATIONS.md)
- [Guardrailed AI Security & Remediation Bots PRD](./specs/ai-remediation-bots.md)
- [Slack App Manifest (`deploy/slack/karon-slack-app-manifest.yaml`)](../deploy/slack/karon-slack-app-manifest.yaml)
