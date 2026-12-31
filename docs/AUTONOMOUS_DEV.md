# Karon Autonomous Cloud Dev Factory (Tier 1: $0/mo GitHub Actions)

Karon ships a built-in Tier 1 Autonomous Software Factory powered by GitHub Actions, a pluggable CLI backend (`gemini` now, 1-variable switch to `codex` later), an anti-loop CI Self-Healer, and a zero-LLM 4x/day Slack Founder Check-In digest.

Every autonomous change is **strictly PR-only**: workers always branch from `main` to `agent/issue-<num>`, run all mandatory build/test gates, and open a Pull Request for Founder approval. Workers never push directly to `main`.

---

## Architecture Overview

| Workflow | Trigger | Purpose |
| :--- | :--- | :--- |
| [autonomous-dev.yml](../.github/workflows/autonomous-dev.yml) | Every 6h, issue labeled `agent-ready`, or manual dispatch | Picks the oldest eligible `agent-ready` issue, runs `gemini` or `codex`, runs all cloud gates, opens PR `agent/issue-<num> -> main`, updates labels, pings Slack. |
| [autonomous-ci-healer.yml](../.github/workflows/autonomous-ci-healer.yml) | Failed `CI` run on any `agent/*` branch | Fetches last 150 lines of failed CI logs, invokes `gemini` or `codex`, verifies tests locally, pushes fix commit (capped at 2 attempts before escalating). |
| [founder-checkin.yml](../.github/workflows/founder-checkin.yml) | 4x/day (`0 8,12,17,20 * * *` UTC = 09:00, 13:00, 18:00, 21:00 CET) | Zero-LLM-cost Slack digest of main CI health, stars/forks, `agent-ready` queue depth, `needs-founder-decision` escalations, and green `agent/*` PRs ready to merge. |
| [agent-task.yml](../.github/ISSUE_TEMPLATE/agent-task.yml) | New GitHub Issue form | Scoped task template that auto-applies `agent-ready` and includes an explicit Escalation Check. |

---

## 5-Minute Activation Guide

### Step 1: Set 2 Repository Secrets and 2 Repository Variables

Configure these in **GitHub Repository -> Settings -> Secrets and variables -> Actions** (or via `gh` CLI below).

#### Required Secrets (2)

1. **`GEMINI_API_KEY`** (for default `gemini` backend) OR **`OPENAI_API_KEY`** (when using `codex`).
2. **`SLACK_FOUNDER_WEBHOOK_URL`** (Incoming Webhook URL for your private Founder Slack channel).

```bash
# Default Gemini / AGY backend
gh secret set GEMINI_API_KEY
gh secret set SLACK_FOUNDER_WEBHOOK_URL
```

*(Optional tip: By default GitHub Actions does not trigger `pull_request` workflows on PRs created by the built-in `GITHUB_TOKEN`. All local gates still run inside `autonomous-dev.yml`. If you want `CI`, `Karon Code Scanning (SARIF)`, and `Autonomous CI Self-Healer` to trigger automatically on bot-created PRs without a manual close/reopen, optionally add a fine-grained PAT with `contents:write`, `pull_requests:write`, `issues:write` as `AGENT_GH_TOKEN`: `gh secret set AGENT_GH_TOKEN`.)*

#### Required Variables (2)

1. **`AGENT_ENABLED`**: set to `true` to opt in (when unset or `false`, scheduled runs skip cleanly with exit 0).
2. **`AGENT_BACKEND`**: `gemini` (default) or `codex`.

```bash
gh variable set AGENT_ENABLED --body "true"
gh variable set AGENT_BACKEND --body "gemini"

# Optional: override the default model (defaults to gemini-2.5-pro for gemini)
gh variable set AGENT_MODEL --body "gemini-2.5-pro"
```

---

### Step 2: Enable GitHub Branch Protection on `main`

Protect `main` so autonomous workers can never bypass human review or CI checks:

1. Go to **GitHub Repository -> Settings -> Branches -> Add branch ruleset** (or **Add classic branch protection rule**) targeting `main`.
2. Enable **Require a pull request before merging** (at least 1 approving review from the Founder / CODEOWNERS).
3. Enable **Require status checks to pass before merging** and require:
   - `CI` (specifically `test-and-e2e`, `mock-prod-smoke`, `test-windows-agent`)
   - `Karon Code Scanning (SARIF)` (`Scan repository with Karon & upload SARIF 2.1.0`)
4. Enable **Do not allow bypassing the above settings** (or restrict direct pushes to `main`).
5. Enable **Block force pushes** and **Restrict deletions**.

---

### Step 3: Create Orchestration Labels (Optional)

The workflows auto-create these labels if missing, or you can pre-create them once:

```bash
gh label create "agent-ready" --color "0E8A16" --description "Ready for Autonomous Cloud Dev Worker" --force
gh label create "in-progress" --color "FBCA04" --description "Currently being worked on by autonomous worker" --force
gh label create "agent-pr-open" --color "1D76DB" --description "Autonomous worker opened a pull request" --force
gh label create "needs-founder-decision" --color "D93F0B" --description "Blocked or requires explicit Founder approval" --force
```

---

## Daily Founder Rhythm

1. **09:00, 13:00, 18:00, 21:00 CET (4x/day Slack Digest):**
   - Scan one compact Slack message: `main` CI status, stars/forks, queue depth, `needs-founder-decision` count, and every open PR with CI status.
2. **Merge Green Agent PRs from GitHub Mobile (2 minutes):**
   - Any PR tagged `[AGENT READY TO MERGE]` has already passed `go test -race ./...`, `npm --prefix web test && npm --prefix web run build`, `make build`, zero em-dash/en-dash verification, and GitHub CI. Tap **Approve & Squash Merge** directly from GitHub Mobile.
3. **Unblock Escalations in 30 Seconds:**
   - Open any `needs-founder-decision` issue from the Slack link, reply with your decision, remove `needs-founder-decision`, and re-apply `agent-ready` to resume autonomous execution.
4. **Queue New Work Anytime:**
   - Open a new issue using the **Agent-Ready Task** template (`agent-task.yml`). Applying `agent-ready` triggers the worker immediately (or you can trigger a specific issue on demand via **Actions -> Autonomous Cloud Dev Worker -> Run workflow**).

---

## Switching from Gemini to Codex in 10 Seconds

Zero workflow file edits are required to switch LLM backends:

```bash
gh secret set OPENAI_API_KEY
gh variable set AGENT_BACKEND --body "codex"
# Optional: clear or update AGENT_MODEL for Codex
gh variable delete AGENT_MODEL || true
```

To switch back to Gemini at any time:

```bash
gh variable set AGENT_BACKEND --body "gemini"
gh variable set AGENT_MODEL --body "gemini-2.5-pro"
```

---

## Built-In Safety Guardrails

- **Safe Opt-In:** If `AGENT_ENABLED` is not `true`, or if API secrets are absent, scheduled runs exit cleanly with status `0` and zero noise.
- **Strict PR-Only Flow:** Workers only push to `agent/issue-<num>` and never commit or push directly to `main`.
- **Mandatory Cloud Gates:** Every PR must pass `go test -race ./...`, `npm --prefix web test && npm --prefix web run build`, `make build`, and the Python zero em-dash (`U+2014`) / en-dash (`U+2013`) validator before pushing.
- **Anti-Loop CI Healer:** `autonomous-ci-healer.yml` only heals `agent/*` branches from the same repository and stops after at most 2 heal attempts, applying `needs-founder-decision` and pinging Slack instead of looping.
- **Product Invariants & Escalation Gates:** Workers follow `AGENTS.md` and `GEMINI.md`, preserving 100% read-only `karon-agent` behavior, `<10 MiB` RAM budget, static zero-CGO builds, on-host secret redaction, and pausing with `needs-founder-decision` whenever new dependencies, schema changes, auth/PKI changes, or release/marketing edits are needed.
