# Karon Recursive Self-Improvement (RSI) Loops

Karon runs six automated feedback loops on standard GitHub Actions runners. Five of the six loops (Loops 1, 2, 3, 4, and 6) are deterministic scripts that cost **$0/mo** and need **zero LLM API keys**. They watch performance budgets, vulnerability/fuzzing drift, upstream runtime EOL dates, code/prose hygiene, and ecosystem signals, filing deduplicated `agent-ready` issues whenever something drifts.

When Loop 5 (`autonomous-dev.yml` + `autonomous-ci-healer.yml`) is enabled with Codex or Gemini, those `agent-ready` issues turn into tested pull requests automatically.

---

## The 5-Stage RSI Loop Model

Every loop in Karon follows the same five stages:

1. **Sensor:** Collects raw ground truth from the repository, Go runtime, or upstream feeds (benchmarks, `govulncheck`, Go fuzzers, `endoflife.date`, LOC/prose scanners, Artifact Hub, Grafana Labs, GitHub PRs).
2. **Evaluator:** Compares the sensor signal against an explicit invariant or threshold (`<25MB` / `<1%` CPU 500-process budget, 10k-host scale SLA, 0 vulnerabilities, 0 fuzz crashes, `>14` days EOL drift or missing active/LTS cycle, `<=800` LOC budget, 0 em-dashes/en-dashes).
3. **Mutator:** Files or updates a single deduplicated `agent-ready` issue (Loops 1-4), or checks out `agent/issue-<num>` and writes a patch PR (Loop 5).
4. **Verifier:** Runs `go test -race ./...`, `npm --prefix web test`, `npm --prefix web run build`, `make build`, and GitHub CI on every PR before human merge.
5. **Memory:** Persists history in GitHub Issues (one deduplicated thread per loop), Git commit history, and the 4x/day Founder Slack digest (Loop 6).

---

## All 6 Karon RSI Loops

| Loop | Workflow / Script | Schedule | LLM Cost | What It Guards | Deduplicated Issue Title |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Loop 1** | [nightly-bench.yml](../.github/workflows/nightly-bench.yml) | Daily 03:00 UTC | `$0/mo` | 500-process agent memory/CPU budget and 10,000-host Postgres scale SLA | `[RSI Loop 1] Nightly Overhead or Scale Benchmark Regression` |
| **Loop 2** | [rsi-security-hygiene.yml](../.github/workflows/rsi-security-hygiene.yml) | Mon 04:00 UTC | `$0/mo` | `go vet`, `govulncheck`, and all `./internal/agent` Go fuzz targets (`5s` each) | `[RSI Loop 2/4] Weekly Security, Fuzz & Hygiene Drift` |
| **Loop 3** | [rsi-eol-freshness.yml](../.github/workflows/rsi-eol-freshness.yml) + [check-eol-freshness.mjs](../scripts/check-eol-freshness.mjs) | Tue 05:00 UTC | `$0/mo` | `internal/server/eol.go` cycle dates (`>14d` drift) and missing newer active/LTS cycles vs `endoflife.date` | `[RSI Loop 3] Runtime EOL Intelligence Drift` |
| **Loop 4** | [rsi-security-hygiene.yml](../.github/workflows/rsi-security-hygiene.yml) + [check-rsi-hygiene.py](../scripts/check-rsi-hygiene.py) | Mon 04:00 UTC | `$0/mo` | `<=800` LOC budget on non-test Go/TS/TSX files (with ratcheted legacy allowlist) and `0` em-dashes/en-dashes in `docs/guides/` and `web/src/pages/marketing/` | `[RSI Loop 2/4] Weekly Security, Fuzz & Hygiene Drift` |
| **Loop 5** | [autonomous-dev.yml](../.github/workflows/autonomous-dev.yml) + [autonomous-ci-healer.yml](../.github/workflows/autonomous-ci-healer.yml) | Every 6h + `agent-ready` label + failed `agent/*` CI | Opt-in (`OPENAI_API_KEY` or `GEMINI_API_KEY`) | Implements `agent-ready` issues on `agent/issue-<num>` PRs and self-heals up to 2 failed CI attempts | Picks up open `agent-ready` issues from Loops 1-4 and backlog |
| **Loop 6** | [founder-checkin.yml](../.github/workflows/founder-checkin.yml) | 4x/day (08, 12, 17, 20 UTC) | `$0/mo` | Main CI, stars/forks, agent queue, open RSI issues, Artifact Hub version, Grafana #26317 downloads, upstream PR states, open PRs | Posts Slack digest (no issue opened) |

---

## Why Loops 1-4 and 6 Cost $0/mo

- **Public GitHub Actions Runners:** Standard `ubuntu-latest` runners are free for public repositories.
- **Built-in `GITHUB_TOKEN`:** Issue deduplication, commenting, and label management use the workflow's scoped `GITHUB_TOKEN` (`contents: read`, `issues: write`), with no PAT required for sensing.
- **Zero Extra Dependencies:** `scripts/check-eol-freshness.mjs` runs on built-in Node 22 `fetch` and `fs`; `scripts/check-rsi-hygiene.py` runs on Python 3 stdlib; Loop 1 and Loop 2 use standard Go tooling (`go test`, `go vet`, `govulncheck`).
- **Soft-Fail on External Flakiness:** Loop 3 ignores transient `endoflife.date` HTTP/timeout failures (`exit 0`), and Loop 6 wraps external telemetry lookups (`Artifact Hub`, `Grafana Labs`, upstream PR checks) with 5-second timeouts and fallback values so upstream blips never break the check-in or spam issues.

---

## Closing the Loop with Loop 5 (Codex / Gemini)

Loops 1-4 are useful immediately even with `AGENT_ENABLED` unset: they keep a live, deduplicated backlog of verified regressions and drift items labeled `agent-ready`, and Loop 6 surfaces the count four times a day in Slack.

Once you enable Loop 5 (see [docs/AUTONOMOUS_DEV.md](AUTONOMOUS_DEV.md)):

```bash
gh secret set OPENAI_API_KEY
gh variable set AGENT_BACKEND --body "codex"
gh variable set AGENT_ENABLED --body "true"
```

The end-to-end flow closes automatically:

1. A deterministic sensor (Loop 1, 2, 3, or 4) detects drift and opens or updates its deduplicated `agent-ready` issue.
2. `autonomous-dev.yml` (Loop 5) picks the oldest eligible `agent-ready` issue, creates `agent/issue-<num>`, applies the fix, runs `go test -race ./...`, frontend tests/build, `make build`, and opens a PR against `main`.
3. If CI fails on `agent/issue-<num>`, `autonomous-ci-healer.yml` reads the failing logs and pushes up to 2 fix commits before escalating with `needs-founder-decision`.
4. `founder-checkin.yml` (Loop 6) flags the green PR as `[AGENT READY TO MERGE]` in Slack for a one-tap Founder review and squash merge.

---

## Running Sensors Locally

Every deterministic sensor can be run locally before pushing changes:

```bash
# Loop 3: check internal/server/eol.go against endoflife.date
node scripts/check-eol-freshness.mjs

# Loop 3 (JSON output or strict exit code 2 on drift)
node scripts/check-eol-freshness.mjs --json
node scripts/check-eol-freshness.mjs --fail-on-drift --markdown-out /tmp/eol-drift.md

# Loop 4: check LOC budget and zero em-dash/en-dash prose rule
python3 scripts/check-rsi-hygiene.py

# Loop 2: quick local vet + fuzz check
go vet ./...
go test -run='^$' -fuzz='^FuzzIsSensitivePathBlocked$' -fuzztime=5s ./internal/agent
```

---

## Deduplication and Anti-Noise Rules

- **One Open Issue Per Loop:** Before calling `gh issue create`, every sensor searches open issues for its exact `[RSI Loop ...]` title. If an open issue already exists, the sensor appends a timestamped comment instead of creating a duplicate.
- **Ratcheted LOC Allowlist:** Existing files already over 800 LOC on `main` are tracked in `LEGACY_LOC_ALLOWLIST` inside `scripts/check-rsi-hygiene.py` with fixed ceilings so `main` stays green with zero false positives while every new file is capped at 800 LOC and legacy files cannot silently grow.
- **PR-Only Human Gate:** No RSI loop ever commits directly to `main`. Branch protection and Founder review remain the final gate.
