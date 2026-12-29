#!/usr/bin/env bash
# Karon Interactive Slack SOC Bot End-to-End Integration Test
#
# Spins up an ephemeral local karon-server (--seed-demo) with real HMAC-SHA256
# Slack request verification, channel-to-RBAC scope mapping, and PR bot guardrails,
# then exercises all Slack Events, Slash Commands, Block Kit Interactions, RBAC
# denials, and Proactive KEV Alert payloads end-to-end.
#
# Usage:
#   ./scripts/test-slack-integration.sh
#
# Optional live outbound delivery check:
#   KARON_SLACK_WEBHOOK_URL="https://hooks.slack.com/services/..." ./scripts/test-slack-integration.sh

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_DIR="$(mktemp -d)"
SERVER_PID=""
PASSED=0

SIGNING_SECRET="karon-local-test-secret"
CHANNEL_SCOPES="C_SECOPS=admin:*,C_CHECKOUT=team_member:checkout,C_AUDIT=security_auditor:*"
ALLOWED_REPOS="acme-enterprise/*"

cleanup() {
  if [ -n "$SERVER_PID" ] && kill -0 "$SERVER_PID" 2>/dev/null; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM

pass() {
  PASSED=$((PASSED + 1))
  echo "  [PASS] $1"
}

fail() {
  echo "  [FAIL] $1" >&2
  if [ -f "$TMP_DIR/karon-server.log" ]; then
    echo "--- karon-server log (tail) ---" >&2
    tail -n 30 "$TMP_DIR/karon-server.log" >&2 || true
  fi
  exit 1
}

for dep in curl openssl python3 go; do
  if ! command -v "$dep" >/dev/null 2>&1; then
    echo "ERROR: required dependency '$dep' not found in PATH." >&2
    exit 1
  fi
done

echo "=================================================================="
echo " Karon Interactive Slack SOC Bot Integration Test Suite"
echo "=================================================================="

# Build ./bin/karon-server if missing or out-of-date with server sources
BIN_PATH="$ROOT_DIR/bin/karon-server"
NEED_BUILD=0
if [ ! -x "$BIN_PATH" ] || [ "${KARON_REBUILD:-0}" = "1" ]; then
  NEED_BUILD=1
elif [ -n "$(find "$ROOT_DIR/cmd/karon-server" "$ROOT_DIR/internal/server" "$ROOT_DIR/internal/model" -type f -name '*.go' -newer "$BIN_PATH" 2>/dev/null | head -n 1)" ]; then
  NEED_BUILD=1
fi

if [ "$NEED_BUILD" = "1" ]; then
  echo "==> Building static zero-CGO ./bin/karon-server..."
  mkdir -p "$ROOT_DIR/bin"
  (cd "$ROOT_DIR" && CGO_ENABLED=0 go build -o "$BIN_PATH" ./cmd/karon-server)
else
  echo "==> Reusing up-to-date ./bin/karon-server"
fi

# Pick a free ephemeral localhost port
PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
BASE_URL="http://127.0.0.1:${PORT}"

echo "==> Starting ephemeral karon-server --seed-demo on ${BASE_URL}..."
KARON_SLACK_SIGNING_SECRET="$SIGNING_SECRET" \
KARON_SOC_BOT_CHANNEL_SCOPES="$CHANNEL_SCOPES" \
KARON_PR_BOT_ALLOWED_REPOS="$ALLOWED_REPOS" \
KARON_SLACK_WEBHOOK_URL="${KARON_SLACK_WEBHOOK_URL:-}" \
  "$BIN_PATH" \
    --addr="127.0.0.1:${PORT}" \
    --db="$TMP_DIR/karon-slack-test.db" \
    --seed-demo \
    --enable-grype=false \
    --cve-sync-interval=0 \
    >"$TMP_DIR/karon-server.log" 2>&1 &
SERVER_PID=$!

# Wait for /healthz
READY=0
for _ in $(seq 1 60); do
  if curl -fsS "${BASE_URL}/healthz" >/dev/null 2>&1; then
    READY=1
    break
  fi
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    fail "karon-server exited prematurely during startup"
  fi
  sleep 0.25
done
[ "$READY" = "1" ] || fail "karon-server failed to become healthy on ${BASE_URL}/healthz"

# Compute real Slack HMAC-SHA256 signature: v0=hex(HMAC_SHA256(secret, "v0:<ts>:<body>"))
sign_slack_body() {
  local ts="$1"
  local body="$2"
  local hex
  hex="$(printf 'v0:%s:%s' "$ts" "$body" | openssl dgst -sha256 -hmac "$SIGNING_SECRET" -hex | awk '{print $NF}')"
  printf 'v0=%s' "$hex"
}

slack_post() {
  local path="$1"
  local content_type="$2"
  local body="$3"
  local out_file="$4"
  local ts="${5:-$(date +%s)}"
  local sig="${6:-}"
  if [ -z "$sig" ]; then
    sig="$(sign_slack_body "$ts" "$body")"
  fi
  curl -sS -o "$out_file" -w '%{http_code}' \
    -X POST "${BASE_URL}${path}" \
    -H "Content-Type: ${content_type}" \
    -H "X-Slack-Request-Timestamp: ${ts}" \
    -H "X-Slack-Signature: ${sig}" \
    --data-binary "$body"
}

url_encode_form_kv() {
  python3 -c 'import sys, urllib.parse; pairs = [tuple(arg.split("=", 1)) for arg in sys.argv[1:]]; print(urllib.parse.urlencode(pairs), end="")' "$@"
}

make_interaction_form() {
  local channel_id="$1"
  local action_id="$2"
  local value_json="$3"
  python3 -c '
import json, sys, urllib.parse
payload = {
    "type": "block_actions",
    "channel": {"id": sys.argv[1]},
    "user": {"id": "U_TEST_SOC", "username": "secops-analyst"},
    "actions": [{"action_id": sys.argv[2], "value": sys.argv[3]}],
}
print(urllib.parse.urlencode({"payload": json.dumps(payload, separators=(",", ":"))}), end="")
' "$channel_id" "$action_id" "$value_json"
}

# ------------------------------------------------------------------
# 1. GET /api/v1/bots/status reports slack_bot_enabled: true
# ------------------------------------------------------------------
CODE="$(curl -sS -o "$TMP_DIR/01-status.json" -w '%{http_code}' "${BASE_URL}/api/v1/bots/status")"
[ "$CODE" = "200" ] || fail "1. GET /api/v1/bots/status returned HTTP $CODE"
python3 - "$TMP_DIR/01-status.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
assert data.get("slack_bot_enabled") is True, f"expected slack_bot_enabled=true, got {data}"
assert data.get("allowed_repos_count", 0) >= 1, f"expected allowed_repos_count>=1, got {data}"
PY
pass "1. GET /api/v1/bots/status reports slack_bot_enabled: true"

# ------------------------------------------------------------------
# 2. POST /api/v1/bots/slack/events with valid HMAC + url_verification echoes challenge
# ------------------------------------------------------------------
CHAL_BODY='{"type":"url_verification","challenge":"karon-slack-challenge-2026"}'
CODE="$(slack_post "/api/v1/bots/slack/events" "application/json" "$CHAL_BODY" "$TMP_DIR/02-challenge.json")"
[ "$CODE" = "200" ] || fail "2. url_verification returned HTTP $CODE: $(cat "$TMP_DIR/02-challenge.json")"
python3 - "$TMP_DIR/02-challenge.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
assert data.get("challenge") == "karon-slack-challenge-2026", f"unexpected challenge response: {data}"
PY
pass "2. POST /api/v1/bots/slack/events valid HMAC url_verification echoed challenge"

# ------------------------------------------------------------------
# 3. Tampered signature -> 401; expired timestamp (>5 min old) -> 401
# ------------------------------------------------------------------
NOW_TS="$(date +%s)"
EXPIRED_TS=$((NOW_TS - 600))
CVE_FORM="$(url_encode_form_kv "channel_id=C_SECOPS" "user_name=alice" "text=cve CVE-2021-44228")"

CODE_TAMPERED="$(slack_post "/api/v1/bots/slack/commands" "application/x-www-form-urlencoded" "$CVE_FORM" "$TMP_DIR/03a-tampered.json" "$NOW_TS" "v0=0000000000000000000000000000000000000000000000000000000000000000")"
[ "$CODE_TAMPERED" = "401" ] || fail "3a. Expected 401 on tampered signature, got HTTP $CODE_TAMPERED"

CODE_EXPIRED="$(slack_post "/api/v1/bots/slack/commands" "application/x-www-form-urlencoded" "$CVE_FORM" "$TMP_DIR/03b-expired.json" "$EXPIRED_TS")"
[ "$CODE_EXPIRED" = "401" ] || fail "3b. Expected 401 on expired timestamp (>5m), got HTTP $CODE_EXPIRED"
pass "3. Cryptographic HMAC replay guard rejected tampered signature (401) & expired timestamp (401)"

# ------------------------------------------------------------------
# 4. POST /api/v1/bots/slack/commands in C_SECOPS with text=cve CVE-2021-44228
# ------------------------------------------------------------------
CODE="$(slack_post "/api/v1/bots/slack/commands" "application/x-www-form-urlencoded" "$CVE_FORM" "$TMP_DIR/04-cve.json")"
[ "$CODE" = "200" ] || fail "4. /karon cve CVE-2021-44228 returned HTTP $CODE: $(cat "$TMP_DIR/04-cve.json")"
python3 - "$TMP_DIR/04-cve.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
strat = data.get("stratification")
assert isinstance(strat, dict), f"missing stratification object: {data}"
for key in ("tier1_urgent", "active_in_memory", "on_disk_only"):
    assert isinstance(strat.get(key), list), f"missing bucket {key}: {strat}"
loaded_total = len(strat["tier1_urgent"]) + len(strat["active_in_memory"])
assert loaded_total >= 1, f"expected >=1 CONFIRMED LOADED Log4Shell workload, got {strat}"
action_ids = [
    el.get("action_id")
    for blk in data.get("blocks", [])
    if blk.get("type") == "actions"
    for el in blk.get("elements", [])
]
for req_id in ("karon_preview_pr", "karon_open_pr", "karon_draft_incident"):
    assert req_id in action_ids, f"missing interactive Fix button {req_id}; found {action_ids}"
PY
pass "4. POST /api/v1/bots/slack/commands (C_SECOPS: cve CVE-2021-44228) returned 3-bucket stratification + interactive Fix buttons"

# ------------------------------------------------------------------
# 5. POST /api/v1/bots/slack/commands in C_SECOPS with text=top-fixes
# ------------------------------------------------------------------
TOP_FIXES_FORM="$(url_encode_form_kv "channel_id=C_SECOPS" "user_name=alice" "text=top-fixes")"
CODE="$(slack_post "/api/v1/bots/slack/commands" "application/x-www-form-urlencoded" "$TOP_FIXES_FORM" "$TMP_DIR/05-top-fixes.json")"
[ "$CODE" = "200" ] || fail "5. /karon top-fixes returned HTTP $CODE: $(cat "$TMP_DIR/05-top-fixes.json")"
python3 - "$TMP_DIR/05-top-fixes.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
blocks = data.get("blocks", [])
assert len(blocks) >= 3, f"expected Top-3 Fixes cards in blocks, got {len(blocks)}"
action_blocks = [b for b in blocks if b.get("type") == "actions"]
assert len(action_blocks) >= 1, f"expected interactive fix action buttons on top-fixes cards: {blocks}"
assert data.get("text"), "expected non-empty summary text"
PY
pass "5. POST /api/v1/bots/slack/commands (C_SECOPS: top-fixes) returned Top-3 Fixes cards + interactive buttons"

# ------------------------------------------------------------------
# 6. POST /api/v1/bots/slack/commands in unmapped channel C_UNMAPPED -> fail-closed denied
# ------------------------------------------------------------------
UNMAPPED_FORM="$(url_encode_form_kv "channel_id=C_UNMAPPED" "user_name=mallory" "text=cve CVE-2021-44228")"
CODE="$(slack_post "/api/v1/bots/slack/commands" "application/x-www-form-urlencoded" "$UNMAPPED_FORM" "$TMP_DIR/06-unmapped.json")"
[ "$CODE" = "403" ] || fail "6. Expected 403 fail-closed denial for C_UNMAPPED, got HTTP $CODE"
pass "6. POST /api/v1/bots/slack/commands (C_UNMAPPED) denied fail-closed (HTTP 403)"

# ------------------------------------------------------------------
# 7. POST /api/v1/bots/slack/interactions clicking karon_preview_pr in C_SECOPS
# ------------------------------------------------------------------
PREVIEW_BTN_VAL='{"app_id":"warehouse-erp-legacy::prod","package_name":"org.apache.logging.log4j:log4j-core","current_version":"2.14.1","target_version":"2.17.1","cve_id":"CVE-2021-44228"}'
PREVIEW_FORM="$(make_interaction_form "C_SECOPS" "karon_preview_pr" "$PREVIEW_BTN_VAL")"
CODE="$(slack_post "/api/v1/bots/slack/interactions" "application/x-www-form-urlencoded" "$PREVIEW_FORM" "$TMP_DIR/07-preview-pr.json")"
[ "$CODE" = "200" ] || fail "7. karon_preview_pr returned HTTP $CODE: $(cat "$TMP_DIR/07-preview-pr.json")"
python3 - "$TMP_DIR/07-preview-pr.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
pr = data.get("pr_preview")
assert isinstance(pr, dict), f"missing pr_preview: {data}"
assert pr.get("mode") == "dry_run", f"expected dry_run mode, got {pr.get('mode')}"
assert pr.get("human_merge_required") is True, f"expected human_merge_required=true, got {pr}"
diff = pr.get("unified_diff", "")
assert diff and ("---" in diff or "@@" in diff or "-" in diff), f"expected deterministic unified diff, got: {diff!r}"
PY
pass "7. POST /api/v1/bots/slack/interactions (karon_preview_pr in C_SECOPS) returned deterministic unified diff (human_merge_required: true)"

# ------------------------------------------------------------------
# 8. POST /api/v1/bots/slack/interactions clicking karon_open_pr in read-only C_AUDIT -> denied
# ------------------------------------------------------------------
OPEN_AUDIT_FORM="$(make_interaction_form "C_AUDIT" "karon_open_pr" "$PREVIEW_BTN_VAL")"
CODE="$(slack_post "/api/v1/bots/slack/interactions" "application/x-www-form-urlencoded" "$OPEN_AUDIT_FORM" "$TMP_DIR/08-open-audit.json")"
[ "$CODE" = "403" ] || fail "8. Expected 403 RBAC denial for karon_open_pr in read-only C_AUDIT, got HTTP $CODE"
pass "8. POST /api/v1/bots/slack/interactions (karon_open_pr in read-only C_AUDIT) denied by RBAC (HTTP 403)"

# ------------------------------------------------------------------
# 9. POST /api/v1/bots/slack/interactions clicking karon_draft_vex & karon_draft_incident in C_SECOPS
# ------------------------------------------------------------------
# 9a. karon_draft_vex on unloaded CVE-2023-45857 (storefront-web::prod) -> 200 fail-closed draft
VEX_UNLOADED_VAL='{"app_id":"storefront-web::prod","package_name":"axios","current_version":"1.5.1","target_version":"1.6.0","cve_id":"CVE-2023-45857"}'
VEX_UNLOADED_FORM="$(make_interaction_form "C_SECOPS" "karon_draft_vex" "$VEX_UNLOADED_VAL")"
CODE="$(slack_post "/api/v1/bots/slack/interactions" "application/x-www-form-urlencoded" "$VEX_UNLOADED_FORM" "$TMP_DIR/09a-draft-vex.json")"
[ "$CODE" = "200" ] || fail "9a. karon_draft_vex (unloaded) returned HTTP $CODE: $(cat "$TMP_DIR/09a-draft-vex.json")"
python3 - "$TMP_DIR/09a-draft-vex.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
draft = data.get("vex_draft")
assert isinstance(draft, dict), f"missing vex_draft: {data}"
assert draft.get("id", 0) > 0, f"expected positive vex_draft id: {draft}"
assert draft.get("status") == "draft", f"expected fail-closed status=draft, got {draft.get('status')}"
assert draft.get("cve_id") == "CVE-2023-45857", f"unexpected cve_id: {draft}"
PY

# 9b. Fail-closed safety check: karon_draft_vex on CONFIRMED LOADED CVE-2021-44228 -> 409 Conflict
VEX_LOADED_FORM="$(make_interaction_form "C_SECOPS" "karon_draft_vex" "$PREVIEW_BTN_VAL")"
CODE_CONFLICT="$(slack_post "/api/v1/bots/slack/interactions" "application/x-www-form-urlencoded" "$VEX_LOADED_FORM" "$TMP_DIR/09b-draft-vex-loaded.json")"
[ "$CODE_CONFLICT" = "409" ] || fail "9b. Expected 409 Conflict for karon_draft_vex on CONFIRMED LOADED CVE, got HTTP $CODE_CONFLICT"

# 9c. karon_draft_incident on CVE-2021-44228 -> 200 deduplicated Jira/ServiceNow incident payload
INC_FORM="$(make_interaction_form "C_SECOPS" "karon_draft_incident" "$PREVIEW_BTN_VAL")"
CODE="$(slack_post "/api/v1/bots/slack/interactions" "application/x-www-form-urlencoded" "$INC_FORM" "$TMP_DIR/09c-draft-incident.json")"
[ "$CODE" = "200" ] || fail "9c. karon_draft_incident returned HTTP $CODE: $(cat "$TMP_DIR/09c-draft-incident.json")"
python3 - "$TMP_DIR/09c-draft-incident.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
inc = data.get("incident_draft")
assert isinstance(inc, dict), f"missing incident_draft: {data}"
assert inc.get("mode") == "draft", f"expected mode=draft, got {inc}"
assert inc.get("dedup_label") == "karon-cve-CVE-2021-44228", f"unexpected dedup_label: {inc.get('dedup_label')}"
assert isinstance(inc.get("jira_payload"), dict), "missing jira_payload"
assert isinstance(inc.get("servicenow_payload"), dict), "missing servicenow_payload"
PY
pass "9. POST /api/v1/bots/slack/interactions (karon_draft_vex [200 unloaded / 409 loaded] & karon_draft_incident [dedup]) verified"

# ------------------------------------------------------------------
# 10. POST /api/v1/bots/slack/test-alert ({"send":false}) -> proactive CONFIRMED LOADED KEV Block Kit alert
# ------------------------------------------------------------------
CODE="$(curl -sS -o "$TMP_DIR/10-test-alert.json" -w '%{http_code}' \
  -X POST "${BASE_URL}/api/v1/bots/slack/test-alert" \
  -H "Content-Type: application/json" \
  -d '{"send":false}')"
[ "$CODE" = "200" ] || fail "10. POST /api/v1/bots/slack/test-alert (send:false) returned HTTP $CODE: $(cat "$TMP_DIR/10-test-alert.json")"
python3 - "$TMP_DIR/10-test-alert.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
assert data.get("sent") is False, f"expected sent=false on dry-run, got {data}"
assert data.get("confirmed_loaded_count", 0) >= 1, f"expected confirmed_loaded_count>=1, got {data}"
assert "CONFIRMED LOADED" in data.get("summary_text", ""), f"missing CONFIRMED LOADED in summary_text: {data}"
payload = data.get("slack_payload", {})
blocks = payload.get("blocks", [])
action_ids = [
    el.get("action_id")
    for blk in blocks
    if blk.get("type") == "actions"
    for el in blk.get("elements", [])
]
for req_id in ("karon_preview_pr", "karon_open_pr", "karon_draft_vex", "karon_draft_incident"):
    assert req_id in action_ids, f"missing proactive alert Fix button {req_id}; found {action_ids}"
PY
pass "10. POST /api/v1/bots/slack/test-alert ({send:false}) returned CONFIRMED LOADED CISA KEV Block Kit alert + Fix buttons"

# ------------------------------------------------------------------
# 11. Optional live outbound Slack webhook delivery when KARON_SLACK_WEBHOOK_URL is set
# ------------------------------------------------------------------
if [ -n "${KARON_SLACK_WEBHOOK_URL:-}" ]; then
  CODE="$(curl -sS -o "$TMP_DIR/11-live-alert.json" -w '%{http_code}' \
    -X POST "${BASE_URL}/api/v1/bots/slack/test-alert" \
    -H "Content-Type: application/json" \
    -d '{"send":true}')"
  [ "$CODE" = "200" ] || fail "11. Live Slack webhook delivery returned HTTP $CODE: $(cat "$TMP_DIR/11-live-alert.json")"
  python3 - "$TMP_DIR/11-live-alert.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
assert data.get("sent") is True, f"expected sent=true on live delivery, got {data}"
PY
  pass "11. Live outbound Slack alert delivered to KARON_SLACK_WEBHOOK_URL (sent: true)"
else
  echo "  [INFO] KARON_SLACK_WEBHOOK_URL not set; skipped live outbound Slack delivery check."
fi

echo ""
echo "=================================================================="
echo " ALL ${PASSED} SLACK INTEGRATION CHECKS PASSED (0 FAILED)!"
echo "=================================================================="
