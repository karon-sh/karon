#!/usr/bin/env bash
# Karon OpenTelemetry Traffic Correlation & Materialized Rollups E2E Verification Script
#
# Spins up an ephemeral local karon-server (--seed-demo) with Bearer API key
# enforcement, exercises both concise JSON and standard OTLP/HTTP JSON
# (`resourceMetrics`) ingestion, verifies service correlation, topology Attack
# Path traffic ranking, and materialized rollup status/refresh endpoints.
#
# Usage:
#   ./scripts/test-otel-correlation.sh

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_DIR="$(mktemp -d)"
SERVER_PID=""
PASSED=0

API_KEY="karon-otel-test-key"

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

for dep in curl python3 go; do
  if ! command -v "$dep" >/dev/null 2>&1; then
    echo "ERROR: required dependency '$dep' not found in PATH." >&2
    exit 1
  fi
done

echo "=================================================================="
echo " Karon OTel Traffic Correlation & Rollups E2E Verification Suite"
echo "=================================================================="

# Build static zero-CGO ./bin/karon-server if missing or out-of-date with server sources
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
KARON_API_KEY="$API_KEY" \
KARON_ENABLE_MATERIALIZED_ROLLUPS="true" \
  "$BIN_PATH" \
    --addr="127.0.0.1:${PORT}" \
    --db="$TMP_DIR/karon-otel-test.db" \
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

# ------------------------------------------------------------------
# 1. Unauthenticated POST /api/v1/otel/metrics -> 401
# ------------------------------------------------------------------
CONCISE_PAYLOAD='{"services":[{"service_name":"storefront-web","environment":"prod","rps":1850,"error_rate_pct":1.8,"p95_latency_ms":42.5,"source":"karon-otel-e2e"},{"service_name":"legacy-batch-idle","environment":"prod","rps":0,"error_rate_pct":0,"p95_latency_ms":0,"source":"karon-otel-e2e"}]}'

CODE="$(curl -sS -o "$TMP_DIR/01-unauth.json" -w '%{http_code}' \
  -X POST "${BASE_URL}/api/v1/otel/metrics" \
  -H "Content-Type: application/json" \
  --data-binary "$CONCISE_PAYLOAD")"
[ "$CODE" = "401" ] || fail "1. Expected HTTP 401 on unauthenticated POST /api/v1/otel/metrics, got HTTP $CODE: $(cat "$TMP_DIR/01-unauth.json")"
pass "1. Unauthenticated POST /api/v1/otel/metrics rejected with HTTP 401"

# ------------------------------------------------------------------
# 2. Concise JSON POST /api/v1/otel/metrics with Bearer token
#    (storefront-web @ 1850 req/s, 1.8% error rate + idle 0 req/s service)
# ------------------------------------------------------------------
CODE="$(curl -sS -o "$TMP_DIR/02-concise.json" -w '%{http_code}' \
  -X POST "${BASE_URL}/api/v1/otel/metrics" \
  -H "Authorization: Bearer ${API_KEY}" \
  -H "Content-Type: application/json" \
  --data-binary "$CONCISE_PAYLOAD")"
[ "$CODE" = "200" ] || fail "2. Concise OTel ingest returned HTTP $CODE: $(cat "$TMP_DIR/02-concise.json")"
python3 - "$TMP_DIR/02-concise.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
assert data.get("ingested", 0) >= 2, f"expected ingested >= 2, got {data}"
assert data.get("correlated", 0) >= 1, f"expected correlated >= 1, got {data}"
by_svc = {s.get("service_name"): s for s in data.get("services", [])}
sf = by_svc.get("storefront-web")
assert sf is not None, f"missing storefront-web in response: {data}"
assert sf.get("app_id") == "storefront-web::prod", f"expected storefront-web::prod correlation, got {sf}"
assert abs(sf.get("rps", 0) - 1850.0) < 0.01, f"unexpected rps: {sf}"
assert abs(sf.get("error_rate_pct", 0) - 1.8) < 0.01, f"unexpected error_rate_pct: {sf}"
assert sf.get("traffic_tier") == "high", f"expected high traffic_tier, got {sf}"
idle = by_svc.get("legacy-batch-idle")
assert idle is not None and idle.get("traffic_tier") == "idle", f"expected idle service tier, got {idle}"
PY
pass "2. Concise JSON POST /api/v1/otel/metrics (storefront-web 1850 req/s + idle svc) -> 200, ingested >= 2, correlated >= 1"

# ------------------------------------------------------------------
# 3. Standard OTLP/HTTP JSON (resourceMetrics) POST /api/v1/otel/metrics
#    (order-fulfilment-api)
# ------------------------------------------------------------------
OTLP_PAYLOAD="$(python3 - <<'PY'
import json, time
now_ns = time.time_ns()
start_ns = now_ns - 10_000_000_000  # 10s delta window
payload = {
    "resourceMetrics": [
        {
            "resource": {
                "attributes": [
                    {"key": "service.name", "value": {"stringValue": "order-fulfilment-api"}},
                    {"key": "deployment.environment", "value": {"stringValue": "prod"}},
                ]
            },
            "scopeMetrics": [
                {
                    "metrics": [
                        {
                            "name": "http.server.requests",
                            "sum": {
                                "dataPoints": [
                                    {
                                        "startTimeUnixNano": str(start_ns),
                                        "timeUnixNano": str(now_ns),
                                        "asInt": "4850",
                                        "attributes": [
                                            {"key": "http.response.status_code", "value": {"intValue": "200"}}
                                        ],
                                    },
                                    {
                                        "startTimeUnixNano": str(start_ns),
                                        "timeUnixNano": str(now_ns),
                                        "asInt": "150",
                                        "attributes": [
                                            {"key": "http.response.status_code", "value": {"intValue": "500"}}
                                        ],
                                    },
                                ]
                            },
                        },
                        {
                            "name": "http.server.request.duration",
                            "unit": "s",
                            "histogram": {
                                "dataPoints": [
                                    {
                                        "startTimeUnixNano": str(start_ns),
                                        "timeUnixNano": str(now_ns),
                                        "count": "100",
                                        "explicitBounds": [0.025, 0.05, 0.1, 0.25, 0.5],
                                        "bucketCounts": ["40", "35", "15", "7", "3", "0"],
                                    }
                                ]
                            },
                        },
                    ]
                }
            ],
        }
    ]
}
print(json.dumps(payload, separators=(",", ":")), end="")
PY
)"

CODE="$(curl -sS -o "$TMP_DIR/03-otlp.json" -w '%{http_code}' \
  -X POST "${BASE_URL}/api/v1/otel/metrics" \
  -H "Authorization: Bearer ${API_KEY}" \
  -H "Content-Type: application/json" \
  --data-binary "$OTLP_PAYLOAD")"
[ "$CODE" = "200" ] || fail "3. Standard OTLP/HTTP JSON ingest returned HTTP $CODE: $(cat "$TMP_DIR/03-otlp.json")"
python3 - "$TMP_DIR/03-otlp.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
assert data.get("ingested") == 1, f"expected ingested == 1, got {data}"
assert data.get("correlated") == 1, f"expected correlated == 1, got {data}"
svc = data.get("services", [{}])[0]
assert svc.get("service_name") == "order-fulfilment-api", f"unexpected service: {svc}"
assert svc.get("app_id") == "order-fulfilment-api::prod", f"expected order-fulfilment-api::prod correlation, got {svc}"
assert svc.get("rps", 0) > 400, f"expected ~500 rps from 5000 req / 10s, got {svc}"
assert svc.get("traffic_tier") == "high", f"expected high traffic_tier, got {svc}"
PY
pass "3. Standard OTLP/HTTP JSON (resourceMetrics: order-fulfilment-api) -> 200, ingested == 1, correlated == 1"

# ------------------------------------------------------------------
# 4. GET /api/v1/otel/services -> 200, correlated_count > 0, high_traffic_count > 0
# ------------------------------------------------------------------
CODE="$(curl -sS -o "$TMP_DIR/04-services.json" -w '%{http_code}' \
  "${BASE_URL}/api/v1/otel/services")"
[ "$CODE" = "200" ] || fail "4. GET /api/v1/otel/services returned HTTP $CODE: $(cat "$TMP_DIR/04-services.json")"
python3 - "$TMP_DIR/04-services.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
assert data.get("correlated_count", 0) > 0, f"expected correlated_count > 0, got {data}"
assert data.get("high_traffic_count", 0) > 0, f"expected high_traffic_count > 0, got {data}"
assert data.get("total", 0) >= 3, f"expected total >= 3 services, got {data}"
PY
pass "4. GET /api/v1/otel/services -> 200 (correlated_count > 0, high_traffic_count > 0)"

# ------------------------------------------------------------------
# 5. GET /api/v1/topology -> 200, otel_correlated_count > 0, top Attack Path has entry_rps > 0 & traffic_rank_score > 0
# ------------------------------------------------------------------
CODE="$(curl -sS -o "$TMP_DIR/05-topology.json" -w '%{http_code}' \
  "${BASE_URL}/api/v1/topology")"
[ "$CODE" = "200" ] || fail "5. GET /api/v1/topology returned HTTP $CODE: $(cat "$TMP_DIR/05-topology.json")"
python3 - "$TMP_DIR/05-topology.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
assert data.get("otel_correlated_count", 0) > 0, f"expected otel_correlated_count > 0, got {data.get('otel_correlated_count')}"
paths = data.get("attack_paths", [])
assert len(paths) > 0, f"expected at least one attack path in topology, got {len(paths)}"
top = paths[0]
assert top.get("entry_rps", 0) > 0, f"expected top attack path entry_rps > 0, got {top}"
assert top.get("traffic_rank_score", 0) > 0, f"expected top attack path traffic_rank_score > 0, got {top}"
PY
pass "5. GET /api/v1/topology -> 200 (otel_correlated_count > 0, top Attack Path entry_rps > 0 & traffic_rank_score > 0)"

# ------------------------------------------------------------------
# 6. GET /api/v1/admin/rollups/status & POST /api/v1/admin/rollups/refresh
#    -> 200, enabled: true, overview_cached: true, topology_cached: true, app_rollup_count > 0
# ------------------------------------------------------------------
CODE="$(curl -sS -o "$TMP_DIR/06a-rollups-status.json" -w '%{http_code}' \
  "${BASE_URL}/api/v1/admin/rollups/status")"
[ "$CODE" = "200" ] || fail "6a. GET /api/v1/admin/rollups/status returned HTTP $CODE: $(cat "$TMP_DIR/06a-rollups-status.json")"
python3 - "$TMP_DIR/06a-rollups-status.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
assert data.get("enabled") is True, f"expected enabled=true, got {data}"
assert data.get("overview_cached") is True, f"expected overview_cached=true, got {data}"
assert data.get("topology_cached") is True, f"expected topology_cached=true, got {data}"
assert data.get("app_rollup_count", 0) > 0, f"expected app_rollup_count > 0, got {data}"
PY

CODE="$(curl -sS -o "$TMP_DIR/06b-rollups-refresh.json" -w '%{http_code}' \
  -X POST "${BASE_URL}/api/v1/admin/rollups/refresh")"
[ "$CODE" = "200" ] || fail "6b. POST /api/v1/admin/rollups/refresh returned HTTP $CODE: $(cat "$TMP_DIR/06b-rollups-refresh.json")"
python3 - "$TMP_DIR/06b-rollups-refresh.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
assert data.get("enabled") is True, f"expected enabled=true, got {data}"
assert data.get("dirty") is False, f"expected dirty=false after refresh, got {data}"
assert data.get("overview_cached") is True, f"expected overview_cached=true, got {data}"
assert data.get("topology_cached") is True, f"expected topology_cached=true, got {data}"
assert data.get("app_rollup_count", 0) > 0, f"expected app_rollup_count > 0, got {data}"
assert data.get("refresh_duration_ms") is not None, f"expected refresh_duration_ms present, got {data}"
PY
pass "6. GET /api/v1/admin/rollups/status & POST /api/v1/admin/rollups/refresh -> 200 (enabled, cached, app_rollup_count > 0)"

echo ""
echo "=================================================================="
echo " ALL ${PASSED} OTEL CORRELATION & ROLLUP CHECKS PASSED (0 FAILED)!"
echo "=================================================================="
