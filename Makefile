VERSION ?= $(shell (git describe --tags --exact-match 2>/dev/null || cat VERSION) | sed 's/^v//')
LDFLAGS := -s -w -X github.com/karon-sh/karon/internal/version.Version=$(VERSION)
GO_COVER_MIN ?= 75
WEB_COVER_MIN ?= 60

.PHONY: build build-go build-linux build-aix build-windows build-web test test-go test-web test-pbt cover cover-go cover-web test-e2e test-guides check-arch fuzz bench bench-scale dev-lab run-server run-agent-once docker-lab mock-prod mock-prod-verify mock-prod-drift mock-prod-down k8s-lab k8s-lab-down vm-lab vm-lab-down mainframe-lab mainframe-lab-down setup-brew clean

build: build-go build-web

build-go:
	go build -ldflags="$(LDFLAGS)" -o bin/karon-agent ./cmd/karon-agent
	go build -ldflags="$(LDFLAGS)" -o bin/karon-server ./cmd/karon-server

# Static zero-CGO Linux binaries (zero glibc dependency — x86_64, ARM64, IBM Z s390x, IBM Power ppc64le)
build-linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="$(LDFLAGS)" -o bin/karon-agent-linux-amd64 ./cmd/karon-agent
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="$(LDFLAGS)" -o bin/karon-agent-linux-arm64 ./cmd/karon-agent
	CGO_ENABLED=0 GOOS=linux GOARCH=s390x go build -ldflags="$(LDFLAGS)" -o bin/karon-agent-linux-s390x ./cmd/karon-agent
	CGO_ENABLED=0 GOOS=linux GOARCH=ppc64le go build -ldflags="$(LDFLAGS)" -o bin/karon-agent-linux-ppc64le ./cmd/karon-agent

# IBM AIX 7.2+ Power binary (ppc64)
build-aix:
	CGO_ENABLED=0 GOOS=aix GOARCH=ppc64 go build -ldflags="$(LDFLAGS)" -o bin/karon-agent-aix-ppc64 ./cmd/karon-agent

# Windows Server / IIS static binary (amd64)
build-windows:
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags="$(LDFLAGS)" -o bin/karon-agent-windows-amd64.exe ./cmd/karon-agent

build-web:
	VITE_KARON_VERSION=$(VERSION) npm --prefix web run build

test: test-go test-web

test-go:
	go test -v -race ./...

test-web:
	npm --prefix web test

test-pbt:
	go test -race -count=1 -run 'Test.*(PBT|Oracle)' ./internal/... ./cmd/... ./pkg/...
	npm --prefix web test -- src/__tests__/routes.pbt.test.ts src/__tests__/api.pbt.test.ts src/__tests__/filters.pbt.test.ts

cover: cover-go cover-web

cover-go:
	@set -e; \
	trap 'rm -f coverage.out' EXIT; \
	go test -race -coverprofile=coverage.out ./...; \
	TOTAL_LINE=$$(go tool cover -func=coverage.out | tail -n 1); \
	echo "$$TOTAL_LINE"; \
	PCT=$$(printf '%s\n' "$$TOTAL_LINE" | awk '{gsub(/%/, "", $$NF); print $$NF}'); \
	awk -v pct="$$PCT" -v min="$(GO_COVER_MIN)" 'BEGIN { if (pct + 0 < min + 0) { printf "FAIL: Go statement coverage %.1f%% is below minimum floor %.1f%%\n", pct, min; exit 1 } printf "PASS: Go statement coverage %.1f%% >= %.1f%%\n", pct, min }'

cover-web:
	npm --prefix web run test:coverage -- --coverage.thresholds.statements=$(WEB_COVER_MIN)

test-e2e: build
	./scripts/e2e-local.sh

test-guides:
	./scripts/verify-guides.sh

check-arch:
	@set -e; \
	CLI="$${ARCHIFY_CLI:-}"; \
	if [ -z "$$CLI" ] && [ -f "$$HOME/.gemini/config/skills/archify/bin/archify.mjs" ]; then \
		CLI="$$HOME/.gemini/config/skills/archify/bin/archify.mjs"; \
	elif [ -z "$$CLI" ] && [ -f "$$HOME/.agents/skills/archify/bin/archify.mjs" ]; then \
		CLI="$$HOME/.agents/skills/archify/bin/archify.mjs"; \
	fi; \
	if [ -z "$$CLI" ] || [ ! -f "$$CLI" ]; then \
		echo "SKIP: Archify CLI not found (set ARCHIFY_CLI or install ~/.gemini/config/skills/archify/bin/archify.mjs or ~/.agents/skills/archify/bin/archify.mjs)."; \
		exit 0; \
	fi; \
	OUT_DIR=$$(mktemp -d); \
	trap 'rm -rf "$$OUT_DIR"' EXIT; \
	echo "Running Archify Go architecture check..."; \
	node "$$CLI" code-analysis check . \
		--language go \
		--config docs/architecture/analysis.config.go.json \
		--ir docs/architecture/karon-runtime-architecture.json \
		--map docs/architecture/overlay-map.json \
		--out "$$OUT_DIR/go" \
		--fail-on error; \
	echo "Running Archify TypeScript architecture check..."; \
	node "$$CLI" code-analysis check ./web \
		--language ts \
		--config docs/architecture/analysis.config.ts.json \
		--out "$$OUT_DIR/ts" \
		--fail-on error; \
	echo "PASS: Archify Go and TypeScript architecture checks passed."

fuzz:
	go test -fuzz=FuzzExtractPackageLock -fuzztime=5s ./internal/agent
	go test -fuzz=FuzzExtractPomXML -fuzztime=5s ./internal/agent
	go test -fuzz=FuzzExtractGoMod -fuzztime=5s ./internal/agent
	go test -fuzz=FuzzRedactCmdline -fuzztime=5s ./internal/agent
	go test -fuzz=FuzzInspectCobolParsers -fuzztime=5s ./internal/agent

bench:
	go test -bench=. -benchmem -benchtime=2s -run=^$$ ./internal/server/...

bench-scale:
	KARON_RUN_10K_SCALE_TEST=1 go test -v -run TestEnterpriseScale10kHostsLatencyBudget ./internal/server/...
	go test -bench=BenchmarkEnterprise10kHostsRollups -benchtime=5x -run=^$$ ./internal/server/...

dev-lab: build
	./scripts/e2e-local.sh --keep-running --seed

run-server: build
	./bin/karon-server --addr=:8080 --db=karon.db --web-dir=web/dist --seed-demo

run-agent-once: build-go
	./bin/karon-agent --once --server=http://localhost:8080 --app=local-workstation --env=dev --team=engineering

docker-lab:
	docker compose -f deploy/docker-compose.test.yml up --build

mock-prod:
	docker compose -f testenv/mock-prod/docker-compose.yml up -d --build
	@echo ""
	@echo "Karon Fake Production Estate starting:"
	@echo "  - Karon Console:            http://127.0.0.1:8080/app  (and https://127.0.0.1:8443)"
	@echo "  - Mock Slack/Snow/DX Inbox: http://127.0.0.1:9099"
	@echo "  - Prometheus Metrics:       http://127.0.0.1:9090"
	@echo "Run 'make mock-prod-verify' in ~20s to validate the entire stack end-to-end."

mock-prod-verify:
	./testenv/mock-prod/verify.sh

mock-prod-drift:
	./testenv/mock-prod/drift.sh

mock-prod-down:
	docker compose -f testenv/mock-prod/docker-compose.yml down -v --remove-orphans

setup-brew:
	brew bundle

k8s-lab:
	docker build --provenance=false -t karon-agent:local -f deploy/Dockerfile.agent .
	kind get clusters | grep -qx karon-lab || kind create cluster --name karon-lab
	kind load docker-image karon-agent:local --name karon-lab
	kubectl apply -f testenv/k8s-lab.yaml
	kubectl -n workloads rollout status deploy/k8s-demo-node-api deploy/k8s-demo-python-svc --timeout=90s
	kubectl -n karon-system rollout status ds/karon-agent --timeout=90s

k8s-lab-down:
	kind delete cluster --name karon-lab

vm-lab: build-linux
	limactl start --name=karon-vm --tty=false --set='.mounts[0].location="$(CURDIR)"' testenv/lima-vm.yaml

vm-lab-down:
	limactl delete --force karon-vm

mainframe-lab: build-linux
	./testenv/mainframe-lab/run.sh

mainframe-lab-down:
	./testenv/mainframe-lab/stop.sh

bench-budget:
	go test -v -run TestAgent500ProcessOverheadBudget ./internal/agent/...
	go test -bench=BenchmarkAgent500ProcessSweep -benchmem -benchtime=5x ./internal/agent/...

record-demo:
	node scripts/record-demo.mjs --url=$${KARON_DEMO_URL:-http://127.0.0.1:8080/app} --out-dir=$${KARON_DEMO_OUT_DIR:-./demo-out}

clean:
	rm -rf bin/ web/dist/ web/coverage/ coverage.out karon.db karon.db-wal karon.db-shm
