# Archify Architecture Governance & CI Ratchet Specification

> **Status:** Draft for Founder review. Per Karon escalation gates, `.github/workflows/ci.yml` has **not** been modified. Apply the job snippet below only after explicit Founder sign-off.

---

## 1. Governance Artifacts

| File | Scope | Purpose |
| :--- | :--- | :--- |
| [`docs/architecture/analysis.config.go.json`](./analysis.config.go.json) | Go backend & agent (repo root `.`) | Enforces 5-layer Go boundaries (`kernel`, `agent`, `server`, `pkg`, `cmd`) and pins a deterministic zero-CGO Linux/amd64 build scope (`go.cgo: false`) so local macOS and Linux CI runs remain comparable. |
| [`docs/architecture/analysis.config.ts.json`](./analysis.config.ts.json) | TypeScript Web Console (`web/`) | Enforces 4-layer unidirectional frontend boundaries (`lib` → `utils` → `hooks` → `ui`). |
| [`docs/architecture/overlay-map.json`](./overlay-map.json) | Go packages ↔ `karon-runtime-architecture.json` | Maps all 8 Go modules uniquely onto authored IR components with **0 unmapped modules**, **0 ambiguous modules**, **0 off-diagram findings**, and **0 undeclared cross-component edges**. |

### Overlay Mapping Rationale (`overlay-map.json`)

| IR Component ID | Mapped Go Module IDs | Rationale |
| :--- | :--- | :--- |
| `agent` | `github-com-karon-sh-karon-cmd-karon-agent`, `github-com-karon-sh-karon-internal-agent` | Static read-only `karon-agent` binary and all host/runtime/SBOM collectors. |
| `api` | `github-com-karon-sh-karon-cmd-karon-server`, `github-com-karon-sh-karon-internal-server`, `github-com-karon-sh-karon-internal-model`, `github-com-karon-sh-karon-internal-version`, `github-com-karon-sh-karon-pkg-karonmodel`, `github-com-karon-sh-karon-pkg-karonserver` | `karon-server` binary, monolithic `internal/server` core, embeddable `pkg/` facades, and shared contract/version kernels. Keeps cross-component Go imports aligned exclusively with the declared `agent -> api` (`submit_snapshot`) edge. |
| `tls_auth`, `audit`, `store`, `enricher` | `[]` | Logical server trust-boundary subcomponents currently co-located inside `internal/server`. Explicitly mapped to `[]` to eliminate IR source-anchor ambiguity until `internal/server` is decomposed into dedicated subpackages (`internal/server/store`, `internal/server/enricher`, etc.). |
| `console` | `[]` | React 19 SPA under `web/`, analyzed separately by the TypeScript adapter. |
| `targets`, `idp`, `integrations`, `feeds` | `[]` | External runtime workloads, OIDC/SCIM providers, ecosystem webhooks/MCP clients, and vulnerability intelligence feeds outside the Go module graph. |

---

## 2. Local Verification Commands

Set `ARCHIFY_CLI` to your installed Archify CLI entrypoint (for example `~/.agents/skills/archify/bin/archify.mjs` or `~/.gemini/config/skills/archify/bin/archify.mjs`):

```bash
export ARCHIFY_CLI="${ARCHIFY_CLI:-$HOME/.agents/skills/archify/bin/archify.mjs}"

# 1. Go layer boundaries + 100% IR overlay alignment check
node "$ARCHIFY_CLI" code-analysis check . \
  --language go \
  --config docs/architecture/analysis.config.go.json \
  --ir docs/architecture/karon-runtime-architecture.json \
  --map docs/architecture/overlay-map.json \
  --out /tmp/karon-archify-go \
  --fail-on error \
  --json > /tmp/karon-archify-go-receipt.json

# Verify 0 boundary violations, 0 unmapped modules, 0 ambiguous modules, 0 undeclared edges
node -e '
  const r = JSON.parse(require("fs").readFileSync("/tmp/karon-archify-go-receipt.json", "utf8"));
  const boundaryViolations = r.ruleCounts?.["architecture/boundary"] || 0;
  const d = r.diagram || {};
  console.log("Go layers:", r.coverage?.boundaries?.layers);
  console.log("Go boundary violations:", boundaryViolations);
  console.log("Go diagram alignment:", {
    mappedComponents: d.mappedComponents,
    unmappedModules: d.unmappedModules,
    ambiguousModules: d.ambiguousModules,
    offDiagramFindings: d.offDiagramFindings,
    undeclaredEdges: d.undeclaredEdges
  });
  if (boundaryViolations > 0 || (d.unmappedModules?.length || 0) > 0 ||
      (d.ambiguousModules?.length || 0) > 0 || (d.undeclaredEdges?.length || 0) > 0) {
    process.exit(1);
  }
'

# 2. TypeScript Web Console layer boundaries check
node "$ARCHIFY_CLI" code-analysis check ./web \
  --language ts \
  --config docs/architecture/analysis.config.ts.json \
  --out /tmp/karon-archify-ts \
  --fail-on error \
  --json > /tmp/karon-archify-ts-receipt.json

node -e '
  const r = JSON.parse(require("fs").readFileSync("/tmp/karon-archify-ts-receipt.json", "utf8"));
  const boundaryViolations = r.ruleCounts?.["architecture/boundary"] || 0;
  console.log("TS layers:", r.coverage?.boundaries?.layers);
  console.log("TS boundary violations:", boundaryViolations);
  if (boundaryViolations > 0) process.exit(1);
'
```

---

## 3. Ready-to-Apply CI Ratchet Job (`.github/workflows/ci.yml`)

This job implements a **two-tier architecture ratchet** compatible with Karon's existing CI toolchain (`ubuntu-latest`, Go `1.27.x`, Node `22`):

1. **Hard Invariant Gate (every push & PR):**
   - Zero Go or TypeScript `error`-level structural findings (import/module cycles).
   - Zero `architecture/boundary` violations in Go and TypeScript.
   - Zero unmapped, ambiguous, or undeclared cross-component Go edges against `docs/architecture/karon-runtime-architecture.json` + `docs/architecture/overlay-map.json`.
2. **PR New-Findings Ratchet (`pull_request` only):**
   - Checks out the PR merge-base into `/tmp/karon-base` and runs Archify once per language (`--fail-on never`) to produce a retry-safe `findings.json` baseline.
   - Runs Archify against the PR head with `--compare <base>/findings.json --new-only --fail-on warning` so PRs cannot introduce new warnings (boundary crossings, new cycles, >1,500 LOC file concentration, or new complexity warnings) without blocking on pre-existing debt.

> **Prerequisite before enabling:** Decide how `ARCHIFY_CLI` is provisioned on GitHub runners (recommended: pin a specific release tag/SHA of Archify in a cached tool checkout or internal release tarball — never unpinned `curl | sh`). Set repository variable `ARCHIFY_REPO` / `ARCHIFY_REF` (e.g., `v3.5.0`) or adjust the "Provision Archify CLI" step accordingly.

```yaml
  architecture-governance:
    name: Architecture Boundaries & Drift Ratchet (Archify)
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Set up Go
        uses: actions/setup-go@v5
        with:
          go-version: "1.27.x"
          check-latest: true

      - name: Set up Node.js
        uses: actions/setup-node@v4
        with:
          node-version: "22"

      - name: Provision Archify CLI (pinned release)
        uses: actions/checkout@v4
        with:
          repository: ${{ vars.ARCHIFY_REPO }}
          ref: ${{ vars.ARCHIFY_REF || 'v3.5.0' }}
          path: .archify-cli

      - name: Relocate Archify CLI outside repository root
        run: |
          rm -rf /tmp/archify
          mv .archify-cli /tmp/archify

      - name: Check Go layer boundaries & IR overlay alignment
        env:
          ARCHIFY_CLI: /tmp/archify/bin/archify.mjs
        run: |
          mkdir -p /tmp/archify-out/go-head
          node "$ARCHIFY_CLI" code-analysis check . \
            --language go \
            --config docs/architecture/analysis.config.go.json \
            --ir docs/architecture/karon-runtime-architecture.json \
            --map docs/architecture/overlay-map.json \
            --out /tmp/archify-out/go-head \
            --fail-on error \
            --json > /tmp/archify-out/go-head-receipt.json

          node -e '
            const r = JSON.parse(require("fs").readFileSync("/tmp/archify-out/go-head-receipt.json", "utf8"));
            const boundary = r.ruleCounts?.["architecture/boundary"] || 0;
            const d = r.diagram || {};
            const failed =
              boundary > 0 ||
              (d.unmappedModules?.length || 0) > 0 ||
              (d.ambiguousModules?.length || 0) > 0 ||
              (d.undeclaredEdges?.length || 0) > 0;
            console.log(JSON.stringify({
              boundaryViolations: boundary,
              layers: r.coverage?.boundaries?.layers,
              unmappedModules: d.unmappedModules,
              ambiguousModules: d.ambiguousModules,
              undeclaredEdges: d.undeclaredEdges
            }, null, 2));
            if (failed) process.exit(1);
          '

      - name: Check TypeScript Web Console layer boundaries
        env:
          ARCHIFY_CLI: /tmp/archify/bin/archify.mjs
        run: |
          mkdir -p /tmp/archify-out/ts-head
          node "$ARCHIFY_CLI" code-analysis check ./web \
            --language ts \
            --config docs/architecture/analysis.config.ts.json \
            --out /tmp/archify-out/ts-head \
            --fail-on error \
            --json > /tmp/archify-out/ts-head-receipt.json

          node -e '
            const r = JSON.parse(require("fs").readFileSync("/tmp/archify-out/ts-head-receipt.json", "utf8"));
            const boundary = r.ruleCounts?.["architecture/boundary"] || 0;
            console.log(JSON.stringify({
              boundaryViolations: boundary,
              layers: r.coverage?.boundaries?.layers
            }, null, 2));
            if (boundary > 0) process.exit(1);
          '

      - name: PR Ratchet — fail on newly introduced Go or TypeScript warnings
        if: github.event_name == 'pull_request'
        env:
          ARCHIFY_CLI: /tmp/archify/bin/archify.mjs
          BASE_SHA: ${{ github.event.pull_request.base.sha }}
        run: |
          MERGE_BASE="$(git merge-base "$BASE_SHA" HEAD)"
          git worktree add --detach /tmp/karon-base "$MERGE_BASE"
          trap 'git worktree remove --force /tmp/karon-base 2>/dev/null || true' EXIT

          # Capture merge-base findings once (retry-safe comparison baseline)
          node "$ARCHIFY_CLI" code-analysis check /tmp/karon-base \
            --language go \
            --config docs/architecture/analysis.config.go.json \
            --out /tmp/archify-out/go-base \
            --fail-on never \
            --json > /dev/null

          node "$ARCHIFY_CLI" code-analysis check /tmp/karon-base/web \
            --language ts \
            --config docs/architecture/analysis.config.ts.json \
            --out /tmp/archify-out/ts-base \
            --fail-on never \
            --json > /dev/null

          # Gate PR head strictly on newly introduced findings (--new-only)
          node "$ARCHIFY_CLI" code-analysis check . \
            --language go \
            --config docs/architecture/analysis.config.go.json \
            --compare /tmp/archify-out/go-base/findings.json \
            --new-only \
            --fail-on warning \
            --out /tmp/archify-out/go-pr-ratchet

          node "$ARCHIFY_CLI" code-analysis check ./web \
            --language ts \
            --config docs/architecture/analysis.config.ts.json \
            --compare /tmp/archify-out/ts-base/findings.json \
            --new-only \
            --fail-on warning \
            --out /tmp/archify-out/ts-pr-ratchet
```

---

## 4. Rollout Checklist (For Founder Approval)

- [ ] Confirm Archify distribution source for CI (`vars.ARCHIFY_REPO` + pinned tag `v3.5.0`, or vendored CI tool cache).
- [ ] Approve adding `architecture-governance` to `.github/workflows/ci.yml` (initially advisory or required status check on `main`).
- [ ] After `internal/server` subpackage decomposition (Wave 3+), update `docs/architecture/overlay-map.json` to map dedicated subpackages (`store`, `enricher`, `tls_auth`, `audit`) 1:1 to their IR components.
