---
title: "Why container scanners cry wolf: passive in-memory CVE reachability with /proc/<pid>/maps in Go"
subtitle: "Confirming loaded JARs and shared objects via /proc/<pid>/maps, closing the pure-JS/Python/Go gap with bounded static import graphs, and failing closed on OpenVEX with HTTP 409."
published: false
description: "How Karon separates live in-memory CVEs from on-disk image noise using read-only Linux /proc/<pid>/maps inspection, bounded entrypoint import graphs, and fail-closed OpenVEX HTTP 409 guards."
tags: security, go, linux, devsecops
canonical_url: https://karon.hashnode.dev/why-container-scanners-cry-wolf-passive-in-memory-cve-reachability-with-proc-pid-maps-in-go
---

Scan a production container image or VM filesystem and the report comes back full of CRITICAL and HIGH CVEs inside packages the running process never touched. Build-time leftovers in a base layer, unused JARs in an application server's `lib/` folder, dev dependencies copied into `node_modules/`, and dormant OS libraries all look identical to a scanner that only reads files on disk.

When most of a vulnerability queue is dead code, teams either start ignoring alerts or bulk-write OpenVEX `not_affected` exemptions on a spreadsheet without verifying whether the library actually loaded in production.

For [Karon](https://github.com/karon-sh/karon) (`karon-agent`), we wanted runtime reachability proof without eBPF kernel probes, `ptrace` debugger attachment, JVM bytecode agents, or process restarts. The daemon stays a single static zero-CGO Go binary (`CGO_ENABLED=0`) under `10 MiB` RAM (`GOMAXPROCS(1)`) and 100% read-only. That led to a two-tier design: passive `/proc/<pid>/maps` and `/proc/<pid>/fd` inspection for artifacts mapped in live RAM, paired with a bounded static entrypoint import walker for runtimes that close files after startup, plus a server-side `HTTP 409 Conflict` gate that refuses to suppress any CVE currently loaded in memory.

## Passive in-memory checks via `/proc/<pid>/maps` and `/proc/<pid>/fd`

On Linux, the kernel already maintains the list of memory-mapped files and open file descriptors for every running PID. Reading `/proc/<pid>/maps` and resolving `/proc/<pid>/fd/*` symlinks requires zero instrumentation and never pauses target workloads.

In `internal/agent/reachability.go`, `CollectLoadedArtifactsForPIDs` caps every PID at `4 MiB` for `/proc/<pid>/maps` and `512` open FD entries so a large JVM cannot blow the agent's memory budget:

```go
const (
    maxProcMapsBytes = 4 << 20 // 4 MiB hard cap per PID
    maxProcFDEntries = 512     // cap open FD inspections per PID
)

func CollectLoadedArtifactsForPIDs(procs []model.ProcessInfo) map[string]bool {
    loaded := make(map[string]bool)
    if runtime.GOOS != "linux" {
        return loaded
    }
    for _, p := range procs {
        if p.PID <= 0 {
            continue
        }
        var mapsText string
        if raw, err := readFileCapped(fmt.Sprintf("/proc/%d/maps", p.PID), maxProcMapsBytes); err == nil {
            mapsText = string(raw)
        }
        var fdTargets []string
        fdDir := fmt.Sprintf("/proc/%d/fd", p.PID)
        if entries, err := os.ReadDir(fdDir); err == nil {
            for i, ent := range entries {
                if i >= maxProcFDEntries {
                    break
                }
                if target, rerr := os.Readlink(filepath.Join(fdDir, ent.Name())); rerr == nil && strings.HasPrefix(target, "/") {
                    fdTargets = append(fdTargets, target)
                }
            }
        }
        for k := range ParseLoadedArtifacts(mapsText, fdTargets) {
            loaded[k] = true
        }
    }
    return loaded
}
```

One production detail lives inside `recordLoadedArtifactPath`: Linux appends ` (deleted)` to mapped paths after an operator runs `apt upgrade` or `dnf update` without restarting the running daemon. Stripping ` (deleted)` before parsing the filename catches the exact case where a disk scanner reports "patched" while the vulnerable `.so` or `.jar` is still executing in RAM.

`ParseLoadedArtifacts` keeps binary artifacts (`.jar`, `.war`, `.so`, `.so.*`, `.node`, `.pyd`, `.pyc`), splits versioned JARs into Maven artifact and `artifact@version` keys (`log4j-core-2.14.1.jar` records `log4j-core-2.14.1.jar`, `log4j-core`, and `log4j-core@2.14.1`), and extracts package stems under `/node_modules/`, `/site-packages/`, and `/dist-packages/` (including scoped npm names such as `@babel/core`).

`MarkLoadedSBOMComponents` then matches that set against the CycloneDX 1.6 SBOM built in `internal/agent/sbom.go`, normalizing PyPI hyphens to underscores (`scikit-learn` -> `scikit_learn`) and Maven `group:artifact` names, and stamps `karon:loaded_in_memory = "true"`:

```go
if loaded := CollectLoadedArtifactsForPIDs(procs); len(loaded) > 0 {
    MarkLoadedSBOMComponents(bom.Components, loaded)
}
if staticImports := CollectStaticImportsForProcesses(procs); len(staticImports) > 0 {
    MarkStaticallyImportedSBOMComponents(bom.Components, staticImports)
}
```

During ingest (`internal/server/db_ingest.go`), `karon-server` stores `loaded_in_memory = 1` on `components`. That boolean drives downstream triage directly: SARIF 2.1.0 exports (`internal/server/sarif.go`) emit `error` for `CONFIRMED LOADED` CVEs and downgrade unloaded HIGH CVEs to `warning`, while Slack triage (`internal/server/soc_bot.go`) splits alerts into `Tier-1 Urgent (CONFIRMED LOADED + Attack Path)`, `Active In-Memory (CONFIRMED LOADED, Internal)`, and `On-Disk Only (Unloaded Noise)`.

## Where `/proc/<pid>/maps` goes blind (and the `@elvismei627` feedback)

Passive `/proc` reads work well for JVM JARs (which stay open in the classloader), C/C++ shared libraries (`.so`), native Node.js addons (`.node`), and compiled Python extensions.

After our initial reachability write-up, community contributor `@elvismei627` called out three runtimes where `/proc/<pid>/maps` and `/proc/<pid>/fd` routinely stay silent:

1. Pure-JavaScript packages in `node_modules/`. Node.js reads a `.js` file into the V8 heap and closes the file descriptor immediately. Five minutes later, `/proc/<pid>/fd` shows nothing.
2. Pure-Python modules in `site-packages/`. CPython reads `.py` or `.pyc` files during `import`, compiles bytecode into memory, and closes the file handle.
3. Statically linked Go binaries. Every dependency compiles into one ELF executable, so `/proc/<pid>/maps` shows the binary itself, never `github.com/gin-gonic/gin`.

Leaving those three blank meant a pure-JS Express API or a Go microservice got zero reachability signal from `/proc` alone. Pulling a heavy multi-language compiler frontend into the host daemon was also out of the question under our `< 10 MiB` RAM ceiling.

## Bounded entrypoint-to-import graphs in `reachability_static.go`

To cover pure-JS, pure-Python, and Go without turning `karon-agent` into a slow SAST scanner, we added `internal/agent/reachability_static.go`. Starting from the live running process's discovered `Entrypoint`, `ServedDir`, or `Exe`, it walks outward under three hard limits:

```go
const (
    maxStaticSourceFileBytes int64 = 256 << 10 // 256 KiB cap per source file
    maxStaticFilesPerProcess       = 64        // max source files inspected per process
    maxStaticImportDepth           = 2         // max relative local import traversal depth
)
```

For Node.js, Bun, and Deno, `collectJSStaticImports` begins at the process `Entrypoint` (falling back to `package.json` `main`/`module` or common entry files like `index.js` and `server.js`). It strips line comments, extracts `require(...)`, `import ... from`, side-effect `import`, and dynamic `import(...)` specifiers, follows relative `./` and `../` modules up to depth 2, and normalizes bare specifiers (`lodash/fp` -> `lodash`, `@babel/core/lib/transform` -> `@babel/core`).

For Python, `collectPythonStaticImports` parses WSGI/ASGI command-line arguments like `python3 -m uvicorn app.main:app` or `gunicorn api.wsgi:application` so it walks the application module rather than `uvicorn` itself. It follows relative `.` and `..` imports up to depth 2 and records both underscore and hyphen variants (`flask_cors` and `flask-cors`, `scikit_learn` and `scikit-learn`).

For Go, `collectGoStaticImports` combines two stdlib-only mechanisms. First, `debug/buildinfo.ReadFile` inspects the running executable (`p.Exe` or `/proc/<pid>/exe`) to extract compiled module dependencies (`bi.Deps` and `dep.Replace`). Second, if Go source exists in `ServedDir`, `go/parser.ParseFile` with `parser.ImportsOnly` parses only the `import` declarations of non-test `.go` files (skipping `vendor`, `node_modules`, `testdata`, and stdlib packages without a domain dot).

Because the walker reads application files on production hosts, every file candidate passes strict path and secret checks before opening:

```go
func resolveSafeStaticSourceFile(realBase, candidate string) (string, bool) {
    if candidate == "" || isSecretOrDisallowedFile(candidate) {
        return "", false
    }
    realPath, err := filepath.EvalSymlinks(candidate)
    if err != nil {
        return "", false
    }
    realPath = filepath.Clean(realPath)
    if isSecretOrDisallowedFile(realPath) {
        return "", false
    }
    if realBase != "" && !isPathWithinDir(realBase, realPath) {
        return "", false
    }
    st, err := os.Stat(realPath)
    if err != nil || !st.Mode().IsRegular() {
        return "", false
    }
    return realPath, true
}
```

`isSecretOrDisallowedFile` runs both before and after `filepath.EvalSymlinks` (catching tricks like `innocent.js -> .env`), rejecting `.env`, `.env.*`, `.npmrc`, `.netrc`, `.pypirc`, `id_rsa*`, `id_ed25519*`, non-source `*secret*` files, and any extension outside `.js`, `.mjs`, `.cjs`, `.ts`, `.mts`, `.cts`, `.jsx`, `.tsx`, `.py`, and `.go`. Every read goes through `openSafeReadOnly` with an `io.LimitReader` cap, and `w.visited` breaks cyclic imports.

Matched CycloneDX components receive `karon:statically_imported = "true"` and `karon:reachability_evidence = "entrypoint_import_graph"`, preserving any `karon:loaded_in_memory = "true"` stamp. On the server (`internal/server/v230_sbom_enrich.go`), `karon-server` projects `statically_imported` from the latest tenant-scoped snapshot SBOM onto `ComponentView` and `VulnerabilitySummary` with zero database schema migrations, displaying `STATICALLY IMPORTED` alongside `CONFIRMED LOADED`.

Across 500 simulated processes (`TestAgent500ProcessOverheadBudget`, `GOMAXPROCS(1)`), the combined agent sweep finishes in `22-24 ms` with `0.00 MB` retained heap delta and `1.19 MB` total allocation (`docs/qa/v2.3.0-audit.md`).

## Fail-closed OpenVEX suppression with HTTP 409 Conflict

Reachability data pays off when teams can suppress unloaded noise without accidentally hiding an active exploit.

In `internal/server/vex_assistant.go`, `GenerateUnloadedVEXDrafts` finds CVEs on Linux hosts where `loaded_in_memory = 0` across every active instance for at least `7` days (`defaultVEXDraftMinDays`) and at least `3` snapshots (`defaultVEXDraftMinSnapshots`). It also inspects the last 20 raw snapshot SBOMs (`wasPURLConfirmedLoadedInSnapshots`) to confirm the PURL never appeared with `karon:loaded_in_memory = true` earlier in the window.

Eligible candidates go into an isolated `vex_drafts` table. Drafts never enter `ActiveVEXMap`, never change CVE counts, and never enter OpenVEX exports until an authorized human (`admin` or `appsec` RBAC role) approves them. `isBotAuthorName` rejects bot identities (`karon-bot`, `karon-vex-assistant`, `karon-soc-bot`, `karon-pr-bot`) with `HTTP 400`, and `risk_accepted` approvals require an `expires_at` timestamp.

Both draft creation (`CreateVEXDraft`) and human approval (`handleApproveVEXDraft`) re-query live process memory before allowing `not_affected`:

```go
// Re-enforce AC-VEX-02 at approval time: refuse not_affected if CVE is currently CONFIRMED LOADED.
if status == "not_affected" {
    loaded, lerr := s.store.IsCVELoadedInApp(r.Context(), draft.AppID, draft.CVEID)
    if lerr != nil {
        writeError(w, http.StatusInternalServerError, lerr.Error())
        return
    }
    if loaded {
        writeError(w, http.StatusConflict, ErrCVELoadedInMemory.Error())
        return
    }
}
```

If an unloaded library loads into memory between Monday (when the draft was created) and Wednesday (when an AppSec engineer clicks Approve), `karon-server` rejects the approval with `HTTP 409 Conflict` (`cannot propose not_affected VEX: CVE is CONFIRMED LOADED in active process memory`). Live memory overrides a stale suppression draft every time.

## What `/proc/<pid>/maps` and import graphs cannot prove

### Module presence is not function-level call-graph reachability

Finding `log4j-core-2.14.1.jar` in `/proc/<pid>/maps` or `lodash` in `index.js` proves the library is mapped or imported by the running workload. It does not prove an untrusted HTTP parameter reaches the specific vulnerable function inside that library. Using `CONFIRMED LOADED` to prioritize patching is sound; calling it proof of exploitability is not.

### Lazy loading and rare execution paths

If a service only loads a PDF parser or JAR during a monthly billing job that never fired during the 7-day / 3-snapshot observation window, `loaded_in_memory` stays `false` until that job runs. That is why Karon never auto-approves `not_affected` statements and enforces both human AppSec sign-off and the live `HTTP 409` check at approval time.

### Dynamic loaders, deep graphs, and JavaScript bundlers

Dynamic calls like `require(pluginName)`, `importlib.import_module(cfg.backend)`, Java reflection, and local import chains deeper than 2 hops (or beyond 64 files or 256 KiB per file) stay outside `reachability_static.go`'s budget. Applications bundled with Webpack or esbuild into a single `dist/bundle.js` also erase individual `import` statements to `node_modules`, leaving lockfile SBOMs and any native `.node` addons in `/proc/<pid>/maps`.

### Non-Linux hosts

macOS, Windows, and AIX do not expose `/proc/<pid>/maps`, so `CollectLoadedArtifactsForPIDs` returns an empty map on those platforms. `GenerateUnloadedVEXDrafts` checks `if c.anyLoaded || !c.anyLinux` and refuses to create `not_affected` drafts unless Linux `/proc` verification actually ran, so missing telemetry is never treated as "unloaded."

## Reading the code and running the local lab

All three layers live in the Apache-2.0 repository and run with zero kernel modules or target process instrumentation:

- Passive `/proc/<pid>/maps` and `/proc/<pid>/fd` collector: [`internal/agent/reachability.go`](https://github.com/karon-sh/karon/blob/main/internal/agent/reachability.go)
- Bounded JS/Python/Go static entrypoint import walker: [`internal/agent/reachability_static.go`](https://github.com/karon-sh/karon/blob/main/internal/agent/reachability_static.go)
- Fail-closed OpenVEX draft workflow and `HTTP 409` gate: [`internal/server/vex_assistant.go`](https://github.com/karon-sh/karon/blob/main/internal/server/vex_assistant.go)

Run the local multi-runtime lab (Node.js, Python, and Go workloads) to inspect live discovery and reachability stamps end to end:

```bash
git clone https://github.com/karon-sh/karon.git
cd karon
./scripts/e2e-local.sh
```

- Repository: [https://github.com/karon-sh/karon](https://github.com/karon-sh/karon)
- Documentation: [https://karon.sh](https://karon.sh)
