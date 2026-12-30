## Summary

<!-- Describe what changed and why. Link related issues or specs. -->

## Type of Change

- [ ] Bug fix
- [ ] New feature / runtime detector
- [ ] Infrastructure / CI / Helm / Packaging
- [ ] Documentation / guides

## Non-Negotiable Product Invariants

- [ ] **100% Read-Only Agent:** `karon-agent` never mutates host workloads, filesystems, or running processes.
- [ ] **Footprint & Static Build:** `<10 MiB` RAM budget preserved (`GOMAXPROCS(1)`) and zero-CGO (`CGO_ENABLED=0`) cross-platform builds remain green (Linux `amd64`/`arm64`/`s390x`/`ppc64le`, AIX `ppc64`, Windows `amd64`, macOS `arm64`).
- [ ] **Secret Redaction & Zero Telemetry:** Sensitive env vars, tokens, and credentials are scrubbed on-host before export; zero phone-home telemetry in Community edition.

## Verification Checklist

- [ ] `go test -race ./...` (and `go vet ./...`)
- [ ] `npm --prefix web test && npm --prefix web run build`
- [ ] `./scripts/e2e-local.sh`
- [ ] `make check-arch` (Archify Go + TypeScript boundary and overlay check)
- [ ] `make build`

## Notes / Screenshots

<!-- Add test output, benchmark deltas, or UI screenshots if applicable. -->
