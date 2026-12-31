---
title: "Auditing production for the Dec 30 NSA/CISA/NIST post-quantum advisory (EO 14412)"
published: false
description: "Why static lockfile scans miss live negotiated TLS 1.3 curves, SSH/IPsec DH groups, and in-memory crypto libraries, and how Karon audits production hosts against EO 14412."
tags: security, cryptography, devsecops, opensource
canonical_url: https://karon.sh
---
<!-- Hashnode frontmatter: slug: auditing-production-eo14412-post-quantum-runtime-cbom | subtitle: Why static lockfile scans miss live TLS 1.3 curves, SSH/IPsec DH groups, and in-memory pairing libraries, and how we built a read-only runtime CBOM audit in Go | tags: security, cryptography, devsecops, golang -->

On December 30, 2026, ODNI, ONCD, NSA, CISA, and NIST published the [USG Follow-Up Joint Statement on Post-Quantum Cryptography](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4687735/usg-follow-up-joint-statement-on-post-quantum-cryptography/) under Executive Order 14412 (*Securing the Nation Against Advanced Cryptographic Attacks*). If you operate production infrastructure, the memo narrows years of vague 2035 PQC roadmaps down to concrete algorithms you can grep for and probe right now.

The problem shows up the moment you try to answer "where do we run any of these?" using Git repository scans and lockfiles. Lockfiles do not know what curve your load balancer actually negotiated over TLS 1.3, which Diffie-Hellman groups sit inside `/etc/swanctl/`, or whether `liboqs.so` is mapped into process memory.

## What the EO 14412 advisory asks teams to triage

The December 30 joint statement splits cryptographic remediation into two urgent tiers, an interim bridge, and an exposure-first ordering rule.

| Priority band | Algorithms and protocol targets | Action |
| --- | --- | --- |
| Tier 1 (immediate mitigation) | DSA (TLS certs and OpenSSH `ssh-dss`), RFC 5114 IKE groups 22/23/24 (`modp1024s160`, `modp2048s224`, `modp2048s256`), MODP under 2048 bits (`modp768`, `modp1024`, `modp1536`), weak OpenSSH SHA-1 DH KEX, nginx/HAProxy DH params under 2048 bits, elliptic curve pairing libraries (BLS12-381, BN254/BN256), and weak classical crypto (TLS 1.0/1.1, SHA-1/MD5 signatures, RSA under 2048 bits) | Remove or replace first |
| Tier 2 (accelerated migration) | Prime-field elliptic curves other than P-384 or P-521, specifically ECDH P-256, ECDSA P-256, and Ed25519 (plus X25519 and secp256k1 when deployed without hybrid PQC key exchange) | Move to hybrid PQC or interim bridge |
| Interim bridge | P-384 and P-521 (`secp384r1`, `secp521r1`, `ecp384`, `ecp521`) and modern RSA 2048+ on TLS 1.2/1.3 with SHA-256+ signatures | Acceptable stopgap while migrating to NIST FIPS 203/204/205 (`ML-KEM`, `ML-DSA`, `SLH-DSA`) |

The advisory also specifies an order of operations: fix internet-facing ingress, authentication, VPN, and SSH services before internal east-west traffic, weighted by production volume and Harvest-Now-Decrypt-Later (HNDL) confidentiality risk.

## Why static lockfile scans miss production cryptography

SAST tools and repository SBOM generators only read declared source files and manifests. Four parts of an EO 14412 audit live strictly on running hosts.

Declared TLS configuration rarely matches negotiated runtime behavior. A Go 1.24+ or OpenSSL 3.5+ service can enable TLS 1.3 in source code and still negotiate plain `X25519` or `P-256` at runtime because of an upstream nginx proxy, an older system `libssl.so`, a host FIPS crypto policy, or an explicit `CurvePreferences` slice. Even after a service upgrades to `X25519MLKEM768`, you cannot tell whether it still accepts classical-only or TLS 1.0/1.1 downgrade handshakes without dialing the listener.

SSH and IPsec policies live outside application repositories. OpenSSH spreads its effective algorithm list across `/etc/ssh/sshd_config`, drop-ins under `/etc/ssh/sshd_config.d/*.conf`, `-o` flags passed on the `sshd` command line, and `/etc/ssh/ssh_host_*_key.pub`. strongSwan and Libreswan read proposals from `/etc/swanctl/swanctl.conf`, `/etc/swanctl/conf.d/*.conf`, `/etc/ipsec.conf`, and `/etc/ipsec.d/*.conf`. None of those paths show up in `go.mod` or `package-lock.json`.

PEM parameter files hide weak primes behind generic names. An ops volume mounted at `/etc/nginx/dhparam.pem` can hold a 1024-bit modulus or an RFC 5114 group 23/24 prime generated years ago, with no hint in the filename or the nginx config line that references it.

Native post-quantum libraries often bypass language package managers altogether. System-installed `liboqs` or `oqsprovider.so` shared objects linked through `DT_NEEDED` or loaded via `dlopen()` will not appear in application lockfiles unless you inspect the binary and `/proc/<pid>/maps`.

To collect all four signals without mutating hosts or pulling in heavy tracing runtimes, we built read-only Cryptographic Bill of Materials (CBOM) auditing into [Karon](https://github.com/karon-sh/karon) (`karon-agent` and `karon-server`, Apache-2.0, single zero-CGO Go binary, under `10 MiB` RAM).

## Probing negotiated TLS 1.3 curves without noisy scans

In `internal/agent/tls_cbom_probe.go`, `karon-agent` runs bounded, read-only TLS handshakes against discovered local listening sockets (`local_listener`) and internal private east-west hops (`east_west_hop`). Every sweep is capped at `1500ms` per handshake and `32` endpoints total, with hard SSRF blocks rejecting link-local and cloud metadata addresses (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`).

The dialer advertises `X25519MLKEM768` first, followed by classical curves, and reads the negotiated `CurveID` straight from `conn.ConnectionState()`:

```go
const (
    // NamedGroup IANA IDs for hybrid/pure ML-KEM groups (compatible across Go 1.24-1.27+).
    curveSecP256r1MLKEM768  tls.CurveID = 0x11eb
    curveSecP384r1MLKEM1024 tls.CurveID = 0x11ed
    curveMLKEM1024          tls.CurveID = 0x0202
)

func preferredProbeCurves() []tls.CurveID {
    return []tls.CurveID{
        tls.X25519MLKEM768,
        tls.X25519,
        tls.CurveP256,
        tls.CurveP384,
        tls.CurveP521,
    }
}
```

Once the handshake finishes, `buildTLSCertInfoFromStateWithOpts` records the leaf public key algorithm and bit length (`DSA`, `RSA`, `ECDSA` 256/384/521, `Ed25519`), signature algorithm, negotiated `TLSVersion`, `CipherSuite`, and `KeyExchangeGroup` (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `X25519`, `P-256`, `P-384`, `P-521`). It also runs X.509 chain verification against the host CA pool so internal self-signed listeners still get classified cleanly into `self_signed`, `expired`, `hostname_mismatch`, or `unknown_authority`.

Secondary downgrade probing is deliberately opt-in behind `--probe-tls-fallback`. Sending deliberate TLS 1.0/1.1 or classical-only handshakes adds extra connections per listener and can trip strict WAFs or spam server error logs if an operator did not ask for it. When enabled, the agent runs one dial capped at `VersionTLS10..VersionTLS11` to set `LegacyTLSFallback`, and if the primary handshake negotiated `HybridPQC == true`, a second dial offering only classical curves (`X25519`, `P-256`, `P-384`) to record `ClassicalFallbackAllowed`.

On the server side (`internal/server/cbom_eo14412.go`), `classifyEO14412Cert` evaluates each observed certificate in fixed priority order so a single listener cannot land in two contradictory tiers:

1. `tier1_immediate` / `dsa` when `PublicKeyAlgo == "DSA"` or `SignatureAlgo` contains `DSA` after stripping `ECDSA`, `ML-DSA`, `SLH-DSA`, and `ED25519`.
2. `tier1_immediate` / `weak_classic` when `LegacyTLSFallback == true` or the endpoint uses TLS 1.0/1.1, SHA-1/MD5 signatures, or RSA under 2048 bits.
3. `pqc_ready` / `pqc_ready` when `HybridPQC == true`, or when `ML-KEM`, `ML-DSA`, or `SLH-DSA` appears in the key, signature, or negotiated `KeyExchangeGroup`.
4. `tier2_accelerated` / `accelerated_ecc` for `Ed25519`, `X25519`, `secp256k1`, `ECDSA`/`ECDH` with `KeySizeBits < 384` (P-256 or P-224), or classical non-P-384/P-521 negotiated KEX (`X25519`, `P-256`, `secp256r1`, `prime256v1`).
5. `interim_bridge` / `interim_bridge` for `ECDSA`/`ECDH` with `KeySizeBits >= 384` (P-384 or P-521) or RSA 2048+ on modern TLS 1.2/1.3 with SHA-256+ signatures.

## Passive host audits for OpenSSH, IPsec, and nginx DH params

For SSH, IPsec, and reverse-proxy DH files, `karon-agent` sends zero network packets (no UDP/500, UDP/4500, or TCP/22 probes) and spawns zero subprocesses (no `sshd -T`, `openssl dhparam`, or `swanctl --list-conns`). Everything in `internal/agent/posture_eo14412.go`, `internal/agent/posture_eo14412_ike.go`, and `internal/agent/posture_eo14412_tls_dh.go` reads files directly through `openSafeReadOnly`, bounded to `256 KiB` per config file, `64 KiB` per DH PEM, `16 KiB` per `.pub` key, 64 files per category, and include depth 2.

### OpenSSH policy and public host keys

The SSH parser merges `/etc/ssh/sshd_config`, `Include` drop-ins under `/etc/ssh/sshd_config.d/`, and any `-o` options parsed from the running `sshd` command line. It follows OpenSSH's first-assignment-wins rule and evaluates `+`, `-`, and `^` list modifiers.

From that merged policy, it emits three checks:

- `eo14412-ssh-dsa` (Tier 1) fires if `ssh-dss` is active in `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`, `PubkeyAcceptedKeyTypes`, or `CASignatureAlgorithms`, or if `/etc/ssh/ssh_host_dsa_key.pub` exists.
- `eo14412-ssh-deprecated-dh` (Tier 1) fires on `diffie-hellman-group1-sha1`, `diffie-hellman-group14-sha1`, `diffie-hellman-group-exchange-sha1`, or `diffie-hellman-group1-sha256` in `KexAlgorithms`.
- `eo14412-ssh-accelerated-ecc` (Tier 2) fires on `curve25519-sha256`, `ecdh-sha2-nistp256`, `ecdsa-sha2-nistp256`, or `ssh-ed25519` when neither `mlkem768x25519-sha256` nor `sntrup761x25519-sha512` is present in `KexAlgorithms`.

The agent never opens `/etc/ssh/ssh_host_*_key` private keys. On Linux with Landlock enabled (`internal/agent/landlock_plan.go`), `/etc/ssh` is never granted as a directory rule at all; only `sshd_config`, `sshd_config.d`, and glob-expanded `ssh_host_*_key.pub` files receive read rules, so the kernel returns `EACCES` on any SSH private key.

### strongSwan and Libreswan IKE proposals

The IPsec auditor inspects `/etc/swanctl/swanctl.conf`, `/etc/swanctl/conf.d/*.conf`, `/etc/ipsec.conf`, and top-level `/etc/ipsec.d/*.conf`. Both `IsSensitivePathBlocked` and `openSafeReadOnly` hard-block `ipsec.secrets`, `*.secrets`, `/etc/swanctl/{private,rsa,ecdsa,pkcs8,pkcs12}`, and `/etc/ipsec.d/private`.

One caveat worth noting on the Landlock layer: `safeEtcRelSubpaths` in `internal/agent/landlock_plan.go` still includes `ipsec.d` as a directory rule rather than glob-expanding `ipsec.d/*.conf` individually the way we do for SSH `.pub` files. Userspace `openSafeReadOnly`, `IsSensitivePathBlocked`, and `.conf` extension filtering block `/etc/ipsec.d/private` today, and tightening that rule to `ipsec.d/*.conf` glob expansion at the kernel FD layer is tracked as open issue `#5`.

For each parsed file, the scanner tokenizes `proposals`, `esp_proposals`, `ike`, and `esp` directives:

- `eo14412-ike-deprecated-dh` (Tier 1) matches RFC 5114 groups 22, 23, and 24 (`modp1024s160`, `modp2048s224`, `modp2048s256`, `dh22`, `dh23`, `dh24`, `group22`, `group23`, `group24`) plus weak MODP groups under 2048 bits (`modp768`, `modp1024`, `modp1536`, `dh1`, `dh2`, `dh5`).
- `eo14412-ike-accelerated-ecc` (Tier 2) matches `ecp256`, `curve25519`, `x25519`, `dh19`, or `dh31` when the proposal contains neither an interim bridge (`ecp384`, `ecp521`, `dh20`, `dh21`) nor hybrid ML-KEM (`ke1_mlkem*`).

### Parsing nginx and HAProxy DH parameters in pure Go

Checking `ssl_dhparam` files does not require shelling out to `openssl dhparam -text`. `inspectDHParamPEMData` in `internal/agent/posture_eo14412_tls_dh.go` decodes PEM blocks directly using Go's `encoding/pem`, `encoding/asn1`, and `math/big`. It skips any PEM block whose type is not `DH PARAMETERS` (or `X9.42 DH PARAMETERS`), so mispointed private keys are never decoded. For valid DH blocks, it reads the ASN.1 prime modulus `p`, flags `p.BitLen() < 2048`, and hashes `p.Bytes()` with SHA-256 against the published RFC 5114 group 22, 23, and 24 primes:

```go
var rfc5114PrimeSHA256 = map[string]string{
    "44c55cfee5c075927cf682da5b681bdecbd5c3eb0784c14f5dce7610f0ef133d": "RFC 5114 Group 22 (1024-bit MODP, 160-bit subgroup)",
    "bfe545862ca102ad1eeddb5fbfa5bf855ac4995c56a8b408ce3fe099dce93a9d": "RFC 5114 Group 23 (2048-bit MODP, 224-bit subgroup)",
    "0b7835722cb619827610c2549fdda5587421686c4409a13865e76225522ddcc9": "RFC 5114 Group 24 (2048-bit MODP, 256-bit subgroup)",
}
```

Hashing the prime catches a 2048-bit RFC 5114 group 23 or 24 file that a bit-length-only check would pass. For HAProxy configs, the same check (`eo14412-tls-weak-dh`) flags `tune.ssl.default-dh-param < 2048` and weak or export DHE cipher tokens.

## Detecting pairing libraries and proving liboqs FFI adoption

Elliptic curve pairing implementations turn up in blockchain validators, zero-knowledge proof verifiers, threshold signing daemons, and identity SDKs. On the server side, `matchServerECPairingLibrary` (`internal/server/cbom_eo14412.go`) inspects CycloneDX SBOM components and PURLs against known pairing packages and libraries, including:

- `blst`, `blsttc`
- `gnark-crypto`
- `py_ecc`, `py-ecc`
- `ark-bls12-381`, `ark-bn254`, `ark-ec`, `ark-pairing`
- `kilic/bls12-381`, `zkcrypto/bls12_381`
- `cloudflare/bn256`, `golang.org/x/crypto/bn256`
- `herumi/bls`, `herumi/mcl`, `miracl`, `relic-toolkit`, `pbc`, `pairing`

Each match receives `eo14412_tier: "tier1_immediate"` and `eo14412_category: "ec_pairing"`. Because Karon correlates SBOM components with passive `/proc/<pid>/maps` reachability and network exposure, you can tell whether `blst` is mapped into an internet-facing service or sitting unused in a container layer.

Tracking real PQC rollout works the same way in reverse. `internal/agent/cbom_pqc_ffi.go` checks three read-only sources for Open Quantum Safe providers without invoking `ldd`:

1. `ParseProcMapsLibOQS` scans Linux `/proc/<pid>/maps` for loaded `liboqs.so*`, `liboqs.dylib`, or `oqsprovider.so*` memory mappings.
2. `InspectELFNeededLibOQS` reads ELF `DT_NEEDED` headers on running executables via Go stdlib `debug/elf`.
3. `ExtractPQCFFISBOMComponents` matches FFI wrapper packages in SBOMs (`liboqs-python`, `oqs`, `oqs-rs`, `oqs-sys`, `pqcrypto`, `pqcrypto-kyber`, `pqcrypto-dilithium`, `pqcrypto-mlkem`, `pqcrypto-mldsa`).

Any verified hit is emitted as a CycloneDX 1.6 `cryptographic-asset` component tagged with `karon:pqc_provider=liboqs`, `karon:pqc_algorithms=ML-KEM,ML-DSA`, and `karon:quantum_status=quantum_safe`.

## Running the audit and the usg-pqc-eo14412 compliance pack

All EO 14412 collectors, CBOM classification, and compliance checks live in the Apache-2.0 open-core repository with zero phone-home telemetry and zero database migrations.

Build and start `karon-server` with embedded SQLite (add `--seed-demo` if you want populated sample data right away, or omit it for an empty local database):

```bash
git clone https://github.com/karon-sh/karon.git
cd karon
make build

./bin/karon-server --addr=:8080 --db=karon.db --web-dir=web/dist --seed-demo
```

Run a single read-only `karon-agent` sweep with Landlock confinement and opt-in TLS fallback probing (or add `--dry-run` to print the CycloneDX 1.6 JSON locally without running a server):

```bash
./bin/karon-agent \
  --once \
  --probe-tls-fallback \
  --landlock=auto \
  --server=http://localhost:8080 \
  --app=edge-gateway \
  --env=prod \
  --team=platform
```

Query the CBOM summary and the built-in 5-control `usg-pqc-eo14412` compliance pack:

```bash
# Inspect EO 14412 tier counts, protocol findings, and exposure-ranked migrations
curl -fsS http://localhost:8080/api/v1/cbom | jq '{
  eo14412_summary,
  protocol_findings: [.protocol_findings[] | {protocol, check_id, eo14412_tier, internet_exposed, title}],
  top_migrations: [.priority_migrations[:5][] | {app_name, asset_type, eo14412_tier, eo14412_category, otel_rps, reason}]
}'

# Evaluate the built-in 5-control USG PQC / EO 14412 compliance pack (with SHA-256 evidence digest)
curl -fsS "http://localhost:8080/api/v1/compliance?framework=usg-pqc-eo14412" | jq '{
  framework,
  sha256_digest,
  controls: [.controls[] | {id, status, metric, affected}]
}'
```

The built-in `usg-pqc-eo14412` pack (`internal/server/compliance_eo14412.go`) evaluates five controls against your live inventory:

| Control | EO 14412 target | Pass / warn / fail logic |
| --- | --- | --- |
| `EO14412-1` | USG Tier 1 (DSA) | `FAIL` if any DSA TLS certificate or OpenSSH `ssh-dss` key is present |
| `EO14412-2` | USG Tier 1 (DH groups) | `FAIL` if any IKE 22/23/24, MODP under 2048, weak SSH DH, or weak nginx/HAProxy DH param exists |
| `EO14412-3` | USG Tier 1 (EC pairing) | `FAIL` if any pairing-based crypto library (`blst`, `gnark-crypto`, `py_ecc`, `ark-*`, `bn256`, etc.) is deployed |
| `EO14412-4` | USG Tier 2 (accelerated ECC) | `FAIL` if any internet-exposed P-256, Ed25519, or X25519-only asset exists; `WARN` if internal-only |
| `EO14412-5` | NIST exposure and PQC transition | `FAIL` if `internet_exposed_urgent > 0`; `WARN` if interim-only with zero PQC-ready endpoints; `PASS` when urgent internet-exposed count is 0 and PQC adoption is active |

If you already wire Claude Code or GitHub Copilot into Karon's read-only MCP server (`POST /api/v1/mcp` or `karon-server --mcp-stdio`), `karon_get_cbom_summary` returns the same RBAC-scoped `eo14412_summary`, `protocol_findings`, and exposure-ranked `priority_migrations` without shipping private keys or host secrets off the machine.

## Ordering remediation by exposure

Karon's migration queue (`internal/server/cbom_eo14412.go`) scores each asset directly on NIST's exposure-first criteria: Tier 1 gets `+600`, Tier 2 gets `+320`, and Interim Bridge gets `+100`. On top of the tier base, internet exposure adds `+250`, Tier-1/auth/gateway service criticality adds `+180`, live OpenTelemetry RPS adds `+70` to `+140`, and confirmed `/proc/<pid>/maps` in-memory loading adds `+120`.

Working down that queue takes three passes:

1. Remove Tier 1 findings on internet-facing hosts first: delete `ssh_host_dsa_key*` and `ssh-dss`, drop IKE groups 22/23/24 (`modp1024s160`, `modp2048s224`, `modp2048s256`) from strongSwan or Libreswan, regenerate any under-2048-bit or RFC 5114 `ssl_dhparam` files, turn off TLS 1.0/1.1 fallbacks, and account for any production service loading `blst`, `gnark-crypto`, `py_ecc`, `ark-bls12-381`, or `bn256`.
2. Turn on hybrid PQC at your public TLS 1.3 ingress (`X25519MLKEM768` in Go 1.24+, OpenSSL 3.5+, or BoringSSL) and OpenSSH (`mlkem768x25519-sha256` or `sntrup761x25519-sha512`).
3. Move remaining internet-facing P-256 and Ed25519 endpoints onto P-384 (`secp384r1` / `ecp384`) as the EO 14412 interim bridge while tracking `usg-pqc-eo14412` in CI and production.

Source code and live demo:

- Apache-2.0 repository: [https://github.com/karon-sh/karon](https://github.com/karon-sh/karon)
- Live demo console with EO 14412 CBOM data: [https://demo.karon.sh](https://demo.karon.sh)
- Docs and spec: [https://karon.sh](https://karon.sh) and `docs/specs/v2.5-eo14412-usg-pqc-triage.md`
