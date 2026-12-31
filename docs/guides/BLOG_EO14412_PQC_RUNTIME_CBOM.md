---
title: "Auditing Production for the Dec 30 NSA/CISA/NIST Post-Quantum Advisory (DSA, IKE 22/23/24, EC Pairings, P-256 & Ed25519)"
canonical_url: https://karon.sh
published: false
description: "Why static lockfile scans miss live negotiated TLS 1.3 key exchange, SSH/IPsec DH groups, and in-memory crypto libraries, and how to audit production against EO 14412 in 60 seconds with an Apache-2.0 read-only runtime CBOM."
tags: security, cryptography, devsecops, opensource
---

# Auditing Production for the Dec 30 NSA/CISA/NIST Post-Quantum Advisory (DSA, IKE 22/23/24, EC Pairings, P-256 & Ed25519)

On December 30, 2026, ODNI, ONCD, NSA, CISA, and NIST published the [USG Follow-Up Joint Statement on Post-Quantum Cryptography](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4687735/usg-follow-up-joint-statement-on-post-quantum-cryptography/) under Executive Order 14412 (*Securing the Nation Against Advanced Cryptographic Attacks*).

For engineering teams running production infrastructure, the statement replaces abstract 2035 PQC roadmaps with two concrete triage tiers, an explicit interim bridge, and an exposure-first prioritization rule:

1. **Tier 1 (Immediate Mitigation Required):**
   - **DSA** (deprecated TLS certificates and OpenSSH `ssh-dss` host or accepted key types).
   - **Deprecated Diffie-Hellman (DH) groups**, specifically RFC 5114 IKE groups **22, 23, and 24** (`modp1024s160`, `modp2048s224`, `modp2048s256`), MODP groups under 2048 bits (`modp768`, `modp1024`, `modp1536`), weak OpenSSH SHA-1 DH KEX, and weak nginx/HAProxy DH parameter files (`< 2048` bits).
   - **Elliptic curve pairing-based cryptography** (BLS12-381, BN254/BN256, and related pairing libraries in production dependency trees).
   - **Weak classical cryptography** (TLS 1.0/1.1 active or fallback, SHA-1/MD5 signatures, RSA `< 2048` bits).
2. **Tier 2 (Accelerated Migration Required):**
   - **Prime-field elliptic curves other than P-384 or P-521**, explicitly calling out **ECDH P-256**, **ECDSA P-256**, and **Ed25519** (alongside X25519 / secp256k1 when deployed without hybrid PQC key exchange).
3. **Interim Bridge:**
   - **P-384 / P-521** (`secp384r1`, `secp521r1`, `ecp384`, `ecp521`) and modern **RSA >= 2048** on TLS 1.2/1.3 with SHA-256+ signatures while migrating to NIST FIPS 203/204/205 (`ML-KEM`, `ML-DSA`, `SLH-DSA`).
4. **Exposure-First Prioritization:**
   - Remediate **internet-facing** ingress, authentication, VPN, and SSH services first, weighted by live production traffic and Harvest-Now-Decrypt-Later (HNDL) confidentiality risk.

If your team tries to answer "where do we have any of these in production?" with static Git repository scanning alone, you hit a wall fast.

---

## Why Static Lockfiles Miss Production Cryptography

Static SAST and repo SBOM scanners only see declared code and dependency files. They cannot answer four questions that EO 14412 forces onto the table:

1. **What key-exchange group does the live TLS listener actually negotiate?** A Go 1.24+ or OpenSSL 3.5+ service can declare TLS 1.3 in code and still negotiate plain `X25519` or `P-256` at runtime because of an upstream nginx proxy, an older system `libssl.so`, a FIPS crypto policy, or a custom `CurvePreferences` list. Conversely, a service upgraded to negotiate `X25519MLKEM768` can still accept classical-only or TLS 1.0/1.1 downgrade handshakes unless tested directly.
2. **What is configured in `/etc/ssh/sshd_config`, drop-in files, and `/etc/swanctl/` on the host?** OpenSSH algorithm policy is split across `/etc/ssh/sshd_config`, `/etc/ssh/sshd_config.d/*.conf`, `-o` process flags, and live `/etc/ssh/ssh_host_*_key.pub` files. IPsec proposals live in `/etc/swanctl/swanctl.conf`, `/etc/swanctl/conf.d/*.conf`, `/etc/ipsec.conf`, and `/etc/ipsec.d/*.conf`. None of those appear in `package-lock.json` or `go.mod`.
3. **Is a 1024-bit or RFC 5114 DH parameter file wired into `ssl_dhparam`?** A PEM `DH PARAMETERS` file checked into an ops volume or generated years ago can still contain a 1024-bit modulus or an RFC 5114 group 22/23/24 prime without any clue in the filename.
4. **Is a native PQC FFI library (`liboqs` / `oqsprovider.so`) actually loaded into process memory?** Language lockfiles often omit system-installed C shared libraries linked via `DT_NEEDED` or `dlopen()`.

To close this gap without adding heavy instrumentation, we built read-only runtime Cryptographic Bill of Materials (CBOM) auditing directly into [Karon](https://github.com/karon-sh/karon) (`karon-agent` + `karon-server`, Apache-2.0, zero-CGO static Go binary, `< 10 MiB` RAM budget). Below is how each piece of the EO 14412 audit works in real code.

---

## 1. Probing Live Negotiated TLS 1.3 Curves (`X25519MLKEM768` vs `P-256` / `X25519`)

In `internal/agent/tls_cbom_probe.go`, `karon-agent` performs bounded, read-only TLS handshakes against discovered local listening sockets (`local_listener`) and internal private east-west hops (`east_west_hop`), strictly capped at `1500ms` per handshake and `32` endpoints per sweep, with hard SSRF blocks on link-local and cloud metadata addresses (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`).

The client advertises `X25519MLKEM768` first, followed by classical curves, and inspects `conn.ConnectionState().CurveID`:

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

When the handshake completes, `buildTLSCertInfoFromStateWithOpts` captures:

- Leaf public key algorithm and bit size (`DSA`, `RSA`, `ECDSA` 256 vs 384 vs 521, `Ed25519`) and signature algorithm.
- Negotiated `TLSVersion`, `CipherSuite`, and `KeyExchangeGroup` (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `X25519`, `P-256`, `P-384`, `P-521`).
- Explicit X.509 trust-anchor chain verification against the host CA pool (distinguishing `self_signed`, `expired`, `hostname_mismatch`, and `unknown_authority` even when dialing self-signed internal listeners).
- Opt-in secondary fallback probes (`--probe-tls-fallback`): one dial capped at `VersionTLS10..VersionTLS11` to prove whether legacy TLS downgrade is accepted (`LegacyTLSFallback`), and a second dial offering only classical curves (`X25519`, `P-256`, `P-384`) when `HybridPQC == true` to record `ClassicalFallbackAllowed`.

On the server side (`internal/server/cbom_eo14412.go`), `classifyEO14412Cert` evaluates each observed certificate deterministically in priority order:

1. `tier1_immediate` / `dsa`: `PublicKeyAlgo == "DSA"` or `SignatureAlgo` contains `DSA` (after stripping `ECDSA`, `ML-DSA`, `SLH-DSA`, `ED25519`).
2. `tier1_immediate` / `weak_classic`: `LegacyTLSFallback == true` or `weak_classic` (TLS 1.0/1.1, SHA-1/MD5 signature, RSA `< 2048` bits).
3. `pqc_ready` / `pqc_ready`: `HybridPQC == true`, or `ML-KEM` / `ML-DSA` / `SLH-DSA` in key, signature, or negotiated `KeyExchangeGroup`.
4. `tier2_accelerated` / `accelerated_ecc`: `Ed25519`, `X25519`, `secp256k1`, `ECDSA`/`ECDH` with `KeySizeBits < 384` (P-256 / P-224), or classical non-P-384/P-521 negotiated KEX (`X25519`, `P-256`, `secp256r1`, `prime256v1`).
5. `interim_bridge` / `interim_bridge`: `ECDSA`/`ECDH` with `KeySizeBits >= 384` (P-384/P-521) or `RSA >= 2048` on modern TLS 1.2/1.3 with SHA-256+ signatures.

---

## 2. Passive Detection of `DSA`, IKE Groups 22/23/24, and Weak DH Parameters (Zero Subprocesses, Zero Private Key Reads)

For host cryptographic daemons, Karon deliberately avoids active network probing (no UDP/500, UDP/4500, or TCP/22 packets) and avoids spawning `sshd -T`, `openssl dhparam`, or `swanctl --list-conns`. All checks in `internal/agent/posture_eo14412.go`, `internal/agent/posture_eo14412_ike.go`, and `internal/agent/posture_eo14412_tls_dh.go` are passive, read-only file inspections capped at `256 KiB` per config file (`64 KiB` per DH PEM, `16 KiB` per `.pub` key), max 64 files, max include depth 2, and routed through `openSafeReadOnly`.

### OpenSSH (`eo14412-ssh-dsa`, `eo14412-ssh-deprecated-dh`, `eo14412-ssh-accelerated-ecc`)

The parser merges `/etc/ssh/sshd_config`, `Include` drop-ins under `/etc/ssh/sshd_config.d/`, and any `-o` CLI flags from the running `sshd` process using OpenSSH's exact first-assignment-wins and `+` / `-` / `^` list-modifier semantics:

- **Tier 1 (`eo14412-ssh-dsa`):** Flags `ssh-dss` enabled in `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`, `PubkeyAcceptedKeyTypes`, or `CASignatureAlgorithms`, or a live `/etc/ssh/ssh_host_dsa_key.pub` public host key.
- **Tier 1 (`eo14412-ssh-deprecated-dh`):** Flags `diffie-hellman-group1-sha1`, `diffie-hellman-group14-sha1`, `diffie-hellman-group-exchange-sha1`, or `diffie-hellman-group1-sha256` in `KexAlgorithms`.
- **Tier 2 (`eo14412-ssh-accelerated-ecc`):** Flags `curve25519-sha256`, `ecdh-sha2-nistp256`, `ecdsa-sha2-nistp256`, or `ssh-ed25519` when neither `mlkem768x25519-sha256` nor `sntrup761x25519-sha512` is enabled in `KexAlgorithms`.

Crucially, Karon **never** opens `/etc/ssh/ssh_host_*_key` private keys. Under Linux Landlock (`internal/agent/landlock_plan.go`), `/etc/ssh` is never granted as a directory rule; instead, only `sshd_config`, `sshd_config.d`, and glob-expanded `ssh_host_*_key.pub` files are allowlisted, so the kernel itself returns `EACCES` on any SSH private key.

### strongSwan / Libreswan IPsec IKE (`eo14412-ike-deprecated-dh`, `eo14412-ike-accelerated-ecc`)

The IPsec auditor inspects `/etc/swanctl/swanctl.conf`, `/etc/swanctl/conf.d/*.conf`, `/etc/ipsec.conf`, and top-level `/etc/ipsec.d/*.conf` (hard-blocking `ipsec.secrets`, `*.secrets`, `/etc/swanctl/{private,rsa,ecdsa,pkcs8,pkcs12}`, and `/etc/ipsec.d/private` in both Landlock and `IsSensitivePathBlocked`).

It tokenizes `proposals`, `esp_proposals`, `ike`, and `esp` directives:

- **Tier 1 (`eo14412-ike-deprecated-dh`):** Matches RFC 5114 groups 22, 23, and 24 (`modp1024s160`, `modp2048s224`, `modp2048s256`, `dh22`, `dh23`, `dh24`, `group22`, `group23`, `group24`) as well as weak MODP `< 2048` (`modp768`, `modp1024`, `modp1536`, `dh1`, `dh2`, `dh5`).
- **Tier 2 (`eo14412-ike-accelerated-ecc`):** Matches `ecp256`, `curve25519`, `x25519`, `dh19`, or `dh31` when the proposal does not include an interim bridge (`ecp384`, `ecp521`, `dh20`, `dh21`) or hybrid ML-KEM (`ke1_mlkem*`).

### nginx / HAProxy Weak DH Parameters (`eo14412-tls-weak-dh`)

Instead of calling `openssl dhparam -text`, Karon parses `ssl_dhparam` PEM files directly with Go stdlib `encoding/pem`, `encoding/asn1`, and `math/big` (`inspectDHParamPEMData` in `internal/agent/posture_eo14412_tls_dh.go`). It ignores any non-`DH PARAMETERS` PEM block (so private keys are never decoded), extracts the ASN.1 prime modulus `p`, checks `p.BitLen() < 2048`, and hashes `p.Bytes()` with SHA-256 against the exact primes of RFC 5114 groups 22, 23, and 24:

```go
var rfc5114PrimeSHA256 = map[string]string{
    "44c55cfee5c075927cf682da5b681bdecbd5c3eb0784c14f5dce7610f0ef133d": "RFC 5114 Group 22 (1024-bit MODP, 160-bit subgroup)",
    "bfe545862ca102ad1eeddb5fbfa5bf855ac4995c56a8b408ce3fe099dce93a9d": "RFC 5114 Group 23 (2048-bit MODP, 224-bit subgroup)",
    "0b7835722cb619827610c2549fdda5587421686c4409a13865e76225522ddcc9": "RFC 5114 Group 24 (2048-bit MODP, 256-bit subgroup)",
}
```

That catches a 2048-bit RFC 5114 group 23 or 24 DH parameter file even though its modulus bit length is 2048. For HAProxy, it also flags `tune.ssl.default-dh-param < 2048` and weak/export DHE cipher tokens.

---

## 3. Detecting Elliptic Curve Pairing Libraries & Live `liboqs` FFI

### Tier 1 Pairing-Based Cryptography in Live SBOMs

Pairing-based cryptography shows up in unexpected places: blockchain validators, zero-knowledge proof verifiers, threshold signing services, and identity/attestation SDKs. In `internal/server/cbom_eo14412.go`, `matchServerECPairingLibrary` matches live CycloneDX SBOM components and PURLs against pairing implementations including:

- `blst`, `blsttc`
- `gnark-crypto`
- `py_ecc` / `py-ecc`
- `ark-bls12-381`, `ark-bn254`, `ark-ec`, `ark-pairing`
- `kilic/bls12-381`, `zkcrypto/bls12_381`
- `cloudflare/bn256`, `golang.org/x/crypto/bn256`
- `herumi/bls`, `herumi/mcl`, `miracl`, `relic-toolkit`, `pbc`, `pairing`

Every match is tagged `eo14412_tier: "tier1_immediate"`, `eo14412_category: "ec_pairing"`, and paired with Karon's passive `/proc/<pid>/maps` in-memory loaded reachability and exposure data so security teams know whether `blst` is actually loaded in an internet-facing service or sitting unused in a build image.

### Proving `liboqs` / `oqsprovider` PQC Adoption at Runtime

On the positive side of the ledger, `internal/agent/cbom_pqc_ffi.go` verifies real PQC library adoption from three read-only sources:

1. **Linux `/proc/<pid>/maps`** (`ParseProcMapsLibOQS`): Detects loaded `liboqs.so*`, `liboqs.dylib`, or `oqsprovider.so*` mappings in running processes.
2. **ELF `DT_NEEDED` headers** (`InspectELFNeededLibOQS` via Go stdlib `debug/elf`): Checks dynamic library dependencies of each running executable without invoking `ldd`.
3. **SBOM FFI wrappers** (`ExtractPQCFFISBOMComponents`): Matches `liboqs-python`, `oqs`, `oqs-rs`, `oqs-sys`, `pqcrypto`, `pqcrypto-kyber`, `pqcrypto-dilithium`, `pqcrypto-mlkem`, and `pqcrypto-mldsa`.

Each hit is emitted as a standard CycloneDX 1.6 `cryptographic-asset` component (`karon:pqc_provider=liboqs`, `karon:pqc_algorithms=ML-KEM,ML-DSA`, `karon:quantum_status=quantum_safe`).

---

## 4. Run the Read-Only EO 14412 Audit & Compliance Pack in 60 Seconds

Everything described here is 100% Apache-2.0 open core with zero telemetry and zero database migrations.

### Step 1: Start `karon-server` (with `--seed-demo` or an empty local DB)

```bash
git clone https://github.com/karon-sh/karon.git
cd karon
make build

# Start central server with embedded SQLite (zero external DB required)
./bin/karon-server --addr=:8080 --db=karon.db --web-dir=web/dist --seed-demo
```

### Step 2: Run a Single Read-Only `karon-agent` Sweep with Active TLS Fallback Probing

```bash
# On Linux 5.13+, --landlock=auto confines the agent in-kernel across all threads
./bin/karon-agent \
  --once \
  --probe-tls-fallback \
  --landlock=auto \
  --server=http://localhost:8080 \
  --app=edge-gateway \
  --env=prod \
  --team=platform
```

To inspect the raw CycloneDX 1.6 JSON locally without running a server at all, add `--dry-run`.

### Step 3: Query the EO 14412 CBOM Summary and Built-In `usg-pqc-eo14412` Compliance Pack

```bash
# 1. Inspect EO 14412 tier counts, protocol findings, and NIST exposure-ranked migrations
curl -fsS http://localhost:8080/api/v1/cbom | jq '{
  eo14412_summary,
  protocol_findings: [.protocol_findings[] | {protocol, check_id, eo14412_tier, internet_exposed, title}],
  top_migrations: [.priority_migrations[:5][] | {app_name, asset_type, eo14412_tier, eo14412_category, otel_rps, reason}]
}'

# 2. Evaluate the built-in 5-control USG PQC / EO 14412 compliance pack (with SHA-256 evidence digest)
curl -fsS "http://localhost:8080/api/v1/compliance?framework=usg-pqc-eo14412" | jq '{
  framework,
  sha256_digest,
  controls: [.controls[] | {id, status, metric, affected}]
}'
```

The built-in `usg-pqc-eo14412` pack (`internal/server/compliance_eo14412.go`) evaluates five controls directly against your live runtime inventory:

| Control | EO 14412 Target | Pass / Warn / Fail Logic |
| --- | --- | --- |
| `EO14412-1` | USG Tier 1 (DSA) | `FAIL` if any DSA TLS certificate or OpenSSH `ssh-dss` key is present |
| `EO14412-2` | USG Tier 1 (DH Groups) | `FAIL` if any IKE 22/23/24, MODP `< 2048`, weak SSH DH, or weak nginx/HAProxy DH param exists |
| `EO14412-3` | USG Tier 1 (EC Pairing) | `FAIL` if any pairing-based crypto library (`blst`, `gnark-crypto`, `py_ecc`, `ark-*`, `bn256`, etc.) is deployed |
| `EO14412-4` | USG Tier 2 (Accelerated ECC) | `FAIL` if any internet-exposed P-256 / Ed25519 / X25519-only asset exists; `WARN` if internal-only |
| `EO14412-5` | NIST Exposure & PQC Transition | `FAIL` if `internet_exposed_urgent > 0`; `WARN` if interim-only with zero PQC-ready endpoints; `PASS` when urgent internet-exposed count is 0 and PQC adoption is active |

If you already connect Claude Code or GitHub Copilot via Karon's built-in read-only MCP server (`POST /api/v1/mcp` or `karon-server --mcp-stdio`), `karon_get_cbom_summary` returns the exact same RBAC-scoped `eo14412_summary`, `protocol_findings`, and exposure-ranked `priority_migrations` with zero private keys or host secrets ever leaving the machine.

---

## Where to Start Remediation

In Karon's priority queue (`internal/server/cbom_eo14412.go`), assets are ranked strictly by NIST's exposure-first model: Tier 1 (`+600`) ahead of Tier 2 (`+320`) ahead of Interim Bridge (`+100`), boosted by internet exposure (`+250`), Tier-1 / auth / gateway criticality (`+180`), live OpenTelemetry RPS (`+70..+140`), and in-memory loaded confirmation (`+120`).

In practice, that produces a clean Monday-morning order of operations:

1. **Kill Tier 1 on internet-facing hosts first:** delete `ssh_host_dsa_key*` / `ssh-dss`, strip IKE groups 22/23/24 (`modp1024s160`, `modp2048s224`, `modp2048s256`) from strongSwan/Libreswan, replace `< 2048`-bit or RFC 5114 `ssl_dhparam` files, disable TLS 1.0/1.1 fallbacks, and inventory any production service loading `blst`, `gnark-crypto`, `py_ecc`, `ark-bls12-381`, or `bn256`.
2. **Enable hybrid PQC on public ingress and SSH:** turn on `X25519MLKEM768` at your TLS 1.3 edge (Go 1.24+, OpenSSL 3.5+, BoringSSL) and `mlkem768x25519-sha256` / `sntrup761x25519-sha512` in OpenSSH.
3. **Use P-384 / P-521 where pure PQC is not ready yet:** move internet-facing P-256 and Ed25519 endpoints onto P-384 (`secp384r1` / `ecp384`) as the documented EO 14412 interim bridge while tracking `usg-pqc-eo14412` continuously in CI and production.

- **Apache-2.0 Repository:** [https://github.com/karon-sh/karon](https://github.com/karon-sh/karon)
- **Interactive Demo Console (with live EO 14412 CBOM data):** [https://demo.karon.sh](https://demo.karon.sh)
- **Documentation & Spec:** [https://karon.sh](https://karon.sh) | `docs/specs/v2.5-eo14412-usg-pqc-triage.md`
