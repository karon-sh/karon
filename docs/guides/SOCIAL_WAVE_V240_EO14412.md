# Karon Growth & EO 14412 PQC Social Wave Pack (Dec 31, 2026)

Status: **Draft Ready for Founder Review (Do Not Publish Without Approval)**
Target Channels: X (`@get_karon_sh`) and LinkedIn (`Karon` Company Page `147140168`)
Preflight Compliance: 0 em-dashes (`U+2014`), 0 en-dashes (`U+2013`), 0 Cloudflare-blocked host shadow file paths in X drafts, every X post `<= 270` weighted chars (X `t.co` URL weight = 23), every X reply template `<= 240` weighted chars.

---

## 1. X (`@get_karon_sh`) Post 1: `v2.4.0` Signed Release (Landlock LSM + Console UI Badges + Backstage + Grafana `26317`)

```text
Karon v2.4.0 (signed):

Hat tip @_sumeetc: pure-Go Linux Landlock (--landlock=auto|strict|off, AllThreadsSyscall, 0 CGO/deps): kernel EACCES on /home, /root, host credential files, .ssh/.aws/.kube.

+ UI badges, Backstage card, Grafana 26317:
https://github.com/karon-sh/karon/releases/tag/v2.4.0
```

- **Suggested media:** Side-by-side terminal proof of Landlock ABI v8 returning `EACCES` on `/root` + `v2.4.0` Console UI CBOM/Reachability badge screenshot.
- **Release link:** `https://github.com/karon-sh/karon/releases/tag/v2.4.0`

---

## 2. X (`@get_karon_sh`) Post 2 (2-Tweet Mini-Thread): Dec 30, 2026 NSA / CISA / NIST PQC Joint Statement (EO 14412)

### Tweet 1/2

```text
Yesterday's NSA/CISA/NIST/ODNI/ONCD EO 14412 PQC statement named 4 buckets: DSA, deprecated DH (IKE 22/23/24), EC pairings, and non-P-384/P-521 ECC (ECDH/ECDSA P-256, Ed25519).

Static repo scans cannot tell which curve live LBs negotiate:
https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4687735/usg-follow-up-joint-statement-on-post-quantum-cryptography/
```

### Tweet 2/2 (Reply to Tweet 1)

```text
Karon's Apache-2.0 <10 MiB runtime CBOM already probes live TLS 1.3 (X25519MLKEM768 vs P-256/P-384), leaf keys, and liboqs FFI in production.

Full EO 14412 Tier 1/2 SSH/IKE/pairing triage + compliance pack lands in v2.5.0:
https://karon.sh
```

- **Suggested media (Tweet 2):** Console CBOM view showing `Hybrid PQC (X25519MLKEM768)`, `Classical Fallback`, and `PQC FFI: liboqs (ML-KEM, ML-DSA)` badges.

---

## 3. X (`@get_karon_sh`) Post 3: Official Grafana Labs Dashboard `26317`

```text
Karon's official Grafana Labs dashboard is live: Dashboards -> Import -> 26317.

Graphs 25 live metrics from karon-server /metrics: CISA KEVs, confirmed-loaded CVEs, EOL runtimes, and TLS/mTLS expiry.

Install: https://grafana.com/grafana/dashboards/26317
Demo: https://youtu.be/WPMxWlPf52k
```

- **Suggested media:** Short clip or hero screenshot of Grafana 11 running Dashboard `26317` with live KEV/EOL/TLS panels populated.

---

## 4. LinkedIn (`Karon` Company Page) Post 1: Dec 30, 2026 NSA/CISA/NIST PQC Joint Statement (EO 14412) + Live Production CBOM

```text
Yesterday (Dec 30, 2026), NSA, CISA, NIST, ODNI, and ONCD issued their Follow-Up Joint Statement on Post-Quantum Cryptography under EO 14412.

For CISOs, Security Architects, and Platform Engineers, the statement replaces vague 2035 timelines with 4 concrete buckets:
- Tier 1 (Immediate Mitigation): DSA, deprecated Diffie-Hellman (IKE groups 22, 23, and 24), and elliptic curve pairing-based cryptography.
- Tier 2 (Accelerated Migration): Non-P-384/P-521 ECC, explicitly calling out ECDH P-256, ECDSA P-256, and Ed25519 (with P-384/P-521 as the interim bridge while moving to ML-KEM/ML-DSA).

NIST's guidance puts internet-facing exposure first: prioritize externally exposed ingress, auth, VPN, and SSH services before internal hops.

The operational gap: static git and container scanners cannot tell you which TLS curve your load balancer actually negotiates, which SSH/IKE groups are live on hosts, or whether liboqs is loaded in process memory.

Karon (Apache-2.0, <10 MiB RAM, read-only, zero telemetry) builds a live CycloneDX 1.6 runtime CBOM in under 60s, probing negotiated TLS 1.3 (X25519MLKEM768 vs P-256/P-384), leaf cert chains, legacy fallback, liboqs FFI, and SBOM crypto libraries, with full EO 14412 Tier 1/2 SSH/IKE/pairing triage + compliance pack landing in v2.5.0.

NSA/CISA/NIST Joint Statement: https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4687735/usg-follow-up-joint-statement-on-post-quantum-cryptography/
Apache-2.0 Repo: https://github.com/karon-sh/karon | Live Demo: https://demo.karon.sh

#PostQuantumCryptography #PQC #EO14412 #CBOM #CycloneDX #AppSec #PlatformEngineering
```

---

## 5. LinkedIn (`Karon` Company Page) Post 2: `v2.4.0` Signed Release (Pure-Go Linux Landlock LSM + Backstage Plugin + Grafana Labs ID `26317`)

```text
Karon v2.4.0 is live and Cosign-signed.

When security engineers evaluate a host agent, the first question is always: "How do I know your read-only agent cannot read my secrets if it ever gets misconfigured?" Thanks to community feedback from @_sumeetc, v2.4.0 enforces that boundary in the Linux kernel.

What shipped in v2.4.0 (all Apache-2.0):

1. Pure-Go Linux Landlock LSM Confinement (--landlock=auto|strict|off, --landlock-allow-read)
- Direct Linux 5.13+ Landlock syscalls (444/445/446) + PR_SET_NO_NEW_PRIVS applied across every Go OS thread via AllThreadsSyscall.
- CGO_ENABLED=0, zero new Go dependencies, and live-verified on Linux Landlock ABI v8 returning kernel EACCES on /home, /root, host credential files, .ssh, .aws, and .kube.
- Zero filesystem write rights by default (bounded RW only for explicit spool_dir/enroll_dir), with 0.00 MB retained heap delta at 500 processes (23.87 ms sweep) and 220k+ fuzz executions with 0 crashes.

2. Live Runtime Intelligence Console UI Badges (Zero DB Migrations)
- Projects STATICALLY IMPORTED reachability alongside CONFIRMED LOADED, SERVING NOW (VRAM) AI Radar badges, Hybrid PQC (X25519MLKEM768), Chain Verified/Unverified, Legacy TLS Fallback, East-West Hop, liboqs FFI (ML-KEM, ML-DSA), and deep hardening labels directly from CycloneDX snapshots.

3. Backstage Live Entity Card Plugin (@karon-sh/backstage-plugin-karon)
- Read-only EntityKaronRuntimeCard surfaces live CISA KEVs, confirmed-loaded CVEs, EOL runtimes, and OTel Attack Paths directly on Backstage service entity pages via karon.sh/app-id annotations.

4. Official Grafana Labs Dashboard (ID 26317)
- Drop-in Prometheus dashboard (Dashboards -> New -> Import -> 26317) graphing all 25 live metric families from karon-server /metrics.

Release notes & signed assets: https://github.com/karon-sh/karon/releases/tag/v2.4.0
Grafana Labs Dashboard: https://grafana.com/grafana/dashboards/26317

#OpenSource #LinuxSecurity #Landlock #SBOM #CBOM #Backstage #Grafana #DevSecOps
```

---

## 6. High-Signal X Conversation Hunting Playbook (`@get_karon_sh`)

### A. 6 Live X Search Queries (`f=live`)

1. **(a) Dec 30 NSA/CISA/NIST PQC / EO 14412 / P-256 / Ed25519**
   - Query: `("EO 14412" OR "EO14412" OR ("NSA" "CISA" "PQC") OR ("P-256" "Ed25519" "PQC")) -is:retweet lang:en`
   - Live URL: `https://x.com/search?q=%28%22EO%2014412%22%20OR%20%22EO14412%22%20OR%20%28%22NSA%22%20%22CISA%22%20%22PQC%22%29%20OR%20%28%22P-256%22%20%22Ed25519%22%20%22PQC%22%29%29%20-is%3Aretweet%20lang%3Aen&f=live`

2. **(b) CBOM / CycloneDX / TLS 1.3 ML-KEM in Production**
   - Query: `("CBOM" OR "X25519MLKEM768" OR ("ML-KEM" "TLS") OR ("CycloneDX" "cryptography")) -is:retweet lang:en`
   - Live URL: `https://x.com/search?q=%28%22CBOM%22%20OR%20%22X25519MLKEM768%22%20OR%20%28%22ML-KEM%22%20%22TLS%22%29%20OR%20%28%22CycloneDX%22%20%22cryptography%22%29%29%20-is%3Aretweet%20lang%3Aen&f=live`

3. **(c) Linux Landlock / eBPF / Read-Only Security Agents**
   - Query: `("Landlock" (Go OR golang OR LSM OR sandbox)) OR ("read-only" "security agent" (eBPF OR Linux)) -is:retweet lang:en`
   - Live URL: `https://x.com/search?q=%28%22Landlock%22%20%28Go%20OR%20golang%20OR%20LSM%20OR%20sandbox%29%29%20OR%20%28%22read-only%22%20%22security%20agent%22%20%28eBPF%20OR%20Linux%29%29%20-is%3Aretweet%20lang%3Aen&f=live`

4. **(d) SBOM Reachability / CVE Alert Fatigue**
   - Query: `(("SBOM" "reachability") OR ("CVE" "alert fatigue") OR ("/proc" "loaded" "CVE") OR ("OpenVEX" "reachability")) -is:retweet lang:en`
   - Live URL: `https://x.com/search?q=%28%28%22SBOM%22%20%22reachability%22%29%20OR%20%28%22CVE%22%20%22alert%20fatigue%22%29%20OR%20%28%22%2Fproc%22%20%22loaded%22%20%22CVE%22%29%20OR%20%28%22OpenVEX%22%20%22reachability%22%29%29%20-is%3Aretweet%20lang%3Aen&f=live`

5. **(e) Backstage Security Scorecards & Entity Cards**
   - Query: `("Backstage" ("security scorecard" OR "CVE" OR "SBOM" OR "entity card" OR "catalog-info.yaml")) -is:retweet lang:en`
   - Live URL: `https://x.com/search?q=%28%22Backstage%22%20%28%22security%20scorecard%22%20OR%20%22CVE%22%20OR%20%22SBOM%22%20OR%20%22entity%20card%22%20OR%20%22catalog-info.yaml%22%29%29%20-is%3Aretweet%20lang%3Aen&f=live`

6. **(f) Grafana Security / Prometheus CVE & TLS Dashboards**
   - Query: `("Grafana" ("Prometheus" ("CVE" OR "SBOM" OR "TLS expiry" OR "KEV" OR "security dashboard"))) -is:retweet lang:en`
   - Live URL: `https://x.com/search?q=%28%22Grafana%22%20%28%22Prometheus%22%20%28%22CVE%22%20OR%20%22SBOM%22%20OR%20%22TLS%20expiry%22%20OR%20%22KEV%22%20OR%20%22security%20dashboard%22%29%29%29%20-is%3Aretweet%20lang%3Aen&f=live`

---

### B. 3 Technical Reply Templates (`<= 240` Weighted Chars, Insight-First)

#### Template 1: EO 14412 / Live TLS Curve & PQC Negotiation
```text
The sneaky part of EO 14412 is config drift: your repo says TLS 1.3, yet an ingress or older OpenSSL still negotiates P-256. Live handshake probes catch X25519MLKEM768 vs P-256 fast (we emit it as CycloneDX CBOM in Karon).
```

#### Template 2: Pure-Go Linux Landlock LSM Multi-Thread Gotcha
```text
One Go-specific Landlock gotcha: calling landlock_restrict_self via plain Syscall only restricts one M thread. Use syscall.AllThreadsSyscall (after PR_SET_NO_NEW_PRIVS on all threads) so every goroutine thread gets kernel EACCES uniformly.
```

#### Template 3: SBOM Reachability Without eBPF Overhead
```text
For native .so and JVM JARs, /proc/<pid>/maps + /proc/<pid>/fd already separates loaded packages from dead on-disk noise without eBPF. Pair that with static entrypoint import walks for JS/Python/Go and CVE triage shrinks fast.
```

---

## 7. Publishing & Safety Checklist (Before Any Live Post)

1. Confirm Founder sign-off before posting to `@get_karon_sh` or LinkedIn Company Page `147140168`.
2. Verify all external links return HTTP `200` (`v2.4.0` release tag, Grafana `26317`, YouTube `WPMxWlPf52k`, NSA article `4687735`, `karon.sh`, `demo.karon.sh`).
3. Post X Thread 2 as a 2-tweet reply chain (Tweet 2 replying directly to Tweet 1) during peak US/EU security engineering hours.
4. Keep personal brand isolation strictly intact (never post from personal profiles or work Chrome windows).
