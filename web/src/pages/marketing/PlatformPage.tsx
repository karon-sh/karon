import { ArrowRight, ArrowUpRight, Check, Download, Play } from 'lucide-react';
import { withBase } from '../../lib';
import { SiteHeader } from '../../components/ui';
import { SiteFooter } from '../../components/ui';

const YOUTUBE_CHANNEL_VIDEOS_URL = 'https://www.youtube.com/@karon-sh/videos';
const CLOUD_SIGNUP_URL = '/cloud?mode=signup';

interface Props {
  version: string;
  onGoHome: () => void;
  onOpenPlatform: () => void;
  onOpenPricing?: () => void;
  onOpenInsights: (slug?: string) => void;
  onOpenDocs: (slug?: string) => void;
  onLaunchDemo: (tab?: string) => void;
}

const RUNTIME_GROUPS = [
  {
    group: 'Application Runtimes',
    items: 'Java, Kotlin, Scala, Node.js, Bun, Deno, TypeScript, Python (pip/uv/Poetry), Go, Rust, .NET / IIS (w3wp), PHP, Ruby, Elixir, Swift, C/C++ ELF',
  },
  {
    group: 'Frontend & Static Bundles',
    items: 'Nginx and Apache served directories, React, Angular, Vue, and CDN scripts (jQuery, Axios, Lodash) parsed directly from served HTML/JS',
  },
  {
    group: 'Data, Brokers & Infra',
    items: 'Kafka, ZooKeeper, RabbitMQ, ActiveMQ, Redpanda, NATS, Pulsar, Elasticsearch, OpenSearch, Postgres, Redis, Valkey, Memcached, ClickHouse, Cassandra, Vault, Consul, etcd, Envoy, Traefik, Kong, HAProxy',
  },
  {
    group: 'AI & ML Infrastructure',
    items: 'Ollama, vLLM, Triton, TGI, llama.cpp, LiteLLM, Qdrant, Milvus, Weaviate, ChromaDB (CycloneDX 1.5 ML-BOM and unsafe .pkl detection)',
  },
  {
    group: 'Mainframe & Legacy',
    items: 'Compiled COBOL on LinuxONE (s390x ELF/libcob), IBM z/OS (agentless z/OSMF), CICS, Db2, IBM MQ, WebSphere Liberty, IBM AIX 7.1-7.3 (oslevel/lslpp)',
  },
];

const PLATFORM_TARGETS = [
  { target: 'Kubernetes', mechanism: 'Read-only hostPID DaemonSet (Artifact Hub OCI Helm chart)', extras: 'oci://ghcr.io/karon-sh/charts/karon, EKS, GKE, AKS, OpenShift, /version EOL, Service/Ingress topology' },
  { target: 'Linux & Bare Metal', mechanism: 'Static zero-CGO binary + Linux Landlock LSM (--landlock=auto|strict)', extras: 'RHEL, SLES, Ubuntu, Debian, Alpine, SELinux enforcing, Landlock ABI v8 EACCES confinement, sshd/strongSwan IPsec/nginx crypto & systemd checks, Kernel 2.6 SSH probe' },
  { target: 'Windows Server & IIS', mechanism: 'Native Windows Service binary (windows/amd64)', extras: 'IIS w3wp app pools, .NET packages.lock.json, deep read-only web.config / AppPool identity / SCHANNEL TLS 1.0-1.1 checks' },
  { target: 'Cloud Serverless & PaaS', mechanism: 'Agentless read-only cloud API collector', extras: 'AWS Lambda/RDS/MSK/ElastiCache, GCP Cloud Run/SQL, Azure Functions/Postgres' },
  { target: 'VMware & Mainframe', mechanism: 'Agentless vCenter & z/OSMF REST collectors', extras: 'ESXi 6.0-8.0 EOL, z/OS 2.4 EOL, CICS, Db2, MQ without installing host agents' },
];

const SECURITY_GUARANTEES = [
  { metric: '8.7 MB / <10 MiB', label: 'Landlock-Confined Read-Only Agent', detail: 'Static zero-CGO binary, GOMAXPROCS(1), 0.00 MB retained heap delta over 500 procs. Linux Landlock LSM (--landlock=auto|strict, syscalls 444/445/446 via AllThreadsSyscall, ABI v8) returns kernel EACCES on sensitive host paths.' },
  { metric: '< 1 ms p99', label: '10k-Host Materialized Rollups', detail: 'PostgreSQL 16 RLS materialized rollups (--enable-materialized-rollups) + PgBouncer HA verified at 10,000 hosts & 250,000 SBOM components: 60.6 µs Overview, 0.93 ms List Apps, 0.74 ms Service Topology (vs <150 ms SLA).' },
  { metric: 'On-Host Redaction', label: 'Fuzz-Verified Scrubbing', detail: 'Tokens, passwords, and private keys in process command lines are scrubbed on-host (52,481 fuzz execs / 0 panics) before export.' },
  { metric: 'Zero Standing Access', label: 'Cloud RLS & Break-Glass', detail: 'Per-tenant KMS mTLS CAs, Postgres 16 FORCE RLS, karon_operator_ro (NOBYPASSRLS; 17 tables & 9 secret cols revoked), and Owner Break-Glass (<1s revoke).' },
];

export function PlatformPage({
  version,
  onGoHome,
  onOpenPlatform,
  onOpenPricing,
  onOpenInsights,
  onOpenDocs,
  onLaunchDemo,
}: Props) {
  return (
    <div className="min-h-screen bg-[#09090b] text-zinc-100">
      <SiteHeader
        active="platform"
        onGoHome={onGoHome}
        onOpenPlatform={onOpenPlatform}
        onOpenPricing={onOpenPricing}
        onOpenInsights={onOpenInsights}
        onOpenDocs={onOpenDocs}
        onLaunchDemo={onLaunchDemo}
      />

      <main className="mx-auto max-w-6xl px-6 py-16 sm:py-20">
        {/* Header */}
        <div className="max-w-3xl">
          <div className="font-mono text-xs uppercase tracking-widest text-zinc-500">
            Platform · Karon v{version}
          </div>
          <h1 className="mt-3 text-3xl font-semibold tracking-[-0.03em] text-white sm:text-5xl">
            Architecture and technical specifications.
          </h1>
          <p className="mt-4 text-base leading-relaxed text-zinc-400">
            Karon separates passive host observation from central vulnerability enrichment so production nodes stay
            lightweight, air-gap safe, and easy to audit.
          </p>
        </div>

        {/* 3-Stage Architecture */}
        <section className="mt-14 border-t border-white/[0.08] pt-12">
          <h2 className="text-lg font-semibold text-white">Three-stage data flow</h2>
          <div className="mt-6 grid grid-cols-1 gap-5 md:grid-cols-3">
            {[
              {
                step: '01 · Collect',
                title: 'karon-agent (8.7 MB Zero-CGO Go · Landlock LSM)',
                desc: 'Confines itself in the Linux kernel (--landlock=auto|strict, syscalls 444/445/446, AllThreadsSyscall) before crawling processes, served folders, /proc/<pid>/maps reachability, TCP sockets, live TLS 1.3 curves (X25519MLKEM768 vs P-256/Ed25519), SSH/IPsec/nginx DH configs, EC pairing libs (blst, gnark-crypto, py_ecc), and liboqs FFI.',
              },
              {
                step: '02 · Correlate',
                title: 'karon-server (SQLite or Postgres 16 + PgBouncer HA)',
                desc: 'Enriches PURLs against OSV.dev, Anchore Grype, CISA KEV, FIRST EPSS, and live endoflife.date cycles. Serves 10,000 hosts & 250,000 SBOM components under <1 ms p99 (60.6 µs overview, 0.93 ms apps, 0.74 ms topology) via PostgreSQL 16 RLS materialized rollups, correlates OpenTelemetry RPS (POST /api/v1/otel/metrics), and tracks Remediation Campaigns & SBOM diffs.',
              },
              {
                step: '03 · Act & Prove',
                title: 'EO 14412 CBOM, Remediation Bots & Ecosystem Exports',
                desc: 'Evaluates the built-in 5-control usg-pqc-eo14412 compliance pack alongside EU DORA and PCI-DSS 4.0, opens deterministic GitHub/GitLab Fix PRs, enforces Fail-Closed OpenVEX (409 on loaded KEVs), exposes 14 read-only MCP tools, and exports to GitHub Code Scanning SARIF 2.1.0, OWASP Dependency-Track, DefectDojo, Grafana #26317, Backstage, Linear, Jira, Slack, and PagerDuty.',
              },
            ].map((stage) => (
              <div key={stage.step} className="rounded-xl border border-white/[0.08] bg-white/[0.02] p-6">
                <div className="font-mono text-xs text-zinc-500">{stage.step}</div>
                <h3 className="mt-2 text-base font-semibold text-white">{stage.title}</h3>
                <p className="mt-2.5 text-sm leading-relaxed text-zinc-400">{stage.desc}</p>
              </div>
            ))}
          </div>
        </section>

        {/* System Architecture & Trust Boundaries Diagram Showcase */}
        <section id="architecture" className="mt-16 border-t border-white/[0.08] pt-12">
          <div className="flex flex-wrap items-end justify-between gap-4">
            <div className="max-w-2xl">
              <div className="font-mono text-xs uppercase tracking-widest text-zinc-500">
                Reference Blueprint · v{version}
              </div>
              <h2 className="mt-2 text-lg font-semibold text-white">System Architecture &amp; Trust Boundaries</h2>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <a
                href={withBase('/architecture/karon-runtime-architecture.html')}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1.5 rounded-md bg-white px-3.5 py-1.5 text-xs font-medium text-zinc-950 transition hover:bg-zinc-200"
              >
                Open Interactive Diagram <ArrowUpRight className="h-3.5 w-3.5" />
              </a>
              <a
                href={withBase('/architecture/karon-runtime-architecture.dark.svg')}
                download
                className="inline-flex items-center gap-1.5 rounded-md border border-white/15 bg-white/[0.04] px-3 py-1.5 text-xs font-medium text-zinc-200 transition hover:bg-white/[0.1] hover:text-white"
              >
                <Download className="h-3.5 w-3.5" /> Download Dark SVG
              </a>
              <a
                href={withBase('/architecture/karon-runtime-architecture.light.svg')}
                download
                className="inline-flex items-center gap-1.5 rounded-md border border-white/15 bg-white/[0.02] px-3 py-1.5 text-xs font-medium text-zinc-300 transition hover:bg-white/[0.08] hover:text-white"
              >
                <Download className="h-3.5 w-3.5" /> Light SVG
              </a>
            </div>
          </div>

          <div className="mt-6 overflow-hidden rounded-xl border border-white/[0.1] bg-[#0b0d12] shadow-2xl shadow-black/50">
            <div className="w-full overflow-x-auto p-3 sm:p-5">
              <img
                src={withBase('/architecture/karon-runtime-architecture.dark.svg')}
                alt="Karon v2.2.0 Runtime Architecture: Discovery, Ingestion, Enrichment & Trust Boundaries"
                className="block h-auto w-full rounded-lg"
              />
            </div>
            <div className="border-t border-white/[0.08] bg-white/[0.02] px-5 py-3.5 text-xs leading-relaxed text-zinc-400">
              End-to-end runtime topology illustrating the strictly read-only <span className="font-mono text-zinc-200">&lt;10 MiB</span> agent isolation boundary, the <span className="font-mono text-zinc-200">karon-server</span> trust boundary (mTLS/OIDC/RBAC, PostgreSQL 16 RLS materialized rollups, guardrailed PR/SOC/OpenVEX bots, and SHA-256 SIEM audit trails), and external human-in-the-loop surfaces.
            </div>
          </div>
        </section>

        {/* Runtime Confinement, EO 14412 PQC CBOM, Scale & Remediation Plane */}
        <section className="mt-16 border-t border-white/[0.08] pt-12">
          <div className="flex flex-wrap items-end justify-between gap-4">
            <div>
              <div className="font-mono text-xs uppercase tracking-widest text-zinc-500">Runtime Confinement, PQC CBOM &amp; Scale</div>
              <h2 className="mt-2 text-lg font-semibold text-white">EO 14412 post-quantum CBOM, Linux Landlock confinement, 10k-host rollups, and OTel attack paths</h2>
            </div>
            <span className="font-mono text-xs text-zinc-400">
              10k hosts / 250k SBOMs: 60.6 µs overview · 0.93 ms apps · 0.74 ms topology · 52,481 fuzz execs / 0 panics
            </span>
          </div>

          <div className="mt-6 grid grid-cols-1 gap-5 md:grid-cols-2">
            <div className="flex flex-col justify-between rounded-xl border border-white/[0.14] bg-white/[0.03] p-6">
              <div>
                <div className="font-mono text-[11px] text-emerald-400">v2.5 · EO 14412 Post-Quantum Runtime CBOM</div>
                <h3 className="mt-1.5 text-sm font-semibold text-white">Live TLS 1.3 curve probing, passive daemon DH audits &amp; usg-pqc-eo14412</h3>
                <p className="mt-2.5 text-xs leading-relaxed text-zinc-300">
                  Probes live TLS 1.3 endpoints to separate hybrid X25519MLKEM768 from classical P-256 and Ed25519,
                  passively audits OpenSSH host keys, strongSwan IPsec RFC 5114 DH groups, and nginx DH primes, and
                  detects EC pairing libraries (blst, gnark-crypto, py_ecc) alongside liboqs FFI bindings. Maps findings
                  directly to the built-in 5-control usg-pqc-eo14412 compliance pack.
                </p>
              </div>
              <div className="mt-4 flex flex-wrap items-center gap-x-5 gap-y-2 border-t border-white/[0.08] pt-3.5 text-xs">
                <a
                  href="https://youtu.be/-bDLbo8KsNE"
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1 font-medium text-white transition hover:text-zinc-300"
                >
                  <Play className="h-3 w-3 fill-current" /> Watch live EO 14412 proof (1:10)
                </a>
                <a
                  href="https://karon.hashnode.dev/auditing-production-for-the-dec-30-nsa-cisa-nist-post-quantum-advisory-eo-14412"
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1 font-medium text-zinc-300 transition hover:text-white"
                >
                  Read Hashnode deep dive <ArrowUpRight className="h-3.5 w-3.5" />
                </a>
              </div>
            </div>

            <div className="flex flex-col justify-between rounded-xl border border-white/[0.14] bg-white/[0.03] p-6">
              <div>
                <div className="font-mono text-[11px] text-emerald-400">v2.4 · Pure-Go Linux Landlock LSM</div>
                <h3 className="mt-1.5 text-sm font-semibold text-white">Kernel-enforced read-only self-confinement (--landlock=auto|strict)</h3>
                <p className="mt-2.5 text-xs leading-relaxed text-zinc-300">
                  Confinement runs inside the Linux kernel via raw syscalls 444, 445, and 446 using Go&apos;s
                  AllThreadsSyscall with zero CGO. The kernel denies writes and returns EACCES on sensitive host paths
                  before any SBOM or config parser touches disk, verified on Linux Landlock ABI v8.
                </p>
              </div>
              <div className="mt-4 flex flex-wrap items-center gap-x-5 gap-y-2 border-t border-white/[0.08] pt-3.5 text-xs">
                <a
                  href="https://karon.hashnode.dev/self-confining-a-zero-cgo-go-security-agent-with-linux-landlock-lsm"
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1 font-medium text-zinc-300 transition hover:text-white"
                >
                  Read Landlock LSM deep dive on Hashnode <ArrowUpRight className="h-3.5 w-3.5" />
                </a>
              </div>
            </div>
          </div>

          <div className="mt-5 grid grid-cols-1 gap-5 md:grid-cols-2">
            {[
              {
                badge: 'Fleet Scale',
                title: '10,000-Host Materialized Rollups & PgBouncer HA',
                body: 'PostgreSQL 16 RLS materialized rollups (--enable-materialized-rollups) paired with PgBouncer transaction pooling deliver < 1 ms p99 latency at 10,000 hosts and 250,000 SBOM components, verified at 60.6 µs Overview, 0.93 ms List Apps, and 0.74 ms Service Topology (vs <150 ms SLA).',
              },
              {
                badge: 'Traffic Correlation',
                title: 'OpenTelemetry Service & Request-Rate Correlation',
                body: 'Ingests live service traffic through POST /api/v1/otel/metrics (supporting both standard OTLP/HTTP JSON and concise JSON payloads) and correlates request rate (RPS) with passive TCP topology and /proc/<pid>/maps reachability, ranking internet-exposed high-traffic Attack Paths ahead of idle endpoints.',
              },
            ].map((card) => (
              <div key={card.title} className="rounded-xl border border-white/[0.1] bg-white/[0.025] p-6">
                <div className="font-mono text-[11px] text-zinc-400">{card.badge}</div>
                <h3 className="mt-1.5 text-sm font-semibold text-white">{card.title}</h3>
                <p className="mt-2.5 text-xs leading-relaxed text-zinc-300">{card.body}</p>
              </div>
            ))}
          </div>

          <div className="mt-5 grid grid-cols-1 gap-5 md:grid-cols-3">
            {[
              {
                title: 'Deterministic Fix PR & SOC Responder Bots',
                body: 'Patches go.mod, package.json, pom.xml, requirements.txt, pyproject.toml, and Dockerfiles on isolated karon/fix-* branches with repo allowlists, 24h cooldown, and human_merge_required (Renovate fallback). Slack & MS Teams /karon cve splits live blast radius into 3 Noise-vs-Signal buckets with HMAC-SHA256 verification and fail-closed channel-to-team RBAC.',
              },
              {
                title: 'Fail-Closed OpenVEX & 14 Read-Only MCP Tools',
                body: 'OpenVEX drafts stay isolated in vex_drafts, reject bot self-approval, and fail closed with HTTP 409 if a CVE is CONFIRMED LOADED in memory. Expose 14 RBAC-scoped read-only MCP tools to Claude Code, Copilot, or Cursor alongside opt-in SSRF-hardened BYO-LLM / local Ollama.',
              },
              {
                title: 'CycloneDX 1.6 Post-Quantum CBOM & Campaigns',
                body: 'Maps live X.509 certificates, TLS 1.0-1.3 cipher suites, and 18+ crypto libraries into a 0-100 Quantum Readiness Score (ML-KEM / ML-DSA / SLH-DSA readiness). Closed-loop Remediation Campaigns track detected → pr_opened → pr_merged → stale_deploy → verified_eliminated with SBOM Drift Diffs.',
              },
            ].map((card) => (
              <div key={card.title} className="rounded-xl border border-white/[0.08] bg-white/[0.02] p-6">
                <h3 className="text-sm font-semibold text-white">{card.title}</h3>
                <p className="mt-2.5 text-xs leading-relaxed text-zinc-400">{card.body}</p>
              </div>
            ))}
          </div>
        </section>

        {/* Security & Performance Guarantees */}
        <section className="mt-16 border-t border-white/[0.08] pt-12">
          <h2 className="text-lg font-semibold text-white">Production safety and scale guarantees</h2>
          <div className="mt-6 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
            {SECURITY_GUARANTEES.map((g) => (
              <div key={g.label} className="rounded-lg border border-white/[0.08] p-5">
                <div className="font-mono text-base font-semibold text-white">{g.metric}</div>
                <div className="mt-1 text-xs font-medium text-zinc-300">{g.label}</div>
                <p className="mt-2 text-xs leading-relaxed text-zinc-500">{g.detail}</p>
              </div>
            ))}
          </div>
        </section>

        {/* Supported Runtimes Matrix */}
        <section className="mt-16 border-t border-white/[0.08] pt-12">
          <h2 className="text-lg font-semibold text-white">Detected runtimes, brokers, and SBOM sources</h2>
          <div className="mt-6 divide-y divide-white/[0.08] rounded-xl border border-white/[0.08]">
            {RUNTIME_GROUPS.map((row) => (
              <div key={row.group} className="grid grid-cols-1 gap-2 p-5 sm:grid-cols-12 sm:gap-6">
                <div className="text-sm font-medium text-white sm:col-span-3">{row.group}</div>
                <div className="text-sm leading-relaxed text-zinc-400 sm:col-span-9">{row.items}</div>
              </div>
            ))}
          </div>
        </section>

        {/* Target Environments Table */}
        <section className="mt-16 border-t border-white/[0.08] pt-12">
          <h2 className="text-lg font-semibold text-white">Supported environments and collectors</h2>
          <div className="mt-6 overflow-x-auto rounded-xl border border-white/[0.08]">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-white/[0.08] bg-white/[0.02] text-xs text-zinc-400">
                <tr>
                  <th className="px-5 py-3 font-medium">Environment</th>
                  <th className="px-5 py-3 font-medium">Collection Mode</th>
                  <th className="px-5 py-3 font-medium">Coverage</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.08]">
                {PLATFORM_TARGETS.map((row) => (
                  <tr key={row.target}>
                    <td className="px-5 py-4 font-medium text-white">{row.target}</td>
                    <td className="px-5 py-4 text-zinc-300">{row.mechanism}</td>
                    <td className="px-5 py-4 text-zinc-400">{row.extras}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        {/* Live Ecosystem Integrations & Registries */}
        <section className="mt-16 border-t border-white/[0.08] pt-12">
          <h2 className="text-lg font-semibold text-white">Live ecosystem integrations and registries</h2>
          <p className="mt-2 max-w-2xl text-sm text-zinc-400">
            Install from published registries and feed runtime SBOMs, CBOMs, and findings into the security and
            observability tools your team already runs.
          </p>
          <div className="mt-6 grid grid-cols-1 gap-5 md:grid-cols-3">
            <div className="flex flex-col justify-between rounded-xl border border-white/[0.08] bg-white/[0.02] p-6">
              <div>
                <div className="font-mono text-[11px] text-zinc-500">Kubernetes Registry</div>
                <h3 className="mt-1.5 text-sm font-semibold text-white">Artifact Hub OCI Helm Chart</h3>
                <p className="mt-2 text-xs leading-relaxed text-zinc-400">
                  Deploy the DaemonSet and server directly from <span className="font-mono text-zinc-200">oci://ghcr.io/karon-sh/charts/karon</span> with verified Artifact Hub metadata.
                </p>
              </div>
              <a
                href="https://artifacthub.io/packages/helm/karon/karon"
                target="_blank"
                rel="noreferrer"
                className="mt-4 inline-flex items-center gap-1 text-xs font-medium text-zinc-300 transition hover:text-white"
              >
                View on Artifact Hub <ArrowUpRight className="h-3.5 w-3.5" />
              </a>
            </div>

            <div className="flex flex-col justify-between rounded-xl border border-white/[0.08] bg-white/[0.02] p-6">
              <div>
                <div className="font-mono text-[11px] text-zinc-500">Prometheus &amp; Grafana</div>
                <h3 className="mt-1.5 text-sm font-semibold text-white">Official Grafana Labs Dashboard #26317</h3>
                <p className="mt-2 text-xs leading-relaxed text-zinc-400">
                  Import dashboard ID 26317 to chart 25 Prometheus metric families from /metrics covering KEVs, attack
                  paths, EOL runtimes, and certificate expiry.
                </p>
              </div>
              <div className="mt-4 flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs">
                <a
                  href="https://grafana.com/grafana/dashboards/26317"
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1 font-medium text-zinc-300 transition hover:text-white"
                >
                  Grafana #26317 <ArrowUpRight className="h-3.5 w-3.5" />
                </a>
                <a
                  href="https://youtu.be/WPMxWlPf52k"
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1 font-medium text-zinc-400 transition hover:text-white"
                >
                  <Play className="h-3 w-3 fill-current" /> Watch walkthrough (0:42)
                </a>
              </div>
            </div>

            <div className="flex flex-col justify-between rounded-xl border border-white/[0.08] bg-white/[0.02] p-6">
              <div>
                <div className="font-mono text-[11px] text-zinc-500">AppSec, Catalog &amp; Incident Routing</div>
                <h3 className="mt-1.5 text-sm font-semibold text-white">SARIF, OWASP, Backstage &amp; Ticketing</h3>
                <p className="mt-2 text-xs leading-relaxed text-zinc-400">
                  Upload SARIF 2.1.0 to GitHub Code Scanning, sync CycloneDX SBOMs to OWASP Dependency-Track and OWASP
                  DefectDojo, embed the Backstage Entity Card, and route findings to Linear, Jira, Slack, and PagerDuty.
                </p>
              </div>
              <button
                onClick={() => onOpenDocs('getting-started')}
                className="mt-4 inline-flex items-center gap-1 text-xs font-medium text-zinc-300 transition hover:text-white"
              >
                Integration setup guides <ArrowRight className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>
        </section>

        {/* Full Editions Comparison (Aligned 4-Tier Model) */}
        <section className="mt-16 border-t border-white/[0.08] pt-12">
          <div className="flex flex-wrap items-end justify-between gap-4">
            <h2 className="text-lg font-semibold text-white">Editions</h2>
            {onOpenPricing && (
              <button
                onClick={onOpenPricing}
                className="inline-flex items-center gap-1.5 text-sm font-medium text-zinc-300 transition hover:text-white"
              >
                Full pricing &amp; security comparison <ArrowRight className="h-4 w-4" />
              </button>
            )}
          </div>
          <div className="mt-6 grid grid-cols-1 gap-5 md:grid-cols-2 lg:grid-cols-4">
            {[
              {
                name: 'Community OSS',
                tag: 'Apache-2.0 · $0 Forever',
                features: [
                  'Unlimited hosts across K8s, VMs, IIS, AIX, and IBM Z (Linux Landlock confined)',
                  'SQLite or PostgreSQL 16 HA + PgBouncer 10k-host materialized rollups (<1 ms p99)',
                  'OpenTelemetry RPS attack-path correlation (POST /api/v1/otel/metrics)',
                  'CycloneDX 1.5/1.6 SBOM, ML-BOM & EO 14412 Post-Quantum CBOM + usg-pqc-eo14412 pack',
                  'Fix PR Bot, Slack/Teams SOC Bot, Fail-Closed OpenVEX & 14 MCP tools',
                  'GitHub SARIF 2.1.0, Dependency-Track, DefectDojo, Grafana #26317 & Backstage',
                ],
                cta: 'Self-host guide',
                onClick: () => onOpenDocs('getting-started'),
              },
              {
                name: 'Karon Cloud Free',
                tag: 'Managed SaaS · $0 / 10 Hosts',
                features: [
                  'Up to 10 active hosts, VMs, or cloud PaaS targets',
                  'Dedicated isolated per-tenant KMS mTLS Intermediate CA',
                  'Zero-standing-access /admin (karon_operator_ro NOBYPASSRLS)',
                  '7-day live drift & SBOM change history',
                  'Real-time OSV.dev, Grype, CISA KEV & EPSS enrichment',
                ],
                cta: 'Start free workspace',
                href: CLOUD_SIGNUP_URL,
              },
              {
                name: 'Karon Cloud Pro',
                tag: '$49/mo (50 hosts) + $1/extra',
                features: [
                  'Includes 50 active hosts, then $1 / extra active host / mo',
                  'Dead K8s/Docker pods (>2h unseen) excluded ($0)',
                  '90-day drift history, SBOM diffing & Remediation Campaigns',
                  'Owner-consented 15-60m Break-Glass with <1s Revoke kill switch',
                  'Managed Slack, Teams, Jira, PagerDuty, ServiceNow & DX syncs',
                ],
                cta: 'Start Pro workspace',
                href: CLOUD_SIGNUP_URL,
              },
              {
                name: 'Karon Enterprise',
                tag: 'Custom · Cloud or Air-Gapped',
                features: [
                  'Okta / Entra ID OIDC & SAML 2.0 + SCIM 2.0 team sync',
                  'Sovereign EU/UK & US shards + hybrid air-gapped enclaves',
                  '1-7yr S3 Object Lock COMPLIANCE WORM Vault & Auditor Links',
                  'Two-step GDPR Art. 17 erasure + Art. 17(3)(b) SHA-256 Legal-Hold Certs',
                  'Dual-audit SIEM streaming & offline Ed25519 license',
                ],
                cta: onOpenPricing ? 'Compare plans & trust' : 'Read executive brief',
                onClick: onOpenPricing ? onOpenPricing : undefined,
                href: 'https://github.com/karon-sh/karon/blob/main/docs/EXECUTIVE_BRIEF.md',
              },
            ].map((tier) => {
              const isExternal = Boolean(tier.href && tier.href.startsWith('http'));
              return (
                <div
                  key={tier.name}
                  className="flex flex-col justify-between rounded-xl border border-white/[0.08] bg-white/[0.02] p-6"
                >
                  <div>
                    <div className="font-mono text-xs text-zinc-500">{tier.tag}</div>
                    <h3 className="mt-2 text-lg font-semibold text-white">{tier.name}</h3>
                    <ul className="mt-5 space-y-2.5 text-xs text-zinc-300">
                      {tier.features.map((f) => (
                        <li key={f} className="flex items-start gap-2">
                          <Check className="mt-0.5 h-3.5 w-3.5 shrink-0 text-zinc-400" />
                          <span>{f}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                  {'onClick' in tier && tier.onClick ? (
                    <button
                      onClick={tier.onClick}
                      className="mt-6 inline-flex items-center gap-1.5 text-sm font-medium text-white transition hover:text-zinc-300"
                    >
                      {tier.cta} <ArrowRight className="h-4 w-4" />
                    </button>
                  ) : (
                    <a
                      href={tier.href}
                      target={isExternal ? '_blank' : undefined}
                      rel={isExternal ? 'noreferrer' : undefined}
                      className="mt-6 inline-flex items-center gap-1.5 text-sm font-medium text-white transition hover:text-zinc-300"
                    >
                      {tier.cta} {isExternal ? <ArrowUpRight className="h-4 w-4" /> : <ArrowRight className="h-4 w-4" />}
                    </a>
                  )}
                </div>
              );
            })}
          </div>
        </section>

        {/* Bottom CTA */}
        <section className="mt-16 rounded-xl border border-white/[0.08] bg-white/[0.02] p-7">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-white">Explore live telemetry or watch narrated walkthroughs</h2>
              <p className="mt-1 text-sm text-zinc-400">
                Inspect live SBOM diffs, Top-3 Fixes, and RBAC scoping without login, or create a free Karon Cloud workspace.
              </p>
            </div>
            <div className="flex flex-wrap gap-3">
              <button
                onClick={() => onLaunchDemo('overview')}
                className="inline-flex items-center gap-2 rounded-md bg-white px-4 py-2 text-sm font-medium text-zinc-950 transition hover:bg-zinc-200"
              >
                Launch Interactive Demo <ArrowRight className="h-4 w-4" />
              </button>
              <a
                href={CLOUD_SIGNUP_URL}
                className="inline-flex items-center gap-2 rounded-md border border-white/15 bg-white/[0.04] px-4 py-2 text-sm font-medium text-white transition hover:bg-white/[0.1]"
              >
                Start Free on Cloud <ArrowRight className="h-4 w-4" />
              </a>
              <a
                href={YOUTUBE_CHANNEL_VIDEOS_URL}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-2 rounded-md border border-white/15 px-4 py-2 text-sm font-medium text-zinc-200 transition hover:bg-white/5"
              >
                <Play className="h-3.5 w-3.5 fill-current" /> YouTube Videos
              </a>
              <button
                onClick={() => onOpenDocs('getting-started')}
                className="inline-flex items-center gap-2 rounded-md border border-white/10 px-4 py-2 text-sm font-medium text-zinc-300 transition hover:bg-white/5 hover:text-white"
              >
                Read Docs
              </button>
            </div>
          </div>
          <div className="mt-5 flex flex-wrap items-center gap-x-6 gap-y-2 border-t border-white/[0.08] pt-4 text-xs text-zinc-400">
            <span className="font-mono text-[11px] uppercase tracking-wider text-zinc-500">Narrated Walkthroughs:</span>
            <a
              href="https://youtu.be/-bDLbo8KsNE"
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 text-zinc-300 transition hover:text-white"
            >
              EO 14412 Post-Quantum Triage (1:10) <ArrowUpRight className="h-3.5 w-3.5" />
            </a>
            <a
              href="https://youtu.be/WPMxWlPf52k"
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 text-zinc-300 transition hover:text-white"
            >
              Grafana Labs Dashboard #26317 (0:42) <ArrowUpRight className="h-3.5 w-3.5" />
            </a>
            <a
              href="https://youtu.be/7baBbC7aqzY"
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 text-zinc-300 transition hover:text-white"
            >
              Karon Cloud &amp; Enterprise (AWS · GCP · GKE · Azure · 2:22) <ArrowUpRight className="h-3.5 w-3.5" />
            </a>
            <a
              href="https://youtu.be/W09u85rXL6I"
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 text-zinc-300 transition hover:text-white"
            >
              Backends, Brokers &amp; Shadow AI in 71ms (1:54) <ArrowUpRight className="h-3.5 w-3.5" />
            </a>
          </div>
        </section>
      </main>

      <SiteFooter
        onGoHome={onGoHome}
        onOpenPlatform={onOpenPlatform}
        onOpenPricing={onOpenPricing}
        onOpenInsights={onOpenInsights}
        onOpenDocs={onOpenDocs}
        onLaunchDemo={onLaunchDemo}
      />
    </div>
  );
}
