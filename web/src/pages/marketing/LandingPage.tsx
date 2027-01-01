import { useState } from 'react';
import { ArrowRight, ArrowUpRight, Check, Copy, Play } from 'lucide-react';
import type { OverviewResponse } from '../../lib';
import { INSIGHT_ARTICLES } from '../../data/insights';
import { IS_STATIC_SITE, withBase } from '../../lib';
import { SiteHeader } from '../../components/ui';
import { SiteFooter } from '../../components/ui';

interface Props {
  overview: OverviewResponse | null;
  onLaunchDemo: (initialTab?: string) => void;
  onOpenPlatform?: () => void;
  onOpenPricing?: () => void;
  onOpenInsights?: (slug?: string) => void;
  onOpenDocs?: (slug?: string) => void;
  onGoHome?: () => void;
}

const YOUTUBE_CHANNEL_VIDEOS_URL = 'https://www.youtube.com/@karon-sh/videos';
const CLOUD_SIGNUP_URL = '/cloud?mode=signup';

const WALKTHROUGH_VIDEOS = [
  {
    id: '-bDLbo8KsNE',
    duration: '1:10',
    badge: 'EO 14412 PQC CBOM',
    title: 'EO 14412 Post-Quantum Cryptography Runtime Triage',
    summary:
      'Live TLS 1.3 X25519MLKEM768 vs P-256/Ed25519 curve probing, passive OpenSSH and strongSwan IPsec RFC 5114 DH audits, EC pairing libraries (blst, gnark-crypto, py_ecc), liboqs FFI, and the 5-control usg-pqc-eo14412 pack.',
    url: 'https://youtu.be/-bDLbo8KsNE',
  },
  {
    id: 'WPMxWlPf52k',
    duration: '0:42',
    badge: 'Grafana #26317',
    title: 'Official Grafana Labs Dashboard #26317 (Live Prometheus)',
    summary:
      'Live Prometheus scrape of karon-server /metrics feeding 25 metric families into official Grafana dashboard #26317 for CISA KEVs, attack paths, EOL runtimes, and TLS expiry.',
    url: 'https://youtu.be/WPMxWlPf52k',
  },
  {
    id: '7baBbC7aqzY',
    duration: '2:22',
    badge: 'Cloud & Enterprise',
    title: 'Karon Cloud & Enterprise (AWS · GCP · GKE · Azure)',
    summary:
      'Live multi-cloud inventory across AWS, GKE, and Azure with isolated per-tenant KMS mTLS CAs, Postgres 16 FORCE RLS, and sovereign residency.',
    url: 'https://youtu.be/7baBbC7aqzY',
  },
  {
    id: 'W09u85rXL6I',
    duration: '1:54',
    badge: 'Runtime & Shadow AI',
    title: 'Backends, Brokers & Shadow AI in 71ms',
    summary:
      'Passive /proc inspection across Kafka, RabbitMQ, Elasticsearch, Ollama, and vLLM in 71ms with CycloneDX ML-BOMs and zero workload writes.',
    url: 'https://youtu.be/W09u85rXL6I',
  },
];

const EXTERNAL_DEEP_DIVES = [
  {
    tag: 'Post-Quantum · EO 14412',
    title: 'Auditing production for the Dec 30 NSA, CISA, and NIST post-quantum advisory (EO 14412)',
    summary:
      'How Karon probes live TLS 1.3 curves (X25519MLKEM768 vs P-256/Ed25519), audits OpenSSH, strongSwan IPsec RFC 5114 DH, and nginx DH primes, and detects blst, gnark-crypto, py_ecc, and liboqs FFI.',
    url: 'https://karon.hashnode.dev/auditing-production-for-the-dec-30-nsa-cisa-nist-post-quantum-advisory-eo-14412',
  },
  {
    tag: 'Linux Kernel · Landlock LSM',
    title: 'Self-confining a zero-CGO Go security agent with Linux Landlock LSM',
    summary:
      'How --landlock=auto|strict calls Linux syscalls 444, 445, and 446 across all Go threads via AllThreadsSyscall so the kernel returns EACCES on sensitive host paths, verified on Landlock ABI v8.',
    url: 'https://karon.hashnode.dev/self-confining-a-zero-cgo-go-security-agent-with-linux-landlock-lsm',
  },
];

const SHOWCASE_VIEWS = [
  {
    id: 'overview',
    label: 'Landscape',
    image: '/showcase/landscape-overview.webp',
    alt: 'Karon landscape overview across 15 live hosts on AWS, GCP, Azure, and IBM Z',
    caption: 'Live capture with zero mock data: 15 hosts, 48 apps, and 21 runtimes across AWS, GKE, Azure, and IBM Z.',
    demoTab: 'overview',
  },
  {
    id: 'attack-paths',
    label: 'Attack Paths',
    image: '/showcase/attack-paths.webp',
    alt: 'Live service-to-datastore TCP attack path graph',
    caption: 'Passive TCP socket correlation traces internet-exposed workloads directly to datastores and queues, ranked by live OpenTelemetry RPS.',
    demoTab: 'map',
  },
  {
    id: 'mainframe',
    label: 'Mainframe & EOL',
    image: '/showcase/mainframe-eol.webp',
    alt: 'Legacy and EOL radar showing IBM z/OS 2.4, CICS, COBOL, and Db2',
    caption: 'IBM z/OS 2.4, compiled s390x COBOL, Windows IIS, and legacy VMs tracked alongside Kubernetes.',
    demoTab: 'legacy',
  },
  {
    id: 'kev',
    label: 'KEV Blast Radius',
    image: '/showcase/kev-blast-radius.webp',
    alt: 'CISA KEV vulnerability blast radius view',
    caption: 'Pinpoints exact hosts, served folders, and in-memory loaded libraries during zero-day triage.',
    demoTab: 'vulnerabilities',
  },
];

const WORKFLOW_TABS = [
  {
    id: 'discover',
    step: '01',
    label: 'Discover',
    heading: 'Inspect what executes, not what sits in Git.',
    body: [
      'A single zero-CGO binary confines itself with Linux Landlock LSM (--landlock=auto|strict, syscalls 444/445/446 via AllThreadsSyscall) so the kernel enforces read-only access and returns EACCES on sensitive host paths.',
      'It reads /proc, listening sockets, served directories, live TLS 1.3 curves (X25519MLKEM768 vs P-256/Ed25519), and SSH/IPsec/nginx crypto configs, while agentless collectors cover AWS, GCP, Azure, VMware vCenter, and IBM z/OSMF.',
    ],
    insightSlug: 'three-cloud-mainframe-verification',
    insightLabel: 'Read the 3-cloud & IBM Z field report',
    snippetTitle: 'karon-agent --once --dry-run --landlock=strict',
    snippet: `host:     prod-payments-01 (rhel 9.8 · landlock ABI v8)
proc:     java 17.0.9  pid=1842  port=8443  dir=/opt/payments
sbom:     142 CycloneDX 1.5/1.6 components (SBOM · ML-BOM · CBOM)
loaded:   log4j-core-2.14.1.jar confirmed in /proc/1842/maps
pqc:      TLS 1.3 P-256 (no X25519MLKEM768) · blst/liboqs scanned
config:   OpenSSH/strongSwan RFC 5114 DH & nginx DH primes audited`,
  },
  {
    id: 'prioritize',
    step: '02',
    label: 'Prioritize',
    heading: 'Cut 500 alerts down to the three that matter.',
    body: [
      'Disk scanners flag unused build artifacts and dead JARs. Karon checks /proc/<pid>/maps to mark packages as CONFIRMED LOADED before ranking blast radius.',
      'Combining memory reachability with CISA KEV, EPSS, live TCP edges, and OpenTelemetry RPS (POST /api/v1/otel/metrics) ranks high-traffic internet-exposed attack paths ahead of idle endpoints, served under <1 ms p99 across 10,000 hosts via PostgreSQL 16 RLS materialized rollups.',
    ],
    insightSlug: 'in-memory-reachability',
    insightLabel: 'How passive /proc/<pid>/maps reachability works',
    snippetTitle: 'GET /api/v1/remediation/impact?limit=3',
    snippet: `#1  log4j-core 2.14.1 -> 2.17.1
    Eliminates 2 CISA KEVs · 3 attack paths broken
    Status: CONFIRMED LOADED · OTel RPS-ranked (POST /api/v1/otel/metrics)

#2  spring-beans 5.3.17 -> 5.3.18
    Eliminates 1 CISA KEV · 1 attack path broken
    Scale:  60.6 µs overview · 0.93 ms apps · 0.74 ms topology (10k hosts)`,
  },
  {
    id: 'prove',
    step: '03',
    label: 'Remediate & Prove',
    heading: 'Hand engineers fixes and auditors signed evidence.',
    body: [
      'Open deterministic GitHub or GitLab Fix PRs, triage zero-days in Slack or MS Teams, and block OpenVEX suppression (HTTP 409) when a KEV is CONFIRMED LOADED in memory.',
      'Export the built-in 5-control usg-pqc-eo14412 pack alongside EU DORA and PCI-DSS 4.0 evidence, push SARIF 2.1.0 to GitHub Code Scanning, sync CycloneDX SBOMs to OWASP Dependency-Track and DefectDojo, embed Backstage Entity Cards, and route tickets to Linear, Jira, Slack, or PagerDuty.',
    ],
    insightSlug: 'dora-pci-runtime-evidence',
    insightLabel: 'Field guide to EU DORA & PCI-DSS 4.0 evidence',
    snippetTitle: 'karon-server · EO 14412 CBOM, bots & integrations',
    snippet: `EO 14412 CBOM:   GET  /api/v1/cbom + 5-control usg-pqc-eo14412 pack
Rollups + HA:    --enable-materialized-rollups (<1 ms p99 @ 10k hosts)
OTel RPS API:    POST /api/v1/otel/metrics (OTLP/HTTP & concise JSON)
Fix PR & SOC:    GitHub/GitLab PRs · Slack/Teams /karon cve (HMAC)
OpenVEX guard:   409 Conflict if CVE is CONFIRMED LOADED
AppSec Exports:  GitHub SARIF 2.1.0 · Dependency-Track · DefectDojo
Ops & Catalog:   Grafana #26317 · Backstage · Linear · Jira · PagerDuty`,
  },
];

const INSTALL_TABS = [
  {
    id: 'linux',
    label: 'Linux / macOS',
    docSlug: 'getting-started',
    cmd: `curl -fsSL https://karon.sh/install.sh | sudo sh
karon-agent --once --dry-run`,
  },
  {
    id: 'k8s',
    label: 'Kubernetes (Helm)',
    docSlug: 'kubernetes',
    cmd: `helm upgrade --install karon oci://ghcr.io/karon-sh/charts/karon \\
  -n karon-system --create-namespace`,
  },
  {
    id: 'docker',
    label: 'Docker',
    docSlug: 'getting-started',
    cmd: `docker run -d --name karon-server -p 8080:8080 \\
  -e KARON_SEED_DEMO=true ghcr.io/karon-sh/karon-server:latest`,
  },
];

export function LandingPage({
  overview,
  onLaunchDemo,
  onOpenPlatform,
  onOpenPricing,
  onOpenInsights,
  onOpenDocs,
  onGoHome,
}: Props) {
  const [showcaseId, setShowcaseId] = useState(SHOWCASE_VIEWS[0].id);
  const [workflowId, setWorkflowId] = useState(WORKFLOW_TABS[0].id);
  const [installId, setInstallId] = useState(INSTALL_TABS[0].id);
  const [copied, setCopied] = useState(false);

  const openPlatform = () => onOpenPlatform?.();
  const openPricing = () => onOpenPricing?.();
  const openInsights = (slug?: string) => onOpenInsights?.(slug);
  const openDocs = (slug?: string) => onOpenDocs?.(slug || 'getting-started');
  const goHome = () => onGoHome?.();

  const activeShowcase = SHOWCASE_VIEWS.find((s) => s.id === showcaseId) || SHOWCASE_VIEWS[0];
  const activeWorkflow = WORKFLOW_TABS.find((w) => w.id === workflowId) || WORKFLOW_TABS[0];
  const activeInstall = INSTALL_TABS.find((t) => t.id === installId) || INSTALL_TABS[0];

  const appVersion = (
    overview?.server_version ||
    (typeof __KARON_VERSION__ !== 'undefined' ? __KARON_VERSION__ : '') ||
    '2.5.0'
  ).replace(/^v/, '');

  const featuredInsights = INSIGHT_ARTICLES.slice(0, 3);

  const handleCopy = () => {
    navigator.clipboard?.writeText(activeInstall.cmd).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    });
  };

  return (
    <div className="min-h-screen bg-[#09090b] text-zinc-100">
      <SiteHeader
        active="home"
        onGoHome={goHome}
        onOpenPlatform={openPlatform}
        onOpenPricing={onOpenPricing ? openPricing : undefined}
        onOpenInsights={openInsights}
        onOpenDocs={openDocs}
        onLaunchDemo={onLaunchDemo}
      />

      <main>
        {/* Hero */}
        <section className="mx-auto max-w-6xl px-6 pb-16 pt-16 sm:pt-24">
          <div className="max-w-3xl">
            <div className="font-mono text-xs text-zinc-400">
              {overview ? (
                <span>
                  Live Demo Active · {overview.total_apps} apps · {overview.total_processes} runtimes ·{' '}
                  {overview.unique_cves} CVEs
                </span>
              ) : (
                <span>Karon v{appVersion} · Apache-2.0 Open Source</span>
              )}
            </div>

            <h1 className="mt-4 text-4xl font-semibold tracking-[-0.03em] text-white sm:text-5xl lg:text-[3.5rem] lg:leading-[1.08]">
              See what is actually running in production.
            </h1>

            <p className="mt-5 max-w-2xl text-base leading-relaxed text-zinc-400 sm:text-lg">
              Read-only runtime discovery confined by Linux Landlock LSM, CycloneDX 1.5/1.6 SBOMs and EO 14412
              Post-Quantum CBOMs, OpenTelemetry RPS-ranked CVE attack paths, and deterministic Fix PR bots across
              Kubernetes, Linux, Windows, cloud PaaS, and IBM Z.
            </p>

            <div className="mt-8 flex flex-wrap items-center gap-3">
              <button
                onClick={() => onLaunchDemo('overview')}
                className="inline-flex items-center gap-2 rounded-md bg-white px-4 py-2.5 text-sm font-medium text-zinc-950 transition hover:bg-zinc-200"
              >
                Launch Interactive Demo <ArrowRight className="h-4 w-4" />
              </button>
              <a
                href={YOUTUBE_CHANNEL_VIDEOS_URL}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-2 rounded-md border border-white/15 bg-white/[0.03] px-4 py-2.5 text-sm font-medium text-zinc-200 transition hover:border-white/25 hover:bg-white/[0.06]"
              >
                <Play className="h-3.5 w-3.5 fill-current" /> Watch Walkthroughs
              </a>
              <a
                href={CLOUD_SIGNUP_URL}
                className="inline-flex items-center gap-1.5 rounded-md border border-white/10 px-3.5 py-2.5 text-sm font-medium text-zinc-300 transition hover:border-white/25 hover:text-white"
              >
                Start Free on Cloud <ArrowRight className="h-3.5 w-3.5" />
              </a>
              <button
                onClick={openPlatform}
                className="inline-flex items-center gap-1.5 px-2.5 py-2 text-sm font-medium text-zinc-400 transition hover:text-white"
              >
                Explore Architecture Diagram <ArrowRight className="h-3.5 w-3.5" />
              </button>
            </div>

            {IS_STATIC_SITE && (
              <p className="mt-4 text-xs text-zinc-500">
                Live demo runs on Render free tier (cold boot ~20s). Self-host locally in one command below.
              </p>
            )}
          </div>

          {/* Live Production Showcase */}
          <div className="mt-14">
            <div className="flex flex-wrap items-center justify-between gap-4 border-b border-white/[0.08]">
              <div className="flex flex-wrap gap-6">
                {SHOWCASE_VIEWS.map((view) => {
                  const active = view.id === activeShowcase.id;
                  return (
                    <button
                      key={view.id}
                      onClick={() => setShowcaseId(view.id)}
                      className={`border-b-2 pb-3 text-[13px] font-medium transition ${
                        active
                          ? 'border-white text-white'
                          : 'border-transparent text-zinc-500 hover:text-zinc-300'
                      }`}
                    >
                      {view.label}
                    </button>
                  );
                })}
              </div>
              <button
                onClick={() => onLaunchDemo(activeShowcase.demoTab)}
                className="hidden items-center gap-1 pb-3 text-xs font-medium text-zinc-400 transition hover:text-white sm:inline-flex"
              >
                Open live view <ArrowUpRight className="h-3.5 w-3.5" />
              </button>
            </div>

            <div className="mt-5 overflow-hidden rounded-xl border border-white/[0.1] bg-[#0d0f14] shadow-2xl shadow-black/60">
              <div className="aspect-[16/10] w-full overflow-hidden bg-[#0a0c10]">
                <img
                  src={withBase(activeShowcase.image)}
                  alt={activeShowcase.alt}
                  className="h-full w-full object-cover object-top"
                />
              </div>
              <div className="flex flex-wrap items-center justify-between gap-3 border-t border-white/[0.08] px-5 py-3 text-xs text-zinc-400">
                <span>{activeShowcase.caption}</span>
                <button
                  onClick={() => openInsights('three-cloud-mainframe-verification')}
                  className="shrink-0 font-medium text-zinc-200 transition hover:text-white"
                >
                  Read field report →
                </button>
              </div>
            </div>
          </div>
        </section>

        {/* Quiet Hairline Fact Strip */}
        <section className="border-y border-white/[0.08] bg-white/[0.015]">
          <div className="mx-auto grid max-w-6xl grid-cols-2 divide-y divide-white/[0.08] px-6 sm:grid-cols-4 sm:divide-x sm:divide-y-0">
            {[
              { value: '8.7 MB', label: 'Zero-CGO static binary · <10 MiB RAM · Linux Landlock ABI v8' },
              { value: '< 1 ms p99', label: '10k hosts / 250k SBOMs · 60.6 µs overview · 0.93 ms apps' },
              { value: 'EO 14412 CBOM', label: 'TLS 1.3 X25519MLKEM768, SSH/IPsec DH, EC pairings & liboqs' },
              { value: '14 MCP tools', label: 'RBAC-scoped read-only · 52,481 fuzz execs / 0 panics' },
            ].map((stat, idx) => (
              <div
                key={stat.value}
                className={`py-7 ${idx > 0 ? 'sm:pl-8' : ''} sm:pr-6`}
              >
                <div className="font-mono text-xl font-semibold tracking-tight text-white">{stat.value}</div>
                <div className="mt-1 text-xs text-zinc-500">{stat.label}</div>
              </div>
            ))}
          </div>
        </section>

        {/* HashiCorp-Style 3-Tab Lifecycle Band */}
        <section className="mx-auto max-w-6xl px-6 py-24">
          <div className="flex flex-wrap items-end justify-between gap-4">
            <div className="max-w-xl">
              <div className="font-mono text-xs uppercase tracking-widest text-zinc-500">Workflow</div>
              <h2 className="mt-2 text-2xl font-semibold tracking-tight text-white sm:text-3xl">
                From live process to verified fix.
              </h2>
            </div>
            <button
              onClick={openPlatform}
              className="inline-flex items-center gap-1.5 text-sm font-medium text-zinc-300 transition hover:text-white"
            >
              Explore Architecture Diagram &amp; Specs <ArrowRight className="h-4 w-4" />
            </button>
          </div>

          <div className="mt-10 grid grid-cols-1 gap-3 sm:grid-cols-3">
            {WORKFLOW_TABS.map((item) => {
              const active = item.id === activeWorkflow.id;
              return (
                <button
                  key={item.id}
                  onClick={() => setWorkflowId(item.id)}
                  className={`rounded-lg border px-4 py-3.5 text-left transition ${
                    active
                      ? 'border-white/25 bg-white/[0.06] text-white'
                      : 'border-white/[0.08] bg-transparent text-zinc-400 hover:border-white/15 hover:text-zinc-200'
                  }`}
                >
                  <span className="font-mono text-[11px] text-zinc-500">{item.step}</span>
                  <div className="mt-1 text-sm font-medium">{item.label}</div>
                </button>
              );
            })}
          </div>

          <div className="mt-8 grid grid-cols-1 items-start gap-10 rounded-xl border border-white/[0.08] bg-white/[0.02] p-7 lg:grid-cols-12 lg:p-10">
            <div className="lg:col-span-6">
              <h3 className="text-xl font-semibold tracking-tight text-white">{activeWorkflow.heading}</h3>
              <div className="mt-4 space-y-3 text-sm leading-relaxed text-zinc-400">
                {activeWorkflow.body.map((p) => (
                  <p key={p}>{p}</p>
                ))}
              </div>
              <button
                onClick={() => openInsights(activeWorkflow.insightSlug)}
                className="mt-6 inline-flex items-center gap-1.5 text-sm font-medium text-white transition hover:text-zinc-300"
              >
                {activeWorkflow.insightLabel} <ArrowRight className="h-4 w-4" />
              </button>
            </div>

            <div className="lg:col-span-6">
              <div className="overflow-hidden rounded-lg border border-white/[0.08] bg-[#0b0d12]">
                <div className="border-b border-white/[0.06] px-4 py-2 font-mono text-[11px] text-zinc-500">
                  {activeWorkflow.snippetTitle}
                </div>
                <pre className="overflow-x-auto p-4 font-mono text-xs leading-relaxed text-zinc-300">
                  {activeWorkflow.snippet}
                </pre>
              </div>
            </div>
          </div>
        </section>

        {/* Live Walkthrough Videos Band */}
        <section className="border-t border-white/[0.08] py-20">
          <div className="mx-auto max-w-6xl px-6">
            <div className="flex flex-wrap items-end justify-between gap-4">
              <div>
                <div className="font-mono text-xs uppercase tracking-widest text-zinc-500">Live Walkthrough Videos</div>
                <h2 className="mt-2 text-2xl font-semibold tracking-tight text-white sm:text-3xl">
                  100% real-telemetry narrated walkthroughs.
                </h2>
              </div>
              <a
                href={YOUTUBE_CHANNEL_VIDEOS_URL}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1.5 text-sm font-medium text-zinc-300 transition hover:text-white"
              >
                All videos on @karon-sh <ArrowUpRight className="h-4 w-4" />
              </a>
            </div>

            <div className="mt-8 grid grid-cols-1 gap-6 md:grid-cols-2">
              {WALKTHROUGH_VIDEOS.map((video) => (
                <a
                  key={video.id}
                  href={video.url}
                  target="_blank"
                  rel="noreferrer"
                  className="group overflow-hidden rounded-xl border border-white/[0.08] bg-[#0d0f14] transition hover:border-white/25"
                >
                  <div className="relative aspect-video w-full overflow-hidden bg-[#0a0c10]">
                    <img
                      src={`https://i.ytimg.com/vi/${video.id}/hqdefault.jpg`}
                      alt={video.title}
                      loading="lazy"
                      className="h-full w-full object-cover opacity-85 transition duration-300 group-hover:scale-[1.02] group-hover:opacity-100"
                    />
                    <div className="absolute inset-0 bg-gradient-to-t from-black/75 via-black/20 to-transparent" />
                    <span className="absolute left-3.5 top-3.5 rounded border border-white/15 bg-black/70 px-2 py-0.5 font-mono text-[11px] text-zinc-200 backdrop-blur-sm">
                      {video.badge}
                    </span>
                    <span className="absolute bottom-3.5 right-3.5 rounded bg-black/80 px-2 py-0.5 font-mono text-[11px] text-zinc-200">
                      {video.duration}
                    </span>
                    <div className="absolute inset-0 flex items-center justify-center">
                      <span className="inline-flex h-12 w-12 items-center justify-center rounded-full border border-white/25 bg-black/70 text-white backdrop-blur-sm transition group-hover:scale-105 group-hover:bg-white group-hover:text-zinc-950">
                        <Play className="ml-0.5 h-5 w-5 fill-current" />
                      </span>
                    </div>
                  </div>
                  <div className="p-5">
                    <h3 className="text-base font-semibold text-white transition group-hover:text-zinc-200">
                      {video.title}
                    </h3>
                    <p className="mt-2 text-xs leading-relaxed text-zinc-400">{video.summary}</p>
                    <span className="mt-4 inline-flex items-center gap-1 text-xs font-medium text-zinc-300 group-hover:text-white">
                      Watch narrated walkthrough <ArrowUpRight className="h-3.5 w-3.5" />
                    </span>
                  </div>
                </a>
              ))}
            </div>
          </div>
        </section>

        {/* Engineering Insights Band */}
        <section className="border-t border-white/[0.08] bg-white/[0.015] py-24">
          <div className="mx-auto max-w-6xl px-6">
            <div className="flex flex-wrap items-end justify-between gap-4">
              <div>
                <div className="font-mono text-xs uppercase tracking-widest text-zinc-500">Insights</div>
                <h2 className="mt-2 text-2xl font-semibold tracking-tight text-white sm:text-3xl">
                  Engineering notes and field reports.
                </h2>
              </div>
              <button
                onClick={() => openInsights()}
                className="inline-flex items-center gap-1.5 text-sm font-medium text-zinc-300 transition hover:text-white"
              >
                All {INSIGHT_ARTICLES.length} articles <ArrowRight className="h-4 w-4" />
              </button>
            </div>

            <div className="mt-10 grid grid-cols-1 gap-6 lg:grid-cols-3">
              {featuredInsights.map((article) => (
                <button
                  key={article.slug}
                  onClick={() => openInsights(article.slug)}
                  className="group flex flex-col justify-between rounded-xl border border-white/[0.08] bg-[#09090b] p-6 text-left transition hover:border-white/20"
                >
                  <div>
                    <div className="flex items-center justify-between font-mono text-[11px] text-zinc-500">
                      <span>{article.category}</span>
                      <span>{article.readTime}</span>
                    </div>
                    <h3 className="mt-3 text-base font-semibold leading-snug text-white transition group-hover:text-zinc-200">
                      {article.title}
                    </h3>
                    <p className="mt-2.5 text-sm leading-relaxed text-zinc-400 line-clamp-3">{article.summary}</p>
                  </div>
                  <span className="mt-6 inline-flex items-center gap-1 text-xs font-medium text-zinc-300 group-hover:text-white">
                    Read article <ArrowRight className="h-3.5 w-3.5 transition group-hover:translate-x-0.5" />
                  </span>
                </button>
              ))}
            </div>

            <div className="mt-6 grid grid-cols-1 gap-6 md:grid-cols-2">
              {EXTERNAL_DEEP_DIVES.map((post) => (
                <a
                  key={post.url}
                  href={post.url}
                  target="_blank"
                  rel="noreferrer"
                  className="group flex flex-col justify-between rounded-xl border border-white/[0.1] bg-[#0b0d12] p-6 text-left transition hover:border-white/25"
                >
                  <div>
                    <div className="flex items-center justify-between font-mono text-[11px] text-emerald-400">
                      <span>{post.tag}</span>
                      <span className="text-zinc-500">Hashnode Deep Dive</span>
                    </div>
                    <h3 className="mt-2.5 text-base font-semibold leading-snug text-white transition group-hover:text-zinc-200">
                      {post.title}
                    </h3>
                    <p className="mt-2 text-xs leading-relaxed text-zinc-400">{post.summary}</p>
                  </div>
                  <span className="mt-5 inline-flex items-center gap-1 text-xs font-medium text-zinc-300 group-hover:text-white">
                    Read deep dive on Hashnode <ArrowUpRight className="h-3.5 w-3.5" />
                  </span>
                </a>
              ))}
            </div>
          </div>
        </section>

        {/* Minimal Quick Start + Compact Editions */}
        <section className="border-t border-white/[0.08] py-24">
          <div className="mx-auto max-w-6xl px-6">
            <div className="grid grid-cols-1 gap-14 lg:grid-cols-12">
              {/* Quick Start */}
              <div className="lg:col-span-6">
                <div className="font-mono text-xs uppercase tracking-widest text-zinc-500">Quick Start</div>
                <h2 className="mt-2 text-2xl font-semibold tracking-tight text-white">
                  Run read-only in 60 seconds.
                </h2>
                <p className="mt-2 text-sm text-zinc-400">
                  Test locally with zero writes and zero network egress, or roll out across a cluster with Helm.
                </p>

                <div className="mt-6 overflow-hidden rounded-lg border border-white/[0.1] bg-[#0b0d12]">
                  <div className="flex items-center justify-between border-b border-white/[0.08] px-3 py-2">
                    <div className="flex gap-1">
                      {INSTALL_TABS.map((t) => (
                        <button
                          key={t.id}
                          onClick={() => setInstallId(t.id)}
                          className={`rounded px-2.5 py-1 text-xs font-medium transition ${
                            installId === t.id
                              ? 'bg-white/10 text-white'
                              : 'text-zinc-500 hover:text-zinc-300'
                          }`}
                        >
                          {t.label}
                        </button>
                      ))}
                    </div>
                    <button
                      onClick={handleCopy}
                      className="inline-flex items-center gap-1 rounded px-2 py-1 text-xs text-zinc-400 transition hover:bg-white/5 hover:text-white"
                    >
                      {copied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                      {copied ? 'Copied' : 'Copy'}
                    </button>
                  </div>
                  <pre className="overflow-x-auto p-4 font-mono text-xs leading-relaxed text-zinc-200">
                    {activeInstall.cmd}
                  </pre>
                </div>

                <div className="mt-4 flex flex-wrap items-center gap-x-5 gap-y-2 text-xs">
                  <button
                    onClick={() => openDocs(activeInstall.docSlug)}
                    className="inline-flex items-center gap-1 font-medium text-zinc-300 transition hover:text-white"
                  >
                    Browse all 11 deployment guides <ArrowRight className="h-3.5 w-3.5" />
                  </button>
                  <a
                    href="https://artifacthub.io/packages/helm/karon/karon"
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-1 font-medium text-zinc-400 transition hover:text-white"
                  >
                    Artifact Hub Helm Chart <ArrowUpRight className="h-3.5 w-3.5" />
                  </a>
                  <a
                    href="https://grafana.com/grafana/dashboards/26317"
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-1 font-medium text-zinc-400 transition hover:text-white"
                  >
                    Grafana Dashboard #26317 <ArrowUpRight className="h-3.5 w-3.5" />
                  </a>
                </div>

                <p className="mt-4 text-xs leading-relaxed text-zinc-500">
                  Integrates natively with GitHub Code Scanning (SARIF 2.1.0), OWASP Dependency-Track, OWASP DefectDojo,
                  Backstage Entity Cards, Linear, Jira, Slack, and PagerDuty.
                </p>
              </div>

              {/* Compact Editions */}
              <div id="editions" className="lg:col-span-6">
                <div className="flex items-center justify-between gap-3">
                  <div className="font-mono text-xs uppercase tracking-widest text-zinc-500">Editions &amp; Cloud</div>
                  {onOpenPricing && (
                    <button
                      onClick={openPricing}
                      className="inline-flex items-center gap-1 text-xs font-medium text-zinc-300 transition hover:text-white"
                    >
                      Compare plans &amp; security <ArrowRight className="h-3.5 w-3.5" />
                    </button>
                  )}
                </div>
                <h2 className="mt-2 text-2xl font-semibold tracking-tight text-white">
                  Apache-2.0 core. Zero-ops Cloud &amp; Enterprise.
                </h2>
                <p className="mt-2 text-sm text-zinc-400">
                  Self-host the complete discovery and SBOM engine forever, or offload control-plane operations. Dead K8s pods (&gt;2h) are excluded ($0).
                </p>

                <div className="mt-6 divide-y divide-white/[0.08] rounded-lg border border-white/[0.08]">
                  {[
                    {
                      name: 'Community',
                      tag: 'Apache-2.0 · $0 Forever',
                      desc: 'Full self-hosted Landlock-confined agent, EO 14412 PQC CBOM & compliance pack, 10k-host <1 ms rollups, OTel RPS attack paths, Fix PR & SOC bots, SARIF/DTrack/DefectDojo/Backstage exports, and 14 read-only MCP tools.',
                      actionLabel: 'Install docs',
                      onClick: () => openDocs('getting-started'),
                    },
                    {
                      name: 'Karon Cloud Free',
                      tag: 'Managed SaaS · $0 / 10 Active Hosts',
                      desc: 'Zero-ops workspace, isolated per-tenant KMS mTLS CA, zero-standing-access /admin, and 7-day drift history.',
                      actionLabel: 'Start free',
                      href: CLOUD_SIGNUP_URL,
                    },
                    {
                      name: 'Karon Cloud Pro',
                      tag: '$49/mo (50 hosts) + $1/extra host',
                      desc: '100 hosts = $99/mo. 90-day drift history, dead K8s pods >2h excluded ($0), 10% overage grace, and Slack/Jira/DX.',
                      actionLabel: 'Start Pro',
                      href: CLOUD_SIGNUP_URL,
                    },
                    {
                      name: 'Enterprise',
                      tag: 'EU/UK & US Cloud · or Air-Gapped',
                      desc: 'Okta/Entra SSO + SCIM 2.0, Owner Break-Glass (<1s revoke), 1-7yr S3 WORM Vault & GDPR Art. 17(3)(b) certs.',
                      actionLabel: 'Security & plans',
                      onClick: onOpenPricing ? openPricing : undefined,
                      href: 'https://github.com/karon-sh/karon/blob/main/docs/EXECUTIVE_BRIEF.md',
                    },
                  ].map((tier) => {
                    const isExternal = Boolean(tier.href && tier.href.startsWith('http'));
                    return (
                      <div key={tier.name} className="flex items-start justify-between gap-4 p-4">
                        <div>
                          <div className="flex flex-wrap items-center gap-2.5">
                            <span className="text-sm font-semibold text-white">{tier.name}</span>
                            <span className="font-mono text-[11px] text-zinc-500">{tier.tag}</span>
                          </div>
                          <p className="mt-1 text-xs leading-relaxed text-zinc-400">{tier.desc}</p>
                        </div>
                        {tier.onClick ? (
                          <button
                            onClick={tier.onClick}
                            className="shrink-0 text-xs font-medium text-zinc-300 transition hover:text-white"
                          >
                            {tier.actionLabel} →
                          </button>
                        ) : (
                          <a
                            href={tier.href}
                            target={isExternal ? '_blank' : undefined}
                            rel={isExternal ? 'noreferrer' : undefined}
                            className="shrink-0 text-xs font-medium text-zinc-300 transition hover:text-white"
                          >
                            {tier.actionLabel} →
                          </a>
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>
            </div>
          </div>
        </section>
      </main>

      <SiteFooter
        onGoHome={goHome}
        onOpenPlatform={openPlatform}
        onOpenPricing={onOpenPricing ? openPricing : undefined}
        onOpenInsights={openInsights}
        onOpenDocs={openDocs}
        onLaunchDemo={onLaunchDemo}
      />
    </div>
  );
}
