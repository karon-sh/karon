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

const FEATURED_VIDEOS = [
  {
    id: '-bDLbo8KsNE',
    duration: '1:10',
    badge: 'EO 14412 PQC CBOM',
    title: 'EO 14412 Post-Quantum Cryptography Runtime Triage',
    summary: 'Live TLS 1.3 curve probing, SSH/IPsec DH audits, and the usg-pqc-eo14412 pack.',
    url: 'https://youtu.be/-bDLbo8KsNE',
  },
  {
    id: 'WPMxWlPf52k',
    duration: '0:42',
    badge: 'Grafana #26317',
    title: 'Official Grafana Labs Dashboard #26317 (Live Prometheus)',
    summary: '25 live Prometheus metric families tracking KEVs, attack paths, EOL runtimes, and TLS expiry.',
    url: 'https://youtu.be/WPMxWlPf52k',
  },
];

const EXTERNAL_DEEP_DIVES = [
  {
    tag: 'EO 14412 · Hashnode',
    title: 'Auditing production for the Dec 30 NSA, CISA, and NIST post-quantum advisory (EO 14412)',
    url: 'https://karon.hashnode.dev/auditing-production-for-the-dec-30-nsa-cisa-nist-post-quantum-advisory-eo-14412',
  },
  {
    tag: 'Landlock · Hashnode',
    title: 'Self-confining a zero-CGO Go security agent with Linux Landlock LSM',
    url: 'https://karon.hashnode.dev/self-confining-a-zero-cgo-go-security-agent-with-linux-landlock-lsm',
  },
];

const FEATURED_REPORT_SLUGS = ['three-cloud-mainframe-verification', 'in-memory-reachability'] as const;

const SHOWCASE_VIEWS = [
  {
    id: 'overview',
    label: 'Landscape',
    image: '/showcase/landscape-overview.webp',
    alt: 'Karon overview across 15 live hosts on AWS, GCP, Azure, and IBM Z',
    caption: 'Zero mocks: 15 live hosts across AWS, GKE, Azure, and IBM Z.',
    demoTab: 'overview',
  },
  {
    id: 'attack-paths',
    label: 'Attack Paths',
    image: '/showcase/attack-paths.webp',
    alt: 'Live service-to-datastore TCP attack path graph',
    caption: 'Passive TCP socket correlation from exposed services to datastores, ranked by RPS.',
    demoTab: 'map',
  },
  {
    id: 'mainframe',
    label: 'Mainframe & EOL',
    image: '/showcase/mainframe-eol.webp',
    alt: 'Legacy and EOL radar showing IBM z/OS 2.4, CICS, COBOL, and Db2',
    caption: 'IBM z/OS 2.4, compiled s390x COBOL, and Windows IIS tracked beside Kubernetes.',
    demoTab: 'legacy',
  },
  {
    id: 'kev',
    label: 'KEV Blast Radius',
    image: '/showcase/kev-blast-radius.webp',
    alt: 'CISA KEV vulnerability blast radius view',
    caption: 'Exact hosts, served folders, and in-memory loaded libraries during zero-day triage.',
    demoTab: 'vulnerabilities',
  },
];

const WORKFLOW_TABS = [
  {
    id: 'discover',
    step: '01',
    label: 'Discover',
    heading: 'Inspect what executes, not what sits in Git.',
    body: 'One read-only binary confines itself with Linux Landlock and inspects /proc, listening sockets, and live TLS 1.3 curves. Agentless collectors cover AWS, GCP, Azure, VMware, and IBM z/OS.',
    insightSlug: 'three-cloud-mainframe-verification',
    insightLabel: 'Read 3-cloud & IBM Z report',
    snippetTitle: 'karon-agent --once --dry-run --landlock=strict',
    snippet: `host:    prod-payments-01 (rhel 9.8 · landlock ABI v8)
proc:    java 17.0.9  pid=1842  port=8443  dir=/opt/payments
sbom:    142 CycloneDX 1.6 components (SBOM · ML-BOM · CBOM)
loaded:  log4j-core-2.14.1.jar confirmed in /proc/1842/maps
pqc:     TLS 1.3 P-256 (no X25519MLKEM768) · SSH/IPsec DH audited`,
  },
  {
    id: 'prioritize',
    step: '02',
    label: 'Prioritize',
    heading: 'Cut 500 alerts down to the three that matter.',
    body: 'Disk scanners flag dead JARs and unused build artifacts. Karon reads /proc/<pid>/maps to confirm loaded packages, then ranks CISA KEVs by live TCP exposure and OpenTelemetry RPS.',
    insightSlug: 'in-memory-reachability',
    insightLabel: 'How /proc/<pid>/maps reachability works',
    snippetTitle: 'GET /api/v1/remediation/impact?limit=2',
    snippet: `#1  log4j-core 2.14.1 -> 2.17.1
    2 CISA KEVs · 3 attack paths · CONFIRMED LOADED (OTel RPS)
#2  spring-beans 5.3.17 -> 5.3.18
    1 CISA KEV  · 1 attack path  · CONFIRMED LOADED
p99: 60.6 µs overview · 0.93 ms apps · 0.74 ms topology (10k hosts)`,
  },
  {
    id: 'prove',
    step: '03',
    label: 'Remediate & Prove',
    heading: 'Hand engineers fixes and auditors signed evidence.',
    body: 'Open GitHub or GitLab Fix PRs, triage in Slack or Teams, and block OpenVEX suppression when a KEV is loaded in memory. Export EO 14412, DORA, and PCI-DSS packs.',
    insightSlug: 'dora-pci-runtime-evidence',
    insightLabel: 'EU DORA & PCI-DSS 4.0 field guide',
    snippetTitle: 'karon-server · EO 14412 CBOM, Fix PRs & exports',
    snippet: `CBOM & Packs:   GET /api/v1/cbom · usg-pqc-eo14412 · DORA · PCI-DSS
Fix PR & Bots:  GitHub/GitLab PRs · Slack/Teams /karon cve
OpenVEX guard:  409 Conflict if CVE is CONFIRMED LOADED
AppSec Exports: GitHub SARIF 2.1.0 · Dependency-Track · DefectDojo
Ops & Catalog:  Grafana #26317 · Backstage · Linear · Jira · PagerDuty`,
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

const FACT_STRIP = [
  { value: '8.7 MB', label: 'Zero-CGO static binary (<10 MiB RAM)' },
  { value: '< 1 ms p99', label: 'At 10,000 live hosts' },
  { value: 'Read-only', label: 'Confined by Linux Landlock' },
  { value: 'Apache-2.0', label: 'Zero telemetry, 14 MCP tools' },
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

  const featuredReports = FEATURED_REPORT_SLUGS.map((slug) =>
    INSIGHT_ARTICLES.find((article) => article.slug === slug)
  ).filter((article): article is (typeof INSIGHT_ARTICLES)[number] => Boolean(article));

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
        <section className="mx-auto max-w-6xl px-6 pb-14 pt-16 sm:pt-20">
          <div className="max-w-3xl">
            <div className="font-mono text-xs text-zinc-400">
              {overview ? (
                <span>
                  Live Demo Active · {overview.total_apps} apps · {overview.total_processes} runtimes ·{' '}
                  {overview.unique_cves} CVEs
                </span>
              ) : (
                <span>Karon v{appVersion} · Apache-2.0</span>
              )}
            </div>

            <h1 className="mt-4 text-4xl font-semibold tracking-[-0.03em] text-white sm:text-5xl lg:text-[3.5rem] lg:leading-[1.08]">
              See what is actually running in production.
            </h1>

            <p className="mt-4 max-w-2xl text-base leading-relaxed text-zinc-400 sm:text-lg">
              A single read-only Go binary that maps live runtimes, loaded CVEs, and post-quantum TLS across your
              fleet.
            </p>

            <div className="mt-7 flex flex-wrap items-center gap-3">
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
              <button
                onClick={openPlatform}
                className="inline-flex items-center gap-1.5 px-2.5 py-2 text-sm font-medium text-zinc-400 transition hover:text-white"
              >
                Explore Architecture <ArrowRight className="h-3.5 w-3.5" />
              </button>
            </div>

            {IS_STATIC_SITE && (
              <p className="mt-3 text-xs text-zinc-500">
                Live demo runs on Render free tier (~20s cold boot). Self-host locally below.
              </p>
            )}
          </div>

          {/* Live Production Showcase */}
          <div className="mt-12">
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

        {/* Quiet Fact Strip */}
        <section className="border-y border-white/[0.08] bg-white/[0.015]">
          <div className="mx-auto grid max-w-6xl grid-cols-2 divide-y divide-white/[0.08] px-6 sm:grid-cols-4 sm:divide-x sm:divide-y-0">
            {FACT_STRIP.map((stat, idx) => (
              <div key={stat.value} className={`py-6 ${idx > 0 ? 'sm:pl-8' : ''} sm:pr-6`}>
                <div className="font-mono text-xl font-semibold tracking-tight text-white">{stat.value}</div>
                <div className="mt-1 text-xs text-zinc-500">{stat.label}</div>
              </div>
            ))}
          </div>
        </section>

        {/* Workflow 3-Tab Band */}
        <section className="mx-auto max-w-6xl px-6 py-20">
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
              Architecture &amp; Specs <ArrowRight className="h-4 w-4" />
            </button>
          </div>

          <div className="mt-8 grid grid-cols-1 gap-3 sm:grid-cols-3">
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

          <div className="mt-6 grid grid-cols-1 items-start gap-8 rounded-xl border border-white/[0.08] bg-white/[0.02] p-6 lg:grid-cols-12 lg:p-8">
            <div className="lg:col-span-5">
              <h3 className="text-xl font-semibold tracking-tight text-white">{activeWorkflow.heading}</h3>
              <p className="mt-3 text-sm leading-relaxed text-zinc-400">{activeWorkflow.body}</p>
              <button
                onClick={() => openInsights(activeWorkflow.insightSlug)}
                className="mt-5 inline-flex items-center gap-1.5 text-sm font-medium text-white transition hover:text-zinc-300"
              >
                {activeWorkflow.insightLabel} <ArrowRight className="h-4 w-4" />
              </button>
            </div>

            <div className="lg:col-span-7">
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

        {/* See It Live & Read More */}
        <section className="border-t border-white/[0.08] bg-white/[0.015] py-20">
          <div className="mx-auto max-w-6xl px-6">
            <div className="flex flex-wrap items-end justify-between gap-4">
              <div>
                <div className="font-mono text-xs uppercase tracking-widest text-zinc-500">See It Live</div>
                <h2 className="mt-2 text-2xl font-semibold tracking-tight text-white sm:text-3xl">
                  Walkthroughs &amp; deep dives.
                </h2>
              </div>
              <a
                href={YOUTUBE_CHANNEL_VIDEOS_URL}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1.5 text-sm font-medium text-zinc-300 transition hover:text-white"
              >
                All 13 videos on @karon-sh <ArrowUpRight className="h-4 w-4" />
              </a>
            </div>

            <div className="mt-8 grid grid-cols-1 gap-6 md:grid-cols-2">
              {FEATURED_VIDEOS.map((video) => (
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
                  <div className="p-4">
                    <h3 className="text-sm font-semibold text-white transition group-hover:text-zinc-200">
                      {video.title}
                    </h3>
                    <p className="mt-1 text-xs leading-relaxed text-zinc-400">{video.summary}</p>
                  </div>
                </a>
              ))}
            </div>

            <div className="mt-10">
              <div className="flex items-center justify-between gap-4">
                <div className="font-mono text-xs uppercase tracking-widest text-zinc-500">
                  Engineering Deep Dives
                </div>
                <button
                  onClick={() => openInsights()}
                  className="inline-flex items-center gap-1.5 text-xs font-medium text-zinc-300 transition hover:text-white"
                >
                  All {INSIGHT_ARTICLES.length} articles <ArrowRight className="h-3.5 w-3.5" />
                </button>
              </div>

              <div className="mt-3 divide-y divide-white/[0.08] rounded-xl border border-white/[0.08] bg-[#0b0d12]">
                {EXTERNAL_DEEP_DIVES.map((post) => (
                  <a
                    key={post.url}
                    href={post.url}
                    target="_blank"
                    rel="noreferrer"
                    className="group flex flex-col gap-1.5 px-4 py-3.5 transition hover:bg-white/[0.03] sm:flex-row sm:items-center sm:justify-between sm:gap-4"
                  >
                    <div className="flex min-w-0 flex-col gap-1 sm:flex-row sm:items-center sm:gap-3">
                      <span className="shrink-0 font-mono text-[11px] text-emerald-400">{post.tag}</span>
                      <span className="truncate text-sm font-medium text-zinc-200 transition group-hover:text-white">
                        {post.title}
                      </span>
                    </div>
                    <span className="inline-flex shrink-0 items-center gap-1 text-xs font-medium text-zinc-400 transition group-hover:text-white">
                      Read <ArrowUpRight className="h-3.5 w-3.5" />
                    </span>
                  </a>
                ))}

                {featuredReports.map((article) => (
                  <button
                    key={article.slug}
                    onClick={() => openInsights(article.slug)}
                    className="group flex w-full flex-col gap-1.5 px-4 py-3.5 text-left transition hover:bg-white/[0.03] sm:flex-row sm:items-center sm:justify-between sm:gap-4"
                  >
                    <div className="flex min-w-0 flex-col gap-1 sm:flex-row sm:items-center sm:gap-3">
                      <span className="shrink-0 font-mono text-[11px] text-zinc-500">{article.category}</span>
                      <span className="truncate text-sm font-medium text-zinc-200 transition group-hover:text-white">
                        {article.title}
                      </span>
                    </div>
                    <span className="inline-flex shrink-0 items-center gap-1 text-xs font-medium text-zinc-400 transition group-hover:text-white">
                      Read <ArrowRight className="h-3.5 w-3.5" />
                    </span>
                  </button>
                ))}
              </div>
            </div>
          </div>
        </section>

        {/* Quick Start + Compact Editions */}
        <section className="border-t border-white/[0.08] py-20">
          <div className="mx-auto max-w-6xl px-6">
            <div className="grid grid-cols-1 gap-12 lg:grid-cols-12">
              {/* Quick Start */}
              <div className="lg:col-span-6">
                <div className="font-mono text-xs uppercase tracking-widest text-zinc-500">Quick Start</div>
                <h2 className="mt-2 text-2xl font-semibold tracking-tight text-white">
                  Run read-only in 60 seconds.
                </h2>
                <p className="mt-2 text-sm text-zinc-400">
                  Test locally with zero writes, or deploy cluster-wide with Helm.
                </p>

                <div className="mt-5 overflow-hidden rounded-lg border border-white/[0.1] bg-[#0b0d12]">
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
                    Docs <ArrowRight className="h-3.5 w-3.5" />
                  </button>
                  <a
                    href="https://artifacthub.io/packages/helm/karon/karon"
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-1 font-medium text-zinc-400 transition hover:text-white"
                  >
                    Artifact Hub <ArrowUpRight className="h-3.5 w-3.5" />
                  </a>
                  <a
                    href="https://grafana.com/grafana/dashboards/26317"
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-1 font-medium text-zinc-400 transition hover:text-white"
                  >
                    Grafana #26317 <ArrowUpRight className="h-3.5 w-3.5" />
                  </a>
                </div>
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
                      Compare plans <ArrowRight className="h-3.5 w-3.5" />
                    </button>
                  )}
                </div>
                <h2 className="mt-2 text-2xl font-semibold tracking-tight text-white">
                  Apache-2.0 core. Zero-ops Cloud &amp; Enterprise.
                </h2>
                <p className="mt-2 text-sm text-zinc-400">
                  Self-host forever, or use managed Cloud. Dead K8s pods (&gt;2h) are free.
                </p>

                <div className="mt-5 divide-y divide-white/[0.08] rounded-lg border border-white/[0.08]">
                  {[
                    {
                      name: 'Community',
                      tag: 'Apache-2.0 · $0 Forever',
                      desc: 'Full self-hosted Landlock agent, PQC CBOM, attack paths, Fix PRs, and 14 MCP tools.',
                      actionLabel: 'Install docs',
                      onClick: () => openDocs('getting-started'),
                    },
                    {
                      name: 'Karon Cloud Free',
                      tag: 'Managed SaaS · $0 / 10 Active Hosts',
                      desc: 'Zero-ops workspace with per-tenant KMS mTLS CA and 7-day drift history.',
                      actionLabel: 'Start free',
                      href: CLOUD_SIGNUP_URL,
                    },
                    {
                      name: 'Karon Cloud Pro',
                      tag: '$49/mo (50 hosts) + $1/extra host',
                      desc: '100 hosts = $99/mo. 90-day drift, 10% overage grace, and Slack/Jira alerts.',
                      actionLabel: 'Start Pro',
                      href: CLOUD_SIGNUP_URL,
                    },
                    {
                      name: 'Enterprise',
                      tag: 'EU/UK & US Cloud · or Air-Gapped',
                      desc: 'Okta/Entra SSO + SCIM, Owner Break-Glass, S3 WORM Vault, and GDPR Art. 17 certs.',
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
