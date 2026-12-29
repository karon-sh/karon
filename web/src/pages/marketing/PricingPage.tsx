import { useState } from 'react';
import { ArrowRight, ArrowUpRight, Check, Lock, ShieldCheck, Globe, Database } from 'lucide-react';
import { SiteHeader } from '../../components/ui';
import { SiteFooter } from '../../components/ui';

interface Props {
  version: string;
  onGoHome: () => void;
  onOpenPlatform: () => void;
  onOpenPricing: () => void;
  onOpenInsights: (slug?: string) => void;
  onOpenDocs: (slug?: string) => void;
  onLaunchDemo: (tab?: string) => void;
}

const GITHUB_URL = 'https://github.com/karon-sh/karon';
const CLOUD_EARLY_ACCESS_URL = 'https://github.com/karon-sh/karon/discussions';

interface PricingTier {
  id: string;
  name: string;
  badge: string;
  price: string;
  cadence: string;
  summary: string;
  featured?: boolean;
  ctaLabel: string;
  ctaHref?: string;
  ctaAction?: 'docs' | 'demo';
  highlights: string[];
}

const TIERS: PricingTier[] = [
  {
    id: 'community',
    name: 'Community',
    badge: 'Apache-2.0 · Self-Hosted',
    price: '$0',
    cadence: 'forever · unlimited hosts',
    summary: 'The complete open-source discovery engine, SBOM generator, and CVE console — self-hosted on your own infrastructure.',
    ctaLabel: 'Deploy in 60s',
    ctaAction: 'docs',
    highlights: [
      'Full zero-CGO agent (Linux, K8s, Windows, AIX, IBM Z)',
      'CycloneDX 1.5 SBOM & AI ML-BOM + /proc/<pid>/maps reachability',
      'OSV.dev, Anchore Grype, CISA KEV, EPSS & endoflife.date',
      'SQLite or PostgreSQL 16 HA, Mend Renovate & read-only MCP',
      'EU DORA, PCI-DSS 4.0, ISO 27001 & NIS2 compliance views',
    ],
  },
  {
    id: 'cloud-free',
    name: 'Karon Cloud Free',
    badge: 'Managed SaaS · Starter',
    price: '$0',
    cadence: 'up to 10 active hosts / mo',
    summary: 'Zero-ops multi-tenant SaaS workspace to map your first production cluster or staging fleet in minutes.',
    ctaLabel: 'Request Early Access',
    ctaHref: CLOUD_EARLY_ACCESS_URL,
    highlights: [
      'Up to 10 active hosts, VMs, or cloud serverless/PaaS targets',
      'Dedicated isolated per-tenant mTLS Intermediate CA (ECDSA P-256)',
      '1-click Linux, Docker, Windows & Helm onboarding commands',
      '7-day live drift & SBOM change history',
      'Shared real-time CVE / CISA KEV / EPSS intelligence cache',
    ],
  },
  {
    id: 'cloud-pro',
    name: 'Karon Cloud Pro',
    badge: 'Managed SaaS · Most Popular',
    price: '$49',
    cadence: '/ mo (50 hosts) + $1 / extra host',
    summary: 'Hosting-cost-aligned pricing that scales gracefully — 100 hosts is $99/mo, and terminated pods never inflate your bill.',
    featured: true,
    ctaLabel: 'Join Pro Early Access',
    ctaHref: CLOUD_EARLY_ACCESS_URL,
    highlights: [
      'Includes 50 active hosts, then $1 / extra active host / mo',
      'Dead K8s/Docker pods (>2h unseen) excluded ($0)',
      '10% soft overage grace + 14-day non-destructive billing grace',
      '90-day drift history, SBOM diffing & Blast-Radius Top-3 Fixes',
      'Slack, Teams, Jira, PagerDuty, ServiceNow & DX connectors',
    ],
  },
  {
    id: 'enterprise',
    name: 'Enterprise',
    badge: 'Cloud or Air-Gapped Self-Hosted',
    price: 'Custom',
    cadence: 'annual contract · SLA & DPA',
    summary: 'Sovereign data residency, immutable compliance vaults, and zero-phone-home offline licensing for regulated enterprises.',
    ctaLabel: 'Read Executive Brief',
    ctaHref: `${GITHUB_URL}/blob/main/docs/EXECUTIVE_BRIEF.md`,
    highlights: [
      'Self-serve Okta, Microsoft Entra ID & Google OIDC / SAML 2.0 + SCIM 2.0',
      'Sovereign EU/UK (London) or US (Virginia) data-residency shards',
      '1–7yr S3 Object Lock (WORM) Evidence Vault + Auditor Share Links',
      'Hybrid Air-Gapped Enclave Federation (PCI CDE & Mainframe DMZ)',
      'Customer SIEM streaming (Splunk HEC, Datadog, Sentinel) & offline Ed25519 license',
    ],
  },
];

const SECURITY_PILLARS = [
  {
    icon: ShieldCheck,
    title: 'Zero Source Code or Secrets Leave Hosts',
    body: 'karon-agent runs strictly read-only (<10 MiB RAM), never writes to target workloads, and scrubs CLI tokens/passwords on-host before JSON leaves your network.',
  },
  {
    icon: Database,
    title: 'PostgreSQL 16 FORCE ROW LEVEL SECURITY',
    body: 'Every Karon Cloud query runs as a restricted NOBYPASSRLS role inside a transaction scoped with SET LOCAL app.current_tenant — isolating tenants at the database engine level.',
  },
  {
    icon: Lock,
    title: 'Isolated Per-Tenant mTLS PKI + AWS KMS',
    body: 'Every workspace gets its own AWS KMS envelope-encrypted ECDSA P-256 Intermediate CA (OU=tenant:<slug>), preventing cross-tenant ingestion even if a credential leaks.',
  },
  {
    icon: Globe,
    title: 'Sovereign Residency & WORM Evidence Vault',
    body: 'Pin workspaces to EU/UK (eu-west-2) or US (us-east-1) shards with strict 421 cross-region rejection, and seal DORA/PCI-DSS evidence into S3 Object Lock (COMPLIANCE mode).',
  },
];

const COMPARISON_ROWS: Array<{
  feature: string;
  community: string;
  free: string;
  pro: string;
  enterprise: string;
}> = [
  { feature: 'Deployment model', community: 'Self-hosted', free: 'Karon Cloud', pro: 'Karon Cloud', enterprise: 'Cloud or Air-Gapped' },
  { feature: 'Runtime, K8s, PaaS & Mainframe discovery', community: 'Full', free: 'Full', pro: 'Full', enterprise: 'Full' },
  { feature: 'In-memory /proc/<pid>/maps reachability', community: 'Included', free: 'Included', pro: 'Included', enterprise: 'Included' },
  { feature: 'Active hosts / workloads', community: 'Unlimited', free: 'Up to 10', pro: '50 incl. + $1/extra host', enterprise: 'Custom volume' },
  { feature: 'Dead K8s / Docker pods (>2h unseen)', community: 'Auto-pruned', free: '$0 (excluded)', pro: '$0 (excluded)', enterprise: '$0 (excluded)' },
  { feature: 'Drift & SBOM history retention', community: 'Configurable', free: '7 days', pro: '90 days', enterprise: '365 days + 7yr WORM' },
  { feature: 'Dedicated per-tenant mTLS Intermediate CA', community: 'Single CA', free: 'Included', pro: 'Included', enterprise: 'AWS KMS-backed' },
  { feature: 'Okta / Entra OIDC & SAML 2.0 + SCIM 2.0', community: 'OIDC config', free: '—', pro: 'Workspace RBAC', enterprise: 'Self-serve UI + SCIM' },
  { feature: 'EU/UK & US regional data residency shards', community: 'Your infra', free: 'EU or US', pro: 'EU or US', enterprise: 'Contractual + 421 lock' },
  { feature: 'S3 Object Lock WORM Vault & Auditor Links', community: '—', free: '—', pro: '—', enterprise: '1–7yr COMPLIANCE' },
  { feature: 'Hybrid Air-Gapped Enclave Federation', community: 'CLI / API', free: '—', pro: '—', enterprise: 'Managed Hub + HMAC UI' },
  { feature: 'Customer SIEM streaming (Splunk/Datadog/Sentinel)', community: 'Local JSONL', free: '—', pro: 'Webhooks', enterprise: 'Managed per-tenant sinks' },
  { feature: 'Offline Ed25519 self-hosted license (zero phone-home)', community: 'Apache-2.0', free: '—', pro: '—', enterprise: 'Included' },
];

const FAQS = [
  {
    q: 'Do Kubernetes autoscaling spikes or short-lived pods inflate my bill?',
    a: 'No. Karon Cloud excludes terminated Kubernetes and Docker pods unseen for more than 2 hours ($0 billable) and meters daily active hosts transparently right inside your /cloud workspace.',
  },
  {
    q: 'Will Karon Cloud ever drop security alerts if I cross my host quota or a card fails?',
    a: 'Never silently. Every paid plan includes a 10% soft overage buffer and a 14-day non-destructive payment grace period so CISA KEV and TLS expiry alerts keep flowing while admins resolve billing.',
  },
  {
    q: 'Is Karon Cloud a fork of the open-source engine?',
    a: 'No — zero forks. Karon Cloud embeds the exact Apache-2.0 karon-server engine directly as a Go module, so you can start on Karon Cloud and migrate to self-hosted OSS (or vice versa) with zero schema lock-in.',
  },
  {
    q: 'How does Enterprise licensing work for air-gapped banks or mainframe DMZs?',
    a: 'Self-hosted Enterprise ships as a static zero-CGO binary verified via an offline Ed25519-signed license key (KARON_LICENSE_KEY) with zero phone-home telemetry, plus optional HMAC-signed enclave rollups to Karon Cloud.',
  },
];

export function PricingPage({
  version,
  onGoHome,
  onOpenPlatform,
  onOpenPricing,
  onOpenInsights,
  onOpenDocs,
  onLaunchDemo,
}: Props) {
  const [fleetHosts, setFleetHosts] = useState(100);
  const fleetPresets = [10, 50, 100, 250, 500, 1000];
  const estimatedLabel =
    fleetHosts <= 10
      ? '$0 / mo (Cloud Free)'
      : fleetHosts >= 1000
        ? 'Custom annual (Enterprise)'
        : `$${49 + Math.max(0, fleetHosts - 50)} / mo (Cloud Pro)`;

  return (
    <div className="min-h-screen bg-[#09090b] text-zinc-100">
      <SiteHeader
        active="pricing"
        onGoHome={onGoHome}
        onOpenPlatform={onOpenPlatform}
        onOpenPricing={onOpenPricing}
        onOpenInsights={onOpenInsights}
        onOpenDocs={onOpenDocs}
        onLaunchDemo={onLaunchDemo}
      />

      <main>
        {/* Hero */}
        <section className="mx-auto max-w-6xl px-6 pb-14 pt-16 sm:pt-20">
          <div className="max-w-3xl">
            <div className="font-mono text-xs uppercase tracking-widest text-zinc-500">
              Pricing &amp; Editions · Karon v{version}
            </div>
            <h1 className="mt-3 text-3xl font-semibold tracking-[-0.03em] text-white sm:text-5xl sm:leading-[1.08]">
              Transparent pricing built for real production fleets.
            </h1>
            <p className="mt-4 max-w-2xl text-base leading-relaxed text-zinc-400">
              Run the complete Apache-2.0 engine self-hosted forever, or use Karon Cloud for zero-ops multi-tenant
              workspaces, isolated per-tenant mTLS CAs, and sovereign EU/UK or US data residency.
            </p>
            <div className="mt-6 flex flex-wrap items-center gap-3 font-mono text-xs text-zinc-400">
              <span className="rounded-full border border-emerald-500/25 bg-emerald-500/10 px-3 py-1 text-emerald-300">
                Dead K8s/Docker pods (&gt;2h) = $0
              </span>
              <span className="rounded-full border border-white/10 bg-white/[0.03] px-3 py-1">
                Zero OSS forks
              </span>
              <span className="rounded-full border border-white/10 bg-white/[0.03] px-3 py-1">
                EU/UK &amp; US sovereign shards
              </span>
            </div>
          </div>

          {/* 4-Tier Grid */}
          <div className="mt-12 grid grid-cols-1 gap-5 md:grid-cols-2 lg:grid-cols-4">
            {TIERS.map((tier) => (
              <div
                key={tier.id}
                className={`flex flex-col justify-between rounded-xl border p-6 ${
                  tier.featured
                    ? 'border-white/30 bg-white/[0.045] shadow-xl shadow-black/40'
                    : 'border-white/[0.08] bg-white/[0.015]'
                }`}
              >
                <div>
                  <div className="font-mono text-[11px] text-zinc-400">{tier.badge}</div>
                  <h2 className="mt-2 text-lg font-semibold text-white">{tier.name}</h2>
                  <div className="mt-4 flex items-baseline gap-2">
                    <span className="font-mono text-3xl font-semibold tracking-tight text-white">{tier.price}</span>
                    <span className="text-xs text-zinc-500">{tier.cadence}</span>
                  </div>
                  <p className="mt-3 text-xs leading-relaxed text-zinc-400">{tier.summary}</p>

                  <ul className="mt-6 space-y-2.5 border-t border-white/[0.08] pt-5 text-xs leading-relaxed text-zinc-300">
                    {tier.highlights.map((h) => (
                      <li key={h} className="flex items-start gap-2">
                        <Check className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
                        <span>{h}</span>
                      </li>
                    ))}
                  </ul>
                </div>

                <div className="mt-7 pt-2">
                  {tier.ctaAction === 'docs' ? (
                    <button
                      onClick={() => onOpenDocs('getting-started')}
                      className="inline-flex w-full items-center justify-center gap-1.5 rounded-md border border-white/15 bg-white/[0.04] px-3.5 py-2 text-xs font-medium text-white transition hover:bg-white/[0.1]"
                    >
                      {tier.ctaLabel} <ArrowRight className="h-3.5 w-3.5" />
                    </button>
                  ) : (
                    <a
                      href={tier.ctaHref}
                      target="_blank"
                      rel="noreferrer"
                      className={`inline-flex w-full items-center justify-center gap-1.5 rounded-md px-3.5 py-2 text-xs font-medium transition ${
                        tier.featured
                          ? 'bg-white text-zinc-950 hover:bg-zinc-200'
                          : 'border border-white/15 bg-white/[0.04] text-white hover:bg-white/[0.1]'
                      }`}
                    >
                      {tier.ctaLabel} <ArrowUpRight className="h-3.5 w-3.5" />
                    </a>
                  )}
                </div>
              </div>
            ))}
          </div>

          {/* Interactive Fleet Cost Estimator */}
          <div className="mt-8 rounded-xl border border-white/[0.08] bg-white/[0.02] p-6">
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div>
                <div className="font-mono text-[11px] uppercase tracking-widest text-zinc-500">
                  Cost-Aligned Estimator
                </div>
                <h3 className="mt-1 text-base font-semibold text-white">
                  What does your actual fleet cost on Karon Cloud?
                </h3>
                <p className="mt-1 text-xs text-zinc-400">
                  Anchored to Multi-AZ hosting cost + fair margin. Terminated K8s/Docker pods unseen &gt;2h are excluded ($0).
                </p>
              </div>
              <div className="text-right">
                <div className="font-mono text-2xl font-semibold text-white">{estimatedLabel}</div>
                <div className="mt-0.5 font-mono text-[11px] text-zinc-500">
                  {fleetHosts >= 1000
                    ? '1,000+ active hosts · Dedicated Enterprise SLA & SSO/SCIM'
                    : `${fleetHosts} active hosts${fleetHosts > 50 ? ` ($49 base + ${fleetHosts - 50} × $1)` : ''}`}
                </div>
              </div>
            </div>

            <div className="mt-5 flex flex-wrap items-center gap-2">
              {fleetPresets.map((n) => (
                <button
                  key={n}
                  onClick={() => setFleetHosts(n)}
                  className={`rounded-md border px-3 py-1.5 font-mono text-xs transition ${
                    fleetHosts === n
                      ? 'border-white bg-white text-zinc-950 font-semibold'
                      : 'border-white/10 bg-white/[0.02] text-zinc-400 hover:border-white/25 hover:text-white'
                  }`}
                >
                  {n >= 1000 ? '1,000+ hosts' : `${n} hosts`}
                </button>
              ))}
            </div>
          </div>
        </section>

        {/* Cloud Security & Trust Architecture */}
        <section id="trust" className="border-y border-white/[0.08] bg-white/[0.015] py-20">
          <div className="mx-auto max-w-6xl px-6">
            <div className="flex flex-wrap items-end justify-between gap-4">
              <div className="max-w-2xl">
                <div className="font-mono text-xs uppercase tracking-widest text-zinc-500">
                  Security &amp; Trust Architecture
                </div>
                <h2 className="mt-2 text-2xl font-semibold tracking-tight text-white sm:text-3xl">
                  Designed for regulated CISOs and procurement review.
                </h2>
              </div>
              <button
                onClick={onOpenPlatform}
                className="inline-flex items-center gap-1.5 text-sm font-medium text-zinc-300 transition hover:text-white"
              >
                Full technical architecture <ArrowRight className="h-4 w-4" />
              </button>
            </div>

            <div className="mt-10 grid grid-cols-1 gap-5 sm:grid-cols-2">
              {SECURITY_PILLARS.map((item) => {
                const Icon = item.icon;
                return (
                  <div
                    key={item.title}
                    className="rounded-xl border border-white/[0.08] bg-[#09090b] p-6"
                  >
                    <div className="inline-flex h-8 w-8 items-center justify-center rounded-md border border-white/10 bg-white/[0.03] text-zinc-200">
                      <Icon className="h-4 w-4" />
                    </div>
                    <h3 className="mt-4 text-base font-semibold text-white">{item.title}</h3>
                    <p className="mt-2 text-sm leading-relaxed text-zinc-400">{item.body}</p>
                  </div>
                );
              })}
            </div>
          </div>
        </section>

        {/* Feature Comparison Matrix */}
        <section className="mx-auto max-w-6xl px-6 py-20">
          <div className="font-mono text-xs uppercase tracking-widest text-zinc-500">Comparison</div>
          <h2 className="mt-2 text-2xl font-semibold tracking-tight text-white">
            Compare editions side by side.
          </h2>

          <div className="mt-8 overflow-x-auto rounded-xl border border-white/[0.08]">
            <table className="w-full min-w-[680px] border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-white/[0.08] bg-white/[0.02] font-mono text-[11px] uppercase tracking-wider text-zinc-400">
                  <th className="px-4 py-3.5">Capability</th>
                  <th className="px-4 py-3.5">Community (OSS)</th>
                  <th className="px-4 py-3.5">Cloud Free</th>
                  <th className="px-4 py-3.5 text-white">Cloud Pro</th>
                  <th className="px-4 py-3.5">Enterprise</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.06]">
                {COMPARISON_ROWS.map((row) => (
                  <tr key={row.feature} className="hover:bg-white/[0.015]">
                    <td className="px-4 py-3 font-medium text-zinc-200">{row.feature}</td>
                    <td className="px-4 py-3 text-zinc-400">{row.community}</td>
                    <td className="px-4 py-3 text-zinc-400">{row.free}</td>
                    <td className="px-4 py-3 font-medium text-white">{row.pro}</td>
                    <td className="px-4 py-3 text-zinc-300">{row.enterprise}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        {/* FAQ */}
        <section className="border-t border-white/[0.08] bg-white/[0.015] py-20">
          <div className="mx-auto max-w-6xl px-6">
            <div className="font-mono text-xs uppercase tracking-widest text-zinc-500">FAQ</div>
            <h2 className="mt-2 text-2xl font-semibold tracking-tight text-white">
              Billing, isolation, and deployment answers.
            </h2>

            <div className="mt-8 grid grid-cols-1 gap-6 md:grid-cols-2">
              {FAQS.map((item) => (
                <div key={item.q} className="rounded-xl border border-white/[0.08] bg-[#09090b] p-6">
                  <h3 className="text-sm font-semibold text-white">{item.q}</h3>
                  <p className="mt-2 text-xs leading-relaxed text-zinc-400">{item.a}</p>
                </div>
              ))}
            </div>

            <div className="mt-12 flex flex-wrap items-center justify-between gap-4 rounded-xl border border-white/[0.1] bg-[#09090b] p-7">
              <div>
                <h3 className="text-base font-semibold text-white">Want to test Karon on a real fleet today?</h3>
                <p className="mt-1 text-xs text-zinc-400">
                  Explore the live 3-cloud demo without login, or join Karon Cloud Early Access as a design partner.
                </p>
              </div>
              <div className="flex flex-wrap gap-3">
                <button
                  onClick={() => onLaunchDemo('overview')}
                  className="inline-flex items-center gap-1.5 rounded-md bg-white px-4 py-2 text-xs font-medium text-zinc-950 transition hover:bg-zinc-200"
                >
                  Launch Live Demo <ArrowRight className="h-3.5 w-3.5" />
                </button>
                <a
                  href={CLOUD_EARLY_ACCESS_URL}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1.5 rounded-md border border-white/15 bg-white/[0.03] px-4 py-2 text-xs font-medium text-zinc-200 transition hover:bg-white/[0.08]"
                >
                  Join Karon Cloud Early Access <ArrowUpRight className="h-3.5 w-3.5" />
                </a>
              </div>
            </div>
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
