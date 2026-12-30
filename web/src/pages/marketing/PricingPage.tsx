import { useState } from 'react';
import {
  ArrowRight,
  ArrowUpRight,
  Check,
  Database,
  Globe,
  KeyRound,
  Lock,
  Play,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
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
const CLOUD_SIGNUP_URL = '/cloud?mode=signup';
const YOUTUBE_CHANNEL_VIDEOS_URL = 'https://www.youtube.com/@karon-sh/videos';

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
    summary: 'The complete open-source discovery engine, SBOM/CBOM generator, and AI remediation console — self-hosted on your own infrastructure.',
    ctaLabel: 'Deploy in 60s',
    ctaAction: 'docs',
    highlights: [
      'Full 8.7 MB zero-CGO agent (<10 MiB RAM · Linux, K8s, IIS, AIX, IBM Z)',
      '10k-Host Materialized Rollups & PgBouncer HA (<1 ms p99 at 250k SBOMs)',
      'OpenTelemetry RPS attack-path correlation (OTLP/HTTP) + /proc/<pid>/maps reachability',
      'CycloneDX 1.5/1.6 SBOM, AI ML-BOM & Post-Quantum CBOM',
      'Deterministic GitHub/GitLab Fix PR Bot, Slack/Teams SOC Bot & Fail-Closed OpenVEX',
      'OSV.dev, Anchore Grype, CISA KEV, EPSS, 14 read-only MCP tools & BYO-LLM / Ollama',
      'Deep read-only IIS/sshd/systemd hardening, Remediation Campaigns & DORA/PCI-DSS 4.0',
    ],
  },
  {
    id: 'cloud-free',
    name: 'Karon Cloud Free',
    badge: 'Managed SaaS · Starter',
    price: '$0',
    cadence: 'up to 10 active hosts / mo',
    summary: 'Zero-ops multi-tenant SaaS workspace to map your first production cluster or staging fleet in minutes.',
    ctaLabel: 'Start Free Workspace',
    ctaHref: CLOUD_SIGNUP_URL,
    highlights: [
      'Up to 10 active hosts, VMs, or cloud serverless/PaaS targets',
      'Dedicated isolated per-tenant KMS mTLS Intermediate CA (ECDSA P-256)',
      'Zero-standing-access /admin (karon_operator_ro NOBYPASSRLS)',
      '7-day live drift & SBOM change history + 1-click onboarding commands',
      'Real-time OSV.dev, Grype, CISA KEV & EPSS intelligence cache',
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
    ctaLabel: 'Start Pro Workspace',
    ctaHref: CLOUD_SIGNUP_URL,
    highlights: [
      'Includes 50 active hosts, then $1 / extra active host / mo',
      'Dead K8s/Docker pods (>2h unseen) excluded ($0) + 10% overage grace',
      '90-day drift history, SBOM diffs & closed-loop Remediation Campaigns',
      'Owner-minted 15–60m Break-Glass support (<1s Revoke kill switch)',
      'Fix PR Bot, Slack/Teams SOC Bot, Jira, PagerDuty, ServiceNow & DX',
    ],
  },
  {
    id: 'enterprise',
    name: 'Enterprise',
    badge: 'Cloud or Air-Gapped Self-Hosted',
    price: 'Custom',
    cadence: 'annual contract · SLA & DPA',
    summary: 'Sovereign data residency, zero-standing-access dual audit, immutable WORM vaults, and zero-phone-home offline licensing.',
    ctaLabel: 'Read Executive Brief',
    ctaHref: `${GITHUB_URL}/blob/main/docs/EXECUTIVE_BRIEF.md`,
    highlights: [
      'Self-serve Okta, Microsoft Entra ID & Google OIDC / SAML 2.0 + SCIM 2.0',
      'Sovereign EU/UK (London) or US (Virginia) shards + hybrid air-gapped enclaves',
      '1–7yr S3 Object Lock (COMPLIANCE) WORM Vault + Auditor Share Links',
      'Two-step GDPR Art. 17 erasure + Art. 17(3)(b) SHA-256 Legal-Hold Certificates',
      'Fail-closed dual-audit SIEM streaming (Splunk, Datadog, Sentinel) & Ed25519 offline license',
    ],
  },
];

const SECURITY_PILLARS = [
  {
    icon: ShieldCheck,
    title: 'Zero Source Code or Secrets Leave Hosts',
    body: 'karon-agent is an 8.7 MB static zero-CGO binary (<10 MiB RAM), runs strictly read-only, and scrubs CLI tokens/passwords on-host (52,481 fuzz execs / 0 panics) before JSON leaves your network.',
  },
  {
    icon: Database,
    title: 'PostgreSQL 16 FORCE ROW LEVEL SECURITY',
    body: 'Every Karon Cloud query runs as a restricted NOBYPASSRLS role inside a transaction scoped with SET LOCAL app.current_tenant — continuously verified across all 17 tenant tables via live verify_rls_posture() checks.',
  },
  {
    icon: ShieldAlert,
    title: 'Zero Standing Operator Access (/admin)',
    body: 'Platform operators connect through an isolated karon_operator_ro role (NOBYPASSRLS, default_transaction_read_only=on) explicitly denied SELECT on all 17 tenant inventory tables and all 9 secret/hash columns.',
  },
  {
    icon: KeyRound,
    title: 'Owner-Consented Break-Glass (<1s Kill Switch)',
    body: 'Support access requires an Owner-minted 15–60m read-only grant (krn_sup_...) with a <1s instant Revoke kill switch and fail-closed dual audit logging to both our SHA-256 hash-chained operator log and your tenant SIEM.',
  },
  {
    icon: Lock,
    title: 'Isolated Per-Tenant mTLS PKI + AWS KMS',
    body: 'Every workspace gets its own AWS KMS envelope-encrypted ECDSA P-256 Intermediate CA (OU=tenant:<slug>), preventing cross-tenant ingestion even if a credential leaks.',
  },
  {
    icon: Globe,
    title: 'Sovereign Residency & GDPR Art. 17 WORM Vault',
    body: 'Pin workspaces to EU/UK (eu-west-2) or US (us-east-1) shards with 421 cross-region rejection. Two-step GDPR Art. 17 erasure purges tenant data & KMS keys and issues S3 Object Lock COMPLIANCE Art. 17(3)(b) SHA-256 Legal-Hold Certificates.',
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
  { feature: '10k-Host Materialized Rollups & PgBouncer HA (<1 ms p99)', community: 'Included', free: 'Included', pro: 'Included', enterprise: 'Included' },
  { feature: 'OpenTelemetry RPS Attack-Path Correlation (OTLP/HTTP)', community: 'Included', free: 'Included', pro: 'Included', enterprise: 'Included' },
  { feature: 'CycloneDX 1.6 Post-Quantum CBOM & Quantum Score', community: 'Included', free: 'Included', pro: 'Included', enterprise: 'Included' },
  { feature: 'Deterministic Fix PR Bot, Slack/Teams SOC Bot & OpenVEX (409 guard)', community: 'Included', free: 'Included', pro: 'Included', enterprise: 'Included' },
  { feature: 'Read-Only MCP Server (14 RBAC-scoped tools) + BYO-LLM / Ollama', community: 'Included', free: 'Included', pro: 'Included', enterprise: 'Included' },
  { feature: 'Deep read-only hardening (IIS + sshd/systemd) & Campaigns', community: 'Included', free: 'Included', pro: 'Included', enterprise: 'Included' },
  { feature: 'Active hosts / workloads', community: 'Unlimited', free: 'Up to 10', pro: '50 incl. + $1/extra host', enterprise: 'Custom volume' },
  { feature: 'Dead K8s / Docker pods (>2h unseen)', community: 'Auto-pruned', free: '$0 (excluded)', pro: '$0 (excluded)', enterprise: '$0 (excluded)' },
  { feature: 'Drift & SBOM history retention', community: 'Configurable', free: '7 days', pro: '90 days', enterprise: '365 days + 7yr WORM' },
  { feature: 'Dedicated per-tenant mTLS Intermediate CA', community: 'Single CA', free: 'Included', pro: 'Included', enterprise: 'AWS KMS-backed' },
  { feature: 'Zero Standing Operator Access (karon_operator_ro) & <1s Break-Glass', community: 'Self-managed', free: 'Included', pro: 'Included', enterprise: 'Included + Dual SIEM' },
  { feature: 'Two-Step GDPR Art. 17 Erasure & Art. 17(3)(b) Legal-Hold Certs', community: 'Self-managed', free: 'Self-serve purge', pro: 'Self-serve purge', enterprise: 'WORM SHA-256 Cert' },
  { feature: 'Okta / Entra OIDC & SAML 2.0 + SCIM 2.0', community: 'OIDC config', free: '—', pro: 'Workspace RBAC', enterprise: 'Self-serve UI + SCIM' },
  { feature: 'EU/UK & US regional data residency shards', community: 'Your infra', free: 'EU or US', pro: 'EU or US', enterprise: 'Contractual + 421 lock' },
  { feature: 'S3 Object Lock WORM Vault & Auditor Links', community: '—', free: '—', pro: '—', enterprise: '1–7yr COMPLIANCE' },
  { feature: 'Hybrid Air-Gapped Enclave Federation', community: 'CLI / API', free: '—', pro: '—', enterprise: 'Managed Hub + HMAC UI' },
  { feature: 'Customer SIEM streaming (Splunk/Datadog/Sentinel)', community: 'Local JSONL', free: '—', pro: 'Webhooks', enterprise: 'Managed per-tenant sinks' },
  { feature: 'Offline Ed25519 self-hosted license (zero phone-home)', community: 'Apache-2.0', free: '—', pro: '—', enterprise: 'Included' },
];

const FAQS = [
  {
    q: 'Can Karon staff view our live production SBOMs or vulnerabilities on Karon Cloud?',
    a: 'No. Karon Cloud enforces Zero Standing Access at the PostgreSQL 16 engine layer: our /admin pool connects as karon_operator_ro (NOBYPASSRLS) with SELECT revoked on all 17 tenant inventory tables and 9 secret/hash columns. To inspect a workspace, a Tenant Owner must mint a 15–60 minute read-only Break-Glass grant (krn_sup_...), which writes fail-closed dual audit logs to your SIEM and terminates in <1s when revoked.',
  },
  {
    q: 'How does GDPR Art. 17 erasure work if evidence is sealed in S3 Object Lock WORM?',
    a: 'Two-step tenant erasure (requiring fresh MFA <5m and exact slug confirmation) revokes sessions, destroys per-tenant KMS CA private keys and secrets, and purges all 17 RLS-scoped inventory tables. Active S3 Object Lock COMPLIANCE archives remain strictly as anonymized Art. 17(3)(b) legal-retention tombstones with a downloadable SHA-256 Legal-Hold Certificate.',
  },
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
                      target={tier.ctaHref?.startsWith('http') ? '_blank' : undefined}
                      rel={tier.ctaHref?.startsWith('http') ? 'noreferrer' : undefined}
                      className={`inline-flex w-full items-center justify-center gap-1.5 rounded-md px-3.5 py-2 text-xs font-medium transition ${
                        tier.featured
                          ? 'bg-white text-zinc-950 hover:bg-zinc-200'
                          : 'border border-white/15 bg-white/[0.04] text-white hover:bg-white/[0.1]'
                      }`}
                    >
                      {tier.ctaLabel}{' '}
                      {tier.ctaHref?.startsWith('http') ? (
                        <ArrowUpRight className="h-3.5 w-3.5" />
                      ) : (
                        <ArrowRight className="h-3.5 w-3.5" />
                      )}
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

            <div className="mt-10 grid grid-cols-1 gap-5 sm:grid-cols-2 lg:grid-cols-3">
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
                  Create a free Karon Cloud workspace in 60 seconds, explore the live 3-cloud demo without login, or watch narrated walkthroughs.
                </p>
              </div>
              <div className="flex flex-wrap gap-3">
                <a
                  href={CLOUD_SIGNUP_URL}
                  className="inline-flex items-center gap-1.5 rounded-md bg-white px-4 py-2 text-xs font-medium text-zinc-950 transition hover:bg-zinc-200"
                >
                  Create Free Cloud Workspace <ArrowRight className="h-3.5 w-3.5" />
                </a>
                <button
                  onClick={() => onLaunchDemo('overview')}
                  className="inline-flex items-center gap-1.5 rounded-md border border-white/15 bg-white/[0.03] px-4 py-2 text-xs font-medium text-zinc-200 transition hover:bg-white/[0.08]"
                >
                  Launch Live Demo <ArrowRight className="h-3.5 w-3.5" />
                </button>
                <a
                  href={YOUTUBE_CHANNEL_VIDEOS_URL}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1.5 rounded-md border border-white/10 px-4 py-2 text-xs font-medium text-zinc-300 transition hover:border-white/25 hover:text-white"
                >
                  <Play className="h-3 w-3 fill-current" /> Watch Walkthroughs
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
