import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Code2,
  Copy,
  Download,
  FileCheck2,
  FileText,
  Lock,
  Sparkles,
  XCircle,
} from 'lucide-react';
import { api } from '../api';
import type {
  BotStatusResponse,
  ComplianceDraftNotesResponse,
  ComplianceFrameworkInfo,
  ComplianceReport,
  TLSCertView,
} from '../types';
import { CertStatusBadge, QuantumStatusBadge } from './Badges';

const SHORT_LABELS: Record<string, string> = {
  dora: 'EU DORA',
  'pci-dss': 'PCI-DSS 4.0',
  iso27001: 'ISO 27001:2022',
  nis2: 'EU NIS2',
  soc2: 'SOC 2 Type II',
  'fca-pra': 'UK FCA / PRA',
  'eu-ai-act': 'EU AI Act',
};

const FALLBACK_FRAMEWORKS: ComplianceFrameworkInfo[] = [
  {
    id: 'dora',
    title: 'EU DORA — Digital Operational Resilience Act (ICT Risk & Legacy Governance)',
    source: 'builtin',
    description:
      'Continuous ICT asset identification, shadow IT mapping, EOL risk governance, CycloneDX SBOMs, CISA KEVs, and TLS hygiene.',
    control_count: 6,
  },
  {
    id: 'pci-dss',
    title: 'PCI-DSS v4.0 — Software Inventory, SBOM & Vulnerability Controls',
    source: 'builtin',
    description:
      'System component inventory (Req. 2.4), SBOM tracking (Req. 6.3.2), CISA KEV/Critical CVE SLAs (Req. 6.3.3), EOL (Req. 6.2), and TLS (Req. 4.2.1).',
    control_count: 6,
  },
  {
    id: 'iso27001',
    title: 'ISO/IEC 27001:2022 — Asset Inventory & Technical Vulnerability Management',
    source: 'builtin',
    description:
      'Live ICT asset inventory & ownership (A.5.9), SBOM/KEV/EOL vulnerability lifecycle (A.8.8), and cryptographic key hygiene (A.8.24).',
    control_count: 6,
  },
  {
    id: 'nis2',
    title: 'EU NIS2 Directive — Supply-Chain Security & Vulnerability Handling',
    source: 'builtin',
    description:
      'ICT risk visibility, supply-chain SBOM tracking, rapid KEV handling, legacy elimination, cyber hygiene, and encryption controls (Art. 21).',
    control_count: 6,
  },
  {
    id: 'soc2',
    title: 'SOC 2 Type II — Trust Services Criteria (Security & Availability)',
    source: 'builtin',
    description:
      'CC6.1 logical access & runtime hardening, CC6.6 encryption/TLS & crypto hygiene, CC7.1 vulnerability & KEV management, CC8.1 change/provenance governance, A1.2 EOL & availability.',
    control_count: 5,
  },
  {
    id: 'fca-pra',
    title: 'UK FCA / PRA Operational Resilience (PS21/3 & SS1/21)',
    source: 'builtin',
    description:
      'Important Business Service mapping & ownership, third-party supply-chain SBOM transparency, legacy/EOL obsolescence, cyber resilience/KEV exposure, and cryptographic continuity.',
    control_count: 5,
  },
  {
    id: 'eu-ai-act',
    title: 'EU AI Act (Regulation (EU) 2024/1689) — AI Inventory, Security & Governance',
    source: 'builtin',
    description:
      'Art. 11/53 AI system & ML-BOM inventory, Art. 15 AI cybersecurity & exposed MCP/inference controls, Shadow AI SDK governance, Tier-1 data-to-AI protection, and unsafe pickle model prevention.',
    control_count: 5,
  },
];

const FALLBACK_STARTER_YAML = `# Karon Custom Compliance Pack (pass via --compliance-file or KARON_COMPLIANCE_FILE)
frameworks:
  - id: internal-security-baseline
    title: Internal Production Security & AI Governance Baseline
    description: Custom organizational control pack combining live SBOM, crypto hygiene, and declarative predicates.
    controls:
      - id: BASE-01
        article: Sec. 1.1
        title: Zero Actively Exploited CISA KEV Vulnerabilities
        metric_check: kev_zero

      - id: BASE-02
        article: Sec. 2.1
        title: Production Java Workloads Must Run Java 17+
        fail_threshold: 1
        match:
          environment: prod
          runtime: java
          runtime_version_lt: "17"

      - id: BASE-03
        article: Sec. 3.1
        title: Zero Weak Classical Cryptography (RSA < 2048, SHA-1, TLS 1.0/1.1)
        metric_check: weak_crypto_zero
`;

function frameworkButtonLabel(fw: ComplianceFrameworkInfo): string {
  return SHORT_LABELS[fw.id] || fw.title || fw.id;
}

export function CompliancePage() {
  const [frameworks, setFrameworks] = useState<ComplianceFrameworkInfo[]>(FALLBACK_FRAMEWORKS);
  const [starterYaml, setStarterYaml] = useState<string>(FALLBACK_STARTER_YAML);
  const [framework, setFramework] = useState('dora');
  const [report, setReport] = useState<ComplianceReport | null>(null);
  const [certs, setCerts] = useState<TLSCertView[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [yamlDrawerOpen, setYamlDrawerOpen] = useState(false);
  const [copiedYaml, setCopiedYaml] = useState(false);
  const [botStatus, setBotStatus] = useState<BotStatusResponse | null>(null);
  const [draftNotes, setDraftNotes] = useState<ComplianceDraftNotesResponse | null>(null);
  const [draftNotesLoading, setDraftNotesLoading] = useState(false);
  const [draftNotesError, setDraftNotesError] = useState('');
  const [copiedNotes, setCopiedNotes] = useState(false);

  useEffect(() => {
    let cancelled = false;
    api
      .getBotStatus()
      .then((res) => {
        if (!cancelled && res && typeof res === 'object' && 'pr_bot_enabled' in res) {
          setBotStatus(res);
        }
      })
      .catch(() => {
        if (!cancelled) setBotStatus(null);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    let cancelled = false;
    api
      .listComplianceFrameworks()
      .then((res) => {
        if (cancelled) return;
        if (Array.isArray(res?.frameworks) && res.frameworks.length > 0) {
          setFrameworks(res.frameworks);
        }
        if (res?.starter_yaml && res.starter_yaml.trim()) {
          setStarterYaml(res.starter_yaml);
        }
      })
      .catch(() => {
        // Gracefully retain built-in fallback list on older servers or offline mocks
      });
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError('');
    setDraftNotes(null);
    setDraftNotesError('');
    Promise.all([api.getCompliance(framework), api.listCertificates()])
      .then(([rep, certList]) => {
        if (cancelled) return;
        setReport(rep);
        setCerts(Array.isArray(certList) ? certList : []);
        setError('');
      })
      .catch((e) => {
        if (cancelled) return;
        setReport(null);
        setError(String(e));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [framework]);

  const handleLoadDraftNotes = async () => {
    setDraftNotesLoading(true);
    setDraftNotesError('');
    try {
      const res = await api.getComplianceDraftNotes(framework, Boolean(botStatus?.llm_enabled));
      setDraftNotes(res);
    } catch (e) {
      setDraftNotesError(String(e));
    } finally {
      setDraftNotesLoading(false);
    }
  };

  const formatDraftNotesMarkdown = (dn: ComplianceDraftNotesResponse): string => {
    const lines: string[] = [
      `# Compliance Gap Remediation Notes — ${dn.title || dn.framework}`,
      `> ${dn.watermark || 'DRAFT — Generated from verified live Karon telemetry. Human review required before submission.'}`,
      '',
      `- **Score:** ${dn.score_percent}% (${dn.failed_controls} FAIL, ${dn.warn_controls} WARN)`,
      `- **Generated:** ${dn.generated_at}`,
      '',
    ];
    if (dn.llm_enriched && dn.ai_narrative_draft) {
      lines.push('## AI Narrative Draft (BYO-LLM — Human Review Required)', '', dn.ai_narrative_draft, '');
    }
    for (const note of dn.notes || []) {
      lines.push(`### [${note.status}] ${note.control_id} (${note.article}) — ${note.title}`);
      lines.push(`- **Verified Metric:** ${note.verified_metric}`);
      if ((note.affected_apps || []).length > 0) {
        lines.push(`- **Affected Apps:** ${(note.affected_apps || []).join(', ')}`);
      }
      if ((note.recommended_actions || []).length > 0) {
        lines.push('- **Recommended Actions:**');
        for (const act of note.recommended_actions || []) {
          lines.push(`  - ${act}`);
        }
      }
      lines.push('', note.deterministic_note, '');
    }
    return lines.join('\n');
  };

  const copyAllNotesMarkdown = () => {
    if (!draftNotes) return;
    navigator.clipboard?.writeText(formatDraftNotesMarkdown(draftNotes));
    setCopiedNotes(true);
    setTimeout(() => setCopiedNotes(false), 1800);
  };

  const downloadFile = (filename: string, content: string, mime: string) => {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  const copyYaml = () => {
    navigator.clipboard?.writeText(starterYaml);
    setCopiedYaml(true);
    setTimeout(() => setCopiedYaml(false), 1800);
  };

  const activeFwMeta = frameworks.find((f) => f.id === framework);
  const activeSource = report?.source || activeFwMeta?.source || 'builtin';
  const isCustomSource = activeSource === 'custom';

  return (
    <div className="space-y-6">
      {/* Framework Switcher + Export */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1.5">
          {frameworks.map((fw) => {
            const label = frameworkButtonLabel(fw);
            const isCustom = fw.source === 'custom';
            return (
              <button
                key={fw.id}
                aria-label={label}
                onClick={() => setFramework(fw.id)}
                className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-semibold transition ${
                  framework === fw.id
                    ? 'bg-indigo-600 text-white'
                    : 'border border-slate-800 bg-slate-900 text-slate-300 hover:bg-slate-800'
                }`}
              >
                <span>{label}</span>
                <span
                  aria-hidden="true"
                  className={`rounded px-1.5 py-0.5 font-mono text-[9px] uppercase ${
                    isCustom
                      ? framework === fw.id
                        ? 'bg-fuchsia-400/25 text-fuchsia-100'
                        : 'border border-fuchsia-500/40 bg-fuchsia-500/15 text-fuchsia-200'
                      : framework === fw.id
                      ? 'bg-white/15 text-indigo-100'
                      : 'bg-slate-800 text-slate-400'
                  }`}
                >
                  {isCustom ? 'Custom YAML' : 'Built-in'}
                </span>
              </button>
            );
          })}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={() => setYamlDrawerOpen((prev) => !prev)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-fuchsia-500/40 bg-fuchsia-950/25 px-3 py-1.5 text-xs font-medium text-fuchsia-200 transition hover:bg-fuchsia-950/45"
          >
            <Code2 className="h-3.5 w-3.5" />
            <span>Custom Compliance YAML Template</span>
            {yamlDrawerOpen ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
          </button>

          {report && (
            <>
              <button
                onClick={handleLoadDraftNotes}
                disabled={draftNotesLoading}
                className="inline-flex items-center gap-1.5 rounded-lg border border-amber-500/45 bg-amber-600/20 px-3 py-1.5 text-xs font-semibold text-amber-200 transition hover:bg-amber-600/35 disabled:opacity-50"
              >
                <FileText className="h-3.5 w-3.5" />
                {draftNotesLoading ? 'Drafting Gap Notes...' : 'Draft Gap Remediation Notes'}
              </button>
              <button
                onClick={() =>
                  downloadFile(
                    `karon-audit-${report.framework}.md`,
                    report.markdown_report,
                    'text/markdown;charset=utf-8'
                  )
                }
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:bg-slate-800"
              >
                <Download className="h-3.5 w-3.5" /> Audit Brief (.md)
              </button>
              <button
                onClick={() =>
                  downloadFile(
                    `karon-audit-${report.framework}.json`,
                    JSON.stringify(report, null, 2),
                    'application/json;charset=utf-8'
                  )
                }
                className="inline-flex items-center gap-1.5 rounded-lg border border-indigo-500/40 bg-indigo-600/20 px-3 py-1.5 text-xs font-semibold text-indigo-200 transition hover:bg-indigo-600/30"
              >
                <FileCheck2 className="h-3.5 w-3.5" /> Signed Evidence (.json)
              </button>
            </>
          )}
        </div>
      </div>

      {/* Collapsible Custom Compliance YAML Template Drawer */}
      {yamlDrawerOpen && (
        <div className="rounded-xl border border-fuchsia-500/35 bg-slate-900/80 p-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold text-white">Custom Compliance Pack YAML Template</h3>
              <p className="mt-0.5 text-xs text-slate-400">
                Load your own organizational control frameworks by passing{' '}
                <code className="text-fuchsia-200">--compliance-file /etc/karon/compliance.yaml</code> or{' '}
                <code className="text-fuchsia-200">KARON_COMPLIANCE_FILE</code> to{' '}
                <code className="text-slate-200">karon-server</code>.
              </p>
            </div>
            <button
              onClick={copyYaml}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:bg-slate-800"
            >
              {copiedYaml ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
              {copiedYaml ? 'Copied YAML' : 'Copy YAML'}
            </button>
          </div>
          <pre className="mt-3 max-h-80 overflow-auto rounded-lg border border-slate-800 bg-slate-950/90 p-4 font-mono text-[11px] leading-relaxed text-emerald-200">
            {starterYaml}
          </pre>
        </div>
      )}

      {loading && (
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-10 text-center text-sm text-slate-400">
          Evaluating live technical compliance controls...
        </div>
      )}
      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-950/30 p-4 text-xs text-rose-200">{error}</div>
      )}

      {!loading && report && (
        <>
          {/* Executive Summary Card */}
          <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <h2 className="text-base font-bold text-white">{report.title}</h2>
                  <span
                    className={`rounded-md border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase ${
                      isCustomSource
                        ? 'border-fuchsia-500/45 bg-fuchsia-500/15 text-fuchsia-200'
                        : 'border-indigo-500/35 bg-indigo-500/15 text-indigo-200'
                    }`}
                  >
                    {isCustomSource ? 'Custom YAML' : 'Built-in'}
                  </span>
                </div>
                {activeFwMeta?.description && (
                  <p className="mt-1 text-xs text-slate-300">{activeFwMeta.description}</p>
                )}
                <div className="mt-1.5 flex flex-wrap items-center gap-3 font-mono text-[11px] text-slate-400">
                  <span>Generated: {report.generated_at}</span>
                  <span>·</span>
                  <span title="Tamper-evident SHA-256 digest over canonical control evidence">
                    SHA-256:{' '}
                    <strong className="text-emerald-300">
                      {report.sha256_digest ? `${report.sha256_digest.slice(0, 16)}…` : '—'}
                    </strong>
                  </span>
                </div>
              </div>
              <div className="flex items-center gap-4">
                <div className="text-right">
                  <div className="text-3xl font-extrabold text-white">{report.score_percent}%</div>
                  <div className="font-mono text-[11px] text-slate-400">
                    <span className="text-emerald-400">{report.passed_controls} PASS</span> ·{' '}
                    <span className="text-amber-400">{report.warn_controls} WARN</span> ·{' '}
                    <span className="text-rose-400">{report.failed_controls} FAIL</span>
                  </div>
                </div>
              </div>
            </div>
          </div>

          {/* Compliance Gap Draft Notes Panel */}
          {draftNotesError && (
            <div className="rounded-xl border border-rose-500/40 bg-rose-950/30 p-4 text-xs text-rose-200">
              Failed to generate compliance gap draft notes: {draftNotesError}
            </div>
          )}

          {draftNotes && (
            <div className="rounded-2xl border border-amber-500/35 bg-slate-900/75 p-5 space-y-4">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <FileText className="h-4 w-4 text-amber-400" />
                    <h3 className="text-sm font-bold text-white">
                      Compliance Gap Remediation Notes ({draftNotes.title || draftNotes.framework})
                    </h3>
                    <span className="rounded border border-rose-500/40 bg-rose-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold text-rose-200">
                      {draftNotes.failed_controls} FAIL
                    </span>
                    <span className="rounded border border-amber-500/40 bg-amber-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold text-amber-200">
                      {draftNotes.warn_controls} WARN
                    </span>
                  </div>
                  {draftNotes.watermark && (
                    <p className="mt-1 font-mono text-[11px] text-amber-200/85">{draftNotes.watermark}</p>
                  )}
                </div>
                <button
                  onClick={copyAllNotesMarkdown}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-semibold text-slate-200 transition hover:bg-slate-800"
                >
                  {copiedNotes ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                  {copiedNotes ? 'Copied Markdown' : 'Copy All Markdown'}
                </button>
              </div>

              {/* Watermarked BYO-LLM Narrative Banner */}
              {draftNotes.llm_enriched && draftNotes.ai_narrative_draft && (
                <div className="rounded-xl border border-fuchsia-500/40 bg-fuchsia-950/25 p-4 space-y-1.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-fuchsia-300">
                      <Sparkles className="h-3.5 w-3.5" /> BYO-LLM Auditor Narrative Draft
                    </span>
                    <span className="rounded border border-fuchsia-400/40 bg-fuchsia-500/20 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase text-fuchsia-200">
                      {draftNotes.watermark || 'AI DRAFT · HUMAN SIGN-OFF REQUIRED'}
                    </span>
                  </div>
                  <p className="whitespace-pre-line text-xs leading-relaxed text-slate-200">
                    {draftNotes.ai_narrative_draft}
                  </p>
                </div>
              )}

              {(draftNotes.notes || []).length === 0 ? (
                <div className="rounded-xl border border-emerald-500/35 bg-emerald-950/20 p-4 text-xs text-emerald-200">
                  All evaluated controls currently PASS — no WARN or FAIL gap remediation notes required.
                </div>
              ) : (
                <div className="space-y-3">
                  {(draftNotes.notes || []).map((note) => (
                    <div
                      key={note.control_id}
                      className={`rounded-xl border p-4 text-xs space-y-2 ${
                        note.status === 'FAIL'
                          ? 'border-rose-500/40 bg-rose-950/15'
                          : 'border-amber-500/40 bg-amber-950/15'
                      }`}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="rounded bg-slate-950/85 px-1.5 py-0.5 font-mono text-[10px] font-bold text-white">
                            {note.control_id}
                          </span>
                          <span className="font-mono text-[11px] text-slate-400">{note.article}</span>
                          <span className="font-semibold text-white">{note.title}</span>
                        </div>
                        <div className="flex items-center gap-2 font-mono">
                          <span className="text-[11px] text-slate-300">{note.verified_metric}</span>
                          <span
                            className={`rounded px-2 py-0.5 text-[10px] font-bold ${
                              note.status === 'FAIL'
                                ? 'bg-rose-500/25 text-rose-200'
                                : 'bg-amber-500/25 text-amber-200'
                            }`}
                          >
                            {note.status}
                          </span>
                        </div>
                      </div>

                      {(note.affected_apps || []).length > 0 && (
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="text-[11px] text-slate-400">Affected apps:</span>
                          {(note.affected_apps || []).map((appName) => (
                            <span
                              key={appName}
                              className="rounded border border-slate-700 bg-slate-950/80 px-2 py-0.5 font-mono text-[11px] text-slate-200"
                            >
                              {appName}
                            </span>
                          ))}
                        </div>
                      )}

                      {(note.recommended_actions || []).length > 0 && (
                        <div>
                          <div className="text-[11px] font-semibold text-slate-300">Recommended Actions:</div>
                          <ul className="mt-1 list-disc space-y-1 pl-5 text-slate-200">
                            {(note.recommended_actions || []).map((act, idx) => (
                              <li key={idx}>{act}</li>
                            ))}
                          </ul>
                        </div>
                      )}

                      <div className="rounded-lg border border-slate-800 bg-slate-950/80 p-3 font-mono text-[11px] leading-relaxed text-slate-300">
                        {note.deterministic_note}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* Controls List */}
          <div className="space-y-2.5">
            {(report.controls || []).map((c) => {
              const Icon =
                c.status === 'PASS' ? CheckCircle2 : c.status === 'WARN' ? AlertTriangle : XCircle;
              const color =
                c.status === 'PASS'
                  ? 'border-emerald-500/30 bg-emerald-950/10 text-emerald-300'
                  : c.status === 'WARN'
                  ? 'border-amber-500/40 bg-amber-950/15 text-amber-300'
                  : 'border-rose-500/45 bg-rose-950/20 text-rose-300';
              return (
                <div key={c.id} className={`rounded-xl border p-4 ${color}`}>
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="flex items-start gap-3">
                      <Icon className="mt-0.5 h-4 w-4 shrink-0" />
                      <div>
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="rounded bg-slate-950/80 px-1.5 py-0.5 font-mono text-[10px] font-bold">
                            {c.id}
                          </span>
                          <span className="font-mono text-[11px] text-slate-400">{c.article}</span>
                          <span className="text-sm font-semibold text-white">{c.title}</span>
                        </div>
                        <p className="mt-1 text-xs text-slate-300">{c.details}</p>
                        {c.affected_apps && c.affected_apps.length > 0 && (
                          <div className="mt-2 flex flex-wrap gap-1.5">
                            {c.affected_apps.map((app) => (
                              <span
                                key={app}
                                className="rounded border border-slate-700/80 bg-slate-950/80 px-2 py-0.5 font-mono text-[11px] text-slate-200"
                              >
                                {app}
                              </span>
                            ))}
                          </div>
                        )}
                      </div>
                    </div>
                    <div className="shrink-0 text-right">
                      <span className="rounded bg-slate-950/80 px-2 py-0.5 font-mono text-xs font-bold">
                        {c.status}
                      </span>
                      <div className="mt-1 font-mono text-[11px] text-slate-300">{c.metric}</div>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>

          {/* Passive TLS Certificate Inventory */}
          <div className="rounded-xl border border-slate-800 bg-slate-900/60">
            <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3.5">
              <div className="flex items-center gap-2">
                <Lock className="h-4 w-4 text-cyan-400" />
                <h3 className="text-sm font-semibold text-white">
                  Discovered TLS / X.509 Certificates ({certs.length})
                </h3>
              </div>
              <span className="text-xs text-slate-400">Passive config/PEM + loopback TLS inspection</span>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 uppercase text-slate-400">
                  <tr>
                    <th className="px-4 py-2.5">Subject CN</th>
                    <th className="px-4 py-2.5">Host / Port</th>
                    <th className="px-4 py-2.5">Issuer &amp; Algorithm</th>
                    <th className="px-4 py-2.5">Expires</th>
                    <th className="px-4 py-2.5">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {certs.map((cert) => (
                    <tr key={cert.id} className="hover:bg-slate-800/30">
                      <td className="px-4 py-2.5 font-mono font-semibold text-slate-100">
                        {cert.subject_cn}
                        <div className="text-[10px] font-normal text-slate-500">{cert.app_name}</div>
                      </td>
                      <td className="px-4 py-2.5 font-mono text-slate-300">
                        {cert.hostname}
                        {cert.port > 0 ? `:${cert.port}` : ''}
                        <div className="text-[10px] text-slate-500">{cert.source}</div>
                      </td>
                      <td className="px-4 py-2.5 text-slate-300">
                        <div>{cert.issuer}</div>
                        <div className={`font-mono text-[10px] ${cert.weak_algo ? 'text-rose-400' : 'text-slate-500'}`}>
                          {cert.public_key_algo
                            ? `${cert.public_key_algo}${cert.key_size_bits ? `-${cert.key_size_bits}` : ''} · `
                            : ''}
                          {cert.signature_algo}
                          {cert.weak_algo ? ' (WEAK)' : ''}
                          {cert.tls_version ? ` · ${cert.tls_version}` : ''}
                          {cert.is_self_signed ? ' · self-signed' : ''}
                        </div>
                      </td>
                      <td className="px-4 py-2.5 font-mono text-slate-300">
                        {cert.not_after ? cert.not_after.slice(0, 10) : '—'}
                      </td>
                      <td className="px-4 py-2.5">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <CertStatusBadge status={cert.status} days={cert.days_until_expiry} />
                          {cert.quantum_status && <QuantumStatusBadge status={cert.quantum_status} />}
                        </div>
                      </td>
                    </tr>
                  ))}
                  {certs.length === 0 && (
                    <tr>
                      <td colSpan={5} className="px-4 py-6 text-center text-slate-500">
                        No TLS certificates reported yet.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
