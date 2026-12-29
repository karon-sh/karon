import { useEffect, useState } from 'react';
import { Check, ChevronDown, ChevronRight, Code2, Copy, Download, FileCheck2, FileText } from 'lucide-react';
import { api } from '../../lib';
import type {
  BotStatusResponse,
  ComplianceDraftNotesResponse,
  ComplianceFrameworkInfo,
  ComplianceReport,
  TLSCertView,
} from '../../lib';
import {
  downloadComplianceFile,
  FALLBACK_FRAMEWORKS,
  FALLBACK_STARTER_YAML,
  frameworkButtonLabel,
} from './compliance/complianceDefaults';
import { ComplianceControlsList, ComplianceSummaryCard } from './compliance/ComplianceControlCard';
import { ComplianceCertsTable } from './compliance/ComplianceCertsTable';
import { ComplianceDraftNotesPanel } from './compliance/ComplianceDraftNotesPanel';

function badgeStyle(isCustom: boolean, isSelected: boolean): string {
  if (isCustom) {
    return isSelected
      ? 'bg-fuchsia-400/25 text-fuchsia-100'
      : 'border border-fuchsia-500/40 bg-fuchsia-500/15 text-fuchsia-200';
  }
  return isSelected ? 'bg-white/15 text-indigo-100' : 'bg-slate-800 text-slate-400';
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
        if (Array.isArray(res?.frameworks) && res.frameworks.length > 0) setFrameworks(res.frameworks);
        if (res?.starter_yaml?.trim()) setStarterYaml(res.starter_yaml);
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

  const copyYaml = () => {
    navigator.clipboard?.writeText(starterYaml);
    setCopiedYaml(true);
    setTimeout(() => setCopiedYaml(false), 1800);
  };

  const activeFwMeta = frameworks.find((f) => f.id === framework);
  const isCustomSource = (report?.source || activeFwMeta?.source || 'builtin') === 'custom';

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1.5">
          {frameworks.map((fw) => {
            const label = frameworkButtonLabel(fw);
            const isCustom = fw.source === 'custom';
            const isSelected = framework === fw.id;
            return (
              <button
                key={fw.id}
                aria-label={label}
                onClick={() => setFramework(fw.id)}
                className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-semibold transition ${
                  isSelected
                    ? 'bg-indigo-600 text-white'
                    : 'border border-slate-800 bg-slate-900 text-slate-300 hover:bg-slate-800'
                }`}
              >
                <span>{label}</span>
                <span
                  aria-hidden="true"
                  className={`rounded px-1.5 py-0.5 font-mono text-[9px] uppercase ${badgeStyle(isCustom, isSelected)}`}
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
                  downloadComplianceFile(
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
                  downloadComplianceFile(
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
          <ComplianceSummaryCard report={report} activeFwMeta={activeFwMeta} isCustomSource={isCustomSource} />
          <ComplianceDraftNotesPanel draftNotes={draftNotes} error={draftNotesError} />
          <ComplianceControlsList controls={report.controls || []} />
          <ComplianceCertsTable certs={certs} />
        </>
      )}
    </div>
  );
}
