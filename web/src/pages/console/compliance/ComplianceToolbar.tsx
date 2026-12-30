import { Check, ChevronDown, ChevronRight, Code2, Copy, Download, FileCheck2, FileText } from 'lucide-react';
import type { ComplianceFrameworkInfo, ComplianceReport } from '../../../lib';
import { downloadComplianceFile, frameworkButtonLabel } from './complianceDefaults';

function badgeStyle(isCustom: boolean, isSelected: boolean): string {
  if (isCustom) {
    return isSelected
      ? 'bg-fuchsia-400/25 text-fuchsia-100'
      : 'border border-fuchsia-500/40 bg-fuchsia-500/15 text-fuchsia-200';
  }
  return isSelected ? 'bg-white/15 text-indigo-100' : 'bg-slate-800 text-slate-400';
}

function ComplianceReportActions({
  report,
  draftNotesLoading,
  onLoadDraftNotes,
}: {
  report: ComplianceReport | null;
  draftNotesLoading: boolean;
  onLoadDraftNotes: () => void;
}) {
  if (!report) return null;
  return (
    <>
      <button
        onClick={onLoadDraftNotes}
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
  );
}

export function ComplianceToolbar({
  frameworks,
  selectedFramework,
  report,
  yamlDrawerOpen,
  draftNotesLoading,
  onSelectFramework,
  onToggleYamlDrawer,
  onLoadDraftNotes,
}: {
  frameworks: ComplianceFrameworkInfo[];
  selectedFramework: string;
  report: ComplianceReport | null;
  yamlDrawerOpen: boolean;
  draftNotesLoading: boolean;
  onSelectFramework: (id: string) => void;
  onToggleYamlDrawer: () => void;
  onLoadDraftNotes: () => void;
}) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-3">
      <div className="flex flex-wrap items-center gap-1.5">
        {frameworks.map((fw) => {
          const label = frameworkButtonLabel(fw);
          const isCustom = fw.source === 'custom';
          const isSelected = selectedFramework === fw.id;
          return (
            <button
              key={fw.id}
              aria-label={label}
              onClick={() => onSelectFramework(fw.id)}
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
          onClick={onToggleYamlDrawer}
          className="inline-flex items-center gap-1.5 rounded-lg border border-fuchsia-500/40 bg-fuchsia-950/25 px-3 py-1.5 text-xs font-medium text-fuchsia-200 transition hover:bg-fuchsia-950/45"
        >
          <Code2 className="h-3.5 w-3.5" />
          <span>Custom Compliance YAML Template</span>
          {yamlDrawerOpen ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
        </button>

        <ComplianceReportActions
          report={report}
          draftNotesLoading={draftNotesLoading}
          onLoadDraftNotes={onLoadDraftNotes}
        />
      </div>
    </div>
  );
}

export function CustomYamlTemplateDrawer({
  open,
  starterYaml,
  copiedYaml,
  onCopyYaml,
}: {
  open: boolean;
  starterYaml: string;
  copiedYaml: boolean;
  onCopyYaml: () => void;
}) {
  if (!open) return null;
  return (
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
          onClick={onCopyYaml}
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
  );
}
