import {
  ArrowLeft,
  Bot,
  Download,
  FileCode2,
  GitCompare,
  Layers,
  Server,
  ShieldAlert,
  Sparkles,
  Terminal,
} from 'lucide-react';
import { api } from '../../../lib';
import type { AppSummary } from '../../../lib';
import { EnvBadge, VulnCountPills } from '../../../components/ui';

export type AppSubTab =
  | 'processes'
  | 'vulnerabilities'
  | 'components'
  | 'sbom-diff'
  | 'hosts'
  | 'remediation'
  | 'autofix';

export function AppDetailHeader({
  app,
  onBack,
  onSelectTab,
}: {
  app: AppSummary;
  onBack: () => void;
  onSelectTab: (tab: AppSubTab) => void;
}) {
  return (
    <div className="flex flex-wrap items-start justify-between gap-4">
      <div>
        <button
          onClick={onBack}
          className="mb-2 inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 hover:text-slate-200"
        >
          <ArrowLeft className="h-3.5 w-3.5" /> Back to Applications
        </button>
        <div className="flex flex-wrap items-center gap-2.5">
          <h2 className="text-2xl font-bold text-white">{app.name}</h2>
          <EnvBadge env={app.environment} />
          <VulnCountPills counts={app.vuln_counts} />
        </div>
        <div className="mt-1.5 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-400">
          <span>
            Team: <strong className="text-slate-200">{app.team || '-'}</strong>
          </span>
          <span>
            Owner: <strong className="text-slate-200">{app.owner || '-'}</strong>
          </span>
          {app.business_unit && (
            <span>
              BU: <strong className="text-slate-200">{app.business_unit}</strong>
            </span>
          )}
          <span>
            Criticality: <strong className="uppercase text-slate-200">{app.criticality}</strong>
          </span>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <button
          onClick={() => onSelectTab('autofix')}
          className="inline-flex items-center gap-2 rounded-lg border border-fuchsia-500/40 bg-fuchsia-600/20 px-3.5 py-2 text-xs font-semibold text-fuchsia-200 transition hover:bg-fuchsia-600/30"
        >
          <Bot className="h-3.5 w-3.5" /> Renovate &amp; AI Fix Kit
        </button>
        <button
          onClick={() => onSelectTab('remediation')}
          className="inline-flex items-center gap-2 rounded-lg border border-emerald-500/40 bg-emerald-600/20 px-3.5 py-2 text-xs font-semibold text-emerald-200 transition hover:bg-emerald-600/30"
        >
          <Sparkles className="h-3.5 w-3.5" /> Modernization Brief
        </button>
        <a
          href={api.getBackstageUrl(app.id)}
          download="catalog-info.yaml"
          className="inline-flex items-center gap-2 rounded-lg border border-cyan-500/40 bg-cyan-600/15 px-3.5 py-2 text-xs font-semibold text-cyan-200 transition hover:bg-cyan-600/25"
        >
          <FileCode2 className="h-3.5 w-3.5" /> Backstage YAML
        </a>
        <a
          href={api.getAppSBOMUrl(app.id)}
          download
          className="inline-flex items-center gap-2 rounded-lg border border-indigo-500/40 bg-indigo-600/20 px-3.5 py-2 text-xs font-semibold text-indigo-200 transition hover:bg-indigo-600/30"
        >
          <Download className="h-3.5 w-3.5" /> Export CycloneDX 1.5 SBOM
        </a>
      </div>
    </div>
  );
}

export function AppDetailSubTabs({
  subTab,
  counts,
  onSelectTab,
}: {
  subTab: AppSubTab;
  counts: { processes: number; vulnerabilities: number; components: number; hosts: number };
  onSelectTab: (tab: AppSubTab) => void;
}) {
  const subTabs: { id: AppSubTab; label: string; icon: typeof Terminal }[] = [
    { id: 'processes', label: `Live Processes & Folders (${counts.processes})`, icon: Terminal },
    { id: 'vulnerabilities', label: `Vulnerabilities (${counts.vulnerabilities})`, icon: ShieldAlert },
    { id: 'components', label: `SBOM Components (${counts.components})`, icon: Layers },
    { id: 'sbom-diff', label: 'SBOM Drift Diff', icon: GitCompare },
    { id: 'hosts', label: `Hosts & OS (${counts.hosts})`, icon: Server },
    { id: 'remediation', label: 'Modernization & Remediation', icon: Sparkles },
    { id: 'autofix', label: 'Renovate & AI Prompts', icon: Bot },
  ];

  return (
    <div className="flex flex-wrap gap-2 border-b border-slate-800 pb-3">
      {subTabs.map((t) => {
        const Icon = t.icon;
        const active = subTab === t.id;
        return (
          <button
            key={t.id}
            onClick={() => onSelectTab(t.id)}
            className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-medium transition ${
              active ? 'bg-indigo-600 text-white' : 'bg-slate-900 text-slate-300 hover:bg-slate-800'
            }`}
          >
            <Icon className="h-3.5 w-3.5" />
            {t.label}
          </button>
        );
      })}
    </div>
  );
}
