import { useEffect, useState, type ReactNode } from 'react';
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
import { api } from '../../lib';
import type {
  AIFixKit,
  AppDetailResponse,
  BotStatusResponse,
  ComponentView,
  RemediationBrief,
  RemediationPRRequest,
  RemediationPRResponse,
  SBOMDiffResponse,
  VulnerabilitySummary,
} from '../../lib';
import { EnvBadge, RemediationPRModal, VulnCountPills } from '../../components/ui';
import { AppProcessesTab } from './app-detail/ProcessesTab';
import { AppComponentsTab, AppVulnerabilitiesTab } from './app-detail/VulnsAndComponentsTabs';
import { AppHostsTab, AppSbomDiffTab } from './app-detail/SbomDiffAndHostsTabs';
import { AppRemediationTab } from './app-detail/RemediationTab';
import { AppAutoFixTab } from './app-detail/AutoFixTab';

interface Props {
  appId: string;
  onBack: () => void;
  canWrite?: boolean;
  role?: string;
}

type AppSubTab = 'processes' | 'vulnerabilities' | 'components' | 'sbom-diff' | 'hosts' | 'remediation' | 'autofix';

interface PrimaryPRTarget {
  package_name: string;
  current_version: string;
  target_version: string;
  cve_id: string;
  score: number;
}

function scorePRTarget(v: VulnerabilitySummary, loaded: boolean, fixedVersion?: string): number {
  let score = 1;
  if (v.is_kev) score += 100;
  if (loaded || v.confirmed_loaded) score += 50;
  if (v.severity === 'CRITICAL') score += 30;
  else if (v.severity === 'HIGH') score += 20;
  if (fixedVersion) score += 10;
  return score;
}

function selectPrimaryPRTarget(
  vulnerabilities: VulnerabilitySummary[],
  components: ComponentView[]
): PrimaryPRTarget | null {
  let best: PrimaryPRTarget | null = null;
  for (const v of vulnerabilities) {
    for (const t of v.blast_radius || []) {
      if (!t.package_name) continue;
      const score = scorePRTarget(v, Boolean(t.loaded_in_memory), t.fixed_version);
      if (!best || score > best.score) {
        best = {
          package_name: t.package_name,
          current_version: t.installed_version || '',
          target_version: t.fixed_version || '',
          cve_id: v.id || '',
          score,
        };
      }
    }
  }
  if (best) return best;
  const firstComp = components[0];
  if (firstComp?.name) {
    return {
      package_name: firstComp.name,
      current_version: firstComp.version || '',
      target_version: '',
      cve_id: '',
      score: 0,
    };
  }
  return null;
}

function useLazyTabFetch<T>(
  enabled: boolean,
  fetcher: () => Promise<T>,
  deps: unknown[]
): { data: T | null; loading: boolean; error: string; reset: () => void; retry: () => void } {
  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [retryCount, setRetryCount] = useState(0);

  useEffect(() => {
    if (!enabled || data) return;
    let cancelled = false;
    setLoading(true);
    setError('');
    fetcher()
      .then((res) => {
        if (!cancelled) {
          setData(res);
          setError('');
        }
      })
      .catch((e) => {
        if (!cancelled) setError(String(e));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [enabled, retryCount, ...deps]);

  return {
    data,
    loading,
    error,
    reset: () => {
      setData(null);
      setError('');
    },
    retry: () => setRetryCount((n) => n + 1),
  };
}

export function AppDetailPage({ appId, onBack, canWrite = true, role = '' }: Props) {
  const canOpenFixPR = canWrite && role !== 'security_auditor' && role !== 'viewer';
  const [detail, setDetail] = useState<AppDetailResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [subTab, setSubTab] = useState<AppSubTab>('processes');
  const [copiedKey, setCopiedKey] = useState('');
  const [botStatus, setBotStatus] = useState<BotStatusResponse | null>(null);
  const [prModalOpen, setPrModalOpen] = useState(false);
  const [prLoading, setPrLoading] = useState(false);
  const [prError, setPrError] = useState('');
  const [prResult, setPrResult] = useState<RemediationPRResponse | null>(null);
  const [prLastReq, setPrLastReq] = useState<RemediationPRRequest | null>(null);

  const briefState = useLazyTabFetch<RemediationBrief>(subTab === 'remediation', () => api.getAppRemediation(appId), [appId]);
  const fixKitState = useLazyTabFetch<AIFixKit>(subTab === 'autofix', () => api.getAppAIPrompts(appId), [appId]);
  const sbomDiffState = useLazyTabFetch<SBOMDiffResponse>(subTab === 'sbom-diff', () => api.getAppSBOMDiff(appId), [appId]);

  useEffect(() => {
    if (subTab !== 'autofix') return;
    let cancelled = false;
    api
      .getBotStatus()
      .then((st) => {
        if (!cancelled && st && typeof st === 'object' && 'pr_bot_enabled' in st) {
          setBotStatus(st);
        }
      })
      .catch(() => {
        if (!cancelled) setBotStatus(null);
      });
    return () => {
      cancelled = true;
    };
  }, [subTab]);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    briefState.reset();
    fixKitState.reset();
    sbomDiffState.reset();
    setSubTab('processes');
    api
      .getAppDetail(appId)
      .then((d) => {
        if (!cancelled) {
          setDetail(d);
          setError('');
        }
      })
      .catch((e) => {
        if (!cancelled) setError(String(e));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [appId]);

  const copyText = (key: string, text: string) => {
    navigator.clipboard?.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(''), 1800);
  };

  const runRemediationPR = async (req: RemediationPRRequest) => {
    setPrLastReq(req);
    setPrModalOpen(true);
    setPrLoading(true);
    setPrError('');
    setPrResult(null);
    try {
      const res = await api.createRemediationPR(req);
      setPrResult(res);
    } catch (e) {
      setPrError(String(e));
    } finally {
      setPrLoading(false);
    }
  };

  if (loading) {
    return <div className="py-12 text-center text-sm text-slate-400">Loading application inventory...</div>;
  }
  if (error || !detail) {
    return (
      <div className="space-y-3">
        <button onClick={onBack} className="inline-flex items-center gap-1.5 text-sm text-indigo-400 hover:text-indigo-300">
          <ArrowLeft className="h-4 w-4" /> Back to Applications
        </button>
        <div className="rounded-lg border border-rose-500/40 bg-rose-950/30 p-4 text-sm text-rose-200">
          {error || 'Application not found.'}
        </div>
      </div>
    );
  }

  const { app } = detail;
  const hosts = detail.hosts ?? [];
  const processes = detail.processes ?? [];
  const components = detail.components ?? [];
  const vulnerabilities = detail.vulnerabilities ?? [];
  const tlsCerts = detail.tls_certs ?? [];
  const primaryPRTarget = selectPrimaryPRTarget(vulnerabilities, components);

  const triggerAppFixPR = (dryRun: boolean) => {
    const repoUrl = fixKitState.data?.git_repo || processes.find((p) => p.git_repo)?.git_repo || '';
    runRemediationPR({
      app_id: app.id,
      package_name: primaryPRTarget?.package_name || app.name,
      current_version: primaryPRTarget?.current_version || '',
      target_version: primaryPRTarget?.target_version || '',
      cve_id: primaryPRTarget?.cve_id || '',
      repo_url: repoUrl,
      dry_run: dryRun,
      use_llm: Boolean(botStatus?.llm_enabled),
    });
  };

  const subTabs: { id: AppSubTab; label: string; icon: typeof Terminal }[] = [
    { id: 'processes', label: `Live Processes & Folders (${processes.length})`, icon: Terminal },
    { id: 'vulnerabilities', label: `Vulnerabilities (${vulnerabilities.length})`, icon: ShieldAlert },
    { id: 'components', label: `SBOM Components (${components.length})`, icon: Layers },
    { id: 'sbom-diff', label: 'SBOM Drift Diff', icon: GitCompare },
    { id: 'hosts', label: `Hosts & OS (${hosts.length})`, icon: Server },
    { id: 'remediation', label: 'Modernization & Remediation', icon: Sparkles },
    { id: 'autofix', label: 'Renovate & AI Prompts', icon: Bot },
  ];

  const tabRenderers: Record<AppSubTab, () => ReactNode> = {
    processes: () => <AppProcessesTab processes={processes} />,
    vulnerabilities: () => <AppVulnerabilitiesTab vulnerabilities={vulnerabilities} />,
    components: () => <AppComponentsTab components={components} />,
    'sbom-diff': () => (
      <AppSbomDiffTab sbomDiff={sbomDiffState.data} loading={sbomDiffState.loading} error={sbomDiffState.error} />
    ),
    hosts: () => <AppHostsTab hosts={hosts} tlsCerts={tlsCerts} />,
    remediation: () => (
      <AppRemediationTab
        brief={briefState.data}
        loading={briefState.loading}
        error={briefState.error}
        copiedKey={copiedKey}
        onRetry={briefState.retry}
        onCopy={copyText}
      />
    ),
    autofix: () => (
      <AppAutoFixTab
        appId={app.id}
        fixKit={fixKitState.data}
        loading={fixKitState.loading}
        error={fixKitState.error}
        copiedKey={copiedKey}
        canOpenFixPR={canOpenFixPR}
        onRetry={fixKitState.retry}
        onCopy={copyText}
        onPreviewFixPR={() => triggerAppFixPR(true)}
        onOpenFixPR={() => triggerAppFixPR(false)}
      />
    ),
  };

  return (
    <div className="space-y-6">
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
              Team: <strong className="text-slate-200">{app.team || '—'}</strong>
            </span>
            <span>
              Owner: <strong className="text-slate-200">{app.owner || '—'}</strong>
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
            onClick={() => setSubTab('autofix')}
            className="inline-flex items-center gap-2 rounded-lg border border-fuchsia-500/40 bg-fuchsia-600/20 px-3.5 py-2 text-xs font-semibold text-fuchsia-200 transition hover:bg-fuchsia-600/30"
          >
            <Bot className="h-3.5 w-3.5" /> Renovate &amp; AI Fix Kit
          </button>
          <button
            onClick={() => setSubTab('remediation')}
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

      <div className="flex flex-wrap gap-2 border-b border-slate-800 pb-3">
        {subTabs.map((t) => {
          const Icon = t.icon;
          const active = subTab === t.id;
          return (
            <button
              key={t.id}
              onClick={() => setSubTab(t.id)}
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

      {tabRenderers[subTab]()}

      <RemediationPRModal
        open={prModalOpen}
        loading={prLoading}
        error={prError}
        result={prResult}
        botStatus={botStatus}
        canWrite={canOpenFixPR}
        onClose={() => setPrModalOpen(false)}
        onOpenLivePR={
          prLastReq && canOpenFixPR ? () => runRemediationPR({ ...prLastReq, dry_run: false }) : undefined
        }
      />
    </div>
  );
}
