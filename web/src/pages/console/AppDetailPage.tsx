import { useEffect, useState, type ReactNode } from 'react';
import { ArrowLeft } from 'lucide-react';
import { api } from '../../lib';
import type {
  AIFixKit,
  AppDetailResponse,
  ComponentView,
  ProcessView,
  RemediationBrief,
  RemediationPRRequest,
  SBOMDiffResponse,
  VulnerabilitySummary,
} from '../../lib';
import { useRemediationPR } from '../../hooks';
import { RemediationPRModal } from '../../components/ui';
import { AppDetailHeader, AppDetailSubTabs, type AppSubTab } from './app-detail/AppDetailHeader';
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

function buildAppFixPRRequest(
  app: { id: string; name: string },
  fixKit: AIFixKit | null,
  processes: ProcessView[],
  primaryPRTarget: PrimaryPRTarget | null,
  dryRun: boolean,
  useLlm: boolean
): RemediationPRRequest {
  const repoUrl = fixKit?.git_repo || processes.find((p) => p.git_repo)?.git_repo || '';
  return {
    app_id: app.id,
    package_name: primaryPRTarget?.package_name || app.name,
    current_version: primaryPRTarget?.current_version || '',
    target_version: primaryPRTarget?.target_version || '',
    cve_id: primaryPRTarget?.cve_id || '',
    repo_url: repoUrl,
    dry_run: dryRun,
    use_llm: useLlm,
  };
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

function useAppDetail(appId: string, onReset: () => void) {
  const [detail, setDetail] = useState<AppDetailResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    onReset();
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

  return { detail, loading, error };
}

export function AppDetailPage({ appId, onBack, canWrite = true, role = '' }: Props) {
  const canOpenFixPR = canWrite && role !== 'security_auditor' && role !== 'viewer';
  const [subTab, setSubTab] = useState<AppSubTab>('processes');
  const [copiedKey, setCopiedKey] = useState('');

  const pr = useRemediationPR(subTab === 'autofix');
  const briefState = useLazyTabFetch<RemediationBrief>(subTab === 'remediation', () => api.getAppRemediation(appId), [
    appId,
  ]);
  const fixKitState = useLazyTabFetch<AIFixKit>(subTab === 'autofix', () => api.getAppAIPrompts(appId), [appId]);
  const sbomDiffState = useLazyTabFetch<SBOMDiffResponse>(subTab === 'sbom-diff', () => api.getAppSBOMDiff(appId), [
    appId,
  ]);

  const { detail, loading, error } = useAppDetail(appId, () => {
    briefState.reset();
    fixKitState.reset();
    sbomDiffState.reset();
    setSubTab('processes');
  });

  const copyText = (key: string, text: string) => {
    navigator.clipboard?.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(''), 1800);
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
    pr.runRemediationPR(
      buildAppFixPRRequest(app, fixKitState.data, processes, primaryPRTarget, dryRun, Boolean(pr.botStatus?.llm_enabled))
    );
  };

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

  const livePRHandler =
    pr.prLastReq && canOpenFixPR ? () => pr.runRemediationPR({ ...pr.prLastReq!, dry_run: false }) : undefined;

  return (
    <div className="space-y-6">
      <AppDetailHeader app={app} onBack={onBack} onSelectTab={setSubTab} />

      <AppDetailSubTabs
        subTab={subTab}
        counts={{
          processes: processes.length,
          vulnerabilities: vulnerabilities.length,
          components: components.length,
          hosts: hosts.length,
        }}
        onSelectTab={setSubTab}
      />

      {tabRenderers[subTab]()}

      <RemediationPRModal
        open={pr.prModalOpen}
        loading={pr.prLoading}
        error={pr.prError}
        result={pr.prResult}
        botStatus={pr.botStatus}
        canWrite={canOpenFixPR}
        onClose={pr.closePrModal}
        onOpenLivePR={livePRHandler}
      />
    </div>
  );
}
