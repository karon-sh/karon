import { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  Edit3,
  ExternalLink,
  Flame,
  GitPullRequest,
  Plus,
  RefreshCw,
  ShieldCheck,
  Target,
  Trash2,
  X,
} from 'lucide-react';
import { api } from '../api';
import type {
  CampaignCreateRequest,
  CampaignPRResponse,
  CampaignTarget,
  CampaignTargetState,
  CampaignTargetType,
  RemediationCampaign,
} from '../types';
import { EnvBadge } from './Badges';

interface Props {
  onSelectApp?: (appId: string) => void;
  canWrite?: boolean;
  canAdmin?: boolean;
  onCampaignsUpdated?: () => void;
}

const TARGET_TYPE_LABELS: Record<string, string> = {
  cve: 'CVE / KEV',
  package: 'Package / SBOM',
  eol_runtime: 'EOL Runtime',
  tls_crypto: 'TLS / Weak Crypto',
  ai_posture: 'AI / MCP Posture',
};

const TARGET_STATES: { value: CampaignTargetState; label: string }[] = [
  { value: 'detected', label: 'Detected' },
  { value: 'assigned', label: 'Assigned' },
  { value: 'pr_opened', label: 'PR Opened' },
  { value: 'pr_merged', label: 'PR Merged' },
  { value: 'stale_deploy', label: 'STALE DEPLOY' },
  { value: 'verified_eliminated', label: 'VERIFIED IN PROD' },
];

function TargetStateBadge({ state }: { state?: string }) {
  const s = (state || 'detected').toLowerCase();
  if (s === 'verified_eliminated') {
    return (
      <span className="inline-flex items-center gap-1 rounded border border-emerald-500/50 bg-emerald-500/20 px-2 py-0.5 font-mono text-[10px] font-bold uppercase text-emerald-200">
        <CheckCircle2 className="h-3 w-3 text-emerald-300" /> VERIFIED IN PROD
      </span>
    );
  }
  if (s === 'stale_deploy') {
    return (
      <div className="space-y-0.5">
        <span className="inline-flex items-center gap-1 rounded border border-rose-500/60 bg-rose-600/25 px-2 py-0.5 font-mono text-[10px] font-bold uppercase text-rose-100">
          <AlertTriangle className="h-3 w-3 text-rose-300" /> STALE DEPLOY
        </span>
        <div className="text-[10px] font-medium text-rose-300">
          Merged in Git, still running in prod!
        </div>
      </div>
    );
  }
  if (s === 'pr_merged') {
    return (
      <span className="inline-flex items-center rounded border border-amber-500/45 bg-amber-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase text-amber-200">
        PR Merged
      </span>
    );
  }
  if (s === 'pr_opened') {
    return (
      <span className="inline-flex items-center rounded border border-cyan-500/45 bg-cyan-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase text-cyan-200">
        PR Opened
      </span>
    );
  }
  if (s === 'assigned') {
    return (
      <span className="inline-flex items-center rounded border border-indigo-500/40 bg-indigo-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase text-indigo-200">
        Assigned
      </span>
    );
  }
  return (
    <span className="inline-flex items-center rounded border border-slate-700 bg-slate-800/80 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase text-slate-300">
      Detected
    </span>
  );
}

export function CampaignsPage({
  onSelectApp,
  canWrite = true,
  canAdmin = true,
  onCampaignsUpdated,
}: Props) {
  const [campaigns, setCampaigns] = useState<RemediationCampaign[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});

  // Launch Campaign drawer state
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [title, setTitle] = useState('');
  const [targetType, setTargetType] = useState<CampaignTargetType>('cve');
  const [targetQuery, setTargetQuery] = useState('');
  const [fixedVersion, setFixedVersion] = useState('');
  const [dueDate, setDueDate] = useState('');
  const [description, setDescription] = useState('');
  const [creating, setCreating] = useState(false);
  const [createErr, setCreateErr] = useState('');

  // Verify & action feedback state
  const [verifyingId, setVerifyingId] = useState<string | null>(null);
  const [verifyFeedback, setVerifyFeedback] = useState<Record<string, string>>({});
  const [actionErr, setActionErr] = useState('');

  // PR preview/result modal/panel per target key
  const [prBusyKey, setPrBusyKey] = useState<string | null>(null);
  const [prResults, setPrResults] = useState<Record<string, CampaignPRResponse>>({});
  const [copiedPRKey, setCopiedPRKey] = useState('');

  // Inline target editor
  const [editingKey, setEditingKey] = useState<string | null>(null);
  const [editState, setEditState] = useState<CampaignTargetState>('assigned');
  const [editPRUrl, setEditPRUrl] = useState('');
  const [editTicketKey, setEditTicketKey] = useState('');
  const [savingEdit, setSavingEdit] = useState(false);

  const load = useCallback(() => {
    setLoading(true);
    setError('');
    api
      .listCampaigns()
      .then((res) => {
        const list = Array.isArray(res) ? res : [];
        setCampaigns(list);
        setExpanded((prev) => {
          if (Object.keys(prev).length > 0) return prev;
          const next: Record<string, boolean> = {};
          list.forEach((c, idx) => {
            if (c.status === 'active' || idx === 0) next[c.id] = true;
          });
          return next;
        });
      })
      .catch((e) => {
        setCampaigns([]);
        setError(String(e));
      })
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const activeCampaigns = campaigns.filter((c) => c.status === 'active').length;
  const totalStaleDeploys = campaigns.reduce((sum, c) => sum + (c.stale_deploy_count || 0), 0);
  const totalVerified = campaigns.reduce((sum, c) => sum + (c.verified_count || 0), 0);
  const totalTargets = campaigns.reduce((sum, c) => sum + (c.total_targets || (c.targets || []).length), 0);

  const handleCreateCampaign = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canWrite) return;
    setCreateErr('');
    const req: CampaignCreateRequest = {
      title: title.trim(),
      target_type: targetType,
      target_query: targetQuery.trim(),
      fixed_version: fixedVersion.trim() || undefined,
      due_date: dueDate.trim() || undefined,
      description: description.trim() || undefined,
    };
    if (!req.title || !req.target_query) {
      setCreateErr('Campaign title and target query are required.');
      return;
    }
    setCreating(true);
    try {
      const created = await api.createCampaign(req);
      setCampaigns((prev) => [created, ...prev]);
      setExpanded((prev) => ({ ...prev, [created.id]: true }));
      setTitle('');
      setTargetQuery('');
      setFixedVersion('');
      setDueDate('');
      setDescription('');
      setDrawerOpen(false);
      onCampaignsUpdated?.();
    } catch (err) {
      setCreateErr(String(err));
    } finally {
      setCreating(false);
    }
  };

  const handleVerifyCampaign = async (campaignId: string) => {
    if (!canWrite) return;
    setVerifyingId(campaignId);
    setActionErr('');
    try {
      const res = await api.verifyCampaign(campaignId);
      if (res?.campaign) {
        setCampaigns((prev) => prev.map((c) => (c.id === campaignId ? res.campaign : c)));
      }
      setVerifyFeedback((prev) => ({
        ...prev,
        [campaignId]: `Live prod sweep complete: ${res.verified_now} newly verified · ${res.stale_deploy_flagged_now} stale deploy flagged · ${res.reopened_now} reopened · ${res.git_prs_checked} Git PRs checked.`,
      }));
      onCampaignsUpdated?.();
    } catch (err) {
      setActionErr(String(err));
    } finally {
      setVerifyingId(null);
    }
  };

  const handleDeleteCampaign = async (campaignId: string) => {
    if (!canAdmin) return;
    setActionErr('');
    try {
      await api.deleteCampaign(campaignId);
      setCampaigns((prev) => prev.filter((c) => c.id !== campaignId));
      onCampaignsUpdated?.();
    } catch (err) {
      setActionErr(String(err));
    }
  };

  const handleOpenPR = async (campaignId: string, target: CampaignTarget, dryRun = false) => {
    if (!canWrite) return;
    const key = `${campaignId}:${target.id}`;
    setPrBusyKey(key);
    setActionErr('');
    try {
      const res = await api.openCampaignTargetPR(campaignId, target.id, dryRun);
      setPrResults((prev) => ({ ...prev, [key]: res }));
      if (res.mode === 'live' && res.pr_url) {
        const refreshed = await api.getCampaign(campaignId).catch(() => null);
        if (refreshed) {
          setCampaigns((prev) => prev.map((c) => (c.id === campaignId ? refreshed : c)));
        }
        onCampaignsUpdated?.();
      }
    } catch (err) {
      setActionErr(String(err));
    } finally {
      setPrBusyKey(null);
    }
  };

  const startEditTarget = (campaignId: string, target: CampaignTarget) => {
    setEditingKey(`${campaignId}:${target.id}`);
    setEditState(target.state || 'detected');
    setEditPRUrl(target.pr_url || '');
    setEditTicketKey(target.ticket_key || '');
  };

  const saveEditTarget = async (campaignId: string, targetId: number) => {
    if (!canWrite) return;
    setSavingEdit(true);
    setActionErr('');
    try {
      const updated = await api.patchCampaign(campaignId, {
        target_id: targetId,
        state: editState,
        pr_url: editPRUrl.trim(),
        ticket_key: editTicketKey.trim(),
      });
      setCampaigns((prev) => prev.map((c) => (c.id === campaignId ? updated : c)));
      setEditingKey(null);
      onCampaignsUpdated?.();
    } catch (err) {
      setActionErr(String(err));
    } finally {
      setSavingEdit(false);
    }
  };

  const copyPRBody = (key: string, body: string) => {
    navigator.clipboard?.writeText(body);
    setCopiedPRKey(key);
    setTimeout(() => setCopiedPRKey(''), 1800);
  };

  if (loading) {
    return (
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-12 text-center text-sm text-slate-400">
        Loading Closed-Loop Remediation Campaigns War Room...
      </div>
    );
  }

  if (error) {
    return (
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-rose-500/40 bg-rose-950/30 p-4 text-xs text-rose-200">
        <span>Failed to load remediation campaigns: {error}</span>
        <button
          onClick={load}
          className="inline-flex items-center gap-1.5 rounded-lg border border-rose-400/40 bg-rose-500/20 px-3 py-1.5 font-semibold text-rose-100 transition hover:bg-rose-500/30"
        >
          <RefreshCw className="h-3.5 w-3.5" /> Retry
        </button>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Header Banner */}
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-indigo-500/30 bg-indigo-950/20 p-5">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <Target className="h-5 w-5 text-indigo-400" />
            <h2 className="text-base font-bold text-white">
              Closed-Loop Remediation Campaigns War Room
            </h2>
            {!canWrite && (
              <span className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[10px] uppercase text-slate-400">
                Read-Only Auditor
              </span>
            )}
          </div>
          <p className="text-xs text-slate-300">
            Track CVE, EOL runtime, weak-crypto, and AI posture fixes from detection through Git PR merge to passive live production verification — catching stale deploys automatically.
          </p>
        </div>

        <button
          onClick={() => setDrawerOpen((prev) => !prev)}
          disabled={!canWrite}
          title={!canWrite ? 'Read-only role cannot launch remediation campaigns' : undefined}
          className="inline-flex items-center gap-1.5 rounded-xl bg-indigo-600 px-4 py-2.5 text-xs font-semibold text-white shadow-lg shadow-indigo-950/40 transition hover:bg-indigo-500 disabled:cursor-not-allowed disabled:opacity-45"
        >
          <Plus className="h-4 w-4" />
          Launch Campaign
        </button>
      </div>

      {/* Hero KPI Cards */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
          <div className="text-[11px] font-medium text-slate-400">Active Campaigns</div>
          <div className="mt-1 font-mono text-2xl font-bold text-white">{activeCampaigns}</div>
          <div className="mt-0.5 text-[10px] text-slate-500">{campaigns.length} total tracked</div>
        </div>

        <div
          className={`rounded-xl border p-4 ${
            totalStaleDeploys > 0
              ? 'border-rose-500/50 bg-rose-950/25'
              : 'border-slate-800 bg-slate-900/60'
          }`}
        >
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-rose-300">
            <Flame className="h-3.5 w-3.5" /> Stale Deploys (Merged, Still in Prod!)
          </div>
          <div className="mt-1 font-mono text-2xl font-bold text-rose-200">{totalStaleDeploys}</div>
          <div className="mt-0.5 text-[10px] text-rose-300/75">PR merged, old artifact still live</div>
        </div>

        <div className="rounded-xl border border-emerald-500/30 bg-emerald-950/15 p-4">
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-emerald-300">
            <ShieldCheck className="h-3.5 w-3.5" /> Verified Eliminated in Prod
          </div>
          <div className="mt-1 font-mono text-2xl font-bold text-emerald-200">{totalVerified}</div>
          <div className="mt-0.5 text-[10px] text-emerald-300/75">Confirmed gone by live agents</div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
          <div className="text-[11px] font-medium text-slate-400">Total Tracked Targets</div>
          <div className="mt-1 font-mono text-2xl font-bold text-white">{totalTargets}</div>
          <div className="mt-0.5 text-[10px] text-slate-500">Scoped to active RBAC view</div>
        </div>
      </div>

      {/* Launch Campaign Drawer */}
      {drawerOpen && canWrite && (
        <form
          onSubmit={handleCreateCampaign}
          className="space-y-4 rounded-2xl border border-indigo-500/40 bg-slate-900/85 p-5"
        >
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-bold text-white">Launch New Remediation Campaign</h3>
            <button
              type="button"
              onClick={() => setDrawerOpen(false)}
              className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-white"
              aria-label="Close launch campaign form"
            >
              <X className="h-4 w-4" />
            </button>
          </div>

          <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-3">
            <div>
              <label htmlFor="camp-title" className="block text-[11px] font-medium text-slate-300">
                Campaign Title *
              </label>
              <input
                id="camp-title"
                type="text"
                required
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="e.g. Eliminate Log4Shell Across Prod"
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="camp-target-type" className="block text-[11px] font-medium text-slate-300">
                Target Type *
              </label>
              <select
                id="camp-target-type"
                value={targetType}
                onChange={(e) => setTargetType(e.target.value as CampaignTargetType)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-indigo-500 focus:outline-none"
              >
                <option value="cve">CVE / KEV</option>
                <option value="package">Package / SBOM</option>
                <option value="eol_runtime">EOL Runtime</option>
                <option value="tls_crypto">TLS / Weak Crypto</option>
                <option value="ai_posture">AI / MCP Posture</option>
              </select>
            </div>

            <div>
              <label htmlFor="camp-target-query" className="block text-[11px] font-medium text-slate-300">
                Target Query *
              </label>
              <input
                id="camp-target-query"
                type="text"
                required
                value={targetQuery}
                onChange={(e) => setTargetQuery(e.target.value)}
                placeholder="CVE-2021-44228, log4j-core, java 8, weak_classic, mcp"
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="camp-fixed-version" className="block text-[11px] font-medium text-slate-300">
                Target Fixed Version
              </label>
              <input
                id="camp-fixed-version"
                type="text"
                value={fixedVersion}
                onChange={(e) => setFixedVersion(e.target.value)}
                placeholder="e.g. 2.17.1 or Java 21 LTS"
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="camp-due-date" className="block text-[11px] font-medium text-slate-300">
                Due Date
              </label>
              <input
                id="camp-due-date"
                type="date"
                value={dueDate}
                onChange={(e) => setDueDate(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-indigo-500 focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="camp-description" className="block text-[11px] font-medium text-slate-300">
                Description
              </label>
              <input
                id="camp-description"
                type="text"
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="Audit SLA context or remediation playbook note"
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
              />
            </div>
          </div>

          {createErr && (
            <div className="rounded-lg border border-rose-500/40 bg-rose-950/30 px-3 py-2 text-xs text-rose-200">
              {createErr}
            </div>
          )}

          <div className="flex items-center justify-end gap-2">
            <button
              type="button"
              onClick={() => setDrawerOpen(false)}
              className="rounded-lg border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-300 hover:bg-slate-800"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={creating}
              className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
            >
              {creating ? 'Discovering Live Targets...' : 'Create & Auto-Discover Targets'}
            </button>
          </div>
        </form>
      )}

      {actionErr && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-950/30 px-4 py-3 text-xs text-rose-200">
          {actionErr}
        </div>
      )}

      {/* Campaign List */}
      {campaigns.length === 0 ? (
        <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-10 text-center">
          <Target className="mx-auto h-8 w-8 text-slate-600" />
          <h3 className="mt-3 text-sm font-semibold text-white">No remediation campaigns created yet</h3>
          <p className="mt-1 text-xs text-slate-400">
            Launch a campaign against any CVE, SBOM package, EOL runtime, weak TLS cert, or AI posture finding to auto-discover live production targets and verify elimination end-to-end.
          </p>
        </div>
      ) : (
        <div className="space-y-4">
          {campaigns.map((camp) => {
            const isOpen = !!expanded[camp.id];
            const targets = camp.targets || [];
            const pct = Math.max(0, Math.min(100, camp.progress_percent || 0));
            const statusTone =
              camp.status === 'completed'
                ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-200'
                : camp.status === 'archived'
                ? 'border-slate-700 bg-slate-800 text-slate-400'
                : 'border-indigo-500/40 bg-indigo-500/15 text-indigo-200';

            return (
              <div
                key={camp.id}
                className={`overflow-hidden rounded-xl border bg-slate-900/60 ${
                  (camp.stale_deploy_count || 0) > 0 ? 'border-rose-500/45' : 'border-slate-800'
                }`}
              >
                {/* Campaign Card Header */}
                <div className="flex flex-wrap items-center justify-between gap-4 px-5 py-4">
                  <button
                    type="button"
                    onClick={() => setExpanded((prev) => ({ ...prev, [camp.id]: !prev[camp.id] }))}
                    className="flex min-w-0 flex-1 items-start gap-3 text-left"
                  >
                    {isOpen ? (
                      <ChevronDown className="mt-0.5 h-4 w-4 shrink-0 text-slate-400" />
                    ) : (
                      <ChevronRight className="mt-0.5 h-4 w-4 shrink-0 text-slate-400" />
                    )}
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-sm font-bold text-white">{camp.title}</span>
                        <span className={`rounded border px-2 py-0.5 font-mono text-[10px] font-bold uppercase ${statusTone}`}>
                          {camp.status}
                        </span>
                        <span className="rounded border border-cyan-500/35 bg-cyan-500/10 px-2 py-0.5 font-mono text-[10px] text-cyan-200">
                          {TARGET_TYPE_LABELS[camp.target_type] || camp.target_type}: {camp.target_query}
                        </span>
                        {camp.fixed_version && (
                          <span className="font-mono text-[11px] text-emerald-300">
                            → {camp.fixed_version}
                          </span>
                        )}
                        {(camp.stale_deploy_count || 0) > 0 && (
                          <span className="inline-flex items-center gap-1 rounded border border-rose-500/50 bg-rose-600/25 px-2 py-0.5 font-mono text-[10px] font-bold text-rose-100">
                            <Flame className="h-3 w-3" /> {camp.stale_deploy_count} STALE DEPLOY
                          </span>
                        )}
                      </div>
                      {camp.description && (
                        <p className="text-xs text-slate-400">{camp.description}</p>
                      )}
                      <div className="flex flex-wrap items-center gap-3 font-mono text-[11px] text-slate-400">
                        <span>
                          Verified: <strong className="text-emerald-300">{camp.verified_count || 0}/{camp.total_targets || targets.length}</strong> ({pct}%)
                        </span>
                        {camp.due_date && <span>Due: {camp.due_date}</span>}
                        <span>Owner: {camp.created_by || 'admin'}</span>
                      </div>
                      <div className="mt-1.5 h-1.5 w-full max-w-md overflow-hidden rounded-full bg-slate-800">
                        <div
                          className={`h-full rounded-full transition-all ${
                            pct === 100 ? 'bg-emerald-500' : (camp.stale_deploy_count || 0) > 0 ? 'bg-rose-500' : 'bg-indigo-500'
                          }`}
                          style={{ width: `${pct}%` }}
                        />
                      </div>
                    </div>
                  </button>

                  <div className="flex shrink-0 items-center gap-2">
                    <button
                      onClick={() => handleVerifyCampaign(camp.id)}
                      disabled={!canWrite || verifyingId === camp.id}
                      title={!canWrite ? 'Read-only role cannot trigger verification' : undefined}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-600/20 px-3 py-1.5 text-xs font-semibold text-emerald-200 transition hover:bg-emerald-600/30 disabled:cursor-not-allowed disabled:opacity-45"
                    >
                      <RefreshCw className={`h-3.5 w-3.5 ${verifyingId === camp.id ? 'animate-spin' : ''}`} />
                      {verifyingId === camp.id ? 'Verifying...' : 'Verify in Prod'}
                    </button>
                    {canAdmin && (
                      <button
                        onClick={() => handleDeleteCampaign(camp.id)}
                        title="Delete campaign"
                        aria-label={`Delete campaign ${camp.title}`}
                        className="rounded-lg border border-slate-800 bg-slate-950 p-1.5 text-slate-400 transition hover:border-rose-500/40 hover:text-rose-300"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    )}
                  </div>
                </div>

                {verifyFeedback[camp.id] && (
                  <div className="border-t border-emerald-500/25 bg-emerald-950/20 px-5 py-2 text-xs text-emerald-200">
                    {verifyFeedback[camp.id]}
                  </div>
                )}

                {/* Target Lifecycle Table */}
                {isOpen && (
                  <div className="border-t border-slate-800/80 bg-slate-950/45">
                    <div className="overflow-x-auto">
                      <table className="w-full text-left text-xs">
                        <thead className="border-b border-slate-800 uppercase text-slate-400">
                          <tr>
                            <th className="px-4 py-2.5">Application &amp; Team</th>
                            <th className="px-4 py-2.5">Observed → Target</th>
                            <th className="px-4 py-2.5">Lifecycle State</th>
                            <th className="px-4 py-2.5">PR / Ticket</th>
                            <th className="px-4 py-2.5">Actions</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800/70">
                          {targets.map((tgt) => {
                            const key = `${camp.id}:${tgt.id}`;
                            const prRes = prResults[key];
                            const isEditing = editingKey === key;
                            return (
                              <tr key={tgt.id} className="align-top hover:bg-slate-800/25">
                                <td className="px-4 py-3">
                                  <div className="flex flex-wrap items-center gap-1.5">
                                    {onSelectApp && tgt.app_id ? (
                                      <button
                                        onClick={() => onSelectApp(tgt.app_id)}
                                        className="font-semibold text-indigo-300 hover:underline"
                                      >
                                        {tgt.app_name}
                                      </button>
                                    ) : (
                                      <span className="font-semibold text-white">{tgt.app_name}</span>
                                    )}
                                    <EnvBadge env={tgt.environment} />
                                  </div>
                                  <div className="mt-0.5 text-[10px] text-slate-500">
                                    {tgt.team || 'unassigned'}
                                    {tgt.owner ? ` · ${tgt.owner}` : ''}
                                  </div>
                                  {tgt.notes && (
                                    <div className="mt-1 max-w-xs text-[11px] text-slate-300">{tgt.notes}</div>
                                  )}
                                </td>

                                <td className="px-4 py-3 font-mono text-[11px]">
                                  <div className="text-slate-200">{tgt.current_version || 'detected'}</div>
                                  {tgt.target_version && (
                                    <div className="text-emerald-300">→ {tgt.target_version}</div>
                                  )}
                                </td>

                                <td className="px-4 py-3">
                                  <TargetStateBadge state={tgt.state} />
                                </td>

                                <td className="px-4 py-3 font-mono text-[11px]">
                                  {tgt.pr_url ? (
                                    <a
                                      href={tgt.pr_url}
                                      target="_blank"
                                      rel="noreferrer"
                                      className="inline-flex items-center gap-1 text-cyan-300 hover:underline"
                                    >
                                      PR {tgt.pr_number ? `#${tgt.pr_number}` : 'Link'}
                                      <ExternalLink className="h-3 w-3" />
                                    </a>
                                  ) : (
                                    <span className="text-slate-500">No PR linked</span>
                                  )}
                                  {tgt.ticket_key && (
                                    <div className="mt-0.5 text-[10px] text-indigo-300">{tgt.ticket_key}</div>
                                  )}
                                </td>

                                <td className="px-4 py-3">
                                  {!canWrite ? (
                                    <span className="font-mono text-[10px] uppercase text-slate-500">
                                      Read-only
                                    </span>
                                  ) : (
                                    <div className="space-y-2">
                                      <div className="flex flex-wrap items-center gap-1.5">
                                        <button
                                          onClick={() => handleOpenPR(camp.id, tgt, false)}
                                          disabled={prBusyKey === key}
                                          className="inline-flex items-center gap-1 rounded border border-cyan-500/40 bg-cyan-500/15 px-2.5 py-1 text-[11px] font-semibold text-cyan-200 transition hover:bg-cyan-500/25 disabled:opacity-45"
                                        >
                                          <GitPullRequest className="h-3 w-3" />
                                          {prBusyKey === key ? 'Preparing...' : 'Open / Preview PR'}
                                        </button>
                                        <button
                                          onClick={() =>
                                            isEditing ? setEditingKey(null) : startEditTarget(camp.id, tgt)
                                          }
                                          className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-slate-300 transition hover:bg-slate-800"
                                        >
                                          <Edit3 className="h-3 w-3" />
                                          {isEditing ? 'Cancel' : 'Update'}
                                        </button>
                                      </div>

                                      {isEditing && (
                                        <div className="space-y-2 rounded-lg border border-indigo-500/35 bg-slate-950 p-2.5">
                                          <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-3">
                                            <select
                                              aria-label="Target state"
                                              value={editState}
                                              onChange={(e) => setEditState(e.target.value)}
                                              className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-white"
                                            >
                                              {TARGET_STATES.map((st) => (
                                                <option key={st.value} value={st.value}>
                                                  {st.label}
                                                </option>
                                              ))}
                                            </select>
                                            <input
                                              type="url"
                                              aria-label="PR URL"
                                              value={editPRUrl}
                                              onChange={(e) => setEditPRUrl(e.target.value)}
                                              placeholder="https://github.com/.../pull/12"
                                              className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-white placeholder-slate-500"
                                            />
                                            <input
                                              type="text"
                                              aria-label="Ticket key"
                                              value={editTicketKey}
                                              onChange={(e) => setEditTicketKey(e.target.value)}
                                              placeholder="SEC-142"
                                              className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-white placeholder-slate-500"
                                            />
                                          </div>
                                          <button
                                            onClick={() => saveEditTarget(camp.id, tgt.id)}
                                            disabled={savingEdit}
                                            className="rounded bg-indigo-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-indigo-500 disabled:opacity-45"
                                          >
                                            {savingEdit ? 'Saving...' : 'Save Target'}
                                          </button>
                                        </div>
                                      )}

                                      {prRes && (
                                        <div className="max-w-md space-y-1.5 rounded-lg border border-cyan-500/35 bg-slate-950 p-3 text-[11px]">
                                          <div className="flex items-center justify-between gap-2">
                                            <span className="font-mono text-[10px] font-bold uppercase text-cyan-300">
                                              {prRes.mode === 'live' ? 'Live PR Created' : 'Dry-Run PR Payload Preview'} ({prRes.provider})
                                            </span>
                                            <button
                                              onClick={() => copyPRBody(key, prRes.body || '')}
                                              className="inline-flex items-center gap-1 text-[10px] text-slate-300 hover:text-white"
                                            >
                                              {copiedPRKey === key ? (
                                                <Check className="h-3 w-3 text-emerald-400" />
                                              ) : (
                                                <Copy className="h-3 w-3" />
                                              )}
                                              {copiedPRKey === key ? 'Copied' : 'Copy Body'}
                                            </button>
                                          </div>
                                          <div className="font-semibold text-white">{prRes.title}</div>
                                          <div className="font-mono text-[10px] text-slate-400">
                                            Branch: {prRes.branch}
                                          </div>
                                          {prRes.pr_url && (
                                            <a
                                              href={prRes.pr_url}
                                              target="_blank"
                                              rel="noreferrer"
                                              className="inline-flex items-center gap-1 font-mono text-emerald-300 hover:underline"
                                            >
                                              {prRes.pr_url} <ExternalLink className="h-3 w-3" />
                                            </a>
                                          )}
                                          <p className="text-slate-400">{prRes.note}</p>
                                        </div>
                                      )}
                                    </div>
                                  )}
                                </td>
                              </tr>
                            );
                          })}
                          {targets.length === 0 && (
                            <tr>
                              <td colSpan={5} className="px-4 py-6 text-center text-slate-500">
                                Zero live production workloads currently matched this campaign target.
                              </td>
                            </tr>
                          )}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
