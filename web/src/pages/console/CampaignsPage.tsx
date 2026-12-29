import { useCallback, useEffect, useState } from 'react';
import { RefreshCw, Target } from 'lucide-react';
import { api } from '../../lib';
import type {
  CampaignCreateRequest,
  CampaignPRResponse,
  CampaignTarget,
  CampaignTargetState,
  RemediationCampaign,
} from '../../lib';
import { CampaignsHeaderAndKpis } from './campaigns/CampaignsHeader';
import { CampaignFormDrawer } from './campaigns/CampaignFormDrawer';
import { CampaignCard } from './campaigns/CampaignCard';

interface Props {
  onSelectApp?: (appId: string) => void;
  canWrite?: boolean;
  canAdmin?: boolean;
  onCampaignsUpdated?: () => void;
}

function buildInitialExpanded(list: RemediationCampaign[]): Record<string, boolean> {
  const next: Record<string, boolean> = {};
  list.forEach((c, idx) => {
    if (c.status === 'active' || idx === 0) next[c.id] = true;
  });
  return next;
}

function replaceCampaign(list: RemediationCampaign[], updated: RemediationCampaign): RemediationCampaign[] {
  return list.map((c) => (c.id === updated.id ? updated : c));
}

async function refreshCampaignAfterLivePR(
  campaignId: string,
  res: CampaignPRResponse,
  onRefresh: (c: RemediationCampaign) => void,
  onUpdated?: () => void
) {
  if (res.mode !== 'live' || !res.pr_url) return;
  const refreshed = await api.getCampaign(campaignId).catch(() => null);
  if (refreshed) onRefresh(refreshed);
  onUpdated?.();
}

export function CampaignsPage({ onSelectApp, canWrite = true, canAdmin = true, onCampaignsUpdated }: Props) {
  const [campaigns, setCampaigns] = useState<RemediationCampaign[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [creating, setCreating] = useState(false);
  const [createErr, setCreateErr] = useState('');
  const [verifyingId, setVerifyingId] = useState<string | null>(null);
  const [verifyFeedback, setVerifyFeedback] = useState<Record<string, string>>({});
  const [actionErr, setActionErr] = useState('');
  const [prBusyKey, setPrBusyKey] = useState<string | null>(null);
  const [prResults, setPrResults] = useState<Record<string, CampaignPRResponse>>({});
  const [copiedPRKey, setCopiedPRKey] = useState('');

  const load = useCallback(() => {
    setLoading(true);
    setError('');
    api
      .listCampaigns()
      .then((res) => {
        const list = Array.isArray(res) ? res : [];
        setCampaigns(list);
        setExpanded((prev) => (Object.keys(prev).length > 0 ? prev : buildInitialExpanded(list)));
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

  const handleCreateCampaign = async (req: CampaignCreateRequest): Promise<boolean> => {
    if (!canWrite) return false;
    setCreateErr('');
    if (!req.title || !req.target_query) {
      setCreateErr('Campaign title and target query are required.');
      return false;
    }
    setCreating(true);
    try {
      const created = await api.createCampaign(req);
      setCampaigns((prev) => [created, ...prev]);
      setExpanded((prev) => ({ ...prev, [created.id]: true }));
      setDrawerOpen(false);
      onCampaignsUpdated?.();
      return true;
    } catch (err) {
      setCreateErr(String(err));
      return false;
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
      if (res?.campaign) setCampaigns((prev) => replaceCampaign(prev, res.campaign));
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

  const handleOpenPR = async (campaignId: string, target: CampaignTarget) => {
    if (!canWrite) return;
    const key = `${campaignId}:${target.id}`;
    setPrBusyKey(key);
    setActionErr('');
    try {
      const res = await api.openCampaignTargetPR(campaignId, target.id, false);
      setPrResults((prev) => ({ ...prev, [key]: res }));
      await refreshCampaignAfterLivePR(
        campaignId,
        res,
        (refreshed) => setCampaigns((prev) => replaceCampaign(prev, refreshed)),
        onCampaignsUpdated
      );
    } catch (err) {
      setActionErr(String(err));
    } finally {
      setPrBusyKey(null);
    }
  };

  const handleSaveEdit = async (
    campaignId: string,
    targetId: number,
    patch: { state: CampaignTargetState; pr_url: string; ticket_key: string }
  ): Promise<boolean> => {
    if (!canWrite) return false;
    setActionErr('');
    try {
      const updated = await api.patchCampaign(campaignId, { target_id: targetId, ...patch });
      setCampaigns((prev) => replaceCampaign(prev, updated));
      onCampaignsUpdated?.();
      return true;
    } catch (err) {
      setActionErr(String(err));
      return false;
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
      <CampaignsHeaderAndKpis
        campaigns={campaigns}
        canWrite={canWrite}
        onToggleDrawer={() => setDrawerOpen((prev) => !prev)}
      />

      {drawerOpen && canWrite && (
        <CampaignFormDrawer
          creating={creating}
          createErr={createErr}
          onCreate={handleCreateCampaign}
          onClose={() => setDrawerOpen(false)}
        />
      )}

      {actionErr && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-950/30 px-4 py-3 text-xs text-rose-200">
          {actionErr}
        </div>
      )}

      {campaigns.length === 0 ? (
        <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-10 text-center">
          <Target className="mx-auto h-8 w-8 text-slate-600" />
          <h3 className="mt-3 text-sm font-semibold text-white">No remediation campaigns created yet</h3>
          <p className="mt-1 text-xs text-slate-400">
            Launch a campaign against any CVE, SBOM package, EOL runtime, weak TLS cert, or AI posture finding to
            auto-discover live production targets and verify elimination end-to-end.
          </p>
        </div>
      ) : (
        <div className="space-y-4">
          {campaigns.map((camp) => (
            <CampaignCard
              key={camp.id}
              campaign={camp}
              isOpen={!!expanded[camp.id]}
              canWrite={canWrite}
              canAdmin={canAdmin}
              verifying={verifyingId === camp.id}
              verifyFeedback={verifyFeedback[camp.id]}
              prBusyKey={prBusyKey}
              prResults={prResults}
              copiedPRKey={copiedPRKey}
              onToggle={() => setExpanded((prev) => ({ ...prev, [camp.id]: !prev[camp.id] }))}
              onVerify={handleVerifyCampaign}
              onDelete={handleDeleteCampaign}
              onSelectApp={onSelectApp}
              onOpenPR={handleOpenPR}
              onCopyPRBody={copyPRBody}
              onSaveEdit={handleSaveEdit}
            />
          ))}
        </div>
      )}
    </div>
  );
}
