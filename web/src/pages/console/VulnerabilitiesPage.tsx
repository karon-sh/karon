import { useEffect, useState } from 'react';
import { api } from '../../lib';
import type {
  BotStatusResponse,
  RemediationImpactItem,
  RemediationImpactResponse,
  RemediationPRRequest,
  RemediationPRResponse,
  VEXStatement,
  VulnerabilitySummary,
} from '../../lib';
import { RemediationPRModal } from '../../components/ui';
import { countVulnerabilitySignals, filterVulnerabilities } from '../../utils/inventoryFilters';
import { ImpactSimulatorBanner } from './vulnerabilities/ImpactSimulatorBanner';
import { VexDraftsQueuePanel } from './vulnerabilities/VexDraftsQueuePanel';
import { VEX_JUSTIFICATIONS, VexTriageModal, type VexTarget } from './vulnerabilities/VexTriageModal';
import { VulnFilterBar } from './vulnerabilities/VulnFilterBar';
import { VulnerabilityCard } from './vulnerabilities/VulnerabilityCard';

interface Props {
  vulns: VulnerabilitySummary[];
  onSelectApp: (appId: string) => void;
  canWriteVEX?: boolean;
  canAdmin?: boolean;
  role?: string;
  onVEXUpdated?: () => void;
}

const defaultExpiry = () => new Date(Date.now() + 30 * 86400 * 1000).toISOString().slice(0, 10);

export function VulnerabilitiesPage({
  vulns,
  onSelectApp,
  canWriteVEX = true,
  canAdmin,
  role = '',
  onVEXUpdated,
}: Props) {
  const isReadOnlyRole = !canWriteVEX || role === 'security_auditor' || role === 'viewer';
  const canOpenFixPR = !isReadOnlyRole;
  const canApproveDrafts = !isReadOnlyRole && ((canAdmin ?? canWriteVEX) || role === 'appsec');

  const [search, setSearch] = useState('');
  const [sevFilter, setSevFilter] = useState('ALL');
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const [vexStatements, setVexStatements] = useState<VEXStatement[]>([]);
  const [vexTarget, setVexTarget] = useState<VexTarget | null>(null);
  const [vexStatus, setVexStatus] = useState('risk_accepted');
  const [vexJustification, setVexJustification] = useState(VEX_JUSTIFICATIONS[1]);
  const [vexImpact, setVexImpact] = useState('');
  const [vexExpires, setVexExpires] = useState(defaultExpiry);
  const [vexError, setVexError] = useState('');
  const [vexSaving, setVexSaving] = useState(false);
  const [revokingId, setRevokingId] = useState<number | null>(null);
  const [impact, setImpact] = useState<RemediationImpactResponse | null>(null);
  const [copiedCmd, setCopiedCmd] = useState('');

  const [botStatus, setBotStatus] = useState<BotStatusResponse | null>(null);
  const [prModalOpen, setPrModalOpen] = useState(false);
  const [prLoading, setPrLoading] = useState(false);
  const [prError, setPrError] = useState('');
  const [prResult, setPrResult] = useState<RemediationPRResponse | null>(null);
  const [prLastReq, setPrLastReq] = useState<RemediationPRRequest | null>(null);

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
      .getRemediationImpact(3)
      .then((res) => {
        if (!cancelled && res && Array.isArray(res.top_fixes)) setImpact(res);
      })
      .catch(() => {
        if (!cancelled) setImpact(null);
      });
    return () => {
      cancelled = true;
    };
  }, [vulns]);

  useEffect(() => {
    let cancelled = false;
    api
      .listVEX()
      .then((list) => {
        if (!cancelled) setVexStatements(Array.isArray(list) ? list : []);
      })
      .catch(() => {
        if (!cancelled) setVexStatements([]);
      });
    return () => {
      cancelled = true;
    };
  }, [vulns]);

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

  const handleFixPRFromImpact = (fix: RemediationImpactItem, dryRun: boolean) => {
    const primaryApp = (fix.affected_apps || [])[0];
    runRemediationPR({
      app_id: primaryApp?.app_id || '',
      package_name: fix.package_name,
      current_version: (fix.current_versions || [])[0] || '',
      target_version: fix.recommended_version || '',
      cve_id: (fix.cve_ids || [])[0] || '',
      dry_run: dryRun,
      use_llm: Boolean(botStatus?.llm_enabled),
    });
  };

  const handleDraftApproved = async () => {
    const freshVex = await api.listVEX().catch(() => vexStatements);
    if (Array.isArray(freshVex)) {
      setVexStatements(freshVex);
    }
    onVEXUpdated?.();
  };

  const vexByKey = new Map<string, VEXStatement>();
  for (const st of vexStatements) {
    vexByKey.set(`${st.cve_id}::${st.app_id}`, st);
  }

  const openVEXModal = (cveId: string, appId: string, appName: string) => {
    const existing = vexByKey.get(`${cveId}::${appId}`);
    setVexError('');
    setVexStatus(existing?.status || 'risk_accepted');
    setVexJustification(existing?.justification || VEX_JUSTIFICATIONS[1]);
    setVexImpact(existing?.impact_statement || '');
    setVexExpires(existing?.expires_at ? existing.expires_at.slice(0, 10) : defaultExpiry());
    setVexTarget({ cveId, appId, appName, existingId: existing?.id });
  };

  const handleRevokeVEX = async (id: number) => {
    setRevokingId(id);
    setVexError('');
    try {
      await api.deleteVEX(id);
      setVexStatements((prev) => prev.filter((st) => st.id !== id));
      if (vexTarget?.existingId === id) setVexTarget(null);
      onVEXUpdated?.();
    } catch (e) {
      setVexError(String(e));
    } finally {
      setRevokingId(null);
    }
  };

  const handleSaveVEX = async () => {
    if (!vexTarget) return;
    setVexSaving(true);
    setVexError('');
    try {
      await api.saveVEX({
        cve_id: vexTarget.cveId,
        app_id: vexTarget.appId,
        status: vexStatus,
        justification: vexJustification,
        impact_statement: vexImpact,
        expires_at: vexStatus === 'risk_accepted' ? vexExpires : '',
      });
      setVexTarget(null);
      setVexImpact('');
      onVEXUpdated?.();
    } catch (e) {
      setVexError(String(e));
    } finally {
      setVexSaving(false);
    }
  };

  const handleCopyCmd = (pkgName: string, cmd: string) => {
    navigator.clipboard?.writeText(cmd);
    setCopiedCmd(pkgName);
    setTimeout(() => setCopiedCmd(''), 1500);
  };

  const { kevCount, exploitableCount, loadedCount } = countVulnerabilitySignals(vulns);
  const filtered = filterVulnerabilities(vulns, sevFilter, search);

  return (
    <div className="space-y-4">
      {impact && impact.top_fixes.length > 0 && (
        <ImpactSimulatorBanner
          impact={impact}
          copiedCmd={copiedCmd}
          canOpenFixPR={canOpenFixPR}
          onCopyCmd={handleCopyCmd}
          onSelectApp={onSelectApp}
          onPreviewFixPR={(fix) => handleFixPRFromImpact(fix, true)}
          onOpenFixPR={(fix) => handleFixPRFromImpact(fix, false)}
        />
      )}

      <VulnFilterBar
        search={search}
        sevFilter={sevFilter}
        kevCount={kevCount}
        exploitableCount={exploitableCount}
        loadedCount={loadedCount}
        onSearchChange={setSearch}
        onSevFilterChange={setSevFilter}
      />

      <VexDraftsQueuePanel
        refreshTrigger={vulns}
        isReadOnlyRole={isReadOnlyRole}
        canApproveDrafts={canApproveDrafts}
        onSelectApp={onSelectApp}
        onApproved={handleDraftApproved}
      />

      <div className="space-y-2.5">
        {filtered.map((v) => (
          <VulnerabilityCard
            key={v.id}
            vuln={v}
            isOpen={!!expanded[v.id]}
            vexByKey={vexByKey}
            canWriteVEX={canWriteVEX}
            revokingId={revokingId}
            onToggle={() => setExpanded((p) => ({ ...p, [v.id]: !p[v.id] }))}
            onSelectApp={onSelectApp}
            onOpenVEX={openVEXModal}
            onRevokeVEX={handleRevokeVEX}
          />
        ))}

        {filtered.length === 0 && (
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-10 text-center text-sm text-slate-500">
            No matching vulnerabilities found. Click &quot;Sync CVEs&quot; to query OSV.dev against your current SBOM
            inventory.
          </div>
        )}
      </div>

      {vexTarget && (
        <VexTriageModal
          target={vexTarget}
          status={vexStatus}
          justification={vexJustification}
          impact={vexImpact}
          expires={vexExpires}
          error={vexError}
          saving={vexSaving}
          revokingId={revokingId}
          onStatusChange={setVexStatus}
          onJustificationChange={setVexJustification}
          onImpactChange={setVexImpact}
          onExpiresChange={setVexExpires}
          onRevoke={handleRevokeVEX}
          onSave={handleSaveVEX}
          onClose={() => setVexTarget(null)}
        />
      )}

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
