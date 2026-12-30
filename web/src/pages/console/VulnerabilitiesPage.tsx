import { useEffect, useState } from 'react';
import { api } from '../../lib';
import type {
  RemediationImpactItem,
  RemediationImpactResponse,
  RemediationPRRequest,
  VulnerabilitySummary,
} from '../../lib';
import { useRemediationPR } from '../../hooks';
import { RemediationPRModal } from '../../components/ui';
import { countVulnerabilitySignals, filterVulnerabilities } from '../../utils/inventoryFilters';
import { ImpactSimulatorBanner } from './vulnerabilities/ImpactSimulatorBanner';
import { VexDraftsQueuePanel } from './vulnerabilities/VexDraftsQueuePanel';
import { VexTriageModal } from './vulnerabilities/VexTriageModal';
import { VulnFilterBar } from './vulnerabilities/VulnFilterBar';
import { VulnerabilityCard } from './vulnerabilities/VulnerabilityCard';
import { useVexTriage } from './vulnerabilities/useVexTriage';

interface Props {
  vulns: VulnerabilitySummary[];
  onSelectApp: (appId: string) => void;
  canWriteVEX?: boolean;
  canAdmin?: boolean;
  role?: string;
  onVEXUpdated?: () => void;
}

function useRemediationImpact(vulns: VulnerabilitySummary[]): RemediationImpactResponse | null {
  const [impact, setImpact] = useState<RemediationImpactResponse | null>(null);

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

  return impact;
}

function buildImpactFixPRRequest(
  fix: RemediationImpactItem,
  dryRun: boolean,
  useLlm: boolean
): RemediationPRRequest {
  const primaryApp = (fix.affected_apps || [])[0];
  return {
    app_id: primaryApp?.app_id || '',
    package_name: fix.package_name,
    current_version: (fix.current_versions || [])[0] || '',
    target_version: fix.recommended_version || '',
    cve_id: (fix.cve_ids || [])[0] || '',
    dry_run: dryRun,
    use_llm: useLlm,
  };
}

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
  const [copiedCmd, setCopiedCmd] = useState('');

  const impact = useRemediationImpact(vulns);
  const pr = useRemediationPR(true);
  const vex = useVexTriage(vulns, onVEXUpdated);

  const handleFixPRFromImpact = (fix: RemediationImpactItem, dryRun: boolean) => {
    pr.runRemediationPR(buildImpactFixPRRequest(fix, dryRun, Boolean(pr.botStatus?.llm_enabled)));
  };

  const handleCopyCmd = (pkgName: string, cmd: string) => {
    navigator.clipboard?.writeText(cmd);
    setCopiedCmd(pkgName);
    setTimeout(() => setCopiedCmd(''), 1500);
  };

  const { kevCount, exploitableCount, loadedCount } = countVulnerabilitySignals(vulns);
  const filtered = filterVulnerabilities(vulns, sevFilter, search);
  const livePRHandler =
    pr.prLastReq && canOpenFixPR ? () => pr.runRemediationPR({ ...pr.prLastReq!, dry_run: false }) : undefined;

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
        onApproved={vex.handleDraftApproved}
      />

      <div className="space-y-2.5">
        {filtered.map((v) => (
          <VulnerabilityCard
            key={v.id}
            vuln={v}
            isOpen={!!expanded[v.id]}
            vexByKey={vex.vexByKey}
            canWriteVEX={canWriteVEX}
            revokingId={vex.revokingId}
            onToggle={() => setExpanded((p) => ({ ...p, [v.id]: !p[v.id] }))}
            onSelectApp={onSelectApp}
            onOpenVEX={vex.openVEXModal}
            onRevokeVEX={vex.handleRevokeVEX}
          />
        ))}

        {filtered.length === 0 && (
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-10 text-center text-sm text-slate-500">
            No matching vulnerabilities found. Click &quot;Sync CVEs&quot; to query OSV.dev against your current SBOM
            inventory.
          </div>
        )}
      </div>

      {vex.vexTarget && (
        <VexTriageModal
          target={vex.vexTarget}
          status={vex.vexStatus}
          justification={vex.vexJustification}
          impact={vex.vexImpact}
          expires={vex.vexExpires}
          error={vex.vexError}
          saving={vex.vexSaving}
          revokingId={vex.revokingId}
          onStatusChange={vex.setVexStatus}
          onJustificationChange={vex.setVexJustification}
          onImpactChange={vex.setVexImpact}
          onExpiresChange={vex.setVexExpires}
          onRevoke={vex.handleRevokeVEX}
          onSave={vex.handleSaveVEX}
          onClose={vex.closeVEXModal}
        />
      )}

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
