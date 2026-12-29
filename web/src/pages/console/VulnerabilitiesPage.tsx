import { useEffect, useState } from 'react';
import { api } from '../../lib';
import type { RemediationImpactResponse, VEXStatement, VulnerabilitySummary } from '../../lib';
import { countVulnerabilitySignals, filterVulnerabilities } from '../../utils/inventoryFilters';
import { ImpactSimulatorBanner } from './vulnerabilities/ImpactSimulatorBanner';
import { VEX_JUSTIFICATIONS, VexTriageModal, type VexTarget } from './vulnerabilities/VexTriageModal';
import { VulnFilterBar } from './vulnerabilities/VulnFilterBar';
import { VulnerabilityCard } from './vulnerabilities/VulnerabilityCard';

interface Props {
  vulns: VulnerabilitySummary[];
  onSelectApp: (appId: string) => void;
  canWriteVEX?: boolean;
  onVEXUpdated?: () => void;
}

const defaultExpiry = () => new Date(Date.now() + 30 * 86400 * 1000).toISOString().slice(0, 10);

export function VulnerabilitiesPage({ vulns, onSelectApp, canWriteVEX = true, onVEXUpdated }: Props) {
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
          onCopyCmd={handleCopyCmd}
          onSelectApp={onSelectApp}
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
    </div>
  );
}
