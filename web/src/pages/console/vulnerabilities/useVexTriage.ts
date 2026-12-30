import { useEffect, useMemo, useState } from 'react';
import { api } from '../../../lib';
import type { VEXStatement, VulnerabilitySummary } from '../../../lib';
import { VEX_JUSTIFICATIONS, type VexTarget } from './VexTriageModal';

const defaultExpiry = () => new Date(Date.now() + 30 * 86400 * 1000).toISOString().slice(0, 10);

export function useVexTriage(vulns: VulnerabilitySummary[], onVEXUpdated?: () => void) {
  const [vexStatements, setVexStatements] = useState<VEXStatement[]>([]);
  const [vexTarget, setVexTarget] = useState<VexTarget | null>(null);
  const [vexStatus, setVexStatus] = useState('risk_accepted');
  const [vexJustification, setVexJustification] = useState(VEX_JUSTIFICATIONS[1]);
  const [vexImpact, setVexImpact] = useState('');
  const [vexExpires, setVexExpires] = useState(defaultExpiry);
  const [vexError, setVexError] = useState('');
  const [vexSaving, setVexSaving] = useState(false);
  const [revokingId, setRevokingId] = useState<number | null>(null);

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

  const vexByKey = useMemo(() => {
    const map = new Map<string, VEXStatement>();
    for (const st of vexStatements) {
      map.set(`${st.cve_id}::${st.app_id}`, st);
    }
    return map;
  }, [vexStatements]);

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

  const handleDraftApproved = async () => {
    const freshVex = await api.listVEX().catch(() => vexStatements);
    if (Array.isArray(freshVex)) {
      setVexStatements(freshVex);
    }
    onVEXUpdated?.();
  };

  return {
    vexByKey,
    vexTarget,
    vexStatus,
    vexJustification,
    vexImpact,
    vexExpires,
    vexError,
    vexSaving,
    revokingId,
    setVexStatus,
    setVexJustification,
    setVexImpact,
    setVexExpires,
    closeVEXModal: () => setVexTarget(null),
    openVEXModal,
    handleRevokeVEX,
    handleSaveVEX,
    handleDraftApproved,
  };
}
