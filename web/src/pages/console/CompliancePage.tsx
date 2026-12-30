import { useEffect, useState } from 'react';
import { api } from '../../lib';
import type {
  ComplianceDraftNotesResponse,
  ComplianceFrameworkInfo,
  ComplianceReport,
  TLSCertView,
} from '../../lib';
import { useBotStatus } from '../../hooks';
import { FALLBACK_FRAMEWORKS, FALLBACK_STARTER_YAML } from './compliance/complianceDefaults';
import { ComplianceControlsList, ComplianceSummaryCard } from './compliance/ComplianceControlCard';
import { ComplianceCertsTable } from './compliance/ComplianceCertsTable';
import { ComplianceDraftNotesPanel } from './compliance/ComplianceDraftNotesPanel';
import { ComplianceToolbar, CustomYamlTemplateDrawer } from './compliance/ComplianceToolbar';

function useComplianceCatalog() {
  const [frameworks, setFrameworks] = useState<ComplianceFrameworkInfo[]>(FALLBACK_FRAMEWORKS);
  const [starterYaml, setStarterYaml] = useState<string>(FALLBACK_STARTER_YAML);

  useEffect(() => {
    let cancelled = false;
    api
      .listComplianceFrameworks()
      .then((res) => {
        if (cancelled) return;
        if (Array.isArray(res?.frameworks) && res.frameworks.length > 0) setFrameworks(res.frameworks);
        if (res?.starter_yaml?.trim()) setStarterYaml(res.starter_yaml);
      })
      .catch(() => {
        // Gracefully retain built-in fallback list on older servers or offline mocks
      });
    return () => {
      cancelled = true;
    };
  }, []);

  return { frameworks, starterYaml };
}

function useComplianceReport(framework: string) {
  const [report, setReport] = useState<ComplianceReport | null>(null);
  const [certs, setCerts] = useState<TLSCertView[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError('');
    Promise.all([api.getCompliance(framework), api.listCertificates()])
      .then(([rep, certList]) => {
        if (cancelled) return;
        setReport(rep);
        setCerts(Array.isArray(certList) ? certList : []);
        setError('');
      })
      .catch((e) => {
        if (cancelled) return;
        setReport(null);
        setError(String(e));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [framework]);

  return { report, certs, loading, error };
}

export function CompliancePage() {
  const { frameworks, starterYaml } = useComplianceCatalog();
  const [framework, setFramework] = useState('dora');
  const { report, certs, loading, error } = useComplianceReport(framework);
  const botStatus = useBotStatus(true);

  const [yamlDrawerOpen, setYamlDrawerOpen] = useState(false);
  const [copiedYaml, setCopiedYaml] = useState(false);
  const [draftNotes, setDraftNotes] = useState<ComplianceDraftNotesResponse | null>(null);
  const [draftNotesLoading, setDraftNotesLoading] = useState(false);
  const [draftNotesError, setDraftNotesError] = useState('');

  useEffect(() => {
    setDraftNotes(null);
    setDraftNotesError('');
  }, [framework]);

  const handleLoadDraftNotes = async () => {
    setDraftNotesLoading(true);
    setDraftNotesError('');
    try {
      const res = await api.getComplianceDraftNotes(framework, Boolean(botStatus?.llm_enabled));
      setDraftNotes(res);
    } catch (e) {
      setDraftNotesError(String(e));
    } finally {
      setDraftNotesLoading(false);
    }
  };

  const copyYaml = () => {
    navigator.clipboard?.writeText(starterYaml);
    setCopiedYaml(true);
    setTimeout(() => setCopiedYaml(false), 1800);
  };

  const activeFwMeta = frameworks.find((f) => f.id === framework);
  const isCustomSource = (report?.source || activeFwMeta?.source || 'builtin') === 'custom';

  return (
    <div className="space-y-6">
      <ComplianceToolbar
        frameworks={frameworks}
        selectedFramework={framework}
        report={report}
        yamlDrawerOpen={yamlDrawerOpen}
        draftNotesLoading={draftNotesLoading}
        onSelectFramework={setFramework}
        onToggleYamlDrawer={() => setYamlDrawerOpen((prev) => !prev)}
        onLoadDraftNotes={handleLoadDraftNotes}
      />

      <CustomYamlTemplateDrawer
        open={yamlDrawerOpen}
        starterYaml={starterYaml}
        copiedYaml={copiedYaml}
        onCopyYaml={copyYaml}
      />

      {loading && (
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-10 text-center text-sm text-slate-400">
          Evaluating live technical compliance controls...
        </div>
      )}
      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-950/30 p-4 text-xs text-rose-200">{error}</div>
      )}

      {!loading && report && (
        <>
          <ComplianceSummaryCard report={report} activeFwMeta={activeFwMeta} isCustomSource={isCustomSource} />
          <ComplianceDraftNotesPanel draftNotes={draftNotes} error={draftNotesError} />
          <ComplianceControlsList controls={report.controls || []} />
          <ComplianceCertsTable certs={certs} />
        </>
      )}
    </div>
  );
}
