import { useEffect, useState } from 'react';
import { api } from '../../lib';
import type { PolicyEvaluationReport, PolicySchemaResponse } from '../../lib';
import { FALLBACK_POLICY_SCHEMA } from './policies/policyHelpers';
import { PolicyGateHeader } from './policies/PolicyGateHeader';
import { PolicySchemaDrawer } from './policies/PolicySchemaDrawer';
import { PolicyRuleCard } from './policies/PolicyRuleCard';

interface Props {
  onSelectApp: (appId: string) => void;
}

export function PoliciesPage({ onSelectApp }: Props) {
  const [failOn, setFailOn] = useState<string>('high');
  const [report, setReport] = useState<PolicyEvaluationReport | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const [copiedCmd, setCopiedCmd] = useState(false);

  const [schemaOpen, setSchemaOpen] = useState(false);
  const [schema, setSchema] = useState<PolicySchemaResponse | null>(null);
  const [schemaLoading, setSchemaLoading] = useState(false);
  const [copiedYaml, setCopiedYaml] = useState(false);

  useEffect(() => {
    setLoading(true);
    api
      .evaluatePolicies({ fail_on: failOn })
      .then((res) => {
        setReport(res);
        setError('');
        const initExp: Record<string, boolean> = {};
        for (const r of res.results || []) {
          if (r.status === 'FAIL') initExp[r.rule.id] = true;
        }
        setExpanded(initExp);
      })
      .catch((e) => setError(String(e)))
      .finally(() => setLoading(false));
  }, [failOn]);

  const toggleSchemaDrawer = () => {
    const nextOpen = !schemaOpen;
    setSchemaOpen(nextOpen);
    if (!nextOpen || schema || schemaLoading) return;
    setSchemaLoading(true);
    api
      .getPolicySchema()
      .then((res) => setSchema(res && (Array.isArray(res.predicates) || res.starter_yaml) ? res : FALLBACK_POLICY_SCHEMA))
      .catch(() => setSchema(FALLBACK_POLICY_SCHEMA))
      .finally(() => setSchemaLoading(false));
  };

  const gateCmd = `curl -sf "$KARON_SERVER_URL/api/v1/policies/evaluate?fail_on=${failOn}" | jq -e '.overall_status == "PASS"'`;

  const copyGateCmd = () => {
    navigator.clipboard?.writeText(gateCmd);
    setCopiedCmd(true);
    setTimeout(() => setCopiedCmd(false), 1800);
  };

  const effectiveSchema = schema || FALLBACK_POLICY_SCHEMA;
  const copyStarterYaml = () => {
    navigator.clipboard?.writeText(effectiveSchema.starter_yaml || '');
    setCopiedYaml(true);
    setTimeout(() => setCopiedYaml(false), 1800);
  };

  if (loading) {
    return <div className="py-12 text-center text-sm text-slate-400">Evaluating runtime governance policies...</div>;
  }
  if (error || !report) {
    return (
      <div className="rounded-xl border border-rose-500/40 bg-rose-950/30 p-4 text-xs text-rose-200">
        Failed to evaluate policies: {error || 'Unknown error'}
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <PolicyGateHeader
        report={report}
        failOn={failOn}
        schemaOpen={schemaOpen}
        gateCmd={gateCmd}
        copiedCmd={copiedCmd}
        onSelectFailOn={setFailOn}
        onToggleSchema={toggleSchemaDrawer}
        onCopyGateCmd={copyGateCmd}
      />

      {schemaOpen && (
        <PolicySchemaDrawer
          schema={effectiveSchema}
          loading={schemaLoading}
          copiedYaml={copiedYaml}
          onCopyYaml={copyStarterYaml}
        />
      )}

      <div className="space-y-3">
        {(report.results || []).map((res) => (
          <PolicyRuleCard
            key={res.rule.id}
            result={res}
            isOpen={!!expanded[res.rule.id]}
            onToggle={() => setExpanded((prev) => ({ ...prev, [res.rule.id]: !prev[res.rule.id] }))}
            onSelectApp={onSelectApp}
          />
        ))}
      </div>
    </div>
  );
}
