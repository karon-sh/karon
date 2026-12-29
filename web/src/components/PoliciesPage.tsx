import { useEffect, useState } from 'react';
import {
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Code2,
  Copy,
  ShieldCheck,
  Terminal,
  XCircle,
} from 'lucide-react';
import { api } from '../api';
import type { PolicyEvaluationReport, PolicyMatch, PolicySchemaResponse } from '../types';
import { EnvBadge, SeverityBadge } from './Badges';

interface Props {
  onSelectApp: (appId: string) => void;
}

const THRESHOLDS = ['critical', 'high', 'medium', 'low'] as const;

const FALLBACK_POLICY_SCHEMA: PolicySchemaResponse = {
  supported_types: [
    'no_kev_exposed',
    'no_prod_eol',
    'no_expiring_tls',
    'no_high_risk_license',
    'no_shadow_procs',
    'require_provenance',
    'no_critical_posture',
    'no_mutable_container_tags',
    'no_weak_crypto',
    'no_exposed_mcp_servers',
    'custom_predicate',
  ],
  predicates: [
    { yaml_key: 'environment', type: 'string', description: 'Filter by application environment', example: 'prod' },
    { yaml_key: 'criticality', type: 'string', description: 'Filter by application criticality tier', example: 'tier-1' },
    { yaml_key: 'runtime', type: 'string', description: 'Match live process runtime name', example: 'java' },
    { yaml_key: 'runtime_version_lt', type: 'string', description: 'Match runtime versions lower than threshold', example: '17' },
    { yaml_key: 'weak_crypto', type: 'bool', description: 'Match weak classical cryptography', example: 'true' },
    { yaml_key: 'ai_sdk_detected', type: 'bool', description: 'Match apps shipping SaaS LLM/Agent SDKs', example: 'true' },
    { yaml_key: 'mcp_server_detected', type: 'bool', description: 'Match live MCP servers or MCP SDKs', example: 'true' },
  ],
  starter_yaml: `# Karon Custom Runtime Governance Policies (pass via --policy-file or KARON_POLICY_FILE)
rules:
  - id: require-java-17-prod
    name: Production Java Workloads Must Run Java 17+
    severity: high
    enabled: true
    type: custom_predicate
    description: Flag any production workload still running a Java runtime older than 17.
    remediation: Upgrade JVM to Java 21 LTS and rebuild deployment artifacts.
    match:
      environment: prod
      runtime: java
      runtime_version_lt: "17"
`,
};

function formatMatchPredicates(match?: PolicyMatch | null): { key: string; value: string }[] {
  if (!match) return [];
  const chips: { key: string; value: string }[] = [];
  if (match.environment) chips.push({ key: 'environment', value: match.environment });
  if (match.criticality) chips.push({ key: 'criticality', value: match.criticality });
  if (match.business_unit) chips.push({ key: 'business_unit', value: match.business_unit });
  if (match.team) chips.push({ key: 'team', value: match.team });
  if (match.platform) chips.push({ key: 'platform', value: match.platform });
  if (match.runtime) chips.push({ key: 'runtime', value: match.runtime });
  if (match.runtime_version_lt) chips.push({ key: 'runtime_version_lt', value: `< ${match.runtime_version_lt}` });
  if (match.component_match) chips.push({ key: 'component_match', value: match.component_match });
  if (match.license_in && match.license_in.length > 0) {
    chips.push({ key: 'license_in', value: match.license_in.join(', ') });
  }
  if (match.exposure_in && match.exposure_in.length > 0) {
    chips.push({ key: 'exposure_in', value: match.exposure_in.join(', ') });
  }
  if (match.posture_check_in && match.posture_check_in.length > 0) {
    chips.push({ key: 'posture_check_in', value: match.posture_check_in.join(', ') });
  }
  if (match.max_tls_days && match.max_tls_days > 0) {
    chips.push({ key: 'max_tls_days', value: `<= ${match.max_tls_days}d` });
  }
  if (match.weak_crypto) chips.push({ key: 'weak_crypto', value: 'true' });
  if (match.quantum_vulnerable) chips.push({ key: 'quantum_vulnerable', value: 'true' });
  if (match.ai_sdk_detected) chips.push({ key: 'ai_sdk_detected', value: 'true' });
  if (match.mcp_server_detected) chips.push({ key: 'mcp_server_detected', value: 'true' });
  if (match.min_cvss && match.min_cvss > 0) {
    chips.push({ key: 'min_cvss', value: `>= ${match.min_cvss}` });
  }
  if (match.require_loaded) chips.push({ key: 'require_loaded', value: 'true' });
  if (match.require_signed_image) chips.push({ key: 'require_signed_image', value: 'true' });
  return chips;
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
        // Auto-expand failing rules for immediate visibility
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
    if (nextOpen && !schema && !schemaLoading) {
      setSchemaLoading(true);
      api
        .getPolicySchema()
        .then((res) => {
          if (res && (Array.isArray(res.predicates) || res.starter_yaml)) {
            setSchema(res);
          } else {
            setSchema(FALLBACK_POLICY_SCHEMA);
          }
        })
        .catch(() => {
          setSchema(FALLBACK_POLICY_SCHEMA);
        })
        .finally(() => setSchemaLoading(false));
    }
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

  const passed = report.overall_status === 'PASS';

  return (
    <div className="space-y-6">
      {/* Gate Status Header */}
      <div
        className={`rounded-xl border p-5 ${
          passed
            ? 'border-emerald-500/40 bg-emerald-950/20'
            : 'border-rose-500/45 bg-rose-950/25'
        }`}
      >
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-start gap-3">
            {passed ? (
              <ShieldCheck className="mt-0.5 h-7 w-7 shrink-0 text-emerald-400" />
            ) : (
              <XCircle className="mt-0.5 h-7 w-7 shrink-0 text-rose-400" />
            )}
            <div>
              <div className="flex flex-wrap items-center gap-2.5">
                <span
                  className={`rounded-md border px-2.5 py-0.5 font-mono text-xs font-bold uppercase ${
                    passed
                      ? 'border-emerald-400/50 bg-emerald-500/20 text-emerald-200'
                      : 'border-rose-400/50 bg-rose-500/20 text-rose-200'
                  }`}
                >
                  POLICY GATE: {report.overall_status}
                </span>
                <span className="font-mono text-xs text-slate-300">
                  {report.passed_rules}/{report.total_rules} rules passing · {report.total_violations} violation(s)
                </span>
              </div>
              <p className="mt-1.5 text-xs text-slate-300">
                Source: <code className="text-indigo-300">{report.policy_source}</code> · Set{' '}
                <code className="text-slate-200">KARON_POLICY_FILE=/etc/karon/policy.yaml</code> on{' '}
                <code className="text-slate-200">karon-server</code> to customize rules.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              onClick={toggleSchemaDrawer}
              className="inline-flex items-center gap-1.5 rounded-lg border border-indigo-500/40 bg-indigo-950/35 px-3 py-1.5 text-xs font-medium text-indigo-200 transition hover:bg-indigo-950/60"
            >
              <Code2 className="h-3.5 w-3.5" />
              <span>Custom Policy YAML Schema &amp; Starter Template</span>
              {schemaOpen ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
            </button>

            <div className="flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-950/70 p-1">
              <span className="px-2 text-[11px] font-medium text-slate-400">Fail on:</span>
              {THRESHOLDS.map((t) => (
                <button
                  key={t}
                  onClick={() => setFailOn(t)}
                  className={`rounded-md px-2.5 py-1 text-[11px] font-semibold uppercase transition ${
                    failOn === t
                      ? 'bg-indigo-600 text-white'
                      : 'text-slate-400 hover:bg-slate-800 hover:text-slate-200'
                  }`}
                >
                  {t}
                </button>
              ))}
            </div>
          </div>
        </div>

        {/* Copyable CI/CD Gate Snippet */}
        <div className="mt-4 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/80 px-3.5 py-2.5">
          <div className="flex min-w-0 items-center gap-2">
            <Terminal className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
            <code className="truncate font-mono text-[11px] text-emerald-300">{gateCmd}</code>
          </div>
          <button
            onClick={copyGateCmd}
            className="inline-flex shrink-0 items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] text-slate-200 hover:bg-slate-800"
          >
            {copiedCmd ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
            {copiedCmd ? 'Copied CI Gate' : 'Copy CI Gate'}
          </button>
        </div>
      </div>

      {/* Collapsible Custom Policy YAML Schema & Starter Template Drawer */}
      {schemaOpen && (
        <div className="space-y-4 rounded-xl border border-indigo-500/35 bg-slate-900/80 p-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold text-white">
                Declarative Policy YAML Schema &amp; Starter Template
              </h3>
              <p className="mt-0.5 text-xs text-slate-400">
                Compose AND-ed <code className="text-indigo-200">match:</code> predicates in{' '}
                <code className="text-slate-200">--policy-file</code> to enforce custom runtime, SBOM, crypto, and AI guardrails.
              </p>
            </div>
            <button
              onClick={copyStarterYaml}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:bg-slate-800"
            >
              {copiedYaml ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
              {copiedYaml ? 'Copied YAML' : 'Copy YAML'}
            </button>
          </div>

          {schemaLoading ? (
            <div className="py-6 text-center text-xs text-slate-400">Loading policy schema...</div>
          ) : (
            <>
              {(effectiveSchema.supported_types || []).length > 0 && (
                <div>
                  <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    Supported Rule Types
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {(effectiveSchema.supported_types || []).map((t) => (
                      <code
                        key={t}
                        className="rounded border border-indigo-500/30 bg-indigo-500/10 px-2 py-0.5 font-mono text-[10px] text-indigo-200"
                      >
                        {t}
                      </code>
                    ))}
                  </div>
                </div>
              )}

              {(effectiveSchema.predicates || []).length > 0 && (
                <div className="overflow-x-auto rounded-lg border border-slate-800">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-slate-800 bg-slate-950/70 uppercase text-slate-400">
                      <tr>
                        <th className="px-3 py-2">Predicate Key</th>
                        <th className="px-3 py-2">Type</th>
                        <th className="px-3 py-2">Description</th>
                        <th className="px-3 py-2">Example</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70 bg-slate-950/35">
                      {(effectiveSchema.predicates || []).map((p) => (
                        <tr key={p.yaml_key}>
                          <td className="px-3 py-2 font-mono font-semibold text-cyan-300">{p.yaml_key}</td>
                          <td className="px-3 py-2 font-mono text-[11px] text-slate-400">{p.type}</td>
                          <td className="px-3 py-2 text-slate-300">{p.description}</td>
                          <td className="px-3 py-2 font-mono text-[11px] text-emerald-300">{p.example}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              <div>
                <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Starter policy.yaml
                </div>
                <pre className="max-h-72 overflow-auto rounded-lg border border-slate-800 bg-slate-950/90 p-4 font-mono text-[11px] leading-relaxed text-emerald-200">
                  {effectiveSchema.starter_yaml}
                </pre>
              </div>
            </>
          )}
        </div>
      )}

      {/* Evaluated Rule Cards */}
      <div className="space-y-3">
        {(report.results || []).map((res) => {
          const isOpen = !!expanded[res.rule.id];
          const isPass = res.status === 'PASS';
          const predicateChips = formatMatchPredicates(res.rule.match);
          return (
            <div
              key={res.rule.id}
              className={`overflow-hidden rounded-xl border bg-slate-900/60 ${
                isPass ? 'border-slate-800' : 'border-rose-500/35'
              }`}
            >
              <button
                onClick={() => setExpanded((prev) => ({ ...prev, [res.rule.id]: !prev[res.rule.id] }))}
                className="flex w-full items-center justify-between gap-3 px-5 py-4 text-left transition hover:bg-slate-800/35"
              >
                <div className="flex min-w-0 items-start gap-3">
                  {isOpen ? (
                    <ChevronDown className="mt-0.5 h-4 w-4 shrink-0 text-slate-400" />
                  ) : (
                    <ChevronRight className="mt-0.5 h-4 w-4 shrink-0 text-slate-400" />
                  )}
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold text-sm text-white">{res.rule.name}</span>
                      <SeverityBadge severity={res.rule.severity} />
                      <code className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                        {res.rule.id}
                      </code>
                      {res.rule.type && (
                        <code className="rounded border border-indigo-500/30 bg-indigo-500/10 px-1.5 py-0.5 font-mono text-[10px] text-indigo-300">
                          {res.rule.type}
                        </code>
                      )}
                    </div>
                    <p className="mt-1 text-xs text-slate-400">{res.rule.description}</p>
                    {predicateChips.length > 0 && (
                      <div className="mt-2 flex flex-wrap items-center gap-1.5">
                        <span className="font-mono text-[10px] font-semibold uppercase text-slate-500">
                          Match:
                        </span>
                        {predicateChips.map((chip) => (
                          <span
                            key={`${chip.key}-${chip.value}`}
                            className="inline-flex items-center gap-1 rounded border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 font-mono text-[10px] text-cyan-200"
                          >
                            <span className="text-cyan-400">{chip.key}:</span>
                            <span>{chip.value}</span>
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                </div>

                <div className="flex shrink-0 items-center gap-2">
                  {isPass ? (
                    <span className="inline-flex items-center gap-1 rounded-md border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-1 font-mono text-xs font-semibold text-emerald-300">
                      <CheckCircle2 className="h-3.5 w-3.5" /> PASS
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1 rounded-md border border-rose-500/40 bg-rose-500/15 px-2.5 py-1 font-mono text-xs font-semibold text-rose-200">
                      <XCircle className="h-3.5 w-3.5" /> FAIL ({res.violation_count})
                    </span>
                  )}
                </div>
              </button>

              {isOpen && (
                <div className="border-t border-slate-800/80 bg-slate-950/50 px-5 py-3">
                  {(res.violations || []).length === 0 ? (
                    <div className="py-2 text-xs text-emerald-300">
                      All monitored workloads satisfy this policy rule.
                    </div>
                  ) : (
                    <div className="divide-y divide-slate-800/70">
                      {(res.violations || []).map((v, idx) => (
                        <div key={idx} className="flex flex-wrap items-start justify-between gap-3 py-3 text-xs">
                          <div className="space-y-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <button
                                onClick={() => onSelectApp(v.app_id)}
                                className="font-semibold text-indigo-300 hover:underline"
                              >
                                {v.app_name}
                              </button>
                              <EnvBadge env={v.environment} />
                              {v.team && <span className="text-slate-500">team: {v.team}</span>}
                            </div>
                            <div className="text-slate-200">{v.message}</div>
                            <div className="font-mono text-[11px] text-slate-400">Target: {v.target}</div>
                          </div>
                          <div className="rounded-lg border border-emerald-500/25 bg-emerald-950/20 px-3 py-1.5 text-[11px] text-emerald-200">
                            Fix: {v.remediation}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
