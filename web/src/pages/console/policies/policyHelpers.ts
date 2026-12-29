import type { PolicyMatch, PolicySchemaResponse } from '../../../lib';

export const THRESHOLDS = ['critical', 'high', 'medium', 'low'] as const;

export const FALLBACK_POLICY_SCHEMA: PolicySchemaResponse = {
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
    {
      yaml_key: 'runtime_version_lt',
      type: 'string',
      description: 'Match runtime versions lower than threshold',
      example: '17',
    },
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

const STRING_PREDICATE_KEYS: (keyof PolicyMatch)[] = [
  'environment',
  'criticality',
  'business_unit',
  'team',
  'platform',
  'runtime',
  'component_match',
];

const ARRAY_PREDICATE_KEYS: (keyof PolicyMatch)[] = ['license_in', 'exposure_in', 'posture_check_in'];

const BOOL_PREDICATE_KEYS: (keyof PolicyMatch)[] = [
  'weak_crypto',
  'quantum_vulnerable',
  'ai_sdk_detected',
  'mcp_server_detected',
  'require_loaded',
  'require_signed_image',
];

export function formatMatchPredicates(match?: PolicyMatch | null): { key: string; value: string }[] {
  if (!match) return [];
  const chips: { key: string; value: string }[] = [];

  for (const key of STRING_PREDICATE_KEYS) {
    const val = match[key];
    if (typeof val === 'string' && val) chips.push({ key, value: val });
  }
  if (match.runtime_version_lt) {
    chips.push({ key: 'runtime_version_lt', value: `< ${match.runtime_version_lt}` });
  }
  for (const key of ARRAY_PREDICATE_KEYS) {
    const arr = match[key];
    if (Array.isArray(arr) && arr.length > 0) chips.push({ key, value: arr.join(', ') });
  }
  if (match.max_tls_days && match.max_tls_days > 0) {
    chips.push({ key: 'max_tls_days', value: `<= ${match.max_tls_days}d` });
  }
  for (const key of BOOL_PREDICATE_KEYS) {
    if (match[key]) chips.push({ key, value: 'true' });
  }
  if (match.min_cvss && match.min_cvss > 0) {
    chips.push({ key: 'min_cvss', value: `>= ${match.min_cvss}` });
  }
  return chips;
}
