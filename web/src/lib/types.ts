export interface CountItem {
  label: string;
  count: number;
}

export interface AppSummary {
  id: string;
  name: string;
  environment: string;
  team: string;
  owner: string;
  business_unit: string;
  criticality: string;
  tags: Record<string, string>;
  last_seen_at: string;
  host_count: number;
  process_count: number;
  component_count: number;
  runtimes: string[];
  platforms: string[];
  vuln_counts: Record<string, number>;
  has_eol?: boolean;
  has_shadow?: boolean;
  oldest_artifact_days?: number;
}

export interface OverviewResponse {
  server_version?: string;
  total_apps: number;
  total_hosts: number;
  total_processes: number;
  total_components: number;
  total_vuln_instances: number;
  unique_cves: number;
  kev_count?: number;
  exploitable_cves?: number;
  eol_processes?: number;
  eol_hosts?: number;
  shadow_processes?: number;
  legacy_processes?: number;
  expiring_certs?: number;
  expired_certs?: number;
  recent_changes?: number;
  high_risk_licenses?: number;
  posture_findings?: number;
  active_vex_count?: number;
  quantum_vulnerable_assets?: number;
  weak_crypto_assets?: number;
  ai_apps_count?: number;
  mcp_servers_count?: number;
  active_campaigns?: number;
  stale_deploy_targets?: number;
  severity_counts: Record<string, number>;
  runtime_breakdown: CountItem[];
  os_breakdown: CountItem[];
  platform_breakdown: CountItem[];
  env_breakdown: CountItem[];
  top_vulnerable_apps: AppSummary[];
}

export interface ProcessView {
  id: number;
  app_id: string;
  app_name: string;
  environment: string;
  team?: string;
  business_unit?: string;
  host_id: string;
  hostname: string;
  platform: string;
  os_name: string;
  os_distro?: string;
  os_version?: string;
  pid: number;
  user: string;
  name: string;
  exe: string;
  cmdline: string;
  cwd: string;
  served_dir: string;
  entrypoint: string;
  runtime: string;
  runtime_version: string;
  runtime_detail: string;
  framework: string;
  listening_ports: number[];
  listening_bindings?: string[];
  exposure?: string;
  memory_rss_mb: number;
  artifact_modified_at?: string;
  artifact_age_days?: number;
  is_unmapped?: boolean;
  eol_status?: string;
  eol_date?: string;
  latest_cycle?: string;
  os_eol_status?: string;
  os_eol_date?: string;
  os_latest_cycle?: string;
  git_repo?: string;
  git_commit?: string;
  image_ref?: string;
  image_spec?: string;
  image_signed?: boolean;
  last_seen_at: string;
}

export interface ComponentView {
  id: number;
  app_id: string;
  app_name: string;
  environment: string;
  host_id: string;
  hostname: string;
  type: string;
  name: string;
  version: string;
  purl: string;
  ecosystem: string;
  source_dir: string;
  scanner: string;
  license?: string;
  license_risk?: string;
  loaded_in_memory?: boolean;
  statically_imported?: boolean;
  vuln_count: number;
  max_severity: string;
}

export interface HostSummary {
  id: string;
  hostname: string;
  os: string;
  os_name: string;
  os_version: string;
  os_distro: string;
  kernel_version: string;
  arch: string;
  platform: string;
  k8s_namespace?: string;
  k8s_pod?: string;
  k8s_node?: string;
  ip_addresses: string[];
  cpus: number;
  memory_mb: number;
  last_seen_at: string;
  app_count: number;
  process_count: number;
  vuln_count: number;
  runtimes: string[];
  os_eol_status?: string;
  os_eol_date?: string;
  os_latest_cycle?: string;
}

export interface RuntimeMatrixRow {
  runtime: string;
  runtime_version: string;
  eol_status?: string;
  eol_date?: string;
  latest_cycle?: string;
  instance_count: number;
  app_count: number;
  host_count: number;
  apps: string[];
  processes: ProcessView[];
}

export interface VulnImpactTarget {
  app_id: string;
  app_name: string;
  environment: string;
  team: string;
  host_id: string;
  hostname: string;
  platform: string;
  exposure?: string;
  loaded_in_memory?: boolean;
  statically_imported?: boolean;
  vex_status?: string;
  package_name: string;
  installed_version: string;
  fixed_version: string;
  ecosystem: string;
  source_dir: string;
  purl: string;
}

export interface VulnerabilitySummary {
  id: string;
  aliases: string[];
  severity: string;
  cvss_score: number;
  summary: string;
  details: string;
  references: string[];
  published_at: string;
  source: string;
  is_kev?: boolean;
  epss_score?: number;
  epss_percentile?: number;
  reachability?: string;
  confirmed_loaded?: boolean;
  statically_imported?: boolean;
  vex_status?: string;
  vex_justification?: string;
  vex_expires_at?: string;
  is_suppressed?: boolean;
  affected_apps: number;
  affected_hosts: number;
  blast_radius: VulnImpactTarget[];
}

export interface AppDetailResponse {
  app: AppSummary;
  hosts: HostSummary[];
  processes: ProcessView[];
  components: ComponentView[];
  vulnerabilities: VulnerabilitySummary[];
  tls_certs?: TLSCertView[];
}

export interface TLSCertView {
  id: number;
  app_id: string;
  app_name: string;
  environment: string;
  team?: string;
  host_id: string;
  hostname: string;
  port: number;
  source: string;
  subject_cn: string;
  issuer: string;
  not_before: string;
  not_after: string;
  days_until_expiry: number;
  is_expired: boolean;
  is_self_signed: boolean;
  signature_algo: string;
  weak_algo: boolean;
  status: string;
  process_name: string;
  served_dir: string;
  public_key_algo?: string;
  key_size_bits?: number;
  tls_version?: string;
  cipher_suite?: string;
  quantum_status?: 'quantum_safe' | 'quantum_vulnerable' | 'weak_classic' | string;
  key_exchange_group?: string;
  hybrid_pqc?: boolean;
  chain_verified?: boolean;
  chain_length?: number;
  chain_error?: string;
  legacy_tls_fallback?: boolean;
  legacy_tls_version?: string;
  classical_fallback_allowed?: boolean;
  hop_scope?: string;
  eo14412_tier?: 'tier1_immediate' | 'tier2_accelerated' | 'interim_bridge' | 'pqc_ready' | string;
  eo14412_category?:
    | 'dsa'
    | 'deprecated_dh'
    | 'ec_pairing'
    | 'weak_classic'
    | 'accelerated_ecc'
    | 'interim_bridge'
    | 'pqc_ready'
    | string;
  eo14412_guidance?: string;
  internet_exposed?: boolean;
  otel_rps?: number;
  last_seen_at: string;
}

export type CBOMCertificate = TLSCertView;

export interface ChangeEvent {
  id: number;
  occurred_at: string;
  app_id: string;
  app_name: string;
  host_id: string;
  hostname: string;
  event_type: string;
  severity: string;
  summary: string;
  details: string;
}

export interface ComplianceControl {
  id: string;
  article: string;
  title: string;
  status: 'PASS' | 'WARN' | 'FAIL' | string;
  metric: string;
  details: string;
  affected_apps: string[];
}

export interface ComplianceReport {
  framework: string;
  title: string;
  source?: 'builtin' | 'custom' | string;
  generated_at: string;
  score_percent: number;
  passed_controls: number;
  warn_controls: number;
  failed_controls: number;
  total_controls: number;
  sha256_digest: string;
  controls: ComplianceControl[];
  markdown_report: string;
}

export interface ComplianceFrameworkInfo {
  id: string;
  title: string;
  source: 'builtin' | 'custom' | string;
  description: string;
  control_count: number;
}

export interface ComplianceFrameworksResponse {
  frameworks: ComplianceFrameworkInfo[];
  starter_yaml?: string;
}

export interface AuthStatus {
  sso_enabled: boolean;
  provider?: string;
  demo_mode: boolean;
  authenticated: boolean;
  user?: {
    email: string;
    name: string;
    picture?: string;
    domain?: string;
  };
  login_url?: string;
  role?: string;
  allowed_teams?: string[];
  can_admin?: boolean;
  can_write_vex?: boolean;
  rbac_enabled?: boolean;
  is_demo_override?: boolean;
  available_teams?: string[];
  tenant_id?: string;
}

export interface SyncStatus {
  syncing: boolean;
  offline_mode?: boolean;
  grype_available: boolean;
  osv_enabled: boolean;
  last_sync_at?: string;
  last_match_count: number;
}

export interface RemediationStep {
  priority: string;
  category: string;
  title: string;
  impact: string;
  target: string;
  action: string;
  command?: string;
  cve_ids?: string[];
  is_kev?: boolean;
}

export interface RemediationBrief {
  app_id: string;
  app_name: string;
  environment: string;
  risk_score: number;
  risk_rating: string;
  generated_by: string;
  generated_at: string;
  executive_summary: string;
  ai_narrative?: string;
  steps: RemediationStep[];
  markdown_report: string;
}

export interface GlobalSearchHit {
  category: 'vulnerability' | 'library' | 'application' | 'runtime' | 'certificate' | 'host' | string;
  id: string;
  title: string;
  subtitle: string;
  badge?: string;
  severity?: string;
  app_id?: string;
  app_name?: string;
  team?: string;
  exposure?: string;
}

export interface GlobalSearchResponse {
  query: string;
  total_hits: number;
  affected_apps_count: number;
  exposed_apps_count: number;
  hits: GlobalSearchHit[];
  incident_brief_markdown: string;
}

export interface LicenseFinding {
  app_id: string;
  app_name: string;
  environment: string;
  team: string;
  criticality: string;
  hostname: string;
  package_name: string;
  version: string;
  ecosystem: string;
  source_dir: string;
  license: string;
  risk: 'high' | 'medium' | 'low' | 'unknown' | string;
  reason: string;
}

export interface LicenseSummaryResponse {
  total_components: number;
  licensed_components: number;
  risk_counts: Record<string, number>;
  top_licenses: CountItem[];
  findings: LicenseFinding[];
}

export interface TeamScorecard {
  team: string;
  business_unit: string;
  app_count: number;
  score: number;
  grade: string;
  eol_count: number;
  kev_count: number;
  exploitable_cves: number;
  expiring_certs: number;
  shadow_count: number;
  high_risk_licenses: number;
  provenance_coverage_pct: number;
}

export interface DailyMetricPoint {
  date: string;
  total_apps: number;
  total_hosts: number;
  total_processes: number;
  eol_processes: number;
  eol_hosts: number;
  shadow_processes: number;
  unique_cves: number;
  kev_count: number;
  exploitable_cves: number;
  expired_certs: number;
  expiring_certs: number;
  high_risk_licenses: number;
  avg_hygiene_score: number;
}

export interface DXCatalogEntity {
  identifier: string;
  name: string;
  type: string;
  owner_team: string;
  domain: string;
  properties: Record<string, unknown>;
}

export interface ScorecardsResponse {
  org_score: number;
  org_grade: string;
  generated_at: string;
  teams: TeamScorecard[];
  trends: DailyMetricPoint[];
  dx_catalog_preview: DXCatalogEntity[];
}

export interface PolicyMatch {
  environment?: string;
  criticality?: string;
  business_unit?: string;
  team?: string;
  platform?: string;
  runtime?: string;
  runtime_version_lt?: string;
  component_match?: string;
  license_in?: string[];
  exposure_in?: string[];
  posture_check_in?: string[];
  max_tls_days?: number;
  weak_crypto?: boolean;
  quantum_vulnerable?: boolean;
  ai_sdk_detected?: boolean;
  mcp_server_detected?: boolean;
  min_cvss?: number;
  require_loaded?: boolean;
  require_signed_image?: boolean;
}

export interface PolicyRule {
  id: string;
  name: string;
  severity: string;
  enabled: boolean;
  type: string;
  max_days?: number;
  environment?: string;
  criticality?: string;
  description: string;
  remediation?: string;
  match?: PolicyMatch | null;
}

export interface PolicyPredicateField {
  yaml_key: string;
  type: string;
  description: string;
  example: string;
}

export interface PolicySchemaResponse {
  supported_types: string[];
  predicates: PolicyPredicateField[];
  starter_yaml: string;
}

export interface PolicyViolation {
  rule_id: string;
  rule_name: string;
  severity: string;
  app_id: string;
  app_name: string;
  environment: string;
  team: string;
  target: string;
  message: string;
  remediation: string;
}

export interface PolicyRuleResult {
  rule: PolicyRule;
  status: 'PASS' | 'FAIL' | string;
  violation_count: number;
  violations: PolicyViolation[];
}

export interface PolicyEvaluationReport {
  overall_status: 'PASS' | 'FAIL' | string;
  fail_on: string;
  policy_source: string;
  evaluated_at: string;
  total_rules: number;
  passed_rules: number;
  failed_rules: number;
  total_violations: number;
  results: PolicyRuleResult[];
}

export interface TopologyNode {
  id: string;
  label: string;
  kind: 'app' | 'datastore' | 'external' | string;
  environment?: string;
  team?: string;
  business_unit?: string;
  criticality?: string;
  exposure?: string;
  runtimes?: string[];
  critical_cves: number;
  kev_count: number;
  posture_count: number;
  has_eol: boolean;
  risk_tier: 'critical' | 'high' | 'medium' | 'clean' | string;
  otel_service_name?: string;
  request_rate_rps?: number;
  error_rate_pct?: number;
  p95_latency_ms?: number;
  traffic_tier?: 'high' | 'active' | 'idle' | string;
}

export interface TopologyEdge {
  id: string;
  source_id: string;
  target_id: string;
  protocol: string;
  port: number;
  is_attack_path: boolean;
}

export interface AttackPath {
  id: string;
  severity: string;
  entry_app_id: string;
  entry_label: string;
  target_label: string;
  node_ids: string[];
  summary: string;
  reason: string;
  entry_rps?: number;
  entry_error_rate_pct?: number;
  entry_traffic_tier?: 'high' | 'active' | 'idle' | string;
  traffic_rank_score?: number;
}

export interface ServiceTopologyResponse {
  nodes: TopologyNode[];
  edges: TopologyEdge[];
  attack_paths: AttackPath[];
  total_services: number;
  total_edges: number;
  datastore_count: number;
  otel_correlated_count?: number;
}

export interface OTelServiceMetric {
  service_name: string;
  app_id?: string;
  app_name?: string;
  team?: string;
  environment?: string;
  rps: number;
  error_rate_pct: number;
  p95_latency_ms: number;
  traffic_tier: 'high' | 'active' | 'idle' | string;
  source: string;
  updated_at: string;
}

export interface OTelServicesResponse {
  services: OTelServiceMetric[];
  total: number;
  correlated_count: number;
  high_traffic_count: number;
  ttl_seconds: number;
}

export interface RollupStatusResponse {
  enabled: boolean;
  dirty: boolean;
  refreshed_at: string;
  app_rollup_count: number;
  overview_cached: boolean;
  topology_cached: boolean;
  refresh_duration_ms?: number;
}

export interface SecurityFindingView {
  id: number;
  app_id: string;
  app_name: string;
  environment: string;
  team: string;
  host_id: string;
  hostname: string;
  platform: string;
  check_id: string;
  severity: string;
  title: string;
  detail: string;
  remediation: string;
  pid: number;
  process_name: string;
  served_dir: string;
  last_seen_at: string;
}

export interface PostureSummaryResponse {
  total_findings: number;
  severity_counts: Record<string, number>;
  check_counts: Record<string, number>;
  findings: SecurityFindingView[];
}

export interface VEXStatement {
  id?: number;
  cve_id: string;
  app_id: string;
  app_name?: string;
  team?: string;
  status: 'not_affected' | 'risk_accepted' | 'in_triage' | 'fixed_pending_deploy' | string;
  justification?: string;
  impact_statement?: string;
  author?: string;
  expires_at?: string;
  is_expired?: boolean;
  updated_at?: string;
}

export interface SlackDigestResponse {
  generated_at: string;
  webhook_configured: boolean;
  sent: boolean;
  delivery_note?: string;
  summary_text: string;
  slack_payload: Record<string, unknown>;
}

export interface ServiceNowPreviewResponse {
  generated_at: string;
  live_connected: boolean;
  instance_url?: string;
  cmdb_records: Record<string, unknown>[];
  incidents: Record<string, unknown>[];
  synced_count?: number;
  created_count?: number;
  updated_count?: number;
  pulled_cmdb_count?: number;
  closed_incidents_count?: number;
  closed_correlation_ids?: string[];
  sync_note?: string;
}

export interface AIFixKit {
  app_id: string;
  app_name: string;
  environment: string;
  git_repo?: string;
  git_commit?: string;
  generated_at: string;
  action_count: number;
  vex_skipped_count: number;
  high_risk_license_count: number;
  posture_issue_count: number;
  renovate_json: string;
  claude_code_prompt: string;
  copilot_prompt: string;
  verification_script: string;
}

export interface AuditEvent {
  seq: number;
  timestamp: string;
  action: string;
  actor: string;
  role?: string;
  source_ip?: string;
  target?: string;
  status: string;
  details?: Record<string, unknown>;
  prev_hash: string;
  entry_hash: string;
}

export interface AuditLogResponse {
  file_sink_enabled: boolean;
  chain_verified: boolean;
  total_events: number;
  events: AuditEvent[];
}

export interface MCPResponse {
  jsonrpc: string;
  id?: number | string;
  result?: Record<string, unknown>;
  error?: { code: number; message: string };
}

export interface AgentHealthView {
  agent_id: string;
  host_id: string;
  hostname: string;
  app_id: string;
  agent_version: string;
  platform: string;
  os_name: string;
  syft_available: boolean;
  syft_version?: string;
  last_duration_ms: number;
  mtls_cn?: string;
  mtls_cert_not_after?: string;
  mtls_days_remaining?: number;
  mtls_status: 'valid' | 'expiring_soon' | 'expired' | 'none' | string;
  status: 'online' | 'stale' | 'offline' | string;
  version_drift: boolean;
  snapshot_count: number;
  first_seen_at: string;
  last_seen_at: string;
}

export interface AgentFleetSummary {
  server_version: string;
  total_agents: number;
  online_agents: number;
  stale_agents: number;
  offline_agents: number;
  mtls_authenticated: number;
  mtls_expiring_soon: number;
  mtls_expired: number;
  version_drift_agents: number;
  syft_enabled_agents: number;
  agents: AgentHealthView[];
}

export interface DXSyncResponse {
  generated_at: string;
  live_connected: boolean;
  endpoint?: string;
  total_entities: number;
  synced_count: number;
  sync_note: string;
  entities: DXCatalogEntity[];
}

export interface TeamsCardResponse {
  generated_at: string;
  webhook_configured: boolean;
  sent: boolean;
  delivery_note?: string;
  summary_text: string;
  adaptive_card: Record<string, unknown>;
}

export interface JiraIssuePreview {
  app_id: string;
  app_name: string;
  team: string;
  dedup_label: string;
  summary: string;
  priority: string;
  action_count: number;
  remote_issue_key?: string;
}

export interface JiraPreviewResponse {
  generated_at: string;
  live_connected: boolean;
  project_key: string;
  issues: JiraIssuePreview[];
  created_count?: number;
  updated_count?: number;
  sync_note?: string;
}

export interface PagerDutyPreviewResponse {
  generated_at: string;
  live_connected: boolean;
  triggered_count?: number;
  events: Record<string, unknown>[];
  sync_note?: string;
}

export interface EnrollmentTokenResponse {
  token: string;
  token_hash: string;
  label: string;
  app_name?: string;
  environment: string;
  team?: string;
  max_uses: number;
  expires_at: string;
  enroll_command: string;
}

export interface EnclaveStatusView {
  enclave_id: string;
  region: string;
  description?: string;
  apps_count: number;
  hosts_count: number;
  processes_count: number;
  kev_count: number;
  critical_cves: number;
  eol_processes: number;
  payload_sha256: string;
  last_rollup_at: string;
  status: 'online' | 'stale' | 'offline' | string;
}

export interface FederationEnclavesResponse {
  total_enclaves: number;
  enclaves: EnclaveStatusView[];
}

export interface SBOMDiffEntry {
  name: string;
  ecosystem: string;
  type: string;
  version?: string;
  old_version?: string;
  new_version?: string;
  purl?: string;
  source_dir?: string;
}

export interface SBOMDiffResponse {
  app_id: string;
  app_name: string;
  environment: string;
  has_previous: boolean;
  from_snapshot_id?: number;
  from_collected_at?: string;
  to_snapshot_id?: number;
  to_collected_at?: string;
  added_count: number;
  removed_count: number;
  upgraded_count: number;
  unchanged_count: number;
  added: SBOMDiffEntry[];
  removed: SBOMDiffEntry[];
  upgraded: SBOMDiffEntry[];
}

export interface ImpactAppRef {
  app_id: string;
  app_name: string;
  environment: string;
  team: string;
}

export interface RemediationImpactItem {
  rank: number;
  package_name: string;
  ecosystem: string;
  current_versions: string[];
  recommended_version: string;
  cves_eliminated: number;
  kev_eliminated: number;
  critical_eliminated: number;
  high_eliminated: number;
  confirmed_loaded_eliminated: number;
  attack_paths_broken: number;
  affected_apps_count: number;
  affected_apps: ImpactAppRef[];
  cve_ids: string[];
  upgrade_command: string;
  impact_score: number;
}

export interface RemediationImpactSummary {
  top_n: number;
  total_open_cves: number;
  total_kevs: number;
  total_attack_paths: number;
  top_n_cves_eliminated: number;
  top_n_cve_pct: number;
  top_n_kevs_eliminated: number;
  top_n_kev_pct: number;
  top_n_attack_paths_broken: number;
  headline: string;
}

export interface RemediationImpactResponse {
  generated_at: string;
  limit: number;
  summary: RemediationImpactSummary;
  top_fixes: RemediationImpactItem[];
}

export interface CBOMSummary {
  total_crypto_assets: number;
  quantum_safe_count: number;
  quantum_vulnerable_count: number;
  weak_classic_count: number;
  expiring_certs_count: number;
  weak_tls_count: number;
  crypto_libraries_count: number;
  quantum_readiness_score: number;
  hybrid_pqc_count?: number;
  legacy_fallback_count?: number;
  unverified_chain_count?: number;
}

export interface EO14412Summary {
  tier1_immediate: number;
  tier2_accelerated: number;
  interim_bridge: number;
  pqc_ready: number;
  internet_exposed_urgent: number;
  dsa_count: number;
  deprecated_dh_count: number;
  ec_pairing_count: number;
  accelerated_ecc_count: number;
  advisory_url: string;
  advisory_date: string;
}

export interface CBOMProtocolFinding {
  id?: number;
  app_id: string;
  app_name: string;
  environment: string;
  team?: string;
  host_id: string;
  hostname: string;
  protocol: 'ssh' | 'ike' | 'tls' | string;
  check_id: string;
  severity: string;
  title: string;
  detail: string;
  remediation: string;
  eo14412_tier: 'tier1_immediate' | 'tier2_accelerated' | string;
  eo14412_category: 'dsa' | 'deprecated_dh' | 'accelerated_ecc' | string;
  eo14412_guidance: string;
  exposure?: string;
  internet_exposed?: boolean;
  otel_rps?: number;
  last_seen_at?: string;
}

export interface CBOMAlgorithmBreakdown {
  algorithm: string;
  public_key_algo: string;
  key_size_bits: number;
  quantum_status: 'quantum_safe' | 'quantum_vulnerable' | 'weak_classic' | string;
  count: number;
}

export interface CBOMCryptoLibrary {
  app_id: string;
  app_name: string;
  environment: string;
  team: string;
  host_id: string;
  hostname: string;
  family: string;
  name: string;
  version: string;
  purl?: string;
  ecosystem?: string;
  loaded_in_memory: boolean;
  quantum_status: 'quantum_safe' | 'quantum_vulnerable' | 'weak_classic' | string;
  pqc_provider?: string;
  pqc_ffi?: boolean;
  pqc_algorithms?: string[];
  eo14412_tier?: 'tier1_immediate' | 'tier2_accelerated' | 'interim_bridge' | 'pqc_ready' | string;
  eo14412_category?:
    | 'dsa'
    | 'deprecated_dh'
    | 'ec_pairing'
    | 'weak_classic'
    | 'accelerated_ecc'
    | 'interim_bridge'
    | 'pqc_ready'
    | string;
  eo14412_guidance?: string;
  internet_exposed?: boolean;
  otel_rps?: number;
}

export interface CBOMPriorityMigration {
  priority: number;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | string;
  asset_type: 'certificate' | 'library' | 'protocol' | string;
  app_id: string;
  app_name: string;
  environment: string;
  team: string;
  criticality: string;
  exposure: string;
  target: string;
  current_crypto: string;
  quantum_status: 'quantum_safe' | 'quantum_vulnerable' | 'weak_classic' | string;
  reason: string;
  recommendation: string;
  eo14412_tier?: string;
  eo14412_category?: string;
  eo14412_guidance?: string;
  internet_exposed?: boolean;
  otel_rps?: number;
}

export interface CBOMReport {
  generated_at: string;
  spec_version: string;
  summary: CBOMSummary;
  eo14412_summary?: EO14412Summary;
  algorithms: CBOMAlgorithmBreakdown[];
  certificates: TLSCertView[];
  crypto_libraries: CBOMCryptoLibrary[];
  protocol_findings?: CBOMProtocolFinding[];
  priority_migrations: CBOMPriorityMigration[];
}

export interface AIRadarSummary {
  total_ai_apps: number;
  local_inference_servers: number;
  saas_llm_sdk_apps: number;
  live_mcp_servers: number;
  exposed_mcp_servers: number;
  ai_data_flow_risks: number;
  ml_bom_models: number;
  shadow_ai_findings: number;
  serving_now_models?: number;
}

export interface AILocalModelView {
  kind: 'inference_server' | 'vector_db' | 'ml_bom_model' | string;
  app_id: string;
  app_name: string;
  environment: string;
  team: string;
  host_id: string;
  hostname: string;
  platform?: string;
  runtime?: string;
  runtime_version?: string;
  framework?: string;
  model_name?: string;
  model_format?: string;
  exposure?: string;
  user?: string;
  listening_ports?: number[];
  unsafe_format?: boolean;
  serving_now?: boolean;
  risk_level: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | string;
  detail?: string;
}

export interface AISDKRef {
  name: string;
  version: string;
  ecosystem?: string;
  provider: string;
  purl?: string;
  loaded_in_memory?: boolean;
}

export interface AISaaSLLMWorkload {
  app_id: string;
  app_name: string;
  environment: string;
  team: string;
  criticality: string;
  exposure: string;
  primary_provider: string;
  providers: string[];
  sdks: AISDKRef[];
  has_external_egress: boolean;
  connected_datastores?: string[];
  is_shadow: boolean;
}

export interface AIMCPServerView {
  app_id: string;
  app_name: string;
  environment: string;
  team: string;
  host_id?: string;
  hostname?: string;
  detection_source: 'live_process' | 'sbom_sdk' | 'both' | string;
  process_name?: string;
  runtime?: string;
  framework?: string;
  user?: string;
  exposure: string;
  listening_ports?: number[];
  sdk_packages?: string[];
  hardening_status: 'CRITICAL' | 'HIGH' | 'HARDENED' | string;
  issues?: string[];
}

export interface AIExternalEgressView {
  source_app_id: string;
  source_app_name: string;
  environment: string;
  team: string;
  source_host_id: string;
  source_hostname: string;
  provider: string;
  target_host: string;
  target_ip?: string;
  target_port: number;
  protocol: string;
}

export interface AIDataFlowRisk {
  id: string;
  severity: 'CRITICAL' | 'HIGH' | string;
  app_id: string;
  app_name: string;
  environment: string;
  team: string;
  criticality: string;
  datastores: string[];
  ai_providers: string[];
  egress_hosts?: string[];
  path_summary: string;
  reason: string;
}

export interface AIRadarReport {
  generated_at: string;
  summary: AIRadarSummary;
  local_models: AILocalModelView[];
  saas_llm_workloads: AISaaSLLMWorkload[];
  mcp_servers: AIMCPServerView[];
  external_llm_egress: AIExternalEgressView[];
  ai_data_flow_paths: AIDataFlowRisk[];
}

export interface IntelBundleCounts {
  osv_advisories: number;
  kev_entries: number;
  epss_scores: number;
  eol_products: number;
}

export interface IntelBundleImportRecord {
  id: number;
  imported_at: string;
  created_at: string;
  source_version: string;
  payload_sha256: string;
  signature_verified: boolean;
  counts: IntelBundleCounts;
  actor: string;
}

export interface IntelBundleStatusResponse {
  offline_mode: boolean;
  verify_key_configured: boolean;
  signing_key_configured: boolean;
  latest_import?: IntelBundleImportRecord | null;
  import_history: IntelBundleImportRecord[];
  intel_counts: IntelBundleCounts;
}

export type IntelBundleImportResponse = IntelBundleImportRecord;

export type CampaignTargetType = 'cve' | 'package' | 'eol_runtime' | 'tls_crypto' | 'ai_posture' | string;
export type CampaignTargetState =
  | 'detected'
  | 'assigned'
  | 'pr_opened'
  | 'pr_merged'
  | 'stale_deploy'
  | 'verified_eliminated'
  | string;

export interface CampaignTarget {
  id: number;
  campaign_id: string;
  app_id: string;
  app_name: string;
  environment: string;
  team: string;
  owner: string;
  git_repo?: string;
  current_version?: string;
  target_version?: string;
  state: CampaignTargetState;
  pr_url?: string;
  pr_number?: number;
  ticket_key?: string;
  detected_at: string;
  pr_merged_at?: string;
  verified_at?: string;
  last_seen_in_prod_at?: string;
  notes?: string;
}

export interface RemediationCampaign {
  id: string;
  title: string;
  description: string;
  target_type: CampaignTargetType;
  target_query: string;
  fixed_version?: string;
  status: 'active' | 'completed' | 'archived' | string;
  due_date?: string;
  created_by: string;
  created_at: string;
  updated_at: string;
  total_targets: number;
  verified_count: number;
  stale_deploy_count: number;
  pr_opened_count: number;
  progress_percent: number;
  targets: CampaignTarget[];
}

export type CampaignsListResponse = RemediationCampaign[];

export interface CampaignCreateRequest {
  title: string;
  description?: string;
  target_type: CampaignTargetType;
  target_query: string;
  fixed_version?: string;
  due_date?: string;
}

export interface CampaignPatchRequest {
  title?: string;
  description?: string;
  status?: string;
  due_date?: string;
  fixed_version?: string;
  target_id?: number;
  app_id?: string;
  state?: CampaignTargetState;
  pr_url?: string;
  pr_number?: number;
  ticket_key?: string;
  notes?: string;
}

export interface VerifyCampaignResult {
  campaign: RemediationCampaign;
  verified_now: number;
  stale_deploy_flagged_now: number;
  reopened_now: number;
  git_prs_checked: number;
}

export interface CampaignPRResponse {
  provider: 'github' | 'gitlab' | 'generic' | string;
  mode: 'live' | 'preview' | string;
  repo_url: string;
  pr_url?: string;
  pr_number?: number;
  title: string;
  body: string;
  branch: string;
  note: string;
}

export interface BotStatusResponse {
  llm_enabled: boolean;
  llm_model?: string;
  pr_bot_enabled: boolean;
  pr_bot_auto_trigger: boolean;
  pr_bot_max_open_prs: number;
  pr_bot_cooldown_hours: number;
  allowed_repos_count: number;
  slack_bot_enabled: boolean;
  slack_webhook_enabled: boolean;
  teams_bot_enabled: boolean;
  vex_draft_min_days: number;
  vex_draft_min_snapshots: number;
}

export interface RemediationPRRequest {
  app_id: string;
  package_name: string;
  current_version?: string;
  target_version?: string;
  cve_id?: string;
  repo_url?: string;
  manifest_path?: string;
  manifest_content?: string;
  dry_run: boolean;
  use_llm?: boolean;
}

export interface RemediationPRResponse {
  mode: 'dry_run' | 'live' | 'preview' | string;
  provider: 'github' | 'gitlab' | 'generic' | string;
  app_id: string;
  app_name: string;
  environment?: string;
  team?: string;
  package_name: string;
  current_version: string;
  target_version: string;
  cve_id?: string;
  repo_url?: string;
  repo_slug?: string;
  branch: string;
  manifest_path: string;
  patched: boolean;
  unified_diff: string;
  patched_content?: string;
  title: string;
  body: string;
  verification_command: string;
  pr_url?: string;
  pr_number?: number;
  updated_existing_pr?: boolean;
  confirmed_loaded: boolean;
  attack_paths_broken: number;
  cves_eliminated: number;
  kev_eliminated: number;
  llm_enriched: boolean;
  human_merge_required: boolean;
  note?: string;
}

export interface SlackTestAlertRequest {
  send: boolean;
  channel?: string;
}

export interface ProactiveKEVAlertResponse {
  generated_at: string;
  kev_count: number;
  confirmed_loaded_count: number;
  webhook_configured: boolean;
  sent: boolean;
  delivery_note: string;
  summary_text: string;
  slack_payload: Record<string, unknown>;
}

export interface VEXDraftEvidence {
  reachability_verified: boolean;
  loaded_in_memory: boolean;
  observed_process_count: number;
  snapshot_count: number;
  observation_days: number;
  window_start: string;
  window_end: string;
  purl: string;
  host_platforms?: string[];
}

export interface VEXDraft {
  id: number;
  cve_id: string;
  app_id: string;
  app_name: string;
  team: string;
  purl: string;
  package_name: string;
  proposed_vex_status: string;
  justification: string;
  impact_statement: string;
  approval_state: 'draft' | 'approved' | 'rejected' | string;
  status: string;
  evidence: VEXDraftEvidence;
  observed_process_count: number;
  snapshot_count: number;
  window_start: string;
  window_end: string;
  proposed_by: string;
  reviewed_by?: string;
  reviewed_at?: string;
  review_note?: string;
  created_at: string;
  updated_at: string;
}

export interface VEXDraftListResponse {
  drafts: VEXDraft[];
  total: number;
  pending_count: number;
  approved_count: number;
  rejected_count: number;
  min_days: number;
  min_snapshots: number;
}

export interface GenerateVEXDraftsRequest {
  min_days?: number;
  min_snapshots?: number;
  app_id?: string;
}

export interface GenerateVEXDraftsResponse {
  generated_count: number;
  min_days: number;
  min_snapshots: number;
  drafts: VEXDraft[];
}

export interface ApproveVEXDraftRequest {
  status?: string;
  justification?: string;
  impact_statement?: string;
  expires_at?: string;
  author?: string;
  review_note?: string;
}

export interface ApproveVEXDraftResponse {
  draft: VEXDraft;
  vex_statement: VEXStatement;
}

export interface RejectVEXDraftRequest {
  review_note?: string;
}

export interface ComplianceDraftNote {
  control_id: string;
  article: string;
  title: string;
  status: 'WARN' | 'FAIL' | string;
  verified_metric: string;
  affected_apps: string[];
  recommended_actions: string[];
  deterministic_note: string;
}

export interface ComplianceDraftNotesResponse {
  framework: string;
  title: string;
  generated_at: string;
  score_percent: number;
  failed_controls: number;
  warn_controls: number;
  llm_enriched: boolean;
  ai_narrative_draft?: string;
  watermark: string;
  notes: ComplianceDraftNote[];
}

export interface ExecutiveDiffSnapshot {
  date: string;
  org_score: number;
  hygiene_score: number;
  org_grade: string;
  total_apps: number;
  total_hosts: number;
  total_processes: number;
  kev_count: number;
  unique_cves: number;
  critical_cves: number;
  exploitable_cves: number;
  eol_processes: number;
  eol_hosts: number;
  shadow_processes: number;
  expired_certs: number;
  expiring_certs: number;
  high_risk_licenses: number;
  posture_findings: number;
}

export interface ExecutiveDiffDeltas {
  org_score: number;
  hygiene_score: number;
  kev_count: number;
  critical_cves: number;
  unique_cves: number;
  eol_processes: number;
  eol_hosts: number;
  posture_findings: number;
  total_apps: number;
  total_hosts: number;
  shadow_processes: number;
  high_risk_licenses: number;
  expiring_certs: number;
}

export interface ExecutiveDiffMetric {
  key: string;
  label: string;
  from_value: number;
  to_value: number;
  delta: number;
  trend: 'improved' | 'regressed' | 'unchanged' | string;
}

export interface ExecutiveDiffResponse {
  generated_at: string;
  range: string;
  from_date: string;
  to_date: string;
  overall_trend: 'improved' | 'regressed' | 'unchanged' | string;
  headline: string;
  available_dates: string[];
  from: ExecutiveDiffSnapshot;
  to: ExecutiveDiffSnapshot;
  deltas: ExecutiveDiffDeltas;
  metrics: ExecutiveDiffMetric[];
}
