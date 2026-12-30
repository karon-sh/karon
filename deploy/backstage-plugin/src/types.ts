export interface BackstageEntityMetadata {
  name?: string;
  namespace?: string;
  title?: string;
  description?: string;
  annotations?: Record<string, string>;
  tags?: string[];
}

export interface BackstageEntityLike {
  apiVersion?: string;
  kind?: string;
  metadata?: BackstageEntityMetadata;
  spec?: Record<string, unknown>;
}

export interface KaronAppSummary {
  id: string;
  name: string;
  environment: string;
  team: string;
  owner: string;
  business_unit: string;
  criticality: string;
  tags?: Record<string, string>;
  last_seen_at: string;
  host_count: number;
  process_count: number;
  component_count: number;
  runtimes?: string[];
  platforms?: string[];
  vuln_counts?: Record<string, number>;
  has_eol: boolean;
  has_shadow: boolean;
  oldest_artifact_days: number;
}

export interface KaronProcessView {
  id: number;
  app_id: string;
  app_name: string;
  environment: string;
  team: string;
  business_unit: string;
  host_id: string;
  hostname: string;
  platform: string;
  os_name: string;
  os_distro: string;
  os_version: string;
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
  listening_ports?: number[];
  listening_bindings?: string[];
  exposure: string;
  memory_rss_mb: number;
  artifact_modified_at?: string;
  artifact_age_days: number;
  is_unmapped: boolean;
  git_repo?: string;
  git_commit?: string;
  image_ref?: string;
  image_spec?: string;
  image_signed?: boolean;
  eol_status: string;
  eol_date?: string;
  latest_cycle?: string;
  os_eol_status: string;
  os_eol_date?: string;
  os_latest_cycle?: string;
  last_seen_at: string;
}

export interface KaronHostSummary {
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
  ip_addresses?: string[];
  cpus: number;
  memory_mb: number;
  last_seen_at: string;
  app_count: number;
  process_count: number;
  vuln_count: number;
  runtimes?: string[];
  os_eol_status: string;
  os_eol_date?: string;
  os_latest_cycle?: string;
}

export interface KaronComponentView {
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
  vuln_count: number;
  max_severity: string;
}

export interface KaronVulnImpactTarget {
  app_id: string;
  app_name: string;
  environment: string;
  team: string;
  host_id: string;
  hostname: string;
  platform: string;
  exposure: string;
  loaded_in_memory?: boolean;
  vex_status?: string;
  package_name: string;
  installed_version: string;
  fixed_version: string;
  ecosystem: string;
  source_dir: string;
  purl: string;
}

export interface KaronVulnerabilitySummary {
  id: string;
  aliases?: string[];
  severity: string;
  cvss_score: number;
  summary: string;
  details: string;
  references?: string[];
  published_at: string;
  source: string;
  is_kev: boolean;
  epss_score: number;
  epss_percentile: number;
  reachability: string;
  confirmed_loaded?: boolean;
  vex_status?: string;
  vex_justification?: string;
  vex_expires_at?: string;
  is_suppressed?: boolean;
  affected_apps: number;
  affected_hosts: number;
  blast_radius?: KaronVulnImpactTarget[];
}

export interface KaronTLSCertView {
  id?: number;
  app_id?: string;
  hostname?: string;
  subject?: string;
  status?: string;
  not_after?: string;
}

export interface KaronAppDetailResponse {
  app: KaronAppSummary;
  hosts: KaronHostSummary[];
  processes: KaronProcessView[];
  components: KaronComponentView[];
  vulnerabilities: KaronVulnerabilitySummary[];
  tls_certs: KaronTLSCertView[];
}

export interface KaronTopologyNode {
  id: string;
  label: string;
  kind: string;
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
  risk_tier: string;
  otel_service_name?: string;
  request_rate_rps?: number;
  error_rate_pct?: number;
  p95_latency_ms?: number;
  traffic_tier?: string;
}

export interface KaronTopologyEdge {
  id: string;
  source_id: string;
  target_id: string;
  protocol: string;
  port: number;
  is_attack_path: boolean;
}

export interface KaronAttackPath {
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
  entry_traffic_tier?: string;
  traffic_rank_score?: number;
}

export interface KaronServiceTopologyResponse {
  nodes: KaronTopologyNode[];
  edges: KaronTopologyEdge[];
  attack_paths: KaronAttackPath[];
  total_services: number;
  total_edges: number;
  datastore_count: number;
  otel_correlated_count: number;
}

export interface KaronRuntimeSummary {
  label: string;
  runtime: string;
  version: string;
  eolStatus: string;
  eolDate?: string;
  latestCycle?: string;
  instanceCount: number;
}

export interface KaronAttackPathPreview {
  id: string;
  severity: string;
  entryAppId: string;
  entryLabel: string;
  targetLabel: string;
  nodeIds: string[];
  hops: string[];
  hopsDisplay: string;
  reason: string;
  entryRps?: number;
  entryTrafficTier?: string;
}

export type KaronRiskTier = 'critical' | 'high' | 'medium' | 'clean';

export interface KaronEntitySummary {
  appId: string;
  appName: string;
  environment: string;
  team: string;
  owner: string;
  businessUnit: string;
  criticality: string;
  lastSeenAt: string;
  hostCount: number;
  processCount: number;
  componentCount: number;
  hygieneScore: number;
  hygieneGrade: string;
  riskTier: KaronRiskTier;
  kevCount: number;
  criticalCveCount: number;
  highCveCount: number;
  mediumCveCount: number;
  lowCveCount: number;
  totalCveCount: number;
  confirmedLoadedCount: number;
  hasEol: boolean;
  eolRuntimes: KaronRuntimeSummary[];
  runtimes: KaronRuntimeSummary[];
  servedDirectories: string[];
  platforms: string[];
  attackPaths: KaronAttackPathPreview[];
  karonDeepLink?: string;
}

export interface KaronClientOptions {
  proxyBaseUrl: string;
  karonBaseUrl?: string;
  fetchFn?: typeof fetch;
  headers?: Record<string, string>;
}
