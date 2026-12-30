import type {
  BackstageEntityLike,
  KaronAppDetailResponse,
  KaronAttackPathPreview,
  KaronClientOptions,
  KaronEntitySummary,
  KaronRiskTier,
  KaronRuntimeSummary,
  KaronServiceTopologyResponse,
  KaronTopologyNode,
  KaronVulnerabilitySummary,
} from './types';

export const KARON_APP_ID_ANNOTATION = 'karon.io/app-id';
export const KARON_LEGACY_APP_ID_ANNOTATION = 'karon.sh/app-id';
export const KARON_ENVIRONMENT_ANNOTATION = 'karon.io/environment';
export const KARON_CRITICALITY_ANNOTATION = 'karon.io/criticality';
export const KARON_HAS_EOL_ANNOTATION = 'karon.io/has-eol';

const SUPPRESSING_VEX_STATUSES = new Set(['not_affected', 'fixed']);

/**
 * Reads the Karon application ID from Backstage entity annotations.
 * Checks `karon.io/app-id` first and falls back to `karon.sh/app-id`.
 */
export function getKaronAppId(entity?: BackstageEntityLike | null): string | undefined {
  const annotations = entity?.metadata?.annotations;
  if (!annotations) {
    return undefined;
  }
  const primary = annotations[KARON_APP_ID_ANNOTATION]?.trim();
  if (primary) {
    return primary;
  }
  const legacy = annotations[KARON_LEGACY_APP_ID_ANNOTATION]?.trim();
  if (legacy) {
    return legacy;
  }
  return undefined;
}

/**
 * Predicate compatible with Backstage `<EntitySwitch.Case if={isKaronAvailable}>`.
 */
export function isKaronAvailable(entity?: BackstageEntityLike | null): boolean {
  return Boolean(getKaronAppId(entity));
}

/**
 * Builds the Karon Landscape Console deep link for a specific application ID.
 */
export function buildKaronAppUrl(karonBaseUrl: string | undefined, appId: string): string | undefined {
  const base = karonBaseUrl?.trim().replace(/\/+$/, '');
  if (!base || !appId) {
    return undefined;
  }
  return `${base}/app?tab=apps&app=${encodeURIComponent(appId)}`;
}

function sanitizeDirectoryPath(rawPath: string | undefined): string | undefined {
  if (!rawPath) {
    return undefined;
  }
  const trimmed = rawPath.trim();
  if (!trimmed) {
    return undefined;
  }
  // Strip any accidental query strings or embedded credentials if a URI-like path appears.
  const withoutQuery = trimmed.split('?')[0];
  return withoutQuery.replace(/\/\/[^/@\s]+@/g, '//[redacted]@');
}

function isVulnSuppressedForApp(vuln: KaronVulnerabilitySummary, appId: string): boolean {
  if (vuln.is_suppressed) {
    return true;
  }
  if (vuln.vex_status && SUPPRESSING_VEX_STATUSES.has(vuln.vex_status.toLowerCase())) {
    return true;
  }
  const targets = (vuln.blast_radius ?? []).filter((t) => t.app_id === appId);
  if (targets.length > 0 && targets.every((t) => t.vex_status && SUPPRESSING_VEX_STATUSES.has(t.vex_status.toLowerCase()))) {
    return true;
  }
  return false;
}

function isVulnConfirmedLoadedForApp(vuln: KaronVulnerabilitySummary, appId: string): boolean {
  if (vuln.confirmed_loaded) {
    return true;
  }
  return (vuln.blast_radius ?? []).some(
    (t) =>
      t.app_id === appId &&
      Boolean(t.loaded_in_memory) &&
      !(t.vex_status && SUPPRESSING_VEX_STATUSES.has(t.vex_status.toLowerCase())),
  );
}

function gradeForScore(score: number): string {
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 65) return 'C';
  if (score >= 50) return 'D';
  return 'F';
}

function computeRiskTier(params: {
  kevCount: number;
  criticalCveCount: number;
  highCveCount: number;
  hasEol: boolean;
  mediumCveCount: number;
  attackPathCount: number;
}): KaronRiskTier {
  if (params.kevCount > 0 || params.criticalCveCount > 0) {
    return 'critical';
  }
  if (params.hasEol || params.highCveCount > 0 || params.attackPathCount > 0) {
    return 'high';
  }
  if (params.mediumCveCount > 0) {
    return 'medium';
  }
  return 'clean';
}

function computeHygieneScore(params: {
  hasEol: boolean;
  hasShadow: boolean;
  criticalCveCount: number;
  highCveCount: number;
  kevCount: number;
  highRiskLicenses: number;
}): number {
  let score = 100;
  if (params.hasEol) score -= 25;
  if (params.hasShadow) score -= 15;
  score -= params.kevCount * 18;
  score -= params.criticalCveCount * 15;
  score -= params.highCveCount * 5;
  if (params.highRiskLicenses > 0) score -= 15;
  if (score < 10) score = 10;
  if (score > 100) score = 100;
  return score;
}

/**
 * Extracts all live attack paths involving `appId` (as entry, hop, or target)
 * from Karon's `GET /api/v1/topology` response.
 */
export function extractAppAttackPaths(
  topology: KaronServiceTopologyResponse | null | undefined,
  appId: string,
): KaronAttackPathPreview[] {
  if (!topology || !appId || !Array.isArray(topology.attack_paths)) {
    return [];
  }

  const nodeById = new Map<string, KaronTopologyNode>();
  for (const node of topology.nodes ?? []) {
    nodeById.set(node.id, node);
  }

  const matching: KaronAttackPathPreview[] = [];
  for (const path of topology.attack_paths) {
    const nodeIds = Array.isArray(path.node_ids) ? path.node_ids : [];
    const involvesApp = path.entry_app_id === appId || nodeIds.includes(appId);
    if (!involvesApp) {
      continue;
    }

    const resolvedLabels = nodeIds.map((nid) => nodeById.get(nid)?.label || nid);
    if (resolvedLabels.length === 0 && path.entry_label) {
      resolvedLabels.push(path.entry_label);
      if (path.target_label && path.target_label !== path.entry_label) {
        resolvedLabels.push(path.target_label);
      }
    }

    const entryNode = nodeById.get(path.entry_app_id || nodeIds[0] || '');
    const hops =
      entryNode?.exposure === 'internet-exposed' && resolvedLabels[0]?.toLowerCase() !== 'internet'
        ? ['internet', ...resolvedLabels]
        : resolvedLabels;

    matching.push({
      id: path.id,
      severity: (path.severity || 'HIGH').toUpperCase(),
      entryAppId: path.entry_app_id,
      entryLabel: path.entry_label || entryNode?.label || path.entry_app_id,
      targetLabel: path.target_label || resolvedLabels[resolvedLabels.length - 1] || '',
      nodeIds,
      hops,
      hopsDisplay: hops.join(' -> '),
      reason: path.reason || '',
      entryRps: path.entry_rps,
      entryTrafficTier: path.entry_traffic_tier,
    });
  }

  return matching;
}

/**
 * Normalizes Karon's `/api/v1/apps/{id}` and `/api/v1/topology` payloads into
 * a compact entity summary for Backstage cards.
 */
export function summarizeKaronEntity(
  detail: KaronAppDetailResponse,
  topology?: KaronServiceTopologyResponse | null,
  options?: { karonBaseUrl?: string },
): KaronEntitySummary {
  const app = detail.app;
  const processes = Array.isArray(detail.processes) ? detail.processes : [];
  const hosts = Array.isArray(detail.hosts) ? detail.hosts : [];
  const components = Array.isArray(detail.components) ? detail.components : [];
  const vulnerabilities = Array.isArray(detail.vulnerabilities) ? detail.vulnerabilities : [];

  const activeVulns = vulnerabilities.filter((v) => !isVulnSuppressedForApp(v, app.id));
  let kevCount = 0;
  let criticalCveCount = 0;
  let highCveCount = 0;
  let mediumCveCount = 0;
  let lowCveCount = 0;
  let confirmedLoadedCount = 0;

  if (vulnerabilities.length > 0) {
    for (const vuln of activeVulns) {
      if (vuln.is_kev) {
        kevCount += 1;
      }
      if (isVulnConfirmedLoadedForApp(vuln, app.id)) {
        confirmedLoadedCount += 1;
      }
      const sev = (vuln.severity || '').toUpperCase();
      if (sev === 'CRITICAL') criticalCveCount += 1;
      else if (sev === 'HIGH') highCveCount += 1;
      else if (sev === 'MEDIUM') mediumCveCount += 1;
      else if (sev === 'LOW') lowCveCount += 1;
    }
  } else if (app.vuln_counts) {
    criticalCveCount = app.vuln_counts.CRITICAL ?? 0;
    highCveCount = app.vuln_counts.HIGH ?? 0;
    mediumCveCount = app.vuln_counts.MEDIUM ?? 0;
    lowCveCount = app.vuln_counts.LOW ?? 0;
  }

  const runtimeMap = new Map<string, KaronRuntimeSummary>();
  const dirSet = new Set<string>();
  const eolRank: Record<string, number> = { eol: 3, approaching: 2, supported: 1, active: 1, unknown: 0 };

  for (const proc of processes) {
    const dir = sanitizeDirectoryPath(proc.served_dir) || sanitizeDirectoryPath(proc.cwd);
    if (dir) {
      dirSet.add(dir);
    }
    if (!proc.runtime) {
      continue;
    }
    const label = proc.runtime_version ? `${proc.runtime} ${proc.runtime_version}` : proc.runtime;
    const status = (proc.eol_status || 'unknown').toLowerCase();
    const existing = runtimeMap.get(label);
    if (!existing) {
      runtimeMap.set(label, {
        label,
        runtime: proc.runtime,
        version: proc.runtime_version || '',
        eolStatus: status,
        eolDate: proc.eol_date || undefined,
        latestCycle: proc.latest_cycle || undefined,
        instanceCount: 1,
      });
    } else {
      existing.instanceCount += 1;
      if ((eolRank[status] ?? 0) > (eolRank[existing.eolStatus] ?? 0)) {
        existing.eolStatus = status;
        existing.eolDate = proc.eol_date || existing.eolDate;
        existing.latestCycle = proc.latest_cycle || existing.latestCycle;
      }
    }
  }

  if (runtimeMap.size === 0 && Array.isArray(app.runtimes)) {
    for (const rawRt of app.runtimes) {
      const parts = rawRt.trim().split(/\s+/);
      const runtime = parts[0] || rawRt;
      const version = parts.slice(1).join(' ');
      runtimeMap.set(rawRt, {
        label: rawRt,
        runtime,
        version,
        eolStatus: app.has_eol ? 'eol' : 'unknown',
        instanceCount: 1,
      });
    }
  }

  const runtimes = Array.from(runtimeMap.values()).sort((a, b) => {
    const rankDiff = (eolRank[b.eolStatus] ?? 0) - (eolRank[a.eolStatus] ?? 0);
    if (rankDiff !== 0) return rankDiff;
    return a.label.localeCompare(b.label);
  });
  const eolRuntimes = runtimes.filter((r) => r.eolStatus === 'eol');
  const hasEol = Boolean(app.has_eol) || eolRuntimes.length > 0;
  const attackPaths = extractAppAttackPaths(topology, app.id);

  const highRiskLicenses = components.filter((c) => (c.license_risk || '').toLowerCase() === 'high').length;
  const hygieneScore = computeHygieneScore({
    hasEol,
    hasShadow: Boolean(app.has_shadow),
    criticalCveCount,
    highCveCount,
    kevCount,
    highRiskLicenses,
  });

  const riskTier = computeRiskTier({
    kevCount,
    criticalCveCount,
    highCveCount,
    hasEol,
    mediumCveCount,
    attackPathCount: attackPaths.length,
  });

  const totalCveCount =
    vulnerabilities.length > 0
      ? activeVulns.length
      : criticalCveCount + highCveCount + mediumCveCount + lowCveCount;

  return {
    appId: app.id,
    appName: app.name,
    environment: app.environment,
    team: app.team || '',
    owner: app.owner || '',
    businessUnit: app.business_unit || '',
    criticality: app.criticality || '',
    lastSeenAt: app.last_seen_at || '',
    hostCount: app.host_count || hosts.length,
    processCount: app.process_count || processes.length,
    componentCount: app.component_count || components.length,
    hygieneScore,
    hygieneGrade: gradeForScore(hygieneScore),
    riskTier,
    kevCount,
    criticalCveCount,
    highCveCount,
    mediumCveCount,
    lowCveCount,
    totalCveCount,
    confirmedLoadedCount,
    hasEol,
    eolRuntimes,
    runtimes,
    servedDirectories: Array.from(dirSet).sort(),
    platforms: Array.isArray(app.platforms) ? [...app.platforms] : [],
    attackPaths,
    karonDeepLink: buildKaronAppUrl(options?.karonBaseUrl, app.id),
  };
}

/**
 * Read-only HTTP client for querying Karon through Backstage's proxy backend.
 */
export class KaronClient {
  readonly proxyBaseUrl: string;
  readonly karonBaseUrl?: string;
  private readonly fetchFn: typeof fetch;
  private readonly headers: Record<string, string>;

  constructor(options: KaronClientOptions) {
    this.proxyBaseUrl = options.proxyBaseUrl.replace(/\/+$/, '');
    this.karonBaseUrl = options.karonBaseUrl;
    this.fetchFn = options.fetchFn ?? globalThis.fetch.bind(globalThis);
    this.headers = {
      Accept: 'application/json',
      ...(options.headers ?? {}),
    };
  }

  async getAppDetail(appId: string, signal?: AbortSignal): Promise<KaronAppDetailResponse> {
    const url = `${this.proxyBaseUrl}/api/v1/apps/${encodeURIComponent(appId)}`;
    const res = await this.fetchFn(url, {
      method: 'GET',
      headers: this.headers,
      signal,
    });
    if (!res.ok) {
      const bodyText = await res.text().catch(() => '');
      throw new Error(`Karon app detail request failed (${res.status}): ${bodyText || res.statusText}`);
    }
    return (await res.json()) as KaronAppDetailResponse;
  }

  async getTopology(signal?: AbortSignal): Promise<KaronServiceTopologyResponse> {
    const url = `${this.proxyBaseUrl}/api/v1/topology`;
    const res = await this.fetchFn(url, {
      method: 'GET',
      headers: this.headers,
      signal,
    });
    if (!res.ok) {
      const bodyText = await res.text().catch(() => '');
      throw new Error(`Karon topology request failed (${res.status}): ${bodyText || res.statusText}`);
    }
    return (await res.json()) as KaronServiceTopologyResponse;
  }

  async getBackstageCatalogYaml(appId: string, signal?: AbortSignal): Promise<string> {
    const url = `${this.proxyBaseUrl}/api/v1/apps/${encodeURIComponent(appId)}/backstage`;
    const res = await this.fetchFn(url, {
      method: 'GET',
      headers: {
        ...this.headers,
        Accept: 'application/x-yaml, text/yaml, text/plain',
      },
      signal,
    });
    if (!res.ok) {
      const bodyText = await res.text().catch(() => '');
      throw new Error(`Karon Backstage YAML request failed (${res.status}): ${bodyText || res.statusText}`);
    }
    return await res.text();
  }

  async getEntitySummary(
    entityOrAppId: BackstageEntityLike | string,
    signal?: AbortSignal,
  ): Promise<KaronEntitySummary> {
    const appId = typeof entityOrAppId === 'string' ? entityOrAppId.trim() : getKaronAppId(entityOrAppId);
    if (!appId) {
      throw new Error(`Missing Backstage annotation "${KARON_APP_ID_ANNOTATION}"`);
    }

    const [detail, topology] = await Promise.all([
      this.getAppDetail(appId, signal),
      this.getTopology(signal).catch(() => null),
    ]);

    return summarizeKaronEntity(detail, topology, { karonBaseUrl: this.karonBaseUrl });
  }
}
