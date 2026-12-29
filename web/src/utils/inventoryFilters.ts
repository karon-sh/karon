import type {
  AppSummary,
  HostSummary,
  ProcessView,
  RuntimeMatrixRow,
  VulnerabilitySummary,
} from '../lib';

export type LegacyFilterMode = 'all' | 'eol' | 'stale' | 'shadow';

export interface VulnerabilitySignalCounts {
  kevCount: number;
  exploitableCount: number;
  loadedCount: number;
}

export interface LegacySignalCounts {
  eolCount: number;
  staleCount: number;
  shadowCount: number;
}

export interface NormalizedSeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  total: number;
}

function safeNonNegativeInt(n: number | undefined | null): number {
  if (typeof n !== 'number' || !Number.isFinite(n) || n < 0) return 0;
  return Math.floor(n);
}

/**
 * Null-safe normalization of severity count maps returned by Go JSON.
 */
export function sumSeverityCounts(
  counts: Record<string, number> | null | undefined
): NormalizedSeverityCounts {
  const critical = safeNonNegativeInt(counts?.CRITICAL);
  const high = safeNonNegativeInt(counts?.HIGH);
  const medium = safeNonNegativeInt(counts?.MEDIUM);
  const low = safeNonNegativeInt(counts?.LOW);
  return {
    critical,
    high,
    medium,
    low,
    total: critical + high + medium + low,
  };
}

function asList<T>(items: readonly T[] | null | undefined): readonly T[] {
  return Array.isArray(items) ? items : [];
}

/**
 * Computes KEV, high-EPSS/KEV exploitable, and confirmed-loaded counts null-safely.
 */
export function countVulnerabilitySignals(
  vulns: readonly VulnerabilitySummary[] | null | undefined
): VulnerabilitySignalCounts {
  const list = asList(vulns);
  let kevCount = 0;
  let exploitableCount = 0;
  let loadedCount = 0;
  for (const v of list) {
    if (!v) continue;
    const isKev = Boolean(v.is_kev);
    const epss = typeof v.epss_score === 'number' && Number.isFinite(v.epss_score) ? v.epss_score : 0;
    if (isKev) kevCount++;
    if (isKev || epss >= 0.1) exploitableCount++;
    if (v.confirmed_loaded) loadedCount++;
  }
  return { kevCount, exploitableCount, loadedCount };
}

function matchesVulnSeverity(v: VulnerabilitySummary, normalizedSev: string): boolean {
  if (normalizedSev === 'ALL') return true;
  if (normalizedSev === 'KEV') return Boolean(v.is_kev);
  if (normalizedSev === 'LOADED') return Boolean(v.confirmed_loaded);
  if (normalizedSev === 'EXPLOITABLE') {
    const epss = typeof v.epss_score === 'number' && Number.isFinite(v.epss_score) ? v.epss_score : 0;
    return Boolean(v.is_kev) || epss >= 0.1;
  }
  return (v.severity || '').toUpperCase() === normalizedSev;
}

function includesLower(value: string | undefined | null, q: string): boolean {
  return (value || '').toLowerCase().includes(q);
}

function matchesVulnQuery(v: VulnerabilitySummary, q: string): boolean {
  if (!q) return true;
  if (includesLower(v.id, q) || includesLower(v.summary, q)) return true;
  if ((v.aliases || []).some((a) => includesLower(a, q))) return true;
  return (v.blast_radius || []).some(
    (b) =>
      Boolean(b) &&
      (includesLower(b.package_name, q) || includesLower(b.app_name, q) || includesLower(b.hostname, q))
  );
}

/**
 * Filters vulnerabilities by severity/signal pill and free-text query (CVE ID, summary, aliases, blast radius).
 */
export function filterVulnerabilities(
  vulns: readonly VulnerabilitySummary[] | null | undefined,
  sevFilter: string,
  search: string
): VulnerabilitySummary[] {
  const list = asList(vulns);
  const normalizedSev = (sevFilter || 'ALL').toUpperCase();
  const q = (search || '').trim().toLowerCase();

  return list.filter((v) => Boolean(v) && matchesVulnSeverity(v, normalizedSev) && matchesVulnQuery(v, q));
}

/**
 * Extracts sorted unique non-empty platforms from hosts.
 */
export function extractDistinctPlatforms(hosts: readonly HostSummary[] | null | undefined): string[] {
  const list = asList(hosts);
  return Array.from(
    new Set(list.map((h) => (h?.platform || '').trim()).filter((p): p is string => p.length > 0))
  ).sort();
}

/**
 * Filters hosts by platform ('all' returns all hosts).
 */
export function filterHostsByPlatform(
  hosts: readonly HostSummary[] | null | undefined,
  platform: string
): HostSummary[] {
  const list = asList(hosts);
  if (!platform || platform === 'all') return list.filter((h): h is HostSummary => Boolean(h));
  return list.filter((h) => Boolean(h) && h.platform === platform);
}

/**
 * Extracts sorted unique non-empty environments from applications.
 */
export function extractDistinctEnvs(apps: readonly AppSummary[] | null | undefined): string[] {
  const list = asList(apps);
  return Array.from(
    new Set(list.map((a) => (a?.environment || '').trim()).filter((e): e is string => e.length > 0))
  ).sort();
}

/**
 * Filters applications by environment and search query (name, team, business unit, runtimes).
 */
export function filterApps(
  apps: readonly AppSummary[] | null | undefined,
  envFilter: string,
  search: string
): AppSummary[] {
  const list = asList(apps);
  const q = (search || '').trim().toLowerCase();

  return list.filter((a) => {
    if (!a) return false;
    if (envFilter && envFilter !== 'all' && a.environment !== envFilter) return false;
    if (q) {
      return (
        (a.name || '').toLowerCase().includes(q) ||
        (a.team || '').toLowerCase().includes(q) ||
        (a.business_unit || '').toLowerCase().includes(q) ||
        (a.runtimes || []).some((r) => (r || '').toLowerCase().includes(q))
      );
    }
    return true;
  });
}

/**
 * Extracts sorted unique non-empty runtime names from runtime matrix rows.
 */
export function extractDistinctRuntimes(rows: readonly RuntimeMatrixRow[] | null | undefined): string[] {
  const list = asList(rows);
  return Array.from(
    new Set(list.map((r) => (r?.runtime || '').trim()).filter((rt): rt is string => rt.length > 0))
  ).sort();
}

/**
 * Filters runtime matrix rows by runtime family ('all' returns all rows).
 */
export function filterRuntimeRows(
  rows: readonly RuntimeMatrixRow[] | null | undefined,
  runtimeFilter: string
): RuntimeMatrixRow[] {
  const list = asList(rows);
  if (!runtimeFilter || runtimeFilter === 'all') {
    return list.filter((r): r is RuntimeMatrixRow => Boolean(r));
  }
  return list.filter((r) => Boolean(r) && r.runtime === runtimeFilter);
}

/**
 * Computes EOL, stale (>= 365 days), and shadow/unmapped counts for legacy radar workloads.
 */
export function countLegacySignals(
  items: readonly ProcessView[] | null | undefined
): LegacySignalCounts {
  const list = asList(items);
  let eolCount = 0;
  let staleCount = 0;
  let shadowCount = 0;
  for (const p of list) {
    if (!p) continue;
    if (p.eol_status === 'eol' || p.os_eol_status === 'eol') eolCount++;
    if ((p.artifact_age_days || 0) >= 365) staleCount++;
    if (p.is_unmapped) shadowCount++;
  }
  return { eolCount, staleCount, shadowCount };
}

/**
 * Filters legacy radar processes by radar mode.
 */
export function filterLegacyProcesses(
  items: readonly ProcessView[] | null | undefined,
  mode: LegacyFilterMode
): ProcessView[] {
  const list = asList(items);
  return list.filter((p) => {
    if (!p) return false;
    if (mode === 'eol') return p.eol_status === 'eol' || p.os_eol_status === 'eol';
    if (mode === 'stale') return (p.artifact_age_days || 0) >= 365;
    if (mode === 'shadow') return Boolean(p.is_unmapped);
    return true;
  });
}
