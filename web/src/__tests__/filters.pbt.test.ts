import { describe, expect, it } from 'vitest';
import * as fc from 'fast-check';
import {
  countLegacySignals,
  countVulnerabilitySignals,
  extractDistinctEnvs,
  extractDistinctPlatforms,
  extractDistinctRuntimes,
  filterApps,
  filterHostsByPlatform,
  filterLegacyProcesses,
  filterRuntimeRows,
  filterVulnerabilities,
  sumSeverityCounts,
  type LegacyFilterMode,
} from '../utils/inventoryFilters';
import { deriveRbacContext } from '../hooks/useKaronInventory';
import type {
  AppSummary,
  AuthStatus,
  HostSummary,
  ProcessView,
  RuntimeMatrixRow,
  VulnerabilitySummary,
} from '../types';

const severityArb = fc.constantFrom('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN', '');

const vulnArb: fc.Arbitrary<VulnerabilitySummary> = fc.record({
  id: fc.string({ maxLength: 24 }),
  aliases: fc.oneof(fc.constant(undefined as unknown as string[]), fc.array(fc.string({ maxLength: 20 }), { maxLength: 3 })),
  severity: severityArb,
  cvss_score: fc.double({ min: 0, max: 10, noNaN: true }),
  summary: fc.string({ maxLength: 50 }),
  details: fc.string({ maxLength: 40 }),
  references: fc.constant([]),
  published_at: fc.constant('2026-01-01T00:00:00Z'),
  source: fc.constant('osv.dev'),
  is_kev: fc.option(fc.boolean(), { nil: undefined }),
  epss_score: fc.option(fc.double({ min: 0, max: 1, noNaN: true }), { nil: undefined }),
  confirmed_loaded: fc.option(fc.boolean(), { nil: undefined }),
  affected_apps: fc.nat({ max: 20 }),
  affected_hosts: fc.nat({ max: 20 }),
  blast_radius: fc.oneof(
    fc.constant(undefined as unknown as VulnerabilitySummary['blast_radius']),
    fc.array(
      fc.record({
        app_id: fc.string({ maxLength: 16 }),
        app_name: fc.string({ maxLength: 20 }),
        environment: fc.constantFrom('prod', 'staging', 'dev'),
        team: fc.string({ maxLength: 16 }),
        host_id: fc.string({ maxLength: 12 }),
        hostname: fc.string({ maxLength: 20 }),
        platform: fc.constantFrom('kubernetes', 'vmware', 'aws'),
        package_name: fc.string({ maxLength: 24 }),
        installed_version: fc.constant('1.0.0'),
        fixed_version: fc.constant('1.0.1'),
        ecosystem: fc.constant('npm'),
        source_dir: fc.constant('/srv/app'),
        purl: fc.constant('pkg:npm/demo@1.0.0'),
      }),
      { maxLength: 3 }
    )
  ),
});

const hostArb: fc.Arbitrary<HostSummary> = fc.record({
  id: fc.string({ maxLength: 12 }),
  hostname: fc.string({ maxLength: 20 }),
  os: fc.constant('linux'),
  os_name: fc.constant('Ubuntu'),
  os_version: fc.constant('24.04'),
  os_distro: fc.constant('ubuntu'),
  kernel_version: fc.constant('6.8.0'),
  arch: fc.constant('amd64'),
  platform: fc.constantFrom('kubernetes', 'vmware', 'aws', 'docker', 'bare-metal', ''),
  ip_addresses: fc.constant([]),
  cpus: fc.nat({ max: 64 }),
  memory_mb: fc.nat({ max: 131072 }),
  last_seen_at: fc.constant('2026-01-01T00:00:00Z'),
  app_count: fc.nat({ max: 10 }),
  process_count: fc.nat({ max: 20 }),
  vuln_count: fc.nat({ max: 50 }),
  runtimes: fc.array(fc.string({ maxLength: 12 }), { maxLength: 3 }),
});

const appArb: fc.Arbitrary<AppSummary> = fc.record({
  id: fc.string({ maxLength: 16 }),
  name: fc.string({ maxLength: 20 }),
  environment: fc.constantFrom('prod', 'staging', 'dev', ''),
  team: fc.constantFrom('payments', 'core', 'supply-chain', 'unassigned', ''),
  owner: fc.string({ maxLength: 16 }),
  business_unit: fc.string({ maxLength: 16 }),
  criticality: fc.constantFrom('tier-1', 'tier-2', ''),
  tags: fc.constant({}),
  last_seen_at: fc.constant('2026-01-01T00:00:00Z'),
  host_count: fc.nat({ max: 10 }),
  process_count: fc.nat({ max: 20 }),
  component_count: fc.nat({ max: 100 }),
  runtimes: fc.oneof(
    fc.constant(undefined as unknown as string[]),
    fc.array(fc.string({ maxLength: 16 }), { maxLength: 3 })
  ),
  platforms: fc.constant(['kubernetes']),
  vuln_counts: fc.constant({ CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 }),
});

const processArb: fc.Arbitrary<ProcessView> = fc.record({
  id: fc.nat({ max: 10000 }),
  app_id: fc.string({ maxLength: 16 }),
  app_name: fc.string({ maxLength: 16 }),
  environment: fc.constantFrom('prod', 'staging'),
  host_id: fc.string({ maxLength: 12 }),
  hostname: fc.string({ maxLength: 16 }),
  platform: fc.constantFrom('vmware', 'kubernetes', 'aix'),
  os_name: fc.constant('RHEL 7.9'),
  pid: fc.nat({ max: 65535 }),
  user: fc.constant('app'),
  name: fc.constant('java'),
  exe: fc.constant('/usr/bin/java'),
  cmdline: fc.constant('java -jar app.jar'),
  cwd: fc.constant('/srv/app'),
  served_dir: fc.constant('/srv/app'),
  entrypoint: fc.constant('app.jar'),
  runtime: fc.constantFrom('java', 'nodejs', 'python', 'go', 'cobol'),
  runtime_version: fc.constant('17.0.9'),
  runtime_detail: fc.constant(''),
  framework: fc.constant(''),
  listening_ports: fc.constant([]),
  memory_rss_mb: fc.nat({ max: 4096 }),
  artifact_age_days: fc.option(fc.integer({ min: 0, max: 3000 }), { nil: undefined }),
  is_unmapped: fc.option(fc.boolean(), { nil: undefined }),
  eol_status: fc.option(fc.constantFrom('eol', 'approaching', 'supported', 'unknown'), { nil: undefined }),
  os_eol_status: fc.option(fc.constantFrom('eol', 'approaching', 'supported', 'unknown'), { nil: undefined }),
  last_seen_at: fc.constant('2026-01-01T00:00:00Z'),
});

const runtimeRowArb: fc.Arbitrary<RuntimeMatrixRow> = fc.record({
  runtime: fc.constantFrom('java', 'nodejs', 'python', 'go', 'dotnet', ''),
  runtime_version: fc.string({ maxLength: 12 }),
  instance_count: fc.nat({ max: 20 }),
  app_count: fc.nat({ max: 10 }),
  host_count: fc.nat({ max: 10 }),
  apps: fc.array(fc.string({ maxLength: 16 }), { maxLength: 3 }),
  processes: fc.constant([]),
});

describe('Property-Based Tests: inventoryFilters.ts & RBAC derivation', () => {
  it('handles null/undefined/empty inputs across all filter and counter helpers without throwing', () => {
    for (const empty of [null, undefined, []] as const) {
      expect(filterVulnerabilities(empty, 'ALL', '')).toEqual([]);
      expect(countVulnerabilitySignals(empty)).toEqual({ kevCount: 0, exploitableCount: 0, loadedCount: 0 });
      expect(extractDistinctPlatforms(empty)).toEqual([]);
      expect(filterHostsByPlatform(empty, 'all')).toEqual([]);
      expect(extractDistinctEnvs(empty)).toEqual([]);
      expect(filterApps(empty, 'all', '')).toEqual([]);
      expect(extractDistinctRuntimes(empty)).toEqual([]);
      expect(filterRuntimeRows(empty, 'all')).toEqual([]);
      expect(countLegacySignals(empty)).toEqual({ eolCount: 0, staleCount: 0, shadowCount: 0 });
      expect(filterLegacyProcesses(empty, 'all')).toEqual([]);
    }
    expect(sumSeverityCounts(null)).toEqual({ critical: 0, high: 0, medium: 0, low: 0, total: 0 });
    expect(sumSeverityCounts(undefined)).toEqual({ critical: 0, high: 0, medium: 0, low: 0, total: 0 });
  });

  it('sumSeverityCounts always yields non-negative finite integers summing to total', () => {
    const countsArb = fc.option(
      fc.dictionary(
        fc.constantFrom('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'OTHER'),
        fc.oneof(
          fc.integer({ min: -50, max: 1000 }),
          fc.constant(Number.NaN),
          fc.constant(Number.POSITIVE_INFINITY),
          fc.constant(undefined as unknown as number)
        )
      ),
      { nil: null }
    );

    fc.assert(
      fc.property(countsArb, (counts) => {
        const res = sumSeverityCounts(counts);
        expect(res.critical).toBeGreaterThanOrEqual(0);
        expect(res.high).toBeGreaterThanOrEqual(0);
        expect(res.medium).toBeGreaterThanOrEqual(0);
        expect(res.low).toBeGreaterThanOrEqual(0);
        expect(Number.isInteger(res.total)).toBe(true);
        expect(res.total).toBe(res.critical + res.high + res.medium + res.low);
      }),
      { numRuns: 200 }
    );
  });

  it('filterVulnerabilities & countVulnerabilitySignals satisfy subset, signal-count, and query-monotonicity laws', () => {
    const sevFilterArb = fc.constantFrom('ALL', 'EXPLOITABLE', 'KEV', 'LOADED', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW');

    fc.assert(
      fc.property(
        fc.array(vulnArb, { maxLength: 25 }),
        sevFilterArb,
        fc.string({ maxLength: 10 }),
        fc.string({ minLength: 1, maxLength: 5 }),
        (vulns, sevFilter, baseQuery, extra) => {
          const signals = countVulnerabilitySignals(vulns);
          expect(signals.kevCount).toBeLessThanOrEqual(signals.exploitableCount);
          expect(signals.exploitableCount).toBeLessThanOrEqual(vulns.length);
          expect(signals.loadedCount).toBeLessThanOrEqual(vulns.length);

          // Exact alignment with specialized signal filters
          expect(filterVulnerabilities(vulns, 'KEV', '').length).toBe(signals.kevCount);
          expect(filterVulnerabilities(vulns, 'EXPLOITABLE', '').length).toBe(signals.exploitableCount);
          expect(filterVulnerabilities(vulns, 'LOADED', '').length).toBe(signals.loadedCount);
          expect(filterVulnerabilities(vulns, 'ALL', '').length).toBe(vulns.length);

          // Subset invariant
          const broad = filterVulnerabilities(vulns, sevFilter, baseQuery);
          expect(broad.length).toBeLessThanOrEqual(vulns.length);
          for (const item of broad) {
            expect(vulns).toContain(item);
          }

          // Query monotonicity: extending a non-whitespace search query can only shrink or keep equal results
          const trimmedBase = baseQuery.trim();
          const trimmedExtra = extra.trim();
          if (trimmedBase && trimmedExtra) {
            const narrow = filterVulnerabilities(vulns, sevFilter, trimmedBase + trimmedExtra);
            expect(narrow.length).toBeLessThanOrEqual(broad.length);
            for (const item of narrow) {
              expect(broad).toContain(item);
            }
          }
        }
      ),
      { numRuns: 150 }
    );
  });

  it('host, app, runtime, and legacy filters preserve deduplication, sorting, and subset laws', () => {
    fc.assert(
      fc.property(
        fc.array(hostArb, { maxLength: 20 }),
        fc.array(appArb, { maxLength: 20 }),
        fc.array(runtimeRowArb, { maxLength: 20 }),
        fc.array(processArb, { maxLength: 20 }),
        fc.string({ maxLength: 8 }),
        fc.constantFrom<LegacyFilterMode>('all', 'eol', 'stale', 'shadow'),
        (hosts, apps, rows, procs, query, legacyMode) => {
          // Hosts
          const platforms = extractDistinctPlatforms(hosts);
          expect(platforms).toEqual([...new Set(platforms)].sort());
          expect(platforms.every((p) => p.length > 0)).toBe(true);
          expect(filterHostsByPlatform(hosts, 'all')).toHaveLength(hosts.length);
          for (const p of platforms) {
            const matched = filterHostsByPlatform(hosts, p);
            expect(matched.length).toBeGreaterThan(0);
            expect(matched.every((h) => h.platform === p)).toBe(true);
          }

          // Apps
          const envs = extractDistinctEnvs(apps);
          expect(envs).toEqual([...new Set(envs)].sort());
          const allApps = filterApps(apps, 'all', '');
          expect(allApps).toHaveLength(apps.length);
          const searchedApps = filterApps(apps, 'all', query);
          expect(searchedApps.length).toBeLessThanOrEqual(apps.length);

          // Runtimes
          const rts = extractDistinctRuntimes(rows);
          expect(rts).toEqual([...new Set(rts)].sort());
          expect(filterRuntimeRows(rows, 'all')).toHaveLength(rows.length);
          for (const rt of rts) {
            const matched = filterRuntimeRows(rows, rt);
            expect(matched.length).toBeGreaterThan(0);
            expect(matched.every((r) => r.runtime === rt)).toBe(true);
          }

          // Legacy Radar
          const legacyCounts = countLegacySignals(procs);
          expect(filterLegacyProcesses(procs, 'all')).toHaveLength(procs.length);
          expect(filterLegacyProcesses(procs, 'eol')).toHaveLength(legacyCounts.eolCount);
          expect(filterLegacyProcesses(procs, 'stale')).toHaveLength(legacyCounts.staleCount);
          expect(filterLegacyProcesses(procs, 'shadow')).toHaveLength(legacyCounts.shadowCount);
          const modeRes = filterLegacyProcesses(procs, legacyMode);
          expect(modeRes.length).toBeLessThanOrEqual(procs.length);
        }
      ),
      { numRuns: 150 }
    );
  });

  it('deriveRbacContext enforces least-privilege invariants for security_auditor and team-scoped demo roles', () => {
    const teamNameArb = fc.stringMatching(/^[a-z0-9-]{1,24}$/);

    fc.assert(
      fc.property(teamNameArb, fc.array(appArb, { maxLength: 10 }), (teamName, apps) => {
        const noSso: AuthStatus = { sso_enabled: false, demo_mode: true, authenticated: true };

        // Security auditor: strictly read-only, never admin, never write VEX
        const auditor = deriveRbacContext(noSso, 'security_auditor', apps);
        expect(auditor.effectiveRole).toBe('security_auditor');
        expect(auditor.canAdmin).toBe(false);
        expect(auditor.canWriteVEX).toBe(false);
        expect(auditor.allowedTeams).toEqual([]);

        // Team member: never admin, can write VEX, strictly scoped to [teamName]
        const member = deriveRbacContext(noSso, `team:${teamName}`, apps);
        expect(member.effectiveRole).toBe('team_member');
        expect(member.canAdmin).toBe(false);
        expect(member.canWriteVEX).toBe(true);
        expect(member.allowedTeams).toEqual([teamName]);

        // Admin (empty demo role): full admin + VEX write
        const admin = deriveRbacContext(noSso, '', apps);
        expect(admin.effectiveRole).toBe('admin');
        expect(admin.canAdmin).toBe(true);
        expect(admin.canWriteVEX).toBe(true);
        expect(admin.previewTeams.length).toBeGreaterThan(0);
      }),
      { numRuns: 120 }
    );
  });
});
