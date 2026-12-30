import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';

import {
  buildKaronAppUrl,
  extractAppAttackPaths,
  getKaronAppId,
  isKaronAvailable,
  KARON_APP_ID_ANNOTATION,
  KaronClient,
} from '../src/api.ts';

test('getKaronAppId reads karon.io/app-id and falls back to karon.sh/app-id', () => {
  assert.equal(
    getKaronAppId({
      metadata: {
        name: 'warehouse-erp-legacy',
        annotations: {
          'karon.io/app-id': '  warehouse-erp-legacy::prod  ',
          'karon.sh/app-id': 'legacy-fallback::prod',
        },
      },
    }),
    'warehouse-erp-legacy::prod',
  );

  assert.equal(
    getKaronAppId({
      metadata: {
        name: 'legacy-svc',
        annotations: {
          'karon.sh/app-id': 'legacy-svc::staging',
        },
      },
    }),
    'legacy-svc::staging',
  );

  assert.equal(getKaronAppId({ metadata: { annotations: { 'karon.io/app-id': '   ' } } }), undefined);
  assert.equal(getKaronAppId({ metadata: { name: 'unannotated' } }), undefined);
  assert.equal(getKaronAppId(null), undefined);
});

test('isKaronAvailable returns true only when an app-id annotation exists', () => {
  assert.equal(
    isKaronAvailable({ metadata: { annotations: { [KARON_APP_ID_ANNOTATION]: 'payments-api::prod' } } }),
    true,
  );
  assert.equal(
    isKaronAvailable({ metadata: { annotations: { 'karon.sh/app-id': 'payments-api::prod' } } }),
    true,
  );
  assert.equal(isKaronAvailable({ metadata: { annotations: { 'karon.io/environment': 'prod' } } }), false);
  assert.equal(isKaronAvailable(undefined), false);
});

test('buildKaronAppUrl encodes app IDs safely for Karon Console deep linking', () => {
  assert.equal(
    buildKaronAppUrl('https://karon.internal:8080/', 'warehouse-erp-legacy::prod'),
    'https://karon.internal:8080/app?tab=apps&app=warehouse-erp-legacy%3A%3Aprod',
  );
  assert.equal(buildKaronAppUrl('', 'warehouse-erp-legacy::prod'), undefined);
});

test('extractAppAttackPaths matches entry and downstream apps and formats hops', () => {
  const topology = {
    nodes: [
      {
        id: 'checkout-gateway::prod',
        label: 'checkout-gateway',
        kind: 'app',
        exposure: 'internet-exposed',
        critical_cves: 2,
        kev_count: 1,
        posture_count: 0,
        has_eol: false,
        risk_tier: 'critical',
      },
      {
        id: 'warehouse-erp-legacy::prod',
        label: 'warehouse-erp-legacy',
        kind: 'app',
        exposure: 'network-exposed',
        critical_cves: 1,
        kev_count: 0,
        posture_count: 1,
        has_eol: true,
        risk_tier: 'critical',
      },
      {
        id: 'internal-worker::prod',
        label: 'internal-worker',
        kind: 'app',
        exposure: 'network-exposed',
        critical_cves: 1,
        kev_count: 0,
        posture_count: 0,
        has_eol: false,
        risk_tier: 'critical',
      },
      {
        id: 'datastore::postgres:5432',
        label: 'POSTGRES (db.internal:5432)',
        kind: 'datastore',
        critical_cves: 0,
        kev_count: 0,
        posture_count: 0,
        has_eol: false,
        risk_tier: 'medium',
      },
    ],
    edges: [],
    attack_paths: [
      {
        id: 'ap-1',
        severity: 'CRITICAL',
        entry_app_id: 'checkout-gateway::prod',
        entry_label: 'checkout-gateway',
        target_label: 'warehouse-erp-legacy',
        node_ids: ['checkout-gateway::prod', 'warehouse-erp-legacy::prod'],
        summary: 'checkout-gateway -> warehouse-erp-legacy',
        reason: 'Actively exploited CISA KEV (1) on entry workload with live path to warehouse-erp-legacy',
      },
      {
        id: 'ap-2',
        severity: 'HIGH',
        entry_app_id: 'internal-worker::prod',
        entry_label: 'internal-worker',
        target_label: 'POSTGRES (db.internal:5432)',
        node_ids: ['internal-worker::prod', 'datastore::postgres:5432'],
        summary: 'internal-worker -> POSTGRES (db.internal:5432)',
        reason: 'Network-exposed workload with live path to datastore',
      },
    ],
    total_services: 3,
    total_edges: 2,
    datastore_count: 1,
    otel_correlated_count: 0,
  };

  const erpPaths = extractAppAttackPaths(topology, 'warehouse-erp-legacy::prod');
  assert.equal(erpPaths.length, 1);
  assert.equal(erpPaths[0].id, 'ap-1');
  assert.equal(erpPaths[0].severity, 'CRITICAL');
  assert.deepEqual(erpPaths[0].hops, ['internet', 'checkout-gateway', 'warehouse-erp-legacy']);
  assert.equal(erpPaths[0].hopsDisplay, 'internet -> checkout-gateway -> warehouse-erp-legacy');

  const workerPaths = extractAppAttackPaths(topology, 'internal-worker::prod');
  assert.equal(workerPaths.length, 1);
  assert.deepEqual(workerPaths[0].hops, ['internal-worker', 'POSTGRES (db.internal:5432)']);
  assert.equal(workerPaths[0].hopsDisplay, 'internal-worker -> POSTGRES (db.internal:5432)');

  assert.deepEqual(extractAppAttackPaths(topology, 'unrelated-app::prod'), []);
});

test('KaronClient.getEntitySummary fetches live app detail + topology and computes exact metrics', async (t) => {
  const seenRequests = [];

  const mockAppDetail = {
    app: {
      id: 'warehouse-erp-legacy::prod',
      name: 'warehouse-erp-legacy',
      environment: 'prod',
      team: 'supply-chain',
      owner: 'supply-chain-leads',
      business_unit: 'Logistics',
      criticality: 'tier-1',
      tags: { 'internet-facing': 'false' },
      last_seen_at: '2026-12-30T18:00:00Z',
      host_count: 2,
      process_count: 3,
      component_count: 42,
      runtimes: ['java 8u352', 'node 22.11.0'],
      platforms: ['linux-vm'],
      vuln_counts: { CRITICAL: 2, HIGH: 1, MEDIUM: 0, LOW: 0 },
      has_eol: true,
      has_shadow: false,
      oldest_artifact_days: 720,
    },
    hosts: [
      { id: 'h-1', hostname: 'erp-vm-01', os: 'linux', os_name: 'RHEL 7.9', os_version: '7.9', os_distro: 'rhel', kernel_version: '3.10', arch: 'amd64', platform: 'linux-vm', cpus: 8, memory_mb: 16384, last_seen_at: '2026-12-30T18:00:00Z', app_count: 1, process_count: 2, vuln_count: 3, os_eol_status: 'eol' },
      { id: 'h-2', hostname: 'erp-vm-02', os: 'linux', os_name: 'RHEL 7.9', os_version: '7.9', os_distro: 'rhel', kernel_version: '3.10', arch: 'amd64', platform: 'linux-vm', cpus: 8, memory_mb: 16384, last_seen_at: '2026-12-30T18:00:00Z', app_count: 1, process_count: 1, vuln_count: 3, os_eol_status: 'eol' },
    ],
    processes: [
      {
        id: 1, app_id: 'warehouse-erp-legacy::prod', app_name: 'warehouse-erp-legacy', environment: 'prod',
        team: 'supply-chain', business_unit: 'Logistics', host_id: 'h-1', hostname: 'erp-vm-01', platform: 'linux-vm',
        os_name: 'RHEL 7.9', os_distro: 'rhel', os_version: '7.9', pid: 1120, user: 'erp', name: 'java', exe: '/usr/bin/java',
        cmdline: 'java -jar erp.jar', cwd: '/opt/warehouse-erp', served_dir: '/opt/warehouse-erp/app', entrypoint: 'erp.jar',
        runtime: 'java', runtime_version: '8u352', runtime_detail: 'OpenJDK 8', framework: 'spring-boot',
        exposure: 'network-exposed', memory_rss_mb: 1024, artifact_age_days: 720, is_unmapped: false,
        eol_status: 'eol', eol_date: '2022-03-31', latest_cycle: '21', os_eol_status: 'eol', last_seen_at: '2026-12-30T18:00:00Z',
      },
      {
        id: 2, app_id: 'warehouse-erp-legacy::prod', app_name: 'warehouse-erp-legacy', environment: 'prod',
        team: 'supply-chain', business_unit: 'Logistics', host_id: 'h-2', hostname: 'erp-vm-02', platform: 'linux-vm',
        os_name: 'RHEL 7.9', os_distro: 'rhel', os_version: '7.9', pid: 1124, user: 'erp', name: 'java', exe: '/usr/bin/java',
        cmdline: 'java -jar erp.jar', cwd: '/opt/warehouse-erp', served_dir: '/opt/warehouse-erp/app', entrypoint: 'erp.jar',
        runtime: 'java', runtime_version: '8u352', runtime_detail: 'OpenJDK 8', framework: 'spring-boot',
        exposure: 'network-exposed', memory_rss_mb: 1024, artifact_age_days: 720, is_unmapped: false,
        eol_status: 'eol', eol_date: '2022-03-31', latest_cycle: '21', os_eol_status: 'eol', last_seen_at: '2026-12-30T18:00:00Z',
      },
      {
        id: 3, app_id: 'warehouse-erp-legacy::prod', app_name: 'warehouse-erp-legacy', environment: 'prod',
        team: 'supply-chain', business_unit: 'Logistics', host_id: 'h-1', hostname: 'erp-vm-01', platform: 'linux-vm',
        os_name: 'RHEL 7.9', os_distro: 'rhel', os_version: '7.9', pid: 2210, user: 'erp', name: 'node', exe: '/usr/bin/node',
        cmdline: 'node worker.js', cwd: '/opt/warehouse-erp/worker', served_dir: '/opt/warehouse-erp/worker', entrypoint: 'worker.js',
        runtime: 'node', runtime_version: '22.11.0', runtime_detail: 'Node.js 22', framework: 'express',
        exposure: 'local-only', memory_rss_mb: 128, artifact_age_days: 20, is_unmapped: false,
        eol_status: 'supported', latest_cycle: '22', os_eol_status: 'eol', last_seen_at: '2026-12-30T18:00:00Z',
      },
    ],
    components: [],
    vulnerabilities: [
      {
        id: 'CVE-2021-44228', severity: 'CRITICAL', cvss_score: 10.0, summary: 'Log4Shell', details: '',
        published_at: '2021-12-10T00:00:00Z', source: 'osv', is_kev: true, epss_score: 0.97, epss_percentile: 0.99,
        reachability: 'network-exposed', confirmed_loaded: true, affected_apps: 1, affected_hosts: 2,
      },
      {
        id: 'CVE-2022-22965', severity: 'CRITICAL', cvss_score: 9.8, summary: 'Spring4Shell', details: '',
        published_at: '2022-03-31T00:00:00Z', source: 'osv', is_kev: true, epss_score: 0.94, epss_percentile: 0.98,
        reachability: 'network-exposed', confirmed_loaded: false, affected_apps: 1, affected_hosts: 2,
        blast_radius: [
          {
            app_id: 'warehouse-erp-legacy::prod', app_name: 'warehouse-erp-legacy', environment: 'prod',
            team: 'supply-chain', host_id: 'h-1', hostname: 'erp-vm-01', platform: 'linux-vm',
            exposure: 'network-exposed', loaded_in_memory: true, package_name: 'spring-beans',
            installed_version: '5.3.17', fixed_version: '5.3.18', ecosystem: 'maven',
            source_dir: '/opt/warehouse-erp/app', purl: 'pkg:maven/org.springframework/spring-beans@5.3.17',
          },
        ],
      },
      {
        id: 'CVE-2024-99999', severity: 'HIGH', cvss_score: 7.5, summary: 'Active High CVE', details: '',
        published_at: '2024-06-01T00:00:00Z', source: 'osv', is_kev: false, epss_score: 0.12, epss_percentile: 0.7,
        reachability: 'network-exposed', confirmed_loaded: false, affected_apps: 1, affected_hosts: 1,
      },
      {
        id: 'CVE-2023-00001', severity: 'CRITICAL', cvss_score: 9.1, summary: 'Suppressed via VEX', details: '',
        published_at: '2023-01-01T00:00:00Z', source: 'osv', is_kev: true, epss_score: 0.8, epss_percentile: 0.95,
        reachability: 'local-only', confirmed_loaded: false, is_suppressed: true, vex_status: 'not_affected',
        affected_apps: 1, affected_hosts: 1,
      },
    ],
    tls_certs: [],
  };

  const mockTopology = {
    nodes: [
      { id: 'checkout-gateway::prod', label: 'checkout-gateway', kind: 'app', exposure: 'internet-exposed', critical_cves: 1, kev_count: 1, posture_count: 0, has_eol: false, risk_tier: 'critical' },
      { id: 'warehouse-erp-legacy::prod', label: 'warehouse-erp-legacy', kind: 'app', exposure: 'network-exposed', critical_cves: 2, kev_count: 2, posture_count: 0, has_eol: true, risk_tier: 'critical' },
    ],
    edges: [
      { id: 'checkout-gateway::prod->warehouse-erp-legacy::prod:8080', source_id: 'checkout-gateway::prod', target_id: 'warehouse-erp-legacy::prod', protocol: 'http', port: 8080, is_attack_path: true },
    ],
    attack_paths: [
      {
        id: 'ap-1',
        severity: 'CRITICAL',
        entry_app_id: 'checkout-gateway::prod',
        entry_label: 'checkout-gateway',
        target_label: 'warehouse-erp-legacy',
        node_ids: ['checkout-gateway::prod', 'warehouse-erp-legacy::prod'],
        summary: 'checkout-gateway -> warehouse-erp-legacy',
        reason: 'Actively exploited CISA KEV (1) on entry workload with live path to warehouse-erp-legacy',
      },
    ],
    total_services: 2,
    total_edges: 1,
    datastore_count: 0,
    otel_correlated_count: 0,
  };

  let failTopology = false;

  const server = http.createServer((req, res) => {
    seenRequests.push({ method: req.method, url: req.url, apiKey: req.headers['x-api-key'] });

    if (req.url === '/proxy/karon/api/v1/apps/warehouse-erp-legacy%3A%3Aprod') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(mockAppDetail));
      return;
    }
    if (req.url === '/proxy/karon/api/v1/topology') {
      if (failTopology) {
        res.writeHead(503, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'topology temporarily unavailable' }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(mockTopology));
      return;
    }
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'not found' }));
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());

  const { port } = server.address();
  const client = new KaronClient({
    proxyBaseUrl: `http://127.0.0.1:${port}/proxy/karon`,
    karonBaseUrl: 'https://karon.example.internal',
    headers: { 'X-API-Key': 'test-read-token' },
  });

  const entity = {
    metadata: {
      name: 'warehouse-erp-legacy',
      annotations: {
        'karon.io/app-id': 'warehouse-erp-legacy::prod',
        'karon.io/environment': 'prod',
      },
    },
  };

  const summary = await client.getEntitySummary(entity);

  assert.equal(summary.appId, 'warehouse-erp-legacy::prod');
  assert.equal(summary.appName, 'warehouse-erp-legacy');
  assert.equal(summary.environment, 'prod');
  assert.equal(summary.hostCount, 2);
  assert.equal(summary.processCount, 3);
  assert.equal(summary.kevCount, 2);
  assert.equal(summary.criticalCveCount, 2);
  assert.equal(summary.highCveCount, 1);
  assert.equal(summary.totalCveCount, 3);
  assert.equal(summary.confirmedLoadedCount, 2);
  assert.equal(summary.hasEol, true);
  assert.equal(summary.eolRuntimes.length, 1);
  assert.equal(summary.eolRuntimes[0].label, 'java 8u352');
  assert.equal(summary.eolRuntimes[0].instanceCount, 2);
  assert.deepEqual(summary.servedDirectories, ['/opt/warehouse-erp/app', '/opt/warehouse-erp/worker']);
  assert.equal(summary.attackPaths.length, 1);
  assert.equal(summary.attackPaths[0].hopsDisplay, 'internet -> checkout-gateway -> warehouse-erp-legacy');
  assert.equal(summary.riskTier, 'critical');
  assert.equal(summary.karonDeepLink, 'https://karon.example.internal/app?tab=apps&app=warehouse-erp-legacy%3A%3Aprod');

  assert.equal(seenRequests.length, 2);
  assert.equal(seenRequests[0].apiKey, 'test-read-token');
  assert.equal(seenRequests[1].apiKey, 'test-read-token');

  // Verify graceful degradation when /api/v1/topology fails
  failTopology = true;
  const degraded = await client.getEntitySummary(entity);
  assert.equal(degraded.kevCount, 2);
  assert.deepEqual(degraded.attackPaths, []);

  // Verify 404 propagates as an error
  await assert.rejects(() => client.getEntitySummary('missing::prod'), /404/);

  // Verify unannotated entity throws clear error
  await assert.rejects(() => client.getEntitySummary({ metadata: { name: 'no-id' } }), /karon\.io\/app-id/);
});
