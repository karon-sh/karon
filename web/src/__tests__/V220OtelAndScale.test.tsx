import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { IntegrationsPage } from '../pages/console/IntegrationsPage';
import { LandscapeMapPage } from '../pages/console/LandscapeMapPage';
import type { AppSummary, ServiceTopologyResponse } from '../lib';

function okJson(body: unknown) {
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  });
}

const sampleApps: AppSummary[] = [
  {
    id: 'checkout-api::prod',
    name: 'checkout-api',
    environment: 'prod',
    team: 'commerce',
    owner: 'alice@corp',
    business_unit: 'Commerce',
    criticality: 'tier-1',
    tags: {},
    last_seen_at: '2026-12-30T09:00:00Z',
    host_count: 2,
    process_count: 4,
    component_count: 42,
    runtimes: ['java'],
    platforms: ['kubernetes'],
    vuln_counts: { CRITICAL: 1 },
  },
  {
    id: 'batch-worker::prod',
    name: 'batch-worker',
    environment: 'prod',
    team: 'commerce',
    owner: 'bob@corp',
    business_unit: 'Commerce',
    criticality: 'tier-2',
    tags: {},
    last_seen_at: '2026-12-30T09:00:00Z',
    host_count: 1,
    process_count: 1,
    component_count: 15,
    runtimes: ['python'],
    platforms: ['linux'],
    vuln_counts: { HIGH: 1 },
  },
];

const otelTopology: ServiceTopologyResponse = {
  total_services: 2,
  total_edges: 2,
  datastore_count: 2,
  otel_correlated_count: 2,
  nodes: [
    {
      id: 'checkout-api::prod',
      label: 'checkout-api',
      kind: 'app',
      environment: 'prod',
      team: 'commerce',
      business_unit: 'Commerce',
      criticality: 'tier-1',
      exposure: 'internet-exposed',
      runtimes: ['java'],
      critical_cves: 1,
      kev_count: 1,
      posture_count: 0,
      has_eol: false,
      risk_tier: 'critical',
      otel_service_name: 'checkout-service',
      request_rate_rps: 1420,
      error_rate_pct: 1.2,
      p95_latency_ms: 48,
      traffic_tier: 'high',
    },
    {
      id: 'batch-worker::prod',
      label: 'batch-worker',
      kind: 'app',
      environment: 'prod',
      team: 'commerce',
      business_unit: 'Commerce',
      criticality: 'tier-2',
      exposure: 'internet-exposed',
      runtimes: ['python'],
      critical_cves: 0,
      kev_count: 0,
      posture_count: 0,
      has_eol: true,
      risk_tier: 'high',
      otel_service_name: 'batch-worker',
      request_rate_rps: 0,
      error_rate_pct: 0,
      p95_latency_ms: 0,
      traffic_tier: 'idle',
    },
    {
      id: 'ds:postgres:5432',
      label: 'postgres-orders',
      kind: 'datastore',
      critical_cves: 0,
      kev_count: 0,
      posture_count: 0,
      has_eol: false,
      risk_tier: 'clean',
    },
    {
      id: 'ds:redis:6379',
      label: 'redis-batch',
      kind: 'datastore',
      critical_cves: 0,
      kev_count: 0,
      posture_count: 0,
      has_eol: false,
      risk_tier: 'clean',
    },
  ],
  edges: [
    {
      id: 'edge-1',
      source_id: 'checkout-api::prod',
      target_id: 'ds:postgres:5432',
      protocol: 'postgres',
      port: 5432,
      is_attack_path: true,
    },
    {
      id: 'edge-2',
      source_id: 'batch-worker::prod',
      target_id: 'ds:redis:6379',
      protocol: 'redis',
      port: 6379,
      is_attack_path: true,
    },
  ],
  attack_paths: [
    {
      id: 'ap-1',
      severity: 'CRITICAL',
      entry_app_id: 'checkout-api::prod',
      entry_label: 'checkout-api',
      target_label: 'postgres-orders',
      node_ids: ['checkout-api::prod', 'ds:postgres:5432'],
      summary: 'checkout-api → postgres-orders',
      reason: 'Actively exploited CISA KEV (1) on entry workload with live path to postgres-orders',
      entry_rps: 1420,
      entry_error_rate_pct: 1.2,
      entry_traffic_tier: 'high',
      traffic_rank_score: 181.2,
    },
    {
      id: 'ap-2',
      severity: 'HIGH',
      entry_app_id: 'batch-worker::prod',
      entry_label: 'batch-worker',
      target_label: 'redis-batch',
      node_ids: ['batch-worker::prod', 'ds:redis:6379'],
      summary: 'batch-worker → redis-batch',
      reason: 'Internet-exposed / EOL workload with live outbound path to redis-batch',
      entry_rps: 0,
      entry_traffic_tier: 'idle',
      traffic_rank_score: 50,
    },
  ],
};

const plainTopology: ServiceTopologyResponse = {
  total_services: 1,
  total_edges: 1,
  datastore_count: 1,
  nodes: [
    {
      id: 'checkout-api::prod',
      label: 'checkout-api',
      kind: 'app',
      criticality: 'tier-1',
      exposure: 'internet-exposed',
      critical_cves: 1,
      kev_count: 1,
      posture_count: 0,
      has_eol: false,
      risk_tier: 'critical',
    },
    {
      id: 'ds:postgres:5432',
      label: 'postgres-orders',
      kind: 'datastore',
      critical_cves: 0,
      kev_count: 0,
      posture_count: 0,
      has_eol: false,
      risk_tier: 'clean',
    },
  ],
  edges: [
    {
      id: 'edge-1',
      source_id: 'checkout-api::prod',
      target_id: 'ds:postgres:5432',
      protocol: 'postgres',
      port: 5432,
      is_attack_path: true,
    },
  ],
  attack_paths: [
    {
      id: 'ap-1',
      severity: 'CRITICAL',
      entry_app_id: 'checkout-api::prod',
      entry_label: 'checkout-api',
      target_label: 'postgres-orders',
      node_ids: ['checkout-api::prod', 'ds:postgres:5432'],
      summary: 'checkout-api → postgres-orders',
      reason: 'Actively exploited CISA KEV (1) on entry workload',
    },
  ],
};

describe('v2.2.0 OTel Traffic Correlation & Materialized Rollups UI', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('LandscapeMapPage renders OTel KPI badge, node & attack-path traffic badges, and filters via High-Traffic Only', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        if (String(input).includes('/api/v1/topology')) {
          return okJson(otelTopology);
        }
        return okJson({});
      })
    );

    const onSelectApp = vi.fn();
    render(<LandscapeMapPage apps={sampleApps} onSelectApp={onSelectApp} />);

    await waitFor(() => {
      expect(screen.getByText(/2 OTel Traffic Correlated/i)).toBeInTheDocument();
    });

    // Switch to Live Dependency & Attack-Path Graph
    fireEvent.click(screen.getByRole('button', { name: /Live Dependency & Attack-Path Graph/i }));

    // Visible node cards + Attack Path cards show RPS, error rate, p95 latency, and tier badges
    expect(screen.getByText(/Live OTel Traffic-Correlated Nodes \(2\)/i)).toBeInTheDocument();
    expect(screen.getAllByText('1,420 req/s').length).toBeGreaterThanOrEqual(2);
    expect(screen.getAllByText('1.2% err').length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText('p95 48ms')).toBeInTheDocument();
    expect(screen.getAllByText('HIGH TRAFFIC').length).toBeGreaterThanOrEqual(2);
    expect(screen.getAllByText('IDLE').length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText('checkout-api → postgres-orders')).toBeInTheDocument();
    expect(screen.getByText('batch-worker → redis-batch')).toBeInTheDocument();

    // Selecting a node in the SVG shows its traffic badges in BlastFocusBanner
    fireEvent.click(screen.getByRole('button', { name: /Focus blast radius for checkout-api/i }));
    expect(screen.getByText(/Blast-Radius Focus:/i)).toBeInTheDocument();

    // Toggle High-Traffic Only filter: idle node & idle attack path disappear
    const highTrafficBtn = screen.getByRole('button', { name: /High-Traffic Only/i });
    expect(highTrafficBtn).toHaveAttribute('aria-pressed', 'false');
    fireEvent.click(highTrafficBtn);
    expect(highTrafficBtn).toHaveAttribute('aria-pressed', 'true');

    expect(screen.getByText(/Live OTel Traffic-Correlated Nodes \(1\)/i)).toBeInTheDocument();
    expect(screen.getByText(/Live Blast-Radius Attack Paths \(1\)/i)).toBeInTheDocument();
    expect(screen.getByText('checkout-api → postgres-orders')).toBeInTheDocument();
    expect(screen.queryByText('batch-worker → redis-batch')).not.toBeInTheDocument();
    expect(screen.queryByText('IDLE')).not.toBeInTheDocument();
  });

  it('LandscapeMapPage renders gracefully with no extra OTel badges when telemetry is absent', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        if (String(input).includes('/api/v1/topology')) {
          return okJson(plainTopology);
        }
        return okJson({});
      })
    );

    render(<LandscapeMapPage apps={sampleApps} onSelectApp={vi.fn()} />);

    await waitFor(() => {
      expect(screen.getByText(/1 live TCP edges/i)).toBeInTheDocument();
    });

    expect(screen.queryByText(/OTel Traffic Correlated/i)).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Live Dependency & Attack-Path Graph/i }));
    expect(screen.getByText('checkout-api → postgres-orders')).toBeInTheDocument();
    expect(screen.queryByText(/Live OTel Traffic-Correlated Nodes/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/req\/s/i)).not.toBeInTheDocument();
    expect(screen.queryByText('HIGH TRAFFIC')).not.toBeInTheDocument();
    expect(screen.queryByText('IDLE')).not.toBeInTheDocument();
  });

  it('IntegrationsPage displays OTel services, copyable ingest snippet, and admin Refresh Materialized Rollups with RBAC handling', async () => {
    let refreshCalls = 0;
    const writeText = vi.fn();
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url.includes('/api/v1/otel/services')) {
          return okJson({
            services: [
              {
                service_name: 'checkout-api',
                app_id: 'checkout-api::prod',
                app_name: 'checkout-api',
                team: 'commerce',
                environment: 'prod',
                rps: 1420,
                error_rate_pct: 1.2,
                p95_latency_ms: 48,
                traffic_tier: 'high',
                source: 'otlp-http',
                updated_at: '2026-12-30T09:50:00Z',
              },
              {
                service_name: 'payments-worker',
                app_id: 'payments-worker::prod',
                app_name: 'payments-worker',
                team: 'payments',
                environment: 'prod',
                rps: 42.5,
                error_rate_pct: 0,
                p95_latency_ms: 19,
                traffic_tier: 'active',
                source: 'otlp-http',
                updated_at: '2026-12-30T09:50:00Z',
              },
            ],
            total: 3,
            correlated_count: 2,
            high_traffic_count: 1,
            ttl_seconds: 3600,
          });
        }
        if (url.includes('/api/v1/admin/rollups/status')) {
          return okJson({
            enabled: true,
            dirty: true,
            refreshed_at: '2026-12-30T09:45:00Z',
            app_rollup_count: 42,
            overview_cached: true,
            topology_cached: true,
          });
        }
        if (url.includes('/api/v1/admin/rollups/refresh') && init?.method === 'POST') {
          refreshCalls += 1;
          return okJson({
            enabled: true,
            dirty: false,
            refreshed_at: '2026-12-30T10:05:00Z',
            app_rollup_count: 44,
            overview_cached: true,
            topology_cached: true,
            refresh_duration_ms: 17,
          });
        }
        if (url.includes('/api/v1/integrations/slack/digest')) {
          return okJson({ webhook_configured: false, sent: false, summary_text: 'Digest', slack_payload: {} });
        }
        if (url.includes('/api/v1/integrations/servicenow/preview')) {
          return okJson({ live_connected: false, cmdb_records: [], incidents: [] });
        }
        return okJson({});
      })
    );

    const { unmount } = render(<IntegrationsPage canAdmin={true} role="admin" />);

    await waitFor(() => {
      expect(screen.getByText(/OpenTelemetry Traffic Correlation & Fleet Scale Rollups/i)).toBeInTheDocument();
    });

    // OTel summary counts & correlated service list
    expect(screen.getByText('Correlated OTel Services')).toBeInTheDocument();
    expect(screen.getByText('of 3 ingested')).toBeInTheDocument();
    expect(screen.getByText('High-Traffic Services')).toBeInTheDocument();
    expect(screen.getByText('1,420 req/s')).toBeInTheDocument();
    expect(screen.getByText('1.2% err')).toBeInTheDocument();
    expect(screen.getByText('p95 48ms')).toBeInTheDocument();
    expect(screen.getByText('42.5 req/s')).toBeInTheDocument();
    expect(screen.getByText('ACTIVE')).toBeInTheDocument();

    // Copyable POST /api/v1/otel/metrics snippet
    fireEvent.click(screen.getByRole('button', { name: /Copy OTel Ingest Snippet/i }));
    expect(writeText).toHaveBeenCalledWith(expect.stringContaining('/api/v1/otel/metrics'));

    // Admin rollup status + Refresh Materialized Rollups action
    expect(screen.getByText('Materialized Fleet Scale Rollups')).toBeInTheDocument();
    expect(screen.getByText('42')).toBeInTheDocument();
    expect(screen.getByText('2026-12-30T09:45:00Z')).toBeInTheDocument();
    expect(screen.getByText('Dirty')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Refresh Materialized Rollups/i }));
    await waitFor(() => {
      expect(screen.getByText(/Materialized rollups refreshed in 17 ms \(44 app rollups\)/i)).toBeInTheDocument();
    });
    expect(refreshCalls).toBe(1);
    expect(screen.getByText('44')).toBeInTheDocument();
    expect(screen.getByText('2026-12-30T10:05:00Z')).toBeInTheDocument();
    expect(screen.getByText('Fresh')).toBeInTheDocument();
    unmount();

    // Non-admin viewer role: OTel services still visible, admin rollups controls hidden
    render(<IntegrationsPage canAdmin={false} role="viewer" />);
    await waitFor(() => {
      expect(screen.getByText(/OpenTelemetry Traffic Correlation & Fleet Scale Rollups/i)).toBeInTheDocument();
    });
    expect(screen.getByText('1,420 req/s')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Refresh Materialized Rollups/i })).not.toBeInTheDocument();
    expect(screen.queryByText('Materialized Fleet Scale Rollups')).not.toBeInTheDocument();
  });

  it('IntegrationsPage gracefully hides admin rollup controls when /api/v1/admin/rollups/status returns 403', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.includes('/api/v1/otel/services')) {
          return okJson({
            services: [],
            total: 0,
            correlated_count: 0,
            high_traffic_count: 0,
            ttl_seconds: 3600,
          });
        }
        if (url.includes('/api/v1/admin/rollups/status')) {
          return new Response(JSON.stringify({ error: 'forbidden' }), {
            status: 403,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        if (url.includes('/api/v1/integrations/slack/digest')) {
          return okJson({ webhook_configured: false, sent: false, summary_text: 'Digest', slack_payload: {} });
        }
        if (url.includes('/api/v1/integrations/servicenow/preview')) {
          return okJson({ live_connected: false, cmdb_records: [], incidents: [] });
        }
        return okJson({});
      })
    );

    render(<IntegrationsPage canAdmin={true} role="admin" />);
    await waitFor(() => {
      expect(screen.getByText(/OpenTelemetry Traffic Correlation & Fleet Scale Rollups/i)).toBeInTheDocument();
    });
    expect(screen.queryByText('Materialized Fleet Scale Rollups')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Refresh Materialized Rollups/i })).not.toBeInTheDocument();
    expect(screen.getByText(/No active OpenTelemetry service metrics ingested yet/i)).toBeInTheDocument();
  });
});
