import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { CBOMPage } from '../pages/console/CBOMPage';
import { AIRadarPage } from '../pages/console/AIRadarPage';
import { ComponentsPage } from '../pages/console/ComponentsPage';
import { PosturePage } from '../pages/console/PosturePage';
import { VulnerabilityCard } from '../pages/console/vulnerabilities/VulnerabilityCard';
import { AppComponentsTab, AppVulnerabilitiesTab } from '../pages/console/app-detail/VulnsAndComponentsTabs';
import type {
  AIRadarReport,
  CBOMReport,
  ComponentView,
  PostureSummaryResponse,
  VulnerabilitySummary,
} from '../lib';

function okJson(body: unknown) {
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  });
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('v2.3.0 Console Badges - CBOMPage', () => {
  const cbomFixture: CBOMReport = {
    generated_at: '2026-12-30T12:00:00Z',
    spec_version: '1.6',
    summary: {
      total_crypto_assets: 5,
      quantum_safe_count: 2,
      quantum_vulnerable_count: 2,
      weak_classic_count: 1,
      expiring_certs_count: 0,
      weak_tls_count: 1,
      crypto_libraries_count: 2,
      quantum_readiness_score: 74,
      hybrid_pqc_count: 1,
      legacy_fallback_count: 1,
      unverified_chain_count: 1,
    },
    algorithms: [],
    certificates: [
      {
        id: 1,
        app_id: 'payments-edge::prod',
        app_name: 'payments-edge',
        environment: 'prod',
        host_id: 'h-edge-1',
        hostname: 'edge-1.prod.internal',
        port: 443,
        source: 'live-tls-probe',
        subject_cn: 'edge.payments.example',
        issuer: 'CN=Corp Root CA',
        not_before: '2026-01-01T00:00:00Z',
        not_after: '2027-06-01T00:00:00Z',
        days_until_expiry: 150,
        is_expired: false,
        is_self_signed: false,
        signature_algo: 'ECDSA-SHA384',
        weak_algo: false,
        status: 'valid',
        process_name: 'envoy',
        served_dir: '/etc/envoy',
        public_key_algo: 'ECDSA',
        key_size_bits: 384,
        tls_version: 'TLS 1.3',
        cipher_suite: 'TLS_AES_256_GCM_SHA384',
        quantum_status: 'quantum_safe',
        key_exchange_group: 'X25519MLKEM768',
        hybrid_pqc: true,
        chain_verified: true,
        chain_length: 2,
        hop_scope: 'east_west_hop',
        last_seen_at: '2026-12-30T12:00:00Z',
      },
      {
        id: 2,
        app_id: 'legacy-billing::prod',
        app_name: 'legacy-billing',
        environment: 'prod',
        host_id: 'h-bill-1',
        hostname: 'billing-1.prod.internal',
        port: 8443,
        source: 'live-tls-probe',
        subject_cn: 'legacy.billing.example',
        issuer: 'CN=Internal Self CA',
        not_before: '2025-01-01T00:00:00Z',
        not_after: '2027-01-01T00:00:00Z',
        days_until_expiry: 60,
        is_expired: false,
        is_self_signed: true,
        signature_algo: 'SHA256-RSA',
        weak_algo: false,
        status: 'valid',
        process_name: 'nginx',
        served_dir: '/etc/nginx',
        public_key_algo: 'RSA',
        key_size_bits: 2048,
        tls_version: 'TLS 1.2',
        cipher_suite: 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256',
        quantum_status: 'weak_classic',
        chain_verified: false,
        chain_error: 'x509: certificate signed by unknown authority',
        legacy_tls_fallback: true,
        legacy_tls_version: 'TLS 1.1',
        classical_fallback_allowed: true,
        last_seen_at: '2026-12-30T12:00:00Z',
      },
      {
        id: 3,
        app_id: 'legacy-snapshot::prod',
        app_name: 'legacy-snapshot',
        environment: 'prod',
        host_id: 'h-old-1',
        hostname: 'old-1.prod.internal',
        port: 443,
        source: 'passive',
        subject_cn: 'old-agent.example',
        issuer: 'CN=DigiCert',
        not_before: '2025-01-01T00:00:00Z',
        not_after: '2027-01-01T00:00:00Z',
        days_until_expiry: 90,
        is_expired: false,
        is_self_signed: false,
        signature_algo: 'SHA256-RSA',
        weak_algo: false,
        status: 'valid',
        process_name: 'java',
        served_dir: '/srv/old',
        public_key_algo: 'RSA',
        key_size_bits: 2048,
        tls_version: 'TLS 1.2',
        cipher_suite: 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384',
        quantum_status: 'quantum_vulnerable',
        last_seen_at: '2026-12-30T12:00:00Z',
      },
    ],
    crypto_libraries: [
      {
        app_id: 'payments-edge::prod',
        app_name: 'payments-edge',
        environment: 'prod',
        team: 'payments',
        host_id: 'h-edge-1',
        hostname: 'edge-1.prod.internal',
        family: 'OpenSSL / OQS',
        name: 'oqs-provider',
        version: '0.8.0',
        ecosystem: 'native',
        loaded_in_memory: true,
        quantum_status: 'quantum_safe',
        pqc_provider: 'liboqs',
        pqc_ffi: true,
        pqc_algorithms: ['ML-KEM', 'ML-DSA'],
      },
      {
        app_id: 'auth-api::prod',
        app_name: 'auth-api',
        environment: 'prod',
        team: 'identity',
        host_id: 'h-auth-1',
        hostname: 'auth-1.prod.internal',
        family: 'AWS-LC',
        name: 'aws-lc-rs',
        version: '1.12.0',
        ecosystem: 'crates.io',
        loaded_in_memory: true,
        quantum_status: 'quantum_safe',
        pqc_provider: 'aws-lc',
        pqc_ffi: false,
        pqc_algorithms: ['ML-KEM-768'],
      },
    ],
    priority_migrations: [],
  };

  it('renders KPI callouts, TLS PQC/chain/fallback/hop badges, PQC FFI library pills, and supports search', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => okJson(cbomFixture)));
    render(<CBOMPage />);

    await waitFor(() => {
      expect(screen.getByText('Hybrid PQC')).toBeInTheDocument();
    });

    // New hero KPI callouts
    expect(screen.getByText('Legacy Fallback')).toBeInTheDocument();
    expect(screen.getByText('Unverified Chains')).toBeInTheDocument();

    // Certificate signal badges
    expect(screen.getByText('Hybrid PQC (X25519MLKEM768)')).toBeInTheDocument();
    expect(screen.getByText('Chain Verified (2)')).toBeInTheDocument();
    expect(screen.getByText('East-West Hop')).toBeInTheDocument();

    const unverifiedBadges = screen.getAllByText('Chain Unverified');
    expect(unverifiedBadges).toHaveLength(1);
    expect(unverifiedBadges[0]).toHaveAttribute('title', 'x509: certificate signed by unknown authority');

    expect(screen.getByText('Legacy TLS 1.1 Fallback')).toBeInTheDocument();
    expect(screen.getByText('Classical Fallback')).toBeInTheDocument();

    // Crypto library PQC FFI + algorithm pills
    expect(screen.getByText('PQC FFI: liboqs')).toBeInTheDocument();
    expect(screen.getByText('ML-KEM')).toBeInTheDocument();
    expect(screen.getByText('ML-DSA')).toBeInTheDocument();
    expect(screen.getByText('PQC: aws-lc')).toBeInTheDocument();
    expect(screen.getByText('ML-KEM-768')).toBeInTheDocument();

    // Search matches X25519MLKEM768
    const searchInput = screen.getByPlaceholderText(/Filter certs & crypto libraries/i);
    fireEvent.change(searchInput, { target: { value: 'X25519MLKEM768' } });
    expect(screen.getByText('edge.payments.example')).toBeInTheDocument();
    expect(screen.queryByText('legacy.billing.example')).not.toBeInTheDocument();

    // Search matches east_west
    fireEvent.change(searchInput, { target: { value: 'east_west' } });
    expect(screen.getByText('edge.payments.example')).toBeInTheDocument();
    expect(screen.queryByText('old-agent.example')).not.toBeInTheDocument();

    // Search matches liboqs and ML-KEM
    fireEvent.change(searchInput, { target: { value: 'liboqs' } });
    expect(screen.getByText('oqs-provider@0.8.0')).toBeInTheDocument();
    expect(screen.queryByText('aws-lc-rs@1.12.0')).not.toBeInTheDocument();

    fireEvent.change(searchInput, { target: { value: 'ML-DSA' } });
    expect(screen.getByText('oqs-provider@0.8.0')).toBeInTheDocument();
    expect(screen.queryByText('aws-lc-rs@1.12.0')).not.toBeInTheDocument();
  });
});

describe('v2.3.0 Console Badges - AIRadarPage', () => {
  const aiRadarFixture: AIRadarReport = {
    generated_at: '2026-12-30T12:00:00Z',
    summary: {
      total_ai_apps: 2,
      local_inference_servers: 1,
      saas_llm_sdk_apps: 0,
      live_mcp_servers: 0,
      exposed_mcp_servers: 0,
      ai_data_flow_risks: 0,
      ml_bom_models: 2,
      shadow_ai_findings: 0,
      serving_now_models: 1,
    },
    local_models: [
      {
        kind: 'ml_bom_model',
        app_id: 'inference-node::prod',
        app_name: 'inference-node',
        environment: 'prod',
        team: 'ml-platform',
        host_id: 'gpu-1',
        hostname: 'gpu-node-01',
        model_name: 'llama3.1:8b',
        model_format: 'GGUF',
        exposure: 'network-exposed',
        serving_now: true,
        risk_level: 'MEDIUM',
        detail: 'Loaded in GPU VRAM via Ollama',
      },
      {
        kind: 'ml_bom_model',
        app_id: 'inference-node::prod',
        app_name: 'inference-node',
        environment: 'prod',
        team: 'ml-platform',
        host_id: 'gpu-1',
        hostname: 'gpu-node-01',
        model_name: 'mistral-7b-dormant.gguf',
        model_format: 'GGUF',
        exposure: 'local-only',
        serving_now: false,
        risk_level: 'LOW',
        detail: 'On disk only',
      },
    ],
    saas_llm_workloads: [],
    mcp_servers: [],
    external_llm_egress: [],
    ai_data_flow_paths: [],
  };

  it('renders Serving Now (VRAM) KPI and shows SERVING NOW (VRAM) badge only on active models', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => okJson(aiRadarFixture)));
    render(<AIRadarPage />);

    await waitFor(() => {
      expect(screen.getByText('Serving Now (VRAM)')).toBeInTheDocument();
    });

    // Click the Serving Now (VRAM) KPI card to navigate directly to Local Models panel
    fireEvent.click(screen.getByRole('button', { name: /Serving Now \(VRAM\)/i }));

    expect(screen.getByText('llama3.1:8b')).toBeInTheDocument();
    expect(screen.getByText('mistral-7b-dormant.gguf')).toBeInTheDocument();

    const servingBadges = screen.getAllByText('SERVING NOW (VRAM)');
    expect(servingBadges).toHaveLength(1);
  });
});

describe('v2.3.0 Console Badges - Reachability Badges (STATICALLY IMPORTED vs CONFIRMED LOADED)', () => {
  const bothVuln: VulnerabilitySummary = {
    id: 'CVE-2026-1001',
    aliases: [],
    severity: 'CRITICAL',
    cvss_score: 9.8,
    summary: 'Both loaded in memory and statically imported',
    details: 'Details for both',
    references: [],
    published_at: '2026-12-01T00:00:00Z',
    source: 'osv',
    confirmed_loaded: true,
    statically_imported: true,
    affected_apps: 1,
    affected_hosts: 1,
    blast_radius: [
      {
        app_id: 'checkout::prod',
        app_name: 'checkout',
        environment: 'prod',
        team: 'commerce',
        host_id: 'h-1',
        hostname: 'checkout-1',
        platform: 'kubernetes',
        loaded_in_memory: true,
        statically_imported: true,
        package_name: 'lodash',
        installed_version: '4.17.20',
        fixed_version: '4.17.21',
        ecosystem: 'npm',
        source_dir: '/srv/checkout',
        purl: 'pkg:npm/lodash@4.17.20',
      },
    ],
  };

  const staticOnlyVuln: VulnerabilitySummary = {
    id: 'CVE-2026-1002',
    aliases: [],
    severity: 'HIGH',
    cvss_score: 7.5,
    summary: 'Statically imported only',
    details: 'Static import only',
    references: [],
    published_at: '2026-12-02T00:00:00Z',
    source: 'osv',
    confirmed_loaded: false,
    statically_imported: true,
    affected_apps: 1,
    affected_hosts: 1,
    blast_radius: [
      {
        app_id: 'worker::prod',
        app_name: 'worker',
        environment: 'prod',
        team: 'commerce',
        host_id: 'h-2',
        hostname: 'worker-1',
        platform: 'linux',
        loaded_in_memory: false,
        statically_imported: true,
        package_name: 'urllib3',
        installed_version: '1.26.15',
        fixed_version: '2.2.2',
        ecosystem: 'PyPI',
        source_dir: '/srv/worker',
        purl: 'pkg:pypi/urllib3@1.26.15',
      },
    ],
  };

  it('VulnerabilityCard renders STATICALLY IMPORTED alongside CONFIRMED LOADED and independently', () => {
    const noop = vi.fn();
    render(
      <div>
        <VulnerabilityCard
          vuln={bothVuln}
          isOpen={true}
          vexByKey={new Map()}
          canWriteVEX={false}
          revokingId={null}
          onToggle={noop}
          onSelectApp={noop}
          onOpenVEX={noop}
          onRevokeVEX={noop}
        />
        <VulnerabilityCard
          vuln={staticOnlyVuln}
          isOpen={true}
          vexByKey={new Map()}
          canWriteVEX={false}
          revokingId={null}
          onToggle={noop}
          onSelectApp={noop}
          onOpenVEX={noop}
          onRevokeVEX={noop}
        />
      </div>
    );

    expect(screen.getAllByText('CONFIRMED LOADED')).toHaveLength(1);
    expect(screen.getAllByText('IN MEMORY')).toHaveLength(1);
    // 2 headers + 2 blast radius rows = 4 STATICALLY IMPORTED badges
    const staticBadges = screen.getAllByText('STATICALLY IMPORTED');
    expect(staticBadges).toHaveLength(4);
    expect(staticBadges[0].className).toContain('sky');
    expect(staticBadges[0]).toHaveAttribute('title');
  });

  it('AppVulnerabilitiesTab and AppComponentsTab render STATICALLY IMPORTED cleanly alongside loaded badges', () => {
    const components: ComponentView[] = [
      {
        id: 1,
        app_id: 'checkout::prod',
        app_name: 'checkout',
        environment: 'prod',
        host_id: 'h-1',
        hostname: 'checkout-1',
        type: 'library',
        name: 'lodash',
        version: '4.17.20',
        purl: 'pkg:npm/lodash@4.17.20',
        ecosystem: 'npm',
        source_dir: '/srv/checkout',
        scanner: 'native',
        loaded_in_memory: true,
        statically_imported: true,
        vuln_count: 1,
        max_severity: 'CRITICAL',
      },
      {
        id: 2,
        app_id: 'checkout::prod',
        app_name: 'checkout',
        environment: 'prod',
        host_id: 'h-1',
        hostname: 'checkout-1',
        type: 'library',
        name: 'urllib3',
        version: '1.26.15',
        purl: 'pkg:pypi/urllib3@1.26.15',
        ecosystem: 'PyPI',
        source_dir: '/srv/checkout',
        scanner: 'native',
        loaded_in_memory: false,
        statically_imported: true,
        vuln_count: 0,
        max_severity: '',
      },
    ];

    render(
      <div>
        <AppVulnerabilitiesTab vulnerabilities={[bothVuln, staticOnlyVuln]} />
        <AppComponentsTab components={components} />
      </div>
    );

    expect(screen.getAllByText('CONFIRMED LOADED')).toHaveLength(1);
    expect(screen.getAllByText('IN MEMORY')).toHaveLength(1);
    expect(screen.getAllByText('LOADED')).toHaveLength(1);
    // 2 vuln headers + 2 blast rows + 2 components = 6
    expect(screen.getAllByText('STATICALLY IMPORTED')).toHaveLength(6);
  });

  it('ComponentsPage renders CONFIRMED LOADED and STATICALLY IMPORTED side-by-side and independently', async () => {
    const components: ComponentView[] = [
      {
        id: 10,
        app_id: 'checkout::prod',
        app_name: 'checkout',
        environment: 'prod',
        host_id: 'h-1',
        hostname: 'checkout-1',
        type: 'library',
        name: 'axios',
        version: '1.7.0',
        purl: 'pkg:npm/axios@1.7.0',
        ecosystem: 'npm',
        source_dir: '/srv/checkout',
        scanner: 'native',
        loaded_in_memory: true,
        statically_imported: true,
        vuln_count: 0,
        max_severity: '',
      },
      {
        id: 11,
        app_id: 'worker::prod',
        app_name: 'worker',
        environment: 'prod',
        host_id: 'h-2',
        hostname: 'worker-1',
        type: 'library',
        name: 'requests',
        version: '2.31.0',
        purl: 'pkg:pypi/requests@2.31.0',
        ecosystem: 'PyPI',
        source_dir: '/srv/worker',
        scanner: 'native',
        loaded_in_memory: false,
        statically_imported: true,
        vuln_count: 0,
        max_severity: '',
      },
    ];

    vi.stubGlobal('fetch', vi.fn(async () => okJson(components)));
    render(<ComponentsPage onSelectApp={vi.fn()} />);

    await waitFor(() => {
      expect(screen.getByText('axios')).toBeInTheDocument();
    });

    expect(screen.getByText('requests')).toBeInTheDocument();
    expect(screen.getAllByText('CONFIRMED LOADED')).toHaveLength(1);
    expect(screen.getAllByText('STATICALLY IMPORTED')).toHaveLength(2);
  });
});

describe('v2.3.0 Console Badges - PosturePage CHECK_LABELS', () => {
  const newChecks: Array<[string, string]> = [
    ['ipv6-imds-egress', 'IPv6 IMDS Egress'],
    ['ecs-task-metadata-egress', 'ECS Task Metadata Egress'],
    ['linux-sshd-weak-config', 'Weak Linux SSHD Effective Config'],
    ['linux-systemd-hardening', 'Weak Linux Systemd Service Hardening'],
    ['iis-custom-errors-off', 'IIS Custom Errors Disabled'],
    ['iis-elevated-apppool', 'IIS Elevated AppPool Identity'],
    ['iis-weak-tls-schannel', 'IIS Weak TLS / Schannel Protocol'],
  ];

  it('maps all 7 new v2.3.0 check_id keys to their friendly labels', async () => {
    const postureFixture: PostureSummaryResponse = {
      total_findings: newChecks.length,
      severity_counts: { HIGH: newChecks.length },
      check_counts: Object.fromEntries(newChecks.map(([id]) => [id, 1])),
      findings: newChecks.map(([checkId], index) => ({
        id: index + 1,
        app_id: `app-${index}::prod`,
        app_name: `app-${index}`,
        environment: 'prod',
        team: 'platform',
        host_id: `h-${index}`,
        hostname: `host-${index}.internal`,
        platform: 'linux',
        check_id: checkId,
        severity: 'HIGH',
        title: `Finding for ${checkId}`,
        detail: `Detected ${checkId}`,
        remediation: `Harden ${checkId}`,
        pid: 1000 + index,
        process_name: 'svc',
        served_dir: '/srv/app',
        last_seen_at: '2026-12-30T12:00:00Z',
      })),
    };

    vi.stubGlobal('fetch', vi.fn(async () => okJson(postureFixture)));
    render(<PosturePage onSelectApp={vi.fn()} />);

    await waitFor(() => {
      expect(screen.getByText('IPv6 IMDS Egress')).toBeInTheDocument();
    });

    for (const [, expectedLabel] of newChecks) {
      expect(screen.getByText(expectedLabel)).toBeInTheDocument();
    }
  });
});
