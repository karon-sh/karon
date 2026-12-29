import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { api, setDemoRoleHeader } from '../lib';
import { CBOMPage } from '../pages/console/CBOMPage';
import { AIRadarPage } from '../pages/console/AIRadarPage';
import { CompliancePage } from '../pages/console/CompliancePage';
import { PoliciesPage } from '../pages/console/PoliciesPage';
import { CampaignsPage } from '../pages/console/CampaignsPage';
import { IntegrationsPage } from '../pages/console/IntegrationsPage';
import { OverviewPage } from '../pages/console/OverviewPage';
import { QuantumStatusBadge } from '../components/ui';
import App from '../App';

function okJson(data: unknown) {
  return new Response(JSON.stringify(data), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  });
}

beforeEach(() => {
  Object.defineProperty(navigator, 'clipboard', {
    value: { writeText: vi.fn() },
    configurable: true,
  });
});

afterEach(() => {
  setDemoRoleHeader('');
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('v2.1.0 API client helpers & QuantumStatusBadge', () => {
  it('calls new CBOM, AI Radar, Policy Schema, and Compliance Frameworks endpoints with RBAC role forwarding', async () => {
    const fetchMock = vi.fn(async (_input: RequestInfo | URL, _init?: RequestInit) => okJson({}));
    vi.stubGlobal('fetch', fetchMock);

    await api.getCBOM();
    await api.getAIRadar();
    await api.getPolicySchema();
    await api.listComplianceFrameworks();

    const urls = fetchMock.mock.calls.map((c) => String(c[0]));
    expect(urls).toEqual([
      '/api/v1/cbom',
      '/api/v1/ai-radar',
      '/api/v1/policies/schema',
      '/api/v1/compliance/frameworks',
    ]);

    expect(api.getCBOMExportUrl()).toBe('/api/v1/cbom/export');
    setDemoRoleHeader('security_auditor');
    expect(api.getCBOMExportUrl()).toBe('/api/v1/cbom/export?demo_role=security_auditor');
  });

  it('renders all QuantumStatusBadge states cleanly', () => {
    render(
      <div>
        <QuantumStatusBadge status="quantum_safe" />
        <QuantumStatusBadge status="quantum_vulnerable" />
        <QuantumStatusBadge status="weak_classic" />
        <QuantumStatusBadge />
      </div>
    );
    expect(screen.getByText('Quantum-Safe')).toBeInTheDocument();
    expect(screen.getByText('Weak Classic')).toBeInTheDocument();
    expect(screen.getAllByText('Quantum-Vulnerable')).toHaveLength(2);
  });
});

describe('CBOMPage — Cryptography & Post-Quantum CBOM (CycloneDX 1.6)', () => {
  const populatedCBOM = {
    generated_at: '2026-12-29T12:00:00Z',
    spec_version: '1.6',
    summary: {
      total_crypto_assets: 4,
      quantum_safe_count: 1,
      quantum_vulnerable_count: 2,
      weak_classic_count: 1,
      expiring_certs_count: 1,
      weak_tls_count: 1,
      crypto_libraries_count: 2,
      quantum_readiness_score: 52,
    },
    algorithms: [
      { algorithm: 'RSA-1024', public_key_algo: 'RSA', key_size_bits: 1024, quantum_status: 'weak_classic', count: 1 },
      { algorithm: 'ECDSA-256', public_key_algo: 'ECDSA', key_size_bits: 256, quantum_status: 'quantum_vulnerable', count: 1 },
    ],
    certificates: [
      {
        id: 1,
        app_id: 'legacy-gateway::prod',
        app_name: 'legacy-gateway',
        environment: 'prod',
        team: 'core-net',
        host_id: 'h1',
        hostname: 'gw-01',
        port: 443,
        source: 'live-tls',
        subject_cn: 'legacy.corp.example',
        issuer: 'Corp Legacy CA',
        not_before: '2024-01-01T00:00:00Z',
        not_after: '2026-01-01T00:00:00Z',
        days_until_expiry: -10,
        is_expired: true,
        is_self_signed: false,
        signature_algo: 'SHA1-RSA',
        weak_algo: true,
        status: 'expired',
        process_name: 'nginx',
        served_dir: '/etc/nginx',
        public_key_algo: 'RSA',
        key_size_bits: 1024,
        tls_version: 'TLS 1.1',
        cipher_suite: 'TLS_RSA_WITH_AES_128_CBC_SHA',
        quantum_status: 'weak_classic',
        last_seen_at: '2026-12-29T12:00:00Z',
      },
      {
        id: 2,
        app_id: 'payments-api::prod',
        app_name: 'payments-api',
        environment: 'prod',
        team: 'payments',
        host_id: 'h2',
        hostname: 'pay-01',
        port: 8443,
        source: 'live-tls',
        subject_cn: 'pay.corp.example',
        issuer: 'DigiCert',
        not_before: '2026-01-01T00:00:00Z',
        not_after: '2027-06-01T00:00:00Z',
        days_until_expiry: 150,
        is_expired: false,
        is_self_signed: false,
        signature_algo: 'ECDSA-SHA256',
        weak_algo: false,
        status: 'valid',
        process_name: 'java',
        served_dir: '/srv/pay',
        public_key_algo: 'ECDSA',
        key_size_bits: 256,
        tls_version: 'TLS 1.3',
        cipher_suite: 'TLS_AES_256_GCM_SHA384',
        quantum_status: 'quantum_vulnerable',
        last_seen_at: '2026-12-29T12:00:00Z',
      },
    ],
    crypto_libraries: [
      {
        app_id: 'payments-api::prod',
        app_name: 'payments-api',
        environment: 'prod',
        team: 'payments',
        host_id: 'h2',
        hostname: 'pay-01',
        family: 'OpenSSL',
        name: 'openssl',
        version: '3.5.0',
        purl: 'pkg:deb/debian/openssl@3.5.0',
        ecosystem: 'deb',
        loaded_in_memory: true,
        quantum_status: 'quantum_safe',
      },
      {
        app_id: 'legacy-gateway::prod',
        app_name: 'legacy-gateway',
        environment: 'prod',
        team: 'core-net',
        host_id: 'h1',
        hostname: 'gw-01',
        family: 'OpenSSL',
        name: 'libssl',
        version: '1.0.2u',
        ecosystem: 'rpm',
        loaded_in_memory: false,
        quantum_status: 'weak_classic',
      },
    ],
    priority_migrations: [
      {
        priority: 1,
        severity: 'CRITICAL',
        asset_type: 'certificate',
        app_id: 'legacy-gateway::prod',
        app_name: 'legacy-gateway',
        environment: 'prod',
        team: 'core-net',
        criticality: 'tier-1',
        exposure: 'internet-exposed',
        target: 'legacy.corp.example (gw-01:443)',
        current_crypto: 'RSA-1024 / TLS 1.1',
        quantum_status: 'weak_classic',
        reason: 'Weak RSA-1024 key (< 2048 bits) · Deprecated TLS protocol (TLS 1.1)',
        recommendation: 'Immediately re-issue with ECDSA P-256/P-384 and disable TLS 1.0/1.1',
      },
    ],
  };

  it('renders Quantum-Readiness Score, KPI cards, export link, breakdown, migrations, certs & crypto libs with filtering', async () => {
    const onSelectApp = vi.fn();
    vi.stubGlobal('fetch', vi.fn(async () => okJson(populatedCBOM)));

    render(<CBOMPage onSelectApp={onSelectApp} />);

    await waitFor(() => {
      expect(screen.getByText('Cryptography & Post-Quantum Readiness (CBOM)')).toBeInTheDocument();
    });

    expect(screen.getByText('52')).toBeInTheDocument();
    expect(screen.getByText('CycloneDX 1.6')).toBeInTheDocument();
    const exportLink = screen.getByRole('link', { name: /Export CycloneDX 1\.6 CBOM/i });
    expect(exportLink).toHaveAttribute('href', '/api/v1/cbom/export');

    // Breakdown & Priority migrations
    expect(screen.getByText('RSA-1024')).toBeInTheDocument();
    expect(screen.getByText('ECDSA-256')).toBeInTheDocument();
    expect(screen.getByText(/TLS_RSA_WITH_AES_128_CBC_SHA/)).toBeInTheDocument();
    expect(screen.getByText('openssl@3.5.0')).toBeInTheDocument();
    expect(screen.getByText('Loaded in Memory')).toBeInTheDocument();
    expect(screen.getByText('On Disk')).toBeInTheDocument();

    // App drill-down
    fireEvent.click(screen.getAllByRole('button', { name: 'legacy-gateway' })[0]);
    expect(onSelectApp).toHaveBeenCalledWith('legacy-gateway::prod');

    // Filter to Quantum-Safe only
    fireEvent.click(screen.getAllByRole('button', { name: /^Quantum-Safe$/i })[0]);
    expect(screen.getByText('openssl@3.5.0')).toBeInTheDocument();
    expect(screen.queryByText('libssl@1.0.2u')).not.toBeInTheDocument();
    expect(screen.getByText(/No certificates matched the current filter/i)).toBeInTheDocument();

    // Reset filter & search
    fireEvent.click(screen.getByRole('button', { name: 'All Assets' }));
    fireEvent.change(screen.getByPlaceholderText(/Filter certs & crypto libraries/i), {
      target: { value: 'TLS 1.3' },
    });
    expect(screen.getByText('pay.corp.example')).toBeInTheDocument();
    expect(screen.queryByText('legacy.corp.example')).not.toBeInTheDocument();
  });

  it('handles empty state, null arrays, and API error with manual Retry recovery', async () => {
    let fail = true;
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        if (fail) return new Response('cbom unavailable', { status: 503 });
        return okJson({
          generated_at: '2026-12-29T12:00:00Z',
          spec_version: '1.6',
          summary: {
            total_crypto_assets: 0,
            quantum_safe_count: 0,
            quantum_vulnerable_count: 0,
            weak_classic_count: 0,
            expiring_certs_count: 0,
            weak_tls_count: 0,
            crypto_libraries_count: 0,
            quantum_readiness_score: 100,
          },
          algorithms: null,
          certificates: null,
          crypto_libraries: null,
          priority_migrations: null,
        });
      })
    );

    render(<CBOMPage />);
    await waitFor(() => {
      expect(screen.getByText(/Failed to load Cryptography & PQC CBOM report/i)).toBeInTheDocument();
    });

    fail = false;
    fireEvent.click(screen.getByRole('button', { name: /Retry/i }));
    await waitFor(() => {
      expect(screen.getByText(/No cryptographic assets discovered yet/i)).toBeInTheDocument();
    });
  });
});

describe('AIRadarPage — Shadow AI, SaaS LLM Egress & MCP Security Radar', () => {
  const populatedAIRadar = {
    generated_at: '2026-12-29T12:00:00Z',
    summary: {
      total_ai_apps: 3,
      local_inference_servers: 1,
      saas_llm_sdk_apps: 1,
      live_mcp_servers: 1,
      exposed_mcp_servers: 1,
      ai_data_flow_risks: 1,
      ml_bom_models: 1,
      shadow_ai_findings: 2,
    },
    ai_data_flow_paths: [
      {
        id: 'ai-flow-1',
        severity: 'CRITICAL',
        app_id: 'support-copilot::prod',
        app_name: 'support-copilot',
        environment: 'prod',
        team: 'cx-ai',
        criticality: 'tier-1',
        datastores: ['POSTGRES (pg-prod.internal:5432)'],
        ai_providers: ['OpenAI'],
        egress_hosts: ['api.openai.com'],
        path_summary: 'POSTGRES (pg-prod.internal:5432) → support-copilot → OpenAI (api.openai.com)',
        reason: 'Production/Tier-1 app reads from POSTGRES and maintains live outbound egress to api.openai.com',
      },
    ],
    mcp_servers: [
      {
        app_id: 'ops-mcp::prod',
        app_name: 'ops-mcp',
        environment: 'prod',
        team: 'platform',
        host_id: 'h-mcp',
        hostname: 'mcp-node-1',
        detection_source: 'both',
        process_name: 'fastmcp-server',
        runtime: 'mcp-server',
        framework: 'FastMCP',
        user: 'root',
        exposure: 'internet-exposed',
        listening_ports: [8765],
        sdk_packages: ['fastmcp@1.2.0'],
        hardening_status: 'CRITICAL',
        issues: ['MCP server exposed on internet-facing interface', 'MCP server running as privileged user "root"'],
      },
    ],
    saas_llm_workloads: [
      {
        app_id: 'support-copilot::prod',
        app_name: 'support-copilot',
        environment: 'prod',
        team: 'cx-ai',
        criticality: 'tier-1',
        exposure: 'network-exposed',
        primary_provider: 'OpenAI',
        providers: ['OpenAI', 'Anthropic'],
        sdks: [
          { name: 'openai', version: '1.52.0', ecosystem: 'pypi', provider: 'OpenAI', loaded_in_memory: true },
        ],
        has_external_egress: true,
        connected_datastores: ['POSTGRES (pg-prod.internal:5432)'],
        is_shadow: true,
      },
    ],
    local_models: [
      {
        kind: 'ml_bom_model',
        app_id: 'fraud-scorer::prod',
        app_name: 'fraud-scorer',
        environment: 'prod',
        team: 'risk',
        host_id: 'h-gpu',
        hostname: 'gpu-01',
        platform: 'kubernetes',
        model_name: 'fraud-xgb.pkl',
        model_format: 'pickle',
        exposure: 'local-only',
        unsafe_format: true,
        risk_level: 'HIGH',
        detail: 'Unsafe pickle-based model format (pickle) allows arbitrary code execution on load',
      },
    ],
    external_llm_egress: [
      {
        source_app_id: 'support-copilot::prod',
        source_app_name: 'support-copilot',
        environment: 'prod',
        team: 'cx-ai',
        source_host_id: 'h-cx',
        source_hostname: 'cx-pod-1',
        provider: 'OpenAI',
        target_host: 'api.openai.com',
        target_ip: '104.18.7.192',
        target_port: 443,
        protocol: 'https',
      },
    ],
  };

  it('renders KPIs, DB-to-AI Data-Flow Attack Paths callout, and all 4 interactive radar tabs', async () => {
    const onSelectApp = vi.fn();
    vi.stubGlobal('fetch', vi.fn(async () => okJson(populatedAIRadar)));

    render(<AIRadarPage onSelectApp={onSelectApp} />);

    await waitFor(() => {
      expect(screen.getByText(/DB-to-AI Data-Flow Attack Paths \(1\)/i)).toBeInTheDocument();
    });

    // Data-flow callout + click app
    expect(screen.getByText(/POSTGRES \(pg-prod\.internal:5432\) → support-copilot → OpenAI/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'support-copilot' }));
    expect(onSelectApp).toHaveBeenCalledWith('support-copilot::prod');

    // Default tab: MCP Servers & Hardening
    expect(screen.getByText('ops-mcp')).toBeInTheDocument();
    expect(screen.getByText('fastmcp@1.2.0')).toBeInTheDocument();
    expect(screen.getByText(/MCP server exposed on internet-facing interface/i)).toBeInTheDocument();

    // Switch to SaaS LLM & Agent SDKs tab
    fireEvent.click(screen.getByRole('button', { name: /SaaS LLM & Agent SDKs \(1\)/i }));
    expect(screen.getByText('openai@1.52.0')).toBeInTheDocument();
    expect(screen.getByText('Live External Egress')).toBeInTheDocument();
    expect(screen.getByText('Shadow / Unmapped')).toBeInTheDocument();

    // Switch to Local Inference & ML-BOM tab
    fireEvent.click(screen.getByRole('button', { name: /Local Inference & ML-BOM \(1\)/i }));
    expect(screen.getByText('fraud-xgb.pkl')).toBeInTheDocument();
    expect(screen.getByText('Unsafe Pickle Format')).toBeInTheDocument();

    // Switch to External LLM Egress tab
    fireEvent.click(screen.getByRole('button', { name: /External LLM Egress \(1\)/i }));
    expect(screen.getByText('api.openai.com:443')).toBeInTheDocument();
    expect(screen.getByText('cx-pod-1')).toBeInTheDocument();
  });

  it('handles empty state, null arrays, and API error with manual Retry recovery', async () => {
    let fail = true;
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        if (fail) return new Response('ai radar offline', { status: 500 });
        return okJson({
          generated_at: '2026-12-29T12:00:00Z',
          summary: {
            total_ai_apps: 0,
            local_inference_servers: 0,
            saas_llm_sdk_apps: 0,
            live_mcp_servers: 0,
            exposed_mcp_servers: 0,
            ai_data_flow_risks: 0,
            ml_bom_models: 0,
            shadow_ai_findings: 0,
          },
          local_models: null,
          saas_llm_workloads: null,
          mcp_servers: null,
          external_llm_egress: null,
          ai_data_flow_paths: null,
        });
      })
    );

    render(<AIRadarPage />);
    await waitFor(() => {
      expect(screen.getByText(/Failed to load Shadow AI & MCP Security Radar/i)).toBeInTheDocument();
    });

    fail = false;
    fireEvent.click(screen.getByRole('button', { name: /Retry/i }));
    await waitFor(() => {
      expect(screen.getByText(/No AI workloads, LLM SDKs, or MCP servers detected/i)).toBeInTheDocument();
    });
  });
});

describe('Upgraded CompliancePage & PoliciesPage (v2.1.0)', () => {
  it('CompliancePage loads all 7 built-in packs + custom YAML pack and copies custom compliance YAML template', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.includes('/api/v1/compliance/frameworks')) {
          return okJson({
            frameworks: [
              { id: 'dora', title: 'EU DORA', source: 'builtin', description: 'DORA', control_count: 6 },
              { id: 'pci-dss', title: 'PCI-DSS 4.0', source: 'builtin', description: 'PCI', control_count: 6 },
              { id: 'iso27001', title: 'ISO 27001:2022', source: 'builtin', description: 'ISO', control_count: 6 },
              { id: 'nis2', title: 'EU NIS2', source: 'builtin', description: 'NIS2', control_count: 6 },
              { id: 'soc2', title: 'SOC 2 Type II', source: 'builtin', description: 'SOC2', control_count: 5 },
              { id: 'fca-pra', title: 'UK FCA / PRA', source: 'builtin', description: 'FCA', control_count: 5 },
              { id: 'eu-ai-act', title: 'EU AI Act', source: 'builtin', description: 'AI Act', control_count: 5 },
              {
                id: 'corp-baseline',
                title: 'Corp Baseline YAML',
                source: 'custom',
                description: 'Custom internal controls',
                control_count: 2,
              },
            ],
            starter_yaml: 'frameworks:\n  - id: corp-baseline\n',
          });
        }
        if (url.includes('/api/v1/compliance?framework=')) {
          const isCustom = url.includes('corp-baseline');
          return okJson({
            framework: isCustom ? 'corp-baseline' : 'dora',
            title: isCustom ? 'Corp Baseline YAML Audit' : 'EU DORA Technical Audit',
            source: isCustom ? 'custom' : 'builtin',
            generated_at: '2026-12-29T12:00:00Z',
            sha256_digest: '1234567890abcdef1234567890abcdef',
            score_percent: 100,
            passed_controls: 2,
            warn_controls: 0,
            failed_controls: 0,
            total_controls: 2,
            markdown_report: '# Audit',
            controls: [
              { id: 'CTRL-1', article: 'Sec. 1', title: 'Zero Weak Crypto', status: 'PASS', metric: '0 weak', details: 'Clean', affected_apps: [] },
            ],
          });
        }
        return okJson([]);
      })
    );

    render(<CompliancePage />);

    await waitFor(() => {
      expect(screen.getByText('Corp Baseline YAML')).toBeInTheDocument();
    });
    expect(screen.getByRole('button', { name: 'SOC 2 Type II' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'UK FCA / PRA' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'EU AI Act' })).toBeInTheDocument();

    // Switch to custom YAML framework
    fireEvent.click(screen.getByRole('button', { name: 'Corp Baseline YAML' }));
    await waitFor(() => {
      expect(screen.getByText('Corp Baseline YAML Audit')).toBeInTheDocument();
    });

    // Open Custom Compliance YAML Template drawer & copy
    fireEvent.click(screen.getByRole('button', { name: /Custom Compliance YAML Template/i }));
    expect(screen.getByText(/id: corp-baseline/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Copy YAML/i }));
    expect(screen.getByText('Copied YAML')).toBeInTheDocument();
  });

  it('PoliciesPage renders composable Match predicates and opens Policy YAML Schema drawer', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.includes('/api/v1/policies/schema')) {
          return okJson({
            supported_types: ['no_weak_crypto', 'no_exposed_mcp_servers', 'custom_predicate'],
            predicates: [
              {
                yaml_key: 'runtime_version_lt',
                type: 'string',
                description: 'Match processes running lower runtime version',
                example: '17',
              },
              {
                yaml_key: 'ai_sdk_detected',
                type: 'bool',
                description: 'Match apps bundling SaaS LLM SDKs',
                example: 'true',
              },
            ],
            starter_yaml: 'rules:\n  - id: require-java-17-prod\n',
          });
        }
        return okJson({
          overall_status: 'FAIL',
          fail_on: 'high',
          policy_source: '/etc/karon/policy.yaml',
          evaluated_at: '2026-12-29T12:00:00Z',
          total_rules: 2,
          passed_rules: 1,
          failed_rules: 1,
          total_violations: 1,
          results: [
            {
              status: 'FAIL',
              violation_count: 1,
              rule: {
                id: 'no-tier1-shadow-ai',
                name: 'No Shadow AI on Tier-1 Exposed Services',
                severity: 'critical',
                enabled: true,
                type: 'custom_predicate',
                description: 'Blocks external LLM SDKs on Tier-1 exposed apps',
                match: {
                  environment: 'prod',
                  criticality: 'tier-1',
                  exposure_in: ['internet', 'network'],
                  ai_sdk_detected: true,
                  weak_crypto: true,
                },
              },
              violations: [
                {
                  rule_id: 'no-tier1-shadow-ai',
                  rule_name: 'No Shadow AI on Tier-1 Exposed Services',
                  severity: 'critical',
                  app_id: 'support-copilot::prod',
                  app_name: 'support-copilot',
                  environment: 'prod',
                  team: 'cx-ai',
                  target: 'openai@1.52.0',
                  message: 'Matched custom predicate rule',
                  remediation: 'Use internal AI gateway',
                },
              ],
            },
            {
              status: 'PASS',
              violation_count: 0,
              rule: {
                id: 'no-exposed-mcp-servers',
                name: 'Zero Network/Internet-Exposed MCP Servers',
                severity: 'critical',
                enabled: true,
                type: 'no_exposed_mcp_servers',
                description: 'Block exposed MCP servers',
              },
              violations: [],
            },
          ],
        });
      })
    );

    render(<PoliciesPage onSelectApp={vi.fn()} />);

    await waitFor(() => {
      expect(screen.getByText('No Shadow AI on Tier-1 Exposed Services')).toBeInTheDocument();
    });

    // Composable Match predicates rendered as chips
    expect(screen.getByText('environment:')).toBeInTheDocument();
    expect(screen.getByText('exposure_in:')).toBeInTheDocument();
    expect(screen.getByText('internet, network')).toBeInTheDocument();
    expect(screen.getByText('ai_sdk_detected:')).toBeInTheDocument();
    expect(screen.getByText('no_exposed_mcp_servers')).toBeInTheDocument();

    // Open Custom Policy YAML Schema & Starter Template drawer
    fireEvent.click(screen.getByRole('button', { name: /Custom Policy YAML Schema & Starter Template/i }));
    await waitFor(() => {
      expect(screen.getByText('runtime_version_lt')).toBeInTheDocument();
    });
    expect(screen.getByText(/id: require-java-17-prod/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Copy YAML/i }));
    expect(screen.getByText('Copied YAML')).toBeInTheDocument();
  });
});

describe('v2.1.0 Slices 3 & 4 — CampaignsPage, Air-Gap Intel Bundle, Overview Action Queue & 5-Pillar Sidebar', () => {
  it('exercises Slices 3 & 4 API client methods cleanly', async () => {
    const fetchMock = vi.fn(async (_input: RequestInfo | URL, _init?: RequestInit) => okJson({}));
    vi.stubGlobal('fetch', fetchMock);

    await api.getIntelBundleStatus();
    await api.importIntelBundle(new File(['gzbytes'], 'intel.json.gz', { type: 'application/gzip' }));
    await api.listCampaigns();
    await api.createCampaign({ title: 'Log4Shell Fix', target_type: 'cve', target_query: 'CVE-2021-44228' });
    await api.getCampaign('camp-1');
    await api.patchCampaign('camp-1', { target_id: 1, state: 'pr_opened' });
    await api.verifyCampaign('camp-1');
    await api.openCampaignTargetPR('camp-1', 1, true);
    await api.deleteCampaign('camp-1');

    const calls = fetchMock.mock.calls.map((c) => [String(c[0]), c[1]?.method || 'GET']);
    expect(calls).toEqual([
      ['/api/v1/admin/intel-bundle/status', 'GET'],
      ['/api/v1/admin/intel-bundle/import', 'POST'],
      ['/api/v1/campaigns', 'GET'],
      ['/api/v1/campaigns', 'POST'],
      ['/api/v1/campaigns/camp-1', 'GET'],
      ['/api/v1/campaigns/camp-1', 'PATCH'],
      ['/api/v1/campaigns/camp-1/verify', 'POST'],
      ['/api/v1/campaigns/camp-1/targets/1/pr?dry_run=1', 'POST'],
      ['/api/v1/campaigns/camp-1', 'DELETE'],
    ]);

    expect(api.getIntelBundleExportUrl()).toBe('/api/v1/admin/intel-bundle/export');
    setDemoRoleHeader('admin');
    expect(api.getIntelBundleExportUrl()).toBe('/api/v1/admin/intel-bundle/export?demo_role=admin');
  });

  it('CampaignsPage handles launch, verify, PR preview, inline target update, stale_deploy badge & read-only auditor lock', async () => {
    const onSelectApp = vi.fn();
    const onUpdated = vi.fn();

    const baseCampaign = {
      id: 'camp-1',
      title: 'Eliminate Log4Shell Across Prod',
      description: 'Emergency CISA KEV SLA',
      target_type: 'cve',
      target_query: 'CVE-2021-44228',
      fixed_version: '2.17.1',
      status: 'active',
      due_date: '2026-12-31',
      created_by: 'secops@corp',
      created_at: '2026-12-28T10:00:00Z',
      updated_at: '2026-12-29T10:00:00Z',
      total_targets: 2,
      verified_count: 1,
      stale_deploy_count: 1,
      pr_opened_count: 0,
      progress_percent: 50,
      targets: [
        {
          id: 10,
          campaign_id: 'camp-1',
          app_id: 'orders-api::prod',
          app_name: 'orders-api',
          environment: 'prod',
          team: 'commerce',
          owner: 'alice',
          git_repo: 'https://github.com/corp/orders-api',
          current_version: 'log4j-core@2.14.1',
          target_version: '2.17.1',
          state: 'stale_deploy',
          pr_url: 'https://github.com/corp/orders-api/pull/42',
          pr_number: 42,
          ticket_key: 'SEC-99',
          detected_at: '2026-12-28T10:00:00Z',
          notes: 'Merged in Git, NOT deployed in production — old artifact still running live.',
        },
        {
          id: 11,
          campaign_id: 'camp-1',
          app_id: 'billing-api::prod',
          app_name: 'billing-api',
          environment: 'prod',
          team: 'finops',
          owner: 'bob',
          current_version: 'log4j-core@2.17.1',
          target_version: '2.17.1',
          state: 'verified_eliminated',
          detected_at: '2026-12-28T10:00:00Z',
          verified_at: '2026-12-29T09:00:00Z',
        },
      ],
    };

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url === '/api/v1/campaigns' && (!init || !init.method || init.method === 'GET')) {
          return okJson([baseCampaign]);
        }
        if (url === '/api/v1/campaigns' && init?.method === 'POST') {
          return okJson({
            ...baseCampaign,
            id: 'camp-2',
            title: 'Upgrade Java 8 Fleet',
            target_type: 'eol_runtime',
            target_query: 'java 8',
            total_targets: 0,
            verified_count: 0,
            stale_deploy_count: 0,
            progress_percent: 0,
            targets: [],
          });
        }
        if (url === '/api/v1/campaigns/camp-1/verify' && init?.method === 'POST') {
          return okJson({
            campaign: baseCampaign,
            verified_now: 1,
            stale_deploy_flagged_now: 1,
            reopened_now: 0,
            git_prs_checked: 1,
          });
        }
        if (url.includes('/api/v1/campaigns/camp-1/targets/10/pr') && init?.method === 'POST') {
          return okJson({
            provider: 'github',
            mode: 'preview',
            repo_url: 'https://github.com/corp/orders-api',
            title: '[Karon] Eliminate Log4Shell Across Prod: remediate CVE-2021-44228 on orders-api',
            body: '## Karon Closed-Loop Remediation Campaign',
            branch: 'karon/fix-cve-2021-44228-orders-api',
            note: 'Zero-credentials preview mode.',
          });
        }
        if (url === '/api/v1/campaigns/camp-1' && init?.method === 'PATCH') {
          return okJson({
            ...baseCampaign,
            targets: [
              { ...baseCampaign.targets[0], ticket_key: 'SEC-202' },
              baseCampaign.targets[1],
            ],
          });
        }
        return okJson({});
      })
    );

    const { unmount } = render(
      <CampaignsPage onSelectApp={onSelectApp} canWrite={true} canAdmin={true} onCampaignsUpdated={onUpdated} />
    );

    await waitFor(() => {
      expect(screen.getByText('Eliminate Log4Shell Across Prod')).toBeInTheDocument();
    });
    expect(screen.getByText('STALE DEPLOY')).toBeInTheDocument();
    expect(screen.getByText(/Merged in Git, still running in prod!/i)).toBeInTheDocument();
    expect(screen.getByText('VERIFIED IN PROD')).toBeInTheDocument();

    // App drill-down
    fireEvent.click(screen.getByRole('button', { name: 'orders-api' }));
    expect(onSelectApp).toHaveBeenCalledWith('orders-api::prod');

    // Verify in Prod
    fireEvent.click(screen.getByRole('button', { name: /Verify in Prod/i }));
    await waitFor(() => {
      expect(screen.getByText(/Live prod sweep complete: 1 newly verified/i)).toBeInTheDocument();
    });

    // Open / Preview PR
    fireEvent.click(screen.getAllByRole('button', { name: /Open \/ Preview PR/i })[0]);
    await waitFor(() => {
      expect(screen.getByText(/Dry-Run PR Payload Preview/i)).toBeInTheDocument();
    });
    fireEvent.click(screen.getByRole('button', { name: /Copy Body/i }));
    expect(screen.getByText('Copied')).toBeInTheDocument();

    // Inline target update
    fireEvent.click(screen.getAllByRole('button', { name: 'Update' })[0]);
    fireEvent.change(screen.getByLabelText('Ticket key'), { target: { value: 'SEC-202' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save Target' }));
    await waitFor(() => {
      expect(screen.getByText('SEC-202')).toBeInTheDocument();
    });

    // Launch new campaign
    fireEvent.click(screen.getByRole('button', { name: /Launch Campaign/i }));
    fireEvent.change(screen.getByLabelText(/Campaign Title/i), { target: { value: 'Upgrade Java 8 Fleet' } });
    fireEvent.change(screen.getByLabelText(/Target Type/i), { target: { value: 'eol_runtime' } });
    fireEvent.change(screen.getByLabelText(/Target Query/i), { target: { value: 'java 8' } });
    fireEvent.click(screen.getByRole('button', { name: /Create & Auto-Discover Targets/i }));
    await waitFor(() => {
      expect(screen.getByText('Upgrade Java 8 Fleet')).toBeInTheDocument();
    });
    expect(onUpdated).toHaveBeenCalled();
    unmount();

    // Read-only security_auditor mode locks mutations cleanly
    render(<CampaignsPage canWrite={false} canAdmin={false} />);
    await waitFor(() => {
      expect(screen.getByText('Read-Only Auditor')).toBeInTheDocument();
    });
    expect(screen.getByRole('button', { name: /Launch Campaign/i })).toBeDisabled();
    expect(screen.getByRole('button', { name: /Verify in Prod/i })).toBeDisabled();
    expect(screen.getAllByText('Read-only').length).toBeGreaterThan(0);
  });

  it('IntegrationsPage renders Air-Gapped Offline Threat Intel card with admin upload/export and read-only lock', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url.includes('/api/v1/admin/intel-bundle/status')) {
          return okJson({
            offline_mode: true,
            verify_key_configured: true,
            signing_key_configured: false,
            intel_counts: {
              osv_advisories: 412,
              kev_entries: 1200,
              epss_scores: 850,
              eol_products: 42,
            },
            latest_import: {
              id: 3,
              imported_at: '2026-12-29T11:30:00Z',
              created_at: '2026-12-29T11:00:00Z',
              source_version: '2.1.0',
              payload_sha256: 'deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567',
              signature_verified: true,
              counts: { osv_advisories: 412, kev_entries: 1200, epss_scores: 850, eol_products: 42 },
              actor: 'secops@corp',
            },
            import_history: [],
          });
        }
        if (url.includes('/api/v1/admin/intel-bundle/import') && init?.method === 'POST') {
          return okJson({
            id: 4,
            imported_at: '2026-12-29T12:00:00Z',
            created_at: '2026-12-29T11:55:00Z',
            source_version: '2.1.0',
            payload_sha256: 'cafebabe0123456789abcdef0123456789abcdef',
            signature_verified: true,
            counts: { osv_advisories: 500, kev_entries: 1250, epss_scores: 900, eol_products: 44 },
            actor: 'admin',
          });
        }
        if (url.includes('/api/v1/integrations/slack/digest')) {
          return okJson({ webhook_configured: false, sent: false, summary_text: 'Slack preview', slack_payload: {} });
        }
        if (url.includes('/api/v1/integrations/servicenow/preview')) {
          return okJson({ live_connected: false, cmdb_records: [], incidents: [] });
        }
        return okJson({});
      })
    );

    const { unmount } = render(<IntegrationsPage canAdmin={true} role="admin" />);
    await waitFor(() => {
      expect(screen.getByText('Air-Gapped Offline Threat Intel')).toBeInTheDocument();
    });
    expect(screen.getByText('OFFLINE AIR-GAP MODE')).toBeInTheDocument();
    expect(screen.getByText('Ed25519 Signature Required')).toBeInTheDocument();
    expect(screen.getByText('Signature Verified')).toBeInTheDocument();
    expect(screen.getByText('412')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /Export Intel Bundle/i })).toHaveAttribute(
      'href',
      '/api/v1/admin/intel-bundle/export'
    );

    // Upload signed bundle file
    const fileInput = screen.getByLabelText(/Upload signed intel bundle/i);
    const bundleFile = new File(['gzip-bundle'], 'karon-intel-bundle.json.gz', { type: 'application/gzip' });
    fireEvent.change(fileInput, { target: { files: [bundleFile] } });
    fireEvent.click(screen.getByRole('button', { name: /Import Intel Bundle/i }));
    await waitFor(() => {
      expect(screen.getByText(/Imported bundle cafebabe0123/i)).toBeInTheDocument();
    });
    unmount();

    // Non-admin view locks export/upload cleanly
    render(<IntegrationsPage canAdmin={false} role="security_auditor" />);
    await waitFor(() => {
      expect(screen.getByText(/Admin RBAC role required to export or import signed offline/i)).toBeInTheDocument();
    });
    expect(screen.queryByRole('link', { name: /Export Intel Bundle/i })).not.toBeInTheDocument();
  });

  it('OverviewPage Action Queue cards render stale deploy/PQC/AI metrics and navigate cleanly', () => {
    const onNavigate = vi.fn();
    render(
      <OverviewPage
        data={{
          total_apps: 5,
          total_hosts: 4,
          total_processes: 12,
          total_components: 200,
          total_vuln_instances: 10,
          unique_cves: 6,
          kev_count: 2,
          exploitable_cves: 3,
          active_campaigns: 2,
          stale_deploy_targets: 1,
          weak_crypto_assets: 3,
          quantum_vulnerable_assets: 7,
          ai_apps_count: 4,
          mcp_servers_count: 2,
          severity_counts: { CRITICAL: 2, HIGH: 4, MEDIUM: 2, LOW: 2 },
          runtime_breakdown: [],
          os_breakdown: [],
          platform_breakdown: [],
          env_breakdown: [],
          top_vulnerable_apps: [],
        }}
        onSelectApp={vi.fn()}
        onNavigate={onNavigate}
      />
    );

    expect(screen.getByText(/Action Queue & Enterprise Risk Radar/i)).toBeInTheDocument();
    expect(screen.getByText(/1 stale deploy/i)).toBeInTheDocument();
    expect(screen.getByText('2 MCP')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Remediation Campaigns/i }));
    fireEvent.click(screen.getByRole('button', { name: /Crypto & PQC CBOM/i }));
    fireEvent.click(screen.getByRole('button', { name: /AI & MCP Radar/i }));
    fireEvent.click(screen.getByRole('button', { name: /Top-3 Impact Fixes/i }));

    expect(onNavigate).toHaveBeenNthCalledWith(1, 'campaigns');
    expect(onNavigate).toHaveBeenNthCalledWith(2, 'cbom');
    expect(onNavigate).toHaveBeenNthCalledWith(3, 'ai');
    expect(onNavigate).toHaveBeenNthCalledWith(4, 'vulnerabilities');
  });

  it('App renders 5-pillar sidebar, CycloneDX 1.6, Air-Gapped Offline footer & navigates to Campaigns, AI & CBOM views', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.includes('/api/v1/auth/me')) {
          return okJson({ sso_enabled: false, demo_mode: true, authenticated: true, role: 'admin', can_admin: true, can_write_vex: true });
        }
        if (url.includes('/api/v1/overview')) {
          return okJson({
            server_version: '2.1.0',
            total_apps: 2,
            total_hosts: 2,
            total_processes: 4,
            total_components: 50,
            total_vuln_instances: 2,
            unique_cves: 1,
            active_campaigns: 1,
            stale_deploy_targets: 1,
            ai_apps_count: 2,
            weak_crypto_assets: 1,
            severity_counts: { CRITICAL: 1 },
            runtime_breakdown: [],
            os_breakdown: [],
            platform_breakdown: [],
            env_breakdown: [],
            top_vulnerable_apps: [],
          });
        }
        if (url.includes('/api/v1/vulnerabilities/status')) {
          return okJson({ syncing: false, offline_mode: true, grype_available: false, osv_enabled: false, last_match_count: 1 });
        }
        if (url.includes('/api/v1/campaigns')) {
          return okJson([]);
        }
        if (url.includes('/api/v1/ai-radar')) {
          return okJson({
            generated_at: '2026-12-29T12:00:00Z',
            summary: { total_ai_apps: 0, local_inference_servers: 0, saas_llm_sdk_apps: 0, live_mcp_servers: 0, exposed_mcp_servers: 0, ai_data_flow_risks: 0, ml_bom_models: 0, shadow_ai_findings: 0 },
            local_models: [],
            saas_llm_workloads: [],
            mcp_servers: [],
            external_llm_egress: [],
            ai_data_flow_paths: [],
          });
        }
        if (url.includes('/api/v1/cbom')) {
          return okJson({
            generated_at: '2026-12-29T12:00:00Z',
            spec_version: '1.6',
            summary: { total_crypto_assets: 0, quantum_safe_count: 0, quantum_vulnerable_count: 0, weak_classic_count: 0, expiring_certs_count: 0, weak_tls_count: 0, crypto_libraries_count: 0, quantum_readiness_score: 100 },
            algorithms: [],
            certificates: [],
            crypto_libraries: [],
            priority_migrations: [],
          });
        }
        return okJson([]);
      })
    );

    window.history.pushState({}, '', '/app');
    render(<App />);

    await waitFor(() => {
      expect(screen.getByText('Command Center')).toBeInTheDocument();
    });
    expect(screen.getByText('Risk & Security')).toBeInTheDocument();
    expect(screen.getByText('Fleet Inventory')).toBeInTheDocument();
    expect(screen.getByText('Governance & Audit')).toBeInTheDocument();
    expect(screen.getByText('Platform & Ops')).toBeInTheDocument();
    expect(screen.getByText('CycloneDX 1.6')).toBeInTheDocument();
    expect(screen.getByText('Air-Gapped Offline')).toBeInTheDocument();

    // Navigate to Campaigns, AI & MCP Radar, Crypto & PQC CBOM
    fireEvent.click(screen.getAllByText('Remediation Campaigns')[0]);
    await waitFor(() => {
      expect(screen.getByText('Closed-Loop Remediation Campaigns War Room')).toBeInTheDocument();
    });

    fireEvent.click(screen.getAllByText('AI & MCP Radar')[0]);
    await waitFor(() => {
      expect(screen.getByText(/Shadow AI, SaaS LLM Egress & MCP Security Radar/i)).toBeInTheDocument();
    });

    fireEvent.click(screen.getAllByText('Crypto & PQC CBOM')[0]);
    await waitFor(() => {
      expect(screen.getByText(/Cryptography & Post-Quantum Readiness \(CBOM\)/i)).toBeInTheDocument();
    });
  });
});
