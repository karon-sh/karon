import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { HostsPage } from '../pages/console/HostsPage';
import { VulnerabilitiesPage } from '../pages/console/VulnerabilitiesPage';
import { CompliancePage } from '../pages/console/CompliancePage';
import { PoliciesPage } from '../pages/console/PoliciesPage';
import { PosturePage } from '../pages/console/PosturePage';
import { LicensesPage } from '../pages/console/LicensesPage';
import { ScorecardsPage } from '../pages/console/ScorecardsPage';
import { AppsPage } from '../pages/console/AppsPage';
import { RuntimesPage } from '../pages/console/RuntimesPage';
import { LegacyRadarPage } from '../pages/console/LegacyRadarPage';
import { ChangesPage } from '../pages/console/ChangesPage';
import { ComponentsPage } from '../pages/console/ComponentsPage';
import App from '../App';
import type { AppSummary, HostSummary, ProcessView, RuntimeMatrixRow, VulnerabilitySummary } from '../lib';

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
  Object.defineProperty(URL, 'createObjectURL', {
    value: vi.fn(() => 'blob:mock-url'),
    configurable: true,
  });
  Object.defineProperty(URL, 'revokeObjectURL', {
    value: vi.fn(),
    configurable: true,
  });
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('HostsPage — hosts, filters, and Connected Agents & mTLS tab', () => {
  const sampleHosts: HostSummary[] = [
    {
      id: 'h1',
      hostname: 'k8s-pod-payments',
      os: 'linux',
      os_name: 'Ubuntu',
      os_version: '24.04',
      os_distro: 'ubuntu',
      kernel_version: '6.8.0',
      arch: 'amd64',
      platform: 'kubernetes',
      k8s_namespace: 'payments',
      k8s_pod: 'payments-0',
      k8s_node: 'node-1',
      ip_addresses: ['10.0.1.5'],
      cpus: 4,
      memory_mb: 8192,
      last_seen_at: '2026-12-14T12:00:00Z',
      app_count: 1,
      process_count: 2,
      vuln_count: 3,
      runtimes: ['java 21'],
      os_eol_status: 'supported',
      os_eol_date: '2029-05-31',
    },
    {
      id: 'h2',
      hostname: 'aws-lambda-billing',
      os: 'linux',
      os_name: 'Amazon Linux',
      os_version: '2023',
      os_distro: 'amzn',
      kernel_version: '',
      arch: 'arm64',
      platform: 'aws-lambda',
      ip_addresses: [],
      cpus: 0,
      memory_mb: 0,
      last_seen_at: '2026-12-14T12:00:00Z',
      app_count: 1,
      process_count: 1,
      vuln_count: 0,
      runtimes: [],
    },
  ];

  it('filters hosts by platform and renders connected agent heartbeats with mTLS states', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () =>
        okJson({
          server_version: '2.0.0',
          total_agents: 4,
          online_agents: 2,
          stale_agents: 1,
          offline_agents: 1,
          mtls_authenticated: 3,
          mtls_expiring_soon: 1,
          mtls_expired: 1,
          version_drift_agents: 1,
          agents: [
            {
              agent_id: 'agent-prod-1',
              hostname: 'k8s-pod-payments',
              platform: 'kubernetes',
              status: 'online',
              agent_version: '2.0.0',
              version_drift: false,
              mtls_cn: 'agent-prod-1.karon.internal',
              mtls_status: 'valid',
              mtls_days_remaining: 210,
              syft_available: true,
              syft_version: '1.16.0',
              last_duration_ms: 140,
              snapshot_count: 42,
              first_seen_at: '2026-12-01T00:00:00Z',
              last_seen_at: '2026-12-14T12:00:00Z',
            },
            {
              agent_id: 'agent-stale-2',
              hostname: 'vm-legacy-2',
              platform: 'vmware',
              status: 'stale',
              agent_version: '1.9.0',
              version_drift: true,
              mtls_cn: 'agent-stale-2.karon.internal',
              mtls_status: 'expiring_soon',
              mtls_days_remaining: 9,
              syft_available: false,
              last_duration_ms: 88,
              snapshot_count: 11,
              first_seen_at: '2026-12-01T00:00:00Z',
              last_seen_at: '2026-12-14T11:00:00Z',
            },
            {
              agent_id: 'agent-offline-3',
              hostname: 'aix-core-3',
              platform: 'aix',
              status: 'offline',
              agent_version: '1.8.0',
              version_drift: true,
              mtls_cn: 'agent-offline-3.karon.internal',
              mtls_status: 'expired',
              syft_available: false,
              last_duration_ms: 60,
              snapshot_count: 4,
              first_seen_at: '2026-12-01T00:00:00Z',
              last_seen_at: '2026-12-10T00:00:00Z',
            },
            {
              agent_id: 'agent-bearer-4',
              hostname: 'dev-box-4',
              platform: 'docker',
              status: 'online',
              agent_version: '2.0.0',
              version_drift: false,
              syft_available: false,
              last_duration_ms: 55,
              snapshot_count: 2,
              first_seen_at: '2026-12-01T00:00:00Z',
              last_seen_at: '2026-12-14T12:00:00Z',
            },
          ],
        })
      )
    );

    render(<HostsPage hosts={sampleHosts} />);
    expect(screen.getByText('Serverless (managed)')).toBeInTheDocument();
    expect(screen.getByText('payments/payments-0')).toBeInTheDocument();
    expect(screen.getByText('No active runtimes')).toBeInTheDocument();

    // Filter by platform
    fireEvent.click(screen.getByRole('button', { name: 'aws-lambda' }));
    expect(screen.queryByText('k8s-pod-payments')).not.toBeInTheDocument();
    expect(screen.getByText('aws-lambda-billing')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /All Platforms/i }));

    // Switch to Connected Agents & mTLS tab
    await waitFor(() => {
      expect(screen.getByText(/2 cert alert/i)).toBeInTheDocument();
    });
    fireEvent.click(screen.getByRole('button', { name: /Connected Agents & mTLS/i }));
    expect(screen.getByText('agent-prod-1.karon.internal')).toBeInTheDocument();
    expect(screen.getByText('210d left')).toBeInTheDocument();
    expect(screen.getByText('Expires in 9d')).toBeInTheDocument();
    expect(screen.getByText('EXPIRED')).toBeInTheDocument();
    expect(screen.getByText('Bearer / open')).toBeInTheDocument();
    expect(screen.getByText('Syft 1.16.0')).toBeInTheDocument();
  });

  it('renders empty host state and agent fleet API error cleanly', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response('fleet down', { status: 500 })));

    render(<HostsPage hosts={[]} />);
    expect(screen.getByText(/No hosts matched this platform filter/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Connected Agents & mTLS/i }));
    await waitFor(() => {
      expect(screen.getByText(/Failed to load connected agent fleet/i)).toBeInTheDocument();
      expect(screen.getByText(/No agent heartbeats recorded yet/i)).toBeInTheDocument();
    });
  });
});

describe('VulnerabilitiesPage — impact simulator, filters, and OpenVEX lifecycle', () => {
  const sampleVulns: VulnerabilitySummary[] = [
    {
      id: 'CVE-2021-44228',
      aliases: ['GHSA-jfh8-c2jp-5v3q'],
      severity: 'CRITICAL',
      cvss_score: 10.0,
      summary: 'Log4j2 JNDI RCE',
      details: 'Remote code execution via JNDI.',
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2021-44228'],
      published_at: '2021-12-10T00:00:00Z',
      source: 'osv.dev',
      is_kev: true,
      epss_score: 0.97,
      confirmed_loaded: true,
      reachability: 'internet-exposed',
      affected_apps: 1,
      affected_hosts: 1,
      blast_radius: [
        {
          app_id: 'payments::prod',
          app_name: 'payments',
          environment: 'prod',
          team: 'core',
          host_id: 'h1',
          hostname: 'pay-01',
          platform: 'kubernetes',
          loaded_in_memory: true,
          package_name: 'log4j-core',
          installed_version: '2.14.1',
          fixed_version: '2.17.1',
          ecosystem: 'Maven',
          source_dir: '',
          purl: 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1',
        },
      ],
    },
  ];

  it('renders impact simulator, filters, VEX edit/save/revoke, and error handling', async () => {
    const onSelectApp = vi.fn();
    const onVEXUpdated = vi.fn();
    let failSave = true;

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url.includes('/api/v1/remediation/impact')) {
          return okJson({
            summary: {
              headline: 'Upgrading 1 package eliminates 100% of CISA KEVs.',
              total_kevs: 1,
              top_n_kev_pct: 100,
              top_n_cve_pct: 80,
              top_n_attack_paths_broken: 2,
            },
            top_fixes: [
              {
                rank: 1,
                package_name: 'log4j-core',
                ecosystem: 'Maven',
                current_versions: ['2.14.1'],
                recommended_version: '2.17.1',
                kev_eliminated: 1,
                cves_eliminated: 1,
                confirmed_loaded_eliminated: 1,
                attack_paths_broken: 2,
                affected_apps_count: 4,
                affected_apps: [
                  { app_id: 'payments::prod', app_name: 'payments' },
                  { app_id: 'orders::prod', app_name: 'orders' },
                  { app_id: 'billing::prod', app_name: 'billing' },
                ],
                upgrade_command: 'mvn versions:use-dep-version -DdepVersion=2.17.1',
              },
            ],
          });
        }
        if (url.includes('/api/v1/vex') && init?.method === 'POST') {
          if (failSave) {
            return new Response(JSON.stringify({ error: 'Expiry date required' }), { status: 400 });
          }
          return okJson({ id: 77, cve_id: 'CVE-2021-44228', app_id: 'payments::prod', status: 'not_affected' });
        }
        if (url.includes('/api/v1/vex/77') && init?.method === 'DELETE') {
          return okJson({ status: 'deleted' });
        }
        if (url.includes('/api/v1/vex')) {
          return okJson([
            {
              id: 77,
              cve_id: 'CVE-2021-44228',
              app_id: 'payments::prod',
              status: 'risk_accepted',
              justification: 'inline_mitigations_already_exist',
              impact_statement: 'WAF rule active',
              expires_at: '2027-01-15',
            },
          ]);
        }
        return okJson({});
      })
    );

    render(
      <VulnerabilitiesPage
        vulns={sampleVulns}
        onSelectApp={onSelectApp}
        canWriteVEX={true}
        onVEXUpdated={onVEXUpdated}
      />
    );

    await waitFor(() => {
      expect(screen.getByText(/Upgrading 1 package eliminates 100% of CISA KEVs/i)).toBeInTheDocument();
    });

    // Copy upgrade command & click app chip in Top-3 simulator
    fireEvent.click(screen.getByTitle('Copy upgrade command'));
    fireEvent.click(screen.getByRole('button', { name: 'payments' }));
    expect(onSelectApp).toHaveBeenCalledWith('payments::prod');

    // Filter pills & search
    fireEvent.click(screen.getByRole('button', { name: /Loaded in Memory \(1\)/i }));
    expect(screen.getByText('CVE-2021-44228')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'LOW' }));
    expect(screen.getByText(/No matching vulnerabilities found/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'ALL' }));

    // Expand CVE row
    fireEvent.click(screen.getByText('CVE-2021-44228'));
    expect(screen.getByText('OS package')).toBeInTheDocument();
    expect(screen.getByText(/nvd\.nist\.gov/)).toBeInTheDocument();

    // Open VEX modal (existing VEX -> Edit VEX)
    fireEvent.click(screen.getByRole('button', { name: /Edit VEX/i }));
    expect(screen.getByRole('dialog', { name: /Record OpenVEX Triage Decision/i })).toBeInTheDocument();

    // Attempt save with error first
    fireEvent.click(screen.getByRole('button', { name: 'Save VEX Decision' }));
    await waitFor(() => {
      expect(screen.getByText(/Expiry date required/i)).toBeInTheDocument();
    });

    // Change status and save successfully
    failSave = false;
    const selects = screen.getAllByRole('combobox');
    fireEvent.change(selects[0], { target: { value: 'not_affected' } });
    fireEvent.change(selects[1], { target: { value: 'component_not_present' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save VEX Decision' }));
    await waitFor(() => {
      expect(onVEXUpdated).toHaveBeenCalled();
    });

    // Revoke existing VEX inline
    fireEvent.click(screen.getByRole('button', { name: 'Revoke' }));
    await waitFor(() => {
      expect(screen.queryByRole('button', { name: 'Revoke' })).not.toBeInTheDocument();
    });
  });

  it('shows read-only indicator when canWriteVEX is false', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => okJson([])));
    render(<VulnerabilitiesPage vulns={sampleVulns} onSelectApp={vi.fn()} canWriteVEX={false} />);
    fireEvent.click(screen.getByText('CVE-2021-44228'));
    await waitFor(() => {
      expect(screen.getByText('Read-only role')).toBeInTheDocument();
    });
  });
});

describe('CompliancePage, PoliciesPage, PosturePage, LicensesPage & ScorecardsPage', () => {
  it('CompliancePage handles downloads, TLS weak/self-signed certs, and API error state', async () => {
    let shouldFail = false;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        if (shouldFail) return new Response('compliance error', { status: 500 });
        const url = String(input);
        if (url.includes('/api/v1/compliance')) {
          return okJson({
            framework: 'dora',
            title: 'EU DORA Technical Audit',
            generated_at: '2026-12-14T12:00:00Z',
            sha256_digest: 'abcdef1234567890abcdef1234567890',
            score_percent: 67,
            passed_controls: 1,
            warn_controls: 1,
            failed_controls: 1,
            markdown_report: '# DORA Audit Report',
            controls: [
              { id: 'DORA-1', article: 'Art. 8', title: 'Inventory', status: 'PASS', metric: '100%', details: 'Complete' },
              { id: 'DORA-2', article: 'Art. 9', title: 'TLS Hygiene', status: 'WARN', metric: '1 weak', details: 'SHA1 found', affected_apps: ['legacy-web'] },
              { id: 'DORA-3', article: 'Art. 10', title: 'KEV SLA', status: 'FAIL', metric: '2 KEVs', details: 'Action needed' },
            ],
          });
        }
        return okJson([
          {
            id: 1,
            app_name: 'legacy-web',
            subject_cn: 'legacy.corp.local',
            hostname: 'web-01',
            port: 443,
            source: 'nginx.conf',
            issuer: 'Self',
            signature_algo: 'SHA1-RSA',
            weak_algo: true,
            is_self_signed: true,
            not_after: '2025-01-01T00:00:00Z',
            status: 'expired',
            days_until_expiry: -30,
          },
        ]);
      })
    );

    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
    render(<CompliancePage />);

    await waitFor(() => {
      expect(screen.getByText('EU DORA Technical Audit')).toBeInTheDocument();
    });
    expect(screen.getByText(/SHA1-RSA/)).toBeInTheDocument();
    expect(screen.getByText(/\(WEAK\)/)).toBeInTheDocument();
    expect(screen.getByText(/self-signed/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Audit Brief/i }));
    fireEvent.click(screen.getByRole('button', { name: /Signed Evidence/i }));
    expect(clickSpy).toHaveBeenCalledTimes(2);

    shouldFail = true;
    fireEvent.click(screen.getByRole('button', { name: 'EU NIS2' }));
    await waitFor(() => {
      expect(screen.getByText(/compliance error/i)).toBeInTheDocument();
    });
  });

  it('PoliciesPage handles PASS/FAIL states, rule toggles, CI gate copy, app selection, and errors', async () => {
    const onSelectApp = vi.fn();
    let mode: 'fail' | 'pass' | 'error' = 'fail';

    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        if (mode === 'error') return new Response('policy fail', { status: 500 });
        if (mode === 'pass') {
          return okJson({
            overall_status: 'PASS',
            passed_rules: 1,
            total_rules: 1,
            total_violations: 0,
            policy_source: 'built-in',
            results: [
              {
                status: 'PASS',
                violation_count: 0,
                rule: { id: 'no-kev', name: 'Zero KEVs', severity: 'CRITICAL', description: 'No KEVs in prod' },
                violations: [],
              },
            ],
          });
        }
        return okJson({
          overall_status: 'FAIL',
          passed_rules: 0,
          total_rules: 1,
          total_violations: 1,
          policy_source: 'policy.yaml',
          results: [
            {
              status: 'FAIL',
              violation_count: 1,
              rule: { id: 'no-kev', name: 'Zero KEVs', severity: 'CRITICAL', description: 'No KEVs in prod' },
              violations: [
                {
                  app_id: 'pay::prod',
                  app_name: 'pay',
                  environment: 'prod',
                  team: 'core',
                  message: 'Log4j KEV active',
                  target: 'log4j-core@2.14.1',
                  remediation: 'Upgrade to 2.17.1',
                },
              ],
            },
          ],
        });
      })
    );

    render(<PoliciesPage onSelectApp={onSelectApp} />);
    await waitFor(() => {
      expect(screen.getByText('POLICY GATE: FAIL')).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: 'Copy CI Gate' }));
    expect(screen.getByText('Copied CI Gate')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'pay' }));
    expect(onSelectApp).toHaveBeenCalledWith('pay::prod');

    // Switch threshold to trigger PASS response and expand passing rule
    mode = 'pass';
    fireEvent.click(screen.getByRole('button', { name: 'critical' }));
    await waitFor(() => {
      expect(screen.getByText('POLICY GATE: PASS')).toBeInTheDocument();
    });
    fireEvent.click(screen.getByText('Zero KEVs'));
    expect(screen.getByText(/All monitored workloads satisfy this policy rule/i)).toBeInTheDocument();

    // Error state
    mode = 'error';
    fireEvent.click(screen.getByRole('button', { name: 'low' }));
    await waitFor(() => {
      expect(screen.getByText(/Failed to evaluate policies/i)).toBeInTheDocument();
    });
  });

  it('PosturePage handles KPI clicks, findings, empty state, and API error', async () => {
    const onSelectApp = vi.fn();
    let mode: 'populated' | 'empty' | 'error' = 'populated';
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        if (mode === 'error') return new Response('posture err', { status: 500 });
        if (mode === 'empty') {
          return okJson({ severity_counts: {}, check_counts: {}, findings: [] });
        }
        return okJson({
          severity_counts: { CRITICAL: 1, HIGH: 2, MEDIUM: 1 },
          check_counts: { 'secret-in-cmdline': 1 },
          findings: [
            {
              id: 'p1',
              severity: 'CRITICAL',
              check_id: 'custom-check-id',
              app_id: 'auth::prod',
              app_name: 'auth-svc',
              environment: 'prod',
              platform: 'kubernetes',
              title: 'Exposed debug port',
              detail: 'JDWP on 0.0.0.0:5005',
              hostname: 'auth-01',
              pid: 42,
              process_name: 'java',
              remediation: 'Remove -agentlib:jdwp',
            },
          ],
        });
      })
    );

    render(<PosturePage onSelectApp={onSelectApp} />);
    await waitFor(() => {
      expect(screen.getByText('Exposed debug port')).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: 'auth-svc' }));
    expect(onSelectApp).toHaveBeenCalledWith('auth::prod');

    // Click KPI filter cards
    fireEvent.click(screen.getByText('Critical Misconfigs'));
    fireEvent.click(screen.getByText('High Risk Hardening'));
    fireEvent.click(screen.getByText('Medium Exposure'));

    mode = 'empty';
    fireEvent.click(screen.getByRole('button', { name: 'LOW' }));
    await waitFor(() => {
      expect(screen.getByText(/Zero runtime hardening misconfigurations found/i)).toBeInTheDocument();
    });

    mode = 'error';
    fireEvent.click(screen.getByRole('button', { name: 'HIGH' }));
    await waitFor(() => {
      expect(screen.getByText(/Failed to load runtime hardening audit/i)).toBeInTheDocument();
    });
  });

  it('LicensesPage handles KPI clicks, findings, empty state, and API error', async () => {
    const onSelectApp = vi.fn();
    let mode: 'populated' | 'empty' | 'error' = 'populated';
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        if (mode === 'error') return new Response('lic err', { status: 500 });
        if (mode === 'empty') {
          return okJson({
            total_components: 0,
            licensed_components: 0,
            risk_counts: {},
            top_licenses: [],
            findings: [],
          });
        }
        return okJson({
          total_components: 10,
          licensed_components: 8,
          risk_counts: { high: 1, medium: 2, low: 5 },
          top_licenses: [{ label: 'MIT', count: 5 }],
          findings: [
            {
              app_id: 'pdf::prod',
              app_name: 'pdf-gen',
              environment: 'prod',
              team: 'docs',
              package_name: 'itext',
              version: '7.1.0',
              ecosystem: 'Maven',
              license: 'AGPL-3.0-only',
              risk: 'high',
              reason: 'Strong copyleft requires legal review',
            },
          ],
        });
      })
    );

    render(<LicensesPage onSelectApp={onSelectApp} />);
    await waitFor(() => {
      expect(screen.getByText('80%')).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: 'pdf-gen' }));
    expect(onSelectApp).toHaveBeenCalledWith('pdf::prod');

    fireEvent.click(screen.getByText('High Risk Licenses'));
    fireEvent.click(screen.getByText('Weak Copyleft'));
    fireEvent.click(screen.getByText('Permissive OSS'));

    mode = 'empty';
    fireEvent.click(screen.getByRole('button', { name: 'All Licensed' }));
    await waitFor(() => {
      expect(screen.getByText(/No libraries matched this license risk filter/i)).toBeInTheDocument();
    });

    mode = 'error';
    fireEvent.click(screen.getByRole('button', { name: /High Risk \(AGPL/i }));
    await waitFor(() => {
      expect(screen.getByText(/Failed to load license governance data/i)).toBeInTheDocument();
    });
  });

  it('ScorecardsPage handles TrendChart empty & multi-day states, DX copy/download, and API error', async () => {
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
    vi.stubGlobal(
      'fetch',
      vi.fn(async () =>
        okJson({
          generated_at: '2026-12-14T12:00:00Z',
          org_score: 74,
          org_grade: 'C',
          trends: [
            { date: '2026-12-01', avg_hygiene_score: 80, unique_cves: 10, eol_processes: 2, eol_hosts: 1, kev_count: 2 },
            { date: '2026-12-14', avg_hygiene_score: 74, unique_cves: 12, eol_processes: 3, eol_hosts: 1, kev_count: 1 },
          ],
          teams: [],
          dx_catalog_preview: [{ identifier: 'svc-1' }],
        })
      )
    );

    render(<ScorecardsPage />);
    await waitFor(() => {
      expect(screen.getByText('74/100')).toBeInTheDocument();
    });
    expect(screen.getByText(/No engineering teams found in your current RBAC scope/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Preview DX Payload' }));
    expect(screen.getByText(/dx\.catalog\.v1/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Copy DX JSON/i }));
    expect(screen.getByText('Copied JSON')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Download JSON/i }));
    expect(clickSpy).toHaveBeenCalledTimes(1);

    // Error state in fresh render
    vi.stubGlobal('fetch', vi.fn(async () => new Response('score err', { status: 500 })));
    const { unmount } = render(<ScorecardsPage />);
    await waitFor(() => {
      expect(screen.getByText(/Failed to load scorecards/i)).toBeInTheDocument();
    });
    unmount();

    // Insufficient trend points (< 2)
    vi.stubGlobal(
      'fetch',
      vi.fn(async () =>
        okJson({
          generated_at: '2026-12-14T12:00:00Z',
          org_score: 90,
          org_grade: 'A',
          trends: [{ date: '2026-12-14', avg_hygiene_score: 90, unique_cves: 1, eol_processes: 0, eol_hosts: 0, kev_count: 0 }],
          teams: [],
          dx_catalog_preview: [],
        })
      )
    );
    render(<ScorecardsPage />);
    await waitFor(() => {
      expect(screen.getByText(/Trend chart populates automatically after 2\+ daily snapshots/i)).toBeInTheDocument();
    });
  });
});

describe('AppsPage, RuntimesPage, LegacyRadarPage, ChangesPage & ComponentsPage edge states', () => {
  it('filters AppsPage by search and env and renders empty state', () => {
    const onSelectApp = vi.fn();
    const apps: AppSummary[] = [
      {
        id: 'a1',
        name: 'checkout',
        environment: 'prod',
        team: 'commerce',
        owner: 'bob',
        business_unit: 'Retail',
        criticality: 'tier-1',
        tags: {},
        last_seen_at: '2026-12-14T00:00:00Z',
        host_count: 2,
        process_count: 4,
        component_count: 20,
        runtimes: ['nodejs 20'],
        platforms: ['kubernetes'],
        vuln_counts: { CRITICAL: 1 },
        has_eol: true,
        has_shadow: true,
        oldest_artifact_days: 400,
      },
      {
        id: 'a2',
        name: 'sandbox',
        environment: 'dev',
        team: '',
        owner: '',
        business_unit: '',
        criticality: '',
        tags: {},
        last_seen_at: '2026-12-14T00:00:00Z',
        host_count: 1,
        process_count: 1,
        component_count: 0,
        runtimes: [],
        platforms: [],
        vuln_counts: {},
      },
    ];

    render(<AppsPage apps={apps} onSelectApp={onSelectApp} />);
    expect(screen.getByText('none detected')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'dev' }));
    expect(screen.queryByText('checkout')).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /All \(2\)/i }));

    const input = screen.getByPlaceholderText(/Filter by app name/i);
    fireEvent.change(input, { target: { value: 'commerce' } });
    expect(screen.getByText('checkout')).toBeInTheDocument();
    fireEvent.change(input, { target: { value: 'nonexistent-xyz' } });
    expect(screen.getByText(/No matching applications found/i)).toBeInTheDocument();
  });

  it('filters RuntimesPage and handles empty rows', () => {
    const onSelectApp = vi.fn();
    const rows: RuntimeMatrixRow[] = [
      {
        runtime: 'go',
        runtime_version: '1.24.0',
        instance_count: 1,
        app_count: 1,
        host_count: 1,
        apps: ['a', 'b', 'c', 'd', 'e'],
        processes: [
          {
            id: 1,
            app_id: 'edge::prod',
            app_name: 'edge-gw',
            environment: 'prod',
            host_id: 'h1',
            hostname: 'edge-1',
            platform: 'kubernetes',
            os_name: 'Alpine',
            pid: 1,
            user: 'app',
            name: 'edge',
            exe: '/app/edge',
            cmdline: '/app/edge',
            cwd: '/app',
            served_dir: '',
            entrypoint: '',
            runtime: 'go',
            runtime_version: '1.24.0',
            runtime_detail: '',
            framework: '',
            listening_ports: [],
            memory_rss_mb: 32,
            last_seen_at: '2026-12-14T00:00:00Z',
          },
        ],
      },
    ];

    render(<RuntimesPage rows={rows} onSelectApp={onSelectApp} />);
    expect(screen.getByText('+1 more')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'go' }));
    fireEvent.click(screen.getByText('go 1.24.0'));
    fireEvent.click(screen.getByRole('button', { name: 'edge-gw' }));
    expect(onSelectApp).toHaveBeenCalledWith('edge::prod');

    const { rerender } = render(<RuntimesPage rows={[]} onSelectApp={onSelectApp} />);
    expect(screen.getByText(/No live runtimes discovered yet/i)).toBeInTheDocument();
    rerender(<RuntimesPage rows={rows} onSelectApp={onSelectApp} />);
  });

  it('toggles LegacyRadarPage summary cards and renders all lifecycle states', () => {
    const onSelectApp = vi.fn();
    const items: ProcessView[] = [
      {
        id: 1,
        app_id: 'app-approaching::prod',
        app_name: 'app-approaching',
        environment: 'prod',
        host_id: 'h1',
        hostname: 'vm-1',
        platform: 'vmware',
        os_name: 'RHEL 8',
        pid: 10,
        user: 'app',
        name: 'node',
        exe: '/usr/bin/node',
        cmdline: 'node index.js',
        cwd: '/srv/a',
        served_dir: '/srv/a',
        entrypoint: 'index.js',
        runtime: 'nodejs',
        runtime_version: '18.20',
        runtime_detail: '',
        framework: '',
        listening_ports: [],
        memory_rss_mb: 128,
        eol_status: 'approaching',
        eol_date: '2026-04-30',
        latest_cycle: '22 LTS',
        artifact_age_days: 500,
        last_seen_at: '2026-12-14T00:00:00Z',
      },
      {
        id: 2,
        app_id: 'app-shadow::prod',
        app_name: 'app-shadow',
        environment: 'prod',
        host_id: 'h2',
        hostname: 'vm-2',
        platform: 'vmware',
        os_name: 'Ubuntu 24.04',
        pid: 20,
        user: 'app',
        name: 'python',
        exe: '/usr/bin/python3',
        cmdline: 'python3 app.py',
        cwd: '',
        served_dir: '',
        entrypoint: 'app.py',
        runtime: 'python',
        runtime_version: '3.12',
        runtime_detail: '',
        framework: '',
        listening_ports: [],
        memory_rss_mb: 64,
        eol_status: 'supported',
        is_unmapped: true,
        last_seen_at: '2026-12-14T00:00:00Z',
      },
    ];

    render(<LegacyRadarPage items={items} onSelectApp={onSelectApp} />);
    expect(screen.getByText(/Reaches EOL 2026-04-30/i)).toBeInTheDocument();
    expect(screen.getByText(/Runtime supported/i)).toBeInTheDocument();

    // Toggle EOL mode (empty)
    fireEvent.click(screen.getByText('End-of-Life Workloads'));
    expect(screen.getByText(/No workloads match this legacy \/ EOL filter/i)).toBeInTheDocument();
    // Toggle stale card
    fireEvent.click(screen.getByText(/Deployed >1 Year Ago/i));
    expect(screen.getByText('app-approaching')).toBeInTheDocument();
    // Toggle shadow card & click app
    fireEvent.click(screen.getByRole('button', { name: /Shadow \/ Unmapped \(1\)/i }));
    fireEvent.click(screen.getByRole('button', { name: /app-shadow/i }));
    expect(onSelectApp).toHaveBeenCalledWith('app-shadow::prod');
  });

  it('ChangesPage filters by event type and renders empty state', () => {
    const onSelectApp = vi.fn();
    render(
      <ChangesPage
        events={[
          {
            id: 1,
            occurred_at: '2026-12-14T12:00:00Z',
            app_id: 'pay::prod',
            app_name: 'pay',
            host_id: 'h1',
            hostname: 'pay-01',
            event_type: 'runtime_changed',
            severity: 'info',
            summary: 'Upgraded OpenJDK 17 -> 21',
            details: 'Rollout completed',
          },
          {
            id: 2,
            occurred_at: '2026-12-14T12:10:00Z',
            app_id: 'erp::prod',
            app_name: 'erp',
            host_id: 'h2',
            hostname: 'erp-01',
            event_type: 'shadow_detected',
            severity: 'critical',
            summary: 'Shadow Tomcat discovered',
            details: 'PID 4122',
          },
        ]}
        onSelectApp={onSelectApp}
      />
    );
    fireEvent.click(screen.getByRole('button', { name: 'pay' }));
    expect(onSelectApp).toHaveBeenCalledWith('pay::prod');

    fireEvent.click(screen.getByRole('button', { name: 'TLS Certs' }));
    expect(screen.getByText(/No drift events recorded for this filter yet/i)).toBeInTheDocument();
  });

  it('ComponentsPage searches, filters by ecosystem, and handles empty & error states', async () => {
    const onSelectApp = vi.fn();
    const listMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('q=boom')) return new Response('db busy', { status: 503 });
      if (url.includes('ecosystem=npm')) return okJson([]);
      return okJson([
        {
          id: 1,
          app_id: 'pay::prod',
          app_name: 'pay',
          environment: 'prod',
          host_id: 'h1',
          hostname: 'pay-1',
          type: 'library',
          name: 'log4j-core',
          version: '2.14.1',
          purl: 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1',
          ecosystem: 'Maven',
          source_dir: '/srv/pay',
          scanner: 'syft',
          license: 'Apache-2.0',
          license_risk: 'low',
          loaded_in_memory: true,
          vuln_count: 1,
          max_severity: 'CRITICAL',
        },
      ]);
    });
    vi.stubGlobal('fetch', listMock);

    render(<ComponentsPage onSelectApp={onSelectApp} />);
    await waitFor(() => {
      expect(screen.getByText('log4j-core')).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: 'pay' }));
    expect(onSelectApp).toHaveBeenCalledWith('pay::prod');

    fireEvent.change(screen.getByRole('combobox'), { target: { value: 'npm' } });
    await waitFor(() => {
      expect(screen.getByText(/No matching components found/i)).toBeInTheDocument();
    });

    fireEvent.change(screen.getByPlaceholderText(/Search any library/i), { target: { value: 'boom' } });
    await waitFor(() => {
      expect(screen.getByText(/Failed to search SBOM components/i)).toBeInTheDocument();
    });
  });
});

describe('App.tsx — SSO Gate, Authenticated Logout, API Error & Sync Warning/Error', () => {
  it('renders Enterprise OIDC SSO login gate when sso_enabled is true and unauthenticated', async () => {
    window.history.replaceState({}, '', '/app');
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        if (String(input).includes('/api/v1/auth/me')) {
          return okJson({
            sso_enabled: true,
            authenticated: false,
            provider: 'okta',
            login_url: '/auth/oidc/login',
          });
        }
        return okJson({});
      })
    );

    render(<App />);
    await waitFor(() => {
      expect(screen.getByText(/Okta SSO Required/i)).toBeInTheDocument();
    });
    expect(screen.getByRole('link', { name: /Sign in with Okta/i })).toHaveAttribute('href', '/auth/oidc/login');
  });

  it('renders authenticated Karon Cloud user card, logout flow, CVE sync warning/error, and API error banner', async () => {
    window.history.replaceState({}, '', '/app');
    let syncMode: 'warn' | 'err' = 'warn';
    let loggedOut = false;

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url.includes('/auth/logout') && init?.method === 'POST') {
          loggedOut = true;
          return okJson({ ok: true });
        }
        if (url.includes('/api/v1/auth/me')) {
          if (loggedOut) {
            return okJson({ sso_enabled: true, authenticated: false, provider: 'karon-cloud' });
          }
          return okJson({
            sso_enabled: true,
            authenticated: true,
            provider: 'karon-cloud',
            tenant_id: 'ws-acme-01',
            role: 'admin',
            can_admin: true,
            can_write_vex: true,
            user: { name: 'Jane Doe', email: 'jane@acme.io' },
          });
        }
        if (url.includes('/api/v1/vulnerabilities/sync') && init?.method === 'POST') {
          if (syncMode === 'warn') {
            return okJson({ matched: 0, warning: 'OSV.dev offline mode' });
          }
          return new Response(JSON.stringify({ error: 'Rate limit exceeded' }), { status: 429 });
        }
        if (url.includes('/api/v1/overview')) {
          return okJson({
            server_version: '2.0.1',
            total_apps: 0,
            total_hosts: 0,
            total_processes: 0,
            total_components: 0,
            total_vuln_instances: 0,
            unique_cves: 0,
            severity_counts: {},
            runtime_breakdown: [],
            os_breakdown: [],
            platform_breakdown: [],
            env_breakdown: [],
            top_vulnerable_apps: [],
          });
        }
        if (url.includes('/api/v1/vulnerabilities/status')) {
          return okJson({ syncing: false, grype_available: true, osv_enabled: true, last_match_count: 0 });
        }
        return okJson([]);
      })
    );

    render(<App />);
    await waitFor(() => {
      expect(screen.getByText('WS: ws-acme-01')).toBeInTheDocument();
      expect(screen.getByText('Jane Doe')).toBeInTheDocument();
    });

    // Trigger CVE sync with warning
    fireEvent.click(screen.getByRole('button', { name: 'Sync CVEs' }));
    await waitFor(() => {
      expect(screen.getByText(/Sync finished with note: OSV\.dev offline mode/i)).toBeInTheDocument();
    });

    // Trigger CVE sync with error
    syncMode = 'err';
    fireEvent.click(screen.getByRole('button', { name: 'Sync CVEs' }));
    await waitFor(() => {
      expect(screen.getByText(/Sync error:.*Rate limit exceeded/i)).toBeInTheDocument();
    });

    // Sign out -> transitions cleanly to Karon Cloud SSO gate
    fireEvent.click(screen.getByTitle('Sign out'));
    await waitFor(() => {
      expect(screen.getByText(/Karon Cloud SSO Required/i)).toBeInTheDocument();
    });
  });

  it('displays API unreachable banner when initial overview fetch fails', async () => {
    window.history.replaceState({}, '', '/app');
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        if (String(input).includes('/api/v1/auth/me')) {
          return okJson({ sso_enabled: false, authenticated: true });
        }
        return new Response('backend unavailable', { status: 503 });
      })
    );

    render(<App />);
    await waitFor(() => {
      expect(screen.getByText(/Could not reach karon-server API/i)).toBeInTheDocument();
    });
  });
});
