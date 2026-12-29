import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import * as fc from 'fast-check';
import { ErrorBoundary } from '../components/ErrorBoundary';
import {
  AgeBadge,
  CertStatusBadge,
  EnvBadge,
  EOLBadge,
  EPSSBadge,
  formatArtifactAge,
  GradeBadge,
  KEVBadge,
  LicenseRiskBadge,
  PlatformBadge,
  ReachabilityBadge,
  RuntimeBadge,
  SeverityBadge,
  ShadowBadge,
  VulnCountPills,
} from '../components/Badges';
import { OnboardModal } from '../components/OnboardModal';
import { CommandPalette } from '../components/CommandPalette';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('ErrorBoundary', () => {
  it('catches child render errors, shows message, and invokes onReset when returning to overview', () => {
    const consoleSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const onReset = vi.fn();

    let shouldThrow = true;
    function Bomb() {
      if (shouldThrow) {
        throw new Error('Boom rendering telemetry');
      }
      return <div>Recovered View</div>;
    }

    render(
      <ErrorBoundary onReset={onReset}>
        <Bomb />
      </ErrorBoundary>
    );

    expect(screen.getByText('Something went wrong rendering this view')).toBeInTheDocument();
    expect(screen.getByText('Boom rendering telemetry')).toBeInTheDocument();

    shouldThrow = false;
    fireEvent.click(screen.getByRole('button', { name: /Return to Overview/i }));
    expect(onReset).toHaveBeenCalledTimes(1);
    expect(screen.getByText('Recovered View')).toBeInTheDocument();
    consoleSpy.mockRestore();
  });
});

describe('Badges — full variant & null-safe coverage', () => {
  it('renders all SeverityBadge, EnvBadge, PlatformBadge, and RuntimeBadge variants cleanly', () => {
    const severities = ['CRITICAL', 'HIGH', 'MODERATE', 'MEDIUM', 'LOW', 'UNKNOWN', ''];
    const envs = ['prod', 'production', 'staging', 'uat', 'dev', ''];
    const platforms = [
      'kubernetes',
      'vmware',
      'vmware-esxi',
      'vcenter',
      'aws',
      'aws-lambda',
      'gcp',
      'gcp-serverless',
      'azure',
      'azure-functions',
      'docker',
      'ibm-z',
      'aix',
      'bare-metal',
      'custom',
      '',
    ];
    const runtimes = [
      'java 21',
      'kotlin 1.9',
      'scala 3',
      'nodejs 20',
      'bun 1.1',
      'deno 2.0',
      'python 3.12',
      'go 1.24',
      'rust 1.80',
      'cpp 20',
      'c',
      'c 11',
      'dotnet 8',
      'php 8.3',
      'ruby 3.3',
      'swift 6',
      'elixir 1.17',
      'erlang 27',
      'nginx 1.25',
      'envoy 1.30',
      'haproxy 2.9',
      'traefik 3.0',
      'kong 3.6',
      'caddy 2.8',
      'apache 2.4',
      'kafka 3.7',
      'rabbitmq 3.13',
      'activemq 5.18',
      'nats 2.10',
      'redpanda 24',
      'pulsar 3.2',
      'zookeeper 3.9',
      'postgres 16',
      'mysql 8',
      'mariadb 11',
      'mongodb 7',
      'redis 7',
      'valkey 8',
      'elasticsearch 8',
      'opensearch 2',
      'cassandra 5',
      'clickhouse 24',
      'memcached 1.6',
      'etcd 3.5',
      'vault 1.16',
      'consul 1.18',
      'keycloak 24',
      'jenkins 2.4',
      'spark 3.5',
      'flink 1.19',
      'grafana 11',
      'prometheus 2.5',
      'ollama 0.3',
      'vllm 0.5',
      'triton 24',
      'tgi 2',
      'llama-cpp',
      'litellm',
      'qdrant 1.10',
      'milvus 2.4',
      'weaviate 1.25',
      'chromadb 0.5',
      'kubernetes 1.30',
      'cics 6.1',
      'cobol 6.4',
      'db2 13',
      'ibm-mq 9.3',
      'ims 15',
      'zowe 2.16',
      'esxi 8.0',
      'vcenter 8.0',
      '',
    ];

    render(
      <div>
        {severities.map((s, i) => (
          <SeverityBadge key={`sev-${i}`} severity={s} score={i === 0 ? 9.8 : 0} />
        ))}
        {envs.map((e, i) => (
          <EnvBadge key={`env-${i}`} env={e} />
        ))}
        {platforms.map((p, i) => (
          <PlatformBadge key={`plat-${i}`} platform={p} />
        ))}
        {runtimes.map((r, i) => (
          <RuntimeBadge key={`rt-${i}`} label={r} />
        ))}
      </div>
    );

    expect(screen.getByText('9.8')).toBeInTheDocument();
    expect(screen.getAllByText('unknown').length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText('cobol 6.4')).toBeInTheDocument();
    expect(screen.getByText('ollama 0.3')).toBeInTheDocument();
  });

  it('renders VulnCountPills, EOLBadge, AgeBadge, EPSSBadge, ReachabilityBadge, CertStatusBadge, LicenseRiskBadge, GradeBadge, ShadowBadge, and KEVBadge', () => {
    expect(formatArtifactAge(undefined)).toBe('');
    expect(formatArtifactAge(0)).toBe('');
    expect(formatArtifactAge(12)).toBe('12d ago');
    expect(formatArtifactAge(90)).toBe('3 mo ago');
    expect(formatArtifactAge(730)).toBe('2.0 yrs ago');

    render(
      <div>
        <VulnCountPills counts={{ CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 }} />
        <VulnCountPills counts={{ CRITICAL: 2, HIGH: 3, MEDIUM: 4, LOW: 5 }} />
        <VulnCountPills counts={null} />
        <EOLBadge status="unknown" />
        <EOLBadge status="eol" date="2023-06-30" />
        <EOLBadge status="eol" />
        <EOLBadge status="approaching" date="2027-01-01" />
        <EOLBadge status="approaching" />
        <EOLBadge status="supported" date="2029-12-31" />
        <EOLBadge status="supported" />
        <AgeBadge days={0} />
        <AgeBadge days={15} />
        <AgeBadge days={400} />
        <AgeBadge days={900} />
        <ShadowBadge />
        <KEVBadge />
        <EPSSBadge score={0} />
        <EPSSBadge score={0.0234} />
        <EPSSBadge score={0.25} />
        <EPSSBadge score={0.87} />
        <ReachabilityBadge />
        <ReachabilityBadge reachability="internet-exposed" />
        <ReachabilityBadge reachability="network" />
        <ReachabilityBadge reachability="local" />
        <CertStatusBadge status="expired" days={-12} />
        <CertStatusBadge status="expired" />
        <CertStatusBadge status="expiring_soon" days={7} />
        <CertStatusBadge status="warning" days={25} />
        <CertStatusBadge status="valid" days={180} />
        <CertStatusBadge status="valid" />
        <LicenseRiskBadge />
        <LicenseRiskBadge license="AGPL-3.0" risk="high" />
        <LicenseRiskBadge license="LGPL-2.1" risk="medium" />
        <LicenseRiskBadge license="MIT" risk="low" />
        <LicenseRiskBadge license="Custom-1.0" />
        <GradeBadge grade="A" score={95} />
        <GradeBadge grade="B" score={82} />
        <GradeBadge grade="C" score={71} />
        <GradeBadge grade="D" score={55} />
        <GradeBadge grade="F" />
        <GradeBadge grade="" />
      </div>
    );

    expect(screen.getAllByText('Clean')).toHaveLength(2);
    expect(screen.getByText('2C')).toBeInTheDocument();
    expect(screen.getByText('3H')).toBeInTheDocument();
    expect(screen.getByText('4M')).toBeInTheDocument();
    expect(screen.getByText('5L')).toBeInTheDocument();
    expect(screen.getByText('EOL 2023')).toBeInTheDocument();
    expect(screen.getAllByText('EOL Soon')).toHaveLength(2);
    expect(screen.getAllByText('Supported')).toHaveLength(2);
    expect(screen.getByText('EPSS 2.34%')).toBeInTheDocument();
    expect(screen.getByText('EPSS 25.0%')).toBeInTheDocument();
    expect(screen.getByText('EPSS 87.0%')).toBeInTheDocument();
    expect(screen.getByText('Internet-Exposed')).toBeInTheDocument();
    expect(screen.getByText('Network-Exposed')).toBeInTheDocument();
    expect(screen.getByText('Local-Only')).toBeInTheDocument();
    expect(screen.getByText('Cert Expired (12d ago)')).toBeInTheDocument();
    expect(screen.getByText('Expires in 7d')).toBeInTheDocument();
    expect(screen.getByText('Expires in 25d')).toBeInTheDocument();
    expect(screen.getByText('Valid (180d)')).toBeInTheDocument();
    expect(screen.getByText('AGPL-3.0')).toBeInTheDocument();
  });

  it('VulnCountPills never throws across arbitrary null/undefined/partial count maps (property test)', () => {
    fc.assert(
      fc.property(
        fc.option(
          fc.dictionary(fc.constantFrom('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'), fc.integer({ min: -5, max: 99 })),
          { nil: null }
        ),
        (counts) => {
          const { unmount } = render(<VulnCountPills counts={counts} />);
          unmount();
        }
      ),
      { numRuns: 50 }
    );
  });
});

describe('OnboardModal', () => {
  it('renders nothing when closed and supports switching all platforms, metadata edits, dry-run toggle, copy, and Escape', () => {
    const onClose = vi.fn();
    const writeText = vi.fn();
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });

    const { rerender } = render(<OnboardModal open={false} onClose={onClose} />);
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();

    rerender(<OnboardModal open={true} onClose={onClose} />);
    expect(screen.getByRole('dialog', { name: /Connect a Host/i })).toBeInTheDocument();

    // Update inputs
    fireEvent.change(screen.getByLabelText(/Application Name/i), { target: { value: 'billing-core' } });
    fireEvent.change(screen.getByLabelText(/Environment/i), { target: { value: 'staging' } });
    fireEvent.change(screen.getByLabelText(/Owning Team/i), { target: { value: 'finops' } });
    fireEvent.change(screen.getByLabelText(/Karon Server URL/i), { target: { value: 'https://karon.corp:8443' } });

    expect(screen.getByText(/--app="billing-core"/)).toBeInTheDocument();

    // Switch through all platforms in dry-run and non-dry-run modes
    const targetLabels = [
      'Windows Server / IIS',
      'Kubernetes (Helm / DaemonSet)',
      'Docker',
      'AWS Lambda & PaaS',
      'GCP Serverless & PaaS',
      'Azure Functions & PaaS',
      'VMware vCenter / ESXi',
      'IBM AIX 7.2 / 7.3',
      'IBM Z / z/OS & COBOL',
      '1-Click mTLS Enroll',
      'Linux VM / Bare Metal',
    ];
    for (const label of targetLabels) {
      fireEvent.click(screen.getByRole('button', { name: label }));
    }

    // Toggle dry-run off and verify live installer commands for Linux & Windows
    fireEvent.click(screen.getByRole('checkbox'));
    expect(screen.getByText(/https:\/\/karon\.sh\/install\.sh/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Windows Server / IIS' }));
    expect(screen.getByText(/https:\/\/karon\.sh\/install\.ps1/)).toBeInTheDocument();

    // Copy snippet
    fireEvent.click(screen.getByRole('button', { name: /Copy/i }));
    expect(writeText).toHaveBeenCalledTimes(1);
    expect(screen.getByText('Copied')).toBeInTheDocument();

    // Close via Escape
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(onClose).toHaveBeenCalledTimes(1);
  });
});

describe('CommandPalette', () => {
  beforeEach(() => {
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: vi.fn() },
      configurable: true,
    });
  });

  it('handles search hits across categories, incident brief preview/copy, zero matches, and API error', async () => {
    const onClose = vi.fn();
    const onSelectApp = vi.fn();
    const onNavigate = vi.fn();

    let mode: 'hits' | 'empty' | 'error' = 'hits';
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        if (mode === 'error') {
          return new Response('Search backend offline', { status: 503 });
        }
        if (mode === 'empty') {
          return new Response(
            JSON.stringify({
              query: 'none',
              total_hits: 0,
              affected_apps_count: 0,
              exposed_apps_count: 0,
              hits: [],
              incident_brief_markdown: '',
            }),
            { status: 200 }
          );
        }
        return new Response(
          JSON.stringify({
            query: 'log4j',
            total_hits: 5,
            affected_apps_count: 1,
            exposed_apps_count: 1,
            incident_brief_markdown: '# Zero-Day Incident Brief\n- payments-api affected',
            hits: [
              {
                category: 'vulnerability',
                id: 'v1',
                title: 'CVE-2021-44228',
                subtitle: 'Log4j2 RCE',
                severity: 'CRITICAL',
                exposure: 'internet-exposed',
                badge: 'KEV',
              },
              {
                category: 'library',
                id: 'l1',
                title: 'log4j-core@2.14.1',
                subtitle: 'Maven library',
              },
              {
                category: 'certificate',
                id: 'c1',
                title: 'api.example.org',
                subtitle: 'Expires soon',
              },
              {
                category: 'host',
                id: 'h1',
                title: 'prod-node-1',
                subtitle: 'Ubuntu 24.04',
              },
              {
                category: 'application',
                id: 'a1',
                app_id: 'payments-api::prod',
                title: 'payments-api',
                subtitle: 'Core payments',
              },
            ],
          }),
          { status: 200 }
        );
      })
    );

    render(
      <CommandPalette
        open={true}
        onClose={onClose}
        onSelectApp={onSelectApp}
        onNavigate={onNavigate}
      />
    );

    // Click example drill query
    fireEvent.click(screen.getByRole('button', { name: 'log4j' }));

    await waitFor(() => {
      expect(screen.getByText('5 matches')).toBeInTheDocument();
    });

    // Preview & copy brief
    fireEvent.click(screen.getByRole('button', { name: /Preview Brief/i }));
    expect(screen.getByText(/payments-api affected/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Copy Zero-Day Incident Brief/i }));
    expect(screen.getByText('Copied Incident Brief')).toBeInTheDocument();

    // Click category hits to test navigation branches
    fireEvent.click(screen.getByText('CVE-2021-44228'));
    expect(onNavigate).toHaveBeenCalledWith('vulnerabilities');
    fireEvent.click(screen.getByText('log4j-core@2.14.1'));
    expect(onNavigate).toHaveBeenCalledWith('components');
    fireEvent.click(screen.getByText('api.example.org'));
    expect(onNavigate).toHaveBeenCalledWith('compliance');
    fireEvent.click(screen.getByText('prod-node-1'));
    expect(onNavigate).toHaveBeenCalledWith('hosts');
    fireEvent.click(screen.getByText('payments-api'));
    expect(onSelectApp).toHaveBeenCalledWith('payments-api::prod');

    // Clear query
    fireEvent.click(screen.getByRole('button', { name: 'Clear' }));
    expect(screen.getByText(/Quick Zero-Day Drills/i)).toBeInTheDocument();

    // Empty hits branch
    mode = 'empty';
    const input = screen.getByPlaceholderText(/Zero-Day Search/i);
    fireEvent.change(input, { target: { value: 'does-not-exist' } });
    await waitFor(() => {
      expect(screen.getByText(/Zero active production workloads matched/i)).toBeInTheDocument();
    });

    // Error branch
    mode = 'error';
    fireEvent.change(input, { target: { value: 'trigger-error' } });
    await waitFor(() => {
      expect(screen.getByText(/Search error:/i)).toBeInTheDocument();
    });

    // Escape key closes palette
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(onClose).toHaveBeenCalled();
  });
});
