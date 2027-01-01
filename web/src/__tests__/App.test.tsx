import { describe, it, expect, vi, beforeEach } from 'vitest';
import { act, render, screen, fireEvent, waitFor } from '@testing-library/react';
import App from '../App';
import { parseRoute } from '../lib';

const mockOverview = {
  total_apps: 2,
  total_hosts: 2,
  total_processes: 2,
  total_components: 12,
  total_vuln_instances: 1,
  unique_cves: 1,
  severity_counts: { CRITICAL: 1, HIGH: 0, MEDIUM: 0, LOW: 0 },
  runtime_breakdown: [{ label: 'kotlin 17.0.9', count: 1 }, { label: 'nodejs 20.11.0', count: 1 }],
  os_breakdown: [{ label: 'Ubuntu 22.04', count: 2 }],
  platform_breakdown: [{ label: 'kubernetes', count: 2 }],
  env_breakdown: [{ label: 'prod', count: 2 }],
  top_vulnerable_apps: [
    {
      id: 'payments-api::prod',
      name: 'payments-api',
      environment: 'prod',
      team: 'core-payments',
      owner: 'alice@org.io',
      business_unit: 'Retail Banking',
      criticality: 'tier-1',
      tags: {},
      last_seen_at: '2026-12-14T12:00:00Z',
      host_count: 1,
      process_count: 1,
      component_count: 6,
      runtimes: ['kotlin 17.0.9'],
      platforms: ['kubernetes'],
      vuln_counts: { CRITICAL: 1, HIGH: 0, MEDIUM: 0, LOW: 0 },
    },
  ],
};

const mockRuntimes = [
  {
    runtime: 'kotlin',
    runtime_version: '17.0.9',
    instance_count: 1,
    app_count: 1,
    host_count: 1,
    apps: ['payments-api (prod)'],
    processes: [
      {
        id: 1,
        app_id: 'payments-api::prod',
        app_name: 'payments-api',
        environment: 'prod',
        host_id: 'pod-1',
        hostname: 'payments-pod-1',
        platform: 'kubernetes',
        os_name: 'Ubuntu 22.04',
        pid: 18,
        user: 'app',
        name: 'java',
        exe: '/opt/jdk/bin/java',
        cmdline: 'java -jar /srv/payments/app.jar',
        cwd: '/srv/payments',
        served_dir: '/srv/payments',
        entrypoint: 'app.jar',
        runtime: 'kotlin',
        runtime_version: '17.0.9',
        runtime_detail: 'Kotlin 1.9.22 on OpenJDK 17.0.9',
        framework: 'Spring Boot 3.1.4',
        listening_ports: [8080],
        memory_rss_mb: 512,
        last_seen_at: '2026-12-14T12:00:00Z',
      },
    ],
  },
];

const mockVulns = [
  {
    id: 'CVE-2021-44228',
    aliases: ['GHSA-jfh8-c2jp-5v3q'],
    severity: 'CRITICAL',
    cvss_score: 10.0,
    summary: 'Apache Log4j2 JNDI RCE',
    details: 'Remote code execution via JNDI lookup.',
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2021-44228'],
    published_at: '2021-12-10T10:15:00Z',
    source: 'osv.dev',
    affected_apps: 1,
    affected_hosts: 1,
    blast_radius: [
      {
        app_id: 'payments-api::prod',
        app_name: 'payments-api',
        environment: 'prod',
        team: 'core-payments',
        host_id: 'pod-1',
        hostname: 'payments-pod-1',
        platform: 'kubernetes',
        package_name: 'org.apache.logging.log4j:log4j-core',
        installed_version: '2.14.1',
        fixed_version: '2.17.1',
        ecosystem: 'Maven',
        source_dir: '/srv/payments',
        purl: 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1',
      },
    ],
  },
];

const mockLegacy = [
  {
    id: 99,
    app_id: 'warehouse-erp-legacy::prod',
    app_name: 'warehouse-erp-legacy',
    environment: 'prod',
    team: 'supply-chain',
    business_unit: 'Operations & Logistics',
    host_id: 'vm-1',
    hostname: 'dc2-vmw-erp01',
    platform: 'vmware',
    os_name: 'Red Hat Enterprise Linux 7.9',
    pid: 4122,
    user: 'erpsvc',
    name: 'java',
    exe: '/usr/lib/jvm/java-1.8.0/bin/java',
    cmdline: 'java -Dcatalina.base=/opt/tomcat-erp',
    cwd: '/opt/tomcat-erp',
    served_dir: '/opt/tomcat-erp/webapps',
    entrypoint: 'Bootstrap',
    runtime: 'java',
    runtime_version: '1.8.0_372',
    runtime_detail: 'OpenJDK 1.8.0_372',
    framework: 'Apache Tomcat',
    listening_ports: [8443],
    memory_rss_mb: 6410,
    artifact_age_days: 1570,
    is_unmapped: true,
    eol_status: 'eol',
    eol_date: '2022-03-31',
    latest_cycle: '21 LTS',
    os_eol_status: 'eol',
    os_eol_date: '2024-06-30',
    os_latest_cycle: '9',
    last_seen_at: '2026-12-14T12:00:00Z',
  },
];

beforeEach(() => {
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      const ok = (data: unknown) =>
        new Response(JSON.stringify(data), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      if (url.includes('/api/v1/auth/me'))
        return ok({ sso_enabled: false, demo_mode: true, authenticated: true });
      if (url.includes('/api/v1/changes')) return ok([]);
      if (url.includes('/api/v1/overview')) return ok(mockOverview);
      if (url.includes('/api/v1/apps/'))
        return ok({
          app: mockOverview.top_vulnerable_apps[0],
          hosts: null,
          processes: [],
          components: null,
          vulnerabilities: null,
        });
      if (url.includes('/api/v1/apps')) return ok(mockOverview.top_vulnerable_apps);
      if (url.includes('/api/v1/runtimes')) return ok(mockRuntimes);
      if (url.includes('/api/v1/legacy')) return ok(mockLegacy);
      if (url.includes('/api/v1/hosts')) return ok([]);
      if (url.includes('/api/v1/vulnerabilities/status'))
        return ok({ syncing: false, grype_available: false, osv_enabled: true, last_match_count: 1 });
      if (url.includes('/api/v1/vulnerabilities')) return ok(mockVulns);
      if (url.includes('/api/v1/components')) return ok([]);
      return ok({});
    })
  );
});

describe('Karon Landing Page & Landscape Dashboard', () => {
  it('renders the landing page at / and launches the interactive demo into /app', async () => {
    window.history.pushState({}, '', '/');
    render(<App />);
    await waitFor(() => {
      expect(screen.getByText(/Live Demo Active/i)).toBeInTheDocument();
    });
    expect(screen.getByText(/actually running/i)).toBeInTheDocument();

    fireEvent.click(screen.getByText('Launch Interactive Demo'));
    await waitFor(() => {
      expect(screen.getByText('Highest-Risk Applications')).toBeInTheDocument();
      expect(window.location.pathname).toBe('/app');
    });
  });

  it('renders landscape overview KPIs and highest-risk apps at /app', async () => {
    window.history.pushState({}, '', '/app');
    render(<App />);
    await waitFor(() => {
      expect(screen.getByText('payments-api')).toBeInTheDocument();
    });
    expect(screen.getByText('Highest-Risk Applications')).toBeInTheDocument();
    expect(screen.getByText('Live Runtime Versions')).toBeInTheDocument();
  });

  it('expands runtime matrix rows to reveal served folders', async () => {
    window.history.pushState({}, '', '/app');
    render(<App />);
    await waitFor(() => screen.getByText('payments-api'));

    fireEvent.click(screen.getAllByText('Runtimes & Folders')[0]);
    await waitFor(() => screen.getByText('kotlin 17.0.9'));

    fireEvent.click(screen.getByText('kotlin 17.0.9'));
    await waitFor(() => {
      expect(screen.getByText('/srv/payments')).toBeInTheDocument();
      expect(screen.getByText('Spring Boot 3.1.4')).toBeInTheDocument();
    });
  });

  it('expands CVEs to show org blast radius and fixed version', async () => {
    window.history.pushState({}, '', '/app');
    render(<App />);
    await waitFor(() => screen.getByText('payments-api'));

    fireEvent.click(screen.getAllByText('Vulnerabilities (CVEs)')[0]);
    await waitFor(() => screen.getByText('CVE-2021-44228'));

    fireEvent.click(screen.getByText('CVE-2021-44228'));
    await waitFor(() => {
      expect(screen.getByText('2.17.1')).toBeInTheDocument();
      expect(screen.getByText('/srv/payments')).toBeInTheDocument();
    });
  });

  it('displays EOL, deployed age, and shadow workloads in Legacy & EOL Radar', async () => {
    window.history.pushState({}, '', '/app');
    render(<App />);
    await waitFor(() => screen.getByText('payments-api'));

    fireEvent.click(screen.getAllByText('Legacy & EOL Radar')[0]);
    await waitFor(() => {
      expect(screen.getByText('warehouse-erp-legacy')).toBeInTheDocument();
      expect(screen.getByText(/Deployed 4.3 yrs ago/i)).toBeInTheDocument();
      expect(screen.getAllByText('Shadow / Unmapped').length).toBeGreaterThanOrEqual(2);
      expect(screen.getByText(/upgrade to 21 LTS/i)).toBeInTheDocument();
    });
  });

  it('renders applications grouped by business domain in Org Topology Map', async () => {
    window.history.pushState({}, '', '/app');
    render(<App />);
    await waitFor(() => screen.getByText('payments-api'));

    fireEvent.click(screen.getAllByText('Org Topology Map')[0]);
    await waitFor(() => {
      expect(screen.getByText('Retail Banking')).toBeInTheDocument();
      expect(screen.getByText('payments-api')).toBeInTheDocument();
    });
  });

  it('opens AppDetailPage safely even when vulnerabilities/hosts/components are null', async () => {
    window.history.pushState({}, '', '/app');
    render(<App />);
    await waitFor(() => screen.getByText('payments-api'));

    fireEvent.click(screen.getByText('payments-api'));
    await waitFor(() => {
      expect(screen.getByText('Application Deep Dive')).toBeInTheDocument();
      expect(screen.getByText('Vulnerabilities (0)')).toBeInTheDocument();
      expect(screen.getByText('Hosts & OS (0)')).toBeInTheDocument();
    });
  });

  it('defaults root / directly to the Live Console on demo.karon.sh while keeping home page on karon.sh / localhost', () => {
    expect(parseRoute('/', 'demo.karon.sh')).toEqual({ kind: 'app' });
    expect(parseRoute('/', 'karon-demo.onrender.com')).toEqual({ kind: 'app' });
    expect(parseRoute('/app', 'demo.karon.sh')).toEqual({ kind: 'app' });
    expect(parseRoute('/', 'karon.sh')).toEqual({ kind: 'home' });
    expect(parseRoute('/', 'localhost')).toEqual({ kind: 'home' });
    expect(parseRoute('/platform', 'karon.sh')).toEqual({ kind: 'platform' });
    expect(parseRoute('/insights', 'karon.sh')).toEqual({ kind: 'insights' });
    expect(parseRoute('/insights/in-memory-reachability', 'karon.sh')).toEqual({
      kind: 'insights',
      slug: 'in-memory-reachability',
    });
  });

  it('navigates between landing showcase, /platform architecture, and /insights articles', async () => {
    window.history.pushState({}, '', '/');
    render(<App />);
    await waitFor(() => {
      expect(screen.getByText(/actually running in production/i)).toBeInTheDocument();
    });

    // Switch live showcase tab on landing page
    fireEvent.click(screen.getByRole('button', { name: 'Attack Paths' }));
    expect(screen.getByText(/Passive TCP socket correlation/i)).toBeInTheDocument();

    // Verify v2.4/v2.5/v2.6 proof points, videos, Hashnode deep dives, and live registries on LandingPage
    expect(screen.getByRole('link', { name: /EO 14412 Post-Quantum Cryptography Runtime Triage/i })).toHaveAttribute(
      'href',
      'https://youtu.be/-bDLbo8KsNE'
    );
    expect(screen.getByRole('link', { name: /Official Grafana Labs Dashboard #26317/i })).toHaveAttribute(
      'href',
      'https://youtu.be/WPMxWlPf52k'
    );
    expect(screen.getByRole('link', { name: /Artifact Hub Helm Chart/i })).toHaveAttribute(
      'href',
      'https://artifacthub.io/packages/helm/karon/karon'
    );
    expect(screen.getByRole('link', { name: /^Grafana Dashboard #26317$/i })).toHaveAttribute(
      'href',
      'https://grafana.com/grafana/dashboards/26317'
    );
    expect(screen.getByRole('link', { name: /Auditing production for the Dec 30 NSA, CISA, and NIST/i })).toHaveAttribute(
      'href',
      'https://karon.hashnode.dev/auditing-production-for-the-dec-30-nsa-cisa-nist-post-quantum-advisory-eo-14412'
    );
    expect(screen.getByRole('link', { name: /Self-confining a zero-CGO Go security agent with Linux Landlock LSM/i })).toHaveAttribute(
      'href',
      'https://karon.hashnode.dev/self-confining-a-zero-cgo-go-security-agent-with-linux-landlock-lsm'
    );

    // Open Platform & Architecture page via Landing CTA and verify v2.2.0 architecture showcase + v2.4/v2.5/v2.6 proof points
    fireEvent.click(screen.getByRole('button', { name: 'Explore Architecture Diagram' }));
    await waitFor(() => {
      expect(screen.getByText('Architecture and technical specifications.')).toBeInTheDocument();
      expect(window.location.pathname).toBe('/platform');
    });
    expect(screen.getByText('System Architecture & Trust Boundaries')).toBeInTheDocument();
    const archImg = screen.getByAltText(
      'Karon v2.2.0 Runtime Architecture: Discovery, Ingestion, Enrichment & Trust Boundaries'
    );
    expect(archImg).toHaveAttribute('src', '/architecture/karon-runtime-architecture.dark.svg');
    expect(screen.getByRole('link', { name: /Open Interactive Diagram/i })).toHaveAttribute(
      'href',
      '/architecture/karon-runtime-architecture.html'
    );
    expect(screen.getByRole('link', { name: /Download Dark SVG/i })).toHaveAttribute(
      'href',
      '/architecture/karon-runtime-architecture.dark.svg'
    );
    expect(screen.getByRole('link', { name: /Light SVG/i })).toHaveAttribute(
      'href',
      '/architecture/karon-runtime-architecture.light.svg'
    );
    expect(screen.getAllByText(/60\.6 µs/i).length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText(/POST \/api\/v1\/otel\/metrics/i).length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText(/X25519MLKEM768/i).length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText(/usg-pqc-eo14412/i).length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText(/--landlock=auto\|strict/i).length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText(/AllThreadsSyscall/i).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByRole('link', { name: /View on Artifact Hub/i })).toHaveAttribute(
      'href',
      'https://artifacthub.io/packages/helm/karon/karon'
    );
    expect(screen.getByRole('link', { name: /Grafana #26317/i })).toHaveAttribute(
      'href',
      'https://grafana.com/grafana/dashboards/26317'
    );
    expect(screen.getByRole('link', { name: /Watch live EO 14412 proof \(1:10\)/i })).toHaveAttribute(
      'href',
      'https://youtu.be/-bDLbo8KsNE'
    );
    expect(screen.getByRole('link', { name: /Read Landlock LSM deep dive on Hashnode/i })).toHaveAttribute(
      'href',
      'https://karon.hashnode.dev/self-confining-a-zero-cgo-go-security-agent-with-linux-landlock-lsm'
    );

    // Open Pricing and confirm v2.2.0 capabilities are included across tiers without changing pricing
    fireEvent.click(screen.getAllByRole('button', { name: 'Pricing' })[0]);
    await waitFor(() => {
      expect(screen.getAllByText(/10k-Host Materialized Rollups & PgBouncer HA/i).length).toBeGreaterThanOrEqual(2);
      expect(screen.getAllByText(/OpenTelemetry RPS Attack-Path Correlation \(OTLP\/HTTP\)/i).length).toBeGreaterThanOrEqual(2);
      expect(screen.getByText('$49')).toBeInTheDocument();
    });

    // Open Insights index and drill into an engineering article
    fireEvent.click(screen.getAllByRole('button', { name: 'Insights' })[0]);
    await waitFor(() => {
      expect(screen.getByText('Deep dives, field reports, and architecture notes.')).toBeInTheDocument();
      expect(window.location.pathname).toBe('/insights');
    });

    fireEvent.click(screen.getByText(/Why Disk-Only SBOMs Over-Alert/i));
    await waitFor(() => {
      expect(screen.getByText(/Passive verification using Linux/i)).toBeInTheDocument();
      expect(window.location.pathname).toBe('/insights/in-memory-reachability');
    });
  });

  it('pushes shareable URL history for tabs and apps and restores state on browser popstate', async () => {
    window.history.replaceState({}, '', '/app');
    render(<App />);
    await waitFor(() => screen.getByText('payments-api'));

    // Switching tabs pushes ?tab=legacy
    fireEvent.click(screen.getAllByText('Legacy & EOL Radar')[0]);
    await waitFor(() => {
      expect(screen.getByText('warehouse-erp-legacy')).toBeInTheDocument();
      expect(window.location.search).toBe('?tab=legacy');
    });

    // Opening an app pushes ?tab=apps&app=...
    fireEvent.click(screen.getAllByText('Landscape Overview')[0]);
    await waitFor(() => {
      expect(window.location.search).toBe('');
      expect(screen.getByText('payments-api')).toBeInTheDocument();
    });

    fireEvent.click(screen.getByText('payments-api'));
    await waitFor(() => {
      expect(screen.getByText('Application Deep Dive')).toBeInTheDocument();
      expect(window.location.search).toBe('?tab=apps&app=payments-api%3A%3Aprod');
    });

    // Simulating browser Back to ?tab=legacy restores Legacy & EOL Radar and clears app detail
    act(() => {
      window.history.replaceState({}, '', '/app?tab=legacy');
      window.dispatchEvent(new PopStateEvent('popstate'));
    });
    await waitFor(() => {
      expect(screen.getByText('warehouse-erp-legacy')).toBeInTheDocument();
      expect(screen.queryByText('Application Deep Dive')).not.toBeInTheDocument();
    });
  });

  it('opens an Application Deep Dive directly from a shared ?tab=apps&app=... deep link', async () => {
    window.history.replaceState({}, '', '/app?tab=apps&app=payments-api%3A%3Aprod');
    render(<App />);
    await waitFor(() => {
      expect(screen.getByText('Application Deep Dive')).toBeInTheDocument();
      expect(screen.getByText('Vulnerabilities (0)')).toBeInTheDocument();
    });
  });
});
