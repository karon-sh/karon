import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { AppDetailPage } from '../pages/console/AppDetailPage';
import { CompliancePage } from '../pages/console/CompliancePage';
import { IntegrationsPage } from '../pages/console/IntegrationsPage';
import { ScorecardsPage } from '../pages/console/ScorecardsPage';
import { VulnerabilitiesPage } from '../pages/console/VulnerabilitiesPage';
import type { VulnerabilitySummary } from '../lib';

function okJson(body: unknown) {
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  });
}

const sampleVulns: VulnerabilitySummary[] = [
  {
    id: 'CVE-2021-44228',
    aliases: ['GHSA-jfh8-c2jp-5v3q'],
    severity: 'CRITICAL',
    cvss_score: 10.0,
    summary: 'Log4j2 JNDI RCE',
    details: 'Remote code execution via JNDI.',
    references: [],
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
        app_id: 'checkout-api::prod',
        app_name: 'checkout-api',
        environment: 'prod',
        team: 'commerce',
        host_id: 'h-1',
        hostname: 'chk-01',
        platform: 'kubernetes',
        loaded_in_memory: true,
        package_name: 'log4j-core',
        installed_version: '2.14.1',
        fixed_version: '2.17.1',
        ecosystem: 'Maven',
        source_dir: '/opt/checkout',
        purl: 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1',
      },
    ],
  },
];

describe('v2.1.0 Guardrailed Bots, OpenVEX Draft Queue, Compliance Draft Notes, Slack Bot & Time-Travel Diff', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('VulnerabilitiesPage supports Remediation PR preview/open modal with BYO-LLM banner and read-only RBAC', async () => {
    const prCalls: Array<Record<string, unknown>> = [];
    const writeText = vi.fn();
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url.includes('/api/v1/bots/status')) {
          return okJson({
            llm_enabled: true,
            llm_model: 'llama3.1:8b',
            pr_bot_enabled: true,
            pr_bot_auto_trigger: false,
            pr_bot_max_open_prs: 3,
            pr_bot_cooldown_hours: 24,
            allowed_repos_count: 4,
            slack_bot_enabled: true,
            slack_webhook_enabled: true,
            teams_bot_enabled: false,
            vex_draft_min_days: 7,
            vex_draft_min_snapshots: 3,
          });
        }
        if (url.includes('/api/v1/remediation/impact')) {
          return okJson({
            generated_at: '2026-12-29T12:00:00Z',
            limit: 3,
            summary: {
              top_n: 1,
              total_open_cves: 1,
              total_kevs: 1,
              total_attack_paths: 1,
              top_n_cves_eliminated: 1,
              top_n_cve_pct: 100,
              top_n_kevs_eliminated: 1,
              top_n_kev_pct: 100,
              top_n_attack_paths_broken: 1,
              headline: 'Upgrading log4j-core eliminates 100% of CISA KEVs.',
            },
            top_fixes: [
              {
                rank: 1,
                package_name: 'log4j-core',
                ecosystem: 'Maven',
                current_versions: ['2.14.1'],
                recommended_version: '2.17.1',
                cves_eliminated: 1,
                kev_eliminated: 1,
                critical_eliminated: 1,
                high_eliminated: 0,
                confirmed_loaded_eliminated: 1,
                attack_paths_broken: 1,
                affected_apps_count: 1,
                affected_apps: [{ app_id: 'checkout-api::prod', app_name: 'checkout-api', environment: 'prod', team: 'commerce' }],
                cve_ids: ['CVE-2021-44228'],
                upgrade_command: 'mvn versions:use-dep-version -DdepVersion=2.17.1',
                impact_score: 100,
              },
            ],
          });
        }
        if (url.includes('/api/v1/remediation/pr') && init?.method === 'POST') {
          const payload = JSON.parse(String(init.body || '{}'));
          prCalls.push(payload);
          const isLive = payload.dry_run === false;
          return okJson({
            mode: isLive ? 'live' : 'dry_run',
            provider: 'github',
            app_id: 'checkout-api::prod',
            app_name: 'checkout-api',
            environment: 'prod',
            team: 'commerce',
            package_name: 'log4j-core',
            current_version: '2.14.1',
            target_version: '2.17.1',
            cve_id: 'CVE-2021-44228',
            repo_url: 'https://github.com/acme/checkout-api',
            repo_slug: 'acme/checkout-api',
            branch: 'karon/fix-log4j-core-2.17.1',
            manifest_path: 'pom.xml',
            patched: true,
            unified_diff: '--- a/pom.xml\n+++ b/pom.xml\n-<version>2.14.1</version>\n+<version>2.17.1</version>',
            title: 'fix(deps): upgrade log4j-core 2.14.1 -> 2.17.1 (CVE-2021-44228)',
            body: 'Runtime-verified KEV fix',
            verification_command: 'karon-agent --scan-dir=. --policy-fail-on=high',
            pr_url: isLive ? 'https://github.com/acme/checkout-api/pull/42' : '',
            pr_number: isLive ? 42 : 0,
            updated_existing_pr: false,
            confirmed_loaded: true,
            attack_paths_broken: 1,
            cves_eliminated: 1,
            kev_eliminated: 1,
            llm_enriched: true,
            human_merge_required: true,
            note: isLive ? 'Opened live GitHub PR #42; human review required.' : 'Dry-run preview only.',
          });
        }
        if (url.includes('/api/v1/vex/drafts')) {
          return okJson({ drafts: [], total: 0, pending_count: 0, approved_count: 0, rejected_count: 0, min_days: 7, min_snapshots: 3 });
        }
        if (url.includes('/api/v1/vex')) {
          return okJson([]);
        }
        return okJson({});
      })
    );

    const { unmount } = render(
      <VulnerabilitiesPage vulns={sampleVulns} onSelectApp={vi.fn()} canWriteVEX={true} canAdmin={true} role="admin" />
    );

    await waitFor(() => {
      expect(screen.getByRole('button', { name: /Preview Fix PR/i })).toBeInTheDocument();
    });

    // Dry-run Preview Fix PR
    fireEvent.click(screen.getByRole('button', { name: /Preview Fix PR/i }));
    await waitFor(() => {
      expect(screen.getByRole('dialog', { name: /Remediation Fix PR Preview/i })).toBeInTheDocument();
      expect(screen.getByText('karon/fix-log4j-core-2.17.1')).toBeInTheDocument();
    });
    expect(screen.getByText(/Human Merge Required/i)).toBeInTheDocument();
    expect(screen.getByText(/BYO-LLM Enrichment Active/i)).toBeInTheDocument();
    expect(screen.getByText(/llama3\.1:8b/)).toBeInTheDocument();
    expect(screen.getByText(/<version>2\.17\.1<\/version>/)).toBeInTheDocument();
    expect(prCalls[0]).toMatchObject({ app_id: 'checkout-api::prod', package_name: 'log4j-core', dry_run: true, use_llm: true });

    // Copy verification command
    fireEvent.click(screen.getByRole('button', { name: /Copy Verification Command/i }));
    expect(writeText).toHaveBeenCalledWith('karon-agent --scan-dir=. --policy-fail-on=high');

    // Promote from preview modal to Open Live Fix PR
    fireEvent.click(screen.getByRole('button', { name: /Open Live Fix PR/i }));
    await waitFor(() => {
      expect(screen.getByRole('link', { name: /View Pull Request/i })).toHaveAttribute(
        'href',
        'https://github.com/acme/checkout-api/pull/42'
      );
    });
    expect(prCalls[1]).toMatchObject({ app_id: 'checkout-api::prod', package_name: 'log4j-core', dry_run: false });
    unmount();

    // Read-only role disables Open Fix PR button
    render(
      <VulnerabilitiesPage vulns={sampleVulns} onSelectApp={vi.fn()} canWriteVEX={false} canAdmin={false} role="security_auditor" />
    );
    await waitFor(() => {
      expect(screen.getByRole('button', { name: /Open Fix PR/i })).toBeDisabled();
    });
  });

  it('AppDetailPage Renovate & AI Fix Kit triggers Preview Fix PR and Open Fix PR and enforces read-only RBAC', async () => {
    const prCalls: Array<Record<string, unknown>> = [];

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url.includes('/api/v1/apps/checkout-api%3A%3Aprod/ai-prompts')) {
          return okJson({
            app_id: 'checkout-api::prod',
            app_name: 'checkout-api',
            environment: 'prod',
            git_repo: 'https://github.com/acme/checkout-api',
            generated_at: '2026-12-29T12:00:00Z',
            action_count: 1,
            vex_skipped_count: 0,
            high_risk_license_count: 0,
            posture_issue_count: 0,
            renovate_json: '{}',
            claude_code_prompt: 'Fix log4j-core',
            copilot_prompt: 'Fix log4j-core',
            verification_script: 'karon-agent --once',
          });
        }
        if (url.includes('/api/v1/apps/checkout-api%3A%3Aprod')) {
          return okJson({
            app: {
              id: 'checkout-api::prod',
              name: 'checkout-api',
              environment: 'prod',
              team: 'commerce',
              owner: 'alice',
              business_unit: 'Retail',
              criticality: 'tier-1',
              tags: {},
              last_seen_at: '2026-12-29T12:00:00Z',
              host_count: 1,
              process_count: 1,
              component_count: 1,
              runtimes: ['java'],
              platforms: ['kubernetes'],
              vuln_counts: { CRITICAL: 1 },
            },
            hosts: [],
            processes: [],
            components: [],
            vulnerabilities: sampleVulns,
            tls_certs: [],
          });
        }
        if (url.includes('/api/v1/bots/status')) {
          return okJson({ llm_enabled: false, pr_bot_enabled: true, allowed_repos_count: 1 });
        }
        if (url.includes('/api/v1/remediation/pr') && init?.method === 'POST') {
          const body = JSON.parse(String(init.body || '{}'));
          prCalls.push(body);
          return okJson({
            mode: body.dry_run ? 'dry_run' : 'live',
            provider: 'github',
            app_id: 'checkout-api::prod',
            app_name: 'checkout-api',
            package_name: 'log4j-core',
            current_version: '2.14.1',
            target_version: '2.17.1',
            cve_id: 'CVE-2021-44228',
            branch: 'karon/fix-checkout-log4j',
            manifest_path: 'pom.xml',
            patched: true,
            unified_diff: '+<version>2.17.1</version>',
            title: 'fix(deps): bump log4j-core',
            body: 'Body',
            verification_command: 'mvn test',
            pr_url: body.dry_run ? '' : 'https://github.com/acme/checkout-api/pull/99',
            pr_number: body.dry_run ? 0 : 99,
            confirmed_loaded: true,
            attack_paths_broken: 1,
            cves_eliminated: 1,
            kev_eliminated: 1,
            llm_enriched: false,
            human_merge_required: true,
          });
        }
        return okJson({});
      })
    );

    const { unmount } = render(
      <AppDetailPage appId="checkout-api::prod" onBack={vi.fn()} canWrite={true} role="admin" />
    );

    await waitFor(() => {
      expect(screen.getByText('checkout-api')).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: /Renovate & AI Fix Kit/i }));
    await waitFor(() => {
      expect(screen.getByRole('button', { name: /Preview Fix PR/i })).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: /Open Fix PR/i }));
    await waitFor(() => {
      expect(screen.getByText('karon/fix-checkout-log4j')).toBeInTheDocument();
      expect(screen.getByRole('link', { name: /View Pull Request/i })).toHaveAttribute(
        'href',
        'https://github.com/acme/checkout-api/pull/99'
      );
    });
    expect(prCalls[0]).toMatchObject({
      app_id: 'checkout-api::prod',
      package_name: 'log4j-core',
      target_version: '2.17.1',
      repo_url: 'https://github.com/acme/checkout-api',
      dry_run: false,
    });
    unmount();

    // Read-only auditor disables Open Fix PR
    render(<AppDetailPage appId="checkout-api::prod" onBack={vi.fn()} canWrite={false} role="security_auditor" />);
    await waitFor(() => {
      expect(screen.getByText('checkout-api')).toBeInTheDocument();
    });
    fireEvent.click(screen.getByRole('button', { name: /Renovate & AI Fix Kit/i }));
    await waitFor(() => {
      expect(screen.getByRole('button', { name: /Open Fix PR/i })).toBeDisabled();
    });
  });

  it('VulnerabilitiesPage OpenVEX Drafts queue scans, approves & refreshes, rejects, and locks read-only roles', async () => {
    const onVEXUpdated = vi.fn();
    let drafts = [
      {
        id: 10,
        cve_id: 'CVE-2025-1111',
        app_id: 'billing-api::prod',
        app_name: 'billing-api',
        team: 'finance',
        purl: 'pkg:pypi/urllib3@1.26.5',
        package_name: 'urllib3',
        proposed_vex_status: 'not_affected',
        justification: 'vulnerable_code_not_in_execute_path',
        impact_statement: 'Unloaded across 12 snapshots over 14 days.',
        approval_state: 'draft',
        status: 'draft',
        evidence: {
          reachability_verified: true,
          loaded_in_memory: false,
          observed_process_count: 3,
          snapshot_count: 12,
          observation_days: 14,
          window_start: '2026-12-10T00:00:00Z',
          window_end: '2026-12-24T00:00:00Z',
          purl: 'pkg:pypi/urllib3@1.26.5',
        },
        observed_process_count: 3,
        snapshot_count: 12,
        window_start: '2026-12-10T00:00:00Z',
        window_end: '2026-12-24T00:00:00Z',
        proposed_by: 'karon-vex-assistant',
        created_at: '2026-12-29T10:00:00Z',
        updated_at: '2026-12-29T10:00:00Z',
      },
      {
        id: 11,
        cve_id: 'CVE-2025-2222',
        app_id: 'billing-api::prod',
        app_name: 'billing-api',
        team: 'finance',
        purl: 'pkg:pypi/requests@2.28.0',
        package_name: 'requests',
        proposed_vex_status: 'not_affected',
        justification: 'vulnerable_code_not_in_execute_path',
        impact_statement: 'Unloaded across 8 snapshots.',
        approval_state: 'draft',
        status: 'draft',
        evidence: {
          reachability_verified: true,
          loaded_in_memory: false,
          observed_process_count: 2,
          snapshot_count: 8,
          observation_days: 9,
          window_start: '2026-12-15T00:00:00Z',
          window_end: '2026-12-24T00:00:00Z',
          purl: 'pkg:pypi/requests@2.28.0',
        },
        observed_process_count: 2,
        snapshot_count: 8,
        window_start: '2026-12-15T00:00:00Z',
        window_end: '2026-12-24T00:00:00Z',
        proposed_by: 'karon-vex-assistant',
        created_at: '2026-12-29T10:00:00Z',
        updated_at: '2026-12-29T10:00:00Z',
      },
    ];

    const listDraftsPayload = () => ({
      drafts,
      total: drafts.length,
      pending_count: drafts.filter((d) => d.approval_state === 'draft').length,
      approved_count: drafts.filter((d) => d.approval_state === 'approved').length,
      rejected_count: drafts.filter((d) => d.approval_state === 'rejected').length,
      min_days: 7,
      min_snapshots: 3,
    });

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url.includes('/api/v1/vex/drafts/generate') && init?.method === 'POST') {
          return okJson({ generated_count: 2, min_days: 7, min_snapshots: 3, drafts });
        }
        if (url.includes('/api/v1/vex/drafts/10/approve') && init?.method === 'POST') {
          drafts = drafts.map((d) => (d.id === 10 ? { ...d, approval_state: 'approved', status: 'approved' } : d));
          return okJson({
            draft: drafts[0],
            vex_statement: { id: 91, cve_id: 'CVE-2025-1111', app_id: 'billing-api::prod', status: 'not_affected' },
          });
        }
        if (url.includes('/api/v1/vex/drafts/11/reject') && init?.method === 'POST') {
          drafts = drafts.map((d) => (d.id === 11 ? { ...d, approval_state: 'rejected', status: 'rejected' } : d));
          return okJson(drafts[1]);
        }
        if (url.includes('/api/v1/vex/drafts')) {
          return okJson(listDraftsPayload());
        }
        if (url.includes('/api/v1/vex')) {
          return okJson([]);
        }
        if (url.includes('/api/v1/remediation/impact')) {
          return okJson({ summary: { headline: '' }, top_fixes: [] });
        }
        return okJson({});
      })
    );

    const { unmount } = render(
      <VulnerabilitiesPage
        vulns={sampleVulns}
        onSelectApp={vi.fn()}
        canWriteVEX={true}
        canAdmin={true}
        role="admin"
        onVEXUpdated={onVEXUpdated}
      />
    );

    await waitFor(() => {
      expect(screen.getByText('OpenVEX Drafts (Human Approval Queue)')).toBeInTheDocument();
      expect(screen.getByText('CVE-2025-1111')).toBeInTheDocument();
    });
    expect(screen.getByText(/Drafts never suppress CVEs or policies until explicitly approved/i)).toBeInTheDocument();
    expect(screen.getAllByText('Not Loaded').length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText('12 snapshots')).toBeInTheDocument();
    expect(screen.getByText('2026-12-10..2026-12-24')).toBeInTheDocument();

    // Scan Unloaded CVEs for VEX Drafts
    fireEvent.click(screen.getByRole('button', { name: /Scan Unloaded CVEs for VEX Drafts/i }));
    await waitFor(() => {
      expect(screen.getByText(/Generated 2 new OpenVEX drafts awaiting human sign-off/i)).toBeInTheDocument();
    });

    // Approve & Activate first draft
    const approveBtns = screen.getAllByRole('button', { name: /Approve & Activate/i });
    fireEvent.click(approveBtns[0]);
    await waitFor(() => {
      expect(onVEXUpdated).toHaveBeenCalledTimes(1);
      expect(screen.getByText(/Approved & activated OpenVEX statement for CVE-2025-1111/i)).toBeInTheDocument();
    });

    // Reject remaining pending draft
    fireEvent.click(screen.getByRole('button', { name: /Reject$/i }));
    await waitFor(() => {
      expect(screen.getByText(/Rejected OpenVEX draft for CVE-2025-2222/i)).toBeInTheDocument();
    });
    unmount();

    // Read-only role disables Scan + Approve + Reject
    drafts = drafts.map((d) => ({ ...d, approval_state: 'draft', status: 'draft' }));
    render(
      <VulnerabilitiesPage vulns={sampleVulns} onSelectApp={vi.fn()} canWriteVEX={false} canAdmin={false} role="security_auditor" />
    );
    await waitFor(() => {
      expect(screen.getByText('CVE-2025-1111')).toBeInTheDocument();
    });
    expect(screen.getByRole('button', { name: /Scan Unloaded CVEs for VEX Drafts/i })).toBeDisabled();
    expect(screen.getAllByRole('button', { name: /Approve & Activate/i })[0]).toBeDisabled();
    expect(screen.getAllByRole('button', { name: /Reject$/i })[0]).toBeDisabled();
  });

  it('CompliancePage loads Compliance Gap Draft Notes with watermarked BYO-LLM narrative and copies all Markdown', async () => {
    const writeText = vi.fn();
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });
    let draftNotesUrl = '';

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.includes('/api/v1/bots/status')) {
          return okJson({ llm_enabled: true, llm_model: 'gpt-4o-mini', pr_bot_enabled: false });
        }
        if (url.includes('/api/v1/compliance/draft-notes')) {
          draftNotesUrl = url;
          return okJson({
            framework: 'dora',
            title: 'EU DORA — Digital Operational Resilience Act',
            generated_at: '2026-12-29T12:00:00Z',
            score_percent: 67,
            failed_controls: 1,
            warn_controls: 1,
            llm_enriched: true,
            ai_narrative_draft: 'Prioritize patching CVE-2021-44228 on checkout-api and replacing SHA-1 certificates.',
            watermark: 'DRAFT — AI-ASSISTED REMEDIATION NOTES · HUMAN AUDITOR REVIEW REQUIRED',
            notes: [
              {
                control_id: 'DORA-KEV',
                article: 'Art. 10',
                title: 'Zero Active CISA KEVs',
                status: 'FAIL',
                verified_metric: '1 active KEV in prod',
                affected_apps: ['checkout-api'],
                recommended_actions: ['Upgrade log4j-core to 2.17.1'],
                deterministic_note: '[FAIL] Art. 10 (DORA-KEV): Verified metric is "1 active KEV in prod".',
              },
              {
                control_id: 'DORA-TLS',
                article: 'Art. 9',
                title: 'TLS Hygiene',
                status: 'WARN',
                verified_metric: '1 expiring certificate',
                affected_apps: ['legacy-web'],
                recommended_actions: ['Rotate certificate before expiry'],
                deterministic_note: '[WARN] Art. 9 (DORA-TLS): Verified metric is "1 expiring certificate".',
              },
            ],
          });
        }
        if (url.includes('/api/v1/compliance/frameworks')) {
          return okJson({ frameworks: [] });
        }
        if (url.includes('/api/v1/compliance')) {
          return okJson({
            framework: 'dora',
            title: 'EU DORA — Digital Operational Resilience Act',
            generated_at: '2026-12-29T12:00:00Z',
            score_percent: 67,
            passed_controls: 4,
            warn_controls: 1,
            failed_controls: 1,
            total_controls: 6,
            sha256_digest: 'abcdef1234567890',
            controls: [
              { id: 'DORA-KEV', article: 'Art. 10', title: 'Zero Active CISA KEVs', status: 'FAIL', metric: '1 active KEV', details: 'Patch required', affected_apps: ['checkout-api'] },
            ],
            markdown_report: '# DORA Report',
          });
        }
        if (url.includes('/api/v1/certificates')) {
          return okJson([]);
        }
        return okJson({});
      })
    );

    render(<CompliancePage />);

    await waitFor(() => {
      expect(screen.getByRole('button', { name: /Draft Gap Remediation Notes/i })).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: /Draft Gap Remediation Notes/i }));

    await waitFor(() => {
      expect(screen.getByText(/BYO-LLM Auditor Narrative Draft/i)).toBeInTheDocument();
      expect(screen.getByText(/Prioritize patching CVE-2021-44228/i)).toBeInTheDocument();
    });
    expect(draftNotesUrl).toContain('framework=dora');
    expect(draftNotesUrl).toContain('use_llm=1');
    expect(screen.getByText('1 active KEV in prod')).toBeInTheDocument();
    expect(screen.getByText(/Upgrade log4j-core to 2\.17\.1/i)).toBeInTheDocument();
    expect(screen.getByText(/\[FAIL\] Art\. 10 \(DORA-KEV\)/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Copy All Markdown/i }));
    expect(writeText).toHaveBeenCalledTimes(1);
    expect(writeText.mock.calls[0][0]).toContain('DORA-KEV');
    expect(writeText.mock.calls[0][0]).toContain('HUMAN AUDITOR REVIEW REQUIRED');
  });

  it('ScorecardsPage renders Historical Executive Time-Travel Diff with range switches, custom dates, and CSV/HTML links', async () => {
    const requestedDiffUrls: string[] = [];

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.includes('/api/v1/briefing/diff')) {
          requestedDiffUrls.push(url);
          const is7d = url.includes('range=7d');
          const fromDate = url.includes('from=2026-12-15') ? '2026-12-15' : is7d ? '2026-12-22' : '2026-11-29';
          return okJson({
            generated_at: '2026-12-29T12:00:00Z',
            range: is7d ? '7d' : '30d',
            from_date: fromDate,
            to_date: '2026-12-29',
            overall_trend: 'improved',
            headline: `Fleet posture improved between ${fromDate} and 2026-12-29: Hygiene +12 pts.`,
            available_dates: ['2026-11-29', '2026-12-15', '2026-12-22', '2026-12-29'],
            from: { date: fromDate, org_score: 72, hygiene_score: 72, org_grade: 'C' },
            to: { date: '2026-12-29', org_score: 84, hygiene_score: 84, org_grade: 'B' },
            deltas: {
              org_score: 12,
              hygiene_score: 12,
              kev_count: -3,
              critical_cves: -5,
              unique_cves: -8,
              eol_processes: -2,
              eol_hosts: 0,
              posture_findings: -4,
              total_apps: 1,
              total_hosts: 0,
              shadow_processes: -1,
              high_risk_licenses: 0,
              expiring_certs: -2,
            },
            metrics: [
              { key: 'hygiene_score', label: 'Org Hygiene Score', from_value: 72, to_value: 84, delta: 12, trend: 'improved' },
              { key: 'kev_count', label: 'Active CISA KEVs', from_value: 4, to_value: 1, delta: -3, trend: 'improved' },
            ],
          });
        }
        return okJson({
          generated_at: '2026-12-29T12:00:00Z',
          org_score: 84,
          org_grade: 'B',
          teams: [],
          trends: [
            { date: '2026-12-01', avg_hygiene_score: 72, unique_cves: 14, eol_processes: 4, eol_hosts: 1, kev_count: 4 },
            { date: '2026-12-29', avg_hygiene_score: 84, unique_cves: 6, eol_processes: 2, eol_hosts: 1, kev_count: 1 },
          ],
          dx_catalog_preview: [],
        });
      })
    );

    render(<ScorecardsPage />);

    await waitFor(() => {
      expect(screen.getByText('Executive Time-Travel Diff')).toBeInTheDocument();
      expect(screen.getByText(/Fleet posture improved between 2026-11-29 and 2026-12-29/i)).toBeInTheDocument();
    });
    expect(screen.getByText('Org Hygiene Score')).toBeInTheDocument();
    expect(screen.getAllByText('+12').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('-3').length).toBeGreaterThanOrEqual(1);

    expect(screen.getByRole('link', { name: /Export Diff CSV/i })).toHaveAttribute(
      'href',
      '/api/v1/briefing/diff?range=30d&format=csv'
    );
    expect(screen.getByRole('link', { name: /Print \/ PDF Executive Diff/i })).toHaveAttribute(
      'href',
      '/api/v1/briefing/diff?range=30d&format=html'
    );

    // Switch to Last 7d
    fireEvent.click(screen.getByRole('button', { name: 'Last 7d' }));
    await waitFor(() => {
      expect(screen.getByText(/Fleet posture improved between 2026-12-22 and 2026-12-29/i)).toBeInTheDocument();
    });
    expect(screen.getByRole('link', { name: /Export Diff CSV/i })).toHaveAttribute(
      'href',
      '/api/v1/briefing/diff?range=7d&format=csv'
    );

    // Select custom From date
    fireEvent.change(screen.getByLabelText('Diff From Date'), { target: { value: '2026-12-15' } });
    await waitFor(() => {
      expect(screen.getByText(/Fleet posture improved between 2026-12-15 and 2026-12-29/i)).toBeInTheDocument();
    });
    expect(requestedDiffUrls.some((u) => u.includes('from=2026-12-15'))).toBe(true);
    expect(screen.getByRole('link', { name: /Print \/ PDF Executive Diff/i })).toHaveAttribute(
      'href',
      '/api/v1/briefing/diff?from=2026-12-15&format=html'
    );
  });

  it('IntegrationsPage renders Slack Interactive SOC & Fix Bot card with bot status, slash commands, test alerts, and admin RBAC', async () => {
    const alertPayloads: Array<Record<string, unknown>> = [];

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url.includes('/api/v1/bots/status')) {
          return okJson({
            llm_enabled: true,
            llm_model: 'qwen2.5-coder:7b',
            pr_bot_enabled: true,
            pr_bot_auto_trigger: false,
            pr_bot_max_open_prs: 5,
            pr_bot_cooldown_hours: 12,
            allowed_repos_count: 3,
            slack_bot_enabled: true,
            slack_webhook_enabled: true,
            teams_bot_enabled: false,
            vex_draft_min_days: 7,
            vex_draft_min_snapshots: 3,
          });
        }
        if (url.includes('/api/v1/bots/slack/test-alert') && init?.method === 'POST') {
          const req = JSON.parse(String(init.body || '{}'));
          alertPayloads.push(req);
          return okJson({
            generated_at: '2026-12-29T12:00:00Z',
            kev_count: 2,
            confirmed_loaded_count: 1,
            webhook_configured: true,
            sent: Boolean(req.send),
            delivery_note: req.send
              ? `Delivered interactive KEV alert to ${req.channel || 'webhook'}.`
              : 'Preview generated (dry-run).',
            summary_text: '2 active CISA KEVs detected (1 confirmed loaded in memory).',
            slack_payload: { text: 'KEV Alert', blocks: [{ type: 'header' }] },
          });
        }
        if (url.includes('/api/v1/integrations/slack/digest')) {
          return okJson({ webhook_configured: true, sent: false, summary_text: 'Weekly digest', slack_payload: {} });
        }
        if (url.includes('/api/v1/integrations/servicenow/preview')) {
          return okJson({ live_connected: false, cmdb_records: [], incidents: [] });
        }
        return okJson({});
      })
    );

    const { unmount } = render(<IntegrationsPage canAdmin={true} role="admin" />);

    await waitFor(() => {
      expect(screen.getByText('Slack Interactive SOC & Fix Bot')).toBeInTheDocument();
    });

    // Live config badges from /api/v1/bots/status
    expect(screen.getByText('Slash Bot: Active')).toBeInTheDocument();
    expect(screen.getByText('Webhook: Active')).toBeInTheDocument();
    expect(screen.getByText('PR Bot: Live (3 repos)')).toBeInTheDocument();
    expect(screen.getByText('BYO-LLM: qwen2.5-coder:7b')).toBeInTheDocument();

    // All 6 supported /karon slash commands
    for (const cmd of [
      '/karon cve',
      '/karon blast',
      '/karon top-fixes',
      '/karon fix',
      '/karon draft-vex',
      '/karon draft-incident',
    ]) {
      expect(screen.getByText(cmd)).toBeInTheDocument();
    }

    // Preview Interactive KEV Alert (send: false)
    fireEvent.click(screen.getByRole('button', { name: /Preview Interactive KEV Alert/i }));
    await waitFor(() => {
      expect(screen.getByText(/Preview generated \(dry-run\)/i)).toBeInTheDocument();
      expect(screen.getByText('2 KEVs')).toBeInTheDocument();
      expect(screen.getByText('1 Confirmed Loaded')).toBeInTheDocument();
    });
    expect(alertPayloads[0]).toEqual({ send: false });

    // Show JSON payload
    fireEvent.click(screen.getByRole('button', { name: /Show Alert JSON/i }));
    expect(screen.getByText(/"KEV Alert"/)).toBeInTheDocument();

    // Send Test Alert to Slack (send: true with channel)
    fireEvent.change(screen.getByLabelText('Optional Slack channel'), { target: { value: '#secops' } });
    fireEvent.click(screen.getByRole('button', { name: /Send Test Alert to Slack/i }));
    await waitFor(() => {
      expect(screen.getByText(/Delivered interactive KEV alert to #secops/i)).toBeInTheDocument();
    });
    expect(alertPayloads[1]).toEqual({ send: true, channel: '#secops' });
    unmount();

    // Non-admin RBAC disables interactive alert buttons
    render(<IntegrationsPage canAdmin={false} role="security_auditor" />);
    await waitFor(() => {
      expect(screen.getByText('Slack Interactive SOC & Fix Bot')).toBeInTheDocument();
    });
    expect(screen.getByRole('button', { name: /Preview Interactive KEV Alert/i })).toBeDisabled();
    expect(screen.getByRole('button', { name: /Send Test Alert to Slack/i })).toBeDisabled();
  });
});
