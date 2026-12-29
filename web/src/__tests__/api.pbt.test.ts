import { afterEach, describe, expect, it, vi } from 'vitest';
import * as fc from 'fast-check';
import { api, encodePathSegment, getDemoRoleHeader, setDemoRoleHeader } from '../lib';

// Strings rich with URL-breaking characters (&, ?, #, /, %, =, spaces, Unicode, dot-segments)
const urlHostileStringArb = fc.oneof(
  fc.constantFrom('.', '..', '.%2e', '%2e.', '%2e%2e'),
  fc.string({ minLength: 1, maxLength: 40 }),
  fc
    .array(
      fc.constantFrom('a', '1', '.', '&', '?', '#', '/', '\\', '%', '=', ' ', '+', ':', '日本語', 'é'),
      { minLength: 1, maxLength: 20 }
    )
    .map((chars) => chars.join(''))
);

function mockOkFetch() {
  const fn = vi.fn(async (_input: RequestInfo | URL, _init?: RequestInit) =>
    new Response(JSON.stringify({}), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    })
  );
  vi.stubGlobal('fetch', fn);
  return fn;
}

afterEach(() => {
  setDemoRoleHeader('');
  vi.unstubAllGlobals();
});

describe('Property-Based Tests: api.ts URL encoding, RBAC headers & error resilience', () => {
  it('safely URL-encodes path parameters so hostile characters never split path segments or inject query/hash', async () => {
    const fetchMock = mockOkFetch();

    await fc.assert(
      fc.asyncProperty(urlHostileStringArb, async (appId) => {
        fetchMock.mockClear();
        await api.getAppDetail(appId);
        await api.getAppRemediation(appId);
        await api.getAppAIPrompts(appId);
        await api.getAppSBOMDiff(appId);

        const urls = fetchMock.mock.calls.map((c) => String(c[0]));
        expect(urls).toHaveLength(4);

        const detailUrl = new URL(urls[0], 'http://localhost');
        expect(detailUrl.search).toBe('');
        expect(detailUrl.hash).toBe('');
        const detailSegs = detailUrl.pathname.split('/').filter(Boolean);
        expect(detailSegs).toHaveLength(4); // api, v1, apps, <encodedId>
        expect(detailSegs.slice(0, 3)).toEqual(['api', 'v1', 'apps']);
        const expectedSegment = encodePathSegment(appId);
        expect(detailSegs[3]).toBe(expectedSegment);
        if (appId !== '.' && appId !== '..') {
          expect(decodeURIComponent(detailSegs[3])).toBe(appId);
        }

        const remSegs = new URL(urls[1], 'http://localhost').pathname.split('/').filter(Boolean);
        expect(remSegs).toHaveLength(5);
        expect(remSegs.slice(0, 3)).toEqual(['api', 'v1', 'apps']);
        expect(remSegs[3]).toBe(expectedSegment);
        expect(remSegs[4]).toBe('remediation');
        if (appId !== '.' && appId !== '..') {
          expect(decodeURIComponent(remSegs[3])).toBe(appId);
        }

        const sbomUrl = new URL(api.getAppSBOMUrl(appId), 'http://localhost');
        expect(sbomUrl.pathname.split('/').filter(Boolean)).toHaveLength(5);
        expect(sbomUrl.hash).toBe('');

        const backstageUrl = new URL(api.getBackstageUrl(appId), 'http://localhost');
        expect(backstageUrl.pathname.split('/').filter(Boolean)).toHaveLength(5);

        const renovateUrl = new URL(api.getAppRenovateUrl(appId, true), 'http://localhost');
        expect(renovateUrl.pathname.split('/').filter(Boolean)).toHaveLength(5);
        expect(renovateUrl.searchParams.get('download')).toBe('1');
      }),
      { numRuns: 200 }
    );
  });

  it('prevents dot-segment ("." and "..") path traversal/collapse across WHATWG URL and Request', async () => {
    const fetchMock = mockOkFetch();

    expect(encodePathSegment('.')).toBe('%252E');
    expect(encodePathSegment('..')).toBe('%252E%252E');
    expect(encodePathSegment('payments::prod')).toBe('payments%3A%3Aprod');

    for (const [dotId, expectedSeg] of [
      ['.', '%252E'],
      ['..', '%252E%252E'],
    ] as const) {
      fetchMock.mockClear();
      await api.getAppDetail(dotId);
      await api.getAppRemediation(dotId);
      await api.getAppAIPrompts(dotId);
      await api.getAppSBOMDiff(dotId);
      await api.getCampaign(dotId);

      const fetchedUrls = fetchMock.mock.calls.map((c) => String(c[0]));
      expect(fetchedUrls).toEqual([
        `/api/v1/apps/${expectedSeg}`,
        `/api/v1/apps/${expectedSeg}/remediation`,
        `/api/v1/apps/${expectedSeg}/ai-prompts`,
        `/api/v1/apps/${expectedSeg}/sbom-diff`,
        `/api/v1/campaigns/${expectedSeg}`,
      ]);

      // Verify neither WHATWG URL nor Fetch Request collapses or traverses dot-segments
      for (const rawPath of [
        ...fetchedUrls,
        api.getAppSBOMUrl(dotId),
        api.getBackstageUrl(dotId),
        api.getAppRenovateUrl(dotId, false),
      ]) {
        const parsed = new URL(rawPath, 'http://localhost');
        const req = new Request(`http://localhost${rawPath}`);
        expect(parsed.pathname).toBe(rawPath);
        expect(new URL(req.url).pathname).toBe(rawPath);
        const segs = parsed.pathname.split('/').filter(Boolean);
        expect(segs[0]).toBe('api');
        expect(segs[1]).toBe('v1');
        expect(segs[3]).toBe(expectedSeg);
      }
    }
  });

  it('safely URL-encodes query parameters across list/search/filter endpoints without injection', async () => {
    const fetchMock = mockOkFetch();

    await fc.assert(
      fc.asyncProperty(
        urlHostileStringArb,
        urlHostileStringArb,
        urlHostileStringArb,
        urlHostileStringArb,
        async (env, team, q, framework) => {
          fetchMock.mockClear();

          await api.listApps({ env, team, q });
          await api.getCompliance(framework);
          await api.globalSearch(q);
          await api.listHosts(env);
          await api.listRuntimes(team);
          await api.listVulnerabilities({ severity: env, q, app_id: team });
          await api.listComponents({ q, ecosystem: env, app_id: team, limit: 25, offset: 10 });
          await api.evaluatePolicies({ app_id: team, fail_on: env });
          await api.getPosture({ severity: env, app_id: team });
          await api.getLicenses(env);
          await api.listVEX(team);
          await api.listCertificates(team);
          await api.listChanges({ type: env, app_id: team, limit: 50 });

          const calls = fetchMock.mock.calls.map((c) => new URL(String(c[0]), 'http://localhost'));
          expect(calls[0].pathname).toBe('/api/v1/apps');
          expect(calls[0].searchParams.get('env')).toBe(env);
          expect(calls[0].searchParams.get('team')).toBe(team);
          expect(calls[0].searchParams.get('q')).toBe(q);
          expect(calls[0].hash).toBe('');

          expect(calls[1].pathname).toBe('/api/v1/compliance');
          expect(calls[1].searchParams.get('framework')).toBe(framework);

          expect(calls[2].pathname).toBe('/api/v1/search');
          expect(calls[2].searchParams.get('q')).toBe(q);

          expect(calls[3].searchParams.get('platform')).toBe(env);
          expect(calls[4].searchParams.get('runtime')).toBe(team);

          expect(calls[5].searchParams.get('severity')).toBe(env);
          expect(calls[5].searchParams.get('q')).toBe(q);
          expect(calls[5].searchParams.get('app_id')).toBe(team);

          expect(calls[6].searchParams.get('q')).toBe(q);
          expect(calls[6].searchParams.get('ecosystem')).toBe(env);
          expect(calls[6].searchParams.get('app_id')).toBe(team);
          expect(calls[6].searchParams.get('limit')).toBe('25');
          expect(calls[6].searchParams.get('offset')).toBe('10');

          expect(calls[7].searchParams.get('app_id')).toBe(team);
          expect(calls[7].searchParams.get('fail_on')).toBe(env);

          expect(calls[8].searchParams.get('severity')).toBe(env);
          expect(calls[8].searchParams.get('app_id')).toBe(team);

          expect(calls[9].searchParams.get('risk')).toBe(env);
          expect(calls[10].searchParams.get('app_id')).toBe(team);
          expect(calls[11].searchParams.get('app_id')).toBe(team);

          expect(calls[12].searchParams.get('type')).toBe(env);
          expect(calls[12].searchParams.get('app_id')).toBe(team);
          expect(calls[12].searchParams.get('limit')).toBe('50');
        }
      ),
      { numRuns: 60 }
    );
  });

  it('attaches X-Karon-Demo-Role header and demo_role URL param faithfully across arbitrary role strings', async () => {
    const fetchMock = mockOkFetch();

    await fc.assert(
      fc.asyncProperty(fc.string({ maxLength: 50 }), async (role) => {
        fetchMock.mockClear();
        setDemoRoleHeader(role);
        expect(getDemoRoleHeader()).toBe(role);

        await api.getOverview();
        const [, init] = fetchMock.mock.calls[0];
        const headers = init?.headers as Record<string, string> | undefined;

        const csvUrl = new URL(api.getExportCSVUrl(), 'http://localhost');
        const auditUrl = new URL(api.getAuditJsonlUrl(true), 'http://localhost');
        const vexUrl = new URL(api.getOpenVEXUrl(), 'http://localhost');
        const briefUrl = new URL(api.getBriefingHtmlUrl(true), 'http://localhost');
        const presetUrl = new URL(api.getOrgRenovatePresetUrl(true), 'http://localhost');

        if (role) {
          expect(headers?.['X-Karon-Demo-Role']).toBe(role);
          expect(csvUrl.searchParams.get('demo_role')).toBe(role);
          expect(auditUrl.searchParams.get('demo_role')).toBe(role);
          expect(auditUrl.searchParams.get('format')).toBe('jsonl');
          expect(auditUrl.searchParams.get('download')).toBe('1');
          expect(vexUrl.searchParams.get('demo_role')).toBe(role);
          expect(vexUrl.searchParams.get('format')).toBe('openvex');
          expect(briefUrl.searchParams.get('demo_role')).toBe(role);
          expect(presetUrl.searchParams.get('demo_role')).toBe(role);
        } else {
          expect(init).toBeUndefined();
          expect(csvUrl.searchParams.has('demo_role')).toBe(false);
          expect(auditUrl.searchParams.has('demo_role')).toBe(false);
          expect(vexUrl.searchParams.has('demo_role')).toBe(false);
        }
      }),
      { numRuns: 100 }
    );
  });

  it('error response parsing handles JSON error fields, non-JSON bodies, and arbitrary 4xx/5xx codes without crashing', async () => {
    const statusArb = fc.integer({ min: 400, max: 599 });
    const bodyCaseArb = fc.oneof(
      fc.record({
        kind: fc.constant('error' as const),
        text: fc.string({ minLength: 1, maxLength: 80 }),
      }),
      fc.record({
        kind: fc.constant('delivery_note' as const),
        text: fc.string({ minLength: 1, maxLength: 80 }),
      }),
      fc.record({
        kind: fc.constant('sync_note' as const),
        text: fc.string({ minLength: 1, maxLength: 80 }),
      }),
      fc.record({
        kind: fc.constant('empty_json' as const),
        text: fc.constant(''),
      }),
      fc.record({
        kind: fc.constant('raw_text' as const),
        text: fc.string({ maxLength: 80 }).filter((s) => !s.trim().startsWith('{')),
      })
    );

    await fc.assert(
      fc.asyncProperty(statusArb, bodyCaseArb, async (status, bodyCase) => {
        const payload =
          bodyCase.kind === 'error'
            ? JSON.stringify({ error: bodyCase.text })
            : bodyCase.kind === 'delivery_note'
              ? JSON.stringify({ delivery_note: bodyCase.text })
              : bodyCase.kind === 'sync_note'
                ? JSON.stringify({ sync_note: bodyCase.text })
                : bodyCase.kind === 'empty_json'
                  ? JSON.stringify({})
                  : bodyCase.text;

        vi.stubGlobal(
          'fetch',
          vi.fn(async () => new Response(payload, { status }))
        );

        // sendJSON path (e.g. sendSlackDigest)
        let sendErr: unknown;
        try {
          await api.sendSlackDigest();
        } catch (e) {
          sendErr = e;
        }
        expect(sendErr).toBeInstanceOf(Error);
        const sendMsg = (sendErr as Error).message;
        if (bodyCase.kind === 'error' || bodyCase.kind === 'delivery_note' || bodyCase.kind === 'sync_note') {
          expect(sendMsg).toBe(bodyCase.text);
        } else {
          expect(sendMsg).toBe(`API ${status}`);
        }

        // getJSON path (e.g. getOverview)
        let getErr: unknown;
        try {
          await api.getOverview();
        } catch (e) {
          getErr = e;
        }
        expect(getErr).toBeInstanceOf(Error);
        expect((getErr as Error).message).toContain(`API ${status}:`);

        // triggerCVESync path
        let syncErr: unknown;
        try {
          await api.triggerCVESync();
        } catch (e) {
          syncErr = e;
        }
        expect(syncErr).toBeInstanceOf(Error);
        if (bodyCase.kind === 'error') {
          expect((syncErr as Error).message).toBe(bodyCase.text);
        } else {
          expect((syncErr as Error).message).toBe(`Sync failed (${status})`);
        }
      }),
      { numRuns: 100 }
    );
  });

  it('exercises remaining REST & integration endpoints with valid HTTP methods and payloads', async () => {
    const fetchMock = mockOkFetch();

    await api.logout();
    await api.getRemediationImpact(3);
    await api.getOrgRenovatePreset();
    await api.getAuditLog(10);
    await api.callMCP('tools/list', { cursor: '1' });
    await api.getScorecards();
    await api.getTopology();
    await api.saveVEX({
      cve_id: 'CVE-2021-44228',
      app_id: 'payments::prod',
      status: 'not_affected',
      justification: 'component_not_present',
      impact_statement: 'patched',
      expires_at: '',
    });
    await api.deleteVEX(42);
    await api.getSlackDigest();
    await api.getServiceNowPreview();
    await api.syncServiceNow();
    await api.syncDX();
    await api.getTeamsDigest();
    await api.sendTeamsDigest();
    await api.getJiraPreview();
    await api.syncJira();
    await api.getPagerDutyPreview();
    await api.triggerPagerDuty();
    await api.createEnrollmentToken({ label: 'prod-k8s', app_name: 'api', environment: 'prod', team: 'core' });
    await api.listFederationEnclaves();
    await api.listLegacyRadar();
    await api.getAgentFleet();
    await api.getSyncStatus();
    await api.triggerCVESync();

    expect(api.getAppRenovateUrl('app/1', false)).toBe('/api/v1/apps/app%2F1/renovate');
    expect(api.getOrgRenovatePresetUrl(false)).toBe('/api/v1/renovate-preset.json');
    expect(api.getAuditJsonlUrl(false)).toBe('/api/v1/audit?format=jsonl');
    expect(api.getBriefingHtmlUrl(false)).toBe('/api/v1/briefing?format=html');
    expect(fetchMock.mock.calls.length).toBe(25);
  });
});
