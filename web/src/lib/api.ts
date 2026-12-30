import type {
  AIFixKit,
  AIRadarReport,
  AgentFleetSummary,
  AppDetailResponse,
  AppSummary,
  ApproveVEXDraftRequest,
  ApproveVEXDraftResponse,
  AuditLogResponse,
  AuthStatus,
  BotStatusResponse,
  CBOMReport,
  CampaignCreateRequest,
  CampaignPRResponse,
  CampaignPatchRequest,
  CampaignsListResponse,
  ChangeEvent,
  ComplianceDraftNotesResponse,
  ComplianceFrameworksResponse,
  ComplianceReport,
  ComponentView,
  DXSyncResponse,
  EnrollmentTokenResponse,
  ExecutiveDiffResponse,
  FederationEnclavesResponse,
  GenerateVEXDraftsRequest,
  GenerateVEXDraftsResponse,
  GlobalSearchResponse,
  HostSummary,
  IntelBundleImportResponse,
  IntelBundleStatusResponse,
  JiraPreviewResponse,
  LicenseSummaryResponse,
  MCPResponse,
  OTelServicesResponse,
  OverviewResponse,
  PagerDutyPreviewResponse,
  PolicyEvaluationReport,
  PolicySchemaResponse,
  PostureSummaryResponse,
  ProactiveKEVAlertResponse,
  ProcessView,
  RejectVEXDraftRequest,
  RemediationBrief,
  RemediationCampaign,
  RemediationImpactResponse,
  RemediationPRRequest,
  RemediationPRResponse,
  RollupStatusResponse,
  RuntimeMatrixRow,
  SBOMDiffResponse,
  ScorecardsResponse,
  ServiceNowPreviewResponse,
  ServiceTopologyResponse,
  SlackDigestResponse,
  SlackTestAlertRequest,
  SyncStatus,
  TeamsCardResponse,
  TLSCertView,
  VEXDraft,
  VEXDraftListResponse,
  VEXStatement,
  VerifyCampaignResult,
  VulnerabilitySummary,
} from './types';

let activeDemoRole = '';

export function setDemoRoleHeader(role: string) {
  activeDemoRole = role;
}

export function getDemoRoleHeader(): string {
  return activeDemoRole;
}

function authHeaders(extra?: Record<string, string>): HeadersInit | undefined {
  if (!activeDemoRole && !extra) return undefined;
  const h: Record<string, string> = { ...(extra || {}) };
  if (activeDemoRole) {
    h['X-Karon-Demo-Role'] = activeDemoRole;
  }
  return h;
}

/**
 * Encodes a single URL path segment safely against WHATWG URL / browser dot-segment
 * normalization. Per the WHATWG URL Standard (§4.3), both "."/".." and their
 * single-percent-encoded forms ("%2E"/"%2E%2E") are collapsed as dot-segments by
 * browsers, `fetch()`, and `new URL()`, so exact "." and ".." segments are
 * double-encoded to prevent path traversal/collapse.
 */
export function encodePathSegment(value: string): string {
  if (value === '.') return '%252E';
  if (value === '..') return '%252E%252E';
  return encodeURIComponent(value);
}

function withDemoRoleParam(url: string): string {
  if (!activeDemoRole) return url;
  const sep = url.includes('?') ? '&' : '?';
  return `${url}${sep}demo_role=${encodeURIComponent(activeDemoRole)}`;
}

async function getJSON<T>(url: string): Promise<T> {
  const headers = authHeaders();
  const res = headers ? await fetch(url, { headers }) : await fetch(url);
  if (!res.ok) {
    throw new Error(`API ${res.status}: ${await res.text()}`);
  }
  return res.json();
}

async function sendJSON<T>(url: string, method: 'POST' | 'PATCH' | 'DELETE', body?: unknown): Promise<T> {
  const headers = authHeaders(body !== undefined ? { 'Content-Type': 'application/json' } : undefined);
  const res = await fetch(url, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  if (!res.ok) {
    let msg = `API ${res.status}`;
    try {
      const parsed = await res.json();
      if (parsed?.error) msg = parsed.error;
      else if (parsed?.delivery_note) msg = parsed.delivery_note;
      else if (parsed?.sync_note) msg = parsed.sync_note;
    } catch {
      // keep fallback
    }
    throw new Error(msg);
  }
  return res.json();
}

export const api = {
  getOverview: () => getJSON<OverviewResponse>('/api/v1/overview'),

  listApps: (params?: { env?: string; team?: string; q?: string }) => {
    const sp = new URLSearchParams();
    if (params?.env) sp.set('env', params.env);
    if (params?.team) sp.set('team', params.team);
    if (params?.q) sp.set('q', params.q);
    const qs = sp.toString();
    return getJSON<AppSummary[]>(`/api/v1/apps${qs ? '?' + qs : ''}`);
  },

  getAppDetail: (id: string) =>
    getJSON<AppDetailResponse>(`/api/v1/apps/${encodePathSegment(id)}`),

  getAppRemediation: (id: string) =>
    getJSON<RemediationBrief>(`/api/v1/apps/${encodePathSegment(id)}/remediation`),

  getAuthMe: () => getJSON<AuthStatus>('/api/v1/auth/me'),

  logout: async () => {
    await fetch('/auth/logout', { method: 'POST' });
  },

  listChanges: (params?: { type?: string; app_id?: string; limit?: number }) => {
    const sp = new URLSearchParams();
    if (params?.type) sp.set('type', params.type);
    if (params?.app_id) sp.set('app_id', params.app_id);
    if (params?.limit) sp.set('limit', String(params.limit));
    const qs = sp.toString();
    return getJSON<ChangeEvent[]>(`/api/v1/changes${qs ? '?' + qs : ''}`);
  },

  listCertificates: (appId?: string) =>
    getJSON<TLSCertView[]>(`/api/v1/certificates${appId ? '?app_id=' + encodeURIComponent(appId) : ''}`),

  getCompliance: (framework = 'dora') =>
    getJSON<ComplianceReport>(`/api/v1/compliance?framework=${encodeURIComponent(framework)}`),

  listComplianceFrameworks: () =>
    getJSON<ComplianceFrameworksResponse>('/api/v1/compliance/frameworks'),

  getComplianceDraftNotes: (framework = 'dora', useLLM = false) =>
    getJSON<ComplianceDraftNotesResponse>(
      `/api/v1/compliance/draft-notes?framework=${encodeURIComponent(framework)}&use_llm=${useLLM ? '1' : '0'}`
    ),

  getBotStatus: () => getJSON<BotStatusResponse>('/api/v1/bots/status'),

  createRemediationPR: (req: RemediationPRRequest) =>
    sendJSON<RemediationPRResponse>('/api/v1/remediation/pr', 'POST', req),

  sendSlackTestAlert: (req: SlackTestAlertRequest) =>
    sendJSON<ProactiveKEVAlertResponse>('/api/v1/bots/slack/test-alert', 'POST', req),

  listVEXDrafts: (params?: { status?: string; app_id?: string }) => {
    const sp = new URLSearchParams();
    if (params?.status) sp.set('status', params.status);
    if (params?.app_id) sp.set('app_id', params.app_id);
    const qs = sp.toString();
    return getJSON<VEXDraftListResponse>(`/api/v1/vex/drafts${qs ? '?' + qs : ''}`);
  },

  generateVEXDrafts: (req?: GenerateVEXDraftsRequest) =>
    sendJSON<GenerateVEXDraftsResponse>('/api/v1/vex/drafts/generate', 'POST', req || {}),

  approveVEXDraft: (id: number, req?: ApproveVEXDraftRequest) =>
    sendJSON<ApproveVEXDraftResponse>(`/api/v1/vex/drafts/${encodePathSegment(String(id))}/approve`, 'POST', req || {}),

  rejectVEXDraft: (id: number, req?: RejectVEXDraftRequest) =>
    sendJSON<VEXDraft>(`/api/v1/vex/drafts/${encodePathSegment(String(id))}/reject`, 'POST', req || {}),

  getExecutiveDiff: (params?: { from?: string; to?: string; range?: string }) => {
    const sp = new URLSearchParams();
    if (params?.from) sp.set('from', params.from);
    if (params?.to) sp.set('to', params.to);
    if (params?.range) sp.set('range', params.range);
    const qs = sp.toString();
    return getJSON<ExecutiveDiffResponse>(`/api/v1/briefing/diff${qs ? '?' + qs : ''}`);
  },

  getExecutiveDiffUrl: (params?: {
    from?: string;
    to?: string;
    range?: string;
    format?: 'json' | 'csv' | 'html';
    download?: boolean;
  }) => {
    const sp = new URLSearchParams();
    if (params?.from) sp.set('from', params.from);
    if (params?.to) sp.set('to', params.to);
    if (params?.range) sp.set('range', params.range);
    if (params?.format) sp.set('format', params.format);
    if (params?.download) sp.set('download', '1');
    const qs = sp.toString();
    return withDemoRoleParam(`/api/v1/briefing/diff${qs ? '?' + qs : ''}`);
  },

  getCBOM: () => getJSON<CBOMReport>('/api/v1/cbom'),

  getCBOMExportUrl: () => withDemoRoleParam('/api/v1/cbom/export'),

  getAIRadar: () => getJSON<AIRadarReport>('/api/v1/ai-radar'),

  getIntelBundleStatus: () =>
    getJSON<IntelBundleStatusResponse>('/api/v1/admin/intel-bundle/status'),

  getIntelBundleExportUrl: () => withDemoRoleParam('/api/v1/admin/intel-bundle/export'),

  importIntelBundle: async (file: File): Promise<IntelBundleImportResponse> => {
    const form = new FormData();
    form.append('bundle', file);
    const headers = authHeaders();
    const res = headers
      ? await fetch('/api/v1/admin/intel-bundle/import', { method: 'POST', headers, body: form })
      : await fetch('/api/v1/admin/intel-bundle/import', { method: 'POST', body: form });
    if (!res.ok) {
      let msg = `Import failed (${res.status})`;
      try {
        const body = await res.json();
        if (body?.error) msg = body.error;
      } catch {
        // keep status fallback
      }
      throw new Error(msg);
    }
    return res.json();
  },

  listCampaigns: () => getJSON<CampaignsListResponse>('/api/v1/campaigns'),

  createCampaign: (req: CampaignCreateRequest) =>
    sendJSON<RemediationCampaign>('/api/v1/campaigns', 'POST', req),

  getCampaign: (id: string) =>
    getJSON<RemediationCampaign>(`/api/v1/campaigns/${encodePathSegment(id)}`),

  patchCampaign: (id: string, req: CampaignPatchRequest) =>
    sendJSON<RemediationCampaign>(`/api/v1/campaigns/${encodePathSegment(id)}`, 'PATCH', req),

  deleteCampaign: (id: string) =>
    sendJSON<{ status: string }>(`/api/v1/campaigns/${encodePathSegment(id)}`, 'DELETE'),

  verifyCampaign: (id: string) =>
    sendJSON<VerifyCampaignResult>(`/api/v1/campaigns/${encodePathSegment(id)}/verify`, 'POST'),

  openCampaignTargetPR: (campaignId: string, targetId: number, dryRun = false) =>
    sendJSON<CampaignPRResponse>(
      `/api/v1/campaigns/${encodePathSegment(campaignId)}/targets/${encodePathSegment(String(targetId))}/pr${
        dryRun ? '?dry_run=1' : ''
      }`,
      'POST'
    ),

  getAppSBOMUrl: (id: string) =>
    withDemoRoleParam(`/api/v1/apps/${encodePathSegment(id)}/sbom`),

  getBackstageUrl: (id: string) =>
    withDemoRoleParam(`/api/v1/apps/${encodePathSegment(id)}/backstage`),

  getAppRenovateUrl: (id: string, download = true) =>
    withDemoRoleParam(`/api/v1/apps/${encodePathSegment(id)}/renovate${download ? '?download=1' : ''}`),

  getAppAIPrompts: (id: string) =>
    getJSON<AIFixKit>(`/api/v1/apps/${encodePathSegment(id)}/ai-prompts`),

  getAppSBOMDiff: (id: string) =>
    getJSON<SBOMDiffResponse>(`/api/v1/apps/${encodePathSegment(id)}/sbom-diff`),

  getRemediationImpact: (limit = 5) =>
    getJSON<RemediationImpactResponse>(`/api/v1/remediation/impact?limit=${limit}`),

  getOrgRenovatePresetUrl: (download = false) =>
    withDemoRoleParam(`/api/v1/renovate-preset.json${download ? '?download=1' : ''}`),

  getOrgRenovatePreset: () => getJSON<Record<string, unknown>>('/api/v1/renovate-preset.json'),

  getAuditLog: (limit = 25) => getJSON<AuditLogResponse>(`/api/v1/audit?limit=${limit}`),

  getAuditJsonlUrl: (download = true) =>
    withDemoRoleParam(`/api/v1/audit?format=jsonl${download ? '&download=1' : ''}`),

  callMCP: (method: string, params?: Record<string, unknown>) =>
    sendJSON<MCPResponse>('/api/v1/mcp', 'POST', {
      jsonrpc: '2.0',
      id: Date.now(),
      method,
      params,
    }),

  globalSearch: (q: string) =>
    getJSON<GlobalSearchResponse>(`/api/v1/search?q=${encodeURIComponent(q)}`),

  getLicenses: (risk?: string) =>
    getJSON<LicenseSummaryResponse>(
      `/api/v1/licenses${risk ? '?risk=' + encodeURIComponent(risk) : ''}`
    ),

  getScorecards: () => getJSON<ScorecardsResponse>('/api/v1/scorecards'),

  evaluatePolicies: (params?: { app_id?: string; fail_on?: string }) => {
    const sp = new URLSearchParams();
    if (params?.app_id) sp.set('app_id', params.app_id);
    if (params?.fail_on) sp.set('fail_on', params.fail_on);
    const qs = sp.toString();
    return getJSON<PolicyEvaluationReport>(`/api/v1/policies/evaluate${qs ? '?' + qs : ''}`);
  },

  getPolicySchema: () => getJSON<PolicySchemaResponse>('/api/v1/policies/schema'),

  getTopology: () => getJSON<ServiceTopologyResponse>('/api/v1/topology'),

  getOTelServices: () => getJSON<OTelServicesResponse>('/api/v1/otel/services'),

  getRollupStatus: () => getJSON<RollupStatusResponse>('/api/v1/admin/rollups/status'),

  refreshRollups: () => sendJSON<RollupStatusResponse>('/api/v1/admin/rollups/refresh', 'POST'),

  getPosture: (params?: { severity?: string; app_id?: string }) => {
    const sp = new URLSearchParams();
    if (params?.severity) sp.set('severity', params.severity);
    if (params?.app_id) sp.set('app_id', params.app_id);
    const qs = sp.toString();
    return getJSON<PostureSummaryResponse>(`/api/v1/posture${qs ? '?' + qs : ''}`);
  },

  listVEX: (appId?: string) =>
    getJSON<VEXStatement[]>(`/api/v1/vex${appId ? '?app_id=' + encodeURIComponent(appId) : ''}`),

  saveVEX: (payload: VEXStatement) => sendJSON<VEXStatement>('/api/v1/vex', 'POST', payload),

  deleteVEX: (id: number) => sendJSON<{ status: string }>(`/api/v1/vex/${id}`, 'DELETE'),

  getOpenVEXUrl: () => withDemoRoleParam('/api/v1/vex?format=openvex'),

  getBriefingHtmlUrl: (download = false) =>
    withDemoRoleParam(`/api/v1/briefing?format=html${download ? '&download=1' : ''}`),

  getSlackDigest: () => getJSON<SlackDigestResponse>('/api/v1/integrations/slack/digest'),

  sendSlackDigest: () => sendJSON<SlackDigestResponse>('/api/v1/integrations/slack/digest', 'POST'),

  getServiceNowPreview: () => getJSON<ServiceNowPreviewResponse>('/api/v1/integrations/servicenow/preview'),

  syncServiceNow: () => sendJSON<ServiceNowPreviewResponse>('/api/v1/integrations/servicenow/sync', 'POST'),
  syncDX: () => sendJSON<DXSyncResponse>('/api/v1/integrations/dx/sync', 'POST'),

  getTeamsDigest: () => getJSON<TeamsCardResponse>('/api/v1/integrations/teams/digest'),
  sendTeamsDigest: () => sendJSON<TeamsCardResponse>('/api/v1/integrations/teams/digest', 'POST'),

  getJiraPreview: () => getJSON<JiraPreviewResponse>('/api/v1/integrations/jira/preview'),
  syncJira: () => sendJSON<JiraPreviewResponse>('/api/v1/integrations/jira/sync', 'POST'),

  getPagerDutyPreview: () => getJSON<PagerDutyPreviewResponse>('/api/v1/integrations/pagerduty/preview'),
  triggerPagerDuty: () => sendJSON<PagerDutyPreviewResponse>('/api/v1/integrations/pagerduty/trigger', 'POST'),

  createEnrollmentToken: (payload: { label?: string; app_name?: string; environment?: string; team?: string; max_uses?: number; ttl_minutes?: number }) =>
    sendJSON<EnrollmentTokenResponse>('/api/v1/enrollment/tokens', 'POST', payload),

  listFederationEnclaves: () => getJSON<FederationEnclavesResponse>('/api/v1/federation/enclaves'),

  listRuntimes: (runtime?: string) =>
    getJSON<RuntimeMatrixRow[]>(
      `/api/v1/runtimes${runtime ? '?runtime=' + encodeURIComponent(runtime) : ''}`
    ),

  listLegacyRadar: () => getJSON<ProcessView[]>('/api/v1/legacy'),

  getExportCSVUrl: () => withDemoRoleParam('/api/v1/export/inventory.csv'),

  listHosts: (platform?: string) =>
    getJSON<HostSummary[]>(
      `/api/v1/hosts${platform ? '?platform=' + encodeURIComponent(platform) : ''}`
    ),

  listComponents: (params?: { q?: string; ecosystem?: string; app_id?: string; limit?: number; offset?: number }) => {
    const sp = new URLSearchParams();
    if (params?.q) sp.set('q', params.q);
    if (params?.ecosystem) sp.set('ecosystem', params.ecosystem);
    if (params?.app_id) sp.set('app_id', params.app_id);
    if (params?.limit !== undefined && params.limit > 0) sp.set('limit', String(params.limit));
    if (params?.offset !== undefined && params.offset > 0) sp.set('offset', String(params.offset));
    const qs = sp.toString();
    return getJSON<ComponentView[]>(`/api/v1/components${qs ? '?' + qs : ''}`);
  },

  listVulnerabilities: (params?: { severity?: string; q?: string; app_id?: string }) => {
    const sp = new URLSearchParams();
    if (params?.severity) sp.set('severity', params.severity);
    if (params?.q) sp.set('q', params.q);
    if (params?.app_id) sp.set('app_id', params.app_id);
    const qs = sp.toString();
    return getJSON<VulnerabilitySummary[]>(`/api/v1/vulnerabilities${qs ? '?' + qs : ''}`);
  },

  getAgentFleet: () => getJSON<AgentFleetSummary>('/api/v1/agents'),

  getSyncStatus: () => getJSON<SyncStatus>('/api/v1/vulnerabilities/status'),

  triggerCVESync: async () => {
    const headers = authHeaders();
    const res = headers
      ? await fetch('/api/v1/vulnerabilities/sync', { method: 'POST', headers })
      : await fetch('/api/v1/vulnerabilities/sync', { method: 'POST' });
    if (!res.ok) {
      let msg = `Sync failed (${res.status})`;
      try {
        const body = await res.json();
        if (body?.error) msg = body.error;
      } catch {
        // keep status fallback
      }
      throw new Error(msg);
    }
    return res.json();
  },
};
