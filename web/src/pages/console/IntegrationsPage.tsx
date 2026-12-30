import { useEffect, useState } from 'react';
import { api } from '../../lib';
import type {
  AuditLogResponse,
  BotStatusResponse,
  FederationEnclavesResponse,
  IntelBundleStatusResponse,
  JiraPreviewResponse,
  OTelServicesResponse,
  PagerDutyPreviewResponse,
  RollupStatusResponse,
  ServiceNowPreviewResponse,
  SlackDigestResponse,
  TeamsCardResponse,
} from '../../lib';
import { ExecutiveBriefingBanner, McpServerPanel, OrgRenovatePanel } from './integrations/McpAndRenovatePanels';
import { DxCatalogSyncPanel, ServiceNowPanel, SlackDigestPanel } from './integrations/SlackAndServiceNowPanels';
import { SlackSocBotPanel } from './integrations/SlackSocBotPanel';
import { AuditStreamPanel } from './integrations/AuditStreamPanel';
import { EnterpriseConnectorsGrid } from './integrations/EnterpriseConnectorsGrid';
import { EnrollmentAndFederationPanels } from './integrations/EnrollmentAndFederationPanels';
import { IntelBundlePanel } from './integrations/IntelBundlePanel';
import { OtelAndRollupsPanel } from './integrations/OtelAndRollupsPanel';

export function IntegrationsPage({
  canAdmin = true,
  role = 'admin',
}: {
  canAdmin?: boolean;
  role?: string;
} = {}) {
  const canReadAudit = role === 'admin' || role === 'security_auditor';
  const [slack, setSlack] = useState<SlackDigestResponse | null>(null);
  const [snow, setSnow] = useState<ServiceNowPreviewResponse | null>(null);
  const [orgPreset, setOrgPreset] = useState<Record<string, unknown> | null>(null);
  const [auditLog, setAuditLog] = useState<AuditLogResponse | null>(null);
  const [teams, setTeams] = useState<TeamsCardResponse | null>(null);
  const [jira, setJira] = useState<JiraPreviewResponse | null>(null);
  const [pagerDuty, setPagerDuty] = useState<PagerDutyPreviewResponse | null>(null);
  const [enclaves, setEnclaves] = useState<FederationEnclavesResponse | null>(null);
  const [intelStatus, setIntelStatus] = useState<IntelBundleStatusResponse | null>(null);
  const [botStatus, setBotStatus] = useState<BotStatusResponse | null>(null);
  const [otelServices, setOtelServices] = useState<OTelServicesResponse | null>(null);
  const [rollupStatus, setRollupStatus] = useState<RollupStatusResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState('');
  const [copiedKey, setCopiedKey] = useState('');

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setLoadError('');
    Promise.all([
      api.getSlackDigest(),
      api.getServiceNowPreview(),
      api.getOrgRenovatePreset().catch(() => null),
      canReadAudit ? api.getAuditLog(12).catch(() => null) : Promise.resolve(null),
      api.getTeamsDigest().catch(() => null),
      api.getJiraPreview().catch(() => null),
      api.getPagerDutyPreview().catch(() => null),
      api.listFederationEnclaves().catch(() => null),
      canAdmin ? api.getIntelBundleStatus().catch(() => null) : Promise.resolve(null),
      api.getBotStatus().catch(() => null),
      api.getOTelServices().catch(() => null),
      canAdmin ? api.getRollupStatus().catch(() => null) : Promise.resolve(null),
    ])
      .then(([sl, sn, pr, au, tm, jr, pd, enc, intel, bots, otel, rollups]) => {
        if (cancelled) return;
        setSlack(sl);
        setSnow(sn);
        setOrgPreset(pr);
        setAuditLog(au);
        setTeams(tm);
        setJira(jr);
        setPagerDuty(pd);
        setEnclaves(enc);
        if (intel && typeof intel === 'object' && 'intel_counts' in intel) {
          setIntelStatus(intel);
        }
        if (bots && typeof bots === 'object' && 'pr_bot_enabled' in bots) {
          setBotStatus(bots);
        }
        if (otel && typeof otel === 'object' && Array.isArray(otel.services)) {
          setOtelServices(otel);
        } else {
          setOtelServices(null);
        }
        if (rollups && typeof rollups === 'object' && 'app_rollup_count' in rollups) {
          setRollupStatus(rollups);
        } else {
          setRollupStatus(null);
        }
      })
      .catch((e) => {
        if (!cancelled) setLoadError(String(e));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [canReadAudit, canAdmin]);

  const copy = (key: string, text: string) => {
    navigator.clipboard?.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(''), 1800);
  };

  const refreshAuditIfAllowed = () => {
    if (canReadAudit) {
      api.getAuditLog(12).then(setAuditLog).catch(() => null);
    }
  };

  if (loading) {
    return (
      <div className="py-12 text-center text-sm text-slate-400">
        Loading Slack, ServiceNow, Renovate, MCP &amp; SIEM integrations...
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {loadError && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-950/30 p-4 text-xs text-rose-200">
          Failed to load integration previews: {loadError}
        </div>
      )}

      <ExecutiveBriefingBanner />
      <OtelAndRollupsPanel
        otelServices={otelServices}
        rollupStatus={rollupStatus}
        canAdmin={canAdmin}
        copiedKey={copiedKey}
        onCopy={copy}
        onRollupStatusUpdated={setRollupStatus}
        onRefreshAudit={refreshAuditIfAllowed}
      />
      <McpServerPanel copiedKey={copiedKey} onCopy={copy} onRefreshAudit={refreshAuditIfAllowed} />
      <OrgRenovatePanel orgPreset={orgPreset} copiedKey={copiedKey} onCopy={copy} />
      <SlackSocBotPanel botStatus={botStatus} canAdmin={canAdmin} onRefreshAudit={refreshAuditIfAllowed} />
      <SlackDigestPanel
        slack={slack}
        canAdmin={canAdmin}
        copiedKey={copiedKey}
        onCopy={copy}
        onSlackUpdated={setSlack}
        onRefreshAudit={refreshAuditIfAllowed}
      />
      <ServiceNowPanel
        snow={snow}
        canAdmin={canAdmin}
        copiedKey={copiedKey}
        onCopy={copy}
        onSnowUpdated={setSnow}
        onRefreshAudit={refreshAuditIfAllowed}
      />
      <DxCatalogSyncPanel canAdmin={canAdmin} onRefreshAudit={refreshAuditIfAllowed} />
      <AuditStreamPanel canReadAudit={canReadAudit} auditLog={auditLog} copiedKey={copiedKey} onCopy={copy} />
      <EnterpriseConnectorsGrid
        teams={teams}
        jira={jira}
        pagerDuty={pagerDuty}
        canAdmin={canAdmin}
        copiedKey={copiedKey}
        onCopy={copy}
        onTeamsUpdated={setTeams}
        onJiraUpdated={setJira}
        onPagerDutyUpdated={setPagerDuty}
        onRefreshAudit={refreshAuditIfAllowed}
      />
      <IntelBundlePanel
        intelStatus={intelStatus}
        canAdmin={canAdmin}
        onStatusUpdated={setIntelStatus}
        onRefreshAudit={refreshAuditIfAllowed}
      />
      <EnrollmentAndFederationPanels
        enclaves={enclaves}
        canAdmin={canAdmin}
        copiedKey={copiedKey}
        onCopy={copy}
        onRefreshAudit={refreshAuditIfAllowed}
      />
    </div>
  );
}
