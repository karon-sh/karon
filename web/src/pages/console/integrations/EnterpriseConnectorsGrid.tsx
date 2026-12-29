import { useState } from 'react';
import { Check, Copy, GitPullRequest, Send, ShieldCheck } from 'lucide-react';
import { api } from '../../../lib';
import type { JiraPreviewResponse, PagerDutyPreviewResponse, TeamsCardResponse } from '../../../lib';

function TeamsConnectorCard({
  teams,
  canAdmin,
  copiedKey,
  onCopy,
  onUpdated,
  onRefreshAudit,
}: {
  teams: TeamsCardResponse | null;
  canAdmin: boolean;
  copiedKey: string;
  onCopy: (key: string, text: string) => void;
  onUpdated: (res: TeamsCardResponse) => void;
  onRefreshAudit: () => void;
}) {
  const [msg, setMsg] = useState('');

  const handleSend = async () => {
    setMsg('Delivering Adaptive Card 1.4...');
    try {
      const res = await api.sendTeamsDigest();
      onUpdated(res);
      setMsg(res.delivery_note || (res.sent ? 'Delivered to Microsoft Teams!' : 'Dry-run preview ready.'));
      onRefreshAudit();
    } catch (e) {
      setMsg(String(e));
    }
  };

  return (
    <div className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/60 p-4">
      <div className="flex items-center justify-between gap-2">
        <h3 className="text-sm font-bold text-white">Microsoft Teams Adaptive Cards</h3>
        <span
          className={`rounded border px-1.5 py-0.5 font-mono text-[10px] uppercase ${
            teams?.webhook_configured
              ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
              : 'border-slate-700 bg-slate-800 text-slate-400'
          }`}
        >
          {teams?.webhook_configured ? 'Live' : 'Preview'}
        </span>
      </div>
      <p className="text-xs text-slate-400">
        Adaptive Card 1.4 executive digest with per-team webhook routing (
        <code className="text-slate-300">KARON_TEAMS_WEBHOOK_URL</code>).
      </p>
      {teams?.summary_text && (
        <div className="line-clamp-3 rounded-lg border border-slate-800 bg-slate-950/80 p-2.5 text-[11px] text-slate-300">
          {teams.summary_text}
        </div>
      )}
      <div className="flex flex-wrap items-center gap-2">
        <button
          onClick={handleSend}
          disabled={!canAdmin}
          className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-indigo-500 disabled:opacity-40"
        >
          <Send className="h-3.5 w-3.5" /> Send Teams Card
        </button>
        {teams && (
          <button
            onClick={() => onCopy('teams-card', JSON.stringify(teams.adaptive_card, null, 2))}
            className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
          >
            {copiedKey === 'teams-card' ? (
              <Check className="h-3.5 w-3.5 text-emerald-400" />
            ) : (
              <Copy className="h-3.5 w-3.5" />
            )}
            JSON
          </button>
        )}
      </div>
      {msg && <p className="text-[11px] text-cyan-300">{msg}</p>}
    </div>
  );
}

function JiraConnectorCard({
  jira,
  canAdmin,
  onUpdated,
  onRefreshAudit,
}: {
  jira: JiraPreviewResponse | null;
  canAdmin: boolean;
  onUpdated: (res: JiraPreviewResponse) => void;
  onRefreshAudit: () => void;
}) {
  const [msg, setMsg] = useState('');

  const handleSync = async () => {
    setMsg('Syncing Jira remediation epics...');
    try {
      const res = await api.syncJira();
      onUpdated(res);
      setMsg(res.sync_note || `${res.issues?.length || 0} remediation epics ready.`);
      onRefreshAudit();
    } catch (e) {
      setMsg(String(e));
    }
  };

  return (
    <div className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/60 p-4">
      <div className="flex items-center justify-between gap-2">
        <h3 className="text-sm font-bold text-white">Jira Remediation Epics</h3>
        <span className="rounded border border-indigo-500/40 bg-indigo-500/15 px-1.5 py-0.5 font-mono text-[10px] text-indigo-300">
          {jira?.issues?.length ?? 0} epic(s) · {jira?.project_key || 'SEC'}
        </span>
      </div>
      <p className="text-xs text-slate-400">
        Idempotent Jira epics embedding live <strong>Renovate</strong>, <strong>Claude Code</strong> &amp;{' '}
        <strong>Copilot</strong> fix prompts (<code className="text-slate-300">KARON_JIRA_*</code>).
      </p>
      {jira && (jira.issues || []).length > 0 && (
        <div className="max-h-28 space-y-1.5 overflow-y-auto">
          {jira.issues.slice(0, 3).map((iss) => (
            <div key={iss.app_id} className="rounded border border-slate-800 bg-slate-950/80 px-2.5 py-1.5 text-[11px]">
              <span className="font-semibold text-white">{iss.app_name}</span>{' '}
              <span className="text-amber-300">({iss.priority})</span> · {iss.action_count} actions
            </div>
          ))}
        </div>
      )}
      <button
        onClick={handleSync}
        disabled={!canAdmin}
        className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-40"
      >
        <GitPullRequest className="h-3.5 w-3.5" /> Sync Jira Epics
      </button>
      {msg && <p className="text-[11px] text-cyan-300">{msg}</p>}
    </div>
  );
}

function PagerDutyConnectorCard({
  pagerDuty,
  canAdmin,
  onUpdated,
  onRefreshAudit,
}: {
  pagerDuty: PagerDutyPreviewResponse | null;
  canAdmin: boolean;
  onUpdated: (res: PagerDutyPreviewResponse) => void;
  onRefreshAudit: () => void;
}) {
  const [msg, setMsg] = useState('');

  const handleTrigger = async () => {
    setMsg('Evaluating PagerDuty Events API v2 triggers...');
    try {
      const res = await api.triggerPagerDuty();
      onUpdated(res);
      setMsg(res.sync_note || `${res.events?.length || 0} KEV escalation(s) prepared.`);
      onRefreshAudit();
    } catch (e) {
      setMsg(String(e));
    }
  };

  return (
    <div className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/60 p-4">
      <div className="flex items-center justify-between gap-2">
        <h3 className="text-sm font-bold text-white">PagerDuty KEV Escalation</h3>
        <span className="rounded border border-rose-500/40 bg-rose-500/15 px-1.5 py-0.5 font-mono text-[10px] text-rose-300">
          {pagerDuty?.events?.length ?? 0} P1 KEV(s)
        </span>
      </div>
      <p className="text-xs text-slate-400">
        Deterministic Events API v2 (<code className="text-slate-300">karon-kev::app::cve</code>) with per-team
        routing keys (<code className="text-slate-300">KARON_PAGERDUTY_ROUTING_KEY</code>).
      </p>
      <button
        onClick={handleTrigger}
        disabled={!canAdmin}
        className="inline-flex items-center gap-1.5 rounded-lg bg-rose-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-rose-500 disabled:opacity-40"
      >
        <ShieldCheck className="h-3.5 w-3.5" /> Escalate Active KEVs
      </button>
      {msg && <p className="text-[11px] text-cyan-300">{msg}</p>}
    </div>
  );
}

interface Props {
  teams: TeamsCardResponse | null;
  jira: JiraPreviewResponse | null;
  pagerDuty: PagerDutyPreviewResponse | null;
  canAdmin: boolean;
  copiedKey: string;
  onCopy: (key: string, text: string) => void;
  onTeamsUpdated: (res: TeamsCardResponse) => void;
  onJiraUpdated: (res: JiraPreviewResponse) => void;
  onPagerDutyUpdated: (res: PagerDutyPreviewResponse) => void;
  onRefreshAudit: () => void;
}

export function EnterpriseConnectorsGrid({
  teams,
  jira,
  pagerDuty,
  canAdmin,
  copiedKey,
  onCopy,
  onTeamsUpdated,
  onJiraUpdated,
  onPagerDutyUpdated,
  onRefreshAudit,
}: Props) {
  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
      <TeamsConnectorCard
        teams={teams}
        canAdmin={canAdmin}
        copiedKey={copiedKey}
        onCopy={onCopy}
        onUpdated={onTeamsUpdated}
        onRefreshAudit={onRefreshAudit}
      />
      <JiraConnectorCard
        jira={jira}
        canAdmin={canAdmin}
        onUpdated={onJiraUpdated}
        onRefreshAudit={onRefreshAudit}
      />
      <PagerDutyConnectorCard
        pagerDuty={pagerDuty}
        canAdmin={canAdmin}
        onUpdated={onPagerDutyUpdated}
        onRefreshAudit={onRefreshAudit}
      />
    </div>
  );
}
