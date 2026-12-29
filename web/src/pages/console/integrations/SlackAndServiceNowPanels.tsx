import { useState } from 'react';
import { Check, Copy, MessageSquare, Send, ServerCog } from 'lucide-react';
import { api } from '../../../lib';
import type { ServiceNowPreviewResponse, SlackDigestResponse } from '../../../lib';

export function SlackDigestPanel({
  slack,
  canAdmin,
  copiedKey,
  onCopy,
  onSlackUpdated,
  onRefreshAudit,
}: {
  slack: SlackDigestResponse | null;
  canAdmin: boolean;
  copiedKey: string;
  onCopy: (key: string, text: string) => void;
  onSlackUpdated: (res: SlackDigestResponse) => void;
  onRefreshAudit: () => void;
}) {
  const [slackMsg, setSlackMsg] = useState('');
  const [showSlackJSON, setShowSlackJSON] = useState(false);
  const slackJSON = JSON.stringify(slack?.slack_payload || {}, null, 2);

  const handleSendSlack = async () => {
    setSlackMsg('Delivering digest...');
    try {
      const res = await api.sendSlackDigest();
      onSlackUpdated(res);
      setSlackMsg(res.delivery_note || (res.sent ? 'Delivered to Slack!' : 'Dry-run preview ready.'));
      onRefreshAudit();
    } catch (e) {
      setSlackMsg(String(e));
    }
  };

  return (
    <div className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/60 p-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex items-start gap-3">
          <MessageSquare className="mt-0.5 h-5 w-5 shrink-0 text-emerald-400" />
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-sm font-bold text-white">Slack Real-Time Alerts &amp; Weekly Executive Digest</h3>
              <span
                className={`rounded border px-2 py-0.5 font-mono text-[10px] uppercase ${
                  slack?.webhook_configured
                    ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                    : 'border-amber-500/40 bg-amber-500/10 text-amber-300'
                }`}
              >
                {slack?.webhook_configured ? 'Webhook Active' : 'Preview Mode (Set KARON_WEBHOOK_URL)'}
              </span>
            </div>
            <p className="mt-1 text-xs text-slate-400">
              Set <code className="text-slate-300">KARON_WEBHOOK_URL</code> +{' '}
              <code className="text-slate-300">KARON_DIGEST_INTERVAL=168h</code> on{' '}
              <code className="text-slate-300">karon-server</code> to deliver weekly Block Kit scorecards automatically.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={() => setShowSlackJSON((v) => !v)}
            className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
          >
            {showSlackJSON ? 'Hide Block Kit JSON' : 'Preview Block Kit JSON'}
          </button>
          <button
            onClick={() => onCopy('slack', slackJSON)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
          >
            {copiedKey === 'slack' ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
            {copiedKey === 'slack' ? 'Copied' : 'Copy JSON'}
          </button>
          <button
            onClick={handleSendSlack}
            disabled={!canAdmin}
            title={!canAdmin ? 'Admin RBAC role required to trigger Slack delivery' : undefined}
            className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-40"
          >
            <Send className="h-3.5 w-3.5" /> {canAdmin ? 'Test / Send Digest' : 'Admin Only'}
          </button>
        </div>
      </div>

      <div className="rounded-lg border border-slate-800 bg-slate-950/80 p-3.5 text-xs text-slate-200">
        {slack?.summary_text}
      </div>
      {slackMsg && <div className="text-xs text-cyan-300">{slackMsg}</div>}
      {showSlackJSON && (
        <pre className="max-h-72 overflow-auto rounded-lg border border-slate-800 bg-slate-950 p-3.5 font-mono text-[11px] text-emerald-300">
          {slackJSON}
        </pre>
      )}
    </div>
  );
}

export function ServiceNowPanel({
  snow,
  canAdmin,
  copiedKey,
  onCopy,
  onSnowUpdated,
  onRefreshAudit,
}: {
  snow: ServiceNowPreviewResponse | null;
  canAdmin: boolean;
  copiedKey: string;
  onCopy: (key: string, text: string) => void;
  onSnowUpdated: (res: ServiceNowPreviewResponse) => void;
  onRefreshAudit: () => void;
}) {
  const [snowMsg, setSnowMsg] = useState('');
  const [snowTab, setSnowTab] = useState<'incidents' | 'cmdb'>('incidents');
  const snowJSON = JSON.stringify(snowTab === 'incidents' ? snow?.incidents || [] : snow?.cmdb_records || [], null, 2);

  const handleSyncServiceNow = async () => {
    setSnowMsg('Evaluating ServiceNow sync...');
    try {
      const res = await api.syncServiceNow();
      onSnowUpdated(res);
      setSnowMsg(res.sync_note || 'Preview ready.');
      onRefreshAudit();
    } catch (e) {
      setSnowMsg(String(e));
    }
  };

  return (
    <div className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/60 p-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex items-start gap-3">
          <ServerCog className="mt-0.5 h-5 w-5 shrink-0 text-cyan-400" />
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-sm font-bold text-white">ServiceNow CMDB &amp; Security Incident Sync</h3>
              <span
                className={`rounded border px-2 py-0.5 font-mono text-[10px] uppercase ${
                  snow?.live_connected
                    ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                    : 'border-cyan-500/35 bg-cyan-500/10 text-cyan-300'
                }`}
              >
                {snow?.live_connected ? 'Live Instance Connected' : 'Offline Preview · Zero Creds Needed'}
              </span>
            </div>
            <p className="mt-1 text-xs text-slate-400">
              Models <strong className="text-slate-200">{snow?.cmdb_records?.length || 0}</strong>{' '}
              <code className="text-slate-300">cmdb_ci_appl</code> CIs (with live runtime &amp; Git repo) and{' '}
              <strong className="text-rose-300">{snow?.incidents?.length || 0}</strong> P0 Security{' '}
              <code className="text-slate-300">incident</code> tickets (KEVs, expired TLS, critical posture). Enable
              live Table API push with <code className="text-slate-300">KARON_SERVICENOW_INSTANCE</code>,{' '}
              <code className="text-slate-300">KARON_SERVICENOW_USER</code>, and{' '}
              <code className="text-slate-300">KARON_SERVICENOW_PASSWORD</code>.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={() => onCopy('snow', snowJSON)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
          >
            {copiedKey === 'snow' ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
            {copiedKey === 'snow' ? 'Copied' : 'Copy Payload'}
          </button>
          <button
            onClick={handleSyncServiceNow}
            disabled={!canAdmin}
            title={!canAdmin ? 'Admin RBAC role required to push ServiceNow sync' : undefined}
            className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-600/20 px-3 py-1.5 text-xs font-semibold text-cyan-200 hover:bg-cyan-600/30 disabled:cursor-not-allowed disabled:opacity-40"
          >
            <Send className="h-3.5 w-3.5" /> {canAdmin ? 'Test ServiceNow Sync' : 'Admin Only'}
          </button>
        </div>
      </div>

      <div className="flex items-center gap-2">
        <button
          onClick={() => setSnowTab('incidents')}
          className={`rounded-lg px-3 py-1.5 text-xs font-semibold ${
            snowTab === 'incidents' ? 'bg-indigo-600 text-white' : 'bg-slate-950 text-slate-400 hover:text-slate-200'
          }`}
        >
          Security Incidents ({snow?.incidents?.length || 0})
        </button>
        <button
          onClick={() => setSnowTab('cmdb')}
          className={`rounded-lg px-3 py-1.5 text-xs font-semibold ${
            snowTab === 'cmdb' ? 'bg-indigo-600 text-white' : 'bg-slate-950 text-slate-400 hover:text-slate-200'
          }`}
        >
          CMDB CIs (`cmdb_ci_appl`: {snow?.cmdb_records?.length || 0})
        </button>
      </div>

      {snowMsg && <div className="text-xs text-cyan-300">{snowMsg}</div>}
      <pre className="max-h-72 overflow-auto rounded-lg border border-slate-800 bg-slate-950 p-3.5 font-mono text-[11px] text-cyan-200">
        {snowJSON}
      </pre>
    </div>
  );
}

export function DxCatalogSyncPanel({ canAdmin, onRefreshAudit }: { canAdmin: boolean; onRefreshAudit: () => void }) {
  const [dxMsg, setDxMsg] = useState('');

  const handleSyncDX = async () => {
    setDxMsg('Syncing service catalog to DX...');
    try {
      const res = await api.syncDX();
      setDxMsg(res.sync_note || `Synced ${res.synced_count}/${res.total_entities} entities.`);
      onRefreshAudit();
    } catch (e) {
      setDxMsg(String(e));
    }
  };

  return (
    <div className="space-y-3 rounded-xl border border-indigo-500/30 bg-slate-900/60 p-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h3 className="text-sm font-bold text-white">DX (getdx.com) Engineering Catalog Sync</h3>
          <p className="mt-1 text-xs text-slate-400">
            Push Karon&apos;s live runtime hygiene scorecards and ownership entities directly to DX via{' '}
            <code className="text-slate-300">POST /api/v1/integrations/dx/sync</code> (configure{' '}
            <code className="text-slate-300">KARON_DX_API_TOKEN</code>).
          </p>
        </div>
        <button
          onClick={handleSyncDX}
          disabled={!canAdmin}
          title={!canAdmin ? 'Admin RBAC role required to push DX catalog sync' : undefined}
          className="inline-flex items-center gap-1.5 rounded-lg border border-indigo-500/40 bg-indigo-600/20 px-3 py-1.5 text-xs font-semibold text-indigo-200 hover:bg-indigo-600/30 disabled:cursor-not-allowed disabled:opacity-40"
        >
          <Send className="h-3.5 w-3.5" /> {canAdmin ? 'Sync Catalog to DX' : 'Admin Only'}
        </button>
      </div>
      {dxMsg && <div className="text-xs text-indigo-300">{dxMsg}</div>}
    </div>
  );
}
