import { useState } from 'react';
import { Bot, MessageSquare, Send } from 'lucide-react';
import { api } from '../../../lib';
import type { BotStatusResponse, ProactiveKEVAlertResponse } from '../../../lib';

const SLACK_SLASH_COMMANDS: readonly { cmd: string; desc: string }[] = [
  { cmd: '/karon cve', desc: 'Memory-loaded blast radius & fix version for a CVE ID' },
  { cmd: '/karon blast', desc: 'Affected apps, hosts & attack paths for a package' },
  { cmd: '/karon top-fixes', desc: 'Highest-leverage Top-3 upgrades across the fleet' },
  { cmd: '/karon fix', desc: 'Preview or open a guardrailed Remediation Fix PR' },
  { cmd: '/karon draft-vex', desc: 'Propose an isolated OpenVEX draft for human review' },
  { cmd: '/karon draft-incident', desc: 'Generate a sanitized SOC incident response brief' },
];

function BotStatusBadges({ botStatus }: { botStatus: BotStatusResponse | null }) {
  const allowedCount = botStatus?.allowed_repos_count ?? 0;
  return (
    <div className="flex flex-wrap items-center gap-2">
      <h3 className="text-sm font-bold text-white">Slack Interactive SOC &amp; Fix Bot</h3>
      <span
        className={`rounded border px-2 py-0.5 font-mono text-[10px] uppercase ${
          botStatus?.slack_bot_enabled
            ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
            : 'border-slate-700 bg-slate-800 text-slate-400'
        }`}
      >
        Slash Bot: {botStatus?.slack_bot_enabled ? 'Active' : 'Not Configured'}
      </span>
      <span
        className={`rounded border px-2 py-0.5 font-mono text-[10px] uppercase ${
          botStatus?.slack_webhook_enabled
            ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
            : 'border-amber-500/40 bg-amber-500/10 text-amber-300'
        }`}
      >
        Webhook: {botStatus?.slack_webhook_enabled ? 'Active' : 'Preview Only'}
      </span>
      <span
        className={`rounded border px-2 py-0.5 font-mono text-[10px] uppercase ${
          botStatus?.pr_bot_enabled
            ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
            : 'border-indigo-500/40 bg-indigo-500/15 text-indigo-200'
        }`}
      >
        PR Bot:{' '}
        {botStatus?.pr_bot_enabled
          ? `Live (${allowedCount} repo${allowedCount === 1 ? '' : 's'})`
          : 'Dry-Run Mode'}
      </span>
      <span
        className={`rounded border px-2 py-0.5 font-mono text-[10px] uppercase ${
          botStatus?.llm_enabled
            ? 'border-fuchsia-500/45 bg-fuchsia-500/15 text-fuchsia-200'
            : 'border-slate-700 bg-slate-800 text-slate-400'
        }`}
      >
        BYO-LLM: {botStatus?.llm_enabled ? botStatus.llm_model || 'Enabled' : 'Deterministic Only'}
      </span>
    </div>
  );
}

interface Props {
  botStatus: BotStatusResponse | null;
  canAdmin: boolean;
  onRefreshAudit: () => void;
}

export function SlackSocBotPanel({ botStatus, canAdmin, onRefreshAudit }: Props) {
  const [testAlert, setTestAlert] = useState<ProactiveKEVAlertResponse | null>(null);
  const [testAlertLoading, setTestAlertLoading] = useState(false);
  const [testAlertErr, setTestAlertErr] = useState('');
  const [testAlertChannel, setTestAlertChannel] = useState('');
  const [showTestAlertJSON, setShowTestAlertJSON] = useState(false);

  const handleSlackTestAlert = async (send: boolean) => {
    if (!canAdmin) return;
    setTestAlertLoading(true);
    setTestAlertErr('');
    try {
      const res = await api.sendSlackTestAlert({
        send,
        channel: testAlertChannel.trim() || undefined,
      });
      setTestAlert(res);
      onRefreshAudit();
    } catch (e) {
      setTestAlertErr(String(e));
    } finally {
      setTestAlertLoading(false);
    }
  };

  return (
    <div className="rounded-xl border border-indigo-500/35 bg-slate-900/65 p-5 space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex items-start gap-3">
          <Bot className="mt-0.5 h-5 w-5 shrink-0 text-indigo-400" />
          <div>
            <BotStatusBadges botStatus={botStatus} />
            <p className="mt-1 text-xs text-slate-400">
              Query live blast radius, trigger guardrailed Remediation Fix PRs (human merge required, max{' '}
              <strong className="text-slate-200">{botStatus?.pr_bot_max_open_prs ?? 3}</strong> open PRs /{' '}
              <strong className="text-slate-200">{botStatus?.pr_bot_cooldown_hours ?? 24}h</strong> cooldown), and
              stage fail-closed OpenVEX drafts directly from Slack.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <input
            type="text"
            value={testAlertChannel}
            onChange={(e) => setTestAlertChannel(e.target.value)}
            aria-label="Optional Slack channel"
            placeholder="#secops-alerts (optional)"
            disabled={!canAdmin}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:border-indigo-500 focus:outline-none disabled:opacity-45"
          />
          <button
            onClick={() => handleSlackTestAlert(false)}
            disabled={!canAdmin || testAlertLoading}
            title={!canAdmin ? 'Admin RBAC role required to preview interactive KEV alerts' : undefined}
            className="inline-flex items-center gap-1.5 rounded-lg border border-indigo-500/45 bg-indigo-600/20 px-3 py-1.5 text-xs font-semibold text-indigo-100 hover:bg-indigo-600/35 disabled:cursor-not-allowed disabled:opacity-40"
          >
            <MessageSquare className="h-3.5 w-3.5" /> Preview Interactive KEV Alert
          </button>
          <button
            onClick={() => handleSlackTestAlert(true)}
            disabled={!canAdmin || testAlertLoading}
            title={!canAdmin ? 'Admin RBAC role required to deliver interactive Slack alerts' : undefined}
            className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-40"
          >
            <Send className="h-3.5 w-3.5" /> Send Test Alert to Slack
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
        {SLACK_SLASH_COMMANDS.map((item) => (
          <div key={item.cmd} className="rounded-lg border border-slate-800 bg-slate-950/75 px-3 py-2 text-xs">
            <code className="font-mono font-semibold text-indigo-300">{item.cmd}</code>
            <p className="mt-0.5 text-[11px] text-slate-400">{item.desc}</p>
          </div>
        ))}
      </div>

      {testAlertErr && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-950/30 px-3 py-2 text-xs text-rose-200">
          {testAlertErr}
        </div>
      )}

      {testAlert && (
        <div className="space-y-2.5 rounded-lg border border-indigo-500/35 bg-slate-950/85 p-3.5 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="rounded border border-rose-500/40 bg-rose-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold text-rose-200">
                {testAlert.kev_count} KEV{testAlert.kev_count === 1 ? '' : 's'}
              </span>
              <span className="rounded border border-emerald-500/40 bg-emerald-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold text-emerald-200">
                {testAlert.confirmed_loaded_count} Confirmed Loaded
              </span>
              <span className="font-medium text-cyan-300">{testAlert.delivery_note}</span>
            </div>
            <button
              onClick={() => setShowTestAlertJSON((v) => !v)}
              className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] text-slate-300 hover:bg-slate-800"
            >
              {showTestAlertJSON ? 'Hide Alert JSON' : 'Show Alert JSON'}
            </button>
          </div>
          <div className="text-slate-200">{testAlert.summary_text}</div>
          {showTestAlertJSON && (
            <pre className="max-h-64 overflow-auto rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-[11px] text-emerald-300">
              {JSON.stringify(testAlert.slack_payload || {}, null, 2)}
            </pre>
          )}
        </div>
      )}
    </div>
  );
}
