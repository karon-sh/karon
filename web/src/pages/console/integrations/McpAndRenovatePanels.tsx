import { useState } from 'react';
import { Bot, Check, Copy, Download, ExternalLink, FileText, GitPullRequest, Send } from 'lucide-react';
import { api } from '../../../lib';

const ORG_PRESET_SNIPPET = `{
  "$schema": "https://docs.renovatebot.com/renovate-schema.json",
  "extends": [
    "https://karon.internal:8080/api/v1/renovate-preset.json"
  ]
}`;

const MCP_SNIPPETS: Record<'claude' | 'copilot' | 'stdio', string> = {
  claude: `# Register Karon's read-only live runtime MCP server in Claude Code:
claude mcp add --transport http karon https://karon.internal:8080/api/v1/mcp \\
  --header "Authorization: Bearer \${KARON_READ_API_KEY}"

# Ask Claude Code directly:
# "Use karon_search_blast_radius to check CVE-2021-44228 and call karon_get_fix_kit for warehouse-erp-legacy::prod"`,
  copilot: `// .vscode/mcp.json (GitHub Copilot Agent Mode & VS Code MCP)
{
  "servers": {
    "karon-runtime-atlas": {
      "type": "http",
      "url": "https://karon.internal:8080/api/v1/mcp",
      "headers": {
        "Authorization": "Bearer \${input:karon_read_token}"
      }
    }
  }
}`,
  stdio: `// Air-gapped / local stdio MCP server (reads directly from SQLite or PostgreSQL, zero open port):
{
  "mcpServers": {
    "karon": {
      "command": "/usr/local/bin/karon-server",
      "args": ["--mcp-stdio", "--db=/var/lib/karon/karon.db"]
    }
  }
}`,
};

export function ExecutiveBriefingBanner() {
  return (
    <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-indigo-500/40 bg-gradient-to-r from-indigo-950/40 via-slate-900 to-cyan-950/30 p-5">
      <div className="flex items-start gap-3">
        <FileText className="mt-0.5 h-6 w-6 shrink-0 text-indigo-400" />
        <div>
          <h3 className="text-sm font-bold text-white">One-Click Executive CTO / CISO Boardroom Briefing</h3>
          <p className="mt-1 text-xs text-slate-300">
            Clean, self-contained white-background print-to-PDF deck combining Org Hygiene Grade, Attack Paths, DORA/PCI
            readiness, High-Risk Licenses, and Team League Table.
          </p>
        </div>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <a
          href={api.getBriefingHtmlUrl(false)}
          target="_blank"
          rel="noreferrer"
          className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-2 text-xs font-semibold text-white transition hover:bg-indigo-500"
        >
          <ExternalLink className="h-3.5 w-3.5" /> Open Print / PDF Briefing
        </a>
        <a
          href={api.getBriefingHtmlUrl(true)}
          download="karon-executive-briefing.html"
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800"
        >
          <Download className="h-3.5 w-3.5" /> Download HTML
        </a>
      </div>
    </div>
  );
}

export function McpServerPanel({
  copiedKey,
  onCopy,
  onRefreshAudit,
}: {
  copiedKey: string;
  onCopy: (key: string, text: string) => void;
  onRefreshAudit: () => void;
}) {
  const [mcpPreview, setMcpPreview] = useState('');
  const [mcpMode, setMcpMode] = useState<'claude' | 'copilot' | 'stdio'>('claude');

  const handleTestMCP = async () => {
    setMcpPreview('Querying POST /api/v1/mcp (tools/list)...');
    try {
      const res = await api.callMCP('tools/list');
      setMcpPreview(JSON.stringify(res, null, 2));
      onRefreshAudit();
    } catch (e) {
      setMcpPreview(`MCP test error: ${String(e)}`);
    }
  };

  return (
    <div className="space-y-4 rounded-xl border border-fuchsia-500/35 bg-slate-900/60 p-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex items-start gap-3">
          <Bot className="mt-0.5 h-5 w-5 shrink-0 text-fuchsia-400" />
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-sm font-bold text-white">
                Read-Only MCP Server for Claude Code &amp; GitHub Copilot
              </h3>
              <span className="rounded border border-emerald-500/40 bg-emerald-500/15 px-2 py-0.5 font-mono text-[10px] uppercase text-emerald-300">
                7 Live Tools · HTTP + Stdio
              </span>
            </div>
            <p className="mt-1 text-xs text-slate-400">
              Connect Claude Code, GitHub Copilot (VS Code), or Cursor directly to{' '}
              <code className="text-slate-300">POST /api/v1/mcp</code> (or air-gapped{' '}
              <code className="text-slate-300">karon-server --mcp-stdio</code>) so AI coding agents can query live CVE
              blast radius, EOL runtimes, attack paths, policy violations, and Mend Renovate fix kits — strictly
              read-only, RBAC-scoped, with zero host IPs or secrets exposed.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={() => onCopy('mcp', MCP_SNIPPETS[mcpMode])}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
          >
            {copiedKey === 'mcp' ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
            {copiedKey === 'mcp' ? 'Copied' : 'Copy Config'}
          </button>
          <button
            onClick={handleTestMCP}
            className="inline-flex items-center gap-1.5 rounded-lg bg-fuchsia-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-fuchsia-500"
          >
            <Send className="h-3.5 w-3.5" /> Test Live tools/list
          </button>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        {(
          [
            ['claude', 'Claude Code CLI'],
            ['copilot', 'GitHub Copilot (.vscode/mcp.json)'],
            ['stdio', 'Local / Air-Gapped (--mcp-stdio)'],
          ] as const
        ).map(([id, label]) => (
          <button
            key={id}
            onClick={() => setMcpMode(id)}
            className={`rounded-lg px-3 py-1.5 text-xs font-semibold ${
              mcpMode === id ? 'bg-fuchsia-600 text-white' : 'bg-slate-950 text-slate-400 hover:text-slate-200'
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-3.5 font-mono text-[11px] text-fuchsia-200">
        {MCP_SNIPPETS[mcpMode]}
      </pre>

      {mcpPreview && (
        <pre className="max-h-64 overflow-auto rounded-lg border border-fuchsia-500/30 bg-slate-950 p-3.5 font-mono text-[11px] text-emerald-300">
          {mcpPreview}
        </pre>
      )}
    </div>
  );
}

export function OrgRenovatePanel({
  orgPreset,
  copiedKey,
  onCopy,
}: {
  orgPreset: Record<string, unknown> | null;
  copiedKey: string;
  onCopy: (key: string, text: string) => void;
}) {
  const [showPresetJSON, setShowPresetJSON] = useState(false);
  const presetJSON = JSON.stringify(orgPreset || {}, null, 2);

  return (
    <div className="space-y-4 rounded-xl border border-indigo-500/35 bg-slate-900/60 p-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex items-start gap-3">
          <GitPullRequest className="mt-0.5 h-5 w-5 shrink-0 text-indigo-400" />
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-sm font-bold text-white">
                Org-Wide Shared Mend Renovate Preset (
                <code className="text-indigo-300">/api/v1/renovate-preset.json</code>)
              </h3>
              <span className="rounded border border-indigo-500/40 bg-indigo-500/15 px-2 py-0.5 font-mono text-[10px] uppercase text-indigo-200">
                Zero Per-Repo Maintenance
              </span>
            </div>
            <p className="mt-1 text-xs text-slate-400">
              Point every repository&apos;s <code className="text-slate-300">renovate.json</code> at Karon&apos;s live
              org preset so Renovate automatically inherits fleet-wide P0 CISA KEV pins (
              <code className="text-slate-300">prPriority: 100</code>), blocks silent AGPL/BSL license bumps (
              <code className="text-slate-300">enabled: false</code>), skips OpenVEX waivers, and batches routine
              updates weekly. (Per-app presets + AI prompts remain available on every Application detail page.)
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={() => setShowPresetJSON((v) => !v)}
            className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
          >
            {showPresetJSON ? 'Hide Live Preset' : 'Preview Live Preset JSON'}
          </button>
          <button
            onClick={() => onCopy('org-renovate', ORG_PRESET_SNIPPET)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
          >
            {copiedKey === 'org-renovate' ? (
              <Check className="h-3.5 w-3.5 text-emerald-400" />
            ) : (
              <Copy className="h-3.5 w-3.5" />
            )}
            {copiedKey === 'org-renovate' ? 'Copied' : 'Copy extends Snippet'}
          </button>
          <a
            href={api.getOrgRenovatePresetUrl(true)}
            download="renovate-preset.json"
            className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-indigo-500"
          >
            <Download className="h-3.5 w-3.5" /> Download Preset
          </a>
        </div>
      </div>

      <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-3.5 font-mono text-[11px] text-indigo-200">
        {ORG_PRESET_SNIPPET}
      </pre>

      {showPresetJSON && (
        <pre className="max-h-72 overflow-auto rounded-lg border border-slate-800 bg-slate-950 p-3.5 font-mono text-[11px] text-emerald-300">
          {presetJSON}
        </pre>
      )}
    </div>
  );
}
