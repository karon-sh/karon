import {
  ArrowLeft,
  BookOpen,
  Download,
  FileText,
  PlusCircle,
  RefreshCw,
  Search,
  ShieldAlert,
  UserCheck,
} from 'lucide-react';
import { api, HOME_URL, isDemoHost, type AuthStatus } from '../../lib';

interface TopbarProps {
  title: string;
  syncMsg: string;
  syncing: boolean;
  canAdmin: boolean;
  offlineMode?: boolean;
  effectiveRole: string;
  allowedTeams: string[];
  authStatus: AuthStatus | null;
  demoRole: string;
  onOpenSearch: () => void;
  onOpenDocs: () => void;
  onOpenOnboard: () => void;
  onRefresh: () => void;
  onSyncCVEs: () => void;
  onResetRole: () => void;
}

export function ConsoleTopbar({
  title,
  syncMsg,
  syncing,
  canAdmin,
  offlineMode = false,
  effectiveRole,
  allowedTeams,
  authStatus,
  demoRole,
  onOpenSearch,
  onOpenDocs,
  onOpenOnboard,
  onRefresh,
  onSyncCVEs,
  onResetRole,
}: TopbarProps) {
  const showReset = Boolean(authStatus?.is_demo_override || demoRole !== '');
  const isAuditor = effectiveRole === 'security_auditor';
  const syncLabel = offlineMode
    ? 'Offline Air-Gap'
    : syncing
    ? 'Syncing OSV.dev...'
    : !canAdmin
    ? 'Sync CVEs (Admin)'
    : 'Sync CVEs';
  const syncTitle = offlineMode
    ? 'Server running in --offline air-gap mode; import signed intel bundles under Platform & Ops'
    : !canAdmin
    ? 'Admin RBAC role required to trigger global CVE sync'
    : undefined;

  return (
    <>
      <header className="sticky top-0 z-10 flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 bg-slate-950/90 px-6 py-3.5 backdrop-blur">
        <div className="flex items-center gap-3">
          {isDemoHost() && (
            <a
              href={`${HOME_URL}/`}
              title="Back to karon.sh"
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700/80 bg-slate-900/90 px-2.5 py-1.5 text-xs font-medium text-slate-200 transition hover:border-indigo-500/50 hover:bg-slate-800 hover:text-white"
            >
              <ArrowLeft className="h-3.5 w-3.5 text-indigo-400" />
              <span>karon.sh</span>
            </a>
          )}
          <div>
            <h1 className="text-base font-semibold text-white">{title}</h1>
            {syncMsg && <p className="mt-0.5 text-xs text-indigo-300">{syncMsg}</p>}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={onOpenSearch}
            className="inline-flex items-center gap-2 rounded-lg border border-indigo-500/40 bg-indigo-950/35 px-3 py-1.5 text-xs font-medium text-indigo-200 transition hover:bg-indigo-950/60"
          >
            <Search className="h-3.5 w-3.5 text-indigo-400" />
            <span>Zero-Day Search</span>
            <kbd className="rounded border border-indigo-500/35 bg-slate-950/70 px-1.5 py-0.5 font-mono text-[10px] text-indigo-300">
              ⌘K
            </kbd>
          </button>
          <button
            onClick={onOpenDocs}
            className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/35 bg-cyan-950/25 px-3 py-1.5 text-xs font-medium text-cyan-200 transition hover:bg-cyan-950/50"
          >
            <BookOpen className="h-3.5 w-3.5 text-cyan-400" /> Docs
          </button>
          <a
            href={api.getBriefingHtmlUrl(false)}
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:bg-slate-800"
          >
            <FileText className="h-3.5 w-3.5 text-indigo-400" /> Boardroom Brief
          </a>
          <button
            onClick={onOpenOnboard}
            className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-600/15 px-3 py-1.5 text-xs font-semibold text-emerald-200 transition hover:bg-emerald-600/25"
          >
            <PlusCircle className="h-3.5 w-3.5 text-emerald-400" /> Connect Host
          </button>
          <a
            href={api.getExportCSVUrl()}
            download="karon-inventory.csv"
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 transition hover:bg-slate-800"
          >
            <Download className="h-3.5 w-3.5" /> Export CSV
          </a>
          <button
            onClick={onRefresh}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 transition hover:bg-slate-800"
          >
            <RefreshCw className="h-3.5 w-3.5" /> Refresh
          </button>
          <button
            onClick={onSyncCVEs}
            disabled={syncing || !canAdmin || offlineMode}
            title={syncTitle}
            className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-indigo-500 disabled:cursor-not-allowed disabled:opacity-45"
          >
            <ShieldAlert className={`h-3.5 w-3.5 ${syncing ? 'animate-pulse' : ''}`} />
            {syncLabel}
          </button>
        </div>
      </header>

      {effectiveRole !== 'admin' && (
        <div
          data-testid="rbac-scope-banner"
          className="flex flex-wrap items-center justify-between gap-2 border-b border-indigo-500/35 bg-indigo-950/45 px-6 py-2 text-xs text-indigo-100"
        >
          <div className="flex flex-wrap items-center gap-2">
            <UserCheck className="h-3.5 w-3.5 text-indigo-300" />
            <span className="font-semibold uppercase tracking-wide text-indigo-200">
              RBAC Scope Active: {isAuditor ? 'Security Auditor (Read-Only)' : `Team Member (${allowedTeams.join(', ')})`}
            </span>
            <span className="text-indigo-200/80">
              {isAuditor
                ? '· Full-estate visibility · VEX triage, CVE sync & 3rd-party push actions locked (HTTP 403).'
                : `· Strictly scoped to ${allowedTeams.join(', ')} across all tabs & exports · VEX write enabled for own apps · Audit log & global syncs locked.`}
            </span>
          </div>
          {showReset && (
            <button
              onClick={onResetRole}
              className="rounded-md border border-indigo-400/40 bg-indigo-500/20 px-2.5 py-1 text-[11px] font-semibold text-indigo-100 transition hover:bg-indigo-500/35"
            >
              Reset to Admin
            </button>
          )}
        </div>
      )}
    </>
  );
}
