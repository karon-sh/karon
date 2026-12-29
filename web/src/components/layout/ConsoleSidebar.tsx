import { Home, LogOut, UserCheck, WifiOff } from 'lucide-react';
import { withBase, type AuthStatus, type SyncStatus } from '../../lib';
import type { Tab } from '../../hooks/useKaronNavigation';
import type { ConsoleNavItem, ConsoleNavPillar } from './consoleNav';

interface SidebarProps {
  navPillars: ConsoleNavPillar[];
  activeTab: Tab;
  authStatus: AuthStatus | null;
  demoRole: string;
  previewTeams: string[];
  syncStatus: SyncStatus | null;
  appVersion: string;
  onGoHome: () => void;
  onNavigateTab: (tab: Tab) => void;
  onLogout: () => void;
  onRoleChange: (role: string) => void;
}

function SidebarAccountPanel({
  authStatus,
  demoRole,
  previewTeams,
  onLogout,
  onRoleChange,
}: {
  authStatus: AuthStatus | null;
  demoRole: string;
  previewTeams: string[];
  onLogout: () => void;
  onRoleChange: (role: string) => void;
}) {
  return (
    <>
      {authStatus?.provider === 'karon-cloud' && authStatus.tenant_id && (
        <a
          href="/cloud"
          className="mb-2 flex items-center justify-between rounded-lg border border-indigo-500/30 bg-indigo-500/10 px-2.5 py-1.5 font-mono text-[10px] font-semibold text-indigo-200 transition hover:bg-indigo-500/20"
        >
          <span className="truncate">WS: {authStatus.tenant_id}</span>
          <span className="shrink-0 text-indigo-300">Manage →</span>
        </a>
      )}
      {authStatus?.user && (
        <div className="mb-3 flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-900/70 px-2.5 py-2">
          <div className="min-w-0">
            <div className="truncate font-semibold text-slate-200">{authStatus.user.name || 'Signed in'}</div>
            <div className="truncate font-mono text-[10px] text-slate-400">{authStatus.user.email}</div>
          </div>
          <button
            onClick={onLogout}
            title="Sign out"
            className="rounded p-1 text-slate-400 transition hover:bg-slate-800 hover:text-white"
          >
            <LogOut className="h-3.5 w-3.5" />
          </button>
        </div>
      )}
      {!authStatus?.user && !authStatus?.sso_enabled && (
        <div className="mb-2.5 space-y-2">
          {authStatus?.demo_mode && (
            <div className="rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2 py-1 text-center font-mono text-[10px] font-semibold text-emerald-300">
              DEMO MODE · NO LOGIN REQUIRED
            </div>
          )}
          <div>
            <label
              htmlFor="rbac-demo-select"
              className="mb-1 flex items-center gap-1 text-[10px] font-semibold uppercase tracking-wider text-slate-400"
            >
              <UserCheck className="h-3 w-3 text-indigo-400" /> RBAC Role Preview
            </label>
            <select
              id="rbac-demo-select"
              aria-label="RBAC Role Preview"
              value={demoRole}
              onChange={(e) => onRoleChange(e.target.value)}
              className="w-full rounded-md border border-slate-800 bg-slate-900 px-2 py-1 text-[11px] text-slate-200 focus:border-indigo-500 focus:outline-none"
            >
              <option value="">Admin (Full Estate)</option>
              <option value="security_auditor">Security Auditor (Read-Only)</option>
              {previewTeams.map((teamName) => (
                <option key={teamName} value={`team:${teamName}`}>
                  Team: {teamName}
                </option>
              ))}
            </select>
          </div>
        </div>
      )}
    </>
  );
}

export function ConsoleSidebar({
  navPillars,
  activeTab,
  authStatus,
  demoRole,
  previewTeams,
  syncStatus,
  appVersion,
  onGoHome,
  onNavigateTab,
  onLogout,
  onRoleChange,
}: SidebarProps) {
  const cveEngineLabel = syncStatus?.offline_mode
    ? 'Offline Intel Bundle'
    : syncStatus?.grype_available
    ? 'Grype + OSV + KEV + EPSS'
    : 'OSV + KEV + EPSS';

  return (
    <aside className="hidden w-64 shrink-0 flex-col border-r border-slate-800/80 bg-slate-950/90 md:flex">
      <button
        onClick={onGoHome}
        title="Back to Karon Landing Page"
        className="flex items-center gap-2.5 border-b border-slate-800/80 px-5 py-4 text-left transition hover:bg-slate-900/60"
      >
        <img
          src={withBase('/karon-icon-512.png')}
          alt="karon.sh logo"
          className="h-8 w-8 rounded-lg shadow-lg shadow-sky-500/15 ring-1 ring-indigo-400/35"
        />
        <div className="flex-1">
          <div className="text-sm font-bold tracking-tight text-white">karon.sh</div>
          <div className="text-[10px] font-medium uppercase tracking-widest text-slate-400">
            Runtime &amp; CVE Atlas
          </div>
        </div>
        <Home className="h-3.5 w-3.5 text-slate-500" />
      </button>

      <nav aria-label="Console Navigation" className="flex-1 space-y-4 overflow-y-auto p-3">
        {navPillars.map((pillar) => (
          <div key={pillar.id} className="space-y-0.5">
            <div className="px-3 pb-1 text-[10px] font-semibold uppercase tracking-widest text-slate-500">
              {pillar.title}
            </div>
            {pillar.items.map((item) => {
              const Icon = item.icon;
              const active = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  onClick={() => onNavigateTab(item.id)}
                  className={`flex w-full items-center justify-between rounded-lg px-3 py-2 text-left text-xs font-medium transition ${
                    active
                      ? 'bg-indigo-600/20 text-indigo-200 ring-1 ring-inset ring-indigo-500/40'
                      : 'text-slate-400 hover:bg-slate-900 hover:text-slate-200'
                  }`}
                >
                  <span className="flex items-center gap-2.5 truncate">
                    <Icon className={`h-4 w-4 shrink-0 ${active ? 'text-indigo-400' : 'text-slate-500'}`} />
                    <span className="truncate">{item.label}</span>
                  </span>
                  {item.badge !== undefined && (
                    <span className="ml-1.5 shrink-0 rounded-md bg-slate-900 px-1.5 py-0.5 font-mono text-[11px] text-slate-400">
                      {item.badge}
                    </span>
                  )}
                </button>
              );
            })}
          </div>
        ))}
      </nav>

      <div className="border-t border-slate-800/80 p-4 text-[11px] text-slate-500">
        <SidebarAccountPanel
          authStatus={authStatus}
          demoRole={demoRole}
          previewTeams={previewTeams}
          onLogout={onLogout}
          onRoleChange={onRoleChange}
        />
        {syncStatus?.offline_mode && (
          <div className="mb-2 flex items-center justify-center gap-1.5 rounded-md border border-amber-500/40 bg-amber-500/15 px-2 py-1 font-mono text-[10px] font-semibold uppercase text-amber-200">
            <WifiOff className="h-3 w-3" /> Air-Gapped Offline
          </div>
        )}
        <div className="flex items-center justify-between">
          <span>CVE Engine</span>
          <span className="font-mono text-emerald-400">{cveEngineLabel}</span>
        </div>
        <div className="mt-1 flex items-center justify-between">
          <span>SBOM Format</span>
          <span className="font-mono text-slate-300">CycloneDX 1.6</span>
        </div>
        <div className="mt-1 flex items-center justify-between">
          <span>Version</span>
          <span className="font-mono text-slate-300">v{appVersion}</span>
        </div>
      </div>
    </aside>
  );
}

interface MobileNavProps {
  navItems: ConsoleNavItem[];
  activeTab: Tab;
  authStatus: AuthStatus | null;
  demoRole: string;
  previewTeams: string[];
  onNavigateTab: (tab: Tab) => void;
  onLogout: () => void;
  onRoleChange: (role: string) => void;
}

export function ConsoleMobileNav({
  navItems,
  activeTab,
  authStatus,
  demoRole,
  previewTeams,
  onNavigateTab,
  onLogout,
  onRoleChange,
}: MobileNavProps) {
  return (
    <div className="border-b border-slate-800 md:hidden">
      <div className="flex items-center justify-between gap-2 border-b border-slate-800/70 px-4 py-2">
        {authStatus?.user ? (
          <div className="flex w-full items-center justify-between gap-2 text-xs">
            <span className="truncate font-mono text-slate-300">{authStatus.user.email}</span>
            <button
              onClick={onLogout}
              className="inline-flex shrink-0 items-center gap-1 rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] font-medium text-slate-200 hover:bg-slate-800"
            >
              <LogOut className="h-3 w-3" /> Sign out
            </button>
          </div>
        ) : !authStatus?.sso_enabled ? (
          <div className="flex w-full items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
              <UserCheck className="h-3 w-3 text-indigo-400" /> RBAC
            </span>
            <select
              aria-label="Mobile RBAC Role Preview"
              value={demoRole}
              onChange={(e) => onRoleChange(e.target.value)}
              className="flex-1 rounded-md border border-slate-800 bg-slate-900 px-2 py-1 text-[11px] text-slate-200 focus:border-indigo-500 focus:outline-none"
            >
              <option value="">Admin (Full Estate)</option>
              <option value="security_auditor">Security Auditor (Read-Only)</option>
              {previewTeams.map((teamName) => (
                <option key={teamName} value={`team:${teamName}`}>
                  Team: {teamName}
                </option>
              ))}
            </select>
          </div>
        ) : null}
      </div>
      <div className="flex gap-1.5 overflow-x-auto px-4 py-2">
        {navItems.map((item) => (
          <button
            key={item.id}
            onClick={() => onNavigateTab(item.id)}
            className={`shrink-0 rounded-md px-2.5 py-1.5 text-xs font-medium ${
              activeTab === item.id ? 'bg-indigo-600 text-white' : 'bg-slate-900 text-slate-400'
            }`}
          >
            {item.label}
          </button>
        ))}
      </div>
    </div>
  );
}
