import { Suspense, lazy, type ReactNode } from 'react';
import { RefreshCw } from 'lucide-react';
import { OverviewPage } from './pages/console/OverviewPage';
import { CommandPalette, ErrorBoundary, OnboardModal } from './components/ui';
import {
  buildConsoleNavPillars,
  ConsoleMobileNav,
  ConsoleSidebar,
  ConsoleTopbar,
  resolveTabTitle,
  SsoGateView,
} from './components/layout';
import { useKaronNavigation, VALID_TABS, type Tab } from './hooks/useKaronNavigation';
import { useKaronInventory, type KaronInventoryState } from './hooks/useKaronInventory';
import type { AppView } from './lib';

// Route-level & tab-level code splitting keeps initial JS chunk lean (<250 KB gzipped)
const LandingPage = lazy(() => import('./pages/marketing/LandingPage').then((m) => ({ default: m.LandingPage })));
const PlatformPage = lazy(() => import('./pages/marketing/PlatformPage').then((m) => ({ default: m.PlatformPage })));
const PricingPage = lazy(() => import('./pages/marketing/PricingPage').then((m) => ({ default: m.PricingPage })));
const InsightsPage = lazy(() => import('./pages/marketing/InsightsPage').then((m) => ({ default: m.InsightsPage })));
const DocsPage = lazy(() => import('./pages/marketing/DocsPage').then((m) => ({ default: m.DocsPage })));
const AppsPage = lazy(() => import('./pages/console/AppsPage').then((m) => ({ default: m.AppsPage })));
const AppDetailPage = lazy(() => import('./pages/console/AppDetailPage').then((m) => ({ default: m.AppDetailPage })));
const RuntimesPage = lazy(() => import('./pages/console/RuntimesPage').then((m) => ({ default: m.RuntimesPage })));
const LegacyRadarPage = lazy(() =>
  import('./pages/console/LegacyRadarPage').then((m) => ({ default: m.LegacyRadarPage }))
);
const LandscapeMapPage = lazy(() =>
  import('./pages/console/LandscapeMapPage').then((m) => ({ default: m.LandscapeMapPage }))
);
const VulnerabilitiesPage = lazy(() =>
  import('./pages/console/VulnerabilitiesPage').then((m) => ({ default: m.VulnerabilitiesPage }))
);
const ComponentsPage = lazy(() =>
  import('./pages/console/ComponentsPage').then((m) => ({ default: m.ComponentsPage }))
);
const HostsPage = lazy(() => import('./pages/console/HostsPage').then((m) => ({ default: m.HostsPage })));
const ChangesPage = lazy(() => import('./pages/console/ChangesPage').then((m) => ({ default: m.ChangesPage })));
const CompliancePage = lazy(() =>
  import('./pages/console/CompliancePage').then((m) => ({ default: m.CompliancePage }))
);
const CBOMPage = lazy(() => import('./pages/console/CBOMPage').then((m) => ({ default: m.CBOMPage })));
const AIRadarPage = lazy(() => import('./pages/console/AIRadarPage').then((m) => ({ default: m.AIRadarPage })));
const CampaignsPage = lazy(() => import('./pages/console/CampaignsPage').then((m) => ({ default: m.CampaignsPage })));
const ScorecardsPage = lazy(() =>
  import('./pages/console/ScorecardsPage').then((m) => ({ default: m.ScorecardsPage }))
);
const PoliciesPage = lazy(() => import('./pages/console/PoliciesPage').then((m) => ({ default: m.PoliciesPage })));
const LicensesPage = lazy(() => import('./pages/console/LicensesPage').then((m) => ({ default: m.LicensesPage })));
const PosturePage = lazy(() => import('./pages/console/PosturePage').then((m) => ({ default: m.PosturePage })));
const IntegrationsPage = lazy(() =>
  import('./pages/console/IntegrationsPage').then((m) => ({ default: m.IntegrationsPage }))
);

const PAGE_FALLBACK = (
  <div className="flex min-h-[240px] items-center justify-center gap-2 text-xs text-slate-400">
    <RefreshCw className="h-4 w-4 animate-spin text-indigo-400" />
    <span>Loading view...</span>
  </div>
);

interface MarketingProps {
  view: Exclude<AppView, { kind: 'app' }>;
  appVersion: string;
  overview: KaronInventoryState['overview'];
  launchDemo: (tab?: string) => void;
  openPlatform: () => void;
  openPricing: () => void;
  openInsights: (slug?: string) => void;
  openDocs: (slug?: string) => void;
  goHome: () => void;
}

function MarketingView({
  view,
  appVersion,
  overview,
  launchDemo,
  openPlatform,
  openPricing,
  openInsights,
  openDocs,
  goHome,
}: MarketingProps) {
  let content: ReactNode;
  if (view.kind === 'home') {
    content = (
      <LandingPage
        overview={overview}
        onLaunchDemo={launchDemo}
        onOpenPlatform={openPlatform}
        onOpenPricing={openPricing}
        onOpenInsights={openInsights}
        onOpenDocs={openDocs}
        onGoHome={goHome}
      />
    );
  } else if (view.kind === 'platform') {
    content = (
      <PlatformPage
        version={appVersion}
        onGoHome={goHome}
        onOpenPlatform={openPlatform}
        onOpenPricing={openPricing}
        onOpenInsights={openInsights}
        onOpenDocs={openDocs}
        onLaunchDemo={launchDemo}
      />
    );
  } else if (view.kind === 'pricing') {
    content = (
      <PricingPage
        version={appVersion}
        onGoHome={goHome}
        onOpenPlatform={openPlatform}
        onOpenPricing={openPricing}
        onOpenInsights={openInsights}
        onOpenDocs={openDocs}
        onLaunchDemo={launchDemo}
      />
    );
  } else if (view.kind === 'insights') {
    content = (
      <InsightsPage
        slug={view.slug}
        onGoHome={goHome}
        onOpenPlatform={openPlatform}
        onOpenPricing={openPricing}
        onOpenInsights={openInsights}
        onOpenDocs={openDocs}
        onLaunchDemo={launchDemo}
      />
    );
  } else {
    content = (
      <DocsPage
        slug={view.slug}
        version={appVersion}
        onSelectGuide={openDocs}
        onGoHome={goHome}
        onOpenPlatform={openPlatform}
        onOpenPricing={openPricing}
        onOpenInsights={openInsights}
        onLaunchDemo={launchDemo}
      />
    );
  }
  return <Suspense fallback={PAGE_FALLBACK}>{content}</Suspense>;
}

interface ConsoleTabProps {
  tab: Tab;
  selectedAppId: string | null;
  inventory: KaronInventoryState;
  onSelectApp: (id: string) => void;
  onCloseApp: () => void;
  onNavigateTab: (t: Tab) => void;
}

function renderLazyConsoleTab({
  tab,
  selectedAppId,
  inventory,
  onSelectApp,
  onCloseApp,
}: Omit<ConsoleTabProps, 'onNavigateTab'>): ReactNode {
  const {
    contentKey,
    roleRenderKey,
    apps,
    runtimes,
    legacyItems,
    changes,
    hosts,
    vulns,
    canAdmin,
    effectiveRole,
    canWriteVEX,
    loadAll,
  } = inventory;

  const renderers: Partial<Record<Tab, () => ReactNode>> = {
    scorecards: () => <ScorecardsPage key={`scorecards-${contentKey}`} />,
    policies: () => <PoliciesPage key={`policies-${contentKey}`} onSelectApp={onSelectApp} />,
    posture: () => <PosturePage key={`posture-${contentKey}`} onSelectApp={onSelectApp} />,
    licenses: () => <LicensesPage key={`licenses-${contentKey}`} onSelectApp={onSelectApp} />,
    integrations: () => <IntegrationsPage key={`integrations-${contentKey}`} canAdmin={canAdmin} role={effectiveRole} />,
    map: () => <LandscapeMapPage key={`map-${contentKey}`} apps={apps} onSelectApp={onSelectApp} />,
    legacy: () => <LegacyRadarPage key={`legacy-${roleRenderKey}`} items={legacyItems} onSelectApp={onSelectApp} />,
    changes: () => <ChangesPage key={`changes-${roleRenderKey}`} events={changes} onSelectApp={onSelectApp} />,
    compliance: () => <CompliancePage key={`compliance-${contentKey}`} />,
    cbom: () => <CBOMPage key={`cbom-${contentKey}`} onSelectApp={onSelectApp} />,
    ai: () => <AIRadarPage key={`ai-${contentKey}`} onSelectApp={onSelectApp} />,
    campaigns: () => (
      <CampaignsPage
        key={`campaigns-${contentKey}`}
        onSelectApp={onSelectApp}
        canWrite={canWriteVEX}
        canAdmin={canAdmin}
        onCampaignsUpdated={() => loadAll(true)}
      />
    ),
    apps: () =>
      selectedAppId ? (
        <AppDetailPage
          key={`appdetail-${selectedAppId}-${contentKey}`}
          appId={selectedAppId}
          onBack={onCloseApp}
          canWrite={canWriteVEX}
          role={effectiveRole}
        />
      ) : (
        <AppsPage key={`apps-${roleRenderKey}`} apps={apps} onSelectApp={onSelectApp} />
      ),
    runtimes: () => <RuntimesPage key={`runtimes-${roleRenderKey}`} rows={runtimes} onSelectApp={onSelectApp} />,
    vulnerabilities: () => (
      <VulnerabilitiesPage
        key={`vulns-${contentKey}`}
        vulns={vulns}
        onSelectApp={onSelectApp}
        canWriteVEX={canWriteVEX}
        canAdmin={canAdmin}
        role={effectiveRole}
        onVEXUpdated={() => loadAll(true)}
      />
    ),
    components: () => <ComponentsPage key={`components-${contentKey}`} onSelectApp={onSelectApp} />,
    hosts: () => <HostsPage key={`hosts-${contentKey}`} hosts={hosts} />,
  };

  const renderFn = renderers[tab];
  return renderFn ? renderFn() : null;
}

function ConsoleTabContent(props: ConsoleTabProps) {
  const { tab, inventory, onSelectApp, onNavigateTab } = props;
  const { overview, error } = inventory;

  const handleSafeNavigate = (t: string) => {
    if (VALID_TABS.has(t)) onNavigateTab(t as Tab);
  };

  return (
    <>
      {error && (
        <div className="mb-4 rounded-xl border border-rose-500/40 bg-rose-950/30 px-4 py-3 text-xs text-rose-200">
          Could not reach karon-server API: {error}
        </div>
      )}

      {tab === 'overview' && !overview && !error && (
        <div className="flex flex-col items-center justify-center gap-3 py-20 text-sm text-slate-400">
          <RefreshCw className="h-5 w-5 animate-spin text-indigo-400" />
          <span>Loading Karon landscape inventory...</span>
        </div>
      )}

      {tab === 'overview' && overview && (
        <OverviewPage data={overview} onSelectApp={onSelectApp} onNavigate={handleSafeNavigate} />
      )}

      <Suspense fallback={PAGE_FALLBACK}>{renderLazyConsoleTab(props)}</Suspense>
    </>
  );
}

export default function App() {
  const nav = useKaronNavigation();
  const inventory = useKaronInventory(nav.clearSelectedAppOnRoleChange);

  const fallbackVersion = typeof __KARON_VERSION__ !== 'undefined' ? __KARON_VERSION__ : '2.0.0';
  const appVersion = (inventory.overview?.server_version || fallbackVersion).replace(/^v/, '');

  if (nav.view.kind !== 'app') {
    return (
      <MarketingView
        view={nav.view}
        appVersion={appVersion}
        overview={inventory.overview}
        launchDemo={nav.launchDemo}
        openPlatform={nav.openPlatform}
        openPricing={nav.openPricing}
        openInsights={nav.openInsights}
        openDocs={nav.openDocs}
        goHome={nav.goHome}
      />
    );
  }

  if (inventory.authStatus?.sso_enabled && !inventory.authStatus.authenticated) {
    return <SsoGateView authStatus={inventory.authStatus} onGoHome={nav.goHome} />;
  }

  const navPillars = buildConsoleNavPillars({
    overview: inventory.overview,
    appsCount: inventory.apps.length,
    legacyCount: inventory.legacyItems.length,
    changesCount: inventory.changes.length,
    vulnsCount: inventory.vulns.length,
    hostsCount: inventory.hosts.length,
  });
  const navItems = navPillars.flatMap((p) => p.items);

  const handlePaletteNavigate = (t: string) => {
    if (VALID_TABS.has(t)) nav.navigateTab(t as Tab);
  };

  return (
    <div className="flex min-h-screen bg-slate-950 text-slate-100">
      <ConsoleSidebar
        navPillars={navPillars}
        activeTab={nav.tab}
        authStatus={inventory.authStatus}
        demoRole={inventory.demoRole}
        previewTeams={inventory.previewTeams}
        syncStatus={inventory.syncStatus}
        appVersion={appVersion}
        onGoHome={nav.goHome}
        onNavigateTab={nav.navigateTab}
        onLogout={inventory.handleLogout}
        onRoleChange={inventory.handleRoleChange}
      />

      <div className="flex min-w-0 flex-1 flex-col">
        <ConsoleTopbar
          title={resolveTabTitle(nav.tab, nav.selectedAppId, navItems)}
          syncMsg={inventory.syncMsg}
          syncing={inventory.syncing}
          canAdmin={inventory.canAdmin}
          offlineMode={Boolean(inventory.syncStatus?.offline_mode)}
          effectiveRole={inventory.effectiveRole}
          allowedTeams={inventory.allowedTeams}
          authStatus={inventory.authStatus}
          demoRole={inventory.demoRole}
          onOpenSearch={() => nav.setSearchOpen(true)}
          onOpenDocs={() => nav.openDocs('getting-started')}
          onOpenOnboard={() => nav.setOnboardOpen(true)}
          onRefresh={() => inventory.loadAll(true)}
          onSyncCVEs={inventory.handleSyncCVEs}
          onResetRole={() => inventory.handleRoleChange('')}
        />

        <ConsoleMobileNav
          navItems={navItems}
          activeTab={nav.tab}
          authStatus={inventory.authStatus}
          demoRole={inventory.demoRole}
          previewTeams={inventory.previewTeams}
          onNavigateTab={nav.navigateTab}
          onLogout={inventory.handleLogout}
          onRoleChange={inventory.handleRoleChange}
        />

        <main className="flex-1 p-6">
          <ErrorBoundary onReset={() => nav.navigateTab('overview')}>
            <ConsoleTabContent
              tab={nav.tab}
              selectedAppId={nav.selectedAppId}
              inventory={inventory}
              onSelectApp={nav.openApp}
              onCloseApp={nav.closeApp}
              onNavigateTab={nav.navigateTab}
            />
          </ErrorBoundary>
        </main>
      </div>

      <OnboardModal open={nav.onboardOpen} onClose={() => nav.setOnboardOpen(false)} />
      <CommandPalette
        key={`cmd-${inventory.roleRenderKey}`}
        open={nav.searchOpen}
        onClose={() => nav.setSearchOpen(false)}
        onSelectApp={nav.openApp}
        onNavigate={handlePaletteNavigate}
      />
    </div>
  );
}
