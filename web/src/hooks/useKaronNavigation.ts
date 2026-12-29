import { useCallback, useEffect, useState } from 'react';
import {
  buildExternalDemoUrl,
  HOME_URL,
  IS_STATIC_SITE,
  isDemoHost,
  parseRoute,
  stripBase,
  withBase,
  type AppView,
} from '../routes';

export type Tab =
  | 'overview'
  | 'campaigns'
  | 'scorecards'
  | 'policies'
  | 'posture'
  | 'licenses'
  | 'integrations'
  | 'map'
  | 'legacy'
  | 'changes'
  | 'compliance'
  | 'cbom'
  | 'ai'
  | 'apps'
  | 'runtimes'
  | 'vulnerabilities'
  | 'components'
  | 'hosts';

export const VALID_TABS = new Set<string>([
  'overview',
  'campaigns',
  'scorecards',
  'policies',
  'posture',
  'licenses',
  'integrations',
  'map',
  'legacy',
  'changes',
  'compliance',
  'cbom',
  'ai',
  'apps',
  'runtimes',
  'vulnerabilities',
  'components',
  'hosts',
]);

export function readInitialAppId(search?: string): string | null {
  try {
    const qs = search !== undefined ? search : window.location.search;
    const a = new URLSearchParams(qs).get('app');
    return a && a.trim() ? a.trim() : null;
  } catch {
    return null;
  }
}

export function readInitialTab(search?: string): Tab {
  try {
    const qs = search !== undefined ? search : window.location.search;
    const params = new URLSearchParams(qs);
    const t = params.get('tab');
    if (t && VALID_TABS.has(t)) return t as Tab;
    if (params.get('app')?.trim()) return 'apps';
  } catch {
    // ignore invalid query strings
  }
  return 'overview';
}

export interface KaronNavigationState {
  view: AppView;
  tab: Tab;
  selectedAppId: string | null;
  onboardOpen: boolean;
  setOnboardOpen: (open: boolean) => void;
  searchOpen: boolean;
  setSearchOpen: (open: boolean) => void;
  pushConsoleUrl: (nextTab: Tab, nextAppId: string | null) => void;
  navigateTab: (nextTab: Tab) => void;
  openApp: (id: string) => void;
  closeApp: () => void;
  clearSelectedAppOnRoleChange: () => void;
  launchDemo: (initialTab?: string) => void;
  openPlatform: () => void;
  openPricing: () => void;
  openInsights: (slug?: string) => void;
  openDocs: (slug?: string) => void;
  goHome: () => void;
}

export function useKaronNavigation(): KaronNavigationState {
  const [view, setView] = useState<AppView>(() => parseRoute(window.location.pathname));
  const [tab, setTab] = useState<Tab>(() => readInitialTab());
  const [selectedAppId, setSelectedAppId] = useState<string | null>(() => readInitialAppId());
  const [onboardOpen, setOnboardOpen] = useState(false);
  const [searchOpen, setSearchOpen] = useState(false);

  const pushConsoleUrl = useCallback((nextTab: Tab, nextAppId: string | null) => {
    const currentRel = stripBase(window.location.pathname);
    const basePath =
      isDemoHost() && (currentRel === '/' || currentRel === '')
        ? withBase('/')
        : currentRel === '/app' || currentRel.startsWith('/app/')
          ? window.location.pathname
          : withBase('/app');
    const params = new URLSearchParams();
    if (nextTab !== 'overview' || nextAppId) {
      params.set('tab', nextTab);
    }
    if (nextAppId) {
      params.set('app', nextAppId);
    }
    const qs = params.toString();
    const targetUrl = qs ? `${basePath}?${qs}` : basePath;
    const currentUrl = `${window.location.pathname}${window.location.search}`;
    if (currentUrl !== targetUrl) {
      window.history.pushState({}, '', targetUrl);
    }
  }, []);

  const navigateTab = useCallback(
    (nextTab: Tab) => {
      setTab(nextTab);
      setSelectedAppId(null);
      pushConsoleUrl(nextTab, null);
    },
    [pushConsoleUrl]
  );

  const openApp = useCallback(
    (id: string) => {
      setSelectedAppId(id);
      setTab('apps');
      pushConsoleUrl('apps', id);
    },
    [pushConsoleUrl]
  );

  const closeApp = useCallback(() => {
    setSelectedAppId(null);
    pushConsoleUrl('apps', null);
  }, [pushConsoleUrl]);

  const clearSelectedAppOnRoleChange = useCallback(() => {
    if (selectedAppId) {
      setSelectedAppId(null);
      pushConsoleUrl(tab, null);
    }
  }, [pushConsoleUrl, selectedAppId, tab]);

  useEffect(() => {
    const onPopState = () => {
      setView(parseRoute(window.location.pathname));
      setTab(readInitialTab());
      setSelectedAppId(readInitialAppId());
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  useEffect(() => {
    if (view.kind !== 'app') return;
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setSearchOpen((prev) => !prev);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [view.kind]);

  useEffect(() => {
    if (IS_STATIC_SITE && view.kind === 'app') {
      window.location.assign(buildExternalDemoUrl(tab));
    }
  }, [view.kind, tab]);

  const launchDemo = useCallback(
    (initialTab?: string) => {
      if (IS_STATIC_SITE) {
        window.location.assign(buildExternalDemoUrl(initialTab));
        return;
      }
      const nextTab: Tab = initialTab && VALID_TABS.has(initialTab) ? (initialTab as Tab) : tab;
      if (initialTab && VALID_TABS.has(initialTab)) {
        setTab(nextTab);
        setSelectedAppId(null);
      }
      setView({ kind: 'app' });
      const appPath = withBase('/app');
      const qs = nextTab !== 'overview' ? `?tab=${encodeURIComponent(nextTab)}` : '';
      const targetUrl = `${appPath}${qs}`;
      if (`${window.location.pathname}${window.location.search}` !== targetUrl) {
        window.history.pushState({}, '', targetUrl);
      }
      window.scrollTo({ top: 0, behavior: 'instant' as ScrollBehavior });
    },
    [tab]
  );

  const openPlatform = useCallback(() => {
    setView({ kind: 'platform' });
    const p = withBase('/platform');
    if (`${window.location.pathname}${window.location.search}` !== p) {
      window.history.pushState({}, '', p);
    }
    window.scrollTo({ top: 0, behavior: 'instant' as ScrollBehavior });
  }, []);

  const openPricing = useCallback(() => {
    setView({ kind: 'pricing' });
    const p = withBase('/pricing');
    if (`${window.location.pathname}${window.location.search}` !== p) {
      window.history.pushState({}, '', p);
    }
    window.scrollTo({ top: 0, behavior: 'instant' as ScrollBehavior });
  }, []);

  const openInsights = useCallback((slug?: string) => {
    const cleanSlug = slug?.trim() || undefined;
    setView({ kind: 'insights', slug: cleanSlug });
    const p = cleanSlug ? withBase(`/insights/${cleanSlug}`) : withBase('/insights');
    if (`${window.location.pathname}${window.location.search}` !== p) {
      window.history.pushState({}, '', p);
    }
    window.scrollTo({ top: 0, behavior: 'instant' as ScrollBehavior });
  }, []);

  const openDocs = useCallback((slug = 'getting-started') => {
    const cleanSlug = slug.trim() || 'getting-started';
    setView({ kind: 'docs', slug: cleanSlug });
    const docsPath = withBase(`/docs/${cleanSlug}`);
    if (`${window.location.pathname}${window.location.search}` !== docsPath) {
      window.history.pushState({}, '', docsPath);
    }
    window.scrollTo({ top: 0, behavior: 'instant' as ScrollBehavior });
  }, []);

  const goHome = useCallback(() => {
    if (isDemoHost()) {
      window.location.assign(`${HOME_URL}/`);
      return;
    }
    setView({ kind: 'home' });
    const homePath = withBase('/');
    if (`${window.location.pathname}${window.location.search}` !== homePath) {
      window.history.pushState({}, '', homePath);
    }
    window.scrollTo({ top: 0, behavior: 'instant' as ScrollBehavior });
  }, []);

  return {
    view,
    tab,
    selectedAppId,
    onboardOpen,
    setOnboardOpen,
    searchOpen,
    setSearchOpen,
    pushConsoleUrl,
    navigateTab,
    openApp,
    closeApp,
    clearSelectedAppOnRoleChange,
    launchDemo,
    openPlatform,
    openPricing,
    openInsights,
    openDocs,
    goHome,
  };
}
