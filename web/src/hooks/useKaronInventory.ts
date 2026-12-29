import { useCallback, useEffect, useState } from 'react';
import { api, getDemoRoleHeader, setDemoRoleHeader } from '../api';
import { IS_STATIC_SITE } from '../routes';
import type {
  AppSummary,
  AuthStatus,
  ChangeEvent,
  HostSummary,
  OverviewResponse,
  ProcessView,
  RuntimeMatrixRow,
  SyncStatus,
  VulnerabilitySummary,
} from '../types';

const DEFAULT_PREVIEW_TEAMS = ['fulfilment-eng', 'supply-chain', 'digital-experience', 'store-systems'];

export interface DerivedRbacContext {
  effectiveRole: string;
  canAdmin: boolean;
  canWriteVEX: boolean;
  allowedTeams: string[];
  previewTeams: string[];
  roleRenderKey: string;
}

export function deriveRbacContext(
  authStatus: AuthStatus | null,
  demoRole: string,
  apps: readonly AppSummary[] | null | undefined
): DerivedRbacContext {
  const safeRole = demoRole || '';
  const effectiveRole = authStatus?.sso_enabled
    ? authStatus.role || 'anonymous'
    : safeRole === 'security_auditor'
      ? 'security_auditor'
      : safeRole.startsWith('team:')
        ? 'team_member'
        : authStatus?.role || 'admin';

  const canAdmin = authStatus?.sso_enabled
    ? (authStatus.can_admin ?? effectiveRole === 'admin')
    : effectiveRole === 'admin';

  const canWriteVEX = authStatus?.sso_enabled
    ? (authStatus.can_write_vex ?? effectiveRole !== 'security_auditor')
    : effectiveRole !== 'security_auditor';

  const allowedTeams = authStatus?.sso_enabled
    ? authStatus.allowed_teams || []
    : safeRole.startsWith('team:')
      ? [safeRole.slice(5)]
      : [];

  const previewTeams = (() => {
    if (authStatus?.available_teams && authStatus.available_teams.length > 0) {
      return authStatus.available_teams;
    }
    const list: readonly AppSummary[] = Array.isArray(apps) ? apps : [];
    const fromApps = Array.from(
      new Set(list.map((a) => a?.team).filter((t): t is string => Boolean(t) && t !== 'unassigned'))
    ).sort();
    if (fromApps.length > 0) return fromApps;
    return DEFAULT_PREVIEW_TEAMS;
  })();

  const roleRenderKey = authStatus?.sso_enabled
    ? `${authStatus.role || 'anon'}::${(authStatus.allowed_teams || []).join(',')}`
    : safeRole || 'admin';

  return {
    effectiveRole,
    canAdmin,
    canWriteVEX,
    allowedTeams,
    previewTeams,
    roleRenderKey,
  };
}

export interface KaronInventoryState extends DerivedRbacContext {
  authStatus: AuthStatus | null;
  overview: OverviewResponse | null;
  apps: AppSummary[];
  runtimes: RuntimeMatrixRow[];
  legacyItems: ProcessView[];
  changes: ChangeEvent[];
  hosts: HostSummary[];
  vulns: VulnerabilitySummary[];
  syncStatus: SyncStatus | null;
  syncing: boolean;
  syncMsg: string;
  error: string;
  refreshTick: number;
  demoRole: string;
  contentKey: string;
  loadAll: (bumpChildren?: boolean) => Promise<void>;
  handleLogout: () => Promise<void>;
  handleSyncCVEs: () => Promise<void>;
  handleRoleChange: (nextRole: string) => void;
}

export function useKaronInventory(onResetSelectedApp?: () => void): KaronInventoryState {
  const [demoRole, setDemoRole] = useState<string>(() => getDemoRoleHeader());
  const [authStatus, setAuthStatus] = useState<AuthStatus | null>(null);
  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [apps, setApps] = useState<AppSummary[]>([]);
  const [runtimes, setRuntimes] = useState<RuntimeMatrixRow[]>([]);
  const [legacyItems, setLegacyItems] = useState<ProcessView[]>([]);
  const [changes, setChanges] = useState<ChangeEvent[]>([]);
  const [hosts, setHosts] = useState<HostSummary[]>([]);
  const [vulns, setVulns] = useState<VulnerabilitySummary[]>([]);
  const [syncStatus, setSyncStatus] = useState<SyncStatus | null>(null);
  const [syncing, setSyncing] = useState(false);
  const [syncMsg, setSyncMsg] = useState('');
  const [error, setError] = useState('');
  const [refreshTick, setRefreshTick] = useState(0);

  const clearInventory = useCallback(() => {
    setOverview(null);
    setApps([]);
    setRuntimes([]);
    setLegacyItems([]);
    setChanges([]);
    setHosts([]);
    setVulns([]);
  }, []);

  const loadAll = useCallback(
    async (bumpChildren = false) => {
      if (IS_STATIC_SITE) {
        return;
      }
      try {
        const auth = await api
          .getAuthMe()
          .catch((): AuthStatus => ({ sso_enabled: false, demo_mode: false, authenticated: true }));
        setAuthStatus(auth);

        if (auth.sso_enabled && !auth.authenticated) {
          clearInventory();
          setError('');
          return;
        }

        const [ov, ap, rt, lg, hs, vu, st, ch] = await Promise.all([
          api.getOverview(),
          api.listApps(),
          api.listRuntimes(),
          api.listLegacyRadar(),
          api.listHosts(),
          api.listVulnerabilities(),
          api.getSyncStatus(),
          api.listChanges().catch((): ChangeEvent[] => []),
        ]);
        setOverview(ov);
        setApps(ap || []);
        setRuntimes(rt || []);
        setLegacyItems(lg || []);
        setHosts(hs || []);
        setVulns(vu || []);
        setSyncStatus(st);
        setChanges(ch || []);
        setError('');
        if (bumpChildren) {
          setRefreshTick((n) => n + 1);
        }
      } catch (e) {
        setError(String(e));
      }
    },
    [clearInventory]
  );

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const handleLogout = useCallback(async () => {
    await api.logout().catch(() => {});
    clearInventory();
    onResetSelectedApp?.();
    setSyncMsg('');
    await loadAll(true);
  }, [clearInventory, loadAll, onResetSelectedApp]);

  const handleSyncCVEs = useCallback(async () => {
    setSyncing(true);
    setSyncMsg('');
    try {
      const res = await api.triggerCVESync();
      setSyncMsg(
        res.warning
          ? `Sync finished with note: ${res.warning}`
          : `Synced OSV.dev CVEs (${res.matched} matches)`
      );
      await loadAll(true);
    } catch (e) {
      setSyncMsg(`Sync error: ${String(e)}`);
    } finally {
      setSyncing(false);
    }
  }, [loadAll]);

  const handleRoleChange = useCallback(
    (nextRole: string) => {
      setDemoRole(nextRole);
      setDemoRoleHeader(nextRole);
      onResetSelectedApp?.();
      setSyncMsg('');
      loadAll();
    },
    [loadAll, onResetSelectedApp]
  );

  const rbac = deriveRbacContext(authStatus, demoRole, apps);
  const contentKey = `${rbac.roleRenderKey}::${refreshTick}`;

  return {
    authStatus,
    overview,
    apps,
    runtimes,
    legacyItems,
    changes,
    hosts,
    vulns,
    syncStatus,
    syncing,
    syncMsg,
    error,
    refreshTick,
    demoRole,
    contentKey,
    loadAll,
    handleLogout,
    handleSyncCVEs,
    handleRoleChange,
    ...rbac,
  };
}
