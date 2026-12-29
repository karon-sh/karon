import {
  Activity,
  Award,
  Boxes,
  Clock,
  Cpu,
  FileCheck2,
  GitCommitHorizontal,
  Layers,
  Network,
  Plug,
  Scale,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type { OverviewResponse } from '../../lib';
import type { Tab } from '../../hooks/useKaronNavigation';

export interface ConsoleNavItem {
  id: Tab;
  label: string;
  icon: typeof Activity;
  badge?: number;
}

export interface ConsoleNavCounts {
  overview: OverviewResponse | null;
  appsCount: number;
  legacyCount: number;
  changesCount: number;
  vulnsCount: number;
  hostsCount: number;
}

export function buildConsoleNavItems(counts: ConsoleNavCounts): ConsoleNavItem[] {
  const { overview, appsCount, legacyCount, changesCount, vulnsCount, hostsCount } = counts;
  return [
    { id: 'overview', label: 'Landscape Overview', icon: Activity },
    { id: 'scorecards', label: 'Scorecards & Trends', icon: Award },
    { id: 'policies', label: 'Runtime Policies', icon: ShieldCheck },
    { id: 'posture', label: 'Runtime Hardening', icon: Shield, badge: overview?.posture_findings },
    { id: 'licenses', label: 'License Risk', icon: Scale, badge: overview?.high_risk_licenses },
    { id: 'map', label: 'Org Topology Map', icon: Network },
    { id: 'legacy', label: 'Legacy & EOL Radar', icon: Clock, badge: legacyCount },
    { id: 'changes', label: 'Change Timeline', icon: GitCommitHorizontal, badge: changesCount },
    { id: 'compliance', label: 'Compliance & Audit', icon: FileCheck2 },
    { id: 'integrations', label: 'Slack & ServiceNow', icon: Plug },
    { id: 'apps', label: 'Applications', icon: Boxes, badge: overview ? overview.total_apps : appsCount },
    { id: 'runtimes', label: 'Runtimes & Folders', icon: Cpu, badge: overview?.total_processes },
    {
      id: 'vulnerabilities',
      label: 'Vulnerabilities (CVEs)',
      icon: ShieldAlert,
      badge: overview ? overview.unique_cves : vulnsCount,
    },
    { id: 'components', label: 'Libraries (SBOM)', icon: Layers },
    { id: 'hosts', label: 'Hosts & OS', icon: Server, badge: overview ? overview.total_hosts : hostsCount },
  ];
}

const EXTRA_TAB_TITLES: Partial<Record<Tab, string>> = {
  cbom: 'Cryptography & PQC CBOM',
  ai: 'Shadow AI & MCP Radar',
};

export function resolveTabTitle(tab: Tab, selectedAppId: string | null, navItems: ConsoleNavItem[]): string {
  if (selectedAppId) return 'Application Deep Dive';
  return navItems.find((n) => n.id === tab)?.label || EXTRA_TAB_TITLES[tab] || 'Landscape Overview';
}
