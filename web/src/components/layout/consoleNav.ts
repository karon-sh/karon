import {
  Activity,
  Award,
  Bot,
  Boxes,
  Clock,
  Cpu,
  FileCheck2,
  GitCommitHorizontal,
  KeyRound,
  Layers,
  Network,
  Plug,
  Scale,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Target,
} from 'lucide-react';
import type { OverviewResponse } from '../../lib';
import type { Tab } from '../../hooks/useKaronNavigation';

export interface ConsoleNavItem {
  id: Tab;
  label: string;
  icon: typeof Activity;
  badge?: number;
}

export interface ConsoleNavPillar {
  id: string;
  title: string;
  items: ConsoleNavItem[];
}

export interface ConsoleNavCounts {
  overview: OverviewResponse | null;
  appsCount: number;
  legacyCount: number;
  changesCount: number;
  vulnsCount: number;
  hostsCount: number;
}

export function buildConsoleNavPillars(counts: ConsoleNavCounts): ConsoleNavPillar[] {
  const { overview, appsCount, legacyCount, changesCount, vulnsCount, hostsCount } = counts;
  return [
    {
      id: 'command',
      title: 'Command Center',
      items: [
        { id: 'overview', label: 'Landscape Overview', icon: Activity },
        { id: 'campaigns', label: 'Remediation Campaigns', icon: Target, badge: overview?.active_campaigns },
        { id: 'map', label: 'Org Topology Map', icon: Network },
        { id: 'changes', label: 'Change Timeline', icon: GitCommitHorizontal, badge: changesCount },
      ],
    },
    {
      id: 'security',
      title: 'Risk & Security',
      items: [
        {
          id: 'vulnerabilities',
          label: 'Vulnerabilities (CVEs)',
          icon: ShieldAlert,
          badge: overview ? overview.unique_cves : vulnsCount,
        },
        { id: 'posture', label: 'Runtime Hardening', icon: Shield, badge: overview?.posture_findings },
        { id: 'ai', label: 'AI & MCP Radar', icon: Bot, badge: overview?.ai_apps_count },
        { id: 'cbom', label: 'Crypto & PQC CBOM', icon: KeyRound, badge: overview?.weak_crypto_assets },
      ],
    },
    {
      id: 'inventory',
      title: 'Fleet Inventory',
      items: [
        { id: 'apps', label: 'Applications', icon: Boxes, badge: overview ? overview.total_apps : appsCount },
        { id: 'runtimes', label: 'Runtimes & Folders', icon: Cpu, badge: overview?.total_processes },
        { id: 'components', label: 'Libraries (SBOM)', icon: Layers },
        { id: 'hosts', label: 'Hosts & OS', icon: Server, badge: overview ? overview.total_hosts : hostsCount },
        { id: 'legacy', label: 'Legacy & EOL Radar', icon: Clock, badge: legacyCount },
      ],
    },
    {
      id: 'governance',
      title: 'Governance & Audit',
      items: [
        { id: 'compliance', label: 'Compliance & Audit', icon: FileCheck2 },
        { id: 'policies', label: 'Runtime Policies', icon: ShieldCheck },
        { id: 'licenses', label: 'License Risk', icon: Scale, badge: overview?.high_risk_licenses },
        { id: 'scorecards', label: 'Scorecards & Trends', icon: Award },
      ],
    },
    {
      id: 'ops',
      title: 'Platform & Ops',
      items: [{ id: 'integrations', label: 'Slack & ServiceNow', icon: Plug }],
    },
  ];
}

export function buildConsoleNavItems(counts: ConsoleNavCounts): ConsoleNavItem[] {
  return buildConsoleNavPillars(counts).flatMap((p) => p.items);
}

const EXTRA_TAB_TITLES: Partial<Record<Tab, string>> = {
  cbom: 'Cryptography & PQC CBOM',
  ai: 'Shadow AI & MCP Radar',
};

export function resolveTabTitle(tab: Tab, selectedAppId: string | null, navItems: ConsoleNavItem[]): string {
  if (selectedAppId) return 'Application Deep Dive';
  return navItems.find((n) => n.id === tab)?.label || EXTRA_TAB_TITLES[tab] || 'Landscape Overview';
}
