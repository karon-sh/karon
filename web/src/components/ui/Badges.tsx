import { sumSeverityCounts } from '../../utils/inventoryFilters';

export function SeverityBadge({ severity, score }: { severity: string; score?: number }) {
  const s = (severity || 'UNKNOWN').toUpperCase();
  const styles: Record<string, string> = {
    CRITICAL: 'bg-rose-500/15 text-rose-300 border-rose-500/40',
    HIGH: 'bg-orange-500/15 text-orange-300 border-orange-500/40',
    MODERATE: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
    MEDIUM: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
    LOW: 'bg-sky-500/15 text-sky-300 border-sky-500/40',
    UNKNOWN: 'bg-slate-500/15 text-slate-300 border-slate-500/30',
  };
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-xs font-semibold tracking-wide ${
        styles[s] || styles.UNKNOWN
      }`}
    >
      {s}
      {score !== undefined && score > 0 && (
        <span className="font-mono text-[11px] opacity-80">{score.toFixed(1)}</span>
      )}
    </span>
  );
}

const DEFAULT_RUNTIME_BADGE_CLASS = 'bg-slate-800 text-slate-200 border-slate-700';

const RUNTIME_BADGE_MAP: Readonly<Record<string, string>> = {
  java: 'bg-red-500/15 text-red-300 border-red-500/30',
  kotlin: 'bg-purple-500/15 text-purple-300 border-purple-500/30',
  scala: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
  node: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
  bun: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
  deno: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
  python: 'bg-blue-500/15 text-blue-300 border-blue-500/30',
  go: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30',
  rust: 'bg-orange-500/15 text-orange-300 border-orange-500/35',
  cpp: 'bg-sky-500/15 text-sky-300 border-sky-500/35',
  dotnet: 'bg-violet-500/15 text-violet-300 border-violet-500/30',
  php: 'bg-indigo-500/15 text-indigo-300 border-indigo-500/30',
  ruby: 'bg-pink-500/15 text-pink-300 border-pink-500/30',
  swift: 'bg-amber-500/15 text-amber-300 border-amber-500/35',
  elixir: 'bg-fuchsia-500/15 text-fuchsia-300 border-fuchsia-500/30',
  erlang: 'bg-fuchsia-500/15 text-fuchsia-300 border-fuchsia-500/30',
  nginx: 'bg-teal-500/15 text-teal-300 border-teal-500/30',
  envoy: 'bg-teal-500/15 text-teal-300 border-teal-500/30',
  haproxy: 'bg-teal-500/15 text-teal-300 border-teal-500/30',
  traefik: 'bg-teal-500/15 text-teal-300 border-teal-500/30',
  kong: 'bg-teal-500/15 text-teal-300 border-teal-500/30',
  caddy: 'bg-teal-500/15 text-teal-300 border-teal-500/30',
  apache: 'bg-teal-500/15 text-teal-300 border-teal-500/30',
  kafka: 'bg-amber-500/15 text-amber-300 border-amber-500/35',
  rabbitmq: 'bg-amber-500/15 text-amber-300 border-amber-500/35',
  activemq: 'bg-amber-500/15 text-amber-300 border-amber-500/35',
  nats: 'bg-amber-500/15 text-amber-300 border-amber-500/35',
  redpanda: 'bg-amber-500/15 text-amber-300 border-amber-500/35',
  pulsar: 'bg-amber-500/15 text-amber-300 border-amber-500/35',
  zookeeper: 'bg-amber-500/15 text-amber-300 border-amber-500/35',
  postgres: 'bg-sky-500/15 text-sky-300 border-sky-500/35',
  mysql: 'bg-sky-500/15 text-sky-300 border-sky-500/35',
  mariadb: 'bg-sky-500/15 text-sky-300 border-sky-500/35',
  mongodb: 'bg-sky-500/15 text-sky-300 border-sky-500/35',
  redis: 'bg-sky-500/15 text-sky-300 border-sky-500/35',
  valkey: 'bg-sky-500/15 text-sky-300 border-sky-500/35',
  elasticsearch: 'bg-sky-500/15 text-sky-300 border-sky-500/35',
  opensearch: 'bg-sky-500/15 text-sky-300 border-sky-500/35',
  cassandra: 'bg-sky-500/15 text-sky-300 border-sky-500/35',
  clickhouse: 'bg-sky-500/15 text-sky-300 border-sky-500/35',
  memcached: 'bg-sky-500/15 text-sky-300 border-sky-500/35',
  etcd: 'bg-sky-500/15 text-sky-300 border-sky-500/35',
  vault: 'bg-purple-500/15 text-purple-300 border-purple-500/30',
  consul: 'bg-purple-500/15 text-purple-300 border-purple-500/30',
  keycloak: 'bg-purple-500/15 text-purple-300 border-purple-500/30',
  jenkins: 'bg-purple-500/15 text-purple-300 border-purple-500/30',
  spark: 'bg-purple-500/15 text-purple-300 border-purple-500/30',
  flink: 'bg-purple-500/15 text-purple-300 border-purple-500/30',
  grafana: 'bg-purple-500/15 text-purple-300 border-purple-500/30',
  prometheus: 'bg-purple-500/15 text-purple-300 border-purple-500/30',
  ollama: 'bg-lime-500/15 text-lime-300 border-lime-500/35',
  vllm: 'bg-lime-500/15 text-lime-300 border-lime-500/35',
  triton: 'bg-lime-500/15 text-lime-300 border-lime-500/35',
  tgi: 'bg-lime-500/15 text-lime-300 border-lime-500/35',
  'llama-cpp': 'bg-lime-500/15 text-lime-300 border-lime-500/35',
  litellm: 'bg-lime-500/15 text-lime-300 border-lime-500/35',
  qdrant: 'bg-lime-500/15 text-lime-300 border-lime-500/35',
  milvus: 'bg-lime-500/15 text-lime-300 border-lime-500/35',
  weaviate: 'bg-lime-500/15 text-lime-300 border-lime-500/35',
  chromadb: 'bg-lime-500/15 text-lime-300 border-lime-500/35',
  kubernetes: 'bg-blue-500/15 text-blue-200 border-blue-400/40',
  cics: 'bg-indigo-500/15 text-indigo-200 border-indigo-400/40',
  cobol: 'bg-indigo-500/15 text-indigo-200 border-indigo-400/40',
  db2: 'bg-indigo-500/15 text-indigo-200 border-indigo-400/40',
  'ibm-mq': 'bg-indigo-500/15 text-indigo-200 border-indigo-400/40',
  ims: 'bg-indigo-500/15 text-indigo-200 border-indigo-400/40',
  zowe: 'bg-indigo-500/15 text-indigo-200 border-indigo-400/40',
  esxi: 'bg-amber-500/15 text-amber-200 border-amber-400/40',
  vcenter: 'bg-amber-500/15 text-amber-200 border-amber-400/40',
};

const RUNTIME_BADGE_ENTRIES = Object.entries(RUNTIME_BADGE_MAP);

function resolveRuntimeBadgeClass(lower: string): string {
  if (lower === 'c' || lower.startsWith('c ')) {
    return RUNTIME_BADGE_MAP.cpp;
  }
  const match = RUNTIME_BADGE_ENTRIES.find(([prefix]) => lower.startsWith(prefix));
  return match ? match[1] : DEFAULT_RUNTIME_BADGE_CLASS;
}

export function RuntimeBadge({ label }: { label: string }) {
  const safeLabel = label || 'unknown';
  const cls = resolveRuntimeBadgeClass(safeLabel.toLowerCase());
  return (
    <span className={`inline-flex items-center rounded-md border px-2 py-0.5 font-mono text-xs ${cls}`}>
      {safeLabel}
    </span>
  );
}

export function EnvBadge({ env }: { env: string }) {
  const lower = (env || '').toLowerCase();
  const cls =
    lower === 'prod' || lower === 'production'
      ? 'bg-rose-500/15 text-rose-300 border-rose-500/30'
      : lower === 'staging' || lower === 'uat'
      ? 'bg-amber-500/15 text-amber-300 border-amber-500/30'
      : 'bg-indigo-500/15 text-indigo-300 border-indigo-500/30';
  return (
    <span className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-medium uppercase ${cls}`}>
      {env}
    </span>
  );
}

export function PlatformBadge({ platform }: { platform: string }) {
  const lower = (platform || '').toLowerCase();
  const cls =
    lower === 'kubernetes'
      ? 'bg-sky-500/15 text-sky-300 border-sky-500/30'
      : lower === 'vmware' || lower === 'vmware-esxi' || lower === 'vcenter'
      ? 'bg-amber-500/15 text-amber-300 border-amber-500/30'
      : lower === 'aws' || lower === 'aws-lambda'
      ? 'bg-orange-500/15 text-orange-300 border-orange-500/35'
      : lower === 'gcp' || lower === 'gcp-serverless'
      ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35'
      : lower === 'azure' || lower === 'azure-functions'
      ? 'bg-cyan-500/15 text-cyan-300 border-cyan-500/35'
      : lower === 'docker'
      ? 'bg-blue-500/15 text-blue-300 border-blue-500/30'
      : lower.startsWith('ibm-') || lower === 'aix'
      ? 'bg-indigo-500/20 text-indigo-200 border-indigo-400/50'
      : lower === 'bare-metal'
      ? 'bg-slate-600/30 text-slate-200 border-slate-500/40'
      : 'bg-zinc-700/40 text-zinc-200 border-zinc-600/40';
  return (
    <span className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[11px] ${cls}`}>
      {platform || 'unknown'}
    </span>
  );
}

export function VulnCountPills({ counts }: { counts?: Record<string, number> | null }) {
  const { critical: c, high: h, medium: m, low: l, total } = sumSeverityCounts(counts);
  if (total === 0) {
    return (
      <span className="inline-flex items-center rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-xs text-emerald-300">
        Clean
      </span>
    );
  }
  return (
    <div className="inline-flex items-center gap-1 font-mono text-xs">
      {c > 0 && <span className="rounded bg-rose-500/20 px-1.5 py-0.5 font-semibold text-rose-300">{c}C</span>}
      {h > 0 && <span className="rounded bg-orange-500/20 px-1.5 py-0.5 font-semibold text-orange-300">{h}H</span>}
      {m > 0 && <span className="rounded bg-amber-500/20 px-1.5 py-0.5 font-semibold text-amber-300">{m}M</span>}
      {l > 0 && <span className="rounded bg-sky-500/20 px-1.5 py-0.5 font-semibold text-sky-300">{l}L</span>}
    </div>
  );
}

export function EOLBadge({ status, date }: { status?: string; date?: string }) {
  if (!status || status === 'unknown') return null;
  if (status === 'eol') {
    return (
      <span
        title={date ? `End-of-Life since ${date}` : 'End-of-Life'}
        className="inline-flex items-center rounded border border-rose-500/40 bg-rose-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase text-rose-300"
      >
        EOL{date ? ` ${date.slice(0, 4)}` : ''}
      </span>
    );
  }
  if (status === 'approaching') {
    return (
      <span
        title={date ? `Approaching EOL on ${date}` : 'Approaching EOL'}
        className="inline-flex items-center rounded border border-amber-500/40 bg-amber-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase text-amber-300"
      >
        EOL Soon
      </span>
    );
  }
  return (
    <span
      title={date ? `Supported until ${date}` : 'Supported'}
      className="inline-flex items-center rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] uppercase text-emerald-300"
    >
      Supported
    </span>
  );
}

export function formatArtifactAge(days?: number): string {
  if (!days || days <= 0) return '';
  if (days >= 365) return `${(days / 365).toFixed(1)} yrs ago`;
  if (days >= 30) return `${Math.round(days / 30)} mo ago`;
  return `${days}d ago`;
}

export function AgeBadge({ days }: { days?: number }) {
  if (!days || days < 1) return null;
  const label = formatArtifactAge(days);
  const cls =
    days >= 730
      ? 'border-rose-500/40 bg-rose-500/15 text-rose-300'
      : days >= 365
      ? 'border-amber-500/40 bg-amber-500/15 text-amber-300'
      : 'border-slate-700 bg-slate-800/80 text-slate-300';
  return (
    <span className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] ${cls}`}>
      Deployed {label}
    </span>
  );
}

export function ShadowBadge() {
  return (
    <span className="inline-flex items-center rounded border border-fuchsia-500/40 bg-fuchsia-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase text-fuchsia-300">
      Shadow / Unmapped
    </span>
  );
}

export function KEVBadge() {
  return (
    <span
      title="Listed in CISA Known Exploited Vulnerabilities (actively exploited in the wild)"
      className="inline-flex items-center gap-1 rounded border border-rose-400/70 bg-rose-600/25 px-1.5 py-0.5 font-mono text-[10px] font-bold uppercase tracking-wide text-rose-200"
    >
      CISA KEV · EXPLOITED
    </span>
  );
}

export function EPSSBadge({ score }: { score?: number }) {
  if (!score || score <= 0) return null;
  const pct = (score * 100).toFixed(score >= 0.1 ? 1 : 2);
  const cls =
    score >= 0.5
      ? 'border-rose-500/50 bg-rose-500/20 text-rose-200'
      : score >= 0.1
      ? 'border-amber-500/50 bg-amber-500/15 text-amber-200'
      : 'border-slate-700 bg-slate-800/80 text-slate-300';
  return (
    <span
      title="FIRST.org EPSS: estimated probability of exploitation in the next 30 days"
      className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${cls}`}
    >
      EPSS {pct}%
    </span>
  );
}

export function ReachabilityBadge({ reachability }: { reachability?: string }) {
  if (!reachability) return null;
  const r = reachability.toLowerCase();
  if (r === 'internet-exposed' || r === 'internet') {
    return (
      <span className="inline-flex items-center rounded border border-rose-500/50 bg-rose-950/50 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase text-rose-300">
        Internet-Exposed
      </span>
    );
  }
  if (r === 'network-exposed' || r === 'network') {
    return (
      <span className="inline-flex items-center rounded border border-amber-500/40 bg-amber-950/40 px-1.5 py-0.5 font-mono text-[10px] uppercase text-amber-300">
        Network-Exposed
      </span>
    );
  }
  return (
    <span className="inline-flex items-center rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] uppercase text-slate-400">
      Local-Only
    </span>
  );
}

export function CertStatusBadge({ status, days }: { status?: string; days?: number }) {
  const s = (status || 'valid').toLowerCase();
  if (s === 'expired') {
    return (
      <span className="inline-flex items-center rounded border border-rose-500/50 bg-rose-500/20 px-1.5 py-0.5 font-mono text-[10px] font-bold uppercase text-rose-200">
        Cert Expired{days !== undefined ? ` (${Math.abs(days)}d ago)` : ''}
      </span>
    );
  }
  if (s === 'expiring_soon') {
    return (
      <span className="inline-flex items-center rounded border border-amber-500/50 bg-amber-500/20 px-1.5 py-0.5 font-mono text-[10px] font-bold uppercase text-amber-200">
        Expires in {days}d
      </span>
    );
  }
  if (s === 'warning') {
    return (
      <span className="inline-flex items-center rounded border border-yellow-500/40 bg-yellow-500/15 px-1.5 py-0.5 font-mono text-[10px] uppercase text-yellow-200">
        Expires in {days}d
      </span>
    );
  }
  return (
    <span className="inline-flex items-center rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] uppercase text-emerald-300">
      Valid{days !== undefined ? ` (${days}d)` : ''}
    </span>
  );
}

export function LicenseRiskBadge({ license, risk }: { license?: string; risk?: string }) {
  if (!license) {
    return <span className="font-mono text-[11px] text-slate-600">—</span>;
  }
  const r = (risk || 'unknown').toLowerCase();
  const cls =
    r === 'high'
      ? 'border-rose-500/50 bg-rose-500/20 text-rose-200 font-semibold'
      : r === 'medium'
      ? 'border-amber-500/40 bg-amber-500/15 text-amber-200'
      : r === 'low'
      ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
      : 'border-slate-700 bg-slate-800 text-slate-300';
  return (
    <span className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px] ${cls}`}>
      {license}
      {r === 'high' && <span className="text-[9px] uppercase text-rose-300">· HIGH RISK</span>}
    </span>
  );
}

export function GradeBadge({ grade, score }: { grade: string; score?: number }) {
  const g = (grade || 'C').toUpperCase();
  const cls =
    g === 'A'
      ? 'border-emerald-400/50 bg-emerald-500/20 text-emerald-200'
      : g === 'B'
      ? 'border-cyan-400/50 bg-cyan-500/20 text-cyan-200'
      : g === 'C'
      ? 'border-amber-400/50 bg-amber-500/20 text-amber-200'
      : g === 'D'
      ? 'border-orange-500/50 bg-orange-500/20 text-orange-200'
      : 'border-rose-500/50 bg-rose-500/20 text-rose-200';
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 font-mono text-xs font-bold ${cls}`}>
      {g}
      {score !== undefined && <span className="text-[11px] font-medium opacity-80">{score}</span>}
    </span>
  );
}

export function QuantumStatusBadge({ status }: { status?: string }) {
  const s = (status || 'quantum_vulnerable').toLowerCase();
  if (s === 'quantum_safe') {
    return (
      <span className="inline-flex items-center rounded border border-emerald-500/40 bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase text-emerald-300">
        Quantum-Safe
      </span>
    );
  }
  if (s === 'weak_classic') {
    return (
      <span className="inline-flex items-center rounded border border-rose-500/50 bg-rose-500/20 px-1.5 py-0.5 font-mono text-[10px] font-bold uppercase text-rose-200">
        Weak Classic
      </span>
    );
  }
  return (
    <span className="inline-flex items-center rounded border border-amber-500/40 bg-amber-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase text-amber-200">
      Quantum-Vulnerable
    </span>
  );
}
