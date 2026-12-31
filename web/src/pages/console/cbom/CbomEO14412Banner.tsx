import { AlertTriangle, ExternalLink, Flame, ShieldAlert, ShieldCheck, ShieldHalf } from 'lucide-react';
import type { EO14412Summary } from '../../../lib';
import type { EO14412Filter } from './cbomFilters';

const DEFAULT_ADVISORY_URL =
  'https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4687735/usg-follow-up-joint-statement-on-post-quantum-cryptography/';

interface TierCardDef {
  id: EO14412Filter;
  label: string;
  subtitle: string;
  countKey: keyof Pick<EO14412Summary, 'tier1_immediate' | 'tier2_accelerated' | 'interim_bridge' | 'pqc_ready'>;
  Icon: typeof ShieldAlert;
  activeClass: string;
  idleClass: string;
  titleClass: string;
  valueClass: string;
  subClass: string;
}

const TIER_CARDS: readonly TierCardDef[] = [
  {
    id: 'tier1_immediate',
    label: 'Tier 1 Immediate',
    subtitle: 'DSA, IKE 22/23/24, EC Pairings',
    countKey: 'tier1_immediate',
    Icon: ShieldAlert,
    activeClass: 'border-rose-400/75 bg-rose-950/45 ring-1 ring-rose-500/40',
    idleClass: 'border-rose-500/35 bg-rose-950/20 hover:border-rose-400/60',
    titleClass: 'text-rose-200',
    valueClass: 'text-rose-100',
    subClass: 'text-rose-300/80',
  },
  {
    id: 'tier2_accelerated',
    label: 'Tier 2 Accelerated ECC',
    subtitle: 'P-256, Ed25519, X25519',
    countKey: 'tier2_accelerated',
    Icon: AlertTriangle,
    activeClass: 'border-amber-400/75 bg-amber-950/45 ring-1 ring-amber-500/40',
    idleClass: 'border-amber-500/35 bg-amber-950/20 hover:border-amber-400/60',
    titleClass: 'text-amber-200',
    valueClass: 'text-amber-100',
    subClass: 'text-amber-300/80',
  },
  {
    id: 'interim_bridge',
    label: 'Interim Bridge',
    subtitle: 'P-384 / P-521, RSA >= 2048',
    countKey: 'interim_bridge',
    Icon: ShieldHalf,
    activeClass: 'border-sky-400/75 bg-sky-950/45 ring-1 ring-sky-500/40',
    idleClass: 'border-sky-500/30 bg-sky-950/15 hover:border-sky-400/55',
    titleClass: 'text-sky-200',
    valueClass: 'text-sky-100',
    subClass: 'text-sky-300/80',
  },
  {
    id: 'pqc_ready',
    label: 'PQC Ready',
    subtitle: 'ML-KEM / ML-DSA / liboqs',
    countKey: 'pqc_ready',
    Icon: ShieldCheck,
    activeClass: 'border-emerald-400/75 bg-emerald-950/45 ring-1 ring-emerald-500/40',
    idleClass: 'border-emerald-500/30 bg-emerald-950/15 hover:border-emerald-400/55',
    titleClass: 'text-emerald-200',
    valueClass: 'text-emerald-100',
    subClass: 'text-emerald-300/80',
  },
];

interface Props {
  summary?: EO14412Summary;
  eoFilter: EO14412Filter;
  onEOFilterChange: (next: EO14412Filter) => void;
}

export function CbomEO14412Banner({ summary, eoFilter, onEOFilterChange }: Props) {
  if (!summary) return null;

  const advisoryUrl = summary.advisory_url || DEFAULT_ADVISORY_URL;
  const advisoryDate = summary.advisory_date || '2026-12-30';
  const urgentExposed = summary.internet_exposed_urgent ?? 0;
  const toggleTier = (target: EO14412Filter) =>
    onEOFilterChange(eoFilter === target ? 'all' : target);

  return (
    <section
      aria-label="EO 14412 USG Dec 2026 Cryptographic Triage"
      className="rounded-2xl border border-rose-500/35 bg-gradient-to-br from-slate-900/95 via-slate-900/90 to-rose-950/25 p-5"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="rounded-md border border-rose-500/45 bg-rose-500/15 px-2 py-0.5 font-mono text-[10px] font-bold uppercase text-rose-200">
              EO 14412 / USG Dec 2026
            </span>
            <h3 className="text-sm font-bold text-white">
              USG Post-Quantum Cryptographic Triage ({advisoryDate})
            </h3>
            <span
              className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 font-mono text-[10px] font-bold uppercase ${
                urgentExposed > 0
                  ? 'border-rose-400/60 bg-rose-500/25 text-rose-100'
                  : 'border-emerald-500/35 bg-emerald-500/10 text-emerald-300'
              }`}
            >
              <Flame className="h-3 w-3" />
              Internet-Exposed Urgent: {urgentExposed}
            </span>
          </div>
          <p className="text-xs text-slate-300">
            Prioritizes immediate Tier 1 removal (DSA, IKE DH groups 22/23/24, weak DH, EC pairing libraries) and Tier 2
            accelerated migration off P-256 / Ed25519 under NIST exposure-first triage.
          </p>
        </div>

        <a
          href={advisoryUrl}
          target="_blank"
          rel="noopener noreferrer"
          className="inline-flex items-center gap-1.5 rounded-lg border border-indigo-400/40 bg-indigo-500/15 px-3 py-1.5 text-xs font-semibold text-indigo-200 transition hover:bg-indigo-500/25"
        >
          <span>NSA/CISA/NIST Joint Statement</span>
          <ExternalLink className="h-3.5 w-3.5" />
        </a>
      </div>

      <div className="mt-4 grid grid-cols-2 gap-3 lg:grid-cols-4">
        {TIER_CARDS.map((card) => {
          const isActive = eoFilter === card.id;
          const Icon = card.Icon;
          return (
            <button
              key={card.id}
              type="button"
              onClick={() => toggleTier(card.id)}
              aria-pressed={isActive}
              className={`rounded-xl border p-3.5 text-left transition ${isActive ? card.activeClass : card.idleClass}`}
            >
              <div className={`flex items-center gap-1.5 text-[11px] font-semibold ${card.titleClass}`}>
                <Icon className="h-3.5 w-3.5 shrink-0" />
                <span>{card.label}</span>
              </div>
              <div className={`mt-1 font-mono text-2xl font-extrabold ${card.valueClass}`}>
                {summary[card.countKey] ?? 0}
              </div>
              <div className={`mt-0.5 text-[10px] ${card.subClass}`}>{card.subtitle}</div>
            </button>
          );
        })}
      </div>

      <div className="mt-3 flex flex-wrap items-center gap-2 text-[11px]">
        <span className="font-mono text-[10px] uppercase tracking-wider text-slate-400">Category Breakdown:</span>
        <span className="rounded border border-rose-500/35 bg-rose-950/35 px-2 py-0.5 font-mono text-rose-200">
          DSA: {summary.dsa_count ?? 0}
        </span>
        <span className="rounded border border-rose-500/35 bg-rose-950/35 px-2 py-0.5 font-mono text-rose-200">
          Deprecated DH: {summary.deprecated_dh_count ?? 0}
        </span>
        <button
          type="button"
          onClick={() => toggleTier('ec_pairing')}
          className={`rounded border px-2 py-0.5 font-mono transition ${
            eoFilter === 'ec_pairing'
              ? 'border-fuchsia-400/75 bg-fuchsia-500/25 text-fuchsia-100'
              : 'border-fuchsia-500/35 bg-fuchsia-950/30 text-fuchsia-200 hover:border-fuchsia-400/60'
          }`}
        >
          EC Pairing: {summary.ec_pairing_count ?? 0}
        </button>
        <span className="rounded border border-amber-500/35 bg-amber-950/30 px-2 py-0.5 font-mono text-amber-200">
          Accelerated ECC: {summary.accelerated_ecc_count ?? 0}
        </span>
      </div>
    </section>
  );
}
