import type { CBOMCryptoLibrary, TLSCertView } from '../../../lib';

function formatLegacyTlsLabel(version?: string): string {
  const trimmed = (version || '').trim();
  if (!trimmed) return 'Legacy TLS Fallback';
  return trimmed.toLowerCase().startsWith('tls')
    ? `Legacy ${trimmed} Fallback`
    : `Legacy TLS ${trimmed} Fallback`;
}

function isEastWestHop(hopScope?: string): boolean {
  const normalized = (hopScope || '').trim().toLowerCase();
  return normalized === 'east_west_hop' || normalized === 'east_west' || normalized === 'east-west';
}

export function CbomCertSignalBadges({ cert }: { cert: TLSCertView }) {
  const showChainVerified = cert.chain_verified === true;
  const showChainUnverified = Boolean(cert.chain_error) || cert.chain_verified === false;
  const showEastWest = isEastWestHop(cert.hop_scope);

  const hasAny =
    Boolean(cert.hybrid_pqc) ||
    showChainVerified ||
    showChainUnverified ||
    Boolean(cert.legacy_tls_fallback) ||
    Boolean(cert.classical_fallback_allowed) ||
    showEastWest;

  if (!hasAny) return null;

  return (
    <div className="mt-1.5 flex flex-wrap items-center gap-1">
      {cert.hybrid_pqc && (
        <span
          title={
            cert.key_exchange_group
              ? `Hybrid post-quantum key exchange negotiated (${cert.key_exchange_group})`
              : 'Hybrid post-quantum key exchange negotiated'
          }
          className="inline-flex items-center rounded border border-emerald-500/40 bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-emerald-200"
        >
          {cert.key_exchange_group ? `Hybrid PQC (${cert.key_exchange_group})` : 'Hybrid PQC'}
        </span>
      )}

      {showChainVerified && (
        <span
          title={
            cert.chain_length && cert.chain_length > 0
              ? `TLS certificate chain verified (${cert.chain_length} certificates)`
              : 'TLS certificate chain verified'
          }
          className="inline-flex items-center rounded border border-emerald-500/40 bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-emerald-300"
        >
          {cert.chain_length && cert.chain_length > 0 ? `Chain Verified (${cert.chain_length})` : 'Chain Verified'}
        </span>
      )}

      {!showChainVerified && showChainUnverified && (
        <span
          title={cert.chain_error || 'Certificate chain could not be verified'}
          className="inline-flex items-center rounded border border-amber-500/45 bg-amber-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-amber-200"
        >
          Chain Unverified
        </span>
      )}

      {cert.legacy_tls_fallback && (
        <span
          title="Endpoint accepted a legacy TLS protocol downgrade handshake"
          className="inline-flex items-center rounded border border-rose-500/45 bg-rose-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-rose-200"
        >
          {formatLegacyTlsLabel(cert.legacy_tls_version)}
        </span>
      )}

      {cert.classical_fallback_allowed && (
        <span
          title="Endpoint still accepts classical-only TLS key exchange fallback"
          className="inline-flex items-center rounded border border-amber-500/40 bg-amber-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-amber-200"
        >
          Classical Fallback
        </span>
      )}

      {showEastWest && (
        <span
          title="Internal east-west service-to-service TLS hop"
          className="inline-flex items-center rounded border border-indigo-500/40 bg-indigo-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-indigo-200"
        >
          East-West Hop
        </span>
      )}
    </div>
  );
}

export function CbomLibPqcBadges({ lib }: { lib: CBOMCryptoLibrary }) {
  const provider = (lib.pqc_provider || '').trim();
  const algos = (lib.pqc_algorithms || []).filter((a) => a && a.trim().length > 0);
  const showProvider = Boolean(lib.pqc_ffi) || provider.length > 0;

  if (!showProvider && algos.length === 0) return null;

  const providerLabel = lib.pqc_ffi
    ? provider
      ? `PQC FFI: ${provider}`
      : 'PQC FFI'
    : `PQC: ${provider}`;

  return (
    <div className="mt-1.5 flex flex-wrap items-center gap-1">
      {showProvider && (
        <span
          title={
            lib.pqc_ffi
              ? 'Native FFI post-quantum cryptographic provider detected'
              : 'Post-quantum cryptographic provider detected'
          }
          className="inline-flex items-center rounded border border-teal-500/40 bg-teal-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-teal-200"
        >
          {providerLabel}
        </span>
      )}
      {algos.map((algo) => (
        <span
          key={algo}
          className="inline-flex items-center rounded border border-emerald-500/35 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] font-medium text-emerald-200"
        >
          {algo}
        </span>
      ))}
    </div>
  );
}

const EO14412_TIER_META: Record<string, { label: string; className: string; defaultTitle: string }> = {
  tier1_immediate: {
    label: 'EO 14412 TIER 1',
    className: 'border-rose-500/55 bg-rose-500/20 text-rose-200',
    defaultTitle: 'EO 14412 Tier 1: Immediate mitigation required (DSA, deprecated DH, EC pairing, or weak classic)',
  },
  tier2_accelerated: {
    label: 'EO 14412 TIER 2: P-256/Ed25519',
    className: 'border-amber-500/50 bg-amber-500/15 text-amber-200',
    defaultTitle: 'EO 14412 Tier 2: Accelerated migration off P-256, Ed25519, or X25519 without hybrid PQC',
  },
  interim_bridge: {
    label: 'INTERIM P-384/P-521',
    className: 'border-sky-500/45 bg-sky-500/15 text-sky-200',
    defaultTitle: 'EO 14412 Interim Bridge: Approved P-384/P-521 or RSA >= 2048 bridge while migrating to PQC',
  },
  pqc_ready: {
    label: 'PQC READY',
    className: 'border-emerald-500/45 bg-emerald-500/15 text-emerald-200',
    defaultTitle: 'EO 14412 PQC Ready: NIST PQC or hybrid PQC algorithms active',
  },
};

const EO14412_CATEGORY_META: Record<string, { label: string; className: string }> = {
  dsa: {
    label: 'DSA DEPRECATED',
    className: 'border-rose-500/50 bg-rose-950/50 text-rose-200',
  },
  deprecated_dh: {
    label: 'DEPRECATED DH',
    className: 'border-rose-500/50 bg-rose-950/50 text-rose-200',
  },
  ec_pairing: {
    label: 'EC PAIRING CRYPTO',
    className: 'border-fuchsia-500/50 bg-fuchsia-500/15 text-fuchsia-200',
  },
  weak_classic: {
    label: 'WEAK CLASSIC',
    className: 'border-rose-500/45 bg-rose-950/40 text-rose-300',
  },
};

export function EO14412TierBadge({
  tier,
  guidance,
}: {
  tier?: string;
  guidance?: string;
}) {
  if (!tier) return null;
  const meta = EO14412_TIER_META[tier];
  if (!meta) return null;
  return (
    <span
      title={guidance || meta.defaultTitle}
      className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase ${meta.className}`}
    >
      {meta.label}
    </span>
  );
}

export function EO14412CategoryBadge({ category }: { category?: string }) {
  if (!category) return null;
  const meta = EO14412_CATEGORY_META[category];
  if (!meta) return null;
  return (
    <span
      className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase ${meta.className}`}
    >
      {meta.label}
    </span>
  );
}

export function InternetExposedBadge({ exposed }: { exposed?: boolean }) {
  if (!exposed) return null;
  return (
    <span
      title="Asset is internet-exposed and prioritized first under NIST EO 14412 exposure triage"
      className="inline-flex items-center rounded border border-rose-500/55 bg-rose-950/60 px-1.5 py-0.5 font-mono text-[10px] font-bold uppercase text-rose-200"
    >
      INTERNET EXPOSED
    </span>
  );
}

export function CbomEO14412RowBadges({
  tier,
  category,
  guidance,
  internetExposed,
}: {
  tier?: string;
  category?: string;
  guidance?: string;
  internetExposed?: boolean;
}) {
  const hasTier = Boolean(tier && EO14412_TIER_META[tier]);
  const hasCategory = Boolean(category && EO14412_CATEGORY_META[category]);
  const hasExposed = Boolean(internetExposed);

  if (!hasTier && !hasCategory && !hasExposed) return null;

  return (
    <div className="mt-1.5 flex flex-wrap items-center gap-1">
      <EO14412TierBadge tier={tier} guidance={guidance} />
      <EO14412CategoryBadge category={category} />
      <InternetExposedBadge exposed={internetExposed} />
    </div>
  );
}
