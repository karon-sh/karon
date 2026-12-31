import type { CBOMCryptoLibrary, CBOMProtocolFinding, TLSCertView } from '../../../lib';
import type { CbomStatusFilter } from './CbomHeroBanner';

export type EO14412Filter =
  | 'all'
  | 'tier1_immediate'
  | 'tier2_accelerated'
  | 'interim_bridge'
  | 'pqc_ready'
  | 'ec_pairing';

function matchesQuery(query: string, fields: (string | undefined)[]): boolean {
  if (!query) return true;
  return fields.filter(Boolean).join(' ').toLowerCase().includes(query);
}

function matchesStatus(status: string | undefined, filter: CbomStatusFilter): boolean {
  if (filter === 'all') return true;
  return (status || 'quantum_vulnerable') === filter;
}

export function matchesEO14412Filter(
  tier: string | undefined,
  category: string | undefined,
  family: string | undefined,
  eoFilter: EO14412Filter
): boolean {
  if (eoFilter === 'all') return true;
  if (eoFilter === 'ec_pairing') {
    return category === 'ec_pairing' || (family || '').toLowerCase() === 'ec-pairing';
  }
  return tier === eoFilter;
}

function certSearchFields(c: TLSCertView): (string | undefined)[] {
  return [
    c.subject_cn,
    c.app_name,
    c.hostname,
    c.issuer,
    c.public_key_algo,
    c.signature_algo,
    c.tls_version,
    c.cipher_suite,
    c.key_exchange_group,
    c.hop_scope,
    c.legacy_tls_version,
    c.chain_error,
    c.eo14412_tier,
    c.eo14412_category,
    c.eo14412_guidance,
    c.internet_exposed ? 'internet exposed' : '',
    c.hybrid_pqc ? 'hybrid pqc' : '',
    c.legacy_tls_fallback ? 'legacy tls fallback' : '',
    c.classical_fallback_allowed ? 'classical fallback' : '',
    c.chain_verified === true ? 'chain verified' : '',
    c.chain_verified === false || c.chain_error ? 'chain unverified' : '',
  ];
}

export function filterCerts(
  certs: TLSCertView[],
  statusFilter: CbomStatusFilter,
  eoFilter: EO14412Filter,
  query: string
): TLSCertView[] {
  return certs.filter(
    (c) =>
      matchesStatus(c.quantum_status, statusFilter) &&
      matchesEO14412Filter(c.eo14412_tier, c.eo14412_category, undefined, eoFilter) &&
      matchesQuery(query, certSearchFields(c))
  );
}

export function filterLibs(
  libs: CBOMCryptoLibrary[],
  statusFilter: CbomStatusFilter,
  eoFilter: EO14412Filter,
  query: string
): CBOMCryptoLibrary[] {
  return libs.filter(
    (lib) =>
      matchesStatus(lib.quantum_status, statusFilter) &&
      matchesEO14412Filter(lib.eo14412_tier, lib.eo14412_category, lib.family, eoFilter) &&
      matchesQuery(query, [
        lib.name,
        lib.version,
        lib.family,
        lib.app_name,
        lib.hostname,
        lib.ecosystem,
        lib.pqc_provider,
        lib.eo14412_tier,
        lib.eo14412_category,
        lib.eo14412_guidance,
        lib.internet_exposed ? 'internet exposed' : '',
        lib.pqc_ffi ? 'pqc ffi' : '',
        ...(lib.pqc_algorithms || []),
      ])
  );
}

const PROTOCOL_STATUS_MAP: Record<string, CbomStatusFilter> = {
  tier1_immediate: 'weak_classic',
  tier2_accelerated: 'quantum_vulnerable',
};

export function filterProtocolFindings(
  findings: CBOMProtocolFinding[],
  statusFilter: CbomStatusFilter,
  eoFilter: EO14412Filter,
  query: string
): CBOMProtocolFinding[] {
  return findings.filter((f) => {
    const mappedStatus = PROTOCOL_STATUS_MAP[f.eo14412_tier] || 'quantum_vulnerable';
    return (
      matchesStatus(mappedStatus, statusFilter) &&
      matchesEO14412Filter(f.eo14412_tier, f.eo14412_category, undefined, eoFilter) &&
      matchesQuery(query, [
        f.protocol,
        f.check_id,
        f.app_name,
        f.hostname,
        f.title,
        f.detail,
        f.remediation,
        f.eo14412_tier,
        f.eo14412_category,
        f.eo14412_guidance,
        f.exposure,
        f.internet_exposed ? 'internet exposed' : '',
      ])
    );
  });
}
