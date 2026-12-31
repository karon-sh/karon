import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { CBOMPage } from '../pages/console/CBOMPage';
import { CompliancePage } from '../pages/console/CompliancePage';
import { PosturePage } from '../pages/console/PosturePage';
import type { CBOMReport, PostureSummaryResponse } from '../lib';

const ADVISORY_URL =
  'https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4687735/usg-follow-up-joint-statement-on-post-quantum-cryptography/';

function okJson(body: unknown) {
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  });
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

const fullEO14412Report: CBOMReport = {
  generated_at: '2026-12-31T12:00:00Z',
  spec_version: '1.6',
  summary: {
    total_crypto_assets: 7,
    quantum_safe_count: 2,
    quantum_vulnerable_count: 3,
    weak_classic_count: 2,
    expiring_certs_count: 0,
    weak_tls_count: 1,
    crypto_libraries_count: 3,
    quantum_readiness_score: 46,
    hybrid_pqc_count: 1,
    legacy_fallback_count: 0,
    unverified_chain_count: 0,
  },
  eo14412_summary: {
    tier1_immediate: 4,
    tier2_accelerated: 3,
    interim_bridge: 1,
    pqc_ready: 2,
    internet_exposed_urgent: 3,
    dsa_count: 2,
    deprecated_dh_count: 1,
    ec_pairing_count: 1,
    accelerated_ecc_count: 3,
    advisory_url: ADVISORY_URL,
    advisory_date: '2026-12-30',
  },
  algorithms: [
    { algorithm: 'DSA-1024', public_key_algo: 'DSA', key_size_bits: 1024, quantum_status: 'weak_classic', count: 1 },
    { algorithm: 'ECDSA-256', public_key_algo: 'ECDSA', key_size_bits: 256, quantum_status: 'quantum_vulnerable', count: 1 },
    { algorithm: 'ECDSA-384', public_key_algo: 'ECDSA', key_size_bits: 384, quantum_status: 'quantum_vulnerable', count: 1 },
  ],
  certificates: [
    {
      id: 101,
      app_id: 'legacy-edge::prod',
      app_name: 'legacy-edge',
      environment: 'prod',
      host_id: 'h-edge-1',
      hostname: 'edge-dsa-01',
      port: 443,
      source: 'live-tls-probe',
      subject_cn: 'dsa-legacy.corp.example',
      issuer: 'CN=Legacy CA',
      not_before: '2025-01-01T00:00:00Z',
      not_after: '2027-06-01T00:00:00Z',
      days_until_expiry: 150,
      is_expired: false,
      is_self_signed: false,
      signature_algo: 'DSA-SHA256',
      weak_algo: true,
      status: 'valid',
      process_name: 'nginx',
      served_dir: '/etc/nginx',
      public_key_algo: 'DSA',
      key_size_bits: 1024,
      tls_version: 'TLS 1.2',
      cipher_suite: 'TLS_DHE_DSS_WITH_AES_128_GCM_SHA256',
      quantum_status: 'weak_classic',
      eo14412_tier: 'tier1_immediate',
      eo14412_category: 'dsa',
      eo14412_guidance: 'Immediately revoke DSA certificate and re-issue with P-384 or ML-DSA.',
      internet_exposed: true,
      otel_rps: 125.4,
      last_seen_at: '2026-12-31T12:00:00Z',
    },
    {
      id: 102,
      app_id: 'payments-api::prod',
      app_name: 'payments-api',
      environment: 'prod',
      host_id: 'h-pay-1',
      hostname: 'pay-p256-01',
      port: 8443,
      source: 'live-tls-probe',
      subject_cn: 'p256-api.corp.example',
      issuer: 'CN=Corp CA',
      not_before: '2026-01-01T00:00:00Z',
      not_after: '2027-06-01T00:00:00Z',
      days_until_expiry: 150,
      is_expired: false,
      is_self_signed: false,
      signature_algo: 'ECDSA-SHA256',
      weak_algo: false,
      status: 'valid',
      process_name: 'envoy',
      served_dir: '/etc/envoy',
      public_key_algo: 'ECDSA',
      key_size_bits: 256,
      tls_version: 'TLS 1.3',
      cipher_suite: 'TLS_AES_256_GCM_SHA384',
      quantum_status: 'quantum_vulnerable',
      eo14412_tier: 'tier2_accelerated',
      eo14412_category: 'accelerated_ecc',
      eo14412_guidance: 'Accelerate migration off P-256 to P-384 interim bridge or hybrid PQC.',
      internet_exposed: true,
      last_seen_at: '2026-12-31T12:00:00Z',
    },
    {
      id: 103,
      app_id: 'core-ledger::prod',
      app_name: 'core-ledger',
      environment: 'prod',
      host_id: 'h-led-1',
      hostname: 'ledger-p384-01',
      port: 8443,
      source: 'live-tls-probe',
      subject_cn: 'p384-bridge.corp.example',
      issuer: 'CN=Corp CA',
      not_before: '2026-01-01T00:00:00Z',
      not_after: '2027-06-01T00:00:00Z',
      days_until_expiry: 150,
      is_expired: false,
      is_self_signed: false,
      signature_algo: 'ECDSA-SHA384',
      weak_algo: false,
      status: 'valid',
      process_name: 'java',
      served_dir: '/srv/ledger',
      public_key_algo: 'ECDSA',
      key_size_bits: 384,
      tls_version: 'TLS 1.3',
      cipher_suite: 'TLS_AES_256_GCM_SHA384',
      quantum_status: 'quantum_vulnerable',
      eo14412_tier: 'interim_bridge',
      eo14412_category: 'interim_bridge',
      eo14412_guidance: 'Approved P-384 interim bridge pending ML-KEM/ML-DSA cutover.',
      internet_exposed: false,
      last_seen_at: '2026-12-31T12:00:00Z',
    },
    {
      id: 104,
      app_id: 'pqc-gateway::prod',
      app_name: 'pqc-gateway',
      environment: 'prod',
      host_id: 'h-pqc-1',
      hostname: 'pqc-gw-01',
      port: 443,
      source: 'live-tls-probe',
      subject_cn: 'pqc-edge.corp.example',
      issuer: 'CN=Corp PQC CA',
      not_before: '2026-06-01T00:00:00Z',
      not_after: '2027-12-01T00:00:00Z',
      days_until_expiry: 300,
      is_expired: false,
      is_self_signed: false,
      signature_algo: 'ECDSA-SHA384',
      weak_algo: false,
      status: 'valid',
      process_name: 'envoy',
      served_dir: '/etc/envoy',
      public_key_algo: 'ECDSA',
      key_size_bits: 384,
      tls_version: 'TLS 1.3',
      cipher_suite: 'TLS_AES_256_GCM_SHA384',
      key_exchange_group: 'X25519MLKEM768',
      hybrid_pqc: true,
      quantum_status: 'quantum_safe',
      eo14412_tier: 'pqc_ready',
      eo14412_category: 'pqc_ready',
      eo14412_guidance: 'Hybrid PQC X25519MLKEM768 active.',
      internet_exposed: true,
      last_seen_at: '2026-12-31T12:00:00Z',
    },
  ],
  crypto_libraries: [
    {
      app_id: 'zk-verifier::prod',
      app_name: 'zk-verifier',
      environment: 'prod',
      team: 'crypto-platform',
      host_id: 'h-zk-1',
      hostname: 'zk-node-01',
      family: 'ec-pairing',
      name: 'blst',
      version: '0.3.13',
      purl: 'pkg:cargo/blst@0.3.13',
      ecosystem: 'crates.io',
      loaded_in_memory: true,
      quantum_status: 'weak_classic',
      eo14412_tier: 'tier1_immediate',
      eo14412_category: 'ec_pairing',
      eo14412_guidance: 'Remove elliptic curve pairing cryptography (BLS12-381) immediately under EO 14412 Tier 1.',
      internet_exposed: false,
    },
    {
      app_id: 'auth-signer::prod',
      app_name: 'auth-signer',
      environment: 'prod',
      team: 'identity',
      host_id: 'h-auth-1',
      hostname: 'auth-node-01',
      family: 'libsodium',
      name: 'libsodium',
      version: '1.0.19',
      purl: 'pkg:deb/debian/libsodium@1.0.19',
      ecosystem: 'deb',
      loaded_in_memory: true,
      quantum_status: 'quantum_vulnerable',
      eo14412_tier: 'tier2_accelerated',
      eo14412_category: 'accelerated_ecc',
      eo14412_guidance: 'Plan accelerated migration off Ed25519/X25519.',
      internet_exposed: false,
    },
    {
      app_id: 'pqc-gateway::prod',
      app_name: 'pqc-gateway',
      environment: 'prod',
      team: 'edge',
      host_id: 'h-pqc-1',
      hostname: 'pqc-gw-01',
      family: 'OpenSSL / OQS',
      name: 'oqs-provider',
      version: '0.8.0',
      ecosystem: 'native',
      loaded_in_memory: true,
      quantum_status: 'quantum_safe',
      pqc_provider: 'liboqs',
      pqc_ffi: true,
      pqc_algorithms: ['ML-KEM', 'ML-DSA'],
      eo14412_tier: 'pqc_ready',
      eo14412_category: 'pqc_ready',
      eo14412_guidance: 'NIST PQC library active.',
      internet_exposed: false,
    },
  ],
  protocol_findings: [
    {
      id: 1,
      app_id: 'bastion-ssh::prod',
      app_name: 'bastion-ssh',
      environment: 'prod',
      team: 'infra',
      host_id: 'h-ssh-1',
      hostname: 'bastion-01.prod',
      protocol: 'ssh',
      check_id: 'eo14412-ssh-dsa',
      severity: 'CRITICAL',
      title: 'Deprecated SSH DSA host key enabled',
      detail: 'sshd_config enables ssh-dss and /etc/ssh/ssh_host_dsa_key.pub is present.',
      remediation: 'Remove ssh-dss from HostKeyAlgorithms and delete /etc/ssh/ssh_host_dsa_key*.',
      eo14412_tier: 'tier1_immediate',
      eo14412_category: 'dsa',
      eo14412_guidance: 'EO 14412 Tier 1: Immediately remove DSA host keys.',
      exposure: 'internet-exposed',
      internet_exposed: true,
      otel_rps: 14.5,
    },
    {
      id: 2,
      app_id: 'vpn-gw::prod',
      app_name: 'vpn-gw',
      environment: 'prod',
      team: 'netops',
      host_id: 'h-vpn-1',
      hostname: 'vpn-01.prod',
      protocol: 'ike',
      check_id: 'eo14412-ike-deprecated-dh',
      severity: 'CRITICAL',
      title: 'IPsec/IKE configures deprecated DH group 24 (modp2048s256)',
      detail: '/etc/swanctl/swanctl.conf proposals include modp2048s256 (IKE group 24).',
      remediation: 'Replace IKE groups 22/23/24 with ecp384 interim or hybrid ML-KEM.',
      eo14412_tier: 'tier1_immediate',
      eo14412_category: 'deprecated_dh',
      eo14412_guidance: 'EO 14412 Tier 1: Disable IKE groups 22/23/24 immediately.',
      exposure: 'network-exposed',
      internet_exposed: false,
    },
    {
      id: 3,
      app_id: 'bastion-ssh::prod',
      app_name: 'bastion-ssh',
      environment: 'prod',
      team: 'infra',
      host_id: 'h-ssh-2',
      hostname: 'bastion-02.prod',
      protocol: 'ssh',
      check_id: 'eo14412-ssh-accelerated-ecc',
      severity: 'HIGH',
      title: 'OpenSSH relies on Ed25519 / curve25519 without hybrid PQC KEX',
      detail: 'KexAlgorithms lacks mlkem768x25519-sha256 or sntrup761x25519-sha512.',
      remediation: 'Upgrade OpenSSH 9.9+ and enable mlkem768x25519-sha256.',
      eo14412_tier: 'tier2_accelerated',
      eo14412_category: 'accelerated_ecc',
      eo14412_guidance: 'EO 14412 Tier 2: Enable hybrid PQC SSH KEX.',
      exposure: 'local-only',
      internet_exposed: false,
    },
  ],
  priority_migrations: [
    {
      priority: 1,
      severity: 'CRITICAL',
      asset_type: 'certificate',
      app_id: 'legacy-edge::prod',
      app_name: 'legacy-edge',
      environment: 'prod',
      team: 'edge',
      criticality: 'tier-1',
      exposure: 'internet-exposed',
      target: 'dsa-legacy.corp.example (edge-dsa-01:443)',
      current_crypto: 'DSA-1024 / TLS 1.2',
      quantum_status: 'weak_classic',
      reason: 'EO 14412 Tier 1 DSA certificate on internet-exposed Tier-1 edge gateway',
      recommendation: 'Immediately replace DSA certificate with P-384 or ML-DSA.',
      eo14412_tier: 'tier1_immediate',
      eo14412_category: 'dsa',
      internet_exposed: true,
      otel_rps: 125.4,
    },
  ],
};

describe('v2.5.0 EO 14412 / USG Dec 2026 PQC Triage - CBOMPage', () => {
  it('renders EO 14412 triage banner, KPI counts, advisory link, badges, protocol findings, and filters accurately', async () => {
    const onSelectApp = vi.fn();
    vi.stubGlobal('fetch', vi.fn(async () => okJson(fullEO14412Report)));

    render(<CBOMPage onSelectApp={onSelectApp} />);

    await waitFor(() => {
      expect(screen.getByText('EO 14412 / USG Dec 2026')).toBeInTheDocument();
    });

    // Advisory link & urgent internet-exposed badge
    const advisoryLink = screen.getByRole('link', { name: /NSA\/CISA\/NIST Joint Statement/i });
    expect(advisoryLink).toHaveAttribute('href', ADVISORY_URL);
    expect(advisoryLink).toHaveAttribute('rel', 'noopener noreferrer');
    expect(screen.getByText(/Internet-Exposed Urgent: 3/i)).toBeInTheDocument();

    // Banner tier KPI cards & category breakdown chips
    const banner = screen.getByRole('region', { name: /EO 14412 USG Dec 2026 Cryptographic Triage/i });
    expect(within(banner).getByRole('button', { name: /Tier 1 Immediate/i })).toHaveTextContent('4');
    expect(within(banner).getByRole('button', { name: /Tier 2 Accelerated ECC/i })).toHaveTextContent('3');
    expect(within(banner).getByRole('button', { name: /Interim Bridge/i })).toHaveTextContent('1');
    expect(within(banner).getByRole('button', { name: /PQC Ready/i })).toHaveTextContent('2');
    expect(within(banner).getByText('DSA: 2')).toBeInTheDocument();
    expect(within(banner).getByText('Deprecated DH: 1')).toBeInTheDocument();
    expect(within(banner).getByText('EC Pairing: 1')).toBeInTheDocument();
    expect(within(banner).getByText('Accelerated ECC: 3')).toBeInTheDocument();

    // Row badges & Priority Migration OTel RPS indicator
    expect(screen.getAllByText('EO 14412 TIER 1').length).toBeGreaterThanOrEqual(4);
    expect(screen.getAllByText('EO 14412 TIER 2: P-256/Ed25519').length).toBeGreaterThanOrEqual(3);
    expect(screen.getByText('INTERIM P-384/P-521')).toBeInTheDocument();
    expect(screen.getAllByText('PQC READY').length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText('EC PAIRING CRYPTO')).toBeInTheDocument();
    expect(screen.getAllByText('INTERNET EXPOSED').length).toBeGreaterThanOrEqual(3);
    expect(screen.getByText('OTel 125 rps')).toBeInTheDocument();

    // Protocol Findings table renders all 3 findings
    expect(screen.getByText('SSH / IPsec IKE / TLS-DH Protocol Findings (3)')).toBeInTheDocument();
    expect(screen.getByText('Deprecated SSH DSA host key enabled')).toBeInTheDocument();
    expect(screen.getByText('IPsec/IKE configures deprecated DH group 24 (modp2048s256)')).toBeInTheDocument();
    expect(screen.getByText('OpenSSH relies on Ed25519 / curve25519 without hybrid PQC KEX')).toBeInTheDocument();

    // Filter pill: EO 14412 Tier 1 (Immediate)
    fireEvent.click(screen.getByRole('button', { name: 'EO 14412 Tier 1 (Immediate)' }));
    expect(screen.getByText('dsa-legacy.corp.example')).toBeInTheDocument();
    expect(screen.getByText('blst@0.3.13')).toBeInTheDocument();
    expect(screen.getByText('Deprecated SSH DSA host key enabled')).toBeInTheDocument();
    expect(screen.getByText('IPsec/IKE configures deprecated DH group 24 (modp2048s256)')).toBeInTheDocument();
    expect(screen.queryByText('p256-api.corp.example')).not.toBeInTheDocument();
    expect(screen.queryByText('p384-bridge.corp.example')).not.toBeInTheDocument();
    expect(screen.queryByText('libsodium@1.0.19')).not.toBeInTheDocument();
    expect(screen.queryByText('OpenSSH relies on Ed25519 / curve25519 without hybrid PQC KEX')).not.toBeInTheDocument();

    // Filter pill: EO 14412 Tier 2 (P-256 / Ed25519)
    fireEvent.click(screen.getByRole('button', { name: 'EO 14412 Tier 2 (P-256 / Ed25519)' }));
    expect(screen.getByText('p256-api.corp.example')).toBeInTheDocument();
    expect(screen.getByText('libsodium@1.0.19')).toBeInTheDocument();
    expect(screen.getByText('OpenSSH relies on Ed25519 / curve25519 without hybrid PQC KEX')).toBeInTheDocument();
    expect(screen.queryByText('dsa-legacy.corp.example')).not.toBeInTheDocument();
    expect(screen.queryByText('blst@0.3.13')).not.toBeInTheDocument();

    // Filter pill: EC Pairing Libs
    fireEvent.click(screen.getByRole('button', { name: 'EC Pairing Libs' }));
    expect(screen.getByText('blst@0.3.13')).toBeInTheDocument();
    expect(screen.queryByText('libsodium@1.0.19')).not.toBeInTheDocument();
    expect(screen.queryByText('oqs-provider@0.8.0')).not.toBeInTheDocument();
    expect(screen.getByText(/No certificates matched the current filter/i)).toBeInTheDocument();
    expect(screen.getByText(/No protocol findings matched the current filter/i)).toBeInTheDocument();

    // Reset with All pill
    fireEvent.click(screen.getByRole('button', { name: 'All' }));
    expect(screen.getByText('dsa-legacy.corp.example')).toBeInTheDocument();
    expect(screen.getByText('p384-bridge.corp.example')).toBeInTheDocument();
    expect(screen.getByText('oqs-provider@0.8.0')).toBeInTheDocument();

    // Click Interim Bridge KPI card directly
    fireEvent.click(within(banner).getByRole('button', { name: /Interim Bridge/i }));
    expect(screen.getByText('p384-bridge.corp.example')).toBeInTheDocument();
    expect(screen.queryByText('dsa-legacy.corp.example')).not.toBeInTheDocument();

    // App drill-down from protocol table
    fireEvent.click(screen.getByRole('button', { name: 'All' }));
    fireEvent.click(screen.getByRole('button', { name: 'vpn-gw' }));
    expect(onSelectApp).toHaveBeenCalledWith('vpn-gw::prod');
  });

  it('gracefully omits EO 14412 banner and protocol table on legacy pre-v2.5.0 payloads', async () => {
    const legacyReport: CBOMReport = {
      generated_at: '2026-12-01T12:00:00Z',
      spec_version: '1.6',
      summary: {
        total_crypto_assets: 1,
        quantum_safe_count: 0,
        quantum_vulnerable_count: 1,
        weak_classic_count: 0,
        expiring_certs_count: 0,
        weak_tls_count: 0,
        crypto_libraries_count: 0,
        quantum_readiness_score: 60,
      },
      algorithms: [],
      certificates: [
        {
          id: 1,
          app_id: 'legacy-app::prod',
          app_name: 'legacy-app',
          environment: 'prod',
          host_id: 'h-1',
          hostname: 'legacy-01',
          port: 443,
          source: 'passive',
          subject_cn: 'legacy.example.com',
          issuer: 'CN=DigiCert',
          not_before: '2025-01-01T00:00:00Z',
          not_after: '2027-01-01T00:00:00Z',
          days_until_expiry: 100,
          is_expired: false,
          is_self_signed: false,
          signature_algo: 'SHA256-RSA',
          weak_algo: false,
          status: 'valid',
          process_name: 'nginx',
          served_dir: '/etc/nginx',
          public_key_algo: 'RSA',
          key_size_bits: 2048,
          tls_version: 'TLS 1.3',
          cipher_suite: 'TLS_AES_256_GCM_SHA384',
          quantum_status: 'quantum_vulnerable',
          last_seen_at: '2026-12-01T12:00:00Z',
        },
      ],
      crypto_libraries: [],
      priority_migrations: [],
    };

    vi.stubGlobal('fetch', vi.fn(async () => okJson(legacyReport)));
    render(<CBOMPage />);

    await waitFor(() => {
      expect(screen.getByText('legacy.example.com')).toBeInTheDocument();
    });

    expect(screen.queryByText('EO 14412 / USG Dec 2026')).not.toBeInTheDocument();
    expect(screen.queryByText(/SSH \/ IPsec IKE \/ TLS-DH Protocol Findings/i)).not.toBeInTheDocument();
  });
});

describe('v2.5.0 EO 14412 - CompliancePage usg-pqc-eo14412 pack', () => {
  it('displays USG PQC / EO 14412 (Dec 2026) and evaluates EO14412-1..EO14412-5 controls', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.includes('/api/v1/compliance/frameworks')) {
          return okJson({
            frameworks: [
              { id: 'dora', title: 'EU DORA', source: 'builtin', description: 'DORA', control_count: 6 },
              {
                id: 'usg-pqc-eo14412',
                title: 'USG PQC / EO 14412 (Dec 2026) - Federal Post-Quantum Cryptography Triage',
                source: 'builtin',
                description: 'Dec 30, 2026 EO 14412 triage pack.',
                control_count: 5,
              },
            ],
          });
        }
        if (url.includes('/api/v1/compliance?framework=usg-pqc-eo14412')) {
          return okJson({
            framework: 'usg-pqc-eo14412',
            title: 'USG PQC / EO 14412 (Dec 2026) - Federal Post-Quantum Cryptography Triage',
            source: 'builtin',
            generated_at: '2026-12-31T12:00:00Z',
            sha256_digest: 'abcdef0123456789abcdef0123456789',
            score_percent: 40,
            passed_controls: 2,
            warn_controls: 1,
            failed_controls: 2,
            total_controls: 5,
            markdown_report: '# EO 14412 Audit',
            controls: [
              {
                id: 'EO14412-1',
                article: 'USG Tier 1 (DSA)',
                title: 'Zero Deprecated DSA Signatures & Host Keys',
                status: 'FAIL',
                metric: '2 DSA findings',
                details: 'DSA detected on legacy-edge and bastion-ssh.',
                affected_apps: ['legacy-edge', 'bastion-ssh'],
              },
              {
                id: 'EO14412-2',
                article: 'USG Tier 1 (DH Groups)',
                title: 'Zero Deprecated Diffie-Hellman Groups',
                status: 'FAIL',
                metric: '1 DH finding',
                details: 'IKE DH24 configured on vpn-gw.',
                affected_apps: ['vpn-gw'],
              },
              {
                id: 'EO14412-3',
                article: 'USG Tier 1 (EC Pairing)',
                title: 'Zero Elliptic Curve Pairing-Based Cryptography in Production SBOMs',
                status: 'PASS',
                metric: '0 pairing libs',
                details: 'No pairing libraries found.',
                affected_apps: [],
              },
              {
                id: 'EO14412-4',
                article: 'USG Tier 2 (Accelerated ECC)',
                title: 'Accelerated Migration Off P-256 / Ed25519 / Non-P-384/521 Curves',
                status: 'WARN',
                metric: '1 internal ECC',
                details: 'Internal P-256 service requires accelerated roadmap.',
                affected_apps: ['auth-signer'],
              },
              {
                id: 'EO14412-5',
                article: 'NIST Exposure Prioritization & PQC Transition',
                title: 'Internet-Facing PQC / Interim Bridge Readiness',
                status: 'PASS',
                metric: 'PQC active',
                details: 'Hybrid PQC enabled on internet edge.',
                affected_apps: [],
              },
            ],
          });
        }
        if (url.includes('/api/v1/compliance?framework=')) {
          return okJson({
            framework: 'dora',
            title: 'EU DORA Technical Audit',
            source: 'builtin',
            generated_at: '2026-12-31T12:00:00Z',
            sha256_digest: '1234567890abcdef1234567890abcdef',
            score_percent: 100,
            passed_controls: 1,
            warn_controls: 0,
            failed_controls: 0,
            total_controls: 1,
            markdown_report: '# DORA',
            controls: [],
          });
        }
        return okJson([]);
      })
    );

    render(<CompliancePage />);

    const eoBtn = await screen.findByRole('button', { name: 'USG PQC / EO 14412 (Dec 2026)' });
    fireEvent.click(eoBtn);

    await waitFor(() => {
      expect(
        screen.getByText('USG PQC / EO 14412 (Dec 2026) - Federal Post-Quantum Cryptography Triage')
      ).toBeInTheDocument();
    });

    expect(screen.getByText('EO14412-1')).toBeInTheDocument();
    expect(screen.getByText('EO14412-2')).toBeInTheDocument();
    expect(screen.getByText('EO14412-3')).toBeInTheDocument();
    expect(screen.getByText('EO14412-4')).toBeInTheDocument();
    expect(screen.getByText('EO14412-5')).toBeInTheDocument();
    expect(screen.getByText('legacy-edge')).toBeInTheDocument();
    expect(screen.getByText('vpn-gw')).toBeInTheDocument();
  });
});

describe('v2.5.0 EO 14412 - PosturePage CHECK_LABELS', () => {
  const eoChecks: Array<[string, string]> = [
    ['eo14412-ssh-dsa', 'EO 14412: SSH DSA Deprecated'],
    ['eo14412-ssh-deprecated-dh', 'EO 14412: SSH Deprecated DH'],
    ['eo14412-ssh-accelerated-ecc', 'EO 14412: SSH Accelerated ECC'],
    ['eo14412-ike-deprecated-dh', 'EO 14412: IPsec/IKE Deprecated DH'],
    ['eo14412-ike-accelerated-ecc', 'EO 14412: IPsec/IKE Accelerated ECC'],
    ['eo14412-tls-weak-dh', 'EO 14412: TLS Weak DH Params'],
  ];

  it('maps all 6 EO 14412 check IDs to friendly human-readable labels', async () => {
    const postureFixture: PostureSummaryResponse = {
      total_findings: eoChecks.length,
      severity_counts: { CRITICAL: 4, HIGH: 2 },
      check_counts: Object.fromEntries(eoChecks.map(([id]) => [id, 1])),
      findings: eoChecks.map(([checkId], index) => ({
        id: index + 1,
        app_id: `app-${index}::prod`,
        app_name: `app-${index}`,
        environment: 'prod',
        team: 'platform',
        host_id: `h-${index}`,
        hostname: `host-${index}.internal`,
        platform: 'linux',
        check_id: checkId,
        severity: index < 4 ? 'CRITICAL' : 'HIGH',
        title: `Finding for ${checkId}`,
        detail: `Detected ${checkId}`,
        remediation: `Remediate ${checkId}`,
        pid: 2000 + index,
        process_name: 'sshd',
        served_dir: '/etc/ssh',
        last_seen_at: '2026-12-31T12:00:00Z',
      })),
    };

    vi.stubGlobal('fetch', vi.fn(async () => okJson(postureFixture)));
    render(<PosturePage onSelectApp={vi.fn()} />);

    await waitFor(() => {
      expect(screen.getByText('EO 14412: SSH DSA Deprecated')).toBeInTheDocument();
    });

    for (const [, expectedLabel] of eoChecks) {
      expect(screen.getByText(expectedLabel)).toBeInTheDocument();
    }
  });
});
