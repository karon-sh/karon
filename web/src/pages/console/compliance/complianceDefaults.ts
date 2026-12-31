import type { ComplianceFrameworkInfo } from '../../../lib';

export const SHORT_LABELS: Record<string, string> = {
  dora: 'EU DORA',
  'pci-dss': 'PCI-DSS 4.0',
  iso27001: 'ISO 27001:2022',
  nis2: 'EU NIS2',
  soc2: 'SOC 2 Type II',
  'fca-pra': 'UK FCA / PRA',
  'eu-ai-act': 'EU AI Act',
  'usg-pqc-eo14412': 'USG PQC / EO 14412 (Dec 2026)',
  eo14412: 'USG PQC / EO 14412 (Dec 2026)',
};

export const FALLBACK_FRAMEWORKS: ComplianceFrameworkInfo[] = [
  {
    id: 'dora',
    title: 'EU DORA - Digital Operational Resilience Act (ICT Risk & Legacy Governance)',
    source: 'builtin',
    description:
      'Continuous ICT asset identification, shadow IT mapping, EOL risk governance, CycloneDX SBOMs, CISA KEVs, and TLS hygiene.',
    control_count: 6,
  },
  {
    id: 'pci-dss',
    title: 'PCI-DSS v4.0 - Software Inventory, SBOM & Vulnerability Controls',
    source: 'builtin',
    description:
      'System component inventory (Req. 2.4), SBOM tracking (Req. 6.3.2), CISA KEV/Critical CVE SLAs (Req. 6.3.3), EOL (Req. 6.2), and TLS (Req. 4.2.1).',
    control_count: 6,
  },
  {
    id: 'iso27001',
    title: 'ISO/IEC 27001:2022 - Asset Inventory & Technical Vulnerability Management',
    source: 'builtin',
    description:
      'Live ICT asset inventory & ownership (A.5.9), SBOM/KEV/EOL vulnerability lifecycle (A.8.8), and cryptographic key hygiene (A.8.24).',
    control_count: 6,
  },
  {
    id: 'nis2',
    title: 'EU NIS2 Directive - Supply-Chain Security & Vulnerability Handling',
    source: 'builtin',
    description:
      'ICT risk visibility, supply-chain SBOM tracking, rapid KEV handling, legacy elimination, cyber hygiene, and encryption controls (Art. 21).',
    control_count: 6,
  },
  {
    id: 'soc2',
    title: 'SOC 2 Type II - Trust Services Criteria (Security & Availability)',
    source: 'builtin',
    description:
      'CC6.1 logical access & runtime hardening, CC6.6 encryption/TLS & crypto hygiene, CC7.1 vulnerability & KEV management, CC8.1 change/provenance governance, A1.2 EOL & availability.',
    control_count: 5,
  },
  {
    id: 'fca-pra',
    title: 'UK FCA / PRA Operational Resilience (PS21/3 & SS1/21)',
    source: 'builtin',
    description:
      'Important Business Service mapping & ownership, third-party supply-chain SBOM transparency, legacy/EOL obsolescence, cyber resilience/KEV exposure, and cryptographic continuity.',
    control_count: 5,
  },
  {
    id: 'eu-ai-act',
    title: 'EU AI Act (Regulation (EU) 2024/1689) - AI Inventory, Security & Governance',
    source: 'builtin',
    description:
      'Art. 11/53 AI system & ML-BOM inventory, Art. 15 AI cybersecurity & exposed MCP/inference controls, Shadow AI SDK governance, Tier-1 data-to-AI protection, and unsafe pickle model prevention.',
    control_count: 5,
  },
  {
    id: 'usg-pqc-eo14412',
    title: 'USG PQC / EO 14412 (Dec 2026) - Federal Post-Quantum Cryptography Triage',
    source: 'builtin',
    description:
      'Dec 30, 2026 ODNI/ONCD/NSA/CISA/NIST EO 14412 triage: Tier 1 immediate mitigation (DSA, IKE DH 22/23/24, weak DH, EC pairing libs), Tier 2 accelerated ECC migration (P-256/Ed25519), and NIST exposure-first PQC transition.',
    control_count: 5,
  },
];

export const FALLBACK_STARTER_YAML = `# Karon Custom Compliance Pack (pass via --compliance-file or KARON_COMPLIANCE_FILE)
frameworks:
  - id: internal-security-baseline
    title: Internal Production Security & AI Governance Baseline
    description: Custom organizational control pack combining live SBOM, crypto hygiene, and declarative predicates.
    controls:
      - id: BASE-01
        article: Sec. 1.1
        title: Zero Actively Exploited CISA KEV Vulnerabilities
        metric_check: kev_zero

      - id: BASE-02
        article: Sec. 2.1
        title: Production Java Workloads Must Run Java 17+
        fail_threshold: 1
        match:
          environment: prod
          runtime: java
          runtime_version_lt: "17"

      - id: BASE-03
        article: Sec. 3.1
        title: Zero Weak Classical Cryptography (RSA < 2048, SHA-1, TLS 1.0/1.1)
        metric_check: weak_crypto_zero
`;

export function frameworkButtonLabel(fw: ComplianceFrameworkInfo): string {
  return SHORT_LABELS[fw.id] || fw.title || fw.id;
}

export function downloadComplianceFile(filename: string, content: string, mime: string): void {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}
