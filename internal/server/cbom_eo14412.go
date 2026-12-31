package server

import (
	"context"
	"fmt"
	"sort"
	"strings"
)

const (
	// EO14412AdvisoryURL is the Dec 30, 2026 USG Follow-Up Joint Statement on Post-Quantum Cryptography.
	EO14412AdvisoryURL = "https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4687735/usg-follow-up-joint-statement-on-post-quantum-cryptography/"
	// EO14412AdvisoryDate is the publication date of the USG Follow-Up Joint Statement under EO 14412.
	EO14412AdvisoryDate = "2026-12-30"

	eo14412Tier1Immediate    = "tier1_immediate"
	eo14412Tier2Accelerated  = "tier2_accelerated"
	eo14412TierInterimBridge = "interim_bridge"
	eo14412TierPQCReady      = "pqc_ready"

	eo14412CatDSA            = "dsa"
	eo14412CatDeprecatedDH   = "deprecated_dh"
	eo14412CatECPairing      = "ec_pairing"
	eo14412CatWeakClassic    = "weak_classic"
	eo14412CatAcceleratedECC = "accelerated_ecc"
	eo14412CatInterimBridge  = "interim_bridge"
	eo14412CatPQCReady       = "pqc_ready"
)

// EO14412Summary aggregates cryptographic assets by the Dec 30, 2026 USG Follow-Up
// Joint Statement on Post-Quantum Cryptography (EO 14412) remediation tiers.
type EO14412Summary struct {
	Tier1Immediate        int    `json:"tier1_immediate"`
	Tier2Accelerated      int    `json:"tier2_accelerated"`
	InterimBridge         int    `json:"interim_bridge"`
	PQCReady              int    `json:"pqc_ready"`
	InternetExposedUrgent int    `json:"internet_exposed_urgent"`
	DSACount              int    `json:"dsa_count"`
	DeprecatedDHCount     int    `json:"deprecated_dh_count"`
	ECPairingCount        int    `json:"ec_pairing_count"`
	AcceleratedECCCount   int    `json:"accelerated_ecc_count"`
	AdvisoryURL           string `json:"advisory_url"`
	AdvisoryDate          string `json:"advisory_date"`
}

// CBOMProtocolFinding projects passive SSH, IPsec/IKE, and TLS DH posture findings
// into the CBOM console with EO 14412 tiering and exposure metadata.
type CBOMProtocolFinding struct {
	ID              int64   `json:"id,omitempty"`
	AppID           string  `json:"app_id"`
	AppName         string  `json:"app_name"`
	Environment     string  `json:"environment"`
	Team            string  `json:"team,omitempty"`
	HostID          string  `json:"host_id"`
	Hostname        string  `json:"hostname"`
	Protocol        string  `json:"protocol"`
	CheckID         string  `json:"check_id"`
	Severity        string  `json:"severity"`
	Title           string  `json:"title"`
	Detail          string  `json:"detail"`
	Remediation     string  `json:"remediation"`
	EO14412Tier     string  `json:"eo14412_tier"`
	EO14412Category string  `json:"eo14412_category"`
	EO14412Guidance string  `json:"eo14412_guidance"`
	Exposure        string  `json:"exposure,omitempty"`
	InternetExposed bool    `json:"internet_exposed,omitempty"`
	OTelRPS         float64 `json:"otel_rps,omitempty"`
	LastSeenAt      string  `json:"last_seen_at,omitempty"`
}

type eo14412ProtocolCheckMeta struct {
	protocol string
	tier     string
	category string
	guidance string
}

var eo14412ProtocolChecks = map[string]eo14412ProtocolCheckMeta{
	"eo14412-ssh-dsa": {
		protocol: "ssh",
		tier:     eo14412Tier1Immediate,
		category: eo14412CatDSA,
		guidance: "USG EO 14412 Tier 1: Remove ssh-dss host and accepted key algorithms immediately and delete DSA host keys.",
	},
	"eo14412-ssh-deprecated-dh": {
		protocol: "ssh",
		tier:     eo14412Tier1Immediate,
		category: eo14412CatDeprecatedDH,
		guidance: "USG EO 14412 Tier 1: Disable deprecated SHA-1 / group1 / group14 SSH DH KEX and enable mlkem768x25519-sha256 or sntrup761x25519-sha512.",
	},
	"eo14412-ssh-accelerated-ecc": {
		protocol: "ssh",
		tier:     eo14412Tier2Accelerated,
		category: eo14412CatAcceleratedECC,
		guidance: "USG EO 14412 Tier 2: Enable hybrid PQC SSH KEX (mlkem768x25519-sha256 or sntrup761x25519-sha512) and transition off P-256 / Ed25519-only configs.",
	},
	"eo14412-ike-deprecated-dh": {
		protocol: "ike",
		tier:     eo14412Tier1Immediate,
		category: eo14412CatDeprecatedDH,
		guidance: "USG EO 14412 Tier 1: Remove IKE DH groups 22, 23, 24 and MODP <2048 immediately; migrate to P-384/P-521 interim or ML-KEM hybrid IKEv2.",
	},
	"eo14412-ike-accelerated-ecc": {
		protocol: "ike",
		tier:     eo14412Tier2Accelerated,
		category: eo14412CatAcceleratedECC,
		guidance: "USG EO 14412 Tier 2: Migrate IPsec/IKE proposals off ecp256/curve25519 to ML-KEM hybrid KEX (ke1_mlkem768) or interim ecp384/ecp521.",
	},
	"eo14412-tls-weak-dh": {
		protocol: "tls",
		tier:     eo14412Tier1Immediate,
		category: eo14412CatDeprecatedDH,
		guidance: "USG EO 14412 Tier 1: Replace <2048-bit DH parameters and disable export/weak DHE ciphers; enforce TLS 1.3 with hybrid PQC or P-384 bridge.",
	},
}

func newEO14412Summary() *EO14412Summary {
	return &EO14412Summary{
		AdvisoryURL:  EO14412AdvisoryURL,
		AdvisoryDate: EO14412AdvisoryDate,
	}
}

func (s *EO14412Summary) recordAsset(tier, category string, internetExposed bool) {
	if s == nil {
		return
	}
	switch tier {
	case eo14412Tier1Immediate:
		s.Tier1Immediate++
		if internetExposed {
			s.InternetExposedUrgent++
		}
	case eo14412Tier2Accelerated:
		s.Tier2Accelerated++
		if internetExposed {
			s.InternetExposedUrgent++
		}
	case eo14412TierInterimBridge:
		s.InterimBridge++
	case eo14412TierPQCReady:
		s.PQCReady++
	}
	switch category {
	case eo14412CatDSA:
		s.DSACount++
	case eo14412CatDeprecatedDH:
		s.DeprecatedDHCount++
	case eo14412CatECPairing:
		s.ECPairingCount++
	case eo14412CatAcceleratedECC:
		s.AcceleratedECCCount++
	}
}

// classifyEO14412Cert assigns deterministic EO 14412 tier, category, and guidance to a TLS certificate.
func classifyEO14412Cert(c TLSCertView) (string, string, string) {
	if isCertDSA(c) {
		return eo14412Tier1Immediate, eo14412CatDSA,
			"USG EO 14412 Tier 1: Replace deprecated DSA certificate immediately with ECDSA P-384/P-521 interim or ML-DSA/hybrid PQC."
	}
	qs := c.QuantumStatus
	if qs == "" {
		qs = classifyServerTLSViewQuantumStatus(c)
	}
	if c.LegacyTLSFallback || qs == "weak_classic" {
		return eo14412Tier1Immediate, eo14412CatWeakClassic,
			"USG EO 14412 Tier 1: Remediate weak classical TLS/key/signature immediately (disable TLS 1.0/1.1, SHA-1/MD5, RSA <2048)."
	}
	if isCertPQCReady(c) {
		return eo14412TierPQCReady, eo14412CatPQCReady,
			"PQC-ready endpoint using NIST post-quantum or hybrid PQC cryptography."
	}
	if isCertAcceleratedECC(c) {
		return eo14412Tier2Accelerated, eo14412CatAcceleratedECC,
			"USG EO 14412 Tier 2: Accelerate migration off P-256/Ed25519/X25519-only endpoints to hybrid PQC (X25519MLKEM768) or interim P-384/P-521."
	}
	return eo14412TierInterimBridge, eo14412CatInterimBridge,
		"Approved EO 14412 interim bridge (P-384/P-521 or RSA >=2048 on modern TLS); plan transition to NIST ML-KEM/ML-DSA."
}

func isCertDSA(c TLSCertView) bool {
	if strings.EqualFold(strings.TrimSpace(c.PublicKeyAlgo), "DSA") {
		return true
	}
	sig := strings.ToUpper(strings.TrimSpace(c.SignatureAlgo))
	if sig == "" {
		return false
	}
	cleaned := strings.NewReplacer(
		"ECDSA", "",
		"ML-DSA", "",
		"MLDSA", "",
		"SLH-DSA", "",
		"SLHDSA", "",
		"ED25519", "",
	).Replace(sig)
	return strings.Contains(cleaned, "DSA")
}

func isCertPQCReady(c TLSCertView) bool {
	if c.HybridPQC {
		return true
	}
	return isServerPQCAlgorithm(strings.ToUpper(strings.TrimSpace(c.PublicKeyAlgo))) ||
		isServerPQCAlgorithm(strings.ToUpper(strings.TrimSpace(c.SignatureAlgo))) ||
		isServerPQCAlgorithm(strings.ToUpper(strings.TrimSpace(c.KeyExchangeGroup)))
}

func isCertAcceleratedECC(c TLSCertView) bool {
	pub := strings.ToUpper(strings.TrimSpace(c.PublicKeyAlgo))
	sig := strings.ToUpper(strings.TrimSpace(c.SignatureAlgo))
	switch pub {
	case "ED25519", "X25519", "CURVE25519", "SECP256K1":
		return true
	case "ECDSA", "EC", "ECDH":
		if c.KeySizeBits > 0 && c.KeySizeBits < 384 {
			return true
		}
	}
	if strings.Contains(sig, "ED25519") {
		return true
	}
	return isAcceleratedECCGroup(c.KeyExchangeGroup)
}

func isAcceleratedECCGroup(group string) bool {
	g := strings.ToUpper(strings.TrimSpace(group))
	if g == "" || isServerPQCAlgorithm(g) {
		return false
	}
	switch g {
	case "X25519", "CURVE25519", "P-256", "P256", "SECP256R1", "PRIME256V1", "SECP256K1", "ECP256", "ECDH-P256":
		return true
	default:
		return false
	}
}

// matchServerECPairingLibrary identifies Elliptic Curve Pairing-Based Cryptography libraries
// flagged for immediate Tier 1 mitigation under the Dec 30, 2026 EO 14412 USG Joint Statement.
func matchServerECPairingLibrary(lowName, lowPURL string) bool {
	for _, tok := range []string{
		"blsttc", "blst", "py_ecc", "py-ecc", "gnark-crypto",
		"ark-bls12-381", "ark-bn254", "ark-ec", "ark-pairing",
		"kilic/bls12-381", "cloudflare/bn256", "golang.org/x/crypto/bn256",
		"zkcrypto/bls12_381", "bls12_381", "bls12-381", "herumi/bls",
		"herumi/mcl", "miracl", "relic-toolkit",
	} {
		if strings.Contains(lowName, tok) || strings.Contains(lowPURL, tok) {
			return true
		}
	}
	return matchExactECPairingName(lowName, lowPURL)
}

func matchExactECPairingName(lowName, lowPURL string) bool {
	switch lowName {
	case "mcl", "pbc", "libpbc", "pypbc", "relic", "librelic", "amcl", "pairing", "pairing_plus", "bn256":
		return true
	}
	for _, purlTok := range []string{
		"/mcl@", "/pbc@", "/libpbc@", "/pypbc@", "/relic@", "/librelic@",
		"/amcl@", "/pairing@", "/pairing_plus@", "/bn256@",
	} {
		if strings.Contains(lowPURL, purlTok) {
			return true
		}
	}
	return false
}

// matchServerAcceleratedECCLibrary matches libraries focused on Curve25519/Ed25519/secp256k1/P-256.
func matchServerAcceleratedECCLibrary(lowName, lowPURL string) (string, bool) {
	for _, tok := range []string{"tweetnacl", "curve25519-dalek", "secp256k1", "noble-curves"} {
		if strings.Contains(lowName, tok) || strings.Contains(lowPURL, tok) {
			return tok, true
		}
	}
	if strings.Contains(lowName, "noble/curves") || strings.Contains(lowPURL, "noble%2fcurves") {
		return "noble-curves", true
	}
	if lowName == "ed25519" || strings.HasPrefix(lowName, "ed25519-") ||
		strings.Contains(lowName, "/ed25519") || strings.Contains(lowPURL, "/ed25519@") {
		return "ed25519", true
	}
	return "", false
}

func isAcceleratedECCLibrary(family, name string) bool {
	lowFam := strings.ToLower(strings.TrimSpace(family))
	switch lowFam {
	case "libsodium", "tweetnacl", "ed25519", "curve25519-dalek", "secp256k1", "noble-curves":
		return true
	}
	_, ok := matchServerAcceleratedECCLibrary(strings.ToLower(strings.TrimSpace(name)), "")
	return ok
}

// classifyEO14412Library assigns deterministic EO 14412 tier, category, and guidance to an SBOM crypto library.
func classifyEO14412Library(lib CBOMCryptoLibrary) (string, string, string) {
	if lib.Family == "ec-pairing" {
		return eo14412Tier1Immediate, eo14412CatECPairing,
			"USG EO 14412 Tier 1: Elliptic curve pairing-based library requires immediate mitigation or replacement with NIST PQC."
	}
	if lib.QuantumStatus == "weak_classic" {
		return eo14412Tier1Immediate, eo14412CatWeakClassic,
			"USG EO 14412 Tier 1: Upgrade legacy/EOL cryptographic library immediately to a supported PQC-capable release."
	}
	if lib.QuantumStatus == "quantum_safe" {
		return eo14412TierPQCReady, eo14412CatPQCReady,
			"PQC-ready cryptographic library supporting NIST ML-KEM / ML-DSA algorithms."
	}
	if isAcceleratedECCLibrary(lib.Family, lib.Name) {
		return eo14412Tier2Accelerated, eo14412CatAcceleratedECC,
			"USG EO 14412 Tier 2: Curve25519/Ed25519/secp256k1 library without PQC requires accelerated transition to hybrid PQC."
	}
	return eo14412TierInterimBridge, eo14412CatInterimBridge,
		"Interim classical cryptographic library; plan upgrade to a PQC-capable release (OpenSSL 3.5+, BouncyCastle 1.78+, or liboqs)."
}

func (s *Store) loadCBOMProtocolFindings(
	ctx context.Context,
	tenantID string,
	appByID map[string]AppSummary,
	expByApp map[string]string,
	otelByApp map[string]appOTelAgg,
) []CBOMProtocolFinding {
	rows, err := s.query(ctx, `
		SELECT f.id, f.app_id, a.name, a.environment, a.team, f.host_id, h.hostname,
		       f.check_id, f.severity, f.title, f.detail, f.remediation, f.last_seen_at
		FROM security_findings f
		JOIN apps a ON f.app_id = a.id AND a.tenant_id = f.tenant_id
		JOIN hosts h ON f.host_id = h.id AND h.tenant_id = f.tenant_id
		WHERE f.tenant_id = ?
		  AND f.check_id IN (
		      'eo14412-ssh-dsa',
		      'eo14412-ssh-deprecated-dh',
		      'eo14412-ssh-accelerated-ecc',
		      'eo14412-ike-deprecated-dh',
		      'eo14412-ike-accelerated-ecc',
		      'eo14412-tls-weak-dh'
		  )
		ORDER BY f.id ASC
	`, tenantID)
	if err != nil {
		return nil
	}
	defer rows.Close()

	out := make([]CBOMProtocolFinding, 0)
	for rows.Next() {
		var pf CBOMProtocolFinding
		if rows.Scan(
			&pf.ID, &pf.AppID, &pf.AppName, &pf.Environment, &pf.Team,
			&pf.HostID, &pf.Hostname, &pf.CheckID, &pf.Severity,
			&pf.Title, &pf.Detail, &pf.Remediation, &pf.LastSeenAt,
		) != nil {
			continue
		}
		app, allowed := appByID[pf.AppID]
		if !allowed {
			continue
		}
		meta, ok := eo14412ProtocolChecks[pf.CheckID]
		if !ok {
			continue
		}
		if pf.Team == "" {
			pf.Team = app.Team
		}
		exp := firstNonEmpty(expByApp[pf.AppID], "local-only")
		pf.Protocol = meta.protocol
		pf.EO14412Tier = meta.tier
		pf.EO14412Category = meta.category
		pf.EO14412Guidance = meta.guidance
		pf.Exposure = exp
		pf.InternetExposed = exp == "internet-exposed"
		pf.OTelRPS = otelByApp[pf.AppID].rps
		out = append(out, pf)
	}

	sortCBOMProtocolFindings(out)
	return out
}

func sortCBOMProtocolFindings(items []CBOMProtocolFinding) {
	sort.Slice(items, func(i, j int) bool {
		ti, tj := eo14412TierRank(items[i].EO14412Tier), eo14412TierRank(items[j].EO14412Tier)
		if ti != tj {
			return ti > tj
		}
		if items[i].InternetExposed != items[j].InternetExposed {
			return items[i].InternetExposed
		}
		if items[i].OTelRPS != items[j].OTelRPS {
			return items[i].OTelRPS > items[j].OTelRPS
		}
		if items[i].AppName != items[j].AppName {
			return items[i].AppName < items[j].AppName
		}
		if items[i].CheckID != items[j].CheckID {
			return items[i].CheckID < items[j].CheckID
		}
		return items[i].Hostname < items[j].Hostname
	})
}

func eo14412TierRank(tier string) int {
	switch tier {
	case eo14412Tier1Immediate:
		return 4
	case eo14412Tier2Accelerated:
		return 3
	case eo14412TierInterimBridge:
		return 2
	case eo14412TierPQCReady:
		return 1
	default:
		return 0
	}
}

func scoreCBOMProtocolFindings(report *CBOMReport, appByID map[string]AppSummary, migrations *[]cbomScoredMigration) {
	for _, pf := range report.ProtocolFindings {
		report.EO14412Summary.recordAsset(pf.EO14412Tier, pf.EO14412Category, pf.InternetExposed)
		*migrations = append(*migrations, buildEO14412ProtocolMigration(pf, appByID[pf.AppID]))
	}
}

func isHighValueTrustApp(app AppSummary) bool {
	if strings.EqualFold(app.Criticality, "tier-1") {
		return true
	}
	lowName := strings.ToLower(app.Name)
	for _, kw := range []string{"auth", "iam", "sso", "gateway", "vpn", "ingress", "pki"} {
		if strings.Contains(lowName, kw) {
			return true
		}
	}
	for k, v := range app.Tags {
		joined := strings.ToLower(k + "=" + v)
		for _, kw := range []string{"auth", "iam", "sso", "gateway", "vpn", "ingress", "pki"} {
			if strings.Contains(joined, kw) {
				return true
			}
		}
	}
	return false
}

func computeEO14412BaseScore(tier, exp string, app AppSummary, otelRPS float64, loadedInMemory bool) (int, string) {
	score := 0
	sev := "MEDIUM"
	switch tier {
	case eo14412Tier1Immediate:
		score += 600
		sev = "CRITICAL"
	case eo14412Tier2Accelerated:
		score += 320
		sev = "HIGH"
	case eo14412TierInterimBridge:
		score += 100
		sev = "MEDIUM"
	}
	if exp == "internet-exposed" {
		score += 250
		if sev == "MEDIUM" {
			sev = "HIGH"
		}
	} else if exp == "network-exposed" {
		score += 90
	}
	if isHighValueTrustApp(app) {
		score += 180
	}
	if otelRPS >= 50 {
		score += 140
	} else if otelRPS > 0 {
		score += 70
	}
	if loadedInMemory {
		score += 120
	}
	if strings.EqualFold(app.Environment, "prod") {
		score += 60
	}
	return score, sev
}

func buildEO14412LibMigration(lib CBOMCryptoLibrary, app AppSummary, rawExp string, otelRPS float64) cbomScoredMigration {
	exp := firstNonEmpty(rawExp, "local-only")
	score, sev := computeEO14412BaseScore(lib.EO14412Tier, exp, app, otelRPS, lib.LoadedInMemory)
	reason := fmt.Sprintf("Legacy/EOL cryptographic library %s %s lacks modern cipher & PQC support", lib.Name, lib.Version)
	rec := fmt.Sprintf("Upgrade %s to a PQC-capable release (e.g. OpenSSL 3.5+ / BoringSSL / BouncyCastle 1.78+)", lib.Family)
	if lib.EO14412Category == eo14412CatECPairing {
		reason = fmt.Sprintf("EO 14412 Tier 1 pairing-based cryptography library %s@%s", lib.Name, lib.Version)
		if lib.LoadedInMemory {
			reason += " (confirmed loaded in memory)"
		}
		rec = lib.EO14412Guidance
	} else if lib.EO14412Tier == eo14412Tier2Accelerated {
		reason = fmt.Sprintf("EO 14412 Tier 2 accelerated ECC library %s@%s without hybrid PQC", lib.Name, lib.Version)
		rec = lib.EO14412Guidance
	}
	return cbomScoredMigration{
		score: score,
		item: CBOMPriorityMigration{
			Severity:        sev,
			AssetType:       "library",
			AppID:           lib.AppID,
			AppName:         lib.AppName,
			Environment:     lib.Environment,
			Team:            lib.Team,
			Criticality:     app.Criticality,
			Exposure:        exp,
			Target:          fmt.Sprintf("%s@%s (%s)", lib.Name, lib.Version, lib.Hostname),
			CurrentCrypto:   fmt.Sprintf("%s %s", lib.Family, lib.Version),
			QuantumStatus:   lib.QuantumStatus,
			EO14412Tier:     lib.EO14412Tier,
			EO14412Category: lib.EO14412Category,
			OTelRPS:         otelRPS,
			Reason:          reason,
			Recommendation:  rec,
		},
	}
}

func buildEO14412ProtocolMigration(pf CBOMProtocolFinding, app AppSummary) cbomScoredMigration {
	exp := firstNonEmpty(pf.Exposure, "local-only")
	score, sev := computeEO14412BaseScore(pf.EO14412Tier, exp, app, pf.OTelRPS, false)
	qs := "quantum_vulnerable"
	if pf.EO14412Tier == eo14412Tier1Immediate {
		qs = "weak_classic"
	}
	return cbomScoredMigration{
		score: score,
		item: CBOMPriorityMigration{
			Severity:        sev,
			AssetType:       "protocol",
			AppID:           pf.AppID,
			AppName:         pf.AppName,
			Environment:     pf.Environment,
			Team:            pf.Team,
			Criticality:     app.Criticality,
			Exposure:        exp,
			Target:          fmt.Sprintf("%s / %s (%s)", strings.ToUpper(pf.Protocol), pf.CheckID, pf.Hostname),
			CurrentCrypto:   pf.CheckID,
			QuantumStatus:   qs,
			EO14412Tier:     pf.EO14412Tier,
			EO14412Category: pf.EO14412Category,
			OTelRPS:         pf.OTelRPS,
			Reason:          pf.Title,
			Recommendation:  firstNonEmpty(pf.Remediation, pf.EO14412Guidance),
		},
	}
}
