package server

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/karon-sh/karon/internal/model"
	"github.com/karon-sh/karon/internal/version"
)

// CBOMSummary aggregates post-quantum cryptography (PQC) and classical TLS/crypto hygiene metrics.
type CBOMSummary struct {
	TotalCryptoAssets      int `json:"total_crypto_assets"`
	QuantumSafeCount       int `json:"quantum_safe_count"`
	QuantumVulnerableCount int `json:"quantum_vulnerable_count"`
	WeakClassicCount       int `json:"weak_classic_count"`
	ExpiringCertsCount     int `json:"expiring_certs_count"`
	WeakTLSCount           int `json:"weak_tls_count"`
	CryptoLibrariesCount   int `json:"crypto_libraries_count"`
	QuantumReadinessScore  int `json:"quantum_readiness_score"`
	HybridPQCCount         int `json:"hybrid_pqc_count,omitempty"`
	LegacyFallbackCount    int `json:"legacy_fallback_count,omitempty"`
	UnverifiedChainCount   int `json:"unverified_chain_count,omitempty"`
}

// CBOMAlgorithmBreakdown counts observed cryptographic key algorithms and key sizes.
type CBOMAlgorithmBreakdown struct {
	Algorithm     string `json:"algorithm"`
	PublicKeyAlgo string `json:"public_key_algo"`
	KeySizeBits   int    `json:"key_size_bits"`
	QuantumStatus string `json:"quantum_status"`
	Count         int    `json:"count"`
}

// CBOMCryptoLibrary describes a cryptographic library detected in live application SBOMs.
type CBOMCryptoLibrary struct {
	AppID          string   `json:"app_id"`
	AppName        string   `json:"app_name"`
	Environment    string   `json:"environment"`
	Team           string   `json:"team"`
	HostID         string   `json:"host_id"`
	Hostname       string   `json:"hostname"`
	Family         string   `json:"family"`
	Name           string   `json:"name"`
	Version        string   `json:"version"`
	PURL           string   `json:"purl,omitempty"`
	Ecosystem      string   `json:"ecosystem,omitempty"`
	LoadedInMemory bool     `json:"loaded_in_memory"`
	QuantumStatus  string   `json:"quantum_status"`
	PQCProvider     string   `json:"pqc_provider,omitempty"`
	PQCFFI          bool     `json:"pqc_ffi,omitempty"`
	PQCAlgorithms   []string `json:"pqc_algorithms,omitempty"`
	EO14412Tier     string   `json:"eo14412_tier,omitempty"`
	EO14412Category string   `json:"eo14412_category,omitempty"`
	EO14412Guidance string   `json:"eo14412_guidance,omitempty"`
	InternetExposed bool     `json:"internet_exposed,omitempty"`
}

// CBOMPriorityMigration ranks urgent weak-crypto and PQC migration work items.
type CBOMPriorityMigration struct {
	Priority        int     `json:"priority"`
	Severity        string  `json:"severity"` // CRITICAL, HIGH, MEDIUM
	AssetType       string  `json:"asset_type"`
	AppID           string  `json:"app_id"`
	AppName         string  `json:"app_name"`
	Environment     string  `json:"environment"`
	Team            string  `json:"team"`
	Criticality     string  `json:"criticality"`
	Exposure        string  `json:"exposure"`
	Target          string  `json:"target"`
	CurrentCrypto   string  `json:"current_crypto"`
	QuantumStatus   string  `json:"quantum_status"`
	EO14412Tier     string  `json:"eo14412_tier,omitempty"`
	EO14412Category string  `json:"eo14412_category,omitempty"`
	OTelRPS         float64 `json:"otel_rps,omitempty"`
	Reason          string  `json:"reason"`
	Recommendation  string  `json:"recommendation"`
}

// CBOMReport powers the CycloneDX 1.6 Cryptography Bill of Materials & PQC Readiness console.
type CBOMReport struct {
	GeneratedAt        string                   `json:"generated_at"`
	SpecVersion        string                   `json:"spec_version"`
	Summary            CBOMSummary              `json:"summary"`
	EO14412Summary     *EO14412Summary          `json:"eo14412_summary,omitempty"`
	Algorithms         []CBOMAlgorithmBreakdown `json:"algorithms"`
	Certificates       []TLSCertView            `json:"certificates"`
	CryptoLibraries    []CBOMCryptoLibrary      `json:"crypto_libraries"`
	ProtocolFindings   []CBOMProtocolFinding    `json:"protocol_findings,omitempty"`
	PriorityMigrations []CBOMPriorityMigration  `json:"priority_migrations"`
}

// GetCBOMReport computes the RBAC-scoped Cryptography Bill of Materials & PQC readiness report.
func (s *Store) GetCBOMReport(ctx context.Context, acc AccessContext) (*CBOMReport, error) {
	return s.getCBOMReportWithData(ctx, acc, nil, nil, nil)
}

type cbomScoredMigration struct {
	score int
	item  CBOMPriorityMigration
}

func (s *Store) getCBOMReportWithData(ctx context.Context, acc AccessContext, preApps []AppSummary, preProcs []ProcessView, preHosts []HostSummary) (*CBOMReport, error) {
	report := &CBOMReport{
		GeneratedAt:        time.Now().UTC().Format(time.RFC3339),
		SpecVersion:        "1.6",
		EO14412Summary:     newEO14412Summary(),
		Algorithms:         []CBOMAlgorithmBreakdown{},
		Certificates:       []TLSCertView{},
		CryptoLibraries:    []CBOMCryptoLibrary{},
		ProtocolFindings:   []CBOMProtocolFinding{},
		PriorityMigrations: []CBOMPriorityMigration{},
	}

	appByID, allowedAppIDs, err := s.loadCBOMAllowedApps(ctx, acc, preApps)
	if err != nil {
		return nil, err
	}
	expByApp, hostNameByID := s.loadCBOMExposureAndHosts(ctx, appByID, allowedAppIDs, preProcs, preHosts)

	certs, err := s.loadCBOMScopedCerts(ctx, appByID)
	if err != nil {
		return nil, err
	}
	tenantID := TenantFromContext(ctx)
	s.mergeSnapshotTLSProperties(ctx, tenantID, certs)
	report.Certificates = certs

	report.CryptoLibraries = s.loadCBOMCryptoLibraries(ctx, tenantID, appByID, hostNameByID)
	otelByApp, _ := s.loadActiveOTelByApp(ctx, tenantID)
	report.ProtocolFindings = s.loadCBOMProtocolFindings(ctx, tenantID, appByID, expByApp, otelByApp)

	algoCounts := map[string]*CBOMAlgorithmBreakdown{}
	var migrations []cbomScoredMigration
	readinessPoints := scoreCBOMCertificates(report, appByID, expByApp, otelByApp, algoCounts, &migrations)
	readinessPoints += scoreCBOMCryptoLibraries(report, appByID, expByApp, otelByApp, algoCounts, &migrations)
	scoreCBOMProtocolFindings(report, appByID, &migrations)

	finalizeCBOMReport(report, readinessPoints, algoCounts, migrations)
	return report, nil
}

func (s *Store) loadCBOMAllowedApps(ctx context.Context, acc AccessContext, preApps []AppSummary) (map[string]AppSummary, map[string]bool, error) {
	apps := preApps
	if apps == nil {
		var err error
		apps, err = s.ListApps(ctx, "", "", "")
		if err != nil {
			return nil, nil, err
		}
	}
	appByID := make(map[string]AppSummary, len(apps))
	allowedAppIDs := make(map[string]bool, len(apps))
	for _, a := range apps {
		if acc.CanAccessTeam(a.Team) {
			appByID[a.ID] = a
			allowedAppIDs[a.ID] = true
		}
	}
	return appByID, allowedAppIDs, nil
}

func (s *Store) loadCBOMExposureAndHosts(ctx context.Context, appByID map[string]AppSummary, allowedAppIDs map[string]bool, preProcs []ProcessView, preHosts []HostSummary) (map[string]string, map[string]string) {
	expByApp := map[string]string{}
	for _, a := range appByID {
		if a.Tags != nil && strings.EqualFold(a.Tags["internet-facing"], "true") {
			expByApp[a.ID] = "internet-exposed"
		}
	}
	procs := preProcs
	if procs == nil {
		procs, _ = s.queryProcesses(ctx, "")
	}
	hostNameByID := map[string]string{}
	for _, h := range preHosts {
		hostNameByID[h.ID] = h.Hostname
	}
	for _, p := range procs {
		if p.HostID != "" && p.Hostname != "" {
			hostNameByID[p.HostID] = p.Hostname
		}
		if !allowedAppIDs[p.AppID] {
			continue
		}
		norm := normalizeReachabilityLabel(p.Exposure)
		if exposureTierRank(norm) > exposureTierRank(expByApp[p.AppID]) {
			expByApp[p.AppID] = norm
		}
	}
	return expByApp, hostNameByID
}

func (s *Store) loadCBOMScopedCerts(ctx context.Context, appByID map[string]AppSummary) ([]TLSCertView, error) {
	allCerts, err := s.ListTLSCerts(ctx, "")
	if err != nil {
		return nil, err
	}
	certs := make([]TLSCertView, 0, len(allCerts))
	for _, c := range allCerts {
		a, ok := appByID[c.AppID]
		if !ok {
			continue
		}
		if c.Team == "" {
			c.Team = a.Team
		}
		if c.QuantumStatus == "" {
			c.QuantumStatus = classifyServerQuantumStatus(c.PublicKeyAlgo, c.KeySizeBits, c.SignatureAlgo, c.WeakAlgo, c.TLSVersion)
		}
		certs = append(certs, c)
	}
	return certs, nil
}

func (s *Store) loadCBOMCryptoLibraries(ctx context.Context, tenantID string, appByID map[string]AppSummary, hostNameByID map[string]string) []CBOMCryptoLibrary {
	if len(hostNameByID) == 0 {
		s.fillHostNamesByID(ctx, tenantID, hostNameByID)
	}
	libs := []CBOMCryptoLibrary{}
	seenLib := map[string]int{}

	matchedNames := s.findMatchedCryptoLibraryNames(ctx, tenantID)
	if len(matchedNames) > 0 {
		s.appendMatchedCryptoLibraries(ctx, tenantID, matchedNames, appByID, hostNameByID, &libs, seenLib)
	}
	s.mergeSnapshotPQCProperties(ctx, tenantID, appByID, hostNameByID, &libs, seenLib)

	sort.Slice(libs, func(i, j int) bool {
		if libs[i].AppName != libs[j].AppName {
			return libs[i].AppName < libs[j].AppName
		}
		if libs[i].Name != libs[j].Name {
			return libs[i].Name < libs[j].Name
		}
		return libs[i].Version < libs[j].Version
	})
	return libs
}

func (s *Store) appendMatchedCryptoLibraries(
	ctx context.Context,
	tenantID string,
	matchedNames []string,
	appByID map[string]AppSummary,
	hostNameByID map[string]string,
	libs *[]CBOMCryptoLibrary,
	seenLib map[string]int,
) {
	placeholders := strings.TrimRight(strings.Repeat("?,", len(matchedNames)), ",")
	qArgs := make([]any, 0, len(matchedNames)+1)
	qArgs = append(qArgs, tenantID)
	for _, nm := range matchedNames {
		qArgs = append(qArgs, nm)
	}
	rows, qerr := s.query(ctx, `
		SELECT app_id, host_id, name, version, purl, ecosystem, loaded_in_memory
		FROM components
		WHERE tenant_id = ? AND type != 'cryptographic-asset' AND name IN (`+placeholders+`)
	`, qArgs...)
	if qerr != nil {
		return
	}
	defer rows.Close()

	for rows.Next() {
		var lib CBOMCryptoLibrary
		var loadedInt int
		if rows.Scan(&lib.AppID, &lib.HostID, &lib.Name, &lib.Version, &lib.PURL, &lib.Ecosystem, &loadedInt) != nil {
			continue
		}
		app, ok := appByID[lib.AppID]
		if !ok {
			continue
		}
		family, ok := matchServerCryptoLibrary(lib.Name, lib.PURL)
		if !ok {
			continue
		}
		key := lib.AppID + "|" + lib.HostID + "|" + strings.ToLower(lib.Name) + "|" + lib.Version
		if _, exists := seenLib[key]; exists {
			continue
		}
		lib.AppName, lib.Environment, lib.Team = app.Name, app.Environment, app.Team
		lib.Hostname = hostNameByID[lib.HostID]
		lib.Family = family
		lib.LoadedInMemory = loadedInt != 0
		lib.QuantumStatus = classifyServerCryptoLibQuantumStatus(family, lib.Version)
		enrichPQCCryptoLibraryMeta(&lib)
		seenLib[key] = len(*libs)
		*libs = append(*libs, lib)
	}
}

func (s *Store) fillHostNamesByID(ctx context.Context, tenantID string, hostNameByID map[string]string) {
	hRows, herr := s.query(ctx, `SELECT id, hostname FROM hosts WHERE tenant_id = ?`, tenantID)
	if herr != nil {
		return
	}
	defer hRows.Close()
	for hRows.Next() {
		var hid, hname string
		if hRows.Scan(&hid, &hname) == nil {
			hostNameByID[hid] = hname
		}
	}
}

func (s *Store) findMatchedCryptoLibraryNames(ctx context.Context, tenantID string) []string {
	var matched []string
	nRows, nerr := s.query(ctx, `
		SELECT DISTINCT name FROM components WHERE tenant_id = ? AND type != 'cryptographic-asset'
	`, tenantID)
	if nerr != nil {
		return matched
	}
	defer nRows.Close()
	for nRows.Next() {
		var cname string
		if nRows.Scan(&cname) == nil {
			if _, ok := matchServerCryptoLibrary(cname, ""); ok {
				matched = append(matched, cname)
			}
		}
	}
	return matched
}

func scoreCBOMCertificates(
	report *CBOMReport,
	appByID map[string]AppSummary,
	expByApp map[string]string,
	otelByApp map[string]appOTelAgg,
	algoCounts map[string]*CBOMAlgorithmBreakdown,
	migrations *[]cbomScoredMigration,
) int {
	readinessPoints := 0
	for i := range report.Certificates {
		c := &report.Certificates[i]
		qs := c.QuantumStatus
		if qs == "" {
			qs = classifyServerTLSViewQuantumStatus(*c)
		}
		if c.LegacyTLSFallback {
			qs = "weak_classic"
		}
		c.QuantumStatus = qs
		c.InternetExposed = expByApp[c.AppID] == "internet-exposed"
		c.EO14412Tier, c.EO14412Category, c.EO14412Guidance = classifyEO14412Cert(*c)
		report.EO14412Summary.recordAsset(c.EO14412Tier, c.EO14412Category, c.InternetExposed)

		report.Summary.TotalCryptoAssets++
		readinessPoints += addCBOMAssetScore(&report.Summary, qs, c.IsExpired || c.Status == "expired" || c.Status == "expiring_soon")
		if c.IsExpired || c.Status == "expired" || c.Status == "expiring_soon" || c.Status == "warning" {
			report.Summary.ExpiringCertsCount++
		}
		weakTLS := isServerWeakTLSVersion(c.TLSVersion) || c.LegacyTLSFallback
		if weakTLS {
			report.Summary.WeakTLSCount++
		}
		if c.LegacyTLSFallback {
			report.Summary.LegacyFallbackCount++
		}
		if c.HybridPQC && qs == "quantum_safe" {
			report.Summary.HybridPQCCount++
		}
		chainFailed := isCertChainVerificationFailed(*c)
		if chainFailed {
			report.Summary.UnverifiedChainCount++
		}
		algoStatus := qs
		if c.HybridPQC && qs == "quantum_safe" {
			algoStatus = classifyServerQuantumStatus(c.PublicKeyAlgo, c.KeySizeBits, c.SignatureAlgo, c.WeakAlgo, "")
			recordCBOMCertKeyExchange(algoCounts, *c)
		}
		pub, algoLabel := recordCBOMCertAlgo(algoCounts, *c, algoStatus)
		if qs != "quantum_safe" || c.IsExpired || weakTLS || chainFailed {
			*migrations = append(*migrations, buildCertPriorityMigration(*c, appByID[c.AppID], expByApp[c.AppID], pub, algoLabel, qs, weakTLS, chainFailed, otelByApp[c.AppID].rps))
		}
	}
	return readinessPoints
}

func addCBOMAssetScore(sum *CBOMSummary, qs string, isExpiring bool) int {
	switch qs {
	case "quantum_safe":
		sum.QuantumSafeCount++
		return 100
	case "weak_classic":
		sum.WeakClassicCount++
		return 0
	default:
		sum.QuantumVulnerableCount++
		if isExpiring {
			return 40
		}
		return 50
	}
}

func recordCBOMCertAlgo(algoCounts map[string]*CBOMAlgorithmBreakdown, c TLSCertView, qs string) (string, string) {
	pub := strings.TrimSpace(c.PublicKeyAlgo)
	if pub == "" {
		pub = inferAlgoFromSignature(c.SignatureAlgo)
	}
	algoLabel := pub
	if c.KeySizeBits > 0 {
		algoLabel = fmt.Sprintf("%s-%d", pub, c.KeySizeBits)
	}
	if algoLabel == "" {
		algoLabel = "UNKNOWN"
	}
	ak := algoLabel + "|" + qs
	entry, ok := algoCounts[ak]
	if !ok {
		entry = &CBOMAlgorithmBreakdown{Algorithm: algoLabel, PublicKeyAlgo: pub, KeySizeBits: c.KeySizeBits, QuantumStatus: qs}
		algoCounts[ak] = entry
	}
	entry.Count++
	return pub, algoLabel
}

func buildCertPriorityMigration(c TLSCertView, app AppSummary, rawExp, pub, algoLabel, qs string, weakTLS, chainFailed bool, otelRPS float64) cbomScoredMigration {
	exp := firstNonEmpty(rawExp, "local-only")
	score, sev := computeEO14412BaseScore(c.EO14412Tier, exp, app, otelRPS, false)
	reasons, rec := buildCertMigrationReasons(c, pub, algoLabel, qs, weakTLS, chainFailed, exp, app)
	if chainFailed {
		score += 220
		if sev == "MEDIUM" {
			sev = "HIGH"
		}
	}
	if c.IsExpired || c.Status == "expired" {
		score += 250
		sev = "CRITICAL"
	} else if c.Status == "expiring_soon" {
		score += 120
		if sev == "MEDIUM" {
			sev = "HIGH"
		}
	}

	currCrypto := algoLabel
	if c.TLSVersion != "" {
		currCrypto += " / " + c.TLSVersion
	}
	if c.KeyExchangeGroup != "" {
		currCrypto += " / " + c.KeyExchangeGroup
	}
	return cbomScoredMigration{
		score: score,
		item: CBOMPriorityMigration{
			Severity: sev, AssetType: "certificate", AppID: c.AppID, AppName: c.AppName,
			Environment: c.Environment, Team: c.Team, Criticality: app.Criticality, Exposure: exp,
			Target: formatCBOMCertTarget(c), CurrentCrypto: currCrypto, QuantumStatus: qs,
			EO14412Tier: c.EO14412Tier, EO14412Category: c.EO14412Category, OTelRPS: otelRPS,
			Reason: strings.Join(reasons, " · "), Recommendation: rec,
		},
	}
}

func buildCertMigrationReasons(c TLSCertView, pub, algoLabel, qs string, weakTLS, chainFailed bool, exp string, app AppSummary) ([]string, string) {
	var reasons []string
	rec := firstNonEmpty(c.EO14412Guidance, "Plan hybrid PQC migration (ML-DSA / ML-KEM) and enforce TLS 1.3 with AEAD ciphers")
	if qs == "weak_classic" || c.EO14412Category == eo14412CatDSA {
		reasons = append(reasons, weakClassicCertReasons(c, pub, weakTLS)...)
		if c.EO14412Category != eo14412CatDSA {
			rec = "Immediately re-issue with ECDSA P-384 or RSA >= 2048 + SHA-256 and disable TLS 1.0/1.1"
		}
	} else if c.EO14412Tier == eo14412Tier2Accelerated {
		reasons = append(reasons, fmt.Sprintf("EO 14412 Tier 2 accelerated ECC migration (%s)", algoLabel))
	}
	if chainFailed {
		reasons = append(reasons, fmt.Sprintf("Unverified TLS trust-anchor chain (%s)", firstNonEmpty(c.ChainError, "invalid_chain")))
		if qs == "quantum_safe" {
			rec = "Install a valid CA-signed certificate chain and remove untrusted or self-signed leaf certificates"
		}
	}
	if c.IsExpired || c.Status == "expired" {
		reasons = append(reasons, "Certificate expired")
	} else if c.Status == "expiring_soon" {
		reasons = append(reasons, fmt.Sprintf("Expiring in %d day(s)", c.DaysUntilExpiry))
	}
	if exp == "internet-exposed" {
		reasons = append(reasons, "Internet-exposed endpoint (harvest-now-decrypt-later risk)")
	}
	if strings.EqualFold(app.Criticality, "tier-1") {
		reasons = append(reasons, "Tier-1 critical application")
	}
	if len(reasons) == 0 {
		reasons = append(reasons, fmt.Sprintf("Classical %s vulnerable to Shor's algorithm (CRQC)", algoLabel))
	}
	return reasons, rec
}

func weakClassicCertReasons(c TLSCertView, pub string, weakTLS bool) []string {
	var reasons []string
	if strings.EqualFold(pub, "RSA") && c.KeySizeBits > 0 && c.KeySizeBits < 2048 {
		reasons = append(reasons, fmt.Sprintf("Weak RSA-%d key (< 2048 bits)", c.KeySizeBits))
	}
	if strings.EqualFold(pub, "DSA") {
		reasons = append(reasons, "Deprecated DSA public key")
	}
	if c.WeakAlgo || isServerWeakSigAlgo(strings.ToUpper(c.SignatureAlgo)) {
		reasons = append(reasons, fmt.Sprintf("Weak signature algorithm (%s)", firstNonEmpty(c.SignatureAlgo, "SHA1/MD5")))
	}
	if c.LegacyTLSFallback {
		reasons = append(reasons, fmt.Sprintf("Accepts deprecated fallback protocol (%s)", firstNonEmpty(c.LegacyTLSVersion, "TLS 1.0/1.1")))
	} else if weakTLS {
		reasons = append(reasons, fmt.Sprintf("Deprecated TLS protocol (%s)", c.TLSVersion))
	}
	return reasons
}

func formatCBOMCertTarget(c TLSCertView) string {
	if c.Port > 0 {
		return fmt.Sprintf("%s (%s:%d)", firstNonEmpty(c.SubjectCN, "cert"), c.Hostname, c.Port)
	}
	if c.Hostname != "" {
		return fmt.Sprintf("%s (%s)", firstNonEmpty(c.SubjectCN, "cert"), c.Hostname)
	}
	return c.SubjectCN
}

func scoreCBOMCryptoLibraries(
	report *CBOMReport,
	appByID map[string]AppSummary,
	expByApp map[string]string,
	otelByApp map[string]appOTelAgg,
	algoCounts map[string]*CBOMAlgorithmBreakdown,
	migrations *[]cbomScoredMigration,
) int {
	readinessPoints := 0
	report.Summary.CryptoLibrariesCount = len(report.CryptoLibraries)
	for i := range report.CryptoLibraries {
		lib := &report.CryptoLibraries[i]
		lib.InternetExposed = expByApp[lib.AppID] == "internet-exposed"
		lib.EO14412Tier, lib.EO14412Category, lib.EO14412Guidance = classifyEO14412Library(*lib)
		report.EO14412Summary.recordAsset(lib.EO14412Tier, lib.EO14412Category, lib.InternetExposed)

		report.Summary.TotalCryptoAssets++
		readinessPoints += addCBOMAssetScore(&report.Summary, lib.QuantumStatus, false)
		recordCBOMPQCAlgo(algoCounts, *lib)
		if lib.EO14412Tier != eo14412Tier1Immediate && lib.EO14412Tier != eo14412Tier2Accelerated {
			continue
		}
		*migrations = append(*migrations, buildEO14412LibMigration(*lib, appByID[lib.AppID], expByApp[lib.AppID], otelByApp[lib.AppID].rps))
	}
	return readinessPoints
}

func finalizeCBOMReport(report *CBOMReport, readinessPoints int, algoCounts map[string]*CBOMAlgorithmBreakdown, migrations []cbomScoredMigration) {
	if report.Summary.TotalCryptoAssets == 0 {
		report.Summary.QuantumReadinessScore = 100
	} else {
		score := readinessPoints / report.Summary.TotalCryptoAssets
		if score < 0 {
			score = 0
		}
		if score > 100 {
			score = 100
		}
		report.Summary.QuantumReadinessScore = score
	}

	for _, ab := range algoCounts {
		report.Algorithms = append(report.Algorithms, *ab)
	}
	sort.Slice(report.Algorithms, func(i, j int) bool {
		if report.Algorithms[i].Count != report.Algorithms[j].Count {
			return report.Algorithms[i].Count > report.Algorithms[j].Count
		}
		return report.Algorithms[i].Algorithm < report.Algorithms[j].Algorithm
	})

	sort.Slice(migrations, func(i, j int) bool {
		if migrations[i].score != migrations[j].score {
			return migrations[i].score > migrations[j].score
		}
		if migrations[i].item.OTelRPS != migrations[j].item.OTelRPS {
			return migrations[i].item.OTelRPS > migrations[j].item.OTelRPS
		}
		if migrations[i].item.AppName != migrations[j].item.AppName {
			return migrations[i].item.AppName < migrations[j].item.AppName
		}
		return migrations[i].item.Target < migrations[j].item.Target
	})
	if len(migrations) > 50 {
		migrations = migrations[:50]
	}
	for i, m := range migrations {
		m.item.Priority = i + 1
		report.PriorityMigrations = append(report.PriorityMigrations, m.item)
	}
}

// ExportCBOM builds a CycloneDX 1.6 Cryptography Bill of Materials containing all RBAC-accessible
// cryptographic-asset components (certificates, algorithms, TLS protocols, and crypto libraries).
func (s *Store) ExportCBOM(ctx context.Context, acc AccessContext) (*model.CycloneDXBOM, error) {
	rep, err := s.GetCBOMReport(ctx, acc)
	if err != nil {
		return nil, err
	}
	bom := &model.CycloneDXBOM{
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.6",
		SerialNumber: "urn:uuid:" + uuid.NewString(),
		Version:      1,
		Metadata: model.CycloneDXMetadata{
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Tools: []model.CycloneDXTool{
				{Vendor: "Karon", Name: "karon-server", Version: version.Normalized()},
			},
			Component: &model.CycloneDXComponent{
				Type:    "application",
				Name:    "karon-enterprise-cbom",
				Version: "1.6",
			},
		},
		Components: []model.CycloneDXComponent{},
	}

	seen := map[string]bool{}
	add := func(c model.CycloneDXComponent) {
		if c.BOMRef != "" {
			if seen[c.BOMRef] {
				return
			}
			seen[c.BOMRef] = true
		}
		bom.Components = append(bom.Components, c)
	}

	for _, c := range buildCBOMComponentsFromCerts(rep.Certificates) {
		add(c)
	}
	for _, lib := range rep.CryptoLibraries {
		add(buildCBOMComponentFromCryptoLib(lib))
	}

	return bom, nil
}

// buildAppCBOMComponents constructs CycloneDX 1.6 cryptographic-asset components for a single app's SBOM.
func buildAppCBOMComponents(certs []TLSCertView, comps []ComponentView) []model.CycloneDXComponent {
	var out []model.CycloneDXComponent
	seen := map[string]bool{}
	add := func(c model.CycloneDXComponent) {
		if c.BOMRef != "" {
			if seen[c.BOMRef] {
				return
			}
			seen[c.BOMRef] = true
		}
		out = append(out, c)
	}

	for _, c := range buildCBOMComponentsFromCerts(certs) {
		add(c)
	}
	for _, comp := range comps {
		if comp.Type == "cryptographic-asset" {
			continue
		}
		fam, ok := matchServerCryptoLibrary(comp.Name, comp.PURL)
		if !ok {
			continue
		}
		lib := CBOMCryptoLibrary{
			AppID:          comp.AppID,
			AppName:        comp.AppName,
			Environment:    comp.Environment,
			HostID:         comp.HostID,
			Hostname:       comp.Hostname,
			Family:         fam,
			Name:           comp.Name,
			Version:        comp.Version,
			PURL:           comp.PURL,
			Ecosystem:      comp.Ecosystem,
			LoadedInMemory: comp.LoadedInMemory,
			QuantumStatus:  classifyServerCryptoLibQuantumStatus(fam, comp.Version),
		}
		enrichPQCCryptoLibraryMeta(&lib)
		add(buildCBOMComponentFromCryptoLib(lib))
	}
	return out
}
