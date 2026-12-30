package server

import (
	"context"
	"fmt"
	"sort"
	"strconv"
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
	PQCProvider    string   `json:"pqc_provider,omitempty"`
	PQCFFI         bool     `json:"pqc_ffi,omitempty"`
	PQCAlgorithms  []string `json:"pqc_algorithms,omitempty"`
}

// CBOMPriorityMigration ranks urgent weak-crypto and PQC migration work items.
type CBOMPriorityMigration struct {
	Priority       int    `json:"priority"`
	Severity       string `json:"severity"` // CRITICAL, HIGH, MEDIUM
	AssetType      string `json:"asset_type"`
	AppID          string `json:"app_id"`
	AppName        string `json:"app_name"`
	Environment    string `json:"environment"`
	Team           string `json:"team"`
	Criticality    string `json:"criticality"`
	Exposure       string `json:"exposure"`
	Target         string `json:"target"`
	CurrentCrypto  string `json:"current_crypto"`
	QuantumStatus  string `json:"quantum_status"`
	Reason         string `json:"reason"`
	Recommendation string `json:"recommendation"`
}

// CBOMReport powers the CycloneDX 1.6 Cryptography Bill of Materials & PQC Readiness console.
type CBOMReport struct {
	GeneratedAt        string                   `json:"generated_at"`
	SpecVersion        string                   `json:"spec_version"`
	Summary            CBOMSummary              `json:"summary"`
	Algorithms         []CBOMAlgorithmBreakdown `json:"algorithms"`
	Certificates       []TLSCertView            `json:"certificates"`
	CryptoLibraries    []CBOMCryptoLibrary      `json:"crypto_libraries"`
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
		Algorithms:         []CBOMAlgorithmBreakdown{},
		Certificates:       []TLSCertView{},
		CryptoLibraries:    []CBOMCryptoLibrary{},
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
	report.Certificates = certs

	tenantID := TenantFromContext(ctx)
	report.CryptoLibraries = s.loadCBOMCryptoLibraries(ctx, tenantID, appByID, hostNameByID)

	algoCounts := map[string]*CBOMAlgorithmBreakdown{}
	var migrations []cbomScoredMigration
	readinessPoints := scoreCBOMCertificates(report, certs, appByID, expByApp, algoCounts, &migrations)
	readinessPoints += scoreCBOMCryptoLibraries(report, appByID, expByApp, algoCounts, &migrations)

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

func scoreCBOMCertificates(report *CBOMReport, certs []TLSCertView, appByID map[string]AppSummary, expByApp map[string]string, algoCounts map[string]*CBOMAlgorithmBreakdown, migrations *[]cbomScoredMigration) int {
	readinessPoints := 0
	for _, c := range certs {
		qs := c.QuantumStatus
		report.Summary.TotalCryptoAssets++
		readinessPoints += addCBOMAssetScore(&report.Summary, qs, c.IsExpired || c.Status == "expired" || c.Status == "expiring_soon")
		if c.IsExpired || c.Status == "expired" || c.Status == "expiring_soon" || c.Status == "warning" {
			report.Summary.ExpiringCertsCount++
		}
		weakTLS := isServerWeakTLSVersion(c.TLSVersion)
		if weakTLS {
			report.Summary.WeakTLSCount++
		}
		pub, algoLabel := recordCBOMCertAlgo(algoCounts, c, qs)
		if qs != "quantum_safe" || c.IsExpired || weakTLS {
			*migrations = append(*migrations, buildCertPriorityMigration(c, appByID[c.AppID], expByApp[c.AppID], pub, algoLabel, qs, weakTLS))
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

func buildCertPriorityMigration(c TLSCertView, app AppSummary, rawExp, pub, algoLabel, qs string, weakTLS bool) cbomScoredMigration {
	exp := firstNonEmpty(rawExp, "local-only")
	score := 0
	sev := "MEDIUM"
	var reasons []string
	rec := "Plan hybrid PQC migration (ML-DSA / ML-KEM) and enforce TLS 1.3 with AEAD ciphers"

	if qs == "weak_classic" {
		score += 500
		sev = "CRITICAL"
		reasons = append(reasons, weakClassicCertReasons(c, pub, weakTLS)...)
		rec = "Immediately re-issue with ECDSA P-256/P-384 or RSA >= 2048 + SHA-256 and disable TLS 1.0/1.1"
	}
	if c.IsExpired || c.Status == "expired" {
		score += 250
		sev = "CRITICAL"
		reasons = append(reasons, "Certificate expired")
	} else if c.Status == "expiring_soon" {
		score += 120
		if sev == "MEDIUM" {
			sev = "HIGH"
		}
		reasons = append(reasons, fmt.Sprintf("Expiring in %d day(s)", c.DaysUntilExpiry))
	}
	if exp == "internet-exposed" {
		score += 200
		if sev == "MEDIUM" {
			sev = "HIGH"
		}
		reasons = append(reasons, "Internet-exposed endpoint (harvest-now-decrypt-later risk)")
	} else if exp == "network-exposed" {
		score += 80
	}
	if strings.EqualFold(app.Criticality, "tier-1") {
		score += 150
		reasons = append(reasons, "Tier-1 critical application")
	}
	if strings.EqualFold(app.Environment, "prod") {
		score += 60
	}
	if len(reasons) == 0 {
		reasons = append(reasons, fmt.Sprintf("Classical %s vulnerable to Shor's algorithm (CRQC)", algoLabel))
	}

	currCrypto := algoLabel
	if c.TLSVersion != "" {
		currCrypto += " / " + c.TLSVersion
	}
	return cbomScoredMigration{
		score: score,
		item: CBOMPriorityMigration{
			Severity: sev, AssetType: "certificate", AppID: c.AppID, AppName: c.AppName,
			Environment: c.Environment, Team: c.Team, Criticality: app.Criticality, Exposure: exp,
			Target: formatCBOMCertTarget(c), CurrentCrypto: currCrypto, QuantumStatus: qs,
			Reason: strings.Join(reasons, " · "), Recommendation: rec,
		},
	}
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
	if weakTLS {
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

func scoreCBOMCryptoLibraries(report *CBOMReport, appByID map[string]AppSummary, expByApp map[string]string, algoCounts map[string]*CBOMAlgorithmBreakdown, migrations *[]cbomScoredMigration) int {
	readinessPoints := 0
	report.Summary.CryptoLibrariesCount = len(report.CryptoLibraries)
	for _, lib := range report.CryptoLibraries {
		report.Summary.TotalCryptoAssets++
		readinessPoints += addCBOMAssetScore(&report.Summary, lib.QuantumStatus, false)
		recordCBOMPQCAlgo(algoCounts, lib)
		if lib.QuantumStatus != "weak_classic" {
			continue
		}
		app := appByID[lib.AppID]
		exp := firstNonEmpty(expByApp[lib.AppID], "local-only")
		score := 420
		if lib.LoadedInMemory {
			score += 100
		}
		if exp == "internet-exposed" {
			score += 150
		}
		if strings.EqualFold(app.Criticality, "tier-1") {
			score += 100
		}
		sev := "HIGH"
		if exp == "internet-exposed" || lib.LoadedInMemory {
			sev = "CRITICAL"
		}
		*migrations = append(*migrations, cbomScoredMigration{
			score: score,
			item: CBOMPriorityMigration{
				Severity: sev, AssetType: "library", AppID: lib.AppID, AppName: lib.AppName,
				Environment: lib.Environment, Team: lib.Team, Criticality: app.Criticality, Exposure: exp,
				Target:         fmt.Sprintf("%s@%s (%s)", lib.Name, lib.Version, lib.Hostname),
				CurrentCrypto:  fmt.Sprintf("%s %s", lib.Family, lib.Version),
				QuantumStatus:  lib.QuantumStatus,
				Reason:         fmt.Sprintf("Legacy/EOL cryptographic library %s %s lacks modern cipher & PQC support", lib.Name, lib.Version),
				Recommendation: fmt.Sprintf("Upgrade %s to a PQC-capable release (e.g. OpenSSL 3.5+ / BoringSSL / BouncyCastle 1.78+)", lib.Family),
			},
		})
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

func buildCBOMComponentsFromCerts(certs []TLSCertView) []model.CycloneDXComponent {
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

	for _, c := range certs {
		pub := strings.TrimSpace(c.PublicKeyAlgo)
		if pub == "" {
			pub = inferAlgoFromSignature(c.SignatureAlgo)
		}
		qs := c.QuantumStatus
		if qs == "" {
			qs = classifyServerQuantumStatus(pub, c.KeySizeBits, c.SignatureAlgo, c.WeakAlgo, c.TLSVersion)
		}

		// Public-key algorithm asset
		algoName := pub
		if c.KeySizeBits > 0 {
			algoName = fmt.Sprintf("%s-%d", pub, c.KeySizeBits)
		}
		if algoName == "" {
			algoName = "UNKNOWN"
		}
		pubRef := fmt.Sprintf("cbom:algo:%s", sanitizeCBOMToken(strings.ToLower(algoName)))
		paramSet := ""
		if c.KeySizeBits > 0 {
			paramSet = strconv.Itoa(c.KeySizeBits)
		}
		add(model.CycloneDXComponent{
			BOMRef:  pubRef,
			Type:    "cryptographic-asset",
			Name:    algoName,
			Version: paramSet,
			CryptoProperties: &model.CycloneDXCryptoProperties{
				AssetType: "algorithm",
				AlgorithmProperties: &model.CycloneDXAlgorithmProperties{
					Primitive:                serverCBOMPrimitiveForAlgo(pub),
					ParameterSetIdentifier:   paramSet,
					CryptoFunctions:          serverCBOMFunctionsForAlgo(pub),
					ClassicalSecurityLevel:   serverCBOMClassicalLevel(pub, c.KeySizeBits),
					NistQuantumSecurityLevel: serverCBOMNISTQuantumLevel(pub, c.KeySizeBits),
				},
			},
			Properties: []model.CycloneDXProperty{
				{Name: "karon:ecosystem", Value: "cbom"},
				{Name: "karon:cbom_asset_type", Value: "algorithm"},
				{Name: "karon:quantum_status", Value: qs},
			},
		})

		// Signature algorithm asset
		sigRef := ""
		if strings.TrimSpace(c.SignatureAlgo) != "" {
			sigRef = fmt.Sprintf("cbom:sig:%s", sanitizeCBOMToken(strings.ToLower(c.SignatureAlgo)))
			sigQS := "quantum_vulnerable"
			if c.WeakAlgo || isServerWeakSigAlgo(strings.ToUpper(c.SignatureAlgo)) {
				sigQS = "weak_classic"
			} else if isServerPQCAlgorithm(strings.ToUpper(c.SignatureAlgo)) {
				sigQS = "quantum_safe"
			}
			add(model.CycloneDXComponent{
				BOMRef: sigRef,
				Type:   "cryptographic-asset",
				Name:   c.SignatureAlgo,
				CryptoProperties: &model.CycloneDXCryptoProperties{
					AssetType: "algorithm",
					AlgorithmProperties: &model.CycloneDXAlgorithmProperties{
						Primitive:       "signature",
						CryptoFunctions: []string{"sign", "verify"},
					},
				},
				Properties: []model.CycloneDXProperty{
					{Name: "karon:ecosystem", Value: "cbom"},
					{Name: "karon:cbom_asset_type", Value: "algorithm"},
					{Name: "karon:quantum_status", Value: sigQS},
				},
			})
		}

		// Certificate asset
		certName := firstNonEmpty(c.SubjectCN, "tls-certificate")
		certRef := fmt.Sprintf("cbom:cert:%s:%s:%d:%s",
			sanitizeCBOMToken(strings.ToLower(c.AppID)),
			sanitizeCBOMToken(strings.ToLower(certName)),
			c.Port,
			sanitizeCBOMToken(c.NotAfter))
		certProps := []model.CycloneDXProperty{
			{Name: "karon:ecosystem", Value: "cbom"},
			{Name: "karon:cbom_asset_type", Value: "certificate"},
			{Name: "karon:quantum_status", Value: qs},
			{Name: "karon:app_id", Value: c.AppID},
			{Name: "karon:hostname", Value: c.Hostname},
		}
		if pub != "" {
			certProps = append(certProps, model.CycloneDXProperty{Name: "karon:public_key_algo", Value: pub})
		}
		if c.KeySizeBits > 0 {
			certProps = append(certProps, model.CycloneDXProperty{Name: "karon:key_size_bits", Value: strconv.Itoa(c.KeySizeBits)})
		}
		add(model.CycloneDXComponent{
			BOMRef:  certRef,
			Type:    "cryptographic-asset",
			Name:    certName,
			Version: algoName,
			CryptoProperties: &model.CycloneDXCryptoProperties{
				AssetType: "certificate",
				CertificateProperties: &model.CycloneDXCertificateProperties{
					SubjectName:           c.SubjectCN,
					IssuerName:            c.Issuer,
					NotValidBefore:        c.NotBefore,
					NotValidAfter:         c.NotAfter,
					SignatureAlgorithmRef: sigRef,
					SubjectPublicKeyRef:   pubRef,
				},
			},
			Properties: certProps,
		})

		// TLS Protocol asset
		if strings.TrimSpace(c.TLSVersion) != "" {
			protoVer := serverNormalizeTLSVersion(c.TLSVersion)
			var suites []model.CycloneDXCipherSuite
			if strings.TrimSpace(c.CipherSuite) != "" {
				suites = []model.CycloneDXCipherSuite{{Name: c.CipherSuite}}
			}
			protoQS := "quantum_vulnerable"
			if isServerWeakTLSVersion(c.TLSVersion) {
				protoQS = "weak_classic"
			}
			protoRef := fmt.Sprintf("cbom:protocol:tls-%s:%s:%d:%s",
				sanitizeCBOMToken(protoVer),
				sanitizeCBOMToken(strings.ToLower(c.AppID)),
				c.Port,
				sanitizeCBOMToken(strings.ToLower(c.CipherSuite)))
			add(model.CycloneDXComponent{
				BOMRef:  protoRef,
				Type:    "cryptographic-asset",
				Name:    c.TLSVersion,
				Version: protoVer,
				CryptoProperties: &model.CycloneDXCryptoProperties{
					AssetType: "protocol",
					ProtocolProperties: &model.CycloneDXProtocolProperties{
						Type:         "tls",
						Version:      protoVer,
						CipherSuites: suites,
					},
				},
				Properties: []model.CycloneDXProperty{
					{Name: "karon:ecosystem", Value: "cbom"},
					{Name: "karon:cbom_asset_type", Value: "protocol"},
					{Name: "karon:quantum_status", Value: protoQS},
					{Name: "karon:app_id", Value: c.AppID},
					{Name: "karon:hostname", Value: c.Hostname},
				},
			})
		}
	}
	return out
}

func buildCBOMComponentFromCryptoLib(lib CBOMCryptoLibrary) model.CycloneDXComponent {
	ref := fmt.Sprintf("cbom:lib:%s@%s:%s",
		sanitizeCBOMToken(strings.ToLower(lib.Name)),
		sanitizeCBOMToken(lib.Version),
		sanitizeCBOMToken(strings.ToLower(lib.AppID)))
	props := []model.CycloneDXProperty{
		{Name: "karon:ecosystem", Value: "cbom"},
		{Name: "karon:cbom_asset_type", Value: "related-crypto-material"},
		{Name: "karon:crypto_library", Value: lib.Family},
		{Name: "karon:quantum_status", Value: lib.QuantumStatus},
		{Name: "karon:app_id", Value: lib.AppID},
		{Name: "karon:hostname", Value: lib.Hostname},
	}
	if lib.PURL != "" {
		props = append(props, model.CycloneDXProperty{Name: "karon:crypto_library_purl", Value: lib.PURL})
	}
	if lib.LoadedInMemory {
		props = append(props, model.CycloneDXProperty{Name: "karon:loaded_in_memory", Value: "true"})
	}
	if lib.PQCProvider != "" {
		props = append(props, model.CycloneDXProperty{Name: "karon:pqc_provider", Value: lib.PQCProvider})
	}
	if lib.PQCFFI {
		props = append(props, model.CycloneDXProperty{Name: "karon:pqc_ffi", Value: "true"})
	}
	if len(lib.PQCAlgorithms) > 0 {
		props = append(props, model.CycloneDXProperty{Name: "karon:pqc_algorithms", Value: strings.Join(lib.PQCAlgorithms, ",")})
	}
	return model.CycloneDXComponent{
		BOMRef:  ref,
		Type:    "cryptographic-asset",
		Name:    lib.Name,
		Version: lib.Version,
		PURL:    lib.PURL,
		CryptoProperties: &model.CycloneDXCryptoProperties{
			AssetType: "related-crypto-material",
		},
		Properties: props,
	}
}
