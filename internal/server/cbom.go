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
	AppID          string `json:"app_id"`
	AppName        string `json:"app_name"`
	Environment    string `json:"environment"`
	Team           string `json:"team"`
	HostID         string `json:"host_id"`
	Hostname       string `json:"hostname"`
	Family         string `json:"family"`
	Name           string `json:"name"`
	Version        string `json:"version"`
	PURL           string `json:"purl,omitempty"`
	Ecosystem      string `json:"ecosystem,omitempty"`
	LoadedInMemory bool   `json:"loaded_in_memory"`
	QuantumStatus  string `json:"quantum_status"`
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

func (s *Store) getCBOMReportWithData(ctx context.Context, acc AccessContext, preApps []AppSummary, preProcs []ProcessView, preHosts []HostSummary) (*CBOMReport, error) {
	now := time.Now().UTC()
	report := &CBOMReport{
		GeneratedAt:        now.Format(time.RFC3339),
		SpecVersion:        "1.6",
		Algorithms:         []CBOMAlgorithmBreakdown{},
		Certificates:       []TLSCertView{},
		CryptoLibraries:    []CBOMCryptoLibrary{},
		PriorityMigrations: []CBOMPriorityMigration{},
	}

	apps := preApps
	if apps == nil {
		var err error
		apps, err = s.ListApps(ctx, "", "", "")
		if err != nil {
			return nil, err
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

	// Determine highest exposure per app from live processes & app tags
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

	// 1. Certificates (RBAC-scoped)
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
	report.Certificates = certs

	// 2. Cryptographic libraries from live SBOM components (RBAC-scoped, single table scan with in-memory app/host lookup)
	tenantID := TenantFromContext(ctx)
	if len(hostNameByID) == 0 {
		if hRows, herr := s.query(ctx, `SELECT id, hostname FROM hosts WHERE tenant_id = ?`, tenantID); herr == nil {
			for hRows.Next() {
				var hid, hname string
				if hRows.Scan(&hid, &hname) == nil {
					hostNameByID[hid] = hname
				}
			}
			hRows.Close()
		}
	}
	seenLib := map[string]bool{}
	var matchedCryptoNames []string
	if nRows, nerr := s.query(ctx, `
		SELECT DISTINCT name FROM components WHERE tenant_id = ? AND type != 'cryptographic-asset'
	`, tenantID); nerr == nil {
		for nRows.Next() {
			var cname string
			if nRows.Scan(&cname) == nil {
				if _, ok := matchServerCryptoLibrary(cname, ""); ok {
					matchedCryptoNames = append(matchedCryptoNames, cname)
				}
			}
		}
		nRows.Close()
	}
	if len(matchedCryptoNames) > 0 {
		placeholders := strings.TrimRight(strings.Repeat("?,", len(matchedCryptoNames)), ",")
		qArgs := make([]any, 0, len(matchedCryptoNames)+1)
		qArgs = append(qArgs, tenantID)
		for _, nm := range matchedCryptoNames {
			qArgs = append(qArgs, nm)
		}
		if rows, qerr := s.query(ctx, `
			SELECT app_id, host_id, name, version, purl, ecosystem, loaded_in_memory
			FROM components
			WHERE tenant_id = ? AND type != 'cryptographic-asset' AND name IN (`+placeholders+`)
		`, qArgs...); qerr == nil {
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
				if seenLib[key] {
					continue
				}
				seenLib[key] = true
				lib.AppName = app.Name
				lib.Environment = app.Environment
				lib.Team = app.Team
				lib.Hostname = hostNameByID[lib.HostID]
				lib.Family = family
				lib.LoadedInMemory = loadedInt != 0
				lib.QuantumStatus = classifyServerCryptoLibQuantumStatus(family, lib.Version)
				report.CryptoLibraries = append(report.CryptoLibraries, lib)
			}
		}
	}
	sort.Slice(report.CryptoLibraries, func(i, j int) bool {
		if report.CryptoLibraries[i].AppName != report.CryptoLibraries[j].AppName {
			return report.CryptoLibraries[i].AppName < report.CryptoLibraries[j].AppName
		}
		if report.CryptoLibraries[i].Name != report.CryptoLibraries[j].Name {
			return report.CryptoLibraries[i].Name < report.CryptoLibraries[j].Name
		}
		return report.CryptoLibraries[i].Version < report.CryptoLibraries[j].Version
	})

	// 3. Aggregate algorithms, summary counters, readiness score & priority migrations
	algoCounts := map[string]*CBOMAlgorithmBreakdown{}
	type scoredMigration struct {
		score int
		item  CBOMPriorityMigration
	}
	var migrations []scoredMigration
	readinessPoints := 0

	for _, c := range certs {
		qs := c.QuantumStatus
		report.Summary.TotalCryptoAssets++
		switch qs {
		case "quantum_safe":
			report.Summary.QuantumSafeCount++
			readinessPoints += 100
		case "weak_classic":
			report.Summary.WeakClassicCount++
		default:
			report.Summary.QuantumVulnerableCount++
			if c.IsExpired || c.Status == "expired" || c.Status == "expiring_soon" {
				readinessPoints += 40
			} else {
				readinessPoints += 50
			}
		}
		if c.IsExpired || c.Status == "expired" || c.Status == "expiring_soon" || c.Status == "warning" {
			report.Summary.ExpiringCertsCount++
		}
		weakTLS := isServerWeakTLSVersion(c.TLSVersion)
		if weakTLS {
			report.Summary.WeakTLSCount++
		}

		// Algorithm breakdown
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
			entry = &CBOMAlgorithmBreakdown{
				Algorithm:     algoLabel,
				PublicKeyAlgo: pub,
				KeySizeBits:   c.KeySizeBits,
				QuantumStatus: qs,
			}
			algoCounts[ak] = entry
		}
		entry.Count++

		// Priority migration candidate
		if qs != "quantum_safe" || c.IsExpired || weakTLS {
			app := appByID[c.AppID]
			exp := firstNonEmpty(expByApp[c.AppID], "local-only")
			score := 0
			sev := "MEDIUM"
			var reasons []string
			rec := "Plan hybrid PQC migration (ML-DSA / ML-KEM) and enforce TLS 1.3 with AEAD ciphers"

			if qs == "weak_classic" {
				score += 500
				sev = "CRITICAL"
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
				if sev == "MEDIUM" && exp == "internet-exposed" {
					sev = "HIGH"
				}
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
			target := c.SubjectCN
			if c.Port > 0 {
				target = fmt.Sprintf("%s (%s:%d)", firstNonEmpty(c.SubjectCN, "cert"), c.Hostname, c.Port)
			} else if c.Hostname != "" {
				target = fmt.Sprintf("%s (%s)", firstNonEmpty(c.SubjectCN, "cert"), c.Hostname)
			}
			migrations = append(migrations, scoredMigration{
				score: score,
				item: CBOMPriorityMigration{
					Severity:       sev,
					AssetType:      "certificate",
					AppID:          c.AppID,
					AppName:        c.AppName,
					Environment:    c.Environment,
					Team:           c.Team,
					Criticality:    app.Criticality,
					Exposure:       exp,
					Target:         target,
					CurrentCrypto:  currCrypto,
					QuantumStatus:  qs,
					Reason:         strings.Join(reasons, " · "),
					Recommendation: rec,
				},
			})
		}
	}

	report.Summary.CryptoLibrariesCount = len(report.CryptoLibraries)
	for _, lib := range report.CryptoLibraries {
		report.Summary.TotalCryptoAssets++
		switch lib.QuantumStatus {
		case "quantum_safe":
			report.Summary.QuantumSafeCount++
			readinessPoints += 100
		case "weak_classic":
			report.Summary.WeakClassicCount++
		default:
			report.Summary.QuantumVulnerableCount++
			readinessPoints += 50
		}

		if lib.QuantumStatus == "weak_classic" {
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
			migrations = append(migrations, scoredMigration{
				score: score,
				item: CBOMPriorityMigration{
					Severity:       sev,
					AssetType:      "library",
					AppID:          lib.AppID,
					AppName:        lib.AppName,
					Environment:    lib.Environment,
					Team:           lib.Team,
					Criticality:    app.Criticality,
					Exposure:       exp,
					Target:         fmt.Sprintf("%s@%s (%s)", lib.Name, lib.Version, lib.Hostname),
					CurrentCrypto:  fmt.Sprintf("%s %s", lib.Family, lib.Version),
					QuantumStatus:  lib.QuantumStatus,
					Reason:         fmt.Sprintf("Legacy/EOL cryptographic library %s %s lacks modern cipher & PQC support", lib.Name, lib.Version),
					Recommendation: fmt.Sprintf("Upgrade %s to a PQC-capable release (e.g. OpenSSL 3.5+ / BoringSSL / BouncyCastle 1.78+)", lib.Family),
				},
			})
		}
	}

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

	return report, nil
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
		add(buildCBOMComponentFromCryptoLib(CBOMCryptoLibrary{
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
		}))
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

func classifyServerQuantumStatus(pubAlgo string, keyBits int, sigAlgo string, weakSig bool, tlsVer string) string {
	upperPub := strings.ToUpper(strings.TrimSpace(pubAlgo))
	upperSig := strings.ToUpper(strings.TrimSpace(sigAlgo))
	if weakSig || isServerWeakSigAlgo(upperSig) || isServerWeakTLSVersion(tlsVer) {
		return "weak_classic"
	}
	if upperPub == "DSA" || (upperPub == "RSA" && keyBits > 0 && keyBits < 2048) {
		return "weak_classic"
	}
	if isServerPQCAlgorithm(upperPub) || isServerPQCAlgorithm(upperSig) {
		return "quantum_safe"
	}
	return "quantum_vulnerable"
}

func inferAlgoFromSignature(sigAlgo string) string {
	u := strings.ToUpper(sigAlgo)
	switch {
	case strings.Contains(u, "ML-DSA"):
		return "ML-DSA"
	case strings.Contains(u, "ED25519"):
		return "Ed25519"
	case strings.Contains(u, "ECDSA"):
		return "ECDSA"
	case strings.Contains(u, "RSA"):
		return "RSA"
	case strings.Contains(u, "DSA"):
		return "DSA"
	default:
		return "UNKNOWN"
	}
}

func isServerWeakSigAlgo(upperSig string) bool {
	return strings.Contains(upperSig, "MD2") ||
		strings.Contains(upperSig, "MD5") ||
		strings.Contains(upperSig, "SHA1") ||
		strings.Contains(upperSig, "SHA-1")
}

func isServerWeakTLSVersion(tlsVer string) bool {
	u := strings.ToUpper(strings.TrimSpace(tlsVer))
	if u == "" {
		return false
	}
	return u == "TLS 1.0" || u == "TLS 1.1" ||
		u == "TLSV1" || u == "TLSV1.0" || u == "TLSV1.1" ||
		u == "SSL 3.0" || u == "SSLV3" || u == "SSL 2.0" || u == "SSLV2" ||
		strings.Contains(u, "TLS 1.0") || strings.Contains(u, "TLS 1.1") ||
		strings.Contains(u, "TLSV1.0") || strings.Contains(u, "TLSV1.1") ||
		strings.Contains(u, "SSL 3") || strings.Contains(u, "SSLV3") ||
		strings.Contains(u, "SSL 2") || strings.Contains(u, "SSLV2")
}

func isServerPQCAlgorithm(upper string) bool {
	for _, tok := range []string{"ML-KEM", "ML-DSA", "SLH-DSA", "KYBER", "DILITHIUM", "SPHINCS", "FALCON"} {
		if strings.Contains(upper, tok) {
			return true
		}
	}
	return false
}

func matchServerCryptoLibrary(name, purl string) (string, bool) {
	lowName := strings.ToLower(strings.TrimSpace(name))
	lowPURL := strings.ToLower(strings.TrimSpace(purl))
	if lowName == "" {
		return "", false
	}
	for _, lib := range []string{
		"openssl", "boringssl", "libressl", "bouncycastle", "bcprov",
		"gnutls", "libsodium", "libcrypto", "libssl", "crypto-js", "cryptojs",
		"wolfssl", "mbedtls", "node-forge", "pycryptodome", "pycryptodomex",
	} {
		if strings.Contains(lowName, lib) || strings.Contains(lowPURL, lib) {
			switch lib {
			case "bcprov":
				return "bouncycastle", true
			case "cryptojs":
				return "crypto-js", true
			case "pycryptodomex":
				return "pycryptodome", true
			default:
				return lib, true
			}
		}
	}
	if lowName == "cryptography" ||
		strings.HasPrefix(lowName, "python3-cryptography") ||
		strings.HasPrefix(lowName, "python-cryptography") ||
		strings.Contains(lowPURL, "/cryptography@") {
		return "cryptography", true
	}
	if lowName == "nss" || lowName == "libnss" || lowName == "libnss3" || lowName == "mozilla-nss" ||
		strings.HasPrefix(lowName, "nss-") || strings.HasPrefix(lowName, "libnss3-") ||
		strings.Contains(lowPURL, "/nss@") || strings.Contains(lowPURL, "/libnss3@") {
		return "nss", true
	}
	if lowName == "ring" || lowName == "rustls" || strings.Contains(lowPURL, "pkg:cargo/ring@") || strings.Contains(lowPURL, "pkg:cargo/rustls@") {
		return lowName, true
	}
	return "", false
}

func classifyServerCryptoLibQuantumStatus(family, ver string) string {
	v := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(ver)), "v")
	switch family {
	case "openssl", "libssl", "libcrypto":
		if strings.HasPrefix(v, "1.0.") || strings.HasPrefix(v, "0.") {
			return "weak_classic"
		}
		if compareNumericVersions(v, "3.5") >= 0 && v != "" {
			return "quantum_safe"
		}
	case "libressl":
		if strings.HasPrefix(v, "2.") {
			return "weak_classic"
		}
	case "bouncycastle":
		if strings.HasPrefix(v, "1.5") || strings.HasPrefix(v, "1.4") {
			return "weak_classic"
		}
		if compareNumericVersions(v, "1.78") >= 0 && v != "" {
			return "quantum_safe"
		}
	case "crypto-js":
		if strings.HasPrefix(v, "3.") || strings.HasPrefix(v, "2.") {
			return "weak_classic"
		}
	}
	return "quantum_vulnerable"
}

func serverCBOMPrimitiveForAlgo(algo string) string {
	u := strings.ToUpper(strings.TrimSpace(algo))
	switch {
	case strings.Contains(u, "ML-KEM") || strings.Contains(u, "KYBER"):
		return "kem"
	case u == "RSA":
		return "pke"
	case u == "ECDSA" || u == "ED25519" || u == "DSA" || isServerPQCAlgorithm(u):
		return "signature"
	default:
		return "other"
	}
}

func serverCBOMFunctionsForAlgo(algo string) []string {
	switch serverCBOMPrimitiveForAlgo(algo) {
	case "kem":
		return []string{"keygen", "encapsulate", "decapsulate"}
	case "pke":
		return []string{"keygen", "sign", "verify", "encrypt", "decrypt"}
	case "signature":
		return []string{"keygen", "sign", "verify"}
	default:
		return nil
	}
}

func serverCBOMClassicalLevel(algo string, bits int) int {
	u := strings.ToUpper(strings.TrimSpace(algo))
	switch u {
	case "RSA":
		switch {
		case bits >= 4096:
			return 152
		case bits >= 3072:
			return 128
		case bits >= 2048:
			return 112
		case bits >= 1024:
			return 80
		}
	case "ECDSA":
		switch {
		case bits >= 521:
			return 256
		case bits >= 384:
			return 192
		case bits >= 256:
			return 128
		}
	case "ED25519":
		return 128
	case "DSA":
		if bits >= 2048 {
			return 112
		}
		return 80
	}
	if isServerPQCAlgorithm(u) {
		return 128
	}
	return 0
}

func serverCBOMNISTQuantumLevel(algo string, bits int) int {
	u := strings.ToUpper(strings.TrimSpace(algo))
	if !isServerPQCAlgorithm(u) {
		return 0
	}
	switch {
	case strings.Contains(u, "87") || strings.Contains(u, "1024") || bits >= 1024:
		return 5
	case strings.Contains(u, "65") || strings.Contains(u, "768") || bits >= 768:
		return 3
	default:
		return 1
	}
}

func serverNormalizeTLSVersion(tlsVer string) string {
	s := strings.TrimSpace(tlsVer)
	upper := strings.ToUpper(s)
	switch {
	case strings.Contains(upper, "1.3"):
		return "1.3"
	case strings.Contains(upper, "1.2"):
		return "1.2"
	case strings.Contains(upper, "1.1"):
		return "1.1"
	case strings.Contains(upper, "1.0") || upper == "TLSV1":
		return "1.0"
	case strings.Contains(upper, "3.0") || upper == "SSLV3":
		return "3.0"
	case strings.Contains(upper, "2.0") || upper == "SSLV2":
		return "2.0"
	default:
		return s
	}
}

func sanitizeCBOMToken(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "none"
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
			ch == '.' || ch == '-' || ch == '_' || ch == '@' {
			b.WriteByte(ch)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

// compareNumericVersions compares two dot-separated version strings (e.g. "17.0.9" vs "17", "3.10.2" vs "3.11").
// Returns -1 if a < b, 0 if equal, +1 if a > b.
func compareNumericVersions(a, b string) int {
	pa := parseVersionSegments(a)
	pb := parseVersionSegments(b)
	n := len(pa)
	if len(pb) > n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		va, vb := 0, 0
		if i < len(pa) {
			va = pa[i]
		}
		if i < len(pb) {
			vb = pb[i]
		}
		if va < vb {
			return -1
		}
		if va > vb {
			return 1
		}
	}
	return 0
}

func parseVersionSegments(raw string) []int {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(strings.ToLower(s), "v")
	if s == "" {
		return nil
	}
	// Strip metadata/prerelease suffix after '-' or '+' or whitespace
	if idx := strings.IndexAny(s, "-+ "); idx >= 0 {
		s = s[:idx]
	}
	parts := strings.Split(s, ".")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		digits := p
		for i := 0; i < len(digits); i++ {
			if digits[i] < '0' || digits[i] > '9' {
				digits = digits[:i]
				break
			}
		}
		if digits == "" {
			out = append(out, 0)
			continue
		}
		n, err := strconv.Atoi(digits)
		if err != nil {
			n = 0
		}
		out = append(out, n)
	}
	return out
}
