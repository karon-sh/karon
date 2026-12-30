package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/karon-sh/karon/internal/model"
	"github.com/karon-sh/karon/internal/version"
)

const (
	intelBundleSchemaVersion = "1.0"
	pemTypeIntelPrivKey      = "KARON INTEL ED25519 PRIVATE KEY"
	pemTypeIntelPubKey       = "KARON INTEL ED25519 PUBLIC KEY"
)

// IntelBundleCounts summarizes the intelligence datasets packaged inside an offline bundle.
type IntelBundleCounts struct {
	OSVAdvisories int `json:"osv_advisories"`
	KEVEntries    int `json:"kev_entries"`
	EPSSScores    int `json:"epss_scores"`
	EOLProducts   int `json:"eol_products"`
}

// IntelBundleManifest carries integrity & Ed25519 signature metadata for air-gapped intel transfers.
type IntelBundleManifest struct {
	SchemaVersion    string            `json:"schema_version"`
	CreatedAt        string            `json:"created_at"`
	SourceVersion    string            `json:"source_version"`
	Counts           IntelBundleCounts `json:"counts"`
	PayloadSHA256    string            `json:"payload_sha256"`
	SignatureEd25519 string            `json:"signature_ed25519,omitempty"`
	KeyID            string            `json:"key_id,omitempty"`
}

// IntelAdvisoryLink binds a vulnerability advisory to a specific PURL and fixed version.
type IntelAdvisoryLink struct {
	PURL             string `json:"purl"`
	Ecosystem        string `json:"ecosystem,omitempty"`
	PackageName      string `json:"package_name,omitempty"`
	InstalledVersion string `json:"installed_version,omitempty"`
	FixedVersion     string `json:"fixed_version,omitempty"`
}

// IntelAdvisoryRecord serializes one cached vulnerability advisory plus its PURL links.
type IntelAdvisoryRecord struct {
	ID             string              `json:"id"`
	Aliases        []string            `json:"aliases,omitempty"`
	Severity       string              `json:"severity"`
	CVSSScore      float64             `json:"cvss_score"`
	Summary        string              `json:"summary"`
	Details        string              `json:"details,omitempty"`
	References     []string            `json:"references,omitempty"`
	PublishedAt    string              `json:"published_at,omitempty"`
	Source         string              `json:"source"`
	IsKEV          bool                `json:"is_kev,omitempty"`
	EPSSScore      float64             `json:"epss_score,omitempty"`
	EPSSPercentile float64             `json:"epss_percentile,omitempty"`
	Links          []IntelAdvisoryLink `json:"links,omitempty"`
}

// IntelEPSSRecord stores one FIRST.org EPSS probability entry inside an offline intel bundle.
type IntelEPSSRecord struct {
	Score      float64 `json:"score"`
	Percentile float64 `json:"percentile"`
}

// IntelBundlePayload holds all offline vulnerability, KEV, EPSS, and EOL intelligence datasets.
type IntelBundlePayload struct {
	Advisories []IntelAdvisoryRecord      `json:"advisories"`
	KEVs       []string                   `json:"kevs"`
	EPSS       map[string]IntelEPSSRecord `json:"epss"`
	EOL        []EOLProductExport         `json:"eol"`
}

// IntelBundle is the complete signed/integrity-verified offline intelligence bundle.
type IntelBundle struct {
	Manifest IntelBundleManifest `json:"manifest"`
	Payload  IntelBundlePayload  `json:"payload"`
}

// intelBundleEnvelope preserves raw canonical JSON payload bytes so SHA-256 & Ed25519 verification
// is deterministic and immune to JSON map-key reordering.
type intelBundleEnvelope struct {
	Manifest IntelBundleManifest `json:"manifest"`
	Payload  json.RawMessage     `json:"payload"`
}

// IntelBundleImportRecord represents one persisted audit entry in intel_bundle_imports.
type IntelBundleImportRecord struct {
	ID                int64             `json:"id"`
	ImportedAt        string            `json:"imported_at"`
	CreatedAt         string            `json:"created_at"`
	SourceVersion     string            `json:"source_version"`
	PayloadSHA256     string            `json:"payload_sha256"`
	SignatureVerified bool              `json:"signature_verified"`
	Counts            IntelBundleCounts `json:"counts"`
	Actor             string            `json:"actor"`
}

// IntelBundleStatusResponse powers GET /api/v1/admin/intel-bundle/status.
type IntelBundleStatusResponse struct {
	OfflineMode          bool                      `json:"offline_mode"`
	VerifyKeyConfigured  bool                      `json:"verify_key_configured"`
	SigningKeyConfigured bool                      `json:"signing_key_configured"`
	LatestImport         *IntelBundleImportRecord  `json:"latest_import,omitempty"`
	ImportHistory        []IntelBundleImportRecord `json:"import_history"`
	IntelCounts          IntelBundleCounts         `json:"intel_counts"`
}

// GenerateIntelKeypair generates an Ed25519 signing/verification keypair inside dir:
//   - karon-intel-signing.key (0600)
//   - karon-intel-verify.pub  (0644)
func GenerateIntelKeypair(dir string) (privPath, pubPath, keyID string, err error) {
	cleanDir := strings.TrimSpace(dir)
	if cleanDir == "" {
		cleanDir = "."
	}
	if err := os.MkdirAll(cleanDir, 0o750); err != nil {
		return "", "", "", fmt.Errorf("create keypair directory: %w", err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", "", fmt.Errorf("generate ed25519 keypair: %w", err)
	}
	keyID = computeIntelKeyID(pub)

	privPEM := pem.EncodeToMemory(&pem.Block{
		Type:  pemTypeIntelPrivKey,
		Bytes: priv.Seed(),
	})
	pubPEM := pem.EncodeToMemory(&pem.Block{
		Type:  pemTypeIntelPubKey,
		Bytes: pub,
	})

	privPath = filepath.Join(cleanDir, "karon-intel-signing.key")
	pubPath = filepath.Join(cleanDir, "karon-intel-verify.pub")

	if err := os.WriteFile(privPath, privPEM, 0o600); err != nil {
		return "", "", "", fmt.Errorf("write signing private key: %w", err)
	}
	if err := os.WriteFile(pubPath, pubPEM, 0o644); err != nil {
		return "", "", "", fmt.Errorf("write verification public key: %w", err)
	}
	return privPath, pubPath, keyID, nil
}

func computeIntelKeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

func loadIntelPrivateKey(path string) (ed25519.PrivateKey, string, error) {
	data, err := os.ReadFile(strings.TrimSpace(path))
	if err != nil {
		return nil, "", fmt.Errorf("read intel signing key %q: %w", path, err)
	}
	raw := decodeKeyBytes(data)
	switch len(raw) {
	case ed25519.SeedSize:
		priv := ed25519.NewKeyFromSeed(raw)
		pub := priv.Public().(ed25519.PublicKey)
		return priv, computeIntelKeyID(pub), nil
	case ed25519.PrivateKeySize:
		priv := ed25519.PrivateKey(raw)
		pub := priv.Public().(ed25519.PublicKey)
		return priv, computeIntelKeyID(pub), nil
	default:
		return nil, "", fmt.Errorf("invalid ed25519 private key length %d in %q", len(raw), path)
	}
}

func loadIntelPublicKey(path string) (ed25519.PublicKey, string, error) {
	data, err := os.ReadFile(strings.TrimSpace(path))
	if err != nil {
		return nil, "", fmt.Errorf("read intel verify pubkey %q: %w", path, err)
	}
	raw := decodeKeyBytes(data)
	if len(raw) != ed25519.PublicKeySize {
		return nil, "", fmt.Errorf("invalid ed25519 public key length %d in %q", len(raw), path)
	}
	pub := ed25519.PublicKey(raw)
	return pub, computeIntelKeyID(pub), nil
}

func decodeKeyBytes(data []byte) []byte {
	if block, _ := pem.Decode(data); block != nil && len(block.Bytes) > 0 {
		return block.Bytes
	}
	trimmed := strings.TrimSpace(string(data))
	if raw, err := hex.DecodeString(trimmed); err == nil && len(raw) >= ed25519.PublicKeySize {
		return raw
	}
	if raw, err := base64.StdEncoding.DecodeString(trimmed); err == nil && len(raw) >= ed25519.PublicKeySize {
		return raw
	}
	return data
}

// ExportIntelBundle serializes cached OSV advisories, CISA KEV catalog, FIRST.org EPSS scores,
// and endoflife.date product lifecycles into a gzipped JSON bundle, optionally signed with Ed25519.
func ExportIntelBundle(ctx context.Context, store *Store, signingPrivKeyPath string) ([]byte, *IntelBundleManifest, error) {
	if store == nil {
		return nil, nil, fmt.Errorf("store is required")
	}

	// 1. Export vulnerabilities + component_vulnerabilities links
	linksByVuln := map[string][]IntelAdvisoryLink{}
	if lRows, err := store.query(ctx, `
		SELECT vuln_id, purl, ecosystem, package_name, installed_version, fixed_version
		FROM component_vulnerabilities
		ORDER BY vuln_id ASC, purl ASC
	`); err == nil {
		for lRows.Next() {
			var vid string
			var lnk IntelAdvisoryLink
			if lRows.Scan(&vid, &lnk.PURL, &lnk.Ecosystem, &lnk.PackageName, &lnk.InstalledVersion, &lnk.FixedVersion) == nil {
				linksByVuln[vid] = append(linksByVuln[vid], lnk)
			}
		}
		lRows.Close()
	}

	advisories := []IntelAdvisoryRecord{}
	epssMap := map[string]IntelEPSSRecord{}
	if vRows, err := store.query(ctx, `
		SELECT id, aliases_json, severity, cvss_score, summary, details, references_json,
		       published_at, source, is_kev, epss_score, epss_percentile
		FROM vulnerabilities
		ORDER BY id ASC
	`); err == nil {
		for vRows.Next() {
			var rec IntelAdvisoryRecord
			var aliasesRaw, refsRaw string
			var isKEVInt int
			if vRows.Scan(&rec.ID, &aliasesRaw, &rec.Severity, &rec.CVSSScore, &rec.Summary, &rec.Details,
				&refsRaw, &rec.PublishedAt, &rec.Source, &isKEVInt, &rec.EPSSScore, &rec.EPSSPercentile) != nil {
				continue
			}
			_ = json.Unmarshal([]byte(aliasesRaw), &rec.Aliases)
			_ = json.Unmarshal([]byte(refsRaw), &rec.References)
			rec.IsKEV = isKEVInt != 0
			rec.Links = linksByVuln[rec.ID]
			advisories = append(advisories, rec)
			if rec.EPSSScore > 0 {
				epssMap[strings.ToUpper(rec.ID)] = IntelEPSSRecord{Score: rec.EPSSScore, Percentile: rec.EPSSPercentile}
			}
		}
		vRows.Close()
	}

	// 2. Export KEV catalog
	kevs := []string{}
	if store.KEV() != nil {
		kevs = store.KEV().ExportKEVList()
	}

	// 3. Merge EPSS baselines
	if store.EPSS() != nil {
		for id, sc := range store.EPSS().ExportBaselines() {
			if _, exists := epssMap[id]; !exists {
				epssMap[id] = IntelEPSSRecord{Score: sc.Score, Percentile: sc.Percentile}
			}
		}
	}

	// 4. Export EOL catalog
	eolProducts := ExportEOLCatalog()

	payload := IntelBundlePayload{
		Advisories: advisories,
		KEVs:       kevs,
		EPSS:       epssMap,
		EOL:        eolProducts,
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal intel payload: %w", err)
	}
	sum := sha256.Sum256(payloadBytes)
	payloadSHA := hex.EncodeToString(sum[:])

	manifest := IntelBundleManifest{
		SchemaVersion: intelBundleSchemaVersion,
		CreatedAt:     time.Now().UTC().Format(time.RFC3339),
		SourceVersion: version.Normalized(),
		Counts: IntelBundleCounts{
			OSVAdvisories: len(advisories),
			KEVEntries:    len(kevs),
			EPSSScores:    len(epssMap),
			EOLProducts:   len(eolProducts),
		},
		PayloadSHA256: payloadSHA,
	}

	if strings.TrimSpace(signingPrivKeyPath) != "" {
		priv, keyID, err := loadIntelPrivateKey(signingPrivKeyPath)
		if err != nil {
			return nil, nil, err
		}
		sig := ed25519.Sign(priv, payloadBytes)
		manifest.SignatureEd25519 = hex.EncodeToString(sig)
		manifest.KeyID = keyID
	}

	env := intelBundleEnvelope{
		Manifest: manifest,
		Payload:  json.RawMessage(payloadBytes),
	}
	envBytes, err := json.Marshal(env)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal intel envelope: %w", err)
	}

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(envBytes); err != nil {
		_ = gz.Close()
		return nil, nil, fmt.Errorf("gzip intel bundle: %w", err)
	}
	if err := gz.Close(); err != nil {
		return nil, nil, fmt.Errorf("close gzip intel bundle: %w", err)
	}
	return buf.Bytes(), &manifest, nil
}

// ImportIntelBundle validates SHA-256 integrity and optional Ed25519 signature (failing closed when
// verifyPubKeyPath is configured), hydrates OSV advisories, CISA KEV, EPSS, and EOL lifecycles,
// and persists an audit row into intel_bundle_imports.
func ImportIntelBundle(ctx context.Context, store *Store, rawGzipOrJSON []byte, verifyPubKeyPath, actor string) (*IntelBundleImportRecord, error) {
	if store == nil {
		return nil, fmt.Errorf("store is required")
	}
	if len(rawGzipOrJSON) == 0 {
		return nil, fmt.Errorf("intel bundle payload is empty")
	}

	jsonBytes, err := decodeIntelBundleBytes(rawGzipOrJSON)
	if err != nil {
		return nil, err
	}
	env, gotSHA, err := parseAndVerifyIntelEnvelope(jsonBytes)
	if err != nil {
		return nil, err
	}
	sigVerified, err := verifyIntelBundleSignature(env.Payload, env.Manifest.SignatureEd25519, verifyPubKeyPath)
	if err != nil {
		return nil, err
	}

	var payload IntelBundlePayload
	if err := json.Unmarshal(env.Payload, &payload); err != nil {
		return nil, fmt.Errorf("decode intel bundle payload: %w", err)
	}

	counts, err := hydrateIntelBundlePayload(ctx, store, &payload)
	if err != nil {
		return nil, err
	}
	return recordIntelBundleImportAudit(ctx, store, env.Manifest, gotSHA, sigVerified, counts, actor)
}

func decodeIntelBundleBytes(raw []byte) ([]byte, error) {
	if len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
		gz, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, fmt.Errorf("invalid gzip intel bundle: %w", err)
		}
		decompressed, rerr := io.ReadAll(&io.LimitedReader{R: gz, N: maxDecompressedPayloadBytes + 1})
		_ = gz.Close()
		if rerr != nil {
			return nil, fmt.Errorf("decompress intel bundle: %w", rerr)
		}
		if int64(len(decompressed)) > maxDecompressedPayloadBytes {
			return nil, fmt.Errorf("decompressed intel bundle exceeds %d byte limit", maxDecompressedPayloadBytes)
		}
		return decompressed, nil
	}
	if int64(len(raw)) > maxDecompressedPayloadBytes {
		return nil, fmt.Errorf("intel bundle exceeds %d byte limit", maxDecompressedPayloadBytes)
	}
	return raw, nil
}

func parseAndVerifyIntelEnvelope(jsonBytes []byte) (*intelBundleEnvelope, string, error) {
	var env intelBundleEnvelope
	if err := json.Unmarshal(jsonBytes, &env); err != nil {
		return nil, "", fmt.Errorf("parse intel bundle JSON: %w", err)
	}
	if len(env.Payload) == 0 {
		return nil, "", fmt.Errorf("intel bundle missing payload")
	}
	wantSHA := strings.ToLower(strings.TrimSpace(env.Manifest.PayloadSHA256))
	if wantSHA == "" {
		return nil, "", fmt.Errorf("intel bundle manifest missing payload_sha256")
	}
	sum := sha256.Sum256(env.Payload)
	gotSHA := hex.EncodeToString(sum[:])
	if gotSHA != wantSHA {
		return nil, "", fmt.Errorf("intel bundle payload_sha256 mismatch (got %s, manifest %s)", gotSHA, wantSHA)
	}
	return &env, gotSHA, nil
}

func verifyIntelBundleSignature(payload []byte, rawSig, verifyPubKeyPath string) (bool, error) {
	if strings.TrimSpace(verifyPubKeyPath) == "" {
		return false, nil
	}
	pub, _, err := loadIntelPublicKey(verifyPubKeyPath)
	if err != nil {
		return false, err
	}
	sigRaw := strings.TrimSpace(rawSig)
	if sigRaw == "" {
		return false, fmt.Errorf("intel bundle signature required by verify key, but manifest signature_ed25519 is empty")
	}
	sigBytes, err := decodeEd25519Signature(sigRaw)
	if err != nil {
		return false, err
	}
	if len(sigBytes) != ed25519.SignatureSize || !ed25519.Verify(pub, payload, sigBytes) {
		return false, fmt.Errorf("intel bundle ed25519 signature verification failed")
	}
	return true, nil
}

func decodeEd25519Signature(sigRaw string) ([]byte, error) {
	if sigBytes, err := hex.DecodeString(sigRaw); err == nil {
		return sigBytes, nil
	}
	b64, berr := base64.StdEncoding.DecodeString(sigRaw)
	if berr != nil {
		return nil, fmt.Errorf("invalid ed25519 signature encoding: %w", berr)
	}
	return b64, nil
}

func hydrateIntelBundlePayload(ctx context.Context, store *Store, payload *IntelBundlePayload) (IntelBundleCounts, error) {
	kevCount := 0
	if store.KEV() != nil && len(payload.KEVs) > 0 {
		kevCount = store.KEV().ImportKEVList(payload.KEVs)
	}

	epssScores := make(map[string]EPSSScore, len(payload.EPSS))
	for id, rec := range payload.EPSS {
		epssScores[strings.ToUpper(strings.TrimSpace(id))] = EPSSScore{Score: rec.Score, Percentile: rec.Percentile}
	}
	epssCount := 0
	if store.EPSS() != nil && len(epssScores) > 0 {
		epssCount = store.EPSS().ImportBaselines(epssScores)
	}

	advCount, err := importIntelAdvisories(ctx, store, payload.Advisories)
	if err != nil {
		return IntelBundleCounts{}, err
	}
	if store.KEV() != nil {
		_ = store.RefreshKEVFlags(ctx)
	}
	if len(epssScores) > 0 {
		_ = store.UpdateEPSSScores(ctx, epssScores)
	}

	return IntelBundleCounts{
		OSVAdvisories: advCount,
		KEVEntries:    kevCount,
		EPSSScores:    epssCount,
		EOLProducts:   ImportEOLCatalog(payload.EOL),
	}, nil
}

func importIntelAdvisories(ctx context.Context, store *Store, advisories []IntelAdvisoryRecord) (int, error) {
	advCount := 0
	for _, adv := range advisories {
		if strings.TrimSpace(adv.ID) == "" {
			continue
		}
		if len(adv.Links) == 0 {
			if err := store.UpsertVulnerabilityOnly(ctx, adv); err != nil {
				return 0, fmt.Errorf("import advisory %s: %w", adv.ID, err)
			}
			advCount++
			continue
		}
		for _, lnk := range adv.Links {
			rec := model.VulnerabilityRecord{
				ID: adv.ID, Aliases: adv.Aliases, Severity: adv.Severity, CVSSScore: adv.CVSSScore,
				Summary: adv.Summary, Details: adv.Details,
				FixedVersion: lnk.FixedVersion, Ecosystem: lnk.Ecosystem, PackageName: lnk.PackageName,
				InstalledVersion: lnk.InstalledVersion, PURL: lnk.PURL,
				Source: firstNonEmpty(adv.Source, "intel-bundle"), IsKEV: adv.IsKEV,
				EPSSScore: adv.EPSSScore, EPSSPercentile: adv.EPSSPercentile,
				References: adv.References, PublishedAt: adv.PublishedAt,
			}
			if err := store.UpsertVulnerability(ctx, rec); err != nil {
				return 0, fmt.Errorf("import advisory %s (%s): %w", adv.ID, lnk.PURL, err)
			}
		}
		advCount++
	}
	return advCount, nil
}

func recordIntelBundleImportAudit(ctx context.Context, store *Store, manifest IntelBundleManifest, gotSHA string, sigVerified bool, counts IntelBundleCounts, actor string) (*IntelBundleImportRecord, error) {
	countsJSON, _ := json.Marshal(counts)
	nowStr := time.Now().UTC().Format(time.RFC3339)
	sigInt := 0
	if sigVerified {
		sigInt = 1
	}
	effActor := firstNonEmpty(actor, "cli")
	tenantID := TenantFromContext(ctx)
	res, err := store.exec(ctx, `
		INSERT INTO intel_bundle_imports (tenant_id, imported_at, created_at, source_version, payload_sha256, signature_verified, counts_json, actor)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, tenantID, nowStr, manifest.CreatedAt, manifest.SourceVersion, gotSHA, sigInt, string(countsJSON), effActor)
	if err != nil {
		return nil, fmt.Errorf("record intel_bundle_imports audit row: %w", err)
	}
	var rowID int64
	if res != nil {
		rowID, _ = res.LastInsertId()
	}
	return &IntelBundleImportRecord{
		ID: rowID, ImportedAt: nowStr, CreatedAt: manifest.CreatedAt, SourceVersion: manifest.SourceVersion,
		PayloadSHA256: gotSHA, SignatureVerified: sigVerified, Counts: counts, Actor: effActor,
	}, nil
}

// UpsertVulnerabilityOnly stores an advisory row without requiring a component_vulnerabilities PURL link.
func (s *Store) UpsertVulnerabilityOnly(ctx context.Context, adv IntelAdvisoryRecord) error {
	aliasesJSON, _ := json.Marshal(adv.Aliases)
	refsJSON, _ := json.Marshal(adv.References)
	nowStr := time.Now().UTC().Format(time.RFC3339)
	isKEVInt := 0
	if adv.IsKEV || s.kev.IsKEV(adv.ID, adv.Aliases) {
		isKEVInt = 1
	}
	epssScore, epssPct := adv.EPSSScore, adv.EPSSPercentile
	if epssScore == 0 {
		if base, ok := s.epss.Baseline(adv.ID); ok {
			epssScore, epssPct = base.Score, base.Percentile
		}
	}
	_, err := s.exec(ctx, `
		INSERT INTO vulnerabilities (id, aliases_json, severity, cvss_score, summary, details, references_json, published_at, source, is_kev, epss_score, epss_percentile, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			aliases_json=excluded.aliases_json, severity=excluded.severity, cvss_score=excluded.cvss_score,
			summary=excluded.summary, details=excluded.details, references_json=excluded.references_json,
			published_at=excluded.published_at, source=excluded.source,
			is_kev=CASE WHEN excluded.is_kev > vulnerabilities.is_kev THEN excluded.is_kev ELSE vulnerabilities.is_kev END,
			epss_score=CASE WHEN excluded.epss_score > 0 THEN excluded.epss_score ELSE vulnerabilities.epss_score END,
			epss_percentile=CASE WHEN excluded.epss_percentile > 0 THEN excluded.epss_percentile ELSE vulnerabilities.epss_percentile END,
			updated_at=excluded.updated_at
	`, adv.ID, string(aliasesJSON), adv.Severity, adv.CVSSScore, adv.Summary, adv.Details, string(refsJSON),
		adv.PublishedAt, firstNonEmpty(adv.Source, "intel-bundle"), isKEVInt, epssScore, epssPct, nowStr)
	if err == nil {
		s.MarkAllRollupsDirty(ctx)
	}
	return err
}

// CountMatchedCachedVulns counts how many vulnerability links exist in the local DB for comps (used in --offline mode).
func (s *Store) CountMatchedCachedVulns(ctx context.Context, comps []DistinctQueryComponent) (int, error) {
	if len(comps) == 0 {
		return 0, nil
	}
	purls := make([]string, 0, len(comps))
	seen := map[string]bool{}
	for _, c := range comps {
		if c.PURL != "" && !seen[c.PURL] {
			seen[c.PURL] = true
			purls = append(purls, c.PURL)
		}
	}
	if len(purls) == 0 {
		return 0, nil
	}
	total := 0
	const chunkSize = 200
	for start := 0; start < len(purls); start += chunkSize {
		end := start + chunkSize
		if end > len(purls) {
			end = len(purls)
		}
		batch := purls[start:end]
		ph := strings.TrimRight(strings.Repeat("?,", len(batch)), ",")
		args := make([]any, len(batch))
		for i, p := range batch {
			args[i] = p
		}
		var cnt int
		if err := s.queryRow(ctx, `SELECT COUNT(*) FROM component_vulnerabilities WHERE purl IN (`+ph+`)`, args...).Scan(&cnt); err == nil {
			total += cnt
		}
	}
	return total, nil
}

// GetIntelBundleStatus returns air-gap/offline status, import audit history, and live local intel counts.
func (s *Store) GetIntelBundleStatus(ctx context.Context, offlineMode, verifyKeyConfigured, signingKeyConfigured bool) (*IntelBundleStatusResponse, error) {
	resp := &IntelBundleStatusResponse{
		OfflineMode:          offlineMode,
		VerifyKeyConfigured:  verifyKeyConfigured,
		SigningKeyConfigured: signingKeyConfigured,
		ImportHistory:        []IntelBundleImportRecord{},
	}

	_ = s.queryRow(ctx, `SELECT COUNT(*) FROM vulnerabilities`).Scan(&resp.IntelCounts.OSVAdvisories)
	if s.KEV() != nil {
		resp.IntelCounts.KEVEntries = len(s.KEV().ExportKEVList())
	}
	if s.EPSS() != nil {
		resp.IntelCounts.EPSSScores = len(s.EPSS().ExportBaselines())
	}
	resp.IntelCounts.EOLProducts = len(ExportEOLCatalog())

	tenantID := TenantFromContext(ctx)
	rows, err := s.query(ctx, `
		SELECT id, imported_at, created_at, source_version, payload_sha256, signature_verified, counts_json, actor
		FROM intel_bundle_imports
		WHERE tenant_id = ?
		ORDER BY imported_at DESC, id DESC
		LIMIT 25
	`, tenantID)
	if err != nil {
		return resp, err
	}
	defer rows.Close()
	for rows.Next() {
		var rec IntelBundleImportRecord
		var sigInt int
		var countsRaw string
		if rows.Scan(&rec.ID, &rec.ImportedAt, &rec.CreatedAt, &rec.SourceVersion, &rec.PayloadSHA256, &sigInt, &countsRaw, &rec.Actor) != nil {
			continue
		}
		rec.SignatureVerified = sigInt != 0
		_ = json.Unmarshal([]byte(countsRaw), &rec.Counts)
		resp.ImportHistory = append(resp.ImportHistory, rec)
	}
	if len(resp.ImportHistory) > 0 {
		latest := resp.ImportHistory[0]
		resp.LatestImport = &latest
	}
	return resp, nil
}

// --- Admin HTTP Handlers for Signed Offline Intel Bundles ---

func (s *Server) handleIntelBundleStatus(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdminRole(w, r, "GET /api/v1/admin/intel-bundle/status"); !ok {
		return
	}
	st, err := s.store.GetIntelBundleStatus(r.Context(), s.offlineMode || s.enricher.OfflineMode(), s.intelVerifyPubKey != "", s.intelSigningKey != "")
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleIntelBundleExport(w http.ResponseWriter, r *http.Request) {
	acc, ok := s.requireAdminRole(w, r, "GET /api/v1/admin/intel-bundle/export")
	if !ok {
		return
	}
	raw, manifest, err := ExportIntelBundle(r.Context(), s.store, s.intelSigningKey)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit.Record(AuditEvent{
		Action:   "intel_bundle.exported",
		Actor:    s.requestActor(r),
		Role:     acc.Role,
		SourceIP: requestSourceIP(r),
		Target:   "karon-intel-bundle.json.gz",
		Status:   "ok",
		Details: map[string]any{
			"payload_sha256": manifest.PayloadSHA256,
			"signed":         manifest.SignatureEd25519 != "",
			"osv_advisories": manifest.Counts.OSVAdvisories,
		},
	})
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", `attachment; filename="karon-intel-bundle.json.gz"`)
	w.Header().Set("X-Karon-Bundle-SHA256", manifest.PayloadSHA256)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (s *Server) handleIntelBundleImport(w http.ResponseWriter, r *http.Request) {
	acc, ok := s.requireAdminRole(w, r, "POST /api/v1/admin/intel-bundle/import")
	if !ok {
		return
	}
	var raw []byte
	var err error
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if strings.HasPrefix(ct, "multipart/form-data") {
		if merr := r.ParseMultipartForm(maxCompressedPayloadBytes); merr != nil {
			writeError(w, http.StatusBadRequest, "invalid multipart upload: "+merr.Error())
			return
		}
		file, _, ferr := r.FormFile("bundle")
		if ferr != nil {
			writeError(w, http.StatusBadRequest, "missing multipart form field 'bundle'")
			return
		}
		defer file.Close()
		raw, err = io.ReadAll(io.LimitReader(file, maxDecompressedPayloadBytes+1))
	} else {
		raw, err = io.ReadAll(io.LimitReader(r.Body, maxDecompressedPayloadBytes+1))
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, "failed to read intel bundle body: "+err.Error())
		return
	}
	if int64(len(raw)) > maxDecompressedPayloadBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "intel bundle exceeds 64 MiB limit")
		return
	}

	actor := s.requestActor(r)
	rec, err := ImportIntelBundle(r.Context(), s.store, raw, s.intelVerifyPubKey, actor)
	if err != nil {
		s.audit.Record(AuditEvent{
			Action:   "intel_bundle.import_rejected",
			Actor:    actor,
			Role:     acc.Role,
			SourceIP: requestSourceIP(r),
			Target:   "POST /api/v1/admin/intel-bundle/import",
			Status:   "denied",
			Details:  map[string]any{"error": err.Error()},
		})
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit.Record(AuditEvent{
		Action:   "intel_bundle.imported",
		Actor:    actor,
		Role:     acc.Role,
		SourceIP: requestSourceIP(r),
		Target:   rec.PayloadSHA256,
		Status:   "ok",
		Details: map[string]any{
			"signature_verified": rec.SignatureVerified,
			"osv_advisories":     rec.Counts.OSVAdvisories,
			"kev_entries":        rec.Counts.KEVEntries,
			"epss_scores":        rec.Counts.EPSSScores,
			"eol_products":       rec.Counts.EOLProducts,
		},
	})
	writeJSON(w, http.StatusOK, rec)
}
