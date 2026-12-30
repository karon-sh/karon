package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"path"
	"strings"

	"github.com/karon-sh/karon/internal/version"
)

const (
	sarifSchemaURL     = "https://json.schemastore.org/sarif-2.1.0.json"
	sarifVersionString = "2.1.0"
)

// SARIFLog models a GitHub Code Scanning compatible SARIF 2.1.0 log document.
type SARIFLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []SARIFRun `json:"runs"`
}

// SARIFRun represents one Karon security scan run inside a SARIF 2.1.0 log.
type SARIFRun struct {
	Tool    SARIFTool     `json:"tool"`
	Results []SARIFResult `json:"results"`
}

// SARIFTool wraps the Karon tool driver metadata and rule catalog.
type SARIFTool struct {
	Driver SARIFToolComponent `json:"driver"`
}

// SARIFToolComponent describes the Karon SARIF driver and all referenced rules.
type SARIFToolComponent struct {
	Name           string                     `json:"name"`
	InformationURI string                     `json:"informationUri"`
	Version        string                     `json:"version"`
	Rules          []SARIFReportingDescriptor `json:"rules"`
}

// SARIFReportingDescriptor defines one CVE or runtime-hardening rule in SARIF 2.1.0.
type SARIFReportingDescriptor struct {
	ID               string                `json:"id"`
	Name             string                `json:"name,omitempty"`
	ShortDescription *SARIFMultiformatText `json:"shortDescription,omitempty"`
	FullDescription  *SARIFMultiformatText `json:"fullDescription,omitempty"`
	Help             *SARIFMultiformatText `json:"help,omitempty"`
	HelpURI          string                `json:"helpUri,omitempty"`
	DefaultConfig    *SARIFRuleConfig      `json:"defaultConfiguration,omitempty"`
	Properties       map[string]any        `json:"properties,omitempty"`
}

// SARIFRuleConfig stores the default severity level for a SARIF rule.
type SARIFRuleConfig struct {
	Level string `json:"level"`
}

// SARIFMultiformatText carries plain text and optional Markdown advice for SARIF rules.
type SARIFMultiformatText struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown,omitempty"`
}

// SARIFResult represents a single finding in a SARIF 2.1.0 run.
type SARIFResult struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             SARIFMessage      `json:"message"`
	Locations           []SARIFLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

// SARIFMessage holds the human-readable finding summary.
type SARIFMessage struct {
	Text string `json:"text"`
}

// SARIFLocation locates a finding at a served directory or dependency manifest path.
type SARIFLocation struct {
	PhysicalLocation SARIFPhysicalLocation `json:"physicalLocation"`
}

// SARIFPhysicalLocation pairs an artifact URI with a starting line anchor.
type SARIFPhysicalLocation struct {
	ArtifactLocation SARIFArtifactLocation `json:"artifactLocation"`
	Region           *SARIFRegion          `json:"region,omitempty"`
}

// SARIFArtifactLocation holds the sanitized relative path URI.
type SARIFArtifactLocation struct {
	URI string `json:"uri"`
}

// SARIFRegion provides a 1-based line anchor required by GitHub Code Scanning.
type SARIFRegion struct {
	StartLine int `json:"startLine"`
}

type sarifBuilder struct {
	rules     []SARIFReportingDescriptor
	ruleIndex map[string]int
	results   []SARIFResult
	seenFP    map[string]bool
}

func newSARIFBuilder() *sarifBuilder {
	return &sarifBuilder{
		rules:     []SARIFReportingDescriptor{},
		ruleIndex: map[string]int{},
		results:   []SARIFResult{},
		seenFP:    map[string]bool{},
	}
}

func (b *sarifBuilder) ensureRule(rule SARIFReportingDescriptor) int {
	if idx, ok := b.ruleIndex[rule.ID]; ok {
		return idx
	}
	idx := len(b.rules)
	b.ruleIndex[rule.ID] = idx
	b.rules = append(b.rules, rule)
	return idx
}

func (b *sarifBuilder) addResult(fp string, res SARIFResult) {
	if b.seenFP[fp] {
		return
	}
	b.seenFP[fp] = true
	b.results = append(b.results, res)
}

// BuildSARIFReport builds an RBAC-scoped, secret-sanitized SARIF 2.1.0 report covering
// live runtime vulnerabilities and passive hardening posture findings.
func (s *Store) BuildSARIFReport(ctx context.Context, acc AccessContext, appIDFilter string) (*SARIFLog, error) {
	b := newSARIFBuilder()

	vulns, err := s.ListVulnerabilities(ctx, "", "", appIDFilter)
	if err != nil {
		return nil, err
	}
	appendVulnsToSARIF(b, vulns, acc, appIDFilter)

	posture, err := s.GetPostureSummary(ctx, "", appIDFilter)
	if err != nil {
		return nil, err
	}
	if posture != nil {
		appendPostureToSARIF(b, posture.Findings, acc, appIDFilter)
	}

	return &SARIFLog{
		Schema:  sarifSchemaURL,
		Version: sarifVersionString,
		Runs: []SARIFRun{
			{
				Tool: SARIFTool{
					Driver: SARIFToolComponent{
						Name:           "Karon",
						InformationURI: "https://karon.sh",
						Version:        version.Normalized(),
						Rules:          b.rules,
					},
				},
				Results: b.results,
			},
		},
	}, nil
}

func appendVulnsToSARIF(b *sarifBuilder, vulns []VulnerabilitySummary, acc AccessContext, appIDFilter string) {
	for _, v := range vulns {
		if v.IsSuppressed {
			continue
		}
		for _, br := range v.BlastRadius {
			if appIDFilter != "" && br.AppID != appIDFilter {
				continue
			}
			if !acc.CanAccessTeam(br.Team) {
				continue
			}
			if (VEXStatement{Status: br.VEXStatus}).IsSuppressing() {
				continue
			}
			appendSingleVulnToSARIF(b, v, br)
		}
	}
}

func appendSingleVulnToSARIF(b *sarifBuilder, v VulnerabilitySummary, br VulnImpactTarget) {
	ruleID := sanitizeBotText(firstNonEmpty(strings.TrimSpace(v.ID), "KARON-VULN"))
	level := sarifLevelForVuln(v.Severity, v.IsKEV, br.LoadedInMemory)
	helpURI := sarifVulnHelpURI(v)
	ruleIdx := b.ensureRule(buildVulnSARIFRule(ruleID, level, helpURI, v, br))

	uri := sarifArtifactURI(br.SourceDir, br.Ecosystem, br.AppID, "runtime-dependencies")
	fp := sarifFingerprint("vuln", ruleID, br.AppID, br.PURL, uri)

	statusTag := "Installed on disk"
	if br.LoadedInMemory {
		statusTag = "CONFIRMED LOADED in live process memory"
	}
	kevTag := ""
	if v.IsKEV {
		kevTag = " [CISA KEV]"
	}
	fixHint := "Review upstream advisory for patched release."
	if strings.TrimSpace(br.FixedVersion) != "" {
		fixHint = fmt.Sprintf("Upgrade %s from %s to %s.", br.PackageName, br.InstalledVersion, br.FixedVersion)
	}
	msg := sanitizeBotText(fmt.Sprintf(
		"%s%s (%s) in %s %s on app %s (%s): %s. %s",
		ruleID, kevTag, strings.ToUpper(v.Severity), br.PackageName, br.InstalledVersion,
		br.AppName, statusTag, firstNonEmpty(v.Summary, "Known vulnerability detected in runtime inventory"), fixHint,
	))

	b.addResult(fp, SARIFResult{
		RuleID:    ruleID,
		RuleIndex: ruleIdx,
		Level:     level,
		Message:   SARIFMessage{Text: msg},
		Locations: []SARIFLocation{
			{
				PhysicalLocation: SARIFPhysicalLocation{
					ArtifactLocation: SARIFArtifactLocation{URI: uri},
					Region:           &SARIFRegion{StartLine: 1},
				},
			},
		},
		PartialFingerprints: map[string]string{
			"primaryLocationLineHash": fp,
		},
		Properties: map[string]any{
			"karon_loaded_in_memory": br.LoadedInMemory,
			"cisa_kev":               v.IsKEV,
			"epss_score":             v.EPSSScore,
			"app_id":                 sanitizeBotText(br.AppID),
			"team":                   sanitizeBotText(br.Team),
			"fixed_version":          sanitizeBotText(br.FixedVersion),
			"purl":                   sanitizeBotText(br.PURL),
			"severity":               strings.ToUpper(v.Severity),
			"cvss_score":             v.CVSSScore,
			"exposure":               sanitizeBotText(br.Exposure),
		},
	})
}

func buildVulnSARIFRule(ruleID, level, helpURI string, v VulnerabilitySummary, br VulnImpactTarget) SARIFReportingDescriptor {
	shortDesc := sanitizeBotText(firstNonEmpty(v.Summary, fmt.Sprintf("Runtime vulnerability %s", ruleID)))
	fullDesc := sanitizeBotText(firstNonEmpty(v.Details, shortDesc))
	fixLine := "Check the vendor security advisory for a patched release."
	if strings.TrimSpace(br.FixedVersion) != "" {
		fixLine = fmt.Sprintf("Upgrade `%s` from `%s` to `%s` or later.", sanitizeBotText(br.PackageName), sanitizeBotText(br.InstalledVersion), sanitizeBotText(br.FixedVersion))
	}
	md := sanitizeBotText(fmt.Sprintf(
		"### %s (%s)\n\n%s\n\n**Upgrade Advice:** %s\n\n- **CISA KEV:** %v\n- **EPSS Score:** %.4f\n- **Confirmed Loaded in Memory:** %v\n- **Package PURL:** `%s`\n",
		ruleID, strings.ToUpper(v.Severity), shortDesc, fixLine, v.IsKEV, v.EPSSScore, br.LoadedInMemory, br.PURL,
	))
	tags := []string{"security", "karon-runtime"}
	if v.IsKEV {
		tags = append(tags, "cisa-kev")
	}
	if br.LoadedInMemory {
		tags = append(tags, "confirmed-loaded")
	}
	return SARIFReportingDescriptor{
		ID:               ruleID,
		Name:             ruleID,
		ShortDescription: &SARIFMultiformatText{Text: shortDesc},
		FullDescription:  &SARIFMultiformatText{Text: fullDesc},
		Help:             &SARIFMultiformatText{Text: sanitizeBotText(fixLine), Markdown: md},
		HelpURI:          helpURI,
		DefaultConfig:    &SARIFRuleConfig{Level: level},
		Properties: map[string]any{
			"security-severity": sarifSecuritySeverity(v.Severity, v.CVSSScore),
			"tags":              tags,
		},
	}
}

func appendPostureToSARIF(b *sarifBuilder, findings []SecurityFindingView, acc AccessContext, appIDFilter string) {
	for _, f := range findings {
		if appIDFilter != "" && f.AppID != appIDFilter {
			continue
		}
		if !acc.CanAccessTeam(f.Team) {
			continue
		}
		appendSinglePostureToSARIF(b, f)
	}
}

func appendSinglePostureToSARIF(b *sarifBuilder, f SecurityFindingView) {
	ruleID := sanitizeBotText(firstNonEmpty(strings.TrimSpace(f.CheckID), "karon-posture"))
	level := sarifLevelForPosture(f.Severity)
	ruleIdx := b.ensureRule(buildPostureSARIFRule(ruleID, level, f))

	uri := sarifArtifactURI(f.ServedDir, "", f.AppID, "runtime-posture")
	fp := sarifFingerprint("posture", ruleID, f.AppID, f.ProcessName, uri)
	msg := sanitizeBotText(fmt.Sprintf(
		"[%s] %s on %s (%s): %s",
		strings.ToUpper(f.Severity), firstNonEmpty(f.Title, ruleID), f.AppName,
		firstNonEmpty(f.ProcessName, "runtime"), firstNonEmpty(f.Detail, "Runtime hardening issue detected"),
	))

	b.addResult(fp, SARIFResult{
		RuleID:    ruleID,
		RuleIndex: ruleIdx,
		Level:     level,
		Message:   SARIFMessage{Text: msg},
		Locations: []SARIFLocation{
			{
				PhysicalLocation: SARIFPhysicalLocation{
					ArtifactLocation: SARIFArtifactLocation{URI: uri},
					Region:           &SARIFRegion{StartLine: 1},
				},
			},
		},
		PartialFingerprints: map[string]string{
			"primaryLocationLineHash": fp,
		},
		Properties: map[string]any{
			"category":     "runtime-hardening",
			"check_id":     ruleID,
			"severity":     strings.ToUpper(f.Severity),
			"app_id":       sanitizeBotText(f.AppID),
			"team":         sanitizeBotText(f.Team),
			"process_name": sanitizeBotText(f.ProcessName),
			"platform":     sanitizeBotText(f.Platform),
		},
	})
}

func buildPostureSARIFRule(ruleID, level string, f SecurityFindingView) SARIFReportingDescriptor {
	title := sanitizeBotText(firstNonEmpty(f.Title, ruleID))
	detail := sanitizeBotText(firstNonEmpty(f.Detail, title))
	rem := sanitizeBotText(firstNonEmpty(f.Remediation, "Harden the runtime configuration according to Karon posture policy."))
	md := fmt.Sprintf("### %s (%s)\n\n%s\n\n**Remediation:** %s\n", title, strings.ToUpper(f.Severity), detail, rem)
	return SARIFReportingDescriptor{
		ID:               ruleID,
		Name:             ruleID,
		ShortDescription: &SARIFMultiformatText{Text: title},
		FullDescription:  &SARIFMultiformatText{Text: detail},
		Help:             &SARIFMultiformatText{Text: rem, Markdown: md},
		HelpURI:          "https://karon.sh",
		DefaultConfig:    &SARIFRuleConfig{Level: level},
		Properties: map[string]any{
			"security-severity": sarifSecuritySeverity(f.Severity, 0),
			"tags":              []string{"security", "runtime-hardening", "karon-posture"},
		},
	}
}

func sarifLevelForVuln(severity string, isKEV, loadedInMemory bool) string {
	if loadedInMemory || isKEV || strings.EqualFold(severity, "CRITICAL") {
		return "error"
	}
	if strings.EqualFold(severity, "HIGH") {
		return "warning"
	}
	return "note"
}

func sarifLevelForPosture(severity string) string {
	switch strings.ToUpper(strings.TrimSpace(severity)) {
	case "CRITICAL", "HIGH":
		return "error"
	case "MEDIUM":
		return "warning"
	default:
		return "note"
	}
}

func sarifSecuritySeverity(severity string, cvss float64) string {
	if cvss > 0 {
		return fmt.Sprintf("%.1f", cvss)
	}
	switch strings.ToUpper(strings.TrimSpace(severity)) {
	case "CRITICAL":
		return "9.5"
	case "HIGH":
		return "8.0"
	case "MEDIUM":
		return "5.5"
	case "LOW":
		return "3.0"
	default:
		return "1.0"
	}
}

func sarifVulnHelpURI(v VulnerabilitySummary) string {
	for _, ref := range v.References {
		clean := strings.TrimSpace(ref)
		if strings.HasPrefix(clean, "https://") || strings.HasPrefix(clean, "http://") {
			return sanitizeBotText(clean)
		}
	}
	if strings.HasPrefix(strings.ToUpper(v.ID), "CVE-") {
		return "https://nvd.nist.gov/vuln/detail/" + sanitizeBotText(v.ID)
	}
	return "https://osv.dev/vulnerability/" + sanitizeBotText(v.ID)
}

func sarifArtifactURI(sourceDir, ecosystem, appID, fallbackFile string) string {
	clean := sanitizeBotText(strings.TrimSpace(sourceDir))
	clean = strings.ReplaceAll(clean, `\`, "/")
	clean = strings.TrimLeft(clean, "/")
	clean = path.Clean(clean)
	if clean == "." || clean == "" || clean == "/" || strings.HasPrefix(clean, "..") {
		base := "apps/" + sanitizeDownloadFilename(firstNonEmpty(appID, "unknown"))
		if mf := sarifManifestForEcosystem(ecosystem); mf != "" {
			return base + "/" + mf
		}
		return base + "/" + fallbackFile
	}
	if mf := sarifManifestForEcosystem(ecosystem); mf != "" && !sarifLooksLikeManifestFile(clean) {
		return clean + "/" + mf
	}
	return clean
}

func sarifManifestForEcosystem(ecosystem string) string {
	switch strings.ToLower(strings.TrimSpace(ecosystem)) {
	case "npm":
		return "package.json"
	case "pypi":
		return "requirements.txt"
	case "golang", "go":
		return "go.mod"
	case "maven":
		return "pom.xml"
	case "cargo", "crates.io":
		return "Cargo.toml"
	case "nuget":
		return "packages.lock.json"
	case "rubygems", "gem":
		return "Gemfile.lock"
	case "composer", "packagist":
		return "composer.lock"
	default:
		return ""
	}
}

func sarifLooksLikeManifestFile(p string) bool {
	base := strings.ToLower(path.Base(p))
	for _, ext := range []string{".json", ".toml", ".xml", ".mod", ".lock", ".txt", ".yaml", ".yml", ".csproj", ".config", ".jar", ".war"} {
		if strings.HasSuffix(base, ext) {
			return true
		}
	}
	return false
}

func sarifFingerprint(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		_, _ = h.Write([]byte(p))
		_, _ = h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:32]
}

func writeSARIFResponse(w http.ResponseWriter, r *http.Request, logDoc *SARIFLog) {
	w.Header().Set("Content-Type", "application/sarif+json")
	if r.URL.Query().Get("download") == "1" {
		w.Header().Set("Content-Disposition", `attachment; filename="karon-findings.sarif"`)
	}
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(logDoc)
}

func (s *Server) handleGetSARIF(w http.ResponseWriter, r *http.Request) {
	appID := strings.TrimSpace(r.URL.Query().Get("app_id"))
	acc := s.accessContext(r)
	logDoc, err := s.store.BuildSARIFReport(r.Context(), acc, appID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeSARIFResponse(w, r, logDoc)
}

func (s *Server) handleGetAppSARIF(w http.ResponseWriter, r *http.Request) {
	appID, _, ok := s.loadScopedAppDetail(w, r, "team scope prohibits exporting this application's SARIF report")
	if !ok {
		return
	}
	logDoc, err := s.store.BuildSARIFReport(r.Context(), s.accessContext(r), appID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeSARIFResponse(w, r, logDoc)
}
