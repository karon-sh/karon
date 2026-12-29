package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
)

// RemediationStep represents a single prioritized engineering remediation or modernization action.
type RemediationStep struct {
	Priority string   `json:"priority"` // P0, P1, P2
	Category string   `json:"category"` // cisa-kev, critical-cve, high-cve, runtime-eol, os-eol, shadow-it, legacy-artifact
	Title    string   `json:"title"`
	Impact   string   `json:"impact"`
	Target   string   `json:"target"`
	Action   string   `json:"action"`
	Command  string   `json:"command,omitempty"`
	CVEIDs   []string `json:"cve_ids,omitempty"`
	IsKEV    bool     `json:"is_kev,omitempty"`
}

// RemediationBrief is a grounded modernization & remediation plan synthesized from Karon's live SBOM, EOL, and CVE telemetry.
type RemediationBrief struct {
	AppID            string            `json:"app_id"`
	AppName          string            `json:"app_name"`
	Environment      string            `json:"environment"`
	RiskScore        int               `json:"risk_score"`
	RiskRating       string            `json:"risk_rating"`
	GeneratedBy      string            `json:"generated_by"`
	GeneratedAt      string            `json:"generated_at"`
	ExecutiveSummary string            `json:"executive_summary"`
	AINarrative      string            `json:"ai_narrative,omitempty"`
	Steps            []RemediationStep `json:"steps"`
	MarkdownReport   string            `json:"markdown_report"`
}

// LLMConfig configures optional AI narrative enhancement (Gemini, OpenAI, or air-gapped local Ollama/vLLM).
type LLMConfig struct {
	Provider string // "gemini", "openai", "ollama" (auto-detected if empty)
	APIKey   string
	Endpoint string
	Model    string
}

// RemediationAdvisor generates deterministic grounded remediation briefs and optionally enhances them via an LLM.
type RemediationAdvisor struct {
	cfg        LLMConfig
	httpClient *http.Client
}

func NewRemediationAdvisor(cfg LLMConfig) *RemediationAdvisor {
	cfg.Provider = strings.ToLower(strings.TrimSpace(cfg.Provider))
	cfg.APIKey = strings.TrimSpace(cfg.APIKey)
	cfg.Endpoint = strings.TrimSpace(cfg.Endpoint)
	cfg.Model = strings.TrimSpace(cfg.Model)

	if cfg.Provider == "" {
		if cfg.Endpoint != "" && cfg.APIKey == "" {
			cfg.Provider = "ollama"
		} else if cfg.APIKey != "" && strings.HasPrefix(cfg.APIKey, "AIza") {
			cfg.Provider = "gemini"
		} else if cfg.APIKey != "" {
			cfg.Provider = "openai"
		}
	}
	if cfg.Model == "" {
		switch cfg.Provider {
		case "gemini":
			cfg.Model = "gemini-2.5-flash"
		case "openai":
			cfg.Model = "gpt-4o-mini"
		case "ollama":
			cfg.Model = "llama3.1"
		}
	}

	return &RemediationAdvisor{
		cfg:        cfg,
		httpClient: newSafeOutboundHTTPClient(20 * time.Second),
	}
}

// Enabled reports whether an external/local LLM is configured for AI narrative enrichment.
func (a *RemediationAdvisor) Enabled() bool {
	if a == nil {
		return false
	}
	return (a.cfg.Provider == "gemini" && a.cfg.APIKey != "") ||
		(a.cfg.Provider == "openai" && a.cfg.APIKey != "") ||
		(a.cfg.Provider == "ollama" && a.cfg.Endpoint != "")
}

// Generate synthesizes a grounded RemediationBrief from live AppDetailResponse telemetry,
// optionally enriching it with an LLM migration narrative while never sending secrets/IPs/cmdlines.
func (a *RemediationAdvisor) Generate(ctx context.Context, detail *AppDetailResponse) *RemediationBrief {
	brief := BuildDeterministicBrief(detail)
	if a != nil && a.Enabled() {
		if narrative, err := a.generateAINarrative(ctx, brief); err == nil && strings.TrimSpace(narrative) != "" {
			brief.AINarrative = strings.TrimSpace(narrative)
			brief.GeneratedBy = a.cfg.Provider + "/" + a.cfg.Model
			brief.MarkdownReport = renderRemediationMarkdown(brief)
		}
	}
	return brief
}

type briefVulnPkgKey struct {
	name string
	inst string
	eco  string
}

type briefVulnPkgAgg struct {
	pkgName   string
	installed string
	fixed     string
	ecosystem string
	sourceDir string
	isKEV     bool
	maxSev    string
	cveIDs    []string
}

type briefRiskCounts struct {
	score           int
	kevCount        int
	critCount       int
	highCount       int
	eolRuntimeCount int
	eolOSCount      int
}

// BuildDeterministicBrief produces a zero-hallucination, air-gap-safe modernization & CVE remediation brief.
func BuildDeterministicBrief(detail *AppDetailResponse) *RemediationBrief {
	if detail == nil {
		detail = &AppDetailResponse{}
	}
	brief := &RemediationBrief{
		AppID:       detail.App.ID,
		AppName:     detail.App.Name,
		Environment: detail.App.Environment,
		GeneratedBy: "karon-playbook-engine",
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Steps:       []RemediationStep{},
	}

	var counts briefRiskCounts
	brief.Steps = append(brief.Steps, buildBriefVulnSteps(detail.Vulnerabilities, &counts)...)
	brief.Steps = append(brief.Steps, buildBriefRuntimeEOLSteps(detail.Processes, &counts)...)
	brief.Steps = append(brief.Steps, buildBriefOSEOLSteps(detail.App.Name, detail.Hosts, &counts)...)
	brief.Steps = append(brief.Steps, buildBriefGovernanceSteps(detail.App, &counts)...)

	sortRemediationSteps(brief.Steps)
	brief.RiskScore, brief.RiskRating = finalizeBriefRiskScore(counts.score, counts.kevCount)
	brief.ExecutiveSummary = buildExecutiveSummary(detail, counts.kevCount, counts.critCount, counts.highCount, counts.eolRuntimeCount, counts.eolOSCount)
	brief.MarkdownReport = renderRemediationMarkdown(brief)
	return brief
}

func buildBriefVulnSteps(vulns []VulnerabilitySummary, counts *briefRiskCounts) []RemediationStep {
	byPkg := map[briefVulnPkgKey]*briefVulnPkgAgg{}
	var pkgOrder []briefVulnPkgKey

	for _, v := range vulns {
		activeTargets, active := activeVulnTargetsForBrief(v)
		if !active {
			continue
		}
		sev := strings.ToUpper(v.Severity)
		accumulateBriefVulnScore(v.IsKEV, sev, counts)
		for _, br := range activeTargets {
			mergeBriefPkgAgg(byPkg, &pkgOrder, v.ID, v.IsKEV, sev, br)
		}
	}

	steps := make([]RemediationStep, 0, len(pkgOrder))
	for _, k := range pkgOrder {
		steps = append(steps, makeBriefPkgStep(byPkg[k]))
	}
	return steps
}

func activeVulnTargetsForBrief(v VulnerabilitySummary) ([]VulnImpactTarget, bool) {
	if v.IsSuppressed {
		return nil, false
	}
	var activeTargets []VulnImpactTarget
	for _, br := range v.BlastRadius {
		if !(VEXStatement{Status: br.VEXStatus}).IsSuppressing() {
			activeTargets = append(activeTargets, br)
		}
	}
	if len(v.BlastRadius) > 0 && len(activeTargets) == 0 {
		return nil, false
	}
	return activeTargets, true
}

func accumulateBriefVulnScore(isKEV bool, sev string, counts *briefRiskCounts) {
	if isKEV {
		counts.kevCount++
		counts.score += 35
	}
	switch sev {
	case "CRITICAL":
		counts.critCount++
		counts.score += 20
	case "HIGH":
		counts.highCount++
		counts.score += 8
	case "MEDIUM":
		counts.score += 3
	}
}

func mergeBriefPkgAgg(byPkg map[briefVulnPkgKey]*briefVulnPkgAgg, pkgOrder *[]briefVulnPkgKey, vulnID string, isKEV bool, sev string, br VulnImpactTarget) {
	k := briefVulnPkgKey{name: br.PackageName, inst: br.InstalledVersion, eco: br.Ecosystem}
	agg, exists := byPkg[k]
	if !exists {
		agg = &briefVulnPkgAgg{
			pkgName: br.PackageName, installed: br.InstalledVersion, fixed: br.FixedVersion,
			ecosystem: br.Ecosystem, sourceDir: br.SourceDir, maxSev: sev,
		}
		byPkg[k] = agg
		*pkgOrder = append(*pkgOrder, k)
	}
	if isKEV {
		agg.isKEV = true
	}
	if severityRank(sev) < severityRank(agg.maxSev) {
		agg.maxSev = sev
	}
	if br.FixedVersion != "" && (agg.fixed == "" || compareSemverStrings(br.FixedVersion, agg.fixed) > 0) {
		agg.fixed = br.FixedVersion
	}
	if !containsStr(agg.cveIDs, vulnID) {
		agg.cveIDs = append(agg.cveIDs, vulnID)
	}
}

func makeBriefPkgStep(agg *briefVulnPkgAgg) RemediationStep {
	priority, cat := "P1", "high-cve"
	if agg.isKEV {
		priority, cat = "P0", "cisa-kev"
	} else if agg.maxSev == "CRITICAL" {
		priority, cat = "P0", "critical-cve"
	}
	targetVer := firstNonEmpty(agg.fixed, "latest patched release")
	title := fmt.Sprintf("Upgrade %s (%s → %s)", agg.pkgName, agg.installed, targetVer)
	if agg.isKEV {
		title = "PATCH ACTIVELY EXPLOITED KEV: " + title
	}
	impact := fmt.Sprintf("Eliminates %d %s vulnerability (%s)", len(agg.cveIDs), agg.maxSev, strings.Join(agg.cveIDs, ", "))
	if agg.isKEV {
		impact = "Actively exploited in the wild (CISA KEV) — " + impact
	}
	targetLoc := agg.ecosystem
	if agg.sourceDir != "" {
		targetLoc = fmt.Sprintf("%s · %s", agg.ecosystem, agg.sourceDir)
	}
	return RemediationStep{
		Priority: priority, Category: cat, Title: title, Impact: impact, Target: targetLoc,
		Action:  fmt.Sprintf("Update %s from %s to %s, rebuild/redeploy artifact, and verify Karon next sweep clears %s.", agg.pkgName, agg.installed, targetVer, strings.Join(agg.cveIDs, ", ")),
		Command: upgradeCommandForPackage(agg.ecosystem, agg.pkgName, agg.fixed),
		CVEIDs:  agg.cveIDs,
		IsKEV:   agg.isKEV,
	}
}

func buildBriefRuntimeEOLSteps(procs []ProcessView, counts *briefRiskCounts) []RemediationStep {
	seenRT := map[string]bool{}
	var steps []RemediationStep
	for _, p := range procs {
		rtKey := p.Runtime + "@" + p.RuntimeVersion
		if (p.EOLStatus != "eol" && p.EOLStatus != "approaching") || seenRT[rtKey] {
			continue
		}
		seenRT[rtKey] = true
		counts.eolRuntimeCount++
		priority := "P1"
		if p.EOLStatus == "eol" {
			counts.score += 20
		} else {
			priority = "P2"
			counts.score += 8
		}
		rec := firstNonEmpty(p.LatestCycle, "current LTS")
		impact := fmt.Sprintf("Runtime %s since %s — receives no upstream security patches", strings.ToUpper(p.EOLStatus), p.EOLDate)
		if p.EOLStatus == "approaching" {
			impact = fmt.Sprintf("Runtime reaches End-of-Life on %s", p.EOLDate)
		}
		steps = append(steps, RemediationStep{
			Priority: priority, Category: "runtime-eol",
			Title:   fmt.Sprintf("Modernize %s %s → %s", p.Runtime, p.RuntimeVersion, rec),
			Impact:  impact,
			Target:  fmt.Sprintf("%s (%s)", p.Hostname, firstNonEmpty(p.ServedDir, p.Cwd, p.Entrypoint)),
			Action:  runtimeMigrationGuidance(p.Runtime, p.RuntimeVersion, rec, p.Framework),
			Command: runtimeUpgradeSnippet(p.Runtime, rec),
		})
	}
	return steps
}

func buildBriefOSEOLSteps(appName string, hosts []HostSummary, counts *briefRiskCounts) []RemediationStep {
	seenOS := map[string]bool{}
	var steps []RemediationStep
	for _, h := range hosts {
		osKey := h.OSName + "@" + h.OSVersion
		if (h.OSEOLStatus != "eol" && h.OSEOLStatus != "approaching") || seenOS[osKey] {
			continue
		}
		seenOS[osKey] = true
		counts.eolOSCount++
		priority := "P1"
		if h.OSEOLStatus == "eol" {
			counts.score += 15
		} else {
			priority = "P2"
			counts.score += 5
		}
		rec := firstNonEmpty(h.OSLatestCycle, "supported OS release")
		steps = append(steps, RemediationStep{
			Priority: priority, Category: "os-eol",
			Title:  fmt.Sprintf("Replatform off EOL OS: %s %s → %s", h.OSName, h.OSVersion, rec),
			Impact: fmt.Sprintf("Operating system %s (%s) on %s (%s)", strings.ToUpper(h.OSEOLStatus), h.OSEOLDate, h.Hostname, h.Platform),
			Target: fmt.Sprintf("%s (%s/%s)", h.Hostname, h.Platform, h.Arch),
			Action: fmt.Sprintf("Migrate %s off %s %s onto %s (or containerize into a minimal supported base image) to restore OS kernel/OpenSSL security patching.", appName, h.OSName, h.OSVersion, rec),
		})
	}
	return steps
}

func buildBriefGovernanceSteps(app AppSummary, counts *briefRiskCounts) []RemediationStep {
	var steps []RemediationStep
	if app.HasShadow {
		counts.score += 15
		steps = append(steps, RemediationStep{
			Priority: "P1", Category: "shadow-it",
			Title:  "Assign Formal Ownership or Decommission Shadow Workload",
			Impact: "Running in production outside configured application ownership rules (unmapped process).",
			Target: app.Name,
			Action: "Confirm business owner and register an explicit `app_mappings` rule in `agent.yaml`, or inspect ingress/traffic logs for 14 days and schedule safe decommissioning.",
		})
	}
	if app.OldestArtifactDays >= 365 {
		if app.OldestArtifactDays >= 730 {
			counts.score += 10
		} else {
			counts.score += 5
		}
		years := float64(app.OldestArtifactDays) / 365.0
		steps = append(steps, RemediationStep{
			Priority: "P2", Category: "legacy-artifact",
			Title:  fmt.Sprintf("Verify Build Reproducibility & CI/CD Pipeline (Deployed %.1f Years Ago)", years),
			Impact: fmt.Sprintf("Artifact on disk has not been rebuilt in %d days — high risk of broken build pipeline during emergency CVE patching.", app.OldestArtifactDays),
			Target: app.Name,
			Action: "Locate source repository, verify a clean rebuild in staging, and automate dependency updates before an urgent zero-day forces a blind patch.",
		})
	}
	return steps
}

func sortRemediationSteps(steps []RemediationStep) {
	sort.SliceStable(steps, func(i, j int) bool {
		pi, pj := priorityRank(steps[i].Priority), priorityRank(steps[j].Priority)
		if pi != pj {
			return pi < pj
		}
		if steps[i].IsKEV != steps[j].IsKEV {
			return steps[i].IsKEV
		}
		return steps[i].Title < steps[j].Title
	})
}

func finalizeBriefRiskScore(score, kevCount int) (int, string) {
	if score > 100 {
		score = 100
	}
	switch {
	case score >= 70 || kevCount > 0:
		return score, "CRITICAL"
	case score >= 40:
		return score, "HIGH"
	case score >= 15:
		return score, "MODERATE"
	default:
		return score, "LOW"
	}
}

func buildExecutiveSummary(detail *AppDetailResponse, kev, crit, high, eolRT, eolOS int) string {
	var signals []string
	if kev > 0 {
		signals = append(signals, fmt.Sprintf("%d actively exploited CISA KEV(s)", kev))
	}
	if crit > 0 {
		signals = append(signals, fmt.Sprintf("%d CRITICAL CVE(s)", crit))
	}
	if high > 0 {
		signals = append(signals, fmt.Sprintf("%d HIGH CVE(s)", high))
	}
	if eolRT > 0 {
		signals = append(signals, fmt.Sprintf("%d EOL runtime cycle(s)", eolRT))
	}
	if eolOS > 0 {
		signals = append(signals, fmt.Sprintf("%d EOL host OS(es)", eolOS))
	}
	if detail.App.HasShadow {
		signals = append(signals, "unmapped shadow process ownership")
	}
	if len(signals) == 0 {
		return fmt.Sprintf("%s (%s) currently has no known critical CVEs, CISA KEVs, or End-of-Life runtimes detected across %d host(s). Continue continuous Karon monitoring.",
			detail.App.Name, detail.App.Environment, len(detail.Hosts))
	}
	return fmt.Sprintf("%s (%s, team: %s) requires prioritized remediation due to %s across %d host(s) and %d live process(es).",
		detail.App.Name, detail.App.Environment, firstNonEmpty(detail.App.Team, "unassigned"),
		strings.Join(signals, ", "), len(detail.Hosts), len(detail.Processes))
}

type pkgUpgradeCmdBuilder func(pkg, ver string) string

var ecosystemUpgradeBuilders = map[string]pkgUpgradeCmdBuilder{
	"npm": func(pkg, ver string) string {
		if ver != "" {
			return fmt.Sprintf("npm install %s@%s && npm audit", pkg, ver)
		}
		return fmt.Sprintf("npm update %s && npm audit", pkg)
	},
	"maven": func(pkg, ver string) string {
		parts := strings.SplitN(pkg, ":", 2)
		if len(parts) == 2 && ver != "" {
			return fmt.Sprintf("<!-- pom.xml --> <dependency><groupId>%s</groupId><artifactId>%s</artifactId><version>%s</version></dependency>", parts[0], parts[1], ver)
		}
		if ver != "" {
			return fmt.Sprintf("mvn versions:use-dep-version -Dincludes=%s -DdepVersion=%s", pkg, ver)
		}
		return fmt.Sprintf("mvn versions:display-dependency-updates -Dincludes=%s", pkg)
	},
	"pypi": func(pkg, ver string) string {
		if ver != "" {
			return fmt.Sprintf("pip install --upgrade \"%s>=%s\"", pkg, ver)
		}
		return fmt.Sprintf("pip install --upgrade %s", pkg)
	},
	"go":     buildGoUpgradeCmd,
	"golang": buildGoUpgradeCmd,
	"nuget": func(pkg, ver string) string {
		if ver != "" {
			return fmt.Sprintf("dotnet add package %s --version %s", pkg, ver)
		}
		return fmt.Sprintf("dotnet add package %s", pkg)
	},
	"crates.io": buildCargoUpgradeCmd,
	"cargo":     buildCargoUpgradeCmd,
	"packagist": buildComposerUpgradeCmd,
	"composer":  buildComposerUpgradeCmd,
	"rubygems":  func(pkg, _ string) string { return fmt.Sprintf("bundle update --conservative %s && bundle audit", pkg) },
	"gem":       func(pkg, _ string) string { return fmt.Sprintf("bundle update --conservative %s && bundle audit", pkg) },
	"conan": func(pkg, ver string) string {
		if ver != "" {
			return fmt.Sprintf("conan install --requires=%s/%s --build=missing", pkg, ver)
		}
		return fmt.Sprintf("conan install --requires=%s --update", pkg)
	},
	"hex":      func(pkg, _ string) string { return fmt.Sprintf("mix deps.update %s", pkg) },
	"swifturl": func(pkg, _ string) string { return fmt.Sprintf("swift package update %s", pkg) },
	"swift":    func(pkg, _ string) string { return fmt.Sprintf("swift package update %s", pkg) },
}

func buildGoUpgradeCmd(pkg, ver string) string {
	if ver == "" {
		return fmt.Sprintf("go get -u %s && go mod tidy", pkg)
	}
	if strings.HasPrefix(ver, "V") {
		ver = "v" + ver[1:]
	} else if !strings.HasPrefix(ver, "v") {
		ver = "v" + ver
	}
	return fmt.Sprintf("go get %s@%s && go mod tidy", pkg, ver)
}

func buildCargoUpgradeCmd(pkg, ver string) string {
	if ver != "" {
		return fmt.Sprintf("cargo update -p %s --precise %s && cargo audit", pkg, ver)
	}
	return fmt.Sprintf("cargo update -p %s && cargo audit", pkg)
}

func buildComposerUpgradeCmd(pkg, ver string) string {
	if ver != "" {
		return fmt.Sprintf("composer require %s:^%s --with-all-dependencies && composer audit", pkg, ver)
	}
	return fmt.Sprintf("composer update %s && composer audit", pkg)
}

func upgradeCommandForPackage(ecosystem, pkg, fixed string) string {
	eco := strings.ToLower(strings.TrimSpace(ecosystem))
	ver := strings.TrimSpace(fixed)
	if fn, ok := ecosystemUpgradeBuilders[eco]; ok {
		return fn(pkg, ver)
	}
	switch {
	case strings.Contains(eco, "red hat") || strings.Contains(eco, "rhel") || strings.Contains(eco, "oracle"):
		return fmt.Sprintf("sudo dnf upgrade -y %s", pkg)
	case strings.Contains(eco, "ubuntu") || strings.Contains(eco, "debian"):
		return fmt.Sprintf("sudo apt-get update && sudo apt-get install --only-upgrade -y %s", pkg)
	case strings.Contains(eco, "alpine"):
		return fmt.Sprintf("apk update && apk upgrade %s", pkg)
	case ver != "":
		return fmt.Sprintf("# Upgrade %s to %s", pkg, ver)
	default:
		return fmt.Sprintf("# Upgrade %s to latest vendor-supported release", pkg)
	}
}

func runtimeMigrationGuidance(rt, currentVer, targetCycle, framework string) string {
	switch strings.ToLower(rt) {
	case "java", "kotlin":
		return fmt.Sprintf("Upgrade JVM from %s to OpenJDK %s. Validate Jakarta EE namespace changes if moving %s past Spring Boot 2.x / Tomcat 9.", currentVer, targetCycle, firstNonEmpty(framework, "application"))
	case "dotnet-framework":
		return fmt.Sprintf("Upgrade IIS AppPool targetFramework from .NET Framework %s to 4.8.1 for immediate support, or plan migration to .NET 8/9 LTS on Linux containers using Microsoft Upgrade Assistant.", currentVer)
	case "dotnet":
		return fmt.Sprintf("Update TargetFramework in *.csproj to net%s and refresh container/Azure Functions runtime stack.", strings.TrimSuffix(targetCycle, ".0")+".0")
	case "nodejs":
		return fmt.Sprintf("Upgrade Node.js runtime from %s to Node %s (update Dockerfile / AWS Lambda runtime / .nvmrc) and re-run lockfile audit.", currentVer, targetCycle)
	case "python":
		return fmt.Sprintf("Rebuild virtualenv/container on Python %s (from %s), refreshing compiled wheels (cryptography, numpy, pydantic).", targetCycle, currentVer)
	case "php":
		return fmt.Sprintf("Migrate PHP-FPM from %s to PHP %s, checking deprecated dynamic properties and updating Composer dependencies.", currentVer, targetCycle)
	case "cics", "cobol", "db2":
		return fmt.Sprintf("Coordinate with Mainframe Systems Programming to schedule SMP/E upgrade of %s %s → %s during the next LPAR maintenance window.", strings.ToUpper(rt), currentVer, targetCycle)
	default:
		return fmt.Sprintf("Upgrade %s from %s to supported release %s and validate integration tests in staging.", rt, currentVer, targetCycle)
	}
}

func runtimeUpgradeSnippet(rt, targetCycle string) string {
	verNum := strings.Fields(targetCycle)
	v := targetCycle
	if len(verNum) > 0 {
		v = verNum[0]
	}
	switch strings.ToLower(rt) {
	case "java", "kotlin", "scala":
		return fmt.Sprintf("FROM eclipse-temurin:%s-jre-alpine", v)
	case "nodejs":
		return fmt.Sprintf("FROM node:%s-alpine", v)
	case "python":
		return fmt.Sprintf("FROM python:%s-slim", v)
	case "go":
		return fmt.Sprintf("FROM golang:%s-alpine", v)
	case "rust":
		return fmt.Sprintf("FROM rust:%s-slim", v)
	case "ruby":
		return fmt.Sprintf("FROM ruby:%s-slim", v)
	case "elixir":
		return fmt.Sprintf("FROM elixir:%s-alpine", v)
	case "dotnet":
		return fmt.Sprintf("FROM mcr.microsoft.com/dotnet/aspnet:%s", v)
	case "dotnet-framework":
		return `<httpRuntime targetFramework="4.8.1" /> <!-- web.config -->`
	case "php":
		return fmt.Sprintf("FROM php:%s-fpm-alpine", v)
	case "nginx":
		return fmt.Sprintf("FROM nginx:%s-alpine", v)
	default:
		return ""
	}
}

func renderRemediationMarkdown(b *RemediationBrief) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "# Karon Modernization & Remediation Brief — %s (%s)\n\n", b.AppName, b.Environment)
	fmt.Fprintf(&sb, "- **Risk Rating**: **%s** (%d/100)\n", b.RiskRating, b.RiskScore)
	fmt.Fprintf(&sb, "- **Generated By**: `%s` at `%s`\n\n", b.GeneratedBy, b.GeneratedAt)
	fmt.Fprintf(&sb, "## Executive Summary\n\n%s\n\n", b.ExecutiveSummary)
	if b.AINarrative != "" {
		fmt.Fprintf(&sb, "## AI Migration Strategy\n\n%s\n\n", b.AINarrative)
	}
	if len(b.Steps) == 0 {
		sb.WriteString("## Action Plan\n\nNo urgent remediation actions required — workload is currently clean and on supported cycles.\n")
		return sb.String()
	}
	sb.WriteString("## Prioritized Action Plan\n\n")
	for i, s := range b.Steps {
		kevTag := ""
		if s.IsKEV {
			kevTag = " [CISA KEV]"
		}
		fmt.Fprintf(&sb, "### %d. [%s]%s %s\n", i+1, s.Priority, kevTag, s.Title)
		fmt.Fprintf(&sb, "- **Target**: `%s`\n", s.Target)
		fmt.Fprintf(&sb, "- **Impact**: %s\n", s.Impact)
		fmt.Fprintf(&sb, "- **Action**: %s\n", s.Action)
		if s.Command != "" {
			fmt.Fprintf(&sb, "```\n%s\n```\n", s.Command)
		}
		sb.WriteString("\n")
	}
	return sb.String()
}

// generateAINarrative calls Gemini, OpenAI, or a local air-gapped OpenAI-compatible Ollama/vLLM endpoint
// using strictly redacted metadata (no cmdlines, IPs, credentials, or source code).
func (a *RemediationAdvisor) generateAINarrative(ctx context.Context, brief *RemediationBrief) (string, error) {
	promptBytes, _ := json.Marshal(map[string]any{
		"app":               brief.AppName,
		"environment":       brief.Environment,
		"risk_score":        brief.RiskScore,
		"risk_rating":       brief.RiskRating,
		"executive_summary": brief.ExecutiveSummary,
		"steps":             brief.Steps,
	})
	prompt := "You are a principal enterprise security & platform architect. Given this Karon runtime/SBOM/CVE telemetry JSON, write a concise 3-bullet modernization & risk-reduction strategy (max 140 words) focusing on sequencing, blast-radius reduction, and low-downtime rollout. Never invent CVEs or versions not in the JSON.\n\nJSON:\n" + string(promptBytes)

	switch a.cfg.Provider {
	case "gemini":
		endpoint := a.cfg.Endpoint
		if endpoint == "" {
			endpoint = fmt.Sprintf("https://generativelanguage.googleapis.com/v1beta/models/%s:generateContent", a.cfg.Model)
		}
		body, _ := json.Marshal(map[string]any{
			"contents": []map[string]any{
				{"parts": []map[string]string{{"text": prompt}}},
			},
		})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
		if err != nil {
			return "", err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("x-goog-api-key", a.cfg.APIKey)
		resp, err := a.httpClient.Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 300 {
			return "", fmt.Errorf("gemini status %d", resp.StatusCode)
		}
		var parsed struct {
			Candidates []struct {
				Content struct {
					Parts []struct {
						Text string `json:"text"`
					} `json:"parts"`
				} `json:"content"`
			} `json:"candidates"`
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&parsed); err != nil {
			return "", err
		}
		if len(parsed.Candidates) > 0 && len(parsed.Candidates[0].Content.Parts) > 0 {
			return parsed.Candidates[0].Content.Parts[0].Text, nil
		}
		return "", nil

	case "openai", "ollama":
		endpoint := a.cfg.Endpoint
		if endpoint == "" {
			endpoint = "https://api.openai.com/v1/chat/completions"
		}
		body, _ := json.Marshal(map[string]any{
			"model": a.cfg.Model,
			"messages": []map[string]string{
				{"role": "system", "content": "You are a concise principal enterprise security architect."},
				{"role": "user", "content": prompt},
			},
			"temperature": 0.2,
		})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
		if err != nil {
			return "", err
		}
		req.Header.Set("Content-Type", "application/json")
		if a.cfg.APIKey != "" {
			req.Header.Set("Authorization", "Bearer "+a.cfg.APIKey)
		}
		resp, err := a.httpClient.Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 300 {
			return "", fmt.Errorf("llm status %d", resp.StatusCode)
		}
		var parsed struct {
			Choices []struct {
				Message struct {
					Content string `json:"content"`
				} `json:"message"`
			} `json:"choices"`
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&parsed); err != nil {
			return "", err
		}
		if len(parsed.Choices) > 0 {
			return parsed.Choices[0].Message.Content, nil
		}
		return "", nil
	}
	return "", nil
}

func severityRank(s string) int {
	switch strings.ToUpper(s) {
	case "CRITICAL":
		return 1
	case "HIGH":
		return 2
	case "MEDIUM":
		return 3
	case "LOW":
		return 4
	default:
		return 5
	}
}

func priorityRank(p string) int {
	switch p {
	case "P0":
		return 0
	case "P1":
		return 1
	default:
		return 2
	}
}

func containsStr(slice []string, v string) bool {
	for _, s := range slice {
		if s == v {
			return true
		}
	}
	return false
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
