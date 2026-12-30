package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

// RemediationCampaign tracks an org-wide or team-scoped closed-loop remediation initiative
// from detection through Git PR merge and passive live production verification.
type RemediationCampaign struct {
	ID               string           `json:"id"`
	Title            string           `json:"title"`
	Description      string           `json:"description"`
	TargetType       string           `json:"target_type"` // cve, package, eol_runtime, tls_crypto, ai_posture
	TargetQuery      string           `json:"target_query"`
	FixedVersion     string           `json:"fixed_version,omitempty"`
	Status           string           `json:"status"` // active, completed, archived
	DueDate          string           `json:"due_date,omitempty"`
	CreatedBy        string           `json:"created_by"`
	CreatedAt        string           `json:"created_at"`
	UpdatedAt        string           `json:"updated_at"`
	TotalTargets     int              `json:"total_targets"`
	VerifiedCount    int              `json:"verified_count"`
	StaleDeployCount int              `json:"stale_deploy_count"`
	PROpenedCount    int              `json:"pr_opened_count"`
	ProgressPercent  int              `json:"progress_percent"`
	Targets          []CampaignTarget `json:"targets"`
}

// CampaignTarget tracks one affected application inside a RemediationCampaign.
type CampaignTarget struct {
	ID               int64  `json:"id"`
	CampaignID       string `json:"campaign_id"`
	AppID            string `json:"app_id"`
	AppName          string `json:"app_name"`
	Environment      string `json:"environment"`
	Team             string `json:"team"`
	Owner            string `json:"owner"`
	GitRepo          string `json:"git_repo,omitempty"`
	CurrentVersion   string `json:"current_version,omitempty"`
	TargetVersion    string `json:"target_version,omitempty"`
	State            string `json:"state"` // detected, assigned, pr_opened, pr_merged, stale_deploy, verified_eliminated
	PRURL            string `json:"pr_url,omitempty"`
	PRNumber         int    `json:"pr_number,omitempty"`
	TicketKey        string `json:"ticket_key,omitempty"`
	DetectedAt       string `json:"detected_at"`
	PRMergedAt       string `json:"pr_merged_at,omitempty"`
	VerifiedAt       string `json:"verified_at,omitempty"`
	LastSeenInProdAt string `json:"last_seen_in_prod_at,omitempty"`
	Notes            string `json:"notes,omitempty"`
}

// CreateCampaignRequest defines the payload for POST /api/v1/campaigns.
type CreateCampaignRequest struct {
	Title        string `json:"title"`
	Description  string `json:"description"`
	TargetType   string `json:"target_type"`
	TargetQuery  string `json:"target_query"`
	FixedVersion string `json:"fixed_version"`
	DueDate      string `json:"due_date"`
}

// UpdateCampaignRequest defines the payload for PATCH /api/v1/campaigns/{id}.
// Supports updating campaign metadata and/or updating one target's remediation state/PR/ticket.
type UpdateCampaignRequest struct {
	Title        *string `json:"title,omitempty"`
	Description  *string `json:"description,omitempty"`
	Status       *string `json:"status,omitempty"`
	DueDate      *string `json:"due_date,omitempty"`
	FixedVersion *string `json:"fixed_version,omitempty"`

	// Optional target-level update fields
	TargetID  int64   `json:"target_id,omitempty"`
	AppID     string  `json:"app_id,omitempty"`
	State     *string `json:"state,omitempty"`
	PRURL     *string `json:"pr_url,omitempty"`
	PRNumber  *int    `json:"pr_number,omitempty"`
	TicketKey *string `json:"ticket_key,omitempty"`
	Notes     *string `json:"notes,omitempty"`
}

// VerifyCampaignResult summarizes transitions performed during live production verification.
type VerifyCampaignResult struct {
	Campaign              *RemediationCampaign `json:"campaign"`
	VerifiedNow           int                  `json:"verified_now"`
	StaleDeployFlaggedNow int                  `json:"stale_deploy_flagged_now"`
	ReopenedNow           int                  `json:"reopened_now"`
	GitPRsChecked         int                  `json:"git_prs_checked"`
}

var validCampaignTargetTypes = map[string]bool{
	"cve":         true,
	"package":     true,
	"eol_runtime": true,
	"tls_crypto":  true,
	"ai_posture":  true,
}

var validCampaignStates = map[string]bool{
	"detected":            true,
	"assigned":            true,
	"pr_opened":           true,
	"pr_merged":           true,
	"stale_deploy":        true,
	"verified_eliminated": true,
}

var validCampaignStatuses = map[string]bool{
	"active":    true,
	"completed": true,
	"archived":  true,
}

type discoveredCampaignTarget struct {
	AppID          string
	AppName        string
	Environment    string
	Team           string
	Owner          string
	GitRepo        string
	CurrentVersion string
	TargetVersion  string
}

type campaignTargetRecorder func(appID, curVer, tgtVer string)

// discoverLiveCampaignTargets finds all RBAC-scoped live applications currently affected by (targetType, targetQuery).
func (s *Store) discoverLiveCampaignTargets(ctx context.Context, targetType, targetQuery, fixedVersion string, acc AccessContext) (map[string]discoveredCampaignTarget, error) {
	tt := strings.ToLower(strings.TrimSpace(targetType))
	q := strings.TrimSpace(targetQuery)
	qLower := strings.ToLower(q)

	apps, err := s.ListApps(ctx, "", "", "")
	if err != nil {
		return nil, err
	}
	appByID := make(map[string]AppSummary, len(apps))
	for _, a := range apps {
		if acc.CanAccessTeam(a.Team) {
			appByID[a.ID] = a
		}
	}

	gitRepoByApp := map[string]string{}
	procs, _ := s.queryProcesses(ctx, "")
	for _, p := range procs {
		if _, ok := appByID[p.AppID]; ok && p.GitRepo != "" && gitRepoByApp[p.AppID] == "" {
			gitRepoByApp[p.AppID] = p.GitRepo
		}
	}

	out := map[string]discoveredCampaignTarget{}
	record := func(appID, curVer, tgtVer string) {
		a, ok := appByID[appID]
		if !ok {
			return
		}
		if _, exists := out[appID]; exists {
			return
		}
		out[appID] = discoveredCampaignTarget{
			AppID: a.ID, AppName: a.Name, Environment: a.Environment, Team: a.Team, Owner: a.Owner,
			GitRepo: gitRepoByApp[a.ID], CurrentVersion: curVer, TargetVersion: firstNonEmpty(fixedVersion, tgtVer),
		}
	}

	switch tt {
	case "cve":
		err = s.discoverCVECampaignTargets(ctx, q, qLower, acc, record)
	case "package":
		err = s.discoverPackageCampaignTargets(ctx, q, qLower, fixedVersion, acc, record)
	case "eol_runtime":
		discoverEOLCampaignTargets(procs, appByID, q, qLower, fixedVersion, record)
	case "tls_crypto":
		err = s.discoverTLSCryptoCampaignTargets(ctx, qLower, fixedVersion, acc, record)
	case "ai_posture":
		s.discoverAIPostureCampaignTargets(ctx, appByID, q, qLower, fixedVersion, acc, record)
	}
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) discoverCVECampaignTargets(ctx context.Context, q, qLower string, acc AccessContext, record campaignTargetRecorder) error {
	vulns, verr := s.ListVulnerabilities(ctx, "", q, "")
	if verr != nil {
		return verr
	}
	for _, v := range FilterVulnerabilitiesForAccess(vulns, acc) {
		if v.IsSuppressed || !vulnMatchesCampaignQuery(v, q, qLower) {
			continue
		}
		for _, br := range v.BlastRadius {
			if (VEXStatement{Status: br.VEXStatus}).IsSuppressing() {
				continue
			}
			cur := br.PackageName
			if br.InstalledVersion != "" {
				cur = br.PackageName + "@" + br.InstalledVersion
			}
			record(br.AppID, cur, br.FixedVersion)
		}
	}
	return nil
}

func vulnMatchesCampaignQuery(v VulnerabilitySummary, q, qLower string) bool {
	if strings.EqualFold(v.ID, q) || strings.Contains(strings.ToLower(v.ID), qLower) {
		return true
	}
	for _, al := range v.Aliases {
		if strings.EqualFold(al, q) || strings.Contains(strings.ToLower(al), qLower) {
			return true
		}
	}
	return false
}

func (s *Store) discoverPackageCampaignTargets(ctx context.Context, q, qLower, fixedVersion string, acc AccessContext, record campaignTargetRecorder) error {
	comps, cerr := s.ListComponentsForAccess(ctx, q, "", "", 5000, 0, acc)
	if cerr != nil {
		return cerr
	}
	for _, c := range comps {
		if !strings.Contains(strings.ToLower(c.Name), qLower) && !strings.Contains(strings.ToLower(c.PURL), qLower) {
			continue
		}
		if fixedVersion != "" && c.Version != "" && compareNumericVersions(c.Version, fixedVersion) >= 0 {
			continue
		}
		record(c.AppID, c.Name+"@"+c.Version, fixedVersion)
	}
	return nil
}

func discoverEOLCampaignTargets(procs []ProcessView, appByID map[string]AppSummary, q, qLower, fixedVersion string, record campaignTargetRecorder) {
	for _, p := range procs {
		if _, ok := appByID[p.AppID]; !ok || p.EOLStatus != "eol" {
			continue
		}
		rtFull := strings.ToLower(strings.TrimSpace(p.Runtime + " " + p.RuntimeVersion))
		if qLower != "" && qLower != "all" && qLower != "eol" &&
			!strings.EqualFold(p.Runtime, q) && !strings.Contains(rtFull, qLower) {
			continue
		}
		record(p.AppID, strings.TrimSpace(p.Runtime+" "+p.RuntimeVersion), firstNonEmpty(fixedVersion, p.LatestCycle))
	}
}

func (s *Store) discoverTLSCryptoCampaignTargets(ctx context.Context, qLower, fixedVersion string, acc AccessContext, record campaignTargetRecorder) error {
	cbom, cerr := s.GetCBOMReport(ctx, acc)
	if cerr != nil {
		return cerr
	}
	for _, c := range cbom.Certificates {
		if !certMatchesCampaignQuery(c, qLower) {
			continue
		}
		cur := strings.TrimSpace(fmt.Sprintf("%s-%d %s", firstNonEmpty(c.PublicKeyAlgo, c.SignatureAlgo), c.KeySizeBits, c.TLSVersion))
		record(c.AppID, cur, firstNonEmpty(fixedVersion, "ECDSA-256 / TLS 1.3"))
	}
	for _, lib := range cbom.CryptoLibraries {
		if qLower == "weak" || qLower == "weak_classic" || qLower == "" || qLower == "all" {
			if lib.QuantumStatus == "weak_classic" {
				record(lib.AppID, lib.Name+"@"+lib.Version, firstNonEmpty(fixedVersion, "OpenSSL 3.5+"))
			}
		} else if strings.Contains(strings.ToLower(lib.Name+" "+lib.Family), qLower) && lib.QuantumStatus != "quantum_safe" {
			record(lib.AppID, lib.Name+"@"+lib.Version, firstNonEmpty(fixedVersion, "PQC-capable release"))
		}
	}
	return nil
}

func certMatchesCampaignQuery(c TLSCertView, qLower string) bool {
	qs := strings.ToLower(c.QuantumStatus)
	switch qLower {
	case "", "all", "weak", "weak_classic":
		return qs == "weak_classic" || c.WeakAlgo || isServerWeakTLSVersion(c.TLSVersion) || c.IsExpired
	case "quantum_vulnerable", "pqc":
		return qs == "quantum_vulnerable" || qs == "weak_classic"
	case "expired":
		return c.IsExpired || c.Status == "expired"
	default:
		hay := strings.ToLower(c.SubjectCN + " " + c.PublicKeyAlgo + " " + c.SignatureAlgo + " " + c.TLSVersion + " " + c.QuantumStatus)
		return strings.Contains(hay, qLower)
	}
}

func (s *Store) discoverAIPostureCampaignTargets(ctx context.Context, appByID map[string]AppSummary, q, qLower, fixedVersion string, acc AccessContext, record campaignTargetRecorder) {
	if ai, aerr := s.GetAIRadar(ctx, acc); aerr == nil && ai != nil {
		recordAIRadarCampaignTargets(ai, qLower, fixedVersion, record)
	}
	posture, perr := s.GetPostureSummary(ctx, "", "")
	if perr != nil || posture == nil || qLower == "" {
		return
	}
	for _, f := range posture.Findings {
		if _, ok := appByID[f.AppID]; !ok {
			continue
		}
		if strings.EqualFold(f.CheckID, q) || strings.Contains(strings.ToLower(f.CheckID+" "+f.Title), qLower) {
			record(f.AppID, f.CheckID, firstNonEmpty(fixedVersion, "hardened"))
		}
	}
}

func recordAIRadarCampaignTargets(ai *AIRadarReport, qLower, fixedVersion string, record campaignTargetRecorder) {
	isAll := qLower == "" || qLower == "all"
	if isAll || strings.Contains(qLower, "mcp") {
		for _, m := range ai.MCPServers {
			if m.HardeningStatus != "HARDENED" {
				record(m.AppID, fmt.Sprintf("MCP (%s, %s)", m.Exposure, m.HardeningStatus), firstNonEmpty(fixedVersion, "stdio / loopback + auth"))
			}
		}
	}
	if isAll || strings.Contains(qLower, "data") || strings.Contains(qLower, "llm") || strings.Contains(qLower, "ai") {
		for _, f := range ai.AIDataFlowPaths {
			record(f.AppID, f.PathSummary, firstNonEmpty(fixedVersion, "Approved internal AI gateway"))
		}
	}
	if isAll || strings.Contains(qLower, "pickle") || strings.Contains(qLower, "model") {
		for _, lm := range ai.LocalModels {
			if lm.UnsafeFormat {
				record(lm.AppID, lm.ModelName+" (pickle)", firstNonEmpty(fixedVersion, "safetensors / GGUF"))
			}
		}
	}
}

// CreateCampaign creates a new closed-loop remediation campaign and auto-populates targets from live inventory.
func (s *Store) CreateCampaign(ctx context.Context, req CreateCampaignRequest, acc AccessContext, actor string) (*RemediationCampaign, error) {
	title := strings.TrimSpace(req.Title)
	if title == "" {
		return nil, fmt.Errorf("title is required")
	}
	tt := strings.ToLower(strings.TrimSpace(req.TargetType))
	if !validCampaignTargetTypes[tt] {
		return nil, fmt.Errorf("invalid target_type %q (must be cve, package, eol_runtime, tls_crypto, or ai_posture)", req.TargetType)
	}
	tq := strings.TrimSpace(req.TargetQuery)
	if tq == "" {
		return nil, fmt.Errorf("target_query is required")
	}

	discovered, err := s.discoverLiveCampaignTargets(ctx, tt, tq, strings.TrimSpace(req.FixedVersion), acc)
	if err != nil {
		return nil, err
	}

	nowStr := time.Now().UTC().Format(time.RFC3339)
	campID := "camp-" + uuid.NewString()[:8]
	tenantID := TenantFromContext(ctx)
	status := "active"

	err = s.WithTenantTx(ctx, func(tx *sql.Tx) error {
		if _, err := s.txExec(ctx, tx, `
			INSERT INTO remediation_campaigns (
				id, tenant_id, title, description, target_type, target_query, fixed_version,
				status, due_date, created_by, created_at, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, campID, tenantID, title, strings.TrimSpace(req.Description), tt, tq, strings.TrimSpace(req.FixedVersion),
			status, strings.TrimSpace(req.DueDate), firstNonEmpty(actor, "operator"), nowStr, nowStr); err != nil {
			return fmt.Errorf("insert remediation campaign: %w", err)
		}

		// Deterministic insert order
		appIDs := make([]string, 0, len(discovered))
		for aid := range discovered {
			appIDs = append(appIDs, aid)
		}
		sort.Strings(appIDs)
		for _, aid := range appIDs {
			d := discovered[aid]
			if _, err := s.txExec(ctx, tx, `
				INSERT INTO campaign_targets (
					tenant_id, campaign_id, app_id, app_name, environment, team, owner, git_repo,
					current_version, target_version, state, detected_at, last_seen_in_prod_at
				) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'detected', ?, ?)
			`, tenantID, campID, d.AppID, d.AppName, d.Environment, d.Team, d.Owner, d.GitRepo,
				d.CurrentVersion, d.TargetVersion, nowStr, nowStr); err != nil {
				return fmt.Errorf("insert campaign target %s: %w", aid, err)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.MarkRollupsDirty(ctx)
	return s.GetCampaign(ctx, campID, acc)
}

// ListCampaigns returns all RBAC-scoped remediation campaigns with live progress metrics and targets.
func (s *Store) ListCampaigns(ctx context.Context, acc AccessContext) ([]RemediationCampaign, error) {
	tenantID := TenantFromContext(ctx)
	rows, err := s.query(ctx, `
		SELECT id, title, description, target_type, target_query, fixed_version,
		       status, due_date, created_by, created_at, updated_at
		FROM remediation_campaigns
		WHERE tenant_id = ?
		ORDER BY CASE status WHEN 'active' THEN 1 WHEN 'completed' THEN 2 ELSE 3 END, updated_at DESC, id ASC
	`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var camps []RemediationCampaign
	campIdx := map[string]int{}
	for rows.Next() {
		var c RemediationCampaign
		if err := rows.Scan(&c.ID, &c.Title, &c.Description, &c.TargetType, &c.TargetQuery, &c.FixedVersion,
			&c.Status, &c.DueDate, &c.CreatedBy, &c.CreatedAt, &c.UpdatedAt); err != nil {
			return nil, err
		}
		c.Targets = []CampaignTarget{}
		campIdx[c.ID] = len(camps)
		camps = append(camps, c)
	}
	if len(camps) == 0 {
		return []RemediationCampaign{}, nil
	}

	rawTargetCountByCamp := map[string]int{}
	tRows, err := s.query(ctx, `
		SELECT id, campaign_id, app_id, app_name, environment, team, owner, git_repo,
		       current_version, target_version, state, pr_url, pr_number, ticket_key,
		       detected_at, pr_merged_at, verified_at, last_seen_in_prod_at, notes
		FROM campaign_targets
		WHERE tenant_id = ?
		ORDER BY CASE state
			WHEN 'stale_deploy' THEN 1
			WHEN 'detected' THEN 2
			WHEN 'assigned' THEN 3
			WHEN 'pr_opened' THEN 4
			WHEN 'pr_merged' THEN 5
			ELSE 6 END, app_name ASC
	`, tenantID)
	if err == nil {
		defer tRows.Close()
		for tRows.Next() {
			var t CampaignTarget
			if tRows.Scan(&t.ID, &t.CampaignID, &t.AppID, &t.AppName, &t.Environment, &t.Team, &t.Owner, &t.GitRepo,
				&t.CurrentVersion, &t.TargetVersion, &t.State, &t.PRURL, &t.PRNumber, &t.TicketKey,
				&t.DetectedAt, &t.PRMergedAt, &t.VerifiedAt, &t.LastSeenInProdAt, &t.Notes) != nil {
				continue
			}
			idx, ok := campIdx[t.CampaignID]
			if !ok {
				continue
			}
			rawTargetCountByCamp[t.CampaignID]++
			if acc.IsTeamScoped() && !acc.CanAccessTeam(t.Team) {
				continue
			}
			camps[idx].Targets = append(camps[idx].Targets, t)
		}
	}

	out := make([]RemediationCampaign, 0, len(camps))
	for i := range camps {
		if acc.IsTeamScoped() && rawTargetCountByCamp[camps[i].ID] > 0 && len(camps[i].Targets) == 0 {
			continue
		}
		computeCampaignProgress(&camps[i])
		out = append(out, camps[i])
	}
	return out, nil
}

// GetCampaign returns one RBAC-scoped remediation campaign by ID.
func (s *Store) GetCampaign(ctx context.Context, id string, acc AccessContext) (*RemediationCampaign, error) {
	tenantID := TenantFromContext(ctx)
	var c RemediationCampaign
	err := s.queryRow(ctx, `
		SELECT id, title, description, target_type, target_query, fixed_version,
		       status, due_date, created_by, created_at, updated_at
		FROM remediation_campaigns
		WHERE tenant_id = ? AND id = ?
	`, tenantID, id).Scan(&c.ID, &c.Title, &c.Description, &c.TargetType, &c.TargetQuery, &c.FixedVersion,
		&c.Status, &c.DueDate, &c.CreatedBy, &c.CreatedAt, &c.UpdatedAt)
	if err != nil {
		return nil, err
	}
	c.Targets = []CampaignTarget{}

	rawCount := 0
	rows, err := s.query(ctx, `
		SELECT id, campaign_id, app_id, app_name, environment, team, owner, git_repo,
		       current_version, target_version, state, pr_url, pr_number, ticket_key,
		       detected_at, pr_merged_at, verified_at, last_seen_in_prod_at, notes
		FROM campaign_targets
		WHERE tenant_id = ? AND campaign_id = ?
		ORDER BY CASE state
			WHEN 'stale_deploy' THEN 1
			WHEN 'detected' THEN 2
			WHEN 'assigned' THEN 3
			WHEN 'pr_opened' THEN 4
			WHEN 'pr_merged' THEN 5
			ELSE 6 END, app_name ASC
	`, tenantID, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var t CampaignTarget
		if rows.Scan(&t.ID, &t.CampaignID, &t.AppID, &t.AppName, &t.Environment, &t.Team, &t.Owner, &t.GitRepo,
			&t.CurrentVersion, &t.TargetVersion, &t.State, &t.PRURL, &t.PRNumber, &t.TicketKey,
			&t.DetectedAt, &t.PRMergedAt, &t.VerifiedAt, &t.LastSeenInProdAt, &t.Notes) != nil {
			continue
		}
		rawCount++
		if acc.IsTeamScoped() && !acc.CanAccessTeam(t.Team) {
			continue
		}
		c.Targets = append(c.Targets, t)
	}
	if acc.IsTeamScoped() && rawCount > 0 && len(c.Targets) == 0 {
		return nil, sql.ErrNoRows
	}
	computeCampaignProgress(&c)
	return &c, nil
}

type campaignMetaPatch struct {
	title, desc, status, dueDate, fixedVer string
}

type campaignTargetPatch struct {
	state, prURL, ticket, prMergedAt, verifiedAt, notes string
	prNum                                               int
}

func resolveCampaignMetaPatch(existing *RemediationCampaign, req UpdateCampaignRequest) (campaignMetaPatch, error) {
	p := campaignMetaPatch{
		title: existing.Title, desc: existing.Description, status: existing.Status,
		dueDate: existing.DueDate, fixedVer: existing.FixedVersion,
	}
	if req.Title != nil && strings.TrimSpace(*req.Title) != "" {
		p.title = strings.TrimSpace(*req.Title)
	}
	if req.Description != nil {
		p.desc = strings.TrimSpace(*req.Description)
	}
	if req.Status != nil {
		st := strings.ToLower(strings.TrimSpace(*req.Status))
		if !validCampaignStatuses[st] {
			return p, fmt.Errorf("invalid campaign status %q", *req.Status)
		}
		p.status = st
	}
	if req.DueDate != nil {
		p.dueDate = strings.TrimSpace(*req.DueDate)
	}
	if req.FixedVersion != nil {
		p.fixedVer = strings.TrimSpace(*req.FixedVersion)
	}
	return p, nil
}

func findEditableCampaignTarget(existing *RemediationCampaign, req UpdateCampaignRequest, acc AccessContext) (*CampaignTarget, error) {
	if req.TargetID <= 0 && strings.TrimSpace(req.AppID) == "" {
		return nil, nil
	}
	var matched *CampaignTarget
	wantApp := strings.TrimSpace(req.AppID)
	for i := range existing.Targets {
		t := &existing.Targets[i]
		if (req.TargetID > 0 && t.ID == req.TargetID) || (wantApp != "" && strings.EqualFold(t.AppID, wantApp)) {
			if acc.IsTeamScoped() && !acc.CanAccessTeam(t.Team) {
				return nil, fmt.Errorf("forbidden: target belongs to another team")
			}
			matched = t
			break
		}
	}
	if matched == nil {
		return nil, fmt.Errorf("campaign target not found")
	}
	if req.State != nil {
		st := strings.ToLower(strings.TrimSpace(*req.State))
		if !validCampaignStates[st] {
			return nil, fmt.Errorf("invalid target state %q", *req.State)
		}
	}
	return matched, nil
}

func resolveCampaignTargetPatch(target *CampaignTarget, req UpdateCampaignRequest, nowStr string) campaignTargetPatch {
	p := campaignTargetPatch{
		state: target.State, prURL: target.PRURL, prNum: target.PRNumber,
		ticket: target.TicketKey, prMergedAt: target.PRMergedAt, verifiedAt: target.VerifiedAt, notes: target.Notes,
	}
	if req.State != nil {
		p.state = strings.ToLower(strings.TrimSpace(*req.State))
		if p.state == "pr_merged" && p.prMergedAt == "" {
			p.prMergedAt = nowStr
		}
		if p.state == "verified_eliminated" && p.verifiedAt == "" {
			p.verifiedAt = nowStr
		}
		if p.state != "verified_eliminated" {
			p.verifiedAt = ""
		}
	}
	if req.PRURL != nil {
		p.prURL = strings.TrimSpace(*req.PRURL)
	}
	if req.PRNumber != nil {
		p.prNum = *req.PRNumber
	}
	if req.TicketKey != nil {
		p.ticket = strings.TrimSpace(*req.TicketKey)
	}
	if req.Notes != nil {
		p.notes = strings.TrimSpace(*req.Notes)
	}
	return p
}

// UpdateCampaignOrTarget updates campaign metadata and/or one target's remediation state, PR URL, ticket, or notes.
func (s *Store) UpdateCampaignOrTarget(ctx context.Context, id string, req UpdateCampaignRequest, acc AccessContext) (*RemediationCampaign, error) {
	existing, err := s.GetCampaign(ctx, id, acc)
	if err != nil {
		return nil, err
	}
	meta, err := resolveCampaignMetaPatch(existing, req)
	if err != nil {
		return nil, err
	}
	matchedTarget, err := findEditableCampaignTarget(existing, req, acc)
	if err != nil {
		return nil, err
	}

	nowStr := time.Now().UTC().Format(time.RFC3339)
	tenantID := TenantFromContext(ctx)
	err = s.WithTenantTx(ctx, func(tx *sql.Tx) error {
		if _, err := s.txExec(ctx, tx, `
			UPDATE remediation_campaigns
			SET title = ?, description = ?, status = ?, due_date = ?, fixed_version = ?, updated_at = ?
			WHERE tenant_id = ? AND id = ?
		`, meta.title, meta.desc, meta.status, meta.dueDate, meta.fixedVer, nowStr, tenantID, id); err != nil {
			return err
		}
		if matchedTarget == nil {
			return nil
		}
		tp := resolveCampaignTargetPatch(matchedTarget, req, nowStr)
		_, err := s.txExec(ctx, tx, `
			UPDATE campaign_targets
			SET state = ?, pr_url = ?, pr_number = ?, ticket_key = ?, pr_merged_at = ?, verified_at = ?, notes = ?
			WHERE tenant_id = ? AND id = ?
		`, tp.state, tp.prURL, tp.prNum, tp.ticket, tp.prMergedAt, tp.verifiedAt, tp.notes, tenantID, matchedTarget.ID)
		return err
	})
	if err != nil {
		return nil, err
	}
	s.MarkRollupsDirty(ctx)
	return s.GetCampaign(ctx, id, acc)
}

// DeleteCampaign deletes a remediation campaign and its targets for the active tenant.
func (s *Store) DeleteCampaign(ctx context.Context, id string) error {
	tenantID := TenantFromContext(ctx)
	err := s.WithTenantTx(ctx, func(tx *sql.Tx) error {
		if _, err := s.txExec(ctx, tx, `DELETE FROM campaign_targets WHERE tenant_id = ? AND campaign_id = ?`, tenantID, id); err != nil {
			return err
		}
		res, err := s.txExec(ctx, tx, `DELETE FROM remediation_campaigns WHERE tenant_id = ? AND id = ?`, tenantID, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return sql.ErrNoRows
		}
		return nil
	})
	if err == nil {
		s.MarkRollupsDirty(ctx)
	}
	return err
}

type verifiedTargetState struct {
	state, curVer, prMergedAt, verifiedAt, lastSeen, notes string
}

func evaluateCampaignTargetVerification(ctx context.Context, t CampaignTarget, liveStillAffected map[string]discoveredCampaignTarget, gitCfg GitConfig, offline bool, nowStr string, res *VerifyCampaignResult) verifiedTargetState {
	st := verifiedTargetState{
		state: t.State, curVer: t.CurrentVersion, prMergedAt: t.PRMergedAt,
		verifiedAt: t.VerifiedAt, lastSeen: t.LastSeenInProdAt, notes: t.Notes,
	}
	if !offline && t.PRURL != "" && st.state != "pr_merged" && st.state != "stale_deploy" && st.state != "verified_eliminated" {
		if merged, _, checked, gerr := CheckGitPRMerged(ctx, gitCfg, t.PRURL); gerr == nil && checked {
			res.GitPRsChecked++
			if merged {
				st.state = "pr_merged"
				if st.prMergedAt == "" {
					st.prMergedAt = nowStr
				}
			}
		}
	}

	liveHit, stillInProd := liveStillAffected[t.AppID]
	if !stillInProd {
		if st.state != "verified_eliminated" {
			st.state = "verified_eliminated"
			st.verifiedAt = nowStr
			res.VerifiedNow++
		}
		return st
	}

	st.lastSeen = nowStr
	if liveHit.CurrentVersion != "" {
		st.curVer = liveHit.CurrentVersion
	}
	switch st.state {
	case "pr_merged":
		st.state = "stale_deploy"
		if st.prMergedAt == "" {
			st.prMergedAt = nowStr
		}
		if st.notes == "" {
			st.notes = "Merged in Git, NOT deployed in production — old artifact still running live."
		}
		res.StaleDeployFlaggedNow++
	case "verified_eliminated":
		st.state = "detected"
		st.verifiedAt = ""
		res.ReopenedNow++
	}
	return st
}

// VerifyCampaign re-evaluates all targets of campaign id against live production inventory
// and (optionally) GitHub/GitLab PR merge status, automatically transitioning targets to
// `verified_eliminated`, `stale_deploy`, or reopening regressions.
func (s *Store) VerifyCampaign(ctx context.Context, id string, acc AccessContext, gitCfg GitConfig, offline bool) (*VerifyCampaignResult, error) {
	fullCamp, err := s.GetCampaign(ctx, id, AccessContext{})
	if err != nil {
		return nil, err
	}
	if acc.IsTeamScoped() {
		if _, aerr := s.GetCampaign(ctx, id, acc); aerr != nil {
			return nil, aerr
		}
	}

	liveStillAffected, err := s.discoverLiveCampaignTargets(ctx, fullCamp.TargetType, fullCamp.TargetQuery, fullCamp.FixedVersion, AccessContext{})
	if err != nil {
		return nil, err
	}

	nowStr := time.Now().UTC().Format(time.RFC3339)
	tenantID := TenantFromContext(ctx)
	res := &VerifyCampaignResult{}

	err = s.WithTenantTx(ctx, func(tx *sql.Tx) error {
		verifiedTotal := 0
		for _, t := range fullCamp.Targets {
			st := evaluateCampaignTargetVerification(ctx, t, liveStillAffected, gitCfg, offline, nowStr, res)
			if st.state == "verified_eliminated" {
				verifiedTotal++
			}
			if _, uerr := s.txExec(ctx, tx, `
				UPDATE campaign_targets
				SET state = ?, current_version = ?, pr_merged_at = ?, verified_at = ?, last_seen_in_prod_at = ?, notes = ?
				WHERE tenant_id = ? AND id = ?
			`, st.state, st.curVer, st.prMergedAt, st.verifiedAt, st.lastSeen, st.notes, tenantID, t.ID); uerr != nil {
				return uerr
			}
		}

		newStatus := fullCamp.Status
		if len(fullCamp.Targets) > 0 && verifiedTotal == len(fullCamp.Targets) {
			newStatus = "completed"
		} else if fullCamp.Status == "completed" && verifiedTotal < len(fullCamp.Targets) {
			newStatus = "active"
		}
		_, uerr := s.txExec(ctx, tx, `
			UPDATE remediation_campaigns SET status = ?, updated_at = ?
			WHERE tenant_id = ? AND id = ?
		`, newStatus, nowStr, tenantID, id)
		return uerr
	})
	if err != nil {
		return nil, err
	}
	s.MarkRollupsDirty(ctx)

	updated, err := s.GetCampaign(ctx, id, acc)
	if err != nil {
		return nil, err
	}
	res.Campaign = updated
	return res, nil
}

// VerifyCampaignsForApp fast-checks whether any active/completed remediation campaigns target appID
// and automatically verifies elimination, stale_deploy, or regression after snapshot ingestion.
func (s *Store) VerifyCampaignsForApp(ctx context.Context, appID string) {
	if strings.TrimSpace(appID) == "" {
		return
	}
	tenantID := TenantFromContext(ctx)
	rows, err := s.query(ctx, `
		SELECT DISTINCT ct.campaign_id
		FROM campaign_targets ct
		JOIN remediation_campaigns rc ON rc.id = ct.campaign_id AND rc.tenant_id = ct.tenant_id
		WHERE ct.tenant_id = ? AND ct.app_id = ? AND rc.status IN ('active', 'completed')
	`, tenantID, appID)
	if err != nil {
		return
	}
	var campIDs []string
	for rows.Next() {
		var cid string
		if rows.Scan(&cid) == nil && cid != "" {
			campIDs = append(campIDs, cid)
		}
	}
	rows.Close()
	for _, cid := range campIDs {
		_, _ = s.VerifyCampaign(ctx, cid, AccessContext{}, GitConfig{}, true)
	}
}

// CampaignOverviewCounts returns (activeCampaigns, staleDeployTargets) scoped to acc in O(1) SQL queries.
func (s *Store) CampaignOverviewCounts(ctx context.Context, acc AccessContext) (active int, staleTargets int) {
	tenantID := TenantFromContext(ctx)
	if !acc.IsTeamScoped() {
		_ = s.queryRow(ctx, `SELECT COUNT(*) FROM remediation_campaigns WHERE tenant_id = ? AND status = 'active'`, tenantID).Scan(&active)
		_ = s.queryRow(ctx, `SELECT COUNT(*) FROM campaign_targets WHERE tenant_id = ? AND state = 'stale_deploy'`, tenantID).Scan(&staleTargets)
		return active, staleTargets
	}
	camps, err := s.ListCampaigns(ctx, acc)
	if err != nil {
		return 0, 0
	}
	for _, c := range camps {
		if c.Status == "active" {
			active++
		}
		staleTargets += c.StaleDeployCount
	}
	return active, staleTargets
}

func computeCampaignProgress(c *RemediationCampaign) {
	c.TotalTargets = len(c.Targets)
	c.VerifiedCount = 0
	c.StaleDeployCount = 0
	c.PROpenedCount = 0
	for _, t := range c.Targets {
		switch t.State {
		case "verified_eliminated":
			c.VerifiedCount++
		case "stale_deploy":
			c.StaleDeployCount++
		case "pr_opened", "pr_merged":
			c.PROpenedCount++
		}
	}
	if c.TotalTargets > 0 {
		c.ProgressPercent = (c.VerifiedCount * 100) / c.TotalTargets
	} else {
		c.ProgressPercent = 0
	}
}

// --- HTTP Handlers for Closed-Loop Remediation Campaigns ---

func (s *Server) handleListCampaigns(w http.ResponseWriter, r *http.Request) {
	camps, err := s.store.ListCampaigns(r.Context(), s.accessContext(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, camps)
}

func (s *Server) handleCreateCampaign(w http.ResponseWriter, r *http.Request) {
	acc := s.accessContext(r)
	if !acc.CanAdmin && !acc.CanWriteVEX {
		writeError(w, http.StatusForbidden, "current RBAC role is read-only and cannot create remediation campaigns")
		return
	}
	var req CreateCampaignRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid campaign JSON: "+err.Error())
		return
	}
	actor := s.requestActor(r)
	camp, err := s.store.CreateCampaign(r.Context(), req, acc, actor)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit.Record(AuditEvent{
		Action:   "campaign.created",
		Actor:    actor,
		Role:     acc.Role,
		SourceIP: requestSourceIP(r),
		Target:   camp.ID,
		Status:   "ok",
		Details:  map[string]any{"target_type": camp.TargetType, "target_query": camp.TargetQuery, "targets": camp.TotalTargets},
	})
	writeJSON(w, http.StatusCreated, camp)
}

func (s *Server) handleGetCampaign(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	camp, err := s.store.GetCampaign(r.Context(), id, s.accessContext(r))
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "campaign not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, camp)
}

func (s *Server) handleUpdateCampaign(w http.ResponseWriter, r *http.Request) {
	acc := s.accessContext(r)
	if !acc.CanAdmin && !acc.CanWriteVEX {
		writeError(w, http.StatusForbidden, "current RBAC role is read-only and cannot update remediation campaigns")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	var req UpdateCampaignRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid campaign update JSON: "+err.Error())
		return
	}
	camp, err := s.store.UpdateCampaignOrTarget(r.Context(), id, req, acc)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "campaign not found")
		return
	}
	if err != nil {
		if strings.HasPrefix(err.Error(), "forbidden:") {
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit.Record(AuditEvent{
		Action:   "campaign.updated",
		Actor:    s.requestActor(r),
		Role:     acc.Role,
		SourceIP: requestSourceIP(r),
		Target:   id,
		Status:   "ok",
	})
	writeJSON(w, http.StatusOK, camp)
}

func (s *Server) handleDeleteCampaign(w http.ResponseWriter, r *http.Request) {
	acc, ok := s.requireAdminRole(w, r, "DELETE /api/v1/campaigns/{id}")
	if !ok {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if err := s.store.DeleteCampaign(r.Context(), id); errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "campaign not found")
		return
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit.Record(AuditEvent{
		Action:   "campaign.deleted",
		Actor:    s.requestActor(r),
		Role:     acc.Role,
		SourceIP: requestSourceIP(r),
		Target:   id,
		Status:   "ok",
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleVerifyCampaign(w http.ResponseWriter, r *http.Request) {
	acc := s.accessContext(r)
	if !acc.CanAdmin && !acc.CanWriteVEX {
		writeError(w, http.StatusForbidden, "current RBAC role is read-only and cannot trigger campaign verification")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	res, err := s.store.VerifyCampaign(r.Context(), id, acc, s.gitConfig, s.offlineMode || s.enricher.OfflineMode())
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "campaign not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit.Record(AuditEvent{
		Action:   "campaign.verified",
		Actor:    s.requestActor(r),
		Role:     acc.Role,
		SourceIP: requestSourceIP(r),
		Target:   id,
		Status:   "ok",
		Details: map[string]any{
			"verified_now":             res.VerifiedNow,
			"stale_deploy_flagged_now": res.StaleDeployFlaggedNow,
			"reopened_now":             res.ReopenedNow,
		},
	})
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleOpenCampaignTargetPR(w http.ResponseWriter, r *http.Request) {
	acc := s.accessContext(r)
	if !acc.CanAdmin && !acc.CanWriteVEX {
		writeError(w, http.StatusForbidden, "current RBAC role is read-only and cannot open remediation PRs")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	targetID, err := strconv.ParseInt(r.PathValue("targetId"), 10, 64)
	if err != nil || targetID <= 0 {
		writeError(w, http.StatusBadRequest, "invalid targetId")
		return
	}
	camp, err := s.store.GetCampaign(r.Context(), id, acc)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "campaign not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	var target *CampaignTarget
	for i := range camp.Targets {
		if camp.Targets[i].ID == targetID {
			target = &camp.Targets[i]
			break
		}
	}
	if target == nil {
		writeError(w, http.StatusNotFound, "campaign target not found")
		return
	}
	dryRun := r.URL.Query().Get("dry_run") == "1" || r.URL.Query().Get("preview") == "1"
	prRes, err := OpenRemediationPR(r.Context(), s.gitConfig, *camp, *target, dryRun, s.offlineMode || s.enricher.OfflineMode())
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	// If a live PR/Issue was opened, persist pr_url, pr_number, and transition target state to pr_opened
	if prRes.Mode == "live" && prRes.PRURL != "" {
		st := "pr_opened"
		_, _ = s.store.UpdateCampaignOrTarget(r.Context(), id, UpdateCampaignRequest{
			TargetID: targetID,
			State:    &st,
			PRURL:    &prRes.PRURL,
			PRNumber: &prRes.PRNumber,
		}, acc)
	}
	s.audit.Record(AuditEvent{
		Action:   "campaign.pr_requested",
		Actor:    s.requestActor(r),
		Role:     acc.Role,
		SourceIP: requestSourceIP(r),
		Target:   fmt.Sprintf("%s:%d", id, targetID),
		Status:   prRes.Mode,
		Details:  map[string]any{"provider": prRes.Provider, "pr_url": prRes.PRURL},
	})
	writeJSON(w, http.StatusOK, prRes)
}
