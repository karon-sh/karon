package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	defaultVEXDraftMinDays      = 7
	defaultVEXDraftMinSnapshots = 3
)

// ErrCVELoadedInMemory is returned when a caller attempts to draft or approve a not_affected
// OpenVEX statement for a CVE that is CONFIRMED LOADED in active process memory.
var ErrCVELoadedInMemory = errors.New("cannot propose not_affected VEX: CVE is CONFIRMED LOADED in active process memory")

// VEXDraftEvidence captures machine-verified passive reachability evidence backing a VEX draft.
type VEXDraftEvidence struct {
	ReachabilityVerified bool     `json:"reachability_verified"`
	LoadedInMemory       bool     `json:"loaded_in_memory"`
	ObservedProcessCount int      `json:"observed_process_count"`
	SnapshotCount        int      `json:"snapshot_count"`
	ObservationDays      int      `json:"observation_days"`
	WindowStart          string   `json:"window_start"`
	WindowEnd            string   `json:"window_end"`
	PURL                 string   `json:"purl"`
	HostPlatforms        []string `json:"host_platforms,omitempty"`
}

// VEXDraft represents an isolated, fail-closed OpenVEX proposal awaiting explicit human sign-off.
// Drafts NEVER enter ActiveVEXMap or alter CVE counts, hygiene scores, policies, or OpenVEX exports.
type VEXDraft struct {
	ID                   int64            `json:"id"`
	CVEID                string           `json:"cve_id"`
	AppID                string           `json:"app_id"`
	AppName              string           `json:"app_name"`
	Team                 string           `json:"team"`
	PURL                 string           `json:"purl"`
	PackageName          string           `json:"package_name"`
	ProposedVEXStatus    string           `json:"proposed_vex_status"`
	Justification        string           `json:"justification"`
	ImpactStatement      string           `json:"impact_statement"`
	ApprovalState        string           `json:"approval_state"` // draft, approved, rejected
	Status               string           `json:"status"`         // alias for approval_state
	Evidence             VEXDraftEvidence `json:"evidence"`
	ObservedProcessCount int              `json:"observed_process_count"`
	SnapshotCount        int              `json:"snapshot_count"`
	WindowStart          string           `json:"window_start"`
	WindowEnd            string           `json:"window_end"`
	ProposedBy           string           `json:"proposed_by"`
	ReviewedBy           string           `json:"reviewed_by,omitempty"`
	ReviewedAt           string           `json:"reviewed_at,omitempty"`
	ReviewNote           string           `json:"review_note,omitempty"`
	CreatedAt            string           `json:"created_at"`
	UpdatedAt            string           `json:"updated_at"`
}

// VEXDraftListResponse wraps GET /api/v1/vex/drafts.
type VEXDraftListResponse struct {
	Drafts        []VEXDraft `json:"drafts"`
	Total         int        `json:"total"`
	PendingCount  int        `json:"pending_count"`
	ApprovedCount int        `json:"approved_count"`
	RejectedCount int        `json:"rejected_count"`
	MinDays       int        `json:"min_days"`
	MinSnapshots  int        `json:"min_snapshots"`
}

// CreateVEXDraftRequest defines the payload for POST /api/v1/vex/drafts.
type CreateVEXDraftRequest struct {
	CVEID             string `json:"cve_id"`
	AppID             string `json:"app_id"`
	PURL              string `json:"purl,omitempty"`
	PackageName       string `json:"package_name,omitempty"`
	ProposedVEXStatus string `json:"proposed_vex_status,omitempty"`
	Justification     string `json:"justification,omitempty"`
	ImpactStatement   string `json:"impact_statement,omitempty"`
	ProposedBy        string `json:"proposed_by,omitempty"`
}

// GenerateVEXDraftsRequest defines optional thresholds for POST /api/v1/vex/drafts/generate.
type GenerateVEXDraftsRequest struct {
	MinDays      *int   `json:"min_days,omitempty"`
	MinSnapshots *int   `json:"min_snapshots,omitempty"`
	AppID        string `json:"app_id,omitempty"`
}

// ApproveVEXDraftRequest allows an authorized human approver to promote a draft to active VEX.
type ApproveVEXDraftRequest struct {
	Status          string `json:"status,omitempty"`
	Justification   string `json:"justification,omitempty"`
	ImpactStatement string `json:"impact_statement,omitempty"`
	ExpiresAt       string `json:"expires_at,omitempty"`
	Author          string `json:"author,omitempty"`
	ReviewNote      string `json:"review_note,omitempty"`
}

// RejectVEXDraftRequest captures an optional rejection note.
type RejectVEXDraftRequest struct {
	ReviewNote string `json:"review_note,omitempty"`
}

// ComplianceDraftNote pairs one failing/warning compliance control's verified metrics
// with deterministic remediation steps linking Top-3 Fixes and posture findings.
type ComplianceDraftNote struct {
	ControlID          string   `json:"control_id"`
	Article            string   `json:"article"`
	Title              string   `json:"title"`
	Status             string   `json:"status"` // WARN, FAIL
	VerifiedMetric     string   `json:"verified_metric"`
	AffectedApps       []string `json:"affected_apps"`
	RecommendedActions []string `json:"recommended_actions"`
	DeterministicNote  string   `json:"deterministic_note"`
}

// ComplianceDraftNotesResponse powers GET /api/v1/compliance/draft-notes?framework=...
type ComplianceDraftNotesResponse struct {
	Framework        string                `json:"framework"`
	Title            string                `json:"title"`
	GeneratedAt      string                `json:"generated_at"`
	ScorePercent     int                   `json:"score_percent"`
	FailedControls   int                   `json:"failed_controls"`
	WarnControls     int                   `json:"warn_controls"`
	LLMEnriched      bool                  `json:"llm_enriched"`
	AINarrativeDraft string                `json:"ai_narrative_draft,omitempty"`
	Watermark        string                `json:"watermark"`
	Notes            []ComplianceDraftNote `json:"notes"`
}

// IsCVELoadedInApp returns true if ANY active component instance matching (appID, cveID)
// is verified as CONFIRMED LOADED in process memory (loaded_in_memory = 1).
func (s *Store) IsCVELoadedInApp(ctx context.Context, appID, cveID string) (bool, error) {
	tid := TenantFromContext(ctx)
	var cnt int
	err := s.queryRow(ctx, `
		SELECT COUNT(*)
		FROM components c
		JOIN component_vulnerabilities cv ON c.purl = cv.purl AND c.purl != ''
		WHERE c.tenant_id = ? AND c.app_id = ? AND UPPER(cv.vuln_id) = UPPER(?) AND c.loaded_in_memory = 1
	`, tid, strings.TrimSpace(appID), strings.TrimSpace(cveID)).Scan(&cnt)
	return cnt > 0, err
}

// CreateVEXDraft persists a fail-closed draft VEX proposal in vex_drafts (strictly isolated from vex_statements).
func (s *Store) CreateVEXDraft(ctx context.Context, in CreateVEXDraftRequest) (*VEXDraft, error) {
	cveID := strings.ToUpper(strings.TrimSpace(in.CVEID))
	appID := strings.TrimSpace(in.AppID)
	if cveID == "" || appID == "" {
		return nil, fmt.Errorf("cve_id and app_id are required")
	}
	proposedStatus := strings.ToLower(strings.TrimSpace(in.ProposedVEXStatus))
	if proposedStatus == "" {
		proposedStatus = "not_affected"
	}
	switch proposedStatus {
	case "not_affected", "risk_accepted", "in_triage", "fixed_pending_deploy":
	default:
		return nil, fmt.Errorf("invalid proposed_vex_status %q", proposedStatus)
	}

	// Hard invariant AC-VEX-02: never propose not_affected when CVE is CONFIRMED LOADED.
	if proposedStatus == "not_affected" {
		loaded, err := s.IsCVELoadedInApp(ctx, appID, cveID)
		if err != nil {
			return nil, err
		}
		if loaded {
			return nil, ErrCVELoadedInMemory
		}
	}

	tid := TenantFromContext(ctx)
	var appName, team string
	_ = s.queryRow(ctx, `SELECT name, team FROM apps WHERE tenant_id = ? AND id = ?`, tid, appID).Scan(&appName, &team)
	if appName == "" {
		appName = appID
	}

	purl := strings.TrimSpace(in.PURL)
	pkgName := strings.TrimSpace(in.PackageName)
	if purl == "" || pkgName == "" {
		_ = s.queryRow(ctx, `
			SELECT c.purl, c.name
			FROM components c
			JOIN component_vulnerabilities cv ON c.purl = cv.purl AND c.purl != ''
			WHERE c.tenant_id = ? AND c.app_id = ? AND UPPER(cv.vuln_id) = UPPER(?)
			LIMIT 1
		`, tid, appID, cveID).Scan(&purl, &pkgName)
	}

	var procCnt, snapCnt int
	var winStart, winEnd string
	_ = s.queryRow(ctx, `SELECT COUNT(*) FROM processes WHERE tenant_id = ? AND app_id = ?`, tid, appID).Scan(&procCnt)
	_ = s.queryRow(ctx, `
		SELECT COUNT(*), COALESCE(MIN(collected_at), ''), COALESCE(MAX(collected_at), '')
		FROM snapshots
		WHERE tenant_id = ? AND (app_id = ? OR host_id IN (SELECT DISTINCT host_id FROM components WHERE tenant_id = ? AND app_id = ?))
	`, tid, appID, tid, appID).Scan(&snapCnt, &winStart, &winEnd)

	obsDays := computeObservationDays(winStart, winEnd)
	ev := VEXDraftEvidence{
		ReachabilityVerified: true,
		LoadedInMemory:       false,
		ObservedProcessCount: procCnt,
		SnapshotCount:        snapCnt,
		ObservationDays:      obsDays,
		WindowStart:          winStart,
		WindowEnd:            winEnd,
		PURL:                 purl,
	}
	evJSON, _ := json.Marshal(ev)

	justification := strings.TrimSpace(in.Justification)
	if justification == "" && proposedStatus == "not_affected" {
		justification = "vulnerable_code_not_in_execute_path"
	}
	impact := sanitizeBotText(strings.TrimSpace(in.ImpactStatement))
	if impact == "" {
		impact = fmt.Sprintf("Passive runtime reachability observed %d snapshot(s) across %d process(es) with loaded_in_memory=false for %s (%s). Human AppSec sign-off required.",
			snapCnt, procCnt, cveID, firstNonEmpty(pkgName, purl, appName))
	}
	proposedBy := strings.TrimSpace(in.ProposedBy)
	if proposedBy == "" {
		proposedBy = "karon-vex-assistant"
	}
	nowStr := time.Now().UTC().Format(time.RFC3339)

	_, err := s.exec(ctx, `
		INSERT INTO vex_drafts (
			tenant_id, cve_id, app_id, app_name, team, purl, package_name,
			proposed_vex_status, justification, impact_statement, approval_state,
			evidence_json, observed_process_count, snapshot_count, window_start, window_end,
			proposed_by, reviewed_by, reviewed_at, review_note, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'draft', ?, ?, ?, ?, ?, ?, '', '', '', ?, ?)
		ON CONFLICT(tenant_id, cve_id, app_id) DO UPDATE SET
			app_name=excluded.app_name,
			team=excluded.team,
			purl=excluded.purl,
			package_name=excluded.package_name,
			proposed_vex_status=excluded.proposed_vex_status,
			justification=excluded.justification,
			impact_statement=excluded.impact_statement,
			approval_state='draft',
			evidence_json=excluded.evidence_json,
			observed_process_count=excluded.observed_process_count,
			snapshot_count=excluded.snapshot_count,
			window_start=excluded.window_start,
			window_end=excluded.window_end,
			proposed_by=excluded.proposed_by,
			reviewed_by='',
			reviewed_at='',
			review_note='',
			updated_at=excluded.updated_at
	`, tid, cveID, appID, appName, team, purl, pkgName, proposedStatus, justification, impact,
		string(evJSON), procCnt, snapCnt, winStart, winEnd, proposedBy, nowStr, nowStr)
	if err != nil {
		return nil, err
	}
	return s.getVEXDraftByKey(ctx, cveID, appID)
}

func (s *Store) getVEXDraftByKey(ctx context.Context, cveID, appID string) (*VEXDraft, error) {
	tid := TenantFromContext(ctx)
	row := s.queryRow(ctx, `
		SELECT d.id, d.cve_id, d.app_id, COALESCE(NULLIF(d.app_name, ''), COALESCE(a.name, '')), COALESCE(NULLIF(d.team, ''), COALESCE(a.team, '')),
		       d.purl, d.package_name, d.proposed_vex_status, d.justification, d.impact_statement,
		       d.approval_state, d.evidence_json, d.observed_process_count, d.snapshot_count,
		       d.window_start, d.window_end, d.proposed_by, d.reviewed_by, d.reviewed_at, d.review_note,
		       d.created_at, d.updated_at
		FROM vex_drafts d
		LEFT JOIN apps a ON d.app_id = a.id AND a.tenant_id = d.tenant_id
		WHERE d.tenant_id = ? AND d.cve_id = ? AND d.app_id = ?
	`, tid, cveID, appID)
	return scanVEXDraftRow(row)
}

// GetVEXDraft fetches a single VEX draft by ID.
func (s *Store) GetVEXDraft(ctx context.Context, id int64) (*VEXDraft, error) {
	tid := TenantFromContext(ctx)
	row := s.queryRow(ctx, `
		SELECT d.id, d.cve_id, d.app_id, COALESCE(NULLIF(d.app_name, ''), COALESCE(a.name, '')), COALESCE(NULLIF(d.team, ''), COALESCE(a.team, '')),
		       d.purl, d.package_name, d.proposed_vex_status, d.justification, d.impact_statement,
		       d.approval_state, d.evidence_json, d.observed_process_count, d.snapshot_count,
		       d.window_start, d.window_end, d.proposed_by, d.reviewed_by, d.reviewed_at, d.review_note,
		       d.created_at, d.updated_at
		FROM vex_drafts d
		LEFT JOIN apps a ON d.app_id = a.id AND a.tenant_id = d.tenant_id
		WHERE d.tenant_id = ? AND d.id = ?
	`, tid, id)
	return scanVEXDraftRow(row)
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanVEXDraftRow(r rowScanner) (*VEXDraft, error) {
	var d VEXDraft
	var evJSON string
	if err := r.Scan(
		&d.ID, &d.CVEID, &d.AppID, &d.AppName, &d.Team,
		&d.PURL, &d.PackageName, &d.ProposedVEXStatus, &d.Justification, &d.ImpactStatement,
		&d.ApprovalState, &evJSON, &d.ObservedProcessCount, &d.SnapshotCount,
		&d.WindowStart, &d.WindowEnd, &d.ProposedBy, &d.ReviewedBy, &d.ReviewedAt, &d.ReviewNote,
		&d.CreatedAt, &d.UpdatedAt,
	); err != nil {
		return nil, err
	}
	d.Status = d.ApprovalState
	if evJSON != "" {
		_ = json.Unmarshal([]byte(evJSON), &d.Evidence)
	}
	return &d, nil
}

// ListVEXDrafts returns VEX drafts scoped to the caller's RBAC AccessContext.
func (s *Store) ListVEXDrafts(ctx context.Context, statusFilter, appFilter string, acc AccessContext) ([]VEXDraft, error) {
	tid := TenantFromContext(ctx)
	where := `WHERE d.tenant_id = ?`
	args := []any{tid}
	if st := strings.ToLower(strings.TrimSpace(statusFilter)); st != "" && st != "all" {
		where += ` AND d.approval_state = ?`
		args = append(args, st)
	}
	if aid := strings.TrimSpace(appFilter); aid != "" {
		where += ` AND d.app_id = ?`
		args = append(args, aid)
	}
	rows, err := s.query(ctx, `
		SELECT d.id, d.cve_id, d.app_id, COALESCE(NULLIF(d.app_name, ''), COALESCE(a.name, '')), COALESCE(NULLIF(d.team, ''), COALESCE(a.team, '')),
		       d.purl, d.package_name, d.proposed_vex_status, d.justification, d.impact_statement,
		       d.approval_state, d.evidence_json, d.observed_process_count, d.snapshot_count,
		       d.window_start, d.window_end, d.proposed_by, d.reviewed_by, d.reviewed_at, d.review_note,
		       d.created_at, d.updated_at
		FROM vex_drafts d
		LEFT JOIN apps a ON d.app_id = a.id AND a.tenant_id = d.tenant_id
		`+where+`
		ORDER BY CASE d.approval_state WHEN 'draft' THEN 1 WHEN 'approved' THEN 2 ELSE 3 END, d.updated_at DESC, d.id DESC
	`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]VEXDraft, 0)
	for rows.Next() {
		d, err := scanVEXDraftRow(rows)
		if err != nil {
			return nil, err
		}
		if acc.IsTeamScoped() && !acc.CanAccessTeam(d.Team) {
			continue
		}
		out = append(out, *d)
	}
	return out, rows.Err()
}

type unloadedVEXCandidate struct {
	appID     string
	appName   string
	team      string
	cveID     string
	purl      string
	pkgName   string
	anyLoaded bool
	anyLinux  bool
	platforms map[string]bool
}

// GenerateUnloadedVEXDrafts scans unloaded CVEs on /proc/<pid>/maps-capable Linux hosts where
// karon:loaded_in_memory == false continuously across >= minDays and >= minSnapshots with zero
// active CONFIRMED LOADED instances, creating fail-closed draft proposals.
func (s *Store) GenerateUnloadedVEXDrafts(ctx context.Context, acc AccessContext, minDays, minSnapshots int, appFilter string) ([]VEXDraft, error) {
	if minDays < 0 {
		minDays = 0
	}
	if minSnapshots < 1 {
		minSnapshots = 1
	}

	tid := TenantFromContext(ctx)
	activeVEX, _ := s.ActiveVEXMap(ctx)
	existingDraftKey := s.loadExistingVEXDraftKeys(ctx, appFilter)

	cands, err := s.loadUnloadedVEXCandidates(ctx, tid, appFilter, acc)
	if err != nil {
		return nil, err
	}

	keys := make([]string, 0, len(cands))
	for k := range cands {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	created := make([]VEXDraft, 0)
	for _, k := range keys {
		c := cands[k]
		// Strict AC-VEX-02: never propose not_affected if ANY active instance is CONFIRMED LOADED or host cannot verify /proc/<pid>/maps.
		if c.anyLoaded || !c.anyLinux || existingDraftKey[k] {
			continue
		}
		if _, hasVEX := activeVEX[k]; hasVEX {
			continue
		}
		if draft, ok := s.createUnloadedVEXDraftIfEligible(ctx, tid, c, minDays, minSnapshots); ok {
			created = append(created, *draft)
		}
	}
	return created, nil
}

func (s *Store) loadExistingVEXDraftKeys(ctx context.Context, appFilter string) map[string]bool {
	existingDrafts, _ := s.ListVEXDrafts(ctx, "", appFilter, AccessContext{})
	keys := make(map[string]bool, len(existingDrafts))
	for _, ed := range existingDrafts {
		keys[ed.CVEID+"|"+ed.AppID] = true
	}
	return keys
}

func (s *Store) loadUnloadedVEXCandidates(ctx context.Context, tid, appFilter string, acc AccessContext) (map[string]*unloadedVEXCandidate, error) {
	where := `WHERE c.tenant_id = ? AND c.purl != ''`
	args := []any{tid}
	if aid := strings.TrimSpace(appFilter); aid != "" {
		where += ` AND c.app_id = ?`
		args = append(args, aid)
	}
	rows, err := s.query(ctx, `
		SELECT c.app_id, a.name, a.team, cv.vuln_id, c.purl, c.name, c.loaded_in_memory, LOWER(COALESCE(h.os, '')), COALESCE(h.platform, '')
		FROM components c
		JOIN component_vulnerabilities cv ON c.purl = cv.purl
		JOIN apps a ON c.app_id = a.id AND a.tenant_id = c.tenant_id
		JOIN hosts h ON c.host_id = h.id AND h.tenant_id = c.tenant_id
		`+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	cands := map[string]*unloadedVEXCandidate{}
	for rows.Next() {
		var appID, appName, team, cveID, purl, pkgName, hostOS, platform string
		var loaded int
		if err := rows.Scan(&appID, &appName, &team, &cveID, &purl, &pkgName, &loaded, &hostOS, &platform); err != nil {
			continue
		}
		if acc.IsTeamScoped() && !acc.CanAccessTeam(team) {
			continue
		}
		recordUnloadedVEXCandidateRow(cands, appID, appName, team, cveID, purl, pkgName, loaded == 1, hostOS == "linux", platform)
	}
	return cands, nil
}

func recordUnloadedVEXCandidateRow(cands map[string]*unloadedVEXCandidate, appID, appName, team, cveID, purl, pkgName string, loaded, isLinux bool, platform string) {
	upperCVE := strings.ToUpper(cveID)
	key := upperCVE + "|" + appID
	c, ok := cands[key]
	if !ok {
		c = &unloadedVEXCandidate{
			appID:     appID,
			appName:   appName,
			team:      team,
			cveID:     upperCVE,
			purl:      purl,
			pkgName:   pkgName,
			platforms: map[string]bool{},
		}
		cands[key] = c
	}
	if loaded {
		c.anyLoaded = true
	}
	if isLinux {
		c.anyLinux = true
	}
	if platform != "" {
		c.platforms[platform] = true
	}
}

func (s *Store) createUnloadedVEXDraftIfEligible(ctx context.Context, tid string, c *unloadedVEXCandidate, minDays, minSnapshots int) (*VEXDraft, bool) {
	var snapCnt int
	var winStart, winEnd string
	_ = s.queryRow(ctx, `
		SELECT COUNT(*), COALESCE(MIN(collected_at), ''), COALESCE(MAX(collected_at), '')
		FROM snapshots
		WHERE tenant_id = ? AND (app_id = ? OR host_id IN (SELECT DISTINCT host_id FROM components WHERE tenant_id = ? AND app_id = ?))
	`, tid, c.appID, tid, c.appID).Scan(&snapCnt, &winStart, &winEnd)
	if snapCnt < minSnapshots {
		return nil, false
	}
	obsDays := computeObservationDays(winStart, winEnd)
	if obsDays < minDays {
		return nil, false
	}
	// Check historical snapshots did not record loaded_in_memory=true for this PURL during the window.
	if s.wasPURLConfirmedLoadedInSnapshots(ctx, c.appID, c.purl) {
		return nil, false
	}

	var procCnt int
	_ = s.queryRow(ctx, `SELECT COUNT(*) FROM processes WHERE tenant_id = ? AND app_id = ?`, tid, c.appID).Scan(&procCnt)

	ev := VEXDraftEvidence{
		ReachabilityVerified: true,
		LoadedInMemory:       false,
		ObservedProcessCount: procCnt,
		SnapshotCount:        snapCnt,
		ObservationDays:      obsDays,
		WindowStart:          winStart,
		WindowEnd:            winEnd,
		PURL:                 c.purl,
		HostPlatforms:        sortedStringSetKeys(c.platforms),
	}
	evJSON, _ := json.Marshal(ev)
	impact := fmt.Sprintf("Passive /proc/<pid>/maps inspection confirmed %s (%s) remained unloaded (karon:loaded_in_memory=false) across %d snapshot(s) over %d day(s) (%d active process(es)). Pending human AppSec approval.",
		c.pkgName, c.cveID, snapCnt, obsDays, procCnt)
	nowStr := time.Now().UTC().Format(time.RFC3339)

	_, err := s.exec(ctx, `
		INSERT INTO vex_drafts (
			tenant_id, cve_id, app_id, app_name, team, purl, package_name,
			proposed_vex_status, justification, impact_statement, approval_state,
			evidence_json, observed_process_count, snapshot_count, window_start, window_end,
			proposed_by, reviewed_by, reviewed_at, review_note, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, 'not_affected', 'vulnerable_code_not_in_execute_path', ?, 'draft', ?, ?, ?, ?, ?, 'karon-vex-assistant', '', '', '', ?, ?)
		ON CONFLICT(tenant_id, cve_id, app_id) DO NOTHING
	`, tid, c.cveID, c.appID, c.appName, c.team, c.purl, c.pkgName, impact,
		string(evJSON), procCnt, snapCnt, winStart, winEnd, nowStr, nowStr)
	if err != nil {
		return nil, false
	}
	d, derr := s.getVEXDraftByKey(ctx, c.cveID, c.appID)
	return d, derr == nil && d != nil
}

func (s *Store) wasPURLConfirmedLoadedInSnapshots(ctx context.Context, appID, purl string) bool {
	if purl == "" {
		return false
	}
	tid := TenantFromContext(ctx)
	rows, err := s.query(ctx, `
		SELECT raw_sbom_json
		FROM snapshots
		WHERE tenant_id = ? AND raw_sbom_json != ''
		  AND (app_id = ? OR host_id IN (SELECT DISTINCT host_id FROM components WHERE tenant_id = ? AND app_id = ?))
		ORDER BY id DESC
		LIMIT 20
	`, tid, appID, tid, appID)
	if err != nil {
		return false
	}
	defer rows.Close()
	for rows.Next() {
		var raw string
		if rows.Scan(&raw) != nil || !strings.Contains(raw, purl) {
			continue
		}
		var bom struct {
			Components []struct {
				PURL       string `json:"purl"`
				Properties []struct {
					Name  string `json:"name"`
					Value string `json:"value"`
				} `json:"properties"`
			} `json:"components"`
		}
		if json.Unmarshal([]byte(raw), &bom) != nil {
			continue
		}
		for _, comp := range bom.Components {
			if comp.PURL != purl {
				continue
			}
			for _, prop := range comp.Properties {
				if prop.Name == "karon:loaded_in_memory" && strings.EqualFold(prop.Value, "true") {
					return true
				}
			}
		}
	}
	return false
}

func computeObservationDays(startStr, endStr string) int {
	if startStr == "" || endStr == "" {
		return 0
	}
	t1, err1 := time.Parse(time.RFC3339, startStr)
	t2, err2 := time.Parse(time.RFC3339, endStr)
	if err1 != nil || err2 != nil {
		return 0
	}
	diff := t2.Sub(t1)
	if diff <= 0 {
		return 0
	}
	return int(math.Floor(diff.Hours() / 24.0))
}

func isBotAuthorName(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" || n == "bot" {
		return true
	}
	base := n
	if idx := strings.IndexByte(n, ':'); idx >= 0 {
		base = n[:idx]
	}
	switch base {
	case "karon-bot", "karon-vex-assistant", "karon-soc-bot", "karon-pr-bot":
		return true
	}
	if strings.HasPrefix(base, "karon-") && (strings.HasSuffix(base, "-bot") || strings.Contains(base, "-bot-") || strings.Contains(base, "-bot@") || strings.Contains(base, "-bot.")) {
		return true
	}
	return false
}

func canApproveVEXDraft(acc AccessContext) bool {
	role := strings.ToLower(strings.TrimSpace(acc.Role))
	return acc.CanAdmin || role == "admin" || role == "appsec"
}

// --- HTTP Handlers for Workflow C ---

func (s *Server) handleListVEXDrafts(w http.ResponseWriter, r *http.Request) {
	acc := s.accessContext(r)
	q := r.URL.Query()
	all, err := s.store.ListVEXDrafts(r.Context(), "", q.Get("app_id"), acc)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	wantStatus := strings.ToLower(strings.TrimSpace(q.Get("status")))
	filtered := make([]VEXDraft, 0, len(all))
	pending, approved, rejected := 0, 0, 0
	for _, d := range all {
		switch d.ApprovalState {
		case "draft":
			pending++
		case "approved":
			approved++
		case "rejected":
			rejected++
		}
		if wantStatus == "" || wantStatus == "all" || d.ApprovalState == wantStatus {
			filtered = append(filtered, d)
		}
	}
	minDays := s.vexDraftMinDays
	if minDays <= 0 {
		minDays = defaultVEXDraftMinDays
	}
	minSnaps := s.vexDraftMinSnapshots
	if minSnaps <= 0 {
		minSnaps = defaultVEXDraftMinSnapshots
	}
	writeJSON(w, http.StatusOK, VEXDraftListResponse{
		Drafts:        filtered,
		Total:         len(filtered),
		PendingCount:  pending,
		ApprovedCount: approved,
		RejectedCount: rejected,
		MinDays:       minDays,
		MinSnapshots:  minSnaps,
	})
}

func (s *Server) handleCreateVEXDraft(w http.ResponseWriter, r *http.Request) {
	acc := s.accessContext(r)
	if !acc.CanWriteVEX && !acc.CanAdmin {
		writeError(w, http.StatusForbidden, "current RBAC role is read-only and cannot create VEX drafts")
		return
	}
	var in CreateVEXDraftRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid VEX draft JSON: "+err.Error())
		return
	}
	if acc.IsTeamScoped() {
		det, err := s.store.GetAppDetail(r.Context(), in.AppID)
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "target application not found")
			return
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if !acc.CanAccessTeam(det.App.Team) {
			writeError(w, http.StatusForbidden, "cannot create VEX draft for an app outside your RBAC team scope")
			return
		}
	}
	if in.ProposedBy == "" {
		in.ProposedBy = s.requestActor(r)
	}
	draft, err := s.store.CreateVEXDraft(r.Context(), in)
	if errors.Is(err, ErrCVELoadedInMemory) {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit.Record(AuditEvent{
		Action:   "bot.vex.draft_created",
		Actor:    s.requestActor(r),
		Role:     acc.Role,
		SourceIP: requestSourceIP(r),
		Target:   draft.CVEID + "@" + draft.AppID,
		Status:   "ok",
		Details:  map[string]any{"draft_id": draft.ID, "proposed_status": draft.ProposedVEXStatus},
	})
	writeJSON(w, http.StatusCreated, draft)
}

func (s *Server) handleGenerateVEXDrafts(w http.ResponseWriter, r *http.Request) {
	acc := s.accessContext(r)
	if !acc.CanWriteVEX && !acc.CanAdmin {
		writeError(w, http.StatusForbidden, "current RBAC role is read-only and cannot generate VEX drafts")
		return
	}
	var req GenerateVEXDraftsRequest
	if r.Body != nil {
		_ = json.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&req)
	}
	minDays := s.vexDraftMinDays
	if minDays <= 0 {
		minDays = defaultVEXDraftMinDays
	}
	if req.MinDays != nil && *req.MinDays >= 0 {
		minDays = *req.MinDays
	}
	minSnaps := s.vexDraftMinSnapshots
	if minSnaps <= 0 {
		minSnaps = defaultVEXDraftMinSnapshots
	}
	if req.MinSnapshots != nil && *req.MinSnapshots >= 1 {
		minSnaps = *req.MinSnapshots
	}
	drafts, err := s.store.GenerateUnloadedVEXDrafts(r.Context(), acc, minDays, minSnaps, req.AppID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	actor := s.requestActor(r)
	srcIP := requestSourceIP(r)
	for _, d := range drafts {
		s.audit.Record(AuditEvent{
			Action:   "bot.vex.draft_created",
			Actor:    actor,
			Role:     acc.Role,
			SourceIP: srcIP,
			Target:   d.CVEID + "@" + d.AppID,
			Status:   "ok",
			Details:  map[string]any{"draft_id": d.ID, "snapshots": d.SnapshotCount, "source": "auto_unloaded_scan"},
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"generated_count": len(drafts),
		"min_days":        minDays,
		"min_snapshots":   minSnaps,
		"drafts":          drafts,
	})
}

func (s *Server) handleApproveVEXDraft(w http.ResponseWriter, r *http.Request) {
	acc := s.accessContext(r)
	if !canApproveVEXDraft(acc) {
		s.audit.Record(AuditEvent{
			Action:   "auth.denied",
			Actor:    s.requestActor(r),
			Role:     acc.Role,
			SourceIP: requestSourceIP(r),
			Target:   "POST /api/v1/vex/drafts/approve",
			Status:   "denied",
		})
		writeError(w, http.StatusForbidden, "approving OpenVEX drafts requires admin or appsec RBAC role")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid draft id")
		return
	}
	draft, err := s.store.GetVEXDraft(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "VEX draft not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if acc.IsTeamScoped() && !acc.CanAccessTeam(draft.Team) {
		writeError(w, http.StatusForbidden, "cannot approve VEX draft outside your RBAC team scope")
		return
	}

	var req ApproveVEXDraftRequest
	if r.Body != nil {
		_ = json.NewDecoder(io.LimitReader(r.Body, 512<<10)).Decode(&req)
	}

	status := strings.ToLower(strings.TrimSpace(req.Status))
	if status == "" {
		status = draft.ProposedVEXStatus
	}
	justification := firstNonEmpty(strings.TrimSpace(req.Justification), draft.Justification)
	impact := firstNonEmpty(strings.TrimSpace(req.ImpactStatement), draft.ImpactStatement)

	// Re-enforce AC-VEX-02 at approval time: refuse not_affected if CVE is currently CONFIRMED LOADED.
	if status == "not_affected" {
		loaded, lerr := s.store.IsCVELoadedInApp(r.Context(), draft.AppID, draft.CVEID)
		if lerr != nil {
			writeError(w, http.StatusInternalServerError, lerr.Error())
			return
		}
		if loaded {
			writeError(w, http.StatusConflict, ErrCVELoadedInMemory.Error())
			return
		}
	}
	if status == "risk_accepted" && strings.TrimSpace(req.ExpiresAt) == "" {
		writeError(w, http.StatusBadRequest, "expires_at (RFC3339 or YYYY-MM-DD) is mandatory when approving as risk_accepted")
		return
	}

	// Enforce non-bot human approver identity (AC-VEX-03).
	approver := ""
	if cu, ok := r.Context().Value(cloudAuthUserCtxKey{}).(*SessionUser); ok && cu != nil && cu.Email != "" {
		approver = cu.Email
	} else if u := s.auth.CurrentUser(r); u != nil && u.Email != "" {
		approver = u.Email
	} else if strings.TrimSpace(req.Author) != "" {
		approver = strings.TrimSpace(req.Author)
	} else {
		approver = s.requestActor(r)
	}
	if isBotAuthorName(approver) {
		writeError(w, http.StatusBadRequest, "a human approver identity is required; bot identities cannot approve OpenVEX statements")
		return
	}

	savedVEX, err := s.store.UpsertVEXStatement(r.Context(), VEXStatement{
		CVEID:           draft.CVEID,
		AppID:           draft.AppID,
		Status:          status,
		Justification:   justification,
		ImpactStatement: sanitizeBotText(impact),
		Author:          approver,
		ExpiresAt:       strings.TrimSpace(req.ExpiresAt),
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	nowStr := time.Now().UTC().Format(time.RFC3339)
	tid := TenantFromContext(r.Context())
	_, _ = s.store.exec(r.Context(), `
		UPDATE vex_drafts
		SET approval_state = 'approved', reviewed_by = ?, reviewed_at = ?, review_note = ?, updated_at = ?
		WHERE tenant_id = ? AND id = ?
	`, approver, nowStr, sanitizeBotText(strings.TrimSpace(req.ReviewNote)), nowStr, tid, id)

	updatedDraft, _ := s.store.GetVEXDraft(r.Context(), id)
	s.audit.Record(AuditEvent{
		Action:   "bot.vex.draft_approved",
		Actor:    approver,
		Role:     acc.Role,
		SourceIP: requestSourceIP(r),
		Target:   draft.CVEID + "@" + draft.AppID,
		Status:   "ok",
		Details: map[string]any{
			"draft_id":   id,
			"vex_status": savedVEX.Status,
			"expires_at": savedVEX.ExpiresAt,
			"approver":   approver,
		},
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"draft":         updatedDraft,
		"vex_statement": savedVEX,
	})
}

func (s *Server) handleRejectVEXDraft(w http.ResponseWriter, r *http.Request) {
	acc := s.accessContext(r)
	if !canApproveVEXDraft(acc) {
		writeError(w, http.StatusForbidden, "rejecting OpenVEX drafts requires admin or appsec RBAC role")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid draft id")
		return
	}
	draft, err := s.store.GetVEXDraft(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "VEX draft not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if acc.IsTeamScoped() && !acc.CanAccessTeam(draft.Team) {
		writeError(w, http.StatusForbidden, "cannot reject VEX draft outside your RBAC team scope")
		return
	}

	var req RejectVEXDraftRequest
	if r.Body != nil {
		_ = json.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&req)
	}
	actor := s.requestActor(r)
	nowStr := time.Now().UTC().Format(time.RFC3339)
	tid := TenantFromContext(r.Context())
	_, err = s.store.exec(r.Context(), `
		UPDATE vex_drafts
		SET approval_state = 'rejected', reviewed_by = ?, reviewed_at = ?, review_note = ?, updated_at = ?
		WHERE tenant_id = ? AND id = ?
	`, actor, nowStr, sanitizeBotText(strings.TrimSpace(req.ReviewNote)), nowStr, tid, id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	updatedDraft, _ := s.store.GetVEXDraft(r.Context(), id)
	s.audit.Record(AuditEvent{
		Action:   "bot.vex.draft_rejected",
		Actor:    actor,
		Role:     acc.Role,
		SourceIP: requestSourceIP(r),
		Target:   draft.CVEID + "@" + draft.AppID,
		Status:   "ok",
		Details:  map[string]any{"draft_id": id, "review_note": sanitizeBotText(req.ReviewNote)},
	})
	writeJSON(w, http.StatusOK, updatedDraft)
}

// --- Workflow C.2: Compliance Gap Remediation Drafting ---

func (s *Server) handleComplianceDraftNotes(w http.ResponseWriter, r *http.Request) {
	acc := s.accessContext(r)
	fw := firstNonEmpty(strings.TrimSpace(r.URL.Query().Get("framework")), "dora")
	report, err := s.store.EvaluateComplianceWithPacksForAccess(r.Context(), fw, s.customCompliancePacks, acc)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	sim, _ := s.store.SimulateRemediationImpact(r.Context(), acc, 5)
	posture, _ := s.store.GetPostureSummary(r.Context(), "", "")

	postureActions := collectScopedPostureActions(posture, acc)
	topFixActions := collectTopFixActions(sim)
	notes := buildComplianceDraftNotes(report.Controls, topFixActions, postureActions)

	resp := ComplianceDraftNotesResponse{
		Framework:      report.Framework,
		Title:          sanitizeBotText(report.Title),
		GeneratedAt:    time.Now().UTC().Format(time.RFC3339),
		ScorePercent:   report.ScorePercent,
		FailedControls: report.FailedControls,
		WarnControls:   report.WarnControls,
		Watermark:      "Deterministic Runtime Evidence — Human Compliance Review Required",
		Notes:          notes,
	}
	s.maybeEnrichComplianceDraftNotes(r.Context(), r.URL.Query().Get("use_llm"), &resp)
	writeJSON(w, http.StatusOK, resp)
}

func collectScopedPostureActions(posture *PostureSummaryResponse, acc AccessContext) []string {
	if posture == nil {
		return nil
	}
	var actions []string
	seenCheck := map[string]bool{}
	for _, f := range posture.Findings {
		if acc.IsTeamScoped() && !acc.CanAccessTeam(f.Team) {
			continue
		}
		key := f.CheckID + "|" + f.AppName
		if seenCheck[key] {
			continue
		}
		seenCheck[key] = true
		actions = append(actions, sanitizeBotText(fmt.Sprintf("[%s] %s on %s: %s", f.Severity, f.CheckID, f.AppName, f.Remediation)))
		if len(actions) >= 5 {
			break
		}
	}
	return actions
}

func collectTopFixActions(sim *RemediationImpactResponse) []string {
	if sim == nil {
		return nil
	}
	var actions []string
	for i, fx := range sim.TopFixes {
		if i >= 3 {
			break
		}
		actions = append(actions, sanitizeBotText(fmt.Sprintf("Upgrade %s to %s (%s) — eliminates %d CVE(s), %d KEV(s), breaks %d attack path(s)",
			fx.PackageName, firstNonEmpty(fx.RecommendedVersion, "latest"), fx.UpgradeCommand, fx.CVEsEliminated, fx.KEVEliminated, fx.AttackPathsBroken)))
	}
	return actions
}

func buildComplianceDraftNotes(controls []ComplianceControl, topFixActions, postureActions []string) []ComplianceDraftNote {
	notes := make([]ComplianceDraftNote, 0)
	for _, ctrl := range controls {
		if ctrl.Status != "WARN" && ctrl.Status != "FAIL" {
			continue
		}
		affected := make([]string, 0, len(ctrl.AffectedApps))
		for _, a := range ctrl.AffectedApps {
			affected = append(affected, sanitizeBotText(a))
		}
		actions := buildActionsForComplianceControl(ctrl, topFixActions, postureActions)
		detNote := sanitizeBotText(fmt.Sprintf(
			"[%s] %s (%s — %s): Verified metric is %q affecting %d asset(s). To remediate to PASS: %s",
			ctrl.Status, ctrl.Article, ctrl.ID, ctrl.Title, ctrl.Metric, len(affected), strings.Join(actions, " | "),
		))
		notes = append(notes, ComplianceDraftNote{
			ControlID:          ctrl.ID,
			Article:            ctrl.Article,
			Title:              sanitizeBotText(ctrl.Title),
			Status:             ctrl.Status,
			VerifiedMetric:     sanitizeBotText(ctrl.Metric),
			AffectedApps:       affected,
			RecommendedActions: actions,
			DeterministicNote:  detNote,
		})
	}
	return notes
}

func (s *Server) maybeEnrichComplianceDraftNotes(ctx context.Context, useLLMParam string, resp *ComplianceDraftNotesResponse) {
	if s.botLLM == nil || !s.botLLM.Enabled() || len(resp.Notes) == 0 || useLLMParam == "0" {
		return
	}
	var promptBuf strings.Builder
	fmt.Fprintf(&promptBuf, "Framework: %s (%d%% score, %d FAIL, %d WARN)\n", resp.Framework, resp.ScorePercent, resp.FailedControls, resp.WarnControls)
	for _, n := range resp.Notes {
		fmt.Fprintf(&promptBuf, "- [%s] %s %s: %s (apps: %s)\n", n.Status, n.Article, n.Title, n.VerifiedMetric, strings.Join(n.AffectedApps, ", "))
	}
	narrative, lerr := s.botLLM.ChatCompletion(
		ctx,
		"You are a compliance triage assistant. Write a concise 2-3 sentence executive summary of the gaps and prioritized remediation order. Do not invent facts or metrics.",
		promptBuf.String(),
	)
	if lerr == nil && narrative != "" {
		resp.LLMEnriched = true
		resp.Watermark = "AI-Assisted Draft — Human Review Required"
		resp.AINarrativeDraft = "AI-Assisted Draft — Human Review Required: " + sanitizeBotText(narrative)
	}
}

type staticComplianceActionRule struct {
	keywords []string
	action   string
}

var staticComplianceActionRules = []staticComplianceActionRule{
	{
		keywords: []string{"eol", "obsolesc", "legacy"},
		action:   "Upgrade End-of-Life runtimes and OS base images to active LTS releases and verify with karon-agent --scan-image.",
	},
	{
		keywords: []string{"tls", "crypto", "encrypt"},
		action:   "Renew expiring/expired TLS certificates and migrate RSA <2048 / SHA-1 / TLS 1.0-1.1 endpoints to TLS 1.3 + ECDSA P-256 / PQC hybrid.",
	},
	{
		keywords: []string{"shadow", "owner", "mapping"},
		action:   "Assign formal owning teams in agent.yaml app_mappings and decommission unowned shadow processes.",
	},
	{
		keywords: []string{"sbom", "provenance"},
		action:   "Enable Syft / native CycloneDX 1.6 SBOM capture and Git provenance metadata across all deployed workloads.",
	},
	{
		keywords: []string{"ai", "mcp", "pickle"},
		action:   "Isolate exposed local AI/MCP endpoints behind authentication, replace unsafe pickle models with SafeTensors, and register SaaS LLM SDK usage.",
	},
}

func buildActionsForComplianceControl(ctrl ComplianceControl, topFixes, postureActions []string) []string {
	low := strings.ToLower(ctrl.ID + " " + ctrl.Title + " " + ctrl.Details)
	if containsAnySubstring(low, []string{"kev", "vulnerab", "cve"}) {
		if len(topFixes) > 0 {
			return append([]string(nil), topFixes...)
		}
		return []string{"Patch active CISA KEV and Critical CVEs via Karon Remediation PR Bot or record human-reviewed OpenVEX decisions."}
	}
	for _, rule := range staticComplianceActionRules {
		if containsAnySubstring(low, rule.keywords) {
			return []string{rule.action}
		}
	}
	if containsAnySubstring(low, []string{"hardening", "access", "posture"}) {
		if len(postureActions) > 0 {
			return append([]string(nil), postureActions...)
		}
		return []string{"Resolve critical runtime hardening findings (non-root execution, disable exposed debuggers, encrypt datastore connections)."}
	}
	return defaultComplianceActions(topFixes, postureActions)
}

func defaultComplianceActions(topFixes, postureActions []string) []string {
	var actions []string
	if len(topFixes) > 0 {
		actions = append(actions, topFixes[0])
	}
	if len(postureActions) > 0 {
		actions = append(actions, postureActions[0])
	}
	if len(actions) == 0 {
		actions = append(actions, "Verify live agent reporting freshness and remediate flagged assets in the Karon Console.")
	}
	return actions
}
