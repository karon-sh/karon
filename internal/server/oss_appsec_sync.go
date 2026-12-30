package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

// DependencyTrackConfig configures optional OWASP Dependency-Track BOM upload sync.
type DependencyTrackConfig struct {
	BaseURL         string // e.g. https://dtrack.acme.com (KARON_DTRACK_URL)
	APIKey          string // Dependency-Track X-Api-Key (KARON_DTRACK_API_KEY)
	AutoCreate      bool   // Create project if missing (KARON_DTRACK_AUTO_CREATE, default true)
	AllowPrivateNet bool   // Opt-in for RFC1918/loopback targets (KARON_DTRACK_ALLOW_PRIVATE_NET)
}

// Enabled reports whether live OWASP Dependency-Track credentials are configured.
func (c DependencyTrackConfig) Enabled() bool {
	return strings.TrimSpace(c.BaseURL) != "" && strings.TrimSpace(c.APIKey) != ""
}

// DependencyTrackSyncRequest models optional request parameters for POST /api/v1/integrations/dependency-track/sync.
type DependencyTrackSyncRequest struct {
	AppID       string `json:"app_id,omitempty"`
	SpecVersion string `json:"spec_version,omitempty"` // "1.5" or "1.6" (default "1.6")
}

// DependencyTrackBOMItem describes one CycloneDX BOM payload prepared or uploaded to Dependency-Track.
type DependencyTrackBOMItem struct {
	AppID          string `json:"app_id"`
	ProjectName    string `json:"project_name"`
	ProjectVersion string `json:"project_version"`
	AutoCreate     bool   `json:"auto_create"`
	SpecVersion    string `json:"spec_version"`
	ComponentCount int    `json:"component_count"`
	LoadedCount    int    `json:"loaded_count"`
	BOMBase64      string `json:"bom,omitempty"`
	UploadToken    string `json:"upload_token,omitempty"`
	Status         string `json:"status"`
}

// DependencyTrackSyncResponse summarizes a dry-run preview or live Dependency-Track BOM sync.
type DependencyTrackSyncResponse struct {
	GeneratedAt   string                   `json:"generated_at"`
	LiveConnected bool                     `json:"live_connected"`
	Endpoint      string                   `json:"endpoint,omitempty"`
	BOMCount      int                      `json:"bom_count"`
	SyncedCount   int                      `json:"synced_count"`
	SyncNote      string                   `json:"sync_note"`
	Payloads      []DependencyTrackBOMItem `json:"payloads"`
}

// DefectDojoConfig configures optional OWASP DefectDojo SARIF import sync.
type DefectDojoConfig struct {
	BaseURL         string // e.g. https://defectdojo.acme.com (KARON_DEFECTDOJO_URL)
	APIKey          string // DefectDojo API v2 Token (KARON_DEFECTDOJO_API_KEY)
	EngagementID    int    // Default DefectDojo engagement ID (KARON_DEFECTDOJO_ENGAGEMENT_ID)
	AllowPrivateNet bool   // Opt-in for RFC1918/loopback targets (KARON_DEFECTDOJO_ALLOW_PRIVATE_NET)
}

// Enabled reports whether live OWASP DefectDojo credentials are configured.
func (c DefectDojoConfig) Enabled() bool {
	return strings.TrimSpace(c.BaseURL) != "" && strings.TrimSpace(c.APIKey) != ""
}

// DefectDojoSyncRequest models optional request parameters for POST /api/v1/integrations/defectdojo/sync.
type DefectDojoSyncRequest struct {
	AppID        string `json:"app_id,omitempty"`
	EngagementID int    `json:"engagement_id,omitempty"`
}

// DefectDojoSyncResponse summarizes a dry-run preview or live DefectDojo SARIF import.
type DefectDojoSyncResponse struct {
	GeneratedAt      string `json:"generated_at"`
	LiveConnected    bool   `json:"live_connected"`
	Endpoint         string `json:"endpoint,omitempty"`
	ScanType         string `json:"scan_type"`
	EngagementID     int    `json:"engagement_id,omitempty"`
	SARIFResultCount int    `json:"sarif_result_count"`
	Synced           bool   `json:"synced"`
	TestID           int    `json:"test_id,omitempty"`
	SyncNote         string `json:"sync_note"`
}

func canExecuteAppSecSync(acc AccessContext) bool {
	role := strings.ToLower(strings.TrimSpace(acc.Role))
	switch role {
	case "security_auditor", "viewer", "anonymous", "revoked", "":
		return false
	}
	return acc.CanAdmin || acc.CanWriteVEX || role == "appsec" || role == "write" || role == "operator"
}

func validateAppSecOutboundURL(raw string, allowPrivateNet bool) error {
	if err := validateHTTPURL(raw); err != nil {
		return err
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid URL")
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return fmt.Errorf("invalid URL host")
	}
	if host == "metadata.google.internal" || host == "metadata.goog" {
		return fmt.Errorf("outbound request to metadata host %s blocked", host)
	}
	if ip := net.ParseIP(host); ip != nil {
		if isBlockedMetadataIP(ip) || ip.IsUnspecified() || ip.IsMulticast() {
			return fmt.Errorf("outbound request to blocked IP %s denied", ip.String())
		}
		if !allowPrivateNet && (ip.IsLoopback() || ip.IsPrivate()) {
			return fmt.Errorf("outbound request to private/loopback IP %s blocked by SSRF guard", ip.String())
		}
		return nil
	}
	if !allowPrivateNet && (host == "localhost" || strings.HasSuffix(host, ".localhost")) {
		return fmt.Errorf("outbound request to localhost blocked by SSRF guard")
	}
	return nil
}

func newAppSecOutboundHTTPClient(timeout time.Duration, allowPrivateNet bool) *http.Client {
	if allowPrivateNet {
		return newSafeOutboundHTTPClient(timeout)
	}
	return newLLMOutboundHTTPClient(timeout, false)
}

func decodeOptionalJSONBody(r *http.Request, dst any) error {
	if r == nil || r.Body == nil {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	return json.Unmarshal(raw, dst)
}

// PushDependencyTrackWithClient builds CycloneDX BOMs (preserving karon:loaded_in_memory and karon:serving_now)
// and previews or uploads them to OWASP Dependency-Track via PUT /api/v1/bom.
func (s *Store) PushDependencyTrackWithClient(
	ctx context.Context,
	cfg DependencyTrackConfig,
	req DependencyTrackSyncRequest,
	acc AccessContext,
	client *http.Client,
) (*DependencyTrackSyncResponse, error) {
	spec := strings.TrimSpace(req.SpecVersion)
	if spec != "1.5" {
		spec = "1.6"
	}
	apps, err := s.selectScopedAppsForSync(ctx, acc, strings.TrimSpace(req.AppID))
	if err != nil {
		return nil, err
	}

	autoCreate := cfg.AutoCreate
	if !cfg.Enabled() {
		autoCreate = true
	}
	items, err := s.buildDependencyTrackPayloads(ctx, apps, spec, autoCreate)
	if err != nil {
		return nil, err
	}

	res := &DependencyTrackSyncResponse{
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		LiveConnected: cfg.Enabled(),
		BOMCount:      len(items),
		Payloads:      items,
	}
	if !cfg.Enabled() {
		res.SyncNote = "Dry-run preview mode: set KARON_DTRACK_URL and KARON_DTRACK_API_KEY to push CycloneDX BOMs to OWASP Dependency-Track."
		return res, nil
	}
	if err := validateAppSecOutboundURL(cfg.BaseURL, cfg.AllowPrivateNet); err != nil {
		res.SyncNote = "Dependency-Track URL rejected: " + err.Error()
		return res, err
	}

	endpoint := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/") + "/api/v1/bom"
	res.Endpoint = endpoint
	if client == nil {
		client = newAppSecOutboundHTTPClient(20*time.Second, cfg.AllowPrivateNet)
	}

	for i := range res.Payloads {
		tok, err := uploadSingleDependencyTrackBOM(ctx, client, endpoint, cfg.APIKey, &res.Payloads[i])
		if err != nil {
			res.SyncNote = err.Error()
			return res, err
		}
		res.Payloads[i].UploadToken = tok
		res.Payloads[i].Status = "uploaded"
		res.Payloads[i].BOMBase64 = "" // Omit large base64 blob from live push summary response
		res.SyncedCount++
	}
	res.SyncNote = fmt.Sprintf("Uploaded %d CycloneDX %s BOM(s) to OWASP Dependency-Track", res.SyncedCount, spec)
	return res, nil
}

func (s *Store) selectScopedAppsForSync(ctx context.Context, acc AccessContext, appID string) ([]AppSummary, error) {
	allApps, err := s.ListApps(ctx, "", "", "")
	if err != nil {
		return nil, err
	}
	var out []AppSummary
	for _, a := range allApps {
		if appID != "" && a.ID != appID {
			continue
		}
		if !acc.CanAccessTeam(a.Team) {
			if appID != "" {
				return nil, &appSecAccessError{status: http.StatusForbidden, msg: "team scope prohibits syncing this application"}
			}
			continue
		}
		out = append(out, a)
	}
	if appID != "" && len(out) == 0 {
		return nil, sql.ErrNoRows
	}
	return out, nil
}

type appSecAccessError struct {
	status int
	msg    string
}

func (e *appSecAccessError) Error() string { return e.msg }

func (s *Store) buildDependencyTrackPayloads(ctx context.Context, apps []AppSummary, spec string, autoCreate bool) ([]DependencyTrackBOMItem, error) {
	items := make([]DependencyTrackBOMItem, 0, len(apps))
	for _, app := range apps {
		bom, err := s.GetAppSBOMWithSpec(ctx, app.ID, spec)
		if err != nil {
			return nil, err
		}
		loadedCount := ensureDependencyTrackRuntimeProps(bom)
		rawBOM, err := json.Marshal(bom)
		if err != nil {
			return nil, err
		}
		items = append(items, DependencyTrackBOMItem{
			AppID:          app.ID,
			ProjectName:    app.Name,
			ProjectVersion: firstNonEmpty(app.Environment, "prod"),
			AutoCreate:     autoCreate,
			SpecVersion:    spec,
			ComponentCount: len(bom.Components),
			LoadedCount:    loadedCount,
			BOMBase64:      base64.StdEncoding.EncodeToString(rawBOM),
			Status:         "preview",
		})
	}
	return items, nil
}

func ensureDependencyTrackRuntimeProps(bom *model.CycloneDXBOM) int {
	loadedCount := 0
	for i := range bom.Components {
		comp := &bom.Components[i]
		// OWASP Dependency-Track 4.x Classifier enum does not yet accept CycloneDX 1.6
		// "cryptographic-asset" component types. Preserve original type as a property
		// and map to "library" so BOM ingestion never fails with IllegalArgumentException.
		if strings.EqualFold(comp.Type, "cryptographic-asset") {
			comp.Type = "library"
			comp.CryptoProperties = nil
			if comp.GetProperty("karon:original_cdx_type") == "" {
				comp.Properties = append(comp.Properties, model.CycloneDXProperty{Name: "karon:original_cdx_type", Value: "cryptographic-asset"})
			}
		} else if strings.TrimSpace(comp.Type) == "" {
			comp.Type = "library"
		}
		hasServing := false
		hasLoaded := false
		for _, p := range comp.Properties {
			if p.Name == "karon:serving_now" {
				hasServing = true
			}
			if p.Name == "karon:loaded_in_memory" && strings.EqualFold(p.Value, "true") {
				hasLoaded = true
			}
		}
		if !hasServing {
			comp.Properties = append(comp.Properties, model.CycloneDXProperty{Name: "karon:serving_now", Value: "true"})
		}
		if hasLoaded {
			loadedCount++
		}
	}
	return loadedCount
}

func uploadSingleDependencyTrackBOM(ctx context.Context, client *http.Client, endpoint, apiKey string, item *DependencyTrackBOMItem) (string, error) {
	payload := map[string]any{
		"projectName":    item.ProjectName,
		"projectVersion": item.ProjectVersion,
		"autoCreate":     item.AutoCreate,
		"bom":            item.BOMBase64,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, endpoint, bytes.NewReader(raw))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Api-Key", strings.TrimSpace(apiKey))
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("Dependency-Track upload error: %w", err)
	}
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return "", fmt.Errorf("Dependency-Track PUT %s returned HTTP %d", endpoint, resp.StatusCode)
	}
	var out struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(bodyBytes, &out)
	return strings.TrimSpace(out.Token), nil
}

// PushDefectDojoWithClient exports a sanitized SARIF 2.1.0 report and previews or uploads it
// to OWASP DefectDojo via multipart POST /api/v2/import-scan/.
func (s *Store) PushDefectDojoWithClient(
	ctx context.Context,
	cfg DefectDojoConfig,
	req DefectDojoSyncRequest,
	acc AccessContext,
	client *http.Client,
) (*DefectDojoSyncResponse, error) {
	appID := strings.TrimSpace(req.AppID)
	if appID != "" {
		if _, err := s.selectScopedAppsForSync(ctx, acc, appID); err != nil {
			return nil, err
		}
	}
	sarifLog, err := s.BuildSARIFReport(ctx, acc, appID)
	if err != nil {
		return nil, err
	}
	resultCount := 0
	if len(sarifLog.Runs) > 0 {
		resultCount = len(sarifLog.Runs[0].Results)
	}
	engagementID := req.EngagementID
	if engagementID <= 0 {
		engagementID = cfg.EngagementID
	}

	res := &DefectDojoSyncResponse{
		GeneratedAt:      time.Now().UTC().Format(time.RFC3339),
		LiveConnected:    cfg.Enabled(),
		ScanType:         "SARIF",
		EngagementID:     engagementID,
		SARIFResultCount: resultCount,
	}
	if !cfg.Enabled() {
		res.SyncNote = "Dry-run preview mode: set KARON_DEFECTDOJO_URL, KARON_DEFECTDOJO_API_KEY, and KARON_DEFECTDOJO_ENGAGEMENT_ID to push SARIF scans to OWASP DefectDojo."
		return res, nil
	}
	if err := validateAppSecOutboundURL(cfg.BaseURL, cfg.AllowPrivateNet); err != nil {
		res.SyncNote = "DefectDojo URL rejected: " + err.Error()
		return res, err
	}
	if engagementID <= 0 {
		err := fmt.Errorf("DefectDojo engagement_id is required (set KARON_DEFECTDOJO_ENGAGEMENT_ID or pass engagement_id)")
		res.SyncNote = err.Error()
		return res, err
	}

	endpoint := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/") + "/api/v2/import-scan/"
	res.Endpoint = endpoint
	if client == nil {
		client = newAppSecOutboundHTTPClient(25*time.Second, cfg.AllowPrivateNet)
	}

	testID, err := uploadDefectDojoSARIF(ctx, client, endpoint, cfg.APIKey, engagementID, sarifLog)
	if err != nil {
		res.SyncNote = err.Error()
		return res, err
	}
	res.Synced = true
	res.TestID = testID
	res.SyncNote = fmt.Sprintf("Imported SARIF scan (%d finding(s)) into OWASP DefectDojo engagement %d", resultCount, engagementID)
	return res, nil
}

func uploadDefectDojoSARIF(ctx context.Context, client *http.Client, endpoint, apiKey string, engagementID int, sarifLog *SARIFLog) (int, error) {
	rawSARIF, err := json.Marshal(sarifLog)
	if err != nil {
		return 0, err
	}
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	if err := writeDefectDojoFormFields(mw, engagementID, rawSARIF); err != nil {
		return 0, err
	}
	if err := mw.Close(); err != nil {
		return 0, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, &body)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Token "+strings.TrimSpace(apiKey))
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("DefectDojo upload error: %w", err)
	}
	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return 0, fmt.Errorf("DefectDojo POST %s returned HTTP %d", endpoint, resp.StatusCode)
	}
	var out struct {
		Test int `json:"test"`
	}
	_ = json.Unmarshal(respBytes, &out)
	return out.Test, nil
}

func writeDefectDojoFormFields(mw *multipart.Writer, engagementID int, rawSARIF []byte) error {
	fields := [][2]string{
		{"scan_type", "SARIF"},
		{"engagement", strconv.Itoa(engagementID)},
		{"active", "true"},
		{"verified", "true"},
	}
	for _, f := range fields {
		if err := mw.WriteField(f[0], f[1]); err != nil {
			return err
		}
	}
	part, err := mw.CreateFormFile("file", "karon.sarif")
	if err != nil {
		return err
	}
	_, err = part.Write(rawSARIF)
	return err
}

func (s *Server) requireAppSecSyncRole(w http.ResponseWriter, r *http.Request, action string) (AccessContext, bool) {
	acc := s.accessContext(r)
	if !canExecuteAppSecSync(acc) {
		s.audit.Record(AuditEvent{
			Action:   "auth.denied",
			Actor:    s.requestActor(r),
			Role:     acc.Role,
			SourceIP: requestSourceIP(r),
			Target:   action,
			Status:   "denied",
		})
		writeError(w, http.StatusForbidden, "current RBAC role ("+acc.Role+") cannot execute "+action+"; admin, appsec, or write role required")
		return acc, false
	}
	return acc, true
}

func (s *Server) handleDependencyTrackSync(w http.ResponseWriter, r *http.Request) {
	acc, ok := s.requireAppSecSyncRole(w, r, "POST /api/v1/integrations/dependency-track/sync")
	if !ok {
		return
	}
	var req DependencyTrackSyncRequest
	if err := decodeOptionalJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return
	}
	if req.AppID == "" {
		req.AppID = strings.TrimSpace(r.URL.Query().Get("app_id"))
	}

	res, err := s.store.PushDependencyTrackWithClient(r.Context(), s.dependencyTrack, req, acc, nil)
	if handleAppSecSyncError(w, err) {
		return
	}
	status := "ok"
	if err != nil {
		status = "error"
	}
	s.audit.Record(AuditEvent{
		Action:   "integration.dependency_track.sync",
		Actor:    s.requestActor(r),
		Role:     acc.Role,
		SourceIP: requestSourceIP(r),
		Target:   firstNonEmpty(s.dependencyTrack.BaseURL, "dependency-track-preview"),
		Status:   status,
		Details: map[string]any{
			"live_connected": res != nil && res.LiveConnected,
			"bom_count":      dtrackCount(res, false),
			"synced_count":   dtrackCount(res, true),
			"app_id":         req.AppID,
		},
	})
	if err != nil {
		writeJSON(w, http.StatusBadGateway, res)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleDefectDojoSync(w http.ResponseWriter, r *http.Request) {
	acc, ok := s.requireAppSecSyncRole(w, r, "POST /api/v1/integrations/defectdojo/sync")
	if !ok {
		return
	}
	var req DefectDojoSyncRequest
	if err := decodeOptionalJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return
	}
	if req.AppID == "" {
		req.AppID = strings.TrimSpace(r.URL.Query().Get("app_id"))
	}

	res, err := s.store.PushDefectDojoWithClient(r.Context(), s.defectDojo, req, acc, nil)
	if handleAppSecSyncError(w, err) {
		return
	}
	status := "ok"
	if err != nil {
		status = "error"
	}
	s.audit.Record(AuditEvent{
		Action:   "integration.defectdojo.sync",
		Actor:    s.requestActor(r),
		Role:     acc.Role,
		SourceIP: requestSourceIP(r),
		Target:   firstNonEmpty(s.defectDojo.BaseURL, "defectdojo-preview"),
		Status:   status,
		Details: map[string]any{
			"live_connected":     res != nil && res.LiveConnected,
			"sarif_result_count": dojoResultCount(res),
			"synced":             res != nil && res.Synced,
			"app_id":             req.AppID,
		},
	})
	if err != nil {
		writeJSON(w, http.StatusBadGateway, res)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func handleAppSecSyncError(w http.ResponseWriter, err error) bool {
	if err == nil {
		return false
	}
	var accessErr *appSecAccessError
	if errors.As(err, &accessErr) {
		writeError(w, accessErr.status, accessErr.msg)
		return true
	}
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "application not found")
		return true
	}
	return false
}

func dtrackCount(res *DependencyTrackSyncResponse, synced bool) int {
	if res == nil {
		return 0
	}
	if synced {
		return res.SyncedCount
	}
	return res.BOMCount
}

func dojoResultCount(res *DefectDojoSyncResponse) int {
	if res == nil {
		return 0
	}
	return res.SARIFResultCount
}
