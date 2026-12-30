package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	defaultLinearEndpoint = "https://api.linear.app/graphql"
	defaultLinearTeamKey  = "KAR"
)

// LinearConfig configures optional Linear GraphQL API credentials for idempotent remediation issue sync.
type LinearConfig struct {
	APIKey   string // Linear Personal API Key (KARON_LINEAR_API_KEY)
	TeamKey  string // Linear team key, e.g. "KAR" (KARON_LINEAR_TEAM_KEY, default "KAR")
	TeamID   string // Optional direct Linear team UUID override (KARON_LINEAR_TEAM_ID)
	Endpoint string // GraphQL endpoint override (KARON_LINEAR_ENDPOINT, default "https://api.linear.app/graphql")
}

// Enabled reports whether live Linear GraphQL credentials are configured.
func (c LinearConfig) Enabled() bool {
	return strings.TrimSpace(c.APIKey) != ""
}

// LinearSyncRequest models optional request parameters for POST /api/v1/integrations/linear/sync.
type LinearSyncRequest struct {
	AppID string `json:"app_id,omitempty"`
}

// LinearIssuePreview models one idempotent Linear remediation issue with embedded Renovate and AI fix prompts.
type LinearIssuePreview struct {
	AppID       string `json:"app_id"`
	AppName     string `json:"app_name"`
	Team        string `json:"team"`
	DedupMarker string `json:"dedup_marker"`
	Title       string `json:"title"`
	Priority    int    `json:"priority"` // 1=Urgent, 2=High, 3=Medium
	ActionCount int    `json:"action_count"`
	IssueID     string `json:"issue_id,omitempty"`
	Identifier  string `json:"identifier,omitempty"`
	IssueURL    string `json:"issue_url,omitempty"`
	Status      string `json:"status"` // "preview", "created", or "updated"
	Description string `json:"description"`
}

// LinearSyncResponse bundles previewed or synced Linear remediation issues.
type LinearSyncResponse struct {
	GeneratedAt   string               `json:"generated_at"`
	LiveConnected bool                 `json:"live_connected"`
	TeamKey       string               `json:"team_key"`
	TeamID        string               `json:"team_id,omitempty"`
	CreatedCount  int                  `json:"created_count"`
	UpdatedCount  int                  `json:"updated_count"`
	SyncNote      string               `json:"sync_note,omitempty"`
	Issues        []LinearIssuePreview `json:"issues"`
}

type linearGraphQLRequest struct {
	Query     string         `json:"query"`
	Variables map[string]any `json:"variables,omitempty"`
}

type linearGraphQLError struct {
	Message string `json:"message"`
}

type linearGraphQLResponse struct {
	Data   json.RawMessage      `json:"data"`
	Errors []linearGraphQLError `json:"errors"`
}

type linearRemoteIssue struct {
	ID          string `json:"id"`
	Identifier  string `json:"identifier"`
	URL         string `json:"url"`
	Title       string `json:"title"`
	Description string `json:"description"`
}

// BuildLinearRemediationPreview generates sanitized Linear remediation issue previews for qualifying apps.
func (s *Store) BuildLinearRemediationPreview(ctx context.Context, cfg LinearConfig, appIDFilter string) (*LinearSyncResponse, error) {
	adminAcc := AccessContext{Role: "admin", CanAdmin: true, CanWriteVEX: true}
	return s.BuildLinearRemediationPreviewForAccess(ctx, cfg, appIDFilter, adminAcc)
}

// BuildLinearRemediationPreviewForAccess generates RBAC-scoped Linear remediation issue previews.
func (s *Store) BuildLinearRemediationPreviewForAccess(
	ctx context.Context,
	cfg LinearConfig,
	appIDFilter string,
	acc AccessContext,
) (*LinearSyncResponse, error) {
	apps, err := s.selectScopedAppsForSync(ctx, acc, strings.TrimSpace(appIDFilter))
	if err != nil {
		return nil, err
	}
	teamKey := firstNonEmpty(strings.TrimSpace(cfg.TeamKey), defaultLinearTeamKey)
	issues := make([]LinearIssuePreview, 0)
	for _, a := range apps {
		if a.VulnCounts["CRITICAL"] == 0 && a.VulnCounts["HIGH"] == 0 && !a.HasEOL {
			continue
		}
		kit, err := s.GenerateAIFixKit(ctx, a.ID)
		if err != nil || kit == nil || kit.ActionCount == 0 {
			continue
		}
		issues = append(issues, buildLinearIssuePreview(a, kit))
	}
	return &LinearSyncResponse{
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		LiveConnected: cfg.Enabled(),
		TeamKey:       teamKey,
		TeamID:        strings.TrimSpace(cfg.TeamID),
		Issues:        issues,
	}, nil
}

func buildLinearIssuePreview(a AppSummary, kit *AIFixKit) LinearIssuePreview {
	priority := 2
	if a.VulnCounts["CRITICAL"] > 0 {
		priority = 1
	}
	dedupKey := "karon-app-" + sanitizeDownloadFilename(a.ID)
	title := sanitizeBotText(fmt.Sprintf(
		"[Karon Remediation] %s (%s): %d live security/EOL action(s)",
		a.Name, a.Environment, kit.ActionCount,
	))
	desc := fmt.Sprintf(
		"<!-- karon-dedup: %s -->\n"+
			"## Live Production Remediation Brief (%s / %s)\n\n"+
			"- **Owning Team:** %s\n"+
			"- **Critical CVEs:** %d | **High CVEs:** %d | **Has EOL:** %v | **Posture Issues:** %d | **High-Risk Licenses:** %d\n"+
			"- Dedup Key: %s\n\n"+
			"### Drop-In Mend Renovate Config (`renovate.json`)\n"+
			"```json\n%s\n```\n\n"+
			"### Claude Code Fix Prompt (Zero-Secret, Production-Grounded)\n"+
			"```\n%s\n```\n\n"+
			"### GitHub Copilot Workspace Prompt\n"+
			"```\n%s\n```\n",
		dedupKey,
		a.Name, a.Environment,
		firstNonEmpty(a.Team, "unassigned"),
		a.VulnCounts["CRITICAL"], a.VulnCounts["HIGH"], a.HasEOL, kit.PostureIssueCount, kit.HighRiskLicCount,
		dedupKey,
		truncateForTicket(kit.RenovateJSON, 4000),
		truncateForTicket(kit.ClaudeCodePrompt, 4000),
		truncateForTicket(kit.CopilotPrompt, 3000),
	)
	return LinearIssuePreview{
		AppID:       a.ID,
		AppName:     sanitizeBotText(a.Name),
		Team:        sanitizeBotText(a.Team),
		DedupMarker: dedupKey,
		Title:       title,
		Priority:    priority,
		ActionCount: kit.ActionCount,
		Status:      "preview",
		Description: sanitizeBotText(desc),
	}
}

// PushLinearIssuesWithClient idempotently creates or updates Linear remediation issues via GraphQL.
func (s *Store) PushLinearIssuesWithClient(
	ctx context.Context,
	cfg LinearConfig,
	appIDFilter string,
	client *http.Client,
) (*LinearSyncResponse, error) {
	adminAcc := AccessContext{Role: "admin", CanAdmin: true, CanWriteVEX: true}
	return s.PushLinearIssuesForAccessWithClient(ctx, cfg, appIDFilter, adminAcc, client)
}

// PushLinearIssuesForAccessWithClient idempotently syncs RBAC-scoped remediation issues to Linear via GraphQL.
func (s *Store) PushLinearIssuesForAccessWithClient(
	ctx context.Context,
	cfg LinearConfig,
	appIDFilter string,
	acc AccessContext,
	client *http.Client,
) (*LinearSyncResponse, error) {
	preview, err := s.BuildLinearRemediationPreviewForAccess(ctx, cfg, appIDFilter, acc)
	if err != nil {
		return nil, err
	}
	if !cfg.Enabled() {
		preview.SyncNote = "Offline preview mode: set KARON_LINEAR_API_KEY (and optional KARON_LINEAR_TEAM_KEY) on karon-server to sync Linear remediation issues."
		return preview, nil
	}
	endpoint := firstNonEmpty(strings.TrimSpace(cfg.Endpoint), defaultLinearEndpoint)
	if err := validateLinearEndpoint(endpoint, client != nil); err != nil {
		preview.SyncNote = "Linear endpoint rejected: " + err.Error()
		return preview, err
	}
	if client == nil {
		client = newAppSecOutboundHTTPClient(15*time.Second, false)
	}
	if len(preview.Issues) == 0 {
		preview.SyncNote = "No apps require Linear remediation sync (0 Critical/High CVE or EOL actions)"
		return preview, nil
	}

	teamID, teamKey, err := linearResolveTeamID(ctx, client, endpoint, cfg.APIKey, preview.TeamKey, cfg.TeamID)
	if err != nil {
		preview.SyncNote = err.Error()
		return preview, err
	}
	preview.TeamID = teamID
	preview.TeamKey = teamKey

	existing, err := linearFetchActiveIssues(ctx, client, endpoint, cfg.APIKey, teamID)
	if err != nil {
		preview.SyncNote = err.Error()
		return preview, err
	}

	for i := range preview.Issues {
		created, err := linearUpsertIssue(ctx, client, endpoint, cfg.APIKey, teamID, existing, &preview.Issues[i])
		if err != nil {
			preview.SyncNote = err.Error()
			return preview, err
		}
		if created {
			preview.CreatedCount++
		} else {
			preview.UpdatedCount++
		}
	}
	preview.SyncNote = fmt.Sprintf(
		"Synced %d Linear remediation issue(s) to team %s (%d created, %d updated)",
		preview.CreatedCount+preview.UpdatedCount, preview.TeamKey, preview.CreatedCount, preview.UpdatedCount,
	)
	return preview, nil
}

func validateLinearEndpoint(endpoint string, customClient bool) error {
	if !customClient {
		return validateAppSecOutboundURL(endpoint, false)
	}
	if err := validateAppSecOutboundURL(endpoint, true); err != nil {
		return err
	}
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil {
		return fmt.Errorf("invalid URL")
	}
	if ip := net.ParseIP(strings.TrimSpace(u.Hostname())); ip != nil && ip.IsPrivate() {
		return fmt.Errorf("outbound request to private IP %s blocked by SSRF guard", ip.String())
	}
	return nil
}

func linearExecuteGraphQL(
	ctx context.Context,
	client *http.Client,
	endpoint, apiKey, query string,
	variables map[string]any,
	dst any,
) error {
	rawReq, err := json.Marshal(linearGraphQLRequest{
		Query:     query,
		Variables: variables,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(rawReq))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	// Linear Personal API Keys require raw "Authorization: <API_KEY>" (no Bearer prefix).
	req.Header.Set("Authorization", strings.TrimSpace(apiKey))

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("Linear GraphQL request failed: %w", err)
	}
	bodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	resp.Body.Close()
	if readErr != nil {
		return fmt.Errorf("Linear GraphQL response read failed: %w", readErr)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("Linear GraphQL returned HTTP %d", resp.StatusCode)
	}

	var gqlResp linearGraphQLResponse
	if err := json.Unmarshal(bodyBytes, &gqlResp); err != nil {
		return fmt.Errorf("Linear GraphQL decode failed: %w", err)
	}
	if len(gqlResp.Errors) > 0 {
		msgs := make([]string, 0, len(gqlResp.Errors))
		for _, e := range gqlResp.Errors {
			if m := strings.TrimSpace(e.Message); m != "" {
				msgs = append(msgs, m)
			}
		}
		return fmt.Errorf("Linear GraphQL error: %s", sanitizeBotText(firstNonEmpty(strings.Join(msgs, "; "), "unknown error")))
	}
	if dst != nil && len(gqlResp.Data) > 0 {
		if err := json.Unmarshal(gqlResp.Data, dst); err != nil {
			return fmt.Errorf("Linear GraphQL data decode failed: %w", err)
		}
	}
	return nil
}

func linearResolveTeamID(
	ctx context.Context,
	client *http.Client,
	endpoint, apiKey, teamKey, teamID string,
) (string, string, error) {
	if trimmedID := strings.TrimSpace(teamID); trimmedID != "" {
		return trimmedID, teamKey, nil
	}
	const teamsQuery = `query { teams { nodes { id key name } } }`
	var data struct {
		Teams struct {
			Nodes []struct {
				ID   string `json:"id"`
				Key  string `json:"key"`
				Name string `json:"name"`
			} `json:"nodes"`
		} `json:"teams"`
	}
	if err := linearExecuteGraphQL(ctx, client, endpoint, apiKey, teamsQuery, nil, &data); err != nil {
		return "", teamKey, err
	}
	for _, node := range data.Teams.Nodes {
		if strings.EqualFold(strings.TrimSpace(node.Key), strings.TrimSpace(teamKey)) {
			return strings.TrimSpace(node.ID), firstNonEmpty(strings.TrimSpace(node.Key), teamKey), nil
		}
	}
	if len(data.Teams.Nodes) == 1 {
		node := data.Teams.Nodes[0]
		return strings.TrimSpace(node.ID), firstNonEmpty(strings.TrimSpace(node.Key), teamKey), nil
	}
	return "", teamKey, fmt.Errorf("Linear team %q not found (%d team(s) visible to API key)", teamKey, len(data.Teams.Nodes))
}

func linearFetchActiveIssues(
	ctx context.Context,
	client *http.Client,
	endpoint, apiKey, teamID string,
) ([]linearRemoteIssue, error) {
	const activeIssuesQuery = `query($teamId: String!) { team(id: $teamId) { issues(first: 250, filter: { state: { type: { nin: ["completed", "canceled"] } } }) { nodes { id identifier url title description } } } }`
	var data struct {
		Team struct {
			Issues struct {
				Nodes []linearRemoteIssue `json:"nodes"`
			} `json:"issues"`
		} `json:"team"`
	}
	if err := linearExecuteGraphQL(ctx, client, endpoint, apiKey, activeIssuesQuery, map[string]any{"teamId": teamID}, &data); err != nil {
		return nil, err
	}
	return data.Team.Issues.Nodes, nil
}

func findExistingLinearIssue(existing []linearRemoteIssue, iss LinearIssuePreview) (linearRemoteIssue, bool) {
	for _, ex := range existing {
		if iss.DedupMarker != "" && strings.Contains(ex.Description, iss.DedupMarker) {
			return ex, true
		}
	}
	wantTitle := strings.TrimSpace(iss.Title)
	for _, ex := range existing {
		if wantTitle != "" && strings.EqualFold(strings.TrimSpace(ex.Title), wantTitle) {
			return ex, true
		}
	}
	return linearRemoteIssue{}, false
}

func linearUpsertIssue(
	ctx context.Context,
	client *http.Client,
	endpoint, apiKey, teamID string,
	existing []linearRemoteIssue,
	iss *LinearIssuePreview,
) (bool, error) {
	if match, found := findExistingLinearIssue(existing, *iss); found {
		if err := linearUpdateIssue(ctx, client, endpoint, apiKey, match, iss); err != nil {
			return false, err
		}
		return false, nil
	}
	if err := linearCreateIssue(ctx, client, endpoint, apiKey, teamID, iss); err != nil {
		return false, err
	}
	return true, nil
}

func linearCreateIssue(
	ctx context.Context,
	client *http.Client,
	endpoint, apiKey, teamID string,
	iss *LinearIssuePreview,
) error {
	const createMutation = `mutation($input: IssueCreateInput!) { issueCreate(input: $input) { success issue { id identifier url } } }`
	vars := map[string]any{
		"input": map[string]any{
			"teamId":      teamID,
			"title":       iss.Title,
			"description": iss.Description,
			"priority":    iss.Priority,
		},
	}
	var data struct {
		IssueCreate struct {
			Success bool              `json:"success"`
			Issue   linearRemoteIssue `json:"issue"`
		} `json:"issueCreate"`
	}
	if err := linearExecuteGraphQL(ctx, client, endpoint, apiKey, createMutation, vars, &data); err != nil {
		return err
	}
	if !data.IssueCreate.Success {
		return fmt.Errorf("Linear issueCreate returned success=false for %s", iss.AppID)
	}
	iss.IssueID = strings.TrimSpace(data.IssueCreate.Issue.ID)
	iss.Identifier = strings.TrimSpace(data.IssueCreate.Issue.Identifier)
	iss.IssueURL = strings.TrimSpace(data.IssueCreate.Issue.URL)
	iss.Status = "created"
	return nil
}

func linearUpdateIssue(
	ctx context.Context,
	client *http.Client,
	endpoint, apiKey string,
	existing linearRemoteIssue,
	iss *LinearIssuePreview,
) error {
	const updateMutation = `mutation($id: String!, $input: IssueUpdateInput!) { issueUpdate(id: $id, input: $input) { success issue { id identifier url } } }`
	vars := map[string]any{
		"id": existing.ID,
		"input": map[string]any{
			"title":       iss.Title,
			"description": iss.Description,
			"priority":    iss.Priority,
		},
	}
	var data struct {
		IssueUpdate struct {
			Success bool              `json:"success"`
			Issue   linearRemoteIssue `json:"issue"`
		} `json:"issueUpdate"`
	}
	if err := linearExecuteGraphQL(ctx, client, endpoint, apiKey, updateMutation, vars, &data); err != nil {
		return err
	}
	if !data.IssueUpdate.Success {
		return fmt.Errorf("Linear issueUpdate returned success=false for %s", iss.AppID)
	}
	iss.IssueID = firstNonEmpty(strings.TrimSpace(data.IssueUpdate.Issue.ID), existing.ID)
	iss.Identifier = firstNonEmpty(strings.TrimSpace(data.IssueUpdate.Issue.Identifier), existing.Identifier)
	iss.IssueURL = firstNonEmpty(strings.TrimSpace(data.IssueUpdate.Issue.URL), existing.URL)
	iss.Status = "updated"
	return nil
}

func (s *Server) handleLinearSync(w http.ResponseWriter, r *http.Request) {
	acc, ok := s.requireAppSecSyncRole(w, r, "POST /api/v1/integrations/linear/sync")
	if !ok {
		return
	}
	var req LinearSyncRequest
	if err := decodeOptionalJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return
	}
	if req.AppID == "" {
		req.AppID = strings.TrimSpace(r.URL.Query().Get("app_id"))
	}

	res, err := s.store.PushLinearIssuesForAccessWithClient(r.Context(), s.linear, req.AppID, acc, nil)
	if handleAppSecSyncError(w, err) {
		return
	}
	status := "ok"
	if err != nil {
		status = "error"
	}
	created, updated, total := linearSyncCounts(res)
	s.audit.Record(AuditEvent{
		Action:   "integration.linear.sync",
		Actor:    s.requestActor(r),
		Role:     acc.Role,
		SourceIP: requestSourceIP(r),
		Target:   firstNonEmpty(strings.TrimSpace(s.linear.TeamKey), defaultLinearTeamKey),
		Status:   status,
		Details: map[string]any{
			"live_connected": res != nil && res.LiveConnected,
			"created_count":  created,
			"updated_count":  updated,
			"issue_count":    total,
			"app_id":         req.AppID,
		},
	})
	if err != nil {
		writeJSON(w, http.StatusBadGateway, res)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func linearSyncCounts(res *LinearSyncResponse) (created, updated, total int) {
	if res == nil {
		return 0, 0, 0
	}
	return res.CreatedCount, res.UpdatedCount, len(res.Issues)
}
