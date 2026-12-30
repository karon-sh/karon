package server

import "net/http"

// --- Enterprise Connectors & Operational Integration Handlers (Slack, ServiceNow, DX, Teams, Jira, Linear, PagerDuty) ---

func (s *Server) registerIntegrationRoutes() {
	s.mux.HandleFunc("GET /api/v1/integrations/slack/digest", s.withReadAuth(s.handleSlackDigest))
	s.mux.HandleFunc("POST /api/v1/integrations/slack/digest", s.withReadAuth(s.handleSendSlackDigest))
	s.mux.HandleFunc("GET /api/v1/integrations/servicenow/preview", s.withReadAuth(s.handleServiceNowPreview))
	s.mux.HandleFunc("POST /api/v1/integrations/servicenow/sync", s.withReadAuth(s.handleServiceNowSync))
	s.mux.HandleFunc("POST /api/v1/integrations/dx/sync", s.withReadAuth(s.handleDXSync))
	s.mux.HandleFunc("GET /api/v1/integrations/teams/digest", s.withReadAuth(s.handleTeamsDigest))
	s.mux.HandleFunc("POST /api/v1/integrations/teams/digest", s.withReadAuth(s.handleSendTeamsDigest))
	s.mux.HandleFunc("GET /api/v1/integrations/jira/preview", s.withReadAuth(s.handleJiraPreview))
	s.mux.HandleFunc("POST /api/v1/integrations/jira/sync", s.withReadAuth(s.handleJiraSync))
	s.mux.HandleFunc("POST /api/v1/integrations/linear/sync", s.withReadAuth(s.handleLinearSync))
	s.mux.HandleFunc("GET /api/v1/integrations/pagerduty/preview", s.withReadAuth(s.handlePagerDutyPreview))
	s.mux.HandleFunc("POST /api/v1/integrations/pagerduty/trigger", s.withReadAuth(s.handlePagerDutyTrigger))
	s.mux.HandleFunc("POST /api/v1/integrations/dependency-track/sync", s.withReadAuth(s.handleDependencyTrackSync))
	s.mux.HandleFunc("POST /api/v1/integrations/defectdojo/sync", s.withReadAuth(s.handleDefectDojoSync))
}

func (s *Server) handleSlackDigest(w http.ResponseWriter, r *http.Request) {
	digest, err := s.store.BuildSlackDigestForAccess(r.Context(), s.webhookURL != "", s.accessContext(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, digest)
}

func (s *Server) handleSendSlackDigest(w http.ResponseWriter, r *http.Request) {
	acc, ok := s.requireAdminRole(w, r, "POST /api/v1/integrations/slack/digest")
	if !ok {
		return
	}
	digest, err := s.store.SendSlackDigest(r.Context(), s.webhookURL)
	status := "ok"
	if err != nil {
		status = "error"
	}
	s.audit.Record(AuditEvent{
		Action:   "slack.digest_sent",
		Actor:    s.requestActor(r),
		Role:     acc.Role,
		SourceIP: requestSourceIP(r),
		Target:   "slack-webhook",
		Status:   status,
		Details:  map[string]any{"sent": digest != nil && digest.Sent},
	})
	if err != nil {
		writeJSON(w, http.StatusBadGateway, digest)
		return
	}
	writeJSON(w, http.StatusOK, digest)
}

func (s *Server) handleServiceNowPreview(w http.ResponseWriter, r *http.Request) {
	preview, err := s.store.BuildServiceNowPreview(r.Context(), s.serviceNow)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	preview, err = s.store.FilterServiceNowPreviewForAccess(r.Context(), preview, s.accessContext(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, preview)
}

func (s *Server) handleServiceNowSync(w http.ResponseWriter, r *http.Request) {
	acc, ok := s.requireAdminRole(w, r, "POST /api/v1/integrations/servicenow/sync")
	if !ok {
		return
	}
	res, err := s.store.PushServiceNow(r.Context(), s.serviceNow)
	status := "ok"
	if err != nil {
		status = "error"
	}
	s.audit.Record(AuditEvent{
		Action:   "servicenow.synced",
		Actor:    s.requestActor(r),
		Role:     acc.Role,
		SourceIP: requestSourceIP(r),
		Target:   firstNonEmpty(s.serviceNow.InstanceURL, "servicenow-preview"),
		Status:   status,
	})
	if err != nil {
		writeJSON(w, http.StatusBadGateway, res)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleDXSync(w http.ResponseWriter, r *http.Request) {
	acc, ok := s.requireAdminRole(w, r, "POST /api/v1/integrations/dx/sync")
	if !ok {
		return
	}
	res, err := s.store.PushDXCatalog(r.Context(), s.dx)
	status := "ok"
	if err != nil {
		status = "error"
	}
	synced := 0
	if res != nil {
		synced = res.SyncedCount
	}
	s.audit.Record(AuditEvent{
		Action:   "dx.synced",
		Actor:    s.requestActor(r),
		Role:     acc.Role,
		SourceIP: requestSourceIP(r),
		Target:   "dx-catalog",
		Status:   status,
		Details:  map[string]any{"synced": synced},
	})
	if err != nil {
		writeJSON(w, http.StatusBadGateway, res)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleTeamsDigest(w http.ResponseWriter, r *http.Request) {
	res, err := s.store.BuildTeamsDigest(r.Context(), s.teams)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleSendTeamsDigest(w http.ResponseWriter, r *http.Request) {
	acc, ok := s.requireAdminRole(w, r, "POST /api/v1/integrations/teams/digest")
	if !ok {
		return
	}
	res, err := s.store.SendTeamsDigestWithClient(r.Context(), s.teams, r.URL.Query().Get("team"), nil)
	status := "ok"
	if err != nil {
		status = "error"
	}
	s.audit.Record(AuditEvent{
		Action:   "teams.digest.sent",
		Actor:    s.requestActor(r),
		Role:     acc.Role,
		SourceIP: requestSourceIP(r),
		Target:   "teams-webhook",
		Status:   status,
		Details:  map[string]any{"sent": res != nil && res.Sent},
	})
	if err != nil {
		writeJSON(w, http.StatusBadGateway, res)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleJiraPreview(w http.ResponseWriter, r *http.Request) {
	res, err := s.store.BuildJiraRemediationPreview(r.Context(), s.jira, r.URL.Query().Get("app_id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	acc := s.accessContext(r)
	if acc.IsTeamScoped() {
		filtered := make([]JiraIssuePreview, 0, len(res.Issues))
		for _, iss := range res.Issues {
			if acc.CanAccessTeam(iss.Team) {
				filtered = append(filtered, iss)
			}
		}
		res.Issues = filtered
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleJiraSync(w http.ResponseWriter, r *http.Request) {
	acc, ok := s.requireAdminRole(w, r, "POST /api/v1/integrations/jira/sync")
	if !ok {
		return
	}
	res, err := s.store.PushJiraIssuesWithClient(r.Context(), s.jira, r.URL.Query().Get("app_id"), nil)
	status := "ok"
	if err != nil {
		status = "error"
	}
	s.audit.Record(AuditEvent{
		Action:   "jira.synced",
		Actor:    s.requestActor(r),
		Role:     acc.Role,
		SourceIP: requestSourceIP(r),
		Target:   firstNonEmpty(s.jira.ProjectKey, "jira-preview"),
		Status:   status,
	})
	if err != nil {
		writeJSON(w, http.StatusBadGateway, res)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handlePagerDutyPreview(w http.ResponseWriter, r *http.Request) {
	res, err := s.store.BuildPagerDutyPreview(r.Context(), s.pagerDuty)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	acc := s.accessContext(r)
	if acc.IsTeamScoped() {
		filtered := make([]map[string]any, 0, len(res.Events))
		for _, ev := range res.Events {
			if pm, ok := ev["payload"].(map[string]any); ok {
				if team, _ := pm["group"].(string); acc.CanAccessTeam(team) {
					filtered = append(filtered, ev)
				}
			}
		}
		res.Events = filtered
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handlePagerDutyTrigger(w http.ResponseWriter, r *http.Request) {
	acc, ok := s.requireAdminRole(w, r, "POST /api/v1/integrations/pagerduty/trigger")
	if !ok {
		return
	}
	res, err := s.store.TriggerPagerDutyWithClient(r.Context(), s.pagerDuty, nil)
	status := "ok"
	if err != nil {
		status = "error"
	}
	s.audit.Record(AuditEvent{
		Action:   "pagerduty.triggered",
		Actor:    s.requestActor(r),
		Role:     acc.Role,
		SourceIP: requestSourceIP(r),
		Target:   "pagerduty-events-v2",
		Status:   status,
	})
	if err != nil {
		writeJSON(w, http.StatusBadGateway, res)
		return
	}
	writeJSON(w, http.StatusOK, res)
}
