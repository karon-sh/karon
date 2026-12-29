package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// --- Security, Vulnerability, VEX, Policy, Compliance & Audit Handlers ---

func (s *Server) handleRemediationImpact(w http.ResponseWriter, r *http.Request) {
	limit := 5
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = n
		}
	}
	resp, err := s.store.SimulateRemediationImpact(r.Context(), s.accessContext(r), limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleGetAppRemediation(w http.ResponseWriter, r *http.Request) {
	_, detail, ok := s.loadScopedAppDetail(w, r, "team scope prohibits viewing this application's remediation plan")
	if !ok {
		return
	}
	brief := s.advisor.Generate(r.Context(), detail)
	writeJSON(w, http.StatusOK, brief)
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	acc := s.accessContext(r)
	if acc.RBACEnabled && acc.Role != "admin" && acc.Role != "security_auditor" {
		s.audit.Record(AuditEvent{
			Action:   "auth.denied",
			Actor:    s.requestActor(r),
			Role:     acc.Role,
			SourceIP: requestSourceIP(r),
			Target:   "GET /api/v1/audit",
			Status:   "denied",
		})
		writeError(w, http.StatusForbidden, "audit log requires admin or security_auditor RBAC role")
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	actionFilter := q.Get("action")
	if strings.EqualFold(q.Get("format"), "jsonl") || strings.EqualFold(q.Get("format"), "ndjson") {
		w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
		if q.Get("download") == "1" {
			w.Header().Set("Content-Disposition", `attachment; filename="karon-audit.jsonl"`)
		}
		w.WriteHeader(http.StatusOK)
		_ = s.audit.WriteJSONL(w, actionFilter, limit)
		return
	}
	events := s.audit.List(actionFilter, limit, false)
	if tid := TenantFromContext(r.Context()); tid != DefaultTenantID {
		filtered := make([]AuditEvent, 0, len(events))
		for _, ev := range events {
			if ev.Details != nil {
				if et, ok := ev.Details["tenant_id"].(string); ok && et == tid {
					filtered = append(filtered, ev)
				}
			}
		}
		events = filtered
	}
	chainOK := VerifyAuditChain(s.audit.List("", defaultAuditRingCapacity, true)) == nil
	writeJSON(w, http.StatusOK, map[string]any{
		"file_sink_enabled": s.audit.FileEnabled(),
		"chain_verified":    chainOK,
		"total_events":      len(events),
		"events":            events,
	})
}

func (s *Server) handleListLicenses(w http.ResponseWriter, r *http.Request) {
	resp, err := s.store.GetLicenseSummary(r.Context(), r.URL.Query().Get("risk"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	resp, err = s.store.FilterLicensesForAccess(r.Context(), resp, s.accessContext(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleScorecards(w http.ResponseWriter, r *http.Request) {
	resp, err := s.store.GetScorecards(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	resp = FilterScorecardsForAccess(resp, s.accessContext(r))
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleEvaluatePolicies(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	resp, err := s.store.EvaluatePoliciesForAccess(r.Context(), s.policyRules, s.policySource, q.Get("app_id"), q.Get("fail_on"), s.accessContext(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handlePolicySchema(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, GetPolicySchema())
}

func (s *Server) handlePosture(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	acc := s.accessContext(r)
	wantSev := strings.ToUpper(strings.TrimSpace(q.Get("severity")))
	if wantSev == "ALL" {
		wantSev = ""
	}
	querySev := wantSev
	if len(acc.AllowedTeams) > 0 {
		// Query all severities first so team-scoped KPI counts stay accurate when filtering by severity.
		querySev = ""
	}
	resp, err := s.store.GetPostureSummary(r.Context(), querySev, q.Get("app_id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if len(acc.AllowedTeams) > 0 {
		filtered := make([]SecurityFindingView, 0, len(resp.Findings))
		resp.SeverityCounts = map[string]int{"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
		resp.CheckCounts = map[string]int{}
		totalAll := 0
		for _, f := range resp.Findings {
			if acc.CanAccessTeam(f.Team) {
				sev := strings.ToUpper(f.Severity)
				resp.SeverityCounts[sev]++
				resp.CheckCounts[f.CheckID]++
				totalAll++
				if wantSev == "" || sev == wantSev {
					filtered = append(filtered, f)
				}
			}
		}
		resp.Findings = filtered
		resp.TotalFindings = totalAll
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleListVEX(w http.ResponseWriter, r *http.Request) {
	acc := s.accessContext(r)
	if strings.EqualFold(r.URL.Query().Get("format"), "openvex") {
		doc, err := s.store.BuildOpenVEXForAccess(r.Context(), acc)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		w.Header().Set("Content-Disposition", `attachment; filename="karon-openvex.json"`)
		writeJSON(w, http.StatusOK, doc)
		return
	}
	items, err := s.store.ListVEXStatements(r.Context(), r.URL.Query().Get("app_id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if len(acc.AllowedTeams) > 0 {
		filtered := make([]VEXStatement, 0, len(items))
		for _, it := range items {
			if it.Team != "" && acc.CanAccessTeam(it.Team) {
				filtered = append(filtered, it)
			}
		}
		items = filtered
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) handleUpsertVEX(w http.ResponseWriter, r *http.Request) {
	acc := s.accessContext(r)
	if !acc.CanWriteVEX {
		writeError(w, http.StatusForbidden, "current RBAC role is read-only and cannot modify VEX statements")
		return
	}
	var in VEXStatement
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid VEX JSON: "+err.Error())
		return
	}
	if len(acc.AllowedTeams) > 0 {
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
			writeError(w, http.StatusForbidden, "cannot create VEX exception for an app outside your RBAC team scope")
			return
		}
	}
	// When SSO is active, always stamp the verified authenticated identity as Author (prevent author spoofing).
	if u := s.auth.CurrentUser(r); u != nil {
		in.Author = u.Email
	}
	saved, err := s.store.UpsertVEXStatement(r.Context(), in)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit.Record(AuditEvent{
		Action:   "vex.upserted",
		Actor:    s.requestActor(r),
		Role:     acc.Role,
		SourceIP: requestSourceIP(r),
		Target:   saved.CVEID + "@" + saved.AppID,
		Status:   "ok",
		Details:  map[string]any{"vex_status": saved.Status, "justification": saved.Justification, "expires_at": saved.ExpiresAt},
	})
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) handleDeleteVEX(w http.ResponseWriter, r *http.Request) {
	acc := s.accessContext(r)
	if !acc.CanWriteVEX {
		writeError(w, http.StatusForbidden, "current RBAC role is read-only and cannot delete VEX statements")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid VEX id")
		return
	}
	if len(acc.AllowedTeams) > 0 {
		existing, err := s.store.GetVEXStatement(r.Context(), id)
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "VEX statement not found")
			return
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if !acc.CanAccessTeam(existing.Team) {
			writeError(w, http.StatusForbidden, "cannot delete VEX exception outside your RBAC team scope")
			return
		}
	}
	if err := s.store.DeleteVEXStatement(r.Context(), id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit.Record(AuditEvent{
		Action:   "vex.deleted",
		Actor:    s.requestActor(r),
		Role:     acc.Role,
		SourceIP: requestSourceIP(r),
		Target:   fmt.Sprintf("vex:%d", id),
		Status:   "ok",
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleCompliance(w http.ResponseWriter, r *http.Request) {
	report, err := s.store.EvaluateComplianceWithPacksForAccess(r.Context(), r.URL.Query().Get("framework"), s.customCompliancePacks, s.accessContext(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) handleListComplianceFrameworks(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("template") == "1" && strings.EqualFold(r.URL.Query().Get("format"), "yaml") {
		w.Header().Set("Content-Type", "application/x-yaml; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="karon-compliance-pack.yaml"`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(ComplianceStarterYAML()))
		return
	}
	writeJSON(w, http.StatusOK, ListComplianceFrameworks(s.customCompliancePacks))
}

func (s *Server) handleListVulnerabilities(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	vulns, err := s.store.ListVulnerabilities(r.Context(), q.Get("severity"), q.Get("q"), q.Get("app_id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	vulns = FilterVulnerabilitiesForAccess(vulns, s.accessContext(r))
	writeJSON(w, http.StatusOK, vulns)
}

func (s *Server) handleSyncStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.enricher.Status())
}

func (s *Server) handleSyncVulnerabilities(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdminRole(w, r, "POST /api/v1/vulnerabilities/sync"); !ok {
		return
	}
	if s.syncCooldown > 0 {
		s.syncMu.Lock()
		if !s.lastManualSync.IsZero() {
			elapsed := time.Since(s.lastManualSync)
			if elapsed < s.syncCooldown {
				waitSec := int(math.Ceil((s.syncCooldown - elapsed).Seconds()))
				s.syncMu.Unlock()
				w.Header().Set("Retry-After", strconv.Itoa(waitSec))
				writeError(w, http.StatusTooManyRequests, fmt.Sprintf("CVE sync rate-limited; retry after %ds", waitSec))
				return
			}
		}
		s.lastManualSync = time.Now().UTC()
		s.syncMu.Unlock()
	}

	count, err := s.enricher.SyncAll(r.Context())
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"status":  "partial",
			"matched": count,
			"warning": err.Error(),
			"cve":     s.enricher.Status(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"matched": count,
		"cve":     s.enricher.Status(),
	})
}
