package server

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"
)

// --- 1-Click Agent Enrollment & Automated mTLS Rotation Handlers ---

func (s *Server) handleCreateEnrollmentToken(w http.ResponseWriter, r *http.Request) {
	acc, ok := s.requireAdminRole(w, r, "POST /api/v1/enrollment/tokens")
	if !ok {
		return
	}
	var req EnrollmentTokenRequest
	_ = json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req)
	scheme := "http"
	if isSecureRequest(r) {
		scheme = "https"
	}
	srvURL := scheme + "://" + r.Host
	res, err := s.store.CreateEnrollmentToken(r.Context(), req, s.requestActor(r), srvURL)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit.Record(AuditEvent{
		Action:   "enrollment.token.created",
		Actor:    s.requestActor(r),
		Role:     acc.Role,
		SourceIP: requestSourceIP(r),
		Target:   firstNonEmpty(req.Label, req.AppName, "agent-enroll"),
		Status:   "ok",
		Details:  map[string]any{"max_uses": res.MaxUses, "expires_at": res.ExpiresAt},
	})
	writeJSON(w, http.StatusCreated, res)
}

func (s *Server) resolveEnrollmentCA(r *http.Request, tenantID string) (*EnrollmentCA, error) {
	if s.enrollCAResolver != nil {
		return s.enrollCAResolver(r.Context(), tenantID)
	}
	return s.enrollCA, nil
}

func (s *Server) handleAgentEnroll(w http.ResponseWriter, r *http.Request) {
	if s.enrollCA == nil && s.enrollCAResolver == nil {
		writeError(w, http.StatusServiceUnavailable, "agent enrollment CA not configured (set --enroll-ca-cert/--enroll-ca-key)")
		return
	}
	var req AgentEnrollRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	tenantID, appName, env, team, err := s.store.ConsumeEnrollmentTokenWithTenant(r.Context(), req.Token)
	if err != nil {
		s.audit.Record(AuditEvent{
			Action:   "enrollment.failed",
			Actor:    "bootstrap-agent",
			SourceIP: requestSourceIP(r),
			Target:   req.Hostname,
			Status:   "denied",
			Details:  map[string]any{"reason": err.Error()},
		})
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	ca, err := s.resolveEnrollmentCA(r, tenantID)
	if err != nil || ca == nil {
		writeError(w, http.StatusServiceUnavailable, "tenant enrollment CA unavailable")
		return
	}
	cn := "agent:" + strings.TrimSpace(req.Hostname)
	if cn == "agent:" {
		cn = "agent:enrolled-host"
	}
	certPEM, serial, notAfter, err := ca.SignAgentCSRForTenant([]byte(req.CSRPEM), cn, tenantID, 0)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit.Record(AuditEvent{
		Action:   "enrollment.cert.issued",
		Actor:    cn,
		SourceIP: requestSourceIP(r),
		Target:   cn,
		Status:   "ok",
		Details:  map[string]any{"serial": serial, "not_after": notAfter.Format(time.RFC3339), "tenant_id": tenantID},
	})
	rotateAfter := notAfter.Add(-14 * 24 * time.Hour)
	writeJSON(w, http.StatusOK, AgentEnrollResponse{
		ClientCertPEM: string(certPEM),
		CACertPEM:     string(ca.CertPEM),
		CommonName:    cn,
		Serial:        serial,
		NotAfter:      notAfter.Format(time.RFC3339),
		RotateAfter:   rotateAfter.Format(time.RFC3339),
		AppName:       appName,
		Environment:   env,
		Team:          team,
	})
}

func (s *Server) handleAgentCertRotate(w http.ResponseWriter, r *http.Request) {
	if s.enrollCA == nil && s.enrollCAResolver == nil {
		writeError(w, http.StatusServiceUnavailable, "agent enrollment CA not configured")
		return
	}
	// Require verified mTLS peer cert OR valid agent APIKey / SaaS IngestAuthenticator
	peerCN, hasMTLS := verifiedClientCertIdentity(r)
	tenantID := TenantFromContext(r.Context())
	if certTenant, ok := VerifiedClientCertTenant(r); ok {
		tenantID = certTenant
	}
	if !hasMTLS {
		if s.ingestAuth != nil {
			tid, _, ok, errMsg := s.ingestAuth(r)
			if !ok {
				writeError(w, http.StatusUnauthorized, firstNonEmpty(errMsg, "valid mTLS client certificate or agent API key required for rotation"))
				return
			}
			tenantID = NormalizeTenantID(tid)
		} else if s.apiKey == "" || !validBearerToken(r.Header.Get("Authorization"), s.apiKey) {
			writeError(w, http.StatusUnauthorized, "valid mTLS client certificate or agent API key required for rotation")
			return
		}
	}
	var req struct {
		CSRPEM string `json:"csr_pem"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	ca, err := s.resolveEnrollmentCA(r, tenantID)
	if err != nil || ca == nil {
		writeError(w, http.StatusServiceUnavailable, "tenant enrollment CA unavailable")
		return
	}
	// When mTLS peer CN is verified, enforce CN pin & tenant OU pin so a host cannot mint a cert for another host or tenant.
	certPEM, serial, notAfter, err := ca.SignAgentCSRForTenant([]byte(req.CSRPEM), peerCN, tenantID, 0)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	actor := firstNonEmpty(peerCN, s.requestActor(r))
	s.audit.Record(AuditEvent{
		Action:   "enrollment.cert.rotated",
		Actor:    actor,
		SourceIP: requestSourceIP(r),
		Target:   actor,
		Status:   "ok",
		Details:  map[string]any{"serial": serial, "not_after": notAfter.Format(time.RFC3339), "tenant_id": tenantID},
	})
	writeJSON(w, http.StatusOK, AgentEnrollResponse{
		ClientCertPEM: string(certPEM),
		CACertPEM:     string(ca.CertPEM),
		CommonName:    actor,
		Serial:        serial,
		NotAfter:      notAfter.Format(time.RFC3339),
		RotateAfter:   notAfter.Add(-14 * 24 * time.Hour).Format(time.RFC3339),
	})
}
