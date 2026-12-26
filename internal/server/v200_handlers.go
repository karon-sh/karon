package server

import (
	"compress/gzip"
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

// --- Multi-Enclave Hub-and-Spoke Federation Handlers ---

func (s *Server) handleFederationRollupIngest(w http.ResponseWriter, r *http.Request) {
	if s.apiKey != "" && !validBearerToken(r.Header.Get("Authorization"), s.apiKey) {
		writeError(w, http.StatusUnauthorized, "invalid federation hub api key")
		return
	}
	var reader io.Reader = http.MaxBytesReader(w, r.Body, maxCompressedPayloadBytes)
	if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
		gz, err := gzip.NewReader(reader)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid gzip stream")
			return
		}
		defer gz.Close()
		reader = io.LimitReader(gz, maxDecompressedPayloadBytes)
	} else {
		reader = io.LimitReader(reader, maxDecompressedPayloadBytes)
	}
	raw, err := io.ReadAll(reader)
	if err != nil {
		writeError(w, http.StatusBadRequest, "failed to read rollup body")
		return
	}
	if s.hubSigningSecret != "" && !VerifyRollupHMAC(s.hubSigningSecret, r.Header.Get("X-Karon-Enclave-Signature"), raw) {
		s.audit.Record(AuditEvent{
			Action:   "federation.rollup.rejected",
			Actor:    s.requestActor(r),
			SourceIP: requestSourceIP(r),
			Target:   "federation-rollup",
			Status:   "denied",
			Details:  map[string]any{"reason": "invalid HMAC signature"},
		})
		writeError(w, http.StatusUnauthorized, "invalid enclave HMAC signature")
		return
	}
	var bundle EnclaveRollupBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		writeError(w, http.StatusBadRequest, "invalid rollup JSON")
		return
	}
	if err := s.store.IngestEnclaveRollup(r.Context(), &bundle, raw); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit.Record(AuditEvent{
		Action:   "federation.rollup.ingested",
		Actor:    "enclave:" + bundle.EnclaveID,
		SourceIP: requestSourceIP(r),
		Target:   bundle.EnclaveID,
		Status:   "ok",
		Details:  map[string]any{"region": bundle.Region, "snapshots": len(bundle.Snapshots), "apps": bundle.AppsCount},
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "accepted",
		"enclave_id":     bundle.EnclaveID,
		"snapshots_sync": len(bundle.Snapshots),
	})
}

func (s *Server) handleListFederationEnclaves(w http.ResponseWriter, r *http.Request) {
	enclaves, err := s.store.ListFederationEnclaves(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"total_enclaves": len(enclaves),
		"enclaves":       enclaves,
	})
}

// --- SCIM 2.0 Provisioning & Dynamic Group-to-RBAC Handlers ---

func (s *Server) withSCIMAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if strings.TrimSpace(s.scimToken) == "" {
			writeSCIMJSON(w, http.StatusServiceUnavailable, map[string]any{
				"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:Error"},
				"detail":  "SCIM 2.0 provisioning disabled (set --scim-token / KARON_SCIM_TOKEN)",
				"status":  "503",
			})
			return
		}
		if !validBearerToken(r.Header.Get("Authorization"), s.scimToken) {
			writeSCIMJSON(w, http.StatusUnauthorized, map[string]any{
				"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:Error"},
				"detail":  "invalid SCIM bearer token",
				"status":  "401",
			})
			return
		}
		next(w, r)
	}
}

func (s *Server) handleSCIMListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.store.ListSCIMUsers(r.Context())
	if err != nil {
		writeSCIMJSON(w, http.StatusInternalServerError, map[string]any{"detail": err.Error(), "status": "500"})
		return
	}
	writeSCIMJSON(w, http.StatusOK, map[string]any{
		"schemas":      []string{scimSchemaList},
		"totalResults": len(users),
		"Resources":    users,
	})
}

func (s *Server) handleSCIMCreateUser(w http.ResponseWriter, r *http.Request) {
	var u SCIMUser
	if err := json.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&u); err != nil {
		writeSCIMJSON(w, http.StatusBadRequest, map[string]any{"detail": "invalid SCIM User JSON", "status": "400"})
		return
	}
	created, err := s.store.UpsertSCIMUser(r.Context(), u)
	if err != nil {
		writeSCIMJSON(w, http.StatusBadRequest, map[string]any{"detail": err.Error(), "status": "400"})
		return
	}
	s.audit.Record(AuditEvent{
		Action: "scim.user.upserted", Actor: "scim-idp", SourceIP: requestSourceIP(r),
		Target: created.UserName, Status: "ok", Details: map[string]any{"active": created.Active},
	})
	writeSCIMJSON(w, http.StatusCreated, created)
}

func (s *Server) handleSCIMGetUser(w http.ResponseWriter, r *http.Request) {
	u, err := s.store.GetSCIMUser(r.Context(), r.PathValue("id"))
	if err != nil {
		writeSCIMJSON(w, http.StatusNotFound, map[string]any{"detail": "user not found", "status": "404"})
		return
	}
	writeSCIMJSON(w, http.StatusOK, u)
}

func (s *Server) handleSCIMUpdateUser(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var u SCIMUser
	if err := json.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&u); err != nil {
		writeSCIMJSON(w, http.StatusBadRequest, map[string]any{"detail": "invalid JSON", "status": "400"})
		return
	}
	u.ID = id
	updated, err := s.store.UpsertSCIMUser(r.Context(), u)
	if err != nil {
		writeSCIMJSON(w, http.StatusBadRequest, map[string]any{"detail": err.Error(), "status": "400"})
		return
	}
	writeSCIMJSON(w, http.StatusOK, updated)
}

func (s *Server) handleSCIMPatchUser(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var patch struct {
		Operations []struct {
			Op    string `json:"op"`
			Path  string `json:"path"`
			Value any    `json:"value"`
		} `json:"Operations"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&patch); err != nil {
		writeSCIMJSON(w, http.StatusBadRequest, map[string]any{"detail": "invalid SCIM PatchOp", "status": "400"})
		return
	}
	var updated *SCIMUser
	var err error
	for _, op := range patch.Operations {
		p := strings.ToLower(strings.TrimSpace(op.Path))
		if p == "active" {
			if b, ok := parseSCIMBool(op.Value); ok {
				updated, err = s.store.SetSCIMUserActive(r.Context(), id, b)
			}
		} else if p == "" {
			if m, ok := op.Value.(map[string]any); ok {
				for k, v := range m {
					if strings.EqualFold(k, "active") {
						if b, ok := parseSCIMBool(v); ok {
							updated, err = s.store.SetSCIMUserActive(r.Context(), id, b)
						}
					}
				}
			}
		}
	}
	if err != nil {
		writeSCIMJSON(w, http.StatusNotFound, map[string]any{"detail": err.Error(), "status": "404"})
		return
	}
	if updated == nil {
		updated, err = s.store.GetSCIMUser(r.Context(), id)
		if err != nil {
			writeSCIMJSON(w, http.StatusNotFound, map[string]any{"detail": "user not found", "status": "404"})
			return
		}
	}
	s.audit.Record(AuditEvent{
		Action: "scim.user.patched", Actor: "scim-idp", SourceIP: requestSourceIP(r),
		Target: updated.UserName, Status: "ok", Details: map[string]any{"active": updated.Active},
	})
	writeSCIMJSON(w, http.StatusOK, updated)
}

func parseSCIMBool(v any) (bool, bool) {
	switch x := v.(type) {
	case bool:
		return x, true
	case string:
		switch strings.ToLower(strings.TrimSpace(x)) {
		case "true":
			return true, true
		case "false":
			return false, true
		}
	}
	return false, false
}

func (s *Server) handleSCIMDeleteUser(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.DeleteSCIMUser(r.Context(), id); err != nil {
		writeSCIMJSON(w, http.StatusInternalServerError, map[string]any{"detail": err.Error(), "status": "500"})
		return
	}
	s.audit.Record(AuditEvent{Action: "scim.user.deleted", Actor: "scim-idp", SourceIP: requestSourceIP(r), Target: id, Status: "ok"})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleSCIMListGroups(w http.ResponseWriter, r *http.Request) {
	groups, err := s.store.ListSCIMGroups(r.Context())
	if err != nil {
		writeSCIMJSON(w, http.StatusInternalServerError, map[string]any{"detail": err.Error(), "status": "500"})
		return
	}
	writeSCIMJSON(w, http.StatusOK, map[string]any{
		"schemas":      []string{scimSchemaList},
		"totalResults": len(groups),
		"Resources":    groups,
	})
}

func (s *Server) handleSCIMCreateGroup(w http.ResponseWriter, r *http.Request) {
	var g SCIMGroup
	if err := json.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&g); err != nil {
		writeSCIMJSON(w, http.StatusBadRequest, map[string]any{"detail": "invalid SCIM Group JSON", "status": "400"})
		return
	}
	created, err := s.store.UpsertSCIMGroup(r.Context(), g)
	if err != nil {
		writeSCIMJSON(w, http.StatusBadRequest, map[string]any{"detail": err.Error(), "status": "400"})
		return
	}
	s.audit.Record(AuditEvent{
		Action: "scim.group.upserted", Actor: "scim-idp", SourceIP: requestSourceIP(r),
		Target: created.DisplayName, Status: "ok",
		Details: map[string]any{"karon_role": created.KaronRole, "karon_team": created.KaronTeam, "members": len(created.Members)},
	})
	writeSCIMJSON(w, http.StatusCreated, created)
}

func (s *Server) handleSCIMUpdateGroup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var g SCIMGroup
	if err := json.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&g); err != nil {
		writeSCIMJSON(w, http.StatusBadRequest, map[string]any{"detail": "invalid JSON", "status": "400"})
		return
	}
	g.ID = id
	updated, err := s.store.UpsertSCIMGroup(r.Context(), g)
	if err != nil {
		writeSCIMJSON(w, http.StatusBadRequest, map[string]any{"detail": err.Error(), "status": "400"})
		return
	}
	writeSCIMJSON(w, http.StatusOK, updated)
}

func (s *Server) handleSCIMDeleteGroup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.DeleteSCIMGroup(r.Context(), id); err != nil {
		writeSCIMJSON(w, http.StatusInternalServerError, map[string]any{"detail": err.Error(), "status": "500"})
		return
	}
	s.audit.Record(AuditEvent{Action: "scim.group.deleted", Actor: "scim-idp", SourceIP: requestSourceIP(r), Target: id, Status: "ok"})
	w.WriteHeader(http.StatusNoContent)
}
