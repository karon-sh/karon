package server

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

// --- Agent Snapshot Ingestion & CI Policy Gate Evaluation Handlers ---

func (s *Server) handleIngestSnapshot(w http.ResponseWriter, r *http.Request) {
	// Bound concurrent snapshot decodes to protect server memory under fleet burst storms
	select {
	case s.ingestSem <- struct{}{}:
		defer func() { <-s.ingestSem }()
	default:
		w.Header().Set("Retry-After", "2")
		writeError(w, http.StatusTooManyRequests, "server busy processing snapshots; retry shortly")
		return
	}

	certCN, certNotAfter, certOK := verifiedClientCertInfo(r)
	authedReq, cloudIngestActor, ok := s.authenticateIngestRequest(w, r, certCN, certOK)
	if !ok {
		return
	}
	r = authedReq

	snap, status, errMsg := s.decodeIngestSnapshotBody(r)
	if status != 0 {
		writeError(w, status, errMsg)
		return
	}
	if !s.enforceIngestQuota(w, r, snap, cloudIngestActor, certCN) {
		return
	}

	appID, err := s.store.IngestSnapshot(r.Context(), snap)
	if err != nil {
		log.Printf("[karon-server] ingest error: %v", err)
		writeError(w, http.StatusInternalServerError, "failed to store snapshot")
		return
	}
	_ = s.store.RecordAgentHeartbeat(r.Context(), snap, appID, certCN, certNotAfter)
	s.ingestedSnapshots.Add(1)
	s.recordIngestAuditAndAlerts(r, snap, appID, cloudIngestActor, certCN, certNotAfter, certOK)
	s.enricher.TriggerAsyncSync()

	writeJSON(w, http.StatusAccepted, map[string]any{
		"status":     "accepted",
		"app_id":     appID,
		"processes":  len(snap.Processes),
		"components": len(snap.SBOM.Components),
	})
}

func (s *Server) authenticateIngestRequest(w http.ResponseWriter, r *http.Request, certCN string, certOK bool) (*http.Request, string, bool) {
	if s.ingestAuth != nil {
		tid, actor, ok, errMsg := s.ingestAuth(r)
		if !ok {
			s.audit.Record(AuditEvent{
				Action: "auth.denied", Actor: firstNonEmpty(certCN, "anonymous-agent"),
				SourceIP: requestSourceIP(r), Target: "POST /api/v1/snapshots", Status: "denied",
				Details: map[string]any{"reason": firstNonEmpty(errMsg, "invalid_tenant_api_key")},
			})
			writeError(w, http.StatusUnauthorized, firstNonEmpty(errMsg, "invalid agent api key"))
			return r, "", false
		}
		return r.WithContext(WithTenant(r.Context(), tid)), actor, true
	}
	if s.requireAgentMTLS && !certOK {
		s.audit.Record(AuditEvent{
			Action: "auth.denied", Actor: "anonymous-agent",
			SourceIP: requestSourceIP(r), Target: "POST /api/v1/snapshots", Status: "denied",
			Details: map[string]any{"reason": "missing_or_unverified_mtls_client_cert"},
		})
		writeError(w, http.StatusUnauthorized, "valid mTLS client certificate required for agent ingestion")
		return r, "", false
	}
	if !validBearerToken(r.Header.Get("Authorization"), s.apiKey) {
		s.audit.Record(AuditEvent{
			Action: "auth.denied", Actor: firstNonEmpty(certCN, "anonymous-agent"),
			SourceIP: requestSourceIP(r), Target: "POST /api/v1/snapshots", Status: "denied",
			Details: map[string]any{"reason": "invalid_api_key"},
		})
		writeError(w, http.StatusUnauthorized, "invalid api key")
		return r, "", false
	}
	return r, "", true
}

func (s *Server) decodeIngestSnapshotBody(r *http.Request) (*model.Snapshot, int, string) {
	wireLimited := &io.LimitedReader{R: r.Body, N: maxCompressedPayloadBytes + 1}
	var reader io.Reader = wireLimited
	var decompLimited *io.LimitedReader

	if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
		gz, err := gzip.NewReader(wireLimited)
		if err != nil {
			return nil, http.StatusBadRequest, "invalid gzip body"
		}
		defer gz.Close()
		decompLimited = &io.LimitedReader{R: gz, N: s.effectiveMaxDecompBytes() + 1}
		reader = decompLimited
	}

	var snap model.Snapshot
	err := json.NewDecoder(reader).Decode(&snap)
	if wireLimited.N == 0 {
		return nil, http.StatusRequestEntityTooLarge, "snapshot payload exceeds 32MB compressed limit"
	}
	if decompLimited != nil && decompLimited.N == 0 {
		return nil, http.StatusRequestEntityTooLarge, "decompressed snapshot payload exceeds 64MB limit"
	}
	if err != nil {
		return nil, http.StatusBadRequest, "invalid snapshot JSON: " + err.Error()
	}
	if err := validateSnapshotBounds(&snap); err != nil {
		return nil, http.StatusRequestEntityTooLarge, err.Error()
	}
	if snap.App.Name == "" {
		snap.App.Name = snap.Host.Hostname
	}
	if snap.App.Environment == "" {
		snap.App.Environment = "default"
	}
	return &snap, 0, ""
}

func (s *Server) enforceIngestQuota(w http.ResponseWriter, r *http.Request, snap *model.Snapshot, cloudIngestActor, certCN string) bool {
	if s.quotaChecker == nil {
		return true
	}
	if qerr := s.quotaChecker(r.Context(), TenantFromContext(r.Context()), snap); qerr != nil {
		s.audit.Record(AuditEvent{
			Action: "snapshot.quota_exceeded", Actor: firstNonEmpty(cloudIngestActor, certCN, snap.AgentID),
			Role: "agent", SourceIP: requestSourceIP(r), Target: snap.Host.Hostname, Status: "denied",
			Details: map[string]any{"tenant_id": TenantFromContext(r.Context()), "reason": qerr.Error()},
		})
		writeError(w, http.StatusPaymentRequired, qerr.Error())
		return false
	}
	return true
}

func (s *Server) recordIngestAuditAndAlerts(r *http.Request, snap *model.Snapshot, appID, cloudIngestActor, certCN string, certNotAfter time.Time, certOK bool) {
	ingestActor := firstNonEmpty(cloudIngestActor, snap.AgentID)
	if certOK {
		ingestActor = "mtls:" + certCN
	}
	auditDetails := map[string]any{
		"agent_id": snap.AgentID, "hostname": snap.Host.Hostname,
		"processes": len(snap.Processes), "components": len(snap.SBOM.Components), "mtls": certOK,
	}
	if tid := TenantFromContext(r.Context()); tid != DefaultTenantID {
		auditDetails["tenant_id"] = tid
	}
	s.audit.Record(AuditEvent{
		Action: "snapshot.ingested", Actor: ingestActor, Role: "agent",
		SourceIP: requestSourceIP(r), Target: appID, Status: "ok", Details: auditDetails,
	})
	log.Printf("[karon-server] ingested snapshot agent=%s app=%s host=%s procs=%d components=%d",
		snap.AgentID, appID, snap.Host.Hostname, len(snap.Processes), len(snap.SBOM.Components))

	if s.notifier == nil {
		return
	}
	if opAlerts := EvaluateSnapshotAlerts(snap, certCN, certNotAfter, time.Now().UTC()); len(opAlerts) > 0 {
		go func(alerts []OperationalAlert) {
			aCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			if sent, aerr := s.notifier.NotifyOperationalAlerts(aCtx, alerts); aerr != nil {
				log.Printf("[karon-server] drift/expiry webhook warning: %v", aerr)
			} else if sent > 0 {
				log.Printf("[karon-server] dispatched %d drift/expiry webhook alert(s)", sent)
			}
		}(opAlerts)
	}
}

func (s *Server) handleEvaluateCandidateSnapshot(w http.ResponseWriter, r *http.Request) {
	certCN, certOK := verifiedClientCertIdentity(r)
	if s.ingestAuth != nil || s.readAuth != nil {
		authed := false
		if s.ingestAuth != nil {
			if tid, _, ok, _ := s.ingestAuth(r); ok {
				r = r.WithContext(WithTenant(r.Context(), tid))
				authed = true
			}
		}
		if !authed && s.readAuth != nil {
			if tid, _, _, ok, _ := s.readAuth(r); ok {
				r = r.WithContext(WithTenant(r.Context(), tid))
				authed = true
			}
		}
		if !authed {
			writeError(w, http.StatusUnauthorized, "authentication required for CI policy evaluation")
			return
		}
	} else {
		if s.requireAgentMTLS && !certOK {
			writeError(w, http.StatusUnauthorized, "valid mTLS client certificate required for CI policy evaluation")
			return
		}
		// Require authentication whenever ANY auth mechanism (APIKey, ReadAPIKey, or SSO) is configured.
		authConfigured := s.apiKey != "" || s.readAPIKey != "" || s.auth.Enabled()
		if authConfigured {
			authHdr := r.Header.Get("Authorization")
			authed := (s.apiKey != "" && validBearerToken(authHdr, s.apiKey)) ||
				(s.readAPIKey != "" && validBearerToken(authHdr, s.readAPIKey)) ||
				(s.auth.Enabled() && s.auth.CurrentUser(r) != nil)
			if !authed {
				writeError(w, http.StatusUnauthorized, "authentication required for CI policy evaluation")
				return
			}
		}
	}
	// Enforce bounded concurrency just like snapshot ingestion to prevent memory/CPU DoS.
	select {
	case s.ingestSem <- struct{}{}:
		defer func() { <-s.ingestSem }()
	default:
		w.Header().Set("Retry-After", "2")
		writeError(w, http.StatusTooManyRequests, "server busy evaluating snapshots; retry shortly")
		return
	}
	var snap model.Snapshot
	if err := json.NewDecoder(io.LimitReader(r.Body, s.effectiveMaxDecompBytes())).Decode(&snap); err != nil {
		writeError(w, http.StatusBadRequest, "invalid candidate snapshot JSON: "+err.Error())
		return
	}
	if err := validateSnapshotBounds(&snap); err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, err.Error())
		return
	}
	rep, err := s.store.EvaluateCandidateSnapshot(r.Context(), s.policyRules, s.policySource, &snap, r.URL.Query().Get("fail_on"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit.Record(AuditEvent{
		Action:   "policy.ci_gate_evaluated",
		Actor:    firstNonEmpty(certCN, s.requestActor(r)),
		Role:     "ci-gate",
		SourceIP: requestSourceIP(r),
		Target:   snap.App.Name,
		Status:   strings.ToLower(rep.OverallStatus),
		Details:  map[string]any{"violations": rep.TotalViolations, "fail_on": rep.FailOnThreshold},
	})
	writeJSON(w, http.StatusOK, rep)
}
