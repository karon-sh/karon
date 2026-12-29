package server

import (
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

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
		reader = io.LimitReader(gz, s.effectiveMaxDecompBytes())
	} else {
		reader = io.LimitReader(reader, s.effectiveMaxDecompBytes())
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
