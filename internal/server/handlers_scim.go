package server

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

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

type scimPatchOperation struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value any    `json:"value"`
}

func extractSCIMActiveValue(op scimPatchOperation) (bool, bool) {
	p := strings.ToLower(strings.TrimSpace(op.Path))
	if p == "active" {
		return parseSCIMBool(op.Value)
	}
	if p != "" {
		return false, false
	}
	m, ok := op.Value.(map[string]any)
	if !ok {
		return false, false
	}
	for k, v := range m {
		if strings.EqualFold(k, "active") {
			if b, valid := parseSCIMBool(v); valid {
				return b, true
			}
		}
	}
	return false, false
}

func (s *Server) handleSCIMPatchUser(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var patch struct {
		Operations []scimPatchOperation `json:"Operations"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&patch); err != nil {
		writeSCIMJSON(w, http.StatusBadRequest, map[string]any{"detail": "invalid SCIM PatchOp", "status": "400"})
		return
	}
	var updated *SCIMUser
	var err error
	for _, op := range patch.Operations {
		if active, ok := extractSCIMActiveValue(op); ok {
			updated, err = s.store.SetSCIMUserActive(r.Context(), id, active)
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
