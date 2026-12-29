package server

import (
	"database/sql"
	"errors"
	"log"
	"net/http"
	"strings"
)

// --- Export, SBOM, Backstage, Renovate, AI Fix Kit & Executive Briefing Handlers ---

func (s *Server) handleGetAppSBOM(w http.ResponseWriter, r *http.Request) {
	appID, _, ok := s.loadScopedAppDetail(w, r, "team scope prohibits viewing this application's SBOM")
	if !ok {
		return
	}
	spec := strings.TrimSpace(r.URL.Query().Get("spec"))
	bom, err := s.store.GetAppSBOMWithSpec(r.Context(), appID, spec)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "application not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	safeName := sanitizeDownloadFilename(appID)
	w.Header().Set("Content-Disposition", `attachment; filename="sbom-`+safeName+`.cdx.json"`)
	writeJSON(w, http.StatusOK, bom)
}

func (s *Server) handleGetCBOM(w http.ResponseWriter, r *http.Request) {
	rep, err := s.store.GetCBOMReport(r.Context(), s.accessContext(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleExportCBOM(w http.ResponseWriter, r *http.Request) {
	bom, err := s.store.ExportCBOM(r.Context(), s.accessContext(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="karon-cbom-1.6.cdx.json"`)
	writeJSON(w, http.StatusOK, bom)
}

func (s *Server) handleGetAIRadar(w http.ResponseWriter, r *http.Request) {
	rep, err := s.store.GetAIRadar(r.Context(), s.accessContext(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleGetAppSBOMDiff(w http.ResponseWriter, r *http.Request) {
	appID, _, ok := s.loadScopedAppDetail(w, r, "team scope prohibits viewing this application's SBOM drift diff")
	if !ok {
		return
	}
	diff, err := s.store.GetAppSBOMDiff(r.Context(), appID)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "application not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, diff)
}

func (s *Server) handleGetAppBackstage(w http.ResponseWriter, r *http.Request) {
	appID, _, ok := s.loadScopedAppDetail(w, r, "team scope prohibits exporting this application's Backstage manifest")
	if !ok {
		return
	}
	doc, err := s.store.RenderBackstageCatalogYAML(r.Context(), appID)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "application not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/x-yaml; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="catalog-info.yaml"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(doc))
}

func (s *Server) handleGetAppRenovate(w http.ResponseWriter, r *http.Request) {
	appID, _, ok := s.loadScopedAppDetail(w, r, "team scope prohibits exporting this application's Renovate config")
	if !ok {
		return
	}
	kit, err := s.store.GenerateAIFixKit(r.Context(), appID)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "application not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.URL.Query().Get("download") == "1" {
		w.Header().Set("Content-Disposition", `attachment; filename="renovate.json"`)
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(kit.RenovateJSON + "\n"))
}

func (s *Server) handleGetAppAIPrompts(w http.ResponseWriter, r *http.Request) {
	appID, _, ok := s.loadScopedAppDetail(w, r, "team scope prohibits generating AI fix prompts for this application")
	if !ok {
		return
	}
	kit, err := s.store.GenerateAIFixKit(r.Context(), appID)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "application not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, kit)
}

func (s *Server) handleOrgRenovatePreset(w http.ResponseWriter, r *http.Request) {
	acc := s.accessContext(r)
	team := strings.TrimSpace(r.URL.Query().Get("team"))
	if team != "" && !acc.CanAccessTeam(team) {
		writeError(w, http.StatusForbidden, "team scope prohibits exporting another team's Renovate preset")
		return
	}
	_, rawJSON, err := s.store.GenerateOrgRenovatePreset(r.Context(), team, acc.AllowedTeams)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "private, no-store")
	if r.URL.Query().Get("download") == "1" {
		w.Header().Set("Content-Disposition", `attachment; filename="renovate-preset.json"`)
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(rawJSON + "\n"))
}

func (s *Server) handleBriefing(w http.ResponseWriter, r *http.Request) {
	brief, err := s.store.BuildExecutiveBriefingForAccess(r.Context(), s.policyRules, s.policySource, s.accessContext(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if strings.EqualFold(r.URL.Query().Get("format"), "html") {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Query().Get("download") == "1" {
			w.Header().Set("Content-Disposition", `attachment; filename="karon-executive-briefing.html"`)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(RenderExecutiveBriefingHTML(brief)))
		return
	}
	writeJSON(w, http.StatusOK, brief)
}

func (s *Server) handleBriefingDiff(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	diff, err := s.store.BuildExecutiveDiff(r.Context(), q.Get("from"), q.Get("to"), q.Get("range"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	safeFrom := sanitizeDownloadFilename(firstNonEmpty(diff.FromDate, "start"))
	safeTo := sanitizeDownloadFilename(firstNonEmpty(diff.ToDate, "end"))
	switch strings.ToLower(strings.TrimSpace(q.Get("format"))) {
	case "csv":
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="karon-executive-diff-`+safeFrom+`-to-`+safeTo+`.csv"`)
		w.WriteHeader(http.StatusOK)
		if err := WriteExecutiveDiffCSV(w, diff); err != nil {
			log.Printf("[karon-server] executive diff csv error: %v", err)
		}
		return
	case "html":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if q.Get("download") == "1" {
			w.Header().Set("Content-Disposition", `attachment; filename="karon-executive-diff-`+safeFrom+`-to-`+safeTo+`.html"`)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(RenderExecutiveDiffHTML(diff)))
		return
	default:
		writeJSON(w, http.StatusOK, diff)
	}
}

func (s *Server) handleExportInventoryCSV(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="karon-inventory.csv"`)
	if err := s.store.ExportInventoryCSVForAccess(r.Context(), w, s.accessContext(r)); err != nil {
		log.Printf("[karon-server] csv export error: %v", err)
	}
}
