package server

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

// --- Inventory, Topology, Fleet & Metrics Read Handlers ---

func (s *Server) handleListAgents(w http.ResponseWriter, r *http.Request) {
	fleet, err := s.store.ListAgentHealth(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	fleet, err = s.store.FilterAgentsForAccess(r.Context(), fleet, s.accessContext(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, fleet)
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	acc := s.accessContext(r)
	if acc.RBACEnabled && acc.Role != "admin" && acc.Role != "security_auditor" {
		writeError(w, http.StatusForbidden, "prometheus metrics require admin, security_auditor, or read-api-key role")
		return
	}
	ov, err := s.store.GetOverview(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to gather metrics")
		return
	}

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	var b strings.Builder
	writeGauge := func(name, help string, val int64) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s gauge\n%s %d\n", name, help, name, name, val)
	}
	writeGauge("karon_apps_total", "Total tracked applications in Karon inventory", int64(ov.TotalApps))
	writeGauge("karon_hosts_total", "Total tracked hosts, VMs, containers, and mainframes", int64(ov.TotalHosts))
	writeGauge("karon_processes_total", "Total live runtime processes currently discovered", int64(ov.TotalProcesses))
	writeGauge("karon_components_total", "Total SBOM components tracked across hosts", int64(ov.TotalComponents))
	writeGauge("karon_eol_processes_total", "Live processes running an end-of-life runtime version", int64(ov.EOLProcesses))
	writeGauge("karon_eol_hosts_total", "Hosts running an end-of-life operating system", int64(ov.EOLHosts))
	writeGauge("karon_shadow_processes_total", "Unmapped or shadow IT processes detected", int64(ov.ShadowProcesses))
	writeGauge("karon_legacy_processes_total", "Processes with legacy deployment artifacts (>1 year old)", int64(ov.LegacyProcesses))
	writeGauge("karon_unique_cves_total", "Distinct CVEs currently affecting deployed components", int64(ov.UniqueCVEs))
	writeGauge("karon_kev_vulnerabilities_total", "Actively exploited CISA KEV vulnerabilities currently affecting deployed components", int64(ov.KEVCount))
	writeGauge("karon_exploitable_cves_total", "High-likelihood exploitable CVEs (CISA KEV or EPSS >= 10%)", int64(ov.ExploitableCVEs))
	writeGauge("karon_tls_certs_expiring_total", "Discovered TLS certificates expiring within 30 days", int64(ov.ExpiringCerts))
	writeGauge("karon_tls_certs_expired_total", "Discovered TLS certificates already expired", int64(ov.ExpiredCerts))
	writeGauge("karon_high_risk_licenses_total", "Deployed SBOM components carrying high-risk copyleft or source-available licenses", int64(ov.HighRiskLicenses))
	writeGauge("karon_posture_findings_total", "Live runtime hardening and misconfiguration findings across the estate", int64(ov.PostureFindings))
	writeGauge("karon_active_vex_total", "Active non-expired OpenVEX vulnerability triage statements", int64(ov.ActiveVEXCount))

	if sc, err := s.store.GetScorecards(r.Context()); err == nil && sc != nil {
		writeGauge("karon_org_hygiene_score", "Organization-wide runtime hygiene score (0-100)", int64(sc.OrgScore))
	}
	if pol, err := s.store.EvaluatePolicies(r.Context(), s.policyRules, s.policySource, "", "high"); err == nil && pol != nil {
		writeGauge("karon_policy_violations_total", "Active runtime governance policy violations across the estate", int64(pol.TotalViolations))
	}
	if topo, err := s.store.GetServiceTopology(r.Context()); err == nil && topo != nil {
		writeGauge("karon_attack_paths_total", "Live blast-radius attack paths from exposed/KEV workloads to Tier-1 services or datastores", int64(len(topo.AttackPaths)))
	}
	if fleet, err := s.store.ListAgentHealth(r.Context()); err == nil && fleet != nil {
		writeGauge("karon_agents_online_total", "Connected healthy Karon agents seen within 10 minutes", int64(fleet.OnlineAgents))
		writeGauge("karon_agents_stale_total", "Stale or offline Karon agents needing attention", int64(fleet.StaleAgents+fleet.OfflineAgents))
		writeGauge("karon_agents_mtls_expiring_total", "Agents with mTLS client certificates expiring within 30 days or already expired", int64(fleet.MTLSExpiringSoon+fleet.MTLSExpired))
		writeGauge("karon_agents_version_drift_total", "Connected agents running a different version than karon-server", int64(fleet.VersionDriftAgents))
	}

	fmt.Fprintf(&b, "# HELP karon_vulnerabilities_total Vulnerability instances grouped by severity\n# TYPE karon_vulnerabilities_total gauge\n")
	for _, sev := range []string{"CRITICAL", "HIGH", "MEDIUM", "LOW"} {
		fmt.Fprintf(&b, "karon_vulnerabilities_total{severity=%q} %d\n", sev, ov.SeverityCounts[sev])
	}

	fmt.Fprintf(&b, "# HELP karon_snapshots_ingested_total Total agent snapshots ingested since server start\n# TYPE karon_snapshots_ingested_total counter\nkaron_snapshots_ingested_total %d\n",
		s.ingestedSnapshots.Load())

	_, _ = w.Write([]byte(b.String()))
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	ov, err := s.store.GetOverviewForAccess(r.Context(), s.accessContext(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, ov)
}

func (s *Server) handleListApps(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	apps, err := s.store.ListApps(r.Context(), q.Get("env"), q.Get("team"), q.Get("q"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	acc := s.accessContext(r)
	if len(acc.AllowedTeams) > 0 {
		filtered := make([]AppSummary, 0, len(apps))
		for _, a := range apps {
			if acc.CanAccessTeam(a.Team) {
				filtered = append(filtered, a)
			}
		}
		apps = filtered
	}
	if apps == nil {
		apps = []AppSummary{}
	}
	writeJSON(w, http.StatusOK, apps)
}

func (s *Server) handleGetApp(w http.ResponseWriter, r *http.Request) {
	_, detail, ok := s.loadScopedAppDetail(w, r, "team scope prohibits viewing this application")
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func (s *Server) handleGlobalSearch(w http.ResponseWriter, r *http.Request) {
	resp, err := s.store.GlobalSearch(r.Context(), r.URL.Query().Get("q"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	resp, err = s.store.FilterSearchForAccess(r.Context(), resp, s.accessContext(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleTopology(w http.ResponseWriter, r *http.Request) {
	resp, err := s.store.GetServiceTopology(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	resp = FilterTopologyForAccess(resp, s.accessContext(r))
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleListRuntimes(w http.ResponseWriter, r *http.Request) {
	rows, err := s.store.ListRuntimeMatrix(r.Context(), r.URL.Query().Get("runtime"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	rows = FilterRuntimesForAccess(rows, s.accessContext(r))
	writeJSON(w, http.StatusOK, rows)
}

func (s *Server) handleListLegacyRadar(w http.ResponseWriter, r *http.Request) {
	rows, err := s.store.ListLegacyRadar(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	rows = FilterProcessesForAccess(rows, s.accessContext(r))
	writeJSON(w, http.StatusOK, rows)
}

func (s *Server) handleListChanges(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	events, err := s.store.ListChangeEvents(r.Context(), q.Get("type"), q.Get("app_id"), limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	events, err = s.store.FilterChangesForAccess(r.Context(), events, s.accessContext(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, events)
}

func (s *Server) handleListCertificates(w http.ResponseWriter, r *http.Request) {
	certs, err := s.store.ListTLSCerts(r.Context(), r.URL.Query().Get("app_id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	certs, err = s.store.FilterCertificatesForAccess(r.Context(), certs, s.accessContext(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, certs)
}

func (s *Server) handleListHosts(w http.ResponseWriter, r *http.Request) {
	hosts, err := s.store.ListHosts(r.Context(), r.URL.Query().Get("platform"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	hosts, err = s.store.FilterHostsForAccess(r.Context(), hosts, s.accessContext(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, hosts)
}

func (s *Server) handleListComponents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	comps, err := s.store.ListComponentsForAccess(r.Context(), q.Get("q"), q.Get("ecosystem"), q.Get("app_id"), limit, offset, s.accessContext(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if comps == nil {
		comps = []ComponentView{}
	}
	writeJSON(w, http.StatusOK, comps)
}
