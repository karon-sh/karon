package server

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/karon-sh/karon/internal/model"
	"github.com/karon-sh/karon/internal/version"
)

// ListApps returns all discovered applications with runtime, host, and CVE rollups.
func (s *Store) ListApps(ctx context.Context, envFilter, teamFilter, search string) ([]AppSummary, error) {
	if s.RollupsEnabled {
		return s.listAppsFromRollup(ctx, envFilter, teamFilter, search)
	}
	return s.listAppsDirect(ctx, envFilter, teamFilter, search)
}

func (s *Store) listAppsDirect(ctx context.Context, envFilter, teamFilter, search string) ([]AppSummary, error) {
	tenantID := TenantFromContext(ctx)
	query, args := buildListAppsQuery(tenantID, envFilter, teamFilter, search)

	rows, err := s.query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	apps := []AppSummary{}
	appIdx := make(map[string]int)
	for rows.Next() {
		a, err := scanAppSummaryRow(rows)
		if err != nil {
			return nil, err
		}
		appIdx[a.ID] = len(apps)
		apps = append(apps, a)
	}
	if len(apps) == 0 {
		return apps, nil
	}

	s.populateAppCounts(ctx, tenantID, apps, appIdx)
	s.populateAppRuntimesAndPlatforms(ctx, tenantID, apps, appIdx)
	s.populateAppVulnCounts(ctx, tenantID, apps, appIdx)
	s.populateAppProcessFlags(ctx, apps, appIdx)
	return apps, nil
}

func buildListAppsQuery(tenantID, envFilter, teamFilter, search string) (string, []any) {
	query := `SELECT id, name, environment, team, owner, business_unit, criticality, tags_json, last_seen_at FROM apps WHERE tenant_id = ?`
	args := []any{tenantID}
	if envFilter != "" {
		query += ` AND LOWER(environment) = LOWER(?)`
		args = append(args, envFilter)
	}
	if teamFilter != "" {
		query += ` AND LOWER(team) = LOWER(?)`
		args = append(args, teamFilter)
	}
	if search != "" {
		query += ` AND (LOWER(name) LIKE ? OR LOWER(team) LIKE ? OR LOWER(business_unit) LIKE ?)`
		like := "%" + strings.ToLower(search) + "%"
		args = append(args, like, like, like)
	}
	query += ` ORDER BY name ASC, environment ASC`
	return query, args
}

func scanAppSummaryRow(rows *tenantRows) (AppSummary, error) {
	var a AppSummary
	var tagsRaw string
	if err := rows.Scan(&a.ID, &a.Name, &a.Environment, &a.Team, &a.Owner, &a.BusinessUnit, &a.Criticality, &tagsRaw, &a.LastSeenAt); err != nil {
		return a, err
	}
	initAppSummaryDefaults(&a, tagsRaw)
	return a, nil
}

func initAppSummaryDefaults(a *AppSummary, tagsRaw string) {
	_ = json.Unmarshal([]byte(tagsRaw), &a.Tags)
	if a.Tags == nil {
		a.Tags = map[string]string{}
	}
	a.Runtimes = []string{}
	a.Platforms = []string{}
	a.VulnCounts = map[string]int{"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
}

func (s *Store) scanAppIntRollup(ctx context.Context, q string, args []any, apply func(appID string, cnt int)) {
	r, err := s.query(ctx, q, args...)
	if err != nil {
		return
	}
	defer r.Close()
	for r.Next() {
		var aid string
		var cnt int
		if r.Scan(&aid, &cnt) == nil {
			apply(aid, cnt)
		}
	}
}

func (s *Store) scanAppStringRollup(ctx context.Context, q string, args []any, apply func(appID, val string)) {
	r, err := s.query(ctx, q, args...)
	if err != nil {
		return
	}
	defer r.Close()
	for r.Next() {
		var aid, val string
		if r.Scan(&aid, &val) == nil {
			apply(aid, val)
		}
	}
}

func (s *Store) populateAppCounts(ctx context.Context, tenantID string, apps []AppSummary, appIdx map[string]int) {
	// Batched O(1) SQL rollups across all apps (eliminates 7xN per-app queries at 2,500+ host scale)
	s.scanAppIntRollup(ctx, `
		SELECT app_id, COUNT(DISTINCT host_id) FROM (
			SELECT app_id, host_id FROM processes WHERE tenant_id = ?
			UNION
			SELECT app_id, host_id FROM components WHERE tenant_id = ?
		) ah GROUP BY app_id
	`, []any{tenantID, tenantID}, func(aid string, cnt int) {
		if idx, ok := appIdx[aid]; ok {
			apps[idx].HostCount = cnt
		}
	})
	s.scanAppIntRollup(ctx, `SELECT app_id, COUNT(*) FROM processes WHERE tenant_id = ? GROUP BY app_id`, []any{tenantID}, func(aid string, cnt int) {
		if idx, ok := appIdx[aid]; ok {
			apps[idx].ProcessCount = cnt
		}
	})
	s.scanAppIntRollup(ctx, `SELECT app_id, COUNT(*) FROM components WHERE tenant_id = ? GROUP BY app_id`, []any{tenantID}, func(aid string, cnt int) {
		if idx, ok := appIdx[aid]; ok {
			apps[idx].ComponentCount = cnt
		}
	})
}

func (s *Store) populateAppRuntimesAndPlatforms(ctx context.Context, tenantID string, apps []AppSummary, appIdx map[string]int) {
	s.scanAppStringRollup(ctx, `
		SELECT DISTINCT app_id, CASE WHEN runtime_version != '' THEN runtime || ' ' || runtime_version ELSE runtime END
		FROM processes WHERE tenant_id = ? AND runtime != '' ORDER BY 1, 2
	`, []any{tenantID}, func(aid, rt string) {
		if idx, ok := appIdx[aid]; ok {
			apps[idx].Runtimes = append(apps[idx].Runtimes, rt)
		}
	})
	s.scanAppStringRollup(ctx, `
		SELECT DISTINCT ah.app_id, h.platform
		FROM (
			SELECT app_id, host_id FROM processes WHERE tenant_id = ?
			UNION
			SELECT app_id, host_id FROM components WHERE tenant_id = ?
		) ah
		JOIN hosts h ON ah.host_id = h.id AND h.tenant_id = ?
		WHERE h.platform != ''
		ORDER BY 1, 2
	`, []any{tenantID, tenantID, tenantID}, func(aid, pl string) {
		if idx, ok := appIdx[aid]; ok {
			apps[idx].Platforms = append(apps[idx].Platforms, pl)
		}
	})
}

func (s *Store) populateAppVulnCounts(ctx context.Context, tenantID string, apps []AppSummary, appIdx map[string]int) {
	r, err := s.query(ctx, `
		SELECT c.app_id, v.severity, COUNT(DISTINCT v.id || '|' || c.purl)
		FROM components c
		JOIN component_vulnerabilities cv ON c.purl = cv.purl AND c.purl != ''
		JOIN vulnerabilities v ON cv.vuln_id = v.id
		WHERE c.tenant_id = ?
		GROUP BY c.app_id, v.severity
	`, tenantID)
	if err != nil {
		return
	}
	defer r.Close()
	for r.Next() {
		var aid, sev string
		var cnt int
		if r.Scan(&aid, &sev, &cnt) == nil {
			if idx, ok := appIdx[aid]; ok {
				apps[idx].VulnCounts[sev] = cnt
			}
		}
	}
}

func (s *Store) populateAppProcessFlags(ctx context.Context, apps []AppSummary, appIdx map[string]int) {
	procs, err := s.queryProcesses(ctx, "")
	if err != nil {
		return
	}
	for _, p := range procs {
		idx, ok := appIdx[p.AppID]
		if !ok {
			continue
		}
		if p.EOLStatus == "eol" || p.OSEOLStatus == "eol" {
			apps[idx].HasEOL = true
		}
		if p.IsUnmapped {
			apps[idx].HasShadow = true
		}
		if p.ArtifactAgeDays > apps[idx].OldestArtifactDays {
			apps[idx].OldestArtifactDays = p.ArtifactAgeDays
		}
	}
}

// GetAppDetail returns complete deep-dive data for one application using targeted indexed queries (zero full-table scans).
func (s *Store) GetAppDetail(ctx context.Context, appID string) (*AppDetailResponse, error) {
	tenantID := TenantFromContext(ctx)
	var a AppSummary
	var tagsRaw string
	err := s.queryRow(ctx, `
		SELECT id, name, environment, team, owner, business_unit, criticality, tags_json, last_seen_at
		FROM apps WHERE tenant_id = ? AND id = ?
	`, tenantID, appID).Scan(&a.ID, &a.Name, &a.Environment, &a.Team, &a.Owner, &a.BusinessUnit, &a.Criticality, &tagsRaw, &a.LastSeenAt)
	if err != nil {
		return nil, err
	}
	initAppSummaryDefaults(&a, tagsRaw)

	detail := &AppDetailResponse{
		Hosts:           []HostSummary{},
		Processes:       []ProcessView{},
		Components:      []ComponentView{},
		Vulnerabilities: []VulnerabilitySummary{},
		TLSCerts:        []TLSCertView{},
	}

	if procs, err := s.queryProcesses(ctx, `WHERE p.app_id = ?`, appID); err == nil && procs != nil {
		detail.Processes = procs
	}
	summarizeAppProcesses(detail.Processes, &a)

	if hosts, _ := s.listHostsByAppID(ctx, appID); hosts != nil {
		detail.Hosts = hosts
	}
	summarizeAppHosts(detail.Hosts, &a)

	if comps, err := s.ListComponentsPaged(ctx, "", "", appID, 2000, 0); err == nil && comps != nil {
		detail.Components = comps
	}
	_ = s.queryRow(ctx, `SELECT COUNT(*) FROM components WHERE tenant_id = ? AND app_id = ?`, tenantID, appID).Scan(&a.ComponentCount)

	if vulns, err := s.ListVulnerabilities(ctx, "", "", appID); err == nil && vulns != nil {
		detail.Vulnerabilities = vulns
	}
	if certs, err := s.ListTLSCerts(ctx, appID); err == nil && certs != nil {
		detail.TLSCerts = certs
	}
	s.loadSingleAppVulnCounts(ctx, tenantID, appID, &a)

	detail.App = a
	return detail, nil
}

func summarizeAppProcesses(procs []ProcessView, a *AppSummary) {
	a.ProcessCount = len(procs)
	rtSeen := map[string]bool{}
	for _, p := range procs {
		if p.EOLStatus == "eol" || p.OSEOLStatus == "eol" {
			a.HasEOL = true
		}
		if p.IsUnmapped {
			a.HasShadow = true
		}
		if p.ArtifactAgeDays > a.OldestArtifactDays {
			a.OldestArtifactDays = p.ArtifactAgeDays
		}
		if p.Runtime == "" {
			continue
		}
		lbl := p.Runtime
		if p.RuntimeVersion != "" {
			lbl += " " + p.RuntimeVersion
		}
		if !rtSeen[lbl] {
			rtSeen[lbl] = true
			a.Runtimes = append(a.Runtimes, lbl)
		}
	}
	sort.Strings(a.Runtimes)
}

func summarizeAppHosts(hosts []HostSummary, a *AppSummary) {
	a.HostCount = len(hosts)
	plSeen := map[string]bool{}
	for _, h := range hosts {
		if h.Platform != "" && !plSeen[h.Platform] {
			plSeen[h.Platform] = true
			a.Platforms = append(a.Platforms, h.Platform)
		}
	}
	sort.Strings(a.Platforms)
}

func (s *Store) loadSingleAppVulnCounts(ctx context.Context, tenantID, appID string, a *AppSummary) {
	r, err := s.query(ctx, `
		SELECT v.severity, COUNT(DISTINCT v.id || '|' || c.purl)
		FROM components c
		JOIN component_vulnerabilities cv ON c.purl = cv.purl AND c.purl != ''
		JOIN vulnerabilities v ON cv.vuln_id = v.id
		WHERE c.tenant_id = ? AND c.app_id = ?
		GROUP BY v.severity
	`, tenantID, appID)
	if err != nil {
		return
	}
	defer r.Close()
	for r.Next() {
		var sev string
		var cnt int
		if r.Scan(&sev, &cnt) == nil {
			a.VulnCounts[sev] = cnt
		}
	}
}

// GetAppSBOM builds a CycloneDX 1.6 JSON SBOM (+ CBOM cryptographic-asset components) for an application from stored components.
func (s *Store) GetAppSBOM(ctx context.Context, appID string) (*model.CycloneDXBOM, error) {
	return s.GetAppSBOMWithSpec(ctx, appID, "1.6")
}

// GetAppSBOMWithSpec builds a CycloneDX SBOM in either "1.6" (default, including CBOM cryptographic-assets)
// or "1.5" (legacy compatibility mode without CycloneDX 1.6 cryptoProperties).
func (s *Store) GetAppSBOMWithSpec(ctx context.Context, appID, specVersion string) (*model.CycloneDXBOM, error) {
	spec := strings.TrimSpace(specVersion)
	if spec != "1.5" {
		spec = "1.6"
	}
	tenantID := TenantFromContext(ctx)
	var name, env string
	if err := s.queryRow(ctx, `SELECT name, environment FROM apps WHERE tenant_id = ? AND id = ?`, tenantID, appID).Scan(&name, &env); err != nil {
		return nil, err
	}
	comps, err := s.ListComponents(ctx, "", "", appID)
	if err != nil {
		return nil, err
	}
	bom := &model.CycloneDXBOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: spec,
		Version:     1,
		Metadata: model.CycloneDXMetadata{
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Tools:     []model.CycloneDXTool{{Vendor: "Karon", Name: "karon-server", Version: version.Normalized()}},
			Component: &model.CycloneDXComponent{
				Type:    "application",
				Name:    name,
				Version: env,
			},
		},
	}
	seenRef := map[string]bool{}
	for _, c := range comps {
		if spec == "1.5" && c.Type == "cryptographic-asset" {
			continue
		}
		if c.PURL != "" {
			seenRef[c.PURL] = true
		}
		props := []model.CycloneDXProperty{
			{Name: "karon:ecosystem", Value: c.Ecosystem},
			{Name: "karon:source_dir", Value: c.SourceDir},
			{Name: "karon:hostname", Value: c.Hostname},
			{Name: "karon:serving_now", Value: "true"},
		}
		if c.LoadedInMemory {
			props = append(props, model.CycloneDXProperty{Name: "karon:loaded_in_memory", Value: "true"})
		}
		bom.Components = append(bom.Components, model.CycloneDXComponent{
			BOMRef:     c.PURL,
			Type:       c.Type,
			Name:       c.Name,
			Version:    c.Version,
			PURL:       c.PURL,
			Licenses:   model.MakeLicenseChoices(c.License),
			Properties: props,
		})
	}
	if spec == "1.6" {
		certs, _ := s.ListTLSCerts(ctx, appID)
		for _, cb := range buildAppCBOMComponents(certs, comps) {
			if cb.BOMRef != "" && seenRef[cb.BOMRef] {
				continue
			}
			if cb.BOMRef != "" {
				seenRef[cb.BOMRef] = true
			}
			bom.Components = append(bom.Components, cb)
		}
	}
	return bom, nil
}

func (s *Store) queryProcesses(ctx context.Context, whereClause string, args ...any) ([]ProcessView, error) {
	tenantID := TenantFromContext(ctx)
	trimmed := strings.TrimSpace(whereClause)
	scopedWhere := `WHERE p.tenant_id = ?`
	if trimmed != "" {
		if strings.HasPrefix(strings.ToUpper(trimmed), "WHERE ") {
			scopedWhere = `WHERE p.tenant_id = ? AND (` + strings.TrimSpace(trimmed[6:]) + `)`
		} else {
			scopedWhere = `WHERE p.tenant_id = ? ` + trimmed
		}
	}
	scopedArgs := make([]any, 0, len(args)+1)
	scopedArgs = append(scopedArgs, tenantID)
	scopedArgs = append(scopedArgs, args...)
	q := `
		SELECT p.id, p.app_id, a.name, a.environment, a.team, a.business_unit, p.host_id, h.hostname, h.platform,
		       TRIM(h.os_name || ' ' || h.os_version), h.os_distro, h.os_version, p.pid, p.user_name, p.name, p.exe,
		       p.cmdline, p.cwd, p.served_dir, p.entrypoint, p.runtime, p.runtime_version,
		       p.runtime_detail, p.framework, p.listening_ports_json, p.listening_bindings_json, p.exposure,
		       p.memory_rss_mb, p.artifact_modified_at, p.is_unmapped, p.git_repo, p.git_commit, p.image_ref, p.image_spec, p.image_signed, p.last_seen_at
		FROM processes p
		JOIN apps a ON p.app_id = a.id AND a.tenant_id = p.tenant_id
		JOIN hosts h ON p.host_id = h.id AND h.tenant_id = p.tenant_id
		` + scopedWhere + `
		ORDER BY p.runtime ASC, p.runtime_version DESC, a.name ASC
	`
	rows, err := s.query(ctx, q, scopedArgs...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	now := time.Now().UTC()
	list := []ProcessView{}
	for rows.Next() {
		var pv ProcessView
		var portsRaw, bindingsRaw string
		var unmappedInt, imgSignedInt int
		if err := rows.Scan(
			&pv.ID, &pv.AppID, &pv.AppName, &pv.Environment, &pv.Team, &pv.BusinessUnit, &pv.HostID, &pv.Hostname, &pv.Platform,
			&pv.OSName, &pv.OSDistro, &pv.OSVersion, &pv.PID, &pv.User, &pv.Name, &pv.Exe, &pv.Cmdline, &pv.Cwd, &pv.ServedDir,
			&pv.Entrypoint, &pv.Runtime, &pv.RuntimeVersion, &pv.RuntimeDetail, &pv.Framework,
			&portsRaw, &bindingsRaw, &pv.Exposure, &pv.MemoryRSSMB, &pv.ArtifactModifiedAt, &unmappedInt,
			&pv.GitRepo, &pv.GitCommit, &pv.ImageRef, &pv.ImageSpec, &imgSignedInt, &pv.LastSeenAt,
		); err != nil {
			return nil, err
		}
		if imgSignedInt == 0 {
			f := false
			pv.ImageSigned = &f
		} else if imgSignedInt == 1 {
			t := true
			pv.ImageSigned = &t
		}
		_ = json.Unmarshal([]byte(portsRaw), &pv.ListeningPorts)
		if pv.ListeningPorts == nil {
			pv.ListeningPorts = []uint32{}
		}
		_ = json.Unmarshal([]byte(bindingsRaw), &pv.ListeningBindings)
		if pv.ListeningBindings == nil {
			pv.ListeningBindings = []string{}
		}
		if pv.Exposure == "" {
			if len(pv.ListeningPorts) > 0 {
				pv.Exposure = "network"
			} else {
				pv.Exposure = "none"
			}
		}
		pv.IsUnmapped = unmappedInt != 0
		if pv.ArtifactModifiedAt != "" {
			if t, err := time.Parse(time.RFC3339, pv.ArtifactModifiedAt); err == nil && now.After(t) {
				pv.ArtifactAgeDays = int(now.Sub(t).Hours() / 24)
			}
		}

		rtEOL := EvaluateRuntimeEOL(pv.Runtime, pv.RuntimeVersion, now)
		pv.EOLStatus = rtEOL.Status
		pv.EOLDate = rtEOL.EOLDate
		pv.LatestCycle = rtEOL.LatestCycle

		osEOL := EvaluateOSEOL(pv.OSDistro, pv.OSVersion, now)
		pv.OSEOLStatus = osEOL.Status
		pv.OSEOLDate = osEOL.EOLDate
		pv.OSLatestCycle = osEOL.LatestCycle

		list = append(list, pv)
	}
	return list, nil
}

// ListRuntimeMatrix groups every running runtime + exact version across the entire org.
func (s *Store) ListRuntimeMatrix(ctx context.Context, runtimeFilter string) ([]RuntimeMatrixRow, error) {
	where := `WHERE p.runtime != ''`
	var args []any
	if runtimeFilter != "" {
		where += ` AND LOWER(p.runtime) = LOWER(?)`
		args = append(args, runtimeFilter)
	}
	procs, err := s.queryProcesses(ctx, where, args...)
	if err != nil {
		return nil, err
	}

	type acc struct {
		row   RuntimeMatrixRow
		apps  map[string]bool
		hosts map[string]bool
	}
	groups := map[string]*acc{}
	var keys []string

	for _, p := range procs {
		key := p.Runtime + "@" + p.RuntimeVersion
		g, ok := groups[key]
		if !ok {
			g = &acc{
				row: RuntimeMatrixRow{
					Runtime:        p.Runtime,
					RuntimeVersion: p.RuntimeVersion,
					EOLStatus:      p.EOLStatus,
					EOLDate:        p.EOLDate,
					LatestCycle:    p.LatestCycle,
				},
				apps:  map[string]bool{},
				hosts: map[string]bool{},
			}
			groups[key] = g
			keys = append(keys, key)
		}
		g.row.InstanceCount++
		g.row.Processes = append(g.row.Processes, p)
		appLabel := p.AppName + " (" + p.Environment + ")"
		if !g.apps[appLabel] {
			g.apps[appLabel] = true
			g.row.Apps = append(g.row.Apps, appLabel)
		}
		g.hosts[p.HostID] = true
	}

	out := []RuntimeMatrixRow{}
	for _, k := range keys {
		g := groups[k]
		g.row.AppCount = len(g.apps)
		g.row.HostCount = len(g.hosts)
		sort.Strings(g.row.Apps)
		out = append(out, g.row)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Runtime != out[j].Runtime {
			return out[i].Runtime < out[j].Runtime
		}
		return out[i].RuntimeVersion > out[j].RuntimeVersion
	})
	return out, nil
}

// ListLegacyRadar returns all processes that are EOL (runtime or OS), legacy (>1yr old artifact), or unmapped/shadow.
func (s *Store) ListLegacyRadar(ctx context.Context) ([]ProcessView, error) {
	procs, err := s.queryProcesses(ctx, "")
	if err != nil {
		return nil, err
	}
	flagged := []ProcessView{}
	for _, p := range procs {
		if p.EOLStatus == "eol" || p.EOLStatus == "approaching" ||
			p.OSEOLStatus == "eol" || p.OSEOLStatus == "approaching" ||
			p.IsUnmapped || p.ArtifactAgeDays >= 365 {
			flagged = append(flagged, p)
		}
	}
	sort.Slice(flagged, func(i, j int) bool {
		score := func(p ProcessView) int {
			sc := 0
			if p.IsUnmapped {
				sc += 400
			}
			if p.EOLStatus == "eol" {
				sc += 300
			}
			if p.OSEOLStatus == "eol" {
				sc += 200
			}
			if p.EOLStatus == "approaching" || p.OSEOLStatus == "approaching" {
				sc += 100
			}
			sc += p.ArtifactAgeDays / 30
			return sc
		}
		si, sj := score(flagged[i]), score(flagged[j])
		if si != sj {
			return si > sj
		}
		return flagged[i].AppName < flagged[j].AppName
	})
	return flagged, nil
}

// ExportInventoryCSV writes an executive CSV report of all discovered live runtimes, served folders, EOL status, ages, and CVE/KEV exposure.
func (s *Store) ExportInventoryCSV(ctx context.Context, w io.Writer) error {
	return s.ExportInventoryCSVForAccess(ctx, w, AccessContext{})
}

// ExportInventoryCSVForAccess writes a role/team-scoped executive CSV report.
func (s *Store) ExportInventoryCSVForAccess(ctx context.Context, w io.Writer, acc AccessContext) error {
	procs, err := s.queryProcesses(ctx, "")
	if err != nil {
		return err
	}
	if acc.IsTeamScoped() {
		filtered := make([]ProcessView, 0, len(procs))
		for _, p := range procs {
			if acc.CanAccessTeam(p.Team) {
				filtered = append(filtered, p)
			}
		}
		procs = filtered
	}

	type appRisk struct {
		total int
		crit  int
		kev   int
	}
	riskByApp := map[string]appRisk{}
	tenantID := TenantFromContext(ctx)
	if r, err := s.query(ctx, `
		SELECT c.app_id,
		       COUNT(DISTINCT v.id) AS total_cves,
		       COUNT(DISTINCT CASE WHEN UPPER(v.severity) = 'CRITICAL' THEN v.id END) AS crit_cves,
		       COUNT(DISTINCT CASE WHEN v.is_kev = 1 THEN v.id END) AS kev_cves
		FROM components c
		JOIN component_vulnerabilities cv ON c.purl = cv.purl AND c.purl != ''
		JOIN vulnerabilities v ON cv.vuln_id = v.id
		WHERE c.tenant_id = ?
		GROUP BY c.app_id
	`, tenantID); err == nil {
		for r.Next() {
			var aid string
			var rk appRisk
			if r.Scan(&aid, &rk.total, &rk.crit, &rk.kev) == nil {
				riskByApp[aid] = rk
			}
		}
		r.Close()
	}

	cw := csv.NewWriter(w)
	defer cw.Flush()

	header := []string{
		"App", "Environment", "Team", "Domain", "Hostname", "Platform",
		"OS", "OS EOL Status", "Runtime", "Runtime Version", "Runtime EOL Status",
		"Runtime EOL Date", "Recommended Cycle", "Framework", "Served Folder",
		"Deployed Age (Days)", "Shadow / Unmapped", "Critical CVEs", "CISA KEV CVEs", "Total CVEs", "PID",
	}
	if err := cw.Write(header); err != nil {
		return err
	}
	for _, p := range procs {
		rk := riskByApp[p.AppID]
		row := []string{
			sanitizeCSVCell(p.AppName), sanitizeCSVCell(p.Environment), sanitizeCSVCell(p.Team),
			sanitizeCSVCell(p.BusinessUnit), sanitizeCSVCell(p.Hostname), sanitizeCSVCell(p.Platform),
			sanitizeCSVCell(p.OSName), sanitizeCSVCell(p.OSEOLStatus), sanitizeCSVCell(p.Runtime),
			sanitizeCSVCell(p.RuntimeVersion), sanitizeCSVCell(p.EOLStatus),
			sanitizeCSVCell(p.EOLDate), sanitizeCSVCell(p.LatestCycle), sanitizeCSVCell(p.Framework),
			sanitizeCSVCell(p.ServedDir),
			strconv.Itoa(p.ArtifactAgeDays), strconv.FormatBool(p.IsUnmapped),
			strconv.Itoa(rk.crit), strconv.Itoa(rk.kev), strconv.Itoa(rk.total), strconv.Itoa(int(p.PID)),
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	return cw.Error()
}

// ListHosts returns all infrastructure nodes using batched O(1) SQL queries.
func (s *Store) ListHosts(ctx context.Context, platformFilter string) ([]HostSummary, error) {
	where := `WHERE 1=1`
	var args []any
	if platformFilter != "" {
		where += ` AND LOWER(platform) = LOWER(?)`
		args = append(args, platformFilter)
	}
	return s.queryHosts(ctx, where, args...)
}

func (s *Store) listHostsByAppID(ctx context.Context, appID string) ([]HostSummary, error) {
	tenantID := TenantFromContext(ctx)
	where := `WHERE id IN (SELECT host_id FROM processes WHERE tenant_id = ? AND app_id = ? UNION SELECT host_id FROM components WHERE tenant_id = ? AND app_id = ?)`
	return s.queryHosts(ctx, where, tenantID, appID, tenantID, appID)
}

func (s *Store) queryHosts(ctx context.Context, where string, args ...any) ([]HostSummary, error) {
	tenantID := TenantFromContext(ctx)
	trimmed := strings.TrimSpace(where)
	scopedWhere := `WHERE tenant_id = ?`
	if trimmed != "" {
		if strings.HasPrefix(strings.ToUpper(trimmed), "WHERE ") {
			scopedWhere = `WHERE tenant_id = ? AND (` + strings.TrimSpace(trimmed[6:]) + `)`
		} else {
			scopedWhere = `WHERE tenant_id = ? ` + trimmed
		}
	}
	scopedArgs := make([]any, 0, len(args)+1)
	scopedArgs = append(scopedArgs, tenantID)
	scopedArgs = append(scopedArgs, args...)
	q := `SELECT id, hostname, os, os_name, os_version, os_distro, kernel_version, arch, platform,
	             k8s_namespace, k8s_pod, k8s_node, ip_addresses_json, cpus, memory_mb, last_seen_at
	      FROM hosts ` + scopedWhere + ` ORDER BY platform ASC, hostname ASC`

	rows, err := s.query(ctx, q, scopedArgs...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	now := time.Now().UTC()
	hosts := []HostSummary{}
	hostIdx := make(map[string]int)
	for rows.Next() {
		var h HostSummary
		var ipsRaw string
		if err := rows.Scan(&h.ID, &h.Hostname, &h.OS, &h.OSName, &h.OSVersion, &h.OSDistro,
			&h.KernelVersion, &h.Arch, &h.Platform, &h.K8sNamespace, &h.K8sPod, &h.K8sNode,
			&ipsRaw, &h.CPUs, &h.MemoryMB, &h.LastSeenAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(ipsRaw), &h.IPAddresses)
		if h.IPAddresses == nil {
			h.IPAddresses = []string{}
		}
		h.Runtimes = []string{}
		osEOL := EvaluateOSEOL(h.OSDistro, h.OSVersion, now)
		h.OSEOLStatus = osEOL.Status
		h.OSEOLDate = osEOL.EOLDate
		h.OSLatestCycle = osEOL.LatestCycle
		hostIdx[h.ID] = len(hosts)
		hosts = append(hosts, h)
	}
	if len(hosts) == 0 {
		return hosts, nil
	}

	// Batched rollups across hosts (eliminates 4xN per-host queries)
	if r, err := s.query(ctx, `SELECT host_id, COUNT(DISTINCT app_id), COUNT(*) FROM processes WHERE tenant_id = ? GROUP BY host_id`, tenantID); err == nil {
		for r.Next() {
			var hid string
			var appCnt, procCnt int
			if r.Scan(&hid, &appCnt, &procCnt) == nil {
				if idx, ok := hostIdx[hid]; ok {
					hosts[idx].AppCount = appCnt
					hosts[idx].ProcessCount = procCnt
				}
			}
		}
		r.Close()
	}

	if r, err := s.query(ctx, `
		SELECT c.host_id, COUNT(DISTINCT cv.vuln_id || '|' || c.purl)
		FROM components c
		JOIN component_vulnerabilities cv ON c.purl = cv.purl AND c.purl != ''
		WHERE c.tenant_id = ?
		GROUP BY c.host_id
	`, tenantID); err == nil {
		for r.Next() {
			var hid string
			var cnt int
			if r.Scan(&hid, &cnt) == nil {
				if idx, ok := hostIdx[hid]; ok {
					hosts[idx].VulnCount = cnt
				}
			}
		}
		r.Close()
	}

	if r, err := s.query(ctx, `
		SELECT DISTINCT host_id, CASE WHEN runtime_version != '' THEN runtime || ' ' || runtime_version ELSE runtime END
		FROM processes WHERE tenant_id = ? AND runtime != '' ORDER BY 1, 2
	`, tenantID); err == nil {
		for r.Next() {
			var hid, rt string
			if r.Scan(&hid, &rt) == nil {
				if idx, ok := hostIdx[hid]; ok {
					hosts[idx].Runtimes = append(hosts[idx].Runtimes, rt)
				}
			}
		}
		r.Close()
	}

	return hosts, nil
}

// ListComponents searches libraries, OS packages, and runtimes across the entire org (default 500 limit).
func (s *Store) ListComponents(ctx context.Context, search, ecosystem, appID string) ([]ComponentView, error) {
	return s.ListComponentsPaged(ctx, search, ecosystem, appID, 500, 0)
}

// ListComponentsPaged supports server-side pagination (?limit=&offset=) for large enterprise fleets.
func (s *Store) ListComponentsPaged(ctx context.Context, search, ecosystem, appID string, limit, offset int) ([]ComponentView, error) {
	if limit <= 0 {
		limit = 500
	}
	if limit > 5000 {
		limit = 5000
	}
	if offset < 0 {
		offset = 0
	}

	tenantID := TenantFromContext(ctx)
	q := `
		SELECT c.id, c.app_id, a.name, a.environment, c.host_id, h.hostname,
		       c.type, c.name, c.version, c.purl, c.ecosystem, c.source_dir, c.scanner,
		       c.license_id, c.license_risk, c.loaded_in_memory,
		       (SELECT COUNT(*) FROM component_vulnerabilities cv WHERE cv.purl = c.purl AND c.purl != '') AS vuln_count,
		       COALESCE((SELECT v.severity FROM component_vulnerabilities cv
		                 JOIN vulnerabilities v ON cv.vuln_id = v.id
		                 WHERE cv.purl = c.purl AND c.purl != ''
		                 ORDER BY CASE v.severity WHEN 'CRITICAL' THEN 1 WHEN 'HIGH' THEN 2 WHEN 'MEDIUM' THEN 3 WHEN 'LOW' THEN 4 ELSE 5 END
		                 LIMIT 1), '') AS max_sev
		FROM components c
		JOIN apps a ON c.app_id = a.id AND a.tenant_id = c.tenant_id
		JOIN hosts h ON c.host_id = h.id AND h.tenant_id = c.tenant_id
		WHERE c.tenant_id = ?
	`
	args := []any{tenantID}
	if search != "" {
		q += ` AND (LOWER(c.name) LIKE ? OR LOWER(c.purl) LIKE ? OR LOWER(c.source_dir) LIKE ? OR LOWER(c.license_id) LIKE ?)`
		like := "%" + strings.ToLower(search) + "%"
		args = append(args, like, like, like, like)
	}
	if ecosystem != "" {
		q += ` AND LOWER(c.ecosystem) = LOWER(?)`
		args = append(args, ecosystem)
	}
	if appID != "" {
		q += ` AND c.app_id = ?`
		args = append(args, appID)
	}
	q += ` ORDER BY vuln_count DESC, c.name ASC LIMIT ? OFFSET ?`
	args = append(args, limit, offset)

	rows, err := s.query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	comps := []ComponentView{}
	for rows.Next() {
		var cv ComponentView
		var loadedInt int
		if err := rows.Scan(&cv.ID, &cv.AppID, &cv.AppName, &cv.Environment, &cv.HostID, &cv.Hostname,
			&cv.Type, &cv.Name, &cv.Version, &cv.PURL, &cv.Ecosystem, &cv.SourceDir, &cv.Scanner,
			&cv.License, &cv.LicenseRisk, &loadedInt,
			&cv.VulnCount, &cv.MaxSeverity); err != nil {
			return nil, err
		}
		cv.LoadedInMemory = loadedInt != 0
		comps = append(comps, cv)
	}
	_ = rows.Close()
	s.enrichComponentsStaticImports(ctx, tenantID, comps)
	return comps, nil
}
