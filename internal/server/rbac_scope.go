package server

import (
	"context"
	"sort"
	"strings"

	"github.com/karon-sh/karon/internal/version"
)

// ListDistinctTeams returns all non-empty team identifiers discovered across the inventory, sorted alphabetically.
// Used ONLY in open / demo preview mode to populate the RBAC Role Preview selector with real teams.
func (s *Store) ListDistinctTeams(ctx context.Context) []string {
	apps, err := s.ListApps(ctx, "", "", "")
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var teams []string
	for _, a := range apps {
		t := strings.TrimSpace(a.Team)
		if t == "" || strings.EqualFold(t, "unassigned") {
			continue
		}
		key := strings.ToLower(t)
		if !seen[key] {
			seen[key] = true
			teams = append(teams, t)
		}
	}
	sort.Strings(teams)
	return teams
}

type rbacScopeSets struct {
	apps      []AppSummary
	appIDs    map[string]bool
	appNames  map[string]bool
	hostIDs   map[string]bool
	processes []ProcessView
}

// resolveScopeSets computes the exact set of apps, hosts, and processes visible under acc.
func (s *Store) resolveScopeSets(ctx context.Context, acc AccessContext) (*rbacScopeSets, error) {
	allApps, err := s.ListApps(ctx, "", "", "")
	if err != nil {
		return nil, err
	}
	scopedApps := make([]AppSummary, 0, len(allApps))
	appIDs := map[string]bool{}
	appNames := map[string]bool{}
	for _, a := range allApps {
		if acc.CanAccessTeam(a.Team) {
			scopedApps = append(scopedApps, a)
			appIDs[a.ID] = true
			appNames[strings.ToLower(a.Name)] = true
		}
	}

	allProcs, err := s.queryProcesses(ctx, "")
	if err != nil {
		return nil, err
	}
	scopedProcs := make([]ProcessView, 0, len(allProcs))
	hostIDs := map[string]bool{}
	for _, p := range allProcs {
		if appIDs[p.AppID] || acc.CanAccessTeam(p.Team) {
			scopedProcs = append(scopedProcs, p)
			if p.HostID != "" {
				hostIDs[p.HostID] = true
			}
		}
	}

	// Also include hosts that carry components for allowed apps even if no process row exists (e.g. serverless / static SBOMs).
	if len(appIDs) > 0 {
		if rows, err := s.query(ctx, `SELECT DISTINCT app_id, host_id FROM components WHERE tenant_id = ? AND host_id != ''`, TenantFromContext(ctx)); err == nil {
			for rows.Next() {
				var aid, hid string
				if rows.Scan(&aid, &hid) == nil && appIDs[aid] {
					hostIDs[hid] = true
				}
			}
			rows.Close()
		}
	}

	return &rbacScopeSets{
		apps:      scopedApps,
		appIDs:    appIDs,
		appNames:  appNames,
		hostIDs:   hostIDs,
		processes: scopedProcs,
	}, nil
}

// FilterVulnerabilitiesForAccess strips blast-radius targets outside acc.AllowedTeams and recomputes counts, reachability & VEX flags.
func FilterVulnerabilitiesForAccess(vulns []VulnerabilitySummary, acc AccessContext) []VulnerabilitySummary {
	if !acc.IsTeamScoped() {
		if vulns == nil {
			return []VulnerabilitySummary{}
		}
		return vulns
	}
	filtered := make([]VulnerabilitySummary, 0, len(vulns))
	for _, v := range vulns {
		keptTargets := make([]VulnImpactTarget, 0, len(v.BlastRadius))
		appsSet := map[string]bool{}
		hostsSet := map[string]bool{}
		bestReach := "local-only"
		anyLoaded := false
		anyStaticallyImported := false
		teamVEXStatus := ""
		seenAnyVEX := false
		firstAnyVEXOwnerAllowed := false
		allSuppressed := true
		for _, br := range v.BlastRadius {
			allowed := acc.CanAccessTeam(br.Team)
			if br.VEXStatus != "" && !seenAnyVEX {
				seenAnyVEX = true
				firstAnyVEXOwnerAllowed = allowed
			}
			if allowed {
				keptTargets = append(keptTargets, br)
				appsSet[br.AppID] = true
				hostsSet[br.HostID] = true
				if br.LoadedInMemory {
					anyLoaded = true
				}
				if br.StaticallyImported {
					anyStaticallyImported = true
				}
				if br.Exposure == "internet-exposed" {
					bestReach = "internet-exposed"
				} else if br.Exposure == "network-exposed" && bestReach != "internet-exposed" {
					bestReach = "network-exposed"
				}
				if br.VEXStatus != "" && teamVEXStatus == "" {
					teamVEXStatus = br.VEXStatus
				}
				if !(VEXStatement{Status: br.VEXStatus}).IsSuppressing() {
					allSuppressed = false
				}
			}
		}
		if len(keptTargets) > 0 {
			v.BlastRadius = keptTargets
			v.AffectedApps = len(appsSet)
			v.AffectedHosts = len(hostsSet)
			v.Reachability = bestReach
			v.ConfirmedLoaded = anyLoaded
			v.StaticallyImported = anyStaticallyImported
			// Recompute VEX visibility strictly from the caller's team targets (never leak another team's VEX).
			if teamVEXStatus == "" {
				v.VEXStatus = ""
				v.VEXJustification = ""
				v.VEXExpiresAt = ""
				v.IsSuppressed = false
			} else {
				v.VEXStatus = teamVEXStatus
				if !firstAnyVEXOwnerAllowed {
					v.VEXJustification = ""
					v.VEXExpiresAt = ""
				}
				v.IsSuppressed = allSuppressed
			}
			filtered = append(filtered, v)
		}
	}
	return filtered
}

// FilterRuntimesForAccess filters runtime matrix rows strictly to processes belonging to acc.AllowedTeams.
func FilterRuntimesForAccess(rows []RuntimeMatrixRow, acc AccessContext) []RuntimeMatrixRow {
	if !acc.IsTeamScoped() {
		if rows == nil {
			return []RuntimeMatrixRow{}
		}
		return rows
	}
	out := make([]RuntimeMatrixRow, 0, len(rows))
	for _, r := range rows {
		keptProcs := make([]ProcessView, 0, len(r.Processes))
		appsSet := map[string]bool{}
		hostsSet := map[string]bool{}
		appNames := make([]string, 0)
		for _, p := range r.Processes {
			if acc.CanAccessTeam(p.Team) {
				keptProcs = append(keptProcs, p)
				if !appsSet[p.AppName] {
					appsSet[p.AppName] = true
					appNames = append(appNames, p.AppName)
				}
				hostsSet[p.HostID] = true
			}
		}
		if len(keptProcs) == 0 {
			continue
		}
		sort.Strings(appNames)
		r.Processes = keptProcs
		r.InstanceCount = len(keptProcs)
		r.AppCount = len(appsSet)
		r.HostCount = len(hostsSet)
		r.Apps = appNames
		out = append(out, r)
	}
	return out
}

// FilterProcessesForAccess restricts a process list (e.g., Legacy & EOL Radar) to acc.AllowedTeams.
func FilterProcessesForAccess(procs []ProcessView, acc AccessContext) []ProcessView {
	if !acc.IsTeamScoped() {
		if procs == nil {
			return []ProcessView{}
		}
		return procs
	}
	out := make([]ProcessView, 0, len(procs))
	for _, p := range procs {
		if acc.CanAccessTeam(p.Team) {
			out = append(out, p)
		}
	}
	return out
}

// FilterHostsForAccess returns only hosts that serve applications owned by acc.AllowedTeams.
func (s *Store) FilterHostsForAccess(ctx context.Context, hosts []HostSummary, acc AccessContext) ([]HostSummary, error) {
	if !acc.IsTeamScoped() {
		if hosts == nil {
			return []HostSummary{}, nil
		}
		return hosts, nil
	}
	scope, err := s.resolveScopeSets(ctx, acc)
	if err != nil {
		return nil, err
	}
	out := make([]HostSummary, 0, len(hosts))
	for _, h := range hosts {
		if scope.hostIDs[h.ID] {
			out = append(out, h)
		}
	}
	return out, nil
}

// FilterChangesForAccess returns only drift events belonging to applications owned by acc.AllowedTeams.
func (s *Store) FilterChangesForAccess(ctx context.Context, events []ChangeEvent, acc AccessContext) ([]ChangeEvent, error) {
	if !acc.IsTeamScoped() {
		if events == nil {
			return []ChangeEvent{}, nil
		}
		return events, nil
	}
	scope, err := s.resolveScopeSets(ctx, acc)
	if err != nil {
		return nil, err
	}
	out := make([]ChangeEvent, 0, len(events))
	for _, e := range events {
		if scope.appIDs[e.AppID] {
			out = append(out, e)
		}
	}
	return out, nil
}

// FilterCertificatesForAccess returns only TLS certificates belonging to applications owned by acc.AllowedTeams.
func (s *Store) FilterCertificatesForAccess(ctx context.Context, certs []TLSCertView, acc AccessContext) ([]TLSCertView, error) {
	if !acc.IsTeamScoped() {
		if certs == nil {
			return []TLSCertView{}, nil
		}
		return certs, nil
	}
	scope, err := s.resolveScopeSets(ctx, acc)
	if err != nil {
		return nil, err
	}
	out := make([]TLSCertView, 0, len(certs))
	for _, c := range certs {
		if scope.appIDs[c.AppID] {
			out = append(out, c)
		}
	}
	return out, nil
}

// ListComponentsForAccess returns paged SBOM components strictly restricted to acc.AllowedTeams.
func (s *Store) ListComponentsForAccess(ctx context.Context, q, ecosystem, appID string, limit, offset int, acc AccessContext) ([]ComponentView, error) {
	if !acc.IsTeamScoped() {
		return s.ListComponentsPaged(ctx, q, ecosystem, appID, limit, offset)
	}
	scope, err := s.resolveScopeSets(ctx, acc)
	if err != nil {
		return nil, err
	}
	if appID != "" && !scope.appIDs[appID] {
		return []ComponentView{}, nil
	}
	// Query matching components with generous bound, then filter to allowed appIDs before paging.
	all, err := s.ListComponentsPaged(ctx, q, ecosystem, appID, 10000, 0)
	if err != nil {
		return nil, err
	}
	filtered := make([]ComponentView, 0, len(all))
	for _, c := range all {
		if scope.appIDs[c.AppID] {
			filtered = append(filtered, c)
		}
	}
	if limit <= 0 {
		limit = 500
	}
	if offset < 0 {
		offset = 0
	}
	if offset >= len(filtered) {
		return []ComponentView{}, nil
	}
	end := offset + limit
	if end > len(filtered) {
		end = len(filtered)
	}
	return filtered[offset:end], nil
}

// FilterLicensesForAccess restricts license summary findings AND KPI counters strictly to acc.AllowedTeams.
func (s *Store) FilterLicensesForAccess(ctx context.Context, resp *LicenseSummaryResponse, acc AccessContext) (*LicenseSummaryResponse, error) {
	if resp == nil || !acc.IsTeamScoped() {
		return resp, nil
	}
	scope, err := s.resolveScopeSets(ctx, acc)
	if err != nil {
		return nil, err
	}
	filtered := make([]LicenseFinding, 0, len(resp.Findings))
	for _, f := range resp.Findings {
		if acc.CanAccessTeam(f.Team) {
			filtered = append(filtered, f)
		}
	}
	riskCounts := map[string]int{"high": 0, "medium": 0, "low": 0, "unknown": 0}
	licCounts := map[string]int{}
	totalComps := 0
	licensedComps := 0
	if rows, err := s.query(ctx, `SELECT app_id, license_id FROM components WHERE tenant_id = ? AND type != 'operating-system'`, TenantFromContext(ctx)); err == nil {
		for rows.Next() {
			var aid, lic string
			if rows.Scan(&aid, &lic) == nil && scope.appIDs[aid] {
				totalComps++
				cls := ClassifyLicenseRisk(lic)
				riskCounts[cls.Risk]++
				if cls.License != "" {
					licensedComps++
					licCounts[cls.License]++
				}
			}
		}
		rows.Close()
	}
	topLic := make([]CountItem, 0, len(licCounts))
	for k, v := range licCounts {
		topLic = append(topLic, CountItem{Label: k, Count: v})
	}
	sort.Slice(topLic, func(i, j int) bool {
		if topLic[i].Count != topLic[j].Count {
			return topLic[i].Count > topLic[j].Count
		}
		return topLic[i].Label < topLic[j].Label
	})
	if len(topLic) > 10 {
		topLic = topLic[:10]
	}
	return &LicenseSummaryResponse{
		TotalComponents:    totalComps,
		LicensedComponents: licensedComps,
		RiskCounts:         riskCounts,
		TopLicenses:        topLic,
		Findings:           filtered,
	}, nil
}

// FilterScorecardsForAccess restricts scorecards and DX catalog entities to acc.AllowedTeams and recomputes org_score/grade.
func FilterScorecardsForAccess(resp *ScorecardsResponse, acc AccessContext) *ScorecardsResponse {
	if resp == nil || !acc.IsTeamScoped() {
		return resp
	}
	teams := make([]TeamScorecard, 0, len(resp.Teams))
	sumScore := 0
	for _, t := range resp.Teams {
		if acc.CanAccessTeam(t.Team) {
			teams = append(teams, t)
			sumScore += t.Score
		}
	}
	dx := make([]DXCatalogEntity, 0, len(resp.DXCatalogPreview))
	for _, e := range resp.DXCatalogPreview {
		if acc.CanAccessTeam(e.OwnerTeam) {
			dx = append(dx, e)
		}
	}
	avgScore := 100
	if len(teams) > 0 {
		avgScore = sumScore / len(teams)
	}
	return &ScorecardsResponse{
		OrgScore:         avgScore,
		OrgGrade:         gradeForScore(avgScore),
		GeneratedAt:      resp.GeneratedAt,
		Teams:            teams,
		Trends:           []DailyMetricPoint{}, // org-wide historical trends omitted when team-scoped to avoid cross-team leakage
		DXCatalogPreview: dx,
	}
}

// FilterPoliciesForAccess filters policy violations strictly to acc.AllowedTeams and recomputes PASS/FAIL summary.
func FilterPoliciesForAccess(resp *PolicyEvaluationReport, acc AccessContext) *PolicyEvaluationReport {
	if resp == nil || !acc.IsTeamScoped() {
		return resp
	}
	sevRank := func(s string) int {
		switch strings.ToLower(strings.TrimSpace(s)) {
		case "critical":
			return 4
		case "high":
			return 3
		case "medium":
			return 2
		case "low":
			return 1
		default:
			return 0
		}
	}
	threshold := sevRank(resp.FailOnThreshold)
	if threshold == 0 {
		threshold = 3
	}
	results := make([]PolicyRuleResult, 0, len(resp.Results))
	passed, failed, totalViol := 0, 0, 0
	overallFail := false
	for _, r := range resp.Results {
		kept := make([]PolicyViolation, 0, len(r.Violations))
		for _, v := range r.Violations {
			if acc.CanAccessTeam(v.Team) {
				kept = append(kept, v)
			}
		}
		r.Violations = kept
		r.ViolationCount = len(kept)
		if len(kept) > 0 {
			r.Status = "FAIL"
			failed++
			totalViol += len(kept)
			if sevRank(r.Rule.Severity) >= threshold {
				overallFail = true
			}
		} else {
			r.Status = "PASS"
			passed++
		}
		results = append(results, r)
	}
	status := "PASS"
	if overallFail {
		status = "FAIL"
	}
	return &PolicyEvaluationReport{
		OverallStatus:   status,
		FailOnThreshold: resp.FailOnThreshold,
		PolicySource:    resp.PolicySource,
		EvaluatedAt:     resp.EvaluatedAt,
		TotalRules:      len(results),
		PassedRules:     passed,
		FailedRules:     failed,
		TotalViolations: totalViol,
		Results:         results,
	}
}

// FilterTopologyForAccess restricts topology nodes, TCP edges, and attack paths strictly to acc.AllowedTeams.
func FilterTopologyForAccess(resp *ServiceTopologyResponse, acc AccessContext) *ServiceTopologyResponse {
	if resp == nil || !acc.IsTeamScoped() {
		return resp
	}
	allowedAppNodes, nodeByID := indexAllowedTopologyAppNodes(resp.Nodes, acc)
	keptNodeIDs := make(map[string]bool, len(allowedAppNodes))
	for id := range allowedAppNodes {
		keptNodeIDs[id] = true
	}
	keptEdges := filterTopologyEdgesForAccess(resp.Edges, allowedAppNodes, nodeByID, keptNodeIDs)
	keptNodes, totalServices, datastoreCount, otelCorrelated := filterTopologyNodesForAccess(resp.Nodes, keptNodeIDs)
	keptPaths := filterAttackPathsForAccess(resp.AttackPaths, allowedAppNodes, keptNodeIDs)

	return &ServiceTopologyResponse{
		Nodes:               keptNodes,
		Edges:               keptEdges,
		AttackPaths:         keptPaths,
		TotalServices:       totalServices,
		TotalEdges:          len(keptEdges),
		DatastoreCount:      datastoreCount,
		OTelCorrelatedCount: otelCorrelated,
	}
}

func indexAllowedTopologyAppNodes(nodes []TopologyNode, acc AccessContext) (map[string]bool, map[string]TopologyNode) {
	allowedAppNodes := make(map[string]bool)
	nodeByID := make(map[string]TopologyNode, len(nodes))
	for _, n := range nodes {
		nodeByID[n.ID] = n
		if n.Kind == "app" && acc.CanAccessTeam(n.Team) {
			allowedAppNodes[n.ID] = true
		}
	}
	return allowedAppNodes, nodeByID
}

func filterTopologyEdgesForAccess(edges []TopologyEdge, allowedAppNodes map[string]bool, nodeByID map[string]TopologyNode, keptNodeIDs map[string]bool) []TopologyEdge {
	keptEdges := make([]TopologyEdge, 0, len(edges))
	for _, e := range edges {
		if !isTopologyEdgeVisible(e, allowedAppNodes, nodeByID) {
			continue
		}
		keptEdges = append(keptEdges, e)
		keptNodeIDs[e.SourceID] = true
		keptNodeIDs[e.TargetID] = true
	}
	return keptEdges
}

func isTopologyEdgeVisible(e TopologyEdge, allowedAppNodes map[string]bool, nodeByID map[string]TopologyNode) bool {
	srcNode, srcOK := nodeByID[e.SourceID]
	tgtNode, tgtOK := nodeByID[e.TargetID]
	if !srcOK || !tgtOK {
		return false
	}
	srcAllowed := allowedAppNodes[e.SourceID]
	tgtAllowed := allowedAppNodes[e.TargetID]
	// Keep edges between two allowed apps, or between an allowed app and a non-app datastore/external target.
	return (srcAllowed && (tgtAllowed || tgtNode.Kind != "app")) || (tgtAllowed && srcNode.Kind != "app")
}

func filterTopologyNodesForAccess(nodes []TopologyNode, keptNodeIDs map[string]bool) ([]TopologyNode, int, int, int) {
	keptNodes := make([]TopologyNode, 0, len(keptNodeIDs))
	totalServices, datastoreCount, otelCorrelated := 0, 0, 0
	for _, n := range nodes {
		if !keptNodeIDs[n.ID] {
			continue
		}
		keptNodes = append(keptNodes, n)
		if n.Kind == "app" {
			totalServices++
			if n.OTelServiceName != "" || n.TrafficTier != "" {
				otelCorrelated++
			}
		} else {
			datastoreCount++
		}
	}
	return keptNodes, totalServices, datastoreCount, otelCorrelated
}

func filterAttackPathsForAccess(paths []AttackPath, allowedAppNodes, keptNodeIDs map[string]bool) []AttackPath {
	keptPaths := make([]AttackPath, 0, len(paths))
	for _, ap := range paths {
		if allowedAppNodes[ap.EntryAppID] && allPathNodesVisible(ap.NodeIDs, keptNodeIDs) {
			keptPaths = append(keptPaths, ap)
		}
	}
	return keptPaths
}

func allPathNodesVisible(nodeIDs []string, keptNodeIDs map[string]bool) bool {
	for _, nid := range nodeIDs {
		if !keptNodeIDs[nid] {
			return false
		}
	}
	return true
}

// FilterAgentsForAccess restricts connected agent fleet telemetry to agents reporting allowed team apps.
func (s *Store) FilterAgentsForAccess(ctx context.Context, fleet *AgentFleetSummary, acc AccessContext) (*AgentFleetSummary, error) {
	if fleet == nil || !acc.IsTeamScoped() {
		return fleet, nil
	}
	scope, err := s.resolveScopeSets(ctx, acc)
	if err != nil {
		return nil, err
	}
	out := &AgentFleetSummary{
		ServerVersion: fleet.ServerVersion,
		Agents:        make([]AgentHealthView, 0),
	}
	for _, a := range fleet.Agents {
		if !scope.appIDs[a.AppID] && !scope.hostIDs[a.HostID] {
			continue
		}
		out.Agents = append(out.Agents, a)
		out.TotalAgents++
		switch a.Status {
		case "online":
			out.OnlineAgents++
		case "stale":
			out.StaleAgents++
		default:
			out.OfflineAgents++
		}
		if a.MTLSIdentity != "" {
			out.MTLSAuthenticated++
		}
		switch a.MTLSStatus {
		case "expiring_soon":
			out.MTLSExpiringSoon++
		case "expired":
			out.MTLSExpired++
		}
		if a.VersionDrift {
			out.VersionDriftAgents++
		}
		if a.SyftAvailable {
			out.SyftEnabledAgents++
		}
	}
	return out, nil
}

// FilterSearchForAccess strictly removes any search hit outside acc.AllowedTeams (and scopes CVE hits to allowed team apps).
func (s *Store) FilterSearchForAccess(ctx context.Context, resp *GlobalSearchResponse, acc AccessContext) (*GlobalSearchResponse, error) {
	if resp == nil || !acc.IsTeamScoped() {
		return resp, nil
	}
	scope, err := s.resolveScopeSets(ctx, acc)
	if err != nil {
		return nil, err
	}
	teamVulnByID := s.loadTeamScopedVulnMap(ctx, resp.Query, acc)

	filtered := make([]GlobalSearchHit, 0, len(resp.Hits))
	appSet := map[string]bool{}
	exposedSet := map[string]bool{}
	seenVulns := map[string]bool{}

	for _, h := range resp.Hits {
		scopedHit, ok := filterSingleSearchHit(h, scope, acc, teamVulnByID, seenVulns, appSet, exposedSet)
		if !ok {
			continue
		}
		filtered = append(filtered, scopedHit)
		recordSearchHitExposure(scopedHit.AppID, scopedHit.Exposure, appSet, exposedSet)
	}
	filtered = appendUnseenTeamVulnHits(filtered, teamVulnByID, seenVulns, appSet, exposedSet)

	resp.Hits = filtered
	resp.TotalHits = len(filtered)
	resp.AffectedAppsCount = len(appSet)
	resp.ExposedAppsCount = len(exposedSet)
	resp.IncidentBriefMarkdown = buildTeamScopedSearchBrief(acc.AllowedTeams, resp.Query, filtered)
	return resp, nil
}

func (s *Store) loadTeamScopedVulnMap(ctx context.Context, query string, acc AccessContext) map[string]VulnerabilitySummary {
	teamVulnByID := map[string]VulnerabilitySummary{}
	if allVulns, verr := s.ListVulnerabilities(ctx, "", query, ""); verr == nil {
		for _, tv := range FilterVulnerabilitiesForAccess(allVulns, acc) {
			teamVulnByID[tv.ID] = tv
		}
	}
	return teamVulnByID
}

func filterSingleSearchHit(h GlobalSearchHit, scope *rbacScopeSets, acc AccessContext, teamVulnByID map[string]VulnerabilitySummary, seenVulns, appSet, exposedSet map[string]bool) (GlobalSearchHit, bool) {
	switch {
	case h.Category == "vulnerability":
		tv, ok := teamVulnByID[h.ID]
		if !ok {
			return h, false
		}
		seenVulns[tv.ID] = true
		applyTeamVulnToSearchHit(&h, tv, appSet, exposedSet)
		return h, true
	case h.Team != "":
		return h, acc.CanAccessTeam(h.Team)
	case h.AppID != "":
		return h, scope.appIDs[h.AppID]
	case h.Category == "host":
		return h, scope.hostIDs[h.ID]
	default:
		return h, false
	}
}

func applyTeamVulnToSearchHit(h *GlobalSearchHit, tv VulnerabilitySummary, appSet, exposedSet map[string]bool) {
	h.Exposure = tv.Reachability
	if len(tv.BlastRadius) > 0 {
		br0 := tv.BlastRadius[0]
		h.AppID = br0.AppID
		h.AppName = br0.AppName
		h.Team = br0.Team
		h.Subtitle = br0.PackageName + "@" + br0.InstalledVersion + " across " + itoaSmall(tv.AffectedApps) + " app(s) (" + tv.Reachability + ")"
	}
	for _, br := range tv.BlastRadius {
		recordSearchHitExposure(br.AppID, br.Exposure, appSet, exposedSet)
	}
}

func recordSearchHitExposure(appID, exposure string, appSet, exposedSet map[string]bool) {
	if appID == "" {
		return
	}
	appSet[appID] = true
	if exposure == "internet-exposed" || exposure == "network-exposed" {
		exposedSet[appID] = true
	}
}

func appendUnseenTeamVulnHits(filtered []GlobalSearchHit, teamVulnByID map[string]VulnerabilitySummary, seenVulns, appSet, exposedSet map[string]bool) []GlobalSearchHit {
	for _, tv := range teamVulnByID {
		if seenVulns[tv.ID] {
			continue
		}
		hit := GlobalSearchHit{Category: "vulnerability", ID: tv.ID, Title: tv.ID, Severity: tv.Severity, Exposure: tv.Reachability}
		if tv.IsKEV {
			hit.Badge = "CISA KEV"
		}
		applyTeamVulnToSearchHit(&hit, tv, appSet, exposedSet)
		filtered = append(filtered, hit)
	}
	return filtered
}

func buildTeamScopedSearchBrief(allowedTeams []string, query string, hits []GlobalSearchHit) string {
	var sb strings.Builder
	sb.WriteString("### Karon Zero-Day Blast Radius (Team-Scoped: " + strings.Join(allowedTeams, ", ") + ")\n")
	sb.WriteString("- Query: `" + query + "`\n")
	for _, h := range hits {
		sb.WriteString("- [" + strings.ToUpper(h.Category) + "] **" + h.Title + "** — " + h.Subtitle + "\n")
	}
	return sb.String()
}

func itoaSmall(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

// FilterServiceNowPreviewForAccess restricts ServiceNow CMDB CIs and Incidents strictly to acc.AllowedTeams using exact appID correlation_ids.
func (s *Store) FilterServiceNowPreviewForAccess(ctx context.Context, preview *ServiceNowPreviewResponse, acc AccessContext) (*ServiceNowPreviewResponse, error) {
	if preview == nil || !acc.IsTeamScoped() {
		return preview, nil
	}
	scope, err := s.resolveScopeSets(ctx, acc)
	if err != nil {
		return nil, err
	}
	corrMatchesAllowedApp := func(corr string) bool {
		if strings.HasPrefix(corr, "karon:") {
			return scope.appIDs[strings.TrimPrefix(corr, "karon:")]
		}
		if strings.HasPrefix(corr, "kev:") {
			// format: kev:<cveID>:<appID>
			rest := strings.TrimPrefix(corr, "kev:")
			if idx := strings.Index(rest, ":"); idx >= 0 {
				return scope.appIDs[rest[idx+1:]]
			}
		}
		for aid := range scope.appIDs {
			if strings.Contains(corr, ":"+aid+":") || strings.HasSuffix(corr, ":"+aid) {
				return true
			}
		}
		return false
	}
	cmdb := make([]map[string]any, 0, len(preview.CMDBRecords))
	for _, rec := range preview.CMDBRecords {
		team, _ := rec["support_group"].(string)
		corr, _ := rec["correlation_id"].(string)
		if (team != "" && acc.CanAccessTeam(team)) || (corr != "" && corrMatchesAllowedApp(corr)) {
			cmdb = append(cmdb, rec)
		}
	}
	incs := make([]map[string]any, 0, len(preview.Incidents))
	for _, inc := range preview.Incidents {
		team, _ := inc["assignment_group"].(string)
		corr, _ := inc["correlation_id"].(string)
		if (team != "" && acc.CanAccessTeam(team)) || (corr != "" && corrMatchesAllowedApp(corr)) {
			incs = append(incs, inc)
		}
	}
	out := *preview
	out.CMDBRecords = cmdb
	out.Incidents = incs
	return &out, nil
}

// GetOverviewForAccess builds a strictly team-scoped OverviewResponse when acc.IsTeamScoped() is true.
func (s *Store) GetOverviewForAccess(ctx context.Context, acc AccessContext) (*OverviewResponse, error) {
	if !acc.IsTeamScoped() {
		return s.GetOverview(ctx)
	}
	scope, err := s.resolveScopeSets(ctx, acc)
	if err != nil {
		return nil, err
	}
	allHosts, err := s.ListHosts(ctx, "")
	if err != nil {
		return nil, err
	}

	hosts, eolHosts, osCounts, platCounts := summarizeScopedHosts(allHosts, scope.hostIDs)
	envCounts, totalComps := summarizeScopedApps(scope.apps)
	rtCounts, eolProcs, shadowProcs, legacyProcs := summarizeScopedProcesses(scope.processes)

	allVulns, _ := s.ListVulnerabilities(ctx, "", "", "")
	sevCounts, totalVulnInst, uniqueActiveCVEs, kevCount, explCount := summarizeScopedVulns(FilterVulnerabilitiesForAccess(allVulns, acc))
	expiringCerts, expiredCerts, recentChanges, highRiskLic, postureCount, activeVEX := s.countScopedOverviewAuxSignals(ctx, scope, acc)

	ov := &OverviewResponse{
		ServerVersion:      version.Normalized(),
		TotalApps:          len(scope.apps),
		TotalHosts:         len(hosts),
		TotalProcesses:     len(scope.processes),
		TotalComponents:    totalComps,
		TotalVulnInstances: totalVulnInst,
		UniqueCVEs:         uniqueActiveCVEs,
		KEVCount:           kevCount,
		ExploitableCVEs:    explCount,
		EOLProcesses:       eolProcs,
		EOLHosts:           eolHosts,
		ShadowProcesses:    shadowProcs,
		LegacyProcesses:    legacyProcs,
		ExpiringCerts:      expiringCerts,
		ExpiredCerts:       expiredCerts,
		RecentChanges:      recentChanges,
		HighRiskLicenses:   highRiskLic,
		PostureFindings:    postureCount,
		ActiveVEXCount:     activeVEX,
		SeverityCounts:     sevCounts,
		RuntimeBreakdown:   mapToCountItems(rtCounts),
		OSBreakdown:        mapToCountItems(osCounts),
		PlatformBreakdown:  mapToCountItems(platCounts),
		EnvBreakdown:       mapToCountItems(envCounts),
		TopVulnerableApps:  topScopedVulnerableApps(scope.apps, 6),
	}
	if cbom, err := s.getCBOMReportWithData(ctx, acc, scope.apps, scope.processes, hosts); err == nil && cbom != nil {
		ov.QuantumVulnerableAssets = cbom.Summary.QuantumVulnerableCount
		ov.WeakCryptoAssets = cbom.Summary.WeakClassicCount
	}
	if ai, err := s.getAIRadarWithData(ctx, acc, scope.apps, scope.processes, hosts); err == nil && ai != nil {
		ov.AIAppsCount = ai.Summary.TotalAIApps
		ov.MCPServersCount = len(ai.MCPServers)
	}
	ov.ActiveCampaigns, ov.StaleDeployTargets = s.CampaignOverviewCounts(ctx, acc)
	return ov, nil
}

func summarizeScopedHosts(allHosts []HostSummary, hostIDs map[string]bool) ([]HostSummary, int, map[string]int, map[string]int) {
	hosts := make([]HostSummary, 0, len(hostIDs))
	eolHosts := 0
	osCounts := map[string]int{}
	platCounts := map[string]int{}
	for _, h := range allHosts {
		if !hostIDs[h.ID] {
			continue
		}
		hosts = append(hosts, h)
		if h.OSEOLStatus == "eol" {
			eolHosts++
		}
		osLabel := firstNonEmpty(strings.TrimSpace(h.OSName), h.OS)
		osCounts[osLabel]++
		if h.Platform != "" {
			platCounts[h.Platform]++
		}
	}
	return hosts, eolHosts, osCounts, platCounts
}

func summarizeScopedApps(apps []AppSummary) (map[string]int, int) {
	envCounts := map[string]int{}
	totalComps := 0
	for _, a := range apps {
		envCounts[a.Environment]++
		totalComps += a.ComponentCount
	}
	return envCounts, totalComps
}

func summarizeScopedProcesses(procs []ProcessView) (map[string]int, int, int, int) {
	rtCounts := map[string]int{}
	eolProcs, shadowProcs, legacyProcs := 0, 0, 0
	for _, p := range procs {
		rt := firstNonEmpty(strings.TrimSpace(p.Runtime), "unknown")
		if v := strings.TrimSpace(p.RuntimeVersion); v != "" {
			rt = rt + " " + v
		}
		rtCounts[rt]++
		if p.EOLStatus == "eol" {
			eolProcs++
		}
		if p.IsUnmapped {
			shadowProcs++
		}
		if p.ArtifactAgeDays >= 365 {
			legacyProcs++
		}
	}
	return rtCounts, eolProcs, shadowProcs, legacyProcs
}

func summarizeScopedVulns(vulns []VulnerabilitySummary) (map[string]int, int, int, int, int) {
	sevCounts := map[string]int{"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
	totalVulnInst, uniqueActiveCVEs, kevCount, explCount := 0, 0, 0, 0
	for _, v := range vulns {
		if v.IsSuppressed {
			continue
		}
		uniqueActiveCVEs++
		sev := firstNonEmpty(strings.ToUpper(v.Severity), "MEDIUM")
		sevCounts[sev] += len(v.BlastRadius)
		totalVulnInst += len(v.BlastRadius)
		if v.IsKEV {
			kevCount++
		}
		if v.IsKEV || v.EPSSScore >= 0.10 {
			explCount++
		}
	}
	return sevCounts, totalVulnInst, uniqueActiveCVEs, kevCount, explCount
}

func (s *Store) countScopedOverviewAuxSignals(ctx context.Context, scope *rbacScopeSets, acc AccessContext) (expiringCerts, expiredCerts, recentChanges, highRiskLic, postureCount, activeVEX int) {
	if allCerts, err := s.ListTLSCerts(ctx, ""); err == nil {
		for _, c := range allCerts {
			if !scope.appIDs[c.AppID] {
				continue
			}
			if c.Status == "expired" {
				expiredCerts++
			} else if c.Status == "expiring_soon" || c.Status == "warning" {
				expiringCerts++
			}
		}
	}
	if allChanges, err := s.ListChangeEvents(ctx, "", "", 200); err == nil {
		for _, ch := range allChanges {
			if scope.appIDs[ch.AppID] {
				recentChanges++
			}
		}
	}
	if allLic, err := s.GetLicenseSummary(ctx, "high"); err == nil && allLic != nil {
		for _, f := range allLic.Findings {
			if acc.CanAccessTeam(f.Team) {
				highRiskLic++
			}
		}
	}
	if allPosture, err := s.GetPostureSummary(ctx, "", ""); err == nil && allPosture != nil {
		for _, f := range allPosture.Findings {
			if acc.CanAccessTeam(f.Team) {
				postureCount++
			}
		}
	}
	if allVEX, err := s.ListVEXStatements(ctx, ""); err == nil {
		for _, st := range allVEX {
			if !st.IsExpired && (scope.appIDs[st.AppID] || acc.CanAccessTeam(st.Team)) {
				activeVEX++
			}
		}
	}
	return
}

func topScopedVulnerableApps(apps []AppSummary, limit int) []AppSummary {
	topApps := make([]AppSummary, len(apps))
	copy(topApps, apps)
	sort.Slice(topApps, func(i, j int) bool {
		ci, cj := topApps[i].VulnCounts["CRITICAL"], topApps[j].VulnCounts["CRITICAL"]
		if ci != cj {
			return ci > cj
		}
		hi, hj := topApps[i].VulnCounts["HIGH"], topApps[j].VulnCounts["HIGH"]
		if hi != hj {
			return hi > hj
		}
		return topApps[i].Name < topApps[j].Name
	})
	if len(topApps) > limit {
		topApps = topApps[:limit]
	}
	return topApps
}

func mapToCountItems(m map[string]int) []CountItem {
	out := make([]CountItem, 0, len(m))
	for k, v := range m {
		out = append(out, CountItem{Label: k, Count: v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Label < out[j].Label
	})
	return out
}

// EvaluateComplianceForAccess evaluates compliance controls strictly over acc.AllowedTeams.
func (s *Store) EvaluateComplianceForAccess(ctx context.Context, framework string, acc AccessContext) (*ComplianceReport, error) {
	return s.EvaluateComplianceWithPacksForAccess(ctx, framework, nil, acc)
}

// BuildSlackDigestForAccess builds a Slack digest scoped to acc.AllowedTeams when team-scoped.
func (s *Store) BuildSlackDigestForAccess(ctx context.Context, webhookConfigured bool, acc AccessContext) (*SlackDigestResponse, error) {
	if !acc.IsTeamScoped() {
		return s.BuildSlackDigest(ctx, webhookConfigured)
	}
	ov, err := s.GetOverviewForAccess(ctx, acc)
	if err != nil {
		return nil, err
	}
	sc, _ := s.GetScorecards(ctx)
	sc = FilterScorecardsForAccess(sc, acc)
	topo, _ := s.GetServiceTopology(ctx)
	topo = FilterTopologyForAccess(topo, acc)
	posture, _ := s.GetPostureSummary(ctx, "", "")
	if posture != nil {
		filtered := make([]SecurityFindingView, 0, len(posture.Findings))
		posture.SeverityCounts = map[string]int{"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
		posture.CheckCounts = map[string]int{}
		for _, f := range posture.Findings {
			if acc.CanAccessTeam(f.Team) {
				filtered = append(filtered, f)
				posture.SeverityCounts[strings.ToUpper(f.Severity)]++
				posture.CheckCounts[f.CheckID]++
			}
		}
		posture.Findings = filtered
		posture.TotalFindings = len(filtered)
	}
	return buildSlackDigestFromData(webhookConfigured, ov, sc, topo, posture), nil
}

// BuildExecutiveBriefingForAccess builds a boardroom briefing scoped to acc.AllowedTeams when team-scoped.
func (s *Store) BuildExecutiveBriefingForAccess(ctx context.Context, rules []PolicyRule, policySource string, acc AccessContext) (*ExecutiveBriefing, error) {
	if !acc.IsTeamScoped() {
		return s.BuildExecutiveBriefing(ctx, rules, policySource)
	}
	ov, err := s.GetOverviewForAccess(ctx, acc)
	if err != nil {
		return nil, err
	}
	sc, _ := s.GetScorecards(ctx)
	sc = FilterScorecardsForAccess(sc, acc)
	topo, _ := s.GetServiceTopology(ctx)
	topo = FilterTopologyForAccess(topo, acc)
	posture, _ := s.GetPostureSummary(ctx, "", "")
	if posture != nil {
		filtered := make([]SecurityFindingView, 0, len(posture.Findings))
		posture.SeverityCounts = map[string]int{"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
		posture.CheckCounts = map[string]int{}
		for _, f := range posture.Findings {
			if acc.CanAccessTeam(f.Team) {
				filtered = append(filtered, f)
				posture.SeverityCounts[strings.ToUpper(f.Severity)]++
				posture.CheckCounts[f.CheckID]++
			}
		}
		posture.Findings = filtered
		posture.TotalFindings = len(filtered)
	}
	lic, _ := s.GetLicenseSummary(ctx, "high")
	lic, _ = s.FilterLicensesForAccess(ctx, lic, acc)
	dora, _ := s.EvaluateComplianceForAccess(ctx, "dora", acc)
	pci, _ := s.EvaluateComplianceForAccess(ctx, "pci-dss", acc)
	pol, _ := s.EvaluatePolicies(ctx, rules, policySource, "", "high")
	pol = FilterPoliciesForAccess(pol, acc)
	return buildExecutiveBriefingFromData(ov, sc, topo, posture, lic, dora, pci, pol), nil
}

// BuildOpenVEXForAccess builds an OpenVEX v0.2.0 document restricted to acc.AllowedTeams.
func (s *Store) BuildOpenVEXForAccess(ctx context.Context, acc AccessContext) (*OpenVEXDocument, error) {
	items, err := s.ListVEXStatements(ctx, "")
	if err != nil {
		return nil, err
	}
	if acc.IsTeamScoped() {
		scope, err := s.resolveScopeSets(ctx, acc)
		if err != nil {
			return nil, err
		}
		filtered := make([]VEXStatement, 0, len(items))
		for _, it := range items {
			if scope.appIDs[it.AppID] || acc.CanAccessTeam(it.Team) {
				filtered = append(filtered, it)
			}
		}
		items = filtered
	}
	return buildOpenVEXFromItems(items), nil
}
