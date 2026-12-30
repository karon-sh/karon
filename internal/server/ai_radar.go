package server

import (
	"context"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// AIRadarSummary aggregates live AI inference, SaaS LLM SDK, MCP server, and data-exfiltration metrics.
type AIRadarSummary struct {
	TotalAIApps           int `json:"total_ai_apps"`
	LocalInferenceServers int `json:"local_inference_servers"`
	SaaSLLMSDKApps        int `json:"saas_llm_sdk_apps"`
	LiveMCPServers        int `json:"live_mcp_servers"`
	ExposedMCPServers     int `json:"exposed_mcp_servers"`
	AIDataFlowRisks       int `json:"ai_data_flow_risks"`
	MLBOMModels           int `json:"ml_bom_models"`
	ServingNowModels      int `json:"serving_now_models,omitempty"`
	ShadowAIFindings      int `json:"shadow_ai_findings"`
}

// AILocalModelView describes a live local AI inference runtime, vector database, or ML-BOM model artifact.
type AILocalModelView struct {
	Kind           string   `json:"kind"` // inference_server, vector_db, ml_bom_model
	AppID          string   `json:"app_id"`
	AppName        string   `json:"app_name"`
	Environment    string   `json:"environment"`
	Team           string   `json:"team"`
	HostID         string   `json:"host_id"`
	Hostname       string   `json:"hostname"`
	Platform       string   `json:"platform,omitempty"`
	Runtime        string   `json:"runtime,omitempty"`
	RuntimeVersion string   `json:"runtime_version,omitempty"`
	Framework      string   `json:"framework,omitempty"`
	ModelName      string   `json:"model_name,omitempty"`
	ModelFormat    string   `json:"model_format,omitempty"`
	Exposure       string   `json:"exposure,omitempty"`
	User           string   `json:"user,omitempty"`
	ListeningPorts []uint32 `json:"listening_ports,omitempty"`
	UnsafeFormat   bool     `json:"unsafe_format,omitempty"`
	ServingNow     bool     `json:"serving_now,omitempty"`
	RiskLevel      string   `json:"risk_level"` // CRITICAL, HIGH, MEDIUM, LOW
	Detail         string   `json:"detail,omitempty"`
}

// AISDKRef identifies a single AI/LLM/Agent library detected in an application's SBOM.
type AISDKRef struct {
	Name           string `json:"name"`
	Version        string `json:"version"`
	Ecosystem      string `json:"ecosystem,omitempty"`
	Provider       string `json:"provider"`
	PURL           string `json:"purl,omitempty"`
	LoadedInMemory bool   `json:"loaded_in_memory,omitempty"`
}

// AISaaSLLMWorkload represents an application shipping external SaaS LLM or agent SDKs.
type AISaaSLLMWorkload struct {
	AppID               string     `json:"app_id"`
	AppName             string     `json:"app_name"`
	Environment         string     `json:"environment"`
	Team                string     `json:"team"`
	Criticality         string     `json:"criticality"`
	Exposure            string     `json:"exposure"`
	PrimaryProvider     string     `json:"primary_provider"`
	Providers           []string   `json:"providers"`
	SDKs                []AISDKRef `json:"sdks"`
	HasExternalEgress   bool       `json:"has_external_egress"`
	ConnectedDatastores []string   `json:"connected_datastores,omitempty"`
	IsShadow            bool       `json:"is_shadow"`
}

// AIMCPServerView captures a live MCP server process and/or an app shipping MCP SDKs.
type AIMCPServerView struct {
	AppID           string   `json:"app_id"`
	AppName         string   `json:"app_name"`
	Environment     string   `json:"environment"`
	Team            string   `json:"team"`
	HostID          string   `json:"host_id,omitempty"`
	Hostname        string   `json:"hostname,omitempty"`
	DetectionSource string   `json:"detection_source"` // live_process, sbom_sdk, both
	ProcessName     string   `json:"process_name,omitempty"`
	Runtime         string   `json:"runtime,omitempty"`
	Framework       string   `json:"framework,omitempty"`
	User            string   `json:"user,omitempty"`
	Exposure        string   `json:"exposure"`
	ListeningPorts  []uint32 `json:"listening_ports,omitempty"`
	SDKPackages     []string `json:"sdk_packages,omitempty"`
	HardeningStatus string   `json:"hardening_status"` // CRITICAL, HIGH, HARDENED
	Issues          []string `json:"issues,omitempty"`
}

// AIExternalEgressView records an observed outbound TCP connection to an external AI/LLM API endpoint.
type AIExternalEgressView struct {
	SourceAppID    string `json:"source_app_id"`
	SourceAppName  string `json:"source_app_name"`
	Environment    string `json:"environment"`
	Team           string `json:"team"`
	SourceHostID   string `json:"source_host_id"`
	SourceHostname string `json:"source_hostname"`
	Provider       string `json:"provider"`
	TargetHost     string `json:"target_host"`
	TargetIP       string `json:"target_ip,omitempty"`
	TargetPort     int    `json:"target_port"`
	Protocol       string `json:"protocol"`
}

// AIDataFlowRisk flags an application that simultaneously connects to a production datastore
// and uses external SaaS LLM SDKs or outbound LLM API egress.
type AIDataFlowRisk struct {
	ID          string   `json:"id"`
	Severity    string   `json:"severity"` // CRITICAL, HIGH
	AppID       string   `json:"app_id"`
	AppName     string   `json:"app_name"`
	Environment string   `json:"environment"`
	Team        string   `json:"team"`
	Criticality string   `json:"criticality"`
	Datastores  []string `json:"datastores"`
	AIProviders []string `json:"ai_providers"`
	EgressHosts []string `json:"egress_hosts,omitempty"`
	PathSummary string   `json:"path_summary"`
	Reason      string   `json:"reason"`
}

// AIRadarReport powers Karon's Shadow AI, SaaS LLM Egress & MCP Security Radar.
type AIRadarReport struct {
	GeneratedAt       string                 `json:"generated_at"`
	Summary           AIRadarSummary         `json:"summary"`
	LocalModels       []AILocalModelView     `json:"local_models"`
	SaaSLLMWorkloads  []AISaaSLLMWorkload    `json:"saas_llm_workloads"`
	MCPServers        []AIMCPServerView      `json:"mcp_servers"`
	ExternalLLMEgress []AIExternalEgressView `json:"external_llm_egress"`
	AIDataFlowPaths   []AIDataFlowRisk       `json:"ai_data_flow_paths"`
}

// GetAIRadar computes the RBAC-scoped Shadow AI, SaaS LLM Egress, MCP Server, and Data-to-AI risk report.
func (s *Store) GetAIRadar(ctx context.Context, acc AccessContext) (*AIRadarReport, error) {
	return s.getAIRadarWithData(ctx, acc, nil, nil, nil)
}

type aiSaasAcc struct {
	workload  AISaaSLLMWorkload
	providers map[string]bool
	seenSDK   map[string]bool
}

type aiMLModelRef struct {
	purl   string
	srcDir string
}

type aiRadarState struct {
	report               *AIRadarReport
	appByID              map[string]AppSummary
	allowedAppIDs        map[string]bool
	hostNameByID         map[string]string
	hostPlatformByID     map[string]string
	expByApp             map[string]string
	aiAppIDs             map[string]bool
	mcpByAppHost         map[string]*AIMCPServerView
	mcpLiveAppIDs        map[string]bool
	saasByApp            map[string]*aiSaasAcc
	mcpSDKsByApp         map[string][]string
	mcpSDKSeen           map[string]bool
	seenMLModel          map[string]bool
	mlModelMetaByIdx     map[int]aiMLModelRef
	datastoresByApp      map[string][]string
	datastoreSeen        map[string]bool
	egressProvidersByApp map[string]map[string]bool
	egressHostsByApp     map[string][]string
	egressSeen           map[string]bool
}

func (s *Store) getAIRadarWithData(ctx context.Context, acc AccessContext, preApps []AppSummary, preProcs []ProcessView, preHosts []HostSummary) (*AIRadarReport, error) {
	apps := preApps
	if apps == nil {
		var err error
		apps, err = s.ListApps(ctx, "", "", "")
		if err != nil {
			return nil, err
		}
	}
	procs := preProcs
	if procs == nil {
		var err error
		procs, err = s.queryProcesses(ctx, "")
		if err != nil {
			return nil, err
		}
	}

	st := newAIRadarState(apps, preHosts, acc)
	st.scanProcesses(procs)

	tenantID := TenantFromContext(ctx)
	s.ensureAIRadarHostMaps(ctx, tenantID, st)
	s.scanAIComponents(ctx, tenantID, st)
	st.mergeMCPSDKs()
	s.mergeAIPostureFindings(ctx, st)
	s.scanAIEgressEdges(ctx, tenantID, st)

	st.finalizeSaaSWorkloads()
	st.finalizeMCPServers()
	st.correlateAIDataFlowPaths()
	st.finalizeSummary()
	return st.report, nil
}

func newAIRadarState(apps []AppSummary, preHosts []HostSummary, acc AccessContext) *aiRadarState {
	st := &aiRadarState{
		report: &AIRadarReport{
			GeneratedAt:       time.Now().UTC().Format(time.RFC3339),
			LocalModels:       []AILocalModelView{},
			SaaSLLMWorkloads:  []AISaaSLLMWorkload{},
			MCPServers:        []AIMCPServerView{},
			ExternalLLMEgress: []AIExternalEgressView{},
			AIDataFlowPaths:   []AIDataFlowRisk{},
		},
		appByID:              make(map[string]AppSummary, len(apps)),
		allowedAppIDs:        make(map[string]bool, len(apps)),
		hostNameByID:         map[string]string{},
		hostPlatformByID:     map[string]string{},
		expByApp:             map[string]string{},
		aiAppIDs:             map[string]bool{},
		mcpByAppHost:         map[string]*AIMCPServerView{},
		mcpLiveAppIDs:        map[string]bool{},
		saasByApp:            map[string]*aiSaasAcc{},
		mcpSDKsByApp:         map[string][]string{},
		mcpSDKSeen:           map[string]bool{},
		seenMLModel:          map[string]bool{},
		mlModelMetaByIdx:     map[int]aiMLModelRef{},
		datastoresByApp:      map[string][]string{},
		datastoreSeen:        map[string]bool{},
		egressProvidersByApp: map[string]map[string]bool{},
		egressHostsByApp:     map[string][]string{},
		egressSeen:           map[string]bool{},
	}
	for _, a := range apps {
		if !acc.CanAccessTeam(a.Team) {
			continue
		}
		st.appByID[a.ID] = a
		st.allowedAppIDs[a.ID] = true
		if a.Tags != nil && strings.EqualFold(a.Tags["internet-facing"], "true") {
			st.expByApp[a.ID] = "internet-exposed"
		}
	}
	for _, h := range preHosts {
		st.hostNameByID[h.ID] = h.Hostname
		st.hostPlatformByID[h.ID] = h.Platform
	}
	return st
}

func (st *aiRadarState) scanProcesses(procs []ProcessView) {
	for _, p := range procs {
		if !st.allowedAppIDs[p.AppID] {
			continue
		}
		if p.HostID != "" && p.Hostname != "" {
			st.hostNameByID[p.HostID] = p.Hostname
		}
		normExp := normalizeReachabilityLabel(p.Exposure)
		if exposureTierRank(normExp) > exposureTierRank(st.expByApp[p.AppID]) {
			st.expByApp[p.AppID] = normExp
		}
		st.recordLocalAIProcess(p, normExp)
		st.recordLiveMCPProcess(p, normExp)
	}
}

func (st *aiRadarState) recordLocalAIProcess(p ProcessView, normExp string) {
	rtLower := strings.ToLower(strings.TrimSpace(p.Runtime))
	isInf := isLocalAIRuntime(rtLower)
	isVec := isVectorDBRuntime(rtLower)
	if !isInf && !isVec {
		return
	}
	st.aiAppIDs[p.AppID] = true
	kind := "inference_server"
	if isVec {
		kind = "vector_db"
	} else {
		st.report.Summary.LocalInferenceServers++
	}
	risk := classifyLocalAIRisk(normExp, p.User, p.IsUnmapped)
	if p.IsUnmapped || isUnownedApp(st.appByID[p.AppID]) {
		st.report.Summary.ShadowAIFindings++
	}
	st.report.LocalModels = append(st.report.LocalModels, AILocalModelView{
		Kind: kind, AppID: p.AppID, AppName: p.AppName, Environment: p.Environment, Team: p.Team,
		HostID: p.HostID, Hostname: p.Hostname, Platform: p.Platform,
		Runtime: p.Runtime, RuntimeVersion: p.RuntimeVersion, Framework: p.Framework,
		ModelName: p.Entrypoint, Exposure: normExp, User: p.User, ListeningPorts: p.ListeningPorts,
		RiskLevel: risk, Detail: firstNonEmpty(p.RuntimeDetail, p.Framework, p.Runtime),
	})
}

func classifyLocalAIRisk(normExp, user string, isUnmapped bool) string {
	switch {
	case normExp == "internet-exposed":
		return "CRITICAL"
	case normExp == "network-exposed" || isPrivilegedUser(user):
		return "HIGH"
	case isUnmapped:
		return "MEDIUM"
	default:
		return "LOW"
	}
}

func (st *aiRadarState) recordLiveMCPProcess(p ProcessView, normExp string) {
	if !isServerMCPProcess(p) {
		return
	}
	st.aiAppIDs[p.AppID] = true
	st.mcpLiveAppIDs[p.AppID] = true
	key := p.AppID + "|" + p.HostID
	if existing, ok := st.mcpByAppHost[key]; ok {
		if exposureTierRank(normExp) > exposureTierRank(existing.Exposure) {
			existing.Exposure = normExp
		}
		existing.ListeningPorts = mergePorts(existing.ListeningPorts, p.ListeningPorts)
		return
	}
	status, issues := evaluateMCPHardening(normExp, p.User, p.IsUnmapped)
	if p.IsUnmapped {
		st.report.Summary.ShadowAIFindings++
	}
	st.mcpByAppHost[key] = &AIMCPServerView{
		AppID: p.AppID, AppName: p.AppName, Environment: p.Environment, Team: p.Team,
		HostID: p.HostID, Hostname: p.Hostname, DetectionSource: "live_process",
		ProcessName: p.Name, Runtime: p.Runtime, Framework: firstNonEmpty(p.Framework, "MCP Server"),
		User: p.User, Exposure: normExp, ListeningPorts: append([]uint32{}, p.ListeningPorts...),
		HardeningStatus: status, Issues: issues,
	}
}

func evaluateMCPHardening(normExp, user string, isUnmapped bool) (string, []string) {
	var issues []string
	status := "HARDENED"
	if normExp == "internet-exposed" {
		status = "CRITICAL"
		issues = append(issues, "MCP server exposed on internet-facing interface")
	} else if normExp == "network-exposed" {
		status = "HIGH"
		issues = append(issues, "MCP server listening on non-loopback network interface")
	}
	if isPrivilegedUser(user) {
		if status == "HARDENED" {
			status = "HIGH"
		}
		issues = append(issues, fmt.Sprintf("MCP server running as privileged user %q", user))
	}
	if isUnmapped {
		issues = append(issues, "Unmapped shadow MCP process")
	}
	return status, issues
}

func (s *Store) ensureAIRadarHostMaps(ctx context.Context, tenantID string, st *aiRadarState) {
	if len(st.hostNameByID) > 0 {
		return
	}
	hRows, herr := s.query(ctx, `SELECT id, hostname, platform FROM hosts WHERE tenant_id = ?`, tenantID)
	if herr != nil {
		return
	}
	defer hRows.Close()
	for hRows.Next() {
		var hid, hname, hplat string
		if hRows.Scan(&hid, &hname, &hplat) == nil {
			st.hostNameByID[hid] = hname
			st.hostPlatformByID[hid] = hplat
		}
	}
}

func (s *Store) scanAIComponents(ctx context.Context, tenantID string, st *aiRadarState) {
	matchedAINames := s.findMatchedAIComponentNames(ctx, tenantID)
	compWhere := `WHERE tenant_id = ? AND LOWER(type) = 'machine-learning-model'`
	compArgs := []any{tenantID}
	if len(matchedAINames) > 0 {
		placeholders := strings.TrimRight(strings.Repeat("?,", len(matchedAINames)), ",")
		compWhere = `WHERE tenant_id = ? AND (LOWER(type) = 'machine-learning-model' OR name IN (` + placeholders + `))`
		for _, nm := range matchedAINames {
			compArgs = append(compArgs, nm)
		}
	}

	rows, qerr := s.query(ctx, `
		SELECT app_id, host_id, type, name, version, purl, ecosystem, source_dir, loaded_in_memory
		FROM components
		`+compWhere+`
	`, compArgs...)
	if qerr != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
		var appID, hostID, compType, name, ver, purl, eco, srcDir string
		var loadedInt int
		if rows.Scan(&appID, &hostID, &compType, &name, &ver, &purl, &eco, &srcDir, &loadedInt) != nil {
			continue
		}
		app, ok := st.appByID[appID]
		if !ok {
			continue
		}
		if strings.EqualFold(compType, "machine-learning-model") {
			st.recordMLBOMModel(app, hostID, name, ver, purl, srcDir)
			continue
		}
		if matchMCPSDK(name, purl) {
			st.recordMCPSDK(appID, name, ver)
		}
		if provider, ok := matchSaaSLLMSDK(name, purl); ok {
			st.recordSaaSLLMSDK(app, name, ver, purl, eco, provider, loadedInt != 0)
		}
	}
	_ = rows.Close()
	s.enrichAIRadarServingNow(ctx, tenantID, st)
}

func (s *Store) findMatchedAIComponentNames(ctx context.Context, tenantID string) []string {
	var matched []string
	nRows, nerr := s.query(ctx, `SELECT DISTINCT name FROM components WHERE tenant_id = ?`, tenantID)
	if nerr != nil {
		return matched
	}
	defer nRows.Close()
	for nRows.Next() {
		var cname string
		if nRows.Scan(&cname) != nil {
			continue
		}
		if matchMCPSDK(cname, "") {
			matched = append(matched, cname)
		} else if _, ok := matchSaaSLLMSDK(cname, ""); ok {
			matched = append(matched, cname)
		}
	}
	return matched
}

func (st *aiRadarState) recordMLBOMModel(app AppSummary, hostID, name, ver, purl, srcDir string) {
	st.aiAppIDs[app.ID] = true
	mk := app.ID + "|" + hostID + "|" + name + "|" + ver
	if st.seenMLModel[mk] {
		return
	}
	st.seenMLModel[mk] = true
	st.report.Summary.MLBOMModels++
	fmtLabel, unsafe := classifyModelArtifactFormat(name, ver, purl, srcDir)
	risk := "LOW"
	detail := "ML-BOM model artifact"
	if unsafe {
		risk = "HIGH"
		detail = fmt.Sprintf("Unsafe pickle-based model format (%s) allows arbitrary code execution on load", fmtLabel)
	}
	st.mlModelMetaByIdx[len(st.report.LocalModels)] = aiMLModelRef{purl: purl, srcDir: srcDir}
	st.report.LocalModels = append(st.report.LocalModels, AILocalModelView{
		Kind: "ml_bom_model", AppID: app.ID, AppName: app.Name, Environment: app.Environment, Team: app.Team,
		HostID: hostID, Hostname: st.hostNameByID[hostID], Platform: st.hostPlatformByID[hostID],
		ModelName: name, ModelFormat: fmtLabel, Exposure: firstNonEmpty(st.expByApp[app.ID], "local-only"),
		UnsafeFormat: unsafe, RiskLevel: risk, Detail: detail,
	})
}

func (st *aiRadarState) recordMCPSDK(appID, name, ver string) {
	st.aiAppIDs[appID] = true
	pkgLabel := name
	if ver != "" {
		pkgLabel = name + "@" + ver
	}
	sk := appID + "|" + strings.ToLower(pkgLabel)
	if !st.mcpSDKSeen[sk] {
		st.mcpSDKSeen[sk] = true
		st.mcpSDKsByApp[appID] = append(st.mcpSDKsByApp[appID], pkgLabel)
	}
}

func (st *aiRadarState) recordSaaSLLMSDK(app AppSummary, name, ver, purl, eco, provider string, loaded bool) {
	st.aiAppIDs[app.ID] = true
	entry, exists := st.saasByApp[app.ID]
	if !exists {
		entry = &aiSaasAcc{
			workload: AISaaSLLMWorkload{
				AppID: app.ID, AppName: app.Name, Environment: app.Environment, Team: app.Team,
				Criticality: app.Criticality, Exposure: firstNonEmpty(st.expByApp[app.ID], "local-only"),
				Providers: []string{}, SDKs: []AISDKRef{}, IsShadow: app.HasShadow || isUnownedApp(app),
			},
			providers: map[string]bool{},
			seenSDK:   map[string]bool{},
		}
		st.saasByApp[app.ID] = entry
	}
	entry.providers[provider] = true
	sdkKey := strings.ToLower(name) + "|" + ver + "|" + eco
	if !entry.seenSDK[sdkKey] {
		entry.seenSDK[sdkKey] = true
		entry.workload.SDKs = append(entry.workload.SDKs, AISDKRef{
			Name: name, Version: ver, Ecosystem: eco, Provider: provider, PURL: purl, LoadedInMemory: loaded,
		})
	}
}

func (st *aiRadarState) mergeMCPSDKs() {
	for appID, pkgs := range st.mcpSDKsByApp {
		sort.Strings(pkgs)
		matchedLive := false
		for _, srv := range st.mcpByAppHost {
			if srv.AppID == appID {
				srv.DetectionSource = "both"
				srv.SDKPackages = pkgs
				matchedLive = true
			}
		}
		if matchedLive {
			continue
		}
		app := st.appByID[appID]
		exp := firstNonEmpty(st.expByApp[appID], "local-only")
		status := "HARDENED"
		var issues []string
		if exp == "internet-exposed" {
			status = "HIGH"
			issues = append(issues, "Application ships MCP SDK on internet-exposed workload")
		}
		st.mcpByAppHost[appID+"|sbom"] = &AIMCPServerView{
			AppID: app.ID, AppName: app.Name, Environment: app.Environment, Team: app.Team,
			DetectionSource: "sbom_sdk", Exposure: exp, SDKPackages: pkgs, HardeningStatus: status, Issues: issues,
		}
	}
}

func (s *Store) mergeAIPostureFindings(ctx context.Context, st *aiRadarState) {
	posture, perr := s.GetPostureSummary(ctx, "", "")
	if perr != nil || posture == nil {
		return
	}
	for _, f := range posture.Findings {
		if !st.allowedAppIDs[f.AppID] || (f.CheckID != "mcp-server-exposed" && f.CheckID != "ai-agent-root") {
			continue
		}
		st.aiAppIDs[f.AppID] = true
		key := f.AppID + "|" + f.HostID
		if srv, ok := st.mcpByAppHost[key]; ok {
			if !containsStr(srv.Issues, f.Title) {
				srv.Issues = append(srv.Issues, f.Title)
			}
			if strings.EqualFold(f.Severity, "CRITICAL") {
				srv.HardeningStatus = "CRITICAL"
			} else if srv.HardeningStatus == "HARDENED" {
				srv.HardeningStatus = "HIGH"
			}
		} else if f.CheckID == "mcp-server-exposed" {
			st.mcpLiveAppIDs[f.AppID] = true
			sev := "HIGH"
			if strings.EqualFold(f.Severity, "CRITICAL") {
				sev = "CRITICAL"
			}
			st.mcpByAppHost[key] = &AIMCPServerView{
				AppID: f.AppID, AppName: f.AppName, Environment: f.Environment, Team: f.Team,
				HostID: f.HostID, Hostname: f.Hostname, DetectionSource: "live_process",
				ProcessName: f.ProcessName, Framework: "MCP Server",
				Exposure:        firstNonEmpty(st.expByApp[f.AppID], "network-exposed"),
				HardeningStatus: sev, Issues: []string{f.Title},
			}
		}
	}
}

func (s *Store) scanAIEgressEdges(ctx context.Context, tenantID string, st *aiRadarState) {
	rows, qerr := s.query(ctx, `
		SELECT e.source_app_id, e.source_host_id, COALESCE(h.hostname, ''),
		       e.target_ip, e.target_host, e.target_port, e.protocol
		FROM service_edges e
		LEFT JOIN hosts h ON e.source_host_id = h.id AND h.tenant_id = e.tenant_id
		WHERE e.tenant_id = ?
		ORDER BY e.source_app_id ASC, e.target_host ASC, e.target_port ASC
	`, tenantID)
	if qerr != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
		var srcApp, srcHost, srcHostname, tgtIP, tgtHost, proto string
		var port int
		if rows.Scan(&srcApp, &srcHost, &srcHostname, &tgtIP, &tgtHost, &port, &proto) != nil || !st.allowedAppIDs[srcApp] {
			continue
		}
		if srcHostname == "" {
			srcHostname = st.hostNameByID[srcHost]
		}
		st.recordAIDatastoreEdge(srcApp, tgtIP, tgtHost, port, proto)
		st.recordExternalLLMEgress(srcApp, srcHost, srcHostname, tgtIP, tgtHost, port, proto)
	}
}

func (st *aiRadarState) recordAIDatastoreEdge(srcApp, tgtIP, tgtHost string, port int, proto string) {
	if !isAIDatastoreEdge(proto, port, tgtHost) {
		return
	}
	dsProto := strings.ToUpper(firstNonEmpty(proto, inferDatastoreProtoFromPort(port)))
	dsHost := firstNonEmpty(tgtHost, tgtIP)
	dsLabel := fmt.Sprintf("%s :%d", dsProto, port)
	if dsHost != "" {
		dsLabel = fmt.Sprintf("%s (%s:%d)", dsProto, dsHost, port)
	}
	dk := srcApp + "|" + dsLabel
	if !st.datastoreSeen[dk] {
		st.datastoreSeen[dk] = true
		st.datastoresByApp[srcApp] = append(st.datastoresByApp[srcApp], dsLabel)
	}
}

func (st *aiRadarState) recordExternalLLMEgress(srcApp, srcHost, srcHostname, tgtIP, tgtHost string, port int, proto string) {
	provider, ok := matchExternalAIHost(tgtHost)
	if !ok {
		return
	}
	app := st.appByID[srcApp]
	st.aiAppIDs[srcApp] = true
	ek := fmt.Sprintf("%s|%s|%s|%d", srcApp, srcHost, strings.ToLower(tgtHost), port)
	if !st.egressSeen[ek] {
		st.egressSeen[ek] = true
		st.report.ExternalLLMEgress = append(st.report.ExternalLLMEgress, AIExternalEgressView{
			SourceAppID: srcApp, SourceAppName: app.Name, Environment: app.Environment, Team: app.Team,
			SourceHostID: srcHost, SourceHostname: srcHostname, Provider: provider,
			TargetHost: tgtHost, TargetIP: tgtIP, TargetPort: port, Protocol: firstNonEmpty(proto, "https"),
		})
	}
	if st.egressProvidersByApp[srcApp] == nil {
		st.egressProvidersByApp[srcApp] = map[string]bool{}
	}
	st.egressProvidersByApp[srcApp][provider] = true
	if !containsStr(st.egressHostsByApp[srcApp], tgtHost) {
		st.egressHostsByApp[srcApp] = append(st.egressHostsByApp[srcApp], tgtHost)
	}
}

func (st *aiRadarState) finalizeSaaSWorkloads() {
	for appID, accItem := range st.saasByApp {
		if provs, ok := st.egressProvidersByApp[appID]; ok {
			accItem.workload.HasExternalEgress = true
			for p := range provs {
				accItem.providers[p] = true
			}
		}
		if ds := st.datastoresByApp[appID]; len(ds) > 0 {
			sort.Strings(ds)
			accItem.workload.ConnectedDatastores = ds
		}
		provs := sortedMapKeys(accItem.providers)
		accItem.workload.Providers = provs
		accItem.workload.PrimaryProvider = pickPrimaryProvider(provs)
		if accItem.workload.IsShadow {
			st.report.Summary.ShadowAIFindings++
		}
		st.report.SaaSLLMWorkloads = append(st.report.SaaSLLMWorkloads, accItem.workload)
	}
	sort.Slice(st.report.SaaSLLMWorkloads, func(i, j int) bool {
		if st.report.SaaSLLMWorkloads[i].HasExternalEgress != st.report.SaaSLLMWorkloads[j].HasExternalEgress {
			return st.report.SaaSLLMWorkloads[i].HasExternalEgress
		}
		return st.report.SaaSLLMWorkloads[i].AppName < st.report.SaaSLLMWorkloads[j].AppName
	})
}

func (st *aiRadarState) finalizeMCPServers() {
	for _, srv := range st.mcpByAppHost {
		if srv.DetectionSource == "live_process" || srv.DetectionSource == "both" {
			st.report.Summary.LiveMCPServers++
			if srv.Exposure == "internet-exposed" || srv.Exposure == "network-exposed" || srv.HardeningStatus == "CRITICAL" {
				st.report.Summary.ExposedMCPServers++
			}
		}
		st.report.MCPServers = append(st.report.MCPServers, *srv)
	}
	sort.Slice(st.report.MCPServers, func(i, j int) bool {
		ri, rj := hardeningRank(st.report.MCPServers[i].HardeningStatus), hardeningRank(st.report.MCPServers[j].HardeningStatus)
		if ri != rj {
			return ri > rj
		}
		return st.report.MCPServers[i].AppName < st.report.MCPServers[j].AppName
	})
}

func (st *aiRadarState) correlateAIDataFlowPaths() {
	candidateApps := map[string]bool{}
	for aid := range st.saasByApp {
		candidateApps[aid] = true
	}
	for aid := range st.egressProvidersByApp {
		candidateApps[aid] = true
	}
	for appID := range candidateApps {
		if risk, ok := st.buildAIDataFlowRisk(appID); ok {
			st.report.AIDataFlowPaths = append(st.report.AIDataFlowPaths, risk)
		}
	}
	sort.Slice(st.report.AIDataFlowPaths, func(i, j int) bool {
		if st.report.AIDataFlowPaths[i].Severity != st.report.AIDataFlowPaths[j].Severity {
			return st.report.AIDataFlowPaths[i].Severity < st.report.AIDataFlowPaths[j].Severity
		}
		return st.report.AIDataFlowPaths[i].AppName < st.report.AIDataFlowPaths[j].AppName
	})
	for i := range st.report.AIDataFlowPaths {
		st.report.AIDataFlowPaths[i].ID = fmt.Sprintf("ai-flow-%d", i+1)
	}
}

func (st *aiRadarState) buildAIDataFlowRisk(appID string) (AIDataFlowRisk, bool) {
	ds := st.datastoresByApp[appID]
	if len(ds) == 0 {
		return AIDataFlowRisk{}, false
	}
	provSet := map[string]bool{}
	hasExternalSDK := false
	if w, ok := st.saasByApp[appID]; ok {
		for p := range w.providers {
			if p != "HuggingFace / Local ML" {
				hasExternalSDK = true
			}
			provSet[p] = true
		}
	}
	hasEgress := len(st.egressProvidersByApp[appID]) > 0
	for p := range st.egressProvidersByApp[appID] {
		provSet[p] = true
	}
	if !hasExternalSDK && !hasEgress {
		return AIDataFlowRisk{}, false
	}

	app := st.appByID[appID]
	provs := sortedMapKeys(provSet)
	egressHosts := append([]string{}, st.egressHostsByApp[appID]...)
	sort.Strings(egressHosts)
	dsSorted := append([]string{}, ds...)
	sort.Strings(dsSorted)

	sev, reason := classifyAIDataFlowSeverity(app, dsSorted, provs, egressHosts, hasEgress)
	dstLabel := strings.Join(provs, "/")
	if len(egressHosts) > 0 {
		dstLabel = fmt.Sprintf("%s (%s)", dstLabel, egressHosts[0])
	}
	return AIDataFlowRisk{
		Severity: sev, AppID: app.ID, AppName: app.Name, Environment: app.Environment,
		Team: app.Team, Criticality: app.Criticality, Datastores: dsSorted, AIProviders: provs,
		EgressHosts: egressHosts, PathSummary: fmt.Sprintf("%s → %s → %s", dsSorted[0], app.Name, dstLabel), Reason: reason,
	}, true
}

func classifyAIDataFlowSeverity(app AppSummary, dsSorted, provs, egressHosts []string, hasEgress bool) (string, string) {
	if hasEgress && (strings.EqualFold(app.Criticality, "tier-1") || strings.EqualFold(app.Environment, "prod")) {
		return "CRITICAL", fmt.Sprintf("Production/Tier-1 app reads from %s and maintains live outbound egress to external AI API (%s)", dsSorted[0], strings.Join(egressHosts, ", "))
	}
	if strings.EqualFold(app.Criticality, "tier-1") {
		return "CRITICAL", fmt.Sprintf("Tier-1 application connects to datastore %s with external LLM integration (%s) — potential sensitive-data exfiltration path", dsSorted[0], strings.Join(provs, ", "))
	}
	return "HIGH", fmt.Sprintf("Application connects to %d datastore(s) while shipping external SaaS LLM SDKs (%s)", len(dsSorted), strings.Join(provs, ", "))
}

func (st *aiRadarState) finalizeSummary() {
	sort.Slice(st.report.LocalModels, func(i, j int) bool {
		ri, rj := hardeningRank(st.report.LocalModels[i].RiskLevel), hardeningRank(st.report.LocalModels[j].RiskLevel)
		if ri != rj {
			return ri > rj
		}
		if st.report.LocalModels[i].AppName != st.report.LocalModels[j].AppName {
			return st.report.LocalModels[i].AppName < st.report.LocalModels[j].AppName
		}
		return st.report.LocalModels[i].ModelName < st.report.LocalModels[j].ModelName
	})
	servingNowCount := 0
	for _, m := range st.report.LocalModels {
		if m.ServingNow {
			servingNowCount++
		}
	}
	st.report.Summary.ServingNowModels = servingNowCount
	st.report.Summary.TotalAIApps = len(st.aiAppIDs)
	st.report.Summary.SaaSLLMSDKApps = len(st.report.SaaSLLMWorkloads)
	st.report.Summary.AIDataFlowRisks = len(st.report.AIDataFlowPaths)
}

func sortedMapKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func pickPrimaryProvider(provs []string) string {
	switch len(provs) {
	case 0:
		return "Unknown"
	case 1:
		return provs[0]
	default:
		return "Multi-Provider"
	}
}

func isLocalAIRuntime(rtLower string) bool {
	switch rtLower {
	case "ollama", "vllm", "triton", "tgi", "llama-cpp", "llama.cpp", "llamacpp", "litellm", "localai", "lmstudio", "sglang", "mlflow", "ray", "bentoml":
		return true
	default:
		return false
	}
}

func isVectorDBRuntime(rtLower string) bool {
	switch rtLower {
	case "qdrant", "milvus", "weaviate", "chromadb", "pgvector":
		return true
	default:
		return false
	}
}

func isServerMCPProcess(p ProcessView) bool {
	if strings.EqualFold(strings.TrimSpace(p.Runtime), "mcp-server") {
		return true
	}
	if strings.Contains(strings.ToLower(p.Framework), "mcp") {
		return true
	}
	haystack := strings.ToLower(filepath.Base(p.Exe) + " " + p.Name + " " + p.Cmdline + " " + p.Entrypoint)
	for _, marker := range []string{
		"fastmcp",
		"@modelcontextprotocol/",
		"modelcontextprotocol",
		"mcp-server",
		"mcp_server",
		"--mcp-stdio",
		"--mcp-sse",
		"--mcp-http",
		"mcp-go",
	} {
		if strings.Contains(haystack, marker) {
			return true
		}
	}
	return false
}

func matchMCPSDK(name, purl string) bool {
	lowName := strings.ToLower(strings.TrimSpace(name))
	lowPURL := strings.ToLower(strings.TrimSpace(purl))
	if lowName == "" {
		return false
	}
	if lowName == "mcp" || lowName == "fastmcp" || lowName == "mcp-go" ||
		strings.HasPrefix(lowName, "@modelcontextprotocol/") ||
		strings.Contains(lowName, "modelcontextprotocol") ||
		strings.Contains(lowName, "mark3labs/mcp-go") {
		return true
	}
	if strings.Contains(lowPURL, "%40modelcontextprotocol/") ||
		strings.Contains(lowPURL, "@modelcontextprotocol/") ||
		strings.Contains(lowPURL, "/fastmcp@") ||
		strings.Contains(lowPURL, "pkg:pypi/mcp@") ||
		strings.Contains(lowPURL, "pkg:npm/mcp@") ||
		strings.Contains(lowPURL, "/mcp-go@") {
		return true
	}
	return false
}

type saasLLMSDKRule struct {
	provider     string
	exactNames   []string
	namePrefixes []string
	nameContains []string
	purlContains []string
}

var saasLLMSDKRules = []saasLLMSDKRule{
	{provider: "OpenAI", exactNames: []string{"openai", "langchain-openai", "@langchain/openai"}, namePrefixes: []string{"@openai/"}, purlContains: []string{"/openai@", "%40openai/"}},
	{provider: "Anthropic", exactNames: []string{"anthropic", "@anthropic-ai/sdk", "langchain-anthropic", "@langchain/anthropic"}, namePrefixes: []string{"@anthropic-ai/"}, purlContains: []string{"/anthropic@", "%40anthropic-ai/"}},
	{provider: "Google", exactNames: []string{"@google/genai", "google-generativeai", "google-genai", "@google-cloud/vertexai", "vertexai"}, purlContains: []string{"/google-generativeai@", "%40google/genai@"}},
	{provider: "AWS Bedrock", exactNames: []string{"@aws-sdk/client-bedrock-runtime", "@aws-sdk/client-bedrock"}, nameContains: []string{"bedrock-runtime"}, purlContains: []string{"client-bedrock-runtime"}},
	{provider: "Cohere", exactNames: []string{"cohere", "cohere-ai"}, purlContains: []string{"/cohere@"}},
	{provider: "Mistral", exactNames: []string{"mistralai", "@mistralai/mistralai"}, purlContains: []string{"/mistralai@"}},
	{provider: "Multi-Provider", exactNames: []string{"langchain", "llama-index", "llamaindex", "litellm", "crewai", "autogen", "pyautogen", "pydantic-ai", "smolagents", "dspy", "dspy-ai"}, namePrefixes: []string{"langchain-", "@langchain/", "llama-index-"}, purlContains: []string{"%40langchain/", "/langchain@", "/llama-index@", "/llamaindex@"}},
	{provider: "HuggingFace / Local ML", exactNames: []string{"transformers", "torch", "huggingface-hub", "diffusers"}},
}

func (r saasLLMSDKRule) matches(lowName, lowPURL string) bool {
	for _, n := range r.exactNames {
		if lowName == n {
			return true
		}
	}
	for _, p := range r.namePrefixes {
		if strings.HasPrefix(lowName, p) {
			return true
		}
	}
	for _, sub := range r.nameContains {
		if strings.Contains(lowName, sub) {
			return true
		}
	}
	for _, sub := range r.purlContains {
		if strings.Contains(lowPURL, sub) {
			return true
		}
	}
	return false
}

func matchSaaSLLMSDK(name, purl string) (string, bool) {
	lowName := strings.ToLower(strings.TrimSpace(name))
	lowPURL := strings.ToLower(strings.TrimSpace(purl))
	if lowName == "" {
		return "", false
	}
	for _, rule := range saasLLMSDKRules {
		if rule.matches(lowName, lowPURL) {
			return rule.provider, true
		}
	}
	return "", false
}

func matchExternalAIHost(host string) (string, bool) {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return "", false
	}
	switch {
	case h == "api.openai.com" || strings.HasSuffix(h, ".api.openai.com"):
		return "OpenAI", true
	case strings.HasSuffix(h, ".openai.azure.com"):
		return "Azure OpenAI", true
	case h == "api.anthropic.com" || strings.HasSuffix(h, ".anthropic.com"):
		return "Anthropic", true
	case h == "generativelanguage.googleapis.com" || strings.Contains(h, "aiplatform.googleapis.com"):
		return "Google", true
	case strings.Contains(h, "bedrock-runtime"):
		return "AWS Bedrock", true
	case h == "openrouter.ai" || strings.HasSuffix(h, ".openrouter.ai"):
		return "OpenRouter", true
	case h == "api.cohere.ai" || h == "api.cohere.com":
		return "Cohere", true
	case h == "api.mistral.ai":
		return "Mistral", true
	case h == "api-inference.huggingface.co" || h == "router.huggingface.co":
		return "HuggingFace", true
	case h == "api.groq.com":
		return "Groq", true
	case h == "api.together.xyz":
		return "Together AI", true
	}
	return "", false
}

func isAIDatastoreEdge(proto string, port int, targetHost string) bool {
	if isDatastoreProto(proto) {
		return true
	}
	if inferDatastoreProtoFromPort(port) != "" {
		return true
	}
	lowHost := strings.ToLower(targetHost)
	for _, tok := range []string{"postgres", "oracle", "mssql", "mysql", "mariadb", "mongodb", "redis", "kafka", "elasticsearch", "db2"} {
		if strings.Contains(lowHost, tok) {
			return true
		}
	}
	return false
}

func inferDatastoreProtoFromPort(port int) string {
	switch port {
	case 5432:
		return "postgres"
	case 1521:
		return "oracle"
	case 1433:
		return "mssql"
	case 3306:
		return "mysql"
	case 27017:
		return "mongodb"
	case 6379:
		return "redis"
	case 9092:
		return "kafka"
	case 9200:
		return "elasticsearch"
	case 50000:
		return "db2"
	default:
		return ""
	}
}

func classifyModelArtifactFormat(name, ver, purl, srcDir string) (string, bool) {
	hay := strings.ToLower(name + " " + ver + " " + purl + " " + srcDir)
	switch {
	case strings.Contains(hay, ".safetensors") || strings.Contains(hay, "safetensors"):
		return "safetensors", false
	case strings.Contains(hay, ".gguf") || strings.Contains(hay, "gguf"):
		return "gguf", false
	case strings.Contains(hay, ".onnx") || strings.Contains(hay, "onnx"):
		return "onnx", false
	case strings.Contains(hay, ".pkl") || strings.Contains(hay, "pickle") || strings.Contains(hay, ".ckpt") || strings.Contains(hay, ".pt"):
		return "pickle", true
	default:
		return "model", false
	}
}

func isPrivilegedUser(user string) bool {
	u := strings.ToLower(strings.TrimSpace(user))
	return u == "root" || u == "0" || strings.Contains(u, `nt authority\system`)
}

func isUnownedApp(a AppSummary) bool {
	owner := strings.ToLower(strings.TrimSpace(a.Owner))
	team := strings.ToLower(strings.TrimSpace(a.Team))
	return owner == "" || owner == "unknown" || owner == "unassigned" || team == "" || team == "unassigned"
}

func hardeningRank(status string) int {
	switch strings.ToUpper(status) {
	case "CRITICAL":
		return 4
	case "HIGH":
		return 3
	case "MEDIUM":
		return 2
	case "LOW":
		return 1
	default:
		return 0
	}
}

func mergePorts(a, b []uint32) []uint32 {
	seen := map[uint32]bool{}
	out := make([]uint32, 0, len(a)+len(b))
	for _, p := range a {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, p := range b {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}
