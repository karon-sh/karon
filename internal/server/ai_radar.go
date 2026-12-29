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

func (s *Store) getAIRadarWithData(ctx context.Context, acc AccessContext, preApps []AppSummary, preProcs []ProcessView, preHosts []HostSummary) (*AIRadarReport, error) {
	now := time.Now().UTC()
	report := &AIRadarReport{
		GeneratedAt:       now.Format(time.RFC3339),
		LocalModels:       []AILocalModelView{},
		SaaSLLMWorkloads:  []AISaaSLLMWorkload{},
		MCPServers:        []AIMCPServerView{},
		ExternalLLMEgress: []AIExternalEgressView{},
		AIDataFlowPaths:   []AIDataFlowRisk{},
	}

	apps := preApps
	if apps == nil {
		var err error
		apps, err = s.ListApps(ctx, "", "", "")
		if err != nil {
			return nil, err
		}
	}
	appByID := make(map[string]AppSummary, len(apps))
	allowedAppIDs := make(map[string]bool, len(apps))
	for _, a := range apps {
		if acc.CanAccessTeam(a.Team) {
			appByID[a.ID] = a
			allowedAppIDs[a.ID] = true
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
	hostNameByID := map[string]string{}
	hostPlatformByID := map[string]string{}
	for _, h := range preHosts {
		hostNameByID[h.ID] = h.Hostname
		hostPlatformByID[h.ID] = h.Platform
	}
	expByApp := map[string]string{}
	for _, a := range appByID {
		if a.Tags != nil && strings.EqualFold(a.Tags["internet-facing"], "true") {
			expByApp[a.ID] = "internet-exposed"
		}
	}

	aiAppIDs := map[string]bool{}
	mcpByAppHost := map[string]*AIMCPServerView{}
	mcpLiveAppIDs := map[string]bool{}

	// 1. Scan live processes for local AI inference servers, vector DBs, and live MCP servers
	for _, p := range procs {
		if !allowedAppIDs[p.AppID] {
			continue
		}
		if p.HostID != "" && p.Hostname != "" {
			hostNameByID[p.HostID] = p.Hostname
		}
		normExp := normalizeReachabilityLabel(p.Exposure)
		if exposureTierRank(normExp) > exposureTierRank(expByApp[p.AppID]) {
			expByApp[p.AppID] = normExp
		}

		rtLower := strings.ToLower(strings.TrimSpace(p.Runtime))
		isInf := isLocalAIRuntime(rtLower)
		isVec := isVectorDBRuntime(rtLower)
		if isInf || isVec {
			aiAppIDs[p.AppID] = true
			kind := "inference_server"
			if isVec {
				kind = "vector_db"
			} else {
				report.Summary.LocalInferenceServers++
			}
			risk := "LOW"
			if normExp == "internet-exposed" {
				risk = "CRITICAL"
			} else if normExp == "network-exposed" || isPrivilegedUser(p.User) {
				risk = "HIGH"
			} else if p.IsUnmapped {
				risk = "MEDIUM"
			}
			if p.IsUnmapped || isUnownedApp(appByID[p.AppID]) {
				report.Summary.ShadowAIFindings++
			}
			report.LocalModels = append(report.LocalModels, AILocalModelView{
				Kind:           kind,
				AppID:          p.AppID,
				AppName:        p.AppName,
				Environment:    p.Environment,
				Team:           p.Team,
				HostID:         p.HostID,
				Hostname:       p.Hostname,
				Platform:       p.Platform,
				Runtime:        p.Runtime,
				RuntimeVersion: p.RuntimeVersion,
				Framework:      p.Framework,
				ModelName:      p.Entrypoint,
				Exposure:       normExp,
				User:           p.User,
				ListeningPorts: p.ListeningPorts,
				RiskLevel:      risk,
				Detail:         firstNonEmpty(p.RuntimeDetail, p.Framework, p.Runtime),
			})
		}

		if isServerMCPProcess(p) {
			aiAppIDs[p.AppID] = true
			mcpLiveAppIDs[p.AppID] = true
			key := p.AppID + "|" + p.HostID
			if existing, ok := mcpByAppHost[key]; ok {
				if exposureTierRank(normExp) > exposureTierRank(existing.Exposure) {
					existing.Exposure = normExp
				}
				existing.ListeningPorts = mergePorts(existing.ListeningPorts, p.ListeningPorts)
			} else {
				var issues []string
				status := "HARDENED"
				if normExp == "internet-exposed" {
					status = "CRITICAL"
					issues = append(issues, "MCP server exposed on internet-facing interface")
				} else if normExp == "network-exposed" {
					status = "HIGH"
					issues = append(issues, "MCP server listening on non-loopback network interface")
				}
				if isPrivilegedUser(p.User) {
					if status == "HARDENED" {
						status = "HIGH"
					}
					issues = append(issues, fmt.Sprintf("MCP server running as privileged user %q", p.User))
				}
				if p.IsUnmapped {
					issues = append(issues, "Unmapped shadow MCP process")
					report.Summary.ShadowAIFindings++
				}
				mcpByAppHost[key] = &AIMCPServerView{
					AppID:           p.AppID,
					AppName:         p.AppName,
					Environment:     p.Environment,
					Team:            p.Team,
					HostID:          p.HostID,
					Hostname:        p.Hostname,
					DetectionSource: "live_process",
					ProcessName:     p.Name,
					Runtime:         p.Runtime,
					Framework:       firstNonEmpty(p.Framework, "MCP Server"),
					User:            p.User,
					Exposure:        normExp,
					ListeningPorts:  append([]uint32{}, p.ListeningPorts...),
					HardeningStatus: status,
					Issues:          issues,
				}
			}
		}
	}

	// 2. Scan SBOM components for ML-BOM models, SaaS LLM/Agent SDKs, and MCP SDKs
	tenantID := TenantFromContext(ctx)
	type saasAcc struct {
		workload  AISaaSLLMWorkload
		providers map[string]bool
		seenSDK   map[string]bool
	}
	saasByApp := map[string]*saasAcc{}
	mcpSDKsByApp := map[string][]string{}
	mcpSDKSeen := map[string]bool{}
	seenMLModel := map[string]bool{}

	if len(hostNameByID) == 0 {
		if hRows, herr := s.query(ctx, `SELECT id, hostname, platform FROM hosts WHERE tenant_id = ?`, tenantID); herr == nil {
			for hRows.Next() {
				var hid, hname, hplat string
				if hRows.Scan(&hid, &hname, &hplat) == nil {
					hostNameByID[hid] = hname
					hostPlatformByID[hid] = hplat
				}
			}
			hRows.Close()
		}
	}

	var matchedAINames []string
	if nRows, nerr := s.query(ctx, `SELECT DISTINCT name FROM components WHERE tenant_id = ?`, tenantID); nerr == nil {
		for nRows.Next() {
			var cname string
			if nRows.Scan(&cname) == nil {
				if matchMCPSDK(cname, "") {
					matchedAINames = append(matchedAINames, cname)
				} else if _, ok := matchSaaSLLMSDK(cname, ""); ok {
					matchedAINames = append(matchedAINames, cname)
				}
			}
		}
		nRows.Close()
	}

	compWhere := `WHERE tenant_id = ? AND LOWER(type) = 'machine-learning-model'`
	compArgs := []any{tenantID}
	if len(matchedAINames) > 0 {
		placeholders := strings.TrimRight(strings.Repeat("?,", len(matchedAINames)), ",")
		compWhere = `WHERE tenant_id = ? AND (LOWER(type) = 'machine-learning-model' OR name IN (` + placeholders + `))`
		for _, nm := range matchedAINames {
			compArgs = append(compArgs, nm)
		}
	}

	if rows, qerr := s.query(ctx, `
		SELECT app_id, host_id, type, name, version, purl, ecosystem, source_dir, loaded_in_memory
		FROM components
		`+compWhere+`
	`, compArgs...); qerr == nil {
		defer rows.Close()
		for rows.Next() {
			var (
				appID, hostID                         string
				compType, name, ver, purl, eco, srcDir string
				loadedInt                             int
			)
			if rows.Scan(&appID, &hostID, &compType, &name, &ver, &purl, &eco, &srcDir, &loadedInt) != nil {
				continue
			}
			app, ok := appByID[appID]
			if !ok {
				continue
			}
			appName, env, team := app.Name, app.Environment, app.Team
			hostname := hostNameByID[hostID]
			platform := hostPlatformByID[hostID]
			loaded := loadedInt != 0

			// 2a. ML-BOM machine-learning-model components
			if strings.EqualFold(compType, "machine-learning-model") {
				aiAppIDs[appID] = true
				mk := appID + "|" + hostID + "|" + name + "|" + ver
				if !seenMLModel[mk] {
					seenMLModel[mk] = true
					report.Summary.MLBOMModels++
					fmtLabel, unsafe := classifyModelArtifactFormat(name, ver, purl, srcDir)
					risk := "LOW"
					detail := "ML-BOM model artifact"
					if unsafe {
						risk = "HIGH"
						detail = fmt.Sprintf("Unsafe pickle-based model format (%s) allows arbitrary code execution on load", fmtLabel)
					}
					report.LocalModels = append(report.LocalModels, AILocalModelView{
						Kind:         "ml_bom_model",
						AppID:        appID,
						AppName:      appName,
						Environment:  env,
						Team:         team,
						HostID:       hostID,
						Hostname:     hostname,
						Platform:     platform,
						ModelName:    name,
						ModelFormat:  fmtLabel,
						Exposure:     firstNonEmpty(expByApp[appID], "local-only"),
						UnsafeFormat: unsafe,
						RiskLevel:    risk,
						Detail:       detail,
					})
				}
				continue
			}

			// 2b. MCP SDKs
			if matchMCPSDK(name, purl) {
				aiAppIDs[appID] = true
				pkgLabel := name
				if ver != "" {
					pkgLabel = name + "@" + ver
				}
				sk := appID + "|" + strings.ToLower(pkgLabel)
				if !mcpSDKSeen[sk] {
					mcpSDKSeen[sk] = true
					mcpSDKsByApp[appID] = append(mcpSDKsByApp[appID], pkgLabel)
				}
			}

			// 2c. SaaS LLM / Agent SDKs
			if provider, ok := matchSaaSLLMSDK(name, purl); ok {
				aiAppIDs[appID] = true
				entry, exists := saasByApp[appID]
				if !exists {
					app := appByID[appID]
					entry = &saasAcc{
						workload: AISaaSLLMWorkload{
							AppID:       appID,
							AppName:     appName,
							Environment: env,
							Team:        team,
							Criticality: app.Criticality,
							Exposure:    firstNonEmpty(expByApp[appID], "local-only"),
							Providers:   []string{},
							SDKs:        []AISDKRef{},
							IsShadow:    app.HasShadow || isUnownedApp(app),
						},
						providers: map[string]bool{},
						seenSDK:   map[string]bool{},
					}
					saasByApp[appID] = entry
				}
				entry.providers[provider] = true
				sdkKey := strings.ToLower(name) + "|" + ver + "|" + eco
				if !entry.seenSDK[sdkKey] {
					entry.seenSDK[sdkKey] = true
					entry.workload.SDKs = append(entry.workload.SDKs, AISDKRef{
						Name:           name,
						Version:        ver,
						Ecosystem:      eco,
						Provider:       provider,
						PURL:           purl,
						LoadedInMemory: loaded,
					})
				}
			}
		}
	}

	// Merge MCP SDK detections with live MCP server entries (or create SBOM-detected MCP entries)
	for appID, pkgs := range mcpSDKsByApp {
		sort.Strings(pkgs)
		matchedLive := false
		for _, srv := range mcpByAppHost {
			if srv.AppID == appID {
				srv.DetectionSource = "both"
				srv.SDKPackages = pkgs
				matchedLive = true
			}
		}
		if !matchedLive {
			app := appByID[appID]
			exp := firstNonEmpty(expByApp[appID], "local-only")
			status := "HARDENED"
			var issues []string
			if exp == "internet-exposed" {
				status = "HIGH"
				issues = append(issues, "Application ships MCP SDK on internet-exposed workload")
			}
			mcpByAppHost[appID+"|sbom"] = &AIMCPServerView{
				AppID:           app.ID,
				AppName:         app.Name,
				Environment:     app.Environment,
				Team:            app.Team,
				DetectionSource: "sbom_sdk",
				Exposure:        exp,
				SDKPackages:     pkgs,
				HardeningStatus: status,
				Issues:          issues,
			}
		}
	}

	// Also inspect security_findings for explicit mcp-server-exposed / ai-agent-root posture findings
	if posture, perr := s.GetPostureSummary(ctx, "", ""); perr == nil && posture != nil {
		for _, f := range posture.Findings {
			if !allowedAppIDs[f.AppID] {
				continue
			}
			if f.CheckID != "mcp-server-exposed" && f.CheckID != "ai-agent-root" {
				continue
			}
			aiAppIDs[f.AppID] = true
			key := f.AppID + "|" + f.HostID
			if srv, ok := mcpByAppHost[key]; ok {
				if !containsStr(srv.Issues, f.Title) {
					srv.Issues = append(srv.Issues, f.Title)
				}
				if strings.EqualFold(f.Severity, "CRITICAL") {
					srv.HardeningStatus = "CRITICAL"
				} else if srv.HardeningStatus == "HARDENED" {
					srv.HardeningStatus = "HIGH"
				}
			} else if f.CheckID == "mcp-server-exposed" {
				mcpLiveAppIDs[f.AppID] = true
				sev := "HIGH"
				if strings.EqualFold(f.Severity, "CRITICAL") {
					sev = "CRITICAL"
				}
				mcpByAppHost[key] = &AIMCPServerView{
					AppID:           f.AppID,
					AppName:         f.AppName,
					Environment:     f.Environment,
					Team:            f.Team,
					HostID:          f.HostID,
					Hostname:        f.Hostname,
					DetectionSource: "live_process",
					ProcessName:     f.ProcessName,
					Framework:       "MCP Server",
					Exposure:        firstNonEmpty(expByApp[f.AppID], "network-exposed"),
					HardeningStatus: sev,
					Issues:          []string{f.Title},
				}
			}
		}
	}

	// 3. Inspect service_edges for external LLM API egress AND datastore connections per app
	datastoresByApp := map[string][]string{}
	datastoreSeen := map[string]bool{}
	egressProvidersByApp := map[string]map[string]bool{}
	egressHostsByApp := map[string][]string{}
	egressSeen := map[string]bool{}

	if rows, qerr := s.query(ctx, `
		SELECT e.source_app_id, e.source_host_id, COALESCE(h.hostname, ''),
		       e.target_ip, e.target_host, e.target_port, e.protocol
		FROM service_edges e
		LEFT JOIN hosts h ON e.source_host_id = h.id AND h.tenant_id = e.tenant_id
		WHERE e.tenant_id = ?
		ORDER BY e.source_app_id ASC, e.target_host ASC, e.target_port ASC
	`, tenantID); qerr == nil {
		defer rows.Close()
		for rows.Next() {
			var srcApp, srcHost, srcHostname, tgtIP, tgtHost, proto string
			var port int
			if rows.Scan(&srcApp, &srcHost, &srcHostname, &tgtIP, &tgtHost, &port, &proto) != nil {
				continue
			}
			if !allowedAppIDs[srcApp] {
				continue
			}
			app := appByID[srcApp]
			if srcHostname == "" {
				srcHostname = hostNameByID[srcHost]
			}

			// 3a. Datastore edge detection
			if isAIDatastoreEdge(proto, port, tgtHost) {
				dsProto := strings.ToUpper(firstNonEmpty(proto, inferDatastoreProtoFromPort(port)))
				dsHost := firstNonEmpty(tgtHost, tgtIP)
				dsLabel := fmt.Sprintf("%s (%s:%d)", dsProto, dsHost, port)
				if dsHost == "" {
					dsLabel = fmt.Sprintf("%s :%d", dsProto, port)
				}
				dk := srcApp + "|" + dsLabel
				if !datastoreSeen[dk] {
					datastoreSeen[dk] = true
					datastoresByApp[srcApp] = append(datastoresByApp[srcApp], dsLabel)
				}
			}

			// 3b. External SaaS LLM egress detection
			if provider, ok := matchExternalAIHost(tgtHost); ok {
				aiAppIDs[srcApp] = true
				ek := fmt.Sprintf("%s|%s|%s|%d", srcApp, srcHost, strings.ToLower(tgtHost), port)
				if !egressSeen[ek] {
					egressSeen[ek] = true
					report.ExternalLLMEgress = append(report.ExternalLLMEgress, AIExternalEgressView{
						SourceAppID:    srcApp,
						SourceAppName:  app.Name,
						Environment:    app.Environment,
						Team:           app.Team,
						SourceHostID:   srcHost,
						SourceHostname: srcHostname,
						Provider:       provider,
						TargetHost:     tgtHost,
						TargetIP:       tgtIP,
						TargetPort:     port,
						Protocol:       firstNonEmpty(proto, "https"),
					})
				}
				if egressProvidersByApp[srcApp] == nil {
					egressProvidersByApp[srcApp] = map[string]bool{}
				}
				egressProvidersByApp[srcApp][provider] = true
				if !containsStr(egressHostsByApp[srcApp], tgtHost) {
					egressHostsByApp[srcApp] = append(egressHostsByApp[srcApp], tgtHost)
				}
			}
		}
	}

	// Finalize SaaS LLM workloads
	for appID, accItem := range saasByApp {
		if provs, ok := egressProvidersByApp[appID]; ok {
			accItem.workload.HasExternalEgress = true
			for p := range provs {
				accItem.providers[p] = true
			}
		}
		if ds := datastoresByApp[appID]; len(ds) > 0 {
			sort.Strings(ds)
			accItem.workload.ConnectedDatastores = ds
		}
		provs := make([]string, 0, len(accItem.providers))
		for p := range accItem.providers {
			provs = append(provs, p)
		}
		sort.Strings(provs)
		accItem.workload.Providers = provs
		if len(provs) == 1 {
			accItem.workload.PrimaryProvider = provs[0]
		} else if len(provs) > 1 {
			accItem.workload.PrimaryProvider = "Multi-Provider"
		} else {
			accItem.workload.PrimaryProvider = "Unknown"
		}
		if accItem.workload.IsShadow {
			report.Summary.ShadowAIFindings++
		}
		report.SaaSLLMWorkloads = append(report.SaaSLLMWorkloads, accItem.workload)
	}
	sort.Slice(report.SaaSLLMWorkloads, func(i, j int) bool {
		if report.SaaSLLMWorkloads[i].HasExternalEgress != report.SaaSLLMWorkloads[j].HasExternalEgress {
			return report.SaaSLLMWorkloads[i].HasExternalEgress
		}
		return report.SaaSLLMWorkloads[i].AppName < report.SaaSLLMWorkloads[j].AppName
	})

	// Finalize MCP Servers list and counts
	for _, srv := range mcpByAppHost {
		if srv.DetectionSource == "live_process" || srv.DetectionSource == "both" {
			report.Summary.LiveMCPServers++
			if srv.Exposure == "internet-exposed" || srv.Exposure == "network-exposed" || srv.HardeningStatus == "CRITICAL" {
				report.Summary.ExposedMCPServers++
			}
		}
		report.MCPServers = append(report.MCPServers, *srv)
	}
	sort.Slice(report.MCPServers, func(i, j int) bool {
		ri, rj := hardeningRank(report.MCPServers[i].HardeningStatus), hardeningRank(report.MCPServers[j].HardeningStatus)
		if ri != rj {
			return ri > rj
		}
		return report.MCPServers[i].AppName < report.MCPServers[j].AppName
	})

	// 4. Correlate AI Data Flow Paths: apps connecting to BOTH a datastore AND external SaaS LLM SDK or LLM egress
	candidateApps := map[string]bool{}
	for aid := range saasByApp {
		candidateApps[aid] = true
	}
	for aid := range egressProvidersByApp {
		candidateApps[aid] = true
	}
	for appID := range candidateApps {
		ds := datastoresByApp[appID]
		if len(ds) == 0 {
			continue
		}
		app := appByID[appID]
		provSet := map[string]bool{}
		hasExternalSDK := false
		if w, ok := saasByApp[appID]; ok {
			for p := range w.providers {
				if p != "HuggingFace / Local ML" {
					hasExternalSDK = true
				}
				provSet[p] = true
			}
		}
		hasEgress := len(egressProvidersByApp[appID]) > 0
		for p := range egressProvidersByApp[appID] {
			provSet[p] = true
		}
		if !hasExternalSDK && !hasEgress {
			continue
		}
		provs := make([]string, 0, len(provSet))
		for p := range provSet {
			provs = append(provs, p)
		}
		sort.Strings(provs)
		egressHosts := append([]string{}, egressHostsByApp[appID]...)
		sort.Strings(egressHosts)
		dsSorted := append([]string{}, ds...)
		sort.Strings(dsSorted)

		sev := "HIGH"
		reason := fmt.Sprintf("Application connects to %d datastore(s) while shipping external SaaS LLM SDKs (%s)", len(dsSorted), strings.Join(provs, ", "))
		if hasEgress && (strings.EqualFold(app.Criticality, "tier-1") || strings.EqualFold(app.Environment, "prod")) {
			sev = "CRITICAL"
			reason = fmt.Sprintf("Production/Tier-1 app reads from %s and maintains live outbound egress to external AI API (%s)", dsSorted[0], strings.Join(egressHosts, ", "))
		} else if strings.EqualFold(app.Criticality, "tier-1") {
			sev = "CRITICAL"
			reason = fmt.Sprintf("Tier-1 application connects to datastore %s with external LLM integration (%s) — potential sensitive-data exfiltration path", dsSorted[0], strings.Join(provs, ", "))
		}

		dstLabel := strings.Join(provs, "/")
		if len(egressHosts) > 0 {
			dstLabel = fmt.Sprintf("%s (%s)", dstLabel, egressHosts[0])
		}
		pathSummary := fmt.Sprintf("%s → %s → %s", dsSorted[0], app.Name, dstLabel)
		report.AIDataFlowPaths = append(report.AIDataFlowPaths, AIDataFlowRisk{
			Severity:    sev,
			AppID:       app.ID,
			AppName:     app.Name,
			Environment: app.Environment,
			Team:        app.Team,
			Criticality: app.Criticality,
			Datastores:  dsSorted,
			AIProviders: provs,
			EgressHosts: egressHosts,
			PathSummary: pathSummary,
			Reason:      reason,
		})
	}

	sort.Slice(report.AIDataFlowPaths, func(i, j int) bool {
		if report.AIDataFlowPaths[i].Severity != report.AIDataFlowPaths[j].Severity {
			return report.AIDataFlowPaths[i].Severity < report.AIDataFlowPaths[j].Severity // CRITICAL before HIGH
		}
		return report.AIDataFlowPaths[i].AppName < report.AIDataFlowPaths[j].AppName
	})
	for i := range report.AIDataFlowPaths {
		report.AIDataFlowPaths[i].ID = fmt.Sprintf("ai-flow-%d", i+1)
	}

	sort.Slice(report.LocalModels, func(i, j int) bool {
		ri, rj := hardeningRank(report.LocalModels[i].RiskLevel), hardeningRank(report.LocalModels[j].RiskLevel)
		if ri != rj {
			return ri > rj
		}
		if report.LocalModels[i].AppName != report.LocalModels[j].AppName {
			return report.LocalModels[i].AppName < report.LocalModels[j].AppName
		}
		return report.LocalModels[i].ModelName < report.LocalModels[j].ModelName
	})

	report.Summary.TotalAIApps = len(aiAppIDs)
	report.Summary.SaaSLLMSDKApps = len(report.SaaSLLMWorkloads)
	report.Summary.AIDataFlowRisks = len(report.AIDataFlowPaths)

	return report, nil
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

func matchSaaSLLMSDK(name, purl string) (string, bool) {
	lowName := strings.ToLower(strings.TrimSpace(name))
	lowPURL := strings.ToLower(strings.TrimSpace(purl))
	if lowName == "" {
		return "", false
	}

	switch {
	case lowName == "openai" || strings.HasPrefix(lowName, "@openai/") || strings.Contains(lowPURL, "/openai@") || strings.Contains(lowPURL, "%40openai/"):
		return "OpenAI", true
	case lowName == "anthropic" || lowName == "@anthropic-ai/sdk" || strings.HasPrefix(lowName, "@anthropic-ai/") ||
		strings.Contains(lowPURL, "/anthropic@") || strings.Contains(lowPURL, "%40anthropic-ai/"):
		return "Anthropic", true
	case lowName == "@google/genai" || lowName == "google-generativeai" || lowName == "google-genai" ||
		lowName == "@google-cloud/vertexai" || lowName == "vertexai" ||
		strings.Contains(lowPURL, "/google-generativeai@") || strings.Contains(lowPURL, "%40google/genai@"):
		return "Google", true
	case lowName == "@aws-sdk/client-bedrock-runtime" || lowName == "@aws-sdk/client-bedrock" ||
		strings.Contains(lowName, "bedrock-runtime") || strings.Contains(lowPURL, "client-bedrock-runtime"):
		return "AWS Bedrock", true
	case lowName == "cohere" || lowName == "cohere-ai" || strings.Contains(lowPURL, "/cohere@"):
		return "Cohere", true
	case lowName == "mistralai" || lowName == "@mistralai/mistralai" || strings.Contains(lowPURL, "/mistralai@"):
		return "Mistral", true
	case lowName == "langchain-openai" || lowName == "@langchain/openai":
		return "OpenAI", true
	case lowName == "langchain-anthropic" || lowName == "@langchain/anthropic":
		return "Anthropic", true
	case lowName == "langchain" || strings.HasPrefix(lowName, "langchain-") || strings.HasPrefix(lowName, "@langchain/") ||
		strings.Contains(lowPURL, "%40langchain/") || strings.Contains(lowPURL, "/langchain@"):
		return "Multi-Provider", true
	case lowName == "llama-index" || lowName == "llamaindex" || strings.HasPrefix(lowName, "llama-index-") ||
		strings.Contains(lowPURL, "/llama-index@") || strings.Contains(lowPURL, "/llamaindex@"):
		return "Multi-Provider", true
	case lowName == "litellm" || lowName == "crewai" || lowName == "autogen" || lowName == "pyautogen" ||
		lowName == "pydantic-ai" || lowName == "smolagents" || lowName == "dspy" || lowName == "dspy-ai":
		return "Multi-Provider", true
	case lowName == "transformers" || lowName == "torch" || lowName == "huggingface-hub" || lowName == "diffusers":
		return "HuggingFace / Local ML", true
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
