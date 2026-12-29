package server

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/karon-sh/karon/internal/version"
)

const mcpProtocolVersion = "2024-11-05"

type mcpRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type mcpResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *mcpError       `json:"error,omitempty"`
}

type mcpError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpToolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

type mcpToolCallParams struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments,omitempty"`
}

type mcpResourceDef struct {
	URI         string `json:"uri"`
	Name        string `json:"name"`
	Description string `json:"description"`
	MimeType    string `json:"mimeType"`
}

func mcpToolCatalog() []mcpToolDef {
	return []mcpToolDef{
		{
			Name:        "karon_overview",
			Description: "Get live organization-wide runtime discovery summary: apps, hosts, runtimes, EOL count, CISA KEVs, high-risk licenses, TLS cert expiry, posture findings, and hygiene score.",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "karon_search_blast_radius",
			Description: "Search live production blast radius for any CVE ID (e.g. CVE-2021-44228), library (e.g. log4j, spring-core, lodash), runtime (e.g. java, node), or application name. Returns affected apps, hosts, and a ready-to-share incident brief.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"query": map[string]any{"type": "string", "description": "CVE ID, package name, runtime name, or application substring"},
				},
				"required": []string{"query"},
			},
		},
		{
			Name:        "karon_get_app_context",
			Description: "Inspect one live production application: runtimes, versions, EOL status, served paths, Git repo provenance, active CVEs, high-risk licenses, and runtime hardening findings (strictly sanitized — no secrets or IPs).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"app_id": map[string]any{"type": "string", "description": "Application ID (e.g. warehouse-erp-legacy::prod) or application name"},
				},
				"required": []string{"app_id"},
			},
		},
		{
			Name:        "karon_get_fix_kit",
			Description: "Generate a production-grounded Mend Renovate config (renovate.json), prioritized CVE/EOL/license/posture remediation tasks, and a local Pre-Deploy CI verification command for an application.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"app_id": map[string]any{"type": "string", "description": "Application ID (e.g. warehouse-erp-legacy::prod)"},
				},
				"required": []string{"app_id"},
			},
		},
		{
			Name:        "karon_get_attack_paths",
			Description: "Query live service-to-service topology and highest-risk attack paths connecting exposed or CISA KEV workloads to Tier-1 services and datastores.",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "karon_list_policy_violations",
			Description: "Evaluate Karon Runtime Policy-as-Code rules (CISA KEV, EOL runtimes, expired TLS certs, AGPL/BSL licenses, critical posture findings) across the fleet or a single app.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"app_id":  map[string]any{"type": "string", "description": "Optional app_id filter"},
					"fail_on": map[string]any{"type": "string", "description": "Minimum severity threshold: critical, high, medium, low"},
				},
			},
		},
		{
			Name:        "karon_get_team_scorecards",
			Description: "Get engineering team hygiene scores (0-100, Grade A-F), 30-day burn-down history, and DX / Backstage metrics.",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "karon_get_cbom_summary",
			Description: "Get CycloneDX 1.6 Cryptography Bill of Materials (CBOM) summary: post-quantum readiness score (0-100), weak classical crypto count, algorithm breakdown, crypto libraries, and top priority PQC migrations.",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "karon_get_ai_radar",
			Description: "Get Shadow AI, SaaS LLM SDK, live MCP Server security posture, ML-BOM models, and Tier-1 datastore-to-external-AI exfiltration paths (sanitized — zero IPs or secrets).",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "karon_list_campaigns",
			Description: "List active and completed closed-loop remediation campaigns, elimination progress percentages, linked PRs, and stale-deploy targets (merged in Git but not yet deployed to production).",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
	}
}

func mcpResourceCatalog() []mcpResourceDef {
	return []mcpResourceDef{
		{
			URI:         "karon://overview",
			Name:        "Live Fleet Overview",
			Description: "Current runtime, EOL, CVE, license, and posture counters across the estate.",
			MimeType:    "application/json",
		},
		{
			URI:         "karon://renovate-preset.json",
			Name:        "Org-Wide Mend Renovate Preset",
			Description: "Shared Mend Renovate configuration preset prioritizing live production CISA KEVs and blocking high-risk licenses.",
			MimeType:    "application/json",
		},
		{
			URI:         "karon://scorecards",
			Name:        "Engineering Team Scorecards",
			Description: "Team hygiene grades (A-F) and 30-day remediation burn-down trend.",
			MimeType:    "application/json",
		},
	}
}

// handleMCP serves read-only Model Context Protocol (MCP) JSON-RPC 2.0 over HTTP (POST /api/v1/mcp)
// for Claude Code, GitHub Copilot / VS Code, Cursor, and enterprise AI coding agents.
func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	var req mcpRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, mcpResponse{
			JSONRPC: "2.0",
			Error:   &mcpError{Code: -32700, Message: "invalid JSON-RPC payload: " + err.Error()},
		})
		return
	}
	acc := s.accessContext(r)
	actor := s.requestActor(r)
	resp, hasResp := s.dispatchMCP(r.Context(), req, acc, actor, requestSourceIP(r))
	if !hasResp {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// RunMCPStdio executes Karon's read-only MCP server over newline-delimited JSON-RPC stdin/stdout
// (invoked via `karon-server --mcp-stdio --db=...`) for local/air-gapped Claude Code & Copilot workflows.
func RunMCPStdio(ctx context.Context, s *Server, in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 0, 64*1024), 4<<20)
	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)
	acc := AccessContext{Role: "admin", CanWriteVEX: false, RBACEnabled: false}

	for scanner.Scan() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req mcpRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			_ = enc.Encode(mcpResponse{
				JSONRPC: "2.0",
				Error:   &mcpError{Code: -32700, Message: "parse error: " + err.Error()},
			})
			continue
		}
		resp, hasResp := s.dispatchMCP(ctx, req, acc, "mcp-stdio-local", "stdio")
		if hasResp {
			if err := enc.Encode(resp); err != nil {
				return err
			}
		}
	}
	return scanner.Err()
}

func (s *Server) dispatchMCP(ctx context.Context, req mcpRequest, acc AccessContext, actor, sourceIP string) (mcpResponse, bool) {
	if req.JSONRPC == "" {
		req.JSONRPC = "2.0"
	}
	// JSON-RPC notifications (no id, e.g. notifications/initialized) do not emit a response
	if strings.HasPrefix(req.Method, "notifications/") && len(req.ID) == 0 {
		return mcpResponse{}, false
	}

	switch req.Method {
	case "initialize":
		return mcpResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": mcpProtocolVersion,
				"capabilities": map[string]any{
					"tools":     map[string]any{"listChanged": false},
					"resources": map[string]any{"subscribe": false, "listChanged": false},
				},
				"serverInfo": map[string]any{
					"name":    "karon-runtime-atlas",
					"version": version.Normalized(),
				},
				"instructions": "Read-only live production runtime, SBOM, CVE, CISA KEV, EOL, license, attack-path, and Mend Renovate intelligence from Karon.",
			},
		}, true

	case "ping":
		return mcpResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}, true

	case "tools/list":
		return mcpResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": mcpToolCatalog()},
		}, true

	case "tools/call":
		var p mcpToolCallParams
		if err := json.Unmarshal(req.Params, &p); err != nil || p.Name == "" {
			return mcpResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &mcpError{Code: -32602, Message: "invalid tools/call params"},
			}, true
		}
		text, isErr := s.executeMCPTool(ctx, p.Name, p.Arguments, acc)
		status := "ok"
		if isErr {
			status = "error"
		}
		s.audit.Record(AuditEvent{
			Action:   "mcp.tool_called",
			Actor:    actor,
			Role:     acc.Role,
			SourceIP: sourceIP,
			Target:   p.Name,
			Status:   status,
		})
		return mcpResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"content": []map[string]any{{"type": "text", "text": text}},
				"isError": isErr,
			},
		}, true

	case "resources/list":
		return mcpResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"resources": mcpResourceCatalog()},
		}, true

	case "resources/read":
		var p struct {
			URI string `json:"uri"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil || p.URI == "" {
			return mcpResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &mcpError{Code: -32602, Message: "missing resource uri"},
			}, true
		}
		text, err := s.readMCPResource(ctx, p.URI, acc)
		if err != nil {
			return mcpResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &mcpError{Code: -32002, Message: err.Error()},
			}, true
		}
		return mcpResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"contents": []map[string]any{
					{"uri": p.URI, "mimeType": "application/json", "text": text},
				},
			},
		}, true

	default:
		return mcpResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &mcpError{Code: -32601, Message: "method not found: " + req.Method},
		}, true
	}
}

type mcpToolHandler func(s *Server, ctx context.Context, args map[string]any, acc AccessContext) (string, bool)

var mcpToolDispatch = map[string]mcpToolHandler{
	"karon_overview":               (*Server).mcpToolOverview,
	"karon_search_blast_radius":    (*Server).mcpToolSearchBlastRadius,
	"karon_get_app_context":        (*Server).mcpToolGetAppContext,
	"karon_get_fix_kit":            (*Server).mcpToolGetFixKit,
	"karon_get_attack_paths":       (*Server).mcpToolGetAttackPaths,
	"karon_list_policy_violations": (*Server).mcpToolListPolicyViolations,
	"karon_get_team_scorecards":    (*Server).mcpToolGetTeamScorecards,
	"karon_get_cbom_summary":       (*Server).mcpToolGetCBOMSummary,
	"karon_get_ai_radar":           (*Server).mcpToolGetAIRadar,
	"karon_list_campaigns":         (*Server).mcpToolListCampaigns,
}

func mcpStrArg(args map[string]any, k string) string {
	if args == nil {
		return ""
	}
	if v, ok := args[k].(string); ok {
		return strings.TrimSpace(v)
	}
	return ""
}

func (s *Server) executeMCPTool(ctx context.Context, name string, args map[string]any, acc AccessContext) (string, bool) {
	fn, ok := mcpToolDispatch[name]
	if !ok {
		return "unknown MCP tool: " + name, true
	}
	return fn(s, ctx, args, acc)
}

func (s *Server) mcpToolOverview(ctx context.Context, _ map[string]any, acc AccessContext) (string, bool) {
	ov, err := s.store.GetOverviewForAccess(ctx, acc)
	if err != nil {
		return "error loading overview: " + err.Error(), true
	}
	sc, _ := s.store.GetScorecards(ctx)
	sc = FilterScorecardsForAccess(sc, acc)
	out := map[string]any{"overview": ov}
	if sc != nil {
		out["org_hygiene_score"] = sc.OrgScore
		out["org_hygiene_grade"] = sc.OrgGrade
	}
	return marshalCleanJSON(out), false
}

func (s *Server) mcpToolSearchBlastRadius(ctx context.Context, args map[string]any, acc AccessContext) (string, bool) {
	q := mcpStrArg(args, "query")
	if q == "" {
		return "query parameter is required", true
	}
	res, err := s.store.GlobalSearch(ctx, q)
	if err != nil {
		return "search failed: " + err.Error(), true
	}
	res, err = s.store.FilterSearchForAccess(ctx, res, acc)
	if err != nil {
		return "search filter failed: " + err.Error(), true
	}
	return marshalCleanJSON(res), false
}

func (s *Server) mcpToolGetAppContext(ctx context.Context, args map[string]any, acc AccessContext) (string, bool) {
	appID := mcpStrArg(args, "app_id")
	if appID == "" {
		return "app_id parameter is required", true
	}
	resolvedID, detail, err := s.resolveAppForMCP(ctx, appID, acc)
	if err != nil {
		return err.Error(), true
	}
	if !acc.CanAccessTeam(detail.App.Team) {
		return "application not found or access denied", true
	}
	// Sanitize out host IPs and raw process cmdlines before returning to AI IDE context
	runtimes := make([]map[string]any, 0, len(detail.Processes))
	for _, p := range detail.Processes {
		runtimes = append(runtimes, map[string]any{
			"runtime": p.Runtime, "version": p.RuntimeVersion, "framework": p.Framework,
			"served_dir": p.ServedDir, "eol_status": p.EOLStatus, "eol_date": p.EOLDate,
			"latest_cycle": p.LatestCycle, "git_repo": p.GitRepo, "git_commit": p.GitCommit,
			"image_ref": p.ImageRef, "is_unmapped": p.IsUnmapped, "deployment_age": p.ArtifactAgeDays,
		})
	}
	posture, _ := s.store.GetPostureSummary(ctx, "", resolvedID)
	return marshalCleanJSON(map[string]any{
		"app": detail.App, "runtimes": runtimes, "vulnerabilities": detail.Vulnerabilities, "posture_findings": posture,
	}), false
}

func (s *Server) mcpToolGetFixKit(ctx context.Context, args map[string]any, acc AccessContext) (string, bool) {
	appID := mcpStrArg(args, "app_id")
	if appID == "" {
		return "app_id parameter is required", true
	}
	resolvedID, detail, err := s.resolveAppForMCP(ctx, appID, acc)
	if err != nil {
		return err.Error(), true
	}
	if !acc.CanAccessTeam(detail.App.Team) {
		return "application not found or access denied", true
	}
	kit, err := s.store.GenerateAIFixKit(ctx, resolvedID)
	if err != nil {
		return "fix kit error: " + err.Error(), true
	}
	return marshalCleanJSON(kit), false
}

func (s *Server) mcpToolGetAttackPaths(ctx context.Context, _ map[string]any, acc AccessContext) (string, bool) {
	topo, err := s.store.GetServiceTopology(ctx)
	if err != nil {
		return "topology error: " + err.Error(), true
	}
	topo = FilterTopologyForAccess(topo, acc)
	return marshalCleanJSON(map[string]any{
		"attack_paths": topo.AttackPaths, "edge_count": len(topo.Edges), "node_count": len(topo.Nodes),
	}), false
}

func (s *Server) mcpToolListPolicyViolations(ctx context.Context, args map[string]any, acc AccessContext) (string, bool) {
	appID := mcpStrArg(args, "app_id")
	failOn := firstNonEmpty(mcpStrArg(args, "fail_on"), "high")
	rep, err := s.store.EvaluatePolicies(ctx, s.policyRules, s.policySource, appID, failOn)
	if err != nil {
		return "policy evaluation error: " + err.Error(), true
	}
	return marshalCleanJSON(FilterPoliciesForAccess(rep, acc)), false
}

func (s *Server) mcpToolGetTeamScorecards(ctx context.Context, _ map[string]any, acc AccessContext) (string, bool) {
	sc, err := s.store.GetScorecards(ctx)
	if err != nil {
		return "scorecards error: " + err.Error(), true
	}
	return marshalCleanJSON(FilterScorecardsForAccess(sc, acc)), false
}

func (s *Server) mcpToolGetCBOMSummary(ctx context.Context, _ map[string]any, acc AccessContext) (string, bool) {
	rep, err := s.store.GetCBOMReport(ctx, acc)
	if err != nil {
		return "cbom error: " + err.Error(), true
	}
	topMigrations := rep.PriorityMigrations
	if len(topMigrations) > 15 {
		topMigrations = topMigrations[:15]
	}
	return marshalCleanJSON(map[string]any{
		"spec_version": rep.SpecVersion, "generated_at": rep.GeneratedAt, "summary": rep.Summary,
		"algorithms": rep.Algorithms, "priority_migrations": topMigrations, "crypto_libraries": len(rep.CryptoLibraries),
	}), false
}

func (s *Server) mcpToolGetAIRadar(ctx context.Context, _ map[string]any, acc AccessContext) (string, bool) {
	rep, err := s.store.GetAIRadar(ctx, acc)
	if err != nil {
		return "ai radar error: " + err.Error(), true
	}
	egress := make([]map[string]any, 0, len(rep.ExternalLLMEgress))
	for _, e := range rep.ExternalLLMEgress {
		egress = append(egress, map[string]any{
			"source_app_id": e.SourceAppID, "source_app_name": e.SourceAppName,
			"environment": e.Environment, "team": e.Team, "provider": e.Provider,
			"target_host": e.TargetHost, "target_port": e.TargetPort, "protocol": e.Protocol,
		})
	}
	return marshalCleanJSON(map[string]any{
		"generated_at": rep.GeneratedAt, "summary": rep.Summary, "local_models": rep.LocalModels,
		"saas_llm_workloads": rep.SaaSLLMWorkloads, "mcp_servers": rep.MCPServers,
		"external_llm_egress": egress, "ai_data_flow_paths": rep.AIDataFlowPaths,
	}), false
}

func (s *Server) mcpToolListCampaigns(ctx context.Context, _ map[string]any, acc AccessContext) (string, bool) {
	camps, err := s.store.ListCampaigns(ctx, acc)
	if err != nil {
		return "campaigns error: " + err.Error(), true
	}
	return marshalCleanJSON(map[string]any{"total_campaigns": len(camps), "campaigns": camps}), false
}

func (s *Server) readMCPResource(ctx context.Context, uri string, acc AccessContext) (string, error) {
	switch uri {
	case "karon://overview":
		ov, err := s.store.GetOverviewForAccess(ctx, acc)
		if err != nil {
			return "", err
		}
		return marshalCleanJSON(ov), nil
	case "karon://renovate-preset.json":
		role := strings.ToLower(strings.TrimSpace(acc.Role))
		if role == "anonymous" || (role == "team_member" && len(acc.AllowedTeams) == 0) {
			return "", fmt.Errorf("access denied: insufficient permissions")
		}
		_, raw, err := s.store.GenerateOrgRenovatePreset(ctx, "", acc.AllowedTeams)
		return raw, err
	case "karon://scorecards":
		sc, err := s.store.GetScorecards(ctx)
		if err != nil {
			return "", err
		}
		sc = FilterScorecardsForAccess(sc, acc)
		return marshalCleanJSON(sc), nil
	default:
		return "", fmt.Errorf("resource not found: %s", uri)
	}
}

func (s *Server) resolveAppForMCP(ctx context.Context, query string, acc AccessContext) (string, *AppDetailResponse, error) {
	if detail, err := s.store.GetAppDetail(ctx, query); err == nil {
		if acc.CanAccessTeam(detail.App.Team) {
			return detail.App.ID, detail, nil
		}
		return "", nil, fmt.Errorf("application not found or access denied")
	}
	apps, err := s.store.ListApps(ctx, "", "", query)
	if err == nil && len(apps) > 0 {
		for _, a := range apps {
			if !acc.CanAccessTeam(a.Team) {
				continue
			}
			if detail, derr := s.store.GetAppDetail(ctx, a.ID); derr == nil {
				return detail.App.ID, detail, nil
			}
		}
	}
	return "", nil, fmt.Errorf("application %q not found", query)
}
