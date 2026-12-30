package server

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

// TopologyNode represents either a monitored application or a discovered downstream datastore/external service.
type TopologyNode struct {
	ID              string   `json:"id"`
	Label           string   `json:"label"`
	Kind            string   `json:"kind"` // app, datastore, external
	Environment     string   `json:"environment,omitempty"`
	Team            string   `json:"team,omitempty"`
	BusinessUnit    string   `json:"business_unit,omitempty"`
	Criticality     string   `json:"criticality,omitempty"`
	Exposure        string   `json:"exposure,omitempty"` // internet-exposed, network-exposed, local-only
	Runtimes        []string `json:"runtimes,omitempty"`
	CriticalCVEs    int      `json:"critical_cves"`
	KEVCount        int      `json:"kev_count"`
	PostureCount    int      `json:"posture_count"`
	HasEOL          bool     `json:"has_eol"`
	RiskTier        string   `json:"risk_tier"` // critical, high, medium, clean
	OTelServiceName string   `json:"otel_service_name,omitempty"`
	RequestRateRPS  float64  `json:"request_rate_rps,omitempty"`
	ErrorRatePct    float64  `json:"error_rate_pct,omitempty"`
	P95LatencyMS    float64  `json:"p95_latency_ms,omitempty"`
	TrafficTier     string   `json:"traffic_tier,omitempty"` // high, active, idle
}

// TopologyEdge represents a live observed TCP dependency between two nodes.
type TopologyEdge struct {
	ID           string `json:"id"`
	SourceID     string `json:"source_id"`
	TargetID     string `json:"target_id"`
	Protocol     string `json:"protocol"`
	Port         int    `json:"port"`
	IsAttackPath bool   `json:"is_attack_path"`
}

// AttackPath describes an active blast-radius chain from an exposed or KEV-affected entry point to a Tier-1 service or datastore.
type AttackPath struct {
	ID                string   `json:"id"`
	Severity          string   `json:"severity"` // CRITICAL, HIGH
	EntryAppID        string   `json:"entry_app_id"`
	EntryLabel        string   `json:"entry_label"`
	TargetLabel       string   `json:"target_label"`
	NodeIDs           []string `json:"node_ids"`
	Summary           string   `json:"summary"`
	Reason            string   `json:"reason"`
	EntryRPS          float64  `json:"entry_rps,omitempty"`
	EntryErrorRatePct float64  `json:"entry_error_rate_pct,omitempty"`
	EntryTrafficTier  string   `json:"entry_traffic_tier,omitempty"`
	TrafficRankScore  float64  `json:"traffic_rank_score,omitempty"`
}

// ServiceTopologyResponse powers the interactive Live Dependency & Attack-Path Graph.
type ServiceTopologyResponse struct {
	Nodes               []TopologyNode `json:"nodes"`
	Edges               []TopologyEdge `json:"edges"`
	AttackPaths         []AttackPath   `json:"attack_paths"`
	TotalServices       int            `json:"total_services"`
	TotalEdges          int            `json:"total_edges"`
	DatastoreCount      int            `json:"datastore_count"`
	OTelCorrelatedCount int            `json:"otel_correlated_count"`
}

// GetServiceTopology builds the live service-to-service & datastore dependency graph plus blast-radius attack paths.
func (s *Store) GetServiceTopology(ctx context.Context) (*ServiceTopologyResponse, error) {
	if s.RollupsEnabled {
		return s.getServiceTopologyFromRollup(ctx)
	}
	return s.getServiceTopologyDirect(ctx)
}

func (s *Store) getServiceTopologyDirect(ctx context.Context) (*ServiceTopologyResponse, error) {
	apps, err := s.listAppsDirect(ctx, "", "", "")
	if err != nil {
		return nil, err
	}
	topo, _, err := s.getServiceTopologyDirectWithApps(ctx, apps)
	return topo, err
}

func (s *Store) getServiceTopologyDirectWithApps(ctx context.Context, apps []AppSummary) (*ServiceTopologyResponse, time.Time, error) {
	vulns, _ := s.ListVulnerabilities(ctx, "", "", "")
	posture, _ := s.GetPostureSummary(ctx, "", "")

	tenantID := TenantFromContext(ctx)
	ipToApp, hostToApp := s.loadHostToAppMaps(ctx, tenantID)
	nodeMap := indexTopologyNodes(apps, vulns, posture)

	otelByApp, earliestOTel := s.loadActiveOTelByApp(ctx, tenantID)
	otelCorrelated := 0
	for appID, agg := range otelByApp {
		if n, ok := nodeMap[appID]; ok {
			n.OTelServiceName = agg.serviceName
			n.RequestRateRPS = agg.rps
			n.ErrorRatePct = agg.errorRatePct
			n.P95LatencyMS = agg.p95LatencyMS
			n.TrafficTier = agg.trafficTier
			otelCorrelated++
		}
	}

	edges, adj := s.mergeObservedEdges(ctx, tenantID, apps, nodeMap, ipToApp, hostToApp)
	attackPaths, attackEdgeIDs := findAttackPathsBFS(nodeMap, adj)

	for i := range edges {
		if attackEdgeIDs[edges[i].ID] {
			edges[i].IsAttackPath = true
		}
	}

	nodes, datastores := finalizeTopologyNodes(nodeMap)
	finalizeAttackPaths(attackPaths)

	return &ServiceTopologyResponse{
		Nodes:               nodes,
		Edges:               edges,
		AttackPaths:         attackPaths,
		TotalServices:       len(apps),
		TotalEdges:          len(edges),
		DatastoreCount:      datastores,
		OTelCorrelatedCount: otelCorrelated,
	}, earliestOTel, nil
}

func (s *Store) loadHostToAppMaps(ctx context.Context, tenantID string) (map[string]string, map[string]string) {
	ipToApp := map[string]string{}
	hostToApp := map[string]string{}
	rows, err := s.query(ctx, `
		SELECT DISTINCT p.app_id, h.hostname, h.ip_addresses_json
		FROM processes p
		JOIN hosts h ON p.host_id = h.id AND h.tenant_id = p.tenant_id
		WHERE p.tenant_id = ?
	`, tenantID)
	if err != nil {
		return ipToApp, hostToApp
	}
	defer rows.Close()
	for rows.Next() {
		var aid, hname, ipsRaw string
		if rows.Scan(&aid, &hname, &ipsRaw) != nil {
			continue
		}
		if hname != "" {
			hostToApp[strings.ToLower(hname)] = aid
		}
		var ips []string
		_ = json.Unmarshal([]byte(ipsRaw), &ips)
		for _, ip := range ips {
			if ip != "" && ip != "127.0.0.1" && ip != "::1" {
				ipToApp[ip] = aid
			}
		}
	}
	return ipToApp, hostToApp
}

func indexTopologyNodes(apps []AppSummary, vulns []VulnerabilitySummary, posture *PostureSummaryResponse) map[string]*TopologyNode {
	kevByApp, expByApp := aggregateVulnRiskByApp(vulns)
	postureByApp := map[string]int{}
	if posture != nil {
		for _, f := range posture.Findings {
			postureByApp[f.AppID]++
		}
	}

	nodeMap := make(map[string]*TopologyNode, len(apps))
	for _, a := range apps {
		exp := expByApp[a.ID]
		if a.Tags != nil && strings.EqualFold(a.Tags["internet-facing"], "true") {
			exp = "internet-exposed"
		}
		if exp == "" {
			exp = "network-exposed"
		}
		crit := a.VulnCounts["CRITICAL"]
		kevs := kevByApp[a.ID]
		pc := postureByApp[a.ID]
		nodeMap[a.ID] = &TopologyNode{
			ID:           a.ID,
			Label:        a.Name,
			Kind:         "app",
			Environment:  a.Environment,
			Team:         a.Team,
			BusinessUnit: a.BusinessUnit,
			Criticality:  a.Criticality,
			Exposure:     exp,
			Runtimes:     a.Runtimes,
			CriticalCVEs: crit,
			KEVCount:     kevs,
			PostureCount: pc,
			HasEOL:       a.HasEOL,
			RiskTier:     computeTopologyRiskTier(a, kevs, crit, pc),
		}
	}
	return nodeMap
}

func aggregateVulnRiskByApp(vulns []VulnerabilitySummary) (map[string]int, map[string]string) {
	kevByApp := map[string]int{}
	expByApp := map[string]string{}
	for _, v := range vulns {
		if v.IsSuppressed {
			continue
		}
		for _, br := range v.BlastRadius {
			if (VEXStatement{Status: br.VEXStatus}).IsSuppressing() {
				continue
			}
			if v.IsKEV {
				kevByApp[br.AppID]++
			}
			if exposureTierRank(br.Exposure) > exposureTierRank(expByApp[br.AppID]) {
				expByApp[br.AppID] = br.Exposure
			}
		}
	}
	return kevByApp, expByApp
}

func computeTopologyRiskTier(a AppSummary, kevs, crit, pc int) string {
	switch {
	case kevs > 0 || crit > 0:
		return "critical"
	case a.HasEOL || pc > 0 || a.VulnCounts["HIGH"] > 0:
		return "high"
	case a.VulnCounts["MEDIUM"] > 0:
		return "medium"
	default:
		return "clean"
	}
}

func (s *Store) mergeObservedEdges(ctx context.Context, tenantID string, apps []AppSummary, nodeMap map[string]*TopologyNode, ipToApp, hostToApp map[string]string) ([]TopologyEdge, map[string][]TopologyEdge) {
	edges := []TopologyEdge{}
	seenEdge := map[string]bool{}
	adj := map[string][]TopologyEdge{}

	rows, err := s.query(ctx, `
		SELECT source_app_id, target_app_id, target_ip, target_host, target_port, protocol
		FROM service_edges
		WHERE tenant_id = ?
		ORDER BY source_app_id ASC, target_port ASC
	`, tenantID)
	if err != nil {
		return edges, adj
	}
	defer rows.Close()

	for rows.Next() {
		var srcApp, tgtApp, tgtIP, tgtHost, proto string
		var port int
		if rows.Scan(&srcApp, &tgtApp, &tgtIP, &tgtHost, &port, &proto) != nil {
			continue
		}
		if _, ok := nodeMap[srcApp]; !ok {
			continue
		}
		targetID := resolveK8sTargets(tgtApp, tgtIP, tgtHost, apps, ipToApp, hostToApp)
		if targetID == "" {
			targetID = ensureExternalTopologyNode(nodeMap, tgtHost, tgtIP, proto, port)
		}
		if targetID == srcApp {
			continue
		}
		ek := fmt.Sprintf("%s->%s:%d", srcApp, targetID, port)
		if seenEdge[ek] {
			continue
		}
		seenEdge[ek] = true
		edge := TopologyEdge{
			ID:       ek,
			SourceID: srcApp,
			TargetID: targetID,
			Protocol: firstNonEmpty(proto, "tcp"),
			Port:     port,
		}
		edges = append(edges, edge)
		adj[srcApp] = append(adj[srcApp], edge)
	}
	return edges, adj
}

func resolveK8sTargets(tgtApp, tgtIP, tgtHost string, apps []AppSummary, ipToApp, hostToApp map[string]string) string {
	if tgtApp != "" {
		return tgtApp
	}
	if tgtIP != "" {
		if id := ipToApp[tgtIP]; id != "" {
			return id
		}
	}
	if tgtHost == "" {
		return ""
	}
	lowHost := strings.ToLower(strings.TrimSpace(tgtHost))
	if id := hostToApp[lowHost]; id != "" {
		return id
	}
	svcBase := lowHost
	if idx := strings.Index(svcBase, "/"); idx >= 0 {
		svcBase = svcBase[idx+1:]
	}
	if idx := strings.Index(svcBase, "."); idx > 0 {
		svcBase = svcBase[:idx]
	}
	for _, a := range apps {
		lowApp := strings.ToLower(a.Name)
		if lowApp == lowHost || lowApp == svcBase || strings.HasPrefix(lowHost, lowApp+".") {
			return a.ID
		}
	}
	return ""
}

func ensureExternalTopologyNode(nodeMap map[string]*TopologyNode, tgtHost, tgtIP, proto string, port int) string {
	kind := "external"
	if isDatastoreProto(proto) {
		kind = "datastore"
	}
	labelHost := firstNonEmpty(tgtHost, tgtIP)
	targetID := fmt.Sprintf("%s::%s:%d", kind, proto, port)
	if labelHost != "" {
		targetID = fmt.Sprintf("%s::%s:%d", kind, labelHost, port)
	}
	if _, exists := nodeMap[targetID]; !exists {
		lbl := fmt.Sprintf("%s :%d", strings.ToUpper(proto), port)
		if labelHost != "" {
			lbl = fmt.Sprintf("%s (%s:%d)", strings.ToUpper(proto), labelHost, port)
		}
		nodeMap[targetID] = &TopologyNode{
			ID:          targetID,
			Label:       lbl,
			Kind:        kind,
			Criticality: "tier-1",
			RiskTier:    "medium",
		}
	}
	return targetID
}

type topoQueueItem struct {
	nodeID  string
	path    []string
	edgeIDs []string
}

func findAttackPathsBFS(nodeMap map[string]*TopologyNode, adj map[string][]TopologyEdge) ([]AttackPath, map[string]bool) {
	attackPaths := []AttackPath{}
	attackEdgeIDs := map[string]bool{}
	seenPath := map[string]bool{}

	startIDs := make([]string, 0, len(nodeMap))
	for id := range nodeMap {
		startIDs = append(startIDs, id)
	}
	sort.Strings(startIDs)

	for _, startID := range startIDs {
		start := nodeMap[startID]
		if !isHighRiskAttackEntry(start) {
			continue
		}
		bfsAttackPathsFromEntry(start, nodeMap, adj, seenPath, attackEdgeIDs, &attackPaths)
	}
	return attackPaths, attackEdgeIDs
}

func isHighRiskAttackEntry(n *TopologyNode) bool {
	if n == nil || n.Kind != "app" {
		return false
	}
	if n.KEVCount > 0 {
		return true
	}
	if n.Exposure == "internet-exposed" && (n.CriticalCVEs > 0 || n.HasEOL || n.PostureCount > 0) {
		return true
	}
	return n.Exposure == "network-exposed" && n.CriticalCVEs > 0
}

func bfsAttackPathsFromEntry(start *TopologyNode, nodeMap map[string]*TopologyNode, adj map[string][]TopologyEdge, seenPath, attackEdgeIDs map[string]bool, out *[]AttackPath) {
	queue := []topoQueueItem{{nodeID: start.ID, path: []string{start.ID}}}
	for len(queue) > 0 {
		curr := queue[0]
		queue = queue[1:]
		if len(curr.path) > 4 {
			continue
		}
		for _, e := range adj[curr.nodeID] {
			if containsStr(curr.path, e.TargetID) {
				continue
			}
			tgt := nodeMap[e.TargetID]
			if tgt == nil {
				continue
			}
			nextPath := append(append([]string{}, curr.path...), e.TargetID)
			nextEdges := append(append([]string{}, curr.edgeIDs...), e.ID)
			recordAttackPathIfSensitive(start, tgt, nextPath, nextEdges, nodeMap, seenPath, attackEdgeIDs, out)
			queue = append(queue, topoQueueItem{nodeID: e.TargetID, path: nextPath, edgeIDs: nextEdges})
		}
	}
}

func recordAttackPathIfSensitive(start, tgt *TopologyNode, nextPath, nextEdges []string, nodeMap map[string]*TopologyNode, seenPath, attackEdgeIDs map[string]bool, out *[]AttackPath) {
	if tgt.Kind != "datastore" && tgt.Criticality != "tier-1" {
		return
	}
	sig := strings.Join(nextPath, "->")
	if seenPath[sig] {
		return
	}
	seenPath[sig] = true
	for _, eid := range nextEdges {
		attackEdgeIDs[eid] = true
	}
	sev := "HIGH"
	reason := "Internet-exposed / EOL workload with live outbound path to Tier-1 / datastore"
	if start.KEVCount > 0 {
		sev = "CRITICAL"
		reason = fmt.Sprintf("Actively exploited CISA KEV (%d) on entry workload with live path to %s", start.KEVCount, tgt.Label)
	}
	if start.RequestRateRPS > 0 {
		reason = fmt.Sprintf("%s (live OTel: %.1f req/s, %.1f%% err)", reason, start.RequestRateRPS, start.ErrorRatePct)
	}
	rankScore := computeAttackPathTrafficScore(start)
	labels := make([]string, 0, len(nextPath))
	for _, nid := range nextPath {
		if n := nodeMap[nid]; n != nil {
			labels = append(labels, n.Label)
		}
	}
	*out = append(*out, AttackPath{
		ID:                fmt.Sprintf("ap-%d", len(*out)+1),
		Severity:          sev,
		EntryAppID:        start.ID,
		EntryLabel:        start.Label,
		TargetLabel:       tgt.Label,
		NodeIDs:           nextPath,
		Summary:           strings.Join(labels, " → "),
		Reason:            reason,
		EntryRPS:          start.RequestRateRPS,
		EntryErrorRatePct: start.ErrorRatePct,
		EntryTrafficTier:  start.TrafficTier,
		TrafficRankScore:  rankScore,
	})
}

func computeAttackPathTrafficScore(start *TopologyNode) float64 {
	if start == nil {
		return 0
	}
	score := 0.0
	switch start.Exposure {
	case "internet-exposed":
		score += 50.0
	case "network-exposed":
		score += 20.0
	}
	score += float64(start.KEVCount) * 40.0
	score += float64(start.CriticalCVEs) * 10.0
	if start.RequestRateRPS > 0 {
		score += math.Log10(1.0+start.RequestRateRPS)*25.0 + start.ErrorRatePct*2.0
	}
	return math.Round(score*100) / 100
}

func finalizeTopologyNodes(nodeMap map[string]*TopologyNode) ([]TopologyNode, int) {
	nodes := make([]TopologyNode, 0, len(nodeMap))
	datastores := 0
	for _, n := range nodeMap {
		if n.Kind == "datastore" {
			datastores++
		}
		nodes = append(nodes, *n)
	}
	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].Kind != nodes[j].Kind {
			return nodes[i].Kind < nodes[j].Kind
		}
		return nodes[i].Label < nodes[j].Label
	})
	return nodes, datastores
}

func finalizeAttackPaths(attackPaths []AttackPath) {
	sort.Slice(attackPaths, func(i, j int) bool {
		if attackPaths[i].Severity != attackPaths[j].Severity {
			return attackPaths[i].Severity < attackPaths[j].Severity // CRITICAL before HIGH
		}
		if attackPaths[i].TrafficRankScore != attackPaths[j].TrafficRankScore {
			return attackPaths[i].TrafficRankScore > attackPaths[j].TrafficRankScore
		}
		if attackPaths[i].Summary != attackPaths[j].Summary {
			return attackPaths[i].Summary < attackPaths[j].Summary
		}
		return attackPaths[i].ID < attackPaths[j].ID
	})
	for i := range attackPaths {
		attackPaths[i].ID = fmt.Sprintf("ap-%d", i+1)
	}
}

func isDatastoreProto(proto string) bool {
	switch strings.ToLower(proto) {
	case "postgres", "oracle", "mssql", "mysql", "redis", "mongodb", "kafka", "rabbitmq", "activemq", "db2", "ibm-mq", "elasticsearch", "memcached":
		return true
	default:
		return false
	}
}
