package server

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

type vulnRowRecord struct {
	id, aliasesRaw, sev, summary, details, refsRaw, pubAt, src, tagsRaw string
	isKEVInt, loadedInt                                                 int
	score, epssScore, epssPct                                           float64
	target                                                              VulnImpactTarget
}

type vulnGroupAcc struct {
	v       VulnerabilitySummary
	apps    map[string]bool
	hosts   map[string]bool
	seenTgt map[string]bool
}

// ListVulnerabilities joins open CVE data with live deployed components to compute full org blast radius,
// CISA KEV status, FIRST.org EPSS probability, and network/internet reachability.
func (s *Store) ListVulnerabilities(ctx context.Context, severityFilter, search, appID string) ([]VulnerabilitySummary, error) {
	tenantID := TenantFromContext(ctx)
	exposureMap := s.loadProcessExposureMap(ctx, tenantID)
	q, args := buildListVulnsQuery(tenantID, severityFilter, search, appID)

	rows, err := s.query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	byID := map[string]*vulnGroupAcc{}
	var order []string
	for rows.Next() {
		rec, err := scanVulnRowRecord(rows)
		if err != nil {
			return nil, err
		}
		rec.target.Exposure = resolveTargetExposure(exposureMap, rec.target.AppID, rec.target.HostID, rec.tagsRaw)
		s.mergeVulnRowRecord(byID, &order, rec)
	}
	_ = rows.Close()

	activeVEX, _ := s.ActiveVEXMap(ctx)
	out := make([]VulnerabilitySummary, 0, len(order))
	for _, id := range order {
		g := byID[id]
		g.v.AffectedApps = len(g.apps)
		g.v.AffectedHosts = len(g.hosts)
		applyVEXToVulnSummary(&g.v, activeVEX)
		out = append(out, g.v)
	}
	s.enrichVulnerabilitiesStaticImports(ctx, tenantID, out)
	return out, nil
}

func (s *Store) loadProcessExposureMap(ctx context.Context, tenantID string) map[string]string {
	exposureMap := map[string]string{}
	er, err := s.query(ctx, `SELECT app_id, host_id, exposure, listening_ports_json FROM processes WHERE tenant_id = ?`, tenantID)
	if err != nil {
		return exposureMap
	}
	defer er.Close()
	for er.Next() {
		var aid, hid, exp, portsRaw string
		if er.Scan(&aid, &hid, &exp, &portsRaw) != nil {
			continue
		}
		if exp == "" && portsRaw != "" && portsRaw != "[]" {
			exp = "network"
		}
		k := aid + "|" + hid
		if exposureTierRank(exp) > exposureTierRank(exposureMap[k]) {
			exposureMap[k] = exp
		}
	}
	return exposureMap
}

func buildListVulnsQuery(tenantID, severityFilter, search, appID string) (string, []any) {
	q := `
		SELECT v.id, v.aliases_json, v.severity, v.cvss_score, v.summary, v.details,
		       v.references_json, v.published_at, v.source, v.is_kev, v.epss_score, v.epss_percentile,
		       c.app_id, a.name, a.environment, a.team, a.tags_json, c.host_id, h.hostname, h.platform,
		       c.name, c.version, cv.fixed_version, c.ecosystem, c.source_dir, c.purl, c.loaded_in_memory
		FROM vulnerabilities v
		JOIN component_vulnerabilities cv ON v.id = cv.vuln_id
		JOIN components c ON c.purl = cv.purl AND c.purl != ''
		JOIN apps a ON c.app_id = a.id AND a.tenant_id = c.tenant_id
		JOIN hosts h ON c.host_id = h.id AND h.tenant_id = c.tenant_id
		WHERE c.tenant_id = ?
	`
	args := []any{tenantID}
	if severityFilter != "" {
		switch strings.ToUpper(severityFilter) {
		case "KEV":
			q += ` AND v.is_kev = 1`
		case "EXPLOITABLE":
			q += ` AND (v.is_kev = 1 OR v.epss_score >= 0.10)`
		case "LOADED":
			q += ` AND c.loaded_in_memory = 1`
		default:
			q += ` AND UPPER(v.severity) = UPPER(?)`
			args = append(args, severityFilter)
		}
	}
	if appID != "" {
		q += ` AND c.app_id = ?`
		args = append(args, appID)
	}
	if search != "" {
		q += ` AND (LOWER(v.id) LIKE ? OR LOWER(v.aliases_json) LIKE ? OR LOWER(v.summary) LIKE ? OR LOWER(c.name) LIKE ? OR LOWER(a.name) LIKE ?)`
		like := "%" + strings.ToLower(search) + "%"
		args = append(args, like, like, like, like, like)
	}
	q += ` ORDER BY v.is_kev DESC, v.epss_score DESC, CASE v.severity WHEN 'CRITICAL' THEN 1 WHEN 'HIGH' THEN 2 WHEN 'MEDIUM' THEN 3 WHEN 'LOW' THEN 4 ELSE 5 END, v.cvss_score DESC, v.id ASC`
	return q, args
}

func scanVulnRowRecord(rows *tenantRows) (vulnRowRecord, error) {
	var rec vulnRowRecord
	err := rows.Scan(
		&rec.id, &rec.aliasesRaw, &rec.sev, &rec.score, &rec.summary, &rec.details, &rec.refsRaw,
		&rec.pubAt, &rec.src, &rec.isKEVInt, &rec.epssScore, &rec.epssPct,
		&rec.target.AppID, &rec.target.AppName, &rec.target.Environment, &rec.target.Team, &rec.tagsRaw,
		&rec.target.HostID, &rec.target.Hostname, &rec.target.Platform,
		&rec.target.PackageName, &rec.target.InstalledVersion, &rec.target.FixedVersion,
		&rec.target.Ecosystem, &rec.target.SourceDir, &rec.target.PURL, &rec.loadedInt,
	)
	if err != nil {
		return rec, err
	}
	rec.target.LoadedInMemory = rec.loadedInt != 0
	return rec, nil
}

func resolveTargetExposure(exposureMap map[string]string, appID, hostID, tagsRaw string) string {
	exp := exposureMap[appID+"|"+hostID]
	lowerTags := strings.ToLower(tagsRaw)
	if strings.Contains(lowerTags, `"internet-facing":"true"`) || strings.Contains(lowerTags, `"internet-facing": "true"`) {
		exp = "internet"
	}
	if exp == "" {
		exp = "local-only"
	}
	return normalizeReachabilityLabel(exp)
}

func (s *Store) mergeVulnRowRecord(byID map[string]*vulnGroupAcc, order *[]string, rec vulnRowRecord) {
	g, ok := byID[rec.id]
	if !ok {
		g = s.newVulnGroupAcc(rec)
		byID[rec.id] = g
		*order = append(*order, rec.id)
	}
	if exposureTierRank(rec.target.Exposure) > exposureTierRank(g.v.Reachability) {
		g.v.Reachability = rec.target.Exposure
	}
	if rec.target.LoadedInMemory {
		g.v.ConfirmedLoaded = true
	}
	g.apps[rec.target.AppID] = true
	g.hosts[rec.target.HostID] = true
	tk := rec.target.AppID + "|" + rec.target.HostID + "|" + rec.target.PURL + "|" + rec.target.SourceDir
	if !g.seenTgt[tk] {
		g.seenTgt[tk] = true
		g.v.BlastRadius = append(g.v.BlastRadius, rec.target)
	}
}

func (s *Store) newVulnGroupAcc(rec vulnRowRecord) *vulnGroupAcc {
	aliases := parseJSONStringSlice(rec.aliasesRaw)
	refs := parseJSONStringSlice(rec.refsRaw)
	isKEV := rec.isKEVInt != 0 || s.kev.IsKEV(rec.id, aliases)
	epssScore, epssPct := rec.epssScore, rec.epssPct
	if epssScore == 0 {
		if base, ok := s.epss.Baseline(rec.id); ok {
			epssScore, epssPct = base.Score, base.Percentile
		}
	}
	return &vulnGroupAcc{
		v: VulnerabilitySummary{
			ID:             rec.id,
			Aliases:        aliases,
			Severity:       rec.sev,
			CVSSScore:      rec.score,
			Summary:        rec.summary,
			Details:        rec.details,
			References:     refs,
			PublishedAt:    rec.pubAt,
			Source:         rec.src,
			IsKEV:          isKEV,
			EPSSScore:      epssScore,
			EPSSPercentile: epssPct,
			Reachability:   rec.target.Exposure,
			BlastRadius:    []VulnImpactTarget{},
		},
		apps:    map[string]bool{},
		hosts:   map[string]bool{},
		seenTgt: map[string]bool{},
	}
}

func parseJSONStringSlice(raw string) []string {
	out := []string{}
	_ = json.Unmarshal([]byte(raw), &out)
	if out == nil {
		return []string{}
	}
	return out
}

func applyVEXToVulnSummary(v *VulnerabilitySummary, activeVEX map[string]VEXStatement) {
	if len(v.BlastRadius) == 0 || len(activeVEX) == 0 {
		return
	}
	suppressedTargets := 0
	var firstVEX *VEXStatement
	for i := range v.BlastRadius {
		st, ok := activeVEX[v.ID+"|"+v.BlastRadius[i].AppID]
		if !ok {
			continue
		}
		v.BlastRadius[i].VEXStatus = st.Status
		if st.IsSuppressing() {
			suppressedTargets++
		}
		if firstVEX == nil {
			cp := st
			firstVEX = &cp
		}
	}
	if firstVEX != nil {
		v.VEXStatus = firstVEX.Status
		v.VEXJustification = firstVEX.Justification
		v.VEXExpiresAt = firstVEX.ExpiresAt
	}
	if suppressedTargets == len(v.BlastRadius) {
		v.IsSuppressed = true
	}
}

func normalizeReachabilityLabel(exp string) string {
	switch exp {
	case "internet", "internet-exposed":
		return "internet-exposed"
	case "network", "network-exposed":
		return "network-exposed"
	default:
		return "local-only"
	}
}

func exposureTierRank(e string) int {
	switch e {
	case "internet", "internet-exposed":
		return 3
	case "network", "network-exposed":
		return 2
	case "loopback", "local-only":
		return 1
	default:
		return 0
	}
}

// DistinctQueryComponent represents a unique package coordinate to check against CVE databases.
type DistinctQueryComponent struct {
	Type      string
	PURL      string
	Ecosystem string
	Name      string
	Version   string
}

// ListUniqueQueryableComponents returns distinct components with PURLs for CVE enrichment.
func (s *Store) ListUniqueQueryableComponents(ctx context.Context) ([]DistinctQueryComponent, error) {
	rows, err := s.query(ctx, `
		SELECT DISTINCT type, purl, ecosystem, name, version
		FROM components
		WHERE purl != '' AND type IN ('library', 'framework', 'operating-system')
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []DistinctQueryComponent
	for rows.Next() {
		var c DistinctQueryComponent
		if err := rows.Scan(&c.Type, &c.PURL, &c.Ecosystem, &c.Name, &c.Version); err == nil {
			list = append(list, c)
		}
	}
	return list, nil
}

// ListFreshVulnerabilityIDs returns a lookup map from both primary vulnerability IDs and aliases
// to their canonical stored primary ID for entries updated within maxAge, avoiding redundant OSV HTTP fetches.
func (s *Store) ListFreshVulnerabilityIDs(ctx context.Context, maxAge time.Duration) (map[string]string, error) {
	cutoff := time.Now().UTC().Add(-maxAge).Format(time.RFC3339)
	rows, err := s.query(ctx, `SELECT id, aliases_json FROM vulnerabilities WHERE updated_at >= ?`, cutoff)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]string)
	for rows.Next() {
		var id, aliasesRaw string
		if rows.Scan(&id, &aliasesRaw) != nil {
			continue
		}
		out[id] = id
		for _, a := range parseJSONStringSlice(aliasesRaw) {
			if a != "" {
				out[a] = id
			}
		}
	}
	return out, nil
}

// LinkComponentVulnerability links an already-cached vulnerability ID to a component PURL without re-fetching details.
func (s *Store) LinkComponentVulnerability(ctx context.Context, comp DistinctQueryComponent, vulnID string) error {
	_, err := s.exec(ctx, `
		INSERT INTO component_vulnerabilities (purl, ecosystem, package_name, installed_version, vuln_id, fixed_version)
		VALUES (?, ?, ?, ?, ?, '')
		ON CONFLICT(purl, vuln_id) DO NOTHING
	`, comp.PURL, comp.Ecosystem, comp.Name, comp.Version, vulnID)
	if err == nil {
		s.MarkAllRollupsDirty(ctx)
	}
	return err
}

// UpsertVulnerability stores a vulnerability (auto-tagging CISA KEV & baseline EPSS) and links it to a component PURL.
func (s *Store) UpsertVulnerability(ctx context.Context, v model.VulnerabilityRecord) error {
	aliasesJSON, _ := json.Marshal(v.Aliases)
	refsJSON, _ := json.Marshal(v.References)
	nowStr := time.Now().UTC().Format(time.RFC3339)
	isKEVInt := 0
	if v.IsKEV || s.kev.IsKEV(v.ID, v.Aliases) {
		isKEVInt = 1
	}
	epssScore, epssPct := v.EPSSScore, v.EPSSPercentile
	if epssScore == 0 {
		if base, ok := s.epss.Baseline(v.ID); ok {
			epssScore, epssPct = base.Score, base.Percentile
		}
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	_, err = s.txExec(ctx, tx, `
		INSERT INTO vulnerabilities (id, aliases_json, severity, cvss_score, summary, details, references_json, published_at, source, is_kev, epss_score, epss_percentile, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			aliases_json=excluded.aliases_json, severity=excluded.severity, cvss_score=excluded.cvss_score,
			summary=excluded.summary, details=excluded.details, references_json=excluded.references_json,
			published_at=excluded.published_at, source=excluded.source,
			is_kev=CASE WHEN excluded.is_kev > vulnerabilities.is_kev THEN excluded.is_kev ELSE vulnerabilities.is_kev END,
			epss_score=CASE WHEN excluded.epss_score > 0 THEN excluded.epss_score ELSE vulnerabilities.epss_score END,
			epss_percentile=CASE WHEN excluded.epss_percentile > 0 THEN excluded.epss_percentile ELSE vulnerabilities.epss_percentile END,
			updated_at=excluded.updated_at
	`, v.ID, string(aliasesJSON), v.Severity, v.CVSSScore, v.Summary, v.Details, string(refsJSON), v.PublishedAt, v.Source, isKEVInt, epssScore, epssPct, nowStr)
	if err != nil {
		return err
	}

	_, err = s.txExec(ctx, tx, `
		INSERT INTO component_vulnerabilities (purl, ecosystem, package_name, installed_version, vuln_id, fixed_version)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(purl, vuln_id) DO UPDATE SET fixed_version=COALESCE(NULLIF(excluded.fixed_version, ''), component_vulnerabilities.fixed_version)
	`, v.PURL, v.Ecosystem, v.PackageName, v.InstalledVersion, v.ID, v.FixedVersion)
	if err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return err
	}
	s.MarkAllRollupsDirty(ctx)
	return nil
}

// RefreshKEVFlags updates stored is_kev flags in SQLite after a CISA KEV catalog refresh.
func (s *Store) RefreshKEVFlags(ctx context.Context) error {
	rows, err := s.query(ctx, `SELECT id, aliases_json FROM vulnerabilities WHERE is_kev = 0`)
	if err != nil {
		return err
	}
	var toMark []string
	for rows.Next() {
		var id, aliasesRaw string
		if rows.Scan(&id, &aliasesRaw) == nil {
			var aliases []string
			_ = json.Unmarshal([]byte(aliasesRaw), &aliases)
			if s.kev.IsKEV(id, aliases) {
				toMark = append(toMark, id)
			}
		}
	}
	rows.Close()
	for _, id := range toMark {
		_, _ = s.exec(ctx, `UPDATE vulnerabilities SET is_kev = 1 WHERE id = ?`, id)
	}
	if len(toMark) > 0 {
		s.MarkAllRollupsDirty(ctx)
	}
	return nil
}
