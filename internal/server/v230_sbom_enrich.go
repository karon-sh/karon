package server

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/karon-sh/karon/internal/model"
)

type latestSnapshotSBOM struct {
	AppID   string
	HostID  string
	RawJSON string
}

// loadLatestSnapshotsMatching loads the latest non-empty raw_sbom_json per (tenant_id, host_id)
// whose body matches likePattern. Filtering to the latest non-empty snapshot per host before
// matching likePattern ensures stale historical properties never leak after a newer sweep
// clears them, while preserving properties across SHA-256 deduplicated empty-body sweeps.
func (s *Store) loadLatestSnapshotsMatching(ctx context.Context, tenantID, likePattern string, hostIDs []string) []latestSnapshotSBOM {
	var uniqHosts []string
	if len(hostIDs) > 0 {
		seen := make(map[string]bool, len(hostIDs))
		for _, h := range hostIDs {
			if h != "" && !seen[h] {
				seen[h] = true
				uniqHosts = append(uniqHosts, h)
			}
		}
	}

	innerWhere := `tenant_id = ? AND raw_sbom_json != ''`
	args := []any{tenantID}
	if len(uniqHosts) > 0 && len(uniqHosts) <= 200 {
		placeholders := strings.TrimRight(strings.Repeat("?,", len(uniqHosts)), ",")
		innerWhere += ` AND host_id IN (` + placeholders + `)`
		for _, h := range uniqHosts {
			args = append(args, h)
		}
	}
	args = append(args, tenantID, likePattern)

	q := `
		SELECT s.app_id, s.host_id, s.raw_sbom_json
		FROM snapshots s
		JOIN (
			SELECT host_id, MAX(id) AS max_id
			FROM snapshots
			WHERE ` + innerWhere + `
			GROUP BY host_id
		) latest ON s.id = latest.max_id
		WHERE s.tenant_id = ?
		  AND s.raw_sbom_json LIKE ?
		ORDER BY s.id DESC
	`
	rows, err := s.query(ctx, q, args...)
	if err != nil {
		return nil
	}
	defer rows.Close()

	var out []latestSnapshotSBOM
	for rows.Next() {
		var rec latestSnapshotSBOM
		if rows.Scan(&rec.AppID, &rec.HostID, &rec.RawJSON) == nil {
			out = append(out, rec)
		}
	}
	return out
}

func snapshotEnvFromAppID(appID string) string {
	if idx := strings.LastIndex(appID, "::"); idx >= 0 && idx+2 < len(appID) {
		return appID[idx+2:]
	}
	return "default"
}

type staticImportIndex struct {
	byAppHostDirPURL map[string]bool
	byAppHostDirNV   map[string]bool
	byHostDirPURL    map[string]bool
	byHostDirNV      map[string]bool
}

func newStaticImportIndex() *staticImportIndex {
	return &staticImportIndex{
		byAppHostDirPURL: make(map[string]bool),
		byAppHostDirNV:   make(map[string]bool),
		byHostDirPURL:    make(map[string]bool),
		byHostDirNV:      make(map[string]bool),
	}
}

func (s *Store) loadStaticImportIndex(ctx context.Context, tenantID string, hostIDs []string) *staticImportIndex {
	snaps := s.loadLatestSnapshotsMatching(ctx, tenantID, "%karon:statically_imported%", hostIDs)
	if len(snaps) == 0 {
		return nil
	}
	idx := newStaticImportIndex()
	for _, snap := range snaps {
		idx.indexSnapshot(snap.AppID, snap.HostID, snap.RawJSON)
	}
	return idx
}

func (idx *staticImportIndex) indexSnapshot(snapAppID, hostID, rawJSON string) {
	var bom model.CycloneDXBOM
	if json.Unmarshal([]byte(rawJSON), &bom) != nil {
		return
	}
	snapEnv := snapshotEnvFromAppID(snapAppID)
	for _, comp := range bom.Components {
		compType := strings.ToLower(strings.TrimSpace(comp.Type))
		if compType == "cryptographic-asset" || compType == "machine-learning-model" {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(comp.GetProperty("karon:statically_imported")), "true") {
			continue
		}
		purlLow := strings.ToLower(strings.TrimSpace(comp.PURL))
		nameLow := strings.ToLower(strings.TrimSpace(comp.Name))
		ver := strings.TrimSpace(comp.Version)
		nv := ""
		if nameLow != "" {
			nv = nameLow + "@" + ver
		}
		srcDir := strings.TrimSpace(comp.GetProperty("karon:source_dir"))
		compApp := strings.TrimSpace(comp.GetProperty("karon:app"))

		switch {
		case compApp != "":
			aid := makeAppID(compApp, snapEnv)
			if purlLow != "" {
				idx.byAppHostDirPURL[aid+"|"+hostID+"|"+srcDir+"|"+purlLow] = true
			}
			if nv != "" {
				idx.byAppHostDirNV[aid+"|"+hostID+"|"+srcDir+"|"+nv] = true
			}
		case srcDir != "":
			if purlLow != "" {
				idx.byHostDirPURL[hostID+"|"+srcDir+"|"+purlLow] = true
			}
			if nv != "" {
				idx.byHostDirNV[hostID+"|"+srcDir+"|"+nv] = true
			}
		default:
			if purlLow != "" {
				idx.byAppHostDirPURL[snapAppID+"|"+hostID+"||"+purlLow] = true
			}
			if nv != "" {
				idx.byAppHostDirNV[snapAppID+"|"+hostID+"||"+nv] = true
			}
		}
	}
}

func (idx *staticImportIndex) has(appID, hostID, srcDir, purl, name, version string) bool {
	if idx == nil {
		return false
	}
	dir := strings.TrimSpace(srcDir)
	purlLow := strings.ToLower(strings.TrimSpace(purl))
	nameLow := strings.ToLower(strings.TrimSpace(name))
	nv := ""
	if nameLow != "" {
		nv = nameLow + "@" + strings.TrimSpace(version)
	}
	if purlLow != "" {
		if idx.byAppHostDirPURL[appID+"|"+hostID+"|"+dir+"|"+purlLow] {
			return true
		}
		if dir != "" && idx.byHostDirPURL[hostID+"|"+dir+"|"+purlLow] {
			return true
		}
	}
	if nv != "" {
		if idx.byAppHostDirNV[appID+"|"+hostID+"|"+dir+"|"+nv] {
			return true
		}
		if dir != "" && idx.byHostDirNV[hostID+"|"+dir+"|"+nv] {
			return true
		}
	}
	return false
}

// enrichComponentsStaticImports projects karon:statically_imported=true from latest
// tenant-scoped snapshot SBOMs onto ComponentView slices (zero DB schema migrations).
func (s *Store) enrichComponentsStaticImports(ctx context.Context, tenantID string, comps []ComponentView) {
	if len(comps) == 0 {
		return
	}
	hostIDs := make([]string, 0, len(comps))
	for _, c := range comps {
		hostIDs = append(hostIDs, c.HostID)
	}
	idx := s.loadStaticImportIndex(ctx, tenantID, hostIDs)
	if idx == nil {
		return
	}
	for i := range comps {
		c := &comps[i]
		if idx.has(c.AppID, c.HostID, c.SourceDir, c.PURL, c.Name, c.Version) {
			c.StaticallyImported = true
		}
	}
}

// enrichVulnerabilitiesStaticImports projects karon:statically_imported=true from latest
// tenant-scoped snapshot SBOMs onto VulnImpactTarget and VulnerabilitySummary rows.
func (s *Store) enrichVulnerabilitiesStaticImports(ctx context.Context, tenantID string, vulns []VulnerabilitySummary) {
	if len(vulns) == 0 {
		return
	}
	hostIDs := make([]string, 0, len(vulns))
	for _, v := range vulns {
		for _, br := range v.BlastRadius {
			hostIDs = append(hostIDs, br.HostID)
		}
	}
	idx := s.loadStaticImportIndex(ctx, tenantID, hostIDs)
	if idx == nil {
		return
	}
	for i := range vulns {
		v := &vulns[i]
		for j := range v.BlastRadius {
			br := &v.BlastRadius[j]
			if idx.has(br.AppID, br.HostID, br.SourceDir, br.PURL, br.PackageName, br.InstalledVersion) {
				br.StaticallyImported = true
				v.StaticallyImported = true
			}
		}
	}
}

type servingModelIndex struct {
	byAppHostName map[string]bool
	byAppHostPURL map[string]bool
	byHostDirName map[string]bool
	byHostDirPURL map[string]bool
}

func newServingModelIndex() *servingModelIndex {
	return &servingModelIndex{
		byAppHostName: make(map[string]bool),
		byAppHostPURL: make(map[string]bool),
		byHostDirName: make(map[string]bool),
		byHostDirPURL: make(map[string]bool),
	}
}

func (s *Store) loadServingModelIndex(ctx context.Context, tenantID string, hostIDs []string) *servingModelIndex {
	snaps := s.loadLatestSnapshotsMatching(ctx, tenantID, "%karon:serving_now%", hostIDs)
	if len(snaps) == 0 {
		return nil
	}
	idx := newServingModelIndex()
	for _, snap := range snaps {
		idx.indexSnapshot(snap.AppID, snap.HostID, snap.RawJSON)
	}
	return idx
}

func (idx *servingModelIndex) indexSnapshot(snapAppID, hostID, rawJSON string) {
	var bom model.CycloneDXBOM
	if json.Unmarshal([]byte(rawJSON), &bom) != nil {
		return
	}
	snapEnv := snapshotEnvFromAppID(snapAppID)
	for _, comp := range bom.Components {
		if !strings.EqualFold(strings.TrimSpace(comp.Type), "machine-learning-model") {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(comp.GetProperty("karon:serving_now")), "true") {
			continue
		}
		nameLow := strings.ToLower(strings.TrimSpace(comp.Name))
		purlLow := strings.ToLower(strings.TrimSpace(comp.PURL))
		srcDir := strings.TrimSpace(comp.GetProperty("karon:source_dir"))
		compApp := strings.TrimSpace(comp.GetProperty("karon:app"))

		switch {
		case compApp != "":
			aid := makeAppID(compApp, snapEnv)
			if nameLow != "" {
				idx.byAppHostName[aid+"|"+hostID+"|"+nameLow] = true
			}
			if purlLow != "" {
				idx.byAppHostPURL[aid+"|"+hostID+"|"+purlLow] = true
			}
		case srcDir != "":
			if nameLow != "" {
				idx.byHostDirName[hostID+"|"+srcDir+"|"+nameLow] = true
			}
			if purlLow != "" {
				idx.byHostDirPURL[hostID+"|"+srcDir+"|"+purlLow] = true
			}
		default:
			if nameLow != "" {
				idx.byAppHostName[snapAppID+"|"+hostID+"|"+nameLow] = true
			}
			if purlLow != "" {
				idx.byAppHostPURL[snapAppID+"|"+hostID+"|"+purlLow] = true
			}
		}
	}
}

func (idx *servingModelIndex) has(appID, hostID, srcDir, modelName, purl string) bool {
	if idx == nil {
		return false
	}
	nameLow := strings.ToLower(strings.TrimSpace(modelName))
	purlLow := strings.ToLower(strings.TrimSpace(purl))
	dir := strings.TrimSpace(srcDir)

	if nameLow != "" {
		if idx.byAppHostName[appID+"|"+hostID+"|"+nameLow] {
			return true
		}
		if dir != "" && idx.byHostDirName[hostID+"|"+dir+"|"+nameLow] {
			return true
		}
	}
	if purlLow != "" {
		if idx.byAppHostPURL[appID+"|"+hostID+"|"+purlLow] {
			return true
		}
		if dir != "" && idx.byHostDirPURL[hostID+"|"+dir+"|"+purlLow] {
			return true
		}
	}
	return false
}

// enrichAIRadarServingNow projects karon:serving_now=true from latest tenant-scoped
// ML-BOM snapshot components onto ml_bom_model entries in the AI Radar report.
func (s *Store) enrichAIRadarServingNow(ctx context.Context, tenantID string, st *aiRadarState) {
	if len(st.mlModelMetaByIdx) == 0 {
		return
	}
	hostIDs := make([]string, 0, len(st.mlModelMetaByIdx))
	for idx := range st.mlModelMetaByIdx {
		if idx >= 0 && idx < len(st.report.LocalModels) {
			hostIDs = append(hostIDs, st.report.LocalModels[idx].HostID)
		}
	}
	servingIdx := s.loadServingModelIndex(ctx, tenantID, hostIDs)
	if servingIdx == nil {
		return
	}
	for idx, meta := range st.mlModelMetaByIdx {
		if idx < 0 || idx >= len(st.report.LocalModels) {
			continue
		}
		m := &st.report.LocalModels[idx]
		if m.Kind != "ml_bom_model" {
			continue
		}
		if servingIdx.has(m.AppID, m.HostID, meta.srcDir, m.ModelName, meta.purl) {
			m.ServingNow = true
		}
	}
}
