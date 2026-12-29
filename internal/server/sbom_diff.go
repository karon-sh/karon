package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"sort"
	"strings"

	"github.com/karon-sh/karon/internal/model"
)

// SBOMDiffEntry describes a single component addition, removal, or version bump between two sweeps.
type SBOMDiffEntry struct {
	Name        string `json:"name"`
	Ecosystem   string `json:"ecosystem"`
	Type        string `json:"type"`
	Version     string `json:"version,omitempty"`
	OldVersion  string `json:"old_version,omitempty"`
	NewVersion  string `json:"new_version,omitempty"`
	PURL        string `json:"purl,omitempty"`
	SourceDir   string `json:"source_dir,omitempty"`
	License     string `json:"license,omitempty"`
	LicenseRisk string `json:"license_risk,omitempty"`
}

// SBOMDiffResponse compares an application's latest two distinct stored SBOM sweeps.
type SBOMDiffResponse struct {
	AppID               string          `json:"app_id"`
	AppName             string          `json:"app_name"`
	Environment         string          `json:"environment"`
	HasPrevious         bool            `json:"has_previous"`
	FromSnapshotID      int64           `json:"from_snapshot_id,omitempty"`
	FromCollectedAt     string          `json:"from_collected_at,omitempty"`
	ToSnapshotID        int64           `json:"to_snapshot_id,omitempty"`
	ToCollectedAt       string          `json:"to_collected_at,omitempty"`
	AddedCount          int             `json:"added_count"`
	RemovedCount        int             `json:"removed_count"`
	UpgradedCount       int             `json:"upgraded_count"`
	UnchangedCount      int             `json:"unchanged_count"`
	Added               []SBOMDiffEntry `json:"added"`
	Removed             []SBOMDiffEntry `json:"removed"`
	Upgraded            []SBOMDiffEntry `json:"upgraded"`
	NewlyIntroducedCVEs []string        `json:"newly_introduced_cves,omitempty"`
	HighRiskLicenses    []string        `json:"high_risk_licenses,omitempty"`
}

type storedSBOMRow struct {
	id          int64
	collectedAt string
	rawJSON     string
}

// GetAppSBOMDiff compares the latest two distinct SBOM snapshots stored for appID.
func (s *Store) GetAppSBOMDiff(ctx context.Context, appID string) (*SBOMDiffResponse, error) {
	return s.GetAppSBOMDiffRange(ctx, appID, 0, 0)
}

// GetAppSBOMDiffRange compares two specific snapshot IDs (or the latest two distinct snapshots when 0)
// stored for appID, and also annotates newly introduced CVEs and high-risk licenses.
func (s *Store) GetAppSBOMDiffRange(ctx context.Context, appID string, fromSnapshotID, toSnapshotID int64) (*SBOMDiffResponse, error) {
	tenantID := TenantFromContext(ctx)
	var appName, env string
	if err := s.queryRow(ctx, `SELECT name, environment FROM apps WHERE tenant_id = ? AND id = ?`, tenantID, appID).Scan(&appName, &env); err != nil {
		return nil, err
	}

	resp := &SBOMDiffResponse{
		AppID:       appID,
		AppName:     appName,
		Environment: env,
		Added:       []SBOMDiffEntry{},
		Removed:     []SBOMDiffEntry{},
		Upgraded:    []SBOMDiffEntry{},
	}

	var snaps []storedSBOMRow
	filterByApp := false

	if fromSnapshotID > 0 || toSnapshotID > 0 {
		loadOne := func(snapID int64) (storedSBOMRow, bool) {
			rows := s.loadRecentSBOMRows(ctx, `
				SELECT id, collected_at, raw_sbom_json
				FROM snapshots
				WHERE tenant_id = ? AND id = ? AND raw_sbom_json != ''
				  AND (app_id = ? OR host_id IN (SELECT DISTINCT host_id FROM components WHERE tenant_id = ? AND app_id = ?))
				LIMIT 1
			`, tenantID, snapID, appID, tenantID, appID)
			if len(rows) == 0 {
				return storedSBOMRow{}, false
			}
			return rows[0], true
		}
		var latest, prev storedSBOMRow
		var hasLatest, hasPrev bool
		if toSnapshotID > 0 {
			latest, hasLatest = loadOne(toSnapshotID)
		}
		if fromSnapshotID > 0 {
			prev, hasPrev = loadOne(fromSnapshotID)
		}
		if hasLatest && hasPrev {
			snaps = []storedSBOMRow{latest, prev}
			filterByApp = true
		} else if hasLatest {
			snaps = []storedSBOMRow{latest}
			filterByApp = true
		} else if hasPrev {
			snaps = []storedSBOMRow{prev}
			filterByApp = true
		}
	}

	if len(snaps) == 0 && fromSnapshotID == 0 && toSnapshotID == 0 {
		snaps = s.loadRecentSBOMRows(ctx, `
			SELECT id, collected_at, raw_sbom_json
			FROM snapshots
			WHERE tenant_id = ? AND app_id = ? AND raw_sbom_json != ''
			ORDER BY id DESC
			LIMIT 2
		`, tenantID, appID)

		if len(snaps) < 2 {
			// Fallback for secondary apps sharing a multi-app host snapshot
			hostSnaps := s.loadRecentSBOMRows(ctx, `
				SELECT id, collected_at, raw_sbom_json
				FROM snapshots
				WHERE tenant_id = ? AND host_id IN (SELECT DISTINCT host_id FROM components WHERE tenant_id = ? AND app_id = ?) AND raw_sbom_json != ''
				ORDER BY id DESC
				LIMIT 2
			`, tenantID, tenantID, appID)
			if len(hostSnaps) > len(snaps) {
				snaps = hostSnaps
				filterByApp = true
			}
		}
	}

	if len(snaps) == 0 {
		// Fall back to current live component count when no raw SBOM blobs exist yet
		var cnt int
		_ = s.queryRow(ctx, `SELECT COUNT(*) FROM components WHERE tenant_id = ? AND app_id = ?`, tenantID, appID).Scan(&cnt)
		resp.UnchangedCount = cnt
		return resp, nil
	}

	latest := snaps[0]
	resp.ToSnapshotID = latest.id
	resp.ToCollectedAt = latest.collectedAt
	latestMap := parseSBOMComponentMap(latest.rawJSON, appName, filterByApp)

	if len(snaps) < 2 {
		resp.UnchangedCount = len(latestMap)
		return resp, nil
	}

	prev := snaps[1]
	resp.HasPrevious = true
	resp.FromSnapshotID = prev.id
	resp.FromCollectedAt = prev.collectedAt
	prevMap := parseSBOMComponentMap(prev.rawJSON, appName, filterByApp)

	newPURLs := map[string]bool{}
	oldPURLs := map[string]bool{}
	highLicSet := map[string]bool{}

	for _, old := range prevMap {
		if old.PURL != "" {
			oldPURLs[old.PURL] = true
		}
	}

	for key, cur := range latestMap {
		old, existed := prevMap[key]
		if !existed {
			resp.Added = append(resp.Added, SBOMDiffEntry{
				Name:        cur.Name,
				Ecosystem:   cur.Ecosystem,
				Type:        cur.Type,
				Version:     cur.Version,
				PURL:        cur.PURL,
				SourceDir:   cur.SourceDir,
				License:     cur.License,
				LicenseRisk: cur.LicenseRisk,
			})
			if cur.PURL != "" {
				newPURLs[cur.PURL] = true
			}
			if cur.LicenseRisk == "high" && cur.License != "" {
				highLicSet[cur.Name+" ("+cur.License+")"] = true
			}
			continue
		}
		if cur.Version != old.Version {
			resp.Upgraded = append(resp.Upgraded, SBOMDiffEntry{
				Name:        cur.Name,
				Ecosystem:   cur.Ecosystem,
				Type:        cur.Type,
				OldVersion:  old.Version,
				NewVersion:  cur.Version,
				PURL:        cur.PURL,
				SourceDir:   cur.SourceDir,
				License:     cur.License,
				LicenseRisk: cur.LicenseRisk,
			})
			if cur.PURL != "" {
				newPURLs[cur.PURL] = true
			}
			if cur.LicenseRisk == "high" && cur.License != "" {
				highLicSet[cur.Name+" ("+cur.License+")"] = true
			}
		} else {
			resp.UnchangedCount++
		}
	}

	for key, old := range prevMap {
		if _, exists := latestMap[key]; !exists {
			resp.Removed = append(resp.Removed, SBOMDiffEntry{
				Name:        old.Name,
				Ecosystem:   old.Ecosystem,
				Type:        old.Type,
				Version:     old.Version,
				PURL:        old.PURL,
				SourceDir:   old.SourceDir,
				License:     old.License,
				LicenseRisk: old.LicenseRisk,
			})
		}
	}

	// Identify newly introduced CVEs on added/upgraded PURLs that were not present in oldPURLs.
	if len(newPURLs) > 0 {
		oldCVEs := s.vulnIDsForPURLSet(ctx, oldPURLs)
		newCVEs := s.vulnIDsForPURLSet(ctx, newPURLs)
		var introduced []string
		for cid := range newCVEs {
			if !oldCVEs[cid] {
				introduced = append(introduced, cid)
			}
		}
		sort.Strings(introduced)
		resp.NewlyIntroducedCVEs = introduced
	}
	if len(highLicSet) > 0 {
		l := make([]string, 0, len(highLicSet))
		for item := range highLicSet {
			l = append(l, item)
		}
		sort.Strings(l)
		resp.HighRiskLicenses = l
	}

	sortDiffEntries := func(items []SBOMDiffEntry) {
		sort.Slice(items, func(i, j int) bool {
			if items[i].Ecosystem != items[j].Ecosystem {
				return items[i].Ecosystem < items[j].Ecosystem
			}
			if items[i].Name != items[j].Name {
				return items[i].Name < items[j].Name
			}
			if items[i].PURL != items[j].PURL {
				return items[i].PURL < items[j].PURL
			}
			if items[i].SourceDir != items[j].SourceDir {
				return items[i].SourceDir < items[j].SourceDir
			}
			if items[i].Version != items[j].Version {
				return items[i].Version < items[j].Version
			}
			return items[i].NewVersion < items[j].NewVersion
		})
	}
	sortDiffEntries(resp.Added)
	sortDiffEntries(resp.Removed)
	sortDiffEntries(resp.Upgraded)

	resp.AddedCount = len(resp.Added)
	resp.RemovedCount = len(resp.Removed)
	resp.UpgradedCount = len(resp.Upgraded)
	return resp, nil
}

func (s *Store) vulnIDsForPURLSet(ctx context.Context, purls map[string]bool) map[string]bool {
	out := map[string]bool{}
	for purl := range purls {
		rows, err := s.query(ctx, `SELECT vuln_id FROM component_vulnerabilities WHERE purl = ?`, purl)
		if err != nil {
			continue
		}
		for rows.Next() {
			var vid string
			if rows.Scan(&vid) == nil && vid != "" {
				out[vid] = true
			}
		}
		rows.Close()
	}
	return out
}

func (s *Store) loadRecentSBOMRows(ctx context.Context, query string, args ...any) []storedSBOMRow {
	rows, err := s.query(ctx, query, args...)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []storedSBOMRow
	for rows.Next() {
		var r storedSBOMRow
		if err := rows.Scan(&r.id, &r.collectedAt, &r.rawJSON); err == nil {
			out = append(out, r)
		}
	}
	return out
}

type parsedDiffComp struct {
	Name        string
	Version     string
	Ecosystem   string
	Type        string
	PURL        string
	SourceDir   string
	License     string
	LicenseRisk string
}

func parseSBOMComponentMap(rawJSON, appName string, filterByApp bool) map[string]parsedDiffComp {
	out := map[string]parsedDiffComp{}
	var bom model.CycloneDXBOM
	if err := json.Unmarshal([]byte(rawJSON), &bom); err != nil {
		return out
	}
	for _, c := range bom.Components {
		name := strings.TrimSpace(c.Name)
		if name == "" {
			continue
		}
		if filterByApp {
			if tagged := c.GetProperty("karon:app"); tagged != "" && !strings.EqualFold(tagged, appName) {
				continue
			}
		}
		eco := c.GetProperty("karon:ecosystem")
		if eco == "" {
			eco = c.Type
		}
		lic := c.PrimaryLicense()
		licRisk := ClassifyLicenseRisk(lic).Risk
		key := strings.ToLower(eco) + "|" + strings.ToLower(strings.TrimSpace(c.Group)) + "|" + strings.ToLower(name)
		out[key] = parsedDiffComp{
			Name:        name,
			Version:     c.Version,
			Ecosystem:   eco,
			Type:        c.Type,
			PURL:        c.PURL,
			SourceDir:   c.GetProperty("karon:source_dir"),
			License:     lic,
			LicenseRisk: licRisk,
		}
	}
	return out
}

// Ensure sql.ErrNoRows import stays clean if refactored.
var _ = sql.ErrNoRows
