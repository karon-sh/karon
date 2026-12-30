package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/karon-sh/karon/internal/version"
)

// RollupStatusResponse reports the current materialized rollup cache state for the active tenant.
type RollupStatusResponse struct {
	Enabled           bool   `json:"enabled"`
	Dirty             bool   `json:"dirty"`
	RefreshedAt       string `json:"refreshed_at"`
	AppRollupCount    int    `json:"app_rollup_count"`
	OverviewCached    bool   `json:"overview_cached"`
	TopologyCached    bool   `json:"topology_cached"`
	RefreshDurationMS *int64 `json:"refresh_duration_ms,omitempty"`
}

type rollupCacheMeta struct {
	earliestOTelUpdatedAt time.Time
	earliestVEXExpiry     time.Time
	otelTTLUsed           time.Duration
}

func (s *Store) currentRollupGen(tenantID string) uint64 {
	s.rollupStateMu.Lock()
	defer s.rollupStateMu.Unlock()
	return s.rollupGlobalGen + s.rollupGen[tenantID]
}

// MarkRollupsDirty invalidates the active tenant's materialized rollups in O(1) without blocking
// high-throughput snapshot ingestion. Subsequent reads automatically refresh on-demand for strong consistency.
func (s *Store) MarkRollupsDirty(ctx context.Context) {
	if s == nil || s.db == nil {
		return
	}
	tenantID := TenantFromContext(ctx)

	s.rollupStateMu.Lock()
	if s.rollupGen == nil {
		s.rollupGen = make(map[string]uint64)
	}
	if s.rollupDirtyKnown == nil {
		s.rollupDirtyKnown = make(map[string]bool)
	}
	s.rollupGen[tenantID]++
	delete(s.rollupMeta, tenantID)
	skipSQL := s.dialect == dialectSQLite && s.rollupDirtyKnown[tenantID]
	s.rollupStateMu.Unlock()

	if skipSQL {
		return
	}

	_, err1 := s.exec(ctx, `UPDATE fleet_overview_rollups SET dirty = 1 WHERE tenant_id = ? AND dirty = 0`, tenantID)
	_, err2 := s.exec(ctx, `UPDATE topology_rollups SET dirty = 1 WHERE tenant_id = ? AND dirty = 0`, tenantID)

	if err1 == nil && err2 == nil {
		s.rollupStateMu.Lock()
		if s.rollupDirtyKnown != nil {
			s.rollupDirtyKnown[tenantID] = true
		}
		s.rollupStateMu.Unlock()
	}
}

// MarkRollupsDirtyForTenants invalidates materialized rollups for each specified tenant inside its
// own tenant-scoped session (`WithTenant`), ensuring PostgreSQL 16 FORCE ROW LEVEL SECURITY updates
// each tenant's rollup rows cleanly.
func (s *Store) MarkRollupsDirtyForTenants(ctx context.Context, tenantIDs []string) {
	if s == nil || s.db == nil {
		return
	}
	seen := make(map[string]struct{}, len(tenantIDs))
	for _, raw := range tenantIDs {
		tid := NormalizeTenantID(raw)
		if _, dup := seen[tid]; dup {
			continue
		}
		seen[tid] = struct{}{}
		s.MarkRollupsDirty(WithTenant(ctx, tid))
	}
}

// MarkAllRollupsDirty invalidates materialized rollups across all visible tenants (used after
// global CVE/KEV/EPSS catalog updates or cross-tenant maintenance pruning).
// On PostgreSQL with FORCE ROW LEVEL SECURITY, each known/visible tenant is updated inside its own
// tenant-scoped transaction (`SET LOCAL app.current_tenant`) so sibling tenants' rows are marked dirty.
// Multi-tenant control planes with an external tenant directory should also invoke
// MarkRollupsDirtyForTenants after global catalog refreshes.
func (s *Store) MarkAllRollupsDirty(ctx context.Context) {
	if s == nil || s.db == nil {
		return
	}

	seen := map[string]struct{}{
		TenantFromContext(ctx): {},
		DefaultTenantID:        {},
	}

	s.rollupStateMu.Lock()
	s.rollupGlobalGen++
	for tid := range s.rollupGen {
		if tid != "" {
			seen[NormalizeTenantID(tid)] = struct{}{}
		}
	}
	for tid := range s.rollupMeta {
		if tid != "" {
			seen[NormalizeTenantID(tid)] = struct{}{}
		}
	}
	for tid := range s.rollupDirtyKnown {
		if tid != "" {
			seen[NormalizeTenantID(tid)] = struct{}{}
		}
	}
	s.rollupMeta = make(map[string]rollupCacheMeta)
	s.rollupDirtyKnown = make(map[string]bool)
	s.rollupStateMu.Unlock()

	if s.dialect != dialectPostgres {
		_, _ = s.exec(ctx, `UPDATE fleet_overview_rollups SET dirty = 1 WHERE dirty = 0`)
		_, _ = s.exec(ctx, `UPDATE topology_rollups SET dirty = 1 WHERE dirty = 0`)
		return
	}

	if tenants, err := s.ListTenants(ctx); err == nil {
		for _, tid := range tenants {
			if tid != "" {
				seen[NormalizeTenantID(tid)] = struct{}{}
			}
		}
	}
	tenantList := make([]string, 0, len(seen))
	for tid := range seen {
		tenantList = append(tenantList, tid)
	}
	sort.Strings(tenantList)
	for _, tid := range tenantList {
		tctx := WithTenant(ctx, tid)
		_, _ = s.exec(tctx, `UPDATE fleet_overview_rollups SET dirty = 1 WHERE tenant_id = ? AND dirty = 0`, tid)
		_, _ = s.exec(tctx, `UPDATE topology_rollups SET dirty = 1 WHERE tenant_id = ? AND dirty = 0`, tid)
	}
}

func (s *Store) isRollupMetaExpired(tenantID, refreshedAt string, hasOTel bool, now time.Time) bool {
	ttl := s.EffectiveOTelMetricsTTL()

	s.rollupStateMu.Lock()
	meta, hasMeta := s.rollupMeta[tenantID]
	s.rollupStateMu.Unlock()

	if hasMeta {
		if meta.otelTTLUsed != ttl {
			return true
		}
		if ttl > 0 && !meta.earliestOTelUpdatedAt.IsZero() && now.Sub(meta.earliestOTelUpdatedAt) > ttl {
			return true
		}
		if !meta.earliestVEXExpiry.IsZero() && now.After(meta.earliestVEXExpiry) {
			return true
		}
		return false
	}

	// Fallback when local meta is absent (e.g. after server restart or cross-replica refresh on Postgres):
	// if OTel correlation is active and the rollup age is unparseable or exceeds OTel TTL, force refresh (fail-closed).
	if hasOTel && ttl > 0 && refreshedAt != "" {
		ts, err := time.Parse(time.RFC3339, refreshedAt)
		if err != nil || now.Sub(ts) > ttl {
			return true
		}
	}
	return false
}

func (s *Store) earliestActiveVEXExpiry(ctx context.Context) time.Time {
	active, err := s.ActiveVEXMap(ctx)
	if err != nil || len(active) == 0 {
		return time.Time{}
	}
	var earliest time.Time
	for _, st := range active {
		if strings.TrimSpace(st.ExpiresAt) == "" {
			continue
		}
		exp, err := parseVEXExpiry(st.ExpiresAt)
		if err != nil {
			continue
		}
		if earliest.IsZero() || exp.Before(earliest) {
			earliest = exp
		}
	}
	return earliest
}

// RefreshRollups computes and atomically persists fleet_overview_rollups, app_summary_rollups,
// and topology_rollups for the active tenant in a single pass.
func (s *Store) RefreshRollups(ctx context.Context) (*RollupStatusResponse, error) {
	s.rollupRefreshMu.Lock()
	defer s.rollupRefreshMu.Unlock()

	start := time.Now()
	tenantID := TenantFromContext(ctx)
	genBefore := s.currentRollupGen(tenantID)

	apps, err := s.listAppsDirect(ctx, "", "", "")
	if err != nil {
		return nil, fmt.Errorf("refresh rollups list apps: %w", err)
	}
	ov, err := s.getOverviewDirectWithApps(ctx, apps)
	if err != nil {
		return nil, fmt.Errorf("refresh rollups overview: %w", err)
	}
	topo, earliestOTel, err := s.getServiceTopologyDirectWithApps(ctx, apps)
	if err != nil {
		return nil, fmt.Errorf("refresh rollups topology: %w", err)
	}
	earliestVEX := s.earliestActiveVEXExpiry(ctx)

	ovBytes, err := json.Marshal(ov)
	if err != nil {
		return nil, fmt.Errorf("marshal overview rollup: %w", err)
	}
	topoBytes, err := json.Marshal(topo)
	if err != nil {
		return nil, fmt.Errorf("marshal topology rollup: %w", err)
	}

	type encodedAppRollup struct {
		appID string
		team  string
		env   string
		raw   string
	}
	encodedApps := make([]encodedAppRollup, 0, len(apps))
	for _, a := range apps {
		b, merr := json.Marshal(a)
		if merr != nil {
			return nil, fmt.Errorf("marshal app rollup %s: %w", a.ID, merr)
		}
		encodedApps = append(encodedApps, encodedAppRollup{
			appID: a.ID,
			team:  a.Team,
			env:   a.Environment,
			raw:   string(b),
		})
	}

	nowStr := time.Now().UTC().Format(time.RFC3339)
	dirtyFlag := 0
	if s.currentRollupGen(tenantID) != genBefore {
		dirtyFlag = 1
	}

	err = s.WithTenantTx(ctx, func(tx *sql.Tx) error {
		if _, err := s.txExec(ctx, tx, `
			INSERT INTO fleet_overview_rollups (tenant_id, payload_json, dirty, refreshed_at)
			VALUES (?, ?, ?, ?)
			ON CONFLICT(tenant_id) DO UPDATE SET
				payload_json = excluded.payload_json,
				dirty = excluded.dirty,
				refreshed_at = excluded.refreshed_at
		`, tenantID, string(ovBytes), dirtyFlag, nowStr); err != nil {
			return fmt.Errorf("upsert fleet_overview_rollups: %w", err)
		}

		if _, err := s.txExec(ctx, tx, `DELETE FROM app_summary_rollups WHERE tenant_id = ?`, tenantID); err != nil {
			return fmt.Errorf("clear app_summary_rollups: %w", err)
		}
		if len(encodedApps) > 0 {
			const insertAppSQL = `
				INSERT INTO app_summary_rollups (tenant_id, app_id, team, environment, payload_json, refreshed_at)
				VALUES (?, ?, ?, ?, ?, ?)
			`
			stmt, perr := tx.PrepareContext(ctx, rebindSQL(s.dialect, insertAppSQL))
			if perr != nil {
				return fmt.Errorf("prepare app_summary_rollups insert: %w", perr)
			}
			defer stmt.Close()
			for _, ea := range encodedApps {
				if _, ierr := stmt.ExecContext(ctx, tenantID, ea.appID, ea.team, ea.env, ea.raw, nowStr); ierr != nil {
					return fmt.Errorf("insert app_summary_rollups (%s): %w", ea.appID, ierr)
				}
			}
		}

		if _, err := s.txExec(ctx, tx, `
			INSERT INTO topology_rollups (tenant_id, payload_json, dirty, refreshed_at)
			VALUES (?, ?, ?, ?)
			ON CONFLICT(tenant_id) DO UPDATE SET
				payload_json = excluded.payload_json,
				dirty = excluded.dirty,
				refreshed_at = excluded.refreshed_at
		`, tenantID, string(topoBytes), dirtyFlag, nowStr); err != nil {
			return fmt.Errorf("upsert topology_rollups: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	// Re-check for any mutation that occurred during the DB commit window.
	concurrentWrite := dirtyFlag != 0 || s.currentRollupGen(tenantID) != genBefore
	if concurrentWrite {
		_, _ = s.exec(ctx, `UPDATE fleet_overview_rollups SET dirty = 1 WHERE tenant_id = ?`, tenantID)
		_, _ = s.exec(ctx, `UPDATE topology_rollups SET dirty = 1 WHERE tenant_id = ?`, tenantID)
		s.rollupStateMu.Lock()
		if s.rollupDirtyKnown != nil {
			s.rollupDirtyKnown[tenantID] = true
		}
		delete(s.rollupMeta, tenantID)
		s.rollupStateMu.Unlock()
	} else {
		s.rollupStateMu.Lock()
		if s.rollupDirtyKnown != nil {
			s.rollupDirtyKnown[tenantID] = false
		}
		if s.rollupMeta == nil {
			s.rollupMeta = make(map[string]rollupCacheMeta)
		}
		s.rollupMeta[tenantID] = rollupCacheMeta{
			earliestOTelUpdatedAt: earliestOTel,
			earliestVEXExpiry:     earliestVEX,
			otelTTLUsed:           s.EffectiveOTelMetricsTTL(),
		}
		s.rollupStateMu.Unlock()
	}

	durMS := time.Since(start).Milliseconds()
	return &RollupStatusResponse{
		Enabled:           s.RollupsEnabled,
		Dirty:             concurrentWrite,
		RefreshedAt:       nowStr,
		AppRollupCount:    len(encodedApps),
		OverviewCached:    true,
		TopologyCached:    true,
		RefreshDurationMS: &durMS,
	}, nil
}

// GetRollupStatus inspects materialized rollup tables for the active tenant.
func (s *Store) GetRollupStatus(ctx context.Context) (*RollupStatusResponse, error) {
	tenantID := TenantFromContext(ctx)
	st := &RollupStatusResponse{
		Enabled: s.RollupsEnabled,
		Dirty:   true,
	}

	var ovDirty int
	var ovRefreshed string
	errOv := s.queryRow(ctx, `SELECT dirty, refreshed_at FROM fleet_overview_rollups WHERE tenant_id = ?`, tenantID).Scan(&ovDirty, &ovRefreshed)
	if errOv == nil {
		st.OverviewCached = true
		st.RefreshedAt = ovRefreshed
	} else if !errors.Is(errOv, sql.ErrNoRows) {
		return nil, errOv
	}

	var topoDirty int
	var topoRefreshed string
	errTopo := s.queryRow(ctx, `SELECT dirty, refreshed_at FROM topology_rollups WHERE tenant_id = ?`, tenantID).Scan(&topoDirty, &topoRefreshed)
	if errTopo == nil {
		st.TopologyCached = true
		if st.RefreshedAt == "" || topoRefreshed > st.RefreshedAt {
			st.RefreshedAt = topoRefreshed
		}
	} else if !errors.Is(errTopo, sql.ErrNoRows) {
		return nil, errTopo
	}

	_ = s.queryRow(ctx, `SELECT COUNT(*) FROM app_summary_rollups WHERE tenant_id = ?`, tenantID).Scan(&st.AppRollupCount)

	if st.OverviewCached && st.TopologyCached && ovDirty == 0 && topoDirty == 0 {
		if !s.isRollupMetaExpired(tenantID, st.RefreshedAt, false, time.Now().UTC()) {
			st.Dirty = false
		}
	}
	return st, nil
}

func (s *Store) getOverviewFromRollup(ctx context.Context) (*OverviewResponse, error) {
	tenantID := TenantFromContext(ctx)
	now := time.Now().UTC()

	readRow := func() (*OverviewResponse, bool, error) {
		var payload, refreshedAt string
		var dirty int
		err := s.queryRow(ctx, `SELECT payload_json, dirty, refreshed_at FROM fleet_overview_rollups WHERE tenant_id = ?`, tenantID).Scan(&payload, &dirty, &refreshedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, false, nil
		}
		if err != nil {
			return nil, false, err
		}
		if dirty != 0 || s.isRollupMetaExpired(tenantID, refreshedAt, false, now) {
			return nil, false, nil
		}
		var ov OverviewResponse
		if err := json.Unmarshal([]byte(payload), &ov); err != nil {
			return nil, false, nil
		}
		normalizeOverviewDefaults(&ov)
		return &ov, true, nil
	}

	if ov, ok, err := readRow(); err != nil {
		return nil, err
	} else if ok {
		return ov, nil
	}

	if _, err := s.RefreshRollups(ctx); err != nil {
		return s.getOverviewDirect(ctx)
	}
	if ov, ok, err := readRow(); err == nil && ok {
		return ov, nil
	}
	return s.getOverviewDirect(ctx)
}

func normalizeOverviewDefaults(ov *OverviewResponse) {
	ov.ServerVersion = version.Normalized()
	if ov.SeverityCounts == nil {
		ov.SeverityCounts = map[string]int{"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
	}
	if ov.RuntimeBreakdown == nil {
		ov.RuntimeBreakdown = []CountItem{}
	}
	if ov.OSBreakdown == nil {
		ov.OSBreakdown = []CountItem{}
	}
	if ov.PlatformBreakdown == nil {
		ov.PlatformBreakdown = []CountItem{}
	}
	if ov.EnvBreakdown == nil {
		ov.EnvBreakdown = []CountItem{}
	}
	if ov.TopVulnerableApps == nil {
		ov.TopVulnerableApps = []AppSummary{}
	}
	for i := range ov.TopVulnerableApps {
		normalizeAppSummaryDefaults(&ov.TopVulnerableApps[i])
	}
}

func normalizeAppSummaryDefaults(a *AppSummary) {
	if a.Tags == nil {
		a.Tags = map[string]string{}
	}
	if a.Runtimes == nil {
		a.Runtimes = []string{}
	}
	if a.Platforms == nil {
		a.Platforms = []string{}
	}
	if a.VulnCounts == nil {
		a.VulnCounts = map[string]int{"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
	}
}

func (s *Store) isOverviewRollupClean(ctx context.Context, tenantID string, now time.Time) (bool, error) {
	var dirty int
	var refreshedAt string
	err := s.queryRow(ctx, `SELECT dirty, refreshed_at FROM fleet_overview_rollups WHERE tenant_id = ?`, tenantID).Scan(&dirty, &refreshedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if dirty != 0 || s.isRollupMetaExpired(tenantID, refreshedAt, false, now) {
		return false, nil
	}
	return true, nil
}

func (s *Store) listAppsFromRollup(ctx context.Context, envFilter, teamFilter, search string) ([]AppSummary, error) {
	tenantID := TenantFromContext(ctx)
	now := time.Now().UTC()

	clean, err := s.isOverviewRollupClean(ctx, tenantID, now)
	if err != nil {
		return nil, err
	}
	if !clean {
		if _, rerr := s.RefreshRollups(ctx); rerr != nil {
			return s.listAppsDirect(ctx, envFilter, teamFilter, search)
		}
		clean, err = s.isOverviewRollupClean(ctx, tenantID, now)
		if err != nil || !clean {
			return s.listAppsDirect(ctx, envFilter, teamFilter, search)
		}
	}

	q := `SELECT payload_json FROM app_summary_rollups WHERE tenant_id = ?`
	args := []any{tenantID}
	if envFilter != "" {
		q += ` AND LOWER(environment) = LOWER(?)`
		args = append(args, envFilter)
	}
	if teamFilter != "" {
		q += ` AND LOWER(team) = LOWER(?)`
		args = append(args, teamFilter)
	}

	rows, err := s.query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	needle := strings.ToLower(search)
	apps := []AppSummary{}
	for rows.Next() {
		var payload string
		if err := rows.Scan(&payload); err != nil {
			return nil, err
		}
		var a AppSummary
		if err := json.Unmarshal([]byte(payload), &a); err != nil {
			return s.listAppsDirect(ctx, envFilter, teamFilter, search)
		}
		normalizeAppSummaryDefaults(&a)
		if needle != "" {
			if !strings.Contains(strings.ToLower(a.Name), needle) &&
				!strings.Contains(strings.ToLower(a.Team), needle) &&
				!strings.Contains(strings.ToLower(a.BusinessUnit), needle) {
				continue
			}
		}
		apps = append(apps, a)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	sort.Slice(apps, func(i, j int) bool {
		if apps[i].Name != apps[j].Name {
			return apps[i].Name < apps[j].Name
		}
		if apps[i].Environment != apps[j].Environment {
			return apps[i].Environment < apps[j].Environment
		}
		return apps[i].ID < apps[j].ID
	})
	return apps, nil
}

func (s *Store) getServiceTopologyFromRollup(ctx context.Context) (*ServiceTopologyResponse, error) {
	tenantID := TenantFromContext(ctx)
	now := time.Now().UTC()

	readRow := func() (*ServiceTopologyResponse, bool, error) {
		var payload, refreshedAt string
		var dirty int
		err := s.queryRow(ctx, `SELECT payload_json, dirty, refreshed_at FROM topology_rollups WHERE tenant_id = ?`, tenantID).Scan(&payload, &dirty, &refreshedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, false, nil
		}
		if err != nil {
			return nil, false, err
		}
		if dirty != 0 {
			return nil, false, nil
		}
		var topo ServiceTopologyResponse
		if err := json.Unmarshal([]byte(payload), &topo); err != nil {
			return nil, false, nil
		}
		if s.isRollupMetaExpired(tenantID, refreshedAt, topo.OTelCorrelatedCount > 0, now) {
			return nil, false, nil
		}
		normalizeTopologyDefaults(&topo)
		return &topo, true, nil
	}

	if topo, ok, err := readRow(); err != nil {
		return nil, err
	} else if ok {
		return topo, nil
	}

	if _, err := s.RefreshRollups(ctx); err != nil {
		return s.getServiceTopologyDirect(ctx)
	}
	if topo, ok, err := readRow(); err == nil && ok {
		return topo, nil
	}
	return s.getServiceTopologyDirect(ctx)
}

func normalizeTopologyDefaults(topo *ServiceTopologyResponse) {
	if topo.Nodes == nil {
		topo.Nodes = []TopologyNode{}
	}
	if topo.Edges == nil {
		topo.Edges = []TopologyEdge{}
	}
	if topo.AttackPaths == nil {
		topo.AttackPaths = []AttackPath{}
	}
}

// --- Admin Rollup HTTP Handlers ---

func (s *Server) handleAdminRollupsStatus(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdminRole(w, r, "admin.rollups.status"); !ok {
		return
	}
	st, err := s.store.GetRollupStatus(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleAdminRollupsRefresh(w http.ResponseWriter, r *http.Request) {
	acc, ok := s.requireAdminRole(w, r, "admin.rollups.refresh")
	if !ok {
		return
	}
	st, err := s.store.RefreshRollups(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	var durMS int64
	if st.RefreshDurationMS != nil {
		durMS = *st.RefreshDurationMS
	}
	s.audit.Record(AuditEvent{
		Action:   "admin.rollups_refreshed",
		Actor:    s.requestActor(r),
		Role:     acc.Role,
		SourceIP: requestSourceIP(r),
		Target:   TenantFromContext(r.Context()),
		Status:   "ok",
		Details: map[string]any{
			"app_rollup_count":    st.AppRollupCount,
			"refresh_duration_ms": durMS,
			"enabled":             st.Enabled,
		},
	})
	writeJSON(w, http.StatusOK, st)
}
