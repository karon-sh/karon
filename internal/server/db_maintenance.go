package server

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// PruneResult reports counts removed by PruneStaleData.
type PruneResult struct {
	PrunedHosts     int64
	PrunedSnapshots int64
	PrunedApps      int64
}

// PruneStaleData removes expired ephemeral container pods, decommissioned hosts, orphaned apps,
// and old snapshot history while always retaining the latest snapshot per (app_id, host_id).
func (s *Store) PruneStaleData(ctx context.Context, hostTTL, podTTL, snapshotRetention time.Duration) (PruneResult, error) {
	var res PruneResult
	now := time.Now().UTC()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer tx.Rollback()

	if podTTL > 0 {
		n, err := s.pruneHostsByCutoffTx(ctx, tx, now.Add(-podTTL).Format(time.RFC3339), true)
		if err != nil {
			return res, err
		}
		res.PrunedHosts += n
	}
	if hostTTL > 0 {
		n, err := s.pruneHostsByCutoffTx(ctx, tx, now.Add(-hostTTL).Format(time.RFC3339), false)
		if err != nil {
			return res, err
		}
		res.PrunedHosts += n
	}

	s.pruneOldChangeEventsTx(ctx, tx, now, snapshotRetention)

	if res.PrunedHosts > 0 {
		n, err := s.pruneOrphanAppsTx(ctx, tx)
		if err != nil {
			return res, err
		}
		res.PrunedApps = n
	}
	if snapshotRetention > 0 {
		n, err := s.pruneOldSnapshotsTx(ctx, tx, now, snapshotRetention)
		if err != nil {
			return res, err
		}
		res.PrunedSnapshots = n
	}

	if err := tx.Commit(); err != nil {
		return res, err
	}
	if res.PrunedHosts > 0 || res.PrunedApps > 0 {
		s.MarkAllRollupsDirty(ctx)
	}
	if s.dialect == dialectSQLite && (res.PrunedSnapshots > 0 || res.PrunedHosts > 0) {
		_, _ = s.exec(ctx, `PRAGMA incremental_vacuum(200)`)
	}
	return res, nil
}

type hostChildTable struct {
	table   string
	hostCol string
}

var hostDependentTables = []hostChildTable{
	{table: "processes", hostCol: "host_id"},
	{table: "components", hostCol: "host_id"},
	{table: "tls_certs", hostCol: "host_id"},
	{table: "service_edges", hostCol: "source_host_id"},
	{table: "security_findings", hostCol: "host_id"},
}

func (s *Store) pruneHostsByCutoffTx(ctx context.Context, tx *sql.Tx, cutoff string, containersOnly bool) (int64, error) {
	platformFilter := ""
	if containersOnly {
		platformFilter = " AND h.platform IN ('kubernetes', 'docker')"
	}
	for _, child := range hostDependentTables {
		q := fmt.Sprintf(`
			DELETE FROM %s WHERE EXISTS (
				SELECT 1 FROM hosts h WHERE h.tenant_id = %s.tenant_id AND h.id = %s.%s%s AND h.last_seen_at < ?
			)
		`, child.table, child.table, child.table, child.hostCol, platformFilter)
		if _, err := s.txExec(ctx, tx, q, cutoff); err != nil {
			return 0, err
		}
	}

	hostDelete := `DELETE FROM hosts WHERE last_seen_at < ?`
	if containersOnly {
		hostDelete = `DELETE FROM hosts WHERE platform IN ('kubernetes', 'docker') AND last_seen_at < ?`
	}
	r, err := s.txExec(ctx, tx, hostDelete, cutoff)
	if err != nil {
		return 0, err
	}
	n, _ := r.RowsAffected()
	return n, nil
}

func (s *Store) pruneOldChangeEventsTx(ctx context.Context, tx *sql.Tx, now time.Time, snapshotRetention time.Duration) {
	if snapshotRetention <= 0 {
		return
	}
	evRetention := snapshotRetention
	if evRetention < 30*24*time.Hour {
		evRetention = 30 * 24 * time.Hour
	}
	evCutoff := now.Add(-evRetention).Format(time.RFC3339)
	_, _ = s.txExec(ctx, tx, `DELETE FROM change_events WHERE occurred_at < ?`, evCutoff)
}

func (s *Store) pruneOrphanAppsTx(ctx context.Context, tx *sql.Tx) (int64, error) {
	r, err := s.txExec(ctx, tx, `
		DELETE FROM apps
		WHERE NOT EXISTS (SELECT 1 FROM processes p WHERE p.tenant_id = apps.tenant_id AND p.app_id = apps.id)
		  AND NOT EXISTS (SELECT 1 FROM components c WHERE c.tenant_id = apps.tenant_id AND c.app_id = apps.id)
	`)
	if err != nil {
		return 0, err
	}
	n, _ := r.RowsAffected()
	return n, nil
}

func (s *Store) pruneOldSnapshotsTx(ctx context.Context, tx *sql.Tx, now time.Time, snapshotRetention time.Duration) (int64, error) {
	snapCutoff := now.Add(-snapshotRetention).Format(time.RFC3339)
	r, err := s.txExec(ctx, tx, `
		DELETE FROM snapshots
		WHERE collected_at < ?
		  AND id NOT IN (SELECT MAX(id) FROM snapshots GROUP BY tenant_id, app_id, host_id)
	`, snapCutoff)
	if err != nil {
		return 0, err
	}
	n, _ := r.RowsAffected()
	return n, nil
}
