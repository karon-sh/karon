package server

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

// TLSCertView represents a discovered TLS/X.509 certificate linked to an application and host.
type TLSCertView struct {
	ID              int64  `json:"id"`
	AppID           string `json:"app_id"`
	AppName         string `json:"app_name"`
	Environment     string `json:"environment"`
	Team            string `json:"team,omitempty"`
	HostID          string `json:"host_id"`
	Hostname        string `json:"hostname"`
	Port            uint32 `json:"port"`
	Source          string `json:"source"`
	SubjectCN       string `json:"subject_cn"`
	Issuer          string `json:"issuer"`
	NotBefore       string `json:"not_before"`
	NotAfter        string `json:"not_after"`
	DaysUntilExpiry int    `json:"days_until_expiry"`
	IsExpired       bool   `json:"is_expired"`
	IsSelfSigned    bool   `json:"is_self_signed"`
	SignatureAlgo   string `json:"signature_algo"`
	WeakAlgo        bool   `json:"weak_algo"`
	Status          string `json:"status"`
	ProcessName     string `json:"process_name"`
	ServedDir       string `json:"served_dir"`
	PublicKeyAlgo            string `json:"public_key_algo,omitempty"`
	KeySizeBits              int    `json:"key_size_bits,omitempty"`
	TLSVersion               string `json:"tls_version,omitempty"`
	CipherSuite              string `json:"cipher_suite,omitempty"`
	QuantumStatus            string `json:"quantum_status,omitempty"`
	KeyExchangeGroup         string `json:"key_exchange_group,omitempty"`
	HybridPQC                bool   `json:"hybrid_pqc,omitempty"`
	ChainVerified            bool   `json:"chain_verified,omitempty"`
	ChainLength              int    `json:"chain_length,omitempty"`
	ChainError               string `json:"chain_error,omitempty"`
	LegacyTLSFallback        bool   `json:"legacy_tls_fallback,omitempty"`
	LegacyTLSVersion         string `json:"legacy_tls_version,omitempty"`
	ClassicalFallbackAllowed bool   `json:"classical_fallback_allowed,omitempty"`
	HopScope                 string `json:"hop_scope,omitempty"`
	EO14412Tier              string `json:"eo14412_tier,omitempty"`
	EO14412Category          string `json:"eo14412_category,omitempty"`
	EO14412Guidance          string `json:"eo14412_guidance,omitempty"`
	InternetExposed          bool   `json:"internet_exposed,omitempty"`
	LastSeenAt               string `json:"last_seen_at"`
}

// ChangeEvent records a detected runtime, process, shadow IT, or SBOM drift event between consecutive sweeps.
type ChangeEvent struct {
	ID         int64  `json:"id"`
	OccurredAt string `json:"occurred_at"`
	AppID      string `json:"app_id"`
	AppName    string `json:"app_name"`
	HostID     string `json:"host_id"`
	Hostname   string `json:"hostname"`
	EventType  string `json:"event_type"` // runtime_changed, process_added, process_removed, shadow_detected, sbom_changed, cert_expiring
	Severity   string `json:"severity"`   // critical, warning, info
	Summary    string `json:"summary"`
	Details    string `json:"details"`
}

type priorProcessState struct {
	AppID          string
	Runtime        string
	RuntimeVersion string
	ServedDir      string
	Name           string
	IsUnmapped     bool
}

type driftEventInserter func(appID, appName, evType, sev, summary, details string)

// detectAndRecordHostDrift compares a host's previous live processes & SBOM PURLs against the incoming snapshot
// and records concrete drift events inside the same database transaction (zero false alerts on first host discovery).
func (s *Store) detectAndRecordHostDrift(
	ctx context.Context,
	tx *sql.Tx,
	hostID, hostname, defaultAppID, defaultAppName, nowStr string,
	snap *model.Snapshot,
) {
	tenantID := TenantFromContext(ctx)
	prevProcs, ok := s.loadPriorHostProcessesTx(ctx, tx, tenantID, hostID)
	if !ok {
		return
	}
	prevPURLs := s.loadPriorHostPURLsTx(ctx, tx, tenantID, hostID)
	if len(prevProcs) == 0 && len(prevPURLs) == 0 {
		return
	}

	insertEvent := func(appID, appName, evType, sev, summary, details string) {
		_, _ = s.txExec(ctx, tx, `
			INSERT INTO change_events (tenant_id, occurred_at, app_id, app_name, host_id, hostname, event_type, severity, summary, details)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, tenantID, nowStr, appID, appName, hostID, hostname, evType, sev, summary, details)
	}

	diffHostProcessesDrift(prevProcs, snap, hostname, defaultAppName, insertEvent)
	diffHostSBOMDrift(prevPURLs, snap.SBOM.Components, hostname, defaultAppID, defaultAppName, insertEvent)
}

func (s *Store) loadPriorHostProcessesTx(ctx context.Context, tx *sql.Tx, tenantID, hostID string) ([]priorProcessState, bool) {
	rows, err := tx.QueryContext(ctx, rebindSQL(s.dialect, `
		SELECT app_id, runtime, runtime_version, served_dir, name, is_unmapped
		FROM processes WHERE tenant_id = ? AND host_id = ?
	`), tenantID, hostID)
	if err != nil {
		return nil, false
	}
	defer rows.Close()
	var prevProcs []priorProcessState
	for rows.Next() {
		var p priorProcessState
		var unmapped int
		if rows.Scan(&p.AppID, &p.Runtime, &p.RuntimeVersion, &p.ServedDir, &p.Name, &unmapped) == nil {
			p.IsUnmapped = unmapped != 0
			prevProcs = append(prevProcs, p)
		}
	}
	return prevProcs, true
}

func (s *Store) loadPriorHostPURLsTx(ctx context.Context, tx *sql.Tx, tenantID, hostID string) map[string]bool {
	prevPURLs := map[string]bool{}
	cRows, err := tx.QueryContext(ctx, rebindSQL(s.dialect, `
		SELECT DISTINCT purl FROM components WHERE tenant_id = ? AND host_id = ? AND purl != ''
	`), tenantID, hostID)
	if err != nil {
		return prevPURLs
	}
	defer cRows.Close()
	for cRows.Next() {
		var p string
		if cRows.Scan(&p) == nil {
			prevPURLs[p] = true
		}
	}
	return prevPURLs
}

func diffHostProcessesDrift(prevProcs []priorProcessState, snap *model.Snapshot, hostname, defaultAppName string, insertEvent driftEventInserter) {
	prevBySlot := map[string]priorProcessState{}
	for _, pp := range prevProcs {
		prevBySlot[pp.ServedDir+"|"+pp.Runtime] = pp
	}
	newBySlot := map[string]model.ProcessInfo{}
	for _, np := range snap.Processes {
		slot := np.ServedDir + "|" + np.Runtime
		newBySlot[slot] = np
		appName := firstNonEmpty(np.AppName, defaultAppName)
		aid := makeAppID(appName, snap.App.Environment)

		if old, existed := prevBySlot[slot]; existed {
			if old.RuntimeVersion != np.RuntimeVersion && np.RuntimeVersion != "" {
				insertEvent(aid, appName, "runtime_changed", "warning",
					fmt.Sprintf("%s runtime changed on %s: %s %s → %s", appName, hostname, np.Runtime, old.RuntimeVersion, np.RuntimeVersion),
					fmt.Sprintf("Served folder: %s", firstNonEmpty(np.ServedDir, np.Cwd)))
			}
		} else if np.IsUnmapped {
			insertEvent(aid, appName, "shadow_detected", "critical",
				fmt.Sprintf("New unmapped shadow process on %s: %s %s", hostname, np.Runtime, np.RuntimeVersion),
				fmt.Sprintf("Served folder: %s · cmd: %s", firstNonEmpty(np.ServedDir, np.Cwd), np.Name))
		} else if np.Runtime != "" {
			insertEvent(aid, appName, "process_added", "info",
				fmt.Sprintf("New runtime started on %s: %s %s (%s)", hostname, np.Runtime, np.RuntimeVersion, appName),
				fmt.Sprintf("Served folder: %s", firstNonEmpty(np.ServedDir, np.Cwd)))
		}
	}
	for slot, old := range prevBySlot {
		if _, stillRunning := newBySlot[slot]; !stillRunning && old.Runtime != "" {
			insertEvent(old.AppID, defaultAppName, "process_removed", "info",
				fmt.Sprintf("Runtime stopped on %s: %s %s", hostname, old.Runtime, old.RuntimeVersion),
				fmt.Sprintf("Previous folder: %s", old.ServedDir))
		}
	}
}

func diffHostSBOMDrift(prevPURLs map[string]bool, comps []model.CycloneDXComponent, hostname, defaultAppID, defaultAppName string, insertEvent driftEventInserter) {
	newPURLs := map[string]bool{}
	var addedPURLs []string
	for _, c := range comps {
		if c.PURL == "" {
			continue
		}
		newPURLs[c.PURL] = true
		if !prevPURLs[c.PURL] {
			addedPURLs = append(addedPURLs, c.Name+"@"+c.Version)
		}
	}
	removedCount := 0
	for p := range prevPURLs {
		if !newPURLs[p] {
			removedCount++
		}
	}
	if len(addedPURLs) == 0 && removedCount == 0 {
		return
	}
	sample := addedPURLs
	if len(sample) > 5 {
		sample = sample[:5]
	}
	detail := ""
	if len(sample) > 0 {
		detail = "Added: " + strings.Join(sample, ", ")
	}
	insertEvent(defaultAppID, defaultAppName, "sbom_changed", "info",
		fmt.Sprintf("SBOM changed on %s (%s): +%d / -%d components", hostname, defaultAppName, len(addedPURLs), removedCount),
		detail)
}

// RecordChangeEvent explicitly persists a drift/change event (used by seed data and external hooks).
func (s *Store) RecordChangeEvent(ctx context.Context, ev ChangeEvent) error {
	if ev.OccurredAt == "" {
		ev.OccurredAt = time.Now().UTC().Format(time.RFC3339)
	}
	tenantID := TenantFromContext(ctx)
	_, err := s.exec(ctx, `
		INSERT INTO change_events (tenant_id, occurred_at, app_id, app_name, host_id, hostname, event_type, severity, summary, details)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, tenantID, ev.OccurredAt, ev.AppID, ev.AppName, ev.HostID, ev.Hostname, ev.EventType, ev.Severity, ev.Summary, ev.Details)
	if err == nil {
		s.MarkRollupsDirty(ctx)
	}
	return err
}

// ListChangeEvents returns recent infrastructure, runtime, shadow IT, and SBOM drift events newest-first.
func (s *Store) ListChangeEvents(ctx context.Context, eventType, appID string, limit int) ([]ChangeEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	tenantID := TenantFromContext(ctx)
	q := `SELECT id, occurred_at, app_id, app_name, host_id, hostname, event_type, severity, summary, details
	      FROM change_events WHERE tenant_id = ?`
	args := []any{tenantID}
	if eventType != "" {
		q += ` AND LOWER(event_type) = LOWER(?)`
		args = append(args, eventType)
	}
	if appID != "" {
		q += ` AND app_id = ?`
		args = append(args, appID)
	}
	q += ` ORDER BY occurred_at DESC, id DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	list := []ChangeEvent{}
	for rows.Next() {
		var ev ChangeEvent
		if err := rows.Scan(&ev.ID, &ev.OccurredAt, &ev.AppID, &ev.AppName, &ev.HostID, &ev.Hostname,
			&ev.EventType, &ev.Severity, &ev.Summary, &ev.Details); err != nil {
			return nil, err
		}
		list = append(list, ev)
	}
	return list, nil
}

// ListTLSCerts returns discovered TLS/X.509 certificates ordered by soonest expiry first.
func (s *Store) ListTLSCerts(ctx context.Context, appID string) ([]TLSCertView, error) {
	tenantID := TenantFromContext(ctx)
	q := `
		SELECT t.id, t.app_id, a.name, a.environment, a.team, t.host_id, h.hostname,
		       t.port, t.source, t.subject_cn, t.issuer, t.not_before, t.not_after,
		       t.days_until_expiry, t.is_expired, t.is_self_signed, t.signature_algo,
		       t.weak_algo, t.status, t.process_name, t.served_dir,
		       t.public_key_algo, t.key_size_bits, t.tls_version, t.cipher_suite, t.quantum_status,
		       t.last_seen_at
		FROM tls_certs t
		JOIN apps a ON t.app_id = a.id AND a.tenant_id = t.tenant_id
		JOIN hosts h ON t.host_id = h.id AND h.tenant_id = t.tenant_id
		WHERE t.tenant_id = ?
	`
	args := []any{tenantID}
	if appID != "" {
		q += ` AND t.app_id = ?`
		args = append(args, appID)
	}
	q += ` ORDER BY t.is_expired DESC, t.days_until_expiry ASC, t.subject_cn ASC`

	rows, err := s.query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []TLSCertView{}
	for rows.Next() {
		var cv TLSCertView
		var expInt, selfInt, weakInt int
		if err := rows.Scan(&cv.ID, &cv.AppID, &cv.AppName, &cv.Environment, &cv.Team, &cv.HostID, &cv.Hostname,
			&cv.Port, &cv.Source, &cv.SubjectCN, &cv.Issuer, &cv.NotBefore, &cv.NotAfter,
			&cv.DaysUntilExpiry, &expInt, &selfInt, &cv.SignatureAlgo,
			&weakInt, &cv.Status, &cv.ProcessName, &cv.ServedDir,
			&cv.PublicKeyAlgo, &cv.KeySizeBits, &cv.TLSVersion, &cv.CipherSuite, &cv.QuantumStatus,
			&cv.LastSeenAt); err != nil {
			return nil, err
		}
		cv.IsExpired = expInt != 0
		cv.IsSelfSigned = selfInt != 0
		cv.WeakAlgo = weakInt != 0
		if cv.QuantumStatus == "" {
			cv.QuantumStatus = classifyServerQuantumStatus(cv.PublicKeyAlgo, cv.KeySizeBits, cv.SignatureAlgo, cv.WeakAlgo, cv.TLSVersion)
		}
		out = append(out, cv)
	}
	return out, nil
}

// ListAllCVEIDs returns all distinct stored CVE-* IDs for EPSS probability enrichment.
func (s *Store) ListAllCVEIDs(ctx context.Context) ([]string, error) {
	rows, err := s.query(ctx, `SELECT id FROM vulnerabilities WHERE UPPER(id) LIKE 'CVE-%'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	return ids, nil
}

// UpdateEPSSScores persists FIRST.org EPSS probability scores & percentiles for stored CVEs.
func (s *Store) UpdateEPSSScores(ctx context.Context, scores map[string]EPSSScore) error {
	for id, sc := range scores {
		_, _ = s.exec(ctx, `UPDATE vulnerabilities SET epss_score = ?, epss_percentile = ? WHERE id = ?`,
			sc.Score, sc.Percentile, id)
	}
	if len(scores) > 0 {
		s.MarkAllRollupsDirty(ctx)
	}
	return nil
}
