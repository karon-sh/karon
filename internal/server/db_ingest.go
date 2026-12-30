package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

func makeAppID(name, env string) string {
	n := strings.TrimSpace(name)
	if n == "" {
		n = "unnamed"
	}
	e := strings.TrimSpace(env)
	if e == "" {
		e = "default"
	}
	return strings.ToLower(n + "::" + e)
}

// IngestSnapshot persists a full agent snapshot (app, host, processes, SBOM components)
// atomically inside a single database transaction.
func (s *Store) IngestSnapshot(ctx context.Context, snap *model.Snapshot) (string, error) {
	if snap.CollectedAt.IsZero() {
		snap.CollectedAt = time.Now().UTC()
	}
	nowStr := snap.CollectedAt.UTC().Format(time.RFC3339)
	hostID := SnapshotHostID(snap)
	defaultAppID := makeAppID(snap.App.Name, snap.App.Environment)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()

	tenantID := TenantFromContext(ctx)
	if err := s.ApplyPostgresTenantSession(ctx, tx); err != nil {
		return "", fmt.Errorf("apply postgres tenant session: %w", err)
	}

	if err := s.upsertHostTx(ctx, tx, tenantID, hostID, snap, nowStr); err != nil {
		return "", err
	}

	appsToUpsert, dirToAppID, snapshotAppID := resolveSnapshotApps(snap, defaultAppID)

	// Detect drift against previous sweep BEFORE replacing current host state
	s.detectAndRecordHostDrift(ctx, tx, hostID, snap.Host.Hostname, defaultAppID, snap.App.Name, nowStr, snap)

	if err := s.clearHostStateTx(ctx, tx, tenantID, hostID); err != nil {
		return "", err
	}
	if err := s.upsertAppsTx(ctx, tx, tenantID, appsToUpsert, snap.App.Tags, nowStr); err != nil {
		return "", err
	}
	if err := s.insertProcessesTx(ctx, tx, tenantID, hostID, snap, nowStr); err != nil {
		return "", err
	}
	if err := s.insertComponentsTx(ctx, tx, tenantID, hostID, defaultAppID, appsToUpsert, dirToAppID, snap, nowStr); err != nil {
		return "", err
	}
	if err := s.insertTLSCertsTx(ctx, tx, tenantID, hostID, defaultAppID, dirToAppID, snap, nowStr); err != nil {
		return "", err
	}
	if err := s.insertServiceEdgesTx(ctx, tx, tenantID, hostID, snap, nowStr); err != nil {
		return "", err
	}
	if err := s.insertSecurityFindingsTx(ctx, tx, tenantID, hostID, defaultAppID, dirToAppID, snap, nowStr); err != nil {
		return "", err
	}
	if err := s.insertSnapshotHistoryTx(ctx, tx, tenantID, hostID, snapshotAppID, snap, nowStr); err != nil {
		return "", err
	}

	if err := tx.Commit(); err != nil {
		return "", err
	}
	s.MarkRollupsDirty(ctx)
	// Automatically verify any active/completed remediation campaigns targeting the ingested app(s)
	for aid := range appsToUpsert {
		s.VerifyCampaignsForApp(ctx, aid)
	}
	// Throttle automatic daily_metrics aggregation to at most once every 5 minutes under high fleet ingest load
	nowUnix := time.Now().UTC().Unix()
	prevUnix := s.lastMetricsAt.Load()
	if prevUnix == 0 || nowUnix-prevUnix >= 300 {
		if s.lastMetricsAt.CompareAndSwap(prevUnix, nowUnix) {
			_ = s.RecordDailyMetrics(ctx)
		}
	}
	return snapshotAppID, nil
}

func (s *Store) upsertHostTx(ctx context.Context, tx *sql.Tx, tenantID, hostID string, snap *model.Snapshot, nowStr string) error {
	ipsJSON, _ := json.Marshal(snap.Host.IPAddresses)
	_, err := s.txExec(ctx, tx, `
		INSERT INTO hosts (id, hostname, os, os_name, os_version, os_distro, kernel_version, arch, platform,
		                   container_id, k8s_namespace, k8s_pod, k8s_node, ip_addresses_json, cpus, memory_mb, last_seen_at, tenant_id)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(tenant_id, id) DO UPDATE SET
			hostname=excluded.hostname, os=excluded.os, os_name=excluded.os_name, os_version=excluded.os_version,
			os_distro=excluded.os_distro, kernel_version=excluded.kernel_version, arch=excluded.arch,
			platform=excluded.platform, container_id=excluded.container_id, k8s_namespace=excluded.k8s_namespace,
			k8s_pod=excluded.k8s_pod, k8s_node=excluded.k8s_node, ip_addresses_json=excluded.ip_addresses_json,
			cpus=excluded.cpus, memory_mb=excluded.memory_mb, last_seen_at=excluded.last_seen_at
	`, hostID, snap.Host.Hostname, snap.Host.OS, snap.Host.OSName, snap.Host.OSVersion, snap.Host.OSDistro,
		snap.Host.KernelVersion, snap.Host.Arch, snap.Host.Platform, snap.Host.ContainerID,
		snap.Host.K8sNamespace, snap.Host.K8sPod, snap.Host.K8sNode, string(ipsJSON),
		snap.Host.CPUs, snap.Host.MemoryMB, nowStr, tenantID)
	if err != nil {
		return fmt.Errorf("upsert host: %w", err)
	}
	return nil
}

// resolveSnapshotApps collects all logical applications represented in snap (default app plus any per-process overrides)
// and computes the directory-to-app map and deterministic snapshot history attribution app ID.
func resolveSnapshotApps(snap *model.Snapshot, defaultAppID string) (map[string]model.AppMeta, map[string]string, string) {
	appsToUpsert := map[string]model.AppMeta{}
	dirToAppID := map[string]string{}
	for _, p := range snap.Processes {
		appName := snap.App.Name
		if p.AppName != "" {
			appName = p.AppName
		}
		aid := makeAppID(appName, snap.App.Environment)
		if _, exists := appsToUpsert[aid]; !exists {
			meta := snap.App
			meta.Name = appName
			appsToUpsert[aid] = meta
		}
		if p.ServedDir != "" {
			dirToAppID[p.ServedDir] = aid
		}
	}
	if len(appsToUpsert) == 0 {
		appsToUpsert[defaultAppID] = snap.App
	} else {
		for _, c := range snap.SBOM.Components {
			appProp := c.GetProperty("karon:app")
			if appProp != "" {
				if _, mapped := appsToUpsert[makeAppID(appProp, snap.App.Environment)]; mapped {
					continue
				}
			}
			if _, mapped := dirToAppID[c.GetProperty("karon:source_dir")]; !mapped {
				appsToUpsert[defaultAppID] = snap.App
				break
			}
		}
		for _, tc := range snap.TLSCerts {
			if _, mapped := dirToAppID[tc.ServedDir]; !mapped {
				appsToUpsert[defaultAppID] = snap.App
				break
			}
		}
	}
	snapshotAppID := defaultAppID
	if _, ok := appsToUpsert[snapshotAppID]; !ok {
		// Multi-function serverless / pure-mapped host: attribute snapshot history row to first active child app (deterministically)
		childIDs := make([]string, 0, len(appsToUpsert))
		for aid := range appsToUpsert {
			childIDs = append(childIDs, aid)
		}
		sort.Strings(childIDs)
		snapshotAppID = childIDs[0]
	}
	return appsToUpsert, dirToAppID, snapshotAppID
}

// clearHostStateTx clears prior processes, components, certs, edges, and findings for (tenant_id, host_id)
// so stopped workloads on shared VMs never linger as ghosts.
func (s *Store) clearHostStateTx(ctx context.Context, tx *sql.Tx, tenantID, hostID string) error {
	for _, stmt := range []string{
		`DELETE FROM processes WHERE tenant_id = ? AND host_id = ?`,
		`DELETE FROM components WHERE tenant_id = ? AND host_id = ?`,
		`DELETE FROM tls_certs WHERE tenant_id = ? AND host_id = ?`,
		`DELETE FROM service_edges WHERE tenant_id = ? AND source_host_id = ?`,
		`DELETE FROM security_findings WHERE tenant_id = ? AND host_id = ?`,
	} {
		if _, err := s.txExec(ctx, tx, stmt, tenantID, hostID); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) upsertAppsTx(ctx context.Context, tx *sql.Tx, tenantID string, appsToUpsert map[string]model.AppMeta, tags map[string]string, nowStr string) error {
	tagsJSON, _ := json.Marshal(tags)
	if tags == nil {
		tagsJSON = []byte("{}")
	}
	for aid, meta := range appsToUpsert {
		crit := meta.Criticality
		if crit == "" {
			crit = "tier-2"
		}
		_, err := s.txExec(ctx, tx, `
			INSERT INTO apps (id, name, environment, team, owner, business_unit, criticality, tags_json, last_seen_at, tenant_id)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(tenant_id, id) DO UPDATE SET
				team=excluded.team, owner=excluded.owner, business_unit=excluded.business_unit,
				criticality=excluded.criticality, tags_json=excluded.tags_json, last_seen_at=excluded.last_seen_at
		`, aid, meta.Name, meta.Environment, meta.Team, meta.Owner, meta.BusinessUnit, crit, string(tagsJSON), nowStr, tenantID)
		if err != nil {
			return fmt.Errorf("upsert app %s: %w", aid, err)
		}
	}
	return nil
}

func (s *Store) insertProcessesTx(ctx context.Context, tx *sql.Tx, tenantID, hostID string, snap *model.Snapshot, nowStr string) error {
	if len(snap.Processes) == 0 {
		return nil
	}
	const insertSQL = `
		INSERT INTO processes (tenant_id, app_id, host_id, pid, ppid, user_name, name, exe, cmdline, cwd, served_dir,
		                       entrypoint, runtime, runtime_version, runtime_detail, framework,
		                       listening_ports_json, listening_bindings_json, exposure, memory_rss_mb, started_at, artifact_modified_at, is_unmapped,
		                       git_repo, git_commit, image_ref, image_spec, image_signed, last_seen_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`
	var stmt *sql.Stmt
	if len(snap.Processes) > 1 {
		var err error
		stmt, err = tx.PrepareContext(ctx, rebindSQL(s.dialect, insertSQL))
		if err != nil {
			return fmt.Errorf("prepare insert process: %w", err)
		}
		defer stmt.Close()
	}

	for _, p := range snap.Processes {
		appName := snap.App.Name
		if p.AppName != "" {
			appName = p.AppName
		}
		aid := makeAppID(appName, snap.App.Environment)
		portsJSON, _ := json.Marshal(p.ListeningPorts)
		if p.ListeningPorts == nil {
			portsJSON = []byte("[]")
		}
		bindingsJSON, _ := json.Marshal(p.ListeningBindings)
		if p.ListeningBindings == nil {
			bindingsJSON = []byte("[]")
		}
		exp := p.Exposure
		if exp == "" {
			if len(p.ListeningPorts) > 0 {
				exp = "network"
			} else {
				exp = "none"
			}
		}
		startedStr := ""
		if !p.StartedAt.IsZero() {
			startedStr = p.StartedAt.UTC().Format(time.RFC3339)
		}
		artifactModStr := ""
		if !p.ArtifactModifiedAt.IsZero() {
			artifactModStr = p.ArtifactModifiedAt.UTC().Format(time.RFC3339)
		}
		unmappedInt := 0
		if p.IsUnmapped {
			unmappedInt = 1
		}
		imgSignedInt := -1
		if p.ImageSigned != nil {
			if *p.ImageSigned {
				imgSignedInt = 1
			} else {
				imgSignedInt = 0
			}
		}
		args := []any{tenantID, aid, hostID, p.PID, p.PPID, p.User, p.Name, p.Exe, p.Cmdline, p.Cwd, p.ServedDir,
			p.Entrypoint, p.Runtime, p.RuntimeVersion, p.RuntimeDetail, p.Framework,
			string(portsJSON), string(bindingsJSON), exp, p.MemoryRSSMB, startedStr, artifactModStr, unmappedInt,
			p.GitRepo, p.GitCommit, p.ImageRef, p.ImageSpec, imgSignedInt, nowStr}
		var err error
		if stmt != nil {
			_, err = stmt.ExecContext(ctx, args...)
		} else {
			_, err = s.txExec(ctx, tx, insertSQL, args...)
		}
		if err != nil {
			return fmt.Errorf("insert process: %w", err)
		}
	}
	return nil
}

func (s *Store) insertComponentsTx(ctx context.Context, tx *sql.Tx, tenantID, hostID, defaultAppID string, appsToUpsert map[string]model.AppMeta, dirToAppID map[string]string, snap *model.Snapshot, nowStr string) error {
	if len(snap.SBOM.Components) == 0 {
		return nil
	}
	const insertSQL = `
		INSERT INTO components (tenant_id, app_id, host_id, type, group_name, name, version, purl, ecosystem, source_dir, scanner, license_id, license_risk, loaded_in_memory, last_seen_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`
	var stmt *sql.Stmt
	if len(snap.SBOM.Components) > 1 {
		var err error
		stmt, err = tx.PrepareContext(ctx, rebindSQL(s.dialect, insertSQL))
		if err != nil {
			return fmt.Errorf("prepare insert component: %w", err)
		}
		defer stmt.Close()
	}

	for _, c := range snap.SBOM.Components {
		srcDir := c.GetProperty("karon:source_dir")
		eco := c.GetProperty("karon:ecosystem")
		scanner := c.GetProperty("karon:scanner")
		lic := c.PrimaryLicense()
		licRisk := ClassifyLicenseRisk(lic).Risk
		aid := defaultAppID
		if appProp := c.GetProperty("karon:app"); appProp != "" {
			if candidate := makeAppID(appProp, snap.App.Environment); appsToUpsert[candidate].Name != "" {
				aid = candidate
			}
		} else if mapped, ok := dirToAppID[srcDir]; ok {
			aid = mapped
		}
		loadedInt := 0
		if strings.EqualFold(c.GetProperty("karon:loaded_in_memory"), "true") {
			loadedInt = 1
		}
		args := []any{tenantID, aid, hostID, c.Type, c.Group, c.Name, c.Version, c.PURL, eco, srcDir, scanner, lic, licRisk, loadedInt, nowStr}
		var err error
		if stmt != nil {
			_, err = stmt.ExecContext(ctx, args...)
		} else {
			_, err = s.txExec(ctx, tx, insertSQL, args...)
		}
		if err != nil {
			return fmt.Errorf("insert component: %w", err)
		}
	}
	return nil
}

func (s *Store) insertTLSCertsTx(ctx context.Context, tx *sql.Tx, tenantID, hostID, defaultAppID string, dirToAppID map[string]string, snap *model.Snapshot, nowStr string) error {
	for _, tc := range snap.TLSCerts {
		aid := defaultAppID
		if mapped, ok := dirToAppID[tc.ServedDir]; ok {
			aid = mapped
		}
		expInt, selfInt, weakInt := 0, 0, 0
		if tc.IsExpired {
			expInt = 1
		}
		if tc.IsSelfSigned {
			selfInt = 1
		}
		if tc.WeakAlgo {
			weakInt = 1
		}
		qStatus := strings.TrimSpace(tc.QuantumStatus)
		if qStatus == "" {
			qStatus = classifyServerQuantumStatus(tc.PublicKeyAlgo, tc.KeySizeBits, tc.SignatureAlgo, tc.WeakAlgo, tc.TLSVersion)
		}
		_, err := s.txExec(ctx, tx, `
			INSERT INTO tls_certs (tenant_id, app_id, host_id, port, source, subject_cn, issuer, not_before, not_after,
			                       days_until_expiry, is_expired, is_self_signed, signature_algo, weak_algo,
			                       status, process_name, served_dir,
			                       public_key_algo, key_size_bits, tls_version, cipher_suite, quantum_status, last_seen_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, tenantID, aid, hostID, tc.Port, tc.Source, tc.SubjectCN, tc.Issuer, tc.NotBefore, tc.NotAfter,
			tc.DaysUntilExpiry, expInt, selfInt, tc.SignatureAlgo, weakInt, tc.Status, tc.ProcessName, tc.ServedDir,
			tc.PublicKeyAlgo, tc.KeySizeBits, tc.TLSVersion, tc.CipherSuite, qStatus, nowStr)
		if err != nil {
			return fmt.Errorf("insert tls cert: %w", err)
		}
	}
	return nil
}

func (s *Store) insertServiceEdgesTx(ctx context.Context, tx *sql.Tx, tenantID, hostID string, snap *model.Snapshot, nowStr string) error {
	seenEdge := map[string]bool{}
	for _, p := range snap.Processes {
		appName := snap.App.Name
		if p.AppName != "" {
			appName = p.AppName
		}
		aid := makeAppID(appName, snap.App.Environment)
		for _, oc := range p.OutboundConns {
			if oc.RemoteIP == "" && oc.RemoteHost == "" {
				continue
			}
			proto := oc.Protocol
			if proto == "" {
				proto = "tcp"
			}
			key := fmt.Sprintf("%s|%s|%s|%d", aid, oc.RemoteIP, oc.RemoteHost, oc.RemotePort)
			if seenEdge[key] {
				continue
			}
			seenEdge[key] = true
			_, err := s.txExec(ctx, tx, `
				INSERT INTO service_edges (tenant_id, source_app_id, source_host_id, target_app_id, target_ip, target_host, target_port, protocol, last_seen_at)
				VALUES (?, ?, ?, '', ?, ?, ?, ?, ?)
			`, tenantID, aid, hostID, oc.RemoteIP, oc.RemoteHost, oc.RemotePort, proto, nowStr)
			if err != nil {
				return fmt.Errorf("insert service edge: %w", err)
			}
		}
	}
	return nil
}

func (s *Store) insertSecurityFindingsTx(ctx context.Context, tx *sql.Tx, tenantID, hostID, defaultAppID string, dirToAppID map[string]string, snap *model.Snapshot, nowStr string) error {
	for _, sf := range snap.SecurityFindings {
		aid := defaultAppID
		if sf.AppName != "" {
			aid = makeAppID(sf.AppName, snap.App.Environment)
		} else if mapped, ok := dirToAppID[sf.ServedDir]; ok {
			aid = mapped
		}
		_, err := s.txExec(ctx, tx, `
			INSERT INTO security_findings (tenant_id, app_id, host_id, check_id, severity, title, detail, remediation, pid, process_name, served_dir, last_seen_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, tenantID, aid, hostID, sf.CheckID, strings.ToUpper(sf.Severity), sf.Title, sf.Detail, sf.Remediation, sf.PID, sf.ProcessName, sf.ServedDir, nowStr)
		if err != nil {
			return fmt.Errorf("insert security finding: %w", err)
		}
	}
	return nil
}

func (s *Store) insertSnapshotHistoryTx(ctx context.Context, tx *sql.Tx, tenantID, hostID, snapshotAppID string, snap *model.Snapshot, nowStr string) error {
	// Record Snapshot history with SBOM SHA-256 deduplication (avoids unbounded disk growth on steady-state fleets)
	sbomJSON, _ := json.Marshal(snap.SBOM)
	sum := sha256.Sum256(sbomJSON)
	sbomHash := hex.EncodeToString(sum[:])

	var prevHash string
	_ = s.txQueryRow(ctx, tx, `
		SELECT sbom_sha256 FROM snapshots
		WHERE tenant_id = ? AND app_id = ? AND host_id = ?
		ORDER BY id DESC LIMIT 1
	`, tenantID, snapshotAppID, hostID).Scan(&prevHash)

	storedSBOM := string(sbomJSON)
	if prevHash != "" && prevHash == sbomHash {
		storedSBOM = "" // Unchanged SBOM since previous sweep; omit duplicate blob
	}

	syftInt := 0
	if snap.Scanner.SyftAvailable {
		syftInt = 1
	}
	_, err := s.txExec(ctx, tx, `
		INSERT INTO snapshots (tenant_id, agent_id, app_id, host_id, collected_at, syft_available, syft_version, duration_ms, raw_sbom_json, sbom_sha256)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, tenantID, snap.AgentID, snapshotAppID, hostID, nowStr, syftInt, snap.Scanner.SyftVersion, snap.Scanner.DurationMS, storedSBOM, sbomHash)
	if err != nil {
		return fmt.Errorf("insert snapshot: %w", err)
	}
	return nil
}
