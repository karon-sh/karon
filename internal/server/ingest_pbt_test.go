package server

import (
	"context"
	"fmt"
	"sort"
	"testing"
	"time"

	"github.com/karon-sh/karon/internal/model"
	"pgregory.net/rapid"
)

type hostSnapshotModel struct {
	procs  []string // sorted "appID|pid|name|runtime|ver"
	comps  []string // sorted "appID|name|ver|purl"
	certs  int
	edges  int
	finds  int
	last   *model.Snapshot
}

type ingestStateMachine struct {
	store     *Store
	ctx       context.Context
	byHost    map[string]*hostSnapshotModel
	snapCount int
	stepSeq   int
	dirty     bool
}

func (m *ingestStateMachine) init(t *rapid.T, store *Store) {
	m.store = store
	m.ctx = context.Background()
	m.byHost = map[string]*hostSnapshotModel{}
	m.snapCount = 0
	m.stepSeq = 0
	m.dirty = false
	tx, err := m.store.db.BeginTx(m.ctx, nil)
	if err != nil {
		t.Fatalf("reset begin: %v", err)
	}
	for _, tbl := range []string{"processes", "components", "tls_certs", "service_edges", "security_findings", "snapshots", "change_events", "apps", "hosts"} {
		if _, err := tx.ExecContext(m.ctx, "DELETE FROM "+tbl); err != nil {
			_ = tx.Rollback()
			t.Fatalf("reset %s: %v", tbl, err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("reset commit: %v", err)
	}
}

func (m *ingestStateMachine) IngestNew(t *rapid.T) {
	if m.stepSeq >= 6 {
		return
	}
	m.stepSeq++
	m.dirty = true
	hostID := rapid.SampledFrom([]string{"vm-01", "vm-02", "vm-03"}).Draw(t, "hostID")
	appName := rapid.SampledFrom([]string{"checkout", "billing", "catalog"}).Draw(t, "appName")
	env := rapid.SampledFrom([]string{"prod", "staging"}).Draw(t, "env")
	defaultAppID := makeAppID(appName, env)

	nProcs := rapid.IntRange(0, 4).Draw(t, "nProcs")
	procs := make([]model.ProcessInfo, 0, nProcs)
	wantProcs := make([]string, 0, nProcs)
	dirToApp := map[string]string{}
	appsInSnap := map[string]bool{}
	seenEdges := map[string]bool{}

	for i := 0; i < nProcs; i++ {
		override := rapid.SampledFrom([]string{"", "worker-svc", "admin-ui"}).Draw(t, fmt.Sprintf("pApp_%d", i))
		effName := appName
		if override != "" {
			effName = override
		}
		aid := makeAppID(effName, env)
		appsInSnap[aid] = true
		servedDir := fmt.Sprintf("/srv/%s-%d", effName, i)
		dirToApp[servedDir] = aid

		rt := rapid.SampledFrom([]string{"java", "nodejs", "python", "go"}).Draw(t, fmt.Sprintf("rt_%d", i))
		ver := rapid.SampledFrom([]string{"17.0.9", "20.11.0", "3.12.2", "1.26.0"}).Draw(t, fmt.Sprintf("ver_%d", i))
		pid := int32(2000 + m.stepSeq*10 + i)
		var outConns []model.OutboundConnection
		if rapid.Bool().Draw(t, fmt.Sprintf("hasEdge_%d", i)) {
			port := rapid.SampledFrom([]uint32{5432, 6379, 9092}).Draw(t, fmt.Sprintf("port_%d", i))
			outConns = append(outConns, model.OutboundConnection{
				RemoteIP:   "10.0.0.5",
				RemotePort: port,
				Protocol:   "tcp",
			})
			seenEdges[fmt.Sprintf("%s|10.0.0.5||%d", aid, port)] = true
		}
		procs = append(procs, model.ProcessInfo{
			PID:            pid,
			AppName:        override,
			Name:           rt,
			Runtime:        rt,
			RuntimeVersion: ver,
			ServedDir:      servedDir,
			ListeningPorts: []uint32{8080},
			OutboundConns:  outConns,
		})
		wantProcs = append(wantProcs, fmt.Sprintf("%s|%d|%s|%s|%s", aid, pid, rt, rt, ver))
	}

	nComps := rapid.IntRange(0, 5).Draw(t, "nComps")
	comps := make([]model.CycloneDXComponent, 0, nComps)
	wantComps := make([]string, 0, nComps)
	for i := 0; i < nComps; i++ {
		cName := rapid.SampledFrom([]string{"lodash", "express", "jackson-core", "requests", "urllib3"}).Draw(t, fmt.Sprintf("cName_%d", i))
		cVer := rapid.SampledFrom([]string{"1.0.0", "2.1.0", "3.4.5"}).Draw(t, fmt.Sprintf("cVer_%d", i))
		purl := fmt.Sprintf("pkg:npm/%s@%s", cName, cVer)
		srcDir := "/srv/" + appName
		if len(procs) > 0 && rapid.Bool().Draw(t, fmt.Sprintf("useProcDir_%d", i)) {
			srcDir = procs[i%len(procs)].ServedDir
		}
		aid := defaultAppID
		if mapped, ok := dirToApp[srcDir]; ok {
			aid = mapped
		}
		comps = append(comps, model.CycloneDXComponent{
			Type:    "library",
			Name:    cName,
			Version: cVer,
			PURL:    purl,
			Properties: []model.CycloneDXProperty{
				{Name: "karon:ecosystem", Value: "npm"},
				{Name: "karon:source_dir", Value: srcDir},
			},
		})
		wantComps = append(wantComps, fmt.Sprintf("%s|%s|%s|%s", aid, cName, cVer, purl))
	}

	var certs []model.TLSCertInfo
	if rapid.Bool().Draw(t, "hasCert") {
		certs = append(certs, model.TLSCertInfo{
			Port: 8443, SubjectCN: hostID + ".internal", Status: "valid", DaysUntilExpiry: 90,
		})
	}
	var findings []model.SecurityFinding
	if rapid.Bool().Draw(t, "hasFinding") {
		findings = append(findings, model.SecurityFinding{
			CheckID: "running-as-root", Severity: "HIGH", Title: "Root process",
		})
	}

	snap := &model.Snapshot{
		SchemaVersion:    "1.0",
		AgentID:          "ag-" + hostID,
		CollectedAt:      time.Now().UTC().Add(time.Duration(m.stepSeq) * time.Second),
		App:              model.AppMeta{Name: appName, Environment: env, Team: "core"},
		Host:             model.HostInfo{Hostname: hostID, MachineID: hostID, OS: "linux", Platform: "vm"},
		Processes:        procs,
		SBOM:             model.CycloneDXBOM{BOMFormat: "CycloneDX", SpecVersion: "1.5", Components: comps},
		TLSCerts:         certs,
		SecurityFindings: findings,
	}

	if _, err := m.store.IngestSnapshot(m.ctx, snap); err != nil {
		t.Fatalf("IngestSnapshot(%s): %v", hostID, err)
	}

	sort.Strings(wantProcs)
	sort.Strings(wantComps)
	m.byHost[hostID] = &hostSnapshotModel{
		procs: wantProcs,
		comps: wantComps,
		certs: len(certs),
		edges: len(seenEdges),
		finds: len(findings),
		last:  snap,
	}
	m.snapCount++
}

func (m *ingestStateMachine) ReingestIdentical(t *rapid.T) {
	if m.stepSeq >= 6 || len(m.byHost) == 0 {
		return
	}
	m.dirty = true
	hosts := make([]string, 0, len(m.byHost))
	for h := range m.byHost {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	hostID := rapid.SampledFrom(hosts).Draw(t, "reingestHost")
	prev := m.byHost[hostID]

	// Clone snapshot with a newer timestamp but identical content -> must be state-idempotent & deduplicate SBOM JSON
	dup := *prev.last
	m.stepSeq++
	dup.CollectedAt = time.Now().UTC().Add(time.Duration(m.stepSeq) * time.Second)

	if _, err := m.store.IngestSnapshot(m.ctx, &dup); err != nil {
		t.Fatalf("ReingestIdentical(%s): %v", hostID, err)
	}
	m.snapCount++

	// Verify latest snapshot row for this host omitted duplicate raw_sbom_json via SHA-256 dedup
	var rawSBOM string
	if err := m.store.queryRow(m.ctx, `SELECT raw_sbom_json FROM snapshots WHERE host_id = ? ORDER BY id DESC LIMIT 1`, hostID).Scan(&rawSBOM); err != nil {
		t.Fatalf("query latest snapshot raw_sbom_json: %v", err)
	}
	if rawSBOM != "" {
		t.Fatalf("expected SHA-256 SBOM dedup to store empty raw_sbom_json on identical re-ingest, got len=%d", len(rawSBOM))
	}
}

func (m *ingestStateMachine) Check(t *rapid.T) {
	if !m.dirty {
		return
	}
	m.dirty = false
	// Fast per-step invariant: monotonic snapshot count + exact process & component cardinalities.
	var dbSnaps, dbProcs, dbComps int
	if err := m.store.queryRow(m.ctx, `SELECT COUNT(*) FROM snapshots`).Scan(&dbSnaps); err != nil {
		t.Fatalf("count snapshots: %v", err)
	}
	if dbSnaps != m.snapCount {
		t.Fatalf("snapshot count mismatch: db=%d model=%d", dbSnaps, m.snapCount)
	}
	wantProcs, wantComps := 0, 0
	for _, h := range m.byHost {
		wantProcs += len(h.procs)
		wantComps += len(h.comps)
	}
	_ = m.store.queryRow(m.ctx, `SELECT COUNT(*) FROM processes`).Scan(&dbProcs)
	_ = m.store.queryRow(m.ctx, `SELECT COUNT(*) FROM components`).Scan(&dbComps)
	if dbProcs != wantProcs || dbComps != wantComps {
		t.Fatalf("step cardinality mismatch: procs=%d/%d comps=%d/%d", dbProcs, wantProcs, dbComps, wantComps)
	}
}

func (m *ingestStateMachine) checkAll(t *rapid.T) {
	// 1. Snapshot count grows strictly monotonically
	var dbSnaps int
	if err := m.store.queryRow(m.ctx, `SELECT COUNT(*) FROM snapshots`).Scan(&dbSnaps); err != nil {
		t.Fatalf("count snapshots: %v", err)
	}
	if dbSnaps != m.snapCount {
		t.Fatalf("snapshot count mismatch: db=%d model=%d", dbSnaps, m.snapCount)
	}

	// 2. Active processes & components match exact union of latest snapshot per host (zero stale ghosts)
	var wantProcs, wantComps []string
	wantCerts, wantEdges, wantFinds := 0, 0, 0
	for _, h := range m.byHost {
		wantProcs = append(wantProcs, h.procs...)
		wantComps = append(wantComps, h.comps...)
		wantCerts += h.certs
		wantEdges += h.edges
		wantFinds += h.finds
	}
	sort.Strings(wantProcs)
	sort.Strings(wantComps)

	var gotProcs []string
	rows, err := m.store.query(m.ctx, `SELECT app_id, pid, name, runtime, runtime_version FROM processes`)
	if err != nil {
		t.Fatalf("query processes: %v", err)
	}
	for rows.Next() {
		var aid, name, rt, ver string
		var pid int32
		if err := rows.Scan(&aid, &pid, &name, &rt, &ver); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		gotProcs = append(gotProcs, fmt.Sprintf("%s|%d|%s|%s|%s", aid, pid, name, rt, ver))
	}
	rows.Close()
	sort.Strings(gotProcs)
	if len(gotProcs) != len(wantProcs) {
		t.Fatalf("active processes count mismatch: got=%d want=%d", len(gotProcs), len(wantProcs))
	}
	for i := range wantProcs {
		if gotProcs[i] != wantProcs[i] {
			t.Fatalf("active process mismatch at %d: got=%q want=%q", i, gotProcs[i], wantProcs[i])
		}
	}

	var gotComps []string
	cRows, err := m.store.query(m.ctx, `SELECT app_id, name, version, purl FROM components`)
	if err != nil {
		t.Fatalf("query components: %v", err)
	}
	for cRows.Next() {
		var aid, name, ver, purl string
		if err := cRows.Scan(&aid, &name, &ver, &purl); err != nil {
			cRows.Close()
			t.Fatal(err)
		}
		gotComps = append(gotComps, fmt.Sprintf("%s|%s|%s|%s", aid, name, ver, purl))
	}
	cRows.Close()
	sort.Strings(gotComps)
	if len(gotComps) != len(wantComps) {
		t.Fatalf("active components count mismatch: got=%d want=%d", len(gotComps), len(wantComps))
	}
	for i := range wantComps {
		if gotComps[i] != wantComps[i] {
			t.Fatalf("active component mismatch at %d: got=%q want=%q", i, gotComps[i], wantComps[i])
		}
	}

	var dbCerts, dbEdges, dbFinds int
	_ = m.store.queryRow(m.ctx, `SELECT COUNT(*) FROM tls_certs`).Scan(&dbCerts)
	_ = m.store.queryRow(m.ctx, `SELECT COUNT(*) FROM service_edges`).Scan(&dbEdges)
	_ = m.store.queryRow(m.ctx, `SELECT COUNT(*) FROM security_findings`).Scan(&dbFinds)
	if dbCerts != wantCerts || dbEdges != wantEdges || dbFinds != wantFinds {
		t.Fatalf("auxiliary table count mismatch: certs=%d/%d edges=%d/%d findings=%d/%d",
			dbCerts, wantCerts, dbEdges, wantEdges, dbFinds, wantFinds)
	}

	// 3. Zero orphaned rows: every process/component/cert/finding references an existing host and app
	for _, q := range []string{
		`SELECT COUNT(*) FROM processes p WHERE NOT EXISTS (SELECT 1 FROM hosts h WHERE h.tenant_id = p.tenant_id AND h.id = p.host_id)`,
		`SELECT COUNT(*) FROM processes p WHERE NOT EXISTS (SELECT 1 FROM apps a WHERE a.tenant_id = p.tenant_id AND a.id = p.app_id)`,
		`SELECT COUNT(*) FROM components c WHERE NOT EXISTS (SELECT 1 FROM hosts h WHERE h.tenant_id = c.tenant_id AND h.id = c.host_id)`,
		`SELECT COUNT(*) FROM components c WHERE NOT EXISTS (SELECT 1 FROM apps a WHERE a.tenant_id = c.tenant_id AND a.id = c.app_id)`,
		`SELECT COUNT(*) FROM tls_certs tc WHERE NOT EXISTS (SELECT 1 FROM hosts h WHERE h.tenant_id = tc.tenant_id AND h.id = tc.host_id)`,
	} {
		var orphans int
		if err := m.store.queryRow(m.ctx, q).Scan(&orphans); err != nil {
			t.Fatalf("orphan check query failed: %v", err)
		}
		if orphans != 0 {
			t.Fatalf("ORPHANED ROWS DETECTED (%d) for query: %s", orphans, q)
		}
	}
}

func TestIngestSnapshot_StatefulReplacementAndIdempotencyPBT(t *testing.T) {
	t.Parallel()
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	rapid.Check(t, func(rt *rapid.T) {
		sm := &ingestStateMachine{}
		sm.init(rt, store)
		rt.Repeat(rapid.StateMachineActions(sm))
		sm.checkAll(rt)
	})
}
