package server

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/karon-sh/karon/internal/model"
	"pgregory.net/rapid"
)

type tenantHostRecord struct {
	platform string
	lastSeen time.Time
	appID    string
	procs    int
	comps    []string // distinct PURLs on this host
}

type tenantModelState struct {
	hosts     map[string]*tenantHostRecord // hostID -> latest host state
	apps      map[string]bool              // active appIDs
	snapshots int                          // cumulative snapshots (before pruning)
	vexKeys   map[string]string            // "cve|app" -> status
}

type tenantIsolationSM struct {
	store      *Store
	tenants    []string
	model      map[string]*tenantModelState
	now        time.Time
	ops        int
	dirty      bool
	lastTenant string
}

func (m *tenantIsolationSM) init(t *rapid.T, store *Store) {
	m.store = store
	m.tenants = []string{"default", "acme-retail", "globex-bank"}
	m.now = time.Now().UTC().Truncate(time.Second)
	m.ops = 0
	m.dirty = false
	m.lastTenant = "default"
	m.model = make(map[string]*tenantModelState, len(m.tenants))
	for _, tid := range m.tenants {
		m.model[tid] = &tenantModelState{
			hosts:   map[string]*tenantHostRecord{},
			apps:    map[string]bool{},
			vexKeys: map[string]string{},
		}
	}
	ctx := context.Background()
	tx, err := m.store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("reset begin: %v", err)
	}
	for _, tbl := range []string{"processes", "components", "tls_certs", "service_edges", "security_findings", "snapshots", "change_events", "vex_statements", "agents", "apps", "hosts", "fleet_overview_rollups", "app_summary_rollups", "topology_rollups", "otel_service_metrics"} {
		if _, err := tx.ExecContext(ctx, "DELETE FROM "+tbl); err != nil {
			_ = tx.Rollback()
			t.Fatalf("reset %s: %v", tbl, err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("reset commit: %v", err)
	}
	m.store.MarkAllRollupsDirty(ctx)
}

func (m *tenantIsolationSM) IngestSnapshot(t *rapid.T) {
	if m.ops >= 6 {
		return
	}
	m.ops++
	m.dirty = true
	tid := rapid.SampledFrom(m.tenants).Draw(t, "tenant")
	m.lastTenant = tid
	hostKey := rapid.SampledFrom([]string{"host-1", "host-2", "host-3", "host-4"}).Draw(t, "host")
	appName := rapid.SampledFrom([]string{"payments", "ledger", "gateway"}).Draw(t, "app")
	platform := rapid.SampledFrom([]string{"linux", "kubernetes", "docker", "aws-lambda", "aws-paas"}).Draw(t, "platform")
	ageHours := rapid.SampledFrom([]int{0, 1, 5, 100}).Draw(t, "ageHours")
	nProcs := rapid.IntRange(1, 2).Draw(t, "nProcs")
	nComps := rapid.IntRange(0, 3).Draw(t, "nComps")

	collectedAt := m.now.Add(-time.Duration(ageHours) * time.Hour)
	procs := make([]model.ProcessInfo, 0, nProcs)
	for i := 0; i < nProcs; i++ {
		procs = append(procs, model.ProcessInfo{
			PID:            int32(1000 + i),
			Name:           "java",
			Runtime:        "java",
			RuntimeVersion: "21.0.4",
			ServedDir:      "/srv/" + appName,
		})
	}
	comps := make([]model.CycloneDXComponent, 0, nComps)
	purls := make([]string, 0, nComps)
	for i := 0; i < nComps; i++ {
		// Tenant-distinct + shared PURLs to verify zero cross-tenant bleed on ListTenantQueryableComponents
		pkgName := fmt.Sprintf("lib-%s-%d", tid, i)
		purl := fmt.Sprintf("pkg:npm/%s@1.0.%d", pkgName, i)
		purls = append(purls, purl)
		comps = append(comps, model.CycloneDXComponent{
			Type:    "library",
			Name:    pkgName,
			Version: fmt.Sprintf("1.0.%d", i),
			PURL:    purl,
			Properties: []model.CycloneDXProperty{
				{Name: "karon:ecosystem", Value: "npm"},
				{Name: "karon:source_dir", Value: "/srv/" + appName},
			},
		})
	}

	ctx := WithTenant(context.Background(), tid)
	appID, err := m.store.IngestSnapshot(ctx, &model.Snapshot{
		SchemaVersion: "1.0",
		AgentID:       "ag-" + hostKey,
		CollectedAt:   collectedAt,
		App:           model.AppMeta{Name: appName, Environment: "prod", Team: "team-" + tid},
		Host:          model.HostInfo{Hostname: hostKey, MachineID: hostKey, OS: "linux", Platform: platform},
		Processes:     procs,
		SBOM:          model.CycloneDXBOM{BOMFormat: "CycloneDX", SpecVersion: "1.5", Components: comps},
	})
	if err != nil {
		t.Fatalf("IngestSnapshot(%s/%s): %v", tid, hostKey, err)
	}

	st := m.model[tid]
	st.hosts[hostKey] = &tenantHostRecord{
		platform: platform,
		lastSeen: collectedAt,
		appID:    appID,
		procs:    nProcs,
		comps:    purls,
	}
	st.apps[appID] = true
	st.snapshots++
}

func (m *tenantIsolationSM) UpsertVEX(t *rapid.T) {
	if m.ops >= 6 {
		return
	}
	m.ops++
	m.dirty = true
	tid := rapid.SampledFrom(m.tenants).Draw(t, "vexTenant")
	m.lastTenant = tid
	cve := rapid.SampledFrom([]string{"CVE-2024-1111", "CVE-2025-2222"}).Draw(t, "vexCVE")
	appID := rapid.SampledFrom([]string{"payments::prod", "ledger::prod"}).Draw(t, "vexApp")
	status := rapid.SampledFrom([]string{"not_affected", "in_triage"}).Draw(t, "vexStatus")

	ctx := WithTenant(context.Background(), tid)
	if _, err := m.store.UpsertVEXStatement(ctx, VEXStatement{
		CVEID:  cve,
		AppID:  appID,
		Status: status,
		Author: "sec@" + tid,
	}); err != nil {
		t.Fatalf("UpsertVEXStatement(%s): %v", tid, err)
	}
	m.model[tid].vexKeys[cve+"|"+appID] = status
}

func (m *tenantIsolationSM) PruneTenant(t *rapid.T) {
	if m.ops >= 6 {
		return
	}
	m.ops++
	m.dirty = true
	target := rapid.SampledFrom(m.tenants).Draw(t, "pruneTenant")
	m.lastTenant = target
	podTTL := rapid.SampledFrom([]time.Duration{0, 2 * time.Hour}).Draw(t, "podTTL")
	hostTTL := rapid.SampledFrom([]time.Duration{0, 72 * time.Hour}).Draw(t, "hostTTL")
	snapRet := rapid.SampledFrom([]time.Duration{0, 24 * time.Hour}).Draw(t, "snapRet")

	// Snapshot sibling tenants' exact state BEFORE pruning target
	siblingBefore := map[string]*TenantUsageSummary{}
	siblingVEXBefore := map[string]int{}
	for _, tid := range m.tenants {
		if tid == target {
			continue
		}
		ctx := WithTenant(context.Background(), tid)
		u, err := m.store.GetTenantUsage(ctx)
		if err != nil {
			t.Fatalf("GetTenantUsage(%s) before prune: %v", tid, err)
		}
		siblingBefore[tid] = u
		vex, err := m.store.ListVEXStatements(ctx, "")
		if err != nil {
			t.Fatalf("ListVEXStatements(%s) before prune: %v", tid, err)
		}
		siblingVEXBefore[tid] = len(vex)
	}

	res, err := m.store.PruneStaleDataForTenant(context.Background(), target, hostTTL, podTTL, snapRet)
	if err != nil {
		t.Fatalf("PruneStaleDataForTenant(%s): %v", target, err)
	}

	// Update target reference model for pruned hosts & apps
	st := m.model[target]
	now := time.Now().UTC()
	prunedHosts := 0
	for hid, h := range st.hosts {
		isPod := h.platform == "kubernetes" || h.platform == "docker"
		dropByPod := podTTL > 0 && isPod && h.lastSeen.Before(now.Add(-podTTL))
		dropByHost := hostTTL > 0 && h.lastSeen.Before(now.Add(-hostTTL))
		if dropByPod || dropByHost {
			delete(st.hosts, hid)
			prunedHosts++
		}
	}
	if int64(prunedHosts) != res.PrunedHosts {
		t.Fatalf("PruneStaleDataForTenant(%s) prunedHosts=%d, model expected %d", target, res.PrunedHosts, prunedHosts)
	}
	if res.PrunedHosts > 0 {
		referencedApps := map[string]bool{}
		for _, h := range st.hosts {
			if h.procs > 0 || len(h.comps) > 0 {
				referencedApps[h.appID] = true
			}
		}
		for aid := range st.apps {
			if !referencedApps[aid] {
				delete(st.apps, aid)
			}
		}
	}
	if res.PrunedSnapshots > 0 {
		st.snapshots -= int(res.PrunedSnapshots)
	}

	// Law: pruning tenant A MUST NEVER alter any sibling tenant B!
	for _, tid := range m.tenants {
		if tid == target {
			continue
		}
		ctx := WithTenant(context.Background(), tid)
		after, err := m.store.GetTenantUsage(ctx)
		if err != nil {
			t.Fatalf("GetTenantUsage(%s) after prune: %v", tid, err)
		}
		before := siblingBefore[tid]
		if *after != *before {
			t.Fatalf("CROSS-TENANT PRUNE CORRUPTION: pruning %s mutated %s usage from %+v to %+v", target, tid, before, after)
		}
		vexAfter, err := m.store.ListVEXStatements(ctx, "")
		if err != nil {
			t.Fatalf("ListVEXStatements(%s) after prune: %v", tid, err)
		}
		if len(vexAfter) != siblingVEXBefore[tid] {
			t.Fatalf("CROSS-TENANT VEX CORRUPTION: pruning %s changed %s VEX count from %d to %d", target, tid, siblingVEXBefore[tid], len(vexAfter))
		}
	}
}

func (m *tenantIsolationSM) VerifyAllTenants(t *rapid.T) {
	if m.ops >= 6 {
		return
	}
	m.ops++
	m.checkAllTenants(t)
}

func (m *tenantIsolationSM) Check(t *rapid.T) {
	if !m.dirty {
		return
	}
	m.dirty = false
	// Per-step invariant: verify last-mutated tenant's usage & metering conservation immediately.
	m.checkSingleTenant(t, m.lastTenant, false)
}

func (m *tenantIsolationSM) checkAllTenants(t *rapid.T) {
	for _, tid := range m.tenants {
		m.checkSingleTenant(t, tid, true)
	}
}

func (m *tenantIsolationSM) checkSingleTenant(t *rapid.T, tid string, deepLists bool) {
	cutoff := 2 * time.Hour
	ctx := WithTenant(context.Background(), tid)
	st := m.model[tid]

	// 1. GetTenantUsage exact parity
	usage, err := m.store.GetTenantUsage(ctx)
	if err != nil {
		t.Fatalf("GetTenantUsage(%s): %v", tid, err)
	}
	wantProcs, wantComps := 0, 0
	wantPURLs := map[string]bool{}
	for _, h := range st.hosts {
		wantProcs += h.procs
		wantComps += len(h.comps)
		for _, p := range h.comps {
			wantPURLs[p] = true
		}
	}
	if usage.TenantID != tid || usage.TotalHosts != len(st.hosts) || usage.TotalApps != len(st.apps) ||
		usage.TotalProcesses != wantProcs || usage.TotalComponents != wantComps || usage.TotalSnapshots != st.snapshots {
		t.Fatalf("GetTenantUsage(%s) mismatch: got=%+v want=(hosts=%d apps=%d procs=%d comps=%d snaps=%d)",
			tid, usage, len(st.hosts), len(st.apps), wantProcs, wantComps, st.snapshots)
	}

	// 2. GetTenantMeteringSnapshot conservation laws
	meter, err := m.store.GetTenantMeteringSnapshot(ctx, cutoff)
	if err != nil {
		t.Fatalf("GetTenantMeteringSnapshot(%s): %v", tid, err)
	}
	if meter.TotalBillableUnits != meter.ActiveHosts+meter.ServerlessWorkloads+meter.ManagedPaaSTargets {
		t.Fatalf("metering billable conservation violated for %s: %+v", tid, meter)
	}
	totalAccountedHosts := meter.ActiveHosts + meter.ExcludedEphemeralPods + meter.ServerlessWorkloads + meter.ManagedPaaSTargets
	if totalAccountedHosts != len(st.hosts) {
		t.Fatalf("metering host partition violated for %s: accounted=%d actual=%d meter=%+v", tid, totalAccountedHosts, len(st.hosts), meter)
	}
	if meter.TotalApps != len(st.apps) || meter.TotalComponents != wantComps {
		t.Fatalf("metering app/comp mismatch for %s: meter=%+v want=(apps=%d comps=%d)", tid, meter, len(st.apps), wantComps)
	}

	if !deepLists {
		return
	}

	// 3. ListApps & ListHosts zero cross-tenant leakage
	apps, err := m.store.ListApps(ctx, "", "", "")
	if err != nil {
		t.Fatalf("ListApps(%s): %v", tid, err)
	}
	if len(apps) != len(st.apps) {
		t.Fatalf("ListApps(%s) count=%d, want %d", tid, len(apps), len(st.apps))
	}
	for _, a := range apps {
		if a.Team != "team-"+tid {
			t.Fatalf("CROSS-TENANT APP LEAK: tenant %s saw app %s belonging to %s", tid, a.ID, a.Team)
		}
	}

	hosts, err := m.store.ListHosts(ctx, "")
	if err != nil {
		t.Fatalf("ListHosts(%s): %v", tid, err)
	}
	if len(hosts) != len(st.hosts) {
		t.Fatalf("ListHosts(%s) count=%d, want %d", tid, len(hosts), len(st.hosts))
	}

	// 4. ListTenantQueryableComponents zero cross-tenant PURL leakage
	qComps, err := m.store.ListTenantQueryableComponents(ctx, tid)
	if err != nil {
		t.Fatalf("ListTenantQueryableComponents(%s): %v", tid, err)
	}
	if len(qComps) != len(wantPURLs) {
		t.Fatalf("ListTenantQueryableComponents(%s) count=%d, want %d", tid, len(qComps), len(wantPURLs))
	}
	for _, qc := range qComps {
		if !wantPURLs[qc.PURL] {
			t.Fatalf("CROSS-TENANT COMPONENT LEAK: tenant %s saw unexpected PURL %s", tid, qc.PURL)
		}
	}

	// 5. VEX isolation
	vexList, err := m.store.ListVEXStatements(ctx, "")
	if err != nil {
		t.Fatalf("ListVEXStatements(%s): %v", tid, err)
	}
	if len(vexList) != len(st.vexKeys) {
		t.Fatalf("ListVEXStatements(%s) count=%d, want %d", tid, len(vexList), len(st.vexKeys))
	}
	for _, v := range vexList {
		if v.Author != "sec@"+tid {
			t.Fatalf("CROSS-TENANT VEX LEAK: tenant %s saw VEX authored by %s", tid, v.Author)
		}
	}
}

func TestTenantIsolation_StatefulPBT(t *testing.T) {
	t.Parallel()
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	rapid.Check(t, func(rt *rapid.T) {
		sm := &tenantIsolationSM{}
		sm.init(rt, store)
		rt.Repeat(rapid.StateMachineActions(sm))
		sm.checkAllTenants(rt)
	})
}

func TestNormalizeTenantID_IdempotencyAndRegexSafetyPBT(t *testing.T) {
	t.Parallel()
	// Adversarial SQLi / Unicode / boundary cases
	adversarial := []string{
		"", "   ", "'; DROP TABLE apps; --", "../etc/passwd", "Acme-Retail_01",
		strings.Repeat("a", 63), strings.Repeat("a", 64), "-leading-dash", "_leading_under",
		"tenant\x00null", "日本語テナント", "DEFAULT", "a/b", "tenant:foo",
	}
	for _, raw := range adversarial {
		norm := NormalizeTenantID(raw)
		if !reValidTenantID.MatchString(norm) {
			t.Fatalf("NormalizeTenantID(%q) = %q violates reValidTenantID", raw, norm)
		}
		if NormalizeTenantID(norm) != norm {
			t.Fatalf("NormalizeTenantID not idempotent on %q -> %q -> %q", raw, norm, NormalizeTenantID(norm))
		}
	}

	// Unbounded arbitrary Unicode/control strings
	rapid.Check(t, func(rt *rapid.T) {
		raw := rapid.String().Draw(rt, "raw")
		norm := NormalizeTenantID(raw)
		if !reValidTenantID.MatchString(norm) {
			rt.Fatalf("NormalizeTenantID(%q) = %q does not match regex", raw, norm)
		}
		if NormalizeTenantID(norm) != norm {
			rt.Fatalf("NormalizeTenantID not idempotent: %q -> %q", raw, norm)
		}
		if len(norm) == 0 || len(norm) > 63 {
			rt.Fatalf("NormalizeTenantID(%q) = %q length out of bounds [1,63]", raw, norm)
		}
		// Any valid slug (modulo whitespace & case) must round-trip to its trimmed lowercase form
		clean := strings.ToLower(strings.TrimSpace(raw))
		if reValidTenantID.MatchString(clean) && norm != clean {
			rt.Fatalf("valid slug %q was not preserved: got %q", raw, norm)
		}
	})
}

func TestTenantStoreErrorPropagationAndHelpers(t *testing.T) {
	t.Parallel()
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}

	// Nil context safety
	if got := TenantFromContext(nil); got != DefaultTenantID {
		t.Fatalf("TenantFromContext(nil) = %q", got)
	}
	if got := TenantFromContext(WithTenant(nil, "Acme-01")); got != "acme-01" {
		t.Fatalf("TenantFromContext(WithTenant(nil, Acme-01)) = %q", got)
	}

	// SQLite no-op RLS helpers & shared intel summary
	ctx := context.Background()
	if err := store.EnablePostgresRLS(ctx); err != nil {
		t.Fatalf("EnablePostgresRLS on SQLite: %v", err)
	}
	if err := store.ApplyPostgresTenantSession(ctx, nil); err != nil {
		t.Fatalf("ApplyPostgresTenantSession on SQLite: %v", err)
	}
	if err := store.UpsertVulnerability(ctx, model.VulnerabilityRecord{
		ID: "CVE-2026-4242", Severity: "CRITICAL", CVSSScore: 9.8, IsKEV: true, EPSSScore: 0.75,
		PURL: "pkg:npm/test-lib@1.0.0", Ecosystem: "npm", PackageName: "test-lib", InstalledVersion: "1.0.0",
	}); err != nil {
		t.Fatalf("UpsertVulnerability: %v", err)
	}
	intel, err := store.GetSharedIntelCacheSummary(ctx)
	if err != nil || intel.CachedVulnerabilities != 1 || intel.CachedPURLLinks != 1 || intel.CachedKEVCount != 1 || intel.CachedEPSSCount != 1 {
		t.Fatalf("GetSharedIntelCacheSummary unexpected: %+v err=%v", intel, err)
	}
	if tenants, err := store.ListTenants(ctx); err != nil || len(tenants) != 1 || tenants[0] != DefaultTenantID {
		t.Fatalf("ListTenants empty store unexpected: %v err=%v", tenants, err)
	}
	if exists, err := store.HostExistsForTenant(ctx, "missing"); err != nil || exists {
		t.Fatalf("HostExistsForTenant(missing) = (%v, %v)", exists, err)
	}
	if meter, err := store.GetTenantMeteringSnapshot(ctx, 0); err != nil || meter.TotalBillableUnits != 0 {
		t.Fatalf("GetTenantMeteringSnapshot(default cutoff) = (%+v, %v)", meter, err)
	}

	// Close underlying DB to verify swallowed-error fixes return real errors instead of zero counts
	_ = store.Close()

	if _, err := store.GetTenantUsage(ctx); err == nil {
		t.Fatal("GetTenantUsage swallowed closed-DB error and returned nil")
	}
	if _, err := store.GetTenantMeteringSnapshot(ctx, time.Hour); err == nil {
		t.Fatal("GetTenantMeteringSnapshot swallowed closed-DB error and returned nil")
	}
	if _, err := store.GetSharedIntelCacheSummary(ctx); err == nil {
		t.Fatal("GetSharedIntelCacheSummary swallowed closed-DB error and returned nil")
	}
	if _, err := store.ListTenants(ctx); err == nil {
		t.Fatal("ListTenants swallowed closed-DB error and returned nil")
	}
}
