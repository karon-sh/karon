package server

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"pgregory.net/rapid"
)

/*
Oracle: VEX triage lifecycle, expiry & OpenVEX v0.2.0 export

Owns:
  - UpsertVEXStatement, GetVEXStatement, DeleteVEXStatement (internal/server/vex.go)
  - ListVEXStatements, ActiveVEXMap, BuildOpenVEXDocument (internal/server/vex.go)
  - VEXStatement.IsSuppressing, parseVEXExpiry, isVEXExpired (internal/server/vex.go)

Laws:
  L1 (Normalization & validation — vex.go:57-79):
     UpsertVEXStatement trims and uppercases CVEID, trims AppID, trims and lowercases Status,
     trims ExpiresAt, and defaults blank/whitespace Author to "appsec-operator". It rejects
     empty CVEID/AppID, invalid statuses, missing ExpiresAt on risk_accepted, and invalid
     non-empty ExpiresAt, while accepting blank/whitespace ExpiresAt on non-risk_accepted statuses.

  L2 (Stateful CRUD, upsert idempotency & OpenVEX parity — vex.go:56-233):
     Over any sequence of Upsert, Get, List, ActiveVEXMap, BuildOpenVEXDocument, and Delete
     calls against SQLite, the store matches a simple reference map keyed by (CVEID, AppID):
     upserting an existing key updates in place without duplicating rows, Delete removes by ID,
     ActiveVEXMap and BuildOpenVEXDocument include exclusively non-expired records, and
     risk_accepted ActionStatement never ends with a dangling ": " when ImpactStatement is empty.

  L3 (Suppression rule — vex.go:27-33):
     VEXStatement.IsSuppressing() is true iff !IsExpired && Status in {"not_affected", "risk_accepted"}.

  L4 (Expiry boundaries — vex.go:235-255):
     Date-only YYYY-MM-DD expiries cover the entire UTC calendar day (up to 23:59:59.999999999Z)
     and expire starting at 00:00:00Z the following day; RFC3339 timestamps expire strictly after
     their parsed instant; empty or unparseable raw strings report not expired.
*/

type vexModelEntry struct {
	id              int64
	cveID           string
	appID           string
	status          string
	justification   string
	impactStatement string
	author          string
	expiresAt       string
}

type vexStateMachine struct {
	store *Store
	ctx   context.Context
	byKey map[string]vexModelEntry
	byID  map[int64]string
	ops   int
	dirty bool
}

func (m *vexStateMachine) init(t *rapid.T, store *Store) {
	m.store = store
	m.ctx = context.Background()
	if _, err := m.store.exec(m.ctx, `DELETE FROM vex_statements`); err != nil {
		t.Fatalf("reset vex_statements: %v", err)
	}
	m.byKey = map[string]vexModelEntry{}
	m.byID = map[int64]string{}
	m.ops = 0
	m.dirty = false
}

func genVEXCVE(t *rapid.T) string {
	return rapid.SampledFrom([]string{
		"CVE-2024-0001", "cve-2024-0001", " CVE-2024-0001 ",
		"CVE-2025-1234", "cve-2025-1234",
		"CVE-2026-9999", "", "   ",
	}).Draw(t, "cve")
}

func genVEXApp(t *rapid.T) string {
	return rapid.SampledFrom([]string{
		"payments-api::prod", " payments-api::prod ",
		"checkout::staging", "core-erp::prod", "", "   ",
	}).Draw(t, "app")
}

func genVEXStatus(t *rapid.T) string {
	return rapid.SampledFrom([]string{
		"not_affected", "risk_accepted", "in_triage", "fixed_pending_deploy",
		"NOT_AFFECTED", " risk_accepted ", "invalid_status", "",
	}).Draw(t, "status")
}

func genVEXExpiry(t *rapid.T) string {
	future := time.Now().UTC().AddDate(1, 0, 0).Format("2006-01-02")
	past := "2020-01-01"
	futureRFC := time.Now().UTC().Add(48 * time.Hour).Format(time.RFC3339)
	pastRFC := "2021-06-15T12:00:00Z"
	return rapid.SampledFrom([]string{
		"", "   ", future, " " + future + " ", past, futureRFC, pastRFC, "not-a-date",
	}).Draw(t, "expires")
}

func (m *vexStateMachine) Upsert(t *rapid.T) {
	if m.ops >= 14 {
		return
	}
	m.ops++
	m.dirty = true
	in := VEXStatement{
		CVEID:           genVEXCVE(t),
		AppID:           genVEXApp(t),
		Status:          genVEXStatus(t),
		Justification:   rapid.SampledFrom([]string{"", "inline_mitigations_already_exist", "component_not_present"}).Draw(t, "just"),
		ImpactStatement: rapid.SampledFrom([]string{"", "WAF blocks exploit", "   "}).Draw(t, "impact"),
		Author:          rapid.SampledFrom([]string{"", "   ", "alice@example.org", " bob "}).Draw(t, "author"),
		ExpiresAt:       genVEXExpiry(t),
	}

	// Independent model validation
	normCVE := strings.ToUpper(strings.TrimSpace(in.CVEID))
	normApp := strings.TrimSpace(in.AppID)
	normStatus := strings.ToLower(strings.TrimSpace(in.Status))
	normExp := strings.TrimSpace(in.ExpiresAt)
	normAuthor := strings.TrimSpace(in.Author)
	if normAuthor == "" {
		normAuthor = "appsec-operator"
	}

	validStatus := normStatus == "not_affected" || normStatus == "risk_accepted" || normStatus == "in_triage" || normStatus == "fixed_pending_deploy"
	wantErr := false
	if normCVE == "" || normApp == "" || !validStatus {
		wantErr = true
	} else if normStatus == "risk_accepted" && normExp == "" {
		wantErr = true
	} else if normExp != "" {
		if _, err := parseVEXExpiry(normExp); err != nil {
			wantErr = true
		}
	}

	got, err := m.store.UpsertVEXStatement(m.ctx, in)
	if wantErr {
		if err == nil {
			t.Fatalf("L1 violated: expected error for input %+v, got %+v", in, got)
		}
		return
	}
	if err != nil {
		t.Fatalf("L1 violated: unexpected error for valid input %+v: %v", in, err)
	}
	if got.CVEID != normCVE || got.AppID != normApp || got.Status != normStatus ||
		got.ExpiresAt != normExp || got.Author != normAuthor {
		t.Fatalf("L1 normalization violated: input=%+v got=%+v want=(cve=%q app=%q status=%q exp=%q author=%q)",
			in, got, normCVE, normApp, normStatus, normExp, normAuthor)
	}

	key := normCVE + "|" + normApp
	if prev, exists := m.byKey[key]; exists {
		if got.ID != prev.id {
			t.Fatalf("L2 upsert changed row ID: prev=%d got=%d for key=%s", prev.id, got.ID, key)
		}
	}
	m.byKey[key] = vexModelEntry{
		id:              got.ID,
		cveID:           normCVE,
		appID:           normApp,
		status:          normStatus,
		justification:   in.Justification,
		impactStatement: in.ImpactStatement,
		author:          normAuthor,
		expiresAt:       normExp,
	}
	m.byID[got.ID] = key
}

func (m *vexStateMachine) Get(t *rapid.T) {
	if m.ops >= 14 {
		return
	}
	m.ops++
	var targetID int64
	if len(m.byID) > 0 && rapid.Bool().Draw(t, "existingID") {
		ids := make([]int64, 0, len(m.byID))
		for id := range m.byID {
			ids = append(ids, id)
		}
		targetID = rapid.SampledFrom(ids).Draw(t, "id")
	} else {
		targetID = rapid.Int64Range(99990, 99999).Draw(t, "missingID")
	}

	got, err := m.store.GetVEXStatement(m.ctx, targetID)
	key, exists := m.byID[targetID]
	if !exists {
		if err == nil {
			t.Fatalf("L2 Get(%d) expected error for missing ID, got %+v", targetID, got)
		}
		return
	}
	if err != nil {
		t.Fatalf("L2 Get(%d) failed: %v", targetID, err)
	}
	want := m.byKey[key]
	if got.CVEID != want.cveID || got.AppID != want.appID || got.Status != want.status ||
		got.Author != want.author || got.ExpiresAt != want.expiresAt {
		t.Fatalf("L2 Get(%d) mismatch: got=%+v want=%+v", targetID, got, want)
	}
}

func (m *vexStateMachine) Delete(t *rapid.T) {
	if m.ops >= 14 {
		return
	}
	m.ops++
	m.dirty = true
	var targetID int64
	if len(m.byID) > 0 && rapid.Bool().Draw(t, "delExisting") {
		ids := make([]int64, 0, len(m.byID))
		for id := range m.byID {
			ids = append(ids, id)
		}
		targetID = rapid.SampledFrom(ids).Draw(t, "delID")
	} else {
		targetID = 999999
	}
	if err := m.store.DeleteVEXStatement(m.ctx, targetID); err != nil {
		t.Fatalf("L2 Delete(%d) failed: %v", targetID, err)
	}
	if key, ok := m.byID[targetID]; ok {
		delete(m.byKey, key)
		delete(m.byID, targetID)
	}
}

func (m *vexStateMachine) VerifyExports(t *rapid.T) {
	if m.ops >= 14 {
		return
	}
	m.ops++
	m.checkExports(t)
}

func (m *vexStateMachine) Check(t *rapid.T) {
	if !m.dirty {
		return
	}
	m.dirty = false
	// Fast per-step invariant: ListVEXStatements("") matches model cardinality, fields, and L3 suppression.
	all, err := m.store.ListVEXStatements(m.ctx, "")
	if err != nil {
		t.Fatalf("ListVEXStatements failed: %v", err)
	}
	if len(all) != len(m.byKey) {
		t.Fatalf("L2 count mismatch: store=%d model=%d", len(all), len(m.byKey))
	}
	for _, st := range all {
		key := st.CVEID + "|" + st.AppID
		want, ok := m.byKey[key]
		if !ok {
			t.Fatalf("L2 unexpected row in store: %+v", st)
		}
		if st.Status != want.status || st.ExpiresAt != want.expiresAt || st.Author != want.author {
			t.Fatalf("L2 row diverged for %s: got=%+v want=%+v", key, st, want)
		}
		wantSuppress := !st.IsExpired && (st.Status == "not_affected" || st.Status == "risk_accepted")
		if st.IsSuppressing() != wantSuppress {
			t.Fatalf("L3 IsSuppressing mismatch for %+v: got=%v want=%v", st, st.IsSuppressing(), wantSuppress)
		}
	}
}

func (m *vexStateMachine) checkExports(t *rapid.T) {
	// Full export verification: filtered list, ActiveVEXMap, and OpenVEX v0.2.0 parity.
	all, err := m.store.ListVEXStatements(m.ctx, "")
	if err != nil {
		t.Fatalf("ListVEXStatements failed: %v", err)
	}
	activeCount := 0
	for _, st := range all {
		if !st.IsExpired {
			activeCount++
		}
	}

	// 2. Filtered ListVEXStatements(appID)
	filterApp := rapid.SampledFrom([]string{"payments-api::prod", "checkout::staging", "nonexistent"}).Draw(t, "filterApp")
	filtered, err := m.store.ListVEXStatements(m.ctx, " "+filterApp+" ")
	if err != nil {
		t.Fatalf("ListVEXStatements(%q) failed: %v", filterApp, err)
	}
	wantFiltered := 0
	for _, v := range m.byKey {
		if v.appID == filterApp {
			wantFiltered++
		}
	}
	if len(filtered) != wantFiltered {
		t.Fatalf("L2 filtered list count for %q: got=%d want=%d", filterApp, len(filtered), wantFiltered)
	}

	// 3. ActiveVEXMap excludes expired records
	activeMap, err := m.store.ActiveVEXMap(m.ctx)
	if err != nil {
		t.Fatalf("ActiveVEXMap failed: %v", err)
	}
	if len(activeMap) != activeCount {
		t.Fatalf("L2 ActiveVEXMap count: got=%d want=%d", len(activeMap), activeCount)
	}
	for k, v := range activeMap {
		if v.IsExpired || k != v.CVEID+"|"+v.AppID {
			t.Fatalf("L2 ActiveVEXMap invalid entry %q: %+v", k, v)
		}
	}

	// 4. BuildOpenVEXDocument exports only non-expired statements with clean status & action text
	doc, err := m.store.BuildOpenVEXDocument(m.ctx)
	if err != nil {
		t.Fatalf("BuildOpenVEXDocument failed: %v", err)
	}
	if doc.Context != "https://openvex.dev/ns/v0.2.0" || doc.Version != 1 {
		t.Fatalf("L2 invalid OpenVEX header: %+v", doc)
	}
	if len(doc.Statements) != activeCount {
		t.Fatalf("L2 OpenVEX statement count: got=%d want=%d", len(doc.Statements), activeCount)
	}
	for _, ov := range doc.Statements {
		cve := ov.Vulnerability["name"]
		appID := strings.TrimPrefix(ov.Products[0]["@id"], "pkg:karon/")
		src, ok := activeMap[cve+"|"+appID]
		if !ok {
			t.Fatalf("L2 OpenVEX exported expired or unknown statement: %+v", ov)
		}
		var wantOVStatus string
		switch src.Status {
		case "not_affected":
			wantOVStatus = "not_affected"
		case "fixed_pending_deploy":
			wantOVStatus = "fixed"
		case "risk_accepted":
			wantOVStatus = "affected"
		default:
			wantOVStatus = "under_investigation"
		}
		if ov.Status != wantOVStatus {
			t.Fatalf("L2 OpenVEX status mapping for %q: got=%q want=%q", src.Status, ov.Status, wantOVStatus)
		}
		if src.Status == "risk_accepted" {
			if strings.HasSuffix(ov.ActionStatement, ": ") {
				t.Fatalf("L2 OpenVEX ActionStatement has dangling ': ': %q", ov.ActionStatement)
			}
			if !strings.Contains(ov.ActionStatement, src.Author) || !strings.Contains(ov.ActionStatement, src.ExpiresAt) {
				t.Fatalf("L2 OpenVEX ActionStatement missing author/expiry: %q", ov.ActionStatement)
			}
		}
	}
}

func TestOracleVEX_StateMachine(t *testing.T) {
	t.Parallel()
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	rapid.Check(t, func(t *rapid.T) {
		sm := &vexStateMachine{}
		sm.init(t, store)
		t.Repeat(rapid.StateMachineActions(sm))
		sm.checkExports(t)
	})
}

func TestOracleVEX_ExpiryBoundariesAndSuppression(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		year := rapid.IntRange(2020, 2035).Draw(t, "year")
		month := rapid.IntRange(1, 12).Draw(t, "month")
		day := rapid.IntRange(1, 28).Draw(t, "day")
		dateStr := fmt.Sprintf("%04d-%02d-%02d", year, month, day)

		startOfDay := time.Date(year, time.Month(month), day, 0, 0, 0, 0, time.UTC)
		endOfDayNano := time.Date(year, time.Month(month), day, 23, 59, 59, 999_999_999, time.UTC)
		nextDayStart := startOfDay.AddDate(0, 0, 1)

		// L4: entire UTC calendar day is NOT expired; next UTC day IS expired
		if isVEXExpired(dateStr, startOfDay) {
			t.Fatalf("L4 violated: %s expired at start of day %v", dateStr, startOfDay)
		}
		if isVEXExpired(dateStr, endOfDayNano) {
			t.Fatalf("L4 violated: %s expired at end of day %v", dateStr, endOfDayNano)
		}
		if !isVEXExpired(dateStr, nextDayStart) {
			t.Fatalf("L4 violated: %s not expired at start of next day %v", dateStr, nextDayStart)
		}

		// RFC3339 exact instant boundary
		sec := rapid.IntRange(0, 59).Draw(t, "sec")
		exact := time.Date(year, time.Month(month), day, 12, 30, sec, 0, time.UTC)
		rfc := exact.Format(time.RFC3339)
		if isVEXExpired(rfc, exact) {
			t.Fatalf("L4 violated: RFC3339 %s expired at exact instant", rfc)
		}
		if !isVEXExpired(rfc, exact.Add(time.Nanosecond)) {
			t.Fatalf("L4 violated: RFC3339 %s not expired 1ns after instant", rfc)
		}

		// Blank and unparseable strings report not expired
		if isVEXExpired("", exact) || isVEXExpired("   ", exact) || isVEXExpired("garbage", exact) {
			t.Fatal("L4 violated: empty/garbage expires_at reported expired")
		}

		// L3: IsSuppressing across all (status, expired) pairs
		st := rapid.SampledFrom([]string{"not_affected", "risk_accepted", "in_triage", "fixed_pending_deploy", "other", ""}).Draw(t, "status")
		exp := rapid.Bool().Draw(t, "expired")
		got := (VEXStatement{Status: st, IsExpired: exp}).IsSuppressing()
		want := !exp && (st == "not_affected" || st == "risk_accepted")
		if got != want {
			t.Fatalf("L3 violated: status=%q expired=%v got=%v want=%v", st, exp, got, want)
		}
	})
}
