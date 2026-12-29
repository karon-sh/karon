package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBriefingExecutiveDiffJSONCSVHTML(t *testing.T) {
	t.Parallel()
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	tid := DefaultTenantID

	// Seed deterministic daily_metrics snapshots across 30 days showing measurable improvement.
	seedRows := []struct {
		date            string
		apps, hosts     int
		eolProcs        int
		eolHosts        int
		kevs            int
		critCVEs        int
		postureFindings int
		score           int
	}{
		{"2026-11-29", 10, 18, 6, 3, 4, 12, 9, 54},
		{"2026-12-22", 11, 19, 4, 2, 2, 7, 6, 70},
		{"2026-12-29", 12, 20, 2, 1, 1, 3, 2, 84},
	}
	for _, r := range seedRows {
		_, err := store.exec(ctx, `
			INSERT INTO daily_metrics (
				tenant_id, metric_date, total_apps, total_hosts, total_processes, eol_processes, eol_hosts,
				shadow_processes, unique_cves, kev_count, exploitable_cves, expired_certs,
				expiring_certs, high_risk_licenses, avg_hygiene_score, critical_cves, posture_findings
			) VALUES (?, ?, ?, ?, 40, ?, ?, 1, 20, ?, 5, 0, 1, 2, ?, ?, ?)
		`, tid, r.date, r.apps, r.hosts, r.eolProcs, r.eolHosts, r.kevs, r.score, r.critCVEs, r.postureFindings)
		if err != nil {
			t.Fatalf("seed daily_metrics %s: %v", r.date, err)
		}
	}

	srv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{})
	defer srv.Close()

	get := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	// 1. Default 30d JSON diff
	rec30 := get("/api/v1/briefing/diff?range=30d")
	if rec30.Code != http.StatusOK {
		t.Fatalf("briefing/diff 30d HTTP %d: %s", rec30.Code, rec30.Body.String())
	}
	var diff30 ExecutiveDiffResponse
	if err := json.Unmarshal(rec30.Body.Bytes(), &diff30); err != nil {
		t.Fatalf("decode diff30: %v", err)
	}
	if diff30.FromDate != "2026-11-29" || diff30.ToDate != "2026-12-29" {
		t.Fatalf("unexpected 30d window: %s -> %s", diff30.FromDate, diff30.ToDate)
	}
	if diff30.OverallTrend != "improved" {
		t.Fatalf("expected OverallTrend=improved, got %q", diff30.OverallTrend)
	}
	if diff30.Deltas.HygieneScore != 30 || diff30.Deltas.OrgScore != 30 ||
		diff30.Deltas.KEVCount != -3 || diff30.Deltas.CriticalCVEs != -9 ||
		diff30.Deltas.EOLProcesses != -4 || diff30.Deltas.EOLHosts != -2 ||
		diff30.Deltas.PostureFindings != -7 || diff30.Deltas.TotalApps != 2 || diff30.Deltas.TotalHosts != 2 {
		t.Fatalf("unexpected 30d deltas: %+v", diff30.Deltas)
	}
	if len(diff30.AvailableDates) != 3 {
		t.Fatalf("expected 3 available dates, got %+v", diff30.AvailableDates)
	}

	// 2. 7d range picks 2026-12-22 -> 2026-12-29
	rec7 := get("/api/v1/briefing/diff?range=7d")
	var diff7 ExecutiveDiffResponse
	_ = json.Unmarshal(rec7.Body.Bytes(), &diff7)
	if diff7.FromDate != "2026-12-22" || diff7.ToDate != "2026-12-29" || diff7.Deltas.HygieneScore != 14 {
		t.Fatalf("unexpected 7d diff: %+v", diff7)
	}

	// 3. Explicit custom dates + regression check (reverse comparison 2026-11-29 vs 2026-12-22)
	recCustom := get("/api/v1/briefing/diff?from=2026-11-29&to=2026-12-22")
	var diffCustom ExecutiveDiffResponse
	_ = json.Unmarshal(recCustom.Body.Bytes(), &diffCustom)
	if diffCustom.FromDate != "2026-11-29" || diffCustom.ToDate != "2026-12-22" || diffCustom.Deltas.KEVCount != -2 {
		t.Fatalf("unexpected custom diff: %+v", diffCustom)
	}

	// 4. CSV export format
	recCSV := get("/api/v1/briefing/diff?range=30d&format=csv")
	if recCSV.Code != http.StatusOK || !strings.Contains(recCSV.Header().Get("Content-Type"), "text/csv") {
		t.Fatalf("CSV export failed: code=%d ct=%s", recCSV.Code, recCSV.Header().Get("Content-Type"))
	}
	csvStr := recCSV.Body.String()
	for _, want := range []string{"metric,label,from_date,from_value,to_date,to_value,delta,trend", "hygiene_score", "kev_count", "critical_cves", "posture_findings", "+30", "-3", "improved"} {
		if !strings.Contains(csvStr, want) {
			t.Fatalf("CSV missing %q:\n%s", want, csvStr)
		}
	}

	// 5. HTML print-to-PDF format
	recHTML := get("/api/v1/briefing/diff?range=30d&format=html&download=1")
	if recHTML.Code != http.StatusOK || !strings.Contains(recHTML.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("HTML export failed: code=%d ct=%s", recHTML.Code, recHTML.Header().Get("Content-Type"))
	}
	htmlStr := recHTML.Body.String()
	for _, want := range []string{"Karon Executive Fleet Time-Travel Diff", "window.print()", "2026-11-29", "2026-12-29", "+30 pts", "improved"} {
		if !strings.Contains(htmlStr, want) {
			t.Fatalf("HTML missing %q:\n%s", want, htmlStr)
		}
	}
}
