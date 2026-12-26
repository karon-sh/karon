package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"pgregory.net/rapid"
)

/*
Oracle: Runtime & OS End-of-Life classifier + live endoflife.date refresh

Owns:
  - EvaluateRuntimeEOL, EvaluateOSEOL, evaluateProductEOL (internal/server/eol.go)
  - RefreshEOLCatalogFromAPI (internal/server/eol.go)

Laws:
  L1 (Runtime & OS alias normalization — eol.go:638-680):
     For every runtime alias ("kotlin"/"scala" -> "java", "ibm mq"/"mq" -> "ibm-mq")
     and OS distro alias ("red hat"/"redhat"/"rhel"/"centos"/"rocky"/"alma" -> "rhel",
     "opensuse" before "suse"/"sles", "z/os"/"zos", "ol"/"oracle", "windows server"/"windows-server",
     etc.), case- and whitespace-insensitive matching resolves to the same EOLInfo as
     the canonical catalog key.

  L2 (Specificity-first cycle matching — eol.go:690-719):
     For every catalog product and version string (with optional leading "v" and trailing
     build/LTS/release metadata), an exact normalized cycle match (e.g. "2012 R2" -> "2012-r2")
     takes precedence over major.minor.patch, which beats major.minor, which beats major.

  L3 (Status & date-boundary classification — eol.go:721-739):
     For every matched cycle with valid YYYY-MM-DD eolTime and any timestamp now:
       - now.After(eolTime)                    => Status == "eol"
       - !now.After(eolTime) && eolTime-now <= 180d => Status == "approaching"
       - eolTime-now > 180d                    => Status == "supported"
     And Status transitions monotonically from "supported" -> "approaching" -> "eol" as now advances.

  L4 (Unknown products & versions — eol.go:683-693, 717-719):
     Unknown products always return Status == "unknown" with empty EOLDate/Cycle/LatestCycle;
     known products with unmatched or unparseable versions return Status == "unknown".

  L5 (Live endoflife.date refresh safety — eol.go:768-844):
     RefreshEOLCatalogFromAPI rejects invalid/non-HTTP(S) baseURLs, preserves existing catalog
     entries on HTTP/network/JSON errors or empty valid cycles, accepts valid YYYY-MM-DD strings
     and both boolean values ("eol": false -> supported, "eol": true -> eol), rejects malformed
     date strings (even 10-char ones), and sets LatestCycle only from an accepted cycle row.
*/

func snapshotEOLCatalog() map[string]eolProduct {
	eolCatalogMu.RLock()
	defer eolCatalogMu.RUnlock()
	cp := make(map[string]eolProduct, len(eolCatalog))
	for k, v := range eolCatalog {
		cycles := make([]eolCycle, len(v.cycles))
		copy(cycles, v.cycles)
		cp[k] = eolProduct{latest: v.latest, cycles: cycles}
	}
	return cp
}

func restoreEOLCatalog(snap map[string]eolProduct) {
	eolCatalogMu.Lock()
	defer eolCatalogMu.Unlock()
	cp := make(map[string]eolProduct, len(snap))
	for k, v := range snap {
		cycles := make([]eolCycle, len(v.cycles))
		copy(cycles, v.cycles)
		cp[k] = eolProduct{latest: v.latest, cycles: cycles}
	}
	eolCatalog = cp
}

func TestOracleEOL_ClassificationAndAliases(t *testing.T) {
	// Capture read-only catalog keys for generation
	snap := snapshotEOLCatalog()
	keys := make([]string, 0, len(snap))
	for k := range snap {
		keys = append(keys, k)
	}

	rapid.Check(t, func(t *rapid.T) {
		key := rapid.SampledFrom(keys).Draw(t, "productKey")
		prod := snap[key]
		cyc := rapid.SampledFrom(prod.cycles).Draw(t, "cycle")
		eolTime, err := time.Parse("2006-01-02", cyc.eolDate)
		if err != nil {
			t.Fatalf("catalog %s/%s has invalid date %q: %v", key, cyc.cycle, cyc.eolDate, err)
		}

		// Vary version formatting: optional "v" prefix, optional patch suffix, optional trailing label
		ver := cyc.cycle
		if strings.Contains(ver, "-") && rapid.Bool().Draw(t, "spaceInsteadOfDash") {
			ver = strings.ReplaceAll(strings.ToUpper(ver), "-", " ")
		} else {
			if rapid.Bool().Draw(t, "vPrefix") {
				ver = "v" + ver
			}
			if !strings.Contains(ver, "-") && rapid.Bool().Draw(t, "trailingMeta") {
				ver = ver + rapid.SampledFrom([]string{" LTS", " (bookworm)", "_372"}).Draw(t, "meta")
			}
		}
		if rapid.Bool().Draw(t, "padVer") {
			ver = "  " + ver + "  "
		}

		// Check all 3 status regions around eolTime (L3)
		deltaHours := rapid.IntRange(-24*400, 24*400).Draw(t, "deltaHours")
		now := eolTime.Add(time.Duration(deltaHours) * time.Hour)

		got := evaluateProductEOL(key, ver, now)
		if got.Cycle != cyc.cycle || got.EOLDate != cyc.eolDate || got.LatestCycle != prod.latest {
			t.Fatalf("L2 violated for %s ver=%q: got=%+v want cycle=%q date=%q latest=%q",
				key, ver, got, cyc.cycle, cyc.eolDate, prod.latest)
		}

		var wantStatus string
		switch {
		case now.After(eolTime):
			wantStatus = "eol"
		case eolTime.Sub(now) <= 180*24*time.Hour:
			wantStatus = "approaching"
		default:
			wantStatus = "supported"
		}
		if got.Status != wantStatus {
			t.Fatalf("L3 violated for %s/%s at now=%v (eol=%v): got=%q want=%q",
				key, cyc.cycle, now, eolTime, got.Status, wantStatus)
		}

		// Exact 180-day & EOL-day boundary checks (L3)
		at180 := evaluateProductEOL(key, cyc.cycle, eolTime.Add(-180*24*time.Hour))
		before180 := evaluateProductEOL(key, cyc.cycle, eolTime.Add(-180*24*time.Hour-time.Second))
		atEOL := evaluateProductEOL(key, cyc.cycle, eolTime)
		afterEOL := evaluateProductEOL(key, cyc.cycle, eolTime.Add(time.Second))
		if before180.Status != "supported" || at180.Status != "approaching" || atEOL.Status != "approaching" || afterEOL.Status != "eol" {
			t.Fatalf("L3 boundary violated for %s/%s: -180d1s=%s -180d=%s atEOL=%s +1s=%s",
				key, cyc.cycle, before180.Status, at180.Status, atEOL.Status, afterEOL.Status)
		}
	})

	// L1: Runtime & OS alias equivalence over generated dates
	rapid.Check(t, func(t *rapid.T) {
		now := time.Date(rapid.IntRange(2020, 2032).Draw(t, "y"), time.Month(rapid.IntRange(1, 12).Draw(t, "m")), 15, 0, 0, 0, 0, time.UTC)

		// Runtime aliases
		rtAlias := rapid.SampledFrom([]struct{ alias, canonical, ver string }{
			{"kotlin", "java", "17.0.9"},
			{"SCALA", "java", "1.8.0_372"},
			{" ibm mq ", "ibm-mq", "9.3.0"},
			{"MQ", "ibm-mq", "9.1.0"},
		}).Draw(t, "rtAlias")
		if got, want := EvaluateRuntimeEOL(rtAlias.alias, rtAlias.ver, now), EvaluateRuntimeEOL(rtAlias.canonical, rtAlias.ver, now); got != want {
			t.Fatalf("L1 runtime alias %q != %q: got=%+v want=%+v", rtAlias.alias, rtAlias.canonical, got, want)
		}

		// OS distro aliases (including "Red Hat Enterprise Linux" with space & openSUSE vs SUSE precedence)
		osAlias := rapid.SampledFrom([]struct{ alias, canonical, ver string }{
			{"Red Hat Enterprise Linux", "rhel", "7.9"},
			{"redhat", "rhel", "8.10"},
			{"CentOS Linux", "rhel", "7.9"},
			{"Rocky Linux", "rhel", "8.10"},
			{"AlmaLinux", "rhel", "9.4"},
			{"Ubuntu 22.04 LTS", "ubuntu", "22.04.1"},
			{"Debian GNU/Linux", "debian", "12"},
			{"Alpine Linux", "alpine", "3.21.1"},
			{"IBM z/OS", "zos", "2.4"},
			{"z/OS", "zos", "3.1"},
			{"openSUSE Leap", "opensuse", "15.6"},
			{"SUSE Linux Enterprise Server", "sles", "15.5"},
			{"SLES", "sles", "12.5"},
			{"ol", "oracle-linux", "7.9"},
			{"Oracle Linux Server", "oracle-linux", "8.10"},
			{"IBM AIX", "aix", "7.2"},
			{"VMware ESXi", "esxi", "7.0.3"},
			{"VMware vCenter Server", "vcenter", "8.0"},
			{"Microsoft Windows Server", "windows-server", "2012 R2"},
			{"windows-server", "windows-server", "2022"},
		}).Draw(t, "osAlias")
		if got, want := EvaluateOSEOL(osAlias.alias, osAlias.ver, now), EvaluateOSEOL(osAlias.canonical, osAlias.ver, now); got != want {
			t.Fatalf("L1 OS alias %q != %q (ver=%q): got=%+v want=%+v", osAlias.alias, osAlias.canonical, osAlias.ver, got, want)
		}

		// Explicit check: Windows Server "2012 R2" must resolve to cycle "2012-r2" (L2)
		if r2 := EvaluateOSEOL("Microsoft Windows Server", "2012 R2", now); r2.Cycle != "2012-r2" {
			t.Fatalf("L2 Windows Server 2012 R2 expected cycle 2012-r2, got %+v", r2)
		}
		// Explicit check: major.minor.patch beats major.minor when trailing metadata prevents exact match (L2)
		if df := EvaluateRuntimeEOL("dotnet-framework", "4.6.2.1", now); df.Cycle != "4.6.2" {
			t.Fatalf("L2 dotnet-framework 4.6.2.1 expected cycle 4.6.2 (not 4.6), got %+v", df)
		}

		// L4: Unknown product & unmatched/unparseable version
		if unk := EvaluateRuntimeEOL("definitely-not-a-runtime", "1.0.0", now); unk != (EOLInfo{Status: "unknown"}) {
			t.Fatalf("L4 unknown product returned %+v", unk)
		}
		if bad := EvaluateRuntimeEOL("java", "no-digits-here", now); bad.Status != "unknown" || bad.LatestCycle != "21 LTS" {
			t.Fatalf("L4 unparseable version returned %+v", bad)
		}
		if bareV := EvaluateRuntimeEOL("java", "v", now); bareV.Status != "unknown" || bareV.LatestCycle != "21 LTS" {
			t.Fatalf("L4 bare 'v' version returned %+v", bareV)
		}
		if empty := EvaluateRuntimeEOL("java", "   ", now); empty != (EOLInfo{Status: "unknown"}) {
			t.Fatalf("L4 empty version returned %+v", empty)
		}
		if unmatched := EvaluateRuntimeEOL("java", "999.999.999", now); unmatched.Status != "unknown" || unmatched.LatestCycle != "21 LTS" {
			t.Fatalf("L4 unmatched version returned %+v", unmatched)
		}
	})
}

func TestOracleEOL_RefreshCatalogFromAPI(t *testing.T) {
	orig := snapshotEOLCatalog()
	t.Cleanup(func() { restoreEOLCatalog(orig) })

	// Invalid base URLs must return error and update 0
	for _, badURL := range []string{"ftp://endoflife.date/api", "javascript:alert(1)", "://bad"} {
		if n, err := RefreshEOLCatalogFromAPI(context.Background(), badURL, []string{"kafka"}, nil); err == nil || n != 0 {
			t.Fatalf("L5 expected error for bad baseURL %q, got updated=%d err=%v", badURL, n, err)
		}
	}

	rapid.Check(t, func(t *rapid.T) {
		restoreEOLCatalog(snapshotEOLCatalog()) // ensure clean map
		defer restoreEOLCatalog(orig)

		type apiRow struct {
			Cycle any `json:"cycle"`
			EOL   any `json:"eol"`
		}
		nRows := rapid.IntRange(0, 6).Draw(t, "nRows")
		rows := make([]apiRow, nRows)
		type expectedCycle struct {
			cycle      string
			wantStatus string // "eol", "supported", or date string
		}
		var expected []expectedCycle
		for i := 0; i < nRows; i++ {
			cyc := rapid.SampledFrom([]string{"1.0", "2.0", "3.0", "4.0", "5.0", "", "  "}).Draw(t, "cyc")
			eolKind := rapid.IntRange(0, 5).Draw(t, "eolKind")
			var eolVal any
			switch eolKind {
			case 0:
				eolVal = "2020-01-01" // valid past date
			case 1:
				eolVal = "2032-06-30" // valid future date
			case 2:
				eolVal = false // official endoflife.date active cycle
			case 3:
				eolVal = true // official endoflife.date already-EOL cycle
			case 4:
				eolVal = "not-a-date" // malformed 10-char string!
			case 5:
				eolVal = nil // missing/null
			}
			rows[i] = apiRow{Cycle: cyc, EOL: eolVal}

			trimCyc := strings.TrimSpace(cyc)
			if trimCyc == "" {
				continue
			}
			switch eolKind {
			case 0:
				expected = append(expected, expectedCycle{trimCyc, "eol"})
			case 1:
				expected = append(expected, expectedCycle{trimCyc, "supported"})
			case 2:
				expected = append(expected, expectedCycle{trimCyc, "supported"})
			case 3:
				expected = append(expected, expectedCycle{trimCyc, "eol"})
			}
		}

		payload, _ := json.Marshal(rows)
		statusCode := rapid.SampledFrom([]int{200, 200, 200, 300, 404, 500}).Draw(t, "statusCode")
		mockClient := &http.Client{
			Transport: v130RoundTripFunc(func(r *http.Request) (*http.Response, error) {
				if !strings.HasSuffix(r.URL.Path, "/apache-kafka.json") {
					t.Fatalf("L5 unexpected slug path: %s", r.URL.Path)
				}
				return &http.Response{
					StatusCode: statusCode,
					Body:       io.NopCloser(strings.NewReader(string(payload))),
					Header:     make(http.Header),
				}, nil
			}),
		}

		restoreEOLCatalog(orig)
		updated, err := RefreshEOLCatalogFromAPI(context.Background(), "https://endoflife.date/api/", []string{"kafka"}, mockClient)
		if err != nil {
			t.Fatalf("L5 unexpected error: %v", err)
		}

		now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
		if statusCode >= 300 || len(expected) == 0 {
			if updated != 0 {
				t.Fatalf("L5 expected updated=0 (status=%d validRows=%d), got %d", statusCode, len(expected), updated)
			}
			// Must preserve existing embedded catalog untouched!
			if got := EvaluateRuntimeEOL("kafka", "3.7.0", now); got.Status != "eol" {
				t.Fatalf("L5 failed refresh corrupted embedded kafka catalog: %+v", got)
			}
			return
		}

		if updated != 1 {
			t.Fatalf("L5 expected updated=1, got %d", updated)
		}
		// LatestCycle must come from the FIRST accepted cycle, never a skipped null/malformed row
		wantLatest := expected[0].cycle
		// Verify first occurrence of each distinct cycle matches expected status
		seen := map[string]bool{}
		for _, ec := range expected {
			if seen[ec.cycle] {
				continue
			}
			seen[ec.cycle] = true
			got := EvaluateRuntimeEOL("kafka", ec.cycle+".1", now)
			if got.Status != ec.wantStatus {
				t.Fatalf("L5 refreshed cycle %q (rows=%+v): got status=%q want=%q (info=%+v)",
					ec.cycle, rows, got.Status, ec.wantStatus, got)
			}
			if got.LatestCycle != wantLatest {
				t.Fatalf("L5 refreshed LatestCycle=%q want=%q (rows=%+v)", got.LatestCycle, wantLatest, rows)
			}
		}
	})
}
