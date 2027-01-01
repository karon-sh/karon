package server

import (
	"testing"
	"time"
)

func TestEvaluateRuntimeAndOSEOL(t *testing.T) {
	ref := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

	cases := []struct {
		kind   string
		name   string
		ver    string
		want   string
		latest string
	}{
		{"rt", "java", "1.8.0_372", "eol", "21 LTS"},
		{"rt", "kotlin", "17.0.9", "supported", "21 LTS"},
		{"rt", "nodejs", "18.18.2", "eol", "26 LTS"},
		{"rt", "nodejs", "22.11.0", "supported", "26 LTS"},
		{"rt", "python", "3.6.8", "eol", "3.15"},
		{"rt", "python", "3.8.18", "eol", "3.15"},
		{"rt", "python", "3.10.12", "approaching", "3.15"},
		{"rt", "nginx", "1.24.0", "eol", "1.30"},
		{"rt", "dotnet", "6.0", "eol", "10.0 LTS"},
		{"rt", "php", "7.4.33", "eol", "8.4"},
		{"rt", "go", "1.22.1", "eol", "1.27"},
		{"rt", "cics", "5.5.0", "eol", "6.2"},
		{"rt", "cobol", "3.1.2", "eol", "6.4"},
		{"rt", "cobol", "3.2.0", "supported", "6.4"},
		{"rt", "cobol", "6.2.0", "eol", "6.4"},
		{"rt", "db2", "12.1.500", "approaching", "13"},
		{"rt", "ibm-mq", "9.3.0", "supported", "9.4 LTS"},
		{"os", "zos", "2.4", "eol", "3.1"},
		{"os", "z/os", "3.1", "supported", "3.1"},
		{"os", "sles", "10", "eol", "15"},
		{"os", "sles", "12.5", "eol", "15"},
		{"os", "sles", "15.7", "supported", "15"},
		{"os", "opensuse", "11.1", "eol", "15.6"},
		{"os", "ol", "7.9", "eol", "9"},
		{"os", "oracle-linux", "8.10", "supported", "9"},
		{"os", "aix", "7.1", "eol", "7.3"},
		{"os", "aix", "7.2", "eol", "7.3"},
		{"os", "aix", "7.3", "supported", "7.3"},
		{"os", "esxi", "6.5.0", "eol", "8.0"},
		{"os", "esxi", "7.0.3", "eol", "8.0"},
		{"os", "esxi", "8.0.3", "supported", "8.0"},
		{"os", "vcenter", "7.0.3", "eol", "8.0"},
		{"os", "rhel", "7.9", "eol", "10"},
		{"os", "rocky", "8.10", "supported", "10"},
		{"os", "almalinux", "9.4", "supported", "10"},
		{"os", "alpine", "3.21.10", "approaching", "3.22"},
		{"os", "ubuntu", "18.04.6 LTS", "eol", "26.04 LTS"},
		{"os", "ubuntu", "24.04.1 LTS", "supported", "26.04 LTS"},
		{"os", "debian", "12 (bookworm)", "supported", "12"},
		{"os", "macos", "15.2", "unknown", ""},
	}

	for _, tc := range cases {
		var got EOLInfo
		if tc.kind == "rt" {
			got = EvaluateRuntimeEOL(tc.name, tc.ver, ref)
		} else {
			got = EvaluateOSEOL(tc.name, tc.ver, ref)
		}
		if got.Status != tc.want {
			t.Errorf("%s(%q, %q) status = %q, want %q (date=%s)", tc.kind, tc.name, tc.ver, got.Status, tc.want, got.EOLDate)
		}
		if tc.latest != "" && got.LatestCycle != tc.latest {
			t.Errorf("%s(%q, %q) latest = %q, want %q", tc.kind, tc.name, tc.ver, got.LatestCycle, tc.latest)
		}
	}
}

func TestEvaluateSyncedCoreEOLCycles(t *testing.T) {
	ref := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)

	cases := []struct {
		kind    string
		name    string
		ver     string
		want    string
		eolDate string
		latest  string
	}{
		// Newly added active and LTS cycles
		{"os", "rhel", "10.3", "supported", "2035-05-31", "10"},
		{"os", "rocky", "10.0", "supported", "2035-05-31", "10"},
		{"os", "ubuntu", "26.04.1 LTS", "supported", "2031-05-29", "26.04 LTS"},
		{"rt", "postgres", "19.0", "supported", "2031-11-19", "19"},
		{"rt", "python", "3.15.3", "supported", "2031-10-31", "3.15"},
		{"rt", "dotnet", "11.0.1", "supported", "2028-11-14", "10.0 LTS"},
		{"rt", "kubernetes", "1.37.4", "supported", "2027-10-28", "1.38"},
		{"rt", "kubernetes", "1.38.0", "supported", "2028-02-28", "1.38"},
		{"rt", "nginx", "1.30.9", "supported", "2030-12-31", "1.30"},
		{"rt", "redis", "8.2.13", "supported", "2030-09-01", "8.12 / Valkey 8"},
		{"rt", "redis", "8.8.6", "approaching", "2027-01-29", "8.12 / Valkey 8"},
		{"rt", "redis", "8.10.5", "supported", "2030-12-31", "8.12 / Valkey 8"},
		{"rt", "redis", "8.12.2", "supported", "2030-12-31", "8.12 / Valkey 8"},

		// Corrected drifted EOL dates aligned with endoflife.date
		{"rt", "python", "3.10.22", "eol", "2026-10-01", "3.15"},
		{"rt", "kubernetes", "1.33.13", "eol", "2026-06-28", "1.38"},
		{"rt", "kubernetes", "1.34.13", "eol", "2026-10-27", "1.38"},
		{"rt", "kubernetes", "1.35.12", "approaching", "2027-02-28", "1.38"},
		{"rt", "kubernetes", "1.36.8", "approaching", "2027-06-28", "1.38"},
		{"rt", "nginx", "1.28.3", "eol", "2026-04-14", "1.30"},
		{"rt", "redis", "8.0.6", "eol", "2026-12-01", "8.12 / Valkey 8"},
		{"rt", "redis", "7.2.17", "supported", "2029-12-01", "8.12 / Valkey 8"},
		{"rt", "redis", "6.2.24", "approaching", "2027-04-01", "8.12 / Valkey 8"},
		{"os", "ubuntu", "22.04.5 LTS", "approaching", "2027-06-01", "26.04 LTS"},
	}

	for _, tc := range cases {
		var got EOLInfo
		if tc.kind == "rt" {
			got = EvaluateRuntimeEOL(tc.name, tc.ver, ref)
		} else {
			got = EvaluateOSEOL(tc.name, tc.ver, ref)
		}
		if got.Status != tc.want {
			t.Errorf("%s(%q, %q) status = %q, want %q (date=%s)", tc.kind, tc.name, tc.ver, got.Status, tc.want, got.EOLDate)
		}
		if got.EOLDate != tc.eolDate {
			t.Errorf("%s(%q, %q) eolDate = %q, want %q", tc.kind, tc.name, tc.ver, got.EOLDate, tc.eolDate)
		}
		if got.LatestCycle != tc.latest {
			t.Errorf("%s(%q, %q) latest = %q, want %q", tc.kind, tc.name, tc.ver, got.LatestCycle, tc.latest)
		}
	}
}
