package agent

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/karon-sh/karon/internal/model"
	"pgregory.net/rapid"
)

// TestCobolOracle_ProcMapsDeletedAndSpaces verifies that inspectProcMapsForCobol
// still detects COBOL shared libraries when /proc/<pid>/maps lines end with " (deleted)"
// (after in-place package upgrades) or live in paths containing spaces.
func TestCobolOracle_ProcMapsDeletedAndSpaces(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		lib := rapid.SampledFrom([]string{
			"libcob.so.4.0.0",
			"libcobrts64.so.3",
			"libcob2_64r.so.1",
		}).Draw(rt, "lib")
		dir := rapid.SampledFrom([]string{
			"/usr/lib/s390x-linux-gnu",
			"/opt/micro focus/lib",
		}).Draw(rt, "dir")
		deleted := rapid.Bool().Draw(rt, "deleted")

		suffix := ""
		if deleted {
			suffix = " (deleted)"
		}
		mapsLine := "7f8a001000-7f8a050000 r-xp 00000000 fd:01 123456 " + dir + "/" + lib + suffix + "\n"
		det := inspectProcMapsForCobol(mapsLine)
		if !det.matched {
			rt.Fatalf("inspectProcMapsForCobol missed %q", mapsLine)
		}
		if det.libName != lib {
			rt.Fatalf("inspectProcMapsForCobol(%q): libName=%q, want %q", mapsLine, det.libName, lib)
		}
	})
}

// TestReachabilityOracle_NestedNodeModulesAndPyPIHyphens verifies ParseLoadedArtifacts & MarkLoadedSBOMComponents:
// 1. Nested node_modules paths (/app/node_modules/express/node_modules/lodash/index.js) record BOTH
//    outer and inner packages (including @scoped nested packages).
// 2. Hyphenated PyPI packages (e.g. "scikit-learn") match underscore site-packages directories ("scikit_learn").
func TestReachabilityOracle_NestedNodeModulesAndPyPIHyphens(t *testing.T) {
	maps := strings.Join([]string{
		"7f10-7f20 r-xp 0000 08:01 1 /srv/app/node_modules/express/node_modules/lodash/lodash.js",
		"7f20-7f30 r-xp 0000 08:01 2 /srv/app/node_modules/a/node_modules/@scope/inner/index.js",
		"7f30-7f40 r-xp 0000 08:01 3 /usr/lib/python3.11/site-packages/scikit_learn/metrics.cpython-311.so",
		"7f40-7f50 r-xp 0000 08:01 4 /srv/app/node_modules/@empty/",
	}, "\n")

	loaded := ParseLoadedArtifacts(maps, nil)
	for _, want := range []string{"express", "lodash", "@scope/inner", "scikit_learn"} {
		if !loaded[want] {
			t.Fatalf("ParseLoadedArtifacts missing %q in %v", want, loaded)
		}
	}
	if loaded["@empty/"] {
		t.Fatalf("malformed trailing-slash scoped package leaked into loaded set: %v", loaded)
	}

	comps := []model.CycloneDXComponent{
		{Name: "lodash", Version: "4.17.20"},
		{Name: "@scope/inner", Version: "1.0.0"},
		{Name: "scikit-learn", Version: "1.4.0"},
		{Name: "unused-pkg", Version: "1.0.0"},
	}
	marked := MarkLoadedSBOMComponents(comps, loaded)
	if marked != 3 {
		t.Fatalf("expected 3 components marked loaded (lodash, @scope/inner, scikit-learn), got %d", marked)
	}
	if comps[2].GetProperty("karon:loaded_in_memory") != "true" {
		t.Fatalf("hyphenated PyPI package scikit-learn was not matched against site-packages/scikit_learn")
	}
}

// TestWindowsOracle_CsprojXMLAndIISPorts verifies Windows/NuGet/IIS parser invariants:
// 1. extractNuGetDeps parses .csproj <PackageReference> regardless of attribute order
//    (Version before Include), supports child <Version> elements, and ignores XML comments.
// 2. parseIISApplicationHostConfigBytes ignores ports > 65535.
// 3. parseWindowsHostInfo normalizes multi-space "Windows Server 2012   R2" to "2012 R2".
func TestWindowsOracle_CsprojXMLAndIISPorts(t *testing.T) {
	dir := t.TempDir()
	csproj := `<?xml version="1.0" encoding="utf-8"?>
<Project Sdk="Microsoft.NET.Sdk.Web">
  <ItemGroup>
    <!-- <PackageReference Include="Commented.Out.Pkg" Version="1.0.0" /> -->
    <PackageReference Version="13.0.3" Include="Newtonsoft.Json" />
    <PackageReference Include="Serilog">
      <Version>3.1.1</Version>
    </PackageReference>
    <PackageReference Include="Dapper" Version="2.1.35" />
  </ItemGroup>
</Project>`
	if err := os.WriteFile(filepath.Join(dir, "App.csproj"), []byte(csproj), 0o644); err != nil {
		t.Fatal(err)
	}
	comps := extractNuGetDeps(dir, dir)
	got := map[string]string{}
	for _, c := range comps {
		got[c.Name] = c.Version
	}
	if _, commented := got["Commented.Out.Pkg"]; commented {
		t.Fatalf("commented-out PackageReference leaked into NuGet SBOM: %v", got)
	}
	want := map[string]string{
		"Newtonsoft.Json": "13.0.3",
		"Serilog":         "3.1.1",
		"Dapper":          "2.1.35",
	}
	if len(got) != len(want) {
		t.Fatalf("extractNuGetDeps(.csproj) = %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("extractNuGetDeps[%s] = %q, want %q", k, got[k], v)
		}
	}

	// IIS binding port > 65535 must be rejected.
	iisXML := `<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.applicationHost>
    <applicationPools><add name="ShopPool" managedRuntimeVersion="v4.0" /></applicationPools>
    <sites>
      <site name="Shop">
        <bindings>
          <binding bindingInformation="*:443:" />
          <binding bindingInformation="*:99999:" />
        </bindings>
        <application path="/" applicationPool="ShopPool">
          <virtualDirectory path="/" physicalPath="C:\inetpub\shop" />
        </application>
      </site>
    </sites>
  </system.applicationHost>
</configuration>`
	sites := parseIISApplicationHostConfigBytes([]byte(iisXML))
	if s := sites["shoppool"]; len(s.Ports) != 1 || s.Ports[0] != 443 {
		t.Fatalf("expected only valid port [443], got %v", s.Ports)
	}

	// Multi-space Windows Server 2012   R2 normalization.
	hi := model.HostInfo{OSName: "Microsoft Windows Server 2012   R2 Standard"}
	parseWindowsHostInfo(&hi)
	if hi.OSDistro != "windows-server" || hi.OSVersion != "2012 R2" {
		t.Fatalf("parseWindowsHostInfo multi-space = (%q, %q), want (windows-server, 2012 R2)", hi.OSDistro, hi.OSVersion)
	}
}

// TestClientOracle_PolicyGateRedirectAndBackoffCap verifies Client HTTP edge cases:
// 1. EvaluateSnapshotPolicy treats 3xx redirects and non-JSON 200 responses as errors instead of
//    silently reporting a clean policy FAIL with nil error, and trims whitespace failOn.
// 2. Retry backoff never overflows int64 even for large attempt counts.
func TestClientOracle_PolicyGateRedirectAndBackoffCap(t *testing.T) {
	c := NewClient("https://karon.example.test", "key")
	c.httpClient = &http.Client{
		Transport: agentRTFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Query().Get("fail_on") != "high" {
				t.Errorf("expected whitespace failOn to default to high, got %q", r.URL.Query().Get("fail_on"))
			}
			return &http.Response{
				StatusCode: http.StatusFound,
				Body:       io.NopCloser(strings.NewReader("<html>login redirect</html>")),
				Header:     make(http.Header),
			}, nil
		}),
	}
	passed, _, err := c.EvaluateSnapshotPolicy(context.Background(), &model.Snapshot{}, "   ")
	if passed || err == nil {
		t.Fatalf("expected 302 redirect from EvaluateSnapshotPolicy to return an error, got passed=%v err=%v", passed, err)
	}

	// Property: computeRetryBackoff must always be strictly bounded and non-negative for any attempt >= 1.
	rapid.Check(t, func(rt *rapid.T) {
		attempt := rapid.IntRange(1, 100).Draw(rt, "attempt")
		baseMs := rapid.IntRange(1, 5000).Draw(rt, "baseMs")
		wait := computeRetryBackoff(time.Duration(baseMs)*time.Millisecond, attempt)
		if wait < 10*time.Millisecond || wait > maxRetryBackoffWait*2 {
			rt.Fatalf("computeRetryBackoff(base=%dms, attempt=%d) out of bounds: %v", baseMs, attempt, wait)
		}
	})
}
