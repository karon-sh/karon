package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// TestLanguagesOracle_LockfilesAndSwiftCredSanitization verifies native lockfile extractors:
// 1. Cargo.lock & poetry.lock / uv.lock parse TOML values with inline # comments, tight/aligned
//    '=' spacing, and single/double quotes without corrupting versions or PURLs.
// 2. Swift Package.resolved sanitizes embedded git credentials in Location so passwords/tokens
//    NEVER leak into SBOM PURLs.
// 3. Pipfile.lock skips unpinned wildcard/range specifiers ("*", ">=1.0") instead of emitting bogus PURLs.
// 4. Composer.lock trims package names and strips 'v'/'V' only when followed by a version digit.
func TestLanguagesOracle_LockfilesAndSwiftCredSanitization(t *testing.T) {
	// Property 1: TOML lockfile parsing across formatting variations (Cargo.lock & poetry.lock).
	rapid.Check(t, func(rt *rapid.T) {
		pkg := rapid.SampledFrom([]string{"serde", "tokio", "axum", "requests", "urllib3"}).Draw(rt, "pkg")
		ver := rapid.SampledFrom([]string{"1.0.210", "2.32.3", "0.7.5-rc.1"}).Draw(rt, "ver")
		eqStyle := rapid.SampledFrom([]string{"=", " = ", "  =  "}).Draw(rt, "eqStyle")
		quote := rapid.SampledFrom([]string{`"`, `'`}).Draw(rt, "quote")
		comment := rapid.SampledFrom([]string{"", " # pinned", "   # CVE-2026-0001 fix"}).Draw(rt, "comment")

		content := "[[package]]\n" +
			"name" + eqStyle + quote + pkg + quote + comment + "\n" +
			"version" + eqStyle + quote + ver + quote + comment + "\n"

		dir := t.TempDir()
		cargoPath := filepath.Join(dir, "Cargo.lock")
		if err := os.WriteFile(cargoPath, []byte(content), 0o644); err != nil {
			rt.Fatal(err)
		}
		comps := extractCargoLock(cargoPath, dir)
		if len(comps) != 1 || comps[0].Name != pkg || comps[0].Version != ver || comps[0].PURL != "pkg:cargo/"+pkg+"@"+ver {
			rt.Fatalf("extractCargoLock failed on %q: got %+v", content, comps)
		}

		poetryPath := filepath.Join(dir, "poetry.lock")
		if err := os.WriteFile(poetryPath, []byte(content), 0o644); err != nil {
			rt.Fatal(err)
		}
		pyComps := extractPythonTOMLLock(poetryPath, dir, "native-poetry")
		if len(pyComps) != 1 || pyComps[0].Name != pkg || pyComps[0].Version != ver || pyComps[0].PURL != "pkg:pypi/"+pkg+"@"+ver {
			rt.Fatalf("extractPythonTOMLLock failed on %q: got %+v", content, pyComps)
		}
	})

	// Property 2: Swift Package.resolved must NEVER leak credentials from Location into PURL.
	rapid.Check(t, func(rt *rapid.T) {
		user := rapid.SampledFrom([]string{"ci-bot", "oauth2", "deploy"}).Draw(rt, "user")
		secret := rapid.SampledFrom([]string{"ghp_SecretToken999", "s3cr3tPass!", "tok@with@at"}).Draw(rt, "secret")
		scheme := rapid.SampledFrom([]string{"https://", "HTTPS://", "http://"}).Draw(rt, "scheme")
		loc := scheme + user + ":" + secret + "@github.com/apple/swift-nio.git"

		doc, _ := json.Marshal(map[string]any{
			"pins": []map[string]any{
				{
					"identity": "swift-nio",
					"location": loc,
					"state":    map[string]string{"version": "2.65.0"},
				},
			},
		})
		dir := t.TempDir()
		p := filepath.Join(dir, "Package.resolved")
		if err := os.WriteFile(p, doc, 0o644); err != nil {
			rt.Fatal(err)
		}
		comps := extractSwiftPackageResolved(p, dir)
		if len(comps) != 1 {
			rt.Fatalf("expected 1 swift component, got %d", len(comps))
		}
		if strings.Contains(comps[0].PURL, secret) || strings.Contains(comps[0].PURL, user+":") {
			rt.Fatalf("SECRET LEAK in Swift PURL: %q", comps[0].PURL)
		}
		if comps[0].PURL != "pkg:swift/github.com/apple/swift-nio@2.65.0" {
			rt.Fatalf("unexpected Swift PURL: %q", comps[0].PURL)
		}
	})

	// 3. Pipfile.lock must skip wildcard/range versions and only emit exact pinned versions.
	{
		dir := t.TempDir()
		pipPath := filepath.Join(dir, "Pipfile.lock")
		pipJSON := `{"default":{"requests":{"version":"==2.32.3"},"wild":{"version":"*"},"ranged":{"version":">=1.2.0"},"empty":{"version":""}}}`
		if err := os.WriteFile(pipPath, []byte(pipJSON), 0o644); err != nil {
			t.Fatal(err)
		}
		comps := extractPipfileLock(pipPath, dir)
		if len(comps) != 1 || comps[0].Name != "requests" || comps[0].Version != "2.32.3" {
			t.Fatalf("extractPipfileLock emitted unpinned/invalid versions: %+v", comps)
		}
	}

	// 4. Composer.lock trims names and strips V/v prefix only before numeric versions.
	{
		dir := t.TempDir()
		compPath := filepath.Join(dir, "composer.lock")
		compJSON := `{"packages":[{"name":" symfony/http-kernel ","version":"V6.4.8"},{"name":"acme/vdev","version":"v1.2.3"}]}`
		if err := os.WriteFile(compPath, []byte(compJSON), 0o644); err != nil {
			t.Fatal(err)
		}
		comps := extractComposerLock(compPath, dir)
		if len(comps) != 2 || comps[0].Name != "symfony/http-kernel" || comps[0].Version != "6.4.8" ||
			comps[0].PURL != "pkg:composer/symfony/http-kernel@6.4.8" {
			t.Fatalf("extractComposerLock unexpected output: %+v", comps)
		}
	}
}

// TestK8sMapperOracle_VersionSignatureAndTopology verifies K8s mapper invariants:
// 1. ParseK8sVersionJSON handles uppercase 'V' and falls back to major.minor when gitVersion yields empty.
// 2. detectK8sImageSignatureAnnotation rejects all negative/failure values ("0", "no", "denied",
//    "error", "invalid", "unsigned", "false", "failed", "unverified").
// 3. BuildK8sTopologyIndex deduplicates IngressHosts across multiple paths on the same host.
// 4. BuildPodIndexFromJSON strips cri-o:// and docker:// runtime schemes from ImageID.
func TestK8sMapperOracle_VersionSignatureAndTopology(t *testing.T) {
	// 1. ParseK8sVersionJSON
	if got := ParseK8sVersionJSON([]byte(`{"gitVersion":"V1.31.2+k3s1"}`)); got != "1.31.2" {
		t.Fatalf("ParseK8sVersionJSON uppercase V = %q, want 1.31.2", got)
	}
	if got := ParseK8sVersionJSON([]byte(`{"gitVersion":"v","major":"1","minor":"30+"}`)); got != "1.30" {
		t.Fatalf("ParseK8sVersionJSON bare v fallback = %q, want 1.30", got)
	}

	// 2. detectK8sImageSignatureAnnotation negative values must NEVER report signed=true.
	rapid.Check(t, func(rt *rapid.T) {
		key := rapid.SampledFrom([]string{
			"cosign.sigstore.dev/signature",
			"kyverno.io/verify-images",
			"karon.io/image-verified",
		}).Draw(rt, "key")
		negVal := rapid.SampledFrom([]string{
			"", " ", "false", "FALSE", "0", "no", "NO", "failed", "unverified", "unsigned", "denied", "error", "invalid",
		}).Draw(rt, "negVal")
		if detectK8sImageSignatureAnnotation(map[string]string{key: negVal}) {
			rt.Fatalf("negative annotation %s=%q falsely reported signed=true", key, negVal)
		}
	})

	// 3. BuildK8sTopologyIndex deduplicates IngressHosts.
	ingRaw := []byte(`{"items":[{"metadata":{"namespace":"prod"},"spec":{"rules":[{"host":"api.karon.sh","http":{"paths":[{"backend":{"service":{"name":"gateway"}}},{"backend":{"service":{"name":"gateway"}}}]}}]}}]}`)
	svcRaw := []byte(`{"items":[{"metadata":{"name":"gateway","namespace":"prod"},"spec":{"clusterIP":"10.96.0.10"}}]}`)
	svcByIP, _ := BuildK8sTopologyIndex(nil, svcRaw, nil, ingRaw)
	if got := svcByIP["10.96.0.10"].IngressHosts; len(got) != 1 || got[0] != "api.karon.sh" {
		t.Fatalf("expected deduplicated IngressHosts [api.karon.sh], got %v", got)
	}

	// 4. BuildPodIndexFromJSON strips cri-o:// and docker:// prefixes from ImageID.
	cid := "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	digest := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	for _, scheme := range []string{"cri-o://", "docker://", "docker-pullable://", "containerd://"} {
		raw := []byte(`{"items":[{"metadata":{"name":"web-1","namespace":"prod"},"spec":{"containers":[{"name":"app","image":"nginx:1.25"}]},"status":{"containerStatuses":[{"name":"app","containerID":"cri-o://` + cid + `","image":"nginx:1.25","imageID":"` + scheme + `docker.io/library/nginx@sha256:` + digest + `"}]}}]}`)
		idx, err := BuildPodIndexFromJSON(raw)
		if err != nil {
			t.Fatal(err)
		}
		want := "docker.io/library/nginx@sha256:" + digest
		if idx[cid].ImageRef != want {
			t.Fatalf("scheme %q not stripped from ImageID: got %q, want %q", scheme, idx[cid].ImageRef, want)
		}
	}
}
