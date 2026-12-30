package agent

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/karon-sh/karon/internal/model"
	gnet "github.com/shirou/gopsutil/v4/net"
)

type v230RoundTripFunc func(*http.Request) (*http.Response, error)

func (f v230RoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func v230JSONResp(status int, body string) *http.Response {
	h := make(http.Header)
	h.Set("Content-Type", "application/json")
	return &http.Response{
		StatusCode: status,
		Header:     h,
		Body:       io.NopCloser(bytes.NewBufferString(body)),
	}
}

// --- 1. Static Entrypoint-to-Symbol Reachability Tests ---

func TestStaticReachabilityJSDepthCapsSymlinksSecretsAndWindowsPaths(t *testing.T) {
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, "src", "index.js"), `
// import "commented-out-pkg";
const express = require('express');
import core from "@babel/core/lib/transform";
import { loadHelper } from "./helper";
import "./oversized";
import "./.env";
const dyn = import('axios');
`)
	mustWriteFile(t, filepath.Join(dir, "src", "helper.js"), `
const lodash = require("lodash/fp");
import "./deep2";
import "./index"; // cycle back to entrypoint
`)
	mustWriteFile(t, filepath.Join(dir, "src", "deep2.js"), `
import chalk from "chalk";
import "./deep3"; // depth 3 exceeds maxStaticImportDepth (2)
`)
	mustWriteFile(t, filepath.Join(dir, "src", "deep3.js"), `
import tooDeep from "should-not-traverse-depth3";
`)
	// Oversized file > 256 KiB must be skipped safely
	mustWriteFile(t, filepath.Join(dir, "src", "oversized.js"),
		strings.Repeat("// padding\n", 26000)+`const big = require("oversized-pkg");`+"\n")
	// Secret .env file must NEVER be read
	mustWriteFile(t, filepath.Join(dir, "src", ".env"), `API_KEY=supersecret
require("env-secret-pkg")
`)

	// Symlink escaping ServedDir must be rejected
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "outside.js")
	mustWriteFile(t, outsideFile, `const escaped = require("escaped-symlink-pkg");`)
	if runtime.GOOS != "windows" {
		_ = os.Symlink(outsideFile, filepath.Join(dir, "src", "escape.js"))
		mustWriteFile(t, filepath.Join(dir, "src", "index.js"), `
const express = require('express');
import core from "@babel/core/lib/transform";
import { loadHelper } from "./helper";
import "./oversized";
import "./escape";
import "./.env";
const dyn = import('axios');
`)
	}

	// Test cross-platform Windows backslash entrypoint normalization
	proc := model.ProcessInfo{
		Runtime:    "nodejs",
		ServedDir:  dir,
		Entrypoint: filepath.ToSlash(dir) + `\src\index.js`,
	}
	imported := CollectStaticImportsForProcess(proc)

	for _, want := range []string{"express", "@babel/core", "axios", "lodash", "chalk"} {
		if !imported[want] {
			t.Errorf("expected JS static import %q, got %v", want, imported)
		}
	}
	for _, forbid := range []string{"commented-out-pkg", "should-not-traverse-depth3", "oversized-pkg", "env-secret-pkg", "escaped-symlink-pkg"} {
		if imported[forbid] {
			t.Errorf("did NOT expect %q in JS static imports, got %v", forbid, imported)
		}
	}

	// Verify file-count cap (max 64 files per process)
	capDir := t.TempDir()
	var rootLines strings.Builder
	for i := 0; i < 80; i++ {
		name := fmt.Sprintf("m%02d", i)
		rootLines.WriteString(fmt.Sprintf("import './%s';\n", name))
		mustWriteFile(t, filepath.Join(capDir, name+".js"), fmt.Sprintf("import 'pkg-%02d';\n", i))
	}
	mustWriteFile(t, filepath.Join(capDir, "index.js"), rootLines.String())
	capImports := CollectStaticImportsForProcess(model.ProcessInfo{
		Runtime:    "nodejs",
		ServedDir:  capDir,
		Entrypoint: "index.js",
	})
	if len(capImports) >= 65 {
		t.Fatalf("expected file-count cap to bound imported packages (<65), got %d", len(capImports))
	}
	if len(capImports) == 0 {
		t.Fatal("expected non-empty imports within file cap")
	}
}

func TestStaticReachabilityPythonAndGoAndSBOMStamping(t *testing.T) {
	// 1. Pure-Python import graph with relative imports & hyphen/underscore normalization
	pyDir := t.TempDir()
	mustWriteFile(t, filepath.Join(pyDir, "app", "__init__.py"), "")
	mustWriteFile(t, filepath.Join(pyDir, "app", "main.py"), `
# import commented_pkg
import requests, urllib3 as u3
from flask_cors import CORS
from . import routes
`)
	mustWriteFile(t, filepath.Join(pyDir, "app", "routes.py"), `
from .sub.helper import compute
import scikit_learn
`)
	mustWriteFile(t, filepath.Join(pyDir, "app", "sub", "__init__.py"), "")
	mustWriteFile(t, filepath.Join(pyDir, "app", "sub", "helper.py"), `
from pydantic.main import BaseModel
`)

	pyProc := model.ProcessInfo{
		Runtime:    "python",
		ServedDir:  pyDir,
		Entrypoint: "-m uvicorn",
		Cmdline:    "python3 -m uvicorn app.main:app --port 8000",
	}
	pyImported := CollectStaticImportsForProcess(pyProc)
	for _, want := range []string{"requests", "urllib3", "flask_cors", "flask-cors", "scikit_learn", "scikit-learn", "pydantic"} {
		if !pyImported[want] {
			t.Errorf("expected Python static import %q, got %v", want, pyImported)
		}
	}
	if pyImported["commented_pkg"] {
		t.Errorf("commented_pkg should not be extracted")
	}

	// 2. Go static reachability (debug/buildinfo on test binary + local .go imports)
	goDir := t.TempDir()
	mustWriteFile(t, filepath.Join(goDir, "main.go"), `package main
import (
	"fmt"
	"github.com/gin-gonic/gin/render"
)
func main() { fmt.Println(render.JSON{}) }
`)
	exePath, _ := os.Executable()
	goProc := model.ProcessInfo{
		Runtime:   "go",
		Exe:       exePath,
		ServedDir: goDir,
	}
	goImported := CollectStaticImportsForProcess(goProc)
	if !goImported["github.com/gin-gonic/gin"] {
		t.Errorf("expected Go source import github.com/gin-gonic/gin, got %v", goImported)
	}
	// Current Go test binary links gopkg.in/yaml.v3 via internal/agent/config.go
	if !goImported["gopkg.in/yaml.v3"] {
		t.Errorf("expected Go buildinfo dependency gopkg.in/yaml.v3 from test binary, got %v", goImported)
	}

	// 3. SBOM stamping preserves karon:loaded_in_memory=true and adds static reachability properties
	combined := CollectStaticImportsForProcesses([]model.ProcessInfo{pyProc, goProc})
	comps := []model.CycloneDXComponent{
		{
			Type:    "library",
			Name:    "flask-cors",
			Version: "4.0.0",
			Properties: []model.CycloneDXProperty{
				{Name: "karon:loaded_in_memory", Value: "true"},
			},
		},
		{Type: "library", Name: "github.com/gin-gonic/gin", Version: "1.10.0"},
		{Type: "library", Name: "unused-library", Version: "0.1.0"},
	}

	marked := MarkStaticallyImportedSBOMComponents(comps, combined)
	if marked != 2 {
		t.Fatalf("MarkStaticallyImportedSBOMComponents marked %d, want 2", marked)
	}
	if comps[0].GetProperty("karon:statically_imported") != "true" ||
		comps[0].GetProperty("karon:reachability_evidence") != "entrypoint_import_graph" ||
		comps[0].GetProperty("karon:loaded_in_memory") != "true" {
		t.Errorf("expected flask-cors to have both loaded_in_memory and static reachability properties, got %+v", comps[0].Properties)
	}
	if comps[1].GetProperty("karon:statically_imported") != "true" {
		t.Errorf("expected gin to be marked statically_imported=true, got %+v", comps[1].Properties)
	}
	if comps[2].GetProperty("karon:statically_imported") != "" {
		t.Errorf("expected unused-library NOT to be stamped, got %+v", comps[2].Properties)
	}
}

// --- 2. Live VRAM-Loaded Model Probing & SSRF Guard Tests ---

func TestProbeAIVRAMOllamaVLLMAndSSRFGuards(t *testing.T) {
	// Config default is false; env KARON_PROBE_AI_VRAM enables it
	defCfg := DefaultConfig()
	if defCfg.Scan.ProbeAIVRAM {
		t.Fatal("expected ProbeAIVRAM to default to false")
	}
	t.Setenv("KARON_PROBE_AI_VRAM", "true")
	envCfg, err := LoadConfig("")
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if !envCfg.Scan.ProbeAIVRAM {
		t.Fatal("expected KARON_PROBE_AI_VRAM=true to enable Scan.ProbeAIVRAM")
	}

	// SSRF URL validation positive & negative cases
	for _, good := range []string{
		"http://127.0.0.1:11434/api/ps",
		"http://[::1]:8000/v1/models",
		"http://localhost:11434/api/ps",
	} {
		if err := ValidateLoopbackProbeURL(good); err != nil {
			t.Errorf("ValidateLoopbackProbeURL(%q) unexpectedly failed: %v", good, err)
		}
	}
	for _, bad := range []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://[fd00:ec2::254]/latest/meta-data/",
		"http://10.0.0.5:11434/api/ps",
		"http://0.0.0.0:11434/api/ps",
		"http://127.0.0.2:11434/api/ps",
		"http://evil.example:11434/api/ps",
		"http://user:pass@127.0.0.1:11434/api/ps",
		"file:///etc/passwd",
	} {
		if err := ValidateLoopbackProbeURL(bad); err == nil {
			t.Errorf("ValidateLoopbackProbeURL(%q) should have been rejected", bad)
		}
	}

	// Positive Ollama (/api/ps) + vLLM (/v1/models) enrichment & addition
	var calls atomic.Int32
	mockClient := &http.Client{
		Transport: v230RoundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls.Add(1)
			switch r.URL.String() {
			case "http://127.0.0.1:11434/api/ps":
				return v230JSONResp(200, `{"models":[{"name":"llama3.1:8b","model":"llama3.1:8b","size_vram":5368709120},{"name":"qwen2.5:14b","model":"qwen2.5:14b","size_vram":9663676416}]}`), nil
			case "http://127.0.0.1:8000/v1/models":
				return v230JSONResp(200, `{"data":[{"id":"meta-llama/Llama-3.1-8B-Instruct"}]}`), nil
			default:
				return v230JSONResp(404, `{}`), nil
			}
		}),
	}

	procs := []model.ProcessInfo{
		{PID: 101, Runtime: "ollama", RuntimeVersion: "0.5.4", AppName: "local-llm"},
		{PID: 102, Runtime: "vllm", RuntimeVersion: "0.6.3", AppName: "gpu-vllm", ListeningPorts: []uint32{8000}},
	}
	bom := &model.CycloneDXBOM{
		Components: []model.CycloneDXComponent{
			{
				Type: "machine-learning-model",
				Name: "llama3.1:8b",
				Properties: []model.CycloneDXProperty{
					{Name: "karon:app", Value: "local-llm"},
				},
			},
			{
				Type: "machine-learning-model",
				Name: "dormant-disk-model.gguf",
				Properties: []model.CycloneDXProperty{
					{Name: "karon:app", Value: "local-llm"},
				},
			},
		},
	}

	enriched := ProbeAIVRAM(context.Background(), procs, bom, AIVRAMProbeOptions{HTTPClient: mockClient})
	if enriched != 3 {
		t.Fatalf("ProbeAIVRAM enriched %d models, want 3 (calls=%d)", enriched, calls.Load())
	}

	byName := make(map[string]model.CycloneDXComponent)
	for _, c := range bom.Components {
		byName[c.Name] = c
	}
	if byName["llama3.1:8b"].GetProperty("karon:serving_now") != "true" ||
		byName["llama3.1:8b"].GetProperty("karon:vram_bytes") != "5368709120" {
		t.Errorf("existing llama3.1:8b not enriched properly: %+v", byName["llama3.1:8b"].Properties)
	}
	if byName["qwen2.5:14b"].GetProperty("karon:serving_now") != "true" ||
		byName["qwen2.5:14b"].GetProperty("karon:vram_bytes") != "9663676416" {
		t.Errorf("added qwen2.5:14b missing serving_now/vram_bytes: %+v", byName["qwen2.5:14b"].Properties)
	}
	if byName["meta-llama/Llama-3.1-8B-Instruct"].GetProperty("karon:serving_now") != "true" ||
		!strings.HasPrefix(byName["meta-llama/Llama-3.1-8B-Instruct"].PURL, "pkg:huggingface/meta-llama/Llama-3.1-8B-Instruct") {
		t.Errorf("vLLM model missing serving_now or HuggingFace PURL: %+v", byName["meta-llama/Llama-3.1-8B-Instruct"])
	}
	if byName["dormant-disk-model.gguf"].GetProperty("karon:serving_now") != "" {
		t.Errorf("dormant model must NOT be stamped serving_now=true")
	}

	// Non-loopback host override MUST make zero HTTP requests
	var blockedCalls atomic.Int32
	ssrfClient := &http.Client{
		Transport: v230RoundTripFunc(func(r *http.Request) (*http.Response, error) {
			blockedCalls.Add(1)
			return v230JSONResp(200, `{"models":[{"name":"leaked"}]}`), nil
		}),
	}
	if got := ProbeAIVRAM(context.Background(), procs, &model.CycloneDXBOM{}, AIVRAMProbeOptions{
		HTTPClient: ssrfClient,
		Host:       "169.254.169.254",
	}); got != 0 || blockedCalls.Load() != 0 {
		t.Fatalf("SSRF guard failed: enriched=%d calls=%d, want 0/0", got, blockedCalls.Load())
	}

	// HTTP redirect MUST be blocked (even from loopback server)
	var redirectTargetHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/ps" {
			http.Redirect(w, r, "/secret-target", http.StatusFound)
			return
		}
		redirectTargetHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"models":[{"name":"redirected-model","size_vram":1024}]}`))
	}))
	defer srv.Close()

	var srvPort uint32
	_, _ = fmt.Sscanf(srv.Listener.Addr().String(), "127.0.0.1:%d", &srvPort)
	if srvPort > 0 {
		redirBOM := &model.CycloneDXBOM{}
		got := ProbeAIVRAM(context.Background(), []model.ProcessInfo{
			{PID: 103, Runtime: "ollama", ListeningPorts: []uint32{srvPort}},
		}, redirBOM, AIVRAMProbeOptions{})
		if got != 0 || redirectTargetHits.Load() != 0 || len(redirBOM.Components) != 0 {
			t.Fatalf("redirect guard failed: got=%d targetHits=%d comps=%d", got, redirectTargetHits.Load(), len(redirBOM.Components))
		}
	}

	// Oversized response > 256 KiB must be rejected
	hugeClient := &http.Client{
		Transport: v230RoundTripFunc(func(r *http.Request) (*http.Response, error) {
			return v230JSONResp(200, `{"models":[{"name":"`+strings.Repeat("a", 300*1024)+`"}]}`), nil
		}),
	}
	if got := ProbeAIVRAM(context.Background(), procs[:1], &model.CycloneDXBOM{}, AIVRAMProbeOptions{HTTPClient: hugeClient}); got != 0 {
		t.Fatalf("expected oversized response to be rejected, got %d", got)
	}
}

// --- 3. Post-Quantum FFI / liboqs Runtime CBOM Detection Tests ---

func TestPQCFFILibOQSProcMapsELFAndSBOMCBOM(t *testing.T) {
	// 1. /proc/<pid>/maps parsing
	mapsSample := `
7f1000000000-7f1000050000 r-xp 00000000 fd:01 101 /usr/lib/x86_64-linux-gnu/libssl.so.3
7f1000100000-7f1000180000 r-xp 00000000 fd:01 102 /usr/local/lib/liboqs.so.0.10.1
7f1000200000-7f1000240000 r-xp 00000000 fd:01 103 /usr/lib/ossl-modules/oqsprovider.so
7f1000300000-7f1000340000 r-xp 00000000 fd:01 104 /opt/homebrew/lib/liboqs.dylib
`
	hits := ParseProcMapsLibOQS(mapsSample)
	if len(hits) != 3 {
		t.Fatalf("ParseProcMapsLibOQS returned %v, want 3 hits", hits)
	}

	// Synthetic procRoot + ELF DT_NEEDED binary
	procRoot := t.TempDir()
	mustWriteFile(t, filepath.Join(procRoot, "4242", "maps"), mapsSample)

	elfWithOQS := filepath.Join(t.TempDir(), "pqc-gateway")
	writeMinimalELFWithDTNeeded(t, elfWithOQS, []string{"libc.so.6", "liboqs.so.5", "oqsprovider.so"})
	elfPlain := filepath.Join(t.TempDir(), "plain-gateway")
	writeMinimalELFWithDTNeeded(t, elfPlain, []string{"libc.so.6", "libssl.so.3"})

	elfHits := InspectELFNeededLibOQS(elfWithOQS)
	if len(elfHits) != 2 {
		t.Fatalf("InspectELFNeededLibOQS(pqc-gateway) = %v, want [liboqs.so.5 oqsprovider.so]", elfHits)
	}
	if plainHits := InspectELFNeededLibOQS(elfPlain); len(plainHits) != 0 {
		t.Fatalf("InspectELFNeededLibOQS(plain-gateway) = %v, want empty", plainHits)
	}

	procComps := extractPQCFFIProcessComponents([]model.ProcessInfo{
		{PID: 4242, Name: "pqc-gateway", Exe: elfWithOQS, AppName: "pqc-edge", ServedDir: "/opt/pqc"},
	}, procRoot)
	if len(procComps) < 4 {
		t.Fatalf("expected >=4 PQC CBOM components from maps + ELF DT_NEEDED, got %d: %+v", len(procComps), procComps)
	}
	for _, c := range procComps {
		assertPQCFFICBOMAtrributes(t, c)
	}

	// 2. SBOM FFI wrapper packages wired into ExtractCBOMComponents & AppendCBOMComponents
	bom := model.CycloneDXBOM{
		Components: []model.CycloneDXComponent{
			{Type: "library", Name: "liboqs-python", Version: "0.10.0", PURL: "pkg:pypi/liboqs-python@0.10.0", Properties: []model.CycloneDXProperty{{Name: "karon:app", Value: "py-pqc"}}},
			{Type: "library", Name: "oqs-rs", Version: "0.9.0", PURL: "pkg:cargo/oqs-rs@0.9.0"},
			{Type: "library", Name: "pqcrypto-mlkem", Version: "0.1.0", PURL: "pkg:cargo/pqcrypto-mlkem@0.1.0"},
			{Type: "library", Name: "oqs", Version: "0.10.0", PURL: "pkg:pypi/oqs@0.10.0"},
			{Type: "library", Name: "express", Version: "4.19.2", PURL: "pkg:npm/express@4.19.2"},
		},
	}
	AppendCBOMComponents(&bom, nil)
	AppendPQCFFICBOMComponents(&bom, []model.ProcessInfo{{PID: 0, Exe: elfWithOQS, AppName: "pqc-edge"}})
	countAfterFirst := len(bom.Components)
	// Idempotency check
	AppendCBOMComponents(&bom, nil)
	AppendPQCFFICBOMComponents(&bom, []model.ProcessInfo{{PID: 0, Exe: elfWithOQS, AppName: "pqc-edge"}})
	if len(bom.Components) != countAfterFirst {
		t.Fatalf("PQC CBOM append not idempotent: first=%d second=%d", countAfterFirst, len(bom.Components))
	}

	pqcCount := 0
	for _, c := range bom.Components {
		if c.Type == "cryptographic-asset" && c.GetProperty("karon:pqc_ffi") == "true" {
			assertPQCFFICBOMAtrributes(t, c)
			pqcCount++
		}
	}
	if pqcCount != 6 {
		t.Fatalf("expected 6 PQC FFI CBOM components (4 SBOM wrappers + 2 ELF DT_NEEDED), got %d", pqcCount)
	}
}

func assertPQCFFICBOMAtrributes(t *testing.T, c model.CycloneDXComponent) {
	t.Helper()
	if c.Type != "cryptographic-asset" {
		t.Errorf("component %q type = %q, want cryptographic-asset", c.Name, c.Type)
	}
	if c.GetProperty("karon:pqc_provider") != "liboqs" {
		t.Errorf("component %q karon:pqc_provider = %q, want liboqs", c.Name, c.GetProperty("karon:pqc_provider"))
	}
	if c.GetProperty("karon:pqc_ffi") != "true" {
		t.Errorf("component %q karon:pqc_ffi = %q, want true", c.Name, c.GetProperty("karon:pqc_ffi"))
	}
	if c.GetProperty("karon:pqc_algorithms") != "ML-KEM,ML-DSA" {
		t.Errorf("component %q karon:pqc_algorithms = %q, want ML-KEM,ML-DSA", c.Name, c.GetProperty("karon:pqc_algorithms"))
	}
}

// --- 4. IPv6 IMDS (fd00:ec2::254) & ECS Task Metadata (169.254.170.2) Tests ---

func TestIPv6IMDSAndECSMetadataTCP6DecodingAndPosture(t *testing.T) {
	// 1. Canonical IPv6 / IPv4-mapped matching
	for _, imds := range []string{
		"fd00:ec2::254",
		"[fd00:ec2::254]",
		"fd00:0ec2:0000:0000:0000:0000:0000:0254",
		"FD00:EC2::254%eth0",
	} {
		if !IsAWSIPv6IMDS(imds) {
			t.Errorf("IsAWSIPv6IMDS(%q) = false, want true", imds)
		}
	}
	if IsAWSIPv6IMDS("fd00:ec2::1") || IsAWSIPv6IMDS("169.254.169.254") {
		t.Error("IsAWSIPv6IMDS false positive")
	}
	for _, ecs := range []string{"169.254.170.2", "::ffff:169.254.170.2", "[::ffff:169.254.170.2]"} {
		if !IsAWSECSTaskMetadata(ecs) {
			t.Errorf("IsAWSECSTaskMetadata(%q) = false, want true", ecs)
		}
	}

	// 2. Linux /proc/net/tcp6 hex decoding for fd00:ec2::254 (little-endian & big-endian) + ::ffff:169.254.170.2
	addrLE, portLE, ok := DecodeProcNetTCP6AddrWithOrder("C20E00FD000000000000000054020000:0050", false)
	if !ok || addrLE.String() != "fd00:ec2::254" || portLE != 80 {
		t.Fatalf("LE decode = (%v, %d, %v), want (fd00:ec2::254, 80, true)", addrLE, portLE, ok)
	}
	addrBE, portBE, ok := DecodeProcNetTCP6AddrWithOrder("FD000EC2000000000000000000000254:0050", true)
	if !ok || addrBE.String() != "fd00:ec2::254" || portBE != 80 {
		t.Fatalf("BE decode = (%v, %d, %v), want (fd00:ec2::254, 80, true)", addrBE, portBE, ok)
	}
	addrECS, portECS, ok := DecodeProcNetTCP6AddrWithOrder("0000000000000000FFFF000002AAFEA9:0050", false)
	if !ok || addrECS.String() != "169.254.170.2" || portECS != 80 {
		t.Fatalf("IPv4-mapped ECS decode = (%v, %d, %v), want (169.254.170.2, 80, true)", addrECS, portECS, ok)
	}

	tcp6Table := strings.Join([]string{
		"  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
		"   0: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 10001",
		"   1: 00000000000000000000000001000000:C350 C20E00FD000000000000000054020000:0050 01 00000000:00000000 00:00000000 00000000  1000        0 10002",
		"   2: 0000000000000000FFFF00000A000002:C351 0000000000000000FFFF000002AAFEA9:0050 01 00000000:00000000 00:00000000 00000000  1000        0 10003",
	}, "\n")
	parsedTCP6 := ParseProcNetTCP6Outbound(tcp6Table, false)
	if len(parsedTCP6) != 2 || parsedTCP6[0].RemoteIP != "fd00:ec2::254" || parsedTCP6[1].RemoteIP != "169.254.170.2" {
		t.Fatalf("ParseProcNetTCP6Outbound = %+v, want fd00:ec2::254 and 169.254.170.2", parsedTCP6)
	}

	// 3. Conntrack & proc_crawler TCP indexing preserve canonical fd00:ec2::254 and 169.254.170.2
	ctRaw := "ipv6 10 tcp 6 118 TIME_WAIT src=2600:1f18:0000:0000:0000:0000:0000:0001 dst=fd00:0ec2:0000:0000:0000:0000:0000:0254 sport=51234 dport=80 src=fd00:ec2::254 dst=2600:1f18::1 sport=80 dport=51234\n"
	ctConns := ParseConntrackTable(ctRaw, map[string]bool{"2600:1f18::1": true}, 10)
	if len(ctConns) != 1 || ctConns[0].RemoteIP != "fd00:ec2::254" || ctConns[0].RemotePort != 80 {
		t.Fatalf("ParseConntrackTable IPv6 IMDS = %+v", ctConns)
	}

	indexed := indexTCPConnections([]gnet.ConnectionStat{
		{Pid: 500, Status: "ESTABLISHED", Laddr: gnet.Addr{IP: "2600:1f18::1", Port: 51200}, Raddr: gnet.Addr{IP: "[fd00:0ec2::254]", Port: 80}},
		{Pid: 500, Status: "ESTABLISHED", Laddr: gnet.Addr{IP: "::ffff:10.0.0.5", Port: 51201}, Raddr: gnet.Addr{IP: "::ffff:169.254.170.2", Port: 80}},
	})
	if len(indexed[500].outbound) != 2 || indexed[500].outbound[0].RemoteIP != "fd00:ec2::254" || indexed[500].outbound[1].RemoteIP != "169.254.170.2" {
		t.Fatalf("indexTCPConnections IPv6 canonicalization = %+v", indexed[500].outbound)
	}

	// 4. Posture audit rules & severity escalation (HIGH vs CRITICAL for AI/unmapped/sandbox)
	findings := AuditProcessPosture(model.HostInfo{Hostname: "aws-node-01"}, []model.ProcessInfo{
		{
			PID:     601,
			Name:    "node",
			Runtime: "nodejs",
			AppName: "orders-api",
			User:    "nonroot",
			OutboundConns: []model.OutboundConnection{
				{RemoteIP: "[fd00:0ec2::254]", RemotePort: 80, Protocol: "http", State: "ESTABLISHED"},
			},
		},
		{
			PID:     602,
			Name:    "python3",
			Runtime: "vllm",
			AppName: "llm-agent",
			User:    "nonroot",
			OutboundConns: []model.OutboundConnection{
				{RemoteIP: "fd00:ec2::254", RemotePort: 80, Protocol: "http", State: "ESTABLISHED"},
				{RemoteIP: "::ffff:169.254.170.2", RemotePort: 80, Protocol: "http", State: "ESTABLISHED"},
			},
		},
		{
			PID:        603,
			Name:       "python3",
			Runtime:    "python",
			AppName:    "payments-worker",
			User:       "nonroot",
			IsUnmapped: false,
			OutboundConns: []model.OutboundConnection{
				{RemoteIP: "169.254.170.2", RemotePort: 80, Protocol: "http", State: "ESTABLISHED"},
			},
		},
		{
			PID:        604,
			Name:       "python3",
			Runtime:    "python",
			AppName:    "code-sandbox",
			User:       "nonroot",
			IsUnmapped: true,
			OutboundConns: []model.OutboundConnection{
				{RemoteIP: "169.254.170.2", RemotePort: 80, Protocol: "http", State: "ESTABLISHED"},
			},
		},
		{
			PID:     605,
			Name:    "go-svc",
			Runtime: "go",
			AppName: "clean-service",
			User:    "nonroot",
			OutboundConns: []model.OutboundConnection{
				{RemoteIP: "10.0.1.5", RemotePort: 5432, Protocol: "postgres", State: "ESTABLISHED"},
			},
		},
	})

	sevByKey := make(map[string]string)
	for _, f := range findings {
		if f.CheckID == "ipv6-imds-egress" || f.CheckID == "ecs-task-metadata-egress" {
			sevByKey[fmt.Sprintf("%d:%s", f.PID, f.CheckID)] = f.Severity
		}
	}
	wantSevs := map[string]string{
		"601:ipv6-imds-egress":         "HIGH",
		"602:ipv6-imds-egress":         "CRITICAL",
		"602:ecs-task-metadata-egress": "CRITICAL",
		"603:ecs-task-metadata-egress": "HIGH",
		"604:ecs-task-metadata-egress": "CRITICAL",
	}
	if len(sevByKey) != len(wantSevs) {
		t.Fatalf("IMDS/ECS findings = %+v, want %+v", sevByKey, wantSevs)
	}
	for k, want := range wantSevs {
		if sevByKey[k] != want {
			t.Errorf("finding %s severity = %q, want %q", k, sevByKey[k], want)
		}
	}
}

func mustWriteFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("MkdirAll(%s): %v", path, err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("WriteFile(%s): %v", path, err)
	}
}

// writeMinimalELFWithDTNeeded synthesizes a minimal valid 64-bit little-endian ELF executable
// containing .dynstr and .dynamic with DT_NEEDED entries so debug/elf.ImportedLibraries can be
// tested deterministically on every OS/architecture (macOS, Linux, Windows, AIX, s390x).
func writeMinimalELFWithDTNeeded(t *testing.T, path string, needed []string) {
	t.Helper()
	var dynstr bytes.Buffer
	dynstr.WriteByte(0)
	offsets := make([]uint64, 0, len(needed))
	for _, lib := range needed {
		offsets = append(offsets, uint64(dynstr.Len()))
		dynstr.WriteString(lib)
		dynstr.WriteByte(0)
	}

	// Build .shstrtab
	shstrtab := []byte("\x00.dynstr\x00.dynamic\x00.shstrtab\x00")
	const (
		shNameDynstr   = 1
		shNameDynamic  = 9
		shNameShstrtab = 18
	)

	// Build .dynamic entries: DT_NEEDED (1) per lib + DT_STRTAB (5) + DT_NULL (0)
	var dynamicBuf bytes.Buffer
	writeDyn := func(tag int64, val uint64) {
		_ = binary.Write(&dynamicBuf, binary.LittleEndian, tag)
		_ = binary.Write(&dynamicBuf, binary.LittleEndian, val)
	}
	for _, off := range offsets {
		writeDyn(1, off) // DT_NEEDED
	}
	writeDyn(0, 0) // DT_NULL

	const ehdrSize = 64
	dynstrOff := uint64(ehdrSize)
	dynamicOff := dynstrOff + uint64(dynstr.Len())
	if rem := dynamicOff % 8; rem != 0 {
		dynamicOff += 8 - rem
	}
	shstrtabOff := dynamicOff + uint64(dynamicBuf.Len())
	shdrOff := shstrtabOff + uint64(len(shstrtab))
	if rem := shdrOff % 8; rem != 0 {
		shdrOff += 8 - rem
	}

	var buf bytes.Buffer
	// ELF64 header (64 bytes)
	ident := [16]byte{0x7f, 'E', 'L', 'F', 2, 1, 1} // ELFCLASS64, ELFDATA2LSB, EV_CURRENT
	buf.Write(ident[:])
	_ = binary.Write(&buf, binary.LittleEndian, uint16(3))        // e_type = ET_DYN
	_ = binary.Write(&buf, binary.LittleEndian, uint16(62))       // e_machine = EM_X86_64
	_ = binary.Write(&buf, binary.LittleEndian, uint32(1))        // e_version
	_ = binary.Write(&buf, binary.LittleEndian, uint64(0))        // e_entry
	_ = binary.Write(&buf, binary.LittleEndian, uint64(0))        // e_phoff
	_ = binary.Write(&buf, binary.LittleEndian, shdrOff)          // e_shoff
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0))        // e_flags
	_ = binary.Write(&buf, binary.LittleEndian, uint16(ehdrSize)) // e_ehsize
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0))        // e_phentsize
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0))        // e_phnum
	_ = binary.Write(&buf, binary.LittleEndian, uint16(64))       // e_shentsize
	_ = binary.Write(&buf, binary.LittleEndian, uint16(4))        // e_shnum (NULL, .dynstr, .dynamic, .shstrtab)
	_ = binary.Write(&buf, binary.LittleEndian, uint16(3))        // e_shstrndx = 3

	buf.Write(dynstr.Bytes())
	for uint64(buf.Len()) < dynamicOff {
		buf.WriteByte(0)
	}
	buf.Write(dynamicBuf.Bytes())
	buf.Write(shstrtab)
	for uint64(buf.Len()) < shdrOff {
		buf.WriteByte(0)
	}

	writeShdr := func(name, typ uint32, flags, addr, off, size uint64, link, info uint32, align, entsize uint64) {
		_ = binary.Write(&buf, binary.LittleEndian, name)
		_ = binary.Write(&buf, binary.LittleEndian, typ)
		_ = binary.Write(&buf, binary.LittleEndian, flags)
		_ = binary.Write(&buf, binary.LittleEndian, addr)
		_ = binary.Write(&buf, binary.LittleEndian, off)
		_ = binary.Write(&buf, binary.LittleEndian, size)
		_ = binary.Write(&buf, binary.LittleEndian, link)
		_ = binary.Write(&buf, binary.LittleEndian, info)
		_ = binary.Write(&buf, binary.LittleEndian, align)
		_ = binary.Write(&buf, binary.LittleEndian, entsize)
	}

	// 0: SHT_NULL
	writeShdr(0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
	// 1: .dynstr (SHT_STRTAB = 3)
	writeShdr(shNameDynstr, 3, 2, 0, dynstrOff, uint64(dynstr.Len()), 0, 0, 1, 0)
	// 2: .dynamic (SHT_DYNAMIC = 6, sh_link = 1 -> .dynstr)
	writeShdr(shNameDynamic, 6, 3, 0, dynamicOff, uint64(dynamicBuf.Len()), 1, 0, 8, 16)
	// 3: .shstrtab (SHT_STRTAB = 3)
	writeShdr(shNameShstrtab, 3, 0, 0, shstrtabOff, uint64(len(shstrtab)), 0, 0, 1, 0)

	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatalf("write ELF %s: %v", path, err)
	}
}
