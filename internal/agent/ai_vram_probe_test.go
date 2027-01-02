package agent

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

func TestProbeAIVRAMTimestampsAndOllamaExpiresAt(t *testing.T) {
	fixedNow := time.Date(2026, 12, 31, 15, 30, 45, 500_000_000, time.FixedZone("EST", -5*3600))
	wantProbedAt := "2026-12-31T20:30:45Z"

	mockClient := &http.Client{
		Transport: v230RoundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch r.URL.String() {
			case "http://127.0.0.1:11434/api/ps":
				return v230JSONResp(200, `{
					"models": [
						{
							"name": "llama3.1:8b",
							"model": "llama3.1:8b",
							"size_vram": 5368709120,
							"expires_at": "2026-12-31T15:35:45.123456789-05:00"
						},
						{
							"name": "qwen2.5:14b",
							"model": "qwen2.5:14b",
							"size_vram": 9663676416,
							"expires_at": "2026-12-31T21:00:00Z"
						},
						{
							"name": "mistral:7b",
							"model": "mistral:7b",
							"size_vram": 4294967296,
							"expires_at": "not-a-timestamp"
						},
						{
							"name": "phi3:mini",
							"model": "phi3:mini",
							"size_vram": 2147483648
						}
					]
				}`), nil
			case "http://127.0.0.1:8000/v1/models":
				return v230JSONResp(200, `{"data":[{"id":"meta-llama/Llama-3.1-8B-Instruct"}]}`), nil
			default:
				return v230JSONResp(404, `{}`), nil
			}
		}),
	}

	procs := []model.ProcessInfo{
		{PID: 501, Runtime: "ollama", RuntimeVersion: "0.5.7", AppName: "local-ollama"},
		{PID: 502, Runtime: "vllm", RuntimeVersion: "0.6.4", AppName: "gpu-vllm", ListeningPorts: []uint32{8000}},
	}
	bom := &model.CycloneDXBOM{
		Components: []model.CycloneDXComponent{
			{
				Type: "machine-learning-model",
				Name: "llama3.1:8b",
				Properties: []model.CycloneDXProperty{
					{Name: "karon:app", Value: "local-ollama"},
				},
			},
		},
	}

	enriched := ProbeAIVRAM(context.Background(), procs, bom, AIVRAMProbeOptions{
		HTTPClient: mockClient,
		Now:        func() time.Time { return fixedNow },
	})
	if enriched != 5 {
		t.Fatalf("ProbeAIVRAM enriched %d models, want 5", enriched)
	}

	byName := make(map[string]model.CycloneDXComponent, len(bom.Components))
	for _, c := range bom.Components {
		byName[c.Name] = c
	}

	// 1. Existing matched Ollama component: stamped with UTC RFC3339 probed_at and normalized expires_at.
	llama := byName["llama3.1:8b"]
	if got := llama.GetProperty("karon:vram_probed_at"); got != wantProbedAt {
		t.Errorf("llama3.1:8b karon:vram_probed_at = %q, want %q", got, wantProbedAt)
	}
	if got := llama.GetProperty("karon:vram_expires_at"); got != "2026-12-31T20:35:45Z" {
		t.Errorf("llama3.1:8b karon:vram_expires_at = %q, want %q", got, "2026-12-31T20:35:45Z")
	}

	// 2. Newly added Ollama component with expires_at.
	qwen := byName["qwen2.5:14b"]
	if got := qwen.GetProperty("karon:vram_probed_at"); got != wantProbedAt {
		t.Errorf("qwen2.5:14b karon:vram_probed_at = %q, want %q", got, wantProbedAt)
	}
	if got := qwen.GetProperty("karon:vram_expires_at"); got != "2026-12-31T21:00:00Z" {
		t.Errorf("qwen2.5:14b karon:vram_expires_at = %q, want %q", got, "2026-12-31T21:00:00Z")
	}

	// 3. Invalid expires_at is ignored without failing probe; probed_at still stamped.
	mistral := byName["mistral:7b"]
	if got := mistral.GetProperty("karon:vram_probed_at"); got != wantProbedAt {
		t.Errorf("mistral:7b karon:vram_probed_at = %q, want %q", got, wantProbedAt)
	}
	if got := mistral.GetProperty("karon:vram_expires_at"); got != "" {
		t.Errorf("mistral:7b karon:vram_expires_at = %q, want empty for malformed timestamp", got)
	}

	// 4. Empty expires_at omits karon:vram_expires_at; probed_at still stamped.
	phi := byName["phi3:mini"]
	if got := phi.GetProperty("karon:vram_probed_at"); got != wantProbedAt {
		t.Errorf("phi3:mini karon:vram_probed_at = %q, want %q", got, wantProbedAt)
	}
	if got := phi.GetProperty("karon:vram_expires_at"); got != "" {
		t.Errorf("phi3:mini karon:vram_expires_at = %q, want empty when omitted", got)
	}

	// 5. vLLM component stamps karon:vram_probed_at and omits karon:vram_expires_at.
	vllmComp := byName["meta-llama/Llama-3.1-8B-Instruct"]
	if got := vllmComp.GetProperty("karon:vram_probed_at"); got != wantProbedAt {
		t.Errorf("vLLM karon:vram_probed_at = %q, want %q", got, wantProbedAt)
	}
	if got := vllmComp.GetProperty("karon:vram_expires_at"); got != "" {
		t.Errorf("vLLM karon:vram_expires_at = %q, want empty", got)
	}
}

func TestClassifyOllamaKeepAlive(t *testing.T) {
	now := time.Date(2026, 12, 31, 20, 30, 45, 0, time.UTC)

	tests := []struct {
		name             string
		expiresAt        string
		wantKeepAlive    string
		wantServingState string
	}{
		{
			name:             "timed near-term expiry",
			expiresAt:        "2026-12-31T20:35:45Z",
			wantKeepAlive:    "timed",
			wantServingState: "warm_timed",
		},
		{
			name:             "timed with timezone offset",
			expiresAt:        "2026-12-31T15:35:45.123456789-05:00",
			wantKeepAlive:    "timed",
			wantServingState: "warm_timed",
		},
		{
			name:             "exact 10-year boundary treated as indefinite",
			expiresAt:        "2036-12-31T20:30:45Z",
			wantKeepAlive:    "indefinite",
			wantServingState: "loaded_indefinite",
		},
		{
			name:             "far-future year 2318 (OLLAMA_KEEP_ALIVE=-1)",
			expiresAt:        "2318-04-11T23:47:16.854775807Z",
			wantKeepAlive:    "indefinite",
			wantServingState: "loaded_indefinite",
		},
		{
			name:             "year 2100 threshold",
			expiresAt:        "2100-01-01T00:00:00Z",
			wantKeepAlive:    "indefinite",
			wantServingState: "loaded_indefinite",
		},
		{
			name:             "zero-time 0001 UTC",
			expiresAt:        "0001-01-01T00:00:00Z",
			wantKeepAlive:    "indefinite",
			wantServingState: "loaded_indefinite",
		},
		{
			name:             "zero-time 0001 with non-UTC offset",
			expiresAt:        "0001-01-01T00:00:00+02:00",
			wantKeepAlive:    "indefinite",
			wantServingState: "loaded_indefinite",
		},
		{
			name:             "empty string",
			expiresAt:        "",
			wantKeepAlive:    "indefinite",
			wantServingState: "loaded_indefinite",
		},
		{
			name:             "whitespace only",
			expiresAt:        "   ",
			wantKeepAlive:    "indefinite",
			wantServingState: "loaded_indefinite",
		},
		{
			name:             "malformed timestamp returns empty",
			expiresAt:        "not-a-timestamp",
			wantKeepAlive:    "",
			wantServingState: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotKA, gotState := classifyOllamaKeepAlive(tc.expiresAt, now)
			if gotKA != tc.wantKeepAlive || gotState != tc.wantServingState {
				t.Errorf("classifyOllamaKeepAlive(%q) = (%q, %q), want (%q, %q)",
					tc.expiresAt, gotKA, gotState, tc.wantKeepAlive, tc.wantServingState)
			}
		})
	}
}

func TestProbeAIVRAMOllamaKeepAliveIndefiniteAndTimed(t *testing.T) {
	fixedNow := time.Date(2026, 12, 31, 20, 30, 45, 0, time.UTC)
	var metricsHits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/ps":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"models": [
					{
						"name": "llama3.1:8b",
						"model": "llama3.1:8b",
						"size_vram": 5368709120,
						"expires_at": "2026-12-31T20:35:45Z"
					},
					{
						"name": "qwen2.5:14b",
						"model": "qwen2.5:14b",
						"size_vram": 9663676416,
						"expires_at": "2318-04-11T23:47:16.854775807Z"
					},
					{
						"name": "mistral:7b",
						"model": "mistral:7b",
						"size_vram": 4294967296,
						"expires_at": "0001-01-01T00:00:00Z"
					},
					{
						"name": "phi3:mini",
						"model": "phi3:mini",
						"size_vram": 2147483648
					}
				]
			}`))
		case "/metrics":
			metricsHits.Add(1)
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	var port uint32
	if _, err := fmt.Sscanf(srv.Listener.Addr().String(), "127.0.0.1:%d", &port); err != nil || port == 0 {
		t.Fatalf("failed to parse test server port from %q", srv.Listener.Addr().String())
	}

	bom := &model.CycloneDXBOM{
		Components: []model.CycloneDXComponent{
			{
				Type: "machine-learning-model",
				Name: "llama3.1:8b",
				Properties: []model.CycloneDXProperty{
					{Name: "karon:app", Value: "local-ollama"},
				},
			},
		},
	}
	procs := []model.ProcessInfo{
		{PID: 701, Runtime: "ollama", RuntimeVersion: "0.5.7", AppName: "local-ollama", ListeningPorts: []uint32{port}},
	}

	enriched := ProbeAIVRAM(context.Background(), procs, bom, AIVRAMProbeOptions{
		Now: func() time.Time { return fixedNow },
	})
	if enriched != 4 {
		t.Fatalf("ProbeAIVRAM enriched %d models, want 4", enriched)
	}
	if metricsHits.Load() != 0 {
		t.Errorf("Ollama probe unexpectedly hit /metrics %d times", metricsHits.Load())
	}

	byName := make(map[string]model.CycloneDXComponent, len(bom.Components))
	for _, c := range bom.Components {
		byName[c.Name] = c
	}

	assertOllama := func(name, wantKeepAlive, wantState, wantExpires, wantVRAM string) {
		t.Helper()
		c, ok := byName[name]
		if !ok {
			t.Fatalf("missing component %q", name)
		}
		if got := c.GetProperty("karon:serving_now"); got != "true" {
			t.Errorf("%s karon:serving_now = %q, want true", name, got)
		}
		if got := c.GetProperty("karon:vram_bytes"); got != wantVRAM {
			t.Errorf("%s karon:vram_bytes = %q, want %q", name, got, wantVRAM)
		}
		if got := c.GetProperty("karon:vram_probed_at"); got != "2026-12-31T20:30:45Z" {
			t.Errorf("%s karon:vram_probed_at = %q, want 2026-12-31T20:30:45Z", name, got)
		}
		if got := c.GetProperty("karon:vram_expires_at"); got != wantExpires {
			t.Errorf("%s karon:vram_expires_at = %q, want %q", name, got, wantExpires)
		}
		if got := c.GetProperty("karon:vram_keep_alive"); got != wantKeepAlive {
			t.Errorf("%s karon:vram_keep_alive = %q, want %q", name, got, wantKeepAlive)
		}
		if got := c.GetProperty("karon:serving_state"); got != wantState {
			t.Errorf("%s karon:serving_state = %q, want %q", name, got, wantState)
		}
	}

	assertOllama("llama3.1:8b", "timed", "warm_timed", "2026-12-31T20:35:45Z", "5368709120")
	assertOllama("qwen2.5:14b", "indefinite", "loaded_indefinite", "2318-04-11T23:47:16Z", "9663676416")
	assertOllama("mistral:7b", "indefinite", "loaded_indefinite", "", "4294967296")
	assertOllama("phi3:mini", "indefinite", "loaded_indefinite", "", "2147483648")
}

func TestParseVLLMMetrics(t *testing.T) {
	t.Run("labeled and multi-engine metrics with noise", func(t *testing.T) {
		body := strings.Join([]string{
			"# HELP vllm:num_requests_running Number of requests currently running on GPU.",
			"# TYPE vllm:num_requests_running gauge",
			`vllm:num_requests_running{engine="0",model_name="meta-llama/Llama-3.1-8B"} 2.0`,
			`vllm:num_requests_running{engine="1",model_name="meta-llama/Llama-3.1-8B"} 1.0 1714500000000`,
			`vllm:num_requests_waiting{model_name="meta-llama/Llama-3.1-8B"} 5.0`,
			`vllm_num_requests_running{other="x}y",model_name="Qwen/Qwen2.5-7B"} 0.0`,
			`vllm_num_requests_waiting{model_name="Qwen/Qwen2.5-7B"} 0`,
			`vllm:num_requests_running{model_name="bad-nan"} NaN`,
			`vllm:num_requests_running{model_name="bad-inf"} +Inf`,
			`vllm:num_requests_running{model_name="bad-neg"} -3.0`,
			`vllm:num_requests_running_total{model_name="meta-llama/Llama-3.1-8B"} 99`,
			`vllm:num_requests_running{model_name="unclosed 4.0`,
		}, "\n")

		snap, ok := parseVLLMMetrics(body)
		if !ok {
			t.Fatal("parseVLLMMetrics returned ok=false, want true")
		}
		llama, found := snap.lookup("meta-llama/Llama-3.1-8B", false)
		if !found || !llama.HasRunning || llama.Running != 3 || !llama.HasWaiting || llama.Waiting != 5 {
			t.Errorf("llama metrics = %+v (found=%v), want running=3 waiting=5", llama, found)
		}
		qwen, found := snap.lookup("Qwen/Qwen2.5-7B", false)
		if !found || !qwen.HasRunning || qwen.Running != 0 || !qwen.HasWaiting || qwen.Waiting != 0 {
			t.Errorf("qwen metrics = %+v (found=%v), want running=0 waiting=0", qwen, found)
		}
		if _, badFound := snap.ByModel["bad-nan"]; badFound {
			t.Error("NaN value should have been ignored")
		}
		if _, badFound := snap.ByModel["bad-inf"]; badFound {
			t.Error("+Inf value should have been ignored")
		}
		if _, badFound := snap.ByModel["bad-neg"]; badFound {
			t.Error("negative value should have been ignored")
		}
	})

	t.Run("unlabeled metrics", func(t *testing.T) {
		body := "vllm:num_requests_running 4.0\r\nvllm:num_requests_waiting 2\r\n"
		snap, ok := parseVLLMMetrics(body)
		if !ok {
			t.Fatal("parseVLLMMetrics returned ok=false, want true")
		}
		got, found := snap.lookup("any-model", false)
		if !found || !got.HasRunning || got.Running != 4 || !got.HasWaiting || got.Waiting != 2 {
			t.Errorf("unlabeled lookup = %+v (found=%v), want running=4 waiting=2", got, found)
		}
	})

	t.Run("empty or invalid text returns false", func(t *testing.T) {
		for _, body := range []string{
			"",
			"# only comments\n# TYPE foo gauge\n",
			"<html>404 Not Found</html>",
			"vllm:num_requests_running NaN\nvllm:num_requests_waiting -Inf\n",
		} {
			if _, ok := parseVLLMMetrics(body); ok {
				t.Errorf("parseVLLMMetrics(%q) returned ok=true, want false", body)
			}
		}
	})
}

func TestClassifyVLLMServingState(t *testing.T) {
	tests := []struct {
		name    string
		metrics vllmModelMetrics
		want    string
	}{
		{
			name:    "running>0 waiting=0 -> active",
			metrics: vllmModelMetrics{HasRunning: true, Running: 2, HasWaiting: true, Waiting: 0},
			want:    "active",
		},
		{
			name:    "running=0 waiting>0 -> queued",
			metrics: vllmModelMetrics{HasRunning: true, Running: 0, HasWaiting: true, Waiting: 4},
			want:    "queued",
		},
		{
			name:    "running>0 waiting>0 -> active",
			metrics: vllmModelMetrics{HasRunning: true, Running: 3, HasWaiting: true, Waiting: 5},
			want:    "active",
		},
		{
			name:    "running=0 waiting=0 -> idle_warm",
			metrics: vllmModelMetrics{HasRunning: true, Running: 0, HasWaiting: true, Waiting: 0},
			want:    "idle_warm",
		},
		{
			name:    "running>0 without waiting gauge -> active",
			metrics: vllmModelMetrics{HasRunning: true, Running: 1},
			want:    "active",
		},
		{
			name:    "running=0 without waiting gauge -> idle_warm",
			metrics: vllmModelMetrics{HasRunning: true, Running: 0},
			want:    "idle_warm",
		},
		{
			name:    "waiting>0 without running gauge -> queued",
			metrics: vllmModelMetrics{HasWaiting: true, Waiting: 2},
			want:    "queued",
		},
		{
			name:    "waiting=0 without running gauge -> empty (unknown)",
			metrics: vllmModelMetrics{HasWaiting: true, Waiting: 0},
			want:    "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyVLLMServingState(tc.metrics); got != tc.want {
				t.Errorf("classifyVLLMServingState(%+v) = %q, want %q", tc.metrics, got, tc.want)
			}
		})
	}
}

func TestProbeAIVRAMVLLMMetricsActiveQueuedAndIdleWarm(t *testing.T) {
	fixedNow := time.Date(2026, 12, 31, 20, 30, 45, 0, time.UTC)

	// 1. Labeled multi-model vLLM server covering all 4 (running, waiting) combinations:
	//    - meta-llama/Llama-3.1-8B:   (running=2, waiting=3) -> active
	//    - deepseek-ai/DeepSeek-R1:   (running=1, waiting=0) -> active
	//    - mistralai/Mistral-7B:      (running=0, waiting=0) -> idle_warm
	//    - codellama/CodeLlama-7b:    (running=0, waiting=2) -> queued
	labeledSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/models":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":[{"id":"meta-llama/Llama-3.1-8B"},{"id":"deepseek-ai/DeepSeek-R1"},{"id":"mistralai/Mistral-7B"},{"id":"codellama/CodeLlama-7b"}]}`))
		case "/metrics":
			w.Header().Set("Content-Type", "text/plain; version=0.0.4")
			_, _ = w.Write([]byte(strings.Join([]string{
				`# HELP vllm:num_requests_running Running requests`,
				`vllm:num_requests_running{model_name="meta-llama/Llama-3.1-8B"} 2.0`,
				`vllm:num_requests_waiting{model_name="meta-llama/Llama-3.1-8B"} 3.0`,
				`vllm:num_requests_running{model_name="deepseek-ai/DeepSeek-R1"} 1.0`,
				`vllm:num_requests_waiting{model_name="deepseek-ai/DeepSeek-R1"} 0.0`,
				`vllm:num_requests_running{model_name="mistralai/Mistral-7B"} 0.0`,
				`vllm:num_requests_waiting{model_name="mistralai/Mistral-7B"} 0.0`,
				`vllm:num_requests_running{model_name="codellama/CodeLlama-7b"} 0.0`,
				`vllm:num_requests_waiting{model_name="codellama/CodeLlama-7b"} 2.0`,
			}, "\n")))
		default:
			http.NotFound(w, r)
		}
	}))
	defer labeledSrv.Close()

	// 2. Unlabeled vLLM server detected via Cmdline (Runtime="python") with waiting>0 and running=0 -> queued
	unlabeledSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/models":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":[{"id":"Qwen/Qwen2.5-14B-Instruct"}]}`))
		case "/metrics":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("vllm_num_requests_running 0\nvllm_num_requests_waiting 1\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer unlabeledSrv.Close()

	// 3. Non-vLLM server (TGI) must NOT hit /metrics
	var tgiMetricsHits atomic.Int32
	tgiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/models":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":[{"id":"google/gemma-2-9b"}]}`))
		case "/metrics":
			tgiMetricsHits.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("vllm:num_requests_running 9\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer tgiSrv.Close()

	parsePort := func(addr string) uint32 {
		t.Helper()
		var p uint32
		if _, err := fmt.Sscanf(addr, "127.0.0.1:%d", &p); err != nil || p == 0 {
			t.Fatalf("failed to parse port from %q", addr)
		}
		return p
	}

	bom := &model.CycloneDXBOM{}
	procs := []model.ProcessInfo{
		{PID: 801, Runtime: "vllm", RuntimeVersion: "0.6.4", AppName: "vllm-labeled", ListeningPorts: []uint32{parsePort(labeledSrv.Listener.Addr().String())}},
		{PID: 802, Runtime: "python", Cmdline: "python3 -m vllm.entrypoints.openai.api_server --port 8001", AppName: "vllm-cmdline", ListeningPorts: []uint32{parsePort(unlabeledSrv.Listener.Addr().String())}},
		{PID: 803, Runtime: "tgi", RuntimeVersion: "2.3.1", AppName: "tgi-server", ListeningPorts: []uint32{parsePort(tgiSrv.Listener.Addr().String())}},
	}

	enriched := ProbeAIVRAM(context.Background(), procs, bom, AIVRAMProbeOptions{
		Now: func() time.Time { return fixedNow },
	})
	if enriched != 6 {
		t.Fatalf("ProbeAIVRAM enriched %d models, want 6", enriched)
	}
	if tgiMetricsHits.Load() != 0 {
		t.Errorf("non-vLLM TGI server hit /metrics %d times, want 0", tgiMetricsHits.Load())
	}

	byName := make(map[string]model.CycloneDXComponent, len(bom.Components))
	for _, c := range bom.Components {
		byName[c.Name] = c
	}

	llama := byName["meta-llama/Llama-3.1-8B"]
	if llama.GetProperty("karon:serving_state") != "active" ||
		llama.GetProperty("karon:vllm_requests_running") != "2" ||
		llama.GetProperty("karon:vllm_requests_waiting") != "3" {
		t.Errorf("active (running>0, waiting>0) vLLM llama props unexpected: %+v", llama.Properties)
	}

	deepseek := byName["deepseek-ai/DeepSeek-R1"]
	if deepseek.GetProperty("karon:serving_state") != "active" ||
		deepseek.GetProperty("karon:vllm_requests_running") != "1" ||
		deepseek.GetProperty("karon:vllm_requests_waiting") != "0" {
		t.Errorf("active (running>0, waiting=0) vLLM deepseek props unexpected: %+v", deepseek.Properties)
	}

	mistral := byName["mistralai/Mistral-7B"]
	if mistral.GetProperty("karon:serving_state") != "idle_warm" ||
		mistral.GetProperty("karon:vllm_requests_running") != "0" ||
		mistral.GetProperty("karon:vllm_requests_waiting") != "0" {
		t.Errorf("idle_warm (running=0, waiting=0) vLLM mistral props unexpected: %+v", mistral.Properties)
	}

	codellama := byName["codellama/CodeLlama-7b"]
	if codellama.GetProperty("karon:serving_state") != "queued" ||
		codellama.GetProperty("karon:vllm_requests_running") != "0" ||
		codellama.GetProperty("karon:vllm_requests_waiting") != "2" {
		t.Errorf("queued (running=0, waiting>0) vLLM codellama props unexpected: %+v", codellama.Properties)
	}

	qwen := byName["Qwen/Qwen2.5-14B-Instruct"]
	if qwen.GetProperty("karon:serving_state") != "queued" ||
		qwen.GetProperty("karon:vllm_requests_running") != "0" ||
		qwen.GetProperty("karon:vllm_requests_waiting") != "1" {
		t.Errorf("unlabeled queued vLLM qwen props unexpected: %+v", qwen.Properties)
	}

	gemma := byName["google/gemma-2-9b"]
	if gemma.GetProperty("karon:serving_now") != "true" ||
		gemma.GetProperty("karon:serving_state") != "" ||
		gemma.GetProperty("karon:vllm_requests_running") != "" {
		t.Errorf("TGI gemma should keep /v1/models enrichment without vLLM metrics: %+v", gemma.Properties)
	}
}

func TestProbeAIVRAMVLLMMetricsFallbacksAndGuards(t *testing.T) {
	fixedNow := time.Date(2026, 12, 31, 20, 30, 45, 0, time.UTC)

	t.Run("metrics 404 degrades silently and preserves /v1/models", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/models" {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"data":[{"id":"meta-llama/Llama-3.1-8B"}]}`))
				return
			}
			http.NotFound(w, r)
		}))
		defer srv.Close()

		var port uint32
		_, _ = fmt.Sscanf(srv.Listener.Addr().String(), "127.0.0.1:%d", &port)
		bom := &model.CycloneDXBOM{}
		got := ProbeAIVRAM(context.Background(), []model.ProcessInfo{
			{PID: 901, Runtime: "vllm", ListeningPorts: []uint32{port}},
		}, bom, AIVRAMProbeOptions{Now: func() time.Time { return fixedNow }})

		if got != 1 || len(bom.Components) != 1 {
			t.Fatalf("got enriched=%d comps=%d, want 1/1", got, len(bom.Components))
		}
		comp := bom.Components[0]
		if comp.GetProperty("karon:serving_now") != "true" ||
			comp.GetProperty("karon:vllm_requests_running") != "" ||
			comp.GetProperty("karon:serving_state") != "" {
			t.Errorf("404 fallback props unexpected: %+v", comp.Properties)
		}
	})

	t.Run("metrics redirect is blocked and degrades silently", func(t *testing.T) {
		var redirectTargetHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/models":
				_, _ = w.Write([]byte(`{"data":[{"id":"meta-llama/Llama-3.1-8B"}]}`))
			case "/metrics":
				http.Redirect(w, r, "/secret-metrics", http.StatusFound)
			default:
				redirectTargetHits.Add(1)
				_, _ = w.Write([]byte("vllm:num_requests_running 9\n"))
			}
		}))
		defer srv.Close()

		var port uint32
		_, _ = fmt.Sscanf(srv.Listener.Addr().String(), "127.0.0.1:%d", &port)
		bom := &model.CycloneDXBOM{}
		got := ProbeAIVRAM(context.Background(), []model.ProcessInfo{
			{PID: 902, Runtime: "vllm", ListeningPorts: []uint32{port}},
		}, bom, AIVRAMProbeOptions{})

		if got != 1 || redirectTargetHits.Load() != 0 {
			t.Fatalf("redirect guard failed: enriched=%d targetHits=%d", got, redirectTargetHits.Load())
		}
		if bom.Components[0].GetProperty("karon:vllm_requests_running") != "" {
			t.Errorf("redirected /metrics must not enrich component: %+v", bom.Components[0].Properties)
		}
	})

	t.Run("metrics exceeding 256 KiB cap is rejected cleanly", func(t *testing.T) {
		hugeMetrics := strings.Repeat("# padding comment line\n", 14000) + "vllm:num_requests_running 7\n"
		if len(hugeMetrics) <= defaultAIVRAMProbeMaxBytes {
			t.Fatalf("test fixture must exceed 256 KiB, got %d bytes", len(hugeMetrics))
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/models":
				_, _ = w.Write([]byte(`{"data":[{"id":"meta-llama/Llama-3.1-8B"}]}`))
			case "/metrics":
				_, _ = w.Write([]byte(hugeMetrics))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		var port uint32
		_, _ = fmt.Sscanf(srv.Listener.Addr().String(), "127.0.0.1:%d", &port)
		bom := &model.CycloneDXBOM{}
		got := ProbeAIVRAM(context.Background(), []model.ProcessInfo{
			{PID: 903, Runtime: "vllm", ListeningPorts: []uint32{port}},
		}, bom, AIVRAMProbeOptions{})

		if got != 1 || len(bom.Components) != 1 {
			t.Fatalf("got enriched=%d comps=%d, want 1/1", got, len(bom.Components))
		}
		if bom.Components[0].GetProperty("karon:vllm_requests_running") != "" {
			t.Errorf("oversized /metrics (>256 KiB) must be rejected: %+v", bom.Components[0].Properties)
		}
	})

	t.Run("SSRF guard blocks non-loopback host for both /v1/models and /metrics", func(t *testing.T) {
		var calls atomic.Int32
		client := &http.Client{
			Transport: v230RoundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls.Add(1)
				return v230JSONResp(200, `{"data":[{"id":"leaked"}]}`), nil
			}),
		}
		bom := &model.CycloneDXBOM{}
		got := ProbeAIVRAM(context.Background(), []model.ProcessInfo{
			{PID: 904, Runtime: "vllm", ListeningPorts: []uint32{8000}},
		}, bom, AIVRAMProbeOptions{
			HTTPClient: client,
			Host:       "169.254.169.254",
		})
		if got != 0 || calls.Load() != 0 {
			t.Fatalf("SSRF guard failed: enriched=%d calls=%d, want 0/0", got, calls.Load())
		}
		if snap, ok := fetchVLLMMetrics(context.Background(), client, "http://169.254.169.254:8000/metrics", defaultAIVRAMProbeMaxBytes); ok || snap.Total.HasRunning || calls.Load() != 0 {
			t.Fatalf("direct fetchVLLMMetrics SSRF guard failed: ok=%v calls=%d", ok, calls.Load())
		}
	})
}
