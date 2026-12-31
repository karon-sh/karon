package agent

import (
	"context"
	"net/http"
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
