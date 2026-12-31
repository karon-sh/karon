package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

const (
	defaultAIVRAMProbeTimeout  = 1500 * time.Millisecond
	defaultAIVRAMProbeMaxBytes = 256 << 10 // 256 KiB strict response cap
	defaultOllamaPort          = uint32(11434)
)

// AIVRAMProbeOptions configures strictly loopback-only read-only probing of live Ollama
// and vLLM/TGI/LiteLLM inference servers to identify actively VRAM-loaded serving models.
type AIVRAMProbeOptions struct {
	HTTPClient *http.Client    // Optional injectable client for deterministic tests (redirects still forcefully blocked)
	Host       string          // Optional target host override (must pass strict loopback SSRF guard; defaults to 127.0.0.1)
	Timeout    time.Duration   // Request timeout (defaults to and capped at 1.5s)
	MaxBytes   int64           // Max response body bytes (defaults to and capped at 256 KiB)
	Now        func() time.Time // Optional injectable clock for deterministic timestamps (defaults to time.Now)
}

type probedServingModel struct {
	Name      string
	AltName   string
	SizeVRAM  int64
	ExpiresAt string
}

type ollamaPSResponse struct {
	Models []struct {
		Name      string `json:"name"`
		Model     string `json:"model"`
		SizeVRAM  int64  `json:"size_vram"`
		ExpiresAt string `json:"expires_at"`
	} `json:"models"`
}

type openAIModelsResponse struct {
	Data []struct {
		ID string `json:"id"`
	} `json:"data"`
}

// ValidateLoopbackProbeURL enforces Karon's strict loopback-only SSRF guard:
// ONLY http/https URLs targeting 127.0.0.1, [::1], or localhost are permitted.
func ValidateLoopbackProbeURL(rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("ai vram probe: invalid URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("ai vram probe: disallowed scheme %q", u.Scheme)
	}
	if u.User != nil {
		return errors.New("ai vram probe: embedded userinfo disallowed")
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return errors.New("ai vram probe: empty host")
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("ai vram probe: non-loopback host %q rejected", host)
	}
	if addr == netip.MustParseAddr("127.0.0.1") || addr == netip.MustParseAddr("::1") {
		return nil
	}
	return fmt.Errorf("ai vram probe: non-loopback IP %q rejected", host)
}

// ProbeAIVRAM performs opt-in, strictly loopback-only read-only HTTP queries against live
// Ollama (/api/ps) and vLLM/TGI/LiteLLM (/v1/models) endpoints and enriches matching
// CycloneDX ML-BOM components (or adds missing serving models) with `karon:serving_now=true`
// and `karon:vram_bytes=<N>` when VRAM size is reported.
func ProbeAIVRAM(ctx context.Context, procs []model.ProcessInfo, bom *model.CycloneDXBOM, opts AIVRAMProbeOptions) int {
	if bom == nil || len(procs) == 0 {
		return 0
	}
	if ctx == nil {
		ctx = context.Background()
	}
	client := buildHardenedLoopbackProbeClient(opts)
	maxBytes := resolveProbeMaxBytes(opts.MaxBytes)
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	probedEndpoints := make(map[string]bool)
	enriched := 0

	for _, p := range procs {
		endpointPath, ports := aiVRAMProbeTargets(p)
		if endpointPath == "" || len(ports) == 0 {
			continue
		}
		for _, port := range ports {
			if port == 0 {
				continue
			}
			host := resolveProbeHost(opts.Host, p.ListeningBindings, port)
			targetURL := "http://" + net.JoinHostPort(host, strconv.FormatUint(uint64(port), 10)) + endpointPath
			if probedEndpoints[targetURL] {
				continue
			}
			probedEndpoints[targetURL] = true

			models, err := fetchServingAIModels(ctx, client, targetURL, endpointPath, maxBytes)
			if err != nil || len(models) == 0 {
				continue
			}
			probedAt := nowFn().UTC().Format(time.RFC3339)
			for _, m := range models {
				if applyServingModelToBOM(bom, p, m, probedAt) {
					enriched++
				}
			}
		}
	}
	return enriched
}

func buildHardenedLoopbackProbeClient(opts AIVRAMProbeOptions) *http.Client {
	timeout := opts.Timeout
	if timeout <= 0 || timeout > defaultAIVRAMProbeTimeout {
		timeout = defaultAIVRAMProbeTimeout
	}
	var transport http.RoundTripper
	if opts.HTTPClient != nil {
		transport = opts.HTTPClient.Transport
	}
	if transport == nil {
		transport = &http.Transport{
			Proxy:                 nil, // never route loopback probes through corporate HTTP proxies
			DialContext:           (&net.Dialer{Timeout: timeout}).DialContext,
			DisableKeepAlives:     true,
			ResponseHeaderTimeout: timeout,
		}
	}
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("ai vram probe: redirects disabled")
		},
	}
}

func resolveProbeMaxBytes(req int64) int64 {
	if req <= 0 || req > defaultAIVRAMProbeMaxBytes {
		return defaultAIVRAMProbeMaxBytes
	}
	return req
}

func aiVRAMProbeTargets(p model.ProcessInfo) (string, []uint32) {
	switch strings.ToLower(strings.TrimSpace(p.Runtime)) {
	case "ollama":
		if len(p.ListeningPorts) > 0 {
			return "/api/ps", p.ListeningPorts
		}
		return "/api/ps", []uint32{defaultOllamaPort}
	case "vllm", "tgi", "litellm":
		return "/v1/models", p.ListeningPorts
	default:
		return "", nil
	}
}

func resolveProbeHost(override string, bindings []string, port uint32) string {
	if clean := strings.TrimSpace(override); clean != "" {
		return strings.Trim(clean, "[]")
	}
	wantPort := strconv.FormatUint(uint64(port), 10)
	sawIPv6Loopback := false
	for _, b := range bindings {
		h, bp, err := net.SplitHostPort(strings.TrimSpace(b))
		if err != nil || bp != wantPort {
			continue
		}
		if h == "127.0.0.1" || h == "0.0.0.0" || h == "" || h == "*" {
			return "127.0.0.1"
		}
		if h == "::1" {
			sawIPv6Loopback = true
		}
	}
	if sawIPv6Loopback {
		return "::1"
	}
	return "127.0.0.1"
}

func fetchServingAIModels(ctx context.Context, client *http.Client, targetURL, endpointPath string, maxBytes int64) ([]probedServingModel, error) {
	if err := ValidateLoopbackProbeURL(targetURL); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ai vram probe: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > maxBytes {
		return nil, fmt.Errorf("ai vram probe: response exceeded %d byte cap", maxBytes)
	}
	if endpointPath == "/api/ps" {
		return parseOllamaPSResponse(body)
	}
	return parseOpenAIModelsResponse(body)
}

func parseOllamaPSResponse(body []byte) ([]probedServingModel, error) {
	var parsed ollamaPSResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, err
	}
	out := make([]probedServingModel, 0, len(parsed.Models))
	for _, m := range parsed.Models {
		primary := strings.TrimSpace(firstStr(m.Name, m.Model))
		if primary == "" {
			continue
		}
		out = append(out, probedServingModel{
			Name:      primary,
			AltName:   strings.TrimSpace(m.Model),
			SizeVRAM:  m.SizeVRAM,
			ExpiresAt: normalizeRFC3339Timestamp(m.ExpiresAt),
		})
	}
	return out, nil
}

func normalizeRFC3339Timestamp(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	parsed, err := time.Parse(time.RFC3339Nano, trimmed)
	if err != nil || parsed.IsZero() {
		return ""
	}
	return parsed.UTC().Format(time.RFC3339)
}

func parseOpenAIModelsResponse(body []byte) ([]probedServingModel, error) {
	var parsed openAIModelsResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, err
	}
	out := make([]probedServingModel, 0, len(parsed.Data))
	for _, d := range parsed.Data {
		id := strings.TrimSpace(d.ID)
		if id == "" {
			continue
		}
		out = append(out, probedServingModel{Name: id})
	}
	return out, nil
}

func applyServingModelToBOM(bom *model.CycloneDXBOM, p model.ProcessInfo, m probedServingModel, probedAt string) bool {
	if idx := findMatchingMLBOMComponent(bom.Components, p.AppName, m); idx >= 0 {
		comp := &bom.Components[idx]
		setComponentProperty(comp, "karon:serving_now", "true")
		setComponentProperty(comp, "karon:loaded_in_memory", "true")
		if m.SizeVRAM > 0 {
			setComponentProperty(comp, "karon:vram_bytes", strconv.FormatInt(m.SizeVRAM, 10))
		}
		if probedAt != "" {
			setComponentProperty(comp, "karon:vram_probed_at", probedAt)
		}
		if m.ExpiresAt != "" {
			setComponentProperty(comp, "karon:vram_expires_at", m.ExpiresAt)
		}
		return true
	}

	purl, eco := buildMLModelPURL(m.Name)
	props := []model.CycloneDXProperty{
		{Name: "karon:ecosystem", Value: eco},
		{Name: "karon:source_dir", Value: firstStr(p.ServedDir, p.Cwd)},
		{Name: "karon:scanner", Value: "karon-ai-vram-probe"},
		{Name: "karon:loaded_in_memory", Value: "true"},
		{Name: "karon:serving_now", Value: "true"},
	}
	if m.SizeVRAM > 0 {
		props = append(props, model.CycloneDXProperty{Name: "karon:vram_bytes", Value: strconv.FormatInt(m.SizeVRAM, 10)})
	}
	if probedAt != "" {
		props = append(props, model.CycloneDXProperty{Name: "karon:vram_probed_at", Value: probedAt})
	}
	if m.ExpiresAt != "" {
		props = append(props, model.CycloneDXProperty{Name: "karon:vram_expires_at", Value: m.ExpiresAt})
	}
	if p.AppName != "" {
		props = append(props, model.CycloneDXProperty{Name: "karon:app", Value: p.AppName})
	}
	bom.Components = append(bom.Components, model.CycloneDXComponent{
		BOMRef:     purl,
		Type:       "machine-learning-model",
		Name:       m.Name,
		Version:    firstStr(p.RuntimeVersion, "live"),
		PURL:       purl,
		Properties: props,
	})
	return true
}

func findMatchingMLBOMComponent(comps []model.CycloneDXComponent, appName string, m probedServingModel) int {
	fallback := -1
	for i := range comps {
		c := comps[i]
		if c.Type != "machine-learning-model" {
			continue
		}
		if !mlComponentMatchesModel(c.Name, m) {
			continue
		}
		compApp := c.GetProperty("karon:app")
		if appName != "" && compApp == appName {
			return i
		}
		if fallback < 0 && (appName == "" || compApp == "") {
			fallback = i
		}
	}
	return fallback
}

func mlComponentMatchesModel(compName string, m probedServingModel) bool {
	cLow := strings.ToLower(strings.TrimSpace(compName))
	if cLow == "" {
		return false
	}
	cBase := strings.ToLower(filepath.Base(cLow))
	for _, cand := range []string{m.Name, m.AltName} {
		nLow := strings.ToLower(strings.TrimSpace(cand))
		if nLow == "" {
			continue
		}
		if cLow == nLow || cBase == nLow || cBase == strings.ToLower(filepath.Base(nLow)) {
			return true
		}
	}
	return false
}

func buildMLModelPURL(modelRef string) (string, string) {
	lowRef := strings.ToLower(modelRef)
	isWeightFile := strings.HasSuffix(lowRef, ".gguf") || strings.HasSuffix(lowRef, ".safetensors") ||
		strings.HasSuffix(lowRef, ".onnx") || strings.HasSuffix(lowRef, ".pt") ||
		strings.HasSuffix(lowRef, ".pth") || strings.HasSuffix(lowRef, ".pkl")
	if strings.Count(modelRef, "/") == 1 && !strings.HasPrefix(modelRef, "/") && !isWeightFile {
		org, repo, _ := strings.Cut(modelRef, "/")
		if org != "" && repo != "" {
			return fmt.Sprintf("pkg:huggingface/%s/%s", url.PathEscape(org), url.PathEscape(repo)), "huggingface"
		}
	}
	return fmt.Sprintf("pkg:generic/ml-model/%s", url.PathEscape(filepath.Base(modelRef))), "ml-model"
}
