package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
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
	defaultAIVRAMProbeTimeout      = 1500 * time.Millisecond
	defaultAIVRAMProbeMaxBytes     = 256 << 10 // 256 KiB strict response cap
	defaultOllamaPort              = uint32(11434)
	ollamaKeepAliveIndefiniteYears = 10
	ollamaKeepAliveIndefiniteYear  = 2100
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
	Name                string
	AltName             string
	SizeVRAM            int64
	ExpiresAt           string
	RawExpiresAt        string
	KeepAlive           string
	ServingState        string
	HasVLLMRunning      bool
	VLLMRequestsRunning int
	HasVLLMWaiting      bool
	VLLMRequestsWaiting int
}

type vllmModelMetrics struct {
	HasRunning bool
	Running    int
	HasWaiting bool
	Waiting    int
}

type vllmMetricsSnapshot struct {
	Total     vllmModelMetrics
	Unlabeled vllmModelMetrics
	ByModel   map[string]vllmModelMetrics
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
			now := nowFn().UTC()
			probedAt := now.Format(time.RFC3339)
			if endpointPath == "/api/ps" {
				for i := range models {
					models[i].KeepAlive, models[i].ServingState = classifyOllamaKeepAlive(models[i].RawExpiresAt, now)
				}
			} else if isVLLMProcess(p) {
				metricsURL := "http://" + net.JoinHostPort(host, strconv.FormatUint(uint64(port), 10)) + "/metrics"
				if snap, ok := fetchVLLMMetrics(ctx, client, metricsURL, maxBytes); ok {
					enrichVLLMModelsWithMetrics(models, snap)
				}
			}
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
		if isVLLMProcess(p) {
			return "/v1/models", p.ListeningPorts
		}
		return "", nil
	}
}

func isVLLMProcess(p model.ProcessInfo) bool {
	rt := strings.ToLower(strings.TrimSpace(p.Runtime))
	if rt == "vllm" {
		return true
	}
	if rt == "ollama" || rt == "tgi" || rt == "litellm" {
		return false
	}
	return strings.Contains(strings.ToLower(p.Cmdline), "vllm") ||
		strings.Contains(strings.ToLower(p.Name), "vllm") ||
		strings.Contains(strings.ToLower(p.Exe), "vllm")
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

func fetchLoopbackBody(ctx context.Context, client *http.Client, targetURL, accept string, maxBytes int64) ([]byte, error) {
	if err := ValidateLoopbackProbeURL(targetURL); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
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
	return body, nil
}

func fetchServingAIModels(ctx context.Context, client *http.Client, targetURL, endpointPath string, maxBytes int64) ([]probedServingModel, error) {
	body, err := fetchLoopbackBody(ctx, client, targetURL, "application/json", maxBytes)
	if err != nil {
		return nil, err
	}
	if endpointPath == "/api/ps" {
		return parseOllamaPSResponse(body)
	}
	return parseOpenAIModelsResponse(body)
}

func fetchVLLMMetrics(ctx context.Context, client *http.Client, targetURL string, maxBytes int64) (vllmMetricsSnapshot, bool) {
	body, err := fetchLoopbackBody(ctx, client, targetURL, "text/plain; version=0.0.4, */*;q=0.1", maxBytes)
	if err != nil {
		return vllmMetricsSnapshot{}, false
	}
	return parseVLLMMetrics(string(body))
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
			Name:         primary,
			AltName:      strings.TrimSpace(m.Model),
			SizeVRAM:     m.SizeVRAM,
			ExpiresAt:    normalizeRFC3339Timestamp(m.ExpiresAt),
			RawExpiresAt: strings.TrimSpace(m.ExpiresAt),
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
	if err != nil || parsed.IsZero() || parsed.Year() <= 1 {
		return ""
	}
	return parsed.UTC().Format(time.RFC3339)
}

// classifyOllamaKeepAlive distinguishes timed Ollama keep-alive windows from
// indefinite VRAM residency (OLLAMA_KEEP_ALIVE=-1), where expires_at is empty,
// zero-value (year <= 1), or far in the future (>= now+10y or year >= 2100).
// Because Ollama /api/ps does not expose an in-flight request counter, an
// indefinite expires_at only proves the model is pinned in VRAM
// ("loaded_indefinite"), not that it is idle.
func classifyOllamaKeepAlive(expiresAt string, now time.Time) (keepAlive string, servingState string) {
	trimmed := strings.TrimSpace(expiresAt)
	if trimmed == "" {
		return "indefinite", "loaded_indefinite"
	}
	parsed, err := time.Parse(time.RFC3339Nano, trimmed)
	if err != nil {
		return "", ""
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	cutoff := now.UTC().AddDate(ollamaKeepAliveIndefiniteYears, 0, 0)
	if parsed.IsZero() || parsed.Year() <= 1 || parsed.Year() >= ollamaKeepAliveIndefiniteYear || !parsed.Before(cutoff) {
		return "indefinite", "loaded_indefinite"
	}
	return "timed", "warm_timed"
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

// parseVLLMMetrics extracts vllm:num_requests_running and vllm:num_requests_waiting
// (plus underscore-normalized variants) from Prometheus exposition text.
func parseVLLMMetrics(body string) (vllmMetricsSnapshot, bool) {
	var snap vllmMetricsSnapshot
	for _, rawLine := range strings.Split(body, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || line[0] == '#' {
			continue
		}
		isRunning, modelName, val, ok := parseVLLMMetricLine(line)
		if !ok {
			continue
		}
		snap.record(isRunning, modelName, val)
	}
	return snap, snap.Total.HasRunning || snap.Total.HasWaiting
}

func (s *vllmMetricsSnapshot) record(isRunning bool, modelName string, val int) {
	addVLLMMetric(&s.Total, isRunning, val)
	normModel := strings.ToLower(strings.TrimSpace(modelName))
	if normModel == "" {
		addVLLMMetric(&s.Unlabeled, isRunning, val)
		return
	}
	if s.ByModel == nil {
		s.ByModel = make(map[string]vllmModelMetrics)
	}
	cur := s.ByModel[normModel]
	addVLLMMetric(&cur, isRunning, val)
	s.ByModel[normModel] = cur
}

func addVLLMMetric(m *vllmModelMetrics, isRunning bool, val int) {
	if isRunning {
		m.HasRunning = true
		m.Running += val
		return
	}
	m.HasWaiting = true
	m.Waiting += val
}

func (s vllmMetricsSnapshot) lookup(modelName string, singleModel bool) (vllmModelMetrics, bool) {
	norm := strings.ToLower(strings.TrimSpace(modelName))
	if norm != "" && len(s.ByModel) > 0 {
		if m, ok := s.ByModel[norm]; ok {
			return m, true
		}
		base := strings.ToLower(filepath.Base(norm))
		for k, m := range s.ByModel {
			if strings.ToLower(filepath.Base(k)) == base {
				return m, true
			}
		}
	}
	if s.Unlabeled.HasRunning || s.Unlabeled.HasWaiting {
		return s.Unlabeled, true
	}
	if singleModel && (s.Total.HasRunning || s.Total.HasWaiting) {
		return s.Total, true
	}
	return vllmModelMetrics{}, false
}

// classifyVLLMServingState derives karon:serving_state from vLLM running and
// waiting request gauges:
//   - "active" when at least one request is actively running (running > 0)
//   - "queued" when no requests are running (or running is absent) but requests are waiting (waiting > 0)
//   - "idle_warm" only when running == 0 and no requests are waiting
func classifyVLLMServingState(metrics vllmModelMetrics) string {
	switch {
	case metrics.HasRunning && metrics.Running > 0:
		return "active"
	case metrics.HasWaiting && metrics.Waiting > 0:
		return "queued"
	case metrics.HasRunning:
		return "idle_warm"
	default:
		return ""
	}
}

func enrichVLLMModelsWithMetrics(models []probedServingModel, snap vllmMetricsSnapshot) {
	singleModel := len(models) == 1
	for i := range models {
		metrics, ok := snap.lookup(models[i].Name, singleModel)
		if !ok {
			continue
		}
		if metrics.HasRunning {
			models[i].HasVLLMRunning = true
			models[i].VLLMRequestsRunning = metrics.Running
		}
		if metrics.HasWaiting {
			models[i].HasVLLMWaiting = true
			models[i].VLLMRequestsWaiting = metrics.Waiting
		}
		if state := classifyVLLMServingState(metrics); state != "" {
			models[i].ServingState = state
		}
	}
}

func parseVLLMMetricLine(line string) (isRunning bool, modelName string, val int, ok bool) {
	sep := strings.IndexAny(line, "{ \t")
	if sep <= 0 {
		return false, "", 0, false
	}
	switch line[:sep] {
	case "vllm:num_requests_running", "vllm_num_requests_running":
		isRunning = true
	case "vllm:num_requests_waiting", "vllm_num_requests_waiting":
		isRunning = false
	default:
		return false, "", 0, false
	}

	rest := line[sep:]
	if rest[0] == '{' {
		labels, after, found := extractPrometheusLabels(rest)
		if !found || len(after) == 0 || (after[0] != ' ' && after[0] != '\t') {
			return false, "", 0, false
		}
		modelName = extractPrometheusLabelValue(labels, "model_name")
		rest = after
	}

	fields := strings.Fields(rest)
	if len(fields) == 0 {
		return false, "", 0, false
	}
	val, ok = parsePrometheusNonNegInt(fields[0])
	if !ok {
		return false, "", 0, false
	}
	return isRunning, modelName, val, true
}

func extractPrometheusLabels(s string) (labels, rest string, ok bool) {
	inQuote := false
	escaped := false
	for i := 1; i < len(s); i++ {
		if escaped {
			escaped = false
			continue
		}
		if inQuote {
			if s[i] == '\\' {
				escaped = true
			} else if s[i] == '"' {
				inQuote = false
			}
			continue
		}
		if s[i] == '"' {
			inQuote = true
		} else if s[i] == '}' {
			return s[1:i], s[i+1:], true
		}
	}
	return "", "", false
}

func extractPrometheusLabelValue(labels, targetKey string) string {
	i := 0
	for i < len(labels) {
		for i < len(labels) && (labels[i] == ' ' || labels[i] == '\t' || labels[i] == ',') {
			i++
		}
		if i >= len(labels) {
			break
		}
		keyStart := i
		for i < len(labels) && labels[i] != '=' && labels[i] != ',' {
			i++
		}
		key := strings.TrimSpace(labels[keyStart:i])
		if i >= len(labels) || labels[i] != '=' {
			continue
		}
		i++
		for i < len(labels) && (labels[i] == ' ' || labels[i] == '\t') {
			i++
		}
		if i >= len(labels) || labels[i] != '"' {
			return ""
		}
		val, nextIdx, ok := readPrometheusQuotedString(labels, i)
		if !ok {
			return ""
		}
		i = nextIdx
		if key == targetKey {
			return val
		}
	}
	return ""
}

func readPrometheusQuotedString(s string, start int) (string, int, bool) {
	var b strings.Builder
	for i := start + 1; i < len(s); i++ {
		if s[i] == '\\' {
			if i+1 >= len(s) {
				return "", i, false
			}
			i++
			switch s[i] {
			case 'n':
				b.WriteByte('\n')
			case '\\', '"':
				b.WriteByte(s[i])
			default:
				b.WriteByte('\\')
				b.WriteByte(s[i])
			}
			continue
		}
		if s[i] == '"' {
			return b.String(), i + 1, true
		}
		b.WriteByte(s[i])
	}
	return "", len(s), false
}

func parsePrometheusNonNegInt(raw string) (int, bool) {
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0, false
	}
	if v > float64(math.MaxInt32) {
		return math.MaxInt32, true
	}
	return int(math.Round(v)), true
}

func applyServingModelProperties(comp *model.CycloneDXComponent, m probedServingModel, probedAt string) {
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
	if m.KeepAlive != "" {
		setComponentProperty(comp, "karon:vram_keep_alive", m.KeepAlive)
	}
	if m.ServingState != "" {
		setComponentProperty(comp, "karon:serving_state", m.ServingState)
	}
	if m.HasVLLMRunning {
		setComponentProperty(comp, "karon:vllm_requests_running", strconv.Itoa(m.VLLMRequestsRunning))
	}
	if m.HasVLLMWaiting {
		setComponentProperty(comp, "karon:vllm_requests_waiting", strconv.Itoa(m.VLLMRequestsWaiting))
	}
}

func applyServingModelToBOM(bom *model.CycloneDXBOM, p model.ProcessInfo, m probedServingModel, probedAt string) bool {
	if idx := findMatchingMLBOMComponent(bom.Components, p.AppName, m); idx >= 0 {
		applyServingModelProperties(&bom.Components[idx], m, probedAt)
		return true
	}

	purl, eco := buildMLModelPURL(m.Name)
	comp := model.CycloneDXComponent{
		BOMRef:  purl,
		Type:    "machine-learning-model",
		Name:    m.Name,
		Version: firstStr(p.RuntimeVersion, "live"),
		PURL:    purl,
		Properties: []model.CycloneDXProperty{
			{Name: "karon:ecosystem", Value: eco},
			{Name: "karon:source_dir", Value: firstStr(p.ServedDir, p.Cwd)},
			{Name: "karon:scanner", Value: "karon-ai-vram-probe"},
		},
	}
	applyServingModelProperties(&comp, m, probedAt)
	if p.AppName != "" {
		setComponentProperty(&comp, "karon:app", p.AppName)
	}
	bom.Components = append(bom.Components, comp)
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
