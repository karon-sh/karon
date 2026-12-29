package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"
)

const defaultBotLLMTimeout = 15 * time.Second

// BotLLMConfig configures the optional opt-in OpenAI-compatible BYO-LLM / local Ollama client
// used by Karon's guardrailed remediation bots. Disabled by default unless both BaseURL and Model are set.
type BotLLMConfig struct {
	BaseURL         string        // KARON_LLM_BASE_URL (e.g. http://localhost:11434 or https://api.openai.com)
	Model           string        // KARON_LLM_MODEL (e.g. llama3.1, gpt-4o-mini)
	APIKey          string        // KARON_LLM_API_KEY (optional for local Ollama)
	Timeout         time.Duration // KARON_LLM_TIMEOUT (default 15s)
	AllowPrivateNet bool          // KARON_LLM_ALLOW_PRIVATE_NET=true (required for localhost/private Ollama; IMDS stays blocked)
	HTTPClient      *http.Client  // Optional injectable client for unit tests
}

// BotLLMClient sends strictly sanitized prompts to an opt-in OpenAI-compatible /v1/chat/completions endpoint.
type BotLLMClient struct {
	cfg        BotLLMConfig
	httpClient *http.Client
}

// NewBotLLMClient constructs a BotLLMClient. When BaseURL or Model is empty, Enabled() returns false.
func NewBotLLMClient(cfg BotLLMConfig) *BotLLMClient {
	cfg.BaseURL = strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	cfg.Model = strings.TrimSpace(cfg.Model)
	cfg.APIKey = strings.TrimSpace(cfg.APIKey)
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultBotLLMTimeout
	}
	client := cfg.HTTPClient
	if client == nil {
		client = newLLMOutboundHTTPClient(cfg.Timeout, cfg.AllowPrivateNet)
	}
	return &BotLLMClient{
		cfg:        cfg,
		httpClient: client,
	}
}

// Enabled reports whether opt-in BYO-LLM enrichment is explicitly configured.
func (c *BotLLMClient) Enabled() bool {
	if c == nil {
		return false
	}
	return c.cfg.BaseURL != "" && c.cfg.Model != ""
}

// Model returns the configured LLM model identifier (never includes credentials).
func (c *BotLLMClient) Model() string {
	if c == nil {
		return ""
	}
	return c.cfg.Model
}

// isBlockedLLMIP enforces SSRF egress protection for BYO-LLM calls:
//   - IMDS / link-local addresses (169.254.0.0/16, fe80::/10, fd00:ec2::254) are ALWAYS blocked unconditionally.
//   - Private RFC1918/ULA and loopback addresses are blocked unless allowPrivateNet is explicitly true.
func isBlockedLLMIP(ip net.IP, allowPrivateNet bool) bool {
	if ip == nil {
		return true
	}
	if isBlockedMetadataIP(ip) {
		return true
	}
	if ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	if !allowPrivateNet {
		if ip.IsLoopback() || ip.IsPrivate() {
			return true
		}
	}
	return false
}

// newLLMOutboundHTTPClient builds an SSRF-hardened HTTP client for BYO-LLM / local Ollama calls.
// Cross-origin redirects are unconditionally disabled and cloud IMDS/link-local IPs are unconditionally blocked.
func newLLMOutboundHTTPClient(timeout time.Duration, allowPrivateNet bool) *http.Client {
	if timeout <= 0 {
		timeout = defaultBotLLMTimeout
	}
	var tr http.RoundTripper
	if base, ok := http.DefaultTransport.(*http.Transport); ok && base != nil {
		cloned := base.Clone()
		dialer := &net.Dialer{Timeout: 8 * time.Second, KeepAlive: 30 * time.Second}
		cloned.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if ip := net.ParseIP(host); ip != nil {
				if isBlockedLLMIP(ip, allowPrivateNet) {
					return nil, fmt.Errorf("outbound LLM request to blocked IP %s denied", ip.String())
				}
				return dialer.DialContext(ctx, network, addr)
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			for _, ipAddr := range ips {
				if isBlockedLLMIP(ipAddr.IP, allowPrivateNet) {
					return nil, fmt.Errorf("outbound LLM host %s resolved to blocked IP %s", host, ipAddr.IP.String())
				}
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("outbound LLM host %s resolved to no addresses", host)
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
		}
		tr = cloned
	} else {
		tr = http.DefaultTransport
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (c *BotLLMClient) completionsEndpoint() string {
	base := strings.TrimRight(c.cfg.BaseURL, "/")
	switch {
	case strings.HasSuffix(base, "/v1/chat/completions"):
		return base
	case strings.HasSuffix(base, "/v1"):
		return base + "/chat/completions"
	default:
		return base + "/v1/chat/completions"
	}
}

// ChatCompletion invokes an OpenAI-compatible /v1/chat/completions endpoint with strictly sanitized prompts.
func (c *BotLLMClient) ChatCompletion(ctx context.Context, systemPrompt, userPrompt string) (string, error) {
	if !c.Enabled() {
		return "", fmt.Errorf("BYO-LLM is disabled")
	}
	endpoint := c.completionsEndpoint()
	if err := validateHTTPURL(endpoint); err != nil {
		return "", fmt.Errorf("invalid KARON_LLM_BASE_URL: %w", err)
	}

	// Strictly sanitize both prompts before any bytes leave the server.
	safeSystem := sanitizeBotText(systemPrompt)
	safeUser := sanitizeBotText(userPrompt)

	reqBody := map[string]any{
		"model":       c.cfg.Model,
		"temperature": 0.1,
		"messages": []map[string]string{
			{"role": "system", "content": safeSystem},
			{"role": "user", "content": safeUser},
		},
	}
	raw, err := json.Marshal(reqBody)
	if err != nil {
		return "", err
	}

	reqCtx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.cfg.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.cfg.APIKey)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("LLM request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", fmt.Errorf("read LLM response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("LLM endpoint returned HTTP %d", resp.StatusCode)
	}

	var parsed struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", fmt.Errorf("decode LLM response: %w", err)
	}
	if len(parsed.Choices) == 0 || strings.TrimSpace(parsed.Choices[0].Message.Content) == "" {
		return "", fmt.Errorf("LLM response contained no completion text")
	}
	return strings.TrimSpace(sanitizeBotText(parsed.Choices[0].Message.Content)), nil
}

// BotStatusResponse returns non-secret operational status for Karon's guardrailed bot plane.
type BotStatusResponse struct {
	LLMEnabled           bool   `json:"llm_enabled"`
	LLMModel             string `json:"llm_model,omitempty"`
	PRBotEnabled         bool   `json:"pr_bot_enabled"`
	PRBotAutoTrigger     bool   `json:"pr_bot_auto_trigger"`
	PRBotMaxOpenPRs      int    `json:"pr_bot_max_open_prs"`
	PRBotCooldownHours   int    `json:"pr_bot_cooldown_hours"`
	AllowedReposCount    int    `json:"allowed_repos_count"`
	SlackBotEnabled      bool   `json:"slack_bot_enabled"`
	SlackWebhookEnabled  bool   `json:"slack_webhook_enabled"`
	TeamsBotEnabled      bool   `json:"teams_bot_enabled"`
	VEXDraftMinDays      int    `json:"vex_draft_min_days"`
	VEXDraftMinSnapshots int    `json:"vex_draft_min_snapshots"`
}

func (s *Server) handleBotStatus(w http.ResponseWriter, r *http.Request) {
	llmEnabled := s.botLLM != nil && s.botLLM.Enabled()
	llmModel := ""
	if llmEnabled {
		llmModel = s.botLLM.Model()
	}
	maxOpen := s.prBotCfg.MaxOpenPRs
	if maxOpen <= 0 {
		maxOpen = defaultPRBotMaxOpenPRs
	}
	cooldown := s.prBotCfg.Cooldown
	if cooldown <= 0 {
		cooldown = defaultPRBotCooldown
	}
	minDays := s.vexDraftMinDays
	if minDays <= 0 {
		minDays = defaultVEXDraftMinDays
	}
	minSnaps := s.vexDraftMinSnapshots
	if minSnaps <= 0 {
		minSnaps = defaultVEXDraftMinSnapshots
	}
	prLiveEnabled := (strings.TrimSpace(s.gitConfig.GitHubToken) != "" || strings.TrimSpace(s.gitConfig.GitLabToken) != "") &&
		len(s.prBotCfg.AllowedRepos) > 0
	slackWebhook := strings.TrimSpace(s.socBotCfg.effectiveSlackWebhook(s.webhookURL)) != "" ||
		strings.TrimSpace(s.socBotCfg.SlackBotToken) != ""
	writeJSON(w, http.StatusOK, BotStatusResponse{
		LLMEnabled:           llmEnabled,
		LLMModel:             llmModel,
		PRBotEnabled:         prLiveEnabled,
		PRBotAutoTrigger:     s.prBotCfg.AutoTrigger,
		PRBotMaxOpenPRs:      maxOpen,
		PRBotCooldownHours:   int(cooldown.Hours()),
		AllowedReposCount:    len(s.prBotCfg.AllowedRepos),
		SlackBotEnabled:      strings.TrimSpace(s.socBotCfg.SlackSigningSecret) != "",
		SlackWebhookEnabled:  slackWebhook,
		TeamsBotEnabled:      strings.TrimSpace(s.socBotCfg.TeamsHMACSecret) != "",
		VEXDraftMinDays:      minDays,
		VEXDraftMinSnapshots: minSnaps,
	})
}

// --- Strict Data Sanitization (Zero Secrets / Zero Raw Host IPs / Zero Raw Cmdline Credentials) ---

var (
	rePrivateKeyBlock = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]+ PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]+ PRIVATE KEY-----`)
	reKnownTokens     = regexp.MustCompile(`\b(?:AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{15,}|xox[baprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{30,})\b`)
	reRawJWT          = regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}`)
	reBearerToken     = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}`)
	reURLCreds        = regexp.MustCompile(`(?i)\b(postgres|postgresql|mysql|mongodb|redis|amqp|amqps|http|https)://[^/\s:@]+:[^/\s@]+@`)
	reSecretKV        = regexp.MustCompile(`(?i)\b([A-Z0-9_]*(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret|signing[_-]?secret|bot[_-]?token|token))\s*([:=])\s*([^\s"',;}\]]+)`)
	reSecretFlag      = regexp.MustCompile(`(?i)(--?(?:password|passwd|pwd|secret|token|api-key|apikey|auth-token|client-secret|key))(\s+|=)([^\s"']+)`)
	reIPv4Candidate   = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	reIPv6Candidate   = regexp.MustCompile(`(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}`)
)

// sanitizeBotText strips raw IPv4/IPv6 host addresses, API tokens, bare JWTs, passwords, private keys,
// URL credentials, and secret CLI flags before any text enters MCP outputs, PR bodies,
// Slack/Teams cards, Jira/ServiceNow drafts, compliance notes, or BYO-LLM prompts.
func sanitizeBotText(input string) string {
	if input == "" {
		return ""
	}
	s := rePrivateKeyBlock.ReplaceAllString(input, "[REDACTED_PRIVATE_KEY]")
	s = reURLCreds.ReplaceAllString(s, "$1://[REDACTED]@")
	s = reBearerToken.ReplaceAllString(s, "Bearer [REDACTED]")
	s = reKnownTokens.ReplaceAllString(s, "[REDACTED_TOKEN]")
	s = reSecretKV.ReplaceAllString(s, "$1$2[REDACTED]")
	s = reSecretFlag.ReplaceAllString(s, "$1$2[REDACTED]")
	s = reRawJWT.ReplaceAllString(s, "[REDACTED_JWT]")

	// Strip valid IPv4 addresses while avoiding false positives on non-IP dotted tuples.
	s = reIPv4Candidate.ReplaceAllStringFunc(s, func(match string) string {
		if ip := net.ParseIP(match); ip != nil && ip.To4() != nil {
			return "[REDACTED_IP]"
		}
		return match
	})

	// Strip valid IPv6 addresses using net.ParseIP so app IDs like "warehouse-erp::prod" are untouched.
	s = reIPv6Candidate.ReplaceAllStringFunc(s, func(match string) string {
		if !strings.Contains(match, ":") {
			return match
		}
		// Require at least two colons (valid IPv6) and reject pure HH:MM:SS timestamps like 12:34:56.
		if strings.Count(match, ":") == 2 && !strings.Contains(match, "::") {
			return match
		}
		if ip := net.ParseIP(match); ip != nil && ip.To4() == nil {
			return "[REDACTED_IP]"
		}
		return match
	})
	return s
}

// sanitizeAnyForBot recursively sanitizes strings inside arbitrary JSON-marshalable maps/slices
// and removes forbidden keys ("cmdline", "ip_addresses", "target_ip", "remote_ip").
func sanitizeAnyForBot(v any) any {
	switch val := v.(type) {
	case string:
		return sanitizeBotText(val)
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			out[i] = sanitizeAnyForBot(item)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, item := range val {
			lk := strings.ToLower(strings.TrimSpace(k))
			if lk == "cmdline" || lk == "ip_addresses" || lk == "target_ip" || lk == "remote_ip" {
				continue
			}
			out[k] = sanitizeAnyForBot(item)
		}
		return out
	default:
		return v
	}
}

// marshalSanitizedJSON marshals v to JSON, recursively strips forbidden keys (cmdline/IP fields),
// and runs sanitizeBotText over every string value so canary secrets and raw IPs can never leak.
func marshalSanitizedJSON(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	var generic any
	if err := json.Unmarshal(raw, &generic); err != nil {
		return sanitizeBotText(string(raw))
	}
	cleaned := sanitizeAnyForBot(generic)
	return marshalCleanJSON(cleaned)
}
