package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const slackReplayWindow = 5 * time.Minute

// SOCChannelScope maps a Slack channel ID or MS Teams conversation/channel ID to an explicit Karon RBAC scope.
// Unmapped channels are denied (fail-closed).
type SOCChannelScope struct {
	Role         string   `json:"role"`          // admin, appsec, operator, team_member, security_auditor
	AllowedTeams []string `json:"allowed_teams"` // empty means all teams (only when wildcard '*' or admin/auditor)
}

// ToAccessContext converts a channel binding into a verified Karon AccessContext.
func (sc SOCChannelScope) ToAccessContext() AccessContext {
	role := strings.ToLower(strings.TrimSpace(sc.Role))
	var cleanTeams []string
	wildcard := false
	for _, t := range sc.AllowedTeams {
		tt := strings.TrimSpace(t)
		if tt == "*" {
			wildcard = true
			continue
		}
		if tt != "" {
			cleanTeams = append(cleanTeams, tt)
		}
	}
	if wildcard {
		cleanTeams = nil
	}
	switch role {
	case "admin":
		return AccessContext{Role: "admin", AllowedTeams: cleanTeams, CanAdmin: true, CanWriteVEX: true, RBACEnabled: true}
	case "appsec":
		return AccessContext{Role: "appsec", AllowedTeams: cleanTeams, CanAdmin: true, CanWriteVEX: true, RBACEnabled: true}
	case "operator":
		return AccessContext{Role: "operator", AllowedTeams: cleanTeams, CanAdmin: false, CanWriteVEX: true, RBACEnabled: true}
	case "team_member":
		if !wildcard && len(cleanTeams) == 0 {
			// Fail-closed if team_member has no team assigned.
			cleanTeams = []string{"__unmapped_team__"}
		}
		return AccessContext{Role: "team_member", AllowedTeams: cleanTeams, CanAdmin: false, CanWriteVEX: true, RBACEnabled: true}
	default:
		return AccessContext{Role: "security_auditor", AllowedTeams: cleanTeams, CanAdmin: false, CanWriteVEX: false, RBACEnabled: true}
	}
}

// SOCBotConfig configures Workflow B (Interactive Zero-Day SOC Responder Bot for Slack & MS Teams).
type SOCBotConfig struct {
	SlackSigningSecret string                     // KARON_SLACK_SIGNING_SECRET
	SlackBotToken      string                     // KARON_SLACK_BOT_TOKEN
	SlackWebhookURL    string                     // KARON_SLACK_WEBHOOK_URL (falls back to KARON_WEBHOOK_URL)
	SlackAPIBaseURL    string                     // Optional Slack Web API base URL (defaults to https://slack.com/api; injectable for tests)
	TeamsHMACSecret    string                     // KARON_TEAMS_HMAC_SECRET
	ChannelScopes      map[string]SOCChannelScope // Parsed from KARON_SOC_BOT_CHANNEL_SCOPES
	ConsoleBaseURL     string                     // KARON_CONSOLE_URL
	HTTPClient         *http.Client               // Optional injectable HTTP client for tests
}

func (c SOCBotConfig) effectiveSlackWebhook(fallback string) string {
	if u := strings.TrimSpace(c.SlackWebhookURL); u != "" {
		return u
	}
	return strings.TrimSpace(fallback)
}

func (c SOCBotConfig) effectiveSlackAPIBaseURL() string {
	if u := strings.TrimSpace(c.SlackAPIBaseURL); u != "" {
		return strings.TrimRight(u, "/")
	}
	return "https://slack.com/api"
}

func (c SOCBotConfig) httpClient(timeout time.Duration) *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return newSafeOutboundHTTPClient(timeout)
}

// ParseSOCChannelScopes parses KARON_SOC_BOT_CHANNEL_SCOPES from either JSON object format
// (`{"C0123":{"role":"admin","allowed_teams":["*"]}}`) or compact comma-separated
// `channel_id=role:team` pairs (`C0123=admin:*,C0456=team_member:checkout`).
func ParseSOCChannelScopes(raw string) map[string]SOCChannelScope {
	trimmed := strings.TrimSpace(raw)
	out := map[string]SOCChannelScope{}
	if trimmed == "" {
		return out
	}
	if strings.HasPrefix(trimmed, "{") {
		var parsed map[string]SOCChannelScope
		if json.Unmarshal([]byte(trimmed), &parsed) == nil {
			for k, v := range parsed {
				ck := strings.TrimSpace(k)
				if ck != "" {
					out[ck] = v
				}
			}
			return out
		}
	}
	for _, entry := range strings.Split(trimmed, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		chID, spec, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		chID = strings.TrimSpace(chID)
		spec = strings.TrimSpace(spec)
		if chID == "" || spec == "" {
			continue
		}
		role, teamPart, hasColon := strings.Cut(spec, ":")
		role = strings.TrimSpace(role)
		var teams []string
		if hasColon {
			for _, t := range strings.Split(teamPart, "|") {
				if ct := strings.TrimSpace(t); ct != "" {
					teams = append(teams, ct)
				}
			}
		}
		out[chID] = SOCChannelScope{Role: role, AllowedTeams: teams}
	}
	return out
}

func (s *Server) resolveSOCChannelScope(channelID string) (AccessContext, bool) {
	ch := strings.TrimSpace(channelID)
	if ch == "" || len(s.socBotCfg.ChannelScopes) == 0 {
		return AccessContext{Role: "anonymous", RBACEnabled: true}, false
	}
	if sc, ok := s.socBotCfg.ChannelScopes[ch]; ok {
		return sc.ToAccessContext(), true
	}
	// Case-insensitive fallback lookup
	for k, sc := range s.socBotCfg.ChannelScopes {
		if strings.EqualFold(strings.TrimSpace(k), ch) {
			return sc.ToAccessContext(), true
		}
	}
	return AccessContext{Role: "anonymous", RBACEnabled: true}, false
}

// --- Cryptographic Webhook Signature Verification ---

func verifySlackSignature(signingSecret, tsHeader, sigHeader string, body []byte, now time.Time) error {
	secret := strings.TrimSpace(signingSecret)
	if secret == "" {
		return fmt.Errorf("slack signing secret is not configured")
	}
	tsStr := strings.TrimSpace(tsHeader)
	sig := strings.TrimSpace(sigHeader)
	if tsStr == "" || sig == "" {
		return fmt.Errorf("missing X-Slack-Request-Timestamp or X-Slack-Signature header")
	}
	tsSec, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return fmt.Errorf("invalid X-Slack-Request-Timestamp")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	delta := now.UTC().Sub(time.Unix(tsSec, 0).UTC())
	if delta < 0 {
		delta = -delta
	}
	if delta > slackReplayWindow {
		return fmt.Errorf("slack request timestamp outside 5-minute replay window")
	}

	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("v0:" + tsStr + ":"))
	mac.Write(body)
	expected := "v0=" + hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(sig), []byte(expected)) {
		return fmt.Errorf("invalid X-Slack-Signature")
	}
	return nil
}

func verifyTeamsHMAC(secret, authHeader string, body []byte) error {
	sec := strings.TrimSpace(secret)
	if sec == "" {
		return fmt.Errorf("teams HMAC secret is not configured")
	}
	hdr := strings.TrimSpace(authHeader)
	if len(hdr) < 6 || !strings.EqualFold(hdr[:5], "HMAC ") {
		return fmt.Errorf("missing or malformed Authorization: HMAC header")
	}
	provided := strings.TrimSpace(hdr[5:])
	if provided == "" {
		return fmt.Errorf("empty Teams HMAC signature")
	}

	checkWithKey := func(key []byte) bool {
		mac := hmac.New(sha256.New, key)
		mac.Write(body)
		expected := base64.StdEncoding.EncodeToString(mac.Sum(nil))
		return hmac.Equal([]byte(provided), []byte(expected))
	}

	// Standard MS Teams Outgoing Webhook secrets are base64-encoded 256-bit keys; support raw secret fallback too.
	if dec, err := base64.StdEncoding.DecodeString(sec); err == nil && len(dec) > 0 {
		if checkWithKey(dec) {
			return nil
		}
	}
	if checkWithKey([]byte(sec)) {
		return nil
	}
	return fmt.Errorf("invalid Teams HMAC signature")
}

// --- Deterministic Intent Parser (Offline-First, Zero LLM Required) ---

type socIntentKind string

const (
	intentHelp          socIntentKind = "help"
	intentCVE           socIntentKind = "cve"
	intentBlastRadius   socIntentKind = "blast_radius"
	intentTopFixes      socIntentKind = "top_fixes"
	intentAttackPaths   socIntentKind = "attack_paths"
	intentFix           socIntentKind = "fix"
	intentDraftVEX      socIntentKind = "draft_vex"
	intentDraftIncident socIntentKind = "draft_incident"
)

type socIntent struct {
	Kind          socIntentKind
	Query         string
	AppID         string
	PackageName   string
	TargetVersion string
	CVEID         string
	Team          string
	Live          bool
}

var (
	reSlackMention = regexp.MustCompile(`<@[A-Z0-9]+>`)
	reCVEPattern   = regexp.MustCompile(`(?i)\bCVE-\d{4}-\d{4,7}\b`)
)

func parseSOCIntent(rawText string) socIntent {
	cleaned := reSlackMention.ReplaceAllString(rawText, " ")
	cleaned = strings.TrimSpace(cleaned)
	// Strip leading @karon or /karon prefix
	for _, prefix := range []string{"@karon", "/karon", "karon"} {
		if strings.EqualFold(cleaned, prefix) {
			cleaned = ""
			break
		}
		if len(cleaned) > len(prefix) && strings.EqualFold(cleaned[:len(prefix)], prefix) &&
			(cleaned[len(prefix)] == ' ' || cleaned[len(prefix)] == ':' || cleaned[len(prefix)] == ',') {
			cleaned = strings.TrimSpace(cleaned[len(prefix)+1:])
			break
		}
	}

	if cleaned == "" || strings.EqualFold(cleaned, "help") || strings.EqualFold(cleaned, "?") {
		return socIntent{Kind: intentHelp}
	}

	low := strings.ToLower(cleaned)
	fields := strings.Fields(cleaned)

	// draft-incident / draft incident <CVE>
	if strings.HasPrefix(low, "draft-incident") || strings.HasPrefix(low, "draft incident") {
		cve := strings.ToUpper(reCVEPattern.FindString(cleaned))
		if cve == "" && len(fields) >= 2 {
			cve = strings.ToUpper(fields[len(fields)-1])
		}
		return socIntent{Kind: intentDraftIncident, CVEID: cve, Query: cve}
	}

	// draft-vex / draft vex <app> <cve>
	if strings.HasPrefix(low, "draft-vex") || strings.HasPrefix(low, "draft vex") {
		rest := cleaned
		if strings.HasPrefix(low, "draft-vex") {
			rest = strings.TrimSpace(cleaned[len("draft-vex"):])
		} else {
			rest = strings.TrimSpace(cleaned[len("draft vex"):])
		}
		parts := strings.Fields(rest)
		cve := strings.ToUpper(reCVEPattern.FindString(rest))
		app := ""
		for _, p := range parts {
			if !strings.EqualFold(p, cve) && app == "" {
				app = p
			}
		}
		return socIntent{Kind: intentDraftVEX, AppID: app, CVEID: cve}
	}

	// fix <app> <pkg> [target_ver] [--live]
	if strings.HasPrefix(low, "fix ") {
		parts := strings.Fields(strings.TrimSpace(cleaned[4:]))
		it := socIntent{Kind: intentFix}
		var pos []string
		for _, p := range parts {
			if p == "--live" {
				it.Live = true
				continue
			}
			pos = append(pos, p)
		}
		if len(pos) >= 1 {
			it.AppID = pos[0]
		}
		if len(pos) >= 2 {
			it.PackageName = pos[1]
		}
		if len(pos) >= 3 {
			it.TargetVersion = pos[2]
		}
		return it
	}

	// top fixes [team] / top-fixes [team]
	if strings.HasPrefix(low, "top fixes") || strings.HasPrefix(low, "top-fixes") {
		rest := ""
		if strings.HasPrefix(low, "top fixes") {
			rest = strings.TrimSpace(cleaned[len("top fixes"):])
		} else {
			rest = strings.TrimSpace(cleaned[len("top-fixes"):])
		}
		return socIntent{Kind: intentTopFixes, Team: rest}
	}

	// attack paths [app] / attack-paths [app]
	if strings.HasPrefix(low, "attack paths") || strings.HasPrefix(low, "attack-paths") {
		rest := ""
		if strings.HasPrefix(low, "attack paths") {
			rest = strings.TrimSpace(cleaned[len("attack paths"):])
		} else {
			rest = strings.TrimSpace(cleaned[len("attack-paths"):])
		}
		return socIntent{Kind: intentAttackPaths, AppID: rest}
	}

	// blast radius <pkg> / blast <pkg>
	if strings.HasPrefix(low, "blast radius") || strings.HasPrefix(low, "blast ") {
		rest := ""
		if strings.HasPrefix(low, "blast radius") {
			rest = strings.TrimSpace(cleaned[len("blast radius"):])
		} else {
			rest = strings.TrimSpace(cleaned[len("blast "):])
		}
		rest = strings.TrimRight(rest, "?!")
		return socIntent{Kind: intentBlastRadius, Query: rest, PackageName: rest}
	}

	// Explicit "cve <CVE-...>" or any natural-language question mentioning a CVE ID
	if cve := reCVEPattern.FindString(cleaned); cve != "" {
		return socIntent{Kind: intentCVE, CVEID: strings.ToUpper(cve), Query: strings.ToUpper(cve)}
	}
	if strings.HasPrefix(low, "cve ") && len(fields) >= 2 {
		c := strings.ToUpper(strings.TrimRight(fields[1], "?!"))
		return socIntent{Kind: intentCVE, CVEID: c, Query: c}
	}

	// Default fallback: blast radius search on trimmed query
	q := strings.TrimRight(cleaned, "?!")
	return socIntent{Kind: intentBlastRadius, Query: q, PackageName: q}
}

// --- Noise-vs-Signal 3-Bucket Stratification ---

// StratifiedTarget represents one sanitized, RBAC-scoped affected workload entry inside a SOC response card.
type StratifiedTarget struct {
	AppID            string `json:"app_id"`
	AppName          string `json:"app_name"`
	Environment      string `json:"environment"`
	Team             string `json:"team"`
	CVEID            string `json:"cve_id"`
	Severity         string `json:"severity"`
	IsKEV            bool   `json:"is_kev"`
	PackageName      string `json:"package_name"`
	InstalledVersion string `json:"installed_version"`
	FixedVersion     string `json:"fixed_version,omitempty"`
	Exposure         string `json:"exposure,omitempty"`
	LoadedInMemory   bool   `json:"loaded_in_memory"`
	AttackPath       bool   `json:"attack_path"`
}

// StratifiedBlastRadius separates live production risk into 3 mandatory SOC triage buckets.
type StratifiedBlastRadius struct {
	Query          string             `json:"query"`
	Tier1Urgent    []StratifiedTarget `json:"tier1_urgent"`     // CONFIRMED LOADED + Attack Path / Internet-Exposed
	ActiveInMemory []StratifiedTarget `json:"active_in_memory"` // CONFIRMED LOADED (Internal Only)
	OnDiskOnly     []StratifiedTarget `json:"on_disk_only"`     // Unloaded Noise (OpenVEX triage candidates)
}

func (s *Server) computeStratifiedBlastRadius(ctx context.Context, query string, acc AccessContext) (*StratifiedBlastRadius, error) {
	vulns, err := s.store.ListVulnerabilities(ctx, "", query, "")
	if err != nil {
		return nil, err
	}
	vulns = FilterVulnerabilitiesForAccess(vulns, acc)

	attackPathApps := map[string]bool{}
	if topo, terr := s.store.GetServiceTopology(ctx); terr == nil && topo != nil {
		topo = FilterTopologyForAccess(topo, acc)
		for _, ap := range topo.AttackPaths {
			if ap.EntryAppID != "" {
				attackPathApps[ap.EntryAppID] = true
			}
			for _, nid := range ap.NodeIDs {
				attackPathApps[nid] = true
			}
		}
	}

	out := &StratifiedBlastRadius{
		Query:          sanitizeBotText(query),
		Tier1Urgent:    []StratifiedTarget{},
		ActiveInMemory: []StratifiedTarget{},
		OnDiskOnly:     []StratifiedTarget{},
	}
	seen := map[string]bool{}
	for _, v := range vulns {
		if v.IsSuppressed {
			continue
		}
		for _, br := range v.BlastRadius {
			if (VEXStatement{Status: br.VEXStatus}).IsSuppressing() {
				continue
			}
			key := v.ID + "|" + br.AppID + "|" + br.PackageName + "|" + br.InstalledVersion
			if seen[key] {
				continue
			}
			seen[key] = true
			onAttackPath := attackPathApps[br.AppID] || br.Exposure == "internet-exposed"
			tgt := StratifiedTarget{
				AppID:            br.AppID,
				AppName:          sanitizeBotText(br.AppName),
				Environment:      br.Environment,
				Team:             br.Team,
				CVEID:            v.ID,
				Severity:         v.Severity,
				IsKEV:            v.IsKEV,
				PackageName:      sanitizeBotText(br.PackageName),
				InstalledVersion: br.InstalledVersion,
				FixedVersion:     br.FixedVersion,
				Exposure:         br.Exposure,
				LoadedInMemory:   br.LoadedInMemory,
				AttackPath:       onAttackPath,
			}
			switch {
			case br.LoadedInMemory && onAttackPath:
				out.Tier1Urgent = append(out.Tier1Urgent, tgt)
			case br.LoadedInMemory:
				out.ActiveInMemory = append(out.ActiveInMemory, tgt)
			default:
				out.OnDiskOnly = append(out.OnDiskOnly, tgt)
			}
		}
	}
	return out, nil
}

// --- SOC Action Button Payloads ---

type socButtonPayload struct {
	AppID          string `json:"app_id,omitempty"`
	PackageName    string `json:"package_name,omitempty"`
	CurrentVersion string `json:"current_version,omitempty"`
	TargetVersion  string `json:"target_version,omitempty"`
	CVEID          string `json:"cve_id,omitempty"`
}

func encodeButtonValue(p socButtonPayload) string {
	raw, _ := json.Marshal(p)
	return string(raw)
}

func makeInteractiveFixButtons(p socButtonPayload, includeVEX bool) map[string]any {
	val := encodeButtonValue(p)
	elems := []map[string]any{
		{
			"type":      "button",
			"action_id": "karon_preview_pr",
			"text":      map[string]string{"type": "plain_text", "text": "Preview Fix PR"},
			"value":     val,
		},
		{
			"type":      "button",
			"action_id": "karon_open_pr",
			"style":     "primary",
			"text":      map[string]string{"type": "plain_text", "text": "Open Fix PR"},
			"value":     val,
		},
	}
	if includeVEX && p.CVEID != "" && p.AppID != "" {
		elems = append(elems, map[string]any{
			"type":      "button",
			"action_id": "karon_draft_vex",
			"text":      map[string]string{"type": "plain_text", "text": "Draft OpenVEX"},
			"value":     val,
		})
	}
	if p.CVEID != "" {
		elems = append(elems, map[string]any{
			"type":      "button",
			"action_id": "karon_draft_incident",
			"style":     "danger",
			"text":      map[string]string{"type": "plain_text", "text": "Draft Incident"},
			"value":     val,
		})
	}
	return map[string]any{
		"type":     "actions",
		"elements": elems,
	}
}

// --- Core SOC Query Executor (Shared by Slack & MS Teams) ---

type socResponseBundle struct {
	SummaryText    string                 `json:"text"`
	ResponseType   string                 `json:"response_type"`
	Blocks         []map[string]any       `json:"blocks"`
	Stratification *StratifiedBlastRadius `json:"stratification,omitempty"`
	IncidentDraft  map[string]any         `json:"incident_draft,omitempty"`
	PRPreview      *RemediationPRResponse `json:"pr_preview,omitempty"`
	VEXDraft       *VEXDraft              `json:"vex_draft,omitempty"`
}

func (s *Server) executeSOCQuery(ctx context.Context, rawText string, acc AccessContext, actor, channelID, sourceIP string) *socResponseBundle {
	intent := parseSOCIntent(rawText)
	s.audit.Record(AuditEvent{
		Action:   "bot.soc.query",
		Actor:    actor,
		Role:     acc.Role,
		SourceIP: sourceIP,
		Target:   string(intent.Kind) + ":" + sanitizeBotText(firstNonEmpty(intent.CVEID, intent.Query, intent.AppID, intent.Team)),
		Status:   "ok",
		Details:  map[string]any{"channel_id": channelID, "intent": string(intent.Kind)},
	})

	switch intent.Kind {
	case intentHelp:
		summary := "Karon SOC Responder Commands: `cve <CVE-ID>`, `blast <pkg>`, `top fixes [team]`, `attack paths [app]`, `fix <app> <pkg> [ver] [--live]`, `draft-vex <app> <cve>`, `draft-incident <CVE>`"
		return &socResponseBundle{
			ResponseType: "ephemeral",
			SummaryText:  summary,
			Blocks: []map[string]any{
				{"type": "header", "text": map[string]string{"type": "plain_text", "text": "Karon Runtime-Truth SOC Responder"}},
				{"type": "section", "text": map[string]string{"type": "mrkdwn", "text": "• `/karon cve CVE-2021-44228` — Stratified 3-bucket Noise-vs-Signal triage\n• `/karon blast <package>` — Live blast radius across loaded vs unloaded apps\n• `/karon top fixes [team]` — Top-3 Fixes Impact Simulator with 1-click Fix PR buttons\n• `/karon attack paths [app]` — Active exposed-to-Tier-1 attack paths\n• `/karon fix <app> <pkg> [ver] [--live]` — Deterministic PR diff preview or live PR\n• `/karon draft-vex <app> <cve>` — Create fail-closed OpenVEX draft (human approval required)\n• `/karon draft-incident <CVE>` — Draft deduplicated Jira/ServiceNow incident"}},
			},
		}

	case intentCVE, intentBlastRadius:
		q := firstNonEmpty(intent.CVEID, intent.Query)
		strat, err := s.computeStratifiedBlastRadius(ctx, q, acc)
		if err != nil {
			return simpleSlackBundle("Error running blast-radius query: " + sanitizeBotText(err.Error()))
		}
		summary := sanitizeBotText(fmt.Sprintf(
			"Karon Runtime Triage for %s — Tier-1 Urgent (CONFIRMED LOADED + Attack Path): %d | Active In-Memory (Internal): %d | On-Disk Only (Unloaded Noise): %d",
			q, len(strat.Tier1Urgent), len(strat.ActiveInMemory), len(strat.OnDiskOnly),
		))

		formatBucket := func(items []StratifiedTarget) string {
			if len(items) == 0 {
				return "_None_"
			}
			var lines []string
			for i, it := range items {
				if i >= 5 {
					lines = append(lines, fmt.Sprintf("_...and %d more_", len(items)-5))
					break
				}
				fix := firstNonEmpty(it.FixedVersion, "latest")
				kev := ""
				if it.IsKEV {
					kev = " [CISA KEV]"
				}
				lines = append(lines, fmt.Sprintf("• *%s* (`%s` · team `%s`) — `%s@%s` -> `%s` (%s%s)",
					it.AppName, it.Environment, firstNonEmpty(it.Team, "unassigned"), it.PackageName, it.InstalledVersion, fix, it.CVEID, kev))
			}
			return sanitizeBotText(strings.Join(lines, "\n"))
		}

		blocks := []map[string]any{
			{"type": "header", "text": map[string]string{"type": "plain_text", "text": sanitizeBotText("Karon Zero-Day Triage: " + q)}},
			{
				"type": "section",
				"fields": []map[string]string{
					{"type": "mrkdwn", "text": fmt.Sprintf("*Tier-1 Urgent (CONFIRMED LOADED + Attack Path)*\n`%d` workload(s)", len(strat.Tier1Urgent))},
					{"type": "mrkdwn", "text": fmt.Sprintf("*Active In-Memory (CONFIRMED LOADED, Internal)*\n`%d` workload(s)", len(strat.ActiveInMemory))},
					{"type": "mrkdwn", "text": fmt.Sprintf("*On-Disk Only / Unloaded Noise*\n`%d` workload(s) (OpenVEX candidates)", len(strat.OnDiskOnly))},
				},
			},
			{"type": "section", "text": map[string]string{"type": "mrkdwn", "text": "*1. Tier-1 Urgent (CONFIRMED LOADED + Attack Path):*\n" + formatBucket(strat.Tier1Urgent)}},
			{"type": "section", "text": map[string]string{"type": "mrkdwn", "text": "*2. Active In-Memory (CONFIRMED LOADED, Internal):*\n" + formatBucket(strat.ActiveInMemory)}},
			{"type": "section", "text": map[string]string{"type": "mrkdwn", "text": "*3. On-Disk Only / Unloaded Noise:*\n" + formatBucket(strat.OnDiskOnly)}},
		}

		// Attach interactive Fix/Triage buttons for the highest-priority target
		var primary *StratifiedTarget
		includeVEX := false
		if len(strat.Tier1Urgent) > 0 {
			primary = &strat.Tier1Urgent[0]
		} else if len(strat.ActiveInMemory) > 0 {
			primary = &strat.ActiveInMemory[0]
		} else if len(strat.OnDiskOnly) > 0 {
			primary = &strat.OnDiskOnly[0]
			includeVEX = true
		}
		if primary != nil {
			blocks = append(blocks, makeInteractiveFixButtons(socButtonPayload{
				AppID:          primary.AppID,
				PackageName:    primary.PackageName,
				CurrentVersion: primary.InstalledVersion,
				TargetVersion:  firstNonEmpty(primary.FixedVersion, "latest"),
				CVEID:          primary.CVEID,
			}, includeVEX))
		}

		return &socResponseBundle{
			ResponseType:   "in_channel",
			SummaryText:    summary,
			Blocks:         blocks,
			Stratification: strat,
		}

	case intentTopFixes:
		scopedAcc := acc
		if intent.Team != "" {
			if !acc.CanAccessTeam(intent.Team) {
				return simpleSlackBundle("Access denied: requested team is outside this channel's RBAC scope.")
			}
			scopedAcc.AllowedTeams = []string{intent.Team}
		}
		sim, err := s.store.SimulateRemediationImpact(ctx, scopedAcc, 3)
		if err != nil {
			return simpleSlackBundle("Error running Top-3 Fixes simulator: " + sanitizeBotText(err.Error()))
		}
		summary := sanitizeBotText(sim.Summary.Headline)
		blocks := []map[string]any{
			{"type": "header", "text": map[string]string{"type": "plain_text", "text": "Karon Top-3 Fixes Blast-Radius Simulator"}},
			{"type": "section", "text": map[string]string{"type": "mrkdwn", "text": summary}},
		}
		for _, fx := range sim.TopFixes {
			line := sanitizeBotText(fmt.Sprintf("*#%d `%s`* -> `%s` (%s)\nEliminates `%d` CVE(s), `%d` KEV(s), `%d` CONFIRMED LOADED, breaks `%d` attack path(s) across `%d` app(s).\n`%s`",
				fx.Rank, fx.PackageName, firstNonEmpty(fx.RecommendedVersion, "latest"), fx.Ecosystem,
				fx.CVEsEliminated, fx.KEVEliminated, fx.ConfirmedLoadedEliminated, fx.AttackPathsBroken, fx.AffectedAppsCount, fx.UpgradeCommand))
			blocks = append(blocks, map[string]any{
				"type": "section",
				"text": map[string]string{"type": "mrkdwn", "text": line},
			})
			if len(fx.AffectedApps) > 0 {
				cveID := ""
				if len(fx.CVEIDs) > 0 {
					cveID = fx.CVEIDs[0]
				}
				curVer := ""
				if len(fx.CurrentVersions) > 0 {
					curVer = fx.CurrentVersions[0]
				}
				blocks = append(blocks, makeInteractiveFixButtons(socButtonPayload{
					AppID:          fx.AffectedApps[0].AppID,
					PackageName:    fx.PackageName,
					CurrentVersion: curVer,
					TargetVersion:  firstNonEmpty(fx.RecommendedVersion, "latest"),
					CVEID:          cveID,
				}, false))
			}
		}
		return &socResponseBundle{ResponseType: "in_channel", SummaryText: summary, Blocks: blocks}

	case intentAttackPaths:
		topo, err := s.store.GetServiceTopology(ctx)
		if err != nil {
			return simpleSlackBundle("Error loading topology: " + sanitizeBotText(err.Error()))
		}
		topo = FilterTopologyForAccess(topo, acc)
		var lines []string
		filter := strings.ToLower(strings.TrimSpace(intent.AppID))
		for _, ap := range topo.AttackPaths {
			if filter != "" && !strings.Contains(strings.ToLower(ap.Summary+" "+ap.EntryAppID), filter) {
				continue
			}
			lines = append(lines, sanitizeBotText(fmt.Sprintf("• [%s] *%s* — %s", ap.Severity, ap.Summary, ap.Reason)))
			if len(lines) >= 8 {
				break
			}
		}
		text := "_No active attack paths matched in this channel's RBAC scope._"
		if len(lines) > 0 {
			text = strings.Join(lines, "\n")
		}
		summary := fmt.Sprintf("Karon Live Attack Paths: %d path(s) in scope", len(lines))
		return &socResponseBundle{
			ResponseType: "in_channel",
			SummaryText:  summary,
			Blocks: []map[string]any{
				{"type": "header", "text": map[string]string{"type": "plain_text", "text": "Karon Live Attack Paths"}},
				{"type": "section", "text": map[string]string{"type": "mrkdwn", "text": text}},
			},
		}

	case intentFix:
		prResp, err := s.executeRemediationPR(ctx, RemediationPRRequest{
			AppID:         intent.AppID,
			PackageName:   intent.PackageName,
			TargetVersion: intent.TargetVersion,
			DryRun:        !intent.Live,
		}, acc, actor, sourceIP)
		if err != nil {
			return simpleSlackBundle("Remediation PR request denied/failed: " + sanitizeBotText(err.Error()))
		}
		if prResp.Mode == "preview" && strings.TrimSpace(prResp.UnifiedDiff) == "" {
			fallbackPath, fallbackContent := s.buildRenovateFallbackPatch(
				ctx, prResp.AppID, prResp.AppName, prResp.Environment,
				prResp.PackageName, prResp.CurrentVersion, prResp.TargetVersion, prResp.CVEID, "",
			)
			if prResp.ManifestPath == "" {
				prResp.ManifestPath = fallbackPath
			}
			prResp.PatchedContent = fallbackContent
			prResp.UnifiedDiff = buildUnifiedDiff(fallbackPath, "", fallbackContent)
		}
		summary := sanitizeBotText(fmt.Sprintf("Remediation PR (%s): %s [%s] — %s", prResp.Mode, prResp.Title, prResp.Branch, prResp.Note))
		header := "Karon Remediation PR (" + prResp.Mode + ")"
		if prResp.Mode == "preview" {
			header = "Karon Remediation PR (Preview)"
		}
		blocks := buildSlackPRBlocks(header, prResp)
		return &socResponseBundle{ResponseType: "in_channel", SummaryText: summary, Blocks: blocks, PRPreview: prResp}

	case intentDraftVEX:
		draft, err := s.draftVEXFromSOC(ctx, intent.AppID, intent.CVEID, acc, actor, sourceIP)
		if err != nil {
			return simpleSlackBundle("OpenVEX draft rejected: " + sanitizeBotText(err.Error()))
		}
		consoleLink := strings.TrimRight(firstNonEmpty(s.socBotCfg.ConsoleBaseURL, "http://localhost:8080"), "/") + "/app"
		summary := sanitizeBotText(fmt.Sprintf("Created fail-closed OpenVEX draft #%d for %s on %s (awaiting human AppSec approval at %s)", draft.ID, draft.CVEID, draft.AppName, consoleLink))
		return &socResponseBundle{
			ResponseType: "in_channel",
			SummaryText:  summary,
			Blocks: []map[string]any{
				{"type": "header", "text": map[string]string{"type": "plain_text", "text": "OpenVEX Draft Created (Pending Human Sign-Off)"}},
				{"type": "section", "text": map[string]string{"type": "mrkdwn", "text": summary}},
			},
			VEXDraft: draft,
		}

	case intentDraftIncident:
		draftPayload, err := s.buildSOCIncidentDraft(ctx, intent.CVEID, "", acc, actor, sourceIP)
		if err != nil {
			return simpleSlackBundle("Incident draft error: " + sanitizeBotText(err.Error()))
		}
		summary := sanitizeBotText(fmt.Sprintf("Drafted deduplicated Jira/ServiceNow incident for %s (label: %s)", intent.CVEID, draftPayload["dedup_label"]))
		return &socResponseBundle{
			ResponseType:  "in_channel",
			SummaryText:   summary,
			IncidentDraft: draftPayload,
			Blocks: []map[string]any{
				{"type": "header", "text": map[string]string{"type": "plain_text", "text": sanitizeBotText("Incident Draft: " + intent.CVEID)}},
				{"type": "section", "text": map[string]string{"type": "mrkdwn", "text": fmt.Sprintf("*Dedup Label:* `%s`\n*Priority:* `%s`\n*Summary:* %s\n_Preview only — no external ticket mutated automatically._",
					draftPayload["dedup_label"], draftPayload["priority"], draftPayload["summary"])}},
			},
		}
	}
	return simpleSlackBundle("Unrecognized command. Run `/karon help`.")
}

func simpleSlackBundle(text string) *socResponseBundle {
	clean := sanitizeBotText(text)
	return &socResponseBundle{
		ResponseType: "ephemeral",
		SummaryText:  clean,
		Blocks: []map[string]any{
			{"type": "section", "text": map[string]string{"type": "mrkdwn", "text": clean}},
		},
	}
}

func (s *Server) draftVEXFromSOC(ctx context.Context, appQuery, cveID string, acc AccessContext, actor, sourceIP string) (*VEXDraft, error) {
	if !acc.CanWriteVEX && !acc.CanAdmin {
		return nil, fmt.Errorf("channel RBAC role (%s) is read-only and cannot draft OpenVEX records", acc.Role)
	}
	resolvedID, detail, err := s.resolveAppForMCP(ctx, appQuery, acc)
	if err != nil {
		return nil, err
	}
	if !acc.CanAccessTeam(detail.App.Team) {
		return nil, fmt.Errorf("application outside channel RBAC team scope")
	}
	draft, err := s.store.CreateVEXDraft(ctx, CreateVEXDraftRequest{
		CVEID:             cveID,
		AppID:             resolvedID,
		ProposedVEXStatus: "not_affected",
		ProposedBy:        "karon-soc-bot:" + actor,
	})
	if err != nil {
		return nil, err
	}
	s.audit.Record(AuditEvent{
		Action:   "bot.vex.draft_created",
		Actor:    actor,
		Role:     acc.Role,
		SourceIP: sourceIP,
		Target:   draft.CVEID + "@" + draft.AppID,
		Status:   "ok",
		Details:  map[string]any{"draft_id": draft.ID, "source": "soc_bot"},
	})
	return draft, nil
}

func (s *Server) buildSOCIncidentDraft(ctx context.Context, cveID, appID string, acc AccessContext, actor, sourceIP string) (map[string]any, error) {
	cve := strings.ToUpper(strings.TrimSpace(cveID))
	if cve == "" {
		return nil, fmt.Errorf("cve_id is required to draft an incident")
	}
	strat, err := s.computeStratifiedBlastRadius(ctx, cve, acc)
	if err != nil {
		return nil, err
	}
	dedupCVE := "karon-cve-" + sanitizeDownloadFilename(cve)
	labels := []string{"karon-remediation", dedupCVE}
	appNames := []string{}
	seenApp := map[string]bool{}
	collect := func(items []StratifiedTarget) {
		for _, it := range items {
			if appID != "" && it.AppID != appID {
				continue
			}
			if !seenApp[it.AppID] {
				seenApp[it.AppID] = true
				appNames = append(appNames, it.AppName)
				labels = append(labels, "karon-app-"+sanitizeDownloadFilename(it.AppID))
			}
		}
	}
	collect(strat.Tier1Urgent)
	collect(strat.ActiveInMemory)
	collect(strat.OnDiskOnly)
	sort.Strings(appNames)

	priority := "High"
	if len(strat.Tier1Urgent) > 0 {
		priority = "Highest"
	}
	projKey := firstNonEmpty(strings.TrimSpace(s.jira.ProjectKey), "SEC")
	summary := sanitizeBotText(fmt.Sprintf("[Karon Zero-Day] %s — %d Tier-1 Urgent, %d Active In-Memory, %d On-Disk Only",
		cve, len(strat.Tier1Urgent), len(strat.ActiveInMemory), len(strat.OnDiskOnly)))
	description := sanitizeBotText(fmt.Sprintf(
		"Karon Runtime-Truth Zero-Day Incident Draft for %s\nAffected Apps: %s\nTier-1 Urgent (CONFIRMED LOADED + Attack Path): %d\nActive In-Memory (CONFIRMED LOADED, Internal): %d\nOn-Disk Only (Unloaded Noise): %d",
		cve, firstNonEmpty(strings.Join(appNames, ", "), "none in scope"), len(strat.Tier1Urgent), len(strat.ActiveInMemory), len(strat.OnDiskOnly),
	))

	draft := map[string]any{
		"mode":        "draft",
		"cve_id":      cve,
		"dedup_label": dedupCVE,
		"priority":    priority,
		"summary":     summary,
		"description": description,
		"jira_payload": map[string]any{
			"fields": map[string]any{
				"project":     map[string]string{"key": projKey},
				"issuetype":   map[string]string{"name": firstNonEmpty(s.jira.IssueType, "Incident")},
				"summary":     summary,
				"description": description,
				"priority":    map[string]string{"name": priority},
				"labels":      labels,
			},
		},
		"servicenow_payload": map[string]any{
			"correlation_id":    dedupCVE,
			"short_description": summary,
			"description":       description,
			"urgency":           "1",
			"impact":            "1",
		},
	}

	s.audit.Record(AuditEvent{
		Action:   "bot.soc.ticket_drafted",
		Actor:    actor,
		Role:     acc.Role,
		SourceIP: sourceIP,
		Target:   cve,
		Status:   "ok",
		Details:  map[string]any{"dedup_label": dedupCVE, "tier1_count": len(strat.Tier1Urgent), "loaded_count": len(strat.ActiveInMemory)},
	})
	return draft, nil
}

// --- Slack & MS Teams Inbound HTTP Handlers ---

func (s *Server) handleSlackEvents(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if err != nil {
		writeError(w, http.StatusBadRequest, "failed to read request body")
		return
	}
	if err := verifySlackSignature(
		s.socBotCfg.SlackSigningSecret,
		r.Header.Get("X-Slack-Request-Timestamp"),
		r.Header.Get("X-Slack-Signature"),
		body,
		time.Now().UTC(),
	); err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}

	var envelope struct {
		Type      string `json:"type"`
		Challenge string `json:"challenge"`
		Event     struct {
			Type     string `json:"type"`
			Channel  string `json:"channel"`
			User     string `json:"user"`
			Text     string `json:"text"`
			TS       string `json:"ts"`
			ThreadTS string `json:"thread_ts"`
		} `json:"event"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		writeError(w, http.StatusBadRequest, "invalid Slack events JSON")
		return
	}
	if envelope.Type == "url_verification" {
		writeJSON(w, http.StatusOK, map[string]string{"challenge": envelope.Challenge})
		return
	}
	if envelope.Type == "event_callback" && envelope.Event.Type == "app_mention" {
		channelID := strings.TrimSpace(envelope.Event.Channel)
		acc, allowed := s.resolveSOCChannelScope(channelID)
		if !allowed {
			writeError(w, http.StatusForbidden, "slack channel is not mapped in KARON_SOC_BOT_CHANNEL_SCOPES (fail-closed)")
			return
		}
		actor := "slack:" + firstNonEmpty(envelope.Event.User, "unknown")
		bundle := s.executeSOCQuery(r.Context(), envelope.Event.Text, acc, actor, channelID, requestSourceIP(r))
		if strings.TrimSpace(s.socBotCfg.SlackBotToken) != "" && channelID != "" && !s.offlineMode {
			endpoint := s.socBotCfg.effectiveSlackAPIBaseURL() + "/chat.postMessage"
			if verr := validateHTTPURL(endpoint); verr != nil {
				log.Printf("[karon-server] slack chat.postMessage skipped (invalid API base URL): %v", verr)
			} else {
				threadTS := firstNonEmpty(strings.TrimSpace(envelope.Event.ThreadTS), strings.TrimSpace(envelope.Event.TS))
				go func() {
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()
					if perr := s.postSlackBotMessage(ctx, channelID, threadTS, bundle); perr != nil {
						log.Printf("[karon-server] slack chat.postMessage warning (channel=%s): %v", channelID, perr)
					}
				}()
			}
		}
		writeJSON(w, http.StatusOK, bundle)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleSlackCommands(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeError(w, http.StatusBadRequest, "failed to read request body")
		return
	}
	if err := verifySlackSignature(
		s.socBotCfg.SlackSigningSecret,
		r.Header.Get("X-Slack-Request-Timestamp"),
		r.Header.Get("X-Slack-Signature"),
		body,
		time.Now().UTC(),
	); err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	vals, err := url.ParseQuery(string(body))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid Slack form payload")
		return
	}
	channelID := strings.TrimSpace(vals.Get("channel_id"))
	acc, allowed := s.resolveSOCChannelScope(channelID)
	if !allowed {
		writeError(w, http.StatusForbidden, "slack channel is not mapped in KARON_SOC_BOT_CHANNEL_SCOPES (fail-closed)")
		return
	}
	actor := "slack:" + firstNonEmpty(vals.Get("user_name"), vals.Get("user_id"), "unknown")
	bundle := s.executeSOCQuery(r.Context(), vals.Get("text"), acc, actor, channelID, requestSourceIP(r))
	writeJSON(w, http.StatusOK, bundle)
}

func (s *Server) handleSlackInteractions(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if err != nil {
		writeError(w, http.StatusBadRequest, "failed to read request body")
		return
	}
	if err := verifySlackSignature(
		s.socBotCfg.SlackSigningSecret,
		r.Header.Get("X-Slack-Request-Timestamp"),
		r.Header.Get("X-Slack-Signature"),
		body,
		time.Now().UTC(),
	); err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}

	rawPayload := body
	if ct := strings.ToLower(r.Header.Get("Content-Type")); strings.Contains(ct, "application/x-www-form-urlencoded") || bytes.HasPrefix(body, []byte("payload=")) {
		vals, perr := url.ParseQuery(string(body))
		if perr != nil || vals.Get("payload") == "" {
			writeError(w, http.StatusBadRequest, "missing Slack interaction payload")
			return
		}
		rawPayload = []byte(vals.Get("payload"))
	}

	var interaction struct {
		Type        string `json:"type"`
		ResponseURL string `json:"response_url"`
		Channel     struct {
			ID string `json:"id"`
		} `json:"channel"`
		User struct {
			ID       string `json:"id"`
			Username string `json:"username"`
		} `json:"user"`
		Actions []struct {
			ActionID string `json:"action_id"`
			Value    string `json:"value"`
		} `json:"actions"`
	}
	if err := json.Unmarshal(rawPayload, &interaction); err != nil || len(interaction.Actions) == 0 {
		writeError(w, http.StatusBadRequest, "invalid Slack interaction payload")
		return
	}

	responseURL := strings.TrimSpace(interaction.ResponseURL)
	hasValidResponseURL := responseURL != "" && validateSlackResponseURL(responseURL) == nil
	if responseURL != "" && !hasValidResponseURL {
		log.Printf("[karon-server] ignoring untrusted Slack response_url")
	}

	respondOK := func(bundle *socResponseBundle) {
		if hasValidResponseURL {
			s.dispatchSlackResponseURL(responseURL, bundle)
		}
		writeJSON(w, http.StatusOK, bundle)
	}
	respondBlocked := func(status int, reason string) {
		cleanReason := sanitizeBotText(strings.TrimSpace(reason))
		if hasValidResponseURL {
			msg := fmt.Sprintf(":no_entry: *Blocked by Karon Guardrail:* %s", cleanReason)
			bundle := &socResponseBundle{
				ResponseType: "ephemeral",
				SummaryText:  sanitizeBotText("Blocked by Karon Guardrail: " + cleanReason),
				Blocks: []map[string]any{
					{"type": "header", "text": map[string]string{"type": "plain_text", "text": "Blocked by Karon Guardrail"}},
					{"type": "section", "text": map[string]string{"type": "mrkdwn", "text": msg}},
				},
			}
			s.dispatchSlackResponseURL(responseURL, bundle)
			writeJSON(w, http.StatusOK, bundle)
			return
		}
		writeError(w, status, reason)
	}

	acc, allowed := s.resolveSOCChannelScope(interaction.Channel.ID)
	if !allowed {
		respondBlocked(http.StatusForbidden, "slack channel is not mapped in KARON_SOC_BOT_CHANNEL_SCOPES (fail-closed)")
		return
	}
	actor := "slack:" + firstNonEmpty(interaction.User.Username, interaction.User.ID, "unknown")
	srcIP := requestSourceIP(r)
	act := interaction.Actions[0]

	var btn socButtonPayload
	_ = json.Unmarshal([]byte(act.Value), &btn)

	switch act.ActionID {
	case "karon_preview_pr":
		prResp, perr := s.executeRemediationPR(r.Context(), RemediationPRRequest{
			AppID:          btn.AppID,
			PackageName:    btn.PackageName,
			CurrentVersion: btn.CurrentVersion,
			TargetVersion:  btn.TargetVersion,
			CVEID:          btn.CVEID,
			DryRun:         true,
		}, acc, actor, srcIP)
		if perr != nil {
			var denied *prBotHTTPDeniedError
			if errors.As(perr, &denied) {
				respondBlocked(denied.status, denied.msg)
				return
			}
			respondBlocked(http.StatusBadRequest, perr.Error())
			return
		}
		s.audit.Record(AuditEvent{
			Action: "bot.soc.action", Actor: actor, Role: acc.Role, SourceIP: srcIP,
			Target: "karon_preview_pr:" + btn.AppID, Status: "ok",
		})
		summary := sanitizeBotText(fmt.Sprintf("Dry-Run Remediation PR Preview for %s (%s -> %s)", prResp.PackageName, prResp.CurrentVersion, prResp.TargetVersion))
		respondOK(&socResponseBundle{
			ResponseType: "ephemeral",
			SummaryText:  summary,
			PRPreview:    prResp,
			Blocks:       buildSlackPRBlocks("Karon Remediation PR Preview (Dry-Run)", prResp),
		})

	case "karon_open_pr":
		if !canExecutePRBot(acc) {
			s.audit.Record(AuditEvent{
				Action: "bot.soc.action", Actor: actor, Role: acc.Role, SourceIP: srcIP,
				Target: "karon_open_pr:" + btn.AppID, Status: "denied",
			})
			respondBlocked(http.StatusForbidden, fmt.Sprintf("channel RBAC role (%s) is read-only and cannot open live remediation PRs", acc.Role))
			return
		}
		prResp, perr := s.executeRemediationPR(r.Context(), RemediationPRRequest{
			AppID:          btn.AppID,
			PackageName:    btn.PackageName,
			CurrentVersion: btn.CurrentVersion,
			TargetVersion:  btn.TargetVersion,
			CVEID:          btn.CVEID,
			DryRun:         false,
		}, acc, actor, srcIP)
		if perr != nil {
			var denied *prBotHTTPDeniedError
			if errors.As(perr, &denied) {
				respondBlocked(denied.status, denied.msg)
				return
			}
			respondBlocked(http.StatusBadGateway, perr.Error())
			return
		}
		s.audit.Record(AuditEvent{
			Action: "bot.soc.action", Actor: actor, Role: acc.Role, SourceIP: srcIP,
			Target: "karon_open_pr:" + btn.AppID, Status: "ok",
			Details: map[string]any{"mode": prResp.Mode, "pr_url": prResp.PRURL},
		})
		if prResp.Mode == "preview" && strings.TrimSpace(prResp.UnifiedDiff) == "" {
			fallbackPath, fallbackContent := s.buildRenovateFallbackPatch(
				r.Context(), prResp.AppID, prResp.AppName, prResp.Environment,
				prResp.PackageName, prResp.CurrentVersion, prResp.TargetVersion, prResp.CVEID, "",
			)
			if prResp.ManifestPath == "" {
				prResp.ManifestPath = fallbackPath
			}
			prResp.PatchedContent = fallbackContent
			prResp.UnifiedDiff = buildUnifiedDiff(fallbackPath, "", fallbackContent)
		}
		header := "Karon Remediation PR (" + prResp.Mode + ")"
		if prResp.Mode == "preview" {
			header = "Karon Remediation PR (Preview — No Git Token)"
		}
		summary := sanitizeBotText(strings.TrimSpace(fmt.Sprintf("Remediation PR (%s): %s %s", prResp.Mode, prResp.Title, prResp.PRURL)))
		respondOK(&socResponseBundle{
			ResponseType: "in_channel",
			SummaryText:  summary,
			PRPreview:    prResp,
			Blocks:       buildSlackPRBlocks(header, prResp),
		})

	case "karon_draft_vex":
		draft, derr := s.draftVEXFromSOC(r.Context(), btn.AppID, btn.CVEID, acc, actor, srcIP)
		if derr != nil {
			if errors.Is(derr, ErrCVELoadedInMemory) {
				respondBlocked(http.StatusConflict, derr.Error())
				return
			}
			respondBlocked(http.StatusForbidden, derr.Error())
			return
		}
		s.audit.Record(AuditEvent{
			Action: "bot.soc.action", Actor: actor, Role: acc.Role, SourceIP: srcIP,
			Target: "karon_draft_vex:" + draft.CVEID + "@" + draft.AppID, Status: "ok",
		})
		consoleLink := strings.TrimRight(firstNonEmpty(s.socBotCfg.ConsoleBaseURL, "http://localhost:8080"), "/") + "/app"
		summary := sanitizeBotText(fmt.Sprintf("Draft OpenVEX #%d created for %s on %s — human AppSec approval required: %s", draft.ID, draft.CVEID, draft.AppName, consoleLink))
		respondOK(&socResponseBundle{
			ResponseType: "in_channel",
			SummaryText:  summary,
			VEXDraft:     draft,
			Blocks: []map[string]any{
				{"type": "header", "text": map[string]string{"type": "plain_text", "text": "OpenVEX Draft Created (Fail-Closed)"}},
				{
					"type": "section",
					"fields": []map[string]string{
						{"type": "mrkdwn", "text": fmt.Sprintf("*Draft ID:*\n`#%d`", draft.ID)},
						{"type": "mrkdwn", "text": fmt.Sprintf("*CVE:*\n`%s`", sanitizeBotText(draft.CVEID))},
						{"type": "mrkdwn", "text": fmt.Sprintf("*Application:*\n%s", sanitizeBotText(firstNonEmpty(draft.AppName, draft.AppID)))},
						{"type": "mrkdwn", "text": fmt.Sprintf("*Proposed Status:*\n`%s` _(pending approval)_", sanitizeBotText(firstNonEmpty(draft.ProposedVEXStatus, "not_affected")))},
					},
				},
				{"type": "section", "text": map[string]string{"type": "mrkdwn", "text": fmt.Sprintf("Human AppSec sign-off is required before alerts are suppressed: <%s|Review in Karon Console>", sanitizeBotText(consoleLink))}},
			},
		})

	case "karon_draft_incident":
		draftPayload, ierr := s.buildSOCIncidentDraft(r.Context(), btn.CVEID, btn.AppID, acc, actor, srcIP)
		if ierr != nil {
			respondBlocked(http.StatusBadRequest, ierr.Error())
			return
		}
		s.audit.Record(AuditEvent{
			Action: "bot.soc.action", Actor: actor, Role: acc.Role, SourceIP: srcIP,
			Target: "karon_draft_incident:" + btn.CVEID, Status: "ok",
		})
		summary := sanitizeBotText(fmt.Sprintf("Drafted deduplicated incident for %s (label: %s)", btn.CVEID, draftPayload["dedup_label"]))
		priorityStr := sanitizeBotText(fmt.Sprintf("%v", draftPayload["priority"]))
		dedupStr := sanitizeBotText(fmt.Sprintf("%v", draftPayload["dedup_label"]))
		incSummary := sanitizeBotText(fmt.Sprintf("%v", draftPayload["summary"]))
		incDesc := sanitizeBotText(fmt.Sprintf("%v", draftPayload["description"]))
		respondOK(&socResponseBundle{
			ResponseType:  "in_channel",
			SummaryText:   summary,
			IncidentDraft: draftPayload,
			Blocks: []map[string]any{
				{"type": "header", "text": map[string]string{"type": "plain_text", "text": truncateStr(sanitizeBotText("Incident Draft Ready: "+btn.CVEID), 150)}},
				{
					"type": "section",
					"fields": []map[string]string{
						{"type": "mrkdwn", "text": fmt.Sprintf("*CVE:*\n`%s`", sanitizeBotText(btn.CVEID))},
						{"type": "mrkdwn", "text": fmt.Sprintf("*Priority:*\n`%s`", priorityStr)},
						{"type": "mrkdwn", "text": fmt.Sprintf("*Dedup Label:*\n`%s`", dedupStr)},
						{"type": "mrkdwn", "text": "*Mode:*\n`draft` _(no external ticket mutated)_"},
					},
				},
				{"type": "section", "text": map[string]string{"type": "mrkdwn", "text": fmt.Sprintf("*Summary:* %s\n%s", incSummary, truncateStr(incDesc, 1500))}},
			},
		})

	default:
		respondBlocked(http.StatusBadRequest, "unsupported Slack action_id: "+act.ActionID)
	}
}

func (s *Server) handleTeamsEvents(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if err != nil {
		writeError(w, http.StatusBadRequest, "failed to read request body")
		return
	}
	if err := verifyTeamsHMAC(s.socBotCfg.TeamsHMACSecret, r.Header.Get("Authorization"), body); err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	var msg struct {
		ChannelID    string `json:"channelId"`
		Conversation struct {
			ID string `json:"id"`
		} `json:"conversation"`
		From struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"from"`
		Text string `json:"text"`
	}
	if err := json.Unmarshal(body, &msg); err != nil {
		writeError(w, http.StatusBadRequest, "invalid MS Teams JSON payload")
		return
	}
	chID := firstNonEmpty(msg.Conversation.ID, msg.ChannelID)
	acc, allowed := s.resolveSOCChannelScope(chID)
	if !allowed {
		writeError(w, http.StatusForbidden, "teams channel/conversation is not mapped in KARON_SOC_BOT_CHANNEL_SCOPES (fail-closed)")
		return
	}
	actor := "teams:" + firstNonEmpty(msg.From.Name, msg.From.ID, "unknown")
	bundle := s.executeSOCQuery(r.Context(), msg.Text, acc, actor, chID, requestSourceIP(r))

	// Render MS Teams Adaptive Card 1.4 response envelope.
	cardBody := []map[string]any{
		{"type": "TextBlock", "size": "Large", "weight": "Bolder", "text": "Karon Runtime-Truth SOC Responder"},
		{"type": "TextBlock", "wrap": true, "text": bundle.SummaryText},
	}
	if bundle.Stratification != nil {
		st := bundle.Stratification
		cardBody = append(cardBody, map[string]any{
			"type": "FactSet",
			"facts": []map[string]string{
				{"title": "Tier-1 Urgent (CONFIRMED LOADED + Attack Path)", "value": fmt.Sprintf("%d workload(s)", len(st.Tier1Urgent))},
				{"title": "Active In-Memory (CONFIRMED LOADED, Internal)", "value": fmt.Sprintf("%d workload(s)", len(st.ActiveInMemory))},
				{"title": "On-Disk Only / Unloaded Noise", "value": fmt.Sprintf("%d workload(s)", len(st.OnDiskOnly))},
			},
		})
	}
	cardContent := map[string]any{
		"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
		"type":    "AdaptiveCard",
		"version": "1.4",
		"body":    cardBody,
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"type":           "message",
		"text":           bundle.SummaryText,
		"stratification": bundle.Stratification,
		"attachments": []map[string]any{
			{
				"contentType": "application/vnd.microsoft.card.adaptive",
				"content":     cardContent,
			},
		},
	})
}

// --- Proactive CONFIRMED LOADED CISA KEV Slack Alert Builder & Admin Test Endpoint ---

// ProactiveKEVAlertResponse wraps a rich Slack Block Kit proactive KEV alert with interactive Fix buttons.
type ProactiveKEVAlertResponse struct {
	GeneratedAt       string         `json:"generated_at"`
	KEVCount          int            `json:"kev_count"`
	ConfirmedLoaded   int            `json:"confirmed_loaded_count"`
	WebhookConfigured bool           `json:"webhook_configured"`
	Sent              bool           `json:"sent"`
	DeliveryNote      string         `json:"delivery_note"`
	SummaryText       string         `json:"summary_text"`
	SlackPayload      map[string]any `json:"slack_payload"`
}

// BuildProactiveKEVSlackAlert constructs a sanitized Slack Block Kit alert for CONFIRMED LOADED CISA KEVs
// complete with interactive Preview Fix PR, Open Fix PR, Draft OpenVEX, and Draft Incident buttons.
func (s *Server) BuildProactiveKEVSlackAlert(ctx context.Context, acc AccessContext) (*ProactiveKEVAlertResponse, error) {
	vulns, err := s.store.ListVulnerabilities(ctx, "KEV", "", "")
	if err != nil {
		return nil, err
	}
	vulns = FilterVulnerabilitiesForAccess(vulns, acc)

	var loadedKEVs []StratifiedTarget
	var fallbackKEVs []StratifiedTarget
	for _, v := range vulns {
		if v.IsSuppressed {
			continue
		}
		for _, br := range v.BlastRadius {
			if (VEXStatement{Status: br.VEXStatus}).IsSuppressing() {
				continue
			}
			tgt := StratifiedTarget{
				AppID:            br.AppID,
				AppName:          sanitizeBotText(br.AppName),
				Environment:      br.Environment,
				Team:             br.Team,
				CVEID:            v.ID,
				Severity:         v.Severity,
				IsKEV:            true,
				PackageName:      sanitizeBotText(br.PackageName),
				InstalledVersion: br.InstalledVersion,
				FixedVersion:     br.FixedVersion,
				Exposure:         br.Exposure,
				LoadedInMemory:   br.LoadedInMemory,
			}
			if br.LoadedInMemory {
				loadedKEVs = append(loadedKEVs, tgt)
			} else {
				fallbackKEVs = append(fallbackKEVs, tgt)
			}
		}
	}

	featured := loadedKEVs
	if len(featured) == 0 {
		featured = fallbackKEVs
	}
	summary := fmt.Sprintf("Karon Proactive CISA KEV Alert: %d CONFIRMED LOADED KEV workload(s) detected (%d total KEV hits)", len(loadedKEVs), len(loadedKEVs)+len(fallbackKEVs))
	blocks := []map[string]any{
		{"type": "header", "text": map[string]string{"type": "plain_text", "text": "Karon Proactive CISA KEV Runtime Alert"}},
		{"type": "section", "text": map[string]string{"type": "mrkdwn", "text": sanitizeBotText(summary)}},
	}

	if len(featured) > 0 {
		var lines []string
		for i, it := range featured {
			if i >= 5 {
				break
			}
			tag := "CONFIRMED LOADED"
			if !it.LoadedInMemory {
				tag = "On-Disk"
			}
			lines = append(lines, sanitizeBotText(fmt.Sprintf("• *%s* [%s] on *%s* (`%s` · team `%s`) — `%s@%s` -> `%s`",
				it.CVEID, tag, it.AppName, it.Environment, firstNonEmpty(it.Team, "unassigned"), it.PackageName, it.InstalledVersion, firstNonEmpty(it.FixedVersion, "latest"))))
		}
		blocks = append(blocks, map[string]any{
			"type": "section",
			"text": map[string]string{"type": "mrkdwn", "text": strings.Join(lines, "\n")},
		})
		top := featured[0]
		blocks = append(blocks, makeInteractiveFixButtons(socButtonPayload{
			AppID:          top.AppID,
			PackageName:    top.PackageName,
			CurrentVersion: top.InstalledVersion,
			TargetVersion:  firstNonEmpty(top.FixedVersion, "latest"),
			CVEID:          top.CVEID,
		}, true))
	} else {
		blocks = append(blocks, makeInteractiveFixButtons(socButtonPayload{
			AppID:          "demo-app::prod",
			PackageName:    "log4j-core",
			CurrentVersion: "2.14.1",
			TargetVersion:  "2.17.1",
			CVEID:          "CVE-2021-44228",
		}, true))
	}

	webhookConfigured := strings.TrimSpace(s.socBotCfg.effectiveSlackWebhook(s.webhookURL)) != "" ||
		strings.TrimSpace(s.socBotCfg.SlackBotToken) != ""

	return &ProactiveKEVAlertResponse{
		GeneratedAt:       time.Now().UTC().Format(time.RFC3339),
		KEVCount:          len(loadedKEVs) + len(fallbackKEVs),
		ConfirmedLoaded:   len(loadedKEVs),
		WebhookConfigured: webhookConfigured,
		SummaryText:       sanitizeBotText(summary),
		SlackPayload: map[string]any{
			"text":   sanitizeBotText(summary),
			"blocks": blocks,
		},
	}, nil
}

func (s *Server) handleSlackTestAlert(w http.ResponseWriter, r *http.Request) {
	acc, ok := s.requireAdminRole(w, r, "POST /api/v1/bots/slack/test-alert")
	if !ok {
		return
	}
	var req struct {
		Send    bool   `json:"send"`
		Channel string `json:"channel,omitempty"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req)
	}

	alert, err := s.BuildProactiveKEVSlackAlert(r.Context(), acc)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	webhookURL := s.socBotCfg.effectiveSlackWebhook(s.webhookURL)
	botToken := strings.TrimSpace(s.socBotCfg.SlackBotToken)
	if req.Send && !s.offlineMode {
		switch {
		case botToken != "" && strings.TrimSpace(req.Channel) != "":
			if derr := s.postSlackChatMessagePayload(r.Context(), strings.TrimSpace(req.Channel), alert.SlackPayload); derr != nil {
				alert.DeliveryNote = "Slack chat.postMessage failed: " + derr.Error()
				writeJSON(w, http.StatusBadGateway, alert)
				return
			}
			alert.Sent = true
			alert.DeliveryNote = "Delivered interactive KEV alert via Slack Bot Token (chat.postMessage)."
		case webhookURL != "":
			if verr := validateHTTPURL(webhookURL); verr != nil {
				alert.DeliveryNote = "Invalid Slack webhook URL: " + verr.Error()
				writeJSON(w, http.StatusBadRequest, alert)
				return
			}
			raw, _ := json.Marshal(alert.SlackPayload)
			hreq, _ := http.NewRequestWithContext(r.Context(), http.MethodPost, webhookURL, bytes.NewReader(raw))
			hreq.Header.Set("Content-Type", "application/json")
			resp, derr := s.socBotCfg.httpClient(10 * time.Second).Do(hreq)
			if derr != nil {
				alert.DeliveryNote = "Slack webhook delivery failed: " + derr.Error()
				writeJSON(w, http.StatusBadGateway, alert)
				return
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			if resp.StatusCode >= 300 {
				alert.DeliveryNote = fmt.Sprintf("Slack webhook returned HTTP %d", resp.StatusCode)
				writeJSON(w, http.StatusBadGateway, alert)
				return
			}
			alert.Sent = true
			alert.DeliveryNote = fmt.Sprintf("Delivered interactive KEV Block Kit alert to Slack webhook (HTTP %d).", resp.StatusCode)
		default:
			alert.DeliveryNote = "Dry-run preview: configure KARON_SLACK_WEBHOOK_URL or KARON_SLACK_BOT_TOKEN to deliver live Slack alerts."
		}
	} else {
		alert.DeliveryNote = "Preview generated (set send=true with KARON_SLACK_WEBHOOK_URL or KARON_SLACK_BOT_TOKEN to deliver live)."
	}

	s.audit.Record(AuditEvent{
		Action:   "bot.soc.action",
		Actor:    s.requestActor(r),
		Role:     acc.Role,
		SourceIP: requestSourceIP(r),
		Target:   "slack.test_alert",
		Status:   "ok",
		Details:  map[string]any{"sent": alert.Sent, "kev_count": alert.KEVCount},
	})
	writeJSON(w, http.StatusOK, alert)
}

func buildSlackPRBlocks(headerText string, prResp *RemediationPRResponse) []map[string]any {
	header := truncateStr(sanitizeBotText(firstNonEmpty(headerText, "Karon Remediation PR")), 150)
	title := sanitizeBotText(firstNonEmpty(prResp.Title, fmt.Sprintf("Upgrade %s to %s", prResp.PackageName, prResp.TargetVersion)))
	appLabel := sanitizeBotText(firstNonEmpty(prResp.AppName, prResp.AppID, "unknown"))
	if prResp.Environment != "" {
		appLabel += " (`" + sanitizeBotText(prResp.Environment) + "`)"
	}
	pkgUpgrade := sanitizeBotText(fmt.Sprintf("`%s@%s` -> `%s`",
		firstNonEmpty(prResp.PackageName, "package"),
		firstNonEmpty(prResp.CurrentVersion, "current"),
		firstNonEmpty(prResp.TargetVersion, "latest"),
	))
	modeBranch := sanitizeBotText(fmt.Sprintf("`%s` · `%s`",
		firstNonEmpty(prResp.Mode, "preview"),
		firstNonEmpty(prResp.Branch, "karon/fix"),
	))
	manifestLabel := "`" + sanitizeBotText(firstNonEmpty(prResp.ManifestPath, "auto")) + "`"

	blocks := []map[string]any{
		{"type": "header", "text": map[string]string{"type": "plain_text", "text": header}},
		{"type": "section", "text": map[string]string{"type": "mrkdwn", "text": "*" + title + "*"}},
		{
			"type": "section",
			"fields": []map[string]string{
				{"type": "mrkdwn", "text": "*Application:*\n" + appLabel},
				{"type": "mrkdwn", "text": "*Package Upgrade:*\n" + pkgUpgrade},
				{"type": "mrkdwn", "text": "*Mode / Branch:*\n" + modeBranch},
				{"type": "mrkdwn", "text": "*Manifest:*\n" + manifestLabel},
			},
		},
	}

	if note := sanitizeBotText(strings.TrimSpace(prResp.Note)); note != "" {
		blocks = append(blocks, map[string]any{
			"type": "section",
			"text": map[string]string{"type": "mrkdwn", "text": note},
		})
	}

	if prURL := strings.TrimSpace(prResp.PRURL); prURL != "" {
		blocks = append(blocks, map[string]any{
			"type": "section",
			"text": map[string]string{"type": "mrkdwn", "text": fmt.Sprintf("*Pull Request:* <%s|Open PR> _(human review & merge required)_", sanitizeBotText(prURL))},
		})
	}

	if diff := strings.TrimSpace(prResp.UnifiedDiff); diff != "" {
		blocks = append(blocks, map[string]any{
			"type": "section",
			"text": map[string]string{"type": "mrkdwn", "text": fmt.Sprintf("*Unified Diff:*\n```%s```", truncateStr(sanitizeBotText(diff), 2000))},
		})
	}

	if verifyCmd := sanitizeBotText(strings.TrimSpace(prResp.VerificationCommand)); verifyCmd != "" {
		blocks = append(blocks, map[string]any{
			"type": "section",
			"text": map[string]string{"type": "mrkdwn", "text": fmt.Sprintf("*Verification Command:*\n```%s```", truncateStr(verifyCmd, 800))},
		})
	}

	return blocks
}

func validateSlackResponseURL(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fmt.Errorf("empty Slack response_url")
	}
	if err := validateHTTPURL(trimmed); err != nil {
		return fmt.Errorf("invalid Slack response_url: %w", err)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("invalid Slack response_url: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("Slack response_url must use https")
	}
	if !strings.EqualFold(u.Hostname(), "hooks.slack.com") {
		return fmt.Errorf("Slack response_url host %q is not hooks.slack.com", u.Hostname())
	}
	if u.User != nil {
		return fmt.Errorf("Slack response_url must not contain credentials")
	}
	if port := u.Port(); port != "" && port != "443" {
		return fmt.Errorf("Slack response_url port %q is not allowed", port)
	}
	return nil
}

func slackResponseURLPayload(bundle *socResponseBundle) map[string]any {
	return map[string]any{
		"response_type":    firstNonEmpty(bundle.ResponseType, "ephemeral"),
		"replace_original": false,
		"text":             bundle.SummaryText,
		"blocks":           bundle.Blocks,
	}
}

func (s *Server) postSlackResponseURL(ctx context.Context, responseURL string, payload map[string]any) error {
	if err := validateSlackResponseURL(responseURL); err != nil {
		return err
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSpace(responseURL), bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.socBotCfg.httpClient(5 * time.Second).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("slack response_url returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func (s *Server) dispatchSlackResponseURL(responseURL string, bundle *socResponseBundle) {
	urlStr := strings.TrimSpace(responseURL)
	if urlStr == "" || bundle == nil || s.offlineMode {
		return
	}
	if err := validateSlackResponseURL(urlStr); err != nil {
		log.Printf("[karon-server] slack response_url rejected: %v", err)
		return
	}
	payload := slackResponseURLPayload(bundle)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := s.postSlackResponseURL(ctx, urlStr, payload); err != nil {
			log.Printf("[karon-server] slack response_url delivery warning: %v", err)
		}
	}()
}

func (s *Server) postSlackBotMessage(ctx context.Context, channel, threadTS string, bundle *socResponseBundle) error {
	payload := map[string]any{
		"channel": channel,
		"text":    bundle.SummaryText,
		"blocks":  bundle.Blocks,
	}
	if threadTS != "" {
		payload["thread_ts"] = threadTS
	}
	return s.postSlackChatMessagePayload(ctx, channel, payload)
}

func (s *Server) postSlackChatMessagePayload(ctx context.Context, channel string, payload map[string]any) error {
	token := strings.TrimSpace(s.socBotCfg.SlackBotToken)
	if token == "" {
		return fmt.Errorf("KARON_SLACK_BOT_TOKEN not configured")
	}
	endpoint := s.socBotCfg.effectiveSlackAPIBaseURL() + "/chat.postMessage"
	if err := validateHTTPURL(endpoint); err != nil {
		return fmt.Errorf("invalid Slack API base URL: %w", err)
	}
	out := make(map[string]any, len(payload)+1)
	for k, v := range payload {
		out[k] = v
	}
	out["channel"] = channel
	raw, err := json.Marshal(out)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	resp, err := s.socBotCfg.httpClient(5 * time.Second).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("slack chat.postMessage HTTP %d", resp.StatusCode)
	}
	var apiResp struct {
		OK    *bool  `json:"ok"`
		Error string `json:"error"`
	}
	if json.Unmarshal(respBody, &apiResp) == nil && apiResp.OK != nil && !*apiResp.OK {
		return fmt.Errorf("slack chat.postMessage error: %s", firstNonEmpty(apiResp.Error, "unknown"))
	}
	return nil
}
