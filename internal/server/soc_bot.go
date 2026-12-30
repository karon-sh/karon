package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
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
				if ck := strings.TrimSpace(k); ck != "" {
					out[ck] = v
				}
			}
			return out
		}
	}
	for _, entry := range strings.Split(trimmed, ",") {
		chID, spec, ok := strings.Cut(strings.TrimSpace(entry), "=")
		chID = strings.TrimSpace(chID)
		spec = strings.TrimSpace(spec)
		if !ok || chID == "" || spec == "" {
			continue
		}
		role, teamPart, hasColon := strings.Cut(spec, ":")
		var teams []string
		if hasColon {
			for _, t := range strings.Split(teamPart, "|") {
				if ct := strings.TrimSpace(t); ct != "" {
					teams = append(teams, ct)
				}
			}
		}
		out[chID] = SOCChannelScope{Role: strings.TrimSpace(role), AllowedTeams: teams}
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
	cleaned := stripSOCBotPrefix(rawText)
	if cleaned == "" || strings.EqualFold(cleaned, "help") || strings.EqualFold(cleaned, "?") {
		return socIntent{Kind: intentHelp}
	}

	low := strings.ToLower(cleaned)
	fields := strings.Fields(cleaned)

	if it, ok := parseSOCDraftCommand(cleaned, low, fields); ok {
		return it
	}
	if it, ok := parseSOCFixCommand(cleaned, low); ok {
		return it
	}
	if it, ok := parseSOCPrefixedQuery(cleaned, low); ok {
		return it
	}
	if it, ok := parseSOCCVEIntent(cleaned, low, fields); ok {
		return it
	}

	q := strings.TrimRight(cleaned, "?!")
	return socIntent{Kind: intentBlastRadius, Query: q, PackageName: q}
}

func stripSOCBotPrefix(rawText string) string {
	cleaned := strings.TrimSpace(reSlackMention.ReplaceAllString(rawText, " "))
	for _, prefix := range []string{"@karon", "/karon", "karon"} {
		if strings.EqualFold(cleaned, prefix) {
			return ""
		}
		if hasPrefixWithDelimiter(cleaned, prefix) {
			return strings.TrimSpace(cleaned[len(prefix)+1:])
		}
	}
	return cleaned
}

func hasPrefixWithDelimiter(s, prefix string) bool {
	if len(s) <= len(prefix) || !strings.EqualFold(s[:len(prefix)], prefix) {
		return false
	}
	sep := s[len(prefix)]
	return sep == ' ' || sep == ':' || sep == ','
}

func cutAnyPrefixFold(cleaned, low string, prefixes ...string) (string, bool) {
	for _, p := range prefixes {
		if strings.HasPrefix(low, p) {
			return strings.TrimSpace(cleaned[len(p):]), true
		}
	}
	return "", false
}

func parseSOCDraftCommand(cleaned, low string, fields []string) (socIntent, bool) {
	if _, ok := cutAnyPrefixFold(cleaned, low, "draft-incident", "draft incident"); ok {
		cve := strings.ToUpper(reCVEPattern.FindString(cleaned))
		if cve == "" && len(fields) >= 2 {
			cve = strings.ToUpper(fields[len(fields)-1])
		}
		return socIntent{Kind: intentDraftIncident, CVEID: cve, Query: cve}, true
	}
	if rest, ok := cutAnyPrefixFold(cleaned, low, "draft-vex", "draft vex"); ok {
		cve := strings.ToUpper(reCVEPattern.FindString(rest))
		app := ""
		for _, p := range strings.Fields(rest) {
			if !strings.EqualFold(p, cve) && app == "" {
				app = p
			}
		}
		return socIntent{Kind: intentDraftVEX, AppID: app, CVEID: cve}, true
	}
	return socIntent{}, false
}

func parseSOCFixCommand(cleaned, low string) (socIntent, bool) {
	if !strings.HasPrefix(low, "fix ") {
		return socIntent{}, false
	}
	it := socIntent{Kind: intentFix}
	var pos []string
	for _, p := range strings.Fields(strings.TrimSpace(cleaned[4:])) {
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
	return it, true
}

func parseSOCPrefixedQuery(cleaned, low string) (socIntent, bool) {
	if rest, ok := cutAnyPrefixFold(cleaned, low, "top fixes", "top-fixes"); ok {
		return socIntent{Kind: intentTopFixes, Team: rest}, true
	}
	if rest, ok := cutAnyPrefixFold(cleaned, low, "attack paths", "attack-paths"); ok {
		return socIntent{Kind: intentAttackPaths, AppID: rest}, true
	}
	if rest, ok := cutAnyPrefixFold(cleaned, low, "blast radius", "blast "); ok {
		rest = strings.TrimRight(rest, "?!")
		return socIntent{Kind: intentBlastRadius, Query: rest, PackageName: rest}, true
	}
	return socIntent{}, false
}

func parseSOCCVEIntent(cleaned, low string, fields []string) (socIntent, bool) {
	if cve := reCVEPattern.FindString(cleaned); cve != "" {
		upper := strings.ToUpper(cve)
		return socIntent{Kind: intentCVE, CVEID: upper, Query: upper}, true
	}
	if strings.HasPrefix(low, "cve ") && len(fields) >= 2 {
		c := strings.ToUpper(strings.TrimRight(fields[1], "?!"))
		return socIntent{Kind: intentCVE, CVEID: c, Query: c}, true
	}
	return socIntent{}, false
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
		return buildSOCHelpBundle()
	case intentCVE, intentBlastRadius:
		return s.execSOCBlastRadiusQuery(ctx, intent, acc)
	case intentTopFixes:
		return s.execSOCTopFixesQuery(ctx, intent, acc)
	case intentAttackPaths:
		return s.execSOCAttackPathsQuery(ctx, intent, acc)
	case intentFix:
		return s.execSOCFixQuery(ctx, intent, acc, actor, sourceIP)
	case intentDraftVEX:
		return s.execSOCDraftVEXQuery(ctx, intent, acc, actor, sourceIP)
	case intentDraftIncident:
		return s.execSOCDraftIncidentQuery(ctx, intent, acc, actor, sourceIP)
	default:
		return simpleSlackBundle("Unrecognized command. Run `/karon help`.")
	}
}

func (s *Server) execSOCBlastRadiusQuery(ctx context.Context, intent socIntent, acc AccessContext) *socResponseBundle {
	q := firstNonEmpty(intent.CVEID, intent.Query)
	strat, err := s.computeStratifiedBlastRadius(ctx, q, acc)
	if err != nil {
		return simpleSlackBundle("Error running blast-radius query: " + sanitizeBotText(err.Error()))
	}
	summary := sanitizeBotText(fmt.Sprintf(
		"Karon Runtime Triage for %s — Tier-1 Urgent (CONFIRMED LOADED + Attack Path): %d | Active In-Memory (Internal): %d | On-Disk Only (Unloaded Noise): %d",
		q, len(strat.Tier1Urgent), len(strat.ActiveInMemory), len(strat.OnDiskOnly),
	))
	return &socResponseBundle{
		ResponseType:   "in_channel",
		SummaryText:    summary,
		Blocks:         buildStratifiedSlackBlocks(q, strat),
		Stratification: strat,
	}
}

func (s *Server) execSOCTopFixesQuery(ctx context.Context, intent socIntent, acc AccessContext) *socResponseBundle {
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
	return &socResponseBundle{
		ResponseType: "in_channel",
		SummaryText:  summary,
		Blocks:       buildTopFixesSlackBlocks(summary, sim.TopFixes),
	}
}

func (s *Server) execSOCAttackPathsQuery(ctx context.Context, intent socIntent, acc AccessContext) *socResponseBundle {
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
	return &socResponseBundle{
		ResponseType: "in_channel",
		SummaryText:  fmt.Sprintf("Karon Live Attack Paths: %d path(s) in scope", len(lines)),
		Blocks: []map[string]any{
			{"type": "header", "text": map[string]string{"type": "plain_text", "text": "Karon Live Attack Paths"}},
			{"type": "section", "text": map[string]string{"type": "mrkdwn", "text": text}},
		},
	}
}

func (s *Server) execSOCFixQuery(ctx context.Context, intent socIntent, acc AccessContext, actor, sourceIP string) *socResponseBundle {
	prResp, err := s.executeRemediationPR(ctx, RemediationPRRequest{
		AppID:         intent.AppID,
		PackageName:   intent.PackageName,
		TargetVersion: intent.TargetVersion,
		DryRun:        !intent.Live,
	}, acc, actor, sourceIP)
	if err != nil {
		return simpleSlackBundle("Remediation PR request denied/failed: " + sanitizeBotText(err.Error()))
	}
	s.ensurePreviewDiffPopulated(ctx, prResp)
	summary := sanitizeBotText(fmt.Sprintf("Remediation PR (%s): %s [%s] — %s", prResp.Mode, prResp.Title, prResp.Branch, prResp.Note))
	header := "Karon Remediation PR (" + prResp.Mode + ")"
	if prResp.Mode == "preview" {
		header = "Karon Remediation PR (Preview)"
	}
	return &socResponseBundle{
		ResponseType: "in_channel",
		SummaryText:  summary,
		Blocks:       buildSlackPRBlocks(header, prResp),
		PRPreview:    prResp,
	}
}

func (s *Server) ensurePreviewDiffPopulated(ctx context.Context, prResp *RemediationPRResponse) {
	if prResp.Mode != "preview" || strings.TrimSpace(prResp.UnifiedDiff) != "" {
		return
	}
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

func (s *Server) execSOCDraftVEXQuery(ctx context.Context, intent socIntent, acc AccessContext, actor, sourceIP string) *socResponseBundle {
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
}

func (s *Server) execSOCDraftIncidentQuery(ctx context.Context, intent socIntent, acc AccessContext, actor, sourceIP string) *socResponseBundle {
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
