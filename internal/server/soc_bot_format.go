package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// --- SOC Action Button Payloads & Block Kit Formatters ---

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

func buildSOCHelpBundle() *socResponseBundle {
	summary := "Karon SOC Responder Commands: `cve <CVE-ID>`, `blast <pkg>`, `top fixes [team]`, `attack paths [app]`, `fix <app> <pkg> [ver] [--live]`, `draft-vex <app> <cve>`, `draft-incident <CVE>`"
	return &socResponseBundle{
		ResponseType: "ephemeral",
		SummaryText:  summary,
		Blocks: []map[string]any{
			{"type": "header", "text": map[string]string{"type": "plain_text", "text": "Karon Runtime-Truth SOC Responder"}},
			{"type": "section", "text": map[string]string{"type": "mrkdwn", "text": "• `/karon cve CVE-2021-44228` — Stratified 3-bucket Noise-vs-Signal triage\n• `/karon blast <package>` — Live blast radius across loaded vs unloaded apps\n• `/karon top fixes [team]` — Top-3 Fixes Impact Simulator with 1-click Fix PR buttons\n• `/karon attack paths [app]` — Active exposed-to-Tier-1 attack paths\n• `/karon fix <app> <pkg> [ver] [--live]` — Deterministic PR diff preview or live PR\n• `/karon draft-vex <app> <cve>` — Create fail-closed OpenVEX draft (human approval required)\n• `/karon draft-incident <CVE>` — Draft deduplicated Jira/ServiceNow incident"}},
		},
	}
}

func formatStratifiedBucket(items []StratifiedTarget) string {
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

func buildStratifiedSlackBlocks(query string, strat *StratifiedBlastRadius) []map[string]any {
	blocks := []map[string]any{
		{"type": "header", "text": map[string]string{"type": "plain_text", "text": sanitizeBotText("Karon Zero-Day Triage: " + query)}},
		{
			"type": "section",
			"fields": []map[string]string{
				{"type": "mrkdwn", "text": fmt.Sprintf("*Tier-1 Urgent (CONFIRMED LOADED + Attack Path)*\n`%d` workload(s)", len(strat.Tier1Urgent))},
				{"type": "mrkdwn", "text": fmt.Sprintf("*Active In-Memory (CONFIRMED LOADED, Internal)*\n`%d` workload(s)", len(strat.ActiveInMemory))},
				{"type": "mrkdwn", "text": fmt.Sprintf("*On-Disk Only / Unloaded Noise*\n`%d` workload(s) (OpenVEX candidates)", len(strat.OnDiskOnly))},
			},
		},
		{"type": "section", "text": map[string]string{"type": "mrkdwn", "text": "*1. Tier-1 Urgent (CONFIRMED LOADED + Attack Path):*\n" + formatStratifiedBucket(strat.Tier1Urgent)}},
		{"type": "section", "text": map[string]string{"type": "mrkdwn", "text": "*2. Active In-Memory (CONFIRMED LOADED, Internal):*\n" + formatStratifiedBucket(strat.ActiveInMemory)}},
		{"type": "section", "text": map[string]string{"type": "mrkdwn", "text": "*3. On-Disk Only / Unloaded Noise:*\n" + formatStratifiedBucket(strat.OnDiskOnly)}},
	}

	var primary *StratifiedTarget
	includeVEX := false
	switch {
	case len(strat.Tier1Urgent) > 0:
		primary = &strat.Tier1Urgent[0]
	case len(strat.ActiveInMemory) > 0:
		primary = &strat.ActiveInMemory[0]
	case len(strat.OnDiskOnly) > 0:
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
	return blocks
}

func buildTopFixesSlackBlocks(summary string, fixes []RemediationImpactItem) []map[string]any {
	blocks := []map[string]any{
		{"type": "header", "text": map[string]string{"type": "plain_text", "text": "Karon Top-3 Fixes Blast-Radius Simulator"}},
		{"type": "section", "text": map[string]string{"type": "mrkdwn", "text": summary}},
	}
	for _, fx := range fixes {
		line := sanitizeBotText(fmt.Sprintf("*#%d* `%s` -> `%s` (%s)\nEliminates `%d` CVE(s), `%d` KEV(s), `%d` CONFIRMED LOADED, breaks `%d` attack path(s) across `%d` app(s).\n`%s`",
			fx.Rank, fx.PackageName, firstNonEmpty(fx.RecommendedVersion, "latest"), fx.Ecosystem,
			fx.CVEsEliminated, fx.KEVEliminated, fx.ConfirmedLoadedEliminated, fx.AttackPathsBroken, fx.AffectedAppsCount, fx.UpgradeCommand))
		blocks = append(blocks, map[string]any{
			"type": "section",
			"text": map[string]string{"type": "mrkdwn", "text": line},
		})
		if len(fx.AffectedApps) == 0 {
			continue
		}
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
	return blocks
}

func buildSlackGuardrailBlockedBundle(cleanReason string) *socResponseBundle {
	msg := fmt.Sprintf(":no_entry: *Blocked by Karon Guardrail:* %s", cleanReason)
	return &socResponseBundle{
		ResponseType: "ephemeral",
		SummaryText:  sanitizeBotText("Blocked by Karon Guardrail: " + cleanReason),
		Blocks: []map[string]any{
			{"type": "header", "text": map[string]string{"type": "plain_text", "text": "Blocked by Karon Guardrail"}},
			{"type": "section", "text": map[string]string{"type": "mrkdwn", "text": msg}},
		},
	}
}

func buildVEXDraftSlackBlocks(draft *VEXDraft, consoleLink string) []map[string]any {
	return []map[string]any{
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
	}
}

func buildIncidentDraftSlackBlocks(cveID string, draftPayload map[string]any) []map[string]any {
	priorityStr := sanitizeBotText(fmt.Sprintf("%v", draftPayload["priority"]))
	dedupStr := sanitizeBotText(fmt.Sprintf("%v", draftPayload["dedup_label"]))
	incSummary := sanitizeBotText(fmt.Sprintf("%v", draftPayload["summary"]))
	incDesc := sanitizeBotText(fmt.Sprintf("%v", draftPayload["description"]))
	return []map[string]any{
		{"type": "header", "text": map[string]string{"type": "plain_text", "text": truncateStr(sanitizeBotText("Incident Draft Ready: "+cveID), 150)}},
		{
			"type": "section",
			"fields": []map[string]string{
				{"type": "mrkdwn", "text": fmt.Sprintf("*CVE:*\n`%s`", sanitizeBotText(cveID))},
				{"type": "mrkdwn", "text": fmt.Sprintf("*Priority:*\n`%s`", priorityStr)},
				{"type": "mrkdwn", "text": fmt.Sprintf("*Dedup Label:*\n`%s`", dedupStr)},
				{"type": "mrkdwn", "text": "*Mode:*\n`draft` _(no external ticket mutated)_"},
			},
		},
		{"type": "section", "text": map[string]string{"type": "mrkdwn", "text": fmt.Sprintf("*Summary:* %s\n%s", incSummary, truncateStr(incDesc, 1500))}},
	}
}

func buildTeamsAdaptiveCardEnvelope(bundle *socResponseBundle) map[string]any {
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
	return map[string]any{
		"type":           "message",
		"text":           bundle.SummaryText,
		"stratification": bundle.Stratification,
		"attachments": []map[string]any{
			{
				"contentType": "application/vnd.microsoft.card.adaptive",
				"content":     cardContent,
			},
		},
	}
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

// --- Proactive CONFIRMED LOADED CISA KEV Slack Alert Builder ---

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
