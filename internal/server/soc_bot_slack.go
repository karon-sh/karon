package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// --- Slack & MS Teams Inbound HTTP Handlers ---

func (s *Server) readVerifiedSlackBody(w http.ResponseWriter, r *http.Request, maxBytes int64) ([]byte, bool) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBytes))
	if err != nil {
		writeError(w, http.StatusBadRequest, "failed to read request body")
		return nil, false
	}
	if err := verifySlackSignature(
		s.socBotCfg.SlackSigningSecret,
		r.Header.Get("X-Slack-Request-Timestamp"),
		r.Header.Get("X-Slack-Signature"),
		body,
		time.Now().UTC(),
	); err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return nil, false
	}
	return body, true
}

func (s *Server) handleSlackEvents(w http.ResponseWriter, r *http.Request) {
	body, ok := s.readVerifiedSlackBody(w, r, 2<<20)
	if !ok {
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
		threadTS := firstNonEmpty(strings.TrimSpace(envelope.Event.ThreadTS), strings.TrimSpace(envelope.Event.TS))
		s.maybeAsyncPostSlackMentionReply(channelID, threadTS, bundle)
		writeJSON(w, http.StatusOK, bundle)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) maybeAsyncPostSlackMentionReply(channelID, threadTS string, bundle *socResponseBundle) {
	if strings.TrimSpace(s.socBotCfg.SlackBotToken) == "" || channelID == "" || s.offlineMode {
		return
	}
	endpoint := s.socBotCfg.effectiveSlackAPIBaseURL() + "/chat.postMessage"
	if verr := validateHTTPURL(endpoint); verr != nil {
		log.Printf("[karon-server] slack chat.postMessage skipped (invalid API base URL): %v", verr)
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if perr := s.postSlackBotMessage(ctx, channelID, threadTS, bundle); perr != nil {
			log.Printf("[karon-server] slack chat.postMessage warning (channel=%s): %v", channelID, perr)
		}
	}()
}

func (s *Server) handleSlackCommands(w http.ResponseWriter, r *http.Request) {
	body, ok := s.readVerifiedSlackBody(w, r, 1<<20)
	if !ok {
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

type slackInteractionAction struct {
	ActionID string `json:"action_id"`
	Value    string `json:"value"`
}

type slackInteractionPayload struct {
	Type        string `json:"type"`
	ResponseURL string `json:"response_url"`
	Channel     struct {
		ID string `json:"id"`
	} `json:"channel"`
	User struct {
		ID       string `json:"id"`
		Username string `json:"username"`
	} `json:"user"`
	Actions []slackInteractionAction `json:"actions"`
}

type slackInteractionResponder struct {
	server              *Server
	w                   http.ResponseWriter
	responseURL         string
	hasValidResponseURL bool
}

func newSlackInteractionResponder(s *Server, w http.ResponseWriter, rawResponseURL string) *slackInteractionResponder {
	responseURL := strings.TrimSpace(rawResponseURL)
	valid := responseURL != "" && validateSlackResponseURL(responseURL) == nil
	if responseURL != "" && !valid {
		log.Printf("[karon-server] ignoring untrusted Slack response_url")
	}
	return &slackInteractionResponder{
		server:              s,
		w:                   w,
		responseURL:         responseURL,
		hasValidResponseURL: valid,
	}
}

func (resp *slackInteractionResponder) ok(bundle *socResponseBundle) {
	if resp.hasValidResponseURL {
		resp.server.dispatchSlackResponseURL(resp.responseURL, bundle)
	}
	writeJSON(resp.w, http.StatusOK, bundle)
}

func (resp *slackInteractionResponder) blocked(status int, reason string) {
	cleanReason := sanitizeBotText(strings.TrimSpace(reason))
	if resp.hasValidResponseURL {
		bundle := buildSlackGuardrailBlockedBundle(cleanReason)
		resp.server.dispatchSlackResponseURL(resp.responseURL, bundle)
		writeJSON(resp.w, http.StatusOK, bundle)
		return
	}
	writeError(resp.w, status, reason)
}

func parseSlackInteractionPayload(r *http.Request, body []byte) (*slackInteractionPayload, error) {
	rawPayload := body
	if ct := strings.ToLower(r.Header.Get("Content-Type")); strings.Contains(ct, "application/x-www-form-urlencoded") || bytes.HasPrefix(body, []byte("payload=")) {
		vals, perr := url.ParseQuery(string(body))
		if perr != nil || vals.Get("payload") == "" {
			return nil, fmt.Errorf("missing Slack interaction payload")
		}
		rawPayload = []byte(vals.Get("payload"))
	}
	var interaction slackInteractionPayload
	if err := json.Unmarshal(rawPayload, &interaction); err != nil || len(interaction.Actions) == 0 {
		return nil, fmt.Errorf("invalid Slack interaction payload")
	}
	return &interaction, nil
}

func (s *Server) handleSlackInteractions(w http.ResponseWriter, r *http.Request) {
	body, ok := s.readVerifiedSlackBody(w, r, 2<<20)
	if !ok {
		return
	}
	interaction, err := parseSlackInteractionPayload(r, body)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	responder := newSlackInteractionResponder(s, w, interaction.ResponseURL)
	acc, allowed := s.resolveSOCChannelScope(interaction.Channel.ID)
	if !allowed {
		responder.blocked(http.StatusForbidden, "slack channel is not mapped in KARON_SOC_BOT_CHANNEL_SCOPES (fail-closed)")
		return
	}
	actor := "slack:" + firstNonEmpty(interaction.User.Username, interaction.User.ID, "unknown")
	srcIP := requestSourceIP(r)
	act := interaction.Actions[0]

	var btn socButtonPayload
	_ = json.Unmarshal([]byte(act.Value), &btn)

	switch act.ActionID {
	case "karon_preview_pr":
		s.handleSlackPreviewPRAction(r.Context(), responder, btn, acc, actor, srcIP)
	case "karon_open_pr":
		s.handleSlackOpenPRAction(r.Context(), responder, btn, acc, actor, srcIP)
	case "karon_draft_vex":
		s.handleSlackDraftVEXAction(r.Context(), responder, btn, acc, actor, srcIP)
	case "karon_draft_incident":
		s.handleSlackDraftIncidentAction(r.Context(), responder, btn, acc, actor, srcIP)
	default:
		responder.blocked(http.StatusBadRequest, "unsupported Slack action_id: "+act.ActionID)
	}
}

func (s *Server) handleSlackPreviewPRAction(ctx context.Context, responder *slackInteractionResponder, btn socButtonPayload, acc AccessContext, actor, srcIP string) {
	prResp, perr := s.executeRemediationPR(ctx, RemediationPRRequest{
		AppID:          btn.AppID,
		PackageName:    btn.PackageName,
		CurrentVersion: btn.CurrentVersion,
		TargetVersion:  btn.TargetVersion,
		CVEID:          btn.CVEID,
		DryRun:         true,
	}, acc, actor, srcIP)
	if perr != nil {
		respondPRBotError(responder, perr, http.StatusBadRequest)
		return
	}
	s.audit.Record(AuditEvent{
		Action: "bot.soc.action", Actor: actor, Role: acc.Role, SourceIP: srcIP,
		Target: "karon_preview_pr:" + btn.AppID, Status: "ok",
	})
	summary := sanitizeBotText(fmt.Sprintf("Dry-Run Remediation PR Preview for %s (%s -> %s)", prResp.PackageName, prResp.CurrentVersion, prResp.TargetVersion))
	responder.ok(&socResponseBundle{
		ResponseType: "ephemeral",
		SummaryText:  summary,
		PRPreview:    prResp,
		Blocks:       buildSlackPRBlocks("Karon Remediation PR Preview (Dry-Run)", prResp),
	})
}

func (s *Server) handleSlackOpenPRAction(ctx context.Context, responder *slackInteractionResponder, btn socButtonPayload, acc AccessContext, actor, srcIP string) {
	if !canExecutePRBot(acc) {
		s.audit.Record(AuditEvent{
			Action: "bot.soc.action", Actor: actor, Role: acc.Role, SourceIP: srcIP,
			Target: "karon_open_pr:" + btn.AppID, Status: "denied",
		})
		responder.blocked(http.StatusForbidden, fmt.Sprintf("channel RBAC role (%s) is read-only and cannot open live remediation PRs", acc.Role))
		return
	}
	prResp, perr := s.executeRemediationPR(ctx, RemediationPRRequest{
		AppID:          btn.AppID,
		PackageName:    btn.PackageName,
		CurrentVersion: btn.CurrentVersion,
		TargetVersion:  btn.TargetVersion,
		CVEID:          btn.CVEID,
		DryRun:         false,
	}, acc, actor, srcIP)
	if perr != nil {
		respondPRBotError(responder, perr, http.StatusBadGateway)
		return
	}
	s.audit.Record(AuditEvent{
		Action: "bot.soc.action", Actor: actor, Role: acc.Role, SourceIP: srcIP,
		Target: "karon_open_pr:" + btn.AppID, Status: "ok",
		Details: map[string]any{"mode": prResp.Mode, "pr_url": prResp.PRURL},
	})
	s.ensurePreviewDiffPopulated(ctx, prResp)
	header := "Karon Remediation PR (" + prResp.Mode + ")"
	if prResp.Mode == "preview" {
		header = "Karon Remediation PR (Preview — No Git Token)"
	}
	summary := sanitizeBotText(strings.TrimSpace(fmt.Sprintf("Remediation PR (%s): %s %s", prResp.Mode, prResp.Title, prResp.PRURL)))
	responder.ok(&socResponseBundle{
		ResponseType: "in_channel",
		SummaryText:  summary,
		PRPreview:    prResp,
		Blocks:       buildSlackPRBlocks(header, prResp),
	})
}

func respondPRBotError(responder *slackInteractionResponder, err error, fallbackStatus int) {
	var denied *prBotHTTPDeniedError
	if errors.As(err, &denied) {
		responder.blocked(denied.status, denied.msg)
		return
	}
	responder.blocked(fallbackStatus, err.Error())
}

func (s *Server) handleSlackDraftVEXAction(ctx context.Context, responder *slackInteractionResponder, btn socButtonPayload, acc AccessContext, actor, srcIP string) {
	draft, derr := s.draftVEXFromSOC(ctx, btn.AppID, btn.CVEID, acc, actor, srcIP)
	if derr != nil {
		if errors.Is(derr, ErrCVELoadedInMemory) {
			responder.blocked(http.StatusConflict, derr.Error())
			return
		}
		responder.blocked(http.StatusForbidden, derr.Error())
		return
	}
	s.audit.Record(AuditEvent{
		Action: "bot.soc.action", Actor: actor, Role: acc.Role, SourceIP: srcIP,
		Target: "karon_draft_vex:" + draft.CVEID + "@" + draft.AppID, Status: "ok",
	})
	consoleLink := strings.TrimRight(firstNonEmpty(s.socBotCfg.ConsoleBaseURL, "http://localhost:8080"), "/") + "/app"
	summary := sanitizeBotText(fmt.Sprintf("Draft OpenVEX #%d created for %s on %s — human AppSec approval required: %s", draft.ID, draft.CVEID, draft.AppName, consoleLink))
	responder.ok(&socResponseBundle{
		ResponseType: "in_channel",
		SummaryText:  summary,
		VEXDraft:     draft,
		Blocks:       buildVEXDraftSlackBlocks(draft, consoleLink),
	})
}

func (s *Server) handleSlackDraftIncidentAction(ctx context.Context, responder *slackInteractionResponder, btn socButtonPayload, acc AccessContext, actor, srcIP string) {
	draftPayload, ierr := s.buildSOCIncidentDraft(ctx, btn.CVEID, btn.AppID, acc, actor, srcIP)
	if ierr != nil {
		responder.blocked(http.StatusBadRequest, ierr.Error())
		return
	}
	s.audit.Record(AuditEvent{
		Action: "bot.soc.action", Actor: actor, Role: acc.Role, SourceIP: srcIP,
		Target: "karon_draft_incident:" + btn.CVEID, Status: "ok",
	})
	summary := sanitizeBotText(fmt.Sprintf("Drafted deduplicated incident for %s (label: %s)", btn.CVEID, draftPayload["dedup_label"]))
	responder.ok(&socResponseBundle{
		ResponseType:  "in_channel",
		SummaryText:   summary,
		IncidentDraft: draftPayload,
		Blocks:        buildIncidentDraftSlackBlocks(btn.CVEID, draftPayload),
	})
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
	writeJSON(w, http.StatusOK, buildTeamsAdaptiveCardEnvelope(bundle))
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

	if statusCode, failed := s.maybeDeliverSlackTestAlert(r.Context(), req.Send, req.Channel, alert); failed {
		writeJSON(w, statusCode, alert)
		return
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

func (s *Server) maybeDeliverSlackTestAlert(ctx context.Context, send bool, channel string, alert *ProactiveKEVAlertResponse) (int, bool) {
	if !send || s.offlineMode {
		alert.DeliveryNote = "Preview generated (set send=true with KARON_SLACK_WEBHOOK_URL or KARON_SLACK_BOT_TOKEN to deliver live)."
		return http.StatusOK, false
	}
	webhookURL := s.socBotCfg.effectiveSlackWebhook(s.webhookURL)
	botToken := strings.TrimSpace(s.socBotCfg.SlackBotToken)
	switch {
	case botToken != "" && strings.TrimSpace(channel) != "":
		if derr := s.postSlackChatMessagePayload(ctx, strings.TrimSpace(channel), alert.SlackPayload); derr != nil {
			alert.DeliveryNote = "Slack chat.postMessage failed: " + derr.Error()
			return http.StatusBadGateway, true
		}
		alert.Sent = true
		alert.DeliveryNote = "Delivered interactive KEV alert via Slack Bot Token (chat.postMessage)."
		return http.StatusOK, false
	case webhookURL != "":
		return s.deliverSlackWebhookAlert(ctx, webhookURL, alert)
	default:
		alert.DeliveryNote = "Dry-run preview: configure KARON_SLACK_WEBHOOK_URL or KARON_SLACK_BOT_TOKEN to deliver live Slack alerts."
		return http.StatusOK, false
	}
}

func (s *Server) deliverSlackWebhookAlert(ctx context.Context, webhookURL string, alert *ProactiveKEVAlertResponse) (int, bool) {
	if verr := validateHTTPURL(webhookURL); verr != nil {
		alert.DeliveryNote = "Invalid Slack webhook URL: " + verr.Error()
		return http.StatusBadRequest, true
	}
	raw, _ := json.Marshal(alert.SlackPayload)
	hreq, _ := http.NewRequestWithContext(ctx, http.MethodPost, webhookURL, bytes.NewReader(raw))
	hreq.Header.Set("Content-Type", "application/json")
	resp, derr := s.socBotCfg.httpClient(10 * time.Second).Do(hreq)
	if derr != nil {
		alert.DeliveryNote = "Slack webhook delivery failed: " + derr.Error()
		return http.StatusBadGateway, true
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		alert.DeliveryNote = fmt.Sprintf("Slack webhook returned HTTP %d", resp.StatusCode)
		return http.StatusBadGateway, true
	}
	alert.Sent = true
	alert.DeliveryNote = fmt.Sprintf("Delivered interactive KEV Block Kit alert to Slack webhook (HTTP %d).", resp.StatusCode)
	return http.StatusOK, false
}

// --- Outbound Slack Response URL & Web API Delivery ---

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
