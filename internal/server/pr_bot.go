package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	defaultPRBotMaxOpenPRs = 3
	defaultPRBotCooldown   = 24 * time.Hour
)

// PRBotConfig configures guardrails for Workflow A (Autonomous Remediation PR Bot).
type PRBotConfig struct {
	AllowedRepos []string      // KARON_PR_BOT_ALLOWED_REPOS (comma-separated "org/repo" or "org/*")
	MaxOpenPRs   int           // KARON_PR_BOT_MAX_OPEN_PRS (default 3)
	Cooldown     time.Duration // KARON_PR_BOT_COOLDOWN (default 24h)
	AutoTrigger  bool          // KARON_PR_BOT_AUTO_TRIGGER (default false)
}

// ParseAllowedRepos splits a comma-separated repo allowlist into normalized lowercase patterns.
func ParseAllowedRepos(raw string) []string {
	var out []string
	seen := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		p := strings.ToLower(strings.Trim(strings.TrimSpace(part), "/"))
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

func isRepoAllowed(repoSlug string, allowed []string) bool {
	slug := strings.ToLower(strings.Trim(strings.TrimSpace(repoSlug), "/"))
	if slug == "" || len(allowed) == 0 {
		return false
	}
	for _, pat := range allowed {
		p := strings.ToLower(strings.Trim(strings.TrimSpace(pat), "/"))
		if p == "" {
			continue
		}
		if p == slug {
			return true
		}
		if strings.HasSuffix(p, "/*") {
			prefix := strings.TrimSuffix(p, "*")
			if strings.HasPrefix(slug, prefix) && len(slug) > len(prefix) {
				return true
			}
		}
	}
	return false
}

// RemediationPRRequest defines the payload for POST /api/v1/remediation/pr.
type RemediationPRRequest struct {
	AppID           string `json:"app_id"`
	PackageName     string `json:"package_name"`
	CurrentVersion  string `json:"current_version,omitempty"`
	TargetVersion   string `json:"target_version,omitempty"`
	CVEID           string `json:"cve_id,omitempty"`
	RepoURL         string `json:"repo_url,omitempty"`
	ManifestPath    string `json:"manifest_path,omitempty"`
	ManifestContent string `json:"manifest_content,omitempty"`
	DryRun          bool   `json:"dry_run"`
	UseLLM          bool   `json:"use_llm,omitempty"`
}

// RemediationPRResponse describes the deterministic patch, unified diff, runtime-truth PR body,
// and optional live GitHub/GitLab PR creation result.
type RemediationPRResponse struct {
	Mode                string `json:"mode"`     // dry_run, live, preview
	Provider            string `json:"provider"` // github, gitlab, generic
	AppID               string `json:"app_id"`
	AppName             string `json:"app_name"`
	Environment         string `json:"environment,omitempty"`
	Team                string `json:"team,omitempty"`
	PackageName         string `json:"package_name"`
	CurrentVersion      string `json:"current_version"`
	TargetVersion       string `json:"target_version"`
	CVEID               string `json:"cve_id,omitempty"`
	RepoURL             string `json:"repo_url,omitempty"`
	RepoSlug            string `json:"repo_slug,omitempty"`
	Branch              string `json:"branch"`
	ManifestPath        string `json:"manifest_path"`
	Patched             bool   `json:"patched"`
	UnifiedDiff         string `json:"unified_diff"`
	PatchedContent      string `json:"patched_content,omitempty"`
	Title               string `json:"title"`
	Body                string `json:"body"`
	VerificationCommand string `json:"verification_command"`
	PRURL               string `json:"pr_url,omitempty"`
	PRNumber            int    `json:"pr_number,omitempty"`
	UpdatedExistingPR   bool   `json:"updated_existing_pr,omitempty"`
	ConfirmedLoaded     bool   `json:"confirmed_loaded"`
	AttackPathsBroken   int    `json:"attack_paths_broken"`
	CVEsEliminated      int    `json:"cves_eliminated"`
	KEVEliminated       int    `json:"kev_eliminated"`
	LLMEnriched         bool   `json:"llm_enriched"`
	HumanMergeRequired  bool   `json:"human_merge_required"`
	Note                string `json:"note,omitempty"`
}

type prBotHTTPDeniedError struct {
	status int
	msg    string
}

func (e *prBotHTTPDeniedError) Error() string { return e.msg }

func (s *Server) handleCreateRemediationPR(w http.ResponseWriter, r *http.Request) {
	var req RemediationPRRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid remediation PR request JSON: "+err.Error())
		return
	}
	acc := s.accessContext(r)
	actor := s.requestActor(r)
	srcIP := requestSourceIP(r)

	resp, err := s.executeRemediationPR(r.Context(), req, acc, actor, srcIP)
	if err != nil {
		var denied *prBotHTTPDeniedError
		if errors.As(err, &denied) {
			writeError(w, denied.status, denied.msg)
			return
		}
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	status := http.StatusOK
	if resp.Mode == "live" && !resp.UpdatedExistingPR {
		status = http.StatusCreated
	}
	writeJSON(w, status, resp)
}

func canExecutePRBot(acc AccessContext) bool {
	role := strings.ToLower(strings.TrimSpace(acc.Role))
	switch role {
	case "security_auditor", "viewer", "anonymous", "":
		return false
	}
	return acc.CanAdmin || acc.CanWriteVEX || role == "operator" || role == "appsec"
}

func (s *Server) executeRemediationPR(ctx context.Context, req RemediationPRRequest, acc AccessContext, actor, sourceIP string) (*RemediationPRResponse, error) {
	req.AppID = strings.TrimSpace(req.AppID)
	req.PackageName = strings.TrimSpace(req.PackageName)
	req.CurrentVersion = strings.TrimSpace(req.CurrentVersion)
	req.TargetVersion = strings.TrimSpace(req.TargetVersion)
	req.CVEID = strings.ToUpper(strings.TrimSpace(req.CVEID))
	req.RepoURL = strings.TrimSpace(req.RepoURL)
	req.ManifestPath = strings.TrimSpace(req.ManifestPath)

	recordDenied := func(target, reason string) {
		s.audit.Record(AuditEvent{
			Action:   "bot.pr.denied",
			Actor:    actor,
			Role:     acc.Role,
			SourceIP: sourceIP,
			Target:   target,
			Status:   "denied",
			Details:  map[string]any{"reason": sanitizeBotText(reason), "dry_run": req.DryRun},
		})
	}

	if !canExecutePRBot(acc) {
		reason := fmt.Sprintf("current RBAC role (%s) is read-only and cannot invoke remediation PR bot", acc.Role)
		recordDenied(firstNonEmpty(req.AppID, req.PackageName), reason)
		return nil, &prBotHTTPDeniedError{status: http.StatusForbidden, msg: reason}
	}

	if req.PackageName == "" && req.CVEID == "" {
		return nil, &prBotHTTPDeniedError{status: http.StatusBadRequest, msg: "package_name or cve_id is required"}
	}

	// Resolve application context & enforce team RBAC scope.
	var detail *AppDetailResponse
	if req.AppID != "" {
		resolvedID, d, err := s.resolveAppForMCP(ctx, req.AppID, acc)
		if err != nil {
			// Check whether the app exists outside the caller's team scope -> 403 Forbidden
			if existing, gerr := s.store.GetAppDetail(ctx, req.AppID); gerr == nil && existing != nil && !acc.CanAccessTeam(existing.App.Team) {
				reason := "team scope prohibits opening remediation PRs for this application"
				recordDenied(req.AppID, reason)
				return nil, &prBotHTTPDeniedError{status: http.StatusForbidden, msg: reason}
			}
			// If app doesn't exist in DB but caller provided manifest_content in dry-run, allow synthetic preview if not team-scoped
			if acc.IsTeamScoped() {
				reason := "application not found within caller RBAC team scope"
				recordDenied(req.AppID, reason)
				return nil, &prBotHTTPDeniedError{status: http.StatusForbidden, msg: reason}
			}
		} else {
			req.AppID = resolvedID
			detail = d
		}
	}

	appName := req.AppID
	appEnv := "prod"
	appTeam := ""
	ecosystem := ""
	confirmedLoaded := false
	if detail != nil {
		appName = detail.App.Name
		appEnv = firstNonEmpty(detail.App.Environment, "prod")
		appTeam = detail.App.Team
		if req.RepoURL == "" {
			for _, p := range detail.Processes {
				if p.GitRepo != "" {
					req.RepoURL = p.GitRepo
					break
				}
			}
		}
		for _, v := range detail.Vulnerabilities {
			if req.CVEID != "" && !strings.EqualFold(v.ID, req.CVEID) {
				continue
			}
			for _, br := range v.BlastRadius {
				if br.AppID != detail.App.ID {
					continue
				}
				if req.PackageName != "" && !strings.EqualFold(br.PackageName, req.PackageName) {
					continue
				}
				if req.PackageName == "" {
					req.PackageName = br.PackageName
				}
				if req.CurrentVersion == "" {
					req.CurrentVersion = br.InstalledVersion
				}
				if req.TargetVersion == "" {
					req.TargetVersion = br.FixedVersion
				}
				if req.CVEID == "" {
					req.CVEID = v.ID
				}
				if ecosystem == "" {
					ecosystem = br.Ecosystem
				}
				if br.LoadedInMemory {
					confirmedLoaded = true
				}
			}
		}
		if !confirmedLoaded && req.PackageName != "" {
			for _, c := range detail.Components {
				if strings.EqualFold(c.Name, req.PackageName) {
					if ecosystem == "" {
						ecosystem = c.Ecosystem
					}
					if req.CurrentVersion == "" {
						req.CurrentVersion = c.Version
					}
					if c.LoadedInMemory {
						confirmedLoaded = true
					}
				}
			}
		}
	}
	if appName == "" {
		appName = "application"
	}
	if req.PackageName == "" {
		req.PackageName = "dependency"
	}
	targetVer := firstNonEmpty(req.TargetVersion, "latest")

	// Gather Top-3 Fixes blast-radius evidence (RBAC-scoped).
	cvesEliminated := 0
	kevEliminated := 0
	attackPathsBroken := 0
	topFixHeadline := ""
	if sim, err := s.store.SimulateRemediationImpact(ctx, acc, 25); err == nil && sim != nil {
		topFixHeadline = sim.Summary.Headline
		for _, fx := range sim.TopFixes {
			if strings.EqualFold(fx.PackageName, req.PackageName) {
				cvesEliminated = fx.CVEsEliminated
				kevEliminated = fx.KEVEliminated
				attackPathsBroken = fx.AttackPathsBroken
				if fx.ConfirmedLoadedEliminated > 0 {
					confirmedLoaded = true
				}
				if ecosystem == "" {
					ecosystem = fx.Ecosystem
				}
				if req.TargetVersion == "" && fx.RecommendedVersion != "" {
					targetVer = fx.RecommendedVersion
					req.TargetVersion = fx.RecommendedVersion
				}
				break
			}
		}
	}
	if cvesEliminated == 0 && req.CVEID != "" {
		cvesEliminated = 1
	}

	manifestPath := req.ManifestPath
	if manifestPath == "" {
		manifestPath = defaultManifestPathForEcosystem(ecosystem)
	}

	// Deterministic branch naming (never pushes to main/master/default branch).
	targetSuffix := req.CVEID
	if targetSuffix == "" {
		targetSuffix = req.PackageName
	}
	branch := fmt.Sprintf("karon/fix-%s-%s", sanitizeSlug(appName), sanitizeSlug(targetSuffix))

	// Parse repo URL.
	provider, owner, repo, parsedRepo := ParseGitRepoURL(req.RepoURL)
	repoSlug := ""
	if parsedRepo {
		repoSlug = owner + "/" + repo
	} else {
		provider = "generic"
	}

	// Deterministic manifest patching (or Renovate fallback when manifest content is absent in dry-run).
	patchedContent := ""
	unifiedDiff := ""
	patched := false
	if req.ManifestContent != "" {
		patchedContent, unifiedDiff, patched = patchManifestDeterministic(manifestPath, req.ManifestContent, req.PackageName, req.CurrentVersion, targetVer)
	}
	if !patched && req.DryRun {
		fallbackPath, fallbackContent := s.buildRenovateFallbackPatch(ctx, req.AppID, appName, appEnv, req.PackageName, req.CurrentVersion, targetVer, req.CVEID, ecosystem)
		if req.ManifestContent == "" {
			manifestPath = fallbackPath
		}
		patchedContent = fallbackContent
		unifiedDiff = buildUnifiedDiff(manifestPath, req.ManifestContent, fallbackContent)
		patched = true
	}

	verifyCmd := buildPRVerificationCommand(appName, appEnv, ecosystem)
	title := sanitizeBotText(fmt.Sprintf("[Karon Fix] Upgrade %s to %s on %s", req.PackageName, targetVer, appName))
	if req.CVEID != "" {
		title = sanitizeBotText(fmt.Sprintf("[Karon Fix] Remediate %s: upgrade %s to %s (%s)", req.CVEID, req.PackageName, targetVer, appName))
	}

	body := buildRemediationPRBody(prBodyParams{
		AppID:               req.AppID,
		AppName:             appName,
		Environment:         appEnv,
		Team:                appTeam,
		PackageName:         req.PackageName,
		CurrentVersion:      req.CurrentVersion,
		TargetVersion:       targetVer,
		CVEID:               req.CVEID,
		ManifestPath:        manifestPath,
		ConfirmedLoaded:     confirmedLoaded,
		CVEsEliminated:      cvesEliminated,
		KEVEliminated:       kevEliminated,
		AttackPathsBroken:   attackPathsBroken,
		TopFixHeadline:      topFixHeadline,
		VerificationCommand: verifyCmd,
		UnifiedDiff:         unifiedDiff,
	})

	// Optional opt-in BYO-LLM migration notes (strictly sanitized, fails gracefully back to deterministic output).
	llmEnriched := false
	if req.UseLLM && s.botLLM != nil && s.botLLM.Enabled() {
		sysPrompt := "You are Karon's guardrailed remediation assistant. Provide 2-4 concise bullet points of upgrade migration notes and breaking-change checks. Never invent CVEs or suggest auto-merging."
		userPrompt := fmt.Sprintf(
			"Application: %s (%s)\nPackage: %s (%s -> %s)\nCVE: %s\nConfirmed Loaded In Memory: %v\nAttack Paths Broken: %d\nUnified Diff:\n%s",
			appName, appEnv, req.PackageName, req.CurrentVersion, targetVer, req.CVEID, confirmedLoaded, attackPathsBroken, truncateStr(unifiedDiff, 2000),
		)
		if notes, lerr := s.botLLM.ChatCompletion(ctx, sysPrompt, userPrompt); lerr == nil && notes != "" {
			body += "\n\n### AI-Assisted Migration Notes (Human Review Required)\n" + notes
			llmEnriched = true
		}
	}
	body = sanitizeBotText(body)

	res := &RemediationPRResponse{
		Mode:                "dry_run",
		Provider:            provider,
		AppID:               req.AppID,
		AppName:             appName,
		Environment:         appEnv,
		Team:                appTeam,
		PackageName:         req.PackageName,
		CurrentVersion:      req.CurrentVersion,
		TargetVersion:       targetVer,
		CVEID:               req.CVEID,
		RepoURL:             sanitizeRepoURL(req.RepoURL),
		RepoSlug:            repoSlug,
		Branch:              branch,
		ManifestPath:        manifestPath,
		Patched:             patched,
		UnifiedDiff:         sanitizeBotText(unifiedDiff),
		PatchedContent:      sanitizeBotText(patchedContent),
		Title:               title,
		Body:                body,
		VerificationCommand: sanitizeBotText(verifyCmd),
		ConfirmedLoaded:     confirmedLoaded,
		AttackPathsBroken:   attackPathsBroken,
		CVEsEliminated:      cvesEliminated,
		KEVEliminated:       kevEliminated,
		LLMEnriched:         llmEnriched,
		HumanMergeRequired:  true,
	}

	if req.DryRun {
		res.Note = "Dry-run preview generated deterministically (zero Git write API calls)."
		s.audit.Record(AuditEvent{
			Action:   "bot.pr.dry_run",
			Actor:    actor,
			Role:     acc.Role,
			SourceIP: sourceIP,
			Target:   firstNonEmpty(req.AppID, appName) + ":" + req.PackageName,
			Status:   "ok",
			Details: map[string]any{
				"branch":           branch,
				"cve_id":           req.CVEID,
				"confirmed_loaded": confirmedLoaded,
				"llm_enriched":     llmEnriched,
			},
		})
		return res, nil
	}

	// --- Live PR Guardrails ---
	if s.offlineMode {
		reason := "live PR creation disabled in strict air-gapped --offline mode"
		recordDenied(repoSlug, reason)
		return nil, &prBotHTTPDeniedError{status: http.StatusForbidden, msg: reason}
	}
	if !parsedRepo || (provider != "github" && provider != "gitlab") {
		reason := "live PR creation requires a valid GitHub or GitLab repo_url"
		recordDenied(sanitizeRepoURL(req.RepoURL), reason)
		return nil, &prBotHTTPDeniedError{status: http.StatusBadRequest, msg: reason}
	}
	if !isRepoAllowed(repoSlug, s.prBotCfg.AllowedRepos) {
		reason := fmt.Sprintf("repository %q is not in KARON_PR_BOT_ALLOWED_REPOS allowlist (fail-closed)", repoSlug)
		recordDenied(repoSlug, reason)
		return nil, &prBotHTTPDeniedError{status: http.StatusForbidden, msg: reason}
	}

	// Idempotency / per-repo open-PR cap / cooldown via bot_actions table.
	maxOpen := s.prBotCfg.MaxOpenPRs
	if maxOpen <= 0 {
		maxOpen = defaultPRBotMaxOpenPRs
	}
	cooldown := s.prBotCfg.Cooldown
	if cooldown <= 0 {
		cooldown = defaultPRBotCooldown
	}
	hasExistingBranchPR, _ := s.store.hasOpenBotPRForBranch(ctx, repoSlug, branch)
	if !hasExistingBranchPR {
		openCount, _ := s.store.countOpenBotPRs(ctx, repoSlug)
		if openCount >= maxOpen {
			reason := fmt.Sprintf("per-repo open PR cap reached (%d/%d open Karon PRs on %s)", openCount, maxOpen, repoSlug)
			recordDenied(repoSlug, reason)
			return nil, &prBotHTTPDeniedError{status: http.StatusTooManyRequests, msg: reason}
		}
		if cooledDown, _ := s.store.hasRecentBotPRCooldown(ctx, repoSlug, req.AppID, req.PackageName, time.Now().UTC().Add(-cooldown)); cooledDown {
			reason := fmt.Sprintf("remediation PR cooldown active for %s on %s (cooldown=%s)", req.PackageName, repoSlug, cooldown.String())
			recordDenied(repoSlug, reason)
			return nil, &prBotHTTPDeniedError{status: http.StatusTooManyRequests, msg: reason}
		}
	}

	switch provider {
	case "github":
		if strings.TrimSpace(s.gitConfig.GitHubToken) == "" {
			res.Mode = "preview"
			res.Note = "KARON_GITHUB_TOKEN is not configured; returning copyable remediation PR preview."
			return res, nil
		}
		if err := s.executeGitHubRemediationPR(ctx, owner, repo, req, res); err != nil {
			return nil, err
		}
	case "gitlab":
		if strings.TrimSpace(s.gitConfig.GitLabToken) == "" {
			res.Mode = "preview"
			res.Note = "KARON_GITLAB_TOKEN is not configured; returning copyable remediation MR preview."
			return res, nil
		}
		if err := s.executeGitLabRemediationPR(ctx, owner, repo, req, res); err != nil {
			return nil, err
		}
	}

	_ = s.store.recordBotPRAction(ctx, botActionRecord{
		ActionType:  "pr_bot",
		Provider:    provider,
		RepoURL:     res.RepoURL,
		RepoSlug:    strings.ToLower(repoSlug),
		AppID:       req.AppID,
		PackageName: req.PackageName,
		CVEID:       req.CVEID,
		Branch:      branch,
		PRURL:       res.PRURL,
		PRNumber:    res.PRNumber,
		Status:      "open",
		Actor:       actor,
	})

	s.audit.Record(AuditEvent{
		Action:   "bot.pr.opened",
		Actor:    actor,
		Role:     acc.Role,
		SourceIP: sourceIP,
		Target:   repoSlug + "#" + fmt.Sprintf("%d", res.PRNumber),
		Status:   "ok",
		Details: map[string]any{
			"app_id":              req.AppID,
			"package_name":        req.PackageName,
			"cve_id":              req.CVEID,
			"branch":              branch,
			"pr_url":              res.PRURL,
			"updated_existing_pr": res.UpdatedExistingPR,
			"confirmed_loaded":    confirmedLoaded,
		},
	})
	return res, nil
}

// --- Live GitHub PR Adapter ---

func (s *Server) executeGitHubRemediationPR(ctx context.Context, owner, repo string, req RemediationPRRequest, res *RemediationPRResponse) error {
	apiBase := strings.TrimRight(firstNonEmpty(s.gitConfig.GitHubAPIURL, "https://api.github.com"), "/")
	if err := validateHTTPURL(apiBase); err != nil {
		return fmt.Errorf("invalid GitHub API URL: %w", err)
	}
	token := strings.TrimSpace(s.gitConfig.GitHubToken)
	client := s.gitConfig.httpClient(15 * time.Second)

	ghReq := func(method, endpoint string, body any) ([]byte, int, error) {
		var rdr io.Reader
		if body != nil {
			raw, _ := json.Marshal(body)
			rdr = bytes.NewReader(raw)
		}
		hreq, err := http.NewRequestWithContext(ctx, method, endpoint, rdr)
		if err != nil {
			return nil, 0, err
		}
		hreq.Header.Set("Authorization", "Bearer "+token)
		hreq.Header.Set("Accept", "application/vnd.github+json")
		if body != nil {
			hreq.Header.Set("Content-Type", "application/json")
		}
		resp, err := client.Do(hreq)
		if err != nil {
			return nil, 0, err
		}
		rawBody, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		resp.Body.Close()
		return rawBody, resp.StatusCode, nil
	}

	repoBase := fmt.Sprintf("%s/repos/%s/%s", apiBase, url.PathEscape(owner), url.PathEscape(repo))

	// 1. Fetch default branch.
	defaultBranch := "main"
	if raw, code, err := ghReq(http.MethodGet, repoBase, nil); err == nil && code == http.StatusOK {
		var meta struct {
			DefaultBranch string `json:"default_branch"`
		}
		if json.Unmarshal(raw, &meta) == nil && meta.DefaultBranch != "" {
			defaultBranch = meta.DefaultBranch
		}
	}

	// 2. Fetch default branch ref SHA.
	refRaw, code, err := ghReq(http.MethodGet, repoBase+"/git/ref/heads/"+url.PathEscape(defaultBranch), nil)
	if err != nil {
		return fmt.Errorf("github fetch default branch ref: %w", err)
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("github fetch ref returned HTTP %d: %s", code, truncateStr(string(refRaw), 200))
	}
	var refResp struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	if err := json.Unmarshal(refRaw, &refResp); err != nil || refResp.Object.SHA == "" {
		return fmt.Errorf("github ref response missing commit sha")
	}

	// 3. Create branch karon/fix-* (422 means branch already exists -> proceed idempotently).
	_, code, err = ghReq(http.MethodPost, repoBase+"/git/refs", map[string]string{
		"ref": "refs/heads/" + res.Branch,
		"sha": refResp.Object.SHA,
	})
	if err != nil {
		return fmt.Errorf("github create branch: %w", err)
	}
	if code != http.StatusCreated && code != http.StatusOK && code != http.StatusUnprocessableEntity {
		return fmt.Errorf("github create branch returned HTTP %d", code)
	}

	// 4. Fetch existing manifest from branch (if needed), patch deterministically, and commit.
	targetPath := res.ManifestPath
	existingSHA := ""
	fileContent := req.ManifestContent
	if raw, fcode, ferr := ghReq(http.MethodGet, fmt.Sprintf("%s/contents/%s?ref=%s", repoBase, escapeRepoFilePath(targetPath), url.QueryEscape(res.Branch)), nil); ferr == nil && fcode == http.StatusOK {
		var cf struct {
			SHA      string `json:"sha"`
			Content  string `json:"content"`
			Encoding string `json:"encoding"`
		}
		if json.Unmarshal(raw, &cf) == nil {
			existingSHA = cf.SHA
			if fileContent == "" && cf.Content != "" {
				if dec, derr := base64.StdEncoding.DecodeString(strings.ReplaceAll(cf.Content, "\n", "")); derr == nil {
					fileContent = string(dec)
				}
			}
		}
	}

	var commitContent string
	if fileContent != "" {
		patchedStr, diffStr, changed := patchManifestDeterministic(targetPath, fileContent, res.PackageName, res.CurrentVersion, res.TargetVersion)
		if changed {
			commitContent = patchedStr
			res.Patched = true
			res.PatchedContent = sanitizeBotText(patchedStr)
			res.UnifiedDiff = sanitizeBotText(diffStr)
		}
	}
	if commitContent == "" {
		fbPath, fbContent := s.buildRenovateFallbackPatch(ctx, res.AppID, res.AppName, res.Environment, res.PackageName, res.CurrentVersion, res.TargetVersion, res.CVEID, "")
		targetPath = fbPath
		commitContent = fbContent
		res.ManifestPath = fbPath
		res.Patched = true
		res.PatchedContent = sanitizeBotText(fbContent)
		res.UnifiedDiff = sanitizeBotText(buildUnifiedDiff(fbPath, "", fbContent))
		// Check SHA if renovate.json already exists on branch.
		if raw, fcode, ferr := ghReq(http.MethodGet, fmt.Sprintf("%s/contents/%s?ref=%s", repoBase, escapeRepoFilePath(targetPath), url.QueryEscape(res.Branch)), nil); ferr == nil && fcode == http.StatusOK {
			var cf struct {
				SHA string `json:"sha"`
			}
			if json.Unmarshal(raw, &cf) == nil {
				existingSHA = cf.SHA
			}
		}
	}

	putPayload := map[string]any{
		"message": fmt.Sprintf("fix(security): upgrade %s to %s (%s)", res.PackageName, res.TargetVersion, firstNonEmpty(res.CVEID, "karon")),
		"content": base64.StdEncoding.EncodeToString([]byte(commitContent)),
		"branch":  res.Branch,
	}
	if existingSHA != "" {
		putPayload["sha"] = existingSHA
	}
	putRaw, code, err := ghReq(http.MethodPut, fmt.Sprintf("%s/contents/%s", repoBase, escapeRepoFilePath(targetPath)), putPayload)
	if err != nil {
		return fmt.Errorf("github commit manifest: %w", err)
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("github commit manifest returned HTTP %d: %s", code, truncateStr(string(putRaw), 200))
	}

	// 5. Idempotently update existing open PR on this branch, or open a new PR (never auto-merge).
	listURL := fmt.Sprintf("%s/pulls?state=open&head=%s", repoBase, url.QueryEscape(owner+":"+res.Branch))
	if listRaw, lcode, lerr := ghReq(http.MethodGet, listURL, nil); lerr == nil && lcode == http.StatusOK {
		var existingPRs []struct {
			Number  int    `json:"number"`
			HTMLURL string `json:"html_url"`
		}
		if json.Unmarshal(listRaw, &existingPRs) == nil && len(existingPRs) > 0 {
			prNum := existingPRs[0].Number
			updRaw, ucode, uerr := ghReq(http.MethodPatch, fmt.Sprintf("%s/pulls/%d", repoBase, prNum), map[string]string{
				"title": res.Title,
				"body":  res.Body,
			})
			if uerr != nil {
				return fmt.Errorf("github update existing PR: %w", uerr)
			}
			if ucode < 200 || ucode >= 300 {
				return fmt.Errorf("github update PR returned HTTP %d: %s", ucode, truncateStr(string(updRaw), 200))
			}
			res.Mode = "live"
			res.PRNumber = prNum
			res.PRURL = existingPRs[0].HTMLURL
			res.UpdatedExistingPR = true
			res.Note = fmt.Sprintf("Updated existing GitHub PR #%d on %s/%s (idempotent; human merge required).", prNum, owner, repo)
			return nil
		}
	}

	createRaw, code, err := ghReq(http.MethodPost, repoBase+"/pulls", map[string]any{
		"title": res.Title,
		"body":  res.Body,
		"head":  res.Branch,
		"base":  defaultBranch,
		"draft": false,
	})
	if err != nil {
		return fmt.Errorf("github create PR: %w", err)
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("github create PR returned HTTP %d: %s", code, truncateStr(string(createRaw), 200))
	}
	var ghPR struct {
		HTMLURL string `json:"html_url"`
		Number  int    `json:"number"`
	}
	if err := json.Unmarshal(createRaw, &ghPR); err != nil {
		return fmt.Errorf("decode github PR response: %w", err)
	}
	res.Mode = "live"
	res.PRURL = ghPR.HTMLURL
	res.PRNumber = ghPR.Number
	res.Note = fmt.Sprintf("Opened GitHub PR #%d on %s/%s (human review & merge required).", ghPR.Number, owner, repo)
	return nil
}

// --- Live GitLab Merge Request Adapter ---

func (s *Server) executeGitLabRemediationPR(ctx context.Context, owner, repo string, req RemediationPRRequest, res *RemediationPRResponse) error {
	apiBase := strings.TrimRight(firstNonEmpty(s.gitConfig.GitLabAPIURL, "https://gitlab.com"), "/")
	if err := validateHTTPURL(apiBase); err != nil {
		return fmt.Errorf("invalid GitLab API URL: %w", err)
	}
	token := strings.TrimSpace(s.gitConfig.GitLabToken)
	client := s.gitConfig.httpClient(15 * time.Second)

	glReq := func(method, endpoint string, body any) ([]byte, int, error) {
		var rdr io.Reader
		if body != nil {
			raw, _ := json.Marshal(body)
			rdr = bytes.NewReader(raw)
		}
		hreq, err := http.NewRequestWithContext(ctx, method, endpoint, rdr)
		if err != nil {
			return nil, 0, err
		}
		hreq.Header.Set("PRIVATE-TOKEN", token)
		if body != nil {
			hreq.Header.Set("Content-Type", "application/json")
		}
		resp, err := client.Do(hreq)
		if err != nil {
			return nil, 0, err
		}
		rawBody, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		resp.Body.Close()
		return rawBody, resp.StatusCode, nil
	}

	projPath := url.PathEscape(owner + "/" + repo)
	projBase := fmt.Sprintf("%s/api/v4/projects/%s", apiBase, projPath)

	// 1. Default branch.
	defaultBranch := "main"
	if raw, code, err := glReq(http.MethodGet, projBase, nil); err == nil && code == http.StatusOK {
		var meta struct {
			DefaultBranch string `json:"default_branch"`
		}
		if json.Unmarshal(raw, &meta) == nil && meta.DefaultBranch != "" {
			defaultBranch = meta.DefaultBranch
		}
	}

	// 2. Create branch (idempotent if branch already exists).
	brURL := fmt.Sprintf("%s/repository/branches?branch=%s&ref=%s", projBase, url.QueryEscape(res.Branch), url.QueryEscape(defaultBranch))
	brRaw, code, err := glReq(http.MethodPost, brURL, nil)
	if err != nil {
		return fmt.Errorf("gitlab create branch: %w", err)
	}
	if code != http.StatusCreated && code != http.StatusOK && !(code == http.StatusBadRequest && strings.Contains(strings.ToLower(string(brRaw)), "already exists")) {
		return fmt.Errorf("gitlab create branch returned HTTP %d: %s", code, truncateStr(string(brRaw), 200))
	}

	// 3. Fetch file if needed, patch deterministically, commit.
	targetPath := res.ManifestPath
	fileContent := req.ManifestContent
	fileExists := false
	if raw, fcode, ferr := glReq(http.MethodGet, fmt.Sprintf("%s/repository/files/%s?ref=%s", projBase, url.PathEscape(targetPath), url.QueryEscape(res.Branch)), nil); ferr == nil && fcode == http.StatusOK {
		fileExists = true
		var gf struct {
			Content string `json:"content"`
		}
		if json.Unmarshal(raw, &gf) == nil && fileContent == "" && gf.Content != "" {
			if dec, derr := base64.StdEncoding.DecodeString(strings.ReplaceAll(gf.Content, "\n", "")); derr == nil {
				fileContent = string(dec)
			}
		}
	}

	var commitContent string
	if fileContent != "" {
		patchedStr, diffStr, changed := patchManifestDeterministic(targetPath, fileContent, res.PackageName, res.CurrentVersion, res.TargetVersion)
		if changed {
			commitContent = patchedStr
			res.Patched = true
			res.PatchedContent = sanitizeBotText(patchedStr)
			res.UnifiedDiff = sanitizeBotText(diffStr)
		}
	}
	if commitContent == "" {
		fbPath, fbContent := s.buildRenovateFallbackPatch(ctx, res.AppID, res.AppName, res.Environment, res.PackageName, res.CurrentVersion, res.TargetVersion, res.CVEID, "")
		targetPath = fbPath
		commitContent = fbContent
		res.ManifestPath = fbPath
		res.Patched = true
		res.PatchedContent = sanitizeBotText(fbContent)
		res.UnifiedDiff = sanitizeBotText(buildUnifiedDiff(fbPath, "", fbContent))
		if _, fcode, ferr := glReq(http.MethodGet, fmt.Sprintf("%s/repository/files/%s?ref=%s", projBase, url.PathEscape(targetPath), url.QueryEscape(res.Branch)), nil); ferr == nil && fcode == http.StatusOK {
			fileExists = true
		} else {
			fileExists = false
		}
	}

	action := "create"
	if fileExists {
		action = "update"
	}
	commitRaw, code, err := glReq(http.MethodPost, projBase+"/repository/commits", map[string]any{
		"branch":         res.Branch,
		"commit_message": fmt.Sprintf("fix(security): upgrade %s to %s (%s)", res.PackageName, res.TargetVersion, firstNonEmpty(res.CVEID, "karon")),
		"actions": []map[string]string{
			{
				"action":    action,
				"file_path": targetPath,
				"content":   commitContent,
			},
		},
	})
	if err != nil {
		return fmt.Errorf("gitlab commit manifest: %w", err)
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("gitlab commit manifest returned HTTP %d: %s", code, truncateStr(string(commitRaw), 200))
	}

	// 4. Idempotently update existing open MR or create a new MR (never auto-merge).
	listURL := fmt.Sprintf("%s/merge_requests?state=opened&source_branch=%s", projBase, url.QueryEscape(res.Branch))
	if listRaw, lcode, lerr := glReq(http.MethodGet, listURL, nil); lerr == nil && lcode == http.StatusOK {
		var existingMRs []struct {
			IID    int    `json:"iid"`
			WebURL string `json:"web_url"`
		}
		if json.Unmarshal(listRaw, &existingMRs) == nil && len(existingMRs) > 0 {
			mrIID := existingMRs[0].IID
			updRaw, ucode, uerr := glReq(http.MethodPut, fmt.Sprintf("%s/merge_requests/%d", projBase, mrIID), map[string]string{
				"title":       res.Title,
				"description": res.Body,
			})
			if uerr != nil {
				return fmt.Errorf("gitlab update existing MR: %w", uerr)
			}
			if ucode < 200 || ucode >= 300 {
				return fmt.Errorf("gitlab update MR returned HTTP %d: %s", ucode, truncateStr(string(updRaw), 200))
			}
			res.Mode = "live"
			res.PRNumber = mrIID
			res.PRURL = existingMRs[0].WebURL
			res.UpdatedExistingPR = true
			res.Note = fmt.Sprintf("Updated existing GitLab MR !%d on %s/%s (idempotent; human merge required).", mrIID, owner, repo)
			return nil
		}
	}

	createRaw, code, err := glReq(http.MethodPost, projBase+"/merge_requests", map[string]any{
		"source_branch": res.Branch,
		"target_branch": defaultBranch,
		"title":         res.Title,
		"description":   res.Body,
	})
	if err != nil {
		return fmt.Errorf("gitlab create MR: %w", err)
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("gitlab create MR returned HTTP %d: %s", code, truncateStr(string(createRaw), 200))
	}
	var glMR struct {
		WebURL string `json:"web_url"`
		IID    int    `json:"iid"`
	}
	if err := json.Unmarshal(createRaw, &glMR); err != nil {
		return fmt.Errorf("decode gitlab MR response: %w", err)
	}
	res.Mode = "live"
	res.PRURL = glMR.WebURL
	res.PRNumber = glMR.IID
	res.Note = fmt.Sprintf("Opened GitLab MR !%d on %s/%s (human review & merge required).", glMR.IID, owner, repo)
	return nil
}

func escapeRepoFilePath(p string) string {
	parts := strings.Split(strings.Trim(strings.TrimSpace(p), "/"), "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	return strings.Join(parts, "/")
}

// --- Deterministic Manifest Patch Engine (Zero LLM Required) ---

func defaultManifestPathForEcosystem(eco string) string {
	switch strings.ToLower(strings.TrimSpace(eco)) {
	case "go", "golang":
		return "go.mod"
	case "npm", "javascript", "node":
		return "package.json"
	case "maven", "java":
		return "pom.xml"
	case "pypi", "python":
		return "requirements.txt"
	case "docker", "oci", "container":
		return "Dockerfile"
	default:
		return "renovate.json"
	}
}

func patchManifestDeterministic(manifestPath, content, pkgName, currentVer, targetVer string) (string, string, bool) {
	if strings.TrimSpace(content) == "" || strings.TrimSpace(pkgName) == "" || strings.TrimSpace(targetVer) == "" {
		return content, "", false
	}
	base := strings.ToLower(filepath.Base(strings.TrimSpace(manifestPath)))
	var patched string
	var changed bool

	switch {
	case base == "go.mod":
		patched, changed = patchGoMod(content, pkgName, targetVer)
	case base == "package.json":
		patched, changed = patchPackageJSON(content, pkgName, targetVer)
	case base == "pom.xml":
		patched, changed = patchPomXML(content, pkgName, targetVer)
	case base == "requirements.txt" || strings.HasSuffix(base, "-requirements.txt") || strings.HasPrefix(base, "requirements"):
		patched, changed = patchRequirementsTxt(content, pkgName, targetVer)
	case base == "pyproject.toml":
		patched, changed = patchPyprojectTOML(content, pkgName, targetVer)
	case base == "dockerfile" || strings.HasPrefix(base, "dockerfile.") || strings.HasSuffix(base, ".dockerfile"):
		patched, changed = patchDockerfile(content, pkgName, currentVer, targetVer)
	default:
		// Best-effort auto-detect by content
		if strings.Contains(content, "<project") && strings.Contains(content, "<artifactId>") {
			patched, changed = patchPomXML(content, pkgName, targetVer)
		} else if strings.HasPrefix(strings.TrimSpace(content), "{") && strings.Contains(content, `"dependencies"`) {
			patched, changed = patchPackageJSON(content, pkgName, targetVer)
		} else if strings.Contains(content, "module ") && strings.Contains(content, "require") {
			patched, changed = patchGoMod(content, pkgName, targetVer)
		} else if strings.Contains(strings.ToUpper(content), "FROM ") {
			patched, changed = patchDockerfile(content, pkgName, currentVer, targetVer)
		}
	}

	if !changed || patched == content {
		return content, "", false
	}
	return patched, buildUnifiedDiff(manifestPath, content, patched), true
}

func patchGoMod(content, pkgName, targetVer string) (string, bool) {
	tv := targetVer
	if !strings.HasPrefix(tv, "v") {
		tv = "v" + tv
	}
	re := regexp.MustCompile(`(?m)^(\s*(?:require\s+)?` + regexp.QuoteMeta(pkgName) + `\s+)v?[^\s/]+(.*)$`)
	if !re.MatchString(content) {
		return content, false
	}
	out := re.ReplaceAllString(content, "${1}"+tv+"${2}")
	return out, out != content
}

func patchPackageJSON(content, pkgName, targetVer string) (string, bool) {
	re := regexp.MustCompile(`("` + regexp.QuoteMeta(pkgName) + `"\s*:\s*")([^"]+)(")`)
	if !re.MatchString(content) {
		return content, false
	}
	out := re.ReplaceAllStringFunc(content, func(m string) string {
		sub := re.FindStringSubmatch(m)
		if len(sub) != 4 {
			return m
		}
		prefix := ""
		if strings.HasPrefix(sub[2], "^") {
			prefix = "^"
		} else if strings.HasPrefix(sub[2], "~") {
			prefix = "~"
		}
		cleanTV := strings.TrimLeft(targetVer, "^~")
		return sub[1] + prefix + cleanTV + sub[3]
	})
	return out, out != content
}

func patchPomXML(content, pkgName, targetVer string) (string, bool) {
	artifact := pkgName
	if idx := strings.LastIndex(pkgName, ":"); idx >= 0 {
		artifact = pkgName[idx+1:]
	} else if idx := strings.LastIndex(pkgName, "/"); idx >= 0 {
		artifact = pkgName[idx+1:]
	}
	re := regexp.MustCompile(`(?s)(<artifactId>\s*` + regexp.QuoteMeta(artifact) + `\s*</artifactId>.*?<version>)([^<]+)(</version>)`)
	if !re.MatchString(content) {
		return content, false
	}
	changed := false
	out := re.ReplaceAllStringFunc(content, func(m string) string {
		sub := re.FindStringSubmatch(m)
		if len(sub) != 4 {
			return m
		}
		// Ensure we stay inside a single <dependency> block (do not cross </dependency>)
		if strings.Contains(sub[1], "</dependency>") {
			return m
		}
		if strings.TrimSpace(sub[2]) == targetVer {
			return m
		}
		changed = true
		return sub[1] + targetVer + sub[3]
	})
	return out, changed && out != content
}

func patchRequirementsTxt(content, pkgName, targetVer string) (string, bool) {
	re := regexp.MustCompile(`(?im)^(\s*` + regexp.QuoteMeta(pkgName) + `(?:\[[^\]]+\])?\s*)(==|>=|~=|<=)([^\s;#]+)`)
	if !re.MatchString(content) {
		return content, false
	}
	out := re.ReplaceAllString(content, "${1}${2}"+targetVer)
	return out, out != content
}

func patchPyprojectTOML(content, pkgName, targetVer string) (string, bool) {
	// PEP 621 dependencies list: "requests>=2.28.0" or "requests==2.28.0"
	reList := regexp.MustCompile(`(?i)([\"\']` + regexp.QuoteMeta(pkgName) + `(?:\[[^\]]+\])?\s*)(==|>=|~=|<=)([^\"\';,]+)`)
	if reList.MatchString(content) {
		out := reList.ReplaceAllString(content, "${1}${2}"+targetVer)
		return out, out != content
	}
	// Poetry style: requests = "^2.28.0"
	rePoetry := regexp.MustCompile(`(?im)^(\s*` + regexp.QuoteMeta(pkgName) + `\s*=\s*["'][\^~]?)([^"']+)(["'])`)
	if rePoetry.MatchString(content) {
		out := rePoetry.ReplaceAllString(content, "${1}"+targetVer+"${3}")
		return out, out != content
	}
	return content, false
}

func patchDockerfile(content, pkgName, currentVer, targetVer string) (string, bool) {
	re := regexp.MustCompile(`(?im)^(\s*FROM\s+(?:--platform=[^\s]+\s+)?)([^\s:]+):([^\s]+)(.*)$`)
	changed := false
	out := re.ReplaceAllStringFunc(content, func(line string) string {
		sub := re.FindStringSubmatch(line)
		if len(sub) != 5 {
			return line
		}
		img := strings.ToLower(sub[2])
		tag := sub[3]
		wantPkg := strings.ToLower(pkgName)
		if strings.Contains(img, wantPkg) || (currentVer != "" && strings.EqualFold(tag, currentVer)) {
			if tag != targetVer {
				changed = true
				return sub[1] + sub[2] + ":" + targetVer + sub[4]
			}
		}
		return line
	})
	return out, changed && out != content
}

// buildUnifiedDiff generates a clean pure-Go unified diff between before and after.
func buildUnifiedDiff(path, before, after string) string {
	cleanPath := strings.TrimLeft(strings.TrimSpace(path), "/")
	if cleanPath == "" {
		cleanPath = "manifest"
	}
	oldLines := splitLines(before)
	newLines := splitLines(after)

	var b strings.Builder
	fmt.Fprintf(&b, "--- a/%s\n+++ b/%s\n", cleanPath, cleanPath)
	fmt.Fprintf(&b, "@@ -1,%d +1,%d @@\n", len(oldLines), len(newLines))

	maxLen := len(oldLines)
	if len(newLines) > maxLen {
		maxLen = len(newLines)
	}
	for i := 0; i < maxLen; i++ {
		hasOld := i < len(oldLines)
		hasNew := i < len(newLines)
		switch {
		case hasOld && hasNew && oldLines[i] == newLines[i]:
			b.WriteString(" " + oldLines[i] + "\n")
		case hasOld && hasNew:
			b.WriteString("-" + oldLines[i] + "\n")
			b.WriteString("+" + newLines[i] + "\n")
		case hasOld:
			b.WriteString("-" + oldLines[i] + "\n")
		case hasNew:
			b.WriteString("+" + newLines[i] + "\n")
		}
	}
	return b.String()
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.TrimSuffix(s, "\n")
	return strings.Split(s, "\n")
}

func (s *Server) buildRenovateFallbackPatch(ctx context.Context, appID, appName, env, pkgName, curVer, targetVer, cveID, eco string) (string, string) {
	if appID != "" {
		if kit, err := s.store.GenerateAIFixKit(ctx, appID); err == nil && kit != nil && kit.RenovateJSON != "" {
			return "renovate.json", kit.RenovateJSON + "\n"
		}
	}
	boolFalse := false
	cfg := RenovateConfig{
		Schema:              "https://docs.renovatebot.com/renovate-schema.json",
		Description:         fmt.Sprintf("Karon Guardrailed Remediation Rule for %s (%s)", appName, env),
		Extends:             []string{"config:recommended"},
		Labels:              []string{"security", "karon-remediation"},
		DependencyDashboard: true,
		PRConcurrentLimit:   3,
		VulnerabilityAlerts: map[string]any{"enabled": true, "labels": []string{"security", "karon-cve"}},
		PackageRules: []RenovatePackageRule{
			{
				Description:       fmt.Sprintf("Upgrade %s (%s -> %s) for %s", pkgName, firstNonEmpty(curVer, "current"), targetVer, firstNonEmpty(cveID, "runtime security fix")),
				MatchPackageNames: []string{pkgName},
				AllowedVersions:   ">=" + targetVer,
				Labels:            []string{"security", "karon-p0"},
				PRPriority:        100,
				Automerge:         &boolFalse,
			},
		},
	}
	if ds := renovateDatasource(eco); ds != "" {
		cfg.PackageRules[0].MatchDatasources = []string{ds}
	}
	return "renovate.json", marshalCleanJSON(cfg) + "\n"
}

func buildPRVerificationCommand(appName, env, eco string) string {
	testCmd := ""
	switch strings.ToLower(strings.TrimSpace(eco)) {
	case "go", "golang":
		testCmd = "go test -race ./... && "
	case "npm", "javascript", "node":
		testCmd = "npm test && "
	case "maven", "java":
		testCmd = "mvn test && "
	case "pypi", "python":
		testCmd = "pytest && "
	}
	return fmt.Sprintf(`%skaron-agent --scan-image="dir:." --server="${KARON_SERVER_URL:-http://localhost:8080}" --app="%s" --env="%s" --policy-fail-on=high`, testCmd, appName, env)
}

type prBodyParams struct {
	AppID               string
	AppName             string
	Environment         string
	Team                string
	PackageName         string
	CurrentVersion      string
	TargetVersion       string
	CVEID               string
	ManifestPath        string
	ConfirmedLoaded     bool
	CVEsEliminated      int
	KEVEliminated       int
	AttackPathsBroken   int
	TopFixHeadline      string
	VerificationCommand string
	UnifiedDiff         string
}

func buildRemediationPRBody(p prBodyParams) string {
	loadedBadge := "On-Disk / Static SBOM"
	if p.ConfirmedLoaded {
		loadedBadge = "CONFIRMED LOADED in active production memory (/proc/<pid>/maps)"
	}
	var b strings.Builder
	b.WriteString("## Karon Runtime-Grounded Remediation Pull Request\n\n")
	fmt.Fprintf(&b, "- **Application**: `%s` (`%s` · team: `%s`)\n", p.AppName, firstNonEmpty(p.Environment, "prod"), firstNonEmpty(p.Team, "unassigned"))
	fmt.Fprintf(&b, "- **Package Upgrade**: `%s` (`%s` -> `%s`)\n", p.PackageName, firstNonEmpty(p.CurrentVersion, "detected"), p.TargetVersion)
	if p.CVEID != "" {
		fmt.Fprintf(&b, "- **Target Vulnerability**: `%s`\n", p.CVEID)
	}
	fmt.Fprintf(&b, "- **Manifest Updated**: `%s`\n", p.ManifestPath)
	b.WriteString("\n### Production Runtime Truth Evidence\n")
	fmt.Fprintf(&b, "- **In-Memory Reachability**: **%s**\n", loadedBadge)
	fmt.Fprintf(&b, "- **Blast-Radius Impact**: Eliminates **%d CVE(s)** (**%d CISA KEV(s)**) and breaks **%d live Attack Path(s)**.\n",
		p.CVEsEliminated, p.KEVEliminated, p.AttackPathsBroken)
	if p.TopFixHeadline != "" {
		fmt.Fprintf(&b, "- **Top-3 Fixes Simulator**: %s\n", p.TopFixHeadline)
	}
	if p.UnifiedDiff != "" {
		fmt.Fprintf(&b, "\n### Deterministic Patch Preview\n```diff\n%s```\n", truncateStr(p.UnifiedDiff, 3500))
	}
	fmt.Fprintf(&b, "\n### Pre-Merge Verification Command\n```bash\n%s\n```\n", p.VerificationCommand)
	b.WriteString("\n---\n*Human-in-the-Loop Guardrail: Karon never auto-merges Pull Requests, never approves its own PRs, and never pushes directly to default branches.*\n")
	return b.String()
}

// --- bot_actions Persistence Helpers ---

type botActionRecord struct {
	ActionType  string
	Provider    string
	RepoURL     string
	RepoSlug    string
	AppID       string
	PackageName string
	CVEID       string
	Branch      string
	PRURL       string
	PRNumber    int
	Status      string
	Actor       string
}

func (s *Store) countOpenBotPRs(ctx context.Context, repoSlug string) (int, error) {
	tid := TenantFromContext(ctx)
	var cnt int
	err := s.queryRow(ctx, `
		SELECT COUNT(*) FROM bot_actions
		WHERE tenant_id = ? AND action_type = 'pr_bot' AND LOWER(repo_slug) = LOWER(?) AND status = 'open'
	`, tid, repoSlug).Scan(&cnt)
	return cnt, err
}

func (s *Store) hasOpenBotPRForBranch(ctx context.Context, repoSlug, branch string) (bool, error) {
	tid := TenantFromContext(ctx)
	var cnt int
	err := s.queryRow(ctx, `
		SELECT COUNT(*) FROM bot_actions
		WHERE tenant_id = ? AND action_type = 'pr_bot' AND LOWER(repo_slug) = LOWER(?) AND branch = ? AND status = 'open'
	`, tid, repoSlug, branch).Scan(&cnt)
	return cnt > 0, err
}

func (s *Store) hasRecentBotPRCooldown(ctx context.Context, repoSlug, appID, pkgName string, cutoff time.Time) (bool, error) {
	tid := TenantFromContext(ctx)
	var cnt int
	err := s.queryRow(ctx, `
		SELECT COUNT(*) FROM bot_actions
		WHERE tenant_id = ? AND action_type = 'pr_bot'
		  AND LOWER(repo_slug) = LOWER(?) AND app_id = ? AND LOWER(package_name) = LOWER(?)
		  AND created_at >= ?
	`, tid, repoSlug, appID, pkgName, cutoff.UTC().Format(time.RFC3339)).Scan(&cnt)
	return cnt > 0, err
}

// sanitizeRepoURL strips any embedded userinfo credentials from a repository URL
// and applies general bot secret/IP redaction before returning or persisting it.
func sanitizeRepoURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if u, err := url.Parse(trimmed); err == nil && u.Scheme != "" && u.Host != "" {
		u.User = nil
		trimmed = u.String()
	}
	return sanitizeBotText(trimmed)
}

func (s *Store) recordBotPRAction(ctx context.Context, rec botActionRecord) error {
	tid := TenantFromContext(ctx)
	nowStr := time.Now().UTC().Format(time.RFC3339)
	rec.RepoURL = sanitizeRepoURL(rec.RepoURL)

	// Update existing row for same (tenant_id, repo_slug, branch) if open, else insert.
	var existingID int64
	err := s.queryRow(ctx, `
		SELECT id FROM bot_actions
		WHERE tenant_id = ? AND action_type = ? AND LOWER(repo_slug) = LOWER(?) AND branch = ? AND status = 'open'
		ORDER BY id DESC LIMIT 1
	`, tid, rec.ActionType, rec.RepoSlug, rec.Branch).Scan(&existingID)
	if err == nil && existingID > 0 {
		_, uerr := s.exec(ctx, `
			UPDATE bot_actions
			SET pr_url = ?, pr_number = ?, actor = ?, updated_at = ?
			WHERE tenant_id = ? AND id = ?
		`, rec.PRURL, rec.PRNumber, rec.Actor, nowStr, tid, existingID)
		return uerr
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	_, err = s.exec(ctx, `
		INSERT INTO bot_actions (
			tenant_id, action_type, provider, repo_url, repo_slug, app_id, package_name, cve_id,
			branch, pr_url, pr_number, status, actor, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, tid, rec.ActionType, rec.Provider, rec.RepoURL, strings.ToLower(rec.RepoSlug), rec.AppID,
		rec.PackageName, rec.CVEID, rec.Branch, rec.PRURL, rec.PRNumber, rec.Status, rec.Actor, nowStr, nowStr)
	return err
}
