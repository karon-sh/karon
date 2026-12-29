package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// GitConfig holds optional GitHub / GitLab API credentials for hybrid automated remediation PR/Issue creation
// and PR merge-status verification. Works 100% zero-creds/offline in preview mode when tokens are empty.
type GitConfig struct {
	GitHubToken  string
	GitHubAPIURL string // Defaults to https://api.github.com
	GitLabToken  string
	GitLabAPIURL string       // Defaults to https://gitlab.com
	HTTPClient   *http.Client // Optional custom HTTP client for offline unit testing (defaults to newSafeOutboundHTTPClient)
}

func (c GitConfig) httpClient(timeout time.Duration) *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return newSafeOutboundHTTPClient(timeout)
}

// GitPRResult describes the created or previewed GitHub/GitLab remediation PR/Issue.
type GitPRResult struct {
	Provider string `json:"provider"` // github, gitlab, generic
	Mode     string `json:"mode"`     // live, preview
	RepoURL  string `json:"repo_url"`
	PRURL    string `json:"pr_url,omitempty"`
	PRNumber int    `json:"pr_number,omitempty"`
	Title    string `json:"title"`
	Body     string `json:"body"`
	Branch   string `json:"branch"`
	Note     string `json:"note"`
}

// ParseGitRepoURL safely extracts (provider, owner, repo) from an HTTPS GitHub/GitLab repository URL.
func ParseGitRepoURL(raw string) (provider, owner, repo string, ok bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "", "", "", false
	}
	host := strings.ToLower(u.Hostname())
	cleanPath := strings.Trim(strings.TrimSuffix(u.Path, ".git"), "/")
	parts := strings.Split(cleanPath, "/")
	if len(parts) < 2 {
		return "", "", "", false
	}
	switch {
	case strings.Contains(host, "github"):
		return "github", parts[0], parts[1], true
	case strings.Contains(host, "gitlab"):
		return "gitlab", strings.Join(parts[:len(parts)-1], "/"), parts[len(parts)-1], true
	default:
		return "generic", parts[0], parts[1], true
	}
}

// OpenRemediationPR builds a remediation PR/Issue payload for a campaign target.
// When credentials are configured and !dryRun and !offline, it creates a scoped GitHub/GitLab issue via
// newSafeOutboundHTTPClient; otherwise it returns a copyable zero-creds preview.
func OpenRemediationPR(ctx context.Context, cfg GitConfig, camp RemediationCampaign, tgt CampaignTarget, dryRun, offline bool) (*GitPRResult, error) {
	targetVer := firstNonEmpty(tgt.TargetVersion, camp.FixedVersion, "latest patched version")
	title := fmt.Sprintf("[Karon] %s: remediate %s on %s", camp.Title, camp.TargetQuery, tgt.AppName)
	branch := fmt.Sprintf("karon/fix-%s-%s", sanitizeSlug(camp.TargetQuery), sanitizeSlug(tgt.AppName))
	body := fmt.Sprintf(`## Karon Closed-Loop Remediation Campaign

- **Campaign**: %s (%s)
- **Target**: %s (%s)
- **Application**: %s (%s · team: %s)
- **Currently Observed in Production**: %s
- **Required Fix / Target Version**: %s

### Verification
Once merged and deployed to production, Karon's passive runtime agent will automatically verify elimination and transition this target to **verified_eliminated**. If merged in Git without deploying to production, Karon will flag **stale_deploy**.
`, camp.Title, camp.ID, camp.TargetQuery, camp.TargetType, tgt.AppName, tgt.Environment, tgt.Team,
		firstNonEmpty(tgt.CurrentVersion, "detected in live runtime"), targetVer)

	provider, owner, repo, parsed := ParseGitRepoURL(tgt.GitRepo)
	if !parsed {
		provider = "generic"
	}
	res := &GitPRResult{
		Provider: provider,
		Mode:     "preview",
		RepoURL:  tgt.GitRepo,
		Title:    title,
		Body:     body,
		Branch:   branch,
	}

	if dryRun || offline {
		res.Note = "Preview payload generated (dry-run or offline mode; zero outbound requests sent)."
		return res, nil
	}

	if provider == "github" && strings.TrimSpace(cfg.GitHubToken) != "" && owner != "" && repo != "" {
		apiBase := strings.TrimRight(firstNonEmpty(cfg.GitHubAPIURL, "https://api.github.com"), "/")
		if err := validateHTTPURL(apiBase); err != nil {
			return nil, fmt.Errorf("invalid GitHub API URL: %w", err)
		}
		endpoint := fmt.Sprintf("%s/repos/%s/%s/issues", apiBase, url.PathEscape(owner), url.PathEscape(repo))
		payload, _ := json.Marshal(map[string]any{
			"title":  title,
			"body":   body,
			"labels": []string{"karon-remediation", "security"},
		})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(cfg.GitHubToken))
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("Content-Type", "application/json")
		client := cfg.httpClient(15 * time.Second)
		resp, err := client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("github API request failed: %w", err)
		}
		rawBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, fmt.Errorf("github API returned HTTP %d: %s", resp.StatusCode, truncateStr(strings.TrimSpace(string(rawBody)), 200))
		}
		var ghResp struct {
			HTMLURL string `json:"html_url"`
			Number  int    `json:"number"`
		}
		if err := json.Unmarshal(rawBody, &ghResp); err != nil {
			return nil, fmt.Errorf("decode github response: %w", err)
		}
		res.Mode = "live"
		res.PRURL = ghResp.HTMLURL
		res.PRNumber = ghResp.Number
		res.Note = fmt.Sprintf("Opened GitHub remediation tracking issue #%d on %s/%s.", ghResp.Number, owner, repo)
		return res, nil
	}

	if provider == "gitlab" && strings.TrimSpace(cfg.GitLabToken) != "" && owner != "" && repo != "" {
		apiBase := strings.TrimRight(firstNonEmpty(cfg.GitLabAPIURL, "https://gitlab.com"), "/")
		if err := validateHTTPURL(apiBase); err != nil {
			return nil, fmt.Errorf("invalid GitLab API URL: %w", err)
		}
		projPath := url.PathEscape(owner + "/" + repo)
		endpoint := fmt.Sprintf("%s/api/v4/projects/%s/issues", apiBase, projPath)
		payload, _ := json.Marshal(map[string]any{
			"title":       title,
			"description": body,
			"labels":      "karon-remediation,security",
		})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		req.Header.Set("PRIVATE-TOKEN", strings.TrimSpace(cfg.GitLabToken))
		req.Header.Set("Content-Type", "application/json")
		client := cfg.httpClient(15 * time.Second)
		resp, err := client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("gitlab API request failed: %w", err)
		}
		rawBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, fmt.Errorf("gitlab API returned HTTP %d: %s", resp.StatusCode, truncateStr(strings.TrimSpace(string(rawBody)), 200))
		}
		var glResp struct {
			WebURL string `json:"web_url"`
			IID    int    `json:"iid"`
		}
		if err := json.Unmarshal(rawBody, &glResp); err != nil {
			return nil, fmt.Errorf("decode gitlab response: %w", err)
		}
		res.Mode = "live"
		res.PRURL = glResp.WebURL
		res.PRNumber = glResp.IID
		res.Note = fmt.Sprintf("Opened GitLab remediation tracking issue #%d on %s/%s.", glResp.IID, owner, repo)
		return res, nil
	}

	res.Note = "Zero-credentials preview mode: configure KARON_GITHUB_TOKEN or KARON_GITLAB_TOKEN for one-click live creation, or attach your PR URL manually."
	return res, nil
}

// CheckGitPRMerged queries GitHub or GitLab REST API (when credentials are configured) to determine
// whether a linked PR/MR URL has been merged, enabling automatic stale_deploy detection.
func CheckGitPRMerged(ctx context.Context, cfg GitConfig, prURL string) (merged bool, state string, checked bool, err error) {
	u, perr := url.Parse(strings.TrimSpace(prURL))
	if perr != nil || u.Host == "" {
		return false, "", false, nil
	}
	host := strings.ToLower(u.Hostname())
	segs := strings.Split(strings.Trim(u.Path, "/"), "/")

	if strings.Contains(host, "github") && len(segs) >= 4 && segs[2] == "pull" && strings.TrimSpace(cfg.GitHubToken) != "" {
		return checkGitHubPRMerged(ctx, cfg, segs)
	}
	if strings.Contains(host, "gitlab") && strings.TrimSpace(cfg.GitLabToken) != "" {
		return checkGitLabMRMerged(ctx, cfg, segs)
	}
	return false, "", false, nil
}

func checkGitHubPRMerged(ctx context.Context, cfg GitConfig, segs []string) (bool, string, bool, error) {
	prNum, nerr := strconv.Atoi(segs[3])
	if nerr != nil || prNum <= 0 {
		return false, "", false, nil
	}
	apiBase := strings.TrimRight(firstNonEmpty(cfg.GitHubAPIURL, "https://api.github.com"), "/")
	if verr := validateHTTPURL(apiBase); verr != nil {
		return false, "", false, verr
	}
	endpoint := fmt.Sprintf("%s/repos/%s/%s/pulls/%d", apiBase, url.PathEscape(segs[0]), url.PathEscape(segs[1]), prNum)
	req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if rerr != nil {
		return false, "", false, rerr
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(cfg.GitHubToken))
	req.Header.Set("Accept", "application/vnd.github+json")

	body, ok, err := doGitStatusGet(cfg.httpClient(10*time.Second), req)
	if err != nil || !ok {
		return false, "", false, err
	}
	var pr struct {
		State    string `json:"state"`
		Merged   bool   `json:"merged"`
		MergedAt string `json:"merged_at"`
	}
	if json.Unmarshal(body, &pr) != nil {
		return false, "", false, nil
	}
	return pr.Merged || pr.MergedAt != "", pr.State, true, nil
}

func checkGitLabMRMerged(ctx context.Context, cfg GitConfig, segs []string) (bool, string, bool, error) {
	mrIdx := findPathSegment(segs, "merge_requests")
	if mrIdx < 2 || mrIdx+1 >= len(segs) {
		return false, "", false, nil
	}
	mrNum, nerr := strconv.Atoi(segs[mrIdx+1])
	if nerr != nil || mrNum <= 0 {
		return false, "", false, nil
	}
	endProj := mrIdx
	if endProj > 0 && segs[endProj-1] == "-" {
		endProj--
	}
	projPath := url.PathEscape(strings.Join(segs[:endProj], "/"))
	apiBase := strings.TrimRight(firstNonEmpty(cfg.GitLabAPIURL, "https://gitlab.com"), "/")
	if verr := validateHTTPURL(apiBase); verr != nil {
		return false, "", false, verr
	}
	endpoint := fmt.Sprintf("%s/api/v4/projects/%s/merge_requests/%d", apiBase, projPath, mrNum)
	req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if rerr != nil {
		return false, "", false, rerr
	}
	req.Header.Set("PRIVATE-TOKEN", strings.TrimSpace(cfg.GitLabToken))

	body, ok, err := doGitStatusGet(newSafeOutboundHTTPClient(10*time.Second), req)
	if err != nil || !ok {
		return false, "", false, err
	}
	var mr struct {
		State    string `json:"state"`
		MergedAt string `json:"merged_at"`
	}
	if json.Unmarshal(body, &mr) != nil {
		return false, "", false, nil
	}
	return strings.EqualFold(mr.State, "merged") || mr.MergedAt != "", mr.State, true, nil
}

func findPathSegment(segs []string, want string) int {
	for i, seg := range segs {
		if seg == want {
			return i
		}
	}
	return -1
}

func doGitStatusGet(client *http.Client, req *http.Request) ([]byte, bool, error) {
	resp, derr := client.Do(req)
	if derr != nil {
		return nil, false, derr
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, false, nil
	}
	return body, true, nil
}

func sanitizeSlug(raw string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(raw)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else if r == '-' || r == '_' || r == '.' || r == ' ' || r == ':' {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 40 {
		out = out[:40]
	}
	if out == "" {
		return "target"
	}
	return out
}
