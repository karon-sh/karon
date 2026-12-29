package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

const (
	defaultAlertCooldown = 6 * time.Hour
	tlsExpiryAlertDays   = 14
	mtlsExpiryAlertDays  = 30
)

// AlertNotifier sends deduplicated webhook alerts (Slack / Teams / PagerDuty / Generic JSON)
// when new CRITICAL/CISA KEV vulnerabilities, shadow/unmapped workloads, expiring TLS certificates
// (<=14d), or expiring agent mTLS client certificates (<=30d) appear across the landscape.
type AlertNotifier struct {
	webhookURL string
	httpClient *http.Client
	cooldown   time.Duration
	nowFunc    func() time.Time
	mu         sync.Mutex
	alerted    map[string]time.Time
}

// OperationalAlert captures a real-time drift or certificate-expiry alert ready for webhook delivery.
type OperationalAlert struct {
	Fingerprint string `json:"fingerprint"`
	Kind        string `json:"kind"`     // shadow_workload, tls_cert_expiring, mtls_cert_expiring
	Severity    string `json:"severity"` // CRITICAL, HIGH, MEDIUM
	AppName     string `json:"app_name,omitempty"`
	Environment string `json:"environment,omitempty"`
	Hostname    string `json:"hostname,omitempty"`
	Summary     string `json:"summary"`
	Detail      string `json:"detail"`
	Remediation string `json:"remediation,omitempty"`
}

// OperationalAlertPayload is the Slack/Teams/JSON webhook envelope for drift & expiry alerts.
type OperationalAlertPayload struct {
	Text      string             `json:"text"`
	Event     string             `json:"event"`
	Timestamp string             `json:"timestamp"`
	Count     int                `json:"count"`
	Alerts    []OperationalAlert `json:"alerts"`
}

type WebhookFinding struct {
	CVEID        string   `json:"cve_id"`
	Severity     string   `json:"severity"`
	CVSSScore    float64  `json:"cvss_score"`
	IsKEV        bool     `json:"is_kev"`
	Summary      string   `json:"summary"`
	AffectedApps []string `json:"affected_apps"`
	Teams        []string `json:"teams"`
	FixedVersion string   `json:"fixed_version,omitempty"`
}

type WebhookPayload struct {
	Text      string           `json:"text"` // Slack / MS Teams compatible summary text
	Event     string           `json:"event"`
	Timestamp string           `json:"timestamp"`
	KEVCount  int              `json:"kev_count"`
	Findings  []WebhookFinding `json:"findings"`
}

func NewAlertNotifier(webhookURL string) *AlertNotifier {
	return &AlertNotifier{
		webhookURL: strings.TrimSpace(webhookURL),
		httpClient: newSafeOutboundHTTPClient(10 * time.Second),
		cooldown:   defaultAlertCooldown,
		nowFunc:    func() time.Time { return time.Now().UTC() },
		alerted:    make(map[string]time.Time),
	}
}

// SetCooldown overrides the per-fingerprint deduplication cooldown (default 6h).
func (n *AlertNotifier) SetCooldown(d time.Duration) {
	if n == nil {
		return
	}
	n.mu.Lock()
	n.cooldown = d
	n.mu.Unlock()
}

func (n *AlertNotifier) now() time.Time {
	if n != nil && n.nowFunc != nil {
		return n.nowFunc()
	}
	return time.Now().UTC()
}

func (n *AlertNotifier) isCooledDownLocked(key string, now time.Time) bool {
	last, ok := n.alerted[key]
	if !ok {
		return false
	}
	if n.cooldown <= 0 {
		return true
	}
	return now.Sub(last) < n.cooldown
}

// NotifyNewCriticalOrKEV inspects current vulnerabilities and fires a single batched webhook
// for any newly discovered CRITICAL or CISA KEV findings outside the deduplication cooldown window.
func (n *AlertNotifier) NotifyNewCriticalOrKEV(ctx context.Context, vulns []VulnerabilitySummary) (int, error) {
	if n == nil || n.webhookURL == "" {
		return 0, nil
	}
	if err := validateHTTPURL(n.webhookURL); err != nil {
		return 0, fmt.Errorf("invalid webhook URL: %w", err)
	}

	now := n.now()
	fresh, freshIDs, kevCount := n.collectFreshCriticalOrKEVFindings(vulns, now)
	if len(fresh) == 0 {
		return 0, nil
	}

	payload := WebhookPayload{
		Text:      formatCriticalKEVWebhookText(fresh, kevCount),
		Event:     "karon.vulnerabilities.detected",
		Timestamp: now.Format(time.RFC3339),
		KEVCount:  kevCount,
		Findings:  fresh,
	}
	if err := n.postJSON(ctx, payload); err != nil {
		return 0, err
	}
	// Mark findings as alerted ONLY after successful HTTP delivery so transient failures retry on the next sweep.
	n.mu.Lock()
	for _, id := range freshIDs {
		n.alerted[id] = now
	}
	n.mu.Unlock()
	return len(fresh), nil
}

func (n *AlertNotifier) collectFreshCriticalOrKEVFindings(vulns []VulnerabilitySummary, now time.Time) ([]WebhookFinding, []string, int) {
	n.mu.Lock()
	defer n.mu.Unlock()

	var fresh []WebhookFinding
	var freshIDs []string
	batchSeen := map[string]bool{}
	kevCount := 0
	for _, v := range vulns {
		if v.IsSuppressed || (!v.IsKEV && strings.ToUpper(v.Severity) != "CRITICAL") {
			continue
		}
		key := "cve:" + v.ID
		if batchSeen[key] || n.isCooledDownLocked(key, now) {
			continue
		}
		finding, ok := buildWebhookFindingFromVuln(v)
		if !ok {
			continue
		}
		batchSeen[key] = true
		freshIDs = append(freshIDs, key)
		if v.IsKEV {
			kevCount++
		}
		fresh = append(fresh, finding)
	}
	return fresh, freshIDs, kevCount
}

func buildWebhookFindingFromVuln(v VulnerabilitySummary) (WebhookFinding, bool) {
	appSet := map[string]bool{}
	teamSet := map[string]bool{}
	var apps, teams, fixCandidates []string
	hasActiveTarget := len(v.BlastRadius) == 0
	for _, br := range v.BlastRadius {
		if (VEXStatement{Status: br.VEXStatus}).IsSuppressing() {
			continue
		}
		hasActiveTarget = true
		if lbl := formatWebhookTargetApp(br.AppName, br.Environment); lbl != "" && !appSet[lbl] {
			appSet[lbl] = true
			apps = append(apps, lbl)
		}
		if team := strings.TrimSpace(br.Team); team != "" && !teamSet[team] {
			teamSet[team] = true
			teams = append(teams, team)
		}
		if fv := strings.TrimSpace(br.FixedVersion); fv != "" {
			fixCandidates = append(fixCandidates, fv)
		}
	}
	if !hasActiveTarget {
		return WebhookFinding{}, false
	}
	return WebhookFinding{
		CVEID: v.ID, Severity: v.Severity, CVSSScore: v.CVSSScore, IsKEV: v.IsKEV,
		Summary: v.Summary, AffectedApps: apps, Teams: teams, FixedVersion: pickRecommendedFixVersion(fixCandidates),
	}, true
}

func formatWebhookTargetApp(appName, env string) string {
	name := strings.TrimSpace(appName)
	if name == "" {
		return ""
	}
	if e := strings.TrimSpace(env); e != "" {
		return name + " (" + e + ")"
	}
	return name
}

func formatCriticalKEVWebhookText(fresh []WebhookFinding, kevCount int) string {
	lines := []string{
		fmt.Sprintf("🚨 *Karon Security Alert*: %d new CRITICAL/KEV vulnerabilities detected (%d actively exploited CISA KEV)", len(fresh), kevCount),
	}
	for i, f := range fresh {
		if i >= 10 {
			lines = append(lines, fmt.Sprintf("...and %d more", len(fresh)-10))
			break
		}
		tag := f.Severity
		if f.IsKEV {
			tag = "KEV/" + tag
		}
		fixNote := ""
		if f.FixedVersion != "" {
			fixNote = " → fix: " + f.FixedVersion
		}
		lines = append(lines, fmt.Sprintf("• *%s* [%s] affecting %s%s", f.CVEID, tag, strings.Join(f.AffectedApps, ", "), fixNote))
	}
	return strings.Join(lines, "\n")
}

// EvaluateSnapshotAlerts inspects an incoming live snapshot and optional peer mTLS certificate
// to emit real-time operational alerts for Shadow/Unmapped workloads, expiring TLS certs (<=14d),
// and expiring agent mTLS client certificates (<=30d).
func EvaluateSnapshotAlerts(snap *model.Snapshot, certCN string, certNotAfter time.Time, now time.Time) []OperationalAlert {
	if snap == nil {
		return nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var alerts []OperationalAlert
	seen := map[string]bool{}
	add := func(a OperationalAlert) {
		if a.Fingerprint == "" || seen[a.Fingerprint] {
			return
		}
		seen[a.Fingerprint] = true
		alerts = append(alerts, a)
	}

	host := firstNonEmpty(snap.Host.Hostname, snap.Host.MachineID, snap.AgentID)

	// 1. Newly discovered Shadow / Unmapped workloads
	for _, p := range snap.Processes {
		if !p.IsUnmapped {
			continue
		}
		fp := fmt.Sprintf("shadow:%s:%s:%s:%s", host, p.Name, p.Runtime, p.ServedDir)
		add(OperationalAlert{
			Fingerprint: fp,
			Kind:        "shadow_workload",
			Severity:    "HIGH",
			AppName:     firstNonEmpty(p.AppName, snap.App.Name),
			Environment: snap.App.Environment,
			Hostname:    host,
			Summary:     fmt.Sprintf("Shadow/unmapped workload %q (%s %s) detected on %s", p.Name, p.Runtime, p.RuntimeVersion, host),
			Detail:      fmt.Sprintf("PID %d serving %s matched no app_mappings rule.", p.PID, firstNonEmpty(p.ServedDir, p.Cwd)),
			Remediation: "Assign an owner in agent.yaml app_mappings or decommission the unowned process.",
		})
	}

	// 2. Expiring or expired TLS certificates (<= 14 days)
	for _, tc := range snap.TLSCerts {
		if !tc.IsExpired && tc.DaysUntilExpiry > tlsExpiryAlertDays {
			continue
		}
		sev := "HIGH"
		summary := fmt.Sprintf("TLS certificate %q on %s:%d expires in %d day(s)", tc.SubjectCN, host, tc.Port, tc.DaysUntilExpiry)
		if tc.IsExpired || tc.DaysUntilExpiry <= 0 {
			sev = "CRITICAL"
			summary = fmt.Sprintf("TLS certificate %q on %s:%d is EXPIRED (%s)", tc.SubjectCN, host, tc.Port, tc.NotAfter)
		}
		fp := fmt.Sprintf("tls:%s:%d:%s:%s", host, tc.Port, tc.SubjectCN, tc.NotAfter)
		add(OperationalAlert{
			Fingerprint: fp,
			Kind:        "tls_cert_expiring",
			Severity:    sev,
			AppName:     snap.App.Name,
			Environment: snap.App.Environment,
			Hostname:    host,
			Summary:     summary,
			Detail:      fmt.Sprintf("Source=%s Issuer=%s NotAfter=%s", tc.Source, tc.Issuer, tc.NotAfter),
			Remediation: "Renew the X.509 certificate and reload the TLS terminator before outage.",
		})
	}

	// 3. Expiring or expired agent mTLS client certificate (<= 30 days)
	if !certNotAfter.IsZero() {
		remaining := certNotAfter.Sub(now)
		isExpired := !certNotAfter.After(now)
		if isExpired || remaining <= mtlsExpiryAlertDays*24*time.Hour {
			days := int(math.Floor(remaining.Hours() / 24))
			sev := "HIGH"
			var summary string
			if isExpired {
				sev = "CRITICAL"
				summary = fmt.Sprintf("Agent mTLS client certificate %q (%s) is EXPIRED", firstNonEmpty(certCN, snap.AgentID), host)
			} else if days < 1 {
				summary = fmt.Sprintf("Agent mTLS client certificate %q (%s) expires in <1 day", firstNonEmpty(certCN, snap.AgentID), host)
			} else {
				summary = fmt.Sprintf("Agent mTLS client certificate %q (%s) expires in %d day(s)", firstNonEmpty(certCN, snap.AgentID), host, days)
			}
			fp := fmt.Sprintf("mtls:%s:%s:%s", snap.AgentID, certCN, certNotAfter.UTC().Format(time.RFC3339))
			add(OperationalAlert{
				Fingerprint: fp,
				Kind:        "mtls_cert_expiring",
				Severity:    sev,
				AppName:     snap.App.Name,
				Environment: snap.App.Environment,
				Hostname:    host,
				Summary:     summary,
				Detail:      fmt.Sprintf("AgentID=%s CN=%s NotAfter=%s", snap.AgentID, certCN, certNotAfter.UTC().Format(time.RFC3339)),
				Remediation: "Rotate the agent mTLS client certificate and reload karon-agent before expiry.",
			})
		}
	}

	return alerts
}

// NotifyOperationalAlerts dispatches a single deduplicated Slack/Teams/JSON webhook for real-time
// drift & certificate-expiry alerts outside the configured cooldown window.
func (n *AlertNotifier) NotifyOperationalAlerts(ctx context.Context, alerts []OperationalAlert) (int, error) {
	if n == nil || n.webhookURL == "" || len(alerts) == 0 {
		return 0, nil
	}
	if err := validateHTTPURL(n.webhookURL); err != nil {
		return 0, fmt.Errorf("invalid webhook URL: %w", err)
	}

	now := n.now()
	n.mu.Lock()
	var fresh []OperationalAlert
	var freshKeys []string
	batchSeen := map[string]bool{}
	for _, a := range alerts {
		key := "op:" + strings.TrimSpace(a.Fingerprint)
		if strings.TrimSpace(a.Fingerprint) == "" {
			key = "op-anon:" + a.Kind + "|" + a.Hostname + "|" + a.Summary
		}
		if batchSeen[key] || n.isCooledDownLocked(key, now) {
			continue
		}
		batchSeen[key] = true
		fresh = append(fresh, a)
		freshKeys = append(freshKeys, key)
	}
	n.mu.Unlock()

	if len(fresh) == 0 {
		return 0, nil
	}

	lines := []string{fmt.Sprintf("⚡ *Karon Drift & Expiry Alert*: %d new operational finding(s)", len(fresh))}
	for i, a := range fresh {
		if i >= 10 {
			lines = append(lines, fmt.Sprintf("...and %d more", len(fresh)-10))
			break
		}
		lines = append(lines, fmt.Sprintf("• [%s / %s] %s", a.Severity, a.Kind, a.Summary))
	}

	payload := OperationalAlertPayload{
		Text:      strings.Join(lines, "\n"),
		Event:     "karon.drift.alert",
		Timestamp: now.Format(time.RFC3339),
		Count:     len(fresh),
		Alerts:    fresh,
	}
	if err := n.postJSON(ctx, payload); err != nil {
		return 0, err
	}

	n.mu.Lock()
	for _, k := range freshKeys {
		n.alerted[k] = now
	}
	n.mu.Unlock()
	return len(fresh), nil
}

func (n *AlertNotifier) postJSON(ctx context.Context, payload any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.webhookURL, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := n.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned status %d", resp.StatusCode)
	}
	return nil
}
