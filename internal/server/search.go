package server

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"
)

// GlobalSearchHit represents one typed match across Karon's entire production estate.
type GlobalSearchHit struct {
	Category string `json:"category"` // vulnerability, library, application, runtime, certificate, host
	ID       string `json:"id"`
	Title    string `json:"title"`
	Subtitle string `json:"subtitle"`
	Badge    string `json:"badge,omitempty"`
	Severity string `json:"severity,omitempty"`
	AppID    string `json:"app_id,omitempty"`
	AppName  string `json:"app_name,omitempty"`
	Team     string `json:"team,omitempty"`
	Exposure string `json:"exposure,omitempty"`
}

// GlobalSearchResponse powers the Cmd+K Zero-Day Command Palette & Emergency Incident Brief generator.
type GlobalSearchResponse struct {
	Query                 string            `json:"query"`
	TotalHits             int               `json:"total_hits"`
	AffectedAppsCount     int               `json:"affected_apps_count"`
	ExposedAppsCount      int               `json:"exposed_apps_count"`
	Hits                  []GlobalSearchHit `json:"hits"`
	IncidentBriefMarkdown string            `json:"incident_brief_markdown"`
}

type searchAffectedApp struct {
	name     string
	team     string
	exposure string
	detail   string
}

type searchAccumulator struct {
	hits         []GlobalSearchHit
	affectedApps map[string]searchAffectedApp
}

func (a *searchAccumulator) recordAffected(appID, appName, team, exposure, detail string) {
	if appID == "" {
		return
	}
	prev, exists := a.affectedApps[appID]
	if !exists {
		a.affectedApps[appID] = searchAffectedApp{name: appName, team: team, exposure: exposure, detail: detail}
		return
	}
	if prev.exposure != "internet" && (exposure == "internet" || exposure == "internet-exposed") {
		prev.exposure = "internet"
	}
	a.affectedApps[appID] = prev
}

// GlobalSearch performs fast cross-entity zero-day search across CVEs, SBOM libraries, licenses,
// applications, runtimes/Git repos, hosts, and TLS certificates, plus synthesizes a ready-to-paste Incident Brief.
func (s *Store) GlobalSearch(ctx context.Context, rawQuery string) (*GlobalSearchResponse, error) {
	q := strings.TrimSpace(rawQuery)
	resp := &GlobalSearchResponse{Query: q, Hits: []GlobalSearchHit{}}
	if q == "" {
		return resp, nil
	}
	lowQ := strings.ToLower(q)

	acc := &searchAccumulator{
		hits:         []GlobalSearchHit{},
		affectedApps: map[string]searchAffectedApp{},
	}
	s.searchVulnerabilities(ctx, q, acc)
	s.searchComponents(ctx, q, acc)
	s.searchApplications(ctx, q, acc)
	s.searchProcesses(ctx, lowQ, acc)
	s.searchTLSCerts(ctx, lowQ, acc)

	resp.Hits = acc.hits
	resp.TotalHits = len(acc.hits)
	resp.AffectedAppsCount = len(acc.affectedApps)
	resp.ExposedAppsCount, resp.IncidentBriefMarkdown = buildGlobalSearchIncidentBrief(q, acc.affectedApps, resp.TotalHits)
	return resp, nil
}

func (s *Store) searchVulnerabilities(ctx context.Context, q string, acc *searchAccumulator) {
	vulns, err := s.ListVulnerabilities(ctx, "", q, "")
	if err != nil {
		return
	}
	for i, v := range vulns {
		if i >= 10 {
			break
		}
		badge := v.Severity
		if v.IsKEV {
			badge = "CISA KEV"
		}
		acc.hits = append(acc.hits, GlobalSearchHit{
			Category: "vulnerability", ID: v.ID, Title: v.ID,
			Subtitle: fmt.Sprintf("%s · %d app(s) affected", v.Summary, v.AffectedApps),
			Badge:    badge, Severity: v.Severity, Exposure: v.Reachability,
		})
		for _, br := range v.BlastRadius {
			fix := firstNonEmpty(br.FixedVersion, "latest patched")
			acc.recordAffected(br.AppID, br.AppName, br.Team, br.Exposure,
				fmt.Sprintf("%s (`%s@%s` → `%s`, `%s`)", v.ID, br.PackageName, br.InstalledVersion, fix, br.SourceDir))
		}
	}
}

func (s *Store) searchComponents(ctx context.Context, q string, acc *searchAccumulator) {
	comps, err := s.ListComponentsPaged(ctx, q, "", "", 15, 0)
	if err != nil {
		return
	}
	for _, c := range comps {
		badge := c.Ecosystem
		if c.License != "" {
			badge = fmt.Sprintf("%s · %s", c.Ecosystem, c.License)
		}
		acc.hits = append(acc.hits, GlobalSearchHit{
			Category: "library", ID: fmt.Sprintf("comp-%d", c.ID),
			Title: fmt.Sprintf("%s@%s", c.Name, c.Version), Subtitle: fmt.Sprintf("%s (%s) · %s", c.AppName, c.Hostname, c.SourceDir),
			Badge: badge, Severity: c.MaxSeverity, AppID: c.AppID, AppName: c.AppName,
		})
		acc.recordAffected(c.AppID, c.AppName, "", "", fmt.Sprintf("Library `%s@%s` in `%s`", c.Name, c.Version, c.SourceDir))
	}
}

func (s *Store) searchApplications(ctx context.Context, q string, acc *searchAccumulator) {
	apps, err := s.ListApps(ctx, "", "", q)
	if err != nil {
		return
	}
	for i, a := range apps {
		if i >= 10 {
			break
		}
		acc.hits = append(acc.hits, GlobalSearchHit{
			Category: "application", ID: a.ID, Title: a.Name,
			Subtitle: fmt.Sprintf("%s · team %s · %s", a.Environment, firstNonEmpty(a.Team, "unassigned"), strings.Join(a.Runtimes, ", ")),
			Badge:    a.Criticality, AppID: a.ID, AppName: a.Name, Team: a.Team,
		})
		acc.recordAffected(a.ID, a.Name, a.Team, "", fmt.Sprintf("Runtimes: %s", strings.Join(a.Runtimes, ", ")))
	}
}

func (s *Store) searchProcesses(ctx context.Context, lowQ string, acc *searchAccumulator) {
	procs, err := s.queryProcesses(ctx, "")
	if err != nil {
		return
	}
	count := 0
	for _, p := range procs {
		haystack := strings.ToLower(strings.Join([]string{
			p.Runtime, p.RuntimeVersion, p.Framework, p.ServedDir, p.Hostname, p.OSName, p.GitRepo, p.GitCommit, p.ImageRef,
		}, " "))
		if !strings.Contains(haystack, lowQ) {
			continue
		}
		if count < 12 {
			sub := fmt.Sprintf("%s on %s · %s", p.AppName, p.Hostname, p.ServedDir)
			if p.GitRepo != "" {
				sub += " · " + p.GitRepo
			}
			acc.hits = append(acc.hits, GlobalSearchHit{
				Category: "runtime", ID: fmt.Sprintf("proc-%d", p.ID),
				Title: strings.TrimSpace(p.Runtime + " " + p.RuntimeVersion), Subtitle: sub,
				Badge: firstNonEmpty(p.Framework, p.Platform), Severity: strings.ToUpper(p.EOLStatus),
				AppID: p.AppID, AppName: p.AppName, Team: p.Team, Exposure: p.Exposure,
			})
			count++
		}
		acc.recordAffected(p.AppID, p.AppName, p.Team, p.Exposure,
			fmt.Sprintf("`%s %s` on `%s` (`%s`)", p.Runtime, p.RuntimeVersion, p.Hostname, p.ServedDir))
	}
}

func (s *Store) searchTLSCerts(ctx context.Context, lowQ string, acc *searchAccumulator) {
	certs, err := s.ListTLSCerts(ctx, "")
	if err != nil {
		return
	}
	count := 0
	for _, c := range certs {
		if !strings.Contains(strings.ToLower(c.SubjectCN+" "+c.Issuer+" "+c.Hostname+" "+c.Status), lowQ) {
			continue
		}
		if count < 8 {
			acc.hits = append(acc.hits, GlobalSearchHit{
				Category: "certificate", ID: fmt.Sprintf("cert-%d", c.ID), Title: c.SubjectCN,
				Subtitle: fmt.Sprintf("%s (%s:%d) · expires %s", c.AppName, c.Hostname, c.Port, c.NotAfter[:min(10, len(c.NotAfter))]),
				Badge:    c.Status, AppID: c.AppID, AppName: c.AppName,
			})
			count++
		}
		acc.recordAffected(c.AppID, c.AppName, "", "", fmt.Sprintf("TLS cert `%s` (%s)", c.SubjectCN, c.Status))
	}
}

func buildGlobalSearchIncidentBrief(q string, affectedApps map[string]searchAffectedApp, totalHits int) (int, string) {
	var sb strings.Builder
	fmt.Fprintf(&sb, "## Karon Zero-Day Blast Radius Brief: `%s`\n", q)
	fmt.Fprintf(&sb, "- **Generated**: `%s`\n", time.Now().UTC().Format(time.RFC3339))

	exposed := 0
	for _, a := range affectedApps {
		if a.exposure == "internet" || a.exposure == "network" || a.exposure == "internet-exposed" {
			exposed++
		}
	}
	fmt.Fprintf(&sb, "- **Blast Radius**: **%d application(s)** affected (**%d network/internet-exposed**), **%d matching records**\n\n",
		len(affectedApps), exposed, totalHits)

	if len(affectedApps) == 0 {
		sb.WriteString("No active production workloads matched this query.\n")
		return exposed, sb.String()
	}

	sb.WriteString("### Affected Production Workloads & Owning Teams\n")
	ids := make([]string, 0, len(affectedApps))
	for id := range affectedApps {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		a := affectedApps[id]
		expTag := ""
		if a.exposure == "internet" || a.exposure == "internet-exposed" {
			expTag = " **[INTERNET-EXPOSED]**"
		} else if a.exposure == "network" {
			expTag = " **[NETWORK-EXPOSED]**"
		}
		fmt.Fprintf(&sb, "- **%s** (team: `%s`)%s — %s\n", a.name, firstNonEmpty(a.team, "unassigned"), expTag, a.detail)
	}
	return exposed, sb.String()
}
