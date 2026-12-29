package server

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

// ImpactAppRef identifies an application improved by a simulated package upgrade.
type ImpactAppRef struct {
	AppID       string `json:"app_id"`
	AppName     string `json:"app_name"`
	Environment string `json:"environment"`
	Team        string `json:"team"`
}

// RemediationImpactItem represents one high-leverage package upgrade across the estate.
type RemediationImpactItem struct {
	Rank                      int            `json:"rank"`
	PackageName               string         `json:"package_name"`
	Ecosystem                 string         `json:"ecosystem"`
	CurrentVersions           []string       `json:"current_versions"`
	RecommendedVersion        string         `json:"recommended_version"`
	CVEsEliminated            int            `json:"cves_eliminated"`
	KEVEliminated             int            `json:"kev_eliminated"`
	CriticalEliminated        int            `json:"critical_eliminated"`
	HighEliminated            int            `json:"high_eliminated"`
	ConfirmedLoadedEliminated int            `json:"confirmed_loaded_eliminated"`
	AttackPathsBroken         int            `json:"attack_paths_broken"`
	AffectedAppsCount         int            `json:"affected_apps_count"`
	AffectedApps              []ImpactAppRef `json:"affected_apps"`
	CVEIDs                    []string       `json:"cve_ids"`
	UpgradeCommand            string         `json:"upgrade_command"`
	ImpactScore               int            `json:"impact_score"`
}

// RemediationImpactSummary aggregates the combined risk reduction of fixing the Top-N highest-leverage packages.
type RemediationImpactSummary struct {
	TopN                  int    `json:"top_n"`
	TotalOpenCVEs         int    `json:"total_open_cves"`
	TotalKEVs             int    `json:"total_kevs"`
	TotalAttackPaths      int    `json:"total_attack_paths"`
	TopNCVEsEliminated    int    `json:"top_n_cves_eliminated"`
	TopNCVEPct            int    `json:"top_n_cve_pct"`
	TopNKEVsEliminated    int    `json:"top_n_kevs_eliminated"`
	TopNKEVPct            int    `json:"top_n_kev_pct"`
	TopNAttackPathsBroken int    `json:"top_n_attack_paths_broken"`
	Headline              string `json:"headline"`
}

// RemediationImpactResponse powers the "Top-3 Fixes" Blast-Radius Impact Simulator API & UI card.
type RemediationImpactResponse struct {
	GeneratedAt string                   `json:"generated_at"`
	Limit       int                      `json:"limit"`
	Summary     RemediationImpactSummary `json:"summary"`
	TopFixes    []RemediationImpactItem  `json:"top_fixes"`
}

type impactPkgBucket struct {
	name          string
	ecosystem     string
	versions      map[string]bool
	fixedVersions []string
	cves          map[string]bool
	kevs          map[string]bool
	crits         map[string]bool
	highs         map[string]bool
	loadedCVEs    map[string]bool
	attackPaths   map[string]bool
	apps          map[string]ImpactAppRef
}

type scoredImpactBucket struct {
	bucket *impactPkgBucket
	item   RemediationImpactItem
}

// SimulateRemediationImpact ranks package upgrades by combined blast-radius risk reduction
// (CISA KEVs eliminated + Critical/High/Confirmed-Loaded CVEs eliminated + Live Attack Paths broken),
// strictly scoped to the caller's RBAC AccessContext.
func (s *Store) SimulateRemediationImpact(ctx context.Context, acc AccessContext, limit int) (*RemediationImpactResponse, error) {
	if limit <= 0 {
		limit = 5
	}
	if limit > 25 {
		limit = 25
	}

	allVulns, err := s.ListVulnerabilities(ctx, "", "", "")
	if err != nil {
		return nil, err
	}
	vulns := FilterVulnerabilitiesForAccess(allVulns, acc)

	appAttackPaths, totalAttackPaths := s.loadAccessibleAttackPathsByApp(ctx, acc)
	buckets, openCVESet, openKEVSet := buildImpactPkgBuckets(vulns, appAttackPaths)
	ranked := rankImpactPkgBuckets(buckets)
	summary := buildRemediationImpactSummary(ranked, openCVESet, openKEVSet, totalAttackPaths)

	outItems := make([]RemediationImpactItem, 0, minInt(limit, len(ranked)))
	for i := 0; i < len(ranked) && i < limit; i++ {
		it := ranked[i].item
		it.Rank = i + 1
		outItems = append(outItems, it)
	}

	return &RemediationImpactResponse{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Limit:       limit,
		Summary:     summary,
		TopFixes:    outItems,
	}, nil
}

func (s *Store) loadAccessibleAttackPathsByApp(ctx context.Context, acc AccessContext) (map[string][]string, int) {
	appAttackPaths := map[string][]string{}
	totalAttackPaths := 0
	topo, terr := s.GetServiceTopology(ctx)
	if terr != nil || topo == nil {
		return appAttackPaths, 0
	}
	nodeTeam := map[string]string{}
	for _, n := range topo.Nodes {
		if n.Kind == "app" {
			nodeTeam[n.ID] = n.Team
		}
	}
	for _, ap := range topo.AttackPaths {
		if acc.IsTeamScoped() {
			if team, ok := nodeTeam[ap.EntryAppID]; ok && !acc.CanAccessTeam(team) {
				continue
			}
		}
		totalAttackPaths++
		indexAttackPathApps(ap, nodeTeam, appAttackPaths)
	}
	return appAttackPaths, totalAttackPaths
}

func indexAttackPathApps(ap AttackPath, nodeTeam map[string]string, appAttackPaths map[string][]string) {
	seenApp := map[string]bool{}
	if ap.EntryAppID != "" {
		appAttackPaths[ap.EntryAppID] = append(appAttackPaths[ap.EntryAppID], ap.ID)
		seenApp[ap.EntryAppID] = true
	}
	for _, nid := range ap.NodeIDs {
		if !seenApp[nid] {
			if _, isApp := nodeTeam[nid]; isApp {
				appAttackPaths[nid] = append(appAttackPaths[nid], ap.ID)
				seenApp[nid] = true
			}
		}
	}
}

func buildImpactPkgBuckets(vulns []VulnerabilitySummary, appAttackPaths map[string][]string) (map[string]*impactPkgBucket, map[string]bool, map[string]bool) {
	buckets := map[string]*impactPkgBucket{}
	openCVESet := map[string]bool{}
	openKEVSet := map[string]bool{}

	for _, v := range vulns {
		if v.IsSuppressed {
			continue
		}
		openCVESet[v.ID] = true
		if v.IsKEV {
			openKEVSet[v.ID] = true
		}
		sev := strings.ToUpper(strings.TrimSpace(v.Severity))
		for _, br := range v.BlastRadius {
			recordVulnTargetIntoBucket(buckets, v, sev, br, appAttackPaths)
		}
	}
	return buckets, openCVESet, openKEVSet
}

func recordVulnTargetIntoBucket(buckets map[string]*impactPkgBucket, v VulnerabilitySummary, sev string, br VulnImpactTarget, appAttackPaths map[string][]string) {
	if (VEXStatement{Status: br.VEXStatus}).IsSuppressing() {
		return
	}
	pkgName := strings.TrimSpace(br.PackageName)
	if pkgName == "" {
		return
	}
	eco := strings.TrimSpace(br.Ecosystem)
	key := strings.ToLower(eco) + "|" + strings.ToLower(pkgName)
	b, ok := buckets[key]
	if !ok {
		b = &impactPkgBucket{
			name: pkgName, ecosystem: eco,
			versions: map[string]bool{}, cves: map[string]bool{}, kevs: map[string]bool{},
			crits: map[string]bool{}, highs: map[string]bool{}, loadedCVEs: map[string]bool{},
			attackPaths: map[string]bool{}, apps: map[string]ImpactAppRef{},
		}
		buckets[key] = b
	}
	if br.InstalledVersion != "" {
		b.versions[br.InstalledVersion] = true
	}
	if fv := strings.TrimSpace(br.FixedVersion); fv != "" {
		b.fixedVersions = append(b.fixedVersions, fv)
	}
	b.cves[v.ID] = true
	if v.IsKEV {
		b.kevs[v.ID] = true
	}
	if sev == "CRITICAL" {
		b.crits[v.ID] = true
	} else if sev == "HIGH" {
		b.highs[v.ID] = true
	}
	if br.LoadedInMemory || v.ConfirmedLoaded {
		b.loadedCVEs[v.ID] = true
	}
	b.apps[br.AppID] = ImpactAppRef{AppID: br.AppID, AppName: br.AppName, Environment: br.Environment, Team: br.Team}
	if v.IsKEV || sev == "CRITICAL" {
		for _, apID := range appAttackPaths[br.AppID] {
			b.attackPaths[apID] = true
		}
	}
}

func rankImpactPkgBuckets(buckets map[string]*impactPkgBucket) []scoredImpactBucket {
	ranked := make([]scoredImpactBucket, 0, len(buckets))
	for _, b := range buckets {
		apps := make([]ImpactAppRef, 0, len(b.apps))
		for _, ar := range b.apps {
			apps = append(apps, ar)
		}
		sort.Slice(apps, func(i, j int) bool {
			if apps[i].AppName != apps[j].AppName {
				return apps[i].AppName < apps[j].AppName
			}
			return apps[i].AppID < apps[j].AppID
		})
		recVer := pickRecommendedFixVersion(b.fixedVersions)
		score := len(b.kevs)*100 + len(b.attackPaths)*40 + len(b.crits)*30 +
			len(b.loadedCVEs)*25 + len(b.highs)*10 + len(b.cves)*3 + len(b.apps)*5

		ranked = append(ranked, scoredImpactBucket{
			bucket: b,
			item: RemediationImpactItem{
				PackageName: b.name, Ecosystem: b.ecosystem,
				CurrentVersions:           sortedMapKeys(b.versions),
				RecommendedVersion:        recVer,
				CVEsEliminated:            len(b.cves),
				KEVEliminated:             len(b.kevs),
				CriticalEliminated:        len(b.crits),
				HighEliminated:            len(b.highs),
				ConfirmedLoadedEliminated: len(b.loadedCVEs),
				AttackPathsBroken:         len(b.attackPaths),
				AffectedAppsCount:         len(apps),
				AffectedApps:              apps,
				CVEIDs:                    sortedMapKeys(b.cves),
				UpgradeCommand:            formatUpgradeCommand(b.ecosystem, b.name, recVer),
				ImpactScore:               score,
			},
		})
	}
	sort.Slice(ranked, func(i, j int) bool {
		return compareImpactItems(ranked[i].item, ranked[j].item)
	})
	return ranked
}

func compareImpactItems(a, b RemediationImpactItem) bool {
	if a.ImpactScore != b.ImpactScore {
		return a.ImpactScore > b.ImpactScore
	}
	if a.KEVEliminated != b.KEVEliminated {
		return a.KEVEliminated > b.KEVEliminated
	}
	if a.CVEsEliminated != b.CVEsEliminated {
		return a.CVEsEliminated > b.CVEsEliminated
	}
	if a.PackageName != b.PackageName {
		return a.PackageName < b.PackageName
	}
	return a.Ecosystem < b.Ecosystem
}

func buildRemediationImpactSummary(ranked []scoredImpactBucket, openCVESet, openKEVSet map[string]bool, totalAttackPaths int) RemediationImpactSummary {
	topN := minInt(3, len(ranked))
	unionCVEs := map[string]bool{}
	unionKEVs := map[string]bool{}
	unionPaths := map[string]bool{}
	for i := 0; i < topN; i++ {
		for cid := range ranked[i].bucket.cves {
			unionCVEs[cid] = true
		}
		for kid := range ranked[i].bucket.kevs {
			unionKEVs[kid] = true
		}
		for pid := range ranked[i].bucket.attackPaths {
			unionPaths[pid] = true
		}
	}

	cvePct := pctInt(len(unionCVEs), len(openCVESet))
	kevPct := pctInt(len(unionKEVs), len(openKEVSet))
	headline := "No open vulnerable packages require immediate upgrades."
	if topN > 0 {
		parts := []string{}
		if len(openKEVSet) > 0 {
			parts = append(parts, fmt.Sprintf("%d%% of CISA KEVs (%d/%d)", kevPct, len(unionKEVs), len(openKEVSet)))
		}
		if len(openCVESet) > 0 {
			parts = append(parts, fmt.Sprintf("%d%% of open CVEs (%d/%d)", cvePct, len(unionCVEs), len(openCVESet)))
		}
		if totalAttackPaths > 0 && len(unionPaths) > 0 {
			parts = append(parts, fmt.Sprintf("breaks %d/%d live Attack Paths", len(unionPaths), totalAttackPaths))
		}
		headline = fmt.Sprintf("Fixing the top %d package%s eliminates %s.", topN, pluralS(topN), strings.Join(parts, ", "))
	}

	return RemediationImpactSummary{
		TopN: topN, TotalOpenCVEs: len(openCVESet), TotalKEVs: len(openKEVSet), TotalAttackPaths: totalAttackPaths,
		TopNCVEsEliminated: len(unionCVEs), TopNCVEPct: cvePct,
		TopNKEVsEliminated: len(unionKEVs), TopNKEVPct: kevPct,
		TopNAttackPathsBroken: len(unionPaths), Headline: headline,
	}
}

func pickRecommendedFixVersion(candidates []string) string {
	best := ""
	for _, raw := range candidates {
		c := strings.TrimSpace(raw)
		if c == "" {
			continue
		}
		if best == "" || compareSemverStrings(c, best) > 0 {
			best = c
		}
	}
	return best
}

func splitSemverCorePre(v string) (core, pre string) {
	s := strings.TrimSpace(v)
	if len(s) > 0 && (s[0] == 'v' || s[0] == 'V') {
		s = s[1:]
	}
	if plus := strings.IndexByte(s, '+'); plus >= 0 {
		s = s[:plus]
	}
	if dash := strings.IndexByte(s, '-'); dash >= 0 {
		return s[:dash], s[dash+1:]
	}
	return s, ""
}

func compareDotSegments(a, b string) int {
	pa := strings.Split(a, ".")
	pb := strings.Split(b, ".")
	n := len(pa)
	if len(pb) > n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		var sa, sb string
		if i < len(pa) {
			sa = pa[i]
		}
		if i < len(pb) {
			sb = pb[i]
		}
		var na, nb int
		_, ea := fmt.Sscanf(sa, "%d", &na)
		_, eb := fmt.Sscanf(sb, "%d", &nb)
		if ea == nil && eb == nil && na != nb {
			if na > nb {
				return 1
			}
			return -1
		}
		if sa != sb {
			if sa > sb {
				return 1
			}
			return -1
		}
	}
	return 0
}

func compareSemverStrings(a, b string) int {
	coreA, preA := splitSemverCorePre(a)
	coreB, preB := splitSemverCorePre(b)
	if cmp := compareDotSegments(coreA, coreB); cmp != 0 {
		return cmp
	}
	if preA == preB {
		return 0
	}
	if preA == "" {
		return 1
	}
	if preB == "" {
		return -1
	}
	return compareDotSegments(preA, preB)
}

func formatUpgradeCommand(ecosystem, pkg, targetVer string) string {
	pkg = strings.TrimSpace(pkg)
	targetVer = strings.TrimSpace(targetVer)
	ver := targetVer
	if ver == "" {
		ver = "latest"
	}
	switch strings.ToLower(strings.TrimSpace(ecosystem)) {
	case "npm", "javascript", "node":
		return fmt.Sprintf("npm install %s@%s", pkg, ver)
	case "pypi", "python":
		if targetVer != "" {
			return fmt.Sprintf("pip install \"%s>=%s\"", pkg, ver)
		}
		return fmt.Sprintf("pip install --upgrade %s", pkg)
	case "go", "golang":
		if targetVer != "" && !strings.HasPrefix(strings.ToLower(ver), "v") {
			ver = "v" + ver
		}
		return fmt.Sprintf("go get %s@%s && go mod tidy", pkg, ver)
	case "cargo", "rust":
		if targetVer != "" {
			return fmt.Sprintf("cargo update -p %s --precise %s", pkg, ver)
		}
		return fmt.Sprintf("cargo update -p %s", pkg)
	case "maven", "java":
		return fmt.Sprintf("Bump %s to %s in pom.xml / build.gradle", pkg, ver)
	case "rubygems", "ruby":
		return fmt.Sprintf("bundle update %s", pkg)
	case "composer", "php":
		if targetVer != "" {
			return fmt.Sprintf("composer require %s:^%s", pkg, ver)
		}
		return fmt.Sprintf("composer update %s", pkg)
	case "nuget", "dotnet":
		if targetVer != "" {
			return fmt.Sprintf("dotnet add package %s --version %s", pkg, ver)
		}
		return fmt.Sprintf("dotnet add package %s", pkg)
	default:
		return fmt.Sprintf("Upgrade %s -> %s", pkg, ver)
	}
}

func pctInt(num, den int) int {
	if den <= 0 || num <= 0 {
		return 0
	}
	return int(math.Round(float64(num) * 100.0 / float64(den)))
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func pluralS(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}
