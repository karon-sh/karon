package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/karon-sh/karon/internal/model"
)

// CVEEnricher joins collected SBOM components against open CVE databases (OSV.dev & optional Grype).
type CVEEnricher struct {
	store            *Store
	httpClient       *http.Client
	osvBaseURL       string
	notifier         *AlertNotifier
	grypeAvailable   bool
	grypeEnabled     bool
	offlineMode      bool
	grypeWarming     atomic.Bool
	mu               sync.Mutex
	grypeMu          sync.Mutex
	syncing          bool
	resyncPending    bool
	lastSyncAt       time.Time
	lastSyncCount    int
	lastSyncedDigest string
}

func NewCVEEnricher(store *Store) *CVEEnricher {
	_, grypeErr := exec.LookPath("grype")
	return &CVEEnricher{
		store:          store,
		httpClient:     &http.Client{Timeout: 25 * time.Second},
		osvBaseURL:     "https://api.osv.dev",
		grypeAvailable: grypeErr == nil,
		grypeEnabled:   true,
	}
}

// SetNotifier attaches an AlertNotifier to dispatch webhooks when new CRITICAL or CISA KEV CVEs appear.
func (e *CVEEnricher) SetNotifier(n *AlertNotifier) {
	e.mu.Lock()
	e.notifier = n
	e.mu.Unlock()
}

// SetGrypeEnabled toggles whether Anchore Grype is used when installed on the server.
func (e *CVEEnricher) SetGrypeEnabled(enabled bool) {
	e.mu.Lock()
	e.grypeEnabled = enabled
	e.mu.Unlock()
}

// SetOfflineMode enables strict air-gapped mode, disabling all outbound HTTP calls to OSV.dev,
// CISA KEV, FIRST.org EPSS, and Grype DB online updates. Enrichment runs strictly against imported/cached intel.
func (e *CVEEnricher) SetOfflineMode(enabled bool) {
	e.mu.Lock()
	e.offlineMode = enabled
	e.mu.Unlock()
}

// OfflineMode reports whether strict air-gapped offline mode is enabled.
func (e *CVEEnricher) OfflineMode() bool {
	if e == nil {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.offlineMode
}

// SetOSVBaseURL overrides the OSV.dev API endpoint (useful for offline tests or air-gapped mirrors).
func (e *CVEEnricher) SetOSVBaseURL(baseURL string) {
	e.mu.Lock()
	if strings.TrimSpace(baseURL) != "" {
		e.osvBaseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	}
	e.mu.Unlock()
}

// SetHTTPClient overrides the outbound HTTP client used for OSV.dev, KEV, and EPSS enrichment.
func (e *CVEEnricher) SetHTTPClient(c *http.Client) {
	e.mu.Lock()
	if c != nil {
		e.httpClient = c
	}
	e.mu.Unlock()
}

type SyncStatus struct {
	Syncing        bool   `json:"syncing"`
	OfflineMode    bool   `json:"offline_mode,omitempty"`
	GrypeAvailable bool   `json:"grype_available"`
	OSVEnabled     bool   `json:"osv_enabled"`
	LastSyncAt     string `json:"last_sync_at,omitempty"`
	LastMatchCount int    `json:"last_match_count"`
}

func (e *CVEEnricher) Status() SyncStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	st := SyncStatus{
		Syncing:        e.syncing,
		OfflineMode:    e.offlineMode,
		GrypeAvailable: e.grypeAvailable && e.grypeEnabled,
		OSVEnabled:     !e.offlineMode,
		LastMatchCount: e.lastSyncCount,
	}
	if !e.lastSyncAt.IsZero() {
		st.LastSyncAt = e.lastSyncAt.UTC().Format(time.RFC3339)
	}
	return st
}

// WarmupGrypeDB asynchronously downloads/updates the Grype vulnerability DB once on startup
// so subsequent SBOM scans execute cleanly in milliseconds without blocking OSV.dev enrichment.
func (e *CVEEnricher) WarmupGrypeDB(ctx context.Context) {
	e.mu.Lock()
	enabled := e.grypeAvailable && e.grypeEnabled && !e.offlineMode
	e.mu.Unlock()
	if !enabled {
		return
	}
	e.grypeWarming.Store(true)
	go func() {
		defer func() {
			e.grypeWarming.Store(false)
			// Immediately schedule a follow-up CVE sync so Grype enriches all components ingested during warmup.
			e.triggerAsyncSync(true, true)
		}()
		e.grypeMu.Lock()
		defer e.grypeMu.Unlock()
		log.Printf("[cve-enricher] warming up Anchore Grype vulnerability DB...")
		cmdCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()
		if out, err := exec.CommandContext(cmdCtx, "grype", "db", "update", "-q").CombinedOutput(); err != nil {
			log.Printf("[cve-enricher] Grype DB warmup warning: %v (%s)", err, truncateStr(strings.TrimSpace(string(out)), 200))
		} else {
			log.Printf("[cve-enricher] Anchore Grype DB ready")
		}
	}()
}

// TriggerAsyncSync starts a debounced background CVE sync. If a sync is already in progress,
// marks resyncPending so newly-arrived hosts are coalesced into one immediate follow-up pass.
func (e *CVEEnricher) TriggerAsyncSync() {
	e.triggerAsyncSync(false, false)
}

func (e *CVEEnricher) triggerAsyncSync(bypassDebounce, forceScan bool) {
	e.mu.Lock()
	if e.syncing {
		e.resyncPending = true
		e.mu.Unlock()
		return
	}
	if !bypassDebounce && !e.lastSyncAt.IsZero() && time.Since(e.lastSyncAt) < 30*time.Second {
		e.mu.Unlock()
		return
	}
	e.mu.Unlock()

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
		defer cancel()
		if n, err := e.syncAll(ctx, forceScan); err != nil {
			log.Printf("[karon-server] background CVE sync note: %v", err)
		} else if n > 0 {
			log.Printf("[karon-server] background CVE sync enriched %d vulnerability links", n)
		}
	}()
}

// SyncAll queries OSV.dev and Anchore Grype (when installed & enabled) for every distinct component PURL stored in Karon,
// refreshes the CISA KEV catalog, and dispatches optional webhook alerts for new CRITICAL / KEV findings.
func (e *CVEEnricher) SyncAll(ctx context.Context) (int, error) {
	return e.syncAllWithComponents(ctx, true, nil)
}

// SyncComponents enriches a caller-supplied deduplicated slice of components (e.g. union across all
// RLS-isolated tenants in Karon Cloud) into the shared global vulnerabilities & component_vulnerabilities cache.
func (e *CVEEnricher) SyncComponents(ctx context.Context, comps []DistinctQueryComponent) (int, error) {
	return e.syncAllWithComponents(ctx, true, comps)
}

func (e *CVEEnricher) syncAll(ctx context.Context, force bool) (int, error) {
	return e.syncAllWithComponents(ctx, force, nil)
}

type syncRunConfig struct {
	runGrype   bool
	offline    bool
	prevDigest string
	prevSyncAt time.Time
	notifier   *AlertNotifier
}

func (e *CVEEnricher) beginSyncRun() (syncRunConfig, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.syncing {
		e.resyncPending = true
		return syncRunConfig{}, false
	}
	e.syncing = true
	e.resyncPending = false
	useGrype := e.grypeAvailable && e.grypeEnabled
	return syncRunConfig{
		runGrype:   useGrype && !e.grypeWarming.Load(),
		offline:    e.offlineMode,
		prevDigest: e.lastSyncedDigest,
		prevSyncAt: e.lastSyncAt,
		notifier:   e.notifier,
	}, true
}

func (e *CVEEnricher) finishSyncRun(ranFullSync bool, currentDigest string) {
	e.mu.Lock()
	e.syncing = false
	if ranFullSync {
		e.lastSyncAt = time.Now().UTC()
		if currentDigest != "" {
			e.lastSyncedDigest = currentDigest
		}
	}
	shouldResync := e.resyncPending
	e.resyncPending = false
	e.mu.Unlock()
	if shouldResync {
		go func() {
			time.Sleep(2 * time.Second)
			e.triggerAsyncSync(true, false)
		}()
	}
}

func (e *CVEEnricher) syncAllWithComponents(ctx context.Context, force bool, overrideComps []DistinctQueryComponent) (int, error) {
	cfg, acquired := e.beginSyncRun()
	if !acquired {
		return 0, nil
	}
	ranFullSync := false
	currentDigest := ""
	defer func() { e.finishSyncRun(ranFullSync, currentDigest) }()

	comps, err := e.resolveSyncComponents(ctx, overrideComps)
	if err != nil || len(comps) == 0 {
		return 0, err
	}

	currentDigest = computeComponentSyncDigest(comps, cfg.runGrype)
	if !force && cfg.prevDigest != "" && currentDigest == cfg.prevDigest && !cfg.prevSyncAt.IsZero() && time.Since(cfg.prevSyncAt) < 10*time.Minute {
		return 0, nil
	}
	ranFullSync = true

	e.refreshKEVCatalog(ctx, cfg.offline)
	totalMatched, warnings := e.enrichComponentsFromSources(ctx, comps, cfg.offline, cfg.runGrype)
	e.refreshEPSSScores(ctx, cfg.offline)

	e.mu.Lock()
	e.lastSyncCount = totalMatched
	e.mu.Unlock()

	e.dispatchSyncWebhookAlerts(ctx, cfg.notifier)

	if len(warnings) > 0 && totalMatched == 0 {
		return totalMatched, fmt.Errorf("%s", strings.Join(warnings, "; "))
	}
	return totalMatched, nil
}

func (e *CVEEnricher) resolveSyncComponents(ctx context.Context, overrideComps []DistinctQueryComponent) ([]DistinctQueryComponent, error) {
	if overrideComps != nil {
		return overrideComps, nil
	}
	return e.store.ListUniqueQueryableComponents(ctx)
}

func (e *CVEEnricher) refreshKEVCatalog(ctx context.Context, offline bool) {
	kev := e.store.KEV()
	if kev == nil {
		return
	}
	if offline {
		_ = e.store.RefreshKEVFlags(ctx)
		return
	}
	kevCtx, kevCancel := context.WithTimeout(ctx, 15*time.Second)
	defer kevCancel()
	if _, err := kev.Refresh(kevCtx, e.httpClient); err == nil {
		_ = e.store.RefreshKEVFlags(ctx)
	}
}

func (e *CVEEnricher) enrichComponentsFromSources(ctx context.Context, comps []DistinctQueryComponent, offline, runGrype bool) (int, []string) {
	totalMatched := 0
	var warnings []string
	if offline {
		if cached, cerr := e.store.CountMatchedCachedVulns(ctx, comps); cerr == nil {
			totalMatched += cached
		}
	} else {
		osvCtx, osvCancel := context.WithTimeout(ctx, 2*time.Minute)
		osvMatched, osvErr := e.syncWithOSV(osvCtx, comps)
		osvCancel()
		totalMatched += osvMatched
		if osvErr != nil {
			log.Printf("[cve-enricher] OSV.dev sync warning: %v", osvErr)
			warnings = append(warnings, osvErr.Error())
		}
	}
	if runGrype {
		bom := buildConsolidatedBOM(comps)
		gCount, gErr := e.EnrichSBOMWithGrype(ctx, bom)
		totalMatched += gCount
		if gErr != nil {
			log.Printf("[cve-enricher] Grype sync warning: %v", gErr)
			warnings = append(warnings, "grype: "+gErr.Error())
		}
	}
	return totalMatched, warnings
}

func (e *CVEEnricher) refreshEPSSScores(ctx context.Context, offline bool) {
	epss := e.store.EPSS()
	if epss == nil {
		return
	}
	cveIDs, err := e.store.ListAllCVEIDs(ctx)
	if err != nil || len(cveIDs) == 0 {
		return
	}
	if offline {
		localScores := make(map[string]EPSSScore)
		for _, cid := range cveIDs {
			if base, ok := epss.Baseline(cid); ok {
				localScores[cid] = base
			}
		}
		if len(localScores) > 0 {
			_ = e.store.UpdateEPSSScores(ctx, localScores)
		}
		return
	}
	epssCtx, epssCancel := context.WithTimeout(ctx, 15*time.Second)
	defer epssCancel()
	if scores, err := epss.FetchBatch(epssCtx, e.httpClient, cveIDs); err == nil && len(scores) > 0 {
		_ = e.store.UpdateEPSSScores(ctx, scores)
	}
}

func (e *CVEEnricher) dispatchSyncWebhookAlerts(ctx context.Context, notifier *AlertNotifier) {
	if notifier == nil {
		return
	}
	vulns, vErr := e.store.ListVulnerabilities(ctx, "", "", "")
	if vErr != nil {
		return
	}
	alertCtx, alertCancel := context.WithTimeout(ctx, 15*time.Second)
	defer alertCancel()
	if sent, aErr := notifier.NotifyNewCriticalOrKEV(alertCtx, vulns); aErr != nil {
		log.Printf("[cve-enricher] alert webhook warning: %v", aErr)
	} else if sent > 0 {
		log.Printf("[cve-enricher] dispatched webhook alert for %d new CRITICAL/KEV findings", sent)
	}
}

func computeComponentSyncDigest(comps []DistinctQueryComponent, runGrype bool) string {
	purls := make([]string, 0, len(comps))
	for _, c := range comps {
		purls = append(purls, c.PURL+"|"+c.Name+"@"+c.Version)
	}
	sort.Strings(purls)
	h := sha256.New()
	if runGrype {
		h.Write([]byte("grype:1\n"))
	} else {
		h.Write([]byte("grype:0\n"))
	}
	for _, p := range purls {
		h.Write([]byte(p))
		h.Write([]byte("\n"))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func buildConsolidatedBOM(comps []DistinctQueryComponent) model.CycloneDXBOM {
	bom := model.CycloneDXBOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.6",
		Version:     1,
	}
	for _, c := range comps {
		compType := c.Type
		if compType == "" {
			compType = "library"
		}
		bom.Components = append(bom.Components, model.CycloneDXComponent{
			BOMRef:  c.PURL,
			Type:    compType,
			Name:    c.Name,
			Version: c.Version,
			PURL:    c.PURL,
		})
	}
	return bom
}

// EnrichSBOMWithGrype runs Anchore Grype against a CycloneDX SBOM if grype is installed and enabled on the server.
func (e *CVEEnricher) EnrichSBOMWithGrype(ctx context.Context, bom model.CycloneDXBOM) (int, error) {
	e.mu.Lock()
	enabled := e.grypeAvailable && e.grypeEnabled
	e.mu.Unlock()
	if !enabled || len(bom.Components) == 0 {
		return 0, nil
	}

	e.grypeMu.Lock()
	defer e.grypeMu.Unlock()

	raw, err := json.Marshal(bom)
	if err != nil {
		return 0, err
	}
	tmpFile, err := os.CreateTemp("", "karon-sbom-*.cdx.json")
	if err != nil {
		return 0, fmt.Errorf("create temp sbom for grype: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)
	if _, err := tmpFile.Write(raw); err != nil {
		tmpFile.Close()
		return 0, fmt.Errorf("write temp sbom for grype: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return 0, fmt.Errorf("close temp sbom for grype: %w", err)
	}

	cmdCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()

	var stderrBuf bytes.Buffer
	cmd := exec.CommandContext(cmdCtx, "grype", "sbom:"+tmpPath, "-o", "json", "-q")
	cmd.Stderr = &stderrBuf
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderrBuf.String())
		if msg != "" {
			return 0, fmt.Errorf("%w: %s", err, msg)
		}
		return 0, err
	}
	if len(out) == 0 {
		return 0, nil
	}

	records, err := parseGrypeJSON(out)
	if err != nil {
		return 0, err
	}

	count := 0
	for _, rec := range records {
		if err := e.store.UpsertVulnerability(ctx, rec); err == nil {
			count++
		}
	}
	return count, nil
}

func parseGrypeJSON(out []byte) ([]model.VulnerabilityRecord, error) {
	var parsed struct {
		Matches []struct {
			Vulnerability struct {
				ID          string   `json:"id"`
				Severity    string   `json:"severity"`
				Description string   `json:"description"`
				URLs        []string `json:"urls"`
				Fix         struct {
					Versions []string `json:"versions"`
				} `json:"fix"`
				CVSS []struct {
					Metrics struct {
						BaseScore float64 `json:"baseScore"`
					} `json:"metrics"`
				} `json:"cvss"`
			} `json:"vulnerability"`
			Artifact struct {
				Name    string `json:"name"`
				Version string `json:"version"`
				PURL    string `json:"purl"`
				Type    string `json:"type"`
			} `json:"artifact"`
		} `json:"matches"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil {
		return nil, err
	}

	var records []model.VulnerabilityRecord
	for _, m := range parsed.Matches {
		if m.Artifact.PURL == "" || m.Vulnerability.ID == "" {
			continue
		}
		var score float64
		for _, cv := range m.Vulnerability.CVSS {
			if cv.Metrics.BaseScore > score {
				score = cv.Metrics.BaseScore
			}
		}
		fixed := pickRecommendedFixVersion(m.Vulnerability.Fix.Versions)
		records = append(records, model.VulnerabilityRecord{
			ID:               m.Vulnerability.ID,
			Severity:         normalizeSeverity(m.Vulnerability.Severity, score),
			CVSSScore:        score,
			Summary:          truncateStr(m.Vulnerability.Description, 240),
			Details:          m.Vulnerability.Description,
			FixedVersion:     fixed,
			Ecosystem:        m.Artifact.Type,
			PackageName:      m.Artifact.Name,
			InstalledVersion: m.Artifact.Version,
			PURL:             m.Artifact.PURL,
			Source:           "grype",
			References:       m.Vulnerability.URLs,
		})
	}
	return records, nil
}

// --- OSV.dev Batch API Client ---

type osvBatchReq struct {
	Queries []osvQuery `json:"queries"`
}

type osvQuery struct {
	Package *osvPackage `json:"package,omitempty"`
	Version string      `json:"version,omitempty"`
}

type osvPackage struct {
	PURL      string `json:"purl,omitempty"`
	Name      string `json:"name,omitempty"`
	Ecosystem string `json:"ecosystem,omitempty"`
}

type osvBatchResp struct {
	Results []struct {
		Vulns []struct {
			ID string `json:"id"`
		} `json:"vulns"`
	} `json:"results"`
}

type osvVulnDetail struct {
	ID         string   `json:"id"`
	Aliases    []string `json:"aliases"`
	Summary    string   `json:"summary"`
	Details    string   `json:"details"`
	Published  string   `json:"published"`
	References []struct {
		URL string `json:"url"`
	} `json:"references"`
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
	Affected []struct {
		Package *osvPackage `json:"package,omitempty"`
		Ranges  []struct {
			Events []struct {
				Fixed string `json:"fixed"`
			} `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
}

type osvVulnMatch struct {
	comp   DistinctQueryComponent
	vulnID string
}

func filterAndPrioritizeOSVComponents(comps []DistinctQueryComponent) []DistinctQueryComponent {
	var appComps, osComps []DistinctQueryComponent
	for _, c := range comps {
		p := strings.TrimSpace(c.PURL)
		if p == "" || strings.HasPrefix(p, "pkg:generic/") || strings.Contains(p, "/unknown/") {
			continue
		}
		if strings.HasPrefix(p, "pkg:deb/") || strings.HasPrefix(p, "pkg:rpm/") || strings.HasPrefix(p, "pkg:apk/") {
			osComps = append(osComps, c)
		} else {
			appComps = append(appComps, c)
		}
	}
	return append(appComps, osComps...)
}

func (e *CVEEnricher) queryOSVBatchChunk(ctx context.Context, chunk []DistinctQueryComponent, batchNum, totalBatches int) ([]osvVulnMatch, error) {
	reqPayload := osvBatchReq{Queries: make([]osvQuery, len(chunk))}
	for i, c := range chunk {
		reqPayload.Queries[i] = osvQuery{Package: &osvPackage{PURL: c.PURL}}
	}
	bodyBytes, _ := json.Marshal(reqPayload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.osvBaseURL+"/v1/querybatch", bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := e.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("osv querybatch (batch %d/%d): %w", batchNum, totalBatches, err)
	}
	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("osv querybatch status %d", resp.StatusCode)
	}
	var batchResp osvBatchResp
	if err := json.Unmarshal(respBytes, &batchResp); err != nil {
		return nil, err
	}
	var chunkMatches []osvVulnMatch
	for i, r := range batchResp.Results {
		if i >= len(chunk) {
			break
		}
		for _, v := range r.Vulns {
			chunkMatches = append(chunkMatches, osvVulnMatch{comp: chunk[i], vulnID: v.ID})
		}
	}
	return chunkMatches, nil
}

func (e *CVEEnricher) fetchOSVDetailsConcurrently(ctx context.Context, toFetch []string) map[string]*osvVulnDetail {
	detailsCache := map[string]*osvVulnDetail{}
	if len(toFetch) == 0 {
		return detailsCache
	}
	workers := minInt(8, len(toFetch))
	jobs := make(chan string, len(toFetch))
	for _, vid := range toFetch {
		jobs <- vid
	}
	close(jobs)

	var (
		cacheMu sync.Mutex
		wg      sync.WaitGroup
	)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for vid := range jobs {
				if ctx.Err() != nil {
					return
				}
				if d, err := e.fetchOSVVuln(ctx, vid); err == nil && d != nil {
					cacheMu.Lock()
					detailsCache[vid] = d
					cacheMu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	return detailsCache
}

func (e *CVEEnricher) syncWithOSV(ctx context.Context, comps []DistinctQueryComponent) (int, error) {
	queryComps := filterAndPrioritizeOSVComponents(comps)
	if len(queryComps) == 0 {
		return 0, nil
	}

	const batchSize = 100
	totalBatches := (len(queryComps) + batchSize - 1) / batchSize
	var matches []osvVulnMatch
	uniqueVulnIDs := map[string]bool{}

	for start := 0; start < len(queryComps); start += batchSize {
		end := minInt(start+batchSize, len(queryComps))
		chunkMatches, err := e.queryOSVBatchChunk(ctx, queryComps[start:end], start/batchSize+1, totalBatches)
		if err != nil {
			if len(matches) > 0 {
				log.Printf("[cve-enricher] %v (keeping %d matches from prior batches)", err, len(matches))
				break
			}
			return 0, err
		}
		for _, m := range chunkMatches {
			matches = append(matches, m)
			uniqueVulnIDs[m.vulnID] = true
		}
	}

	freshMap, _ := e.store.ListFreshVulnerabilityIDs(ctx, 24*time.Hour)
	var toFetch []string
	for vid := range uniqueVulnIDs {
		if _, cached := freshMap[vid]; !cached {
			toFetch = append(toFetch, vid)
		}
	}
	detailsCache := e.fetchOSVDetailsConcurrently(ctx, toFetch)

	saved := 0
	for _, m := range matches {
		if d, ok := detailsCache[m.vulnID]; ok {
			if err := e.store.UpsertVulnerability(ctx, osvDetailToRecord(d, m.comp)); err == nil {
				saved++
			}
			continue
		}
		if canonicalID, ok := freshMap[m.vulnID]; ok {
			if err := e.store.LinkComponentVulnerability(ctx, m.comp, canonicalID); err == nil {
				saved++
			}
		}
	}
	return saved, nil
}

func (e *CVEEnricher) fetchOSVVuln(ctx context.Context, id string) (*osvVulnDetail, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, e.osvBaseURL+"/v1/vulns/"+url.PathEscape(id), nil)
	if err != nil {
		return nil, err
	}
	resp, err := e.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("osv vuln %s status %d", id, resp.StatusCode)
	}
	var detail osvVulnDetail
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&detail); err != nil {
		return nil, err
	}
	return &detail, nil
}

func osvDetailToRecord(d *osvVulnDetail, comp DistinctQueryComponent) model.VulnerabilityRecord {
	primaryID := d.ID
	aliases := append([]string{}, d.Aliases...)
	// Prefer CVE-* as primary display ID if present in aliases
	for _, a := range d.Aliases {
		if strings.HasPrefix(a, "CVE-") {
			primaryID = a
			aliases = append(aliases, d.ID)
			break
		}
	}

	var score float64
	for _, s := range d.Severity {
		if v, ok := parseOSVScore(s.Score); ok && v > score {
			score = v
		}
	}

	sev := normalizeSeverity(d.DatabaseSpecific.Severity, score)
	if score == 0 {
		switch sev {
		case "CRITICAL":
			score = 9.5
		case "HIGH":
			score = 7.8
		case "MEDIUM":
			score = 5.5
		case "LOW":
			score = 3.1
		}
	}

	fixed := extractOSVFixedVersion(d, comp)

	var refs []string
	for _, r := range d.References {
		u := strings.TrimSpace(r.URL)
		if u == "" {
			continue
		}
		refs = append(refs, u)
		if len(refs) >= 5 {
			break
		}
	}

	summary := d.Summary
	if summary == "" {
		summary = truncateStr(d.Details, 200)
	}

	return model.VulnerabilityRecord{
		ID:               primaryID,
		Aliases:          dedupeStrings(aliases, primaryID),
		Severity:         sev,
		CVSSScore:        score,
		Summary:          summary,
		Details:          truncateStr(d.Details, 1200),
		FixedVersion:     fixed,
		Ecosystem:        comp.Ecosystem,
		PackageName:      comp.Name,
		InstalledVersion: comp.Version,
		PURL:             comp.PURL,
		Source:           "osv.dev",
		References:       refs,
		PublishedAt:      d.Published,
	}
}

// parseOSVScore parses either a plain numeric CVSS score ("9.8") or a CVSS v3.0/v3.1
// vector string ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H") into a base score in [0, 10].
func parseOSVScore(raw string) (float64, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, false
	}
	if v, err := strconv.ParseFloat(s, 64); err == nil {
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > 10.0 {
			return 0, false
		}
		return v, true
	}
	return parseCVSSv3BaseScore(s)
}

// parseCVSSv3BaseScore computes the FIRST.org CVSS v3.0 / v3.1 Base Score from a vector string.
func parseCVSSv3BaseScore(vector string) (float64, bool) {
	v := strings.TrimSpace(vector)
	if !strings.HasPrefix(v, "CVSS:3.1/") && !strings.HasPrefix(v, "CVSS:3.0/") {
		return 0, false
	}
	metrics := map[string]string{}
	for _, part := range strings.Split(v[len("CVSS:3.1/"):], "/") {
		k, val, ok := strings.Cut(part, ":")
		if !ok {
			continue
		}
		metrics[k] = val
	}

	avWeights := map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
	acWeights := map[string]float64{"L": 0.77, "H": 0.44}
	uiWeights := map[string]float64{"N": 0.85, "R": 0.62}
	ciaWeights := map[string]float64{"H": 0.56, "L": 0.22, "N": 0.0}

	av, okAV := avWeights[metrics["AV"]]
	ac, okAC := acWeights[metrics["AC"]]
	ui, okUI := uiWeights[metrics["UI"]]
	c, okC := ciaWeights[metrics["C"]]
	i, okI := ciaWeights[metrics["I"]]
	a, okA := ciaWeights[metrics["A"]]
	scope := metrics["S"]
	if !okAV || !okAC || !okUI || !okC || !okI || !okA || (scope != "U" && scope != "C") {
		return 0, false
	}

	var pr float64
	switch metrics["PR"] {
	case "N":
		pr = 0.85
	case "L":
		if scope == "C" {
			pr = 0.68
		} else {
			pr = 0.62
		}
	case "H":
		if scope == "C" {
			pr = 0.50
		} else {
			pr = 0.27
		}
	default:
		return 0, false
	}

	iss := 1.0 - (1.0-c)*(1.0-i)*(1.0-a)
	var impact float64
	if scope == "U" {
		impact = 6.42 * iss
	} else {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	if impact <= 0 {
		return 0, true
	}
	exploitability := 8.22 * av * ac * pr * ui
	var raw float64
	if scope == "U" {
		raw = math.Min(impact+exploitability, 10.0)
	} else {
		raw = math.Min(1.08*(impact+exploitability), 10.0)
	}
	return cvssRoundup(raw), true
}

// cvssRoundup implements the FIRST.org CVSS v3.1 Appendix A Roundup function.
func cvssRoundup(x float64) float64 {
	intInput := math.Round(x * 100000)
	if int(intInput)%10000 == 0 {
		return intInput / 100000.0
	}
	return (math.Floor(intInput/10000.0) + 1) / 10.0
}

func extractOSVFixedVersion(d *osvVulnDetail, comp DistinctQueryComponent) string {
	var matched, unscoped []string
	for _, aff := range d.Affected {
		isUnscoped := aff.Package == nil || (strings.TrimSpace(aff.Package.PURL) == "" && strings.TrimSpace(aff.Package.Name) == "")
		isMatch := !isUnscoped && osvPackageMatchesComponent(aff.Package, comp)
		if !isMatch && !isUnscoped {
			continue
		}
		for _, rng := range aff.Ranges {
			for _, ev := range rng.Events {
				if fix := strings.TrimSpace(ev.Fixed); fix != "" {
					if isMatch {
						matched = append(matched, fix)
					} else {
						unscoped = append(unscoped, fix)
					}
				}
			}
		}
	}
	if len(matched) > 0 {
		return pickRecommendedFixVersion(matched)
	}
	if len(unscoped) > 0 {
		return pickRecommendedFixVersion(unscoped)
	}
	return ""
}

func osvPackageMatchesComponent(pkg *osvPackage, comp DistinctQueryComponent) bool {
	if pkg == nil {
		return false
	}
	if pkg.PURL != "" && comp.PURL != "" && strings.EqualFold(stripPURLVersion(pkg.PURL), stripPURLVersion(comp.PURL)) {
		return true
	}
	if pkg.Name != "" && comp.Name != "" && strings.EqualFold(strings.TrimSpace(pkg.Name), strings.TrimSpace(comp.Name)) {
		pe := normalizeOSVEcosystem(pkg.Ecosystem)
		ce := normalizeOSVEcosystem(comp.Ecosystem)
		if pe == "" || ce == "" || pe == ce {
			return true
		}
	}
	return false
}

func stripPURLVersion(purl string) string {
	s := strings.TrimSpace(purl)
	if idx := strings.IndexAny(s, "?#"); idx >= 0 {
		s = s[:idx]
	}
	if idx := strings.LastIndex(s, "@"); idx >= 0 {
		// Ensure '@' is after the package name (not part of an npm @scope before '/').
		if slash := strings.LastIndex(s, "/"); idx > slash {
			s = s[:idx]
		}
	}
	return s
}

func normalizeOSVEcosystem(eco string) string {
	switch strings.ToLower(strings.TrimSpace(eco)) {
	case "go", "golang":
		return "golang"
	case "pypi", "python":
		return "pypi"
	case "npm", "nodejs":
		return "npm"
	case "maven", "java":
		return "maven"
	case "nuget", "dotnet":
		return "nuget"
	case "crates.io", "cargo", "rust":
		return "cargo"
	case "rubygems", "gem", "ruby":
		return "rubygems"
	case "packagist", "composer", "php":
		return "composer"
	default:
		return strings.ToLower(strings.TrimSpace(eco))
	}
}

func normalizeSeverity(raw string, score float64) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "CRITICAL":
		return "CRITICAL"
	case "HIGH":
		return "HIGH"
	case "MODERATE", "MEDIUM":
		return "MEDIUM"
	case "LOW":
		return "LOW"
	}
	switch {
	case score >= 9.0:
		return "CRITICAL"
	case score >= 7.0:
		return "HIGH"
	case score >= 4.0:
		return "MEDIUM"
	case score > 0:
		return "LOW"
	default:
		return "MEDIUM"
	}
}

func dedupeStrings(in []string, exclude string) []string {
	seen := map[string]bool{exclude: true}
	var out []string
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func truncateStr(s string, max int) string {
	if max <= 0 {
		if len(s) == 0 {
			return ""
		}
		return "..."
	}
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}
