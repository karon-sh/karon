package server

import (
	"context"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
)

const defaultEPSSAPIURL = "https://api.first.org/data/v1/epss"

// EPSSScore holds FIRST.org Exploit Prediction Scoring System probability (0.0-1.0) & percentile.
type EPSSScore struct {
	Score      float64
	Percentile float64
}

// EPSSClient enriches CVE-* identifiers with 30-day exploitation probability from FIRST.org,
// with curated offline baselines so air-gapped & demo environments remain rich without outbound internet.
type EPSSClient struct {
	mu       sync.RWMutex
	baseURL  string
	baseline map[string]EPSSScore
}

func NewEPSSClient() *EPSSClient {
	return &EPSSClient{
		baseURL: defaultEPSSAPIURL,
		baseline: map[string]EPSSScore{
			"CVE-2021-44228": {Score: 0.975, Percentile: 0.999}, // Log4Shell
			"CVE-2022-22965": {Score: 0.972, Percentile: 0.998}, // Spring4Shell
			"CVE-2023-44487": {Score: 0.943, Percentile: 0.994}, // HTTP/2 Rapid Reset
			"CVE-2021-26701": {Score: 0.914, Percentile: 0.991}, // .NET System.Text.Encodings.Web RCE
			"CVE-2024-34351": {Score: 0.428, Percentile: 0.974}, // Next.js SSRF
			"CVE-2021-23337": {Score: 0.186, Percentile: 0.951}, // Lodash Command Injection
			"CVE-2023-45857": {Score: 0.042, Percentile: 0.880}, // Axios CSRF
			"CVE-2023-49083": {Score: 0.029, Percentile: 0.840}, // cryptography NULL deref
			"CVE-2020-11022": {Score: 0.038, Percentile: 0.870}, // jQuery XSS
			"CVE-2024-22195": {Score: 0.015, Percentile: 0.780}, // Jinja2 XSS
			"CVE-2024-24786": {Score: 0.012, Percentile: 0.750}, // x/net HTTP/2 flood
		},
	}
}

// Baseline returns an offline baseline EPSS score when available.
func (c *EPSSClient) Baseline(cveID string) (EPSSScore, bool) {
	if c == nil {
		return EPSSScore{}, false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	sc, ok := c.baseline[strings.ToUpper(strings.TrimSpace(cveID))]
	return sc, ok
}

// ExportBaselines returns a copy of all EPSS scores currently held in the offline baseline map.
func (c *EPSSClient) ExportBaselines() map[string]EPSSScore {
	out := make(map[string]EPSSScore)
	if c == nil {
		return out
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	for k, v := range c.baseline {
		out[k] = v
	}
	return out
}

// ImportBaselines merges EPSS scores from an offline intel bundle into the in-memory baseline map.
func (c *EPSSClient) ImportBaselines(scores map[string]EPSSScore) int {
	if c == nil || len(scores) == 0 {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	count := 0
	for rawID, sc := range scores {
		id := strings.ToUpper(strings.TrimSpace(rawID))
		if id == "" || math.IsNaN(sc.Score) || math.IsInf(sc.Score, 0) || sc.Score < 0 || sc.Score > 1.0 {
			continue
		}
		if math.IsNaN(sc.Percentile) || math.IsInf(sc.Percentile, 0) || sc.Percentile < 0 || sc.Percentile > 1.0 {
			sc.Percentile = 0
		}
		c.baseline[id] = sc
		count++
	}
	return count
}

// FetchBatch queries FIRST.org EPSS API for up to hundreds of CVE-* IDs in batches of 80.
func (c *EPSSClient) FetchBatch(ctx context.Context, client *http.Client, cveIDs []string) (map[string]EPSSScore, error) {
	out := make(map[string]EPSSScore)
	if c == nil {
		return out, nil
	}
	var valid []string
	seen := map[string]bool{}
	for _, id := range cveIDs {
		up := strings.ToUpper(strings.TrimSpace(id))
		if strings.HasPrefix(up, "CVE-") && !seen[up] {
			seen[up] = true
			valid = append(valid, up)
			if base, ok := c.Baseline(up); ok {
				out[up] = base
			}
		}
	}

	c.mu.RLock()
	baseURL := c.baseURL
	c.mu.RUnlock()
	if len(valid) == 0 || baseURL == "" || client == nil {
		return out, nil
	}

	const chunkSize = 80
	for start := 0; start < len(valid); start += chunkSize {
		end := start + chunkSize
		if end > len(valid) {
			end = len(valid)
		}
		reqURL := baseURL + "?cve=" + url.QueryEscape(strings.Join(valid[start:end], ","))
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
		if err != nil {
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			return out, err
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			continue
		}

		var parsed struct {
			Data []struct {
				CVE        string `json:"cve"`
				EPSS       string `json:"epss"`
				Percentile string `json:"percentile"`
			} `json:"data"`
		}
		if json.Unmarshal(body, &parsed) != nil {
			continue
		}
		for _, item := range parsed.Data {
			sc, err1 := strconv.ParseFloat(strings.TrimSpace(item.EPSS), 64)
			pct, err2 := strconv.ParseFloat(strings.TrimSpace(item.Percentile), 64)
			if err1 == nil && err2 == nil &&
				!math.IsNaN(sc) && !math.IsInf(sc, 0) && sc >= 0 && sc <= 1.0 &&
				!math.IsNaN(pct) && !math.IsInf(pct, 0) && pct >= 0 && pct <= 1.0 {
				out[strings.ToUpper(strings.TrimSpace(item.CVE))] = EPSSScore{Score: sc, Percentile: pct}
			}
		}
	}
	return out, nil
}
