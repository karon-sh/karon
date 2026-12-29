package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

// GCPServerlessTarget configures agentless read-only discovery of Google Cloud Functions (v2)
// and Google Cloud Run services in a GCP project/region.
type GCPServerlessTarget struct {
	Name             string        `yaml:"name,omitempty"`
	Project          string        `yaml:"project"`
	Region           string        `yaml:"region"`                       // e.g. europe-west2, us-central1, or "-" for all
	AccessToken      string        `yaml:"access_token,omitempty"`       // Falls back to GCP_ACCESS_TOKEN or GCE/GKE metadata server
	FunctionsBaseURL string        `yaml:"functions_base_url,omitempty"` // Optional test/emulator override
	CloudRunBaseURL  string        `yaml:"cloudrun_base_url,omitempty"`  // Optional test/emulator override
	App              model.AppMeta `yaml:"app"`
}

type gcpFunctionsListResp struct {
	Functions     []gcpFunction `json:"functions"`
	NextPageToken string        `json:"nextPageToken"`
}

type gcpFunction struct {
	Name        string `json:"name"`
	State       string `json:"state"`
	UpdateTime  string `json:"updateTime"`
	Environment string `json:"environment"` // GEN_1 or GEN_2
	BuildConfig struct {
		Runtime    string `json:"runtime"` // e.g. nodejs18, python39, go121, java11, dotnet6
		EntryPoint string `json:"entryPoint"`
	} `json:"buildConfig"`
	ServiceConfig struct {
		URI             string `json:"uri"`
		AvailableMemory string `json:"availableMemory"`
	} `json:"serviceConfig"`
}

type gcpCloudRunListResp struct {
	Services      []gcpCloudRunService `json:"services"`
	NextPageToken string               `json:"nextPageToken"`
}

type gcpCloudRunService struct {
	Name                string `json:"name"`
	URI                 string `json:"uri"`
	UpdateTime          string `json:"updateTime"`
	LatestReadyRevision string `json:"latestReadyRevision"`
	Template            struct {
		Containers []struct {
			Image string `json:"image"`
		} `json:"containers"`
	} `json:"template"`
}

var reGCPRuntime = regexp.MustCompile(`^([a-zA-Z]+)(\d)(\d+)?`)

// CollectGCPServerless performs agentless read-only discovery of Google Cloud Functions & Cloud Run services.
func CollectGCPServerless(ctx context.Context, target GCPServerlessTarget, agentVersion string) (*model.Snapshot, error) {
	httpClient := &http.Client{Timeout: 25 * time.Second}
	return collectGCPServerlessWithClient(ctx, target, agentVersion, httpClient, time.Now().UTC())
}

func collectGCPServerlessWithClient(ctx context.Context, target GCPServerlessTarget, agentVersion string, httpClient *http.Client, now time.Time) (*model.Snapshot, error) {
	start := time.Now()
	project := strings.TrimSpace(firstNonEmpty(target.Project, os.Getenv("GOOGLE_CLOUD_PROJECT"), os.Getenv("GCP_PROJECT")))
	region := strings.TrimSpace(firstNonEmpty(target.Region, os.Getenv("GCP_REGION"), "-"))
	if project == "" {
		return nil, fmt.Errorf("gcp project is empty")
	}

	token := firstNonEmpty(target.AccessToken, os.Getenv("GCP_ACCESS_TOKEN"), os.Getenv("GOOGLE_OAUTH_ACCESS_TOKEN"))
	if token == "" {
		token = fetchGCPMetadataToken(ctx, httpClient)
	}

	fnBase := strings.TrimRight(firstNonEmpty(target.FunctionsBaseURL, "https://cloudfunctions.googleapis.com"), "/")
	runBase := strings.TrimRight(firstNonEmpty(target.CloudRunBaseURL, "https://run.googleapis.com"), "/")

	allFuncs, fnErr := fetchGCPCloudFunctions(ctx, httpClient, token, fnBase, project, region)
	allRunSvcs, runErr := fetchGCPCloudRunServices(ctx, httpClient, token, runBase, project, region)
	if fnErr != nil && runErr != nil {
		return nil, fmt.Errorf("gcp serverless discovery failed (functions: %v; cloudrun: %v)", fnErr, runErr)
	}

	inv := &gcpServerlessInventory{seenComp: make(map[string]bool)}
	inv.appendFunctions(allFuncs)
	inv.appendCloudRunServices(allRunSvcs)

	appMeta := defaultAWSLambdaAppMeta(target.App, firstNonEmpty(target.Name, "gcp-serverless-"+project))
	hostname := fmt.Sprintf("gcp-serverless-%s-%s", project, strings.ReplaceAll(region, "-", "all"))
	if region != "-" {
		hostname = fmt.Sprintf("gcp-serverless-%s-%s", project, region)
	}

	return &model.Snapshot{
		SchemaVersion: "1.0",
		AgentID:       "karon-" + hostname,
		AgentVersion:  agentVersion,
		CollectedAt:   now,
		App:           appMeta,
		Host: model.HostInfo{
			Hostname:      hostname,
			MachineID:     hostname,
			OS:            "linux",
			OSName:        "Google Cloud Serverless",
			OSVersion:     region,
			OSDistro:      "gcp",
			KernelVersion: "serverless",
			Arch:          "serverless",
			Platform:      "gcp-serverless",
		},
		Processes: inv.procs,
		SBOM: model.CycloneDXBOM{
			BOMFormat:   "CycloneDX",
			SpecVersion: "1.5",
			Version:     1,
			Components:  inv.comps,
		},
		Scanner: model.ScannerInfo{
			SyftAvailable: false,
			SyftVersion:   "gcp-serverless-rest-api",
			ScannedPaths:  inv.scannedPaths,
			DurationMS:    time.Since(start).Milliseconds(),
		},
	}, nil
}

func gcpAPIGetJSON(ctx context.Context, httpClient *http.Client, token, fullURL string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("GET %s returned %d: %s", fullURL, resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 16*1024*1024)).Decode(out)
}

func fetchGCPCloudFunctions(ctx context.Context, httpClient *http.Client, token, fnBase, project, region string) ([]gcpFunction, error) {
	var allFuncs []gcpFunction
	pageTok := ""
	for page := 0; page < 20; page++ {
		fnURL := fmt.Sprintf("%s/v2/projects/%s/locations/%s/functions", fnBase, project, region)
		if pageTok != "" {
			fnURL += "?pageToken=" + url.QueryEscape(pageTok)
		}
		var fnResp gcpFunctionsListResp
		if err := gcpAPIGetJSON(ctx, httpClient, token, fnURL, &fnResp); err != nil {
			return allFuncs, err
		}
		allFuncs = append(allFuncs, fnResp.Functions...)
		if fnResp.NextPageToken == "" || fnResp.NextPageToken == pageTok {
			break
		}
		pageTok = fnResp.NextPageToken
	}
	return allFuncs, nil
}

func fetchGCPCloudRunServices(ctx context.Context, httpClient *http.Client, token, runBase, project, region string) ([]gcpCloudRunService, error) {
	var allRunSvcs []gcpCloudRunService
	pageTok := ""
	for page := 0; page < 20; page++ {
		runURL := fmt.Sprintf("%s/v2/projects/%s/locations/%s/services", runBase, project, region)
		if pageTok != "" {
			runURL += "?pageToken=" + url.QueryEscape(pageTok)
		}
		var runResp gcpCloudRunListResp
		if err := gcpAPIGetJSON(ctx, httpClient, token, runURL, &runResp); err != nil {
			return allRunSvcs, err
		}
		allRunSvcs = append(allRunSvcs, runResp.Services...)
		if runResp.NextPageToken == "" || runResp.NextPageToken == pageTok {
			break
		}
		pageTok = runResp.NextPageToken
	}
	return allRunSvcs, nil
}

type gcpServerlessInventory struct {
	procs        []model.ProcessInfo
	comps        []model.CycloneDXComponent
	scannedPaths []string
	seenComp     map[string]bool
}

func (inv *gcpServerlessInventory) addComp(ctype, name, ver, purl, eco, srcDir string) {
	key := purl + "|" + srcDir
	if inv.seenComp[key] {
		return
	}
	inv.seenComp[key] = true
	inv.comps = append(inv.comps, model.CycloneDXComponent{
		BOMRef:  purl,
		Type:    ctype,
		Name:    name,
		Version: ver,
		PURL:    purl,
		Properties: []model.CycloneDXProperty{
			{Name: "karon:ecosystem", Value: eco},
			{Name: "karon:source_dir", Value: srcDir},
			{Name: "karon:scanner", Value: "gcp-serverless-api"},
		},
	})
}

func (inv *gcpServerlessInventory) appendFunctions(allFuncs []gcpFunction) {
	for i, fn := range allFuncs {
		shortName := path.Base(fn.Name)
		rt, rtVer := parseGCPRuntime(fn.BuildConfig.Runtime)
		modTime := parseLambdaTimestamp(fn.UpdateTime)
		served := firstNonEmpty(fn.ServiceConfig.URI, fn.Name)
		inv.scannedPaths = append(inv.scannedPaths, served)

		inv.procs = append(inv.procs, model.ProcessInfo{
			PID:                int32(4000 + i),
			PPID:               1,
			User:               "gcp-functions",
			Name:               shortName,
			Exe:                fn.BuildConfig.Runtime,
			Cmdline:            fmt.Sprintf("gcf:%s runtime=%s entry=%s mem=%s", shortName, fn.BuildConfig.Runtime, fn.BuildConfig.EntryPoint, fn.ServiceConfig.AvailableMemory),
			Cwd:                served,
			ServedDir:          served,
			Entrypoint:         firstNonEmpty(fn.BuildConfig.EntryPoint, shortName),
			Runtime:            rt,
			RuntimeVersion:     rtVer,
			RuntimeDetail:      fmt.Sprintf("Google Cloud Function %s (%s, %s)", fn.BuildConfig.Runtime, firstNonEmpty(fn.Environment, "GEN_2"), firstNonEmpty(fn.ServiceConfig.AvailableMemory, "256M")),
			Framework:          "Google Cloud Functions",
			StartedAt:          modTime,
			ArtifactModifiedAt: modTime,
			AppName:            shortName,
		})
		if rt != "" && rtVer != "" {
			inv.addComp("platform", rt, rtVer, runtimePURL(rt, rtVer), "GCP-Cloud-Functions", served)
		}
	}
}

func (inv *gcpServerlessInventory) appendCloudRunServices(allRunSvcs []gcpCloudRunService) {
	for i, svc := range allRunSvcs {
		shortName := path.Base(svc.Name)
		modTime := parseLambdaTimestamp(svc.UpdateTime)
		img := ""
		if len(svc.Template.Containers) > 0 {
			img = svc.Template.Containers[0].Image
		}
		served := firstNonEmpty(svc.URI, svc.Name)
		inv.scannedPaths = append(inv.scannedPaths, served)

		imgRepo, imgVer := splitContainerImageRef(img)
		inv.procs = append(inv.procs, model.ProcessInfo{
			PID:                int32(4500 + i),
			PPID:               1,
			User:               "gcp-cloudrun",
			Name:               shortName,
			Exe:                img,
			Cmdline:            fmt.Sprintf("cloudrun:%s image=%s rev=%s", shortName, img, path.Base(svc.LatestReadyRevision)),
			Cwd:                served,
			ServedDir:          served,
			Entrypoint:         path.Base(img),
			Runtime:            "container",
			RuntimeVersion:     imgVer,
			RuntimeDetail:      fmt.Sprintf("Google Cloud Run (%s)", img),
			Framework:          "Google Cloud Run",
			StartedAt:          modTime,
			ArtifactModifiedAt: modTime,
			AppName:            shortName,
		})
		if img != "" {
			purl := fmt.Sprintf("pkg:oci/%s@%s", strings.ToLower(path.Base(imgRepo)), url.PathEscape(imgVer))
			inv.addComp("container", img, imgVer, purl, "GCP-Cloud-Run", served)
		}
	}
}

// splitContainerImageRef parses digest-pinned images (repo/svc@sha256:abc or repo/svc:v1@sha256:abc) vs tag-pinned (repo/svc:v1).
func splitContainerImageRef(img string) (repo, ver string) {
	repo = img
	ver = "latest"
	if atIdx := strings.Index(img, "@"); atIdx > 0 {
		repo = img[:atIdx]
		ver = img[atIdx+1:]
		if colonIdx := strings.LastIndex(repo, ":"); colonIdx > strings.LastIndex(repo, "/") {
			repo = repo[:colonIdx]
		}
		return repo, ver
	}
	if idx := strings.LastIndex(img, ":"); idx > strings.LastIndex(img, "/") {
		return img[:idx], img[idx+1:]
	}
	return repo, ver
}

// parseGCPRuntime normalizes GCP Cloud Functions runtime IDs (e.g. "nodejs18" -> "nodejs","18", "python39" -> "python","3.9", "go121" -> "go","1.21").
func parseGCPRuntime(raw string) (string, string) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return "serverless", ""
	}
	switch {
	case strings.HasPrefix(s, "nodejs"):
		return "nodejs", strings.TrimPrefix(s, "nodejs")
	case strings.HasPrefix(s, "python"):
		v := strings.TrimPrefix(s, "python")
		if len(v) >= 2 && !strings.Contains(v, ".") {
			return "python", v[:1] + "." + v[1:]
		}
		return "python", v
	case strings.HasPrefix(s, "go"):
		v := strings.TrimPrefix(s, "go")
		if len(v) >= 2 && !strings.Contains(v, ".") {
			return "go", v[:1] + "." + v[1:]
		}
		return "go", v
	case strings.HasPrefix(s, "java"):
		return "java", strings.TrimPrefix(s, "java")
	case strings.HasPrefix(s, "dotnet"):
		return "dotnet", strings.TrimPrefix(s, "dotnet")
	case strings.HasPrefix(s, "ruby"):
		v := strings.TrimPrefix(s, "ruby")
		if len(v) >= 2 && !strings.Contains(v, ".") {
			return "ruby", v[:1] + "." + v[1:]
		}
		return "ruby", v
	case strings.HasPrefix(s, "php"):
		v := strings.TrimPrefix(s, "php")
		if len(v) >= 2 && !strings.Contains(v, ".") {
			return "php", v[:1] + "." + v[1:]
		}
		return "php", v
	default:
		if m := reGCPRuntime.FindStringSubmatch(s); len(m) >= 3 {
			return m[1], m[2] + m[3]
		}
		return s, ""
	}
}

func fetchGCPMetadataToken(ctx context.Context, httpClient *http.Client) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token", nil)
	if err != nil {
		return ""
	}
	req.Header.Set("Metadata-Flavor", "Google")
	c := *httpClient
	c.Timeout = 2 * time.Second
	resp, err := c.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&tok); err == nil {
		return tok.AccessToken
	}
	return ""
}
