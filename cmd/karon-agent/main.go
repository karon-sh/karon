package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/karon-sh/karon/internal/agent"
	"github.com/karon-sh/karon/internal/model"
	"github.com/karon-sh/karon/internal/version"
)

const defaultEnrollDir = "/var/lib/karon/pki"

var applyLandlockFn = agent.ApplyLandlock

type cliOptions struct {
	ShowVersion     bool
	ConfigPath      string
	ServerURL       string
	AppName         string
	EnvName         string
	TeamName        string
	Interval        time.Duration
	ZOSMFURL        string
	ZOSMFUser       string
	ZOSMFPassword   string
	ZOSMFOnly       bool
	ZOSMFInsecure   bool
	VCenterURL      string
	VCenterUser     string
	VCenterPassword string
	VCenterOnly     bool
	VCenterInsecure bool
	AWSRegion       string
	AWSLambdaOnly   bool
	GCPProject      string
	GCPRegion       string
	GCPOnly         bool
	AzureSub        string
	AzureOnly       bool
	AWSPaaSRegion   string
	GCPPaaSProject  string
	AzurePaaSSub    string
	CloudPaaSOnly   bool
	ScanImage       string
	PolicyFailOn    string
	NetConntrack     bool
	ProbeAIVRAM      bool
	ProbeTLSFallback bool
	EnrollToken          string
	EnrollDir            string
	LandlockMode         string
	LandlockEnvAllowRead string
	LandlockAllowRead    string
	Once                 bool
	DryRun               bool
}

func main() {
	os.Exit(run(os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

// configureRuntime pins karon-agent to a single OS thread/core so it never contends with host workloads.
func configureRuntime() int {
	runtime.GOMAXPROCS(1)
	return runtime.GOMAXPROCS(0)
}

func parseCLIFlags(args []string, getenv func(string) string, stderr io.Writer) (*cliOptions, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	fs := flag.NewFlagSet("karon-agent", flag.ContinueOnError)
	if stderr != nil {
		fs.SetOutput(stderr)
	}
	opts := &cliOptions{}
	fs.BoolVar(&opts.ShowVersion, "version", false, "Print karon-agent version and exit")
	fs.StringVar(&opts.ConfigPath, "config", "", "Path to YAML agent configuration file")
	fs.StringVar(&opts.ServerURL, "server", "", "Override karon-server URL (e.g. http://localhost:8080)")
	fs.StringVar(&opts.AppName, "app", "", "Override application name")
	fs.StringVar(&opts.EnvName, "env", "", "Override environment (prod, staging, dev)")
	fs.StringVar(&opts.TeamName, "team", "", "Override owning team")
	fs.DurationVar(&opts.Interval, "interval", 0, "Override scan interval (e.g. 60s, 5m)")
	fs.StringVar(&opts.ZOSMFURL, "zosmf-url", "", "Optional IBM z/OSMF or Zowe REST API URL for agentless mainframe discovery")
	fs.StringVar(&opts.ZOSMFUser, "zosmf-user", getenv("KARON_ZOSMF_USER"), "Read-only IBM z/OSMF username")
	fs.StringVar(&opts.ZOSMFPassword, "zosmf-password", getenv("KARON_ZOSMF_PASSWORD"), "Read-only IBM z/OSMF password")
	fs.BoolVar(&opts.ZOSMFOnly, "zosmf-only", false, "Only poll configured z/OSMF targets (skip local host crawl)")
	fs.BoolVar(&opts.ZOSMFInsecure, "zosmf-insecure", false, "Skip TLS verification for self-signed internal z/OSMF certificates")
	fs.StringVar(&opts.VCenterURL, "vcenter-url", "", "Optional VMware vCenter REST API URL for agentless ESXi/vCenter discovery")
	fs.StringVar(&opts.VCenterUser, "vcenter-user", getenv("KARON_VCENTER_USER"), "Read-only VMware vCenter username")
	fs.StringVar(&opts.VCenterPassword, "vcenter-password", getenv("KARON_VCENTER_PASSWORD"), "Read-only VMware vCenter password")
	fs.BoolVar(&opts.VCenterOnly, "vcenter-only", false, "Only poll configured vCenter targets (skip local host crawl)")
	fs.BoolVar(&opts.VCenterInsecure, "vcenter-insecure", false, "Skip TLS verification for internal vCenter certificates")
	fs.StringVar(&opts.AWSRegion, "aws-region", "", "Optional AWS region to poll AWS Lambda functions agentlessly (e.g. eu-west-2)")
	fs.BoolVar(&opts.AWSLambdaOnly, "aws-lambda-only", false, "Only poll configured AWS Lambda targets (skip local host crawl)")
	fs.StringVar(&opts.GCPProject, "gcp-project", "", "Optional GCP project ID to poll Cloud Functions & Cloud Run agentlessly")
	fs.StringVar(&opts.GCPRegion, "gcp-region", "-", "GCP region for serverless discovery (default '-' for all locations)")
	fs.BoolVar(&opts.GCPOnly, "gcp-only", false, "Only poll configured GCP serverless targets (skip local host crawl)")
	fs.StringVar(&opts.AzureSub, "azure-subscription", "", "Optional Azure Subscription ID to poll Azure Functions & App Service agentlessly")
	fs.BoolVar(&opts.AzureOnly, "azure-only", false, "Only poll configured Azure Functions targets (skip local host crawl)")
	fs.StringVar(&opts.AWSPaaSRegion, "aws-paas", "", "Optional AWS region to poll managed RDS/Aurora, MSK Kafka, ElastiCache, and EKS versions agentlessly")
	fs.StringVar(&opts.GCPPaaSProject, "gcp-paas", "", "Optional GCP project ID to poll Cloud SQL, Memorystore, and GKE versions agentlessly")
	fs.StringVar(&opts.AzurePaaSSub, "azure-paas", "", "Optional Azure Subscription ID to poll Managed PostgreSQL, Redis Cache, and AKS versions agentlessly")
	fs.BoolVar(&opts.CloudPaaSOnly, "cloud-paas-only", false, "Only poll configured managed cloud PaaS targets (skip local host crawl)")
	fs.StringVar(&opts.ScanImage, "scan-image", getenv("KARON_SCAN_IMAGE"), "Pre-deploy CI mode: scan a container image or dir:<path> and evaluate against Karon Runtime Policies")
	fs.StringVar(&opts.PolicyFailOn, "policy-fail-on", "high", "Severity threshold for --scan-image CI gate (critical, high, medium, low)")
	fs.BoolVar(&opts.NetConntrack, "net-conntrack", false, "Opt-in read-only Linux conntrack (/proc/net/nf_conntrack) capture for short-lived outbound TCP flows")
	fs.BoolVar(&opts.ProbeAIVRAM, "probe-ai-vram", false, "Opt-in read-only loopback probe of live Ollama (/api/ps) and vLLM/TGI/LiteLLM (/v1/models) VRAM-loaded models")
	fs.BoolVar(&opts.ProbeTLSFallback, "probe-tls-fallback", false, "Opt-in read-only secondary TLS probe for legacy TLS 1.0/1.1 and classical non-PQC fallback")
	fs.StringVar(&opts.EnrollToken, "enroll-token", getenv("KARON_ENROLL_TOKEN"), "Optional short-lived bootstrap token for 1-click host-scoped mTLS certificate enrollment")
	fs.StringVar(&opts.EnrollDir, "enroll-dir", getenv("KARON_ENROLL_DIR"), "Directory to persist enrolled mTLS client cert/key & CA for zero-restart rotation")
	var cliLandlockMode string
	var cliLandlockAllowRead string
	fs.StringVar(&cliLandlockMode, "landlock", "", "Linux Landlock LSM read-only scoping mode: auto, strict, or off (default: auto)")
	fs.StringVar(&cliLandlockAllowRead, "landlock-allow-read", "", "Comma-separated extra read-only paths allowed under Landlock")
	fs.BoolVar(&opts.Once, "once", false, "Run a single discovery & submission cycle and exit")
	fs.BoolVar(&opts.DryRun, "dry-run", false, "Print discovered snapshot JSON to stdout instead of submitting")

	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	opts.LandlockMode = strings.TrimSpace(cliLandlockMode)
	if opts.LandlockMode == "" {
		opts.LandlockMode = strings.TrimSpace(getenv("KARON_LANDLOCK"))
	}
	opts.LandlockEnvAllowRead = strings.TrimSpace(getenv("KARON_LANDLOCK_ALLOW_READ"))
	opts.LandlockAllowRead = strings.TrimSpace(cliLandlockAllowRead)
	return opts, nil
}

// propagateTargetAppMeta applies explicit CLI --app/--env/--team overrides to all configured remote targets.
func propagateTargetAppMeta(cfg *agent.Config, appName, envName, teamName string) {
	if appName == "" && envName == "" && teamName == "" {
		return
	}
	applyMeta := func(m *model.AppMeta) {
		if appName != "" {
			m.Name = appName
		}
		if envName != "" {
			m.Environment = envName
		}
		if teamName != "" {
			m.Team = teamName
		}
	}
	for i := range cfg.ZOSMFTargets {
		applyMeta(&cfg.ZOSMFTargets[i].App)
	}
	for i := range cfg.VCenterTargets {
		applyMeta(&cfg.VCenterTargets[i].App)
	}
	for i := range cfg.AWSLambdaTargets {
		applyMeta(&cfg.AWSLambdaTargets[i].App)
	}
	for i := range cfg.GCPServerlessTargets {
		applyMeta(&cfg.GCPServerlessTargets[i].App)
	}
	for i := range cfg.AzureFunctionsTargets {
		applyMeta(&cfg.AzureFunctionsTargets[i].App)
	}
	for i := range cfg.CloudPaaSTargets {
		applyMeta(&cfg.CloudPaaSTargets[i].App)
	}
}

// applyCLIOverrides merges explicit CLI flag values on top of YAML/env-loaded agent config.
func applyCLIOverrides(cfg *agent.Config, opts *cliOptions) {
	if opts.ServerURL != "" {
		cfg.ServerURL = strings.TrimRight(strings.TrimSpace(opts.ServerURL), "/")
	}
	if opts.AppName != "" {
		cfg.App.Name = opts.AppName
	}
	if opts.EnvName != "" {
		cfg.App.Environment = opts.EnvName
	}
	if opts.TeamName != "" {
		cfg.App.Team = opts.TeamName
	}
	propagateTargetAppMeta(cfg, opts.AppName, opts.EnvName, opts.TeamName)

	if opts.Interval > 0 {
		cfg.Interval = opts.Interval
	}
	if opts.ZOSMFURL != "" {
		cfg.ZOSMFTargets = append(cfg.ZOSMFTargets, agent.ZOSMFTarget{
			Name:               cfg.App.Name,
			URL:                opts.ZOSMFURL,
			Username:           opts.ZOSMFUser,
			Password:           opts.ZOSMFPassword,
			InsecureSkipVerify: opts.ZOSMFInsecure,
			App:                cfg.App,
		})
	}
	if opts.ZOSMFOnly {
		cfg.ZOSMFOnly = true
	}
	if opts.VCenterURL != "" {
		cfg.VCenterTargets = append(cfg.VCenterTargets, agent.VCenterTarget{
			Name:               cfg.App.Name,
			URL:                opts.VCenterURL,
			Username:           opts.VCenterUser,
			Password:           opts.VCenterPassword,
			InsecureSkipVerify: opts.VCenterInsecure,
			App:                cfg.App,
		})
	}
	if opts.VCenterOnly {
		cfg.VCenterOnly = true
	}
	if opts.AWSRegion != "" {
		cfg.AWSLambdaTargets = append(cfg.AWSLambdaTargets, agent.AWSLambdaTarget{
			Region: opts.AWSRegion,
			App:    cfg.App,
		})
	}
	if opts.AWSLambdaOnly {
		cfg.AWSLambdaOnly = true
	}
	if opts.GCPProject != "" {
		cfg.GCPServerlessTargets = append(cfg.GCPServerlessTargets, agent.GCPServerlessTarget{
			Project: opts.GCPProject,
			Region:  opts.GCPRegion,
			App:     cfg.App,
		})
	}
	if opts.GCPOnly {
		cfg.GCPOnly = true
	}
	if opts.AzureSub != "" {
		cfg.AzureFunctionsTargets = append(cfg.AzureFunctionsTargets, agent.AzureFunctionsTarget{
			SubscriptionID: opts.AzureSub,
			App:            cfg.App,
		})
	}
	if opts.AzureOnly {
		cfg.AzureOnly = true
	}
	if opts.AWSPaaSRegion != "" {
		cfg.CloudPaaSTargets = append(cfg.CloudPaaSTargets, agent.CloudPaaSTarget{Provider: "aws", Region: opts.AWSPaaSRegion, App: cfg.App})
	}
	if opts.GCPPaaSProject != "" {
		cfg.CloudPaaSTargets = append(cfg.CloudPaaSTargets, agent.CloudPaaSTarget{Provider: "gcp", Project: opts.GCPPaaSProject, Region: opts.GCPRegion, App: cfg.App})
	}
	if opts.AzurePaaSSub != "" {
		cfg.CloudPaaSTargets = append(cfg.CloudPaaSTargets, agent.CloudPaaSTarget{Provider: "azure", SubscriptionID: opts.AzurePaaSSub, App: cfg.App})
	}
	if opts.CloudPaaSOnly {
		cfg.CloudPaaSOnly = true
	}
	if opts.NetConntrack {
		cfg.Scan.NetConntrack = true
	}
	if opts.ProbeAIVRAM {
		cfg.Scan.ProbeAIVRAM = true
	}
	if opts.ProbeTLSFallback {
		cfg.Scan.ProbeTLSFallback = true
	}
	if strings.TrimSpace(opts.LandlockMode) != "" {
		cfg.Landlock.Mode = strings.TrimSpace(opts.LandlockMode)
	}
	cfg.Landlock.AllowRead = agent.MergeAllowRead(
		cfg.Landlock.AllowRead,
		agent.ParseAllowReadCSV(opts.LandlockEnvAllowRead),
		agent.ParseAllowReadCSV(opts.LandlockAllowRead),
	)
}

func resolveEnrollDir(enrollDir string) string {
	dir := strings.TrimSpace(enrollDir)
	if dir == "" {
		return defaultEnrollDir
	}
	return dir
}

// applyEnrollResult wires enrolled mTLS paths into cfg and applies server-assigned app metadata
// only when explicit CLI overrides were not provided.
func applyEnrollResult(cfg *agent.Config, res *agent.EnrollResult, opts *cliOptions) {
	cfg.TLS.ClientCert = res.ClientCertPath
	cfg.TLS.ClientKey = res.ClientKeyPath
	if res.CACertPath != "" {
		cfg.TLS.CACert = res.CACertPath
	}
	if res.AppName != "" && opts.AppName == "" {
		cfg.App.Name = res.AppName
	}
	if res.Environment != "" && opts.EnvName == "" {
		cfg.App.Environment = res.Environment
	}
	if res.Team != "" && opts.TeamName == "" {
		cfg.App.Team = res.Team
	}
}

func shouldCrawlLocalHost(cfg *agent.Config) bool {
	return !cfg.ZOSMFOnly && !cfg.VCenterOnly && !cfg.AWSLambdaOnly && !cfg.GCPOnly && !cfg.AzureOnly && !cfg.CloudPaaSOnly
}

type snapshotSubmitter interface {
	Submit(ctx context.Context, snap *model.Snapshot) error
}

func submitOrPrintSnapshot(ctx context.Context, client snapshotSubmitter, serverURL string, dryRun bool, stdout io.Writer, snap *model.Snapshot) error {
	if dryRun {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(snap); err != nil {
			log.Printf("[karon-agent] encode error: %v", err)
			return err
		}
		return nil
	}
	if err := client.Submit(ctx, snap); err != nil {
		log.Printf("[karon-agent] submit failed (%s): %v", snap.AgentID, err)
		return err
	}
	log.Printf("[karon-agent] submitted snapshot (%s) to %s successfully", snap.AgentID, serverURL)
	return nil
}

func runDaemonLoop(ctx context.Context, interval time.Duration, once, dryRun bool, stderr io.Writer, runScan func()) {
	runScan()
	if once || dryRun {
		return
	}

	if stderr != nil {
		fmt.Fprintf(stderr, "[karon-agent] daemon running; scanning every ~%s (±15%% jitter, GOMAXPROCS=1)\n", interval)
	}
	rng := rand.New(rand.NewSource(time.Now().UnixNano()))
	timer := time.NewTimer(jitterDuration(interval, rng))
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			log.Printf("[karon-agent] shutting down cleanly")
			return
		case <-timer.C:
			runScan()
			timer.Reset(jitterDuration(interval, rng))
		}
	}
}

func run(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	return runWithHTTPClient(args, getenv, stdout, stderr, nil)
}

func runWithHTTPClient(args []string, getenv func(string) string, stdout, stderr io.Writer, enrollHTTPClient *http.Client) int {
	// Production safety: keep karon-agent single-core so it never contends with host workloads.
	configureRuntime()
	agentVersion := version.Normalized()

	opts, err := parseCLIFlags(args, getenv, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if opts.ShowVersion {
		fmt.Fprintf(stdout, "karon-agent v%s\n", agentVersion)
		return 0
	}

	cfg, err := agent.LoadConfig(opts.ConfigPath)
	if err != nil {
		fmt.Fprintf(stderr, "karon-agent: %v\n", err)
		return 1
	}
	applyCLIOverrides(cfg, opts)
	if err := initLandlock(cfg, opts); err != nil {
		fmt.Fprintf(stderr, "karon-agent: %v\n", err)
		return 1
	}

	// Optional 1-click bootstrap enrollment: mints host-scoped mTLS client cert & persists under --enroll-dir.
	if strings.TrimSpace(opts.EnrollToken) != "" {
		dir := resolveEnrollDir(opts.EnrollDir)
		hostname, _ := os.Hostname()
		eCtx, eCancel := context.WithTimeout(context.Background(), 20*time.Second)
		res, err := agent.EnrollAgent(eCtx, cfg.ServerURL, opts.EnrollToken, hostname, dir, enrollHTTPClient)
		eCancel()
		if err != nil {
			fmt.Fprintf(stderr, "karon-agent --enroll-token: %v\n", err)
			return 1
		}
		applyEnrollResult(cfg, res, opts)
		log.Printf("[karon-agent] enrolled mTLS identity cn=%s expires=%s dir=%s", res.CommonName, res.NotAfter.Format(time.RFC3339), dir)
	}

	crawler := agent.NewProcessCrawler(cfg)
	sbomCollector := agent.NewSBOMCollector(cfg)
	client, err := agent.NewClientWithTLS(cfg.ServerURL, cfg.APIKey, cfg.TLS)
	if err != nil {
		fmt.Fprintf(stderr, "karon-agent: tls setup error: %v\n", err)
		return 1
	}
	if cfg.SpoolDir != "" {
		client.SetSpoolDir(cfg.SpoolDir)
	}

	// Pre-Deploy CI Image Policy Gate mode (--scan-image)
	if opts.ScanImage != "" {
		ciCtx, ciStop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer ciStop()
		snap, err := agent.ScanContainerImage(ciCtx, opts.ScanImage, cfg, agentVersion)
		if err != nil {
			fmt.Fprintf(stderr, "karon-agent --scan-image: %v\n", err)
			return 1
		}
		if opts.DryRun || cfg.ServerURL == "" {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(snap)
			return 0
		}
		passed, reportBytes, err := client.EvaluateSnapshotPolicy(ciCtx, snap, opts.PolicyFailOn)
		if err != nil {
			fmt.Fprintf(stderr, "karon-agent policy gate error: %v\n", err)
			return 1
		}
		_, _ = stdout.Write(reportBytes)
		if !passed {
			return 2
		}
		return 0
	}

	runDaemon := func(ctx context.Context) {
		submitOrPrint := func(snap *model.Snapshot) {
			_ = submitOrPrintSnapshot(ctx, client, cfg.ServerURL, opts.DryRun, stdout, snap)
		}

		scanCount := 0
		runScan := func() {
			scanCount++
			if scanCount%20 == 0 {
				crawler.ResetCaches()
			}
			// Zero-restart automated mTLS certificate rotation check before expiry
			if dir := strings.TrimSpace(opts.EnrollDir); dir != "" && scanCount%10 == 1 {
				if rotated, rerr := agent.RotateAgentCertIfNeeded(ctx, client, dir, 14*24*time.Hour); rerr != nil {
					log.Printf("[karon-agent] mTLS auto-rotation warning: %v", rerr)
				} else if rotated {
					log.Printf("[karon-agent] rotated mTLS client certificate seamlessly in %s (zero restart)", dir)
				}
			}

			if shouldCrawlLocalHost(cfg) {
				log.Printf("[karon-agent] scanning host=%s app=%s env=%s ...", cfg.AgentID, cfg.App.Name, cfg.App.Environment)

				hostInfo := agent.CollectHostInfo()
				procs, err := crawler.Crawl()
				if err != nil {
					log.Printf("[karon-agent] process crawl error: %v", err)
				}
				tlsCerts := agent.CollectTLSCertsWithOptions(procs, agent.TLSProbeOptions{
					EnableLoopbackProbe: cfg.Scan.ScanTLSCerts,
					EnableEastWestProbe: cfg.Scan.ScanTLSCerts,
					ProbeFallback:       cfg.Scan.ProbeTLSFallback,
				})
				sbom, scannerInfo := sbomCollector.Collect(hostInfo, procs)
				agent.AppendCBOMComponents(&sbom, tlsCerts)
				if cfg.Scan.ProbeAIVRAM {
					agent.ProbeAIVRAM(ctx, procs, &sbom, agent.AIVRAMProbeOptions{})
				}
				findings := agent.AuditHostPosture(hostInfo, procs, tlsCerts)

				snap := &model.Snapshot{
					SchemaVersion:    "1.0",
					AgentID:          cfg.AgentID,
					AgentVersion:     agentVersion,
					CollectedAt:      time.Now().UTC(),
					App:              cfg.App,
					Host:             hostInfo,
					Processes:        procs,
					TLSCerts:         tlsCerts,
					SecurityFindings: findings,
					SBOM:             sbom,
					Scanner:          scannerInfo,
				}

				log.Printf("[karon-agent] discovered os=%s %s arch=%s platform=%s processes=%d tls_certs=%d findings=%d sbom_components=%d syft=%v (%dms)",
					hostInfo.OSName, hostInfo.OSVersion, hostInfo.Arch, hostInfo.Platform,
					len(procs), len(tlsCerts), len(findings), len(sbom.Components), scannerInfo.SyftAvailable, scannerInfo.DurationMS)

				submitOrPrint(snap)
			}

			for _, target := range cfg.ZOSMFTargets {
				log.Printf("[karon-agent] polling IBM z/OSMF target=%s url=%s ...", target.Name, target.URL)
				snap, err := agent.CollectZOSMF(ctx, target, agentVersion)
				if err != nil {
					log.Printf("[karon-agent] z/OSMF poll error (%s): %v", target.URL, err)
					continue
				}
				log.Printf("[karon-agent] discovered z/OS lpar=%s os=%s %s jobs=%d sbom_components=%d (%dms)",
					snap.Host.Hostname, snap.Host.OSName, snap.Host.OSVersion,
					len(snap.Processes), len(snap.SBOM.Components), snap.Scanner.DurationMS)
				submitOrPrint(snap)
			}

			for _, target := range cfg.VCenterTargets {
				log.Printf("[karon-agent] polling VMware vCenter target=%s url=%s ...", target.Name, target.URL)
				snaps, err := agent.CollectVCenter(ctx, target, agentVersion)
				if err != nil {
					log.Printf("[karon-agent] vCenter poll error (%s): %v", target.URL, err)
					continue
				}
				esxiCount := max(len(snaps)-1, 0)
				log.Printf("[karon-agent] discovered vCenter + %d ESXi hosts from %s", esxiCount, target.URL)
				for _, snap := range snaps {
					submitOrPrint(snap)
				}
			}

			for _, target := range cfg.AWSLambdaTargets {
				log.Printf("[karon-agent] polling AWS Lambda region=%s ...", target.Region)
				snap, err := agent.CollectAWSLambda(ctx, target, agentVersion)
				if err != nil {
					log.Printf("[karon-agent] AWS Lambda poll error (%s): %v", target.Region, err)
					continue
				}
				log.Printf("[karon-agent] discovered %d AWS Lambda functions in %s (%dms)",
					len(snap.Processes), target.Region, snap.Scanner.DurationMS)
				submitOrPrint(snap)
			}

			for _, target := range cfg.GCPServerlessTargets {
				log.Printf("[karon-agent] polling GCP Serverless project=%s region=%s ...", target.Project, target.Region)
				snap, err := agent.CollectGCPServerless(ctx, target, agentVersion)
				if err != nil {
					log.Printf("[karon-agent] GCP Serverless poll error (%s/%s): %v", target.Project, target.Region, err)
					continue
				}
				log.Printf("[karon-agent] discovered %d GCP Functions/Cloud Run services in %s (%dms)",
					len(snap.Processes), target.Project, snap.Scanner.DurationMS)
				submitOrPrint(snap)
			}

			for _, target := range cfg.AzureFunctionsTargets {
				log.Printf("[karon-agent] polling Azure Functions subscription=%s ...", target.SubscriptionID)
				snap, err := agent.CollectAzureFunctions(ctx, target, agentVersion)
				if err != nil {
					log.Printf("[karon-agent] Azure Functions poll error (%s): %v", target.SubscriptionID, err)
					continue
				}
				log.Printf("[karon-agent] discovered %d Azure Functions/App Services (%dms)",
					len(snap.Processes), snap.Scanner.DurationMS)
				submitOrPrint(snap)
			}

			for _, target := range cfg.CloudPaaSTargets {
				var (
					snap *model.Snapshot
					err  error
				)
				switch strings.ToLower(strings.TrimSpace(target.Provider)) {
				case "aws":
					log.Printf("[karon-agent] polling AWS managed data services & EKS region=%s ...", target.Region)
					snap, err = agent.CollectAWSManagedDataServices(ctx, target, agentVersion, nil)
				case "gcp":
					log.Printf("[karon-agent] polling GCP Cloud SQL, Memorystore & GKE project=%s ...", target.Project)
					snap, err = agent.CollectGCPManagedDataServices(ctx, target, agentVersion, nil)
				case "azure":
					log.Printf("[karon-agent] polling Azure Managed Data & AKS subscription=%s ...", target.SubscriptionID)
					snap, err = agent.CollectAzureManagedDataServices(ctx, target, agentVersion, nil)
				default:
					continue
				}
				if err != nil {
					log.Printf("[karon-agent] cloud PaaS poll error (%s): %v", target.Provider, err)
					continue
				}
				log.Printf("[karon-agent] discovered %d managed cloud PaaS / K8s control-plane services (%s)",
					len(snap.Processes), target.Provider)
				submitOrPrint(snap)
			}

			// Return transient scan buffers to the OS to keep idle RSS low
			debug.FreeOSMemory()
		}

		runDaemonLoop(ctx, cfg.Interval, opts.Once, opts.DryRun, stderr, runScan)
	}

	// Native Windows Service Control Manager (SCM) lifecycle when installed as a Windows Service
	if !opts.Once && !opts.DryRun && maybeRunAsWindowsService(runDaemon) {
		return 0
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	runDaemon(ctx)
	return 0
}

func initLandlock(cfg *agent.Config, opts *cliOptions) error {
	llMode, err := agent.NormalizeLandlockMode(cfg.Landlock.Mode)
	if err != nil {
		return err
	}
	cfg.Landlock.Mode = llMode

	var effectiveEnrollDir string
	if strings.TrimSpace(opts.EnrollToken) != "" || strings.TrimSpace(opts.EnrollDir) != "" {
		effectiveEnrollDir = resolveEnrollDir(opts.EnrollDir)
	}
	if llMode != agent.LandlockModeOff {
		if err := agent.PrepareLandlockWriteDirs(cfg.SpoolDir, effectiveEnrollDir); err != nil {
			if llMode == agent.LandlockModeStrict {
				return fmt.Errorf("landlock write dir setup: %w", err)
			}
			log.Printf("[karon-agent] warning: landlock write dir setup: %v", err)
		}
	}
	if _, err := applyLandlockFn(cfg, agent.LandlockOptions{
		ConfigPath: opts.ConfigPath,
		EnrollDir:  effectiveEnrollDir,
		ScanImage:  opts.ScanImage,
	}); err != nil {
		return fmt.Errorf("landlock: %w", err)
	}
	return nil
}

func jitterDuration(base time.Duration, rng *rand.Rand) time.Duration {
	if base <= 0 {
		return 60 * time.Second
	}
	// ±15% jitter avoids fleet-wide thundering herds on karon-server
	spread := float64(base) * 0.15
	offset := (rng.Float64()*2 - 1) * spread
	d := time.Duration(float64(base) + offset)
	if d < time.Second {
		return time.Second
	}
	return d
}
