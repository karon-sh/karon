package agent

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDefaultConfigNodeNameOverride(t *testing.T) {
	t.Setenv("NODE_NAME", "worker-eu-west-1a")
	cfg := DefaultConfig()
	if cfg.AgentID != "karon-node-worker-eu-west-1a" {
		t.Fatalf("AgentID = %q, want karon-node-worker-eu-west-1a", cfg.AgentID)
	}
	if cfg.Interval != 60*time.Second || cfg.Scan.MaxSBOMDirs != 25 || cfg.Scan.SyftPath != "syft" {
		t.Fatalf("unexpected defaults: interval=%v maxDirs=%d syft=%q", cfg.Interval, cfg.Scan.MaxSBOMDirs, cfg.Scan.SyftPath)
	}
}

func TestLoadConfigYAMLWithEnvExpansionAndFallbacks(t *testing.T) {
	t.Setenv("TEST_API_KEY", "karon-live-key")
	t.Setenv("TEST_SERVER_URL", "https://karon.corp.internal:8443/")
	t.Setenv("TEST_ZOS_URL", "https://zosmf.corp:10443")
	t.Setenv("TEST_ZOS_USER", "zosro")
	t.Setenv("TEST_ZOS_PASS", "zospw")
	t.Setenv("TEST_ZOS_TOK", "zostok")
	t.Setenv("TEST_VC_URL", "https://vcenter.corp")
	t.Setenv("TEST_VC_USER", "vcro")
	t.Setenv("TEST_VC_PASS", "vcpw")
	t.Setenv("TEST_AWS_AK", "AKIAEXAMPLE123456")
	t.Setenv("TEST_AWS_SK", "secretkey123")
	t.Setenv("TEST_AWS_ST", "sessiontok")
	t.Setenv("TEST_GCP_TOK", "gcptok")
	t.Setenv("TEST_AZ_TOK", "aztok")

	yamlData := `
agent_id: agent-yaml-01
server_url: "${TEST_SERVER_URL}"
api_key: "${TEST_API_KEY}"
interval: 0s
scan:
  max_sbom_dirs: 0
  syft_path: ""
zosmf_targets:
  - name: zos1
    url: "${TEST_ZOS_URL}"
    username: "${TEST_ZOS_USER}"
    password: "${TEST_ZOS_PASS}"
    token: "${TEST_ZOS_TOK}"
vcenter_targets:
  - name: vc1
    url: "${TEST_VC_URL}"
    username: "${TEST_VC_USER}"
    password: "${TEST_VC_PASS}"
aws_lambda_targets:
  - region: eu-west-2
    access_key_id: "${TEST_AWS_AK}"
    secret_access_key: "${TEST_AWS_SK}"
    session_token: "${TEST_AWS_ST}"
gcp_serverless_targets:
  - project: my-proj
    region: europe-west2
    access_token: "${TEST_GCP_TOK}"
azure_functions_targets:
  - subscription_id: sub-123
    access_token: "${TEST_AZ_TOK}"
cloud_paas_targets:
  - provider: aws
    region: eu-west-2
    access_key_id: "${TEST_AWS_AK}"
    secret_access_key: "${TEST_AWS_SK}"
    session_token: "${TEST_AWS_ST}"
    access_token: "${TEST_GCP_TOK}"
`
	cfgPath := filepath.Join(t.TempDir(), "agent.yaml")
	if err := os.WriteFile(cfgPath, []byte(yamlData), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.AgentID != "agent-yaml-01" || cfg.APIKey != "karon-live-key" || cfg.ServerURL != "https://karon.corp.internal:8443" {
		t.Fatalf("unexpected top-level config: id=%q key=%q url=%q", cfg.AgentID, cfg.APIKey, cfg.ServerURL)
	}
	// Fallback defaults restored when YAML specifies zero/empty values
	if cfg.Interval != 60*time.Second || cfg.Scan.MaxSBOMDirs != 25 || cfg.Scan.SyftPath != "syft" {
		t.Fatalf("fallbacks not applied: interval=%v maxDirs=%d syft=%q", cfg.Interval, cfg.Scan.MaxSBOMDirs, cfg.Scan.SyftPath)
	}
	if len(cfg.ZOSMFTargets) != 1 || cfg.ZOSMFTargets[0].Password != "zospw" || cfg.ZOSMFTargets[0].Token != "zostok" {
		t.Fatalf("ZOSMF env expansion failed: %+v", cfg.ZOSMFTargets)
	}
	if len(cfg.VCenterTargets) != 1 || cfg.VCenterTargets[0].Username != "vcro" || cfg.VCenterTargets[0].Password != "vcpw" {
		t.Fatalf("VCenter env expansion failed: %+v", cfg.VCenterTargets)
	}
	if len(cfg.AWSLambdaTargets) != 1 || cfg.AWSLambdaTargets[0].AccessKeyID != "AKIAEXAMPLE123456" || cfg.AWSLambdaTargets[0].SessionToken != "sessiontok" {
		t.Fatalf("AWSLambda env expansion failed: %+v", cfg.AWSLambdaTargets)
	}
	if len(cfg.GCPServerlessTargets) != 1 || cfg.GCPServerlessTargets[0].AccessToken != "gcptok" {
		t.Fatalf("GCPServerless env expansion failed: %+v", cfg.GCPServerlessTargets)
	}
	if len(cfg.AzureFunctionsTargets) != 1 || cfg.AzureFunctionsTargets[0].AccessToken != "aztok" {
		t.Fatalf("AzureFunctions env expansion failed: %+v", cfg.AzureFunctionsTargets)
	}
	if len(cfg.CloudPaaSTargets) != 1 || cfg.CloudPaaSTargets[0].SecretAccessKey != "secretkey123" || cfg.CloudPaaSTargets[0].AccessToken != "gcptok" {
		t.Fatalf("CloudPaaS env expansion failed: %+v", cfg.CloudPaaSTargets)
	}
}

func TestLoadConfigAllEnvOverrides(t *testing.T) {
	t.Setenv("KARON_AGENT_ID", "env-agent-99")
	t.Setenv("KARON_SERVER_URL", "https://env-server.internal///")
	t.Setenv("KARON_API_KEY", "env-api-key")
	t.Setenv("KARON_CA_CERT", "/pki/ca.crt")
	t.Setenv("KARON_CLIENT_CERT", "/pki/client.crt")
	t.Setenv("KARON_CLIENT_KEY", "/pki/client.key")
	t.Setenv("KARON_TLS_INSECURE", "1")
	t.Setenv("KARON_INTERVAL", "30s")
	t.Setenv("KARON_APP_NAME", "orders-svc")
	t.Setenv("KARON_ENV", "prod")
	t.Setenv("KARON_TEAM", "checkout")
	t.Setenv("KARON_OWNER", "alice@corp")
	t.Setenv("KARON_BUSINESS_UNIT", "retail")
	t.Setenv("KARON_CRITICALITY", "tier-1")
	t.Setenv("KARON_SPOOL_DIR", "/var/spool/karon")
	t.Setenv("KARON_NET_CONNTRACK", "true")
	t.Setenv("KARON_ZOSMF_URL", "https://zos.env:10443")
	t.Setenv("KARON_ZOSMF_APP_NAME", "core-banking-zos")
	t.Setenv("KARON_ZOSMF_USER", "u1")
	t.Setenv("KARON_ZOSMF_PASSWORD", "p1")
	t.Setenv("KARON_ZOSMF_TOKEN", "t1")
	t.Setenv("KARON_ZOSMF_INSECURE", "true")
	t.Setenv("KARON_ZOSMF_ONLY", "1")
	t.Setenv("KARON_VCENTER_URL", "https://vc.env")
	t.Setenv("KARON_VCENTER_APP_NAME", "vmware-dc1")
	t.Setenv("KARON_VCENTER_USER", "vcu")
	t.Setenv("KARON_VCENTER_PASSWORD", "vcp")
	t.Setenv("KARON_VCENTER_INSECURE", "1")
	t.Setenv("KARON_VCENTER_ONLY", "true")
	t.Setenv("KARON_AWS_LAMBDA_REGIONS", "eu-west-2, , us-east-1")
	t.Setenv("KARON_AWS_LAMBDA_ENDPOINT", "https://lambda.local")
	t.Setenv("KARON_AWS_LAMBDA_ONLY", "true")
	t.Setenv("KARON_GCP_PROJECT", "gcp-prod")
	t.Setenv("KARON_GCP_REGIONS", "europe-west2, , us-central1")
	t.Setenv("GCP_ACCESS_TOKEN", "gcp-tok")
	t.Setenv("KARON_GCP_ONLY", "1")
	t.Setenv("KARON_AZURE_SUBSCRIPTION_ID", "az-sub-1")
	t.Setenv("AZURE_ACCESS_TOKEN", "az-tok")
	t.Setenv("KARON_AZURE_ONLY", "true")
	t.Setenv("KARON_AWS_PAAS_REGIONS", "eu-west-1, ap-south-1")
	t.Setenv("KARON_GCP_PAAS_PROJECT", "gcp-data")
	t.Setenv("KARON_GCP_PAAS_REGION", "europe-west2")
	t.Setenv("KARON_AZURE_PAAS_SUBSCRIPTION_ID", "az-paas-sub")
	t.Setenv("KARON_CLOUD_PAAS_ONLY", "1")

	cfg, err := LoadConfig("")
	if err != nil {
		t.Fatalf("LoadConfig env: %v", err)
	}
	if cfg.AgentID != "env-agent-99" || cfg.ServerURL != "https://env-server.internal" || cfg.APIKey != "env-api-key" {
		t.Fatalf("core env overrides failed: %+v", cfg)
	}
	if cfg.TLS.CACert != "/pki/ca.crt" || cfg.TLS.ClientCert != "/pki/client.crt" || cfg.TLS.ClientKey != "/pki/client.key" || !cfg.TLS.InsecureSkipVerify {
		t.Fatalf("TLS env overrides failed: %+v", cfg.TLS)
	}
	if cfg.Interval != 30*time.Second || cfg.SpoolDir != "/var/spool/karon" || !cfg.Scan.NetConntrack {
		t.Fatalf("interval/spool/conntrack overrides failed: %v %q %v", cfg.Interval, cfg.SpoolDir, cfg.Scan.NetConntrack)
	}
	if cfg.App.Name != "orders-svc" || cfg.App.Environment != "prod" || cfg.App.Team != "checkout" || cfg.App.Owner != "alice@corp" || cfg.App.BusinessUnit != "retail" || cfg.App.Criticality != "tier-1" {
		t.Fatalf("app meta overrides failed: %+v", cfg.App)
	}
	if len(cfg.ZOSMFTargets) != 1 || cfg.ZOSMFTargets[0].Name != "core-banking-zos" || !cfg.ZOSMFTargets[0].InsecureSkipVerify || !cfg.ZOSMFOnly {
		t.Fatalf("ZOSMF env overrides failed: %+v only=%v", cfg.ZOSMFTargets, cfg.ZOSMFOnly)
	}
	if len(cfg.VCenterTargets) != 1 || cfg.VCenterTargets[0].Name != "vmware-dc1" || !cfg.VCenterTargets[0].InsecureSkipVerify || !cfg.VCenterOnly {
		t.Fatalf("VCenter env overrides failed: %+v only=%v", cfg.VCenterTargets, cfg.VCenterOnly)
	}
	if len(cfg.AWSLambdaTargets) != 2 || cfg.AWSLambdaTargets[0].EndpointURL != "https://lambda.local" || !cfg.AWSLambdaOnly {
		t.Fatalf("AWS Lambda env overrides failed: %+v only=%v", cfg.AWSLambdaTargets, cfg.AWSLambdaOnly)
	}
	if len(cfg.GCPServerlessTargets) != 2 || cfg.GCPServerlessTargets[0].AccessToken != "gcp-tok" || !cfg.GCPOnly {
		t.Fatalf("GCP env overrides failed: %+v only=%v", cfg.GCPServerlessTargets, cfg.GCPOnly)
	}
	if len(cfg.AzureFunctionsTargets) != 1 || cfg.AzureFunctionsTargets[0].SubscriptionID != "az-sub-1" || !cfg.AzureOnly {
		t.Fatalf("Azure env overrides failed: %+v only=%v", cfg.AzureFunctionsTargets, cfg.AzureOnly)
	}
	if len(cfg.CloudPaaSTargets) != 4 || !cfg.CloudPaaSOnly {
		t.Fatalf("CloudPaaS env overrides failed: len=%d only=%v", len(cfg.CloudPaaSTargets), cfg.CloudPaaSOnly)
	}
}

func TestLoadConfigErrorsAndEdgeCases(t *testing.T) {
	// Missing file
	if _, err := LoadConfig(filepath.Join(t.TempDir(), "does-not-exist.yaml")); err == nil {
		t.Fatal("expected error for missing config file")
	}

	// Malformed YAML
	badPath := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(badPath, []byte(":\n\t[broken: yaml"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(badPath); err == nil {
		t.Fatal("expected error for malformed YAML")
	}

	// GCP default region "-" when KARON_GCP_REGIONS unset & invalid KARON_INTERVAL ignored
	t.Setenv("KARON_GCP_PROJECT", "default-reg-proj")
	t.Setenv("KARON_GCP_REGIONS", "")
	t.Setenv("KARON_INTERVAL", "not-a-duration")
	cfg, err := LoadConfig("")
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Interval != 60*time.Second {
		t.Fatalf("invalid KARON_INTERVAL should retain default 60s, got %v", cfg.Interval)
	}
	if len(cfg.GCPServerlessTargets) != 1 || cfg.GCPServerlessTargets[0].Region != "-" {
		t.Fatalf("expected default GCP region '-', got %+v", cfg.GCPServerlessTargets)
	}

	// isValidEnvName edge cases
	for _, bad := range []string{"", "1ABC", "FOO-BAR", "FOO BAR"} {
		if isValidEnvName(bad) {
			t.Fatalf("isValidEnvName(%q) = true, want false", bad)
		}
	}
	for _, good := range []string{"A", "_VAR_1", "KARON_API_KEY"} {
		if !isValidEnvName(good) {
			t.Fatalf("isValidEnvName(%q) = false, want true", good)
		}
	}
}
