package server

import (
	"context"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

func seedDemoSecurityData(ctx context.Context, store *Store, now time.Time) error {
	daysAgo := func(d int) time.Time { return now.Add(-time.Duration(d) * 24 * time.Hour) }
	// Pre-populate well-known real-world CVEs for the seeded packages (OSV.dev / Grype live sync enriches further!)
	seededVulns := []model.VulnerabilityRecord{
		{
			ID:               "CVE-2021-44228",
			Aliases:          []string{"GHSA-jfh8-c2jp-5v3q"},
			Severity:         "CRITICAL",
			CVSSScore:        10.0,
			Summary:          "Apache Log4j2 JNDI remote code execution (Log4Shell)",
			Details:          "Apache Log4j2 2.0-beta9 through 2.15.0 JNDI features used in configuration, log messages, and parameters do not protect against attacker controlled LDAP and other JNDI related endpoints.",
			FixedVersion:     "2.17.1",
			Ecosystem:        "Maven",
			PackageName:      "org.apache.logging.log4j:log4j-core",
			InstalledVersion: "2.14.1",
			PURL:             "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
			Source:           "osv.dev",
			References:       []string{"https://nvd.nist.gov/vuln/detail/CVE-2021-44228", "https://osv.dev/vulnerability/GHSA-jfh8-c2jp-5v3q"},
			PublishedAt:      "2021-12-10T10:15:00Z",
		},
		{
			ID:               "CVE-2022-22965",
			Aliases:          []string{"GHSA-36p3-wjmg-h94x"},
			Severity:         "CRITICAL",
			CVSSScore:        9.8,
			Summary:          "Spring Framework RCE via Data Binding on JDK 9+ (Spring4Shell)",
			Details:          "A Spring MVC or Spring WebFlux application running on JDK 9+ may be vulnerable to remote code execution (RCE) via data binding.",
			FixedVersion:     "5.3.18",
			Ecosystem:        "Maven",
			PackageName:      "org.springframework:spring-core",
			InstalledVersion: "5.3.17",
			PURL:             "pkg:maven/org.springframework/spring-core@5.3.17",
			Source:           "osv.dev",
			References:       []string{"https://nvd.nist.gov/vuln/detail/CVE-2022-22965"},
			PublishedAt:      "2022-04-01T23:15:00Z",
		},
		{
			ID:               "CVE-2023-44487",
			Aliases:          []string{"GHSA-qppj-fm5r-hxr3"},
			Severity:         "HIGH",
			CVSSScore:        7.5,
			Summary:          "HTTP/2 Rapid Reset Attack enabling Denial of Service in Netty",
			Details:          "The HTTP/2 protocol allows a denial of service (server resource consumption) because request cancellation can reset many streams quickly.",
			FixedVersion:     "4.1.100.Final",
			Ecosystem:        "Maven",
			PackageName:      "io.netty:netty-codec-http2",
			InstalledVersion: "4.1.97.Final",
			PURL:             "pkg:maven/io.netty/netty-codec-http2@4.1.97.Final",
			Source:           "osv.dev",
			References:       []string{"https://nvd.nist.gov/vuln/detail/CVE-2023-44487"},
			PublishedAt:      "2023-10-10T14:15:00Z",
		},
		{
			ID:               "CVE-2023-44487",
			Aliases:          []string{"GHSA-qppj-fm5r-hxr3"},
			Severity:         "HIGH",
			CVSSScore:        7.5,
			Summary:          "HTTP/2 Rapid Reset Attack enabling Denial of Service in gRPC-Go",
			Details:          "The HTTP/2 protocol allows a denial of service (server resource consumption) because request cancellation can reset many streams quickly.",
			FixedVersion:     "1.58.3",
			Ecosystem:        "Go",
			PackageName:      "google.golang.org/grpc",
			InstalledVersion: "1.56.2",
			PURL:             "pkg:golang/google.golang.org/grpc@v1.56.2",
			Source:           "osv.dev",
			References:       []string{"https://nvd.nist.gov/vuln/detail/CVE-2023-44487"},
			PublishedAt:      "2023-10-10T14:15:00Z",
		},
		{
			ID:               "CVE-2023-45857",
			Aliases:          []string{"GHSA-wf5p-g6vw-rhxx"},
			Severity:         "MEDIUM",
			CVSSScore:        6.5,
			Summary:          "Axios Cross-Site Request Forgery (CSRF) XSRF-TOKEN exposure",
			Details:          "An issue discovered in Axios 0.8.1 through 1.5.1 inadvertently reveals the confidential XSRF-TOKEN stored in cookies by including it in the HTTP header X-XSRF-TOKEN for every request made to any host.",
			FixedVersion:     "1.6.0",
			Ecosystem:        "npm",
			PackageName:      "axios",
			InstalledVersion: "1.5.1",
			PURL:             "pkg:npm/axios@1.5.1",
			Source:           "osv.dev",
			References:       []string{"https://nvd.nist.gov/vuln/detail/CVE-2023-45857"},
			PublishedAt:      "2023-11-08T00:00:00Z",
		},
		{
			ID:               "CVE-2021-23337",
			Aliases:          []string{"GHSA-35jh-r3h4-6jhm"},
			Severity:         "HIGH",
			CVSSScore:        7.2,
			Summary:          "Lodash Command Injection via template function",
			Details:          "Lodash versions prior to 4.17.21 are vulnerable to Command Injection via the template function.",
			FixedVersion:     "4.17.21",
			Ecosystem:        "npm",
			PackageName:      "lodash",
			InstalledVersion: "4.17.20",
			PURL:             "pkg:npm/lodash@4.17.20",
			Source:           "osv.dev",
			References:       []string{"https://nvd.nist.gov/vuln/detail/CVE-2021-23337"},
			PublishedAt:      "2021-02-15T13:15:00Z",
		},
		{
			ID:               "CVE-2024-34351",
			Aliases:          []string{"GHSA-fr5h-rqp8-jc6g"},
			Severity:         "HIGH",
			CVSSScore:        7.5,
			Summary:          "Next.js Server-Side Request Forgery (SSRF) in Server Actions",
			Details:          "Next.js prior to 14.1.1 allows SSRF via Host header manipulation in Server Actions.",
			FixedVersion:     "14.1.1",
			Ecosystem:        "npm",
			PackageName:      "next",
			InstalledVersion: "13.4.12",
			PURL:             "pkg:npm/next@13.4.12",
			Source:           "osv.dev",
			References:       []string{"https://nvd.nist.gov/vuln/detail/CVE-2024-34351"},
			PublishedAt:      "2024-05-03T16:15:00Z",
		},
		{
			ID:               "CVE-2023-49083",
			Aliases:          []string{"GHSA-jfhm-5ghh-2f97"},
			Severity:         "HIGH",
			CVSSScore:        7.5,
			Summary:          "Python cryptography NULL-pointer dereference when loading PKCS7 certificates",
			Details:          "Calling load_pem_pkcs7_certificates or load_der_pkcs7_certificates could lead to a NULL-pointer dereference and segfault.",
			FixedVersion:     "41.0.6",
			Ecosystem:        "PyPI",
			PackageName:      "cryptography",
			InstalledVersion: "41.0.4",
			PURL:             "pkg:pypi/cryptography@41.0.4",
			Source:           "osv.dev",
			References:       []string{"https://nvd.nist.gov/vuln/detail/CVE-2023-49083"},
			PublishedAt:      "2023-11-28T00:00:00Z",
		},
		{
			ID:               "CVE-2024-22195",
			Aliases:          []string{"GHSA-h5c8-rqwp-cp95"},
			Severity:         "MEDIUM",
			CVSSScore:        6.1,
			Summary:          "Jinja2 XSS vulnerability in xmlattr filter",
			Details:          "Jinja's xmlattr filter allows keys containing spaces, potentially enabling cross-site scripting (XSS).",
			FixedVersion:     "3.1.3",
			Ecosystem:        "PyPI",
			PackageName:      "jinja2",
			InstalledVersion: "3.1.2",
			PURL:             "pkg:pypi/jinja2@3.1.2",
			Source:           "osv.dev",
			References:       []string{"https://nvd.nist.gov/vuln/detail/CVE-2024-22195"},
			PublishedAt:      "2024-01-11T16:15:00Z",
		},
		{
			ID:               "CVE-2020-11022",
			Aliases:          []string{"GHSA-gxr4-xjj5-5px2"},
			Severity:         "MEDIUM",
			CVSSScore:        6.1,
			Summary:          "jQuery XSS vulnerability when passing HTML containing <option> elements to DOM manipulation methods",
			Details:          "In jQuery versions greater than or equal to 1.2 and before 3.5.0, passing HTML from untrusted sources to DOM manipulation methods may execute untrusted code.",
			FixedVersion:     "3.5.0",
			Ecosystem:        "npm",
			PackageName:      "jquery",
			InstalledVersion: "3.4.1",
			PURL:             "pkg:npm/jquery@3.4.1",
			Source:           "osv.dev",
			References:       []string{"https://nvd.nist.gov/vuln/detail/CVE-2020-11022"},
			PublishedAt:      "2020-04-29T22:15:00Z",
		},
		{
			ID:               "CVE-2024-24786",
			Aliases:          []string{"GHSA-8r3f-844c-mc37"},
			Severity:         "MEDIUM",
			CVSSScore:        5.3,
			Summary:          "golang.org/x/net HTTP/2 CONTINUATION frame flood",
			Details:          "An attacker can send an unlimited number of HTTP/2 CONTINUATION frames within a single stream, causing excessive CPU consumption.",
			FixedVersion:     "0.23.0",
			Ecosystem:        "Go",
			PackageName:      "golang.org/x/net",
			InstalledVersion: "0.17.0",
			PURL:             "pkg:golang/golang.org/x/net@v0.17.0",
			Source:           "osv.dev",
			References:       []string{"https://nvd.nist.gov/vuln/detail/CVE-2024-24786"},
			PublishedAt:      "2024-04-03T18:15:00Z",
		},
		{
			ID:               "CVE-2021-26701",
			Aliases:          []string{"GHSA-ghhp-997w-qr28"},
			Severity:         "CRITICAL",
			CVSSScore:        9.8,
			Summary:          ".NET System.Text.Encodings.Web Remote Code Execution vulnerability",
			Details:          "A remote code execution vulnerability exists in .NET Framework and .NET Core due to how text encoding is performed in System.Text.Encodings.Web.",
			FixedVersion:     "4.5.1",
			Ecosystem:        "NuGet",
			PackageName:      "System.Text.Encodings.Web",
			InstalledVersion: "4.5.0",
			PURL:             "pkg:nuget/System.Text.Encodings.Web@4.5.0",
			Source:           "osv.dev",
			References:       []string{"https://nvd.nist.gov/vuln/detail/CVE-2021-26701"},
			PublishedAt:      "2021-02-11T18:15:00Z",
		},
	}

	for _, v := range seededVulns {
		if err := store.UpsertVulnerability(ctx, v); err != nil {
			return err
		}
	}

	// Seed realistic recent drift / change timeline events for the demo landscape
	seededEvents := []ChangeEvent{
		{
			OccurredAt: now.Add(-35 * time.Minute).Format(time.RFC3339),
			AppID:      "unmapped-vm-web04::prod",
			AppName:    "unmapped-vm-web04",
			HostID:     "vmw-legacy-web-04",
			Hostname:   "legacy-web04.corp.internal",
			EventType:  "shadow_detected",
			Severity:   "critical",
			Summary:    "New unmapped shadow process on legacy-web04.corp.internal: php 7.4.33",
			Details:    "Served folder: /var/www/seasonal-promo-2020 (EOL PHP 7.4, deployed >6 yrs ago)",
		},
		{
			OccurredAt: now.Add(-2 * time.Hour).Format(time.RFC3339),
			AppID:      "warehouse-erp-legacy::prod",
			AppName:    "warehouse-erp-legacy",
			HostID:     "vmw-erp-prod-01",
			Hostname:   "dc2-vmw-erp01.corp.internal",
			EventType:  "cert_expiring",
			Severity:   "critical",
			Summary:    "TLS certificate expired on dc2-vmw-erp01.corp.internal:8443 (erp-legacy.corp.internal)",
			Details:    "Expired 4 days ago · weak signature algorithm SHA1-RSA",
		},
		{
			OccurredAt: now.Add(-6 * time.Hour).Format(time.RFC3339),
			AppID:      "order-fulfilment-api::prod",
			AppName:    "order-fulfilment-api",
			HostID:     "k8s-pod-fulfilment-01",
			Hostname:   "order-fulfilment-7f9c8b4d-xk2lm",
			EventType:  "runtime_changed",
			Severity:   "info",
			Summary:    "order-fulfilment-api runtime upgraded on order-fulfilment-7f9c8b4d-xk2lm: kotlin 17.0.9 → 21.0.5",
			Details:    "Served folder: /srv/fulfilment (OpenJDK 21 LTS rollout)",
		},
		{
			OccurredAt: now.Add(-14 * time.Hour).Format(time.RFC3339),
			AppID:      "partner-portal-spa::prod",
			AppName:    "partner-portal-spa",
			HostID:     "vmw-portal-spa-01",
			Hostname:   "dc2-web-portal01.corp.internal",
			EventType:  "sbom_changed",
			Severity:   "warning",
			Summary:    "SBOM changed on dc2-web-portal01.corp.internal (partner-portal-spa): +5 / -0 frontend libs",
			Details:    "Added: jquery@3.4.1, angular@1.8.2, bootstrap@4.5.3, dompurify@2.3.8, lodash@4.17.20",
		},
		{
			OccurredAt: now.Add(-22 * time.Hour).Format(time.RFC3339),
			AppID:      "store-pos-gateway-iis::prod",
			AppName:    "store-pos-gateway-iis",
			HostID:     "win-pos-iis-01",
			Hostname:   "win-pos-iis01.corp.internal",
			EventType:  "process_added",
			Severity:   "warning",
			Summary:    "IIS AppPool discovered on win-pos-iis01.corp.internal: dotnet-framework 4.6.1 (EOL)",
			Details:    `Served folder: C:\inetpub\wwwroot\pos-gateway · CVE-2021-26701 (EPSS 91.4%)`,
		},
	}
	for _, ev := range seededEvents {
		_ = store.RecordChangeEvent(ctx, ev)
	}

	// Seed 2 realistic OpenVEX triage / risk-acceptance statements
	_, _ = store.UpsertVEXStatement(ctx, VEXStatement{
		CVEID:           "CVE-2023-45857",
		AppID:           "loyalty-bff-api::staging",
		Status:          "not_affected",
		Justification:   "vulnerable_code_not_in_execute_path",
		ImpactStatement: "Server-side BFF never transmits browser XSRF cookies to external hosts.",
		Author:          "appsec-triage@example.org",
	})
	_, _ = store.UpsertVEXStatement(ctx, VEXStatement{
		CVEID:           "CVE-2024-24786",
		AppID:           "checkout-gateway::prod",
		Status:          "risk_accepted",
		Justification:   "inline_mitigations_already_exist",
		ImpactStatement: "Edge Envoy ingress enforces HTTP/2 CONTINUATION frame limits; scheduled Go x/net bump next sprint.",
		Author:          "ciso-office@example.org",
		ExpiresAt:       now.Add(60 * 24 * time.Hour).Format("2006-01-02"),
	})

	// Seed 2 realistic Closed-Loop Remediation Campaigns (including a stale_deploy target!)
	seedLog4jCamp, cerr := store.CreateCampaign(ctx, CreateCampaignRequest{
		Title:        "Eliminate Log4Shell (CVE-2021-44228) Across Tier-1",
		Description:  "Zero-tolerance remediation of confirmed-loaded Log4j2 2.14.1 across all Tier-1 JVM workloads with passive production verification.",
		TargetType:   "cve",
		TargetQuery:  "CVE-2021-44228",
		FixedVersion: "2.17.1",
		DueDate:      now.Add(14 * 24 * time.Hour).Format("2006-01-02"),
	}, AccessContext{}, "ciso-office@example.org")
	if cerr == nil && seedLog4jCamp != nil {
		// Transition warehouse-erp-legacy to stale_deploy (PR merged 6 days ago, never deployed!)
		staleState := "stale_deploy"
		prURL := "https://github.com/acme-enterprise/warehouse-erp-legacy/pull/412"
		prNum := 412
		ticket := "SEC-1042"
		note := "Merged in Git 6 days ago (PR #412), but log4j-core 2.14.1 is still loaded in memory on dc2-vmw-erp01.corp.internal."
		_, _ = store.UpdateCampaignOrTarget(ctx, seedLog4jCamp.ID, UpdateCampaignRequest{
			AppID:     "warehouse-erp-legacy::prod",
			State:     &staleState,
			PRURL:     &prURL,
			PRNumber:  &prNum,
			TicketKey: &ticket,
			Notes:     &note,
		}, AccessContext{})
		// Add realistic companion targets showing pr_opened and verified_eliminated states
		tenantID := TenantFromContext(ctx)
		_, _ = store.exec(ctx, `
			INSERT INTO campaign_targets (
				tenant_id, campaign_id, app_id, app_name, environment, team, owner, git_repo,
				current_version, target_version, state, pr_url, pr_number, ticket_key,
				detected_at, pr_merged_at, verified_at, last_seen_in_prod_at, notes
			) VALUES
				(?, ?, 'erp-order-aix::prod', 'erp-order-aix', 'prod', 'supply-chain', 'marcus.chen@example.org',
				 'https://github.com/acme-enterprise/erp-order-aix', 'log4j-core@2.14.1', '2.17.1', 'pr_opened',
				 'https://github.com/acme-enterprise/erp-order-aix/pull/89', 89, 'SEC-1043', ?, '', '', ?, 'Awaiting AIX WebSphere maintenance window.'),
				(?, ?, 'order-fulfilment-api::prod', 'order-fulfilment-api', 'prod', 'fulfilment-eng', 'elena.rossi@example.org',
				 'https://github.com/acme-enterprise/order-fulfilment-api', 'log4j-core@2.17.1', '2.17.1', 'verified_eliminated',
				 'https://github.com/acme-enterprise/order-fulfilment-api/pull/308', 308, 'SEC-1041', ?, ?, ?, '', 'Verified eliminated in production by karon-agent.')
			ON CONFLICT(tenant_id, campaign_id, app_id) DO NOTHING
		`,
			tenantID, seedLog4jCamp.ID, daysAgo(9).Format(time.RFC3339), now.Format(time.RFC3339),
			tenantID, seedLog4jCamp.ID, daysAgo(12).Format(time.RFC3339), daysAgo(5).Format(time.RFC3339), daysAgo(4).Format(time.RFC3339),
		)
	}
	_, _ = store.CreateCampaign(ctx, CreateCampaignRequest{
		Title:        "Post-Quantum & Weak TLS 1.1 Remediation",
		Description:  "Replace RSA-1024 / SHA-1 / TLS 1.1 certificates and EOL OpenSSL 1.0.2 libraries ahead of PCI-DSS 4.0 and NIST PQC milestones.",
		TargetType:   "tls_crypto",
		TargetQuery:  "weak_classic",
		FixedVersion: "ECDSA-256 / TLS 1.3",
		DueDate:      now.Add(30 * 24 * time.Hour).Format("2006-01-02"),
	}, AccessContext{}, "secops-lead@example.org")

	// Seed realistic OpenTelemetry service RPS/error/latency metrics so Attack Paths demonstrate live traffic ranking out of the box
	_, _ = store.UpsertOTelServiceMetrics(ctx, []parsedOTelCandidate{
		{metric: OTelServiceMetric{ServiceName: "storefront-web", AppID: "storefront-web::prod", Environment: "prod", RPS: 2480.5, ErrorRatePct: 0.8, P95LatencyMS: 42.3, Source: "otlp"}},
		{metric: OTelServiceMetric{ServiceName: "order-fulfilment-api", AppID: "order-fulfilment-api::prod", Environment: "prod", RPS: 1420.0, ErrorRatePct: 1.2, P95LatencyMS: 68.4, Source: "otlp"}},
		{metric: OTelServiceMetric{ServiceName: "checkout-gateway", AppID: "checkout-gateway::prod", Environment: "prod", RPS: 890.2, ErrorRatePct: 0.4, P95LatencyMS: 31.5, Source: "otlp"}},
		{metric: OTelServiceMetric{ServiceName: "warehouse-erp-legacy", AppID: "warehouse-erp-legacy::prod", Environment: "prod", RPS: 315.8, ErrorRatePct: 2.9, P95LatencyMS: 412.0, Source: "otlp"}},
		{metric: OTelServiceMetric{ServiceName: "pricing-ml-engine", AppID: "pricing-ml-engine::prod", Environment: "prod", RPS: 64.5, ErrorRatePct: 0.3, P95LatencyMS: 185.0, Source: "otlp"}},
		{metric: OTelServiceMetric{ServiceName: "loyalty-bff-api", AppID: "loyalty-bff-api::staging", Environment: "staging", RPS: 0, ErrorRatePct: 0, P95LatencyMS: 0, Source: "otlp"}},
	})

	// Seed 14-day historical daily_metrics burn-down trend (showing steady EOL & CVE remediation)
	ovNow, _ := store.GetOverview(ctx)
	for offset := 14; offset >= 1; offset-- {
		dt := daysAgo(offset).Format("2006-01-02")
		eolDelta := offset / 3
		cveDelta := offset / 2
		kevDelta := offset / 7
		score := 64 - offset
		if score < 42 {
			score = 42
		}
		tenantID := TenantFromContext(ctx)
		_, _ = store.exec(ctx, `
			INSERT INTO daily_metrics (
				tenant_id, metric_date, total_apps, total_hosts, total_processes, eol_processes, eol_hosts,
				shadow_processes, unique_cves, kev_count, exploitable_cves, expired_certs,
				expiring_certs, high_risk_licenses, avg_hygiene_score, critical_cves, posture_findings
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(tenant_id, metric_date) DO NOTHING
		`, tenantID, dt, ovNow.TotalApps, ovNow.TotalHosts, ovNow.TotalProcesses,
			ovNow.EOLProcesses+eolDelta, ovNow.EOLHosts+(offset/6),
			ovNow.ShadowProcesses+(offset/10), ovNow.UniqueCVEs+cveDelta,
			ovNow.KEVCount+kevDelta, ovNow.ExploitableCVEs+(offset/4),
			ovNow.ExpiredCerts, ovNow.ExpiringCerts+(offset/5),
			ovNow.HighRiskLicenses+(offset/7), score,
			ovNow.SeverityCounts["CRITICAL"]+(offset/3), ovNow.PostureFindings+(offset/4))
	}
	_ = store.RecordDailyMetrics(ctx)

	return nil
}
