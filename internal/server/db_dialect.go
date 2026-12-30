package server

import (
	"strconv"
	"strings"
)

type dbDialect string

const (
	dialectSQLite   dbDialect = "sqlite"
	dialectPostgres dbDialect = "postgres"
)

func isPostgresDSN(dsn string) bool {
	lower := strings.ToLower(strings.TrimSpace(dsn))
	return strings.HasPrefix(lower, "postgres://") ||
		strings.HasPrefix(lower, "postgresql://") ||
		(strings.Contains(lower, "host=") && strings.Contains(lower, "dbname="))
}

// rebindSQL converts SQLite-style '?' positional placeholders into PostgreSQL '$1, $2, ...'
// placeholders while ignoring '?' characters inside single-quoted string literals,
// double-quoted identifiers, dollar-quoted strings, and SQL line/block comments.
func rebindSQL(dialect dbDialect, query string) string {
	if dialect != dialectPostgres || !strings.ContainsRune(query, '?') {
		return query
	}
	var b strings.Builder
	b.Grow(len(query) + 16)
	paramIdx := 1
	for i := 0; i < len(query); {
		if next, ok := scanSQLOpaqueToken(query, i); ok {
			b.WriteString(query[i:next])
			i = next
			continue
		}
		if query[i] == '?' {
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(paramIdx))
			paramIdx++
			i++
			continue
		}
		b.WriteByte(query[i])
		i++
	}
	return b.String()
}

func scanSQLOpaqueToken(query string, i int) (int, bool) {
	ch := query[i]
	n := len(query)
	switch {
	case (ch == 'E' || ch == 'e') && i+1 < n && query[i+1] == '\'' && (i == 0 || !isSQLIdentChar(query[i-1])):
		return scanSQLEscapeString(query, i), true
	case ch == '\'' || ch == '"':
		return scanSQLQuotedLiteral(query, i, ch), true
	case ch == '-' && i+1 < n && query[i+1] == '-':
		return scanSQLLineComment(query, i), true
	case ch == '/' && i+1 < n && query[i+1] == '*':
		return scanSQLBlockComment(query, i), true
	case ch == '$':
		return scanSQLDollarQuoted(query, i)
	default:
		return i, false
	}
}

func scanSQLEscapeString(query string, start int) int {
	n := len(query)
	i := start + 2
	for i < n {
		if query[i] == '\\' && i+1 < n {
			i += 2
			continue
		}
		if query[i] == '\'' {
			if i+1 < n && query[i+1] == '\'' {
				i += 2
				continue
			}
			return i + 1
		}
		i++
	}
	return n
}

func scanSQLQuotedLiteral(query string, start int, quote byte) int {
	n := len(query)
	i := start + 1
	for i < n {
		if query[i] == quote {
			if i+1 < n && query[i+1] == quote {
				i += 2
				continue
			}
			return i + 1
		}
		i++
	}
	return n
}

func scanSQLLineComment(query string, start int) int {
	i := start + 2
	for i < len(query) && query[i] != '\n' {
		i++
	}
	return i
}

func scanSQLBlockComment(query string, start int) int {
	n := len(query)
	i := start + 2
	depth := 1
	for i < n && depth > 0 {
		if query[i] == '/' && i+1 < n && query[i+1] == '*' {
			depth++
			i += 2
		} else if query[i] == '*' && i+1 < n && query[i+1] == '/' {
			depth--
			i += 2
		} else {
			i++
		}
	}
	return i
}

func scanSQLDollarQuoted(query string, start int) (int, bool) {
	tag, ok := matchDollarQuoteTag(query[start:])
	if !ok {
		return start, false
	}
	afterTag := start + len(tag)
	if end := strings.Index(query[afterTag:], tag); end >= 0 {
		return afterTag + end + len(tag), true
	}
	return len(query), true
}

func isSQLIdentChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}

func matchDollarQuoteTag(s string) (string, bool) {
	if len(s) < 2 || s[0] != '$' {
		return "", false
	}
	if s[1] == '$' {
		return "$$", true
	}
	c := s[1]
	if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_') {
		return "", false
	}
	for i := 2; i < len(s); i++ {
		ch := s[i]
		if ch == '$' {
			return s[:i+1], true
		}
		if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_') {
			return "", false
		}
	}
	return "", false
}

// schemaStatements returns dialect-appropriate DDL statements for SQLite and PostgreSQL.
func schemaStatements(dialect dbDialect) []string {
	autoPK := "INTEGER PRIMARY KEY AUTOINCREMENT"
	bigInt := "INTEGER"
	floatType := "REAL"
	if dialect == dialectPostgres {
		autoPK = "BIGSERIAL PRIMARY KEY"
		bigInt = "BIGINT"
		floatType = "DOUBLE PRECISION"
	}

	return []string{
		`CREATE TABLE IF NOT EXISTS apps (
			tenant_id TEXT NOT NULL DEFAULT 'default',
			id TEXT NOT NULL,
			name TEXT NOT NULL,
			environment TEXT NOT NULL,
			team TEXT NOT NULL DEFAULT '',
			owner TEXT NOT NULL DEFAULT '',
			business_unit TEXT NOT NULL DEFAULT '',
			criticality TEXT NOT NULL DEFAULT 'tier-2',
			tags_json TEXT NOT NULL DEFAULT '{}',
			last_seen_at TEXT NOT NULL,
			PRIMARY KEY (tenant_id, id)
		)`,
		`CREATE TABLE IF NOT EXISTS hosts (
			tenant_id TEXT NOT NULL DEFAULT 'default',
			id TEXT NOT NULL,
			hostname TEXT NOT NULL,
			os TEXT NOT NULL DEFAULT '',
			os_name TEXT NOT NULL DEFAULT '',
			os_version TEXT NOT NULL DEFAULT '',
			os_distro TEXT NOT NULL DEFAULT '',
			kernel_version TEXT NOT NULL DEFAULT '',
			arch TEXT NOT NULL DEFAULT '',
			platform TEXT NOT NULL DEFAULT '',
			container_id TEXT NOT NULL DEFAULT '',
			k8s_namespace TEXT NOT NULL DEFAULT '',
			k8s_pod TEXT NOT NULL DEFAULT '',
			k8s_node TEXT NOT NULL DEFAULT '',
			ip_addresses_json TEXT NOT NULL DEFAULT '[]',
			cpus INTEGER NOT NULL DEFAULT 0,
			memory_mb ` + bigInt + ` NOT NULL DEFAULT 0,
			last_seen_at TEXT NOT NULL,
			PRIMARY KEY (tenant_id, id)
		)`,
		`CREATE TABLE IF NOT EXISTS snapshots (
			id ` + autoPK + `,
			tenant_id TEXT NOT NULL DEFAULT 'default',
			agent_id TEXT NOT NULL,
			app_id TEXT NOT NULL,
			host_id TEXT NOT NULL,
			collected_at TEXT NOT NULL,
			syft_available INTEGER NOT NULL DEFAULT 0,
			syft_version TEXT NOT NULL DEFAULT '',
			duration_ms ` + bigInt + ` NOT NULL DEFAULT 0,
			raw_sbom_json TEXT NOT NULL DEFAULT '{}',
			sbom_sha256 TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE TABLE IF NOT EXISTS processes (
			id ` + autoPK + `,
			tenant_id TEXT NOT NULL DEFAULT 'default',
			app_id TEXT NOT NULL,
			host_id TEXT NOT NULL,
			pid INTEGER NOT NULL,
			ppid INTEGER NOT NULL DEFAULT 0,
			user_name TEXT NOT NULL DEFAULT '',
			name TEXT NOT NULL,
			exe TEXT NOT NULL DEFAULT '',
			cmdline TEXT NOT NULL DEFAULT '',
			cwd TEXT NOT NULL DEFAULT '',
			served_dir TEXT NOT NULL DEFAULT '',
			entrypoint TEXT NOT NULL DEFAULT '',
			runtime TEXT NOT NULL DEFAULT '',
			runtime_version TEXT NOT NULL DEFAULT '',
			runtime_detail TEXT NOT NULL DEFAULT '',
			framework TEXT NOT NULL DEFAULT '',
			listening_ports_json TEXT NOT NULL DEFAULT '[]',
			listening_bindings_json TEXT NOT NULL DEFAULT '[]',
			exposure TEXT NOT NULL DEFAULT '',
			memory_rss_mb ` + floatType + ` NOT NULL DEFAULT 0,
			started_at TEXT NOT NULL DEFAULT '',
			artifact_modified_at TEXT NOT NULL DEFAULT '',
			is_unmapped INTEGER NOT NULL DEFAULT 0,
			git_repo TEXT NOT NULL DEFAULT '',
			git_commit TEXT NOT NULL DEFAULT '',
			image_ref TEXT NOT NULL DEFAULT '',
			image_spec TEXT NOT NULL DEFAULT '',
			image_signed INTEGER NOT NULL DEFAULT -1,
			last_seen_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS components (
			id ` + autoPK + `,
			tenant_id TEXT NOT NULL DEFAULT 'default',
			app_id TEXT NOT NULL,
			host_id TEXT NOT NULL,
			type TEXT NOT NULL DEFAULT 'library',
			group_name TEXT NOT NULL DEFAULT '',
			name TEXT NOT NULL,
			version TEXT NOT NULL,
			purl TEXT NOT NULL DEFAULT '',
			ecosystem TEXT NOT NULL DEFAULT '',
			source_dir TEXT NOT NULL DEFAULT '',
			scanner TEXT NOT NULL DEFAULT '',
			license_id TEXT NOT NULL DEFAULT '',
			license_risk TEXT NOT NULL DEFAULT 'unknown',
			loaded_in_memory INTEGER NOT NULL DEFAULT 0,
			last_seen_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS vulnerabilities (
			id TEXT PRIMARY KEY,
			aliases_json TEXT NOT NULL DEFAULT '[]',
			severity TEXT NOT NULL DEFAULT 'UNKNOWN',
			cvss_score ` + floatType + ` NOT NULL DEFAULT 0,
			summary TEXT NOT NULL DEFAULT '',
			details TEXT NOT NULL DEFAULT '',
			references_json TEXT NOT NULL DEFAULT '[]',
			published_at TEXT NOT NULL DEFAULT '',
			source TEXT NOT NULL DEFAULT 'osv.dev',
			is_kev INTEGER NOT NULL DEFAULT 0,
			epss_score ` + floatType + ` NOT NULL DEFAULT 0,
			epss_percentile ` + floatType + ` NOT NULL DEFAULT 0,
			updated_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS tls_certs (
			id ` + autoPK + `,
			tenant_id TEXT NOT NULL DEFAULT 'default',
			app_id TEXT NOT NULL,
			host_id TEXT NOT NULL,
			port INTEGER NOT NULL DEFAULT 0,
			source TEXT NOT NULL DEFAULT '',
			subject_cn TEXT NOT NULL DEFAULT '',
			issuer TEXT NOT NULL DEFAULT '',
			not_before TEXT NOT NULL DEFAULT '',
			not_after TEXT NOT NULL DEFAULT '',
			days_until_expiry INTEGER NOT NULL DEFAULT 0,
			is_expired INTEGER NOT NULL DEFAULT 0,
			is_self_signed INTEGER NOT NULL DEFAULT 0,
			signature_algo TEXT NOT NULL DEFAULT '',
			weak_algo INTEGER NOT NULL DEFAULT 0,
			status TEXT NOT NULL DEFAULT 'valid',
			process_name TEXT NOT NULL DEFAULT '',
			served_dir TEXT NOT NULL DEFAULT '',
			public_key_algo TEXT NOT NULL DEFAULT '',
			key_size_bits INTEGER NOT NULL DEFAULT 0,
			tls_version TEXT NOT NULL DEFAULT '',
			cipher_suite TEXT NOT NULL DEFAULT '',
			quantum_status TEXT NOT NULL DEFAULT '',
			last_seen_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS change_events (
			id ` + autoPK + `,
			tenant_id TEXT NOT NULL DEFAULT 'default',
			occurred_at TEXT NOT NULL,
			app_id TEXT NOT NULL,
			app_name TEXT NOT NULL DEFAULT '',
			host_id TEXT NOT NULL,
			hostname TEXT NOT NULL DEFAULT '',
			event_type TEXT NOT NULL,
			severity TEXT NOT NULL DEFAULT 'info',
			summary TEXT NOT NULL,
			details TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE TABLE IF NOT EXISTS component_vulnerabilities (
			purl TEXT NOT NULL,
			ecosystem TEXT NOT NULL DEFAULT '',
			package_name TEXT NOT NULL DEFAULT '',
			installed_version TEXT NOT NULL DEFAULT '',
			vuln_id TEXT NOT NULL,
			fixed_version TEXT NOT NULL DEFAULT '',
			PRIMARY KEY (purl, vuln_id)
		)`,
		`CREATE TABLE IF NOT EXISTS daily_metrics (
			tenant_id TEXT NOT NULL DEFAULT 'default',
			metric_date TEXT NOT NULL,
			total_apps INTEGER NOT NULL DEFAULT 0,
			total_hosts INTEGER NOT NULL DEFAULT 0,
			total_processes INTEGER NOT NULL DEFAULT 0,
			eol_processes INTEGER NOT NULL DEFAULT 0,
			eol_hosts INTEGER NOT NULL DEFAULT 0,
			shadow_processes INTEGER NOT NULL DEFAULT 0,
			unique_cves INTEGER NOT NULL DEFAULT 0,
			kev_count INTEGER NOT NULL DEFAULT 0,
			exploitable_cves INTEGER NOT NULL DEFAULT 0,
			expired_certs INTEGER NOT NULL DEFAULT 0,
			expiring_certs INTEGER NOT NULL DEFAULT 0,
			high_risk_licenses INTEGER NOT NULL DEFAULT 0,
			avg_hygiene_score INTEGER NOT NULL DEFAULT 100,
			critical_cves INTEGER NOT NULL DEFAULT 0,
			posture_findings INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (tenant_id, metric_date)
		)`,
		`CREATE TABLE IF NOT EXISTS service_edges (
			id ` + autoPK + `,
			tenant_id TEXT NOT NULL DEFAULT 'default',
			source_app_id TEXT NOT NULL,
			source_host_id TEXT NOT NULL,
			target_app_id TEXT NOT NULL DEFAULT '',
			target_ip TEXT NOT NULL DEFAULT '',
			target_host TEXT NOT NULL DEFAULT '',
			target_port INTEGER NOT NULL DEFAULT 0,
			protocol TEXT NOT NULL DEFAULT 'tcp',
			last_seen_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS security_findings (
			id ` + autoPK + `,
			tenant_id TEXT NOT NULL DEFAULT 'default',
			app_id TEXT NOT NULL,
			host_id TEXT NOT NULL,
			check_id TEXT NOT NULL,
			severity TEXT NOT NULL,
			title TEXT NOT NULL,
			detail TEXT NOT NULL DEFAULT '',
			remediation TEXT NOT NULL DEFAULT '',
			pid INTEGER NOT NULL DEFAULT 0,
			process_name TEXT NOT NULL DEFAULT '',
			served_dir TEXT NOT NULL DEFAULT '',
			last_seen_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS vex_statements (
			id ` + autoPK + `,
			tenant_id TEXT NOT NULL DEFAULT 'default',
			cve_id TEXT NOT NULL,
			app_id TEXT NOT NULL,
			status TEXT NOT NULL,
			justification TEXT NOT NULL DEFAULT '',
			impact_statement TEXT NOT NULL DEFAULT '',
			author TEXT NOT NULL DEFAULT '',
			expires_at TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			UNIQUE(tenant_id, cve_id, app_id)
		)`,
		`CREATE TABLE IF NOT EXISTS schema_migrations (
			version INTEGER PRIMARY KEY,
			name TEXT NOT NULL,
			applied_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS agents (
			tenant_id TEXT NOT NULL DEFAULT 'default',
			agent_id TEXT NOT NULL,
			host_id TEXT NOT NULL DEFAULT '',
			hostname TEXT NOT NULL DEFAULT '',
			app_id TEXT NOT NULL DEFAULT '',
			agent_version TEXT NOT NULL DEFAULT '',
			platform TEXT NOT NULL DEFAULT '',
			os_name TEXT NOT NULL DEFAULT '',
			syft_available INTEGER NOT NULL DEFAULT 0,
			syft_version TEXT NOT NULL DEFAULT '',
			last_duration_ms ` + bigInt + ` NOT NULL DEFAULT 0,
			mtls_cn TEXT NOT NULL DEFAULT '',
			mtls_cert_not_after TEXT NOT NULL DEFAULT '',
			snapshot_count ` + bigInt + ` NOT NULL DEFAULT 1,
			first_seen_at TEXT NOT NULL,
			last_seen_at TEXT NOT NULL,
			PRIMARY KEY (tenant_id, agent_id)
		)`,
		`CREATE TABLE IF NOT EXISTS enrollment_tokens (
			token_hash TEXT PRIMARY KEY,
			tenant_id TEXT NOT NULL DEFAULT 'default',
			label TEXT NOT NULL DEFAULT '',
			app_name TEXT NOT NULL DEFAULT '',
			environment TEXT NOT NULL DEFAULT 'prod',
			team TEXT NOT NULL DEFAULT '',
			max_uses INTEGER NOT NULL DEFAULT 1,
			used_count INTEGER NOT NULL DEFAULT 0,
			expires_at TEXT NOT NULL,
			revoked INTEGER NOT NULL DEFAULT 0,
			created_by TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS federation_enclaves (
			tenant_id TEXT NOT NULL DEFAULT 'default',
			enclave_id TEXT NOT NULL,
			region TEXT NOT NULL DEFAULT '',
			description TEXT NOT NULL DEFAULT '',
			apps_count INTEGER NOT NULL DEFAULT 0,
			hosts_count INTEGER NOT NULL DEFAULT 0,
			processes_count INTEGER NOT NULL DEFAULT 0,
			kev_count INTEGER NOT NULL DEFAULT 0,
			critical_cves INTEGER NOT NULL DEFAULT 0,
			eol_processes INTEGER NOT NULL DEFAULT 0,
			payload_sha256 TEXT NOT NULL DEFAULT '',
			last_rollup_at TEXT NOT NULL,
			PRIMARY KEY (tenant_id, enclave_id)
		)`,
		`CREATE TABLE IF NOT EXISTS scim_users (
			tenant_id TEXT NOT NULL DEFAULT 'default',
			id TEXT NOT NULL,
			user_name TEXT NOT NULL,
			email TEXT NOT NULL DEFAULT '',
			display_name TEXT NOT NULL DEFAULT '',
			active INTEGER NOT NULL DEFAULT 1,
			external_id TEXT NOT NULL DEFAULT '',
			updated_at TEXT NOT NULL,
			PRIMARY KEY (tenant_id, id),
			UNIQUE (tenant_id, user_name)
		)`,
		`CREATE TABLE IF NOT EXISTS scim_groups (
			tenant_id TEXT NOT NULL DEFAULT 'default',
			id TEXT NOT NULL,
			display_name TEXT NOT NULL,
			karon_role TEXT NOT NULL DEFAULT 'security_auditor',
			karon_team TEXT NOT NULL DEFAULT '',
			updated_at TEXT NOT NULL,
			PRIMARY KEY (tenant_id, id),
			UNIQUE (tenant_id, display_name)
		)`,
		`CREATE TABLE IF NOT EXISTS scim_group_members (
			tenant_id TEXT NOT NULL DEFAULT 'default',
			group_id TEXT NOT NULL,
			user_id TEXT NOT NULL,
			PRIMARY KEY(tenant_id, group_id, user_id)
		)`,
		`CREATE TABLE IF NOT EXISTS intel_bundle_imports (
			id ` + autoPK + `,
			tenant_id TEXT NOT NULL DEFAULT 'default',
			imported_at TEXT NOT NULL,
			created_at TEXT NOT NULL DEFAULT '',
			source_version TEXT NOT NULL DEFAULT '',
			payload_sha256 TEXT NOT NULL DEFAULT '',
			signature_verified INTEGER NOT NULL DEFAULT 0,
			counts_json TEXT NOT NULL DEFAULT '{}',
			actor TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE TABLE IF NOT EXISTS remediation_campaigns (
			id TEXT NOT NULL,
			tenant_id TEXT NOT NULL DEFAULT 'default',
			title TEXT NOT NULL,
			description TEXT NOT NULL DEFAULT '',
			target_type TEXT NOT NULL,
			target_query TEXT NOT NULL,
			fixed_version TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT 'active',
			due_date TEXT NOT NULL DEFAULT '',
			created_by TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			PRIMARY KEY (tenant_id, id)
		)`,
		`CREATE TABLE IF NOT EXISTS campaign_targets (
			id ` + autoPK + `,
			tenant_id TEXT NOT NULL DEFAULT 'default',
			campaign_id TEXT NOT NULL,
			app_id TEXT NOT NULL,
			app_name TEXT NOT NULL DEFAULT '',
			environment TEXT NOT NULL DEFAULT '',
			team TEXT NOT NULL DEFAULT '',
			owner TEXT NOT NULL DEFAULT '',
			git_repo TEXT NOT NULL DEFAULT '',
			current_version TEXT NOT NULL DEFAULT '',
			target_version TEXT NOT NULL DEFAULT '',
			state TEXT NOT NULL DEFAULT 'detected',
			pr_url TEXT NOT NULL DEFAULT '',
			pr_number INTEGER NOT NULL DEFAULT 0,
			ticket_key TEXT NOT NULL DEFAULT '',
			detected_at TEXT NOT NULL,
			pr_merged_at TEXT NOT NULL DEFAULT '',
			verified_at TEXT NOT NULL DEFAULT '',
			last_seen_in_prod_at TEXT NOT NULL DEFAULT '',
			notes TEXT NOT NULL DEFAULT '',
			UNIQUE(tenant_id, campaign_id, app_id)
		)`,
		`CREATE TABLE IF NOT EXISTS bot_actions (
			id ` + autoPK + `,
			tenant_id TEXT NOT NULL DEFAULT 'default',
			action_type TEXT NOT NULL,
			provider TEXT NOT NULL DEFAULT '',
			repo_url TEXT NOT NULL DEFAULT '',
			repo_slug TEXT NOT NULL DEFAULT '',
			app_id TEXT NOT NULL DEFAULT '',
			package_name TEXT NOT NULL DEFAULT '',
			cve_id TEXT NOT NULL DEFAULT '',
			branch TEXT NOT NULL DEFAULT '',
			pr_url TEXT NOT NULL DEFAULT '',
			pr_number INTEGER NOT NULL DEFAULT 0,
			status TEXT NOT NULL DEFAULT 'open',
			actor TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS vex_drafts (
			id ` + autoPK + `,
			tenant_id TEXT NOT NULL DEFAULT 'default',
			cve_id TEXT NOT NULL,
			app_id TEXT NOT NULL,
			app_name TEXT NOT NULL DEFAULT '',
			team TEXT NOT NULL DEFAULT '',
			purl TEXT NOT NULL DEFAULT '',
			package_name TEXT NOT NULL DEFAULT '',
			proposed_vex_status TEXT NOT NULL DEFAULT 'not_affected',
			justification TEXT NOT NULL DEFAULT 'vulnerable_code_not_in_execute_path',
			impact_statement TEXT NOT NULL DEFAULT '',
			approval_state TEXT NOT NULL DEFAULT 'draft',
			evidence_json TEXT NOT NULL DEFAULT '{}',
			observed_process_count INTEGER NOT NULL DEFAULT 0,
			snapshot_count INTEGER NOT NULL DEFAULT 0,
			window_start TEXT NOT NULL DEFAULT '',
			window_end TEXT NOT NULL DEFAULT '',
			proposed_by TEXT NOT NULL DEFAULT 'karon-vex-assistant',
			reviewed_by TEXT NOT NULL DEFAULT '',
			reviewed_at TEXT NOT NULL DEFAULT '',
			review_note TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			UNIQUE(tenant_id, cve_id, app_id)
		)`,
		`CREATE TABLE IF NOT EXISTS fleet_overview_rollups (
			tenant_id TEXT PRIMARY KEY DEFAULT 'default',
			payload_json TEXT NOT NULL,
			dirty INTEGER NOT NULL DEFAULT 1,
			refreshed_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS app_summary_rollups (
			tenant_id TEXT NOT NULL DEFAULT 'default',
			app_id TEXT NOT NULL,
			team TEXT NOT NULL DEFAULT '',
			environment TEXT NOT NULL DEFAULT '',
			payload_json TEXT NOT NULL,
			refreshed_at TEXT NOT NULL,
			PRIMARY KEY (tenant_id, app_id)
		)`,
		`CREATE TABLE IF NOT EXISTS topology_rollups (
			tenant_id TEXT PRIMARY KEY DEFAULT 'default',
			payload_json TEXT NOT NULL,
			dirty INTEGER NOT NULL DEFAULT 1,
			refreshed_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS otel_service_metrics (
			tenant_id TEXT NOT NULL DEFAULT 'default',
			service_name TEXT NOT NULL,
			app_id TEXT NOT NULL DEFAULT '',
			environment TEXT NOT NULL DEFAULT '',
			rps ` + floatType + ` NOT NULL DEFAULT 0,
			error_rate_pct ` + floatType + ` NOT NULL DEFAULT 0,
			p95_latency_ms ` + floatType + ` NOT NULL DEFAULT 0,
			source TEXT NOT NULL DEFAULT 'otlp',
			updated_at TEXT NOT NULL,
			PRIMARY KEY (tenant_id, service_name)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_processes_app_host ON processes(tenant_id, app_id, host_id)`,
		`CREATE INDEX IF NOT EXISTS idx_processes_runtime ON processes(tenant_id, runtime, runtime_version)`,
		`CREATE INDEX IF NOT EXISTS idx_processes_host ON processes(tenant_id, host_id)`,
		`CREATE INDEX IF NOT EXISTS idx_components_app_host ON components(tenant_id, app_id, host_id)`,
		`CREATE INDEX IF NOT EXISTS idx_components_host ON components(tenant_id, host_id)`,
		`CREATE INDEX IF NOT EXISTS idx_components_purl ON components(purl)`,
		`CREATE INDEX IF NOT EXISTS idx_components_tenant_app_purl ON components(tenant_id, app_id, purl)`,
		`CREATE INDEX IF NOT EXISTS idx_components_tenant_purl ON components(tenant_id, purl)`,
		`CREATE INDEX IF NOT EXISTS idx_components_name ON components(tenant_id, name)`,
		`CREATE INDEX IF NOT EXISTS idx_components_license_risk ON components(tenant_id, license_risk)`,
		`CREATE INDEX IF NOT EXISTS idx_comp_vulns_vuln ON component_vulnerabilities(vuln_id)`,
		`CREATE INDEX IF NOT EXISTS idx_comp_vulns_purl_vuln ON component_vulnerabilities(purl, vuln_id)`,
		`CREATE INDEX IF NOT EXISTS idx_snapshots_app_host ON snapshots(tenant_id, app_id, host_id, id DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_snapshots_collected ON snapshots(tenant_id, collected_at)`,
		`CREATE INDEX IF NOT EXISTS idx_hosts_platform_seen ON hosts(tenant_id, platform, last_seen_at)`,
		`CREATE INDEX IF NOT EXISTS idx_tls_certs_host ON tls_certs(tenant_id, host_id)`,
		`CREATE INDEX IF NOT EXISTS idx_tls_certs_app ON tls_certs(tenant_id, app_id)`,
		`CREATE INDEX IF NOT EXISTS idx_change_events_time ON change_events(tenant_id, occurred_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_change_events_app ON change_events(tenant_id, app_id)`,
		`CREATE INDEX IF NOT EXISTS idx_service_edges_source ON service_edges(tenant_id, source_app_id, source_host_id)`,
		`CREATE INDEX IF NOT EXISTS idx_service_edges_tenant_source_app ON service_edges(tenant_id, source_app_id)`,
		`CREATE INDEX IF NOT EXISTS idx_security_findings_app ON security_findings(tenant_id, app_id, host_id)`,
		`CREATE INDEX IF NOT EXISTS idx_security_findings_tenant_app_sev ON security_findings(tenant_id, app_id, severity)`,
		`CREATE INDEX IF NOT EXISTS idx_vex_cve_app ON vex_statements(tenant_id, cve_id, app_id)`,
		`CREATE INDEX IF NOT EXISTS idx_agents_last_seen ON agents(tenant_id, last_seen_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_intel_bundle_imports_time ON intel_bundle_imports(tenant_id, imported_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_remediation_campaigns_status ON remediation_campaigns(tenant_id, status, updated_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_campaign_targets_campaign ON campaign_targets(tenant_id, campaign_id, state)`,
		`CREATE INDEX IF NOT EXISTS idx_campaign_targets_app ON campaign_targets(tenant_id, app_id)`,
		`CREATE INDEX IF NOT EXISTS idx_bot_actions_repo ON bot_actions(tenant_id, repo_slug, status, created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_bot_actions_branch ON bot_actions(tenant_id, repo_slug, branch)`,
		`CREATE INDEX IF NOT EXISTS idx_vex_drafts_state ON vex_drafts(tenant_id, approval_state, updated_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_vex_drafts_app ON vex_drafts(tenant_id, app_id)`,
		`CREATE INDEX IF NOT EXISTS idx_app_summary_rollups_filter ON app_summary_rollups(tenant_id, environment, team)`,
		`CREATE INDEX IF NOT EXISTS idx_otel_service_metrics_app ON otel_service_metrics(tenant_id, app_id)`,
		`CREATE INDEX IF NOT EXISTS idx_otel_service_metrics_updated ON otel_service_metrics(tenant_id, updated_at)`,
	}
}
