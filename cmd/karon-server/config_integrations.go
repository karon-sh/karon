package main

import (
	"strings"
	"time"

	"github.com/karon-sh/karon/internal/server"
)

type integrationConfigs struct {
	serviceNow      server.ServiceNowConfig
	dx              server.DXConfig
	teams           server.TeamsConfig
	jira            server.JiraConfig
	linear          server.LinearConfig
	pagerDuty       server.PagerDutyConfig
	dependencyTrack server.DependencyTrackConfig
	defectDojo      server.DefectDojoConfig
	git             server.GitConfig
	botLLM          server.BotLLMConfig
	prBot           server.PRBotConfig
	socBot          server.SOCBotConfig
}

func envBoolDefaultFrom(getenv func(string) string, key string, fallback bool) bool {
	v := strings.ToLower(strings.TrimSpace(getenv(key)))
	if v == "" {
		return fallback
	}
	return v == "true" || v == "1" || v == "yes"
}

func buildIntegrationConfigs(getenv func(string) string) integrationConfigs {
	return integrationConfigs{
		serviceNow: server.ServiceNowConfig{
			InstanceURL: getenv("KARON_SERVICENOW_INSTANCE"),
			Username:    getenv("KARON_SERVICENOW_USER"),
			Password:    getenv("KARON_SERVICENOW_PASSWORD"),
		},
		dx: server.DXConfig{
			BaseURL:  getenv("KARON_DX_API_URL"),
			APIToken: getenv("KARON_DX_API_TOKEN"),
		},
		teams: server.TeamsConfig{
			WebhookURL:     getenv("KARON_TEAMS_WEBHOOK_URL"),
			ConsoleBaseURL: getenv("KARON_CONSOLE_URL"),
		},
		jira: server.JiraConfig{
			BaseURL:    getenv("KARON_JIRA_URL"),
			Email:      getenv("KARON_JIRA_EMAIL"),
			APIToken:   getenv("KARON_JIRA_TOKEN"),
			ProjectKey: getenv("KARON_JIRA_PROJECT"),
			IssueType:  getenv("KARON_JIRA_ISSUE_TYPE"),
		},
		linear: server.LinearConfig{
			APIKey:   getenv("KARON_LINEAR_API_KEY"),
			TeamKey:  getenv("KARON_LINEAR_TEAM_KEY"),
			TeamID:   getenv("KARON_LINEAR_TEAM_ID"),
			Endpoint: getenv("KARON_LINEAR_ENDPOINT"),
		},
		pagerDuty: server.PagerDutyConfig{
			RoutingKey: getenv("KARON_PAGERDUTY_ROUTING_KEY"),
			EventsURL:  getenv("KARON_PAGERDUTY_EVENTS_URL"),
		},
		dependencyTrack: server.DependencyTrackConfig{
			BaseURL:         getenv("KARON_DTRACK_URL"),
			APIKey:          getenv("KARON_DTRACK_API_KEY"),
			AutoCreate:      envBoolDefaultFrom(getenv, "KARON_DTRACK_AUTO_CREATE", true),
			AllowPrivateNet: envBoolFrom(getenv, "KARON_DTRACK_ALLOW_PRIVATE_NET"),
		},
		defectDojo: server.DefectDojoConfig{
			BaseURL:         getenv("KARON_DEFECTDOJO_URL"),
			APIKey:          getenv("KARON_DEFECTDOJO_API_KEY"),
			EngagementID:    envIntFrom(getenv, "KARON_DEFECTDOJO_ENGAGEMENT_ID", 0),
			AllowPrivateNet: envBoolFrom(getenv, "KARON_DEFECTDOJO_ALLOW_PRIVATE_NET"),
		},
		git: server.GitConfig{
			GitHubToken:  getenv("KARON_GITHUB_TOKEN"),
			GitHubAPIURL: getenv("KARON_GITHUB_API_URL"),
			GitLabToken:  getenv("KARON_GITLAB_TOKEN"),
			GitLabAPIURL: getenv("KARON_GITLAB_API_URL"),
		},
		botLLM: server.BotLLMConfig{
			BaseURL:         getenv("KARON_LLM_BASE_URL"),
			Model:           getenv("KARON_LLM_MODEL"),
			APIKey:          getenv("KARON_LLM_API_KEY"),
			Timeout:         envDurationFrom(getenv, "KARON_LLM_TIMEOUT", 15*time.Second),
			AllowPrivateNet: envBoolFrom(getenv, "KARON_LLM_ALLOW_PRIVATE_NET"),
		},
		prBot: server.PRBotConfig{
			AllowedRepos: server.ParseAllowedRepos(getenv("KARON_PR_BOT_ALLOWED_REPOS")),
			MaxOpenPRs:   envIntFrom(getenv, "KARON_PR_BOT_MAX_OPEN_PRS", 3),
			Cooldown:     envDurationFrom(getenv, "KARON_PR_BOT_COOLDOWN", 24*time.Hour),
			AutoTrigger:  envBoolFrom(getenv, "KARON_PR_BOT_AUTO_TRIGGER"),
		},
		socBot: server.SOCBotConfig{
			SlackSigningSecret: getenv("KARON_SLACK_SIGNING_SECRET"),
			SlackBotToken:      getenv("KARON_SLACK_BOT_TOKEN"),
			SlackWebhookURL:    firstEnvFrom(getenv, "KARON_SLACK_WEBHOOK_URL", "KARON_WEBHOOK_URL"),
			TeamsHMACSecret:    getenv("KARON_TEAMS_HMAC_SECRET"),
			ChannelScopes:      server.ParseSOCChannelScopes(getenv("KARON_SOC_BOT_CHANNEL_SCOPES")),
			ConsoleBaseURL:     getenv("KARON_CONSOLE_URL"),
		},
	}
}
