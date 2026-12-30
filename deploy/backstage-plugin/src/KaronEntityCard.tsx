import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { configApiRef, discoveryApiRef, fetchApiRef, useApi } from '@backstage/core-plugin-api';
import { useEntity } from '@backstage/plugin-catalog-react';
import { getKaronAppId, KARON_APP_ID_ANNOTATION, KaronClient } from './api';
import type { KaronEntitySummary, KaronRiskTier } from './types';

export interface KaronEntityCardViewProps {
  appId?: string;
  summary?: KaronEntitySummary | null;
  loading?: boolean;
  error?: string | null;
  onRetry?: () => void;
}

const RISK_STYLES: Record<KaronRiskTier, { bg: string; border: string; text: string; label: string }> = {
  critical: { bg: '#fef2f2', border: '#fecaca', text: '#b91c1c', label: 'CRITICAL RISK' },
  high: { bg: '#fff7ed', border: '#fed7aa', text: '#c2410c', label: 'HIGH RISK' },
  medium: { bg: '#fefce8', border: '#fde68a', text: '#a16207', label: 'MEDIUM RISK' },
  clean: { bg: '#ecfdf5', border: '#a7f3d0', text: '#047857', label: 'HEALTHY' },
};

const cardContainerStyle: React.CSSProperties = {
  borderRadius: '10px',
  border: '1px solid var(--karon-card-border, rgba(148, 163, 184, 0.35))',
  background: 'var(--karon-card-bg, #ffffff)',
  color: 'var(--karon-card-fg, #0f172a)',
  padding: '20px',
  fontFamily: 'Inter, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif',
  boxShadow: '0 1px 3px rgba(15, 23, 42, 0.08)',
};

const kpiGridStyle: React.CSSProperties = {
  display: 'grid',
  gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))',
  gap: '12px',
  marginTop: '16px',
};

const sectionTitleStyle: React.CSSProperties = {
  fontSize: '12px',
  fontWeight: 700,
  textTransform: 'uppercase',
  letterSpacing: '0.06em',
  color: 'var(--karon-muted, #64748b)',
  margin: '18px 0 8px 0',
};

function eolPillStyle(status: string): React.CSSProperties {
  if (status === 'eol') {
    return { background: '#fef2f2', color: '#b91c1c', border: '1px solid #fecaca' };
  }
  if (status === 'approaching') {
    return { background: '#fff7ed', color: '#c2410c', border: '1px solid #fed7aa' };
  }
  if (status === 'supported' || status === 'active') {
    return { background: '#ecfdf5', color: '#047857', border: '1px solid #a7f3d0' };
  }
  return { background: '#f1f5f9', color: '#475569', border: '1px solid #cbd5e1' };
}

export const KaronEntityCardView: React.FC<KaronEntityCardViewProps> = ({
  appId,
  summary,
  loading,
  error,
  onRetry,
}) => {
  if (!appId) {
    return (
      <section style={cardContainerStyle} aria-label="Karon Runtime and Security">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <h3 style={{ margin: 0, fontSize: '16px', fontWeight: 700 }}>Karon Runtime &amp; Security</h3>
          <span style={{ fontSize: '12px', color: '#64748b' }}>Not linked</span>
        </div>
        <p style={{ marginTop: '10px', marginBottom: '12px', fontSize: '13px', color: '#475569', lineHeight: 1.5 }}>
          Add the <code>{KARON_APP_ID_ANNOTATION}</code> annotation to this component&apos;s{' '}
          <code>catalog-info.yaml</code> to display live runtime versions, CISA KEVs, confirmed-loaded CVEs, and
          attack paths from Karon.
        </p>
        <pre
          style={{
            margin: 0,
            padding: '10px 12px',
            borderRadius: '6px',
            background: '#0f172a',
            color: '#e2e8f0',
            fontSize: '12px',
            overflowX: 'auto',
          }}
        >
{`metadata:
  annotations:
    ${KARON_APP_ID_ANNOTATION}: "my-service::prod"`}
        </pre>
      </section>
    );
  }

  if (loading && !summary) {
    return (
      <section style={cardContainerStyle} aria-busy="true" aria-label="Karon Runtime and Security">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <h3 style={{ margin: 0, fontSize: '16px', fontWeight: 700 }}>Karon Runtime &amp; Security</h3>
          <span style={{ fontSize: '12px', color: '#64748b' }}>Loading live telemetry...</span>
        </div>
        <div style={kpiGridStyle}>
          {['Active CISA KEVs', 'Critical / High CVEs', 'EOL Runtimes', 'Live Attack Paths'].map((label) => (
            <div
              key={label}
              style={{
                padding: '12px',
                borderRadius: '8px',
                background: 'rgba(148, 163, 184, 0.12)',
                minHeight: '72px',
              }}
            >
              <div style={{ fontSize: '11px', color: '#64748b', fontWeight: 600 }}>{label}</div>
              <div style={{ marginTop: '8px', fontSize: '18px', color: '#94a3b8' }}>...</div>
            </div>
          ))}
        </div>
      </section>
    );
  }

  if (error || !summary) {
    return (
      <section style={cardContainerStyle} aria-label="Karon Runtime and Security">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '12px' }}>
          <h3 style={{ margin: 0, fontSize: '16px', fontWeight: 700 }}>Karon Runtime &amp; Security</h3>
          {onRetry && (
            <button
              type="button"
              onClick={onRetry}
              style={{
                padding: '5px 10px',
                borderRadius: '6px',
                border: '1px solid #cbd5e1',
                background: '#ffffff',
                color: '#0f172a',
                fontSize: '12px',
                fontWeight: 600,
                cursor: 'pointer',
              }}
            >
              Retry
            </button>
          )}
        </div>
        <p style={{ marginTop: '10px', marginBottom: 0, fontSize: '13px', color: '#b91c1c' }}>
          Unable to load live telemetry for <code>{appId}</code>: {error || 'Unknown error'}
        </p>
      </section>
    );
  }

  const risk = RISK_STYLES[summary.riskTier];
  const visibleDirs = summary.servedDirectories.slice(0, 5);
  const hiddenDirCount = Math.max(0, summary.servedDirectories.length - visibleDirs.length);

  return (
    <section style={cardContainerStyle} aria-label="Karon Runtime and Security">
      {/* Header */}
      <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'flex-start', gap: '12px' }}>
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
            <h3 style={{ margin: 0, fontSize: '16px', fontWeight: 700 }}>{summary.appName}</h3>
            {summary.environment && (
              <span
                style={{
                  fontSize: '11px',
                  fontWeight: 700,
                  textTransform: 'uppercase',
                  padding: '2px 8px',
                  borderRadius: '999px',
                  background: '#eef2ff',
                  color: '#3730a3',
                  border: '1px solid #c7d2fe',
                }}
              >
                {summary.environment}
              </span>
            )}
            <span
              style={{
                fontSize: '11px',
                fontWeight: 700,
                padding: '2px 8px',
                borderRadius: '999px',
                background: risk.bg,
                color: risk.text,
                border: `1px solid ${risk.border}`,
              }}
            >
              Grade {summary.hygieneGrade} ({summary.hygieneScore}/100) | {risk.label}
            </span>
          </div>
          <div style={{ marginTop: '4px', fontSize: '12px', color: '#64748b' }}>
            {summary.hostCount} host{summary.hostCount === 1 ? '' : 's'}, {summary.processCount} live process
            {summary.processCount === 1 ? '' : 'es'}, {summary.componentCount} SBOM component
            {summary.componentCount === 1 ? '' : 's'}
            {summary.team ? ` | Team: ${summary.team}` : ''}
          </div>
        </div>

        {summary.karonDeepLink && (
          <a
            href={summary.karonDeepLink}
            target="_blank"
            rel="noopener noreferrer"
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: '6px',
              padding: '6px 12px',
              borderRadius: '6px',
              background: '#0f172a',
              color: '#f8fafc',
              fontSize: '12px',
              fontWeight: 600,
              textDecoration: 'none',
            }}
          >
            Open in Karon
          </a>
        )}
      </div>

      {/* 4 KPI Tiles */}
      <div style={kpiGridStyle}>
        <div
          style={{
            padding: '12px',
            borderRadius: '8px',
            border: summary.kevCount > 0 ? '1px solid #fecaca' : '1px solid rgba(148, 163, 184, 0.3)',
            background: summary.kevCount > 0 ? '#fef2f2' : 'rgba(148, 163, 184, 0.06)',
          }}
        >
          <div style={{ fontSize: '11px', fontWeight: 700, color: '#64748b', textTransform: 'uppercase' }}>
            Active CISA KEVs
          </div>
          <div
            style={{
              marginTop: '6px',
              fontSize: '24px',
              fontWeight: 800,
              color: summary.kevCount > 0 ? '#b91c1c' : '#0f172a',
            }}
          >
            {summary.kevCount}
          </div>
          <div style={{ marginTop: '2px', fontSize: '11px', color: '#64748b' }}>
            {summary.kevCount > 0 ? 'Actively exploited in wild' : 'No known exploited CVEs'}
          </div>
        </div>

        <div
          style={{
            padding: '12px',
            borderRadius: '8px',
            border: summary.criticalCveCount > 0 ? '1px solid #fed7aa' : '1px solid rgba(148, 163, 184, 0.3)',
            background: summary.criticalCveCount > 0 ? '#fff7ed' : 'rgba(148, 163, 184, 0.06)',
          }}
        >
          <div style={{ fontSize: '11px', fontWeight: 700, color: '#64748b', textTransform: 'uppercase' }}>
            Critical / High CVEs
          </div>
          <div style={{ marginTop: '6px', fontSize: '24px', fontWeight: 800, color: '#0f172a' }}>
            <span style={{ color: summary.criticalCveCount > 0 ? '#b91c1c' : '#0f172a' }}>
              {summary.criticalCveCount}
            </span>
            <span style={{ color: '#94a3b8', fontWeight: 500 }}> / </span>
            <span style={{ color: summary.highCveCount > 0 ? '#c2410c' : '#0f172a' }}>
              {summary.highCveCount}
            </span>
          </div>
          {summary.confirmedLoadedCount > 0 ? (
            <span
              style={{
                display: 'inline-block',
                marginTop: '4px',
                fontSize: '11px',
                fontWeight: 700,
                padding: '1px 7px',
                borderRadius: '999px',
                background: '#fee2e2',
                color: '#991b1b',
                border: '1px solid #fca5a5',
              }}
            >
              Confirmed Loaded: {summary.confirmedLoadedCount}
            </span>
          ) : (
            <div style={{ marginTop: '2px', fontSize: '11px', color: '#64748b' }}>
              {summary.totalCveCount} total active CVEs
            </div>
          )}
        </div>

        <div
          style={{
            padding: '12px',
            borderRadius: '8px',
            border: summary.eolRuntimes.length > 0 ? '1px solid #fde68a' : '1px solid rgba(148, 163, 184, 0.3)',
            background: summary.eolRuntimes.length > 0 ? '#fefce8' : 'rgba(148, 163, 184, 0.06)',
          }}
        >
          <div style={{ fontSize: '11px', fontWeight: 700, color: '#64748b', textTransform: 'uppercase' }}>
            EOL Runtimes
          </div>
          <div
            style={{
              marginTop: '6px',
              fontSize: '24px',
              fontWeight: 800,
              color: summary.eolRuntimes.length > 0 ? '#b45309' : '#047857',
            }}
          >
            {summary.eolRuntimes.length}
          </div>
          <div style={{ marginTop: '2px', fontSize: '11px', color: '#64748b' }}>
            {summary.eolRuntimes.length > 0
              ? summary.eolRuntimes.map((r) => r.label).slice(0, 2).join(', ')
              : 'All runtimes supported'}
          </div>
        </div>

        <div
          style={{
            padding: '12px',
            borderRadius: '8px',
            border: summary.attackPaths.length > 0 ? '1px solid #fecaca' : '1px solid rgba(148, 163, 184, 0.3)',
            background: summary.attackPaths.length > 0 ? '#fef2f2' : 'rgba(148, 163, 184, 0.06)',
          }}
        >
          <div style={{ fontSize: '11px', fontWeight: 700, color: '#64748b', textTransform: 'uppercase' }}>
            Live Attack Paths
          </div>
          <div
            style={{
              marginTop: '6px',
              fontSize: '24px',
              fontWeight: 800,
              color: summary.attackPaths.length > 0 ? '#b91c1c' : '#047857',
            }}
          >
            {summary.attackPaths.length}
          </div>
          <div style={{ marginTop: '2px', fontSize: '11px', color: '#64748b' }}>
            {summary.attackPaths.length > 0 ? 'Observed blast-radius chains' : 'No active blast-radius path'}
          </div>
        </div>
      </div>

      {/* Live Attack Path Hops */}
      {summary.attackPaths.length > 0 && (
        <div>
          <div style={sectionTitleStyle}>Live Attack Paths</div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
            {summary.attackPaths.slice(0, 3).map((ap) => (
              <div
                key={ap.id}
                style={{
                  padding: '10px 12px',
                  borderRadius: '8px',
                  border: '1px solid #fecaca',
                  background: '#fff5f5',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                  <span
                    style={{
                      fontSize: '10px',
                      fontWeight: 800,
                      padding: '2px 6px',
                      borderRadius: '4px',
                      background: ap.severity === 'CRITICAL' ? '#b91c1c' : '#c2410c',
                      color: '#ffffff',
                    }}
                  >
                    {ap.severity}
                  </span>
                  <code style={{ fontSize: '12px', fontWeight: 700, color: '#0f172a' }}>{ap.hopsDisplay}</code>
                </div>
                {ap.reason && (
                  <div style={{ marginTop: '4px', fontSize: '12px', color: '#475569' }}>{ap.reason}</div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Running Runtimes & Served Directories */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '16px' }}>
        <div>
          <div style={sectionTitleStyle}>Running Runtimes</div>
          {summary.runtimes.length === 0 ? (
            <div style={{ fontSize: '12px', color: '#64748b' }}>No live runtimes observed.</div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
              {summary.runtimes.map((rt) => (
                <div
                  key={rt.label}
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    gap: '8px',
                    padding: '6px 10px',
                    borderRadius: '6px',
                    background: 'rgba(148, 163, 184, 0.08)',
                    fontSize: '12px',
                  }}
                >
                  <span style={{ fontWeight: 600 }}>
                    {rt.label}{' '}
                    <span style={{ color: '#64748b', fontWeight: 400 }}>({rt.instanceCount}x)</span>
                  </span>
                  <span
                    style={{
                      ...eolPillStyle(rt.eolStatus),
                      fontSize: '10px',
                      fontWeight: 700,
                      textTransform: 'uppercase',
                      padding: '1px 6px',
                      borderRadius: '999px',
                    }}
                  >
                    {rt.eolStatus}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>

        <div>
          <div style={sectionTitleStyle}>Served Directories</div>
          {visibleDirs.length === 0 ? (
            <div style={{ fontSize: '12px', color: '#64748b' }}>No served directories reported.</div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
              {visibleDirs.map((dir) => (
                <code
                  key={dir}
                  style={{
                    display: 'block',
                    padding: '6px 10px',
                    borderRadius: '6px',
                    background: 'rgba(148, 163, 184, 0.08)',
                    fontSize: '12px',
                    color: '#1e293b',
                    overflow: 'hidden',
                    textOverflow: 'ellipsis',
                    whiteSpace: 'nowrap',
                  }}
                  title={dir}
                >
                  {dir}
                </code>
              ))}
              {hiddenDirCount > 0 && (
                <div style={{ fontSize: '11px', color: '#64748b' }}>+{hiddenDirCount} more director{hiddenDirCount === 1 ? 'y' : 'ies'}</div>
              )}
            </div>
          )}
        </div>
      </div>
    </section>
  );
};

export interface EntityKaronRuntimeCardProps {
  /** Optional override for the Backstage proxy mount path (default: `/karon`). */
  proxyPath?: string;
}

/**
 * Live Backstage Entity Card backed by the Backstage proxy endpoint `/api/proxy/karon`.
 */
export const EntityKaronRuntimeCard: React.FC<EntityKaronRuntimeCardProps> = ({ proxyPath = '/karon' }) => {
  const { entity } = useEntity();
  const discoveryApi = useApi(discoveryApiRef);
  const fetchApi = useApi(fetchApiRef);
  const configApi = useApi(configApiRef);

  const appId = useMemo(() => getKaronAppId(entity), [entity]);
  const karonBaseUrl = useMemo(() => configApi.getOptionalString('karon.baseUrl'), [configApi]);

  const [summary, setSummary] = useState<KaronEntitySummary | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [reloadNonce, setReloadNonce] = useState<number>(0);

  const handleRetry = useCallback(() => {
    setReloadNonce((n) => n + 1);
  }, []);

  useEffect(() => {
    if (!appId) {
      setSummary(null);
      setError(null);
      setLoading(false);
      return;
    }

    const controller = new AbortController();
    let cancelled = false;

    async function load() {
      setLoading(true);
      setError(null);
      try {
        const proxyRoot = await discoveryApi.getBaseUrl('proxy');
        const normalizedPath = proxyPath.startsWith('/') ? proxyPath : `/${proxyPath}`;
        const client = new KaronClient({
          proxyBaseUrl: `${proxyRoot}${normalizedPath}`,
          karonBaseUrl,
          fetchFn: fetchApi.fetch.bind(fetchApi),
        });
        const data = await client.getEntitySummary(appId, controller.signal);
        if (!cancelled) {
          setSummary(data);
        }
      } catch (err) {
        if (!cancelled && !controller.signal.aborted) {
          setError(err instanceof Error ? err.message : String(err));
        }
      } finally {
        if (!cancelled) {
          setLoading(false);
        }
      }
    }

    void load();

    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [appId, discoveryApi, fetchApi, karonBaseUrl, proxyPath, reloadNonce]);

  return (
    <KaronEntityCardView
      appId={appId}
      summary={summary}
      loading={loading}
      error={error}
      onRetry={handleRetry}
    />
  );
};
