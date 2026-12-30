import { useEffect, useState } from 'react';
import { Calendar, Download, ExternalLink } from 'lucide-react';
import { api } from '../../../lib';
import type { ExecutiveDiffMetric, ExecutiveDiffResponse } from '../../../lib';

type DiffRange = '7d' | '30d' | 'custom';

function trendBadgeCls(trend: string): string {
  if (trend === 'improved') return 'border-emerald-500/45 bg-emerald-500/15 text-emerald-300';
  if (trend === 'regressed') return 'border-rose-500/45 bg-rose-500/15 text-rose-300';
  return 'border-slate-700 bg-slate-800/80 text-slate-300';
}

function trendDeltaCls(trend: string): string {
  if (trend === 'improved') return 'text-emerald-300';
  if (trend === 'regressed') return 'text-rose-300';
  return 'text-slate-400';
}

function isValidExecutiveDiff(res: unknown): res is ExecutiveDiffResponse {
  if (!res || typeof res !== 'object') return false;
  const candidate = res as Partial<ExecutiveDiffResponse>;
  return Array.isArray(candidate.metrics) && Boolean(candidate.deltas);
}

function buildDiffQueryParams(diffRange: DiffRange, fromDate: string, toDate: string) {
  if (diffRange === 'custom') {
    return { from: fromDate || undefined, to: toDate || undefined };
  }
  return { range: diffRange };
}

function presetButtonCls(active: boolean): string {
  if (active) return 'bg-indigo-600 text-white';
  return 'border border-slate-700 bg-slate-950 text-slate-300 hover:bg-slate-800';
}

function ExecutiveDiffMetricCard({ metric }: { metric: ExecutiveDiffMetric }) {
  return (
    <div className="rounded-lg border border-slate-800 bg-slate-950/75 p-3 text-xs space-y-1.5">
      <div className="flex items-center justify-between gap-2">
        <span className="font-medium text-slate-300">{metric.label}</span>
        <span
          className={`rounded border px-1.5 py-0.5 font-mono text-[9px] font-semibold uppercase ${trendBadgeCls(
            metric.trend
          )}`}
        >
          {metric.trend}
        </span>
      </div>
      <div className="flex items-baseline justify-between gap-2 font-mono">
        <span className="text-slate-400">
          {metric.from_value} → <strong className="text-sm text-white">{metric.to_value}</strong>
        </span>
        <span className={`text-sm font-bold ${trendDeltaCls(metric.trend)}`}>
          {metric.delta > 0 ? `+${metric.delta}` : metric.delta}
        </span>
      </div>
    </div>
  );
}

function ExecutiveDiffDateSelectors({
  availableDates,
  fromValue,
  toValue,
  onFromChange,
  onToChange,
}: {
  availableDates: string[];
  fromValue: string;
  toValue: string;
  onFromChange: (value: string) => void;
  onToChange: (value: string) => void;
}) {
  if (availableDates.length === 0) return null;
  return (
    <>
      <label className="inline-flex items-center gap-1 text-[11px] text-slate-400">
        <span>From</span>
        <select
          aria-label="Diff From Date"
          value={fromValue}
          onChange={(e) => onFromChange(e.target.value)}
          className="rounded-md border border-slate-700 bg-slate-950 px-2 py-1 font-mono text-[11px] text-slate-200 focus:border-indigo-500 focus:outline-none"
        >
          {availableDates.map((d) => (
            <option key={d} value={d}>
              {d}
            </option>
          ))}
        </select>
      </label>
      <label className="inline-flex items-center gap-1 text-[11px] text-slate-400">
        <span>To</span>
        <select
          aria-label="Diff To Date"
          value={toValue}
          onChange={(e) => onToChange(e.target.value)}
          className="rounded-md border border-slate-700 bg-slate-950 px-2 py-1 font-mono text-[11px] text-slate-200 focus:border-indigo-500 focus:outline-none"
        >
          {availableDates.map((d) => (
            <option key={d} value={d}>
              {d}
            </option>
          ))}
        </select>
      </label>
    </>
  );
}

function ExecutiveDiffControls({
  diff,
  diffRange,
  fromDate,
  toDate,
  queryParams,
  onSelectPreset,
  onSelectFrom,
  onSelectTo,
}: {
  diff: ExecutiveDiffResponse | null;
  diffRange: DiffRange;
  fromDate: string;
  toDate: string;
  queryParams: { range?: '7d' | '30d'; from?: string; to?: string };
  onSelectPreset: (range: '7d' | '30d') => void;
  onSelectFrom: (value: string) => void;
  onSelectTo: (value: string) => void;
}) {
  const fromLabel = diff?.from_date || 'from';
  const toLabel = diff?.to_date || 'to';

  return (
    <div className="flex flex-wrap items-center gap-2">
      <button
        onClick={() => onSelectPreset('7d')}
        className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition ${presetButtonCls(diffRange === '7d')}`}
      >
        Last 7d
      </button>
      <button
        onClick={() => onSelectPreset('30d')}
        className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition ${presetButtonCls(diffRange === '30d')}`}
      >
        Last 30d
      </button>

      <ExecutiveDiffDateSelectors
        availableDates={diff?.available_dates || []}
        fromValue={fromDate || diff?.from_date || ''}
        toValue={toDate || diff?.to_date || ''}
        onFromChange={onSelectFrom}
        onToChange={onSelectTo}
      />

      <a
        href={api.getExecutiveDiffUrl({ ...queryParams, format: 'csv' })}
        download={`karon-executive-diff-${fromLabel}-to-${toLabel}.csv`}
        className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
      >
        <Download className="h-3.5 w-3.5" /> Export Diff CSV
      </a>
      <a
        href={api.getExecutiveDiffUrl({ ...queryParams, format: 'html' })}
        target="_blank"
        rel="noreferrer"
        className="inline-flex items-center gap-1.5 rounded-lg border border-indigo-500/40 bg-indigo-600/20 px-3 py-1.5 text-xs font-semibold text-indigo-200 hover:bg-indigo-600/35"
      >
        <ExternalLink className="h-3.5 w-3.5" /> Print / PDF Executive Diff
      </a>
    </div>
  );
}

function ExecutiveDiffBody({ diff, loading }: { diff: ExecutiveDiffResponse | null; loading: boolean }) {
  if (diff) {
    return (
      <>
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-indigo-500/30 bg-indigo-950/25 px-4 py-2.5 text-xs">
          <span className="font-medium text-slate-100">{diff.headline}</span>
          <span className="font-mono text-[11px] text-indigo-300">
            {diff.from_date} → {diff.to_date}
          </span>
        </div>

        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
          {(diff.metrics || []).map((m) => (
            <ExecutiveDiffMetricCard key={m.key} metric={m} />
          ))}
        </div>
      </>
    );
  }

  if (loading) {
    return (
      <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-4 text-center text-xs text-slate-400">
        Computing historical fleet time-travel diff...
      </div>
    );
  }

  return (
    <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-4 text-center text-xs text-slate-500">
      Historical executive diff will appear once daily fleet snapshots are available.
    </div>
  );
}

export function ExecutiveDiffPanel() {
  const [diff, setDiff] = useState<ExecutiveDiffResponse | null>(null);
  const [diffLoading, setDiffLoading] = useState(false);
  const [diffRange, setDiffRange] = useState<DiffRange>('30d');
  const [fromDate, setFromDate] = useState('');
  const [toDate, setToDate] = useState('');

  useEffect(() => {
    let cancelled = false;
    setDiffLoading(true);
    const params = buildDiffQueryParams(diffRange, fromDate, toDate);
    api
      .getExecutiveDiff(params)
      .then((res) => {
        if (cancelled) return;
        setDiff(isValidExecutiveDiff(res) ? res : null);
      })
      .catch(() => {
        if (!cancelled) setDiff(null);
      })
      .finally(() => {
        if (!cancelled) setDiffLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [diffRange, fromDate, toDate]);

  const queryParams = buildDiffQueryParams(diffRange, fromDate, toDate);

  const selectPreset = (range: '7d' | '30d') => {
    setFromDate('');
    setToDate('');
    setDiffRange(range);
  };

  const selectCustomFrom = (value: string) => {
    setFromDate(value);
    setDiffRange('custom');
  };

  const selectCustomTo = (value: string) => {
    setToDate(value);
    setDiffRange('custom');
  };

  return (
    <div className="rounded-xl border border-indigo-500/35 bg-slate-900/70 p-5 space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <Calendar className="h-4 w-4 text-indigo-400" />
            <h3 className="text-sm font-bold text-white">Executive Time-Travel Diff</h3>
            {diff && (
              <span
                className={`rounded border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase ${trendBadgeCls(
                  diff.overall_trend
                )}`}
              >
                {diff.overall_trend}
              </span>
            )}
          </div>
          <p className="mt-1 text-xs text-slate-400">
            Compare historical fleet snapshots across dates to prove CVE burn-down, KEV remediation, and hygiene
            progress for leadership &amp; auditors.
          </p>
        </div>

        <ExecutiveDiffControls
          diff={diff}
          diffRange={diffRange}
          fromDate={fromDate}
          toDate={toDate}
          queryParams={queryParams}
          onSelectPreset={selectPreset}
          onSelectFrom={selectCustomFrom}
          onSelectTo={selectCustomTo}
        />
      </div>

      <ExecutiveDiffBody diff={diff} loading={diffLoading} />
    </div>
  );
}
