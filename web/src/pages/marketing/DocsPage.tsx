import { useMemo, useState } from 'react';
import { ArrowLeft, ArrowRight, Check, CheckCircle2 } from 'lucide-react';
import { DOC_GUIDES, findDocGuide, type DocGuide } from '../../data/docsGuides';
import { IS_STATIC_SITE } from '../../lib';
import { SiteHeader } from '../../components/ui';
import { DocsSidebar } from './docs/DocsSidebar';
import { DocsArticleSection, DocsGuideTable } from './docs/DocsArticleSection';

interface Props {
  slug: string;
  version: string;
  onSelectGuide: (slug: string) => void;
  onGoHome: () => void;
  onOpenPlatform?: () => void;
  onOpenPricing?: () => void;
  onOpenInsights?: (slug?: string) => void;
  onLaunchDemo: (tab?: string) => void;
}

function matchesGuideQuery(g: DocGuide, q: string): boolean {
  if (g.title.toLowerCase().includes(q) || g.shortTitle.toLowerCase().includes(q) || g.subtitle.toLowerCase().includes(q)) {
    return true;
  }
  return g.sections.some((s) => s.title.toLowerCase().includes(q) || s.summary.toLowerCase().includes(q));
}

export function DocsPage({
  slug,
  version,
  onSelectGuide,
  onGoHome,
  onOpenPlatform,
  onOpenPricing,
  onOpenInsights,
  onLaunchDemo,
}: Props) {
  const [search, setSearch] = useState('');
  const guide = findDocGuide(slug);
  const currentIdx = DOC_GUIDES.findIndex((g) => g.slug === guide.slug);
  const prevGuide = currentIdx > 0 ? DOC_GUIDES[currentIdx - 1] : null;
  const nextGuide = currentIdx >= 0 && currentIdx < DOC_GUIDES.length - 1 ? DOC_GUIDES[currentIdx + 1] : null;

  const filteredGuides = useMemo(() => {
    const q = search.trim().toLowerCase();
    return q ? DOC_GUIDES.filter((g) => matchesGuideQuery(g, q)) : DOC_GUIDES;
  }, [search]);

  return (
    <div className="min-h-screen bg-[#09090b] text-zinc-100">
      <SiteHeader
        active="docs"
        onGoHome={onGoHome}
        onOpenPlatform={() => onOpenPlatform?.()}
        onOpenPricing={onOpenPricing}
        onOpenInsights={(s) => onOpenInsights?.(s)}
        onOpenDocs={(s) => onSelectGuide(s || 'getting-started')}
        onLaunchDemo={(t) => onLaunchDemo(t || guide.demoTab || 'overview')}
      />
      <div className="border-b border-white/[0.06] bg-white/[0.015]">
        <div className="mx-auto flex max-w-7xl items-center justify-between px-6 py-2 font-mono text-[11px] text-zinc-500">
          <span>
            Documentation / {guide.category} / {guide.shortTitle}
          </span>
          <span>v{version}</span>
        </div>
      </div>

      <div className="mx-auto grid max-w-7xl grid-cols-1 gap-8 px-6 py-8 lg:grid-cols-12">
        <DocsSidebar
          search={search}
          onSearchChange={setSearch}
          filteredGuides={filteredGuides}
          activeGuide={guide}
          onSelectGuide={onSelectGuide}
        />

        <main className="min-w-0 space-y-8 lg:col-span-9">
          <div className="rounded-2xl border border-slate-800 bg-gradient-to-br from-slate-900/90 via-slate-900/60 to-indigo-950/25 p-6">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <span className="rounded-md border border-indigo-500/35 bg-indigo-500/15 px-2 py-0.5 font-mono text-[11px] font-semibold text-indigo-300">
                {guide.category}
              </span>
              <span className="font-mono text-slate-500">· {guide.readTime} read</span>
              {guide.audiences.map((aud) => (
                <span
                  key={aud}
                  className="rounded border border-slate-800 bg-slate-950/70 px-2 py-0.5 text-[11px] text-slate-400"
                >
                  {aud}
                </span>
              ))}
            </div>
            <h1 className="mt-3 text-2xl font-extrabold tracking-tight text-white sm:text-3xl">{guide.title}</h1>
            <p className="mt-2.5 text-sm leading-relaxed text-slate-300">{guide.subtitle}</p>
          </div>

          {guide.table && <DocsGuideTable table={guide.table} />}

          <div className="space-y-8">
            {guide.sections.map((sec) => (
              <DocsArticleSection key={sec.id} sec={sec} />
            ))}
          </div>

          <div className="rounded-2xl border border-emerald-500/30 bg-emerald-950/15 p-5">
            <div className="flex items-center gap-2 text-sm font-bold text-emerald-200">
              <CheckCircle2 className="h-4 w-4 text-emerald-400" /> Verify Your Rollout
            </div>
            <ul className="mt-3 space-y-2 text-xs text-slate-200">
              {guide.verifyChecklist.map((item) => (
                <li key={item} className="flex items-start gap-2">
                  <Check className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
                  <span>{item}</span>
                </li>
              ))}
            </ul>
            <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t border-emerald-500/20 pt-4">
              <span className="text-xs text-slate-400">
                {IS_STATIC_SITE
                  ? 'Want to explore this live? The interactive demo runs on Render (free tier may take ~20s on cold boot).'
                  : 'Explore live data right now in the interactive Karon console.'}
              </span>
              <button
                onClick={() => onLaunchDemo(guide.demoTab || 'overview')}
                className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-2 text-xs font-semibold text-white transition hover:bg-indigo-500"
              >
                Open Live Console <ArrowRight className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 border-t border-slate-800/80 pt-6 sm:grid-cols-2">
            {prevGuide ? (
              <button
                onClick={() => onSelectGuide(prevGuide.slug)}
                className="flex flex-col items-start rounded-xl border border-slate-800 bg-slate-900/50 p-4 text-left transition hover:border-indigo-500/40 hover:bg-slate-900"
              >
                <span className="inline-flex items-center gap-1 text-[11px] text-slate-500">
                  <ArrowLeft className="h-3 w-3" /> Previous Guide
                </span>
                <span className="mt-1 text-sm font-semibold text-white">{prevGuide.shortTitle}</span>
              </button>
            ) : (
              <div />
            )}

            {nextGuide && (
              <button
                onClick={() => onSelectGuide(nextGuide.slug)}
                className="flex flex-col items-end rounded-xl border border-slate-800 bg-slate-900/50 p-4 text-right transition hover:border-indigo-500/40 hover:bg-slate-900"
              >
                <span className="inline-flex items-center gap-1 text-[11px] text-slate-500">
                  Next Guide <ArrowRight className="h-3 w-3" />
                </span>
                <span className="mt-1 text-sm font-semibold text-white">{nextGuide.shortTitle}</span>
              </button>
            )}
          </div>
        </main>
      </div>
    </div>
  );
}
