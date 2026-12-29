import { Search } from 'lucide-react';
import type { DocGuide } from '../../../data/docsGuides';

const CATEGORIES: DocGuide['category'][] = [
  'Start Here',
  'Deployment Playbooks',
  'Enterprise & Legacy',
  'Integrations & Automation',
  'Operations & Security',
];

interface DocsSidebarProps {
  search: string;
  onSearchChange: (val: string) => void;
  filteredGuides: DocGuide[];
  activeGuide: DocGuide;
  onSelectGuide: (slug: string) => void;
}

export function DocsSidebar({
  search,
  onSearchChange,
  filteredGuides,
  activeGuide,
  onSelectGuide,
}: DocsSidebarProps) {
  return (
    <aside className="lg:col-span-3">
      <div className="sticky top-20 space-y-5">
        <div className="relative">
          <Search className="pointer-events-none absolute left-3 top-2.5 h-3.5 w-3.5 text-slate-500" />
          <input
            type="text"
            value={search}
            onChange={(e) => onSearchChange(e.target.value)}
            placeholder="Filter guides (Helm, DX, Slack, MCP, mTLS...)"
            className="w-full rounded-lg border border-slate-800 bg-slate-900/90 py-2 pl-8 pr-3 text-xs text-slate-100 placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
          />
        </div>

        <nav className="space-y-5">
          {CATEGORIES.map((cat) => {
            const items = filteredGuides.filter((g) => g.category === cat);
            if (items.length === 0) return null;
            return (
              <div key={cat}>
                <div className="mb-1.5 px-2 text-[10px] font-bold uppercase tracking-widest text-slate-500">
                  {cat}
                </div>
                <div className="space-y-1">
                  {items.map((item) => {
                    const active = item.slug === activeGuide.slug;
                    return (
                      <button
                        key={item.slug}
                        onClick={() => onSelectGuide(item.slug)}
                        className={`flex w-full items-center justify-between rounded-lg px-2.5 py-2 text-left text-xs font-medium transition ${
                          active
                            ? 'bg-indigo-600/20 text-indigo-200 ring-1 ring-inset ring-indigo-500/40'
                            : 'text-slate-400 hover:bg-slate-900 hover:text-slate-200'
                        }`}
                      >
                        <span className="truncate">{item.shortTitle}</span>
                        <span className="ml-2 font-mono text-[10px] text-slate-500">{item.readTime}</span>
                      </button>
                    );
                  })}
                </div>
              </div>
            );
          })}
        </nav>

        <div className="hidden rounded-xl border border-slate-800/80 bg-slate-900/40 p-3.5 lg:block">
          <div className="text-[10px] font-bold uppercase tracking-widest text-slate-500">On This Page</div>
          <ul className="mt-2 space-y-1.5 text-xs">
            {activeGuide.sections.map((sec) => (
              <li key={sec.id}>
                <a href={`#${sec.id}`} className="block truncate text-slate-400 transition hover:text-indigo-300">
                  {sec.title}
                </a>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </aside>
  );
}
