const STATIC_IMPORT_TITLE =
  'Statically imported in application source/entrypoint AST import graph (distinct from live /proc in-memory load)';

export function StaticallyImportedBadge({ compact = false }: { compact?: boolean }) {
  const sizeClass = compact ? 'px-1 py-0.5 text-[9px]' : 'px-1.5 py-0.5 text-[10px]';
  return (
    <span
      title={STATIC_IMPORT_TITLE}
      className={`inline-flex items-center rounded border border-sky-500/40 bg-sky-500/15 font-mono font-semibold uppercase text-sky-200 ${sizeClass}`}
    >
      STATICALLY IMPORTED
    </span>
  );
}
