import { Check, Copy } from 'lucide-react';
import type { PolicySchemaResponse } from '../../../lib';

interface Props {
  schema: PolicySchemaResponse;
  loading: boolean;
  copiedYaml: boolean;
  onCopyYaml: () => void;
}

export function PolicySchemaDrawer({ schema, loading, copiedYaml, onCopyYaml }: Props) {
  const supportedTypes = schema.supported_types || [];
  const predicates = schema.predicates || [];

  return (
    <div className="space-y-4 rounded-xl border border-indigo-500/35 bg-slate-900/80 p-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-sm font-semibold text-white">Declarative Policy YAML Schema &amp; Starter Template</h3>
          <p className="mt-0.5 text-xs text-slate-400">
            Compose AND-ed <code className="text-indigo-200">match:</code> predicates in{' '}
            <code className="text-slate-200">--policy-file</code> to enforce custom runtime, SBOM, crypto, and AI
            guardrails.
          </p>
        </div>
        <button
          onClick={onCopyYaml}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:bg-slate-800"
        >
          {copiedYaml ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
          {copiedYaml ? 'Copied YAML' : 'Copy YAML'}
        </button>
      </div>

      {loading ? (
        <div className="py-6 text-center text-xs text-slate-400">Loading policy schema...</div>
      ) : (
        <>
          {supportedTypes.length > 0 && (
            <div>
              <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                Supported Rule Types
              </div>
              <div className="flex flex-wrap gap-1.5">
                {supportedTypes.map((t) => (
                  <code
                    key={t}
                    className="rounded border border-indigo-500/30 bg-indigo-500/10 px-2 py-0.5 font-mono text-[10px] text-indigo-200"
                  >
                    {t}
                  </code>
                ))}
              </div>
            </div>
          )}

          {predicates.length > 0 && (
            <div className="overflow-x-auto rounded-lg border border-slate-800">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 bg-slate-950/70 uppercase text-slate-400">
                  <tr>
                    <th className="px-3 py-2">Predicate Key</th>
                    <th className="px-3 py-2">Type</th>
                    <th className="px-3 py-2">Description</th>
                    <th className="px-3 py-2">Example</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70 bg-slate-950/35">
                  {predicates.map((p) => (
                    <tr key={p.yaml_key}>
                      <td className="px-3 py-2 font-mono font-semibold text-cyan-300">{p.yaml_key}</td>
                      <td className="px-3 py-2 font-mono text-[11px] text-slate-400">{p.type}</td>
                      <td className="px-3 py-2 text-slate-300">{p.description}</td>
                      <td className="px-3 py-2 font-mono text-[11px] text-emerald-300">{p.example}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <div>
            <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              Starter policy.yaml
            </div>
            <pre className="max-h-72 overflow-auto rounded-lg border border-slate-800 bg-slate-950/90 p-4 font-mono text-[11px] leading-relaxed text-emerald-200">
              {schema.starter_yaml}
            </pre>
          </div>
        </>
      )}
    </div>
  );
}
