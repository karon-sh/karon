import { useState } from 'react';
import { X } from 'lucide-react';
import type { CampaignCreateRequest, CampaignTargetType } from '../../../lib';

interface Props {
  creating: boolean;
  createErr: string;
  onCreate: (req: CampaignCreateRequest) => Promise<boolean>;
  onClose: () => void;
}

export function CampaignFormDrawer({ creating, createErr, onCreate, onClose }: Props) {
  const [title, setTitle] = useState('');
  const [targetType, setTargetType] = useState<CampaignTargetType>('cve');
  const [targetQuery, setTargetQuery] = useState('');
  const [fixedVersion, setFixedVersion] = useState('');
  const [dueDate, setDueDate] = useState('');
  const [description, setDescription] = useState('');

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const ok = await onCreate({
      title: title.trim(),
      target_type: targetType,
      target_query: targetQuery.trim(),
      fixed_version: fixedVersion.trim() || undefined,
      due_date: dueDate.trim() || undefined,
      description: description.trim() || undefined,
    });
    if (ok) {
      setTitle('');
      setTargetQuery('');
      setFixedVersion('');
      setDueDate('');
      setDescription('');
    }
  };

  return (
    <form
      onSubmit={handleSubmit}
      className="space-y-4 rounded-2xl border border-indigo-500/40 bg-slate-900/85 p-5"
    >
      <div className="flex items-center justify-between">
        <h3 className="text-sm font-bold text-white">Launch New Remediation Campaign</h3>
        <button
          type="button"
          onClick={onClose}
          className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-white"
          aria-label="Close launch campaign form"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-3">
        <div>
          <label htmlFor="camp-title" className="block text-[11px] font-medium text-slate-300">
            Campaign Title *
          </label>
          <input
            id="camp-title"
            type="text"
            required
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            placeholder="e.g. Eliminate Log4Shell Across Prod"
            className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
          />
        </div>

        <div>
          <label htmlFor="camp-target-type" className="block text-[11px] font-medium text-slate-300">
            Target Type *
          </label>
          <select
            id="camp-target-type"
            value={targetType}
            onChange={(e) => setTargetType(e.target.value as CampaignTargetType)}
            className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-indigo-500 focus:outline-none"
          >
            <option value="cve">CVE / KEV</option>
            <option value="package">Package / SBOM</option>
            <option value="eol_runtime">EOL Runtime</option>
            <option value="tls_crypto">TLS / Weak Crypto</option>
            <option value="ai_posture">AI / MCP Posture</option>
          </select>
        </div>

        <div>
          <label htmlFor="camp-target-query" className="block text-[11px] font-medium text-slate-300">
            Target Query *
          </label>
          <input
            id="camp-target-query"
            type="text"
            required
            value={targetQuery}
            onChange={(e) => setTargetQuery(e.target.value)}
            placeholder="CVE-2021-44228, log4j-core, java 8, weak_classic, mcp"
            className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
          />
        </div>

        <div>
          <label htmlFor="camp-fixed-version" className="block text-[11px] font-medium text-slate-300">
            Target Fixed Version
          </label>
          <input
            id="camp-fixed-version"
            type="text"
            value={fixedVersion}
            onChange={(e) => setFixedVersion(e.target.value)}
            placeholder="e.g. 2.17.1 or Java 21 LTS"
            className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
          />
        </div>

        <div>
          <label htmlFor="camp-due-date" className="block text-[11px] font-medium text-slate-300">
            Due Date
          </label>
          <input
            id="camp-due-date"
            type="date"
            value={dueDate}
            onChange={(e) => setDueDate(e.target.value)}
            className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-indigo-500 focus:outline-none"
          />
        </div>

        <div>
          <label htmlFor="camp-description" className="block text-[11px] font-medium text-slate-300">
            Description
          </label>
          <input
            id="camp-description"
            type="text"
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="Audit SLA context or remediation playbook note"
            className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
          />
        </div>
      </div>

      {createErr && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-950/30 px-3 py-2 text-xs text-rose-200">
          {createErr}
        </div>
      )}

      <div className="flex items-center justify-end gap-2">
        <button
          type="button"
          onClick={onClose}
          className="rounded-lg border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-300 hover:bg-slate-800"
        >
          Cancel
        </button>
        <button
          type="submit"
          disabled={creating}
          className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
        >
          {creating ? 'Discovering Live Targets...' : 'Create & Auto-Discover Targets'}
        </button>
      </div>
    </form>
  );
}
