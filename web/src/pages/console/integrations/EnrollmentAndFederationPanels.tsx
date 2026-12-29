import { useState } from 'react';
import { Check, Copy, Globe, KeyRound, Terminal } from 'lucide-react';
import { api } from '../../../lib';
import type { EnrollmentTokenResponse, FederationEnclavesResponse } from '../../../lib';

const CI_GATE_SNIPPET = `# Pre-Deploy CI Container Image Gate (blocks AGPL/BSL licenses, KEVs, EOL runtimes before deploy)
karon-agent --scan-image="ghcr.io/your-org/order-api:\${GITHUB_SHA}" \\
  --server="https://karon.internal:8080" \\
  --app="order-api" --env="prod" \\
  --policy-fail-on=high`;

export function EnrollmentAndFederationPanels({
  enclaves,
  canAdmin,
  copiedKey,
  onCopy,
  onRefreshAudit,
}: {
  enclaves: FederationEnclavesResponse | null;
  canAdmin: boolean;
  copiedKey: string;
  onCopy: (key: string, text: string) => void;
  onRefreshAudit: () => void;
}) {
  const [enrollToken, setEnrollToken] = useState<EnrollmentTokenResponse | null>(null);
  const [enrollMsg, setEnrollMsg] = useState('');
  const [enrollLabel, setEnrollLabel] = useState('prod-fleet');

  const handleMintEnrollmentToken = async () => {
    setEnrollMsg('Minting short-lived bootstrap token...');
    try {
      const res = await api.createEnrollmentToken({
        label: enrollLabel.trim() || 'prod-fleet',
        environment: 'prod',
        max_uses: 5,
        ttl_minutes: 60,
      });
      setEnrollToken(res);
      setEnrollMsg(
        `Minted token valid until ${new Date(res.expires_at).toLocaleTimeString()} (max ${res.max_uses} hosts).`
      );
      onRefreshAudit();
    } catch (e) {
      setEnrollMsg(String(e));
    }
  };

  return (
    <>
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/60 p-5">
          <div className="flex items-center gap-2">
            <KeyRound className="h-4 w-4 text-emerald-400" />
            <h3 className="text-sm font-bold text-white">1-Click Agent mTLS Enrollment &amp; Zero-Restart Rotation</h3>
          </div>
          <p className="text-xs text-slate-400">
            Mint a short-lived SHA-256-hashed bootstrap token (
            <code className="text-slate-300">POST /api/v1/enrollment/tokens</code>) so new agents auto-mint host-scoped
            ECDSA client certs and hot-rotate before expiry.
          </p>
          <div className="flex flex-wrap items-center gap-2">
            <input
              type="text"
              value={enrollLabel}
              onChange={(e) => setEnrollLabel(e.target.value)}
              aria-label="Enrollment token label"
              placeholder="Token label (e.g. prod-fleet)"
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-200 focus:border-emerald-500 focus:outline-none"
            />
            <button
              onClick={handleMintEnrollmentToken}
              disabled={!canAdmin}
              className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-40"
            >
              <KeyRound className="h-3.5 w-3.5" /> Mint Bootstrap Token
            </button>
          </div>
          {enrollMsg && <p className="text-[11px] text-emerald-300">{enrollMsg}</p>}
          {enrollToken && (
            <div className="space-y-1.5 rounded-lg border border-emerald-500/30 bg-slate-950 p-3">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-[10px] text-emerald-400">
                  READY-TO-RUN AGENT BOOTSTRAP COMMAND (SHOWN ONCE)
                </span>
                <button
                  onClick={() => onCopy('enroll-cmd', enrollToken.enroll_command)}
                  className="inline-flex items-center gap-1 text-[11px] text-slate-300 hover:text-white"
                >
                  {copiedKey === 'enroll-cmd' ? (
                    <Check className="h-3 w-3 text-emerald-400" />
                  ) : (
                    <Copy className="h-3 w-3" />
                  )}
                  {copiedKey === 'enroll-cmd' ? 'Copied' : 'Copy'}
                </button>
              </div>
              <pre className="overflow-x-auto font-mono text-[11px] text-emerald-200">{enrollToken.enroll_command}</pre>
            </div>
          )}
        </div>

        <div className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/60 p-5">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Globe className="h-4 w-4 text-cyan-400" />
              <h3 className="text-sm font-bold text-white">Multi-Enclave Hub-and-Spoke Federation &amp; SCIM 2.0</h3>
            </div>
            <span className="rounded border border-cyan-500/40 bg-cyan-500/15 px-2 py-0.5 font-mono text-[10px] text-cyan-300">
              {enclaves?.total_enclaves ?? 0} enclave(s)
            </span>
          </div>
          <p className="text-xs text-slate-400">
            Segmented enclaves (PCI CDE, mainframe DMZ, regional clouds) ship gzipped, HMAC-SHA256-signed delta rollups
            to <code className="text-slate-300">POST /api/v1/federation/rollup</code>. Dynamic Entra/Okta group RBAC
            syncs via <code className="text-slate-300">/scim/v2/Users</code> &amp;{' '}
            <code className="text-slate-300">/scim/v2/Groups</code>.
          </p>
          {enclaves && (enclaves.enclaves || []).length > 0 ? (
            <div className="space-y-1.5">
              {(enclaves.enclaves || []).map((e) => (
                <div
                  key={e.enclave_id}
                  className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/80 px-3 py-2 text-xs"
                >
                  <div>
                    <span className="font-semibold text-white">{e.enclave_id}</span>
                    {e.region && <span className="ml-2 text-slate-400">({e.region})</span>}
                  </div>
                  <div className="font-mono text-[11px] text-slate-300">
                    {e.apps_count} apps · {e.hosts_count} hosts ·{' '}
                    <span className={e.status === 'online' ? 'text-emerald-400' : 'text-amber-400'}>{e.status}</span>
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-[11px] text-cyan-200">
              {`# Relay an isolated PCI CDE or mainframe enclave to this hub:\nkaron-server --hub-url=https://karon-hub.internal:8080 \\\n  --hub-enclave-id=pci-cde-eu --hub-signing-secret=$SECRET`}
            </pre>
          )}
        </div>
      </div>

      <div className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/60 p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Terminal className="h-4 w-4 text-amber-400" />
            <h3 className="text-sm font-bold text-white">Pre-Deploy CI Image Policy Gate (`karon-agent --scan-image`)</h3>
          </div>
          <button
            onClick={() => onCopy('ci', CI_GATE_SNIPPET)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
          >
            {copiedKey === 'ci' ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
            {copiedKey === 'ci' ? 'Copied' : 'Copy CI Gate'}
          </button>
        </div>
        <p className="text-xs text-slate-400">
          Run in GitHub Actions / GitLab CI to evaluate a candidate Docker image or build directory against Karon&apos;s
          live Runtime Policies (<code className="text-slate-300">POST /api/v1/policies/evaluate-snapshot</code>) before
          it reaches production — exits code <code className="text-rose-300">2</code> on policy violation without
          polluting prod inventory.
        </p>
        <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-3.5 font-mono text-[11px] text-emerald-300">
          {CI_GATE_SNIPPET}
        </pre>
      </div>
    </>
  );
}
