import { Home, Lock } from 'lucide-react';
import { withBase, type AuthStatus } from '../../lib';

const PROVIDER_LABELS: Record<string, string> = {
  google: 'Google Workspace',
  entra: 'Microsoft Entra ID',
  okta: 'Okta',
  keycloak: 'Keycloak',
  auth0: 'Auth0',
  'karon-cloud': 'Karon Cloud',
};

const PROVIDER_BUTTON_LABELS: Record<string, string> = {
  google: 'Google',
  entra: 'Microsoft Entra ID',
  okta: 'Okta',
  keycloak: 'Keycloak',
  auth0: 'Auth0',
  'karon-cloud': 'Karon Cloud',
};

export function SsoGateView({ authStatus, onGoHome }: { authStatus: AuthStatus; onGoHome: () => void }) {
  const providerKey = authStatus.provider || 'google';
  const providerName = PROVIDER_LABELS[providerKey] || 'Enterprise OIDC';
  const buttonName = PROVIDER_BUTTON_LABELS[providerKey] || providerName;

  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-slate-950 px-6 text-slate-100">
      <div className="w-full max-w-md rounded-2xl border border-slate-800 bg-slate-900/80 p-8 shadow-2xl">
        <div className="flex items-center gap-3">
          <img
            src={withBase('/karon-icon-512.png')}
            alt="karon.sh logo"
            className="h-10 w-10 rounded-xl shadow-lg shadow-sky-500/20 ring-1 ring-indigo-400/35"
          />
          <div>
            <h1 className="text-lg font-bold tracking-tight text-white">Karon Console</h1>
            <p className="text-xs text-slate-400">Enterprise Runtime &amp; CVE Landscape</p>
          </div>
        </div>

        <div className="mt-6 rounded-xl border border-indigo-500/30 bg-indigo-950/20 p-4 text-xs text-slate-300">
          <div className="flex items-center gap-2 font-semibold text-indigo-200">
            <Lock className="h-3.5 w-3.5 text-indigo-400" /> {providerName} SSO Required
          </div>
          <p className="mt-1.5 leading-relaxed text-slate-400">
            Sign in with your authorized {providerName} identity to inspect production runtimes, SBOMs, drift history,
            and compliance audit packs.
          </p>
        </div>

        <a
          href={authStatus.login_url || '/auth/oidc/login'}
          className="mt-6 flex w-full items-center justify-center gap-2 rounded-xl bg-indigo-600 px-4 py-3 text-sm font-semibold text-white transition hover:bg-indigo-500"
        >
          Sign in with {buttonName}
        </a>

        <button
          onClick={onGoHome}
          className="mt-3 flex w-full items-center justify-center gap-1.5 rounded-xl border border-slate-800 bg-slate-950 px-4 py-2.5 text-xs font-medium text-slate-400 transition hover:bg-slate-800 hover:text-slate-200"
        >
          <Home className="h-3.5 w-3.5" /> Back to Landing Page
        </button>
      </div>
    </div>
  );
}
