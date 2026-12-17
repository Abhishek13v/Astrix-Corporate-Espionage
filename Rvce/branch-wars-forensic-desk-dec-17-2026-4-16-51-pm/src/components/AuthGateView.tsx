import { useEffect, useState } from 'react';
import { Check, KeyRound, ShieldCheck, UserPlus } from 'lucide-react';
import type { AuthStatusResponse, AuthUser } from '../types/forensics';

interface AuthGateViewProps {
  onAuthenticated: (token: string, user: AuthUser) => void;
}

type AuthMode = 'user_login' | 'user_register' | 'admin_login';

const ALPHANUMERIC_REGEX = /^[a-zA-Z0-9]{4,24}$/;

export function AuthGateView({ onAuthenticated }: AuthGateViewProps) {
  const [mode, setMode] = useState<AuthMode>('user_login');
  const [authStatus, setAuthStatus] = useState<AuthStatusResponse | null>(null);
  const [username, setUsername] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    fetch('/api/auth/status')
      .then((res) => res.json())
      .then((data: AuthStatusResponse) => setAuthStatus(data))
      .catch(() => {
        setAuthStatus({ admin_configured: false, admin_source: 'unclaimed', registered_user_count: 0 });
      });
  }, []);

  const isUsernameLenOk = username.length >= 4 && username.length <= 24;
  const isUsernameAlphaNum = /^[a-zA-Z0-9]+$/.test(username);
  const isUsernameNotReserved = username.toLowerCase() !== 'admin' && username.toLowerCase() !== 'administrator';
  const isUsernameValid = ALPHANUMERIC_REGEX.test(username) && isUsernameNotReserved;

  const handleModeSwitch = (next: AuthMode) => {
    setMode(next);
    setError(null);
    setPassword('');
    setConfirmPassword('');
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (mode === 'user_register') {
      if (!isUsernameValid) {
        setError('Username must be 4–24 alphanumeric characters (letters and numbers only).');
        return;
      }
      if (password.length < 8) {
        setError('Password must be at least 8 characters long.');
        return;
      }
      if (password !== confirmPassword) {
        setError('Passwords do not match.');
        return;
      }
    }

    if (mode === 'admin_login' && authStatus?.admin_source === 'unclaimed') {
      if (password.length < 8) {
        setError('Initial Admin password must be at least 8 characters long.');
        return;
      }
      if (password !== confirmPassword) {
        setError('Admin passwords do not match.');
        return;
      }
    }

    setSubmitting(true);
    try {
      let endpoint = '/api/auth/login';
      let payload: Record<string, string> = { username, password };

      if (mode === 'user_register') {
        endpoint = '/api/auth/register';
        payload = { username, password, displayName };
      } else if (mode === 'admin_login') {
        endpoint =
          authStatus?.admin_source === 'unclaimed'
            ? '/api/auth/admin/claim'
            : '/api/auth/admin/login';
        payload = { password };
      }

      const res = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });

      const body = (await res.json()) as { token?: string; user?: AuthUser; error?: string };
      if (!res.ok || !body.token || !body.user) {
        throw new Error(body.error ?? 'Authentication failed.');
      }

      onAuthenticated(body.token, body.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to authenticate.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#F8FAFC] flex flex-col justify-center px-4 py-10">
      <div className="mx-auto w-full max-w-4xl grid grid-cols-1 gap-8 lg:grid-cols-12 items-stretch">
        {/* Left Briefing Panel */}
        <section className="lg:col-span-6 border border-[#E2E8F0] rounded-lg bg-[#FFFFFF] p-7 flex flex-col justify-between space-y-6">
          <div className="space-y-4">
            <div className="text-xs font-medium text-[#1D4ED8]">
              Corporate Espionage & Leak Forensics
            </div>
            <h1 className="font-display text-2xl font-bold tracking-tight text-[#0F172A] text-balance">
              Branch Wars Forensic Desk
            </h1>
            <p className="text-sm leading-relaxed text-[#475569]">
              Investigate corporate data exfiltration across four threat vectors—Confidential Information, Suspicious Emails, Unauthorised Access, and Internal Activities—backed by SHA-256 Chain of Custody and two-stage ML/NLP scoring.
            </p>
          </div>

          <div className="space-y-3 pt-4 border-t border-[#E2E8F0] text-xs text-[#475569]">
            <div className="flex items-start gap-2.5">
              <ShieldCheck className="h-4 w-4 text-[#15803D] shrink-0 mt-0.5" />
              <div>
                <span className="font-semibold text-[#0F172A]">Admin Governance:</span>{' '}
                Controls detection policy thresholds, two-stage SDG 12 gating, case reset, and investigator accounts.
              </div>
            </div>
            <div className="flex items-start gap-2.5">
              <UserPlus className="h-4 w-4 text-[#1D4ED8] shrink-0 mt-0.5" />
              <div>
                <span className="font-semibold text-[#0F172A]">Investigator Accounts:</span>{' '}
                Register with a unique alphanumeric username (e.g. <span className="font-mono">analyst2026</span>) to ingest evidence, triage alerts, inspect graphs, and export dossiers.
              </div>
            </div>
            <div className="flex items-start gap-2.5">
              <KeyRound className="h-4 w-4 text-[#475569] shrink-0 mt-0.5" />
              <div>
                <span className="font-semibold text-[#0F172A]">Session Protection:</span>{' '}
                Signed Bearer tokens held strictly in memory with salted <span className="font-mono">scrypt</span> password verification on the server.
              </div>
            </div>
          </div>
        </section>

        {/* Right Authentication Form */}
        <section className="lg:col-span-6 border border-[#E2E8F0] rounded-lg bg-[#FFFFFF] p-7 flex flex-col justify-between">
          <div className="space-y-5">
            {/* Segmented Mode Selector */}
            <div className="grid grid-cols-3 gap-1 p-1 bg-[#F1F5F9] rounded-md">
              <button
                type="button"
                onClick={() => handleModeSwitch('user_login')}
                className={`py-2 px-2 text-xs font-medium rounded-sm transition-colors whitespace-nowrap ${
                  mode === 'user_login'
                    ? 'bg-[#FFFFFF] text-[#0F172A] shadow-xs'
                    : 'text-[#64748B] hover:text-[#0F172A]'
                }`}
              >
                User Sign In
              </button>
              <button
                type="button"
                onClick={() => handleModeSwitch('user_register')}
                className={`py-2 px-2 text-xs font-medium rounded-sm transition-colors whitespace-nowrap ${
                  mode === 'user_register'
                    ? 'bg-[#FFFFFF] text-[#0F172A] shadow-xs'
                    : 'text-[#64748B] hover:text-[#0F172A]'
                }`}
              >
                Create Username
              </button>
              <button
                type="button"
                onClick={() => handleModeSwitch('admin_login')}
                className={`py-2 px-2 text-xs font-medium rounded-sm transition-colors whitespace-nowrap ${
                  mode === 'admin_login'
                    ? 'bg-[#FFFFFF] text-[#0F172A] shadow-xs'
                    : 'text-[#64748B] hover:text-[#0F172A]'
                }`}
              >
                Admin Access
              </button>
            </div>

            <form onSubmit={handleSubmit} className="space-y-4">
              {mode === 'admin_login' ? (
                <div className="space-y-1">
                  <h2 className="font-display text-base font-semibold text-[#0F172A]">
                    {authStatus?.admin_source === 'unclaimed'
                      ? 'First-Run Admin Credential Setup'
                      : 'Administrator Sign In'}
                  </h2>
                  <p className="text-xs text-[#64748B]">
                    {authStatus?.admin_source === 'unclaimed'
                      ? 'No Admin password is set yet. Create the Admin password now to lock and claim administrator access.'
                      : authStatus?.admin_source === 'env'
                        ? 'Enter the server-configured Admin passcode to manage policy thresholds and investigator accounts.'
                        : 'Enter your claimed Admin password to unlock full SOC governance controls.'}
                  </p>
                </div>
              ) : mode === 'user_register' ? (
                <div className="space-y-1">
                  <h2 className="font-display text-base font-semibold text-[#0F172A]">
                    Create Investigator Account
                  </h2>
                  <p className="text-xs text-[#64748B]">
                    Choose an alphanumeric username (4–24 letters and digits) to sign your forensic audit actions.
                  </p>
                </div>
              ) : (
                <div className="space-y-1">
                  <h2 className="font-display text-base font-semibold text-[#0F172A]">
                    Investigator Sign In
                  </h2>
                  <p className="text-xs text-[#64748B]">
                    Sign in with your registered alphanumeric username or switch to Create Username to register.
                  </p>
                </div>
              )}

              {mode !== 'admin_login' && (
                <div className="space-y-1.5">
                  <label className="block text-xs font-medium text-[#334155]">
                    Alphanumeric Username
                  </label>
                  <input
                    type="text"
                    required
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    placeholder="e.g. analyst2026"
                    autoComplete="username"
                    className="w-full rounded-md border border-[#CBD5E1] bg-[#FFFFFF] px-3 py-2 font-mono text-xs text-[#0F172A] focus:border-[#1D4ED8] focus:outline-none"
                  />
                  {mode === 'user_register' && (
                    <div className="pt-1 space-y-1 text-[11px]">
                      <div className={`flex items-center gap-1.5 ${isUsernameLenOk ? 'text-[#15803D]' : 'text-[#64748B]'}`}>
                        <Check className="h-3 w-3" />
                        <span>4 to 24 characters</span>
                      </div>
                      <div className={`flex items-center gap-1.5 ${isUsernameAlphaNum && isUsernameNotReserved ? 'text-[#15803D]' : 'text-[#64748B]'}`}>
                        <Check className="h-3 w-3" />
                        <span>Alphanumeric only (A–Z, 0–9, no spaces or symbols)</span>
                      </div>
                    </div>
                  )}
                </div>
              )}

              {mode === 'user_register' && (
                <div className="space-y-1.5">
                  <label className="block text-xs font-medium text-[#334155]">
                    Full Name / Investigator Title (Optional)
                  </label>
                  <input
                    type="text"
                    value={displayName}
                    onChange={(e) => setDisplayName(e.target.value)}
                    placeholder="e.g. Alex Rivera — Senior DFIR Analyst"
                    className="w-full rounded-md border border-[#CBD5E1] bg-[#FFFFFF] px-3 py-2 text-xs text-[#0F172A] focus:border-[#1D4ED8] focus:outline-none"
                  />
                </div>
              )}

              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-[#334155]">
                  {mode === 'admin_login' ? 'Admin Password / Passcode' : 'Password'}
                </label>
                <input
                  type="password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Minimum 8 characters"
                  autoComplete={mode === 'user_register' ? 'new-password' : 'current-password'}
                  className="w-full rounded-md border border-[#CBD5E1] bg-[#FFFFFF] px-3 py-2 text-xs text-[#0F172A] focus:border-[#1D4ED8] focus:outline-none"
                />
              </div>

              {(mode === 'user_register' ||
                (mode === 'admin_login' && authStatus?.admin_source === 'unclaimed')) && (
                <div className="space-y-1.5">
                  <label className="block text-xs font-medium text-[#334155]">
                    Confirm Password
                  </label>
                  <input
                    type="password"
                    required
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    placeholder="Re-enter password"
                    autoComplete="new-password"
                    className="w-full rounded-md border border-[#CBD5E1] bg-[#FFFFFF] px-3 py-2 text-xs text-[#0F172A] focus:border-[#1D4ED8] focus:outline-none"
                  />
                </div>
              )}

              {error && (
                <div className="rounded-md border border-[#FECACA] bg-[#FEF2F2] px-3 py-2 text-xs text-[#DC2626]">
                  {error}
                </div>
              )}

              <button
                type="submit"
                disabled={submitting}
                className="w-full py-2.5 px-4 text-xs font-semibold text-[#FFFFFF] bg-[#0F172A] rounded-md hover:bg-[#1E293B] disabled:opacity-50 transition-colors"
              >
                {submitting
                  ? 'Verifying...'
                  : mode === 'user_register'
                    ? 'Register & Enter Workspace'
                    : mode === 'admin_login'
                      ? authStatus?.admin_source === 'unclaimed'
                        ? 'Set Admin Password & Sign In'
                        : 'Sign In as Administrator'
                      : 'Sign In to Forensic Desk'}
              </button>
            </form>
          </div>

          <div className="mt-5 pt-4 border-t border-[#E2E8F0] flex items-center justify-between text-[11px] text-[#64748B]">
            <span>
              Registered investigators: <span className="font-mono font-medium text-[#0F172A]">{authStatus?.registered_user_count ?? 0}</span>
            </span>
            <span>
              Admin status:{' '}
              <span className="font-medium text-[#0F172A]">
                {authStatus?.admin_source === 'unclaimed' ? 'Setup required' : 'Configured'}
              </span>
            </span>
          </div>
        </section>
      </div>
    </div>
  );
}
