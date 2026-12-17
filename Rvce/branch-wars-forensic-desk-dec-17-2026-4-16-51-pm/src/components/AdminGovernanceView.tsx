import { useCallback, useEffect, useState } from 'react';
import { ShieldCheck, UserCheck, UserX } from 'lucide-react';
import type { AuthStatusResponse, CaseWorkspaceSnapshot, RegisteredInvestigatorSummary } from '../types/forensics';

interface AdminGovernanceViewProps {
  authToken: string;
  data: CaseWorkspaceSnapshot;
  onResetCase: () => Promise<void>;
}

export function AdminGovernanceView({ authToken, data, onResetCase }: AdminGovernanceViewProps) {
  const [users, setUsers] = useState<RegisteredInvestigatorSummary[]>([]);
  const [authStatus, setAuthStatus] = useState<AuthStatusResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadDirectory = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [usersRes, statusRes] = await Promise.all([
        fetch('/api/admin/users', {
          headers: { Authorization: `Bearer ${authToken}` },
        }),
        fetch('/api/auth/status'),
      ]);
      if (!usersRes.ok) throw new Error('Unable to load registered investigators.');
      const usersJson = (await usersRes.json()) as { users: RegisteredInvestigatorSummary[] };
      const statusJson = (await statusRes.json()) as AuthStatusResponse;
      setUsers(usersJson.users);
      setAuthStatus(statusJson);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load admin directory.');
    } finally {
      setLoading(false);
    }
  }, [authToken]);

  useEffect(() => {
    void loadDirectory();
  }, [loadDirectory]);

  const toggleUserStatus = async (username: string, nextActive: boolean) => {
    setError(null);
    try {
      const res = await fetch(`/api/admin/users/${encodeURIComponent(username)}/status`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${authToken}`,
        },
        body: JSON.stringify({ active: nextActive }),
      });
      const body = (await res.json()) as { users?: RegisteredInvestigatorSummary[]; error?: string };
      if (!res.ok || !body.users) throw new Error(body.error ?? 'Failed to update status.');
      setUsers(body.users);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update account.');
    }
  };

  return (
    <div className="space-y-6">
      {/* Governance Posture Cards */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <div className="border border-[#E2E8F0] rounded-lg bg-[#FFFFFF] p-4">
          <div className="text-xs font-medium text-[#64748B]">Admin Credential Source</div>
          <div className="mt-1.5 font-display text-base font-semibold text-[#0F172A]">
            {authStatus?.admin_source === 'env'
              ? 'Server Environment Secret'
              : 'Claimed Scrypt Hash'}
          </div>
          <div className="mt-1 text-xs text-[#15803D] inline-flex items-center gap-1">
            <ShieldCheck className="h-3.5 w-3.5" />
            Verified server-side
          </div>
        </div>

        <div className="border border-[#E2E8F0] rounded-lg bg-[#FFFFFF] p-4">
          <div className="text-xs font-medium text-[#64748B]">Registered Investigators</div>
          <div className="mt-1.5 font-mono text-2xl font-semibold tabular-nums text-[#0F172A]">
            {users.length}
          </div>
          <div className="mt-1 text-xs text-[#64748B] tabular-nums">
            {users.filter((u) => u.active).length} active alphanumeric accounts
          </div>
        </div>

        <div className="border border-[#E2E8F0] rounded-lg bg-[#FFFFFF] p-4 flex flex-col justify-between">
          <div>
            <div className="text-xs font-medium text-[#64748B]">Workspace Reset Control</div>
            <div className="mt-1 text-xs text-[#475569]">
              Clear {data.artifacts.length} artifacts and {data.events.length} events for a clean intake
            </div>
          </div>
          <button
            type="button"
            onClick={() => void onResetCase()}
            className="mt-3 self-start px-3 py-1.5 text-xs font-medium text-[#DC2626] border border-[#FECACA] rounded-md hover:bg-[#FEF2F2]"
          >
            Reset Active Case
          </button>
        </div>
      </div>

      {error && (
        <div className="border border-[#FECACA] bg-[#FEF2F2] rounded-lg px-4 py-3 text-xs text-[#DC2626]">
          {error}
        </div>
      )}

      {/* Alphanumeric Investigator Account Directory */}
      <section className="border border-[#E2E8F0] rounded-lg bg-[#FFFFFF] overflow-hidden">
        <div className="px-5 py-4 border-b border-[#E2E8F0] flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="font-display text-base font-semibold text-[#0F172A]">
              Registered Investigator Directory
            </h2>
            <p className="text-xs text-[#64748B]">
              Alphanumeric investigator accounts authorized to upload evidence, triage alerts, and export reports
            </p>
          </div>
          <button
            type="button"
            onClick={() => void loadDirectory()}
            className="text-xs font-medium text-[#1D4ED8] hover:underline"
          >
            Refresh List
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-[#E2E8F0] bg-[#F8FAFC] font-medium text-[#64748B]">
                <th className="py-2.5 px-4">Username</th>
                <th className="py-2.5 px-4">Display Name</th>
                <th className="py-2.5 px-4">Role</th>
                <th className="py-2.5 px-4">Created</th>
                <th className="py-2.5 px-4">Last Sign-In</th>
                <th className="py-2.5 px-4">Status</th>
                <th className="py-2.5 px-4 text-right">Access Control</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#E2E8F0]">
              {loading ? (
                <tr>
                  <td colSpan={7} className="py-6 text-center text-[#64748B]">
                    Loading investigator directory...
                  </td>
                </tr>
              ) : users.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-[#64748B]">
                    No alphanumeric investigator accounts registered yet. Users can create one from the Sign-In screen.
                  </td>
                </tr>
              ) : (
                users.map((u) => (
                  <tr key={u.username} className="hover:bg-[#F8FAFC]">
                    <td className="py-3 px-4 font-mono font-semibold text-[#0F172A]">
                      {u.username}
                    </td>
                    <td className="py-3 px-4 text-[#334155]">{u.displayName}</td>
                    <td className="py-3 px-4 text-[#475569]">{u.role}</td>
                    <td className="py-3 px-4 font-mono tabular-nums text-[#64748B]">
                      {u.createdAt.slice(0, 10)}
                    </td>
                    <td className="py-3 px-4 font-mono tabular-nums text-[#64748B]">
                      {u.lastLoginAt ? `${u.lastLoginAt.replace('T', ' ').slice(0, 16)} UTC` : '--'}
                    </td>
                    <td className="py-3 px-4">
                      <span className={u.active ? 'font-medium text-[#15803D]' : 'font-medium text-[#DC2626]'}>
                        {u.active ? 'Active' : 'Suspended'}
                      </span>
                    </td>
                    <td className="py-3 px-4 text-right">
                      <button
                        type="button"
                        onClick={() => void toggleUserStatus(u.username, !u.active)}
                        className={`inline-flex items-center gap-1 text-xs font-medium hover:underline ${
                          u.active ? 'text-[#DC2626]' : 'text-[#15803D]'
                        }`}
                      >
                        {u.active ? (
                          <>
                            <UserX className="h-3.5 w-3.5" />
                            Suspend
                          </>
                        ) : (
                          <>
                            <UserCheck className="h-3.5 w-3.5" />
                            Restore
                          </>
                        )}
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
