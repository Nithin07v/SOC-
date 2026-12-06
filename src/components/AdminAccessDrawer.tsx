import { useCallback, useEffect, useState } from 'react';
import {
  AlertOctagon,
  ClipboardList,
  RefreshCw,
  ShieldCheck,
  UserCog,
  X,
} from 'lucide-react';
import type {
  AdminUserRecord,
  AuditLogEntry,
  AuthUser,
  UserRole,
} from '../types/auth';

interface AdminAccessDrawerProps {
  isOpen: boolean;
  getFreshIdToken: () => Promise<string | null>;
  currentUser: AuthUser;
  onClose: () => void;
  onSessionUnauthorized: () => void;
}

const ROLE_OPTIONS: { value: UserRole; label: string }[] = [
  { value: 'tier1_analyst', label: 'Tier-1 Analyst (Least Privilege)' },
  { value: 'tier2_responder', label: 'Tier-2 Responder' },
  { value: 'soc_admin', label: 'SOC Admin' },
];

export function AdminAccessDrawer({
  isOpen,
  getFreshIdToken,
  currentUser,
  onClose,
  onSessionUnauthorized,
}: AdminAccessDrawerProps) {
  const [activeTab, setActiveTab] = useState<'users' | 'audit'>('users');
  const [users, setUsers] = useState<AdminUserRecord[]>([]);
  const [auditEntries, setAuditEntries] = useState<AuditLogEntry[]>([]);
  const [loading, setLoading] = useState(false);
  const [busyUserId, setBusyUserId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadGovernanceData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const token = await getFreshIdToken();
      if (!token) {
        onSessionUnauthorized();
        return;
      }
      const headers = { Authorization: `Bearer ${token}` };
      const [usersRes, auditRes] = await Promise.all([
        fetch('/api/admin/users', { headers }),
        fetch('/api/admin/audit-log', { headers }),
      ]);

      if (usersRes.status === 401 || auditRes.status === 401) {
        onSessionUnauthorized();
        return;
      }

      if (!usersRes.ok || !auditRes.ok) {
        const errBody = (await usersRes.json().catch(() => ({}))) as { error?: string };
        setError(errBody.error || 'Unable to load access governance data.');
        return;
      }

      const usersData = (await usersRes.json()) as { users: AdminUserRecord[] };
      const auditData = (await auditRes.json()) as { entries: AuditLogEntry[] };
      setUsers(usersData.users ?? []);
      setAuditEntries(auditData.entries ?? []);
    } catch {
      setError('Failed to reach access governance endpoints.');
    } finally {
      setLoading(false);
    }
  }, [getFreshIdToken, onSessionUnauthorized]);

  useEffect(() => {
    if (isOpen) {
      void loadGovernanceData();
    }
  }, [isOpen, loadGovernanceData]);

  if (!isOpen) return null;

  const handleRoleChange = async (userId: string, nextRole: UserRole) => {
    setBusyUserId(userId);
    setError(null);
    try {
      const token = await getFreshIdToken();
      if (!token) {
        onSessionUnauthorized();
        return;
      }
      const res = await fetch(`/api/admin/users/${encodeURIComponent(userId)}/role`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({ role: nextRole }),
      });
      if (res.status === 401) {
        onSessionUnauthorized();
        return;
      }
      const data = (await res.json()) as { user?: AdminUserRecord; error?: string };
      if (!res.ok) {
        setError(data.error || 'Failed to update role.');
        return;
      }
      await loadGovernanceData();
    } catch {
      setError('Network error while updating user role.');
    } finally {
      setBusyUserId(null);
    }
  };

  const handleStatusToggle = async (record: AdminUserRecord) => {
    const nextStatus = record.status === 'active' ? 'suspended' : 'active';
    setBusyUserId(record.id);
    setError(null);
    try {
      const token = await getFreshIdToken();
      if (!token) {
        onSessionUnauthorized();
        return;
      }
      const res = await fetch(`/api/admin/users/${encodeURIComponent(record.id)}/status`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({ status: nextStatus }),
      });
      if (res.status === 401) {
        onSessionUnauthorized();
        return;
      }
      const data = (await res.json()) as { user?: AdminUserRecord; error?: string };
      if (!res.ok) {
        setError(data.error || 'Failed to update account status.');
        return;
      }
      await loadGovernanceData();
    } catch {
      setError('Network error while updating account status.');
    } finally {
      setBusyUserId(null);
    }
  };

  return (
    <section
      aria-label="Least-Privilege Access Control Governance"
      className="border-b border-[#1F2937] bg-[#0F1626]"
    >
      <div className="mx-auto max-w-[1600px] px-4 py-5 sm:px-6">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#1F2937] pb-4">
          <div className="flex items-center gap-2.5">
            <ShieldCheck className="h-4 w-4 text-emerald-400" aria-hidden="true" />
            <div>
              <h2 className="text-sm font-semibold text-slate-100">
                Access Governance &amp; Least-Privilege RBAC
              </h2>
              <p className="text-xs text-slate-400">
                Elevate verified Tier-1 analysts to Tier-2 Responder, revoke compromised sessions, and inspect security audit events.
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <div className="inline-flex rounded-full border border-[#1F2937] bg-[#111827] p-0.5">
              <button
                type="button"
                onClick={() => setActiveTab('users')}
                className={`inline-flex h-7 items-center gap-1.5 rounded-full px-3 text-xs font-semibold transition-colors cursor-pointer ${
                  activeTab === 'users'
                    ? 'bg-cyan-500/15 text-cyan-300'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <UserCog className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Analysts ({users.length})</span>
              </button>
              <button
                type="button"
                onClick={() => setActiveTab('audit')}
                className={`inline-flex h-7 items-center gap-1.5 rounded-full px-3 text-xs font-semibold transition-colors cursor-pointer ${
                  activeTab === 'audit'
                    ? 'bg-cyan-500/15 text-cyan-300'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <ClipboardList className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Audit Log ({auditEntries.length})</span>
              </button>
            </div>

            <button
              type="button"
              onClick={() => void loadGovernanceData()}
              disabled={loading}
              aria-label="Refresh governance records"
              className="inline-flex h-8 w-8 items-center justify-center rounded-full border border-[#1F2937] bg-[#111827] text-slate-400 transition-colors hover:border-cyan-500/50 hover:text-cyan-300 cursor-pointer"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`}
                aria-hidden="true"
              />
            </button>

            <button
              type="button"
              onClick={onClose}
              aria-label="Close Access Control drawer"
              className="inline-flex h-8 w-8 items-center justify-center rounded-full border border-[#1F2937] bg-[#111827] text-slate-400 transition-colors hover:border-slate-600 hover:text-slate-100 cursor-pointer"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>
        </div>

        {error && (
          <div
            role="alert"
            className="mt-4 flex items-center gap-2 rounded-lg border border-red-500/40 bg-red-950/35 px-3.5 py-2.5 text-xs text-red-200"
          >
            <AlertOctagon className="h-4 w-4 shrink-0 text-red-400" aria-hidden="true" />
            <span>{error}</span>
          </div>
        )}

        {activeTab === 'users' ? (
          <div className="mt-4 overflow-x-auto rounded-lg border border-[#1F2937]">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-[#1F2937] bg-[#0B0F19] text-[11px] font-semibold text-slate-400">
                  <th className="px-4 py-2.5">Analyst</th>
                  <th className="px-4 py-2.5">Assigned Role</th>
                  <th className="px-4 py-2.5">Status</th>
                  <th className="px-4 py-2.5 text-right">Session Control</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1F2937] bg-[#111827]">
                {users.map((record) => {
                  const isSelf = record.id === currentUser.id;
                  const isBusy = busyUserId === record.id;
                  return (
                    <tr key={record.id} className="hover:bg-[#161F31]">
                      <td className="px-4 py-3">
                        <div className="font-semibold text-slate-100">
                          {record.fullName}{' '}
                          {isSelf && (
                            <span className="ml-1 font-mono text-[10px] text-cyan-400">
                              (You)
                            </span>
                          )}
                        </div>
                        <div className="font-mono text-[11px] text-slate-400">
                          {record.email}
                        </div>
                      </td>
                      <td className="px-4 py-3">
                        <select
                          aria-label={`Role for ${record.email}`}
                          value={record.role}
                          disabled={isBusy || Boolean(record.isEnvManaged)}
                          onChange={(e) =>
                            void handleRoleChange(record.id, e.target.value as UserRole)
                          }
                          className="rounded-lg border border-[#1F2937] bg-[#0B0F19] px-2.5 py-1.5 text-xs text-slate-100 focus:border-[#06B6D4] focus:outline-none disabled:opacity-50"
                        >
                          {ROLE_OPTIONS.map((opt) => (
                            <option key={opt.value} value={opt.value}>
                              {opt.label}
                            </option>
                          ))}
                        </select>
                      </td>
                      <td className="px-4 py-3">
                        <span
                          className={`inline-flex items-center rounded-full border px-2.5 py-0.5 font-mono text-[10px] font-semibold uppercase ${
                            record.status === 'active'
                              ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-300'
                              : 'border-red-500/35 bg-red-500/10 text-red-300'
                          }`}
                        >
                          {record.status}
                        </span>
                      </td>
                      <td className="px-4 py-3 text-right">
                        <button
                          type="button"
                          disabled={isSelf || isBusy || Boolean(record.isEnvManaged)}
                          onClick={() => void handleStatusToggle(record)}
                          className="inline-flex h-7 items-center rounded-full border border-[#1F2937] bg-[#0B0F19] px-3 text-[11px] font-semibold text-slate-300 transition-colors hover:border-red-500/40 hover:text-red-300 disabled:cursor-not-allowed disabled:opacity-40 cursor-pointer"
                        >
                          {record.status === 'active' ? 'Suspend & Revoke' : 'Reactivate'}
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="mt-4 max-h-72 overflow-y-auto rounded-lg border border-[#1F2937] bg-[#0B0F19] divide-y divide-[#1F2937]">
            {auditEntries.length === 0 ? (
              <div className="p-6 text-center text-xs text-slate-400">
                No security audit events recorded yet.
              </div>
            ) : (
              auditEntries.map((entry) => (
                <div
                  key={entry.id}
                  className="flex flex-wrap items-start justify-between gap-2 px-4 py-2.5 text-xs"
                >
                  <div className="min-w-0 flex-1 space-y-0.5">
                    <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                      <span
                        className={
                          entry.outcome === 'ALLOW'
                            ? 'font-bold text-emerald-400'
                            : 'font-bold text-red-400'
                        }
                      >
                        {entry.outcome}
                      </span>
                      <span className="font-semibold text-cyan-300">{entry.action}</span>
                      <span className="text-slate-400">{entry.actorEmail}</span>
                      <span className="text-slate-500">({entry.actorRole})</span>
                    </div>
                    <p className="text-xs text-slate-300">{entry.details}</p>
                  </div>
                  <span className="font-mono text-[11px] tabular-nums text-slate-500 whitespace-nowrap">
                    {new Date(entry.timestamp).toLocaleTimeString([], {
                      hour: '2-digit',
                      minute: '2-digit',
                      second: '2-digit',
                    })}
                  </span>
                </div>
              ))
            )}
          </div>
        )}
      </div>
    </section>
  );
}
