import React, { useEffect, useState } from 'react';
import { X, ShieldCheck, ShieldAlert, UserPlus } from 'lucide-react';
import { apiFetch, ApiError } from '../api/client';
import { PermissionPill } from './PermissionPill';

interface ShareItem {
  recipientId: string;
  email: string;
  permission: 'VIEW' | 'DOWNLOAD';
  grantedAt: string;
}

interface AuditEntry {
  seqId: number;
  actorId: string | null;
  actorEmail: string | null;
  action: string;
  documentId: string | null;
  targetUserId: string | null;
  details: Record<string, unknown>;
  prevHash: string;
  entryHash: string;
  createdAt: string;
}

interface AuditResponse {
  logs: AuditEntry[];
  verification: {
    chainValid: boolean;
    checkedCount: number;
    brokenSeqId: number | null;
  };
}

export const ShareAndAuditDrawer: React.FC<{
  documentId: string;
  documentTitle: string;
  initialTab?: 'share' | 'audit';
  onClose: () => void;
  onSharesChanged: () => void;
}> = ({ documentId, documentTitle, onClose, onSharesChanged }) => {
  const [shares, setShares] = useState<ShareItem[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditEntry[]>([]);
  const [chainValid, setChainValid] = useState<boolean>(true);
  const [email, setEmail] = useState('');
  const [permission, setPermission] = useState<'VIEW' | 'DOWNLOAD'>('VIEW');
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const loadData = async () => {
    try {
      const [shareData, auditData] = await Promise.all([
        apiFetch<{ shares: ShareItem[] }>(`/api/documents/${documentId}/shares`),
        apiFetch<AuditResponse>(`/api/documents/${documentId}/audit`),
      ]);
      setShares(shareData.shares);
      setAuditLogs(auditData.logs);
      setChainValid(auditData.verification.chainValid);
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.message);
      }
    }
  };

  useEffect(() => {
    void loadData();
  }, [documentId]);

  const handleGrant = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!email.trim()) return;
    setError(null);
    setSubmitting(true);
    try {
      await apiFetch(`/api/documents/${documentId}/share`, {
        method: 'POST',
        body: JSON.stringify({ email: email.trim(), permission }),
      });
      setEmail('');
      await loadData();
      onSharesChanged();
    } catch (err) {
      if (err instanceof ApiError) setError(err.message);
    } finally {
      setSubmitting(false);
    }
  };

  const handleRevoke = async (recipientId: string) => {
    setError(null);
    try {
      await apiFetch(`/api/documents/${documentId}/revoke`, {
        method: 'POST',
        body: JSON.stringify({ recipientId }),
      });
      await loadData();
      onSharesChanged();
    } catch (err) {
      if (err instanceof ApiError) setError(err.message);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/20">
      <div className="w-full max-w-2xl bg-white h-full border-l border-[#E5E7EB] flex flex-col overflow-hidden">
        {/* Header */}
        <div className="px-6 py-4 bg-[#F9FAFB] border-b border-[#E5E7EB] flex items-center justify-between">
          <div>
            <h2 className="text-[15px] font-semibold text-[#111827]">
              Share &amp; Activity Log
            </h2>
            <p className="text-[12px] text-[#6B7280] mt-0.5 truncate max-w-md">
              {documentTitle}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close drawer"
            className="p-1.5 rounded hover:bg-[#E5E7EB]/60 text-[#4B5563]"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-6 space-y-6">
          {error && (
            <div className="px-3 py-2 rounded border border-[#FECACA] bg-[#FEF2F2] text-[13px] text-[#B91C1C]">
              {error}
            </div>
          )}

          {/* Top Card: Colleague Permission Management */}
          <section className="border border-[#E5E7EB] rounded-lg p-5 bg-white">
            <h3 className="text-[15px] font-semibold text-[#111827] mb-3">
              Share with colleagues
            </h3>
            <form onSubmit={handleGrant} className="flex gap-2 mb-4">
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="colleague@trustvault.io"
                className="flex-1 h-9 px-3 text-[13px] border border-[#E5E7EB] rounded-md focus:outline-none focus:border-[#111827]"
              />
              <select
                value={permission}
                onChange={(e) =>
                  setPermission(e.target.value as 'VIEW' | 'DOWNLOAD')
                }
                aria-label="Permission level"
                className="h-9 px-2.5 text-[13px] border border-[#E5E7EB] rounded-md bg-white focus:outline-none focus:border-[#111827]"
              >
                <option value="VIEW">View Only</option>
                <option value="DOWNLOAD">Download</option>
              </select>
              <button
                type="submit"
                disabled={submitting}
                className="inline-flex items-center gap-1.5 h-9 px-3.5 rounded-md bg-[#111827] text-white text-[13px] font-medium hover:bg-[#1F2937] disabled:opacity-50"
              >
                <UserPlus className="w-3.5 h-3.5" />
                Share
              </button>
            </form>

            {shares.length === 0 ? (
              <p className="text-[13px] text-[#6B7280]">
                Private — only you can access this document.
              </p>
            ) : (
              <div className="divide-y divide-[#E5E7EB] border-t border-[#E5E7EB]">
                {shares.map((s) => (
                  <div
                    key={s.recipientId}
                    className="py-2.5 flex items-center justify-between gap-3"
                  >
                    <div className="min-w-0">
                      <p className="text-[13px] font-medium text-[#111827] truncate">
                        {s.email}
                      </p>
                    </div>
                    <div className="flex items-center gap-3 shrink-0">
                      <PermissionPill
                        variant={s.permission === 'DOWNLOAD' ? 'download' : 'view'}
                        label={s.permission === 'DOWNLOAD' ? 'Download' : 'View Only'}
                      />
                      <button
                        type="button"
                        onClick={() => handleRevoke(s.recipientId)}
                        className="text-[12px] font-medium text-[#B91C1C] hover:underline"
                      >
                        Revoke
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>

          {/* Bottom Card: Read-Only SHA-256 Hash-Chained Audit Log (G5) */}
          <section
            data-testid="audit-log-section"
            className="border border-[#E5E7EB] rounded-lg p-5 bg-white"
          >
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-[15px] font-semibold text-[#111827]">
                Tamper-evident audit log
              </h3>
              {chainValid ? (
                <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[12px] font-medium bg-[#F0FDF4] text-[#166534] border border-[#BBF7D0]">
                  <ShieldCheck className="w-3.5 h-3.5" />
                  Chain Verified
                </span>
              ) : (
                <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[12px] font-medium bg-[#FEF2F2] text-[#B91C1C] border border-[#FECACA]">
                  <ShieldAlert className="w-3.5 h-3.5" />
                  Chain Broken
                </span>
              )}
            </div>

            <div className="overflow-x-auto border border-[#E5E7EB] rounded-md">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="bg-[#F9FAFB] border-b border-[#E5E7EB] text-[12px] font-medium text-[#6B7280]">
                    <th className="py-2 px-3">Timestamp (UTC)</th>
                    <th className="py-2 px-3">Actor</th>
                    <th className="py-2 px-3">Action</th>
                    <th className="py-2 px-3">SHA-256 Entry Hash</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#E5E7EB] text-[13px]">
                  {auditLogs.map((log) => (
                    <tr key={log.seqId}>
                      <td className="py-2 px-3 font-mono text-[12px] text-[#4B5563] whitespace-nowrap">
                        {new Date(log.createdAt)
                          .toISOString()
                          .replace('T', ' ')
                          .slice(0, 19)}
                      </td>
                      <td className="py-2 px-3 text-[13px] text-[#111827] truncate max-w-[160px]">
                        {log.actorEmail || 'System'}
                      </td>
                      <td className="py-2 px-3 font-mono text-[12px] text-[#374151]">
                        {log.action}
                      </td>
                      <td
                        className="py-2 px-3 font-mono text-[12px] text-[#6B7280]"
                        title={log.entryHash}
                      >
                        {log.entryHash.slice(0, 14)}…
                      </td>
                    </tr>
                  ))}
                  {auditLogs.length === 0 && (
                    <tr>
                      <td
                        colSpan={4}
                        className="py-4 px-3 text-center text-[13px] text-[#6B7280]"
                      >
                        No audit entries recorded yet.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      </div>
    </div>
  );
};
