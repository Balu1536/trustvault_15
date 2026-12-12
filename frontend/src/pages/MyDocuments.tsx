import React, { useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  FileText,
  Upload,
  LogOut,
  Search,
  Lock,
  Trash2,
} from 'lucide-react';
import { apiFetch, ApiError } from '../api/client';
import { PermissionPill } from '../components/PermissionPill';
import { ShareAndAuditDrawer } from '../components/ShareAndAuditDrawer';
import type { AuthUser } from './Login';

interface OwnedDoc {
  id: string;
  title: string;
  mimeType: string;
  sizeBytes: number;
  createdAt: string;
  shareCount: number;
  isOwner: true;
  canDownload: true;
}

interface SharedDoc {
  id: string;
  title: string;
  mimeType: string;
  sizeBytes: number;
  createdAt: string;
  permission: 'VIEW' | 'DOWNLOAD';
  ownerEmail: string;
  isOwner: false;
  canDownload: boolean;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export const MyDocuments: React.FC<{
  user: AuthUser;
  onLogout: () => void;
}> = ({ user, onLogout }) => {
  const [tab, setTab] = useState<'owned' | 'shared'>('owned');
  const [owned, setOwned] = useState<OwnedDoc[]>([]);
  const [shared, setShared] = useState<SharedDoc[]>([]);
  const [query, setQuery] = useState('');
  const [loading, setLoading] = useState(true);
  const [uploading, setUploading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [drawerDoc, setDrawerDoc] = useState<{
    id: string;
    title: string;
    tab: 'share' | 'audit';
  } | null>(null);

  const fileInputRef = useRef<HTMLInputElement>(null);

  const loadDocuments = async (search?: string) => {
    setLoading(true);
    setError(null);
    try {
      const qs = search ? `?q=${encodeURIComponent(search)}` : '';
      const data = await apiFetch<{ owned: OwnedDoc[]; shared: SharedDoc[] }>(
        `/api/documents${qs}`
      );
      setOwned(data.owned);
      setShared(data.shared);
    } catch (err) {
      if (err instanceof ApiError) setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadDocuments();
  }, []);

  const handleUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setError(null);
    setUploading(true);
    try {
      const formData = new FormData();
      formData.append('file', file);
      await apiFetch('/api/documents', {
        method: 'POST',
        body: formData,
      });
      await loadDocuments(query);
    } catch (err) {
      if (err instanceof ApiError) setError(err.message);
    } finally {
      setUploading(false);
      if (fileInputRef.current) fileInputRef.current.value = '';
    }
  };

  const handleDelete = async (docId: string) => {
    setError(null);
    try {
      await apiFetch(`/api/documents/${docId}`, { method: 'DELETE' });
      await loadDocuments(query);
    } catch (err) {
      if (err instanceof ApiError) setError(err.message);
    }
  };

  const handleSearch = (e: React.FormEvent) => {
    e.preventDefault();
    void loadDocuments(query);
  };

  return (
    <div className="min-h-screen bg-white">
      {/* Top Bar */}
      <header className="bg-[#F9FAFB] border-b border-[#E5E7EB]">
        <div className="max-w-5xl mx-auto px-6 h-14 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <div className="w-6 h-6 rounded bg-[#111827] flex items-center justify-center">
              <Lock className="w-3 h-3 text-white" />
            </div>
            <span className="text-[15px] font-semibold tracking-[-0.01em] text-[#111827]">
              TrustVault
            </span>
          </div>

          <div className="flex items-center gap-4">
            <span className="text-[13px] text-[#4B5563]">{user.email}</span>
            <button
              type="button"
              onClick={onLogout}
              className="inline-flex items-center gap-1.5 text-[13px] text-[#4B5563] hover:text-[#111827]"
            >
              <LogOut className="w-3.5 h-3.5" />
              Sign out
            </button>
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="max-w-5xl mx-auto px-6 py-8">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 mb-6">
          <div>
            <h1 className="text-[20px] font-semibold tracking-[-0.015em] text-[#111827]">
              My Documents
            </h1>
            <p className="text-[13px] text-[#6B7280] mt-0.5">
              Private by default. Every view, download, and revocation is server-enforced.
            </p>
          </div>

          <div className="flex items-center gap-2">
            <input
              ref={fileInputRef}
              type="file"
              onChange={handleUpload}
              className="hidden"
              id="document-upload-input"
            />
            <button
              type="button"
              disabled={uploading}
              onClick={() => fileInputRef.current?.click()}
              className="inline-flex items-center gap-2 h-9 px-3.5 rounded-md bg-[#111827] text-white text-[13px] font-medium hover:bg-[#1F2937] disabled:opacity-50"
            >
              <Upload className="w-3.5 h-3.5" />
              {uploading ? 'Uploading…' : 'Upload document'}
            </button>
          </div>
        </div>

        {/* Tabs + Search */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-[#E5E7EB] pb-3 mb-4">
          <div className="flex items-center gap-1">
            <button
              type="button"
              onClick={() => setTab('owned')}
              className={`px-3 py-1.5 rounded-md text-[13px] font-medium transition-colors ${
                tab === 'owned'
                  ? 'bg-[#F3F4F6] text-[#111827]'
                  : 'text-[#6B7280] hover:text-[#111827]'
              }`}
            >
              Owned by me ({owned.length})
            </button>
            <button
              type="button"
              onClick={() => setTab('shared')}
              className={`px-3 py-1.5 rounded-md text-[13px] font-medium transition-colors ${
                tab === 'shared'
                  ? 'bg-[#F3F4F6] text-[#111827]'
                  : 'text-[#6B7280] hover:text-[#111827]'
              }`}
            >
              Shared with me ({shared.length})
            </button>
          </div>

          <form onSubmit={handleSearch} className="relative">
            <Search className="w-3.5 h-3.5 text-[#9CA3AF] absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter documents…"
              className="h-8 pl-8 pr-3 w-56 text-[13px] border border-[#E5E7EB] rounded-md focus:outline-none focus:border-[#111827]"
            />
          </form>
        </div>

        {error && (
          <div className="mb-4 px-3 py-2 rounded border border-[#FECACA] bg-[#FEF2F2] text-[13px] text-[#B91C1C]">
            {error}
          </div>
        )}

        {/* File Table */}
        <div className="border border-[#E5E7EB] rounded-lg overflow-hidden bg-white">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-[#F9FAFB] border-b border-[#E5E7EB] text-[12px] font-medium text-[#6B7280]">
                <th className="py-2.5 px-4">Document</th>
                <th className="py-2.5 px-4">Access</th>
                <th className="py-2.5 px-4">Size</th>
                <th className="py-2.5 px-4">Uploaded (UTC)</th>
                <th className="py-2.5 px-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#E5E7EB] text-[13px]">
              {loading ? (
                <tr>
                  <td colSpan={5} className="py-8 text-center text-[#6B7280]">
                    Loading documents…
                  </td>
                </tr>
              ) : tab === 'owned' ? (
                owned.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="py-8 text-center text-[#6B7280]">
                      No documents uploaded yet. Upload a confidential file to get started.
                    </td>
                  </tr>
                ) : (
                  owned.map((doc) => (
                    <tr key={doc.id} className="hover:bg-[#F9FAFB]/60">
                      <td className="py-3 px-4">
                        <Link
                          to={`/documents/${doc.id}/view`}
                          className="inline-flex items-center gap-2 font-medium text-[#111827] hover:underline"
                        >
                          <FileText className="w-4 h-4 text-[#6B7280] shrink-0" />
                          <span className="truncate max-w-xs">{doc.title}</span>
                        </Link>
                      </td>
                      <td className="py-3 px-4">
                        {doc.shareCount > 0 ? (
                          <PermissionPill
                            variant="shared"
                            label={`Shared (${doc.shareCount})`}
                          />
                        ) : (
                          <PermissionPill variant="private" label="Private" />
                        )}
                      </td>
                      <td className="py-3 px-4 text-[#6B7280] font-mono text-[12px]">
                        {formatBytes(doc.sizeBytes)}
                      </td>
                      <td className="py-3 px-4 text-[#6B7280] font-mono text-[12px]">
                        {new Date(doc.createdAt)
                          .toISOString()
                          .replace('T', ' ')
                          .slice(0, 16)}
                      </td>
                      <td className="py-3 px-4 text-right">
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() =>
                              setDrawerDoc({
                                id: doc.id,
                                title: doc.title,
                                tab: 'share',
                              })
                            }
                            className="h-7 px-2.5 rounded border border-[#E5E7EB] bg-white text-[12px] font-medium text-[#374151] hover:bg-[#F9FAFB]"
                          >
                            Share
                          </button>
                          <button
                            type="button"
                            onClick={() =>
                              setDrawerDoc({
                                id: doc.id,
                                title: doc.title,
                                tab: 'audit',
                              })
                            }
                            className="h-7 px-2.5 rounded border border-[#E5E7EB] bg-white text-[12px] font-medium text-[#374151] hover:bg-[#F9FAFB]"
                          >
                            Audit log
                          </button>
                          <button
                            type="button"
                            onClick={() => handleDelete(doc.id)}
                            aria-label={`Delete ${doc.title}`}
                            className="h-7 px-2 rounded border border-[#E5E7EB] bg-white text-[#B91C1C] hover:bg-[#FEF2F2]"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))
                )
              ) : shared.length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-8 text-center text-[#6B7280]">
                    No documents have been shared with you.
                  </td>
                </tr>
              ) : (
                shared.map((doc) => (
                  <tr key={doc.id} className="hover:bg-[#F9FAFB]/60">
                    <td className="py-3 px-4">
                      <Link
                        to={`/documents/${doc.id}/view`}
                        className="inline-flex items-center gap-2 font-medium text-[#111827] hover:underline"
                      >
                        <FileText className="w-4 h-4 text-[#6B7280] shrink-0" />
                        <span className="truncate max-w-xs">{doc.title}</span>
                      </Link>
                      <p className="text-[12px] text-[#6B7280] ml-6">
                        Owner: {doc.ownerEmail}
                      </p>
                    </td>
                    <td className="py-3 px-4">
                      <PermissionPill
                        variant={
                          doc.permission === 'DOWNLOAD' ? 'download' : 'view'
                        }
                      />
                    </td>
                    <td className="py-3 px-4 text-[#6B7280] font-mono text-[12px]">
                      {formatBytes(doc.sizeBytes)}
                    </td>
                    <td className="py-3 px-4 text-[#6B7280] font-mono text-[12px]">
                      {new Date(doc.createdAt)
                        .toISOString()
                        .replace('T', ' ')
                        .slice(0, 16)}
                    </td>
                    <td className="py-3 px-4 text-right">
                      <Link
                        to={`/documents/${doc.id}/view`}
                        className="inline-flex items-center h-7 px-2.5 rounded border border-[#E5E7EB] bg-white text-[12px] font-medium text-[#374151] hover:bg-[#F9FAFB]"
                      >
                        Open
                      </Link>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </main>

      {drawerDoc && (
        <ShareAndAuditDrawer
          documentId={drawerDoc.id}
          documentTitle={drawerDoc.title}
          initialTab={drawerDoc.tab}
          onClose={() => setDrawerDoc(null)}
          onSharesChanged={() => void loadDocuments(query)}
        />
      )}
    </div>
  );
};
