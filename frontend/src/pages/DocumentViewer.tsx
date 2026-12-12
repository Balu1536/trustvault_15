import React, { useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { ArrowLeft, Download, Lock } from 'lucide-react';
import { apiFetch, ApiError } from '../api/client';
import { PermissionPill } from '../components/PermissionPill';
import { AccessRevoked403 } from './AccessRevoked403';

interface DocumentMetadata {
  id: string;
  title: string;
  mimeType: string;
  sizeBytes: number;
  sha256Hash: string;
  createdAt: string;
  ownerEmail: string;
  isOwner: boolean;
  permission: 'OWNER' | 'VIEW' | 'DOWNLOAD';
  canDownload: boolean;
}

export const DocumentViewer: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const [doc, setDoc] = useState<DocumentMetadata | null>(null);
  const [textPreview, setTextPreview] = useState<string | null>(null);
  const [blobUrl, setBlobUrl] = useState<string | null>(null);
  const [revoked, setRevoked] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let active = true;
    let createdUrl: string | null = null;

    async function load() {
      if (!id) return;
      setLoading(true);
      setRevoked(false);
      setError(null);
      try {
        const metaRes = await apiFetch<{ document: DocumentMetadata }>(
          `/api/documents/${id}`,
          {},
          { suppressForbiddenRedirect: true }
        );
        if (!active) return;
        setDoc(metaRes.document);

        const viewRes = await fetch(`/api/documents/${id}/view`, {
          credentials: 'include',
        });
        if (viewRes.status === 403) {
          if (active) setRevoked(true);
          return;
        }
        if (!viewRes.ok) {
          throw new Error(`Unable to load document (${viewRes.status})`);
        }

        const mime = metaRes.document.mimeType.toLowerCase();
        if (mime.startsWith('text/') || mime === 'application/json') {
          const txt = await viewRes.text();
          if (active) setTextPreview(txt);
        } else {
          const blob = await viewRes.blob();
          createdUrl = URL.createObjectURL(blob);
          if (active) setBlobUrl(createdUrl);
        }
      } catch (err) {
        if (!active) return;
        if (err instanceof ApiError && err.status === 403) {
          setRevoked(true);
        } else if (err instanceof Error) {
          setError(err.message);
        }
      } finally {
        if (active) setLoading(false);
      }
    }

    void load();

    return () => {
      active = false;
      if (createdUrl) URL.revokeObjectURL(createdUrl);
    };
  }, [id]);

  if (revoked) {
    return <AccessRevoked403 />;
  }

  const handleDownload = async () => {
    if (!doc || !doc.canDownload) return;
    const res = await fetch(`/api/documents/${doc.id}/download`, {
      credentials: 'include',
    });
    if (res.status === 403) {
      setRevoked(true);
      return;
    }
    if (!res.ok) return;
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = doc.title;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="min-h-screen bg-[#F9FAFB] flex flex-col">
      {/* Thin White Top Toolbar */}
      <header className="bg-white border-b border-[#E5E7EB] px-6 h-14 flex items-center justify-between">
        <div className="flex items-center gap-4 min-w-0">
          <Link
            to="/documents"
            className="inline-flex items-center gap-1.5 text-[13px] text-[#4B5563] hover:text-[#111827] shrink-0"
          >
            <ArrowLeft className="w-4 h-4" />
            My Documents
          </Link>
          <span className="text-[#E5E7EB]">|</span>
          <h1 className="text-[15px] font-semibold text-[#111827] truncate">
            {doc?.title || 'Loading…'}
          </h1>
          {doc && (
            <PermissionPill
              variant={
                doc.isOwner
                  ? 'private'
                  : doc.canDownload
                    ? 'download'
                    : 'view'
              }
              label={
                doc.isOwner
                  ? 'Owner'
                  : doc.canDownload
                    ? 'Download allowed'
                    : 'View-only'
              }
            />
          )}
        </div>

        <div className="flex items-center gap-3 shrink-0">
          <button
            type="button"
            disabled={!doc?.canDownload}
            onClick={handleDownload}
            title={
              doc?.canDownload
                ? 'Download original file'
                : 'Download disabled by document owner'
            }
            className={`inline-flex items-center gap-1.5 h-8 px-3 rounded-md border text-[13px] font-medium transition-colors ${
              doc?.canDownload
                ? 'bg-[#111827] text-white border-[#111827] hover:bg-[#1F2937]'
                : 'bg-[#F9FAFB] text-[#9CA3AF] border-[#E5E7EB] cursor-not-allowed'
            }`}
          >
            <Download className="w-3.5 h-3.5" />
            Download
          </button>
        </div>
      </header>

      {/* Document Canvas */}
      <main className="flex-1 p-6 flex justify-center">
        {loading ? (
          <div className="text-[13px] text-[#6B7280] mt-12">
            Verifying server permissions…
          </div>
        ) : error ? (
          <div className="max-w-md w-full bg-white border border-[#E5E7EB] rounded-lg p-6 h-fit text-center">
            <p className="text-[13px] text-[#B91C1C]">{error}</p>
          </div>
        ) : textPreview !== null ? (
          <div className="max-w-4xl w-full bg-white border border-[#E5E7EB] rounded-lg p-8 shadow-sm">
            <pre className="whitespace-pre-wrap break-words font-mono text-[13px] text-[#111827] leading-relaxed">
              {textPreview}
            </pre>
          </div>
        ) : blobUrl && doc?.mimeType.startsWith('image/') ? (
          <div className="max-w-4xl w-full bg-white border border-[#E5E7EB] rounded-lg p-6 flex items-center justify-center">
            <img
              src={blobUrl}
              alt={doc.title}
              className="max-h-[75vh] object-contain"
            />
          </div>
        ) : blobUrl ? (
          <iframe
            src={blobUrl}
            title={doc?.title || 'Document Preview'}
            sandbox=""
            className="max-w-4xl w-full h-[80vh] bg-white border border-[#E5E7EB] rounded-lg"
          />
        ) : (
          <div className="max-w-md w-full bg-white border border-[#E5E7EB] rounded-lg p-8 text-center h-fit">
            <Lock className="w-6 h-6 text-[#6B7280] mx-auto mb-3" />
            <p className="text-[13px] text-[#4B5563]">
              Preview is not available for this binary format.
            </p>
          </div>
        )}
      </main>
    </div>
  );
};
