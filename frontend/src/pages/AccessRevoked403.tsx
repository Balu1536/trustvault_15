import React from 'react';
import { ShieldOff, ArrowLeft } from 'lucide-react';
import { useNavigate } from 'react-router-dom';

export const AccessRevoked403: React.FC<{
  message?: string;
  onReset?: () => void;
}> = ({ message, onReset }) => {
  const navigate = useNavigate();

  const handleBack = () => {
    if (onReset) onReset();
    navigate('/documents');
  };

  return (
    <div className="min-h-screen bg-white flex flex-col items-center justify-center px-4">
      <div className="max-w-md w-full border border-[#E5E7EB] rounded-lg bg-white p-8 text-center">
        <div className="mx-auto w-10 h-10 rounded-full bg-[#FEF2F2] border border-[#FECACA] flex items-center justify-center mb-4">
          <ShieldOff className="w-5 h-5 text-[#B91C1C]" />
        </div>
        <h1 className="text-[20px] font-semibold tracking-[-0.015em] text-[#111827] mb-2">
          Access revoked
        </h1>
        <p className="text-[13px] text-[#4B5563] leading-relaxed mb-6">
          {message ||
            'You no longer have permission to view or download this document. The document owner may have revoked your access or changed sharing settings.'}
        </p>
        <button
          type="button"
          onClick={handleBack}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-[#111827] text-white text-[13px] font-medium hover:bg-[#1F2937] transition-colors"
        >
          <ArrowLeft className="w-4 h-4" />
          Back to My Documents
        </button>
      </div>
      <p className="mt-4 font-mono text-[12px] text-[#6B7280]">
        Status: 403 Forbidden • Event logged
      </p>
    </div>
  );
};
