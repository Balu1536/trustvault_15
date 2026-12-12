import React from 'react';

export type PillVariant = 'private' | 'view' | 'download' | 'shared';

const STYLES: Record<PillVariant, string> = {
  private: 'bg-[#F9FAFB] text-[#4B5563] border-[#E5E7EB]',
  view: 'bg-[#F8FAFC] text-[#334155] border-[#CBD5E1]',
  download: 'bg-[#F0FDF4] text-[#166534] border-[#BBF7D0]',
  shared: 'bg-[#EFF6FF] text-[#1E40AF] border-[#BFDBFE]',
};

const LABELS: Record<PillVariant, string> = {
  private: 'Private',
  view: 'View only',
  download: 'Download allowed',
  shared: 'Shared',
};

export const PermissionPill: React.FC<{
  variant: PillVariant;
  label?: string;
}> = ({ variant, label }) => {
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded text-[12px] font-medium border ${STYLES[variant]}`}
    >
      {label ?? LABELS[variant]}
    </span>
  );
};
