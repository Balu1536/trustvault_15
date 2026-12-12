import React, { useEffect, useState } from 'react';
import { registerForbiddenHandler, ApiError } from '../api/client';
import { AccessRevoked403 } from '../pages/AccessRevoked403';

export const Global403Interceptor: React.FC<{ children: React.ReactNode }> = ({
  children,
}) => {
  const [revokedMessage, setRevokedMessage] = useState<string | null>(null);

  useEffect(() => {
    registerForbiddenHandler((err: ApiError) => {
      setRevokedMessage(err.message);
    });
    return () => registerForbiddenHandler(null);
  }, []);

  if (revokedMessage !== null) {
    return (
      <AccessRevoked403
        message={revokedMessage}
        onReset={() => setRevokedMessage(null)}
      />
    );
  }

  return <>{children}</>;
};
