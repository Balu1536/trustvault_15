import React, { useEffect, useState } from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { apiFetch } from './api/client';
import { Global403Interceptor } from './components/Global403Interceptor';
import { Login, type AuthUser } from './pages/Login';
import { MyDocuments } from './pages/MyDocuments';
import { DocumentViewer } from './pages/DocumentViewer';
import { AccessRevoked403 } from './pages/AccessRevoked403';

export const App: React.FC = () => {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [checkingAuth, setCheckingAuth] = useState(true);

  useEffect(() => {
    apiFetch<{ user: AuthUser }>('/api/auth/me')
      .then((res) => setUser(res.user))
      .catch(() => setUser(null))
      .finally(() => setCheckingAuth(false));
  }, []);

  const handleLogout = async () => {
    try {
      await apiFetch('/api/auth/logout', { method: 'POST' });
    } finally {
      setUser(null);
    }
  };

  if (checkingAuth) {
    return (
      <div className="min-h-screen bg-white flex items-center justify-center text-[13px] text-[#6B7280]">
        Loading session…
      </div>
    );
  }

  return (
    <BrowserRouter>
      <Global403Interceptor>
        <Routes>
          <Route
            path="/login"
            element={
              user ? (
                <Navigate to="/documents" replace />
              ) : (
                <Login onAuthenticated={setUser} />
              )
            }
          />
          <Route
            path="/documents"
            element={
              user ? (
                <MyDocuments user={user} onLogout={handleLogout} />
              ) : (
                <Navigate to="/login" replace />
              )
            }
          />
          <Route
            path="/documents/:id/view"
            element={
              user ? <DocumentViewer /> : <Navigate to="/login" replace />
            }
          />
          <Route path="/403" element={<AccessRevoked403 />} />
          <Route
            path="*"
            element={<Navigate to={user ? '/documents' : '/login'} replace />}
          />
        </Routes>
      </Global403Interceptor>
    </BrowserRouter>
  );
};

export default App;
