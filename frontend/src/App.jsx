import React, { useEffect, useState, useCallback } from 'react';
import { Routes, Route, Navigate } from 'react-router-dom';
import { CheckCircle2, AlertTriangle, XCircle, X } from 'lucide-react';
import Layout from './components/Layout';
import OverviewPage from './pages/OverviewPage';
import MonitoringPage from './pages/MonitoringPage';
import ThreatsPage from './pages/ThreatsPage';
import InvestigationPage from './pages/InvestigationPage';
import ResponsePage from './pages/ResponsePage';
import { api } from './services/api';

export default function App() {
  const [health, setHealth] = useState(null);
  const [refreshKey, setRefreshKey] = useState(0);
  const [toast, setToast] = useState(null);

  const loadHealth = useCallback(async () => {
    try {
      const h = await api.health();
      setHealth(h);
    } catch {
      setHealth(null);
    }
  }, []);

  useEffect(() => {
    loadHealth();
  }, [loadHealth, refreshKey]);

  const onGlobalRefresh = useCallback(() => {
    setRefreshKey((k) => k + 1);
  }, []);

  const notify = useCallback((item) => {
    setToast({ id: Date.now(), ...item });
  }, []);

  useEffect(() => {
    if (!toast) return undefined;
    const t = setTimeout(() => setToast(null), 5000);
    return () => clearTimeout(t);
  }, [toast]);

  const toastStyles = {
    success: 'border-emerald-500/40 bg-emerald-950/90 text-emerald-100',
    warning: 'border-amber-500/40 bg-amber-950/90 text-amber-100',
    error: 'border-rose-500/40 bg-rose-950/90 text-rose-100',
  };

  return (
    <Layout health={health} onGlobalRefresh={onGlobalRefresh} notify={notify}>
      <Routes>
        <Route path="/" element={<OverviewPage refreshKey={refreshKey} onGlobalRefresh={onGlobalRefresh} notify={notify} />} />
        <Route path="/monitoring" element={<MonitoringPage refreshKey={refreshKey} onGlobalRefresh={onGlobalRefresh} notify={notify} />} />
        <Route path="/threats" element={<ThreatsPage refreshKey={refreshKey} onGlobalRefresh={onGlobalRefresh} notify={notify} />} />
        <Route path="/investigation" element={<InvestigationPage refreshKey={refreshKey} onGlobalRefresh={onGlobalRefresh} notify={notify} />} />
        <Route path="/response" element={<ResponsePage refreshKey={refreshKey} onGlobalRefresh={onGlobalRefresh} notify={notify} />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>

      {toast && (
        <div
          className={`fixed bottom-5 right-5 z-50 flex max-w-sm items-start gap-3 rounded-xl border px-4 py-3 shadow-2xl backdrop-blur ${
            toastStyles[toast.type] || toastStyles.success
          }`}
        >
          {toast.type === 'error' ? (
            <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
          ) : toast.type === 'warning' ? (
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
          ) : (
            <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
          )}
          <div className="min-w-0 flex-1 text-xs">
            <p className="font-semibold">{toast.title}</p>
            {toast.message && <p className="mt-0.5 opacity-85">{toast.message}</p>}
          </div>
          <button onClick={() => setToast(null)} className="opacity-60 hover:opacity-100">
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}
    </Layout>
  );
}
