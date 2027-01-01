import React, { useEffect, useState, useCallback } from 'react';
import { BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from 'recharts';
import { Cpu, Radar, Save, Sliders, Upload } from 'lucide-react';
import { api } from '../services/api';
import { ErrorBanner, LoadingState, PageHeader, StatCard } from '../components/ui';

export default function ModelLabPage({ refreshKey, onGlobalRefresh, notify }) {
  const [metrics, setMetrics] = useState(null);
  const [agents, setAgents] = useState([]);
  const [selectedFile, setSelectedFile] = useState(null);
  const [uploading, setUploading] = useState(false);
  const [savingAgent, setSavingAgent] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const load = useCallback(async () => {
    try {
      setError('');
      const [mRes, aRes] = await Promise.all([api.mlMetrics(), api.getAgents()]);
      setMetrics(mRes);
      setAgents(aRes.agents || []);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load, refreshKey]);

  const handleUpload = async (e) => {
    e.preventDefault();
    if (!selectedFile) return;
    setUploading(true);
    try {
      const res = await api.uploadModel(selectedFile);
      setMetrics(res.metrics);
      setSelectedFile(null);
      notify?.({
        type: 'success',
        title: 'Model Bundle Activated',
        message: `Loaded ${res.metrics?.model_version || selectedFile.name} into runtime.`,
      });
      onGlobalRefresh?.();
    } catch (err) {
      notify?.({ type: 'error', title: 'Model Upload Rejected', message: err.message });
    } finally {
      setUploading(false);
    }
  };

  const handleAgentField = (id, field, value) => {
    setAgents((prev) => prev.map((a) => (a.id === id ? { ...a, [field]: value } : a)));
  };

  const saveAgent = async (agent) => {
    setSavingAgent(agent.id);
    try {
      const perms = Array.isArray(agent.permissions)
        ? agent.permissions
        : String(agent.permissions || '')
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean);
      await api.updateAgent(agent.id, {
        name: agent.name,
        role: agent.role,
        instructions: agent.instructions,
        permissions: perms,
        enabled: Boolean(agent.enabled),
      });
      notify?.({ type: 'success', title: 'Agent Updated', message: `Saved configuration for ${agent.name}.` });
      await load();
    } catch (err) {
      notify?.({ type: 'error', title: 'Save failed', message: err.message });
    } finally {
      setSavingAgent('');
    }
  };

  if (loading && !metrics) return <LoadingState label="Loading Model & Agent Lab..." />;
  if (error && !metrics) return <ErrorBanner message={error} onRetry={load} />;

  const rf = metrics?.random_forest || {};
  const iso = metrics?.isolation_forest || {};
  const topFeatures = (rf.feature_importances || []).slice(0, 8);
  const cm = rf.confusion_matrix || [];
  const classes = metrics?.classes || [];

  return (
    <div className="space-y-4">
      <PageHeader
        title="Model & Agent Lab"
        subtitle="Upload compatible .pkl ML bundles, inspect evaluation metrics, and configure SOC agent roles and permissions."
        badge={
          <span className="rounded border border-[#26364B] bg-[#111C2E] px-2 py-0.5 font-mono text-[10px] text-[#93C5FD]">
            {metrics?.model_version || 'sentinel-ml-1.0.0'}
          </span>
        }
      />

      {error && <ErrorBanner message={error} onRetry={load} />}

      {/* Model KPIs */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <StatCard
          title="RF Accuracy"
          value={`${((rf.accuracy || 0) * 100).toFixed(2)}%`}
          subtitle={`Weighted F1: ${((rf.f1_weighted || 0) * 100).toFixed(2)}%`}
          icon={Cpu}
          accent="blue"
        />
        <StatCard
          title="IF ROC-AUC"
          value={`${((iso.roc_auc || 0) * 100).toFixed(2)}%`}
          subtitle={`Detection Rate: ${((iso.anomaly_detection_rate || 0) * 100).toFixed(1)}%`}
          icon={Radar}
          accent="violet"
        />
        <StatCard
          title="Training Corpus"
          value={metrics?.total_samples?.toLocaleString() || '0'}
          subtitle={metrics?.dataset_type || 'CIC-IDS2017'}
          icon={Sliders}
          accent="emerald"
        />
        <StatCard
          title="Active Agents"
          value={`${agents.filter((a) => a.enabled).length}/${agents.length}`}
          subtitle="Investigation pipeline roles"
          icon={Sliders}
          accent="amber"
        />
      </div>

      {/* Upload .pkl Model Bundle */}
      <div className="soc-panel rounded-md p-4">
        <div className="mb-3 border-b border-[#26364B] pb-2.5">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
            Upload Compatible .pkl Model Bundle
          </h2>
          <p className="text-[11px] text-slate-400">
            Requires a joblib/pickle dictionary containing <span className="font-mono text-slate-300">rf_model</span>,{' '}
            <span className="font-mono text-slate-300">iso_model</span>, and{' '}
            <span className="font-mono text-slate-300">scaler</span>.
          </p>
        </div>

        <form onSubmit={handleUpload} className="flex flex-wrap items-center gap-3">
          <label className="flex min-w-[260px] flex-1 cursor-pointer items-center justify-between rounded border border-dashed border-[#26364B] bg-[#0B1220] px-3 py-2 text-xs text-slate-300 hover:border-[#3B82F6]">
            <span className="truncate font-mono">
              {selectedFile ? `${selectedFile.name} (${(selectedFile.size / 1024).toFixed(1)} KB)` : 'Select .pkl model bundle...'}
            </span>
            <Upload className="h-3.5 w-3.5 shrink-0 text-[#3B82F6]" />
            <input
              type="file"
              accept=".pkl"
              className="hidden"
              onChange={(e) => setSelectedFile(e.target.files?.[0] || null)}
            />
          </label>
          <button
            type="submit"
            disabled={!selectedFile || uploading}
            className="h-9 rounded border border-[#3B82F6]/40 bg-[#3B82F6]/20 px-4 text-xs font-medium text-white hover:bg-[#3B82F6]/30 disabled:opacity-50"
          >
            {uploading ? 'Validating...' : 'Validate & Activate Model'}
          </button>
        </form>
      </div>

      {/* Evaluation Metrics */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <div className="soc-panel rounded-md p-4 lg:col-span-6">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
            Random Forest Feature Importances
          </h2>
          <p className="mb-3 text-[11px] text-slate-400">Top telemetry features weighted by classification gain</p>
          <div className="h-60">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={topFeatures} layout="vertical" margin={{ left: 20, right: 14 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E2D42" horizontal={false} />
                <XAxis type="number" stroke="#64748B" fontSize={10} />
                <YAxis type="category" dataKey="label" stroke="#94A3B8" fontSize={10} width={128} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0B1220',
                    borderColor: '#26364B',
                    borderRadius: '4px',
                    fontSize: '11px',
                  }}
                />
                <Bar dataKey="importance" name="Importance" fill="#3B82F6" radius={[0, 3, 3, 0]} barSize={14} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="soc-panel rounded-md p-4 lg:col-span-6">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
            Confusion Matrix ({metrics?.test_samples || 0} Test Flows)
          </h2>
          <p className="mb-3 text-[11px] text-slate-400">Actual (rows) vs Predicted (columns)</p>
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-center font-mono text-[10px]">
              <thead>
                <tr>
                  <th className="p-1.5 text-left text-slate-500">Actual \ Pred</th>
                  {classes.map((cls) => (
                    <th key={cls} className="p-1.5 text-slate-400">
                      {cls.slice(0, 6)}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {cm.map((row, rIdx) => {
                  const rowSum = Math.max(row.reduce((a, b) => a + b, 0), 1);
                  return (
                    <tr key={classes[rIdx]}>
                      <td className="p-1.5 text-left font-medium text-slate-300">{classes[rIdx]}</td>
                      {row.map((val, cIdx) => {
                        const ratio = val / rowSum;
                        const isDiag = rIdx === cIdx;
                        const bg = isDiag
                          ? `rgba(59, 130, 246, ${0.14 + ratio * 0.55})`
                          : val > 0
                          ? `rgba(239, 68, 68, ${0.16 + ratio * 0.5})`
                          : 'rgba(11, 18, 32, 0.7)';
                        return (
                          <td
                            key={cIdx}
                            className="border border-[#26364B] p-1.5 font-semibold text-white"
                            style={{ backgroundColor: bg }}
                          >
                            {val}
                          </td>
                        );
                      })}
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Agent Configuration */}
      <div className="soc-panel rounded-md p-4">
        <div className="mb-3 border-b border-[#26364B] pb-2.5">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
            Investigation Agent Configuration
          </h2>
          <p className="text-[11px] text-slate-400">
            Configure specialized agent roles, operating instructions, and tool permissions.
          </p>
        </div>

        <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
          {agents.map((agent) => (
            <div key={agent.id} className="soc-subpanel flex flex-col justify-between rounded-md p-3.5">
              <div className="space-y-2.5">
                <div className="flex items-center justify-between border-b border-[#26364B] pb-2">
                  <div>
                    <p className="text-xs font-semibold text-white">{agent.name}</p>
                    <p className="font-mono text-[10px] text-slate-500">{agent.id}</p>
                  </div>
                  <label className="flex items-center gap-1.5 text-[11px] text-slate-300">
                    <input
                      type="checkbox"
                      checked={Boolean(agent.enabled)}
                      onChange={(e) => handleAgentField(agent.id, 'enabled', e.target.checked)}
                      className="rounded border-[#26364B] bg-[#111C2E] text-[#3B82F6]"
                    />
                    Enabled
                  </label>
                </div>

                <label className="block space-y-1">
                  <span className="text-[10px] font-medium uppercase tracking-wider text-slate-400">Role Title</span>
                  <input
                    value={agent.role}
                    onChange={(e) => handleAgentField(agent.id, 'role', e.target.value)}
                    className="w-full rounded border border-[#26364B] bg-[#111C2E] px-2.5 py-1.5 text-xs text-slate-100 focus:border-[#3B82F6] focus:outline-none"
                  />
                </label>

                <label className="block space-y-1">
                  <span className="text-[10px] font-medium uppercase tracking-wider text-slate-400">Instructions</span>
                  <textarea
                    rows={3}
                    value={agent.instructions}
                    onChange={(e) => handleAgentField(agent.id, 'instructions', e.target.value)}
                    className="w-full rounded border border-[#26364B] bg-[#111C2E] px-2.5 py-1.5 text-xs text-slate-100 focus:border-[#3B82F6] focus:outline-none"
                  />
                </label>

                <label className="block space-y-1">
                  <span className="text-[10px] font-medium uppercase tracking-wider text-slate-400">
                    Permissions (comma-separated)
                  </span>
                  <input
                    value={Array.isArray(agent.permissions) ? agent.permissions.join(', ') : agent.permissions || ''}
                    onChange={(e) => handleAgentField(agent.id, 'permissions', e.target.value)}
                    className="w-full rounded border border-[#26364B] bg-[#111C2E] px-2.5 py-1.5 font-mono text-[11px] text-slate-200 focus:border-[#3B82F6] focus:outline-none"
                  />
                </label>
              </div>

              <button
                onClick={() => saveAgent(agent)}
                disabled={savingAgent === agent.id}
                className="mt-3 inline-flex w-full items-center justify-center gap-1.5 rounded border border-[#3B82F6]/40 bg-[#3B82F6]/15 py-1.5 text-xs font-medium text-white hover:bg-[#3B82F6]/25 disabled:opacity-50"
              >
                <Save className="h-3.5 w-3.5" />
                {savingAgent === agent.id ? 'Saving...' : 'Save Agent Config'}
              </button>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
