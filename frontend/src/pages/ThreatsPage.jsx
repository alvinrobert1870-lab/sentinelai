import React, { useEffect, useState, useCallback } from 'react';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
} from 'recharts';
import { AlertTriangle, Cpu, FlaskConical, Radar, ChevronDown, ChevronUp, X } from 'lucide-react';
import { api, formatBytesMB, formatTime } from '../services/api';
import {
  StatCard,
  SeverityBadge,
  RiskScorePill,
  LoadingState,
  ErrorBanner,
} from '../components/ui';

export default function ThreatsPage({ refreshKey, onGlobalRefresh, notify }) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [expandedId, setExpandedId] = useState(null);
  const [showTester, setShowTester] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [sample, setSample] = useState({
    device_id: 'Employee-PC-04',
    dst_ip: '185.220.101.47',
    dst_port: 443,
    total_bytes_out: 1650,
    total_bytes_in: 24,
    flow_duration: 130,
    total_fwd_packets: 3400,
    total_bwd_packets: 220,
    unique_dst_ips: 3,
    failed_logins: 2,
    connection_freq: 140,
    external_ip_flag: 1,
    off_hours_flag: 1,
  });

  const load = useCallback(async () => {
    try {
      setError('');
      const res = await api.threats();
      setData(res);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load, refreshKey]);

  const submitCustomSample = async (e) => {
    e.preventDefault();
    setSubmitting(true);
    try {
      const payload = {
        ...sample,
        dst_port: Number(sample.dst_port),
        total_bytes_out: Number(sample.total_bytes_out),
        total_bytes_in: Number(sample.total_bytes_in),
        flow_duration: Number(sample.flow_duration),
        total_fwd_packets: Number(sample.total_fwd_packets),
        total_bwd_packets: Number(sample.total_bwd_packets),
        unique_dst_ips: Number(sample.unique_dst_ips),
        failed_logins: Number(sample.failed_logins),
        connection_freq: Number(sample.connection_freq),
        external_ip_flag: Number(sample.external_ip_flag),
        off_hours_flag: Number(sample.off_hours_flag),
      };
      const res = await api.ingestEvent(payload);
      notify?.({
        type: res?.risk?.severity === 'High' ? 'error' : res?.risk?.severity === 'Medium' ? 'warning' : 'success',
        title: `Analyzed: ${res.ml_result.prediction} (${res.ml_result.attack_category})`,
        message: `Risk ${res.risk.risk_score}/100 • IF Anomaly ${res.ml_result.anomaly_score}/100`,
      });
      setShowTester(false);
      await load();
      onGlobalRefresh?.();
    } catch (err) {
      notify?.({ type: 'error', title: 'Analysis failed', message: err.message });
    } finally {
      setSubmitting(false);
    }
  };

  if (loading && !data) return <LoadingState label="Loading ML threat detection engine..." />;
  if (error && !data) return <ErrorBanner message={error} onRetry={load} />;

  const { metrics, suspicious_devices, detections } = data;
  const rf = metrics.random_forest || {};
  const iso = metrics.isolation_forest || {};
  const topFeatures = (rf.feature_importances || []).slice(0, 8);
  const cm = rf.confusion_matrix || [];
  const classes = metrics.classes || [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">AI/ML Threat Detection</h1>
          <p className="mt-1 text-sm text-slate-400">
            Dual-model inference combining supervised Random Forest classification and unsupervised Isolation Forest anomaly detection.
          </p>
        </div>
        <button
          onClick={() => setShowTester(true)}
          className="inline-flex items-center gap-2 rounded-lg border border-violet-500/40 bg-violet-500/15 px-3.5 py-2 text-xs font-semibold text-violet-200 transition hover:bg-violet-500/25"
        >
          <FlaskConical className="h-3.5 w-3.5" />
          Test Custom Traffic Sample
        </button>
      </div>

      {/* Model KPIs */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <StatCard
          title="RF Accuracy"
          value={`${((rf.accuracy || 0) * 100).toFixed(2)}%`}
          subtitle={`Weighted F1: ${((rf.f1_weighted || 0) * 100).toFixed(2)}%`}
          icon={Cpu}
          accent="cyan"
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
          value={metrics.total_samples?.toLocaleString() || '0'}
          subtitle={metrics.dataset_type}
          icon={AlertTriangle}
          accent="emerald"
        />
        <StatCard
          title="Flagged Devices"
          value={suspicious_devices.length}
          subtitle="Endpoints with non-benign detections"
          icon={AlertTriangle}
          accent={suspicious_devices.length > 0 ? 'rose' : 'emerald'}
        />
      </div>

      {/* Feature Importances & Confusion Matrix */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <div className="soc-panel rounded-xl p-5 lg:col-span-6">
          <h2 className="text-sm font-semibold text-white">Random Forest Feature Importances</h2>
          <p className="mb-4 text-xs text-slate-400">Top behavioral indicators driving threat classification</p>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={topFeatures} layout="vertical" margin={{ left: 24, right: 16 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" horizontal={false} />
                <XAxis type="number" stroke="#64748B" fontSize={10} />
                <YAxis type="category" dataKey="label" stroke="#94A3B8" fontSize={10} width={132} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#060A12',
                    borderColor: '#334155',
                    borderRadius: '0.5rem',
                    fontSize: '11px',
                  }}
                />
                <Bar dataKey="importance" name="Importance" fill="#22D3EE" radius={[0, 6, 6, 0]} barSize={16} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="soc-panel rounded-xl p-5 lg:col-span-6">
          <h2 className="text-sm font-semibold text-white">Confusion Matrix (Test Split)</h2>
          <p className="mb-4 text-xs text-slate-400">
            Actual (rows) vs Predicted (columns) across {metrics.test_samples} held-out flows
          </p>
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
                          ? `rgba(34, 211, 238, ${0.12 + ratio * 0.65})`
                          : val > 0
                          ? `rgba(244, 63, 94, ${0.18 + ratio * 0.6})`
                          : 'rgba(15, 23, 42, 0.4)';
                        return (
                          <td
                            key={cIdx}
                            className="border border-slate-800/80 p-2 font-semibold text-slate-100"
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

      {/* Explainable Detection History */}
      <div className="soc-panel rounded-xl p-5">
        <h2 className="text-sm font-semibold text-white">Detection History & Explainable Deviations</h2>
        <p className="mb-4 text-xs text-slate-400">
          Expand any row to inspect which specific features deviated from the device&apos;s normal baseline.
        </p>

        <div className="space-y-2">
          {detections.slice(0, 20).map((det) => {
            const open = expandedId === det.id;
            const deviations = det.feature_deviations || [];
            const anomalies = det.detected_anomalies || [];
            return (
              <div key={det.id} className="overflow-hidden rounded-lg border border-slate-800 bg-obsidian/60">
                <button
                  onClick={() => setExpandedId(open ? null : det.id)}
                  className="grid w-full grid-cols-2 items-center gap-2 px-4 py-3 text-left text-xs transition hover:bg-slate-800/40 md:grid-cols-12"
                >
                  <span className="col-span-2 font-mono text-[11px] text-slate-400">{formatTime(det.timestamp)}</span>
                  <span className="col-span-2 font-mono font-medium text-slate-100">{det.device_id}</span>
                  <span className="col-span-2 text-slate-300">{det.attack_category}</span>
                  <span className="col-span-2">
                    <SeverityBadge severity={det.prediction} />
                  </span>
                  <span className="col-span-2 font-mono text-[11px] text-slate-300">
                    IF: <span className="text-cyan-300">{det.anomaly_score}</span> • RF:{' '}
                    {(det.confidence * 100).toFixed(0)}%
                  </span>
                  <span className="col-span-2 flex items-center justify-end gap-2">
                    <RiskScorePill score={det.risk_score} />
                    {open ? (
                      <ChevronUp className="h-4 w-4 text-slate-500" />
                    ) : (
                      <ChevronDown className="h-4 w-4 text-slate-500" />
                    )}
                  </span>
                </button>

                {open && (
                  <div className="border-t border-slate-800/90 bg-surface/60 px-4 py-4">
                    <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                      <div>
                        <p className="mb-2 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                          Top Feature Deviations vs Baseline
                        </p>
                        <div className="space-y-2">
                          {deviations.slice(0, 5).map((dev) => {
                            const widthPct = Math.min(100, Math.abs(dev.z_score) * 14);
                            return (
                              <div key={dev.feature} className="rounded border border-slate-800 bg-obsidian/70 p-2">
                                <div className="mb-1 flex items-center justify-between text-[11px]">
                                  <span className="font-medium text-slate-200">{dev.label}</span>
                                  <span className="font-mono text-slate-400">
                                    {dev.value} <span className="text-slate-600">vs {dev.baseline_mean}</span>{' '}
                                    <span className={Math.abs(dev.z_score) > 2 ? 'text-rose-300' : 'text-slate-400'}>
                                      ({dev.z_score > 0 ? '+' : ''}
                                      {dev.z_score}σ)
                                    </span>
                                  </span>
                                </div>
                                <div className="h-1.5 w-full rounded-full bg-slate-800">
                                  <div
                                    className={`h-full rounded-full ${
                                      Math.abs(dev.z_score) >= 3
                                        ? 'bg-rose-400'
                                        : Math.abs(dev.z_score) >= 1.5
                                        ? 'bg-amber-400'
                                        : 'bg-cyan-400'
                                    }`}
                                    style={{ width: `${Math.max(4, widthPct)}%` }}
                                  />
                                </div>
                              </div>
                            );
                          })}
                        </div>
                      </div>
                      <div>
                        <p className="mb-2 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                          Flow Metadata & Evidence
                        </p>
                        <div className="mb-3 grid grid-cols-2 gap-2 font-mono text-[11px]">
                          <div className="rounded border border-slate-800 bg-obsidian/70 p-2">
                            <span className="block text-[10px] text-slate-500">Destination</span>
                            <span className="text-slate-200">
                              {det.dst_ip}:{det.dst_port}
                            </span>
                          </div>
                          <div className="rounded border border-slate-800 bg-obsidian/70 p-2">
                            <span className="block text-[10px] text-slate-500">Outbound / Conn</span>
                            <span className="text-slate-200">
                              {formatBytesMB(det.bytes_out)} • {det.connection_freq}/m
                            </span>
                          </div>
                        </div>
                        {anomalies.length > 0 ? (
                          <ul className="space-y-1.5 text-xs text-slate-300">
                            {anomalies.map((item, idx) => (
                              <li key={idx} className="flex items-start gap-2">
                                <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-rose-400" />
                                <span>{item}</span>
                              </li>
                            ))}
                          </ul>
                        ) : (
                          <p className="text-xs text-slate-500">No significant anomalies flagged for this event.</p>
                        )}
                      </div>
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>

      {/* Custom Telemetry Modal */}
      {showTester && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
          <div className="w-full max-w-lg rounded-2xl border border-slate-700 bg-surface p-6 shadow-2xl">
            <div className="mb-4 flex items-center justify-between">
              <div>
                <h3 className="text-base font-semibold text-white">Test Custom Network Sample</h3>
                <p className="text-xs text-slate-400">
                  Run custom flow values through Random Forest, Isolation Forest & Risk Engine.
                </p>
              </div>
              <button onClick={() => setShowTester(false)} className="text-slate-400 hover:text-white">
                <X className="h-5 w-5" />
              </button>
            </div>
            <form onSubmit={submitCustomSample} className="space-y-3 text-xs">
              <div className="grid grid-cols-2 gap-3">
                <label className="space-y-1">
                  <span className="text-slate-400">Device ID</span>
                  <input
                    className="w-full rounded-lg border border-slate-700 bg-obsidian px-3 py-2 font-mono text-slate-100"
                    value={sample.device_id}
                    onChange={(e) => setSample({ ...sample, device_id: e.target.value })}
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-slate-400">Destination IP</span>
                  <input
                    className="w-full rounded-lg border border-slate-700 bg-obsidian px-3 py-2 font-mono text-slate-100"
                    value={sample.dst_ip}
                    onChange={(e) => setSample({ ...sample, dst_ip: e.target.value })}
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-slate-400">Outbound Data (MB)</span>
                  <input
                    type="number"
                    className="w-full rounded-lg border border-slate-700 bg-obsidian px-3 py-2 font-mono text-slate-100"
                    value={sample.total_bytes_out}
                    onChange={(e) => setSample({ ...sample, total_bytes_out: e.target.value })}
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-slate-400">Connections / min</span>
                  <input
                    type="number"
                    className="w-full rounded-lg border border-slate-700 bg-obsidian px-3 py-2 font-mono text-slate-100"
                    value={sample.connection_freq}
                    onChange={(e) => setSample({ ...sample, connection_freq: e.target.value })}
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-slate-400">Failed Logins</span>
                  <input
                    type="number"
                    className="w-full rounded-lg border border-slate-700 bg-obsidian px-3 py-2 font-mono text-slate-100"
                    value={sample.failed_logins}
                    onChange={(e) => setSample({ ...sample, failed_logins: e.target.value })}
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-slate-400">Unique Dest IPs</span>
                  <input
                    type="number"
                    className="w-full rounded-lg border border-slate-700 bg-obsidian px-3 py-2 font-mono text-slate-100"
                    value={sample.unique_dst_ips}
                    onChange={(e) => setSample({ ...sample, unique_dst_ips: e.target.value })}
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-slate-400">External IP Flag (0/1)</span>
                  <select
                    className="w-full rounded-lg border border-slate-700 bg-obsidian px-3 py-2 font-mono text-slate-100"
                    value={sample.external_ip_flag}
                    onChange={(e) => setSample({ ...sample, external_ip_flag: e.target.value })}
                  >
                    <option value={1}>1 (External)</option>
                    <option value={0}>0 (Internal)</option>
                  </select>
                </label>
                <label className="space-y-1">
                  <span className="text-slate-400">Off-Hours Flag (0/1)</span>
                  <select
                    className="w-full rounded-lg border border-slate-700 bg-obsidian px-3 py-2 font-mono text-slate-100"
                    value={sample.off_hours_flag}
                    onChange={(e) => setSample({ ...sample, off_hours_flag: e.target.value })}
                  >
                    <option value={1}>1 (Off-Hours)</option>
                    <option value={0}>0 (Business Hours)</option>
                  </select>
                </label>
              </div>
              <div className="flex justify-end gap-2 pt-3">
                <button
                  type="button"
                  onClick={() => setShowTester(false)}
                  className="rounded-lg border border-slate-700 px-4 py-2 text-xs text-slate-300 hover:bg-slate-800"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={submitting}
                  className="rounded-lg border border-cyan-500/40 bg-cyan-500/20 px-4 py-2 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/30 disabled:opacity-60"
                >
                  {submitting ? 'Analyzing...' : 'Run ML Pipeline'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
