import React, { useEffect, useState, useCallback } from 'react';
import { CheckCircle2, FlaskConical, Play, RotateCcw, XCircle } from 'lucide-react';
import { api } from '../services/api';
import { ErrorBanner, LoadingState, PageHeader, RiskScorePill, SeverityBadge, StatCard } from '../components/ui';

export default function TestingLabPage({ onGlobalRefresh, notify }) {
  const [scenarios, setScenarios] = useState([]);
  const [results, setResults] = useState([]);
  const [runningAll, setRunningAll] = useState(false);
  const [runningOne, setRunningOne] = useState('');
  const [submittingCustom, setSubmittingCustom] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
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
      const res = await api.scenarios();
      setScenarios(res.scenarios || []);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const runDryEvaluation = async (scenarioId) => {
    setRunningOne(scenarioId);
    try {
      const res = await api.evaluateTest(scenarioId);
      setResults((prev) => [{ id: Date.now(), ...res }, ...prev]);
    } catch (err) {
      notify?.({ type: 'error', title: 'Evaluation failed', message: err.message });
    } finally {
      setRunningOne('');
    }
  };

  const runFullBenchmark = async () => {
    setRunningAll(true);
    try {
      const batch = [];
      for (const sc of scenarios) {
        const res = await api.evaluateTest(sc.id);
        batch.push({ id: `${sc.id}-${Date.now()}-${Math.random()}`, ...res });
      }
      setResults((prev) => [...batch, ...prev]);
      notify?.({
        type: 'success',
        title: 'Benchmark Complete',
        message: `Evaluated ${batch.length} scenarios in dry-run mode.`,
      });
    } catch (err) {
      notify?.({ type: 'error', title: 'Benchmark error', message: err.message });
    } finally {
      setRunningAll(false);
    }
  };

  const submitCustomSample = async (e) => {
    e.preventDefault();
    setSubmittingCustom(true);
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
        title: `Ingested Custom Flow: ${res.ml_result.prediction}`,
        message: `${res.ml_result.attack_category} · Risk ${res.risk.risk_score}/100`,
      });
      onGlobalRefresh?.();
    } catch (err) {
      notify?.({ type: 'error', title: 'Custom sample failed', message: err.message });
    } finally {
      setSubmittingCustom(false);
    }
  };

  if (loading) return <LoadingState label="Loading Testing Lab..." />;

  const totalRuns = results.length;
  const falsePositives = results.filter((r) => !r.expected_malicious && r.ml_result?.prediction !== 'Benign').length;
  const falseNegatives = results.filter((r) => r.expected_malicious && r.ml_result?.prediction === 'Benign').length;
  const correctRuns = totalRuns - falsePositives - falseNegatives;
  const accuracyPct = totalRuns > 0 ? ((correctRuns / totalRuns) * 100).toFixed(1) : '—';
  const avgLatency = totalRuns > 0 ? (results.reduce((a, r) => a + (r.latency_ms || 0), 0) / totalRuns).toFixed(1) : '—';

  return (
    <div className="space-y-4">
      <PageHeader
        title="Testing Lab"
        subtitle="Replay sample attack scenarios, compare RF vs Isolation Forest detections, and track false positives."
        badge={
          <span className="rounded border border-[#26364B] bg-[#111C2E] px-2 py-0.5 font-mono text-[10px] text-amber-300">
            DRY-RUN & REPLAY SANDBOX
          </span>
        }
        actions={
          <>
            <button
              onClick={() => setResults([])}
              disabled={results.length === 0}
              className="inline-flex h-8 items-center gap-1.5 rounded border border-[#26364B] bg-[#111C2E] px-3 text-xs text-slate-300 hover:bg-[#16243A] disabled:opacity-50"
            >
              <RotateCcw className="h-3.5 w-3.5" /> Clear Results
            </button>
            <button
              onClick={runFullBenchmark}
              disabled={runningAll}
              className="inline-flex h-8 items-center gap-1.5 rounded border border-[#3B82F6]/40 bg-[#3B82F6]/20 px-3 text-xs font-medium text-white hover:bg-[#3B82F6]/30 disabled:opacity-50"
            >
              <Play className="h-3.5 w-3.5" />
              {runningAll ? 'Running Suite...' : 'Run All Scenarios'}
            </button>
          </>
        }
      />

      {error && <ErrorBanner message={error} onRetry={load} />}

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <StatCard title="Test Runs" value={totalRuns} subtitle="Dry-run evaluations" icon={FlaskConical} accent="blue" />
        <StatCard title="Suite Accuracy" value={totalRuns ? `${accuracyPct}%` : '—'} subtitle={`${correctRuns} exact matches`} icon={CheckCircle2} accent="emerald" />
        <StatCard title="False Positives" value={falsePositives} subtitle={`${falseNegatives} false negatives`} icon={XCircle} accent={falsePositives > 0 ? 'rose' : 'emerald'} />
        <StatCard title="Avg Inference" value={totalRuns ? `${avgLatency} ms` : '—'} subtitle="RF + IF + Risk Engine" icon={FlaskConical} accent="amber" />
      </div>

      {/* Scenario Replay Grid + Custom Flow Tester */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <div className="soc-panel rounded-md p-4 lg:col-span-5">
          <h2 className="mb-1 text-xs font-semibold uppercase tracking-wider text-slate-200">
            Scenario Replay Library
          </h2>
          <p className="mb-3 text-[11px] text-slate-400">
            Run dry-run evaluations without mutating incident queues.
          </p>
          <div className="space-y-2">
            {scenarios.map((sc) => (
              <div key={sc.id} className="soc-subpanel flex items-center justify-between rounded p-2.5">
                <div className="min-w-0 pr-2">
                  <p className="text-xs font-medium text-white">{sc.label || sc.id}</p>
                  <p className="truncate text-[11px] text-slate-400">{sc.description || sc.id}</p>
                </div>
                <button
                  onClick={() => runDryEvaluation(sc.id)}
                  disabled={runningOne === sc.id || runningAll}
                  className="shrink-0 rounded border border-[#3B82F6]/40 bg-[#3B82F6]/15 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-[#3B82F6]/25 disabled:opacity-50"
                >
                  {runningOne === sc.id ? '...' : 'Test'}
                </button>
              </div>
            ))}
          </div>
        </div>

        <div className="soc-panel rounded-md p-4 lg:col-span-7">
          <h2 className="mb-1 text-xs font-semibold uppercase tracking-wider text-slate-200">
            Custom Telemetry Flow Injector
          </h2>
          <p className="mb-3 text-[11px] text-slate-400">
            Send custom flow features through the live ML & Risk Engine pipeline.
          </p>
          <form onSubmit={submitCustomSample} className="space-y-3 text-xs">
            <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3">
              <label className="space-y-1">
                <span className="text-[11px] text-slate-400">Device ID</span>
                <input
                  className="w-full rounded border border-[#26364B] bg-[#0B1220] px-2.5 py-1.5 font-mono text-slate-100"
                  value={sample.device_id}
                  onChange={(e) => setSample({ ...sample, device_id: e.target.value })}
                />
              </label>
              <label className="space-y-1">
                <span className="text-[11px] text-slate-400">Destination IP</span>
                <input
                  className="w-full rounded border border-[#26364B] bg-[#0B1220] px-2.5 py-1.5 font-mono text-slate-100"
                  value={sample.dst_ip}
                  onChange={(e) => setSample({ ...sample, dst_ip: e.target.value })}
                />
              </label>
              <label className="space-y-1">
                <span className="text-[11px] text-slate-400">Dest Port</span>
                <input
                  type="number"
                  className="w-full rounded border border-[#26364B] bg-[#0B1220] px-2.5 py-1.5 font-mono text-slate-100"
                  value={sample.dst_port}
                  onChange={(e) => setSample({ ...sample, dst_port: e.target.value })}
                />
              </label>
              <label className="space-y-1">
                <span className="text-[11px] text-slate-400">Outbound (MB)</span>
                <input
                  type="number"
                  className="w-full rounded border border-[#26364B] bg-[#0B1220] px-2.5 py-1.5 font-mono text-slate-100"
                  value={sample.total_bytes_out}
                  onChange={(e) => setSample({ ...sample, total_bytes_out: e.target.value })}
                />
              </label>
              <label className="space-y-1">
                <span className="text-[11px] text-slate-400">Conn / min</span>
                <input
                  type="number"
                  className="w-full rounded border border-[#26364B] bg-[#0B1220] px-2.5 py-1.5 font-mono text-slate-100"
                  value={sample.connection_freq}
                  onChange={(e) => setSample({ ...sample, connection_freq: e.target.value })}
                />
              </label>
              <label className="space-y-1">
                <span className="text-[11px] text-slate-400">Failed Logins</span>
                <input
                  type="number"
                  className="w-full rounded border border-[#26364B] bg-[#0B1220] px-2.5 py-1.5 font-mono text-slate-100"
                  value={sample.failed_logins}
                  onChange={(e) => setSample({ ...sample, failed_logins: e.target.value })}
                />
              </label>
              <label className="space-y-1">
                <span className="text-[11px] text-slate-400">Unique Dest IPs</span>
                <input
                  type="number"
                  className="w-full rounded border border-[#26364B] bg-[#0B1220] px-2.5 py-1.5 font-mono text-slate-100"
                  value={sample.unique_dst_ips}
                  onChange={(e) => setSample({ ...sample, unique_dst_ips: e.target.value })}
                />
              </label>
              <label className="space-y-1">
                <span className="text-[11px] text-slate-400">External IP</span>
                <select
                  className="w-full rounded border border-[#26364B] bg-[#0B1220] px-2.5 py-1.5 font-mono text-slate-100"
                  value={sample.external_ip_flag}
                  onChange={(e) => setSample({ ...sample, external_ip_flag: e.target.value })}
                >
                  <option value={1}>1 (External)</option>
                  <option value={0}>0 (Internal)</option>
                </select>
              </label>
              <label className="space-y-1">
                <span className="text-[11px] text-slate-400">Off-Hours</span>
                <select
                  className="w-full rounded border border-[#26364B] bg-[#0B1220] px-2.5 py-1.5 font-mono text-slate-100"
                  value={sample.off_hours_flag}
                  onChange={(e) => setSample({ ...sample, off_hours_flag: e.target.value })}
                >
                  <option value={1}>1 (Off-Hours)</option>
                  <option value={0}>0 (Business Hours)</option>
                </select>
              </label>
            </div>
            <div className="flex justify-end pt-1">
              <button
                type="submit"
                disabled={submittingCustom}
                className="rounded border border-[#3B82F6]/40 bg-[#3B82F6]/20 px-4 py-1.5 text-xs font-medium text-white hover:bg-[#3B82F6]/30 disabled:opacity-50"
              >
                {submittingCustom ? 'Analyzing...' : 'Ingest & Run Pipeline'}
              </button>
            </div>
          </form>
        </div>
      </div>

      {/* Comparison Results Table */}
      <div className="soc-panel rounded-md p-4">
        <h2 className="mb-3 text-xs font-semibold uppercase tracking-wider text-slate-200">
          Detection & False-Positive Comparison ({results.length})
        </h2>
        {results.length === 0 ? (
          <p className="py-6 text-center text-xs text-slate-500">
            Click &quot;Run All Scenarios&quot; or &quot;Test&quot; on any scenario above to compare detection metrics.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[#26364B] text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                  <th className="pb-2 pr-3">Scenario</th>
                  <th className="pb-2 pr-3">Expected</th>
                  <th className="pb-2 pr-3">Predicted Verdict</th>
                  <th className="pb-2 pr-3">Category (RF)</th>
                  <th className="pb-2 pr-3">IF Anomaly</th>
                  <th className="pb-2 pr-3">Risk</th>
                  <th className="pb-2 pr-3">Latency</th>
                  <th className="pb-2 text-right">Outcome</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#26364B]/70">
                {results.map((r) => {
                  const predMal = r.ml_result?.prediction !== 'Benign';
                  const fp = !r.expected_malicious && predMal;
                  const fn = r.expected_malicious && !predMal;
                  const outcome = fp ? 'False Positive' : fn ? 'False Negative' : 'Match';
                  return (
                    <tr key={r.id} className="hover:bg-[#16243A]/60">
                      <td className="py-2 pr-3 font-mono font-medium text-white">{r.scenario}</td>
                      <td className="py-2 pr-3 text-slate-300">{r.expected_malicious ? 'Non-Benign' : 'Benign'}</td>
                      <td className="py-2 pr-3">
                        <SeverityBadge severity={r.ml_result?.prediction} />
                      </td>
                      <td className="py-2 pr-3 text-slate-200">
                        {r.ml_result?.attack_category} ({((r.ml_result?.confidence || 0) * 100).toFixed(0)}%)
                      </td>
                      <td className="py-2 pr-3 font-mono text-[#93C5FD]">{r.ml_result?.anomaly_score}/100</td>
                      <td className="py-2 pr-3">
                        <RiskScorePill score={r.risk?.risk_score} />
                      </td>
                      <td className="py-2 pr-3 font-mono text-slate-400">{r.latency_ms} ms</td>
                      <td className="py-2 text-right font-mono text-[11px]">
                        <span className={fp || fn ? 'text-rose-300' : 'text-emerald-300'}>{outcome}</span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
