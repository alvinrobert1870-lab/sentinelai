import React, { useEffect, useState, useCallback } from 'react';
import { Bell, Save, Shield, User } from 'lucide-react';
import { api } from '../services/api';
import { ErrorBanner, LoadingState, PageHeader } from '../components/ui';

export default function SettingsPage({ notify }) {
  const [settings, setSettings] = useState(null);
  const [saving, setSaving] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const load = useCallback(async () => {
    try {
      setError('');
      const res = await api.getSettings();
      setSettings(res.settings || {});
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const updateSection = (section, field, value) => {
    setSettings((prev) => ({
      ...prev,
      [section]: {
        ...(prev?.[section] || {}),
        [field]: value,
      },
    }));
  };

  const handleSave = async (e) => {
    e.preventDefault();
    setSaving(true);
    try {
      const res = await api.updateSettings(settings);
      setSettings(res.settings);
      notify?.({
        type: 'success',
        title: 'Settings Saved',
        message: 'Profile, notifications, and monitoring thresholds updated.',
      });
    } catch (err) {
      notify?.({ type: 'error', title: 'Save failed', message: err.message });
    } finally {
      setSaving(false);
    }
  };

  if (loading && !settings) return <LoadingState label="Loading settings..." />;
  if (error && !settings) return <ErrorBanner message={error} onRetry={load} />;

  const profile = settings?.profile || {};
  const notifications = settings?.notifications || {};
  const monitoring = settings?.monitoring || {};

  return (
    <form onSubmit={handleSave} className="space-y-4">
      <PageHeader
        title="Platform Settings"
        subtitle="Manage analyst profile, alert notifications, and Zero-Trust monitoring thresholds."
        actions={
          <button
            type="submit"
            disabled={saving}
            className="inline-flex h-8 items-center gap-1.5 rounded border border-[#3B82F6]/40 bg-[#3B82F6]/20 px-3.5 text-xs font-medium text-white hover:bg-[#3B82F6]/30 disabled:opacity-50"
          >
            <Save className="h-3.5 w-3.5" />
            {saving ? 'Saving...' : 'Save Changes'}
          </button>
        }
      />

      {error && <ErrorBanner message={error} onRetry={load} />}

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        {/* User Profile */}
        <div className="soc-panel rounded-md p-4">
          <div className="mb-3 flex items-center gap-2 border-b border-[#26364B] pb-2.5">
            <User className="h-4 w-4 text-[#3B82F6]" />
            <h2 className="text-xs font-semibold uppercase tracking-wider text-white">Analyst Profile</h2>
          </div>
          <div className="space-y-3 text-xs">
            <label className="block space-y-1">
              <span className="text-slate-400">Display Name</span>
              <input
                value={profile.name || ''}
                onChange={(e) => updateSection('profile', 'name', e.target.value)}
                className="w-full rounded border border-[#26364B] bg-[#0B1220] px-2.5 py-1.5 text-slate-100 focus:border-[#3B82F6] focus:outline-none"
              />
            </label>
            <label className="block space-y-1">
              <span className="text-slate-400">Email</span>
              <input
                value={profile.email || ''}
                onChange={(e) => updateSection('profile', 'email', e.target.value)}
                className="w-full rounded border border-[#26364B] bg-[#0B1220] px-2.5 py-1.5 font-mono text-slate-100 focus:border-[#3B82F6] focus:outline-none"
              />
            </label>
            <label className="block space-y-1">
              <span className="text-slate-400">Role</span>
              <input
                value={profile.role || ''}
                onChange={(e) => updateSection('profile', 'role', e.target.value)}
                className="w-full rounded border border-[#26364B] bg-[#0B1220] px-2.5 py-1.5 text-slate-100 focus:border-[#3B82F6] focus:outline-none"
              />
            </label>
            <label className="block space-y-1">
              <span className="text-slate-400">Timezone</span>
              <select
                value={profile.timezone || 'UTC'}
                onChange={(e) => updateSection('profile', 'timezone', e.target.value)}
                className="w-full rounded border border-[#26364B] bg-[#0B1220] px-2.5 py-1.5 text-slate-100 focus:border-[#3B82F6] focus:outline-none"
              >
                <option value="UTC">UTC</option>
                <option value="America/New_York">America/New_York</option>
                <option value="Europe/London">Europe/London</option>
                <option value="Asia/Kolkata">Asia/Kolkata</option>
              </select>
            </label>
          </div>
        </div>

        {/* Notifications */}
        <div className="soc-panel rounded-md p-4">
          <div className="mb-3 flex items-center gap-2 border-b border-[#26364B] pb-2.5">
            <Bell className="h-4 w-4 text-[#3B82F6]" />
            <h2 className="text-xs font-semibold uppercase tracking-wider text-white">Notifications</h2>
          </div>
          <div className="space-y-3 text-xs">
            <label className="flex items-center justify-between rounded border border-[#26364B] bg-[#0B1220] p-2.5">
              <span className="text-slate-200">High-Severity Incident Alerts</span>
              <input
                type="checkbox"
                checked={Boolean(notifications.high_severity_alerts)}
                onChange={(e) => updateSection('notifications', 'high_severity_alerts', e.target.checked)}
              />
            </label>
            <label className="flex items-center justify-between rounded border border-[#26364B] bg-[#0B1220] p-2.5">
              <span className="text-slate-200">Medium-Severity Warnings</span>
              <input
                type="checkbox"
                checked={Boolean(notifications.medium_severity_alerts)}
                onChange={(e) => updateSection('notifications', 'medium_severity_alerts', e.target.checked)}
              />
            </label>
            <label className="flex items-center justify-between rounded border border-[#26364B] bg-[#0B1220] p-2.5">
              <span className="text-slate-200">Containment Action Audit Alerts</span>
              <input
                type="checkbox"
                checked={Boolean(notifications.quarantine_notifications)}
                onChange={(e) => updateSection('notifications', 'quarantine_notifications', e.target.checked)}
              />
            </label>
            <label className="block space-y-1">
              <span className="text-slate-400">Digest Interval (minutes)</span>
              <input
                type="number"
                value={notifications.digest_interval_mins ?? 15}
                onChange={(e) => updateSection('notifications', 'digest_interval_mins', Number(e.target.value))}
                className="w-full rounded border border-[#26364B] bg-[#0B1220] px-2.5 py-1.5 font-mono text-slate-100 focus:border-[#3B82F6] focus:outline-none"
              />
            </label>
          </div>
        </div>

        {/* Monitoring Config */}
        <div className="soc-panel rounded-md p-4">
          <div className="mb-3 flex items-center gap-2 border-b border-[#26364B] pb-2.5">
            <Shield className="h-4 w-4 text-[#3B82F6]" />
            <h2 className="text-xs font-semibold uppercase tracking-wider text-white">Monitoring Configuration</h2>
          </div>
          <div className="space-y-3 text-xs">
            <label className="block space-y-1">
              <span className="text-slate-400">High Risk Threshold (0–100)</span>
              <input
                type="number"
                min={50}
                max={99}
                value={monitoring.high_risk_threshold ?? 71}
                onChange={(e) => updateSection('monitoring', 'high_risk_threshold', Number(e.target.value))}
                className="w-full rounded border border-[#26364B] bg-[#0B1220] px-2.5 py-1.5 font-mono text-slate-100 focus:border-[#3B82F6] focus:outline-none"
              />
            </label>
            <label className="block space-y-1">
              <span className="text-slate-400">Medium Risk Threshold (0–100)</span>
              <input
                type="number"
                min={10}
                max={70}
                value={monitoring.medium_risk_threshold ?? 31}
                onChange={(e) => updateSection('monitoring', 'medium_risk_threshold', Number(e.target.value))}
                className="w-full rounded border border-[#26364B] bg-[#0B1220] px-2.5 py-1.5 font-mono text-slate-100 focus:border-[#3B82F6] focus:outline-none"
              />
            </label>
            <label className="flex items-center justify-between rounded border border-[#26364B] bg-[#0B1220] p-2.5">
              <span className="text-slate-200">Auto-Run Investigations on Incident</span>
              <input
                type="checkbox"
                checked={Boolean(monitoring.auto_investigate)}
                onChange={(e) => updateSection('monitoring', 'auto_investigate', e.target.checked)}
              />
            </label>
            <div className="rounded border border-amber-500/30 bg-amber-500/10 p-2.5 text-[11px] text-amber-200">
              Environment Mode: <strong>Simulated SOC Sandbox</strong>. All containment actions operate on local SQLite state only.
            </div>
          </div>
        </div>
      </div>
    </form>
  );
}
