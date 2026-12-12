import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Clock,
  Copy,
  History,
  Info,
  Loader2,
  Play,
  RefreshCw,
  RotateCcw,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Wrench,
  X,
  XCircle,
} from 'lucide-react';
import api from '../api/client';

const STATUS_META = {
  VERIFIED: {
    label: 'Verified',
    badge: 'bg-emerald-50 dark:bg-emerald-950/60 text-emerald-700 dark:text-emerald-300 border-emerald-200 dark:border-emerald-800',
    icon: CheckCircle2,
  },
  PROPOSED: {
    label: 'Proposed',
    badge: 'bg-amber-50 dark:bg-amber-950/60 text-amber-700 dark:text-amber-300 border-amber-200 dark:border-amber-800',
    icon: Clock,
  },
  VERIFICATION_FAILED: {
    label: 'Verification Failed',
    badge: 'bg-rose-50 dark:bg-rose-950/60 text-rose-700 dark:text-rose-300 border-rose-200 dark:border-rose-800',
    icon: AlertTriangle,
  },
  FAILED: {
    label: 'Failed',
    badge: 'bg-rose-50 dark:bg-rose-950/60 text-rose-700 dark:text-rose-300 border-rose-200 dark:border-rose-800',
    icon: XCircle,
  },
  ROLLED_BACK: {
    label: 'Rolled Back',
    badge: 'bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300 border-slate-300 dark:border-slate-700',
    icon: RotateCcw,
  },
  APPLYING: {
    label: 'Applying',
    badge: 'bg-indigo-50 dark:bg-indigo-950/60 text-indigo-700 dark:text-indigo-300 border-indigo-200 dark:border-indigo-800',
    icon: Loader2,
  },
};

function formatDateTime(ts) {
  if (!ts) return '—';
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function isAutomatedPlan(plan) {
  if (!plan) return false;
  return plan.remediation_mode !== 'guided' && plan.is_automated !== false;
}

export const RemediationHistoryPage = () => {
  const [items, setItems] = useState([]);
  const [total, setTotal] = useState(0);
  const [statusCounts, setStatusCounts] = useState({});
  const [loading, setLoading] = useState(true);
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [searchInput, setSearchInput] = useState('');
  const [debouncedSearch, setDebouncedSearch] = useState('');
  const [selectedItem, setSelectedItem] = useState(null);
  const [busyAction, setBusyAction] = useState(null);
  const [confirmAction, setConfirmAction] = useState(null);
  const [feedback, setFeedback] = useState(null);
  const [copiedKey, setCopiedKey] = useState(null);

  useEffect(() => {
    const timer = setTimeout(() => setDebouncedSearch(searchInput.trim()), 250);
    return () => clearTimeout(timer);
  }, [searchInput]);

  const fetchHistory = async () => {
    setLoading(true);
    try {
      const params = { limit: 100, offset: 0 };
      if (statusFilter !== 'ALL') params.status = statusFilter;
      if (debouncedSearch) params.search = debouncedSearch;

      const res = await api.get('/api/v1/remediations', { params });
      setItems(Array.isArray(res.data?.items) ? res.data.items : []);
      setTotal(res.data?.total ?? 0);
      setStatusCounts(res.data?.status_counts || {});
    } catch (err) {
      setFeedback({
        type: 'error',
        text: err.response?.data?.detail || 'Failed to load remediation history.',
      });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchHistory();
  }, [statusFilter, debouncedSearch]);

  const handleCopy = (key, text) => {
    if (!text) return;
    navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1600);
  };

  const runRemediationAction = async (item, actionType) => {
    setBusyAction(`${actionType}:${item.id}`);
    setConfirmAction(null);
    setFeedback(null);
    try {
      const endpoint =
        actionType === 'approve'
          ? `/api/v1/remediations/${item.id}/approve`
          : `/api/v1/remediations/${item.id}/rollback`;
      const res = await api.post(endpoint);
      const updated = res.data;

      setItems((prev) => prev.map((row) => (row.id === updated.id ? { ...row, ...updated } : row)));
      if (selectedItem?.id === updated.id) {
        setSelectedItem((prev) => ({ ...prev, ...updated }));
      }
      setFeedback({
        type: updated.status === 'FAILED' || updated.status === 'VERIFICATION_FAILED' ? 'error' : 'success',
        text:
          actionType === 'approve'
            ? `Remediation for ${item.control_id} on ${item.resource_name || item.resource_id} finished with status ${updated.status}.`
            : `Rollback executed for ${item.control_id} on ${item.resource_name || item.resource_id}.`,
      });
      fetchHistory();
    } catch (err) {
      setFeedback({
        type: 'error',
        text: err.response?.data?.detail || `Failed to ${actionType} remediation.`,
      });
    } finally {
      setBusyAction(null);
    }
  };

  const overallTotal = Object.values(statusCounts).reduce((acc, n) => acc + n, 0);
  const verifiedCount = statusCounts.VERIFIED || 0;
  const proposedCount = statusCounts.PROPOSED || 0;
  const failedCount = (statusCounts.FAILED || 0) + (statusCounts.VERIFICATION_FAILED || 0);
  const rolledBackCount = statusCounts.ROLLED_BACK || 0;

  return (
    <div className="space-y-6">
      {/* Header Banner */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-slate-900 dark:text-white tracking-tight flex items-center gap-2">
            <Wrench className="w-5 h-5 text-indigo-600 dark:text-indigo-400" />
            <span>Remediation &amp; Rollback History</span>
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            Audit trail of approved fixes, closed-loop verifications, execution logs, and safe rollbacks across your environments.
          </p>
        </div>
        <button
          type="button"
          onClick={fetchHistory}
          disabled={loading}
          className="inline-flex items-center gap-2 px-3.5 py-2 rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs font-semibold text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors self-start sm:self-auto"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>Refresh</span>
        </button>
      </div>

      {/* Feedback Banner */}
      {feedback && (
        <div
          className={`p-3.5 rounded-xl border text-xs flex items-center justify-between gap-3 ${
            feedback.type === 'error'
              ? 'bg-rose-50 dark:bg-rose-950/50 border-rose-200 dark:border-rose-800 text-rose-800 dark:text-rose-200'
              : 'bg-emerald-50 dark:bg-emerald-950/50 border-emerald-200 dark:border-emerald-800 text-emerald-800 dark:text-emerald-200'
          }`}
        >
          <div className="flex items-center gap-2">
            {feedback.type === 'error' ? <AlertTriangle className="w-4 h-4 shrink-0" /> : <CheckCircle2 className="w-4 h-4 shrink-0" />}
            <span>{feedback.text}</span>
          </div>
          <button type="button" onClick={() => setFeedback(null)} className="opacity-70 hover:opacity-100">
            <X className="w-4 h-4" />
          </button>
        </div>
      )}

      {/* KPI Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
        {[
          { key: 'ALL', label: 'Total Records', count: overallTotal, accent: 'text-slate-900 dark:text-white' },
          { key: 'VERIFIED', label: 'Verified Fixes', count: verifiedCount, accent: 'text-emerald-600 dark:text-emerald-400' },
          { key: 'PROPOSED', label: 'Pending Approval', count: proposedCount, accent: 'text-amber-600 dark:text-amber-400' },
          { key: 'FAILED,VERIFICATION_FAILED', label: 'Failed / Unverified', count: failedCount, accent: 'text-rose-600 dark:text-rose-400' },
          { key: 'ROLLED_BACK', label: 'Rolled Back', count: rolledBackCount, accent: 'text-slate-600 dark:text-slate-300' },
        ].map((card) => {
          const active = statusFilter === card.key;
          return (
            <button
              key={card.key}
              type="button"
              onClick={() => setStatusFilter(card.key)}
              className={`p-4 rounded-2xl border text-left transition-all ${
                active
                  ? 'bg-indigo-50/70 dark:bg-indigo-950/40 border-indigo-300 dark:border-indigo-700 shadow-xs'
                  : 'bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700'
              }`}
            >
              <p className="text-[11px] font-medium text-slate-500 dark:text-slate-400">{card.label}</p>
              <p className={`text-2xl font-bold mt-1 ${card.accent}`}>{card.count}</p>
            </button>
          );
        })}
      </div>

      {/* Filters + Table Card */}
      <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 shadow-xs overflow-hidden">
        <div className="p-4 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3">
          <div className="relative flex-1 max-w-md">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={searchInput}
              onChange={(e) => setSearchInput(e.target.value)}
              placeholder="Filter by control ID, VM/host, environment, or actor..."
              className="w-full pl-9 pr-3 py-2 text-xs rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950/50 text-slate-900 dark:text-white placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-indigo-500"
            />
          </div>

          <div className="flex items-center gap-2">
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="text-xs font-medium px-3 py-2 rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-700 dark:text-slate-200 focus:outline-none focus:ring-2 focus:ring-indigo-500"
            >
              <option value="ALL">All Statuses</option>
              <option value="VERIFIED">Verified</option>
              <option value="PROPOSED">Proposed</option>
              <option value="FAILED,VERIFICATION_FAILED">Failed / Unverified</option>
              <option value="VERIFICATION_FAILED">Verification Failed</option>
              <option value="FAILED">Failed</option>
              <option value="ROLLED_BACK">Rolled Back</option>
            </select>
            <span className="text-xs text-slate-400 whitespace-nowrap">
              {total} {total === 1 ? 'record' : 'records'}
            </span>
          </div>
        </div>

        {loading ? (
          <div className="p-12 text-center text-xs text-slate-500 dark:text-slate-400 flex items-center justify-center gap-2">
            <Loader2 className="w-4 h-4 animate-spin text-indigo-500" />
            <span>Loading remediation audit history...</span>
          </div>
        ) : items.length === 0 ? (
          <div className="p-12 text-center">
            <History className="w-8 h-8 text-slate-300 dark:text-slate-700 mx-auto mb-2" />
            <p className="text-sm font-semibold text-slate-700 dark:text-slate-300">No remediation records found</p>
            <p className="text-xs text-slate-400 mt-1">
              Open a failing control from Findings to generate or apply a remediation plan.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 dark:bg-slate-950/60 border-b border-slate-200 dark:border-slate-800 text-[11px] uppercase tracking-wider text-slate-500 dark:text-slate-400">
                <tr>
                  <th className="py-3 px-4 font-semibold">Control &amp; Mode</th>
                  <th className="py-3 px-4 font-semibold">Target Resource</th>
                  <th className="py-3 px-4 font-semibold">Environment / Scan</th>
                  <th className="py-3 px-4 font-semibold">Status</th>
                  <th className="py-3 px-4 font-semibold">Applied By</th>
                  <th className="py-3 px-4 font-semibold">Updated</th>
                  <th className="py-3 px-4 font-semibold text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {items.map((item) => {
                  const meta = STATUS_META[item.status] || {
                    label: item.status,
                    badge: 'bg-slate-100 text-slate-700 border-slate-200',
                    icon: Info,
                  };
                  const StatusIcon = meta.icon;
                  const automated = isAutomatedPlan(item.plan);
                  const canApprove = automated && ['PROPOSED', 'FAILED', 'VERIFICATION_FAILED'].includes(item.status);
                  const canRollback = automated && item.status === 'VERIFIED';
                  const isBusy = busyAction === `approve:${item.id}` || busyAction === `rollback:${item.id}`;

                  return (
                    <tr
                      key={item.id}
                      className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40 transition-colors"
                    >
                      <td className="py-3.5 px-4 align-top">
                        <p className="font-mono font-semibold text-slate-900 dark:text-white">
                          {item.control_id}
                        </p>
                        <div className="flex items-center gap-1.5 mt-1">
                          <span className="uppercase text-[10px] font-semibold text-slate-400">
                            {item.provider}
                          </span>
                          <span className="text-slate-300 dark:text-slate-700">·</span>
                          <span className={`text-[10px] font-medium ${automated ? 'text-indigo-600 dark:text-indigo-400' : 'text-amber-600 dark:text-amber-400'}`}>
                            {automated ? 'Automated' : 'Guided'}
                          </span>
                        </div>
                      </td>

                      <td className="py-3.5 px-4 align-top">
                        <div className="flex items-center gap-1.5 font-medium text-slate-800 dark:text-slate-200">
                          <Server className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                          <span>{item.resource_name || item.resource_id}</span>
                        </div>
                        {item.resource_type && (
                          <p className="text-[11px] text-slate-400 mt-0.5 pl-5">{item.resource_type}</p>
                        )}
                      </td>

                      <td className="py-3.5 px-4 align-top">
                        <p className="font-medium text-slate-700 dark:text-slate-300">
                          {item.integration_name || 'Connected Environment'}
                        </p>
                        {item.scan_name && (
                          <p className="text-[11px] text-slate-400 mt-0.5">{item.scan_name}</p>
                        )}
                      </td>

                      <td className="py-3.5 px-4 align-top">
                        <span className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-semibold border ${meta.badge}`}>
                          <StatusIcon className={`w-3 h-3 ${item.status === 'APPLYING' ? 'animate-spin' : ''}`} />
                          <span>{meta.label}</span>
                        </span>
                      </td>

                      <td className="py-3.5 px-4 align-top text-slate-600 dark:text-slate-300">
                        {item.applied_by || <span className="text-slate-400 italic">Pending approval</span>}
                      </td>

                      <td className="py-3.5 px-4 align-top text-slate-500 dark:text-slate-400 whitespace-nowrap">
                        {formatDateTime(item.verified_at || item.applied_at || item.updated_at || item.created_at)}
                      </td>

                      <td className="py-3.5 px-4 align-top text-right">
                        <div className="inline-flex items-center justify-end gap-1.5">
                          <button
                            type="button"
                            onClick={() => setSelectedItem(item)}
                            className="px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 text-[11px] font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
                          >
                            Details
                          </button>

                          {canApprove && (
                            confirmAction === `approve:${item.id}` ? (
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() => runRemediationAction(item, 'approve')}
                                className="px-2.5 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white text-[11px] font-semibold inline-flex items-center gap-1"
                              >
                                {isBusy ? <Loader2 className="w-3 h-3 animate-spin" /> : <Check className="w-3 h-3" />}
                                <span>Confirm Apply</span>
                              </button>
                            ) : (
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() => setConfirmAction(`approve:${item.id}`)}
                                className="px-2.5 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-[11px] font-semibold inline-flex items-center gap-1"
                              >
                                <Play className="w-3 h-3" />
                                <span>Approve</span>
                              </button>
                            )
                          )}

                          {canRollback && (
                            confirmAction === `rollback:${item.id}` ? (
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() => runRemediationAction(item, 'rollback')}
                                className="px-2.5 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-700 text-white text-[11px] font-semibold inline-flex items-center gap-1"
                              >
                                {isBusy ? <Loader2 className="w-3 h-3 animate-spin" /> : <RotateCcw className="w-3 h-3" />}
                                <span>Confirm Revert</span>
                              </button>
                            ) : (
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() => setConfirmAction(`rollback:${item.id}`)}
                                className="px-2.5 py-1.5 rounded-lg border border-rose-200 dark:border-rose-800 text-rose-700 dark:text-rose-300 hover:bg-rose-50 dark:hover:bg-rose-950/50 text-[11px] font-semibold inline-flex items-center gap-1"
                              >
                                <RotateCcw className="w-3 h-3" />
                                <span>Rollback</span>
                              </button>
                            )
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Remediation Plan & Execution Log Detail Drawer */}
      {selectedItem && (
        <div className="fixed inset-0 z-50 flex justify-end bg-black/40 backdrop-blur-xs">
          <div className="w-full max-w-xl bg-white dark:bg-slate-900 h-full shadow-2xl border-l border-slate-200 dark:border-slate-800 flex flex-col">
            <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
              <div className="min-w-0">
                <p className="font-mono text-sm font-bold text-slate-900 dark:text-white truncate">
                  {selectedItem.control_id}
                </p>
                <p className="text-xs text-slate-500 dark:text-slate-400 truncate mt-0.5">
                  {selectedItem.resource_name || selectedItem.resource_id} · {selectedItem.integration_name || 'Environment'}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setSelectedItem(null)}
                className="p-1.5 rounded-lg text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="flex-1 overflow-y-auto p-5 space-y-5 text-xs">
              {/* Root Cause & Impact */}
              {selectedItem.plan?.root_cause && (
                <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800 space-y-1.5">
                  <p className="text-[11px] font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400 flex items-center gap-1.5">
                    <ShieldAlert className="w-3.5 h-3.5 text-amber-500" />
                    Root Cause
                  </p>
                  <p className="text-slate-700 dark:text-slate-300 leading-relaxed">
                    {selectedItem.plan.root_cause}
                  </p>
                </div>
              )}

              {selectedItem.plan?.operational_impact && (
                <div className="grid grid-cols-3 gap-2">
                  <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800">
                    <p className="text-[10px] uppercase text-slate-400 font-semibold">Risk</p>
                    <p className="font-semibold text-slate-800 dark:text-slate-200 capitalize mt-0.5">
                      {selectedItem.plan.risk_level || 'medium'}
                    </p>
                  </div>
                  <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800">
                    <p className="text-[10px] uppercase text-slate-400 font-semibold">Downtime</p>
                    <p className="font-semibold text-slate-800 dark:text-slate-200 mt-0.5">
                      {String(selectedItem.plan.operational_impact.downtime ?? false)}
                    </p>
                  </div>
                  <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800">
                    <p className="text-[10px] uppercase text-slate-400 font-semibold">Reboot</p>
                    <p className="font-semibold text-slate-800 dark:text-slate-200 mt-0.5">
                      {String(selectedItem.plan.operational_impact.reboot_required ?? false)}
                    </p>
                  </div>
                </div>
              )}

              {/* Execution Log */}
              {selectedItem.execution_log && (
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between">
                    <p className="text-[11px] font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400 flex items-center gap-1.5">
                      <Terminal className="w-3.5 h-3.5 text-emerald-500" />
                      Execution Log
                    </p>
                    <button
                      type="button"
                      onClick={() => handleCopy('exec_log', selectedItem.execution_log)}
                      className="inline-flex items-center gap-1 text-[11px] text-slate-500 hover:text-indigo-600"
                    >
                      {copiedKey === 'exec_log' ? <Check className="w-3 h-3 text-emerald-500" /> : <Copy className="w-3 h-3" />}
                      <span>{copiedKey === 'exec_log' ? 'Copied' : 'Copy'}</span>
                    </button>
                  </div>
                  <pre className="p-3 rounded-xl bg-slate-900 text-slate-100 font-mono text-[11px] overflow-x-auto whitespace-pre-wrap leading-relaxed">
                    {selectedItem.execution_log}
                  </pre>
                </div>
              )}

              {/* PowerCLI & Rollback Scripts */}
              {selectedItem.plan?.powercli_script && (
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between">
                    <p className="text-[11px] font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400 flex items-center gap-1.5">
                      <ShieldCheck className="w-3.5 h-3.5 text-indigo-500" />
                      Remediation Script / Guidance
                    </p>
                    <button
                      type="button"
                      onClick={() => handleCopy('powercli', selectedItem.plan.powercli_script)}
                      className="inline-flex items-center gap-1 text-[11px] text-slate-500 hover:text-indigo-600"
                    >
                      {copiedKey === 'powercli' ? <Check className="w-3 h-3 text-emerald-500" /> : <Copy className="w-3 h-3" />}
                      <span>{copiedKey === 'powercli' ? 'Copied' : 'Copy'}</span>
                    </button>
                  </div>
                  <pre className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 font-mono text-[11px] text-slate-800 dark:text-slate-200 overflow-x-auto whitespace-pre-wrap">
                    {selectedItem.plan.powercli_script}
                  </pre>
                </div>
              )}

              {selectedItem.plan?.rollback_script && (
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between">
                    <p className="text-[11px] font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400 flex items-center gap-1.5">
                      <RotateCcw className="w-3.5 h-3.5 text-rose-500" />
                      Rollback Procedure
                    </p>
                    <button
                      type="button"
                      onClick={() => handleCopy('rollback', selectedItem.plan.rollback_script)}
                      className="inline-flex items-center gap-1 text-[11px] text-slate-500 hover:text-indigo-600"
                    >
                      {copiedKey === 'rollback' ? <Check className="w-3 h-3 text-emerald-500" /> : <Copy className="w-3 h-3" />}
                      <span>{copiedKey === 'rollback' ? 'Copied' : 'Copy'}</span>
                    </button>
                  </div>
                  <pre className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 font-mono text-[11px] text-slate-800 dark:text-slate-200 overflow-x-auto whitespace-pre-wrap">
                    {selectedItem.plan.rollback_script}
                  </pre>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
