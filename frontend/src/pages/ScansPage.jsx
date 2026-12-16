import React, { useState, useEffect, useRef } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import {
  ShieldCheck,
  ShieldAlert,
  Play,
  RefreshCw,
  Search,
  CheckCircle2,
  XCircle,
  Clock,
  AlertTriangle,
  ArrowRight,
  ExternalLink,
  Loader2,
  Calendar,
  Layers,
  ChevronRight,
  Filter,
  Check,
  X,
  Server,
  Zap,
  Download,
  Printer,
  Table,
  Code
} from 'lucide-react';
import api from '../api/client';
import { ProviderLogo } from './ProvidersPage';

export const ScansPage = () => {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();

  // Data state
  const [scans, setScans] = useState([]);
  const [integrations, setIntegrations] = useState([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);

  // Filter state
  const [searchTerm, setSearchTerm] = useState('');
  const [statusFilter, setStatusFilter] = useState('ALL');

  // Trigger modal state
  const [triggerModalOpen, setTriggerModalOpen] = useState(false);
  const [selectedIntegrationId, setSelectedIntegrationId] = useState(null);
  const [selectedFramework, setSelectedFramework] = useState('VMware-8.0');
  const [customScanName, setCustomScanName] = useState('');
  const [triggering, setTriggering] = useState(false);
  const [triggerError, setTriggerError] = useState('');
  const [notification, setNotification] = useState(null);

  // Compare scans modal state
  const [compareModalOpen, setCompareModalOpen] = useState(false);
  const [compareTargetId, setCompareTargetId] = useState(null);
  const [compareBaselineId, setCompareBaselineId] = useState(null);

  const handleOpenCompareModal = () => {
    const completed = scans.filter((s) => s.status === 'COMPLETED');
    if (completed.length >= 1) {
      setCompareTargetId(completed[0].id);
      if (completed.length >= 2) {
        setCompareBaselineId(completed[1].id);
      } else {
        setCompareBaselineId(completed[0].id);
      }
    }
    setCompareModalOpen(true);
  };

  // Polling ref for background scan completion
  const pollTimerRef = useRef(null);

  // Export report state
  const [exportDropdownScanId, setExportDropdownScanId] = useState(null);
  const [exportingScanId, setExportingScanId] = useState(null);

  const handleExportScan = async (scan, format) => {
    setExportingScanId(scan.id);
    try {
      const endpoint = `/api/v1/compliance/scans/${scan.id}/export/${format}`;
      const res = await api.get(endpoint, {
        responseType: 'blob',
      });
      const mimeType =
        format === 'html'
          ? 'text/html;charset=utf-8'
          : format === 'json'
          ? 'application/json'
          : 'text/csv;charset=utf-8';

      const blob = new Blob([res.data], { type: mimeType });
      const objectUrl = window.URL.createObjectURL(blob);

      if (format === 'html') {
        window.open(objectUrl, '_blank');
      } else {
        const a = document.createElement('a');
        a.href = objectUrl;
        const targetName = (scan.integration_name || 'scan')
          .replace(/[^a-zA-Z0-9_-]/g, '_')
          .toLowerCase();
        a.download = `compliance_audit_${targetName}_scan${scan.id}.${format}`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => window.URL.revokeObjectURL(objectUrl), 1000);
      }
    } catch (err) {
      console.error('Failed to export report from scans page:', err);
      alert('Failed to export compliance report.');
    } finally {
      setExportingScanId(null);
      setExportDropdownScanId(null);
    }
  };

  const fetchScans = async (isManualRefresh = false) => {
    if (isManualRefresh) setRefreshing(true);
    try {
      const res = await api.get('/api/v1/compliance/scans/history?limit=50');
      const scanData = Array.isArray(res.data) ? res.data : [];
      setScans(scanData);

      // Check if any scan is in progress
      const hasActiveScan = scanData.some(
        (s) => s.status === 'RUNNING' || s.status === 'QUEUED'
      );

      if (hasActiveScan && !pollTimerRef.current) {
        pollTimerRef.current = setInterval(() => {
          fetchScans(false);
        }, 3000);
      } else if (!hasActiveScan && pollTimerRef.current) {
        clearInterval(pollTimerRef.current);
        pollTimerRef.current = null;
      }
    } catch (err) {
      console.error('Failed to fetch scans history:', err);
    } finally {
      setLoading(false);
      if (isManualRefresh) setRefreshing(false);
    }
  };

  const fetchIntegrations = async () => {
    try {
      const res = await api.get('/api/v1/integrations');
      const items = Array.isArray(res.data) ? res.data : res.data?.items || [];
      setIntegrations(items);
      if (items.length > 0 && !selectedIntegrationId) {
        // Auto-select first active or VMware integration
        const vmware = items.find((i) => (i.provider_name || '').toLowerCase().includes('vmware') || (i.provider_name || '').toLowerCase().includes('vsphere'));
        setSelectedIntegrationId(vmware ? vmware.integration_id : items[0].integration_id);
      }
    } catch (err) {
      console.error('Failed to fetch integrations:', err);
    }
  };

  useEffect(() => {
    fetchScans();
    fetchIntegrations();

    // Check if open_trigger param is passed
    if (searchParams.get('trigger') === 'true') {
      const integId = searchParams.get('integration_id');
      if (integId) setSelectedIntegrationId(parseInt(integId, 10));
      setTriggerModalOpen(true);
    }

    return () => {
      if (pollTimerRef.current) {
        clearInterval(pollTimerRef.current);
      }
    };
  }, []);

  const showToast = (type, title, message) => {
    setNotification({ type, title, message });
    setTimeout(() => setNotification(null), 6000);
  };

  const handleTriggerScan = async (e) => {
    e?.preventDefault();
    if (!selectedIntegrationId) {
      setTriggerError('Please select a target cloud provider integration.');
      return;
    }

    setTriggering(true);
    setTriggerError('');

    const targetInteg = integrations.find((i) => i.integration_id === selectedIntegrationId);
    const provLow = (targetInteg?.provider_name || '').toLowerCase();
    const isVmwareTarget = provLow.includes('vmware') || provLow.includes('vsphere');
    const frameworkIdsPayload = isVmwareTarget
      ? (selectedFramework ? [selectedFramework] : ['VMware-8.0'])
      : null;

    try {
      const res = await api.post('/api/v1/compliance/scans/trigger', {
        integration_id: selectedIntegrationId,
        scan_name: customScanName.trim() || null,
        framework_ids: frameworkIdsPayload,
      });

      showToast(
        'success',
        'Compliance Scan Dispatched',
        `Live security audit "${res.data?.scan_name || targetInteg?.name || 'Scan Run'}" queued.`
      );

      setCustomScanName('');
      setTriggerModalOpen(false);
      // Immediately refresh and trigger active polling
      fetchScans(true);
      if (!pollTimerRef.current) {
        pollTimerRef.current = setInterval(() => {
          fetchScans(false);
        }, 3000);
      }
    } catch (err) {
      console.error('Failed to trigger compliance scan:', err);
      const msg = err.response?.data?.detail || err.message || 'Failed to start compliance scan.';
      setTriggerError(msg);
    } finally {
      setTriggering(false);
    }
  };

  // Metrics computation
  const totalScans = scans.length;
  const completedScans = scans.filter((s) => s.status === 'COMPLETED');
  const runningScans = scans.filter((s) => s.status === 'RUNNING' || s.status === 'QUEUED');
  const avgScore = completedScans.length > 0
    ? Math.round(
        completedScans.reduce((acc, s) => acc + (s.overall_compliance_score || 0), 0) /
          completedScans.length
      )
    : 0;

  // Filtered scans list
  const filteredScans = scans.filter((s) => {
    const matchesSearch =
      !searchTerm ||
      (s.scan_name && s.scan_name.toLowerCase().includes(searchTerm.toLowerCase())) ||
      (s.integration_name && s.integration_name.toLowerCase().includes(searchTerm.toLowerCase())) ||
      (s.provider_name && s.provider_name.toLowerCase().includes(searchTerm.toLowerCase()));

    const matchesStatus =
      statusFilter === 'ALL' || (s.status && s.status.toUpperCase() === statusFilter);

    return matchesSearch && matchesStatus;
  });

  const getStatusBadge = (status) => {
    const s = (status || '').toUpperCase();
    if (s === 'COMPLETED') {
      return (
        <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-semibold bg-emerald-50 text-emerald-700 dark:bg-emerald-950/60 dark:text-emerald-400 border border-emerald-200 dark:border-emerald-800/80">
          <CheckCircle2 className="w-3.5 h-3.5" />
          Completed
        </span>
      );
    }
    if (s === 'RUNNING') {
      return (
        <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-semibold bg-sky-50 text-sky-700 dark:bg-sky-950/60 dark:text-sky-400 border border-sky-200 dark:border-sky-800/80 animate-pulse">
          <Loader2 className="w-3.5 h-3.5 animate-spin" />
          Running Audit...
        </span>
      );
    }
    if (s === 'QUEUED') {
      return (
        <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-semibold bg-amber-50 text-amber-700 dark:bg-amber-950/60 dark:text-amber-400 border border-amber-200 dark:border-amber-800/80">
          <Clock className="w-3.5 h-3.5" />
          Queued
        </span>
      );
    }
    return (
      <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-semibold bg-rose-50 text-rose-700 dark:bg-rose-950/60 dark:text-rose-400 border border-rose-200 dark:border-rose-800/80">
        <XCircle className="w-3.5 h-3.5" />
        Failed
      </span>
    );
  };

  const getScoreColor = (score) => {
    if (score >= 80) return 'text-emerald-600 dark:text-emerald-400 bg-emerald-500';
    if (score >= 50) return 'text-amber-600 dark:text-amber-400 bg-amber-500';
    return 'text-rose-600 dark:text-rose-400 bg-rose-500';
  };

  const formatDateTime = (isoStr) => {
    if (!isoStr) return '—';
    try {
      const d = new Date(isoStr);
      return d.toLocaleDateString(undefined, {
        month: 'short',
        day: 'numeric',
        year: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
      });
    } catch {
      return isoStr;
    }
  };

  const formatDuration = (startIso, endIso) => {
    if (!startIso || !endIso) return '—';
    try {
      const s = new Date(startIso).getTime();
      const e = new Date(endIso).getTime();
      const diffSec = Math.max(0, Math.round((e - s) / 1000));
      if (diffSec < 60) return `${diffSec}s`;
      const m = Math.floor(diffSec / 60);
      const remSec = diffSec % 60;
      return `${m}m ${remSec}s`;
    } catch {
      return '—';
    }
  };

  const selectedIntegration = integrations.find((i) => i.integration_id === selectedIntegrationId);

  return (
    <div className="space-y-6">
      {/* Toast Notification */}
      {notification && (
        <div
          className={`fixed top-5 right-5 z-50 flex items-start gap-3 p-4 rounded-xl shadow-xl border backdrop-blur-md transition-all ${
            notification.type === 'success'
              ? 'bg-emerald-50/95 dark:bg-emerald-950/90 text-emerald-900 dark:text-emerald-100 border-emerald-300 dark:border-emerald-800'
              : 'bg-rose-50/95 dark:bg-rose-950/90 text-rose-900 dark:text-rose-100 border-rose-300 dark:border-rose-800'
          }`}
        >
          {notification.type === 'success' ? (
            <CheckCircle2 className="w-5 h-5 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" />
          ) : (
            <AlertTriangle className="w-5 h-5 text-rose-600 dark:text-rose-400 shrink-0 mt-0.5" />
          )}
          <div className="text-sm">
            <p className="font-bold">{notification.title}</p>
            <p className="text-xs opacity-90">{notification.message}</p>
          </div>
          <button
            onClick={() => setNotification(null)}
            className="text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 ml-2"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      )}

      {/* Page Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white flex items-center gap-2.5">
            <ShieldCheck className="w-7 h-7 text-indigo-600 dark:text-indigo-400" />
            Security Compliance Scans
          </h1>
          <p className="text-sm text-slate-500 dark:text-slate-400 mt-1">
            Execute and monitor CIS, VMware SCG, and cloud baseline security audits.
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          <button
            onClick={() => fetchScans(true)}
            disabled={refreshing}
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-700/60 font-semibold text-xs shadow-sm transition-colors cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin text-indigo-600' : ''}`} />
            <span>Refresh</span>
          </button>

          <button
            type="button"
            onClick={handleOpenCompareModal}
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-xl border border-amber-200 dark:border-amber-800 bg-amber-50 dark:bg-amber-950/40 text-amber-700 dark:text-amber-300 hover:bg-amber-100 dark:hover:bg-amber-900/60 font-semibold text-xs shadow-sm transition-colors cursor-pointer"
            title="Compare Posture & Drift between any two historical scans"
          >
            <Zap className="w-3.5 h-3.5 text-amber-500" />
            <span>Compare Any Scans</span>
          </button>

          <button
            onClick={() => {
              setTriggerError('');
              setTriggerModalOpen(true);
            }}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 text-white font-semibold text-xs shadow-sm shadow-indigo-500/20 transition-all cursor-pointer"
          >
            <Play className="w-3.5 h-3.5 fill-current" />
            <span>Trigger Compliance Scan</span>
          </button>
        </div>
      </div>

      {/* Top Metric Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-sm">
          <p className="text-xs font-semibold text-slate-500 dark:text-slate-400 uppercase tracking-wider">
            Total Scans Run
          </p>
          <div className="mt-2 flex items-baseline justify-between">
            <span className="text-2xl font-bold text-slate-900 dark:text-white">{totalScans}</span>
            <Layers className="w-5 h-5 text-slate-400" />
          </div>
        </div>

        <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-sm">
          <p className="text-xs font-semibold text-slate-500 dark:text-slate-400 uppercase tracking-wider">
            Completed Scans
          </p>
          <div className="mt-2 flex items-baseline justify-between">
            <span className="text-2xl font-bold text-emerald-600 dark:text-emerald-400">
              {completedScans.length}
            </span>
            <CheckCircle2 className="w-5 h-5 text-emerald-500" />
          </div>
        </div>

        <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-sm">
          <p className="text-xs font-semibold text-slate-500 dark:text-slate-400 uppercase tracking-wider">
            Running / Queued
          </p>
          <div className="mt-2 flex items-baseline justify-between">
            <span className="text-2xl font-bold text-sky-600 dark:text-sky-400">
              {runningScans.length}
            </span>
            <Clock className="w-5 h-5 text-sky-500" />
          </div>
        </div>

        <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-sm">
          <p className="text-xs font-semibold text-slate-500 dark:text-slate-400 uppercase tracking-wider">
            Avg Compliance Score
          </p>
          <div className="mt-2 flex items-baseline justify-between">
            <span className="text-2xl font-bold text-indigo-600 dark:text-indigo-400">
              {avgScore}%
            </span>
            <Zap className="w-5 h-5 text-indigo-500" />
          </div>
        </div>
      </div>

      {/* Filter and Search Bar */}
      <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3 p-3 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-sm">
        <div className="relative flex-1">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-400" />
          <input
            type="text"
            placeholder="Search scans by integration, provider, or ID..."
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            className="w-full pl-9 pr-4 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800/60 text-slate-900 dark:text-white placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-indigo-500/20 focus:border-indigo-500 transition-all"
          />
        </div>

        {/* Status Filter Buttons */}
        <div className="flex items-center gap-1.5 overflow-x-auto">
          {['ALL', 'COMPLETED', 'RUNNING', 'QUEUED', 'FAILED'].map((st) => (
            <button
              key={st}
              onClick={() => setStatusFilter(st)}
              className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors cursor-pointer shrink-0 ${
                statusFilter === st
                  ? 'bg-indigo-50 text-indigo-700 dark:bg-indigo-950/60 dark:text-indigo-300 border border-indigo-200 dark:border-indigo-800'
                  : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/60'
              }`}
            >
              {st}
            </button>
          ))}
        </div>
      </div>

      {/* Scans Table */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-sm overflow-hidden">
        {loading ? (
          <div className="p-12 text-center">
            <Loader2 className="w-8 h-8 animate-spin text-indigo-600 dark:text-indigo-400 mx-auto" />
            <p className="text-sm text-slate-500 dark:text-slate-400 mt-2">Loading compliance scans...</p>
          </div>
        ) : filteredScans.length === 0 ? (
          <div className="p-12 text-center">
            <div className="w-14 h-14 rounded-2xl bg-indigo-50 dark:bg-indigo-950/60 text-indigo-600 dark:text-indigo-400 flex items-center justify-center mx-auto mb-4 border border-indigo-100 dark:border-indigo-900/50">
              <ShieldCheck className="w-7 h-7" />
            </div>
            <h3 className="text-base font-bold text-slate-900 dark:text-white">
              {scans.length === 0 ? 'No Compliance Scans Yet' : 'No Scans Matching Filters'}
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400 max-w-md mx-auto mt-1 mb-5">
              {scans.length === 0
                ? 'Run your first live audit against VMware vSphere / VCF SCG 8.0 or OpenStack to discover security gaps.'
                : 'Try adjusting your search criteria or status filter to see scan records.'}
            </p>
            {scans.length === 0 && (
              <button
                onClick={() => setTriggerModalOpen(true)}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 text-white font-semibold text-xs shadow-sm transition-all cursor-pointer"
              >
                <Play className="w-3.5 h-3.5 fill-current" />
                <span>Trigger First Compliance Scan</span>
              </button>
            )}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="bg-slate-50 dark:bg-slate-800/50 border-b border-slate-200 dark:border-slate-800 text-xs uppercase tracking-wider text-slate-500 dark:text-slate-400 font-semibold">
                <tr>
                  <th className="px-6 py-3.5">Scan Run</th>
                  <th className="px-6 py-3.5">Target Provider</th>
                  <th className="px-6 py-3.5">Security Standard</th>
                  <th className="px-6 py-3.5">Compliance Score</th>
                  <th className="px-6 py-3.5">Checks Evaluated</th>
                  <th className="px-6 py-3.5">Status</th>
                  <th className="px-6 py-3.5">Duration</th>
                  <th className="px-6 py-3.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {filteredScans.map((scan) => {
                  const score = scan.overall_compliance_score || 0;
                  const scanProv = (scan.provider_name || '').toLowerCase();
                  const defaultFwLabel =
                    scanProv === 'openstack'
                      ? 'All 19 Frameworks'
                      : scanProv === 'aws'
                      ? 'All AWS Frameworks'
                      : 'VMware-8.0 (SCG)';
                  const targetFw = scan.target_frameworks
                    ? Array.isArray(scan.target_frameworks)
                      ? scan.target_frameworks.join(', ')
                      : String(scan.target_frameworks)
                    : defaultFwLabel;

                  return (
                    <tr
                      key={scan.id}
                      className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40 transition-colors"
                    >
                      {/* Scan Name & Time */}
                      <td className="px-6 py-4">
                        <div className="font-semibold text-slate-900 dark:text-white flex items-center gap-1.5">
                          <span>{scan.scan_name || scan.integration_name || 'Compliance Run'}</span>
                        </div>
                        <div className="text-[11px] text-slate-400 dark:text-slate-500 mt-0.5">
                          {formatDateTime(scan.created_at)}
                        </div>
                      </td>

                      {/* Target Provider */}
                      <td className="px-6 py-4">
                        <div className="flex items-center gap-2.5">
                          <div className="w-8 h-8 rounded-lg bg-slate-100 dark:bg-slate-800 flex items-center justify-center shrink-0 border border-slate-200 dark:border-slate-700">
                            <ProviderLogo name={scan.provider_name} className="w-5 h-5" />
                          </div>
                          <div className="min-w-0">
                            <p className="font-semibold text-slate-900 dark:text-white truncate">
                              {scan.integration_name || scan.provider_name}
                            </p>
                            <p className="text-[11px] uppercase font-bold text-slate-400 dark:text-slate-500 tracking-wider">
                              {scan.provider_name}
                            </p>
                          </div>
                        </div>
                      </td>

                      {/* Security Standard */}
                      <td className="px-6 py-4">
                        <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300 font-mono text-xs font-semibold border border-slate-200 dark:border-slate-700">
                          {targetFw}
                        </span>
                      </td>

                      {/* Compliance Score */}
                      <td className="px-6 py-4">
                        {scan.status === 'COMPLETED' ? (
                          <div className="flex items-center gap-3">
                            <div className="w-16 h-2 rounded-full bg-slate-200 dark:bg-slate-700 overflow-hidden">
                              <div
                                className={`h-full rounded-full ${
                                  score >= 80 ? 'bg-emerald-500' : score >= 50 ? 'bg-amber-500' : 'bg-rose-500'
                                }`}
                                style={{ width: `${Math.min(100, Math.max(0, score))}%` }}
                              />
                            </div>
                            <span className="font-bold text-xs text-slate-900 dark:text-white">
                              {score}%
                            </span>
                          </div>
                        ) : (
                          <span className="text-xs text-slate-400 italic">Pending</span>
                        )}
                      </td>

                      {/* Checks Evaluated */}
                      <td className="px-6 py-4">
                        {scan.status === 'COMPLETED' ? (
                          <div className="flex items-center gap-2 text-xs">
                            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 dark:bg-emerald-950/50 dark:text-emerald-300 font-semibold border border-emerald-200 dark:border-emerald-800/60">
                              {scan.passed_checks ?? 0} Pass
                            </span>
                            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-rose-50 text-rose-700 dark:bg-rose-950/50 dark:text-rose-300 font-semibold border border-rose-200 dark:border-rose-800/60">
                              {scan.failed_checks ?? 0} Fail
                            </span>
                          </div>
                        ) : (
                          <span className="text-xs text-slate-400">In Progress</span>
                        )}
                      </td>

                      {/* Status */}
                      <td className="px-6 py-4">{getStatusBadge(scan.status)}</td>

                      {/* Duration */}
                      <td className="px-6 py-4 text-xs text-slate-500 dark:text-slate-400">
                        {formatDuration(scan.created_at, scan.completed_at)}
                      </td>

                      {/* Actions */}
                      <td className="px-6 py-4 text-right">
                        <div className="flex items-center justify-end gap-2">
                          {scan.status === 'COMPLETED' && (
                            <div className="relative">
                              <button
                                type="button"
                                onClick={() =>
                                  setExportDropdownScanId(
                                    exportDropdownScanId === scan.id ? null : scan.id
                                  )
                                }
                                disabled={exportingScanId === scan.id}
                                className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-700 dark:text-slate-200 hover:text-indigo-600 dark:hover:text-indigo-400 hover:border-indigo-300 dark:hover:border-indigo-700 text-xs font-semibold shadow-sm transition-colors cursor-pointer disabled:opacity-50"
                                title="Download Report"
                              >
                                {exportingScanId === scan.id ? (
                                  <Loader2 className="w-3.5 h-3.5 animate-spin text-indigo-500" />
                                ) : (
                                  <Download className="w-3.5 h-3.5 text-indigo-500" />
                                )}
                                <span className="hidden sm:inline">Export</span>
                              </button>

                              {exportDropdownScanId === scan.id && (
                                <>
                                  <div
                                    className="fixed inset-0 z-20"
                                    onClick={() => setExportDropdownScanId(null)}
                                  />
                                  <div className="absolute right-0 mt-2 w-64 bg-white dark:bg-slate-800 rounded-xl shadow-xl border border-slate-200 dark:border-slate-700 p-1.5 z-30 space-y-1 text-left">
                                    <button
                                      type="button"
                                      onClick={() => handleExportScan(scan, 'html')}
                                      className="w-full flex items-center gap-2.5 px-3 py-2 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-700/60 text-xs font-semibold text-slate-700 dark:text-slate-200 hover:text-indigo-600 dark:hover:text-indigo-400 cursor-pointer"
                                    >
                                      <Printer className="w-3.5 h-3.5 text-indigo-500" />
                                      <span>Print / PDF Executive Report</span>
                                    </button>
                                    <button
                                      type="button"
                                      onClick={() => handleExportScan(scan, 'csv')}
                                      className="w-full flex items-center gap-2.5 px-3 py-2 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-700/60 text-xs font-semibold text-slate-700 dark:text-slate-200 hover:text-emerald-600 dark:hover:text-emerald-400 cursor-pointer"
                                    >
                                      <Table className="w-3.5 h-3.5 text-emerald-500" />
                                      <span>CSV Spreadsheet (Excel)</span>
                                    </button>
                                    <button
                                      type="button"
                                      onClick={() => handleExportScan(scan, 'json')}
                                      className="w-full flex items-center gap-2.5 px-3 py-2 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-700/60 text-xs font-semibold text-slate-700 dark:text-slate-200 hover:text-amber-600 dark:hover:text-amber-400 cursor-pointer"
                                    >
                                      <Code className="w-3.5 h-3.5 text-amber-500" />
                                      <span>JSON Machine Dump</span>
                                    </button>
                                  </div>
                                </>
                              )}
                            </div>
                          )}

                          {scan.status === 'COMPLETED' && (
                            <button
                              type="button"
                              onClick={() =>
                                navigate(`/findings?scan_id=${scan.id}&view=drift`)
                              }
                              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-amber-200 dark:border-amber-800/70 bg-amber-50 dark:bg-amber-950/40 text-amber-700 dark:text-amber-300 hover:bg-amber-100 dark:hover:bg-amber-900/60 text-xs font-semibold shadow-xs transition-colors cursor-pointer"
                              title="View Configuration Drift & Baseline Comparison"
                            >
                              <Zap className="w-3.5 h-3.5 text-amber-500" />
                              <span className="hidden sm:inline">Drift</span>
                            </button>
                          )}

                          <button
                            type="button"
                            onClick={() =>
                              navigate(`/findings?scan_id=${scan.id}&integration_id=${scan.integration_id}`)
                            }
                            className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-700 dark:text-slate-200 hover:text-indigo-600 dark:hover:text-indigo-400 hover:border-indigo-300 dark:hover:border-indigo-700 text-xs font-semibold shadow-sm transition-colors cursor-pointer"
                          >
                            <span>Findings</span>
                            <ArrowRight className="w-3.5 h-3.5" />
                          </button>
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

      {/* ============================================================== */}
      {/* TRIGGER SCAN MODAL                                             */}
      {/* ============================================================== */}
      {triggerModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/60 backdrop-blur-sm">
          <div className="relative w-full max-w-xl rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-2xl overflow-hidden flex flex-col max-h-[90vh]">
            {/* Modal Header */}
            <div className="p-6 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <div className="flex items-center gap-3">
                <div className="w-10 h-10 rounded-xl bg-indigo-50 dark:bg-indigo-950/60 text-indigo-600 dark:text-indigo-400 flex items-center justify-center border border-indigo-100 dark:border-indigo-900/50">
                  <Play className="w-5 h-5 fill-current" />
                </div>
                <div>
                  <h3 className="text-lg font-bold text-slate-900 dark:text-white">
                    Trigger Security Compliance Scan
                  </h3>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Run automated rule auditing against your connected infrastructure.
                  </p>
                </div>
              </div>
              <button
                onClick={() => setTriggerModalOpen(false)}
                disabled={triggering}
                className="text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 p-1.5 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            {/* Modal Body */}
            <form onSubmit={handleTriggerScan} className="p-6 space-y-5 overflow-y-auto flex-1">
              {triggerError && (
                <div className="p-3.5 rounded-xl border border-rose-200 dark:border-rose-900/60 bg-rose-50 dark:bg-rose-950/40 text-rose-800 dark:text-rose-200 text-xs flex items-center gap-2.5">
                  <AlertTriangle className="w-4 h-4 text-rose-600 shrink-0" />
                  <span>{triggerError}</span>
                </div>
              )}

              {/* Step 1: Select Provider */}
              <div>
                <label className="block text-xs font-bold uppercase tracking-wider text-slate-700 dark:text-slate-300 mb-2">
                  1. Target Cloud Provider
                </label>
                {integrations.length === 0 ? (
                  <div className="p-4 rounded-xl border border-dashed border-slate-300 dark:border-slate-700 text-center">
                    <p className="text-xs text-slate-500 dark:text-slate-400">
                      No cloud providers registered yet.
                    </p>
                    <button
                      type="button"
                      onClick={() => {
                        setTriggerModalOpen(false);
                        navigate('/configurations/providers');
                      }}
                      className="mt-2 text-xs font-semibold text-indigo-600 dark:text-indigo-400 hover:underline"
                    >
                      Register a provider now →
                    </button>
                  </div>
                ) : (
                  <div className="space-y-2">
                    {integrations.map((item) => {
                      const isSelected = selectedIntegrationId === item.integration_id;
                      const isConnected = item.connection_status === 'success';

                      return (
                        <div
                          key={item.integration_id}
                          onClick={() => setSelectedIntegrationId(item.integration_id)}
                          className={`p-3.5 rounded-xl border transition-all cursor-pointer flex items-center justify-between ${
                            isSelected
                              ? 'border-indigo-600 bg-indigo-50/50 dark:bg-indigo-950/30 ring-2 ring-indigo-500/20 shadow-sm'
                              : 'border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-800/40 hover:border-slate-300 dark:hover:border-slate-700'
                          }`}
                        >
                          <div className="flex items-center gap-3">
                            <div className="w-9 h-9 rounded-lg bg-white dark:bg-slate-800 flex items-center justify-center border border-slate-200 dark:border-slate-700 shadow-sm">
                              <ProviderLogo name={item.provider_name} className="w-5 h-5" />
                            </div>
                            <div>
                              <p className="font-semibold text-xs text-slate-900 dark:text-white">
                                {item.name}
                              </p>
                              <p className="text-[11px] text-slate-500 dark:text-slate-400">
                                {item.auth_data?.url || item.auth_data?.auth_url || 'Target Endpoint'}
                              </p>
                            </div>
                          </div>

                          <div className="flex items-center gap-2">
                            <span
                              className={`text-[10px] font-bold px-2 py-0.5 rounded-full ${
                                isConnected
                                  ? 'bg-emerald-50 text-emerald-700 dark:bg-emerald-950/60 dark:text-emerald-400'
                                  : 'bg-amber-50 text-amber-700 dark:bg-amber-950/60 dark:text-amber-400'
                              }`}
                            >
                              {isConnected ? 'Connected' : 'Offline'}
                            </span>
                            <div
                              className={`w-4 h-4 rounded-full border flex items-center justify-center ${
                                isSelected
                                  ? 'border-indigo-600 bg-indigo-600 text-white'
                                  : 'border-slate-300 dark:border-slate-600'
                              }`}
                            >
                              {isSelected && <Check className="w-2.5 h-2.5" />}
                            </div>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>

              {/* Optional Scan Run Name */}
              <div>
                <label className="block text-xs font-bold uppercase tracking-wider text-slate-700 dark:text-slate-300 mb-2">
                  2. Scan Run Name <span className="font-normal text-slate-400 normal-case">(optional)</span>
                </label>
                <input
                  type="text"
                  value={customScanName}
                  onChange={(e) => setCustomScanName(e.target.value)}
                  maxLength={120}
                  placeholder={selectedIntegration ? `${selectedIntegration.name} · Pre-Patch / Weekly Audit` : 'e.g. Pre-Patch VMware Audit (auto-named if blank)'}
                  className="w-full px-3.5 py-2.5 rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-xs text-slate-900 dark:text-white placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-indigo-500/20"
                />
              </div>

              {/* Step 3: Select Standard / Framework */}
              <div>
                <label className="block text-xs font-bold uppercase tracking-wider text-slate-700 dark:text-slate-300 mb-2">
                  3. Security Framework & Baseline
                </label>
                {(() => {
                  const selProv = (selectedIntegration?.provider_name || '').toLowerCase();
                  const isOs = selProv === 'openstack';
                  const isAws = selProv === 'aws';
                  return (
                    <div className="p-3.5 rounded-xl border border-indigo-200 dark:border-indigo-900/60 bg-indigo-50/40 dark:bg-indigo-950/20">
                      <div className="flex items-start gap-3">
                        <ShieldCheck className="w-5 h-5 text-indigo-600 dark:text-indigo-400 shrink-0 mt-0.5" />
                        <div>
                          <div className="flex items-center gap-2">
                            <span className="font-bold text-xs text-slate-900 dark:text-white">
                              {isOs
                                ? 'OpenStack Multi-Framework Security Audit (19 Frameworks)'
                                : isAws
                                ? 'AWS Security & Compliance Audit'
                                : 'VMware-8.0: vSphere / VCF Security Configuration Guide'}
                            </span>
                            <span className="px-1.5 py-0.5 rounded text-[10px] font-bold bg-indigo-100 dark:bg-indigo-900 text-indigo-700 dark:text-indigo-300">
                              {isOs ? '38 Native Checks' : isAws ? 'Multi-Framework' : '156 Rules'}
                            </span>
                          </div>
                          <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-1">
                            {isOs
                              ? 'Evaluates Keystone, Nova, Neutron, Glance, Cinder, and Swift against CIS 8.1, NIST 800-53, PCI-DSS, ISO 27001, SOC 2, and 14 additional frameworks.'
                              : isAws
                              ? 'Evaluates AWS IAM, EC2, S3, VPC, RDS, and CloudTrail controls via Prowler.'
                              : 'Comprehensive evaluation across ESXi Hosts, Virtual Machines, Distributed Virtual Switches (DVS), and vCenter Server appliances.'}
                          </p>
                        </div>
                      </div>
                    </div>
                  );
                })()}
              </div>

              {/* Scope & Execution Info */}
              {selectedIntegration && (
                <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-slate-800/50 border border-slate-200 dark:border-slate-700/60 text-xs space-y-1.5">
                  <div className="flex items-center justify-between text-slate-600 dark:text-slate-400">
                    <span>Host Endpoint:</span>
                    <span className="font-mono font-medium text-slate-900 dark:text-white">
                      {selectedIntegration.auth_data?.url || selectedIntegration.auth_data?.auth_url || 'Target Endpoint'}
                    </span>
                  </div>
                  <div className="flex items-center justify-between text-slate-600 dark:text-slate-400">
                    <span>Authentication:</span>
                    <span className="font-medium text-emerald-600 dark:text-emerald-400">
                      Vault Encrypted Credentials
                    </span>
                  </div>
                  <div className="flex items-center justify-between text-slate-600 dark:text-slate-400">
                    <span>Audit Pipeline:</span>
                    <span className="font-medium text-slate-900 dark:text-white">
                      {(selectedIntegration.provider_name || '').toLowerCase() === 'openstack'
                        ? 'Native openstacksdk Concurrent Snapshot'
                        : (selectedIntegration.provider_name || '').toLowerCase() === 'aws'
                        ? 'Prowler AWS Audit Engine'
                        : 'Live pyVmomi SmartConnect SSL Handshake'}
                    </span>
                  </div>
                </div>
              )}

              {/* Modal Footer */}
              <div className="pt-3 border-t border-slate-200 dark:border-slate-800 flex items-center justify-end gap-3">
                <button
                  type="button"
                  onClick={() => setTriggerModalOpen(false)}
                  disabled={triggering}
                  className="px-4 py-2 rounded-xl border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-semibold transition-colors cursor-pointer"
                >
                  Cancel
                </button>

                <button
                  type="submit"
                  disabled={triggering || !selectedIntegrationId}
                  className="inline-flex items-center gap-2 px-5 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 text-white font-semibold text-xs shadow-md shadow-indigo-500/20 disabled:opacity-50 transition-all cursor-pointer"
                >
                  {triggering ? (
                    <>
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                      <span>Dispatching Scan...</span>
                    </>
                  ) : (
                    <>
                      <Play className="w-3.5 h-3.5 fill-current" />
                      <span>Start Compliance Scan</span>
                    </>
                  )}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* ============================================================== */}
      {/* COMPARE ANY SCANS MODAL                                        */}
      {/* ============================================================== */}
      {compareModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/60 backdrop-blur-sm">
          <div className="relative w-full max-w-xl rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-2xl overflow-hidden flex flex-col max-h-[90vh]">
            {/* Modal Header */}
            <div className="p-6 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <div className="flex items-center gap-3">
                <div className="w-10 h-10 rounded-xl bg-amber-50 dark:bg-amber-950/60 text-amber-600 dark:text-amber-400 flex items-center justify-center border border-amber-100 dark:border-amber-900/50">
                  <Zap className="w-5 h-5" />
                </div>
                <div>
                  <h3 className="text-lg font-bold text-slate-900 dark:text-white">
                    Compare Scans & Baseline Drift
                  </h3>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Compare any historical scan against a prior baseline to detect regressions and remediations.
                  </p>
                </div>
              </div>
              <button
                onClick={() => setCompareModalOpen(false)}
                className="text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 p-1.5 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors cursor-pointer"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            {/* Modal Body */}
            <div className="p-6 space-y-5 overflow-y-auto flex-1">
              {/* Target Scan Selection */}
              <div>
                <label className="block text-xs font-bold uppercase tracking-wider text-slate-700 dark:text-slate-300 mb-2">
                  1. Current / Target Scan
                </label>
                <select
                  value={compareTargetId || ''}
                  onChange={(e) => {
                    const tid = parseInt(e.target.value, 10);
                    setCompareTargetId(tid);
                    const selected = scans.find((s) => s.id === tid);
                    if (selected) {
                      const possibleBaselines = scans.filter(
                        (s) => s.status === 'COMPLETED' && s.integration_id === selected.integration_id && s.id !== tid
                      );
                      if (possibleBaselines.length > 0) {
                        setCompareBaselineId(possibleBaselines[0].id);
                      }
                    }
                  }}
                  className="w-full px-3.5 py-2.5 rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-900 dark:text-white text-xs font-semibold focus:outline-none focus:ring-2 focus:ring-amber-500/20 shadow-xs cursor-pointer"
                >
                  {scans
                    .filter((s) => s.status === 'COMPLETED')
                    .map((s, idx) => (
                      <option key={s.id} value={s.id}>
                        {s.scan_name || s.integration_name || 'Compliance Run'} ({s.overall_compliance_score}% score) {idx === 0 ? '– Latest' : ''}
                      </option>
                    ))}
                </select>
              </div>

              {/* Baseline Scan Selection */}
              <div>
                <label className="block text-xs font-bold uppercase tracking-wider text-slate-700 dark:text-slate-300 mb-2">
                  2. Baseline Reference Scan
                </label>
                {(() => {
                  const targetScanObj = scans.find((s) => s.id === compareTargetId);
                  const validBaselines = scans.filter(
                    (s) =>
                      s.status === 'COMPLETED' &&
                      s.id !== compareTargetId &&
                      (!targetScanObj || s.integration_id === targetScanObj.integration_id)
                  );

                  if (validBaselines.length === 0) {
                    return (
                      <p className="text-xs text-slate-400 italic">
                        No older completed scans found for this provider environment.
                      </p>
                    );
                  }

                  const initialScan = validBaselines[validBaselines.length - 1];

                  return (
                    <select
                      value={compareBaselineId || ''}
                      onChange={(e) => setCompareBaselineId(parseInt(e.target.value, 10))}
                      className="w-full px-3.5 py-2.5 rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-900 dark:text-white text-xs font-semibold focus:outline-none focus:ring-2 focus:ring-amber-500/20 shadow-xs cursor-pointer"
                    >
                      {validBaselines.map((s, idx) => (
                        <option key={s.id} value={s.id}>
                          {s.scan_name || formatDateTime(s.created_at)} ({s.overall_compliance_score}%)
                          {idx === 0 ? ' – Immediate Prior' : ''}
                          {s.id === initialScan?.id && validBaselines.length > 1 ? ' – Benchmark Baseline' : ''}
                        </option>
                      ))}
                    </select>
                  );
                })()}
              </div>

              {/* Comparison Preview Card */}
              {(() => {
                const targetObj = scans.find((s) => s.id === compareTargetId);
                const baselineObj = scans.find((s) => s.id === compareBaselineId);
                if (!targetObj || !baselineObj) return null;

                const tScore = targetObj.overall_compliance_score ?? 0;
                const bScore = baselineObj.overall_compliance_score ?? 0;
                const delta = Math.round((tScore - bScore) * 10) / 10;

                return (
                  <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-800/40 space-y-3">
                    <p className="text-xs font-bold text-slate-600 dark:text-slate-400 uppercase tracking-wider">
                      Comparison Preview
                    </p>
                    <div className="grid grid-cols-2 gap-3 text-center">
                      <div className="p-3 rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700">
                        <span className="text-[11px] font-bold text-indigo-600 dark:text-indigo-400 uppercase truncate block">
                          Target: {targetObj.scan_name || targetObj.integration_name}
                        </span>
                        <p className="text-xl font-extrabold text-slate-900 dark:text-white mt-1">
                          {tScore}%
                        </p>
                        <p className="text-[10px] text-slate-400">{formatDateTime(targetObj.created_at)}</p>
                      </div>

                      <div className="p-3 rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700">
                        <span className="text-[11px] font-bold text-amber-600 dark:text-amber-400 uppercase truncate block">
                          Baseline: {baselineObj.scan_name || baselineObj.integration_name}
                        </span>
                        <p className="text-xl font-extrabold text-slate-900 dark:text-white mt-1">
                          {bScore}%
                        </p>
                        <p className="text-[10px] text-slate-400">{formatDateTime(baselineObj.created_at)}</p>
                      </div>
                    </div>

                    <div className="text-center pt-1">
                      <span className="text-xs text-slate-600 dark:text-slate-400">
                        Estimated Score Delta:{' '}
                        <strong className={delta > 0 ? 'text-emerald-600 dark:text-emerald-400' : delta < 0 ? 'text-rose-600 dark:text-rose-400' : 'text-slate-700 dark:text-slate-300'}>
                          {delta > 0 ? `+${delta}%` : `${delta}%`}
                        </strong>
                      </span>
                    </div>
                  </div>
                );
              })()}
            </div>

            {/* Modal Footer */}
            <div className="p-4 border-t border-slate-200 dark:border-slate-800 flex items-center justify-end gap-3">
              <button
                type="button"
                onClick={() => setCompareModalOpen(false)}
                className="px-4 py-2 rounded-xl border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-semibold transition-colors cursor-pointer"
              >
                Cancel
              </button>

              <button
                type="button"
                disabled={!compareTargetId || !compareBaselineId || compareTargetId === compareBaselineId}
                onClick={() => {
                  setCompareModalOpen(false);
                  navigate(`/findings?scan_id=${compareTargetId}&baseline_id=${compareBaselineId}&view=drift`);
                }}
                className="inline-flex items-center gap-2 px-5 py-2 rounded-xl bg-amber-500 hover:bg-amber-600 text-white font-semibold text-xs shadow-md shadow-amber-500/20 disabled:opacity-50 transition-all cursor-pointer"
              >
                <Zap className="w-3.5 h-3.5" />
                <span>Launch Drift Comparison</span>
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

export default ScansPage;
