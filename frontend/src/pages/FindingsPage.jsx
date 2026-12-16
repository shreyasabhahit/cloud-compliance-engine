import React, { useState, useEffect } from 'react';
import { useSearchParams, useNavigate } from 'react-router-dom';
import {
  FileText,
  ShieldAlert,
  ShieldCheck,
  Search,
  Filter,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  Info,
  Server,
  Terminal,
  Copy,
  Check,
  X,
  ExternalLink,
  ChevronRight,
  ChevronDown,
  ChevronsLeft,
  ChevronsRight,
  Eye,
  RotateCcw,
  Loader2,
  BellOff,
  Sliders,
  Play,
  Layers,
  Cpu,
  HardDrive,
  Network,
  Lock,
  Database,
  Activity,
  ListOrdered,
  Download,
  Printer,
  Table,
  Code,
  Zap,
  ArrowRight,
  History,
  TrendingUp,
  TrendingDown,
  Clock,
  Calendar,
  Sparkles,
  BookOpen,
} from 'lucide-react';
import api from '../api/client';
import { ProviderLogo } from './ProvidersPage';
import RemediationDrawer from '../components/compliance/RemediationDrawer';

const PaginationControls = ({
  currentPage,
  pageSize,
  totalItems,
  onPageChange,
  onPageSizeChange,
  pageSizeOptions = [10, 25, 50, 100],
  itemLabel = 'items',
}) => {
  const totalPages = Math.max(1, Math.ceil(totalItems / pageSize));
  const startItem = totalItems === 0 ? 0 : (currentPage - 1) * pageSize + 1;
  const endItem = Math.min(currentPage * pageSize, totalItems);

  // Generate sliding window of page numbers
  const getPageNumbers = () => {
    const pages = [];
    const delta = 2;
    for (let i = Math.max(1, currentPage - delta); i <= Math.min(totalPages, currentPage + delta); i++) {
      pages.push(i);
    }
    return pages;
  };

  const pageNumbers = getPageNumbers();

  return (
    <div className="p-4 border-t border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row items-center justify-between gap-3 text-xs text-slate-500 dark:text-slate-400 bg-slate-50/40 dark:bg-slate-900/40">
      <div className="flex flex-wrap items-center gap-3">
        <span>
          Showing <strong className="text-slate-800 dark:text-slate-200">{startItem}</strong> to{' '}
          <strong className="text-slate-800 dark:text-slate-200">{endItem}</strong> of{' '}
          <strong className="text-slate-800 dark:text-slate-200">{totalItems}</strong> {itemLabel}
        </span>
        {onPageSizeChange && (
          <div className="flex items-center gap-1.5 pl-2 border-l border-slate-200 dark:border-slate-700">
            <span className="text-[11px] text-slate-400">Rows:</span>
            <select
              value={pageSize}
              onChange={(e) => {
                onPageSizeChange(Number(e.target.value));
                onPageChange(1);
              }}
              className="px-2 py-1 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-800 dark:text-slate-200 font-semibold cursor-pointer focus:outline-none"
            >
              {pageSizeOptions.map((opt) => (
                <option key={opt} value={opt}>
                  {opt}
                </option>
              ))}
            </select>
          </div>
        )}
      </div>

      <div className="flex items-center gap-1">
        <button
          type="button"
          disabled={currentPage <= 1}
          onClick={() => onPageChange(1)}
          title="First page"
          className="p-1.5 rounded-lg border border-slate-200 dark:border-slate-700 disabled:opacity-30 hover:bg-slate-100 dark:hover:bg-slate-800 font-semibold cursor-pointer transition-colors"
        >
          <ChevronsLeft className="w-3.5 h-3.5" />
        </button>
        <button
          type="button"
          disabled={currentPage <= 1}
          onClick={() => onPageChange(currentPage - 1)}
          className="px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 disabled:opacity-30 hover:bg-slate-100 dark:hover:bg-slate-800 font-semibold cursor-pointer transition-colors"
        >
          Prev
        </button>

        {pageNumbers[0] > 1 && (
          <>
            <button
              type="button"
              onClick={() => onPageChange(1)}
              className="w-7 h-7 rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 font-semibold text-center cursor-pointer"
            >
              1
            </button>
            {pageNumbers[0] > 2 && <span className="px-1 text-slate-400">...</span>}
          </>
        )}

        {pageNumbers.map((num) => (
          <button
            key={num}
            type="button"
            onClick={() => onPageChange(num)}
            className={`w-7 h-7 rounded-lg text-xs font-semibold transition-all cursor-pointer ${
              num === currentPage
                ? 'bg-indigo-600 text-white shadow-xs'
                : 'border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
            }`}
          >
            {num}
          </button>
        ))}

        {pageNumbers[pageNumbers.length - 1] < totalPages && (
          <>
            {pageNumbers[pageNumbers.length - 1] < totalPages - 1 && <span className="px-1 text-slate-400">...</span>}
            <button
              type="button"
              onClick={() => onPageChange(totalPages)}
              className="w-7 h-7 rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 font-semibold text-center cursor-pointer"
            >
              {totalPages}
            </button>
          </>
        )}

        <button
          type="button"
          disabled={currentPage >= totalPages}
          onClick={() => onPageChange(currentPage + 1)}
          className="px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 disabled:opacity-30 hover:bg-slate-100 dark:hover:bg-slate-800 font-semibold cursor-pointer transition-colors"
        >
          Next
        </button>
        <button
          type="button"
          disabled={currentPage >= totalPages}
          onClick={() => onPageChange(totalPages)}
          title="Last page"
          className="p-1.5 rounded-lg border border-slate-200 dark:border-slate-700 disabled:opacity-30 hover:bg-slate-100 dark:hover:bg-slate-800 font-semibold cursor-pointer transition-colors"
        >
          <ChevronsRight className="w-3.5 h-3.5" />
        </button>
      </div>
    </div>
  );
};

export const FindingsPage = () => {
  const [searchParams, setSearchParams] = useSearchParams();
  const navigate = useNavigate();

  // Query params
  const scanIdParam = searchParams.get('scan_id');
  const integrationIdParam = searchParams.get('integration_id');
  const viewParam = searchParams.get('view');
  const baselineIdParam = searchParams.get('baseline_id');

  // State
  const [findingsData, setFindingsData] = useState({
    items: [],
    total: 0,
    total_unfiltered: 0,
    summary: {
      total: 0,
      passed: 0,
      failed: 0,
      muted: 0,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      info: 0,
    },
    categories: [],
    by_rules: [],
    by_resources: [],
    scan: null,
    available_scans: [],
    available_resource_types: [],
  });
  const [loading, setLoading] = useState(true);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(25);

  // Segregation & View mode state
  const [viewMode, setViewMode] = useState(viewParam === 'drift' ? 'drift' : 'rules'); // 'rules' | 'resources' | 'checks' | 'drift'
  const [selectedCategory, setSelectedCategory] = useState('all');
  const [expandedRow, setExpandedRow] = useState(null);

  // Pagination for Rules & Resources views
  const [rulesPage, setRulesPage] = useState(1);
  const [rulesPageSize, setRulesPageSize] = useState(10);
  const [resourcesPage, setResourcesPage] = useState(1);
  const [resourcesPageSize, setResourcesPageSize] = useState(10);

  // Filter state
  const [selectedScanId, setSelectedScanId] = useState(scanIdParam ? parseInt(scanIdParam, 10) : null);
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [resourceTypeFilter, setResourceTypeFilter] = useState('ALL');
  const [searchTerm, setSearchTerm] = useState('');

  // Finding Detail Modal State
  const [selectedFinding, setSelectedFinding] = useState(null);
  const [copiedCode, setCopiedCode] = useState(false);

  // Export Report State
  const [isExportOpen, setIsExportOpen] = useState(false);
  const [isExporting, setIsExporting] = useState(false);

  // Configuration Drift State
  const [driftData, setDriftData] = useState(null);
  const [loadingDrift, setLoadingDrift] = useState(false);
  const [driftFilter, setDriftFilter] = useState('ALL'); // 'ALL' | 'REGRESSIONS' | 'REMEDIATED'
  const [selectedBaselineId, setSelectedBaselineId] = useState(
    baselineIdParam ? parseInt(baselineIdParam, 10) : null
  );
  const [isExportingDrift, setIsExportingDrift] = useState(false);
  const [driftSearch, setDriftSearch] = useState('');

  // Mute Modal State
  const [muteModalOpen, setMuteModalOpen] = useState(false);
  const [muteReason, setMuteReason] = useState('Risk Accepted');
  const [muteDescription, setMuteDescription] = useState('');
  const [muting, setMuting] = useState(false);
  const [notification, setNotification] = useState(null);

  const showToast = (type, title, message) => {
    setNotification({ type, title, message });
    setTimeout(() => setNotification(null), 5000);
  };

  const handleExport = async (format) => {
    const scanId = selectedScanId || findingsData.scan?.id;
    if (!scanId) {
      showToast('error', 'Export Failed', 'No active scan selected for export.');
      return;
    }
    setIsExporting(true);
    try {
      const params = new URLSearchParams();
      if (selectedCategory !== 'all') params.append('category', selectedCategory);
      if (severityFilter !== 'ALL') params.append('severity', severityFilter);
      if (statusFilter !== 'ALL') params.append('status', statusFilter);
      if (resourceTypeFilter !== 'ALL') params.append('resource_type', resourceTypeFilter);
      if (searchTerm.trim()) params.append('search', searchTerm.trim());
      if (selectedBaselineId) params.append('baseline_scan_id', selectedBaselineId);

      const queryStr = params.toString() ? `?${params.toString()}` : '';
      const endpoint = `/api/v1/compliance/scans/${scanId}/export/${format}${queryStr}`;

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
        const targetName = (findingsData.scan?.integration_name || 'compliance_scan')
          .replace(/[^a-zA-Z0-9_-]/g, '_')
          .toLowerCase();
        a.download = `compliance_audit_${targetName}_scan${scanId}.${format}`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => window.URL.revokeObjectURL(objectUrl), 1000);
      }

      showToast('success', 'Report Exported', `Successfully generated ${format.toUpperCase()} compliance report.`);
    } catch (err) {
      console.error('Failed to export report:', err);
      showToast('error', 'Export Failed', 'Failed to generate compliance export. Please check server logs.');
    } finally {
      setIsExporting(false);
      setIsExportOpen(false);
    }
  };

  const fetchFindings = async () => {
    setLoading(true);
    try {
      const params = new URLSearchParams();
      if (selectedScanId) params.append('scan_id', selectedScanId);
      if (integrationIdParam) params.append('integration_id', integrationIdParam);
      if (selectedCategory !== 'all') params.append('category', selectedCategory);
      if (severityFilter !== 'ALL') params.append('severity', severityFilter);
      if (statusFilter !== 'ALL') params.append('status', statusFilter);
      if (resourceTypeFilter !== 'ALL') params.append('resource_type', resourceTypeFilter);
      if (searchTerm.trim()) params.append('search', searchTerm.trim());
      if (selectedBaselineId) params.append('baseline_scan_id', selectedBaselineId);
      params.append('limit', pageSize);
      params.append('offset', (page - 1) * pageSize);

      const res = await api.get(`/api/v1/compliance/findings?${params.toString()}`);
      setFindingsData(res.data);

      if (!selectedScanId && res.data?.scan?.id) {
        setSelectedScanId(res.data.scan.id);
      }
    } catch (err) {
      console.error('Failed to fetch findings:', err);
    } finally {
      setLoading(false);
    }
  };

  const fetchDrift = async (scanId, baselineId = null) => {
    const targetId = scanId || selectedScanId || findingsData.scan?.id || (findingsData.available_scans?.[0]?.id);
    if (!targetId) return;
    setLoadingDrift(true);
    try {
      const bId = baselineId !== null ? baselineId : selectedBaselineId;
      const url = bId
        ? `/api/v1/compliance/scans/${targetId}/drift?baseline_scan_id=${bId}`
        : `/api/v1/compliance/scans/${targetId}/drift`;
      const res = await api.get(url);
      setDriftData(res.data);
      if (res.data?.previous_scan?.id && (selectedBaselineId === null || baselineId !== null)) {
        setSelectedBaselineId(res.data.previous_scan.id);
      }
    } catch (err) {
      console.error('Failed to fetch drift data:', err);
    } finally {
      setLoadingDrift(false);
    }
  };

  const handleExportDriftCsv = async () => {
    const targetId = selectedScanId || findingsData.scan?.id || driftData?.current_scan?.id;
    if (!targetId) return;
    setIsExportingDrift(true);
    try {
      const bId = selectedBaselineId || driftData?.previous_scan?.id;
      const url = bId
        ? `/api/v1/compliance/scans/${targetId}/drift/export/csv?baseline_scan_id=${bId}`
        : `/api/v1/compliance/scans/${targetId}/drift/export/csv`;
      const res = await api.get(url, { responseType: 'blob' });
      const blob = new Blob([res.data], { type: 'text/csv;charset=utf-8' });
      const objectUrl = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = objectUrl;
      a.download = `drift_delta_scan${targetId}_vs_baseline${bId || 'prev'}.csv`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => window.URL.revokeObjectURL(objectUrl), 1000);
      showToast('success', 'Export Complete', 'Downloaded drift comparison report.');
    } catch (err) {
      console.error('Failed to export drift CSV:', err);
      showToast('error', 'Export Failed', 'Failed to export configuration drift report.');
    } finally {
      setIsExportingDrift(false);
    }
  };

  useEffect(() => {
    fetchFindings();
    if (selectedScanId) {
      fetchDrift(selectedScanId, selectedBaselineId);
    }
  }, [selectedScanId, selectedCategory, severityFilter, statusFilter, resourceTypeFilter, page, pageSize]);

  // Debounced search
  useEffect(() => {
    const handler = setTimeout(() => {
      setPage(1);
      setRulesPage(1);
      setResourcesPage(1);
      fetchFindings();
    }, 350);
    return () => clearTimeout(handler);
  }, [searchTerm]);

  const handleCopyCode = (code) => {
    navigator.clipboard.writeText(code);
    setCopiedCode(true);
    setTimeout(() => setCopiedCode(false), 2000);
  };

  const handleMuteSubmit = async (e) => {
    e.preventDefault();
    if (!selectedFinding) return;

    setMuting(true);
    try {
      const controlKey =
        (selectedFinding.provider_name || '').toLowerCase() === 'openstack'
          ? selectedFinding.check_id || selectedFinding.rule_id
          : selectedFinding.rule_id;
      await api.post('/api/v1/compliance/mute', {
        integration_id: findingsData.scan.integration_id,
        check_id: controlKey,
        resource_id: selectedFinding.resource_id,
        resource_name: selectedFinding.resource_name,
        resource_type: selectedFinding.resource_type,
        framework_id: selectedFinding.framework_id,
        reason: muteReason,
        description: muteDescription,
      });

      showToast('success', 'Finding Muted', `Rule ${controlKey} marked as muted.`);
      setMuteModalOpen(false);
      setSelectedFinding(null);
      fetchFindings();
    } catch (err) {
      showToast('error', 'Mute Failed', err.response?.data?.detail || 'Failed to mute finding.');
    } finally {
      setMuting(false);
    }
  };

  const handleUnmute = async (finding) => {
    try {
      const controlKey =
        (finding.provider_name || '').toLowerCase() === 'openstack'
          ? finding.check_id || finding.rule_id
          : finding.rule_id;
      await api.post('/api/v1/compliance/unmute', {
        integration_id: findingsData.scan.integration_id,
        check_id: controlKey,
        resource_id: finding.resource_id,
      });
      showToast('success', 'Finding Unmuted', `Rule ${controlKey} has been restored to active audit.`);
      setSelectedFinding(null);
      fetchFindings();
    } catch (err) {
      showToast('error', 'Unmute Failed', err.response?.data?.detail || 'Failed to unmute finding.');
    }
  };

  const handleRemediationApplied = (controlId, resourceId, newStatus) => {
    setFindingsData((prev) => {
      if (!prev) return prev;

      // 1. Update items in All Findings Table
      const updatedItems = (prev.items || []).map((it) => {
        const matchControl = it.rule_id === controlId || it.check_id === controlId;
        const matchRes = it.resource_id === resourceId || it.resource_name === resourceId;
        if (matchControl && matchRes) {
          return {
            ...it,
            status: newStatus,
            is_remediated: newStatus === 'PASS',
            reason: newStatus === 'PASS' ? 'Remediated & verified compliant via pyVmomi.' : it.reason,
          };
        }
        return it;
      });

      // 2. Update by_rules (Rules View Grid)
      const updatedByRules = (prev.by_rules || []).map((r) => {
        if (r.rule_id === controlId || r.check_id === controlId) {
          let newlyPassed = 0;
          let newlyFailed = 0;
          const updatedChecks = (r.checks || []).map((chk) => {
            const matchRes = chk.resource_id === resourceId || chk.resource_name === resourceId;
            if (matchRes) {
              if (chk.status !== newStatus) {
                if (newStatus === 'PASS') newlyPassed += 1;
                else newlyFailed += 1;
              }
              return {
                ...chk,
                status: newStatus,
                is_remediated: newStatus === 'PASS',
                reason: newStatus === 'PASS' ? 'Remediated & verified compliant via pyVmomi.' : chk.reason,
              };
            }
            return chk;
          });
          const allChecksPass = updatedChecks.every((c) => c.status === 'PASS' || c.status === 'MUTED');
          return {
            ...r,
            checks: updatedChecks,
            passed_checks: (r.passed_checks || 0) + newlyPassed - (newStatus === 'FAIL' ? 1 : 0),
            failed_checks: Math.max(0, (r.failed_checks || 0) - newlyPassed + (newStatus === 'FAIL' ? 1 : 0)),
            status: allChecksPass ? 'PASS' : 'FAIL',
          };
        }
        return r;
      });

      // 3. Update by_resources (Resource-Centric Grid)
      const updatedByResources = (prev.by_resources || []).map((res) => {
        if (res.resource_id === resourceId || res.resource_name === resourceId) {
          const updatedChecks = (res.checks || []).map((chk) => {
            if (chk.rule_id === controlId || chk.check_id === controlId) {
              return {
                ...chk,
                status: newStatus,
                is_remediated: newStatus === 'PASS',
                reason: newStatus === 'PASS' ? 'Remediated & verified compliant via pyVmomi.' : chk.reason,
              };
            }
            return chk;
          });
          const allChecksPass = updatedChecks.every((c) => c.status === 'PASS' || c.status === 'MUTED');
          return {
            ...res,
            checks: updatedChecks,
            status: allChecksPass ? 'PASS' : 'FAIL',
          };
        }
        return res;
      });

      return {
        ...prev,
        items: updatedItems,
        by_rules: updatedByRules,
        by_resources: updatedByResources,
      };
    });

    // Re-fetch in background to keep all counts & summaries perfectly synchronized
    fetchFindings();
    showToast(
      'success',
      newStatus === 'PASS' ? 'Remediation Verified' : 'Rollback Complete',
      `Control ${controlId} is now ${newStatus === 'PASS' ? 'verified as compliant' : 'reverted to non-compliant'} on ${resourceId}.`
    );
  };

  const getSeverityBadge = (sev) => {
    const s = (sev || 'medium').toLowerCase();
    switch (s) {
      case 'critical':
        return (
          <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-bold bg-rose-100 text-rose-800 dark:bg-rose-950/70 dark:text-rose-300 border border-rose-300 dark:border-rose-800">
            Critical
          </span>
        );
      case 'high':
        return (
          <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-bold bg-amber-100 text-amber-800 dark:bg-amber-950/70 dark:text-amber-300 border border-amber-300 dark:border-amber-800">
            High
          </span>
        );
      case 'medium':
        return (
          <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-bold bg-yellow-100 text-yellow-800 dark:bg-yellow-950/70 dark:text-yellow-300 border border-yellow-300 dark:border-yellow-800">
            Medium
          </span>
        );
      case 'low':
        return (
          <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-bold bg-sky-100 text-sky-800 dark:bg-sky-950/70 dark:text-sky-300 border border-sky-300 dark:border-sky-800">
            Low
          </span>
        );
      default:
        return (
          <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-bold bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300 border border-slate-300 dark:border-slate-700">
            Info
          </span>
        );
    }
  };

  const getStatusBadge = (status, isRemediated = false) => {
    const s = (status || 'FAIL').toUpperCase();
    if (isRemediated || s === 'REMEDIATED') {
      return (
        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-bold bg-indigo-50 text-indigo-700 dark:bg-indigo-950/60 dark:text-indigo-300 border border-indigo-200 dark:border-indigo-800">
          <Sparkles className="w-3.5 h-3.5" />
          PASS (Remediated)
        </span>
      );
    }
    if (s === 'PASS') {
      return (
        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-bold bg-emerald-50 text-emerald-700 dark:bg-emerald-950/60 dark:text-emerald-300 border border-emerald-200 dark:border-emerald-800">
          <CheckCircle2 className="w-3.5 h-3.5" />
          PASS
        </span>
      );
    }
    if (s === 'MUTED') {
      return (
        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-bold bg-purple-50 text-purple-700 dark:bg-purple-950/60 dark:text-purple-300 border border-purple-200 dark:border-purple-800">
          <BellOff className="w-3.5 h-3.5" />
          MUTED
        </span>
      );
    }
    return (
      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-bold bg-rose-50 text-rose-700 dark:bg-rose-950/60 dark:text-rose-300 border border-rose-200 dark:border-rose-800">
        <XCircle className="w-3.5 h-3.5" />
        FAIL
      </span>
    );
  };

  const getCategoryIcon = (catId) => {
    switch (catId) {
      case 'vm':
      case 'compute':
        return <Cpu className="w-3.5 h-3.5" />;
      case 'esxi':
      case 'host':
        return <Server className="w-3.5 h-3.5" />;
      case 'network':
        return <Network className="w-3.5 h-3.5" />;
      case 'vsan':
      case 'storage':
        return <HardDrive className="w-3.5 h-3.5" />;
      case 'vcenter':
      case 'management':
        return <Lock className="w-3.5 h-3.5" />;
      case 'iam':
      case 'identity':
        return <ShieldCheck className="w-3.5 h-3.5" />;
      case 'database':
        return <Database className="w-3.5 h-3.5" />;
      case 'monitoring':
      case 'logging':
        return <Activity className="w-3.5 h-3.5" />;
      default:
        return <Layers className="w-3.5 h-3.5" />;
    }
  };

  const getResourceIconType = (rtype) => {
    const rt = (rtype || '').toLowerCase();
    if (rt.includes('host') || rt.includes('esxi')) return 'esxi';
    if (rt.includes('vcenter') || rt.includes('vcsa') || rt.includes('manage')) return 'vcenter';
    if (rt.includes('network') || rt.includes('portgroup') || rt.includes('dvs') || rt.includes('switch')) return 'network';
    if (rt.includes('vsan') || rt.includes('storage') || rt.includes('data')) return 'vsan';
    return 'vm';
  };

  const summary = findingsData.summary || {};
  const currentScan = findingsData.scan;
  const availableScans = findingsData.available_scans || [];
  const resourceTypes = findingsData.available_resource_types || [];
  const categories = findingsData.categories || [];
  const byRules = findingsData.by_rules || [];
  const byResources = findingsData.by_resources || [];

  const paginatedRules = byRules.slice((rulesPage - 1) * rulesPageSize, rulesPage * rulesPageSize);
  const paginatedResources = byResources.slice((resourcesPage - 1) * resourcesPageSize, resourcesPage * resourcesPageSize);

  const filteredDriftChanges = (driftData?.all_changes || []).filter((c) => {
    if (driftFilter === 'REGRESSIONS' && c.change_type !== 'REGRESSION') return false;
    if (driftFilter === 'REMEDIATED' && c.change_type !== 'REMEDIATED') return false;
    if (driftSearch.trim()) {
      const q = driftSearch.trim().toLowerCase();
      const matchRule = c.rule_id?.toLowerCase().includes(q) || c.title?.toLowerCase().includes(q);
      const matchRes = c.resource_name?.toLowerCase().includes(q) || c.resource_type?.toLowerCase().includes(q);
      const matchReason = c.reason?.toLowerCase().includes(q);
      return matchRule || matchRes || matchReason;
    }
    return true;
  });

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

      {/* Top Header - Generalized */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white flex items-center gap-2.5">
            <FileText className="w-7 h-7 text-indigo-600 dark:text-indigo-400" />
            Security Compliance Findings & Audits
          </h1>
          <p className="text-sm text-slate-500 dark:text-slate-400 mt-1">
            {currentScan
              ? `${currentScan.integration_name} (${currentScan.provider_name?.toUpperCase()}) • Multi-resource security benchmark evaluation & evidence`
              : 'Multi-cloud security benchmark evaluation, findings segregation, and evidence'}
          </p>
        </div>

        {/* Scan Selector & Actions */}
        <div className="flex flex-wrap items-center gap-3">
          {availableScans.length > 0 && (
            <div className="flex items-center gap-2">
              <span className="text-xs font-semibold text-slate-500 dark:text-slate-400">Scan:</span>
              <select
                value={selectedScanId || ''}
                onChange={(e) => {
                  setSelectedScanId(parseInt(e.target.value, 10));
                  setSelectedBaselineId(null);
                  setPage(1);
                  setRulesPage(1);
                  setResourcesPage(1);
                }}
                className="px-3 py-1.5 text-xs font-semibold rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-sm focus:outline-none focus:ring-2 focus:ring-indigo-500/20"
              >
                {availableScans.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.scan_name || s.integration_name || 'Compliance Run'} ({s.score}% score)
                  </option>
                ))}
              </select>
            </div>
          )}

          {/* Export Report Dropdown */}
          <div className="relative">
            <button
              type="button"
              onClick={() => setIsExportOpen(!isExportOpen)}
              disabled={isExporting || !currentScan}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 hover:bg-slate-50 dark:hover:bg-slate-700/60 text-slate-700 dark:text-slate-200 font-semibold text-xs shadow-sm transition-all cursor-pointer disabled:opacity-50"
            >
              {isExporting ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin text-indigo-500" />
              ) : (
                <Download className="w-3.5 h-3.5 text-indigo-500" />
              )}
              <span>Export Report</span>
              <ChevronDown className="w-3.5 h-3.5 text-slate-400" />
            </button>

            {isExportOpen && (
              <>
                <div className="fixed inset-0 z-20" onClick={() => setIsExportOpen(false)} />
                <div className="absolute right-0 mt-2 w-76 bg-white dark:bg-slate-800 rounded-2xl shadow-xl border border-slate-200 dark:border-slate-700 p-2 z-30 space-y-1 animate-in fade-in-50 zoom-in-95">
                  <div className="px-3 py-2 border-b border-slate-100 dark:border-slate-700/60">
                    <p className="text-xs font-bold text-slate-900 dark:text-white">Download Compliance Report</p>
                    <p className="text-[11px] text-slate-400">{currentScan?.scan_name || currentScan?.integration_name}</p>
                  </div>

                  <button
                    type="button"
                    onClick={() => handleExport('html')}
                    className="w-full flex items-start gap-3 p-2.5 rounded-xl hover:bg-slate-50 dark:hover:bg-slate-700/50 text-left transition-colors cursor-pointer group"
                  >
                    <div className="p-2 rounded-lg bg-indigo-50 dark:bg-indigo-950/60 text-indigo-600 dark:text-indigo-400 border border-indigo-200 dark:border-indigo-800 shrink-0">
                      <Printer className="w-4 h-4" />
                    </div>
                    <div>
                      <div className="text-xs font-bold text-slate-900 dark:text-white group-hover:text-indigo-600 dark:group-hover:text-indigo-400 flex items-center gap-1.5">
                        <span>Executive Report (PDF / Print)</span>
                      </div>
                      <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                        Print-ready report with KPIs, partition health matrix, and check evidence.
                      </p>
                    </div>
                  </button>

                  <button
                    type="button"
                    onClick={() => handleExport('csv')}
                    className="w-full flex items-start gap-3 p-2.5 rounded-xl hover:bg-slate-50 dark:hover:bg-slate-700/50 text-left transition-colors cursor-pointer group"
                  >
                    <div className="p-2 rounded-lg bg-emerald-50 dark:bg-emerald-950/60 text-emerald-600 dark:text-emerald-400 border border-emerald-200 dark:border-emerald-800 shrink-0">
                      <Table className="w-4 h-4" />
                    </div>
                    <div>
                      <div className="text-xs font-bold text-slate-900 dark:text-white group-hover:text-emerald-600 dark:group-hover:text-emerald-400 flex items-center gap-1.5">
                        <span>CSV Spreadsheet (Excel)</span>
                      </div>
                      <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                        Detailed audit log with rules, resource mapping, severity, and remediation.
                      </p>
                    </div>
                  </button>

                  <button
                    type="button"
                    onClick={() => handleExport('json')}
                    className="w-full flex items-start gap-3 p-2.5 rounded-xl hover:bg-slate-50 dark:hover:bg-slate-700/50 text-left transition-colors cursor-pointer group"
                  >
                    <div className="p-2 rounded-lg bg-amber-50 dark:bg-amber-950/60 text-amber-600 dark:text-amber-400 border border-amber-200 dark:border-amber-800 shrink-0">
                      <Code className="w-4 h-4" />
                    </div>
                    <div>
                      <div className="text-xs font-bold text-slate-900 dark:text-white group-hover:text-amber-600 dark:group-hover:text-amber-400 flex items-center gap-1.5">
                        <span>JSON Machine Dump</span>
                      </div>
                      <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                        Full machine-readable scan payload with metadata, categories, and findings.
                      </p>
                    </div>
                  </button>
                </div>
              </>
            )}
          </div>

          <button
            onClick={() => navigate('/scans?trigger=true')}
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-xl bg-indigo-600 hover:bg-indigo-700 text-white font-semibold text-xs shadow-sm shadow-indigo-500/20 transition-all cursor-pointer"
          >
            <Play className="w-3 h-3 fill-current" />
            <span>Trigger Scan</span>
          </button>
        </div>
      </div>

      {/* ============================================================== */}
      {/* 1. PRIMARY VIEW NAVIGATION TABS                                */}
      {/* ============================================================== */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 border-b border-slate-200 dark:border-slate-800 pb-3">
        <div className="flex flex-wrap items-center gap-1.5 p-1 rounded-xl bg-slate-100 dark:bg-slate-800/80 text-xs font-semibold">
          <button
            type="button"
            onClick={() => setViewMode('rules')}
            className={`flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg transition-all cursor-pointer ${
              viewMode === 'rules'
                ? 'bg-white dark:bg-slate-900 text-indigo-600 dark:text-indigo-400 font-semibold shadow-xs'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white font-medium'
            }`}
          >
            <Layers className="w-3.5 h-3.5" />
            <span>Security Rules</span>
          </button>

          <button
            type="button"
            onClick={() => setViewMode('resources')}
            className={`flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg transition-all cursor-pointer ${
              viewMode === 'resources'
                ? 'bg-white dark:bg-slate-900 text-indigo-600 dark:text-indigo-400 font-semibold shadow-xs'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white font-medium'
            }`}
          >
            <Server className="w-3.5 h-3.5" />
            <span>Resources</span>
          </button>

          <button
            type="button"
            onClick={() => setViewMode('checks')}
            className={`flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg transition-all cursor-pointer ${
              viewMode === 'checks'
                ? 'bg-white dark:bg-slate-900 text-indigo-600 dark:text-indigo-400 font-semibold shadow-xs'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white font-medium'
            }`}
          >
            <FileText className="w-3.5 h-3.5" />
            <span>All Findings</span>
            <span
              className={`px-1.5 py-0.2 rounded-full text-[10px] font-bold ${
                viewMode === 'checks'
                  ? 'bg-indigo-100 text-indigo-700 dark:bg-indigo-950 dark:text-indigo-300'
                  : 'bg-slate-200/80 dark:bg-slate-700 text-slate-600 dark:text-slate-400'
              }`}
            >
              {findingsData.total ?? 0}
            </span>
          </button>

          <button
            type="button"
            onClick={() => {
              setViewMode('drift');
              fetchDrift(selectedScanId || findingsData.scan?.id, selectedBaselineId);
            }}
            className={`flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg transition-all cursor-pointer ${
              viewMode === 'drift'
                ? 'bg-white dark:bg-slate-900 text-indigo-600 dark:text-indigo-400 font-semibold shadow-xs'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white font-medium'
            }`}
          >
            <Zap className="w-3.5 h-3.5" />
            <span>Posture Drift & Baseline</span>
            {driftData?.summary?.regressions_count > 0 && (
              <span className="px-1.5 py-0.2 rounded-full text-[10px] bg-rose-500 text-white font-bold ml-0.5">
                {driftData.summary.regressions_count}
              </span>
            )}
          </button>
        </div>

        <div className="text-xs text-slate-500 dark:text-slate-400 font-medium shrink-0">
          {viewMode === 'drift' ? (
            <span className="inline-flex items-center gap-1.5 text-slate-600 dark:text-slate-400 font-medium">
              <Zap className="w-3.5 h-3.5 text-amber-500" />
              Comparing posture velocity against baseline
            </span>
          ) : (
            <span>Showing findings for <strong>{currentScan?.integration_name || 'selected environment'}</strong></span>
          )}
        </div>
      </div>

      {/* ============================================================== */}
      {/* 2. FINDINGS VIEW CONTROLS & KPIS (Rules / Resources / Checks)   */}
      {/* ============================================================== */}
      {viewMode !== 'drift' && (
        <>
          {/* KPI Cards */}
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3.5">
            <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-2xs">
              <p className="text-[11px] font-medium text-slate-500 dark:text-slate-400 uppercase tracking-wider">
                Total Checks
              </p>
              <div className="mt-1 flex items-baseline justify-between">
                <span className="text-2xl font-bold text-slate-900 dark:text-white">
                  {summary.total ?? 0}
                </span>
                <FileText className="w-4 h-4 text-slate-400" />
              </div>
              <p className="text-[10px] text-slate-400 dark:text-slate-500 mt-1">Evaluated across resources</p>
            </div>

            <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-2xs">
              <p className="text-[11px] font-medium text-slate-500 dark:text-slate-400 uppercase tracking-wider">
                Failed Checks
              </p>
              <div className="mt-1 flex items-baseline justify-between">
                <span className="text-2xl font-bold text-rose-600 dark:text-rose-400">
                  {summary.failed ?? 0}
                </span>
                <XCircle className="w-4 h-4 text-rose-500" />
              </div>
              <p className="text-[10px] text-slate-400 dark:text-slate-500 mt-1">Non-compliant controls</p>
            </div>

            <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-2xs">
              <p className="text-[11px] font-medium text-slate-500 dark:text-slate-400 uppercase tracking-wider">
                Passed Baseline
              </p>
              <div className="mt-1 flex items-baseline justify-between">
                <span className="text-2xl font-bold text-emerald-600 dark:text-emerald-400">
                  {summary.passed ?? 0}
                </span>
                <CheckCircle2 className="w-4 h-4 text-emerald-500" />
              </div>
              <p className="text-[10px] text-slate-400 dark:text-slate-500 mt-1">Passing security rules</p>
            </div>

            <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-2xs">
              <p className="text-[11px] font-medium text-slate-500 dark:text-slate-400 uppercase tracking-wider">
                Critical / High Risk
              </p>
              <div className="mt-1 flex items-baseline justify-between">
                <span className="text-2xl font-bold text-amber-600 dark:text-amber-400">
                  {(summary.critical || 0) + (summary.high || 0)}
                </span>
                <AlertTriangle className="w-4 h-4 text-amber-500" />
              </div>
              <p className="text-[10px] text-slate-400 dark:text-slate-500 mt-1">Elevated risk findings</p>
            </div>

            <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-2xs col-span-2 sm:col-span-1">
              <p className="text-[11px] font-medium text-slate-500 dark:text-slate-400 uppercase tracking-wider">
                Compliance Score
              </p>
              <div className="mt-1 flex items-baseline justify-between">
                <span className="text-2xl font-bold text-indigo-600 dark:text-indigo-400">
                  {currentScan ? `${currentScan.score || 0}%` : '—'}
                </span>
                <ShieldCheck className="w-4 h-4 text-indigo-500" />
              </div>
              <p className="text-[10px] text-slate-400 dark:text-slate-500 mt-1">Weighted security rating</p>
            </div>
          </div>

          {/* Clean Filter Toolbar with Integrated Scope Dropdown */}
          <div className="p-3.5 sm:p-4 rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-sm flex flex-col md:flex-row items-stretch md:items-center justify-between gap-3">
            {/* Search Box */}
            <div className="relative flex-1">
              <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-400" />
              <input
                type="text"
                placeholder="Search findings by rule ID, title, resource name, or reason..."
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                className="w-full pl-9 pr-4 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800/60 text-slate-900 dark:text-white placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-indigo-500/20 focus:border-indigo-500 transition-all"
              />
            </div>

            {/* Dropdowns */}
            <div className="flex flex-wrap items-center gap-2">
              {/* Scope / Partition Dropdown Filter */}
              <select
                value={selectedCategory}
                onChange={(e) => {
                  setSelectedCategory(e.target.value);
                  setPage(1);
                  setRulesPage(1);
                  setResourcesPage(1);
                }}
                className="h-9 px-3 py-1.5 text-xs font-semibold rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-800 dark:text-slate-200 cursor-pointer shadow-2xs"
              >
                <option value="all">
                  Scope: All ({summary.total ?? findingsData.total ?? 0})
                </option>
                {categories
                  .filter((cat) => cat.id !== 'all')
                  .map((cat) => (
                    <option key={cat.id} value={cat.id}>
                      Scope: {cat.name} ({cat.total ?? 0}{cat.failed > 0 ? ` • ${cat.failed} fail` : ''})
                    </option>
                  ))}
              </select>

              <select
                value={statusFilter}
                onChange={(e) => {
                  setStatusFilter(e.target.value);
                  setPage(1);
                  setRulesPage(1);
                  setResourcesPage(1);
                }}
                className="h-9 px-3 py-1.5 text-xs font-semibold rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-800 dark:text-slate-200 cursor-pointer shadow-2xs"
              >
                <option value="ALL">Status: All</option>
                <option value="FAIL">Status: FAIL Only</option>
                <option value="PASS">Status: PASS Only</option>
                <option value="MUTED">Status: MUTED Only</option>
              </select>

              <select
                value={severityFilter}
                onChange={(e) => {
                  setSeverityFilter(e.target.value);
                  setPage(1);
                  setRulesPage(1);
                  setResourcesPage(1);
                }}
                className="h-9 px-3 py-1.5 text-xs font-semibold rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-800 dark:text-slate-200 cursor-pointer shadow-2xs"
              >
                <option value="ALL">Severity: All</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>

              {(severityFilter !== 'ALL' || statusFilter !== 'ALL' || selectedCategory !== 'all' || resourceTypeFilter !== 'ALL' || searchTerm) && (
                <button
                  type="button"
                  onClick={() => {
                    setSeverityFilter('ALL');
                    setStatusFilter('ALL');
                    setSelectedCategory('all');
                    setResourceTypeFilter('ALL');
                    setSearchTerm('');
                    setPage(1);
                    setRulesPage(1);
                    setResourcesPage(1);
                  }}
                  className="h-9 inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold text-rose-600 dark:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-950/40 transition-colors cursor-pointer border border-transparent hover:border-rose-200"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                  <span>Reset</span>
                </button>
              )}
            </div>
          </div>

          {/* Main Content Area: Divided into View Modes */}
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-sm overflow-hidden">
        {loading ? (
          <div className="p-12 text-center">
            <Loader2 className="w-8 h-8 animate-spin text-indigo-600 dark:text-indigo-400 mx-auto" />
            <p className="text-sm text-slate-500 dark:text-slate-400 mt-2">Loading compliance findings...</p>
          </div>
        ) : (
          <>
            {/* VIEW MODE 1: BY RULES (Grouped by Requirement / Control) */}
            {viewMode === 'rules' && (
              <div>
                <div className="divide-y divide-slate-100 dark:divide-slate-800">
                  {byRules.length === 0 ? (
                    <div className="p-8 text-center text-sm text-slate-400">No rules matching filters.</div>
                  ) : (
                    paginatedRules.map((r) => {
                      const isExpanded = expandedRow === r.rule_id;
                      const passRate = Math.round((r.passed_checks / max1(r.total_checks)) * 100);

                      return (
                        <div key={r.rule_id} className="transition-colors">
                          <div
                            onClick={() => setExpandedRow(isExpanded ? null : r.rule_id)}
                            className="p-4 flex items-center justify-between hover:bg-slate-50/70 dark:hover:bg-slate-800/40 cursor-pointer"
                          >
                            <div className="flex items-center gap-3 min-w-0">
                              <button className="text-slate-400 hover:text-slate-600">
                                <ChevronRight className={`w-4 h-4 transition-transform ${isExpanded ? 'rotate-90' : ''}`} />
                              </button>
                              {getSeverityBadge(r.severity)}
                              <div className="min-w-0">
                                <div className="flex items-center gap-2">
                                  <span className="font-mono font-bold text-xs text-indigo-600 dark:text-indigo-400">
                                    {r.rule_id}
                                  </span>
                                  <span className="text-xs text-slate-400">• Family: {r.control_family}</span>
                                </div>
                                <p className="font-semibold text-xs text-slate-900 dark:text-white truncate mt-0.5">
                                  {r.title}
                                </p>
                              </div>
                            </div>

                            <div className="flex items-center gap-4 shrink-0">
                              <div className="text-right">
                                <span className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                                  {r.passed_checks} / {r.total_checks} Pass
                                </span>
                                <div className="w-20 h-1.5 rounded-full bg-slate-200 dark:bg-slate-700 mt-1 overflow-hidden">
                                  <div
                                    className={`h-full ${passRate === 100 ? 'bg-emerald-500' : 'bg-rose-500'}`}
                                    style={{ width: `${passRate}%` }}
                                  />
                                </div>
                              </div>
                              {getStatusBadge(r.status)}
                            </div>
                          </div>

                          {/* Nested Resources Evaluated under this Rule */}
                          {isExpanded && (
                            <div className="px-6 py-3 bg-slate-50/60 dark:bg-slate-800/30 border-t border-slate-100 dark:border-slate-800 space-y-2">
                              <p className="text-[11px] font-bold uppercase tracking-wider text-slate-400">
                                Evaluated Resources ({r.checks.length} checks)
                              </p>
                              <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                                {r.checks.map((chk, idx) => (
                                  <div
                                    key={idx}
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      setSelectedFinding({
                                        ...chk,
                                        rule_id: chk.rule_id || r.rule_id,
                                        check_id: chk.check_id || r.check_id || r.rule_id,
                                        provider_name: chk.provider_name || currentScan?.provider_name,
                                        integration_id: chk.integration_id || currentScan?.integration_id,
                                        scan_id: chk.scan_id || currentScan?.id,
                                        title: r.title,
                                        description: r.description,
                                        severity: r.severity,
                                        control_family: r.control_family,
                                      });
                                    }}
                                    className="p-2.5 rounded-lg border border-slate-200 dark:border-slate-700/60 bg-white dark:bg-slate-800 flex items-center justify-between hover:border-indigo-400 cursor-pointer text-xs"
                                  >
                                    <div className="flex items-center gap-2 min-w-0">
                                      <Server className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                                      <span className="font-semibold text-slate-800 dark:text-slate-200 truncate">
                                        {chk.resource_name}
                                      </span>
                                    </div>
                                    <div className="flex items-center gap-2">
                                      {getStatusBadge(chk.status, chk.is_remediated)}
                                      <Eye className="w-3.5 h-3.5 text-slate-400 hover:text-indigo-500" />
                                    </div>
                                  </div>
                                ))}
                              </div>
                            </div>
                          )}
                        </div>
                      );
                    })
                  )}
                </div>

                {byRules.length > 0 && (
                  <PaginationControls
                    currentPage={rulesPage}
                    pageSize={rulesPageSize}
                    totalItems={byRules.length}
                    onPageChange={setRulesPage}
                    onPageSizeChange={setRulesPageSize}
                    pageSizeOptions={[10, 20, 50]}
                    itemLabel="rules"
                  />
                )}
              </div>
            )}

            {/* VIEW MODE 2: BY RESOURCES (Grouped by Asset / Virtual Machine / Host) */}
            {viewMode === 'resources' && (
              <div>
                <div className="divide-y divide-slate-100 dark:divide-slate-800">
                  {byResources.length === 0 ? (
                    <div className="p-8 text-center text-sm text-slate-400">No resources matching filters.</div>
                  ) : (
                    paginatedResources.map((res) => {
                      const isExpanded = expandedRow === res.resource_name;
                      const passRate = Math.round((res.passed_checks / max1(res.total_checks)) * 100);

                      return (
                        <div key={res.resource_name} className="transition-colors">
                          <div
                            onClick={() => setExpandedRow(isExpanded ? null : res.resource_name)}
                            className="p-4 flex items-center justify-between hover:bg-slate-50/70 dark:hover:bg-slate-800/40 cursor-pointer"
                          >
                            <div className="flex items-center gap-3 min-w-0">
                              <button className="text-slate-400 hover:text-slate-600">
                                <ChevronRight className={`w-4 h-4 transition-transform ${isExpanded ? 'rotate-90' : ''}`} />
                              </button>
                              <div className="w-8 h-8 rounded-lg bg-indigo-50 dark:bg-indigo-950/60 text-indigo-600 dark:text-indigo-400 flex items-center justify-center border border-indigo-100 dark:border-indigo-900/50">
                                {getCategoryIcon(getResourceIconType(res.resource_type))}
                              </div>
                              <div className="min-w-0">
                                <p className="font-bold text-xs text-slate-900 dark:text-white truncate">
                                  {res.resource_name}
                                </p>
                                <span className="text-[10px] text-slate-400 font-mono">
                                  Type: {res.resource_type}
                                </span>
                              </div>
                            </div>

                            <div className="flex items-center gap-4 shrink-0">
                              <div className="text-right">
                                <span className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                                  {res.passed_checks} / {res.total_checks} Pass ({passRate}%)
                                </span>
                                <div className="w-24 h-1.5 rounded-full bg-slate-200 dark:bg-slate-700 mt-1 overflow-hidden">
                                  <div
                                    className={`h-full ${passRate >= 70 ? 'bg-emerald-500' : 'bg-amber-500'}`}
                                    style={{ width: `${passRate}%` }}
                                  />
                                </div>
                              </div>
                              {res.failed_checks === 0 ? getStatusBadge('PASS') : getStatusBadge('FAIL')}
                            </div>
                          </div>

                          {/* Nested Rules Evaluated on this Asset */}
                          {isExpanded && (
                            <div className="px-6 py-3 bg-slate-50/60 dark:bg-slate-800/30 border-t border-slate-100 dark:border-slate-800 space-y-2">
                              <p className="text-[11px] font-bold uppercase tracking-wider text-slate-400">
                                Security Controls on {res.resource_name} ({res.checks.length} checks)
                              </p>
                              <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                                {res.checks.map((chk, idx) => (
                                  <div
                                    key={idx}
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      setSelectedFinding({
                                        ...chk,
                                        provider_name: chk.provider_name || currentScan?.provider_name,
                                        integration_id: chk.integration_id || currentScan?.integration_id,
                                        scan_id: chk.scan_id || currentScan?.id,
                                        resource_name: res.resource_name,
                                        resource_id: chk.resource_id || res.resource_id,
                                        resource_type: res.resource_type,
                                      });
                                    }}
                                    className="p-2.5 rounded-lg border border-slate-200 dark:border-slate-700/60 bg-white dark:bg-slate-800 flex items-center justify-between hover:border-indigo-400 cursor-pointer text-xs"
                                  >
                                    <div className="min-w-0 pr-2">
                                      <span className="font-mono font-bold text-[11px] text-indigo-600 dark:text-indigo-400">
                                        {chk.check_id && chk.check_id !== chk.rule_id ? chk.check_id : chk.rule_id}
                                      </span>
                                      <p className="font-semibold text-slate-800 dark:text-slate-200 truncate mt-0.5">
                                        {chk.title}
                                      </p>
                                    </div>
                                    <div className="flex items-center gap-2 shrink-0">
                                      {getStatusBadge(chk.status, chk.is_remediated)}
                                      <Eye className="w-3.5 h-3.5 text-slate-400 hover:text-indigo-500" />
                                    </div>
                                  </div>
                                ))}
                              </div>
                            </div>
                          )}
                        </div>
                      );
                    })
                  )}
                </div>

                {byResources.length > 0 && (
                  <PaginationControls
                    currentPage={resourcesPage}
                    pageSize={resourcesPageSize}
                    totalItems={byResources.length}
                    onPageChange={setResourcesPage}
                    onPageSizeChange={setResourcesPageSize}
                    pageSizeOptions={[10, 20, 50]}
                    itemLabel="resources"
                  />
                )}
              </div>
            )}

            {/* VIEW MODE 3: ALL CHECKS (Flat Table View) */}
            {viewMode === 'checks' && (
              <div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-sm">
                    <thead className="bg-slate-50 dark:bg-slate-800/50 border-b border-slate-200 dark:border-slate-800 text-xs uppercase tracking-wider text-slate-500 dark:text-slate-400 font-semibold">
                      <tr>
                        <th className="px-5 py-3.5">Severity</th>
                        <th className="px-5 py-3.5">Control / Rule</th>
                        <th className="px-5 py-3.5">Target Resource</th>
                        <th className="px-5 py-3.5">Status</th>
                        <th className="px-5 py-3.5">Observed Finding / Evidence</th>
                        <th className="px-5 py-3.5 text-right">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                      {findingsData.items.map((item, idx) => (
                        <tr
                          key={item.finding_id || idx}
                          onClick={() => setSelectedFinding(item)}
                          className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40 transition-colors cursor-pointer"
                        >
                          <td className="px-5 py-4 whitespace-nowrap">{getSeverityBadge(item.severity)}</td>
                          <td className="px-5 py-4 max-w-xs">
                            <div className="font-mono font-bold text-xs text-indigo-600 dark:text-indigo-400">
                              {item.rule_id}
                            </div>
                            {item.check_id && item.check_id !== item.rule_id && (
                              <div className="font-mono text-[10px] text-slate-500 dark:text-slate-400 truncate">
                                {item.check_id}
                              </div>
                            )}
                            <p className="text-xs font-semibold text-slate-900 dark:text-white line-clamp-1 mt-0.5">
                              {item.title}
                            </p>
                            <span className="inline-block text-[10px] text-slate-400 dark:text-slate-500 mt-0.5">
                              Family: {item.control_family}
                            </span>
                          </td>
                          <td className="px-5 py-4 whitespace-nowrap">
                            <div className="flex items-center gap-2">
                              <Server className="w-4 h-4 text-slate-400 shrink-0" />
                              <div className="min-w-0">
                                <p className="font-semibold text-xs text-slate-900 dark:text-white truncate max-w-[160px]">
                                  {item.resource_name}
                                </p>
                                <span className="text-[10px] text-slate-400 dark:text-slate-500 font-mono">
                                  {item.resource_type}
                                </span>
                              </div>
                            </div>
                          </td>
                          <td className="px-5 py-4 whitespace-nowrap">{getStatusBadge(item.status, item.is_remediated)}</td>
                          <td className="px-5 py-4 text-xs text-slate-600 dark:text-slate-300 max-w-sm">
                            <p className="line-clamp-2 font-mono text-[11px]">
                              {item.reason || 'Audit check evaluated.'}
                            </p>
                          </td>
                          <td className="px-5 py-4 text-right whitespace-nowrap" onClick={(e) => e.stopPropagation()}>
                            {item.status === 'FAIL' ? (
                              item.remediation_mode === 'guided' ? (
                                <button
                                  type="button"
                                  onClick={() => setSelectedFinding(item)}
                                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-amber-50 dark:bg-amber-950/40 border border-amber-300 dark:border-amber-800 text-amber-700 dark:text-amber-300 hover:bg-amber-600 hover:text-white dark:hover:bg-amber-600 dark:hover:text-white text-xs font-semibold shadow-xs transition-all cursor-pointer"
                                  title="Guided Manual Runbook Required"
                                >
                                  <BookOpen className="w-3.5 h-3.5" />
                                  <span>Guided Runbook</span>
                                </button>
                              ) : (
                                <button
                                  type="button"
                                  onClick={() => setSelectedFinding(item)}
                                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-indigo-50 dark:bg-indigo-950/60 border border-indigo-200 dark:border-indigo-800 text-indigo-600 dark:text-indigo-400 hover:bg-indigo-600 hover:text-white dark:hover:bg-indigo-600 dark:hover:text-white text-xs font-semibold shadow-xs transition-all cursor-pointer"
                                  title="Automated 1-Click Fix Available"
                                >
                                  <Sparkles className="w-3.5 h-3.5" />
                                  <span>AI Fix</span>
                                </button>
                              )
                            ) : (
                              <button
                                type="button"
                                onClick={() => setSelectedFinding(item)}
                                className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-700 dark:text-slate-200 hover:text-indigo-600 dark:hover:text-indigo-400 text-xs font-semibold shadow-xs transition-colors cursor-pointer"
                              >
                                <Eye className="w-3.5 h-3.5" />
                                <span>Inspect</span>
                              </button>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                {findingsData.total > 0 && (
                  <PaginationControls
                    currentPage={page}
                    pageSize={pageSize}
                    totalItems={findingsData.total}
                    onPageChange={setPage}
                    onPageSizeChange={setPageSize}
                    pageSizeOptions={[10, 25, 50, 100]}
                    itemLabel="checks"
                  />
                )}
              </div>
            )}
          </>
        )}
      </div>
      </>
      )}

      {/* ============================================================== */}
      {/* 3. POSTURE DRIFT & BASELINE VIEW (Dedicated Workspace)          */}
      {/* ============================================================== */}
      {viewMode === 'drift' && (
        <div className="space-y-5">
          {loadingDrift || !driftData ? (
            <div className="py-16 text-center space-y-3 rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-8 shadow-sm">
              <Loader2 className="w-8 h-8 animate-spin text-amber-500 mx-auto" />
              <p className="text-xs text-slate-500 font-semibold">
                Diffing current scan against baseline...
              </p>
            </div>
          ) : !driftData?.has_previous_scan ? (
            <div className="p-8 rounded-2xl border border-indigo-200 dark:border-indigo-900/60 bg-indigo-50/50 dark:bg-indigo-950/20 text-center space-y-3 max-w-xl mx-auto my-6">
              <div className="w-12 h-12 rounded-2xl bg-indigo-100 dark:bg-indigo-900/50 text-indigo-600 dark:text-indigo-400 flex items-center justify-center mx-auto shadow-sm">
                <History className="w-6 h-6" />
              </div>
              <h3 className="text-base font-bold text-slate-900 dark:text-white">
                Initial Baseline Established ({driftData?.current_scan?.scan_name || driftData?.current_scan?.integration_name || 'Baseline Run'})
              </h3>
              <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                {driftData?.message ||
                  'This is the very first completed scan for this cloud environment. When future scans run, any newly broken security checks (regressions) or fixes (remediations) will automatically be tracked and highlighted here.'}
              </p>
            </div>
          ) : (
            <>
              {/* 4 KPI Cards for Drift (Placed ABOVE, matching Findings view) */}
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3.5">
                <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-2xs">
                  <p className="text-[11px] font-medium text-slate-500 dark:text-slate-400 uppercase tracking-wider">
                    New Regressions (Drift)
                  </p>
                  <div className="mt-1 flex items-baseline justify-between">
                    <span className="text-2xl font-bold text-rose-600 dark:text-rose-400">
                      {driftData.summary.regressions_count}
                    </span>
                    <AlertTriangle className="w-4 h-4 text-rose-500" />
                  </div>
                  <p className="text-[10px] text-slate-400 dark:text-slate-500 mt-1">Controls degraded from PASS ➔ FAIL</p>
                </div>

                <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-2xs">
                  <p className="text-[11px] font-medium text-slate-500 dark:text-slate-400 uppercase tracking-wider">
                    Remediated (Fixed)
                  </p>
                  <div className="mt-1 flex items-baseline justify-between">
                    <span className="text-2xl font-bold text-emerald-600 dark:text-emerald-400">
                      {driftData.summary.remediated_count}
                    </span>
                    <CheckCircle2 className="w-4 h-4 text-emerald-500" />
                  </div>
                  <p className="text-[10px] text-slate-400 dark:text-slate-500 mt-1">Controls recovered from FAIL ➔ PASS</p>
                </div>

                <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-2xs">
                  <p className="text-[11px] font-medium text-slate-500 dark:text-slate-400 uppercase tracking-wider">
                    Posture Velocity
                  </p>
                  <div className="mt-1 flex items-baseline justify-between">
                    <span
                      className={`text-2xl font-bold ${
                        driftData.summary.score_delta > 0
                          ? 'text-emerald-600 dark:text-emerald-400'
                          : driftData.summary.score_delta < 0
                          ? 'text-rose-600 dark:text-rose-400'
                          : 'text-slate-700 dark:text-slate-300'
                      }`}
                    >
                      {driftData.summary.score_delta > 0 ? `+${driftData.summary.score_delta}%` : `${driftData.summary.score_delta}%`}
                    </span>
                    {driftData.summary.score_delta >= 0 ? (
                      <TrendingUp className="w-4 h-4 text-emerald-500" />
                    ) : (
                      <TrendingDown className="w-4 h-4 text-rose-500" />
                    )}
                  </div>
                  <p className="text-[10px] text-slate-400 dark:text-slate-500 mt-1">Net compliance score change</p>
                </div>

                <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-2xs">
                  <p className="text-[11px] font-medium text-slate-500 dark:text-slate-400 uppercase tracking-wider">
                    Persistent Debt
                  </p>
                  <div className="mt-1 flex items-baseline justify-between">
                    <span className="text-2xl font-bold text-slate-800 dark:text-slate-200">
                      {driftData.summary.persistent_fail_count}
                    </span>
                    <Clock className="w-4 h-4 text-slate-400" />
                  </div>
                  <p className="text-[10px] text-slate-400 dark:text-slate-500 mt-1">Unchanged failing checks</p>
                </div>
              </div>

              {/* Drift Baseline Comparison Header */}
              <div className="p-5 sm:p-6 rounded-2xl border border-slate-200/90 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-sm flex flex-col xl:flex-row xl:items-center justify-between gap-5 sm:gap-6">
                <div className="space-y-2 shrink-0">
                  <div className="flex flex-wrap items-center gap-2.5">
                    {driftData.previous_scan?.is_immediate_previous ? (
                      <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-lg text-xs font-bold bg-amber-100 text-amber-900 dark:bg-amber-950/70 dark:text-amber-300 border border-amber-200/80 dark:border-amber-800/80 shadow-xs">
                        <Zap className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400" />
                        Immediate Scan Delta
                      </span>
                    ) : driftData.previous_scan?.is_initial_benchmark ? (
                      <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-lg text-xs font-bold bg-indigo-100 text-indigo-900 dark:bg-indigo-950/70 dark:text-indigo-300 border border-indigo-200/80 dark:border-indigo-800/80 shadow-xs">
                        <History className="w-3.5 h-3.5 text-indigo-600 dark:text-indigo-400" />
                        Benchmark Baseline Delta
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-lg text-xs font-bold bg-purple-100 text-purple-900 dark:bg-purple-950/70 dark:text-purple-300 border border-purple-200/80 dark:border-purple-800/80 shadow-xs">
                        <Clock className="w-3.5 h-3.5 text-purple-600 dark:text-purple-400" />
                        Historical Baseline Comparison
                      </span>
                    )}
                    <span className="text-xs font-semibold text-slate-500 dark:text-slate-400">
                      {driftData.current_scan?.integration_name || 'Cloud Integration'}
                    </span>
                  </div>
                  <div className="flex flex-wrap items-baseline gap-x-2.5 gap-y-1 text-sm sm:text-base font-bold text-slate-900 dark:text-white">
                    <span className="text-slate-500 dark:text-slate-400 font-semibold text-xs sm:text-sm">Target:</span>
                    <span className="text-indigo-600 dark:text-indigo-400 font-extrabold">{driftData.current_scan?.scan_name || 'Current Run'}</span>
                    <span className="text-xs sm:text-sm font-semibold text-slate-500">({driftData.current_scan?.score ?? 0}%)</span>
                    <span className="mx-1 text-slate-300 dark:text-slate-600 font-normal">vs</span>
                    <span className="text-slate-500 dark:text-slate-400 font-semibold text-xs sm:text-sm">Baseline:</span>
                    <span className="text-amber-600 dark:text-amber-400 font-extrabold">{driftData.previous_scan?.scan_name || 'Baseline Run'}</span>
                    <span className="text-xs sm:text-sm font-semibold text-slate-500">({driftData.previous_scan?.score ?? 0}%)</span>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2.5 pt-3 xl:pt-0 border-t xl:border-t-0 border-slate-100 dark:border-slate-800/60 justify-start xl:justify-end">
                  {/* Quick Preset Pills */}
                  {driftData.available_baselines?.length > 1 && (
                    <div className="inline-flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800/80 rounded-xl border border-slate-200/80 dark:border-slate-700/60 shadow-2xs">
                      {driftData.available_baselines.find((b) => b.is_immediate_previous) && (
                        <button
                          type="button"
                          onClick={() => {
                            const imm = driftData.available_baselines.find((b) => b.is_immediate_previous);
                            if (imm) {
                              setSelectedBaselineId(imm.id);
                              const currId = selectedScanId || driftData.current_scan?.id || findingsData.scan?.id;
                              fetchDrift(currId, imm.id);
                            }
                          }}
                          className={`px-3 py-1.5 rounded-lg text-xs font-bold transition-all cursor-pointer ${
                            driftData.previous_scan?.is_immediate_previous
                              ? 'bg-amber-500 text-white shadow-xs'
                              : 'text-slate-700 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white hover:bg-white dark:hover:bg-slate-700/60'
                          }`}
                        >
                          ⚡ Immediate Prior
                        </button>
                      )}

                      {driftData.available_baselines.find((b) => b.is_initial_benchmark) && (
                        <button
                          type="button"
                          onClick={() => {
                            const bench = driftData.available_baselines.find((b) => b.is_initial_benchmark);
                            if (bench) {
                              setSelectedBaselineId(bench.id);
                              const currId = selectedScanId || driftData.current_scan?.id || findingsData.scan?.id;
                              fetchDrift(currId, bench.id);
                            }
                          }}
                          className={`px-3 py-1.5 rounded-lg text-xs font-bold transition-all cursor-pointer ${
                            driftData.previous_scan?.is_initial_benchmark
                              ? 'bg-indigo-600 text-white shadow-xs'
                              : 'text-slate-700 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white hover:bg-white dark:hover:bg-slate-700/60'
                          }`}
                        >
                          🏛️ Initial Benchmark
                        </button>
                      )}
                    </div>
                  )}

                  {/* Baseline Dropdown */}
                  {driftData.available_baselines?.length > 1 && (
                    <select
                      value={driftData.previous_scan?.id || ''}
                      onChange={(e) => {
                        const bId = parseInt(e.target.value, 10);
                        setSelectedBaselineId(bId);
                        const currId = selectedScanId || driftData.current_scan?.id || findingsData.scan?.id;
                        fetchDrift(currId, bId);
                      }}
                      className="h-9 px-3 py-1.5 text-xs font-semibold rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-xs focus:outline-none focus:ring-2 focus:ring-amber-500/20 cursor-pointer min-w-[200px]"
                    >
                      {driftData.available_baselines.map((b) => (
                        <option key={b.id} value={b.id}>
                          {b.scan_name || 'Baseline Run'} ({b.score}%)
                          {b.is_immediate_previous ? ' – Immediate Previous' : ''}
                          {b.is_initial_benchmark ? ' – Benchmark Baseline' : ''}
                        </option>
                      ))}
                    </select>
                  )}

                  {/* Export Drift CSV */}
                  <button
                    type="button"
                    onClick={handleExportDriftCsv}
                    disabled={isExportingDrift}
                    className="h-9 inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 hover:bg-slate-50 dark:hover:bg-slate-700 text-xs font-semibold text-slate-700 dark:text-slate-200 cursor-pointer shadow-xs transition-colors disabled:opacity-50"
                  >
                    {isExportingDrift ? (
                      <Loader2 className="w-3.5 h-3.5 animate-spin text-emerald-500" />
                    ) : (
                      <Download className="w-3.5 h-3.5 text-emerald-500" />
                    )}
                    <span>Export CSV</span>
                  </button>

                  {/* Refresh Button */}
                  <button
                    type="button"
                    onClick={() => {
                      const currId = selectedScanId || driftData.current_scan?.id || findingsData.scan?.id;
                      fetchDrift(currId, selectedBaselineId);
                    }}
                    className="h-9 inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 hover:bg-slate-50 dark:hover:bg-slate-700 text-xs font-semibold text-slate-700 dark:text-slate-200 cursor-pointer shadow-xs"
                    title="Re-check Drift"
                  >
                    <RotateCcw className="w-3.5 h-3.5" />
                    <span className="hidden sm:inline">Refresh</span>
                  </button>
                </div>
              </div>

              {/* Scope Change Banner */}
              {driftData.summary?.new_resources_count > 0 && (
                <div className="p-3.5 rounded-xl border border-sky-200 dark:border-sky-900/60 bg-sky-50/60 dark:bg-sky-950/30 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs">
                  <div className="flex items-center gap-2.5">
                    <span className="px-2 py-0.5 rounded-md bg-sky-100 dark:bg-sky-900/50 text-sky-700 dark:text-sky-300 font-bold text-xs shrink-0">
                      🆕 +{driftData.summary.new_resources_count} New Asset Discovered
                    </span>
                    <span className="text-slate-700 dark:text-slate-300">
                      Added: <strong className="font-semibold text-slate-900 dark:text-white">{driftData.summary.new_resources.join(', ')}</strong> ({driftData.summary.new_checks_count} new security checks evaluated)
                    </span>
                  </div>
                  <span className="font-bold text-sky-700 dark:text-sky-400 shrink-0">
                    Baseline Expanded
                  </span>
                </div>
              )}

              {/* Drift Filter & Search Toolbar */}
              <div className="p-3.5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-xs flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => setDriftFilter('ALL')}
                    className={`px-3 py-1.5 rounded-lg text-xs font-semibold cursor-pointer transition-colors ${
                      driftFilter === 'ALL'
                        ? 'bg-slate-900 text-white dark:bg-white dark:text-slate-900 shadow-xs'
                        : 'bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-400 hover:bg-slate-200 dark:hover:bg-slate-700'
                    }`}
                  >
                    All Changes ({driftData.all_changes.length})
                  </button>
                  <button
                    type="button"
                    onClick={() => setDriftFilter('REGRESSIONS')}
                    className={`px-3 py-1.5 rounded-lg text-xs font-semibold cursor-pointer transition-colors ${
                      driftFilter === 'REGRESSIONS'
                        ? 'bg-rose-600 text-white shadow-xs'
                        : 'bg-rose-50 text-rose-700 dark:bg-rose-950/60 dark:text-rose-400 hover:bg-rose-100'
                    }`}
                  >
                    🔴 Regressions ({driftData.regressions.length})
                  </button>
                  <button
                    type="button"
                    onClick={() => setDriftFilter('REMEDIATED')}
                    className={`px-3 py-1.5 rounded-lg text-xs font-semibold cursor-pointer transition-colors ${
                      driftFilter === 'REMEDIATED'
                        ? 'bg-emerald-600 text-white shadow-xs'
                        : 'bg-emerald-50 text-emerald-700 dark:bg-emerald-950/60 dark:text-emerald-400 hover:bg-emerald-100'
                    }`}
                  >
                    🟢 Remediated ({driftData.remediated.length})
                  </button>
                </div>

                <div className="relative w-full sm:w-72">
                  <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-3.5 h-3.5 text-slate-400" />
                  <input
                    type="text"
                    placeholder="Filter drift changes..."
                    value={driftSearch}
                    onChange={(e) => setDriftSearch(e.target.value)}
                    className="w-full pl-8 pr-3 py-1.5 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800 text-slate-900 dark:text-white placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-amber-500/20"
                  />
                </div>
              </div>

              {/* Drift Table */}
              <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-sm overflow-hidden">
                {filteredDriftChanges.length === 0 ? (
                  <div className="p-8 text-center space-y-3 max-w-xl mx-auto my-4">
                    <div className="w-12 h-12 rounded-2xl bg-emerald-100 dark:bg-emerald-900/60 text-emerald-600 dark:text-emerald-400 flex items-center justify-center mx-auto shadow-sm">
                      <CheckCircle2 className="w-7 h-7" />
                    </div>
                    <h4 className="text-base font-bold text-slate-900 dark:text-white">
                      {driftData.all_changes.length === 0 ? 'No Configuration Drift Detected' : 'No Changes Match Search'}
                    </h4>
                    <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                      {driftData.all_changes.length === 0
                        ? `All evaluated security controls on existing resources match the baseline (${driftData.previous_scan?.scan_name || 'Prior Run'}). No existing security controls were degraded.`
                        : 'Try clearing your search query or switching filters above.'}
                    </p>
                  </div>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-sm">
                      <thead className="bg-slate-50 dark:bg-slate-800/50 border-b border-slate-200 dark:border-slate-800 text-xs uppercase tracking-wider text-slate-500 dark:text-slate-400 font-semibold">
                        <tr>
                          <th className="px-5 py-3.5">Change Type</th>
                          <th className="px-5 py-3.5">Target Resource</th>
                          <th className="px-5 py-3.5">Security Rule</th>
                          <th className="px-5 py-3.5">Posture Transition</th>
                          <th className="px-5 py-3.5">Severity</th>
                          <th className="px-5 py-3.5">Observed Finding / Evidence</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                        {filteredDriftChanges.map((c, idx) => (
                          <tr key={idx} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40 transition-colors">
                            <td className="px-5 py-4 whitespace-nowrap">
                              {c.change_type === 'REGRESSION' ? (
                                <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded text-xs font-bold bg-rose-50 text-rose-700 dark:bg-rose-950/60 dark:text-rose-400 border border-rose-200 dark:border-rose-800">
                                  <AlertTriangle className="w-3 h-3 text-rose-500" />
                                  <span>Drift (Regression)</span>
                                </span>
                              ) : (
                                <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded text-xs font-bold bg-emerald-50 text-emerald-700 dark:bg-emerald-950/60 dark:text-emerald-400 border border-emerald-200 dark:border-emerald-800">
                                  <CheckCircle2 className="w-3 h-3 text-emerald-500" />
                                  <span>Remediated (Fixed)</span>
                                </span>
                              )}
                            </td>
                            <td className="px-5 py-4 whitespace-nowrap">
                              <div className="flex items-center gap-2">
                                <Server className="w-4 h-4 text-slate-400 shrink-0" />
                                <div>
                                  <p className="font-semibold text-xs text-slate-900 dark:text-white">
                                    {c.resource_name}
                                  </p>
                                  <span className="text-[10px] text-slate-400 font-mono">
                                    {c.resource_type}
                                  </span>
                                </div>
                              </div>
                            </td>
                            <td className="px-5 py-4 max-w-xs">
                              <div className="font-mono font-bold text-xs text-indigo-600 dark:text-indigo-400">
                                {c.rule_id}
                              </div>
                              <p className="text-xs font-semibold text-slate-900 dark:text-white line-clamp-1 mt-0.5">
                                {c.title}
                              </p>
                            </td>
                            <td className="px-5 py-4 whitespace-nowrap">
                              <div className="flex items-center gap-1.5 text-xs font-bold font-mono">
                                <span className={`px-2 py-0.5 rounded ${
                                  c.previous_status === 'PASS'
                                    ? 'bg-emerald-50 text-emerald-700 dark:bg-emerald-950/60 dark:text-emerald-400'
                                    : 'bg-rose-50 text-rose-700 dark:bg-rose-950/60 dark:text-rose-400'
                                }`}>
                                  {c.previous_status}
                                </span>
                                <ArrowRight className="w-3.5 h-3.5 text-slate-400" />
                                <span className={`px-2 py-0.5 rounded ${
                                  c.current_status === 'PASS'
                                    ? 'bg-emerald-50 text-emerald-700 dark:bg-emerald-950/60 dark:text-emerald-400'
                                    : 'bg-rose-50 text-rose-700 dark:bg-rose-950/60 dark:text-rose-400'
                                }`}>
                                  {c.current_status}
                                </span>
                              </div>
                            </td>
                            <td className="px-5 py-4 whitespace-nowrap">
                              {getSeverityBadge(c.severity)}
                            </td>
                            <td className="px-5 py-4 text-xs max-w-md">
                              <div className="p-2 rounded-lg bg-slate-50 dark:bg-slate-800/70 border border-slate-200 dark:border-slate-700/60 font-mono text-[11px] text-slate-700 dark:text-slate-300">
                                {c.reason || 'State delta observed between scans.'}
                              </div>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </>
          )}
        </div>
      )}

      {/* ============================================================== */}
      {/* REMEDIATION & FINDING DETAIL SLIDE-OVER DRAWER                 */}
      {/* ============================================================== */}
      <RemediationDrawer
        finding={selectedFinding ? {
          ...selectedFinding,
          integration_id: selectedFinding.integration_id || findingsData?.scan?.integration_id || (integrationIdParam ? parseInt(integrationIdParam, 10) : 4),
          scan_id: selectedFinding.scan_id || findingsData?.scan?.id || (scanIdParam ? parseInt(scanIdParam, 10) : null),
        } : null}
        isOpen={!!selectedFinding}
        onClose={() => {
          setSelectedFinding(null);
          fetchFindings();
        }}
        onRemediationApplied={handleRemediationApplied}
      />

      {/* Mute Modal */}
      {muteModalOpen && selectedFinding && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/60 backdrop-blur-sm">
          <div className="relative w-full max-w-md rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-2xl p-6 space-y-4">
            <h3 className="text-base font-bold text-slate-900 dark:text-white flex items-center gap-2">
              <BellOff className="w-5 h-5 text-purple-600 dark:text-purple-400" />
              Mute Compliance Finding
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Suppress rule <span className="font-mono font-bold text-indigo-600">{selectedFinding.rule_id}</span> on{' '}
              <span className="font-semibold text-slate-800 dark:text-slate-200">{selectedFinding.resource_name}</span> from failing your compliance score.
            </p>

            <form onSubmit={handleMuteSubmit} className="space-y-4">
              <div>
                <label className="block text-xs font-bold text-slate-700 dark:text-slate-300 uppercase tracking-wider mb-1">
                  Reason for Exception
                </label>
                <select
                  value={muteReason}
                  onChange={(e) => setMuteReason(e.target.value)}
                  className="w-full px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-900 dark:text-white"
                >
                  <option value="Risk Accepted">Risk Accepted (Business Justification)</option>
                  <option value="Compensating Control">Compensating Control in Place</option>
                  <option value="False Positive">False Positive / Inapplicable</option>
                  <option value="Scheduled Maintenance">Scheduled Maintenance / Pending Migration</option>
                </select>
              </div>

              <div>
                <label className="block text-xs font-bold text-slate-700 dark:text-slate-300 uppercase tracking-wider mb-1">
                  Justification Notes (Optional)
                </label>
                <textarea
                  rows={3}
                  placeholder="Explain why this rule is suppressed..."
                  value={muteDescription}
                  onChange={(e) => setMuteDescription(e.target.value)}
                  className="w-full px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-900 dark:text-white placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-indigo-500/20"
                />
              </div>

              <div className="pt-2 flex items-center justify-end gap-2.5">
                <button
                  type="button"
                  onClick={() => setMuteModalOpen(false)}
                  disabled={muting}
                  className="px-3.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 text-xs font-semibold text-slate-700 dark:text-slate-200"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={muting}
                  className="px-4 py-1.5 rounded-lg bg-purple-600 hover:bg-purple-700 text-white text-xs font-semibold shadow-sm transition-all"
                >
                  {muting ? 'Muting...' : 'Confirm Mute'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};

function max1(num) {
  return Math.max(1, num || 0);
}

export default FindingsPage;