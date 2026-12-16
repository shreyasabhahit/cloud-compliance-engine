import React, { useEffect, useState } from 'react';
import {
  BookOpen,
  Search,
  Download,
  Sparkles,
  ChevronRight,
  Copy,
  Check,
  Loader2,
  ExternalLink,
  ShieldCheck,
  Terminal,
  RotateCcw,
} from 'lucide-react';
import api from '../api/client';

export const ChecksCatalogPage = () => {
  const [provider, setProvider] = useState('all');
  const [modeFilter, setModeFilter] = useState('all');
  const [severityFilter, setSeverityFilter] = useState('all');
  const [searchTerm, setSearchTerm] = useState('');
  const [data, setData] = useState({ summary: {}, total: 0, items: [] });
  const [loading, setLoading] = useState(true);
  const [expandedKey, setExpandedKey] = useState(null);
  const [copiedId, setCopiedId] = useState(null);
  const [exporting, setExporting] = useState(null);

  const fetchCatalog = async () => {
    setLoading(true);
    try {
      const params = new URLSearchParams();
      params.append('provider', provider);
      if (modeFilter !== 'all') params.append('mode', modeFilter);
      if (severityFilter !== 'all') params.append('severity', severityFilter);
      if (searchTerm.trim()) params.append('search', searchTerm.trim());

      const res = await api.get(`/api/v1/compliance/catalog?${params.toString()}`);
      setData(res.data || { summary: {}, total: 0, items: [] });
    } catch (err) {
      console.error('Failed to load checks catalog:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    const timer = setTimeout(() => {
      fetchCatalog();
    }, 200);
    return () => clearTimeout(timer);
  }, [provider, modeFilter, severityFilter, searchTerm]);

  const handleExport = async (fmt) => {
    setExporting(fmt);
    try {
      const params = new URLSearchParams();
      params.append('provider', provider);
      if (modeFilter !== 'all') params.append('mode', modeFilter);
      if (severityFilter !== 'all') params.append('severity', severityFilter);
      if (searchTerm.trim()) params.append('search', searchTerm.trim());
      params.append('format', fmt);

      const res = await api.get(`/api/v1/compliance/catalog/export?${params.toString()}`, {
        responseType: 'blob',
      });
      const blob = new Blob([res.data]);
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      const ext = fmt === 'md' ? 'md' : fmt === 'json' ? 'json' : 'csv';
      a.download = `compliance_checks_catalog_${provider}.${ext}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => window.URL.revokeObjectURL(url), 1000);
    } catch (err) {
      console.error('Catalog export failed:', err);
    } finally {
      setExporting(null);
    }
  };

  const handleCopy = (id, text) => {
    navigator.clipboard.writeText(text || '');
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1800);
  };

  const getSeverityBadge = (sev) => {
    const s = (sev || 'medium').toLowerCase();
    const styles = {
      critical: 'bg-rose-100 text-rose-800 dark:bg-rose-950/70 dark:text-rose-300 border-rose-300 dark:border-rose-800',
      high: 'bg-amber-100 text-amber-800 dark:bg-amber-950/70 dark:text-amber-300 border-amber-300 dark:border-amber-800',
      medium: 'bg-yellow-100 text-yellow-800 dark:bg-yellow-950/70 dark:text-yellow-300 border-yellow-300 dark:border-yellow-800',
      low: 'bg-sky-100 text-sky-800 dark:bg-sky-950/70 dark:text-sky-300 border-sky-300 dark:border-sky-800',
    };
    return (
      <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold uppercase border ${styles[s] || styles.medium}`}>
        {s}
      </span>
    );
  };

  const summary = data.summary || {};

  return (
    <div className="space-y-6">
      {/* Header & Downloads */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white flex items-center gap-2.5">
            <BookOpen className="w-7 h-7 text-indigo-600 dark:text-indigo-400" />
            Checks &amp; Remediation Documentation Catalog
          </h1>
          <p className="text-sm text-slate-500 dark:text-slate-400 mt-1">
            Complete reference of all OpenStack &amp; VMware vSphere security checks, PASS/FAIL logic, CLI/PowerCLI fixes, and framework mappings.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {[
            { id: 'csv', label: 'Download CSV' },
            { id: 'md', label: 'Download Markdown' },
            { id: 'json', label: 'Download JSON' },
          ].map((btn) => (
            <button
              key={btn.id}
              type="button"
              onClick={() => handleExport(btn.id)}
              disabled={exporting === btn.id}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 hover:bg-slate-50 dark:hover:bg-slate-700 text-xs font-semibold text-slate-700 dark:text-slate-200 shadow-2xs transition-colors cursor-pointer disabled:opacity-50"
            >
              {exporting === btn.id ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin text-indigo-500" />
              ) : (
                <Download className="w-3.5 h-3.5 text-indigo-500" />
              )}
              <span>{btn.label}</span>
            </button>
          ))}
        </div>
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3.5">
        <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-2xs">
          <p className="text-[11px] font-medium text-slate-500 uppercase tracking-wider">Catalog Checks</p>
          <p className="text-2xl font-bold text-slate-900 dark:text-white mt-1">{summary.total ?? 0}</p>
          <p className="text-[10px] text-slate-400 mt-0.5">
            {summary.openstack_total ?? 0} OpenStack • {summary.vmware_total ?? 0} VMware
          </p>
        </div>
        <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-2xs">
          <p className="text-[11px] font-medium text-slate-500 uppercase tracking-wider">Automated 1-Click</p>
          <p className="text-2xl font-bold text-indigo-600 dark:text-indigo-400 mt-1">{summary.automated ?? 0}</p>
          <p className="text-[10px] text-slate-400 mt-0.5">Zero-reboot SDK remediation + rollback</p>
        </div>
        <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-2xs">
          <p className="text-[11px] font-medium text-slate-500 uppercase tracking-wider">Guided Runbooks</p>
          <p className="text-2xl font-bold text-amber-600 dark:text-amber-400 mt-1">{summary.guided ?? 0}</p>
          <p className="text-[10px] text-slate-400 mt-0.5">CLI / Horizon / vSphere steps</p>
        </div>
        <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-2xs">
          <p className="text-[11px] font-medium text-slate-500 uppercase tracking-wider">Matching Filters</p>
          <p className="text-2xl font-bold text-emerald-600 dark:text-emerald-400 mt-1">{data.total ?? 0}</p>
          <p className="text-[10px] text-slate-400 mt-0.5">Checks in current view</p>
        </div>
      </div>

      {/* Provider Tabs + Filter Toolbar */}
      <div className="p-3.5 rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-sm flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="flex items-center gap-1.5 bg-slate-100 dark:bg-slate-800 p-1 rounded-xl w-fit">
          {[
            { id: 'all', label: 'All Providers' },
            { id: 'openstack', label: 'OpenStack (38)' },
            { id: 'vmware', label: 'VMware vSphere 8.0 (156)' },
          ].map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setProvider(tab.id)}
              className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors cursor-pointer ${
                provider === tab.id
                  ? 'bg-white dark:bg-slate-900 text-indigo-600 dark:text-indigo-400 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-2 flex-1 lg:justify-end">
          <div className="relative flex-1 lg:max-w-xs">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-400" />
            <input
              type="text"
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              placeholder="Search check ID, CLI, framework..."
              className="w-full pl-9 pr-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800 text-slate-900 dark:text-white"
            />
          </div>

          <select
            value={modeFilter}
            onChange={(e) => setModeFilter(e.target.value)}
            className="h-9 px-3 text-xs font-semibold rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-800 dark:text-slate-200"
          >
            <option value="all">Mode: All</option>
            <option value="automated">Automated Fix</option>
            <option value="guided">Guided Runbook</option>
          </select>

          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="h-9 px-3 text-xs font-semibold rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-800 dark:text-slate-200"
          >
            <option value="all">Severity: All</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
        </div>
      </div>

      {/* Catalog List */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-sm overflow-hidden">
        {loading ? (
          <div className="p-12 text-center">
            <Loader2 className="w-7 h-7 animate-spin text-indigo-600 mx-auto" />
            <p className="text-xs text-slate-500 mt-2">Loading checks documentation...</p>
          </div>
        ) : data.items.length === 0 ? (
          <div className="p-10 text-center text-sm text-slate-400">No checks match your current filters.</div>
        ) : (
          <div className="divide-y divide-slate-100 dark:divide-slate-800">
            {data.items.map((item) => {
              const rowKey = `${item.provider}:${item.check_id}`;
              const isOpen = expandedKey === rowKey;
              return (
                <div key={rowKey} className="transition-colors">
                  <div
                    onClick={() => setExpandedKey(isOpen ? null : rowKey)}
                    className="p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3 hover:bg-slate-50/70 dark:hover:bg-slate-800/40 cursor-pointer"
                  >
                    <div className="flex items-start gap-3 min-w-0">
                      <ChevronRight className={`w-4 h-4 text-slate-400 mt-0.5 shrink-0 transition-transform ${isOpen ? 'rotate-90' : ''}`} />
                      <div className="min-w-0 space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                            item.provider === 'openstack'
                              ? 'bg-rose-50 text-rose-700 dark:bg-rose-950/60 dark:text-rose-300'
                              : 'bg-sky-50 text-sky-700 dark:bg-sky-950/60 dark:text-sky-300'
                          }`}>
                            {item.provider}
                          </span>
                          <span className="font-mono font-bold text-xs text-indigo-600 dark:text-indigo-400">
                            {item.check_id}
                          </span>
                          {getSeverityBadge(item.severity)}
                          <span className="text-[11px] text-slate-400">• {item.service}</span>
                        </div>
                        <p className="text-xs font-semibold text-slate-900 dark:text-white">{item.title}</p>
                        <p className="text-[11px] text-slate-500 dark:text-slate-400 line-clamp-1">{item.pass_fail_rule}</p>
                      </div>
                    </div>

                    <div className="flex items-center gap-2 shrink-0 pl-7 sm:pl-0">
                      {item.remediation_mode === 'automated' ? (
                        <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full text-[10px] font-bold uppercase bg-indigo-50 text-indigo-700 dark:bg-indigo-950/60 dark:text-indigo-300 border border-indigo-200 dark:border-indigo-800">
                          <Sparkles className="w-3 h-3" />
                          Automated
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full text-[10px] font-bold uppercase bg-amber-50 text-amber-700 dark:bg-amber-950/60 dark:text-amber-300 border border-amber-200 dark:border-amber-800">
                          <BookOpen className="w-3 h-3" />
                          Guided
                        </span>
                      )}
                    </div>
                  </div>

                  {isOpen && (
                    <div className="px-6 py-4 bg-slate-50/70 dark:bg-slate-800/30 border-t border-slate-100 dark:border-slate-800 space-y-3 text-xs">
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                        <div className="p-3 rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-1">
                          <p className="text-[10px] font-bold uppercase tracking-wider text-slate-400 flex items-center gap-1">
                            <ShieldCheck className="w-3.5 h-3.5 text-emerald-500" />
                            PASS / FAIL Evaluation Rule
                          </p>
                          <p className="text-slate-800 dark:text-slate-200 font-medium">{item.pass_fail_rule}</p>
                          {item.description && (
                            <p className="text-[11px] text-slate-500 dark:text-slate-400 pt-1">{item.description}</p>
                          )}
                        </div>

                        <div className="p-3 rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-1">
                          <p className="text-[10px] font-bold uppercase tracking-wider text-slate-400">Metadata &amp; Impact</p>
                          <p className="text-[11px] text-slate-600 dark:text-slate-300"><strong>Origin:</strong> {item.source_origin}</p>
                          <p className="text-[11px] text-slate-600 dark:text-slate-300"><strong>Resource Type:</strong> <span className="font-mono">{item.resource_type}</span></p>
                          <p className="text-[11px] text-slate-600 dark:text-slate-300">
                            <strong>Action ID:</strong> <span className="font-mono">{item.action_id}</span> • <strong>Downtime:</strong> {item.downtime ? 'Possible' : 'No'} • <strong>Reboot:</strong> {item.reboot_required ? 'Yes' : 'No'}
                          </p>
                          {item.impact_notes && (
                            <p className="text-[11px] text-slate-500 dark:text-slate-400">{item.impact_notes}</p>
                          )}
                        </div>
                      </div>

                      {item.cli_command && (
                        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-950 text-slate-200 p-3">
                          <div className="flex items-center justify-between mb-1.5">
                            <span className="text-[10px] font-bold uppercase tracking-wider text-slate-400 flex items-center gap-1">
                              <Terminal className="w-3.5 h-3.5 text-indigo-400" />
                              {item.provider === 'openstack' ? 'OpenStack CLI Command' : 'PowerCLI Command'}
                            </span>
                            <button
                              type="button"
                              onClick={() => handleCopy(rowKey, item.cli_command)}
                              className="inline-flex items-center gap-1 text-[11px] text-slate-400 hover:text-white cursor-pointer"
                            >
                              {copiedId === rowKey ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                              <span>{copiedId === rowKey ? 'Copied' : 'Copy'}</span>
                            </button>
                          </div>
                          <pre className="font-mono text-[11px] whitespace-pre-wrap overflow-x-auto">{item.cli_command}</pre>
                        </div>
                      )}

                      {item.rollback_command && (
                        <div className="flex items-start gap-2 text-[11px] text-slate-600 dark:text-slate-300">
                          <RotateCcw className="w-3.5 h-3.5 text-amber-500 shrink-0 mt-0.5" />
                          <span><strong>Rollback:</strong> <code className="font-mono">{item.rollback_command}</code></span>
                        </div>
                      )}

                      {item.framework_refs?.length > 0 && (
                        <div className="flex flex-wrap items-center gap-1.5 pt-1">
                          <span className="text-[10px] font-bold uppercase text-slate-400 mr-1">Frameworks:</span>
                          {item.framework_refs.map((ref) => (
                            <span key={ref} className="px-2 py-0.5 rounded bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 font-mono text-[10px] text-slate-600 dark:text-slate-300">
                              {ref}
                            </span>
                          ))}
                          {item.reference_url && (
                            <a
                              href={item.reference_url}
                              target="_blank"
                              rel="noreferrer"
                              className="ml-auto inline-flex items-center gap-1 text-[11px] text-indigo-600 dark:text-indigo-400 hover:underline"
                            >
                              <span>Reference Docs</span>
                              <ExternalLink className="w-3 h-3" />
                            </a>
                          )}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
};
