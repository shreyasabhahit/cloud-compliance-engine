import React, { useState, useEffect } from 'react';
import { Link } from 'react-router-dom';
import {
  Server,
  ShieldCheck,
  AlertTriangle,
  Clock,
  ArrowRight,
  Plus,
  CheckCircle2,
  FileText,
  Activity,
  Zap,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import api from '../api/client';

export const DashboardPage = () => {
  const { user } = useAuth();
  const [integrationsCount, setIntegrationsCount] = useState(0);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let isMounted = true;
    const fetchStats = async () => {
      try {
        const response = await api.get('/api/v1/integrations');
        if (isMounted && Array.isArray(response.data)) {
          setIntegrationsCount(response.data.length);
        }
      } catch (err) {
        console.warn('Could not fetch integration count for dashboard:', err);
      } finally {
        if (isMounted) setLoading(false);
      }
    };
    fetchStats();
    return () => {
      isMounted = false;
    };
  }, []);

  return (
    <div className="space-y-6">
      {/* Welcome Banner */}
      <div className="relative overflow-hidden rounded-2xl bg-gradient-to-r from-indigo-900 via-indigo-800 to-slate-900 p-6 sm:p-8 text-white shadow-lg">
        <div className="relative z-10 max-w-2xl">
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-indigo-500/20 text-indigo-200 text-xs font-semibold backdrop-blur-xs mb-3 border border-indigo-400/30">
            <Zap className="w-3.5 h-3.5 text-amber-300" /> Continuous Posture Management
          </div>
          <h1 className="text-2xl sm:text-3xl font-bold tracking-tight">
            Welcome back, {user?.user_name || 'Admin'}
          </h1>
          <p className="mt-2 text-sm text-indigo-100/90 leading-relaxed">
            Monitor, audit, and enforce security benchmarks across VMware vSphere and hybrid clouds with real-time CIS Controls and NIST standards.
          </p>
          <div className="mt-5 flex flex-wrap items-center gap-3">
            <Link
              to="/configurations/providers"
              className="inline-flex items-center gap-2 px-4 py-2 rounded-xl text-xs font-semibold bg-white text-indigo-900 hover:bg-indigo-50 shadow-sm transition-all"
            >
              <Server className="w-4 h-4 text-indigo-600" />
              <span>Configure Providers</span>
              <ArrowRight className="w-3.5 h-3.5 text-indigo-500" />
            </Link>
          </div>
        </div>

        {/* Ambient background decoration */}
        <div className="absolute right-0 bottom-0 top-0 w-96 bg-gradient-to-l from-indigo-500/20 via-purple-500/10 to-transparent pointer-events-none" />
      </div>

      {/* KPI Stats Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {/* Connected Providers */}
        <div className="p-5 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 shadow-xs">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Cloud Providers
            </span>
            <div className="w-9 h-9 rounded-xl bg-indigo-50 dark:bg-indigo-950/60 text-indigo-600 dark:text-indigo-400 flex items-center justify-center">
              <Server className="w-4 h-4" />
            </div>
          </div>
          <div className="mt-3">
            <span className="text-2xl font-bold text-slate-900 dark:text-white">
              {loading ? '...' : integrationsCount}
            </span>
            <span className="ml-2 text-xs text-slate-400">Connected</span>
          </div>
          <div className="mt-2 text-[11px] text-slate-500 dark:text-slate-400 flex items-center gap-1">
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 inline-block" />
            <span>VMware vSphere primary</span>
          </div>
        </div>

        {/* Total Scans */}
        <div className="p-5 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 shadow-xs">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Audits Conducted
            </span>
            <div className="w-9 h-9 rounded-xl bg-emerald-50 dark:bg-emerald-950/60 text-emerald-600 dark:text-emerald-400 flex items-center justify-center">
              <Activity className="w-4 h-4" />
            </div>
          </div>
          <div className="mt-3">
            <span className="text-2xl font-bold text-slate-900 dark:text-white">0</span>
            <span className="ml-2 text-xs text-slate-400">Scans</span>
          </div>
          <div className="mt-2 text-[11px] text-slate-500 dark:text-slate-400">
            Awaiting first provider scan
          </div>
        </div>

        {/* Security Posture Score */}
        <div className="p-5 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 shadow-xs">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Threat / Compliance Score
            </span>
            <div className="w-9 h-9 rounded-xl bg-amber-50 dark:bg-amber-950/60 text-amber-600 dark:text-amber-400 flex items-center justify-center">
              <ShieldCheck className="w-4 h-4" />
            </div>
          </div>
          <div className="mt-3">
            <span className="text-2xl font-bold text-slate-900 dark:text-white">--</span>
            <span className="ml-2 text-xs text-slate-400">Score</span>
          </div>
          <div className="mt-2 text-[11px] text-slate-500 dark:text-slate-400">
            Calculated after first audit
          </div>
        </div>

        {/* Active Schedules */}
        <div className="p-5 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 shadow-xs">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Automated Schedules
            </span>
            <div className="w-9 h-9 rounded-xl bg-purple-50 dark:bg-purple-950/60 text-purple-600 dark:text-purple-400 flex items-center justify-center">
              <Clock className="w-4 h-4" />
            </div>
          </div>
          <div className="mt-3">
            <span className="text-2xl font-bold text-slate-900 dark:text-white">Active</span>
            <span className="ml-2 text-xs text-emerald-500 font-medium">Cron Engine</span>
          </div>
          <div className="mt-2 text-[11px] text-slate-500 dark:text-slate-400">
            Automated daily / weekly checks
          </div>
        </div>
      </div>

      {/* Main Empty / Starter State */}
      <div className="p-8 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 shadow-xs text-center">
        <div className="max-w-md mx-auto">
          <div className="w-14 h-14 rounded-2xl bg-indigo-50 dark:bg-indigo-950/50 text-indigo-600 dark:text-indigo-400 flex items-center justify-center mx-auto mb-4 border border-indigo-100 dark:border-indigo-900/60">
            <Server className="w-7 h-7" />
          </div>
          <h2 className="text-lg font-bold text-slate-900 dark:text-white">
            {integrationsCount > 0 ? 'Provider Connected' : 'Connect Your First Provider'}
          </h2>
          <p className="mt-2 text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
            {integrationsCount > 0
              ? `You currently have ${integrationsCount} cloud provider configured. Head to Configurations > Providers to review connection status or test connectivity.`
              : 'To begin auditing your infrastructure against CIS Benchmarks, connect your VMware vCenter server or cloud provider in Configurations.'}
          </p>

          <div className="mt-6 flex justify-center">
            <Link
              to="/configurations/providers"
              className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl text-xs font-semibold text-white bg-indigo-600 hover:bg-indigo-700 shadow-md shadow-indigo-500/20 transition-all"
            >
              <Plus className="w-4 h-4" />
              <span>Go to Providers</span>
            </Link>
          </div>
        </div>
      </div>

      {/* Three Step Workflow Card */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="p-5 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 shadow-xs">
          <div className="w-8 h-8 rounded-lg bg-indigo-100 dark:bg-indigo-900/40 text-indigo-600 dark:text-indigo-400 flex items-center justify-center font-bold text-xs mb-3">
            1
          </div>
          <h3 className="text-sm font-bold text-slate-900 dark:text-white">Connect Infrastructure</h3>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
            Add VMware vCenter credentials. Credentials are encrypted using AES-256 before being stored.
          </p>
        </div>

        <div className="p-5 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 shadow-xs">
          <div className="w-8 h-8 rounded-lg bg-indigo-100 dark:bg-indigo-900/40 text-indigo-600 dark:text-indigo-400 flex items-center justify-center font-bold text-xs mb-3">
            2
          </div>
          <h3 className="text-sm font-bold text-slate-900 dark:text-white">Run Compliance Scans</h3>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
            Run automated audits against CIS VMware SCG 8.0, CIS Controls 8.1, NIST SP 800-53, and PCI-DSS.
          </p>
        </div>

        <div className="p-5 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 shadow-xs">
          <div className="w-8 h-8 rounded-lg bg-indigo-100 dark:bg-indigo-900/40 text-indigo-600 dark:text-indigo-400 flex items-center justify-center font-bold text-xs mb-3">
            3
          </div>
          <h3 className="text-sm font-bold text-slate-900 dark:text-white">Remediate & Suppress</h3>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
            Inspect check failures, export audit reports, and configure mute/suppression rules with audit trails.
          </p>
        </div>
      </div>
    </div>
  );
};

