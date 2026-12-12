import React, { useState, useEffect } from 'react';
import { createPortal } from 'react-dom';
import {
  Server,
  Plus,
  RefreshCw,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  Clock,
  Trash2,
  Calendar,
  Loader2,
  Edit3,
  ExternalLink,
  X,
  Search,
  Lock,
  Eye,
  EyeOff,
  Check,
  ArrowRight,
  ArrowLeft,
  Activity,
  Copy,
  ChevronRight,
  Sliders,
  ShieldCheck,
  Filter,
  RotateCcw,
} from 'lucide-react';
import api from '../api/client';

// ============================================================================
// 1. AUTHENTIC BRAND LOGOS (VMware, OpenStack, AWS, Azure, GCP, K8s)
// ============================================================================
export const ProviderLogo = ({ name, className = "w-8 h-8" }) => {
  const n = (name || '').toLowerCase();

  // VMware vSphere - Official VMware vSphere product icon (Green stepped shield + Gold circuit)
  if (n.includes('vmware') || n.includes('vsphere')) {
    return (
      <div className={`${className} rounded-xl bg-white dark:bg-slate-800 flex items-center justify-center p-1.5 shrink-0 shadow-xs border border-slate-200 dark:border-slate-700`}>
        <svg viewBox="0 0 352 360" className="w-full h-full" fill="none" xmlns="http://www.w3.org/2000/svg">
          {/* Outer Green Stepped Shape */}
          <path
            d="M 112 7 H 329 A 16 16 0 0 1 345 23 V 236 A 16 16 0 0 1 329 252 H 262 A 10 10 0 0 0 252 262 V 335 A 16 16 0 0 1 236 351 H 23 A 16 16 0 0 1 7 335 V 122 A 16 16 0 0 1 23 106 H 90 A 10 10 0 0 0 100 96 V 23 A 16 16 0 0 1 116 7 Z"
            stroke="#70B325"
            strokeWidth="18"
            strokeLinejoin="round"
            strokeLinecap="round"
          />
          {/* Inner Green Step Line */}
          <path
            d="M 46 312 V 154 A 10 10 0 0 1 56 144 H 128 A 10 10 0 0 0 138 134 V 56 A 10 10 0 0 1 148 46 H 306"
            stroke="#70B325"
            strokeWidth="18"
            strokeLinejoin="round"
            strokeLinecap="round"
          />
          {/* Gold Interlocking Center Spine */}
          <line
            x1="175"
            y1="83"
            x2="175"
            y2="275"
            stroke="#EDB101"
            strokeWidth="18"
            strokeLinecap="round"
          />
          {/* Upper-Right Gold Box */}
          <path
            d="M 175 83 H 257 A 12 12 0 0 1 269 95 V 166 A 12 12 0 0 1 257 178 H 175"
            stroke="#EDB101"
            strokeWidth="18"
            strokeLinejoin="round"
            strokeLinecap="round"
          />
          {/* Lower-Left Gold Box */}
          <path
            d="M 175 180 H 95 A 12 12 0 0 0 83 192 V 263 A 12 12 0 0 0 95 275 H 175"
            stroke="#EDB101"
            strokeWidth="18"
            strokeLinejoin="round"
            strokeLinecap="round"
          />
        </svg>
      </div>
    );
  }

  // OpenStack - Official OpenStack Red Cloud logo
  if (n.includes('openstack')) {
    return (
      <div className={`${className} rounded-xl bg-[#23080E] flex items-center justify-center p-1.5 shrink-0 shadow-sm border border-rose-500/30 text-white`}>
        <svg viewBox="0 0 24 24" className="w-full h-full" fill="#ED1944">
          <path d="M18.575 9.29h5.418v5.42h-5.418zM0 9.29h5.419v5.42H0zm18.575 7.827a1.207 1.207 0 0 1-1.206 1.206H6.623a1.207 1.207 0 0 1-1.205-1.206v-.858H0v5.252a2.236 2.236 0 0 0 2.229 2.23h19.53A2.237 2.237 0 0 0 24 21.512V16.26h-5.425zM21.763.258H2.233a2.236 2.236 0 0 0-2.23 2.23V7.74h5.419v-.858a1.206 1.206 0 0 1 1.205-1.206h10.746a1.206 1.206 0 0 1 1.205 1.206v.858H24V2.487A2.237 2.237 0 0 0 21.763.258Z"/>
        </svg>
      </div>
    );
  }

  // AWS - Official Amazon Web Services logo with white text & bright orange smile arrow
  if (n.includes('aws') || n.includes('amazon')) {
    return (
      <div className={`${className} rounded-xl bg-[#0F141C] flex items-center justify-center p-1 shrink-0 shadow-sm border border-amber-500/30`}>
        <svg viewBox="0 0 128 128" className="w-full h-full" xmlns="http://www.w3.org/2000/svg">
          <path fill="#ffffff" d="M36.379 53.64c0 1.56.168 2.825.465 3.75.336.926.758 1.938 1.347 3.032.207.336.293.672.293.969 0 .418-.254.84-.8 1.261l-2.653 1.77c-.379.25-.758.379-1.093.379-.422 0-.844-.211-1.266-.59a13.28 13.28 0 0 1-1.516-1.98 34.153 34.153 0 0 1-1.304-2.485c-3.282 3.875-7.41 5.813-12.38 5.813-3.535 0-6.355-1.012-8.421-3.032-2.063-2.023-3.114-4.718-3.114-8.086 0-3.578 1.262-6.484 3.833-8.671 2.566-2.192 5.976-3.286 10.316-3.286 1.43 0 2.902.125 4.46.336 1.56.211 3.161.547 4.845.926v-3.074c0-3.2-.676-5.43-1.98-6.734C26.061 32.633 23.788 32 20.546 32c-1.473 0-2.988.168-4.547.547a33.416 33.416 0 0 0-4.547 1.433c-.676.293-1.18.461-1.473.547-.296.082-.507.125-.675.125-.59 0-.883-.422-.883-1.304v-2.063c0-.676.082-1.18.293-1.476.21-.293.59-.586 1.18-.883 1.472-.758 3.242-1.39 5.304-1.895 2.063-.547 4.254-.8 6.57-.8 5.008 0 8.672 1.136 11.032 3.41 2.316 2.273 3.492 5.726 3.492 10.359v13.64Zm-17.094 6.403c1.387 0 2.82-.254 4.336-.758 1.516-.508 2.863-1.433 4-2.695.672-.8 1.18-1.684 1.43-2.695.254-1.012.422-2.23.422-3.665v-1.765a34.401 34.401 0 0 0-3.871-.719 31.816 31.816 0 0 0-3.961-.25c-2.82 0-4.883.547-6.274 1.684-1.387 1.136-2.062 2.734-2.062 4.84 0 1.98.504 3.453 1.558 4.464 1.012 1.051 2.485 1.559 4.422 1.559Zm33.809 4.547c-.758 0-1.262-.125-1.598-.422-.34-.254-.633-.84-.887-1.64L40.715 29.98c-.25-.843-.38-1.39-.38-1.687 0-.672.337-1.05 1.013-1.05h4.125c.8 0 1.347.124 1.644.421.336.25.59.84.84 1.64l7.074 27.876 6.57-27.875c.208-.84.462-1.39.797-1.64.34-.255.93-.423 1.688-.423h3.367c.8 0 1.348.125 1.684.422.336.25.633.84.8 1.64l6.653 28.212 7.285-28.211c.25-.84.547-1.39.84-1.64.336-.255.887-.423 1.644-.423h3.914c.676 0 1.055.336 1.055 1.051 0 .21-.043.422-.086.676-.043.254-.125.59-.293 1.05L80.801 62.57c-.254.84-.547 1.387-.887 1.64-.336.255-.883.423-1.598.423h-3.62c-.801 0-1.348-.13-1.684-.422-.34-.297-.633-.844-.801-1.684l-6.527-27.16-6.485 27.117c-.21.844-.46 1.391-.8 1.684-.337.297-.926.422-1.684.422Zm54.105 1.137c-2.187 0-4.379-.254-6.484-.758-2.106-.504-3.746-1.055-4.84-1.684-.676-.379-1.137-.8-1.305-1.18a2.919 2.919 0 0 1-.254-1.18v-2.148c0-.882.336-1.304.97-1.304.25 0 .503.043.757.129.25.082.629.25 1.05.418a23.102 23.102 0 0 0 4.634 1.476c1.683.336 3.324.504 5.011.504 2.653 0 4.715-.465 6.145-1.39 1.433-.926 2.191-2.274 2.191-4 0-1.18-.379-2.145-1.136-2.946-.758-.8-2.192-1.516-4.254-2.191l-6.106-1.895c-3.074-.969-5.348-2.398-6.734-4.293-1.39-1.855-2.106-3.918-2.106-6.105 0-1.77.38-3.328 1.137-4.676a10.829 10.829 0 0 1 3.031-3.453c1.262-.965 2.696-1.684 4.38-2.188 1.683-.504 3.452-.715 5.304-.715.926 0 1.894.043 2.82.168.969.125 1.852.293 2.738.461.84.211 1.641.422 2.399.676.758.254 1.348.504 1.77.758.59.336 1.011.672 1.261 1.05.254.34.379.802.379 1.391v1.98c0 .884-.336 1.348-.969 1.348-.336 0-.883-.171-1.597-.507-2.403-1.094-5.098-1.641-8.086-1.641-2.399 0-4.293.379-5.598 1.18-1.309.797-1.98 2.02-1.98 3.746 0 1.18.421 2.191 1.261 2.988.844.8 2.403 1.602 4.633 2.316l5.98 1.895c3.032.969 5.22 2.316 6.524 4.043 1.305 1.727 1.938 3.707 1.938 5.895 0 1.812-.38 3.453-1.094 4.882-.758 1.434-1.77 2.696-3.074 3.707-1.305 1.051-2.864 1.809-4.672 2.36-1.895.586-3.875.883-6.024.883Zm0 0"/>
          <path fill="#FF9900" d="M118 73.348c-4.432.063-9.664 1.052-13.621 3.832-1.223.883-1.012 2.062.336 1.894 4.508-.547 14.44-1.726 16.21.547 1.77 2.23-1.976 11.62-3.663 15.79-.504 1.26.59 1.769 1.726.8 7.41-6.231 9.348-19.242 7.832-21.137-.757-.925-4.388-1.79-8.82-1.726zM1.63 75.859c-.927.116-1.347 1.236-.368 2.121 16.508 14.902 38.359 23.872 62.613 23.872 17.305 0 37.43-5.43 51.281-15.66 2.273-1.688.297-4.254-2.02-3.204-15.534 6.57-32.421 9.77-47.788 9.77-22.778 0-44.8-6.273-62.653-16.633-.39-.231-.755-.304-1.064-.266z"/>
        </svg>
      </div>
    );
  }

  // Generic fallback
  return (
    <div className={`${className} rounded-xl bg-indigo-600 text-white flex items-center justify-center p-1.5 shrink-0 shadow-sm font-bold text-xs`}>
      {name?.slice(0, 2).toUpperCase() || 'CL'}
    </div>
  );
};


// ============================================================================
// 2. ADD PROVIDER WIZARD MODAL (Light & Dark Theme Adaptive)
// ============================================================================
export const AddProviderModal = ({ isOpen, onClose, onProviderAdded }) => {
  const [step, setStep] = useState(1);
  const [searchQuery, setSearchQuery] = useState('');
  const [providers, setProviders] = useState([]);
  const [selectedProviderName, setSelectedProviderName] = useState('vsphere');
  const [loadingProviders, setLoadingProviders] = useState(false);

  // Form states
  const [name, setName] = useState('');
  const [credentials, setCredentials] = useState({});
  const [scanSchedule, setScanSchedule] = useState('daily');
  const [isScheduleEnabled, setIsScheduleEnabled] = useState(true);
  const [showPassword, setShowPassword] = useState({});
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [error, setError] = useState(null);

  const getCleanDisplayName = (provider) => {
    if (!provider) return 'Cloud Provider';
    const p = (provider.provider_name || '').toLowerCase();
    if (p === 'vsphere' || p === 'vmware') return 'VMware';
    if (p === 'openstack') return 'OpenStack Cloud';
    if (p === 'aws') return 'Amazon Web Services';
    return provider.display_name || provider.provider_name;
  };

  useEffect(() => {
    if (!isOpen) return;

    let isMounted = true;
    const fetchProvidersFromDb = async () => {
      setLoadingProviders(true);
      setError(null);
      try {
        const response = await api.get('/api/v1/integrations/providers?format=list');
        if (isMounted && Array.isArray(response.data) && response.data.length > 0) {
          setProviders(response.data);
          const vmware = response.data.find(
            (p) => p.provider_name === 'vsphere' || p.provider_name === 'vmware'
          );
          const initial = vmware ? vmware.provider_name : response.data[0].provider_name;
          setSelectedProviderName(initial);
          setName(vmware ? 'Production VMware Cluster - DC01' : `${response.data[0].display_name} Integration`);
        }
      } catch (err) {
        console.error('Failed to load cloud providers from database:', err);
        if (isMounted) {
          setError('Could not load cloud providers from database. Please verify backend connection.');
        }
      } finally {
        if (isMounted) setLoadingProviders(false);
      }
    };

    fetchProvidersFromDb();
    setStep(1);
    setSearchQuery('');
    setCredentials({});
    setScanSchedule('daily');
    setIsScheduleEnabled(true);
    setError(null);

    return () => {
      isMounted = false;
    };
  }, [isOpen]);

  if (!isOpen) return null;

  const filteredProviders = providers.filter((p) => {
    const q = searchQuery.toLowerCase().trim();
    if (!q) return true;
    const cleanName = getCleanDisplayName(p).toLowerCase();
    return (
      cleanName.includes(q) ||
      (p.provider_name && p.provider_name.toLowerCase().includes(q))
    );
  });

  const currentProviderObj =
    providers.find((p) => p.provider_name === selectedProviderName) || providers[0] || {
      provider_name: 'vsphere',
      display_name: 'VMware',
      fields: [],
    };

  const dynamicFields = currentProviderObj.fields || [];

  const handleSelectProvider = (provider) => {
    setSelectedProviderName(provider.provider_name);
    if (!name || name.includes('VMware') || name.includes('OpenStack') || name.includes('AWS')) {
      if (provider.provider_name === 'vsphere' || provider.provider_name === 'vmware') {
        setName('Production VMware Cluster - DC01');
      } else if (provider.provider_name === 'openstack') {
        setName('Core OpenStack Cluster');
      } else if (provider.provider_name === 'aws') {
        setName('AWS Production Cloud');
      } else {
        setName(`${getCleanDisplayName(provider)} Integration`);
      }
    }
    setError(null);
  };

  const handleCredentialChange = (fieldName, value) => {
    setCredentials((prev) => ({
      ...prev,
      [fieldName]: value,
    }));
  };

  const togglePasswordVisibility = (fieldName) => {
    setShowPassword((prev) => ({
      ...prev,
      [fieldName]: !prev[fieldName],
    }));
  };

  const handleProceedToStep3 = (e) => {
    if (e) e.preventDefault();
    setError(null);

    if (!name.trim()) {
      setError('Please provide an integration display name.');
      return;
    }

    for (const field of dynamicFields) {
      if (field.required && !credentials[field.name]?.trim()) {
        setError(`"${field.label}" is required.`);
        return;
      }
    }

    setStep(3);
  };

  const handleFinalSubmit = async (e) => {
    if (e) e.preventDefault();
    setError(null);
    setIsSubmitting(true);

    try {
      const mappedProviderName =
        selectedProviderName === 'vsphere' ? 'vmware' : selectedProviderName;

      const cleanedCredentials = Object.fromEntries(
        Object.entries(credentials).map(([k, v]) => [k, typeof v === 'string' ? v.trim() : v])
      );

      const payload = {
        name: name.trim(),
        provider_name: mappedProviderName,
        scan_schedule: isScheduleEnabled ? scanSchedule : 'manual',
        is_schedule_enabled: isScheduleEnabled,
        extra_fields: cleanedCredentials,
        ...(mappedProviderName === 'vmware'
          ? { vcenter_url: cleanedCredentials.vcenter_url || cleanedCredentials.url || '' }
          : {}),
        username: cleanedCredentials.username || '',
        password: cleanedCredentials.password || '',
      };

      const response = await api.post('/api/v1/integrations', payload);
      if (onProviderAdded) {
        onProviderAdded(response.data);
      }
      onClose();
    } catch (err) {
      console.error('Failed to create integration:', err);
      const detail =
        err.response?.data?.detail || 'Failed to connect provider. Please verify connection credentials.';
      setError(detail);
    } finally {
      setIsSubmitting(false);
    }
  };

  const modalContent = (
    <div className="fixed inset-0 z-50 overflow-y-auto bg-slate-900/60 dark:bg-black/80 backdrop-blur-xs flex items-center justify-center p-4 sm:p-6 min-h-screen">
      
      {/* Light & Dark Theme Adaptive Container */}
      <div className="relative w-full max-w-4xl bg-white dark:bg-slate-900 rounded-3xl shadow-2xl border border-slate-200 dark:border-slate-800 overflow-hidden text-slate-800 dark:text-slate-100 my-auto flex flex-col md:flex-row min-h-[500px]">
        
        {/* Left Column: Wizard Steps */}
        <div className="w-full md:w-72 p-6 md:p-8 border-b md:border-b-0 md:border-r border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/70 flex flex-col justify-between shrink-0">
          <div className="space-y-8">
            <div>
              <h2 className="text-xl font-bold text-slate-900 dark:text-white tracking-tight">
                Add Cloud Provider
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                Multi-cloud compliance wizard
              </p>
            </div>

            <div className="space-y-1">
              {/* Step 1 */}
              <div
                onClick={() => setStep(1)}
                className={`p-3 rounded-2xl flex items-start gap-3 transition-all cursor-pointer ${
                  step === 1
                    ? 'bg-white dark:bg-slate-800 border border-indigo-200 dark:border-teal-500/40 shadow-xs'
                    : 'hover:bg-slate-100/60 dark:hover:bg-slate-800/40'
                }`}
              >
                <div
                  className={`w-7 h-7 rounded-xl flex items-center justify-center text-xs font-bold shrink-0 transition-colors ${
                    step === 1
                      ? 'bg-indigo-600 dark:bg-teal-500 text-white dark:text-slate-950 shadow-md'
                      : step > 1
                      ? 'bg-emerald-600 text-white'
                      : 'bg-slate-200 dark:bg-slate-800 text-slate-500'
                  }`}
                >
                  {step > 1 ? <Check className="w-4 h-4" /> : '1'}
                </div>
                <div>
                  <h4 className={`text-xs font-bold ${step === 1 ? 'text-indigo-600 dark:text-teal-400' : 'text-slate-800 dark:text-slate-200'}`}>
                    Connect Provider
                  </h4>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-tight mt-0.5">
                    Choose cloud platform.
                  </p>
                </div>
              </div>

              <div className="ml-6 pl-0.5 border-l-2 border-dashed border-slate-300 dark:border-slate-700 h-7" />

              {/* Step 2 */}
              <div
                onClick={() => {
                  if (step > 2) setStep(2);
                }}
                className={`p-3 rounded-2xl flex items-start gap-3 transition-all ${
                  step === 2
                    ? 'bg-white dark:bg-slate-800 border border-indigo-200 dark:border-teal-500/40 shadow-xs'
                    : 'hover:bg-slate-100/60 dark:hover:bg-slate-800/40'
                } ${step >= 2 ? 'cursor-pointer' : 'opacity-60 cursor-default'}`}
              >
                <div
                  className={`w-7 h-7 rounded-xl flex items-center justify-center text-xs font-bold shrink-0 transition-colors ${
                    step === 2
                      ? 'bg-indigo-600 dark:bg-teal-500 text-white dark:text-slate-950 shadow-md'
                      : step > 2
                      ? 'bg-emerald-600 text-white'
                      : 'bg-slate-200 dark:bg-slate-800 text-slate-500'
                  }`}
                >
                  {step > 2 ? <Check className="w-4 h-4" /> : '2'}
                </div>
                <div>
                  <h4 className={`text-xs font-bold ${step === 2 ? 'text-indigo-600 dark:text-teal-400' : 'text-slate-800 dark:text-slate-200'}`}>
                    Configure Credentials
                  </h4>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-tight mt-0.5">
                    Enter host endpoint & secret keys.
                  </p>
                </div>
              </div>

              <div className="ml-6 pl-0.5 border-l-2 border-dashed border-slate-300 dark:border-slate-700 h-7" />

              {/* Step 3 */}
              <div
                className={`p-3 rounded-2xl flex items-start gap-3 transition-all ${
                  step === 3
                    ? 'bg-white dark:bg-slate-800 border border-indigo-200 dark:border-teal-500/40 shadow-xs'
                    : 'hover:bg-slate-100/60 dark:hover:bg-slate-800/40'
                } ${step >= 3 ? 'cursor-pointer' : 'opacity-60 cursor-default'}`}
              >
                <div
                  className={`w-7 h-7 rounded-xl flex items-center justify-center text-xs font-bold shrink-0 transition-colors ${
                    step === 3
                      ? 'bg-indigo-600 dark:bg-teal-500 text-white dark:text-slate-950 shadow-md'
                      : 'bg-slate-200 dark:bg-slate-800 text-slate-500'
                  }`}
                >
                  3
                </div>
                <div>
                  <h4 className={`text-xs font-bold ${step === 3 ? 'text-indigo-600 dark:text-teal-400' : 'text-slate-800 dark:text-slate-200'}`}>
                    Test & Schedule
                  </h4>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-tight mt-0.5">
                    Scan interval & connection test.
                  </p>
                </div>
              </div>
            </div>
          </div>
          <div />
        </div>

        {/* Right Column: Content */}
        <div className="flex-1 p-6 md:p-8 flex flex-col justify-between bg-white dark:bg-slate-900">
          
          <div className="flex items-center justify-between pb-4 border-b border-slate-200 dark:border-slate-800">
            <div>
              <span className="text-xs font-bold uppercase tracking-wider text-indigo-600 dark:text-teal-400">
                Step {step} of 3
              </span>
              <h3 className="text-base font-bold text-slate-900 dark:text-white">
                {step === 1 && 'Select Cloud Provider'}
                {step === 2 && `Configure ${getCleanDisplayName(currentProviderObj)}`}
                {step === 3 && 'Connectivity Check & Automated Scan'}
              </h3>
            </div>

            <button
              onClick={onClose}
              disabled={isSubmitting}
              className="p-2 rounded-xl text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
            >
              <X className="w-5 h-5" />
            </button>
          </div>

          {error && (
            <div className="my-4 p-3 rounded-2xl bg-rose-50 dark:bg-rose-950/60 border border-rose-200 dark:border-rose-900/60 flex items-start gap-2.5 text-rose-700 dark:text-rose-300 text-xs">
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5 text-rose-500" />
              <div className="flex-1">{error}</div>
            </div>
          )}

          {/* Step 1: Cloud Selection */}
          {step === 1 && (
            <div className="py-4 space-y-4 flex-1">
              <div className="relative">
                <Search className="absolute left-3.5 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-400 pointer-events-none" />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Search providers..."
                  className="w-full pl-10 pr-4 py-2.5 text-xs sm:text-sm rounded-xl bg-slate-50 dark:bg-slate-800/80 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white placeholder-slate-400 dark:placeholder-slate-500 focus:outline-none focus:ring-2 focus:ring-indigo-500 dark:focus:ring-teal-500 transition-all"
                />
                {searchQuery && (
                  <button
                    onClick={() => setSearchQuery('')}
                    className="absolute inset-y-0 right-0 pr-3.5 flex items-center text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 text-xs"
                  >
                    Clear
                  </button>
                )}
              </div>

              {loadingProviders ? (
                <div className="py-16 flex flex-col items-center justify-center text-slate-400 text-xs gap-3">
                  <Loader2 className="w-6 h-6 animate-spin text-indigo-600 dark:text-teal-400" />
                  <span>Loading cloud providers from database...</span>
                </div>
              ) : filteredProviders.length === 0 ? (
                <div className="py-12 text-center text-xs text-slate-500 dark:text-slate-400">
                  No matching providers found.
                </div>
              ) : (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
                  {filteredProviders.map((provider) => {
                    const isSelected = selectedProviderName === provider.provider_name;
                    const displayName = getCleanDisplayName(provider);

                    return (
                      <div
                        key={provider.provider_name}
                        onClick={() => handleSelectProvider(provider)}
                        onDoubleClick={() => setStep(2)}
                        className={`p-3.5 rounded-2xl border transition-all duration-150 cursor-pointer flex items-center gap-3.5 select-none ${
                          isSelected
                            ? 'border-indigo-600 dark:border-teal-400 bg-indigo-50/70 dark:bg-slate-800 shadow-xs ring-2 ring-indigo-500/20 dark:ring-teal-400/40 text-indigo-900 dark:text-white'
                            : 'border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-800/50 hover:border-slate-300 dark:hover:border-slate-700 hover:bg-slate-100/70 dark:hover:bg-slate-800 text-slate-800 dark:text-slate-200'
                        }`}
                      >
                        <div
                          className={`w-4 h-4 rounded-full border flex items-center justify-center shrink-0 transition-colors ${
                            isSelected
                              ? 'border-indigo-600 dark:border-teal-400 bg-indigo-600/10 dark:bg-teal-400/10'
                              : 'border-slate-400 dark:border-slate-600'
                          }`}
                        >
                          {isSelected && (
                            <div className="w-2 h-2 rounded-full bg-indigo-600 dark:bg-teal-400" />
                          )}
                        </div>

                        <ProviderLogo name={provider.provider_name} className="w-8 h-8" />

                        <span className="text-xs sm:text-sm font-semibold truncate flex-1">
                          {displayName}
                        </span>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          )}

          {/* Step 2: Credentials */}
          {step === 2 && (
            <form onSubmit={handleProceedToStep3} className="py-4 space-y-4 flex-1">
              <div className="p-3.5 rounded-2xl bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-700 flex items-center justify-between">
                <div className="flex items-center gap-3">
                  <ProviderLogo name={currentProviderObj.provider_name} className="w-8 h-8" />
                  <div>
                    <h4 className="text-xs sm:text-sm font-bold text-slate-900 dark:text-white">
                      {getCleanDisplayName(currentProviderObj)}
                    </h4>
                    <span className="text-[11px] text-emerald-600 dark:text-teal-400 flex items-center gap-1 font-medium">
                      <Lock className="w-3 h-3" /> Encrypted Vault Storage
                    </span>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => setStep(1)}
                  className="text-xs font-semibold text-indigo-600 dark:text-teal-400 hover:underline cursor-pointer"
                >
                  Change
                </button>
              </div>

              <div>
                <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1">
                  Integration Display Name <span className="text-rose-500">*</span>
                </label>
                <input
                  type="text"
                  required
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="e.g. Production VMware Cluster - DC01"
                  className="w-full px-3.5 py-2 text-xs rounded-xl bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-indigo-500 dark:focus:ring-teal-500 transition-all"
                />
              </div>

              <div className="space-y-3 pt-1 border-t border-slate-100 dark:border-slate-800">
                <div className="flex items-center justify-between text-xs font-semibold text-slate-500 dark:text-slate-400 uppercase tracking-wider">
                  <span>Connection Parameters</span>
                  <span className="text-emerald-600 dark:text-teal-400 lowercase font-medium">🔒 Encrypted at rest</span>
                </div>

                {dynamicFields.map((field) => {
                  const isPass = field.type === 'password';
                  const isPassVisible = showPassword[field.name];

                  return (
                    <div key={field.name}>
                      <div className="flex items-center justify-between mb-1">
                        <label className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                          {field.label}{' '}
                          {field.required && <span className="text-rose-500">*</span>}
                        </label>
                      </div>

                      <div className="relative">
                        <input
                          type={isPass ? (isPassVisible ? 'text' : 'password') : 'text'}
                          required={field.required}
                          value={credentials[field.name] || ''}
                          onChange={(e) => handleCredentialChange(field.name, e.target.value)}
                          placeholder={field.placeholder || ''}
                          className="w-full px-3.5 py-2 pr-10 text-xs rounded-xl bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-indigo-500 dark:focus:ring-teal-500 transition-all"
                        />
                        {isPass && (
                          <button
                            type="button"
                            onClick={() => togglePasswordVisibility(field.name)}
                            className="absolute inset-y-0 right-0 pr-3 flex items-center text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
                          >
                            {isPassVisible ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                          </button>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            </form>
          )}

          {/* Step 3: Test & Schedule */}
          {step === 3 && (
            <div className="py-4 space-y-4 flex-1">
              <div className="p-4 rounded-2xl bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-700 space-y-3">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <Clock className="w-4 h-4 text-indigo-600 dark:text-teal-400" />
                    <div>
                      <span className="text-xs font-semibold text-slate-900 dark:text-white block">
                        Automated Compliance Scans
                      </span>
                      <span className="text-[11px] text-slate-500 dark:text-slate-400">
                        Automatically trigger background compliance scans on a schedule
                      </span>
                    </div>
                  </div>
                  <label className="relative inline-flex items-center cursor-pointer shrink-0">
                    <input
                      type="checkbox"
                      checked={isScheduleEnabled}
                      onChange={(e) => setIsScheduleEnabled(e.target.checked)}
                      className="sr-only peer"
                    />
                    <div className="w-9 h-5 bg-slate-300 dark:bg-slate-700 peer-focus:outline-none rounded-full peer peer-checked:after:translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:border-slate-300 after:border after:rounded-full after:h-4 after:w-4 after:transition-all peer-checked:bg-indigo-600 dark:peer-checked:bg-teal-500"></div>
                  </label>
                </div>

                {isScheduleEnabled && (
                  <div className="flex items-center gap-3 pt-2 border-t border-slate-200 dark:border-slate-700">
                    <span className="text-xs text-slate-500 dark:text-slate-400">Scan Frequency:</span>
                    <select
                      value={scanSchedule}
                      onChange={(e) => setScanSchedule(e.target.value)}
                      className="text-xs font-medium px-3 py-1.5 rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-800 dark:text-slate-200 focus:outline-none focus:ring-2 focus:ring-indigo-500 dark:focus:ring-teal-500"
                    >
                      <option value="hourly">Hourly (Every 1 hour)</option>
                      <option value="daily">Daily (Every 24 hours)</option>
                      <option value="weekly">Weekly (Every 7 days)</option>
                      <option value="monthly">Monthly (Every 30 days)</option>
                      <option value="manual">Manual (On-demand only)</option>
                    </select>
                  </div>
                )}
              </div>

              <div className="p-4 rounded-2xl bg-indigo-50/50 dark:bg-slate-800/40 border border-indigo-200/80 dark:border-slate-700 text-xs space-y-3">
                <div className="flex items-center justify-between border-b border-indigo-100 dark:border-slate-700 pb-2">
                  <div className="flex items-center gap-2">
                    <Activity className="w-4 h-4 text-emerald-500" />
                    <span className="font-bold text-slate-900 dark:text-white">
                      Connectivity Verification Ready
                    </span>
                  </div>
                  <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300 border border-emerald-300 dark:border-emerald-800">
                    AES-256 Vault Ready
                  </span>
                </div>

                <div className="grid grid-cols-2 gap-3 text-xs">
                  <div>
                    <span className="text-slate-400 text-[11px] block">Provider</span>
                    <span className="font-semibold text-slate-900 dark:text-white">
                      {getCleanDisplayName(currentProviderObj)}
                    </span>
                  </div>
                  <div>
                    <span className="text-slate-400 text-[11px] block">Integration Name</span>
                    <span className="font-semibold text-slate-900 dark:text-white truncate block">
                      {name}
                    </span>
                  </div>
                  <div>
                    <span className="text-slate-400 text-[11px] block">Schedule</span>
                    <span className="font-semibold text-slate-900 dark:text-white capitalize">
                      {isScheduleEnabled ? `${scanSchedule} Scans` : 'Manual Scans Only'}
                    </span>
                  </div>
                  <div>
                    <span className="text-slate-400 text-[11px] block">Credentials Security</span>
                    <span className="font-semibold text-emerald-600 dark:text-teal-400 flex items-center gap-1">
                      <Lock className="w-3 h-3" /> Encrypted Storage
                    </span>
                  </div>
                </div>

                <p className="text-[11px] text-slate-500 dark:text-slate-400 pt-1">
                  Clicking below will save the provider in PostgreSQL and run an immediate live connection check against the host.
                </p>
              </div>
            </div>
          )}

          {/* Action Buttons */}
          <div className="pt-4 border-t border-slate-200 dark:border-slate-800 flex items-center justify-between">
            {step === 1 ? (
              <button
                type="button"
                onClick={onClose}
                className="px-4 py-2 text-xs font-semibold text-slate-500 hover:text-slate-800 dark:hover:text-slate-200 rounded-xl transition-colors cursor-pointer"
              >
                Cancel
              </button>
            ) : (
              <button
                type="button"
                onClick={() => setStep((s) => s - 1)}
                disabled={isSubmitting}
                className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white rounded-xl hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors cursor-pointer"
              >
                <ArrowLeft className="w-3.5 h-3.5" />
                <span>Back</span>
              </button>
            )}

            <div className="flex items-center gap-3">
              {step === 1 && (
                <button
                  type="button"
                  onClick={() => setStep(2)}
                  disabled={loadingProviders || filteredProviders.length === 0}
                  className="inline-flex items-center gap-2 px-5 py-2.5 text-xs font-bold text-white bg-indigo-600 hover:bg-indigo-700 dark:bg-teal-500 dark:hover:bg-teal-400 dark:text-slate-950 rounded-xl shadow-md transition-all cursor-pointer"
                >
                  <span>Next: Configure Credentials</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              )}

              {step === 2 && (
                <button
                  type="button"
                  onClick={handleProceedToStep3}
                  className="inline-flex items-center gap-2 px-5 py-2.5 text-xs font-bold text-white bg-indigo-600 hover:bg-indigo-700 dark:bg-teal-500 dark:hover:bg-teal-400 dark:text-slate-950 rounded-xl shadow-md transition-all cursor-pointer"
                >
                  <span>Next: Test & Schedule</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              )}

              {step === 3 && (
                <button
                  type="button"
                  onClick={handleFinalSubmit}
                  disabled={isSubmitting}
                  className="inline-flex items-center gap-2 px-6 py-2.5 text-xs font-bold text-white bg-indigo-600 hover:bg-indigo-700 dark:bg-teal-500 dark:hover:bg-teal-400 dark:text-slate-950 rounded-xl shadow-md disabled:opacity-50 transition-all cursor-pointer"
                >
                  {isSubmitting ? (
                    <>
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                      <span>Testing Connection...</span>
                    </>
                  ) : (
                    <>
                      <CheckCircle2 className="w-4 h-4" />
                      <span>Test Connection & Save</span>
                    </>
                  )}
                </button>
              )}
            </div>
          </div>

        </div>

      </div>
    </div>
  );

  return createPortal(modalContent, document.body);
};


// ============================================================================
// 3. PROVIDER DETAILS & EDIT MODAL (Overview & Edit Configuration, Theme Adaptive)
// ============================================================================
export const ProviderDetailsModal = ({
  isOpen,
  onClose,
  integration,
  onProviderUpdated,
  onProviderDeleted,
}) => {
  // Tabs: 'overview' or 'edit'
  const [activeTab, setActiveTab] = useState('overview');
  const [currentIntegration, setCurrentIntegration] = useState(integration);

  // Edit form states
  const [editName, setEditName] = useState('');
  const [editUrl, setEditUrl] = useState('');
  const [editUsername, setEditUsername] = useState('');
  const [editPassword, setEditPassword] = useState('');
  const [editProjectName, setEditProjectName] = useState('');
  const [editUserDomainName, setEditUserDomainName] = useState('Default');
  const [editProjectDomainName, setEditProjectDomainName] = useState('Default');
  const [editRegionName, setEditRegionName] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [editSchedule, setEditSchedule] = useState('daily');
  const [editIsScheduleEnabled, setEditIsScheduleEnabled] = useState(true);

  // Action states
  const [isSaving, setIsSaving] = useState(false);
  const [isTesting, setIsTesting] = useState(false);
  const [isScanning, setIsScanning] = useState(false);
  const [isDeleting, setIsDeleting] = useState(false);
  const [feedback, setFeedback] = useState(null);
  const [copiedText, setCopiedText] = useState(null);

  useEffect(() => {
    const handleKeyDown = (e) => {
      if (e.key === 'Escape' && isOpen) {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose]);

  useEffect(() => {
    if (integration) {
      setCurrentIntegration(integration);
      setEditName(integration.name || '');
      const url =
        integration.auth_data?.vcenter_url ||
        integration.auth_data?.url ||
        integration.auth_data?.auth_url ||
        '';
      setEditUrl(url);
      setEditUsername(integration.auth_data?.username || '');
      setEditPassword('');
      setEditProjectName(integration.auth_data?.project_name || '');
      setEditUserDomainName(integration.auth_data?.user_domain_name || 'Default');
      setEditProjectDomainName(integration.auth_data?.project_domain_name || 'Default');
      setEditRegionName(integration.auth_data?.region_name || '');
      setEditSchedule(integration.scan_schedule || 'daily');
      setEditIsScheduleEnabled(integration.is_schedule_enabled ?? true);
      setActiveTab('overview');
      setFeedback(null);
    }
  }, [integration, isOpen]);

  if (!isOpen || !currentIntegration) return null;

  const showToast = (type, message) => {
    setFeedback({ type, message });
    setTimeout(() => {
      setFeedback(null);
    }, 4500);
  };

  const copyToClipboard = (text, label) => {
    if (!text) return;
    navigator.clipboard.writeText(text);
    setCopiedText(label);
    setTimeout(() => setCopiedText(null), 2500);
  };

  const getBrandName = (pName) => {
    const p = (pName || '').toLowerCase();
    if (p === 'vsphere' || p === 'vmware') return 'VMware';
    if (p === 'openstack') return 'OpenStack Cloud';
    if (p === 'aws') return 'Amazon Web Services';
    if (p === 'azure') return 'Microsoft Azure';
    if (p === 'gcp') return 'Google Cloud Platform';
    return pName || 'Cloud Provider';
  };

  const formatDate = (dateString) => {
    if (!dateString) return 'Never checked';
    try {
      const d = new Date(dateString);
      return d.toLocaleDateString('en-US', {
        month: 'short',
        day: 'numeric',
        year: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
      });
    } catch {
      return dateString;
    }
  };

  const handleTestConnection = async () => {
    try {
      setIsTesting(true);
      const res = await api.post(`/api/v1/integrations/${currentIntegration.integration_id}/test`);
      const { connected, message } = res.data;

      const updated = {
        ...currentIntegration,
        connection_status: connected ? 'success' : 'failed',
        last_checked_at: new Date().toISOString(),
        sync_error: connected ? null : message,
      };

      setCurrentIntegration(updated);
      if (onProviderUpdated) onProviderUpdated(updated);

      if (connected) {
        showToast('success', `Connection successful: ${message || 'Host is online.'}`);
      } else {
        showToast('error', `Connection test failed: ${message || 'Unable to establish connection.'}`);
      }
    } catch (err) {
      console.error('Connection test error:', err);
      const msg = err.response?.data?.detail || 'Connection test failed.';
      showToast('error', msg);
    } finally {
      setIsTesting(false);
    }
  };

  const handleScanFromModal = async () => {
    try {
      setIsScanning(true);
      const isVmware = (currentIntegration.provider_name || '').toLowerCase().includes('vmware') || (currentIntegration.provider_name || '').toLowerCase().includes('vsphere');
      const res = await api.post('/api/v1/compliance/scans/trigger', {
        integration_id: currentIntegration.integration_id,
        framework_ids: isVmware ? ['VMware-8.0'] : null,
      });
      showToast('success', `Security compliance scan "${res.data?.scan_name || currentIntegration.name}" queued! View live results in the Scans tab.`);
    } catch (err) {
      console.error('Scan trigger error:', err);
      const msg = err.response?.data?.detail || 'Failed to dispatch compliance scan.';
      showToast('error', msg);
    } finally {
      setIsScanning(false);
    }
  };

  const handleSaveEdit = async (e) => {
    e.preventDefault();
    if (!editName.trim()) {
      showToast('error', 'Integration name cannot be empty.');
      return;
    }

    try {
      setIsSaving(true);
      const isOpenstack = (currentIntegration.provider_name || '').toLowerCase() === 'openstack';
      const extraFields = isOpenstack
        ? {
            auth_url: editUrl.trim(),
            username: editUsername.trim(),
            project_name: editProjectName.trim(),
            user_domain_name: editUserDomainName.trim() || 'Default',
            project_domain_name: editProjectDomainName.trim() || 'Default',
            region_name: editRegionName.trim(),
            ...(editPassword ? { password: editPassword } : {}),
          }
        : {
            vcenter_url: editUrl.trim(),
            url: editUrl.trim(),
            username: editUsername.trim(),
            ...(editPassword ? { password: editPassword } : {}),
          };

      const payload = {
        name: editName.trim(),
        scan_schedule: editIsScheduleEnabled ? editSchedule : 'manual',
        is_schedule_enabled: editIsScheduleEnabled,
        extra_fields: extraFields,
        ...(isOpenstack ? {} : { vcenter_url: editUrl.trim() }),
        username: editUsername.trim(),
        ...(editPassword ? { password: editPassword } : {}),
      };

      const res = await api.put(`/api/v1/integrations/${currentIntegration.integration_id}`, payload);
      setCurrentIntegration(res.data);
      if (onProviderUpdated) onProviderUpdated(res.data);

      setActiveTab('overview');
      showToast('success', 'Provider configuration updated successfully.');
      handleTestConnection();
    } catch (err) {
      console.error('Failed to update integration:', err);
      const detail = err.response?.data?.detail || 'Failed to update provider.';
      showToast('error', detail);
    } finally {
      setIsSaving(false);
    }
  };

  const handleDelete = async () => {
    if (!window.confirm(`Are you sure you want to delete "${currentIntegration.name}"?`)) {
      return;
    }

    try {
      setIsDeleting(true);
      await api.delete(`/api/v1/integrations/${currentIntegration.integration_id}`);
      if (onProviderDeleted) onProviderDeleted(currentIntegration.integration_id);
      onClose();
    } catch (err) {
      console.error('Failed to delete integration:', err);
      showToast('error', 'Failed to delete integration.');
      setIsDeleting(false);
    }
  };

  const isConnected =
    (currentIntegration.connection_status || '').toLowerCase() === 'success' ||
    (currentIntegration.connection_status || '').toLowerCase() === 'connected';

  const isFailed =
    (currentIntegration.connection_status || '').toLowerCase() === 'failed' ||
    (currentIntegration.connection_status || '').toLowerCase() === 'error' ||
    Boolean(currentIntegration.sync_error);

  const isOpenstackIntegration =
    (currentIntegration.provider_name || '').toLowerCase() === 'openstack';

  const endpointUrl =
    currentIntegration.auth_data?.auth_url ||
    currentIntegration.auth_data?.vcenter_url ||
    currentIntegration.auth_data?.url ||
    'Not specified';

  const username =
    currentIntegration.auth_data?.username ||
    currentIntegration.auth_data?.client_id ||
    'Not specified';

  const modalContent = (
    <div className="fixed inset-0 z-50 overflow-y-auto bg-slate-900/60 dark:bg-black/80 backdrop-blur-xs flex items-center justify-center p-3 sm:p-6 min-h-screen">
      
      {/* Light & Dark Theme Adaptive Modal Shell */}
      <div className="relative w-full max-w-4xl bg-white dark:bg-slate-900 rounded-3xl shadow-2xl border border-slate-200 dark:border-slate-800 overflow-hidden text-slate-800 dark:text-slate-100 flex flex-col my-auto min-h-[520px] max-h-[92vh]">
        
        {/* Header Bar */}
        <div className="p-6 border-b border-slate-200 dark:border-slate-800 bg-slate-50/80 dark:bg-slate-800/60 flex flex-col sm:flex-row sm:items-center justify-between gap-4 shrink-0">
          <div className="flex items-center gap-4">
            <div className="relative">
              <ProviderLogo name={currentIntegration.provider_name} className="w-12 h-12" />
              <span
                className={`absolute -bottom-1 -right-1 w-4 h-4 rounded-full border-2 border-white dark:border-slate-900 flex items-center justify-center ${
                  isConnected
                    ? 'bg-emerald-500'
                    : isFailed
                    ? 'bg-rose-500'
                    : 'bg-amber-500'
                }`}
              >
                {isConnected && <span className="w-1.5 h-1.5 rounded-full bg-white animate-ping" />}
              </span>
            </div>

            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="text-lg font-bold text-slate-900 dark:text-white tracking-tight">
                  {currentIntegration.name}
                </h3>
                <span className="px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300 border border-slate-200 dark:border-slate-700">
                  {getBrandName(currentIntegration.provider_name)}
                </span>
              </div>

              <div className="flex items-center gap-2 mt-1">
                {isConnected ? (
                  <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-semibold bg-emerald-100 text-emerald-800 dark:bg-emerald-500/10 dark:text-emerald-400 border border-emerald-200 dark:border-emerald-500/30">
                    <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 animate-pulse" />
                    <span>Connected</span>
                  </span>
                ) : isFailed ? (
                  <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-semibold bg-rose-100 text-rose-800 dark:bg-rose-500/10 dark:text-rose-400 border border-rose-200 dark:border-rose-500/30">
                    <AlertTriangle className="w-3.5 h-3.5" />
                    <span>Connection Error</span>
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-semibold bg-amber-100 text-amber-800 dark:bg-amber-500/10 dark:text-amber-400 border border-amber-200 dark:border-amber-500/30">
                    <Clock className="w-3.5 h-3.5" />
                    <span>Pending Probe</span>
                  </span>
                )}
                <span className="text-[11px] text-slate-500 dark:text-slate-400">
                  • Verified {formatDate(currentIntegration.last_checked_at)}
                </span>
              </div>
            </div>
          </div>

          <div className="flex items-center gap-2 self-start sm:self-auto">
            <button
              type="button"
              onClick={handleTestConnection}
              disabled={isTesting || isScanning}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-semibold bg-white dark:bg-slate-800 hover:bg-slate-100 dark:hover:bg-slate-750 border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 transition-all shadow-xs cursor-pointer"
              title="Retest live connection"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${isTesting ? 'animate-spin text-indigo-600 dark:text-teal-400' : 'text-slate-400'}`} />
              <span>{isTesting ? 'Testing...' : 'Retest Live'}</span>
            </button>

            <button
              type="button"
              onClick={handleScanFromModal}
              disabled={isTesting || isScanning}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-semibold bg-indigo-50 dark:bg-indigo-950/40 hover:bg-indigo-100 dark:hover:bg-indigo-900/50 border border-indigo-200 dark:border-indigo-800 text-indigo-700 dark:text-indigo-300 transition-all shadow-xs cursor-pointer"
              title="Trigger compliance scan"
            >
              {isScanning ? (
                <>
                  <Loader2 className="w-3.5 h-3.5 animate-spin text-indigo-600 dark:text-indigo-400" />
                  <span>Scanning...</span>
                </>
              ) : (
                <>
                  <ShieldCheck className="w-3.5 h-3.5 text-indigo-600 dark:text-indigo-400" />
                  <span>Scan Now</span>
                </>
              )}
            </button>

            <button
              onClick={onClose}
              className="p-1.5 rounded-xl text-slate-400 hover:text-slate-600 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors cursor-pointer"
              title="Close (Esc)"
            >
              <X className="w-5 h-5" />
            </button>
          </div>
        </div>

        {/* Tabs Bar: "Overview" & "Edit Configuration" */}
        <div className="px-6 pt-3 border-b border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-900/60 flex items-center justify-between shrink-0">
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setActiveTab('overview')}
              className={`flex items-center gap-2 pb-3 px-3 text-xs font-semibold border-b-2 transition-all cursor-pointer ${
                activeTab === 'overview'
                  ? 'border-indigo-600 dark:border-teal-400 text-indigo-600 dark:text-teal-400 font-bold'
                  : 'border-transparent text-slate-500 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200'
              }`}
            >
              <Activity className="w-3.5 h-3.5" />
              <span>Overview</span>
            </button>

            <button
              type="button"
              onClick={() => setActiveTab('edit')}
              className={`flex items-center gap-2 pb-3 px-3 text-xs font-semibold border-b-2 transition-all cursor-pointer ${
                activeTab === 'edit'
                  ? 'border-indigo-600 dark:border-teal-400 text-indigo-600 dark:text-teal-400 font-bold'
                  : 'border-transparent text-slate-500 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200'
              }`}
            >
              <Sliders className="w-3.5 h-3.5" />
              <span>Edit Configuration</span>
            </button>
          </div>

          <div className="hidden sm:flex items-center gap-1.5 text-[11px] text-emerald-600 dark:text-teal-400 font-mono pb-2">
            <Lock className="w-3 h-3" />
            <span>Vault Encrypted</span>
          </div>
        </div>

        {/* Feedback Alert Toast */}
        {feedback && (
          <div
            className={`mx-6 mt-4 p-3 rounded-2xl flex items-center justify-between text-xs font-semibold border shrink-0 animate-in slide-in-from-top-1 ${
              feedback.type === 'success'
                ? 'bg-emerald-50 dark:bg-emerald-950/70 text-emerald-800 dark:text-emerald-200 border-emerald-200 dark:border-emerald-800'
                : 'bg-rose-50 dark:bg-rose-950/70 text-rose-800 dark:text-rose-200 border-rose-200 dark:border-rose-800'
            }`}
          >
            <div className="flex items-center gap-2">
              {feedback.type === 'success' ? (
                <CheckCircle2 className="w-4 h-4 text-emerald-500 dark:text-emerald-400 shrink-0" />
              ) : (
                <AlertTriangle className="w-4 h-4 text-rose-500 dark:text-rose-400 shrink-0" />
              )}
              <span>{feedback.message}</span>
            </div>
            <button onClick={() => setFeedback(null)} className="text-slate-400 hover:text-slate-600 dark:hover:text-white">✕</button>
          </div>
        )}

        {/* Tab 1: Overview */}
        {activeTab === 'overview' && (
          <div className="p-6 space-y-5 flex-1 overflow-y-auto">
            {/* 3 Metric Cards */}
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              {/* CONNECTIVITY */}
              <div className="p-4 rounded-2xl bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-700 flex flex-col justify-between">
                <span className="text-[11px] font-semibold text-slate-500 dark:text-slate-400 uppercase tracking-wider block">
                  Connectivity
                </span>
                <div className="mt-2 flex items-center gap-2.5">
                  {isConnected ? (
                    <>
                      <CheckCircle2 className="w-5 h-5 text-emerald-600 dark:text-emerald-400 shrink-0" />
                      <div>
                        <span className="text-sm font-bold text-slate-900 dark:text-white block">Connected</span>
                        <span className="text-[10px] text-emerald-600 dark:text-emerald-400">Host Responding</span>
                      </div>
                    </>
                  ) : isFailed ? (
                    <>
                      <XCircle className="w-5 h-5 text-rose-600 dark:text-rose-400 shrink-0" />
                      <div>
                        <span className="text-sm font-bold text-rose-600 dark:text-rose-300 block">Unreachable</span>
                        <span className="text-[10px] text-rose-600 dark:text-rose-400">Connection Failed</span>
                      </div>
                    </>
                  ) : (
                    <>
                      <Clock className="w-5 h-5 text-amber-500 shrink-0" />
                      <div>
                        <span className="text-sm font-bold text-slate-900 dark:text-white block">Pending Probe</span>
                        <span className="text-[10px] text-amber-500">Awaiting Check</span>
                      </div>
                    </>
                  )}
                </div>
              </div>

              {/* AUTOMATED SCAN FREQUENCY */}
              <div className="p-4 rounded-2xl bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-700 flex flex-col justify-between">
                <span className="text-[11px] font-semibold text-slate-500 dark:text-slate-400 uppercase tracking-wider block">
                  Automated Scan Frequency
                </span>
                <div className="mt-2 flex items-center gap-2.5">
                  <Clock className="w-5 h-5 text-indigo-600 dark:text-teal-400 shrink-0" />
                  <div>
                    <span className="text-sm font-bold text-slate-900 dark:text-white block capitalize">
                      {currentIntegration.is_schedule_enabled
                        ? `${currentIntegration.scan_schedule || 'Daily'} Audit`
                        : 'Manual Only'}
                    </span>
                    <span className="text-[10px] text-slate-500 dark:text-slate-400">
                      {currentIntegration.is_schedule_enabled ? 'Background Cron Active' : 'On-Demand Trigger'}
                    </span>
                  </div>
                </div>
              </div>

              {/* BENCHMARK COMPLIANCE */}
              <div className="p-4 rounded-2xl bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-700 flex flex-col justify-between">
                <span className="text-[11px] font-semibold text-slate-500 dark:text-slate-400 uppercase tracking-wider block">
                  Benchmark Compliance
                </span>
                <div className="mt-2 flex items-center gap-2.5">
                  <ShieldCheck className="w-5 h-5 text-indigo-600 dark:text-teal-400 shrink-0" />
                  <div>
                    <span className="text-sm font-bold text-slate-900 dark:text-white block">
                      {currentIntegration.last_scan_score
                        ? `${Math.round(currentIntegration.last_scan_score)}% Score`
                        : 'Pending Audit'}
                    </span>
                    <span className="text-[10px] text-slate-500 dark:text-slate-400">
                      {currentIntegration.last_scan_status || 'CIS Benchmark Baseline'}
                    </span>
                  </div>
                </div>
              </div>
            </div>

            {/* Target Infrastructure Host Box */}
            <div className="p-5 rounded-2xl bg-slate-50/70 dark:bg-slate-800/50 border border-slate-200 dark:border-slate-700 space-y-4">
              <div className="flex items-center justify-between border-b border-slate-200 dark:border-slate-700/80 pb-3">
                <span className="text-xs font-bold uppercase tracking-wider text-slate-700 dark:text-slate-300">
                  Target Infrastructure Host
                </span>
                <span className="text-[11px] text-indigo-600 dark:text-teal-400 font-mono">
                  Managed Endpoint
                </span>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5 text-xs">
                <div className="sm:col-span-2 p-3.5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700/80 flex items-center justify-between shadow-2xs">
                  <div className="overflow-hidden mr-3">
                    <span className="text-[10px] text-slate-400 uppercase tracking-wider block">Target Host / Management URL</span>
                    <span className="font-mono text-sm font-semibold text-indigo-600 dark:text-teal-300 truncate block mt-0.5">
                      {endpointUrl}
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={() => copyToClipboard(endpointUrl, 'url')}
                    className="p-2 rounded-lg bg-slate-100 hover:bg-slate-200 dark:bg-slate-800 dark:hover:bg-slate-700 text-slate-600 dark:text-slate-300 transition-colors shrink-0 cursor-pointer"
                    title="Copy URL"
                  >
                    {copiedText === 'url' ? <Check className="w-4 h-4 text-emerald-600 dark:text-teal-400" /> : <Copy className="w-4 h-4" />}
                  </button>
                </div>

                <div className="p-3.5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700/80 shadow-2xs">
                  <span className="text-[10px] text-slate-400 uppercase tracking-wider block">Service Account Username</span>
                  <span className="font-mono text-xs font-semibold text-slate-800 dark:text-slate-200 block mt-1">
                    {username}
                  </span>
                </div>

                <div className="p-3.5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700/80 shadow-2xs">
                  <span className="text-[10px] text-slate-400 uppercase tracking-wider block">Security Vault Keyring</span>
                  <span className="font-mono text-xs font-semibold text-emerald-600 dark:text-teal-400 flex items-center gap-1.5 mt-1">
                    <Lock className="w-3.5 h-3.5" />
                    <span>Fernet AES-256 Symmetric Key</span>
                  </span>
                </div>

                {isOpenstackIntegration && (
                  <>
                    <div className="p-3.5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700/80 shadow-2xs">
                      <span className="text-[10px] text-slate-400 uppercase tracking-wider block">Project / Tenant &amp; Domains</span>
                      <span className="font-mono text-xs font-semibold text-slate-800 dark:text-slate-200 block mt-1">
                        {currentIntegration.auth_data?.project_name || '—'} ({currentIntegration.auth_data?.user_domain_name || 'Default'} / {currentIntegration.auth_data?.project_domain_name || 'Default'})
                      </span>
                    </div>
                    <div className="p-3.5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700/80 shadow-2xs">
                      <span className="text-[10px] text-slate-400 uppercase tracking-wider block">Region</span>
                      <span className="font-mono text-xs font-semibold text-slate-800 dark:text-slate-200 block mt-1">
                        {currentIntegration.auth_data?.region_name || 'Auto / Default'}
                      </span>
                    </div>
                  </>
                )}
              </div>
            </div>

            {/* Connection Error Box directly in Overview */}
            {(isFailed || currentIntegration.sync_error) && (
              <div className="p-4 rounded-2xl bg-rose-50 dark:bg-rose-950/40 border border-rose-200 dark:border-rose-900/80 space-y-2.5">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2 text-rose-700 dark:text-rose-300 font-bold text-xs">
                    <AlertTriangle className="w-4 h-4 text-rose-500 shrink-0" />
                    <span>Connection Handshake Failure Detected</span>
                  </div>
                  <button
                    type="button"
                    onClick={() => setActiveTab('edit')}
                    className="text-xs font-bold text-rose-600 dark:text-rose-400 hover:underline flex items-center gap-1 cursor-pointer"
                  >
                    <span>Fix Credentials</span>
                    <ChevronRight className="w-3.5 h-3.5" />
                  </button>
                </div>

                <div className="p-3 rounded-xl bg-white dark:bg-black/50 border border-rose-200 dark:border-rose-950 font-mono text-xs text-rose-700 dark:text-rose-300 break-all select-all leading-relaxed">
                  {currentIntegration.sync_error ||
                    'Connection failed: Unable to authenticate with the target cloud endpoint.'}
                </div>

                <div className="flex items-center justify-between text-[11px] text-rose-600 dark:text-rose-400 pt-0.5">
                  <span>Check that the host URL is reachable and credentials are valid.</span>
                  <button
                    type="button"
                    onClick={handleTestConnection}
                    disabled={isTesting}
                    className="underline font-semibold hover:text-rose-800 dark:hover:text-rose-200 cursor-pointer ml-2 shrink-0"
                  >
                    {isTesting ? 'Retesting...' : 'Retest Now'}
                  </button>
                </div>
              </div>
            )}
          </div>
        )}

        {/* Tab 2: Edit Configuration */}
        {activeTab === 'edit' && (
          <form onSubmit={handleSaveEdit} className="p-6 space-y-4 flex-1 overflow-y-auto">
            <div>
              <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1">
                Integration Display Name <span className="text-rose-500">*</span>
              </label>
              <input
                type="text"
                required
                value={editName}
                onChange={(e) => setEditName(e.target.value)}
                className="w-full px-3.5 py-2.5 text-xs sm:text-sm rounded-xl bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-indigo-500 dark:focus:ring-teal-500 transition-all"
              />
            </div>

            <div>
              <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1">
                {isOpenstackIntegration ? 'Keystone Auth URL' : 'Target Host URL / Endpoint'} <span className="text-rose-500">*</span>
              </label>
              <input
                type="text"
                required
                value={editUrl}
                onChange={(e) => setEditUrl(e.target.value)}
                placeholder={isOpenstackIntegration ? 'https://keystone.example.com:5000/v3' : 'https://vcenter.example.com/sdk'}
                className="w-full px-3.5 py-2.5 text-xs sm:text-sm rounded-xl bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-indigo-500 dark:focus:ring-teal-500 transition-all font-mono"
              />
            </div>

            {isOpenstackIntegration && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1">
                    Project / Tenant Name <span className="text-rose-500">*</span>
                  </label>
                  <input
                    type="text"
                    required
                    value={editProjectName}
                    onChange={(e) => setEditProjectName(e.target.value)}
                    placeholder="admin"
                    className="w-full px-3.5 py-2.5 text-xs sm:text-sm rounded-xl bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-indigo-500 dark:focus:ring-teal-500 transition-all font-mono"
                  />
                </div>
                <div>
                  <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1">
                    Region Name
                  </label>
                  <input
                    type="text"
                    value={editRegionName}
                    onChange={(e) => setEditRegionName(e.target.value)}
                    placeholder="RegionOne"
                    className="w-full px-3.5 py-2.5 text-xs sm:text-sm rounded-xl bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-indigo-500 dark:focus:ring-teal-500 transition-all font-mono"
                  />
                </div>
                <div>
                  <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1">
                    User Domain Name
                  </label>
                  <input
                    type="text"
                    value={editUserDomainName}
                    onChange={(e) => setEditUserDomainName(e.target.value)}
                    placeholder="Default"
                    className="w-full px-3.5 py-2.5 text-xs sm:text-sm rounded-xl bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-indigo-500 dark:focus:ring-teal-500 transition-all font-mono"
                  />
                </div>
                <div>
                  <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1">
                    Project Domain Name
                  </label>
                  <input
                    type="text"
                    value={editProjectDomainName}
                    onChange={(e) => setEditProjectDomainName(e.target.value)}
                    placeholder="Default"
                    className="w-full px-3.5 py-2.5 text-xs sm:text-sm rounded-xl bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-indigo-500 dark:focus:ring-teal-500 transition-all font-mono"
                  />
                </div>
              </div>
            )}

            <div>
              <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1">
                {isOpenstackIntegration ? 'OpenStack Username' : 'Service Account Username'} <span className="text-rose-500">*</span>
              </label>
              <input
                type="text"
                required
                value={editUsername}
                onChange={(e) => setEditUsername(e.target.value)}
                placeholder={isOpenstackIntegration ? 'admin' : 'administrator@vsphere.local'}
                className="w-full px-3.5 py-2.5 text-xs sm:text-sm rounded-xl bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-indigo-500 dark:focus:ring-teal-500 transition-all font-mono"
              />
            </div>

            <div>
              <div className="flex items-center justify-between mb-1">
                <label className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                  Update Password
                </label>
                <span className="text-[10px] text-slate-400">
                  Leave blank to keep existing encrypted password
                </span>
              </div>
              <div className="relative">
                <input
                  type={showPassword ? 'text' : 'password'}
                  value={editPassword}
                  onChange={(e) => setEditPassword(e.target.value)}
                  placeholder="Enter new password (optional)"
                  className="w-full px-3.5 py-2.5 pr-10 text-xs sm:text-sm rounded-xl bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-indigo-500 dark:focus:ring-teal-500 transition-all font-mono"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword(!showPassword)}
                  className="absolute inset-y-0 right-0 pr-3 flex items-center text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
                >
                  {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </div>

            <div className="pt-2 border-t border-slate-200 dark:border-slate-800 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                  Automated Scan Schedule
                </span>
                <label className="relative inline-flex items-center cursor-pointer shrink-0">
                  <input
                    type="checkbox"
                    checked={editIsScheduleEnabled}
                    onChange={(e) => setEditIsScheduleEnabled(e.target.checked)}
                    className="sr-only peer"
                  />
                  <div className="w-9 h-5 bg-slate-300 dark:bg-slate-700 peer-focus:outline-none rounded-full peer peer-checked:after:translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:border-slate-300 after:border after:rounded-full after:h-4 after:w-4 after:transition-all peer-checked:bg-indigo-600 dark:peer-checked:bg-teal-500"></div>
                </label>
              </div>

              {editIsScheduleEnabled && (
                <select
                  value={editSchedule}
                  onChange={(e) => setEditSchedule(e.target.value)}
                  className="w-full text-xs font-medium px-3 py-2 rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-800 dark:text-slate-200 focus:outline-none focus:ring-2 focus:ring-indigo-500 dark:focus:ring-teal-500"
                >
                  <option value="hourly">Hourly (Every 1 hour)</option>
                  <option value="daily">Daily (Every 24 hours)</option>
                  <option value="weekly">Weekly (Every 7 days)</option>
                  <option value="monthly">Monthly (Every 30 days)</option>
                  <option value="manual">Manual (On-demand only)</option>
                </select>
              )}
            </div>

            <div className="pt-4 border-t border-slate-200 dark:border-slate-800 flex items-center justify-end gap-3">
              <button
                type="button"
                onClick={() => setActiveTab('overview')}
                className="px-4 py-2 text-xs font-semibold text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white rounded-xl hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors cursor-pointer"
              >
                Cancel
              </button>

              <button
                type="submit"
                disabled={isSaving}
                className="inline-flex items-center gap-2 px-5 py-2.5 text-xs font-bold text-white bg-indigo-600 hover:bg-indigo-700 dark:bg-teal-500 dark:hover:bg-teal-400 dark:text-slate-950 rounded-xl shadow-md disabled:opacity-50 transition-all cursor-pointer"
              >
                {isSaving ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Check className="w-3.5 h-3.5" />}
                <span>Save Changes & Retest</span>
              </button>
            </div>
          </form>
        )}

        {/* Footer */}
        <div className="px-6 py-4 border-t border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 flex items-center justify-between shrink-0">
          <button
            type="button"
            onClick={handleDelete}
            disabled={isDeleting || isTesting}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-rose-600 hover:text-rose-700 hover:bg-rose-50 dark:hover:bg-rose-950/40 rounded-xl transition-colors cursor-pointer"
          >
            {isDeleting ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Trash2 className="w-3.5 h-3.5" />}
            <span>Delete Provider</span>
          </button>

          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-2 text-xs font-semibold text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white rounded-xl transition-colors cursor-pointer"
            >
              Close
            </button>

            {activeTab !== 'edit' && (
              <button
                type="button"
                onClick={() => setActiveTab('edit')}
                className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-bold text-white bg-indigo-600 hover:bg-indigo-700 dark:bg-teal-500 dark:hover:bg-teal-400 dark:text-slate-950 rounded-xl shadow-md transition-all cursor-pointer"
              >
                <Edit3 className="w-3.5 h-3.5" />
                <span>Edit Configuration</span>
              </button>
            )}
          </div>
        </div>

      </div>
    </div>
  );

  return createPortal(modalContent, document.body);
};


// ============================================================================
// 4. MAIN PROVIDERS PAGE COMPONENT
// ============================================================================
export const ProvidersPage = () => {
  const [integrations, setIntegrations] = useState([]);
  const [loading, setLoading] = useState(true);
  const [isModalOpen, setIsModalOpen] = useState(false);
  const [selectedIntegrationForDetails, setSelectedIntegrationForDetails] = useState(null);
  
  const [testingId, setTestingId] = useState(null);
  const [deletingId, setDeletingId] = useState(null);
  const [scanningId, setScanningId] = useState(null);
  const [notification, setNotification] = useState(null);

  // Search & Filter Toolbar States
  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState('all');
  const [providerFilter, setProviderFilter] = useState('all');
  const [cadenceFilter, setCadenceFilter] = useState('all');

  const getSearchableText = (item) => {
    if (!item) return '';
    const rawProvider = (item.provider_name || '').toLowerCase();
    
    // Cloud provider aliases & synonyms
    const providerAliases = [];
    if (rawProvider.includes('vsphere') || rawProvider.includes('vmware')) {
      providerAliases.push('vmware', 'vsphere', 'vcenter', 'esxi', 'esx', 'virtual center');
    }
    if (rawProvider.includes('openstack')) {
      providerAliases.push('openstack', 'keystone', 'nova', 'cinder', 'neutron', 'horizon');
    }
    if (rawProvider.includes('aws') || rawProvider.includes('amazon')) {
      providerAliases.push('aws', 'amazon', 'amazon web services', 'ec2', 's3', 'iam');
    }

    // Extract all values from auth_data (e.g. host URL, username, client_id, domain, project, etc.)
    const authValues = [];
    if (item.auth_data && typeof item.auth_data === 'object') {
      Object.values(item.auth_data).forEach((val) => {
        if (typeof val === 'string' || typeof val === 'number') {
          authValues.push(String(val));
        }
      });
    }

    // Status keywords
    const statusText = (item.connection_status || '').toLowerCase();
    const statusTerms = [];
    if (statusText === 'success' || statusText === 'connected') {
      statusTerms.push('connected', 'online', 'active', 'healthy', 'success');
    } else if (statusText === 'failed' || statusText === 'error' || item.sync_error) {
      statusTerms.push('failed', 'error', 'offline', 'unreachable', 'attention');
    } else {
      statusTerms.push('pending', 'probe', 'awaiting');
    }

    // Schedule terms
    const scheduleTerms = item.is_schedule_enabled
      ? [item.scan_schedule || 'daily', `${item.scan_schedule || 'daily'} audit`]
      : ['manual', 'disabled', 'on-demand'];

    // Scan posture
    const scanTerms = [
      item.last_scan_status || '',
      item.last_scan_score !== undefined ? `${Math.round(item.last_scan_score)}%` : '',
    ];

    const allParts = [
      item.name || '',
      rawProvider,
      ...providerAliases,
      ...authValues,
      ...statusTerms,
      ...scheduleTerms,
      ...scanTerms,
      item.sync_error || '',
    ];

    return allParts.filter(Boolean).join(' ').toLowerCase();
  };

  const filteredIntegrations = integrations.filter((item) => {
    // 1. Search Query filter (multi-word token matching across all provider fields)
    if (searchQuery.trim()) {
      const tokens = searchQuery.toLowerCase().trim().split(/\s+/).filter(Boolean);
      const searchable = getSearchableText(item);
      const matchesAll = tokens.every((token) => searchable.includes(token));
      if (!matchesAll) return false;
    }

    // 2. Status Filter
    if (statusFilter !== 'all') {
      const status = (item.connection_status || '').toLowerCase();
      if (statusFilter === 'connected') {
        if (status !== 'success' && status !== 'connected') return false;
      } else if (statusFilter === 'failed') {
        if (status !== 'failed' && status !== 'error' && !item.sync_error) return false;
      } else if (statusFilter === 'pending') {
        if (status === 'success' || status === 'connected' || status === 'failed' || status === 'error' || item.sync_error) return false;
      }
    }

    // 3. Provider Brand Filter
    if (providerFilter !== 'all') {
      const p = (item.provider_name || '').toLowerCase();
      if (providerFilter === 'vmware' && !p.includes('vmware') && !p.includes('vsphere')) return false;
      if (providerFilter === 'openstack' && !p.includes('openstack')) return false;
      if (providerFilter === 'aws' && !p.includes('aws') && !p.includes('amazon')) return false;
    }

    // 4. Cadence / Schedule Filter
    if (cadenceFilter !== 'all') {
      if (cadenceFilter === 'manual') {
        if (item.is_schedule_enabled) return false;
      } else {
        if (!item.is_schedule_enabled || (item.scan_schedule || 'daily').toLowerCase() !== cadenceFilter) return false;
      }
    }

    return true;
  });

  const isFilteringActive =
    Boolean(searchQuery.trim()) ||
    statusFilter !== 'all' ||
    providerFilter !== 'all' ||
    cadenceFilter !== 'all';

  const resetFilters = () => {
    setSearchQuery('');
    setStatusFilter('all');
    setProviderFilter('all');
    setCadenceFilter('all');
  };

  const fetchIntegrations = async () => {
    try {
      setLoading(true);
      const response = await api.get('/api/v1/integrations');
      if (Array.isArray(response.data)) {
        setIntegrations(response.data);
      }
    } catch (err) {
      console.error('Failed to fetch integrations:', err);
      showNotification('error', 'Failed to load cloud providers. Please verify backend connection.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchIntegrations();
  }, []);

  const showNotification = (type, message) => {
    setNotification({ type, message });
    setTimeout(() => {
      setNotification(null);
    }, 5000);
  };

  const handleTestConnection = async (integrationId, e) => {
    if (e) e.stopPropagation();
    try {
      setTestingId(integrationId);
      const response = await api.post(`/api/v1/integrations/${integrationId}/test`);
      const { connected, message } = response.data;

      setIntegrations((prev) =>
        prev.map((item) =>
          item.integration_id === integrationId
            ? {
                ...item,
                connection_status: connected ? 'success' : 'failed',
                last_checked_at: new Date().toISOString(),
                sync_error: connected ? null : message,
              }
            : item
        )
      );

      if (selectedIntegrationForDetails?.integration_id === integrationId) {
        setSelectedIntegrationForDetails((prev) => ({
          ...prev,
          connection_status: connected ? 'success' : 'failed',
          last_checked_at: new Date().toISOString(),
          sync_error: connected ? null : message,
        }));
      }

      if (connected) {
        showNotification('success', `Connection successful: ${message || 'Host is online.'}`);
      } else {
        showNotification('error', `Connection test failed: ${message || 'Unable to reach provider.'}`);
      }
    } catch (err) {
      console.error('Error testing connection:', err);
      const msg = err.response?.data?.detail || 'Connection test encountered an error.';
      showNotification('error', msg);
    } finally {
      setTestingId(null);
    }
  };

  const handleDelete = async (integrationId, name, e) => {
    if (e) e.stopPropagation();
    if (!window.confirm(`Are you sure you want to remove the provider "${name}"? Associated scans and reports will be deleted.`)) {
      return;
    }

    try {
      setDeletingId(integrationId);
      await api.delete(`/api/v1/integrations/${integrationId}`);
      setIntegrations((prev) => prev.filter((item) => item.integration_id !== integrationId));
      if (selectedIntegrationForDetails?.integration_id === integrationId) {
        setSelectedIntegrationForDetails(null);
      }
      showNotification('success', `Provider "${name}" deleted successfully.`);
    } catch (err) {
      console.error('Failed to delete integration:', err);
      showNotification('error', 'Failed to delete integration. Please try again.');
    } finally {
      setDeletingId(null);
    }
  };

  const handleDirectScan = async (item, e) => {
    e?.stopPropagation();
    setScanningId(item.integration_id);
    try {
      const isVmware = (item.provider_name || '').toLowerCase().includes('vmware') || (item.provider_name || '').toLowerCase().includes('vsphere');
      const res = await api.post('/api/v1/compliance/scans/trigger', {
        integration_id: item.integration_id,
        framework_ids: isVmware ? ['VMware-8.0'] : null,
      });
      showNotification(
        'success',
        `Security compliance scan "${res.data?.scan_name || item.name}" queued! View live progress in the Scans tab.`
      );
    } catch (err) {
      console.error('Direct scan trigger error:', err);
      showNotification('error', err.response?.data?.detail || 'Failed to dispatch compliance scan.');
    } finally {
      setScanningId(null);
    }
  };

  const formatDate = (dateString) => {
    if (!dateString) return 'Never';
    try {
      const d = new Date(dateString);
      return d.toLocaleDateString('en-US', {
        month: 'short',
        day: 'numeric',
        year: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
      });
    } catch {
      return dateString;
    }
  };

  const getCleanBrandName = (pName) => {
    const p = (pName || '').toLowerCase();
    if (p === 'vsphere' || p === 'vmware') return 'VMware';
    if (p === 'openstack') return 'OpenStack Cloud';
    if (p === 'aws') return 'Amazon Web Services';
    return pName || 'Cloud';
  };

  const renderStatusBadge = (status) => {
    const s = (status || '').toLowerCase();
    if (s === 'success' || s === 'connected') {
      return (
        <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-semibold bg-emerald-50 text-emerald-700 dark:bg-emerald-950/60 dark:text-emerald-400 border border-emerald-200 dark:border-emerald-800">
          <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 animate-pulse" />
          <span>Connected</span>
        </span>
      );
    }
    if (s === 'failed' || s === 'error') {
      return (
        <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-semibold bg-rose-50 text-rose-700 dark:bg-rose-950/60 dark:text-rose-400 border border-rose-200 dark:border-rose-800">
          <XCircle className="w-3.5 h-3.5" />
          <span>Failed</span>
        </span>
      );
    }
    return (
      <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-semibold bg-amber-50 text-amber-700 dark:bg-amber-950/60 dark:text-amber-400 border border-amber-200 dark:border-amber-800">
        <Clock className="w-3.5 h-3.5" />
        <span>Pending</span>
      </span>
    );
  };

  const renderLastScanBadge = (item) => {
    const status = (item.last_scan_status || '').toUpperCase();

    if (!status || status === 'NEVER_SCANNED') {
      return (
        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-semibold w-fit bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-400 border border-slate-200 dark:border-slate-700">
          <Clock className="w-3 h-3 text-slate-400" />
          <span>Never Scanned</span>
        </span>
      );
    }

    if (status === 'COMPLETED' || status === 'COMPLIANT') {
      const score = item.last_scan_score !== undefined && item.last_scan_score !== null
        ? Math.round(item.last_scan_score)
        : null;

      return (
        <div className="flex flex-col gap-1">
          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-semibold w-fit bg-emerald-50 text-emerald-700 dark:bg-emerald-950/60 dark:text-emerald-400 border border-emerald-200 dark:border-emerald-800">
            <CheckCircle2 className="w-3 h-3" />
            <span>Completed</span>
          </span>
          {score !== null && (
            <span className={`text-[11px] font-semibold ${
              score >= 70 ? 'text-emerald-600 dark:text-emerald-400' : 'text-amber-600 dark:text-amber-400'
            }`}>
              Score: {score}%
            </span>
          )}
        </div>
      );
    }

    if (status === 'RUNNING') {
      return (
        <div className="flex flex-col gap-1">
          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-semibold w-fit bg-blue-50 text-blue-700 dark:bg-blue-950/60 dark:text-blue-400 border border-blue-200 dark:border-blue-800">
            <Loader2 className="w-3 h-3 animate-spin" />
            <span>Scanning...</span>
          </span>
        </div>
      );
    }

    if (status === 'FAILED') {
      return (
        <div className="flex flex-col gap-1">
          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-semibold w-fit bg-rose-50 text-rose-700 dark:bg-rose-950/60 dark:text-rose-400 border border-rose-200 dark:border-rose-800">
            <XCircle className="w-3 h-3" />
            <span>Failed</span>
          </span>
        </div>
      );
    }

    // Fallback for other states
    return (
      <div className="flex flex-col gap-1">
        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-semibold w-fit bg-amber-50 text-amber-700 dark:bg-amber-950/60 dark:text-amber-400 border border-amber-200 dark:border-amber-800">
          <AlertTriangle className="w-3 h-3" />
          <span>{item.last_scan_status}</span>
        </span>
        {item.last_scan_score !== undefined && item.last_scan_score !== null && (
          <span className="text-[11px] text-slate-500 font-medium">
            Score: {Math.round(item.last_scan_score)}%
          </span>
        )}
      </div>
    );
  };

  return (
    <div className="space-y-6">
      {/* Top Banner / Breadcrumb */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-900 dark:text-white tracking-tight">
            Cloud Providers
          </h1>
          <p className="text-sm text-slate-500 dark:text-slate-400 mt-1">
            Manage your connected multi-cloud environments, automated scan cadences, and connectivity status.
          </p>
        </div>

        <div className="flex items-center gap-3">
          <button
            onClick={fetchIntegrations}
            disabled={loading}
            className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-semibold rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors shadow-2xs cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>

          <button
            onClick={() => setIsModalOpen(true)}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-bold rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-teal-500 dark:hover:bg-teal-400 text-white dark:text-slate-950 shadow-sm transition-all cursor-pointer"
          >
            <Plus className="w-4 h-4" />
            <span>Add Provider</span>
          </button>
        </div>
      </div>

      {/* Global Toast Notification */}
      {notification && (
        <div
          className={`p-3.5 rounded-2xl flex items-center justify-between text-xs font-semibold border ${
            notification.type === 'success'
              ? 'bg-emerald-50 text-emerald-800 border-emerald-200 dark:bg-emerald-950/60 dark:text-emerald-300 dark:border-emerald-800'
              : 'bg-rose-50 text-rose-800 border-rose-200 dark:bg-rose-950/60 dark:text-rose-300 dark:border-rose-800'
          }`}
        >
          <div className="flex items-center gap-2.5">
            {notification.type === 'success' ? (
              <CheckCircle2 className="w-4 h-4 text-emerald-500 shrink-0" />
            ) : (
              <AlertTriangle className="w-4 h-4 text-rose-500 shrink-0" />
            )}
            <span>{notification.message}</span>
          </div>
          <button
            onClick={() => setNotification(null)}
            className="text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 text-xs ml-4"
          >
            ✕
          </button>
        </div>
      )}

      {/* Filters and Search Bar Toolbar (Replacing Stats Cards) */}
      <div className="p-4 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 shadow-2xs flex flex-col md:flex-row items-stretch md:items-center justify-between gap-3">
        {/* Search Bar */}
        <div className="relative flex-1 min-w-[240px]">
          <Search className="absolute left-3.5 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-400 pointer-events-none" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search by name, platform, host URL, username, status..."
            autoComplete="off"
            spellCheck="false"
            className="w-full pl-10 pr-9 py-2 text-xs sm:text-sm rounded-xl bg-slate-50 dark:bg-slate-800/80 border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-white placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-indigo-500 dark:focus:ring-teal-500 transition-all"
          />
          {searchQuery && (
            <button
              type="button"
              onClick={() => setSearchQuery('')}
              className="absolute inset-y-0 right-0 pr-3 flex items-center text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 text-xs"
              title="Clear search"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          )}
        </div>

        {/* Filter Dropdowns */}
        <div className="flex flex-wrap items-center gap-2.5">
          {/* Status Filter */}
          <div className="flex items-center gap-1.5">
            <span className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider hidden lg:inline">Status:</span>
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="text-xs font-semibold px-3 py-2 rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800 text-slate-700 dark:text-slate-200 focus:outline-none focus:ring-2 focus:ring-indigo-500 dark:focus:ring-teal-500 cursor-pointer"
            >
              <option value="all">All Statuses ({integrations.length})</option>
              <option value="connected">
                Connected ({integrations.filter((i) => i.connection_status === 'success' || i.connection_status === 'connected').length})
              </option>
              <option value="failed">
                Failed ({integrations.filter((i) => i.connection_status === 'failed' || i.sync_error).length})
              </option>
              <option value="pending">
                Pending Probe
              </option>
            </select>
          </div>

          {/* Provider Cloud Filter */}
          <div className="flex items-center gap-1.5">
            <span className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider hidden lg:inline">Platform:</span>
            <select
              value={providerFilter}
              onChange={(e) => setProviderFilter(e.target.value)}
              className="text-xs font-semibold px-3 py-2 rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800 text-slate-700 dark:text-slate-200 focus:outline-none focus:ring-2 focus:ring-indigo-500 dark:focus:ring-teal-500 cursor-pointer"
            >
              <option value="all">All Platforms</option>
              <option value="vmware">VMware</option>
              <option value="openstack">OpenStack Cloud</option>
              <option value="aws">Amazon Web Services</option>
            </select>
          </div>

          {/* Cadence Filter */}
          <div className="flex items-center gap-1.5">
            <span className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider hidden lg:inline">Cadence:</span>
            <select
              value={cadenceFilter}
              onChange={(e) => setCadenceFilter(e.target.value)}
              className="text-xs font-semibold px-3 py-2 rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800 text-slate-700 dark:text-slate-200 focus:outline-none focus:ring-2 focus:ring-indigo-500 dark:focus:ring-teal-500 cursor-pointer"
            >
              <option value="all">All Cadences</option>
              <option value="daily">Daily Scans</option>
              <option value="weekly">Weekly Scans</option>
              <option value="monthly">Monthly Scans</option>
              <option value="manual">Manual Only</option>
            </select>
          </div>

          {/* Reset Filters button */}
          {isFilteringActive && (
            <button
              type="button"
              onClick={resetFilters}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-semibold text-rose-600 hover:text-rose-700 dark:text-rose-400 dark:hover:text-rose-300 hover:bg-rose-50 dark:hover:bg-rose-950/40 rounded-xl transition-colors cursor-pointer"
              title="Reset all search & filter options"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              <span>Reset</span>
            </button>
          )}
        </div>
      </div>

      {/* Main Providers Table */}
      {loading ? (
        <div className="py-24 flex flex-col items-center justify-center text-slate-400 text-xs gap-3">
          <Loader2 className="w-8 h-8 animate-spin text-indigo-600 dark:text-teal-400" />
          <span>Loading cloud provider integrations...</span>
        </div>
      ) : integrations.length === 0 ? (
        <div className="p-12 text-center rounded-3xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
          <div className="w-12 h-12 rounded-2xl bg-indigo-50 dark:bg-slate-800 flex items-center justify-center text-indigo-600 dark:text-teal-400 mx-auto">
            <Server className="w-6 h-6" />
          </div>
          <div>
            <h3 className="text-base font-bold text-slate-900 dark:text-white">
              No Cloud Providers Connected Yet
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-1 max-w-sm mx-auto">
              Connect your VMware vCenter, OpenStack Keystone, or AWS account to initiate automated compliance scanning.
            </p>
          </div>
          <button
            onClick={() => setIsModalOpen(true)}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-bold rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-teal-500 dark:hover:bg-teal-400 text-white dark:text-slate-950 transition-all cursor-pointer shadow-sm"
          >
            <Plus className="w-4 h-4" />
            <span>Connect First Provider</span>
          </button>
        </div>
      ) : (
        <div className="rounded-3xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 shadow-2xs overflow-hidden">
          {/* Table Header Count Subbar */}
          <div className="px-6 py-3 border-b border-slate-100 dark:border-slate-800/80 bg-slate-50/50 dark:bg-slate-900/50 flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span className="font-medium">
              Showing <strong className="text-slate-900 dark:text-white">{filteredIntegrations.length}</strong> of {integrations.length} cloud providers
              {isFilteringActive && <span className="ml-1 text-indigo-600 dark:text-teal-400 font-semibold">(Filtered)</span>}
            </span>
            {isFilteringActive && (
              <button
                type="button"
                onClick={resetFilters}
                className="text-[11px] font-semibold text-slate-500 hover:text-slate-800 dark:hover:text-slate-200 underline cursor-pointer"
              >
                Clear all filters
              </button>
            )}
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs text-slate-600 dark:text-slate-300">
              <thead className="bg-slate-50 dark:bg-slate-800/60 border-b border-slate-200 dark:border-slate-800 text-[11px] uppercase tracking-wider text-slate-500 dark:text-slate-400 font-semibold">
                <tr>
                  <th className="px-6 py-4">Cloud Provider</th>
                  <th className="px-6 py-4">Target Host / URL</th>
                  <th className="px-6 py-4">Connection Status</th>
                  <th className="px-6 py-4">Last Scan Status</th>
                  <th className="px-6 py-4">Scan Cadence</th>
                  <th className="px-6 py-4">Date Added</th>
                  <th className="px-6 py-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {filteredIntegrations.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="px-6 py-12 text-center">
                      <div className="flex flex-col items-center justify-center gap-2 max-w-sm mx-auto text-slate-500 dark:text-slate-400">
                        <Search className="w-8 h-8 text-slate-300 dark:text-slate-600" />
                        <span className="text-sm font-semibold text-slate-800 dark:text-slate-200">
                          No matching cloud providers found
                        </span>
                        <p className="text-xs text-slate-400 dark:text-slate-500">
                          Try adjusting your search query or filter options above.
                        </p>
                        <button
                          type="button"
                          onClick={resetFilters}
                          className="mt-2 px-3 py-1.5 rounded-lg text-xs font-bold text-indigo-600 dark:text-teal-400 bg-indigo-50 dark:bg-slate-800 hover:underline cursor-pointer"
                        >
                          Clear all filters
                        </button>
                      </div>
                    </td>
                  </tr>
                ) : (
                  filteredIntegrations.map((item) => {
                    const isTesting = testingId === item.integration_id;
                    const isDeleting = deletingId === item.integration_id;

                    return (
                    <tr
                      key={item.integration_id}
                      onClick={() => setSelectedIntegrationForDetails(item)}
                      className="hover:bg-slate-50/80 dark:hover:bg-slate-800/50 transition-colors cursor-pointer group"
                    >
                      {/* Provider Brand Logo & Display Name */}
                      <td className="px-6 py-4">
                        <div className="flex items-center gap-3">
                          <ProviderLogo name={item.provider_name} className="w-8 h-8" />
                          <div>
                            <span className="font-bold text-slate-900 dark:text-white block group-hover:text-indigo-600 dark:group-hover:text-teal-400 transition-colors">
                              {item.name}
                            </span>
                            <span className="text-[11px] text-slate-400 font-medium">
                              {getCleanBrandName(item.provider_name)}
                            </span>
                          </div>
                        </div>
                      </td>

                      {/* Target Host URL */}
                      <td className="px-6 py-4 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                        <span className="truncate max-w-[200px] block" title={item.auth_data?.vcenter_url || item.auth_data?.url || item.auth_data?.auth_url}>
                          {item.auth_data?.vcenter_url ||
                            item.auth_data?.url ||
                            item.auth_data?.auth_url ||
                            '—'}
                        </span>
                      </td>

                      {/* Connection Health */}
                      <td className="px-6 py-4">
                        <div className="flex flex-col gap-0.5">
                          {renderStatusBadge(item.connection_status)}
                          {item.last_checked_at && (
                            <span className="text-[10px] text-slate-400">
                              Checked: {formatDate(item.last_checked_at)}
                            </span>
                          )}
                          {item.sync_error && (
                            <span
                              className="text-[10px] text-rose-500 max-w-xs truncate"
                              title={item.sync_error}
                            >
                              {item.sync_error}
                            </span>
                          )}
                        </div>
                      </td>

                      {/* Last Scan Posture */}
                      <td className="px-6 py-4">
                        {renderLastScanBadge(item)}
                      </td>

                      {/* Scan Cadence */}
                      <td className="px-6 py-4">
                        <div className="flex flex-col gap-0.5">
                          {item.is_schedule_enabled ? (
                            <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-800 dark:text-slate-200">
                              <Clock className="w-3.5 h-3.5 text-indigo-500" />
                              <span className="capitalize">{item.scan_schedule || 'Daily'}</span>
                            </div>
                          ) : (
                            <span className="text-xs text-slate-400">Manual (Disabled)</span>
                          )}
                        </div>
                      </td>

                      {/* Date Added */}
                      <td className="px-6 py-4 text-slate-500 dark:text-slate-400">
                        <div className="flex items-center gap-1.5">
                          <Calendar className="w-3.5 h-3.5 text-slate-400" />
                          <span>{formatDate(item.added_at || item.created_at)}</span>
                        </div>
                      </td>

                      {/* Row Actions */}
                      <td className="px-6 py-4 text-right">
                        <div className="flex items-center justify-end gap-2" onClick={(e) => e.stopPropagation()}>
                          <button
                            type="button"
                            onClick={() => setSelectedIntegrationForDetails(item)}
                            title="Inspect details and edit"
                            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-700 dark:text-slate-200 hover:text-indigo-600 dark:hover:text-teal-400 text-xs font-semibold transition-colors cursor-pointer"
                          >
                            <Edit3 className="w-3.5 h-3.5" />
                            <span>Details</span>
                          </button>

                          <button
                            type="button"
                            onClick={(e) => handleDirectScan(item, e)}
                            disabled={scanningId === item.integration_id || isTesting || isDeleting}
                            title="Run Compliance Scan"
                            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-indigo-200 dark:border-indigo-800/80 bg-indigo-50 dark:bg-indigo-950/40 text-indigo-700 dark:text-indigo-300 hover:bg-indigo-100 dark:hover:bg-indigo-900/50 transition-colors disabled:opacity-50 text-xs font-semibold cursor-pointer"
                          >
                            {scanningId === item.integration_id ? (
                              <>
                                <Loader2 className="w-3.5 h-3.5 animate-spin text-indigo-500" />
                                <span>Scanning...</span>
                              </>
                            ) : (
                              <>
                                <ShieldCheck className="w-3.5 h-3.5 text-indigo-600 dark:text-indigo-400" />
                                <span>Scan</span>
                              </>
                            )}
                          </button>

                          <button
                            type="button"
                            onClick={(e) => handleTestConnection(item.integration_id, e)}
                            disabled={isTesting || isDeleting}
                            title="Test Live Connection"
                            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-700 dark:text-slate-200 hover:text-indigo-600 dark:hover:text-teal-400 transition-colors disabled:opacity-50 text-xs font-semibold cursor-pointer"
                          >
                            {isTesting ? (
                              <>
                                <Loader2 className="w-3.5 h-3.5 animate-spin text-indigo-500" />
                                <span>Testing...</span>
                              </>
                            ) : (
                              <>
                                <RefreshCw className="w-3.5 h-3.5" />
                                <span>Ping</span>
                              </>
                            )}
                          </button>

                          <button
                            type="button"
                            onClick={(e) => handleDelete(item.integration_id, item.name, e)}
                            disabled={isTesting || isDeleting}
                            title="Remove Provider"
                            className="p-1.5 rounded-lg text-slate-400 hover:text-rose-600 dark:hover:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-950/40 transition-colors disabled:opacity-50 cursor-pointer"
                          >
                            {isDeleting ? (
                              <Loader2 className="w-4 h-4 animate-spin text-rose-500" />
                            ) : (
                              <Trash2 className="w-4 h-4" />
                            )}
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                }))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Add Provider Wizard Modal */}
      <AddProviderModal
        isOpen={isModalOpen}
        onClose={() => setIsModalOpen(false)}
        onProviderAdded={(newIntegration) => {
          setIntegrations((prev) => [newIntegration, ...prev]);
          showNotification('success', `Provider "${newIntegration.name}" added successfully.`);
        }}
      />

      {/* Provider Details & Edit Modal */}
      <ProviderDetailsModal
        isOpen={!!selectedIntegrationForDetails}
        integration={selectedIntegrationForDetails}
        onClose={() => setSelectedIntegrationForDetails(null)}
        onProviderUpdated={(updated) => {
          setIntegrations((prev) =>
            prev.map((p) => (p.integration_id === updated.integration_id ? updated : p))
          );
        }}
        onProviderDeleted={(deletedId) => {
          setIntegrations((prev) => prev.filter((p) => p.integration_id !== deletedId));
          setSelectedIntegrationForDetails(null);
        }}
      />
    </div>
  );
};

export default ProvidersPage;
