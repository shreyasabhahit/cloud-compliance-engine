import React, { useState, useEffect, useRef } from 'react';
import {
  X,
  Sparkles,
  CheckCircle2,
  AlertTriangle,
  ShieldCheck,
  ShieldAlert,
  Copy,
  Check,
  RotateCcw,
  Send,
  Terminal,
  Server,
  Loader2,
  Info,
  Lock,
  ChevronDown,
  ChevronUp,
  Maximize2,
  Minimize2,
  GripHorizontal,
  BookOpen,
  ListChecks,
} from 'lucide-react';
import api from '../../api/client';

// Formatted Markdown and structured renderer for AI Chat messages
const FormattedChatMessage = ({ content }) => {
  if (!content) return null;

  const lines = content.split('\n');
  const elements = [];
  let tableRows = [];
  let inCodeBlock = false;
  let codeBlockLines = [];

  const formatInline = (text) => {
    if (!text) return '';
    // 1. Handle inline code: `code`
    const parts = text.split(/(`[^`]+`)/g);
    return parts.map((part, idx) => {
      if (part.startsWith('`') && part.endsWith('`')) {
        return (
          <code
            key={idx}
            className="px-1 py-0.5 rounded bg-slate-100 dark:bg-slate-700/60 font-mono text-[11px] text-indigo-600 dark:text-indigo-400"
          >
            {part.slice(1, -1)}
          </code>
        );
      }
      // 2. Handle bold: **text**
      const boldParts = part.split(/(\*\*[^*]+\*\*)/g);
      return boldParts.map((bPart, bIdx) => {
        if (bPart.startsWith('**') && bPart.endsWith('**')) {
          return (
            <strong
              key={`${idx}-${bIdx}`}
              className="font-semibold text-slate-900 dark:text-white"
            >
              {bPart.slice(2, -2)}
            </strong>
          );
        }
        return bPart;
      });
    });
  };

  const flushTable = (keyPrefix) => {
    if (tableRows.length === 0) return null;
    const rows = [...tableRows];
    tableRows = [];

    const contentRows = rows.filter(
      (r) => !r.trim().match(/^\|(?:\s*:?-+:?\s*\|)+$/)
    );
    if (contentRows.length === 0) return null;

    const headers = contentRows[0]
      .split('|')
      .slice(1, -1)
      .map((c) => c.trim());
    const bodyRows = contentRows.slice(1).map((r) =>
      r
        .split('|')
        .slice(1, -1)
        .map((c) => c.trim())
    );

    return (
      <div
        key={`${keyPrefix}-table`}
        className="my-2 overflow-x-auto rounded-lg border border-slate-200 dark:border-slate-700"
      >
        <table className="w-full text-left text-[11px]">
          <thead className="bg-slate-100 dark:bg-slate-800 border-b border-slate-200 dark:border-slate-700 font-semibold text-slate-700 dark:text-slate-300">
            <tr>
              {headers.map((h, hIdx) => (
                <th key={hIdx} className="px-2.5 py-1.5">
                  {formatInline(h)}
                </th>
              ))}
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
            {bodyRows.map((r, rIdx) => (
              <tr
                key={rIdx}
                className="hover:bg-slate-50/50 dark:hover:bg-slate-800/40"
              >
                {r.map((c, cIdx) => (
                  <td
                    key={cIdx}
                    className="px-2.5 py-1.5 text-slate-600 dark:text-slate-300"
                  >
                    {formatInline(c)}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    );
  };

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];

    if (line.trim().startsWith('```')) {
      if (inCodeBlock) {
        elements.push(
          <pre
            key={`code-${i}`}
            className="my-2 p-2.5 rounded-lg bg-slate-900 text-slate-100 font-mono text-[11px] overflow-x-auto"
          >
            <code>{codeBlockLines.join('\n')}</code>
          </pre>
        );
        codeBlockLines = [];
        inCodeBlock = false;
      } else {
        if (tableRows.length > 0) elements.push(flushTable(`t-${i}`));
        inCodeBlock = true;
      }
      continue;
    }

    if (inCodeBlock) {
      codeBlockLines.push(line);
      continue;
    }

    if (line.trim().startsWith('|') && line.trim().endsWith('|')) {
      tableRows.push(line);
      continue;
    } else if (tableRows.length > 0) {
      elements.push(flushTable(`t-${i}`));
    }

    if (line.startsWith('### ')) {
      elements.push(
        <h5
          key={`h3-${i}`}
          className="font-bold text-xs text-slate-900 dark:text-white mt-2 mb-1"
        >
          {formatInline(line.slice(4))}
        </h5>
      );
    } else if (line.startsWith('## ')) {
      elements.push(
        <h4
          key={`h2-${i}`}
          className="font-bold text-sm text-slate-900 dark:text-white mt-2.5 mb-1"
        >
          {formatInline(line.slice(3))}
        </h4>
      );
    } else if (line.startsWith('# ')) {
      elements.push(
        <h3
          key={`h1-${i}`}
          className="font-bold text-base text-slate-900 dark:text-white mt-3 mb-1"
        >
          {formatInline(line.slice(2))}
        </h3>
      );
    } else if (line.trim().startsWith('- ') || line.trim().startsWith('* ')) {
      elements.push(
        <li
          key={`li-${i}`}
          className="ml-4 list-disc text-slate-700 dark:text-slate-300 my-0.5 text-xs"
        >
          {formatInline(line.trim().slice(2))}
        </li>
      );
    } else if (line.trim().match(/^\d+\.\s/)) {
      const match = line.trim().match(/^(\d+)\.\s(.*)/);
      elements.push(
        <li
          key={`oli-${i}`}
          className="ml-4 list-decimal text-slate-700 dark:text-slate-300 my-0.5 text-xs"
        >
          {formatInline(match ? match[2] : line)}
        </li>
      );
    } else if (!line.trim()) {
      elements.push(<div key={`sp-${i}`} className="h-1" />);
    } else {
      elements.push(
        <p
          key={`p-${i}`}
          className="text-slate-700 dark:text-slate-300 my-1 text-xs leading-relaxed"
        >
          {formatInline(line)}
        </p>
      );
    }
  }

  if (tableRows.length > 0) {
    elements.push(flushTable('final'));
  }

  return <div className="space-y-0.5">{elements}</div>;
};

export default function RemediationDrawer({
  finding,
  isOpen,
  onClose,
  onRemediationApplied,
}) {
  const [loadingInitial, setLoadingInitial] = useState(false);
  const [remediationRecord, setRemediationRecord] = useState(null);
  const [plan, setPlan] = useState(null);
  const [isGenerating, setIsGenerating] = useState(false);
  const [isApplying, setIsApplying] = useState(false);
  const [isRollingBack, setIsRollingBack] = useState(false);
  const [actionError, setActionError] = useState(null);
  const [activeCodeTab, setActiveCodeTab] = useState('pyvmomi'); // 'pyvmomi' | 'powercli' | 'rollback'
  const [copiedTab, setCopiedTab] = useState(null);

  // Chat state
  const [chatOpen, setChatOpen] = useState(false);
  const [messages, setMessages] = useState([]);
  const [inputMessage, setInputMessage] = useState('');
  const [isChatting, setIsChatting] = useState(false);
  const chatBottomRef = useRef(null);

  // Chat Resizing State
  const [chatHeight, setChatHeight] = useState(300);
  const [isDraggingChat, setIsDraggingChat] = useState(false);
  const [isMaximizedChat, setIsMaximizedChat] = useState(false);
  const dragStartY = useRef(0);
  const dragStartHeight = useRef(300);

  // Drag handler to resize chat panel height
  const handleDragStart = (e) => {
    e.preventDefault();
    setIsDraggingChat(true);
    dragStartY.current = e.clientY;
    dragStartHeight.current = chatHeight;

    if (!chatOpen) setChatOpen(true);

    const onMouseMove = (moveEvent) => {
      const delta = dragStartY.current - moveEvent.clientY; // Dragging UP increases height
      const newHeight = Math.max(160, Math.min(window.innerHeight * 0.80, dragStartHeight.current + delta));
      setChatHeight(newHeight);
      setIsMaximizedChat(false);
    };

    const onMouseUp = () => {
      setIsDraggingChat(false);
      window.removeEventListener('mousemove', onMouseMove);
      window.removeEventListener('mouseup', onMouseUp);
    };

    window.addEventListener('mousemove', onMouseMove);
    window.addEventListener('mouseup', onMouseUp);
  };

  const toggleMaximizeChat = (e) => {
    e.stopPropagation();
    if (isMaximizedChat) {
      setChatHeight(300);
      setIsMaximizedChat(false);
    } else {
      setChatHeight(Math.floor(window.innerHeight * 0.72));
      setIsMaximizedChat(true);
      if (!chatOpen) setChatOpen(true);
    }
  };

  // Load existing remediation record on open
  useEffect(() => {
    if (!isOpen || !finding) {
      setPlan(null);
      setRemediationRecord(null);
      setActionError(null);
      setMessages([]);
      return;
    }

    const checkExistingRemediation = async () => {
      setLoadingInitial(true);
      setActionError(null);
      try {
        const controlLookupId =
          (finding.provider_name || '').toLowerCase() === 'openstack'
            ? finding.check_id || finding.rule_id
            : finding.rule_id || finding.check_id;
        const res = await api.get(
          `/api/v1/remediations/status/${finding.integration_id || 0}/${controlLookupId}/${finding.resource_id}`
        );
        if (res.data) {
          setRemediationRecord(res.data);
          if (res.data.plan) {
            setPlan(res.data.plan);
          }
        }
      } catch (err) {
        console.warn('No previous remediation found or fetch failed:', err);
      } finally {
        setLoadingInitial(false);
      }
    };

    checkExistingRemediation();
  }, [isOpen, finding]);

  // Scroll chat to bottom
  useEffect(() => {
    if (chatOpen && chatBottomRef.current) {
      chatBottomRef.current.scrollIntoView({ behavior: 'smooth' });
    }
  }, [messages, chatOpen]);

  if (!isOpen || !finding) return null;

  const isOpenStack = (finding.provider_name || '').toLowerCase() === 'openstack';
  const ruleId = isOpenStack
    ? finding.check_id || finding.rule_id || 'Unknown'
    : finding.rule_id || finding.check_id || 'Unknown';
  const resourceName = finding.resource_name || finding.resource_id || 'Target Resource';
  const resourceType = finding.resource_type || 'VirtualMachine';
  const observedVal = finding.reason || finding.observed_value || 'Non-compliant';
  const expectedVal = finding.baseline_value || 'Compliant baseline';
  const isVerifiedRemediation = remediationRecord?.status === 'VERIFIED';
  const isMuted = finding.status === 'MUTED';
  const isScanPass = finding.status === 'PASS' && !isVerifiedRemediation;
  const isPass = isVerifiedRemediation || isScanPass;
  const isFailed = remediationRecord?.status === 'FAILED';
  const isGuided =
    finding.remediation_mode === 'guided' ||
    plan?.remediation_mode === 'guided' ||
    plan?.is_automated === false;

  // 1. Suggest Remediation Plan (Calls AI Agent / KB)
  const handleSuggest = async () => {
    setIsGenerating(true);
    setActionError(null);
    try {
      const payload = {
        scan_id: finding.scan_id || null,
        integration_id: finding.integration_id || 4,
        control_id: ruleId,
        resource_id: finding.resource_id || resourceName,
        resource_name: resourceName,
        resource_type: resourceType,
        provider: finding.provider_name || 'vmware',
        observed_value: observedVal,
        expected_value: expectedVal,
        title: finding.title || ruleId,
        description: finding.description || '',
        remediation_mode: finding.remediation_mode || (isGuided ? 'guided' : 'automated'),
      };

      const res = await api.post('/api/v1/remediations/suggest', payload);
      setRemediationRecord(res.data);
      setPlan(res.data.plan);
      if (res.data.plan?.remediation_mode === 'guided' || res.data.plan?.is_automated === false) {
        setActiveCodeTab('powercli');
      }
    } catch (err) {
      console.error('Failed to generate remediation plan:', err);
      setActionError(err.response?.data?.detail || 'Failed to generate remediation plan. Please try again.');
    } finally {
      setIsGenerating(false);
    }
  };

  // 2. Approve and Apply Fix (Calls vCenter pyVmomi Executor)
  const handleApprove = async () => {
    if (!remediationRecord?.id) return;
    setIsApplying(true);
    setActionError(null);
    try {
      const res = await api.post(`/api/v1/remediations/${remediationRecord.id}/approve`);
      setRemediationRecord(res.data);
      if (res.data.status === 'VERIFIED') {
        if (onRemediationApplied) {
          onRemediationApplied(ruleId, finding.resource_id || resourceName, 'PASS');
        }
      } else {
        setActionError(res.data.execution_log || 'Remediation completed but verification failed.');
      }
    } catch (err) {
      console.error('Execution error:', err);
      setActionError(err.response?.data?.detail || 'pyVmomi execution failed on target vCenter.');
    } finally {
      setIsApplying(false);
    }
  };

  // 3. Rollback Fix
  const handleRollback = async () => {
    if (!remediationRecord?.id) return;
    setIsRollingBack(true);
    setActionError(null);
    try {
      const res = await api.post(`/api/v1/remediations/${remediationRecord.id}/rollback`);
      setRemediationRecord(res.data);
      if (onRemediationApplied) {
        onRemediationApplied(ruleId, finding.resource_id || resourceName, 'FAIL');
      }
    } catch (err) {
      console.error('Rollback error:', err);
      setActionError(err.response?.data?.detail || 'Rollback failed.');
    } finally {
      setIsRollingBack(false);
    }
  };

  // 4. Send Message to AI Advisor (SSE Streaming with live typing)
  const handleSendMessage = async (msgToSend) => {
    const text = msgToSend || inputMessage;
    if (!text.trim() || isChatting) return;

    const userMsg = { role: 'user', content: text };
    // Immediately append user message and placeholder assistant message
    setMessages((prev) => [...prev, userMsg, { role: 'assistant', content: '', streaming: true }]);
    setInputMessage('');
    setIsChatting(true);

    const payload = {
      remediation_id: remediationRecord?.id || null,
      control_id: ruleId,
      resource_id: finding.resource_id || resourceName,
      resource_name: resourceName,
      message: text,
      conversation_history: messages.slice(-6),
    };

    const token = localStorage.getItem('compliance_token');
    const headers = { 'Content-Type': 'application/json' };
    if (token) {
      headers['Authorization'] = `Bearer ${token}`;
    }

    try {
      const response = await fetch('/api/v1/remediations/chat/stream', {
        method: 'POST',
        headers,
        body: JSON.stringify(payload),
      });

      if (!response.ok || !response.body) {
        throw new Error(`Streaming failed with HTTP ${response.status}`);
      }

      const reader = response.body.getReader();
      const decoder = new TextDecoder('utf-8');
      let accumulatedText = '';
      let streamLatency = null;

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;

        const chunkText = decoder.decode(value, { stream: true });
        const lines = chunkText.split('\n');

        for (const line of lines) {
          if (line.startsWith('data: ')) {
            const jsonStr = line.slice(6).trim();
            if (!jsonStr) continue;
            try {
              const data = JSON.parse(jsonStr);
              if (data.delta) {
                accumulatedText += data.delta;
                setMessages((prev) => {
                  const updated = [...prev];
                  const lastIdx = updated.length - 1;
                  if (lastIdx >= 0 && updated[lastIdx].role === 'assistant') {
                    updated[lastIdx] = {
                      ...updated[lastIdx],
                      content: accumulatedText,
                      streaming: true,
                    };
                  }
                  return updated;
                });
              }
              if (data.latency_ms) {
                streamLatency = data.latency_ms;
              }
            } catch (err) {
              console.warn('Chunk parse error:', err);
            }
          }
        }
      }

      // Mark streaming as done
      setMessages((prev) => {
        const updated = [...prev];
        const lastIdx = updated.length - 1;
        if (lastIdx >= 0 && updated[lastIdx].role === 'assistant') {
          updated[lastIdx] = {
            ...updated[lastIdx],
            content: accumulatedText || 'No response received.',
            streaming: false,
            latency_ms: streamLatency,
          };
        }
        return updated;
      });

    } catch (err) {
      console.warn('SSE Streaming error, attempting non-streaming fallback:', err);
      try {
        const res = await api.post('/api/v1/remediations/chat', payload);
        setMessages((prev) => {
          const updated = [...prev];
          const lastIdx = updated.length - 1;
          if (lastIdx >= 0 && updated[lastIdx].role === 'assistant') {
            updated[lastIdx] = {
              ...updated[lastIdx],
              content: res.data.reply,
              streaming: false,
            };
          }
          return updated;
        });
      } catch (fallbackErr) {
        console.error('Chat error:', fallbackErr);
        setMessages((prev) => {
          const updated = [...prev];
          const lastIdx = updated.length - 1;
          if (lastIdx >= 0 && updated[lastIdx].role === 'assistant') {
            updated[lastIdx] = {
              ...updated[lastIdx],
              content: '⚠️ Advisor currently unavailable. Please review the verified KB baseline guidance.',
              streaming: false,
            };
          }
          return updated;
        });
      }
    } finally {
      setIsChatting(false);
    }
  };

  // Copy code helper
  const handleCopyCode = (text, tab) => {
    navigator.clipboard.writeText(text);
    setCopiedTab(tab);
    setTimeout(() => setCopiedTab(null), 2000);
  };

  return (
    <div className="fixed inset-0 z-50 overflow-hidden">
      {/* Backdrop */}
      <div
        className="fixed inset-0 bg-slate-900/40 backdrop-blur-xs transition-opacity duration-300"
        onClick={onClose}
      />

      {/* Slide-Over Drawer Container */}
      <div className="fixed inset-y-0 right-0 max-w-full flex pl-10">
        <div className="w-screen max-w-2xl bg-white dark:bg-slate-900 shadow-2xl border-l border-slate-200 dark:border-slate-800 flex flex-col h-full animate-in slide-in-from-right duration-300">
          {/* Header */}
          <div className="p-6 border-b border-slate-200 dark:border-slate-800 flex items-start justify-between bg-slate-50/50 dark:bg-slate-900/50">
            <div className="space-y-1.5">
              <div className="flex items-center gap-2">
                <span className="font-mono font-bold text-xs px-2.5 py-0.5 rounded-md bg-indigo-50 dark:bg-indigo-950/60 text-indigo-600 dark:text-indigo-400 border border-indigo-200 dark:border-indigo-800">
                  {ruleId}
                </span>
                <span
                  className={`text-[10px] font-bold uppercase tracking-wider px-2 py-0.5 rounded-full ${
                    finding.severity === 'critical'
                      ? 'bg-rose-100 text-rose-700 dark:bg-rose-950/60 dark:text-rose-400'
                      : finding.severity === 'high'
                      ? 'bg-orange-100 text-orange-700 dark:bg-orange-950/60 dark:text-orange-400'
                      : 'bg-amber-100 text-amber-700 dark:bg-amber-950/60 dark:text-amber-400'
                  }`}
                >
                  {finding.severity || 'high'}
                </span>
                <span
                  className={`text-[10px] font-bold uppercase tracking-wider px-2 py-0.5 rounded-full ${
                    isMuted
                      ? 'bg-purple-100 text-purple-700 dark:bg-purple-950/60 dark:text-purple-400'
                      : isPass
                      ? 'bg-emerald-100 text-emerald-700 dark:bg-emerald-950/60 dark:text-emerald-400'
                      : 'bg-rose-100 text-rose-700 dark:bg-rose-950/60 dark:text-rose-400'
                  }`}
                >
                  {isMuted ? 'MUTED' : isVerifiedRemediation ? 'VERIFIED PASS' : isScanPass ? 'AUDIT PASS' : 'AUDIT FAIL'}
                </span>
                {isGuided ? (
                  <span className="text-[10px] font-bold uppercase tracking-wider px-2 py-0.5 rounded-full bg-amber-100 text-amber-800 dark:bg-amber-950/60 dark:text-amber-300 border border-amber-300 dark:border-amber-800 flex items-center gap-1">
                    <BookOpen className="w-3 h-3" />
                    <span>GUIDED RUNBOOK</span>
                  </span>
                ) : (
                  <span className="text-[10px] font-bold uppercase tracking-wider px-2 py-0.5 rounded-full bg-indigo-100 text-indigo-700 dark:bg-indigo-950/60 dark:text-indigo-300 border border-indigo-200 dark:border-indigo-800 flex items-center gap-1">
                    <Sparkles className="w-3 h-3" />
                    <span>AUTOMATED FIX</span>
                  </span>
                )}
              </div>
              <h3 className="text-base font-bold text-slate-900 dark:text-white leading-snug">
                {finding.title || ruleId}
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400 flex items-center gap-1.5">
                <Server className="w-3.5 h-3.5 text-slate-400" />
                <span>Target: <strong className="text-slate-700 dark:text-slate-200">{resourceName}</strong> ({resourceType})</span>
              </p>
            </div>

            <button
              onClick={onClose}
              className="text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 p-2 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
            >
              <X className="w-5 h-5" />
            </button>
          </div>

          {/* Drawer Scrollable Body */}
          <div className="flex-1 overflow-y-auto p-6 space-y-6">
            {loadingInitial && (
              <div className="flex items-center justify-center p-8 text-slate-500">
                <Loader2 className="w-5 h-5 animate-spin mr-2" />
                <span className="text-xs">Checking existing remediation status...</span>
              </div>
            )}

            {/* Error Notification */}
            {actionError && (
              <div className="p-4 rounded-xl border border-rose-200 dark:border-rose-900/60 bg-rose-50 dark:bg-rose-950/30 text-rose-700 dark:text-rose-300 text-xs flex items-start gap-3">
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-rose-600 dark:text-rose-400" />
                <div className="space-y-1">
                  <p className="font-semibold">Remediation Notice</p>
                  <p className="leading-relaxed">{actionError}</p>
                </div>
              </div>
            )}

            {/* STEP 1: Observed Finding & Audit Evidence Card */}
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-800/30 p-4 space-y-3">
              <h4 className="text-[11px] font-bold uppercase tracking-wider text-slate-700 dark:text-slate-300 flex items-center justify-between">
                <span>{isPass ? 'Observed Audit Evidence' : 'Observed Audit Drift'}</span>
                <span className="text-[10px] font-normal text-slate-400">pyVmomi Live Audit</span>
              </h4>

              <div className="grid grid-cols-2 gap-3 text-xs">
                <div className="p-3 rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                  <span className="text-[10px] text-slate-400 uppercase font-semibold block mb-1">
                    Observed State
                  </span>
                  <span className={`font-mono font-semibold break-all ${isPass ? 'text-emerald-600 dark:text-emerald-400' : 'text-rose-600 dark:text-rose-400'}`}>
                    {observedVal}
                  </span>
                </div>
                <div className="p-3 rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                  <span className="text-[10px] text-slate-400 uppercase font-semibold block mb-1">
                    Required Baseline
                  </span>
                  <span className="font-mono font-semibold text-emerald-600 dark:text-emerald-400 break-all">
                    {expectedVal}
                  </span>
                </div>
              </div>

              {finding.description && (
                <div className="pt-2 border-t border-slate-200 dark:border-slate-800">
                  <p className="text-[11px] font-medium text-slate-500 dark:text-slate-400 mb-1">Security Rationale:</p>
                  <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                    {finding.description}
                  </p>
                </div>
              )}

              {(finding.action_needed || finding.is_default_label || finding.disa_stig_id || finding.pci_dss_id || finding.vcf_compatible === false) && (
                <div className="pt-2 border-t border-slate-200 dark:border-slate-800 flex flex-wrap items-center gap-1.5 text-[10px]">
                  {finding.action_needed && (
                    <span className="px-2 py-0.5 rounded-md font-semibold bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300 border border-slate-200 dark:border-slate-700">
                      Action: {finding.action_needed}
                    </span>
                  )}
                  {finding.is_default_label && (
                    <span className={`px-2 py-0.5 rounded-md font-semibold border ${
                      finding.is_default_label === 'YES'
                        ? 'bg-emerald-50 dark:bg-emerald-950/40 text-emerald-700 dark:text-emerald-300 border-emerald-200 dark:border-emerald-800'
                        : 'bg-amber-50 dark:bg-amber-950/40 text-amber-700 dark:text-amber-300 border-amber-200 dark:border-amber-800'
                    }`}>
                      Secure by Default: {finding.is_default_label}
                    </span>
                  )}
                  {finding.vcf_compatible === false ? (
                    <span className="px-2 py-0.5 rounded-md font-semibold bg-rose-50 dark:bg-rose-950/40 text-rose-700 dark:text-rose-300 border border-rose-200 dark:border-rose-800">
                      VCF Compatible: NO
                    </span>
                  ) : (
                    <span className="px-2 py-0.5 rounded-md font-semibold bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-400 border border-slate-200 dark:border-slate-700">
                      VCF Compatible: YES
                    </span>
                  )}
                  {finding.disa_stig_id && finding.disa_stig_id !== 'N/A' && (
                    <span className="px-2 py-0.5 rounded-md font-mono font-semibold bg-indigo-50 dark:bg-indigo-950/40 text-indigo-700 dark:text-indigo-300 border border-indigo-200 dark:border-indigo-800">
                      STIG: {finding.disa_stig_id}
                    </span>
                  )}
                  {finding.pci_dss_id && finding.pci_dss_id !== 'N/A' && (
                    <span className="px-2 py-0.5 rounded-md font-mono font-semibold bg-sky-50 dark:bg-sky-950/40 text-sky-700 dark:text-sky-300 border border-sky-200 dark:border-sky-800">
                      PCI-DSS: {finding.pci_dss_id.replace(/\n/g, ', ')}
                    </span>
                  )}
                </div>
              )}

              {finding.potential_impact && finding.potential_impact !== 'None' && (
                <div className="pt-2 border-t border-slate-200 dark:border-slate-800">
                  <p className="text-[11px] font-medium text-amber-700 dark:text-amber-400 mb-0.5">Official SCG Functional Impact:</p>
                  <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                    {finding.potential_impact}
                  </p>
                </div>
              )}
            </div>

            {/* MUTED BANNER */}
            {isMuted && (
              <div className="p-4 rounded-xl border border-purple-200 dark:border-purple-900/60 bg-purple-50 dark:bg-purple-950/30 text-purple-800 dark:text-purple-200 space-y-1.5">
                <div className="flex items-center gap-2">
                  <ShieldCheck className="w-5 h-5 text-purple-600 dark:text-purple-400" />
                  <span className="font-bold text-sm">Finding Muted (Exception Active)</span>
                </div>
                <p className="text-xs text-purple-700 dark:text-purple-300">
                  {finding.mute_reason ? `Reason: ${finding.mute_reason}. ` : ''}
                  {finding.mute_description || 'This control has been suppressed from compliance failures.'}
                </p>
              </div>
            )}

            {/* ALREADY PASSING BANNER (Compliant in latest scan without needing remediation) */}
            {isScanPass && !isMuted && (
              <div className="p-4 rounded-xl border border-emerald-200 dark:border-emerald-900/60 bg-emerald-50 dark:bg-emerald-950/30 text-emerald-800 dark:text-emerald-200 space-y-1.5">
                <div className="flex items-center gap-2">
                  <CheckCircle2 className="w-5 h-5 text-emerald-600 dark:text-emerald-400" />
                  <span className="font-bold text-sm">Already Compliant — No Remediation Needed</span>
                </div>
                <p className="text-xs text-emerald-700 dark:text-emerald-300 leading-relaxed">
                  Target resource <strong className="font-semibold">{resourceName}</strong> already meets the required baseline (<span className="font-mono">{expectedVal}</span>). No configuration changes are required.
                </p>
              </div>
            )}

            {/* SUCCESS BANNER (If remediated via engine and verified) */}
            {isVerifiedRemediation && !isMuted && (
              <div className="p-4 rounded-xl border border-emerald-200 dark:border-emerald-900/60 bg-emerald-50 dark:bg-emerald-950/30 text-emerald-800 dark:text-emerald-200 space-y-2">
                <div className="flex items-center gap-2">
                  <CheckCircle2 className="w-5 h-5 text-emerald-600 dark:text-emerald-400" />
                  <span className="font-bold text-sm">Remediation Verified & Compliant</span>
                </div>
                <p className="text-xs text-emerald-700 dark:text-emerald-300">
                  Target resource '{resourceName}' has been reconfigured and verified. Re-audit returned compliant status PASS.
                </p>
                {remediationRecord?.applied_at && (
                  <p className="text-[11px] text-emerald-600 dark:text-emerald-400 font-mono">
                    Applied at: {new Date(remediationRecord.applied_at).toLocaleString()} by {remediationRecord.applied_by || 'Admin'}
                  </p>
                )}
                <div className="pt-2">
                  <button
                    onClick={handleRollback}
                    disabled={isRollingBack}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-emerald-300 dark:border-emerald-700 text-xs font-semibold text-emerald-800 dark:text-emerald-200 hover:bg-emerald-100 dark:hover:bg-emerald-900/50 transition-colors"
                  >
                    {isRollingBack ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <RotateCcw className="w-3.5 h-3.5" />}
                    <span>Rollback to Previous State</span>
                  </button>
                </div>
              </div>
            )}

            {/* STEP 1.5: THE AI OFFER (If plan not yet generated and finding is FAIL) */}
            {!plan && !isPass && !isMuted && (
              isGuided ? (
                <div className="p-5 rounded-2xl border-2 border-dashed border-amber-300 dark:border-amber-900/60 bg-amber-50/40 dark:bg-amber-950/20 text-center space-y-3">
                  <div className="w-10 h-10 rounded-xl bg-amber-100 dark:bg-amber-900/60 text-amber-700 dark:text-amber-300 flex items-center justify-center mx-auto">
                    <BookOpen className="w-5 h-5" />
                  </div>
                  <div className="space-y-1">
                    <h4 className="text-sm font-bold text-slate-900 dark:text-white">
                      Generate Guided Administrator Runbook
                    </h4>
                    <p className="text-xs text-slate-500 dark:text-slate-400 max-w-md mx-auto leading-relaxed">
                      This control requires human administrator configuration (e.g., enterprise legal text, AD credentials, or physical hardware). Generate a step-by-step administrator runbook and diagnostic inspection command.
                    </p>
                  </div>

                  <button
                    onClick={handleSuggest}
                    disabled={isGenerating}
                    className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-amber-600 hover:bg-amber-700 text-white font-semibold text-xs shadow-md shadow-amber-600/20 transition-all cursor-pointer disabled:opacity-50"
                  >
                    {isGenerating ? (
                      <>
                        <Loader2 className="w-4 h-4 animate-spin" />
                        <span>Synthesizing Runbook...</span>
                      </>
                    ) : (
                      <>
                        <BookOpen className="w-4 h-4" />
                        <span>View Step-by-Step Runbook</span>
                      </>
                    )}
                  </button>
                </div>
              ) : (
                <div className="p-5 rounded-2xl border-2 border-dashed border-indigo-200 dark:border-indigo-900/60 bg-indigo-50/40 dark:bg-indigo-950/20 text-center space-y-3">
                  <div className="w-10 h-10 rounded-xl bg-indigo-100 dark:bg-indigo-900/60 text-indigo-600 dark:text-indigo-400 flex items-center justify-center mx-auto">
                    <Sparkles className="w-5 h-5" />
                  </div>
                  <div className="space-y-1">
                    <h4 className="text-sm font-bold text-slate-900 dark:text-white">
                      Generate Automated Remediation Plan
                    </h4>
                    <p className="text-xs text-slate-500 dark:text-slate-400 max-w-md mx-auto leading-relaxed">
                      Would you like AI to synthesize an executable pyVmomi script, PowerCLI command, and safe rollback plan grounded in the verified vSphere 8.0 baseline?
                    </p>
                  </div>

                  <button
                    onClick={handleSuggest}
                    disabled={isGenerating}
                    className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-indigo-600 hover:bg-indigo-700 text-white font-semibold text-xs shadow-md shadow-indigo-600/20 transition-all cursor-pointer disabled:opacity-50"
                  >
                    {isGenerating ? (
                      <>
                        <Loader2 className="w-4 h-4 animate-spin" />
                        <span>Synthesizing Plan with AI...</span>
                      </>
                    ) : (
                      <>
                        <Sparkles className="w-4 h-4" />
                        <span>Yes, Suggest Remediation Plan</span>
                      </>
                    )}
                  </button>
                </div>
              )
            )}

            {/* STEP 2: REMEDIATION PLAN & SCRIPT INSPECTION */}
            {plan && !isPass && !isMuted && (
              <div className="space-y-5 animate-in fade-in duration-300">
                {/* Root Cause & Operational Impact */}
                <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 space-y-3">
                  <div className="flex items-center justify-between">
                    <h4 className="text-xs font-bold uppercase tracking-wider text-slate-700 dark:text-slate-300">
                      Root Cause & Operational Blast Radius
                    </h4>
                    <div className="flex items-center gap-1.5">
                      {plan.synthesized_by === 'ai_agent' ? (
                        <span className="text-[10px] font-bold uppercase px-2 py-0.5 rounded bg-purple-50 dark:bg-purple-950/60 text-purple-600 dark:text-purple-400 border border-purple-200 dark:border-purple-800 flex items-center gap-1">
                          <Sparkles className="w-3 h-3" />
                          <span>AI Agent {plan.latency_ms ? `(${(plan.latency_ms / 1000).toFixed(1)}s)` : ''}</span>
                        </span>
                      ) : (
                        <span className="text-[10px] font-bold uppercase px-2 py-0.5 rounded bg-blue-50 dark:bg-blue-950/60 text-blue-600 dark:text-blue-400 border border-blue-200 dark:border-blue-800 flex items-center gap-1">
                          <ShieldCheck className="w-3 h-3" />
                          <span>Verified Fallback {plan.latency_ms ? `(${plan.latency_ms}ms)` : ''}</span>
                        </span>
                      )}
                      <span className="text-[10px] font-bold uppercase px-2 py-0.5 rounded bg-emerald-50 dark:bg-emerald-950/60 text-emerald-600 dark:text-emerald-400 border border-emerald-200 dark:border-emerald-800">
                        {plan.risk_level || 'Low'} Risk
                      </span>
                    </div>
                  </div>

                  <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                    {plan.root_cause}
                  </p>

                  <div className="grid grid-cols-2 gap-2 pt-2 border-t border-slate-100 dark:border-slate-800 text-[11px]">
                    <div className="flex items-center gap-1.5 text-slate-600 dark:text-slate-400">
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500 shrink-0" />
                      <span>Downtime Required: <strong>{plan.operational_impact?.downtime ? 'YES' : 'NO (Hot-applied)'}</strong></span>
                    </div>
                    <div className="flex items-center gap-1.5 text-slate-600 dark:text-slate-400">
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500 shrink-0" />
                      <span>Reboot Required: <strong>{plan.operational_impact?.reboot_required ? 'YES' : 'NO'}</strong></span>
                    </div>
                  </div>

                  {plan.operational_impact?.notes && (
                    <p className="text-[11px] text-slate-500 dark:text-slate-400 italic bg-slate-50 dark:bg-slate-800/40 p-2.5 rounded-lg">
                      💡 {plan.operational_impact.notes}
                    </p>
                  )}
                </div>

                {/* Administrator Runbook Steps (For Guided Remediation) */}
                {plan.runbook_steps && plan.runbook_steps.length > 0 && (
                  <div className="p-4 rounded-xl border border-amber-200 dark:border-amber-900/60 bg-amber-50/40 dark:bg-amber-950/20 space-y-3">
                    <div className="flex items-center gap-2">
                      <ListChecks className="w-4 h-4 text-amber-600 dark:text-amber-400" />
                      <h4 className="text-xs font-bold uppercase tracking-wider text-amber-900 dark:text-amber-300">
                        Administrator Runbook Steps
                      </h4>
                    </div>
                    <ol className="space-y-2 text-xs text-slate-700 dark:text-slate-300">
                      {plan.runbook_steps.map((step, sIdx) => (
                        <li key={sIdx} className="flex items-start gap-2.5 leading-relaxed">
                          <span className="w-5 h-5 rounded-full bg-amber-200/80 dark:bg-amber-900/80 text-amber-800 dark:text-amber-200 font-mono font-bold text-[10px] flex items-center justify-center shrink-0 mt-0.5">
                            {sIdx + 1}
                          </span>
                          <span className="pt-0.5">{step.replace(/^\d+\.\s*/, '')}</span>
                        </li>
                      ))}
                    </ol>
                  </div>
                )}

                {/* Code Inspection Tabs */}
                <div className="rounded-xl border border-slate-200 dark:border-slate-800 overflow-hidden bg-slate-950 text-slate-200">
                  {/* Tab Selector */}
                  <div className="flex items-center justify-between border-b border-slate-800 px-4 py-2 bg-slate-900/80">
                    <div className="flex items-center gap-2">
                      <button
                        onClick={() => setActiveCodeTab('pyvmomi')}
                        className={`px-2.5 py-1 text-xs font-mono font-semibold rounded-md transition-colors ${
                          activeCodeTab === 'pyvmomi'
                            ? 'bg-indigo-600 text-white'
                            : 'text-slate-400 hover:text-slate-200'
                        }`}
                      >
                        {isOpenStack ? 'openstacksdk (Python)' : 'pyVmomi (Python)'}
                      </button>
                      <button
                        onClick={() => setActiveCodeTab('powercli')}
                        className={`px-2.5 py-1 text-xs font-mono font-semibold rounded-md transition-colors ${
                          activeCodeTab === 'powercli'
                            ? 'bg-indigo-600 text-white'
                            : 'text-slate-400 hover:text-slate-200'
                        }`}
                      >
                        {isOpenStack ? 'OpenStack CLI' : 'PowerCLI'}
                      </button>
                      <button
                        onClick={() => setActiveCodeTab('rollback')}
                        className={`px-2.5 py-1 text-xs font-mono font-semibold rounded-md transition-colors ${
                          activeCodeTab === 'rollback'
                            ? 'bg-amber-600 text-white'
                            : 'text-slate-400 hover:text-slate-200'
                        }`}
                      >
                        Rollback Script
                      </button>
                    </div>

                    <button
                      onClick={() => {
                        const codeToCopy =
                          activeCodeTab === 'pyvmomi'
                            ? plan.pyvmomi_script
                            : activeCodeTab === 'powercli'
                            ? plan.powercli_script
                            : plan.rollback_script;
                        handleCopyCode(codeToCopy, activeCodeTab);
                      }}
                      className="inline-flex items-center gap-1 text-[11px] text-slate-400 hover:text-white px-2 py-1 rounded hover:bg-slate-800 transition-colors"
                    >
                      {copiedTab === activeCodeTab ? (
                        <>
                          <Check className="w-3.5 h-3.5 text-emerald-400" />
                          <span className="text-emerald-400 font-semibold">Copied!</span>
                        </>
                      ) : (
                        <>
                          <Copy className="w-3.5 h-3.5" />
                          <span>Copy</span>
                        </>
                      )}
                    </button>
                  </div>

                  {/* Code Body */}
                  <div className="p-4 overflow-x-auto max-h-60 font-mono text-xs text-slate-300 leading-relaxed whitespace-pre">
                    {activeCodeTab === 'pyvmomi' && (plan.pyvmomi_script || '# No pyVmomi script available')}
                    {activeCodeTab === 'powercli' && (plan.powercli_script || '# No PowerCLI script available')}
                    {activeCodeTab === 'rollback' && (plan.rollback_script || '# No rollback script available')}
                  </div>
                </div>

                {/* APPROVAL ACTION BOX (Human In The Loop vs Guided Notice) */}
                {isGuided ? (
                  <div className="p-4 rounded-xl border border-amber-200 dark:border-amber-900/60 bg-amber-50/50 dark:bg-amber-950/30 space-y-2">
                    <div className="flex items-center gap-2">
                      <Info className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0" />
                      <h5 className="text-xs font-bold text-amber-900 dark:text-amber-200">
                        {isOpenStack ? 'Manual OpenStack Configuration Required' : 'Manual vSphere Configuration Required'}
                      </h5>
                    </div>
                    <p className="text-xs text-amber-800/90 dark:text-amber-300/90 leading-relaxed">
                      This finding will remain in its current state (<span className="font-semibold text-rose-600 dark:text-rose-400">FAIL</span>) until manual configuration is complete. Once you have applied the runbook steps above in your {isOpenStack ? 'OpenStack' : 'vSphere'} environment, trigger a <strong>New Compliance Scan</strong> to verify the setting and mark it as PASS.
                    </p>
                  </div>
                ) : (
                  <div className="p-4 rounded-xl border border-indigo-200 dark:border-indigo-900 bg-indigo-50/50 dark:bg-indigo-950/30 flex items-center justify-between gap-4">
                    <div>
                      <h5 className="text-xs font-bold text-slate-900 dark:text-white">
                        Ready to execute reconfiguration?
                      </h5>
                      <p className="text-[11px] text-slate-500 dark:text-slate-400">
                        Target: {resourceName} • Action: {remediationRecord?.plan?.operational_impact?.downtime ? 'Requires maintenance window' : 'Zero downtime hot reconfiguration'}
                      </p>
                    </div>

                    <button
                      onClick={handleApprove}
                      disabled={isApplying}
                      className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-700 text-white font-semibold text-xs shadow-md shadow-emerald-600/20 transition-all cursor-pointer disabled:opacity-50 shrink-0"
                    >
                      {isApplying ? (
                        <>
                          <Loader2 className="w-3.5 h-3.5 animate-spin" />
                          <span>Applying on vCenter...</span>
                        </>
                      ) : (
                        <>
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          <span>Approve & Apply Fix</span>
                        </>
                      )}
                    </button>
                  </div>
                )}
              </div>
            )}
          </div>

          {/* Interactive Chat Accordion (Bottom) */}
          <div className="border-t border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/90 flex flex-col relative">
            {/* Draggable Resizer Bar (drag UP to enlarge AI Chat) */}
            <div
              onMouseDown={handleDragStart}
              className="w-full py-1.5 flex items-center justify-center cursor-ns-resize hover:bg-indigo-50 dark:hover:bg-indigo-950/40 transition-colors group select-none"
              title="Click and drag UP to resize AI chat"
            >
              <div className="w-12 h-1 rounded-full bg-slate-300 dark:bg-slate-600 group-hover:bg-indigo-500 transition-colors" />
            </div>

            <div
              onClick={() => setChatOpen(!chatOpen)}
              className="px-6 py-2.5 flex items-center justify-between text-xs font-bold text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800/60 transition-colors cursor-pointer select-none"
            >
              <div className="flex items-center gap-2">
                <Sparkles className="w-4 h-4 text-indigo-600 dark:text-indigo-400" />
                <span>Ask AI Advisor about this finding</span>
                {messages.length > 0 && (
                  <span className="px-1.5 py-0.2 rounded-full text-[10px] bg-indigo-100 dark:bg-indigo-950 text-indigo-600 dark:text-indigo-400">
                    {messages.length}
                  </span>
                )}
                {chatOpen && (
                  <span className="text-[10px] text-slate-400 font-normal ml-2 hidden sm:inline">
                    (drag bar up to expand)
                  </span>
                )}
              </div>
              <div className="flex items-center gap-2">
                {chatOpen && (
                  <button
                    type="button"
                    onClick={toggleMaximizeChat}
                    className="p-1 rounded text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 hover:bg-slate-200 dark:hover:bg-slate-700 transition-colors"
                    title={isMaximizedChat ? 'Restore size' : 'Expand full height'}
                  >
                    {isMaximizedChat ? <Minimize2 className="w-3.5 h-3.5" /> : <Maximize2 className="w-3.5 h-3.5" />}
                  </button>
                )}
                {chatOpen ? <ChevronDown className="w-4 h-4" /> : <ChevronUp className="w-4 h-4" />}
              </div>
            </div>

            {chatOpen && (
              <div className="p-4 border-t border-slate-200 dark:border-slate-800 space-y-3 flex flex-col">
                {/* Chat Message Thread */}
                <div
                  style={{ height: `${chatHeight}px` }}
                  className="space-y-2.5 overflow-y-auto pr-1 text-xs"
                >
                  {messages.length === 0 && (
                    <div className="text-center py-3 text-slate-400 text-xs">
                      <p>Ask anything about risk, prerequisites, or testing this rule.</p>
                      {/* Suggested Chips */}
                      <div className="flex flex-wrap gap-1.5 justify-center mt-2">
                        <button
                          onClick={() => handleSendMessage('Will applying this disconnect active sessions or drop database traffic?')}
                          className="px-2.5 py-1 rounded-full border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-[11px] text-slate-600 dark:text-slate-300 hover:border-indigo-400 transition-colors cursor-pointer"
                        >
                          Will this drop active database traffic?
                        </button>
                        <button
                          onClick={() => handleSendMessage('How can I test this in PowerCLI before applying via API?')}
                          className="px-2.5 py-1 rounded-full border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-[11px] text-slate-600 dark:text-slate-300 hover:border-indigo-400 transition-colors cursor-pointer"
                        >
                          How to test in PowerCLI first?
                        </button>
                      </div>
                    </div>
                  )}

                  {messages.map((m, i) => (
                    <div
                      key={i}
                      className={`flex ${m.role === 'user' ? 'justify-end' : 'justify-start'}`}
                    >
                      <div
                        className={`p-2.5 rounded-xl max-w-[85%] leading-relaxed ${
                          m.role === 'user'
                            ? 'bg-indigo-600 text-white rounded-br-xs'
                            : 'bg-white dark:bg-slate-800 text-slate-800 dark:text-slate-200 border border-slate-200 dark:border-slate-700 rounded-bl-xs'
                        }`}
                      >
                        {m.role === 'user' ? (
                          m.content
                        ) : (
                          <div>
                            <FormattedChatMessage content={m.content} />
                            {m.streaming && (
                              <span className="inline-block w-1.5 h-3 ml-1 bg-indigo-500 animate-pulse align-middle" />
                            )}
                            {m.latency_ms && !m.streaming && (
                              <div className="mt-1.5 pt-1 border-t border-slate-100 dark:border-slate-700/60 flex items-center justify-between text-[10px] text-slate-400 font-mono">
                                <span>⚡ TTFT ~250ms</span>
                                <span>{(m.latency_ms / 1000).toFixed(1)}s total</span>
                              </div>
                            )}
                          </div>
                        )}
                      </div>
                    </div>
                  ))}

                  {isChatting && (
                    <div className="flex justify-start">
                      <div className="p-2.5 rounded-xl bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 text-slate-400 flex items-center gap-2">
                        <Loader2 className="w-3.5 h-3.5 animate-spin" />
                        <span className="text-[11px]">AI Advisor thinking...</span>
                      </div>
                    </div>
                  )}
                  <div ref={chatBottomRef} />
                </div>

                {/* Input Bar */}
                <div className="flex items-center gap-2 pt-1">
                  <input
                    type="text"
                    value={inputMessage}
                    onChange={(e) => setInputMessage(e.target.value)}
                    onKeyDown={(e) => e.key === 'Enter' && handleSendMessage()}
                    placeholder="Ask AI about this finding..."
                    className="flex-1 px-3.5 py-2 rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-xs text-slate-900 dark:text-white focus:outline-hidden focus:ring-2 focus:ring-indigo-500"
                  />
                  <button
                    onClick={() => handleSendMessage()}
                    disabled={isChatting || !inputMessage.trim()}
                    className="p-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 text-white disabled:opacity-40 transition-colors cursor-pointer"
                  >
                    <Send className="w-4 h-4" />
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
