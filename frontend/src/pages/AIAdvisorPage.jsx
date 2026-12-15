import React, { useEffect, useRef, useState } from 'react';
import {
  Activity,
  ArrowUp,
  Bot,
  Check,
  Copy,
  Database,
  History,
  Layers,
  MessageSquare,
  PanelLeftClose,
  PanelLeftOpen,
  PanelRightClose,
  PanelRightOpen,
  Pencil,
  Plus,
  RotateCcw,
  ShieldAlert,
  Sparkles,
  Terminal,
  ThumbsDown,
  ThumbsUp,
  Trash2,
  Wrench,
  X,
  Zap,
} from 'lucide-react';
import api from '../api/client';

const ACTIVE_SESSION_STORAGE_KEY = 'ai_advisor_active_session_id';

const STARTER_PROMPTS = [
  {
    title: 'Scan Ratio & Drift Diff',
    subtitle: 'PostgreSQL Analytics Tool',
    icon: Activity,
    accent: 'text-emerald-600 dark:text-emerald-400 bg-emerald-50 dark:bg-emerald-950/50',
    prompt: 'Give me the ratio of failing vs passing checks in my latest scan and tell me what changed since the previous scan',
  },
  {
    title: 'Fix vMotion on linux-002',
    subtitle: 'Hybrid RRF + Context Assembly',
    icon: ShieldAlert,
    accent: 'text-indigo-600 dark:text-indigo-400 bg-indigo-50 dark:bg-indigo-950/50',
    prompt: 'vMotion encryption failing on linux-002 and how do I fix it safely?',
  },
  {
    title: 'ESXi Host Failures (poc-host04)',
    subtitle: 'Hostname + PowerCLI Lookup',
    icon: Terminal,
    accent: 'text-amber-600 dark:text-amber-400 bg-amber-50 dark:bg-amber-950/50',
    prompt: 'Which ESXi checks failed on poc-host04.tcs.cloud and what PowerCLI commands fix them?',
  },
  {
    title: 'Prioritize Top Zero-Downtime Fixes',
    subtitle: 'Multi-Tool (SQL + Qdrant RAG)',
    icon: Layers,
    accent: 'text-purple-600 dark:text-purple-400 bg-purple-50 dark:bg-purple-950/50',
    prompt: 'What are my top failing VMware controls by resource count and which ones can be fixed without downtime?',
  },
];

function renderInlineMarkdown(text) {
  const tokens = (text || '').split(/(\*\*.*?\*\*|`[^`]+`)/g);
  return tokens.map((tok, i) => {
    if (tok.startsWith('**') && tok.endsWith('**')) {
      return (
        <strong key={i} className="font-semibold text-slate-900 dark:text-white">
          {tok.slice(2, -2)}
        </strong>
      );
    }
    if (tok.startsWith('`') && tok.endsWith('`')) {
      return (
        <code
          key={i}
          className="px-1.5 py-0.5 rounded-md bg-slate-100 dark:bg-slate-800 border border-slate-200/80 dark:border-slate-700 text-indigo-700 dark:text-indigo-300 font-mono text-[12px]"
        >
          {tok.slice(1, -1)}
        </code>
      );
    }
    return <span key={i}>{tok}</span>;
  });
}

function parseTableBlock(lines) {
  const rows = lines
    .map((l) => l.trim())
    .filter((l) => l.startsWith('|'))
    .map((l) =>
      l
        .replace(/^\|/, '')
        .replace(/\|$/, '')
        .split('|')
        .map((c) => c.trim())
    );
  if (rows.length < 2) return null;
  const isSeparator = (cells) => cells.every((c) => /^:?-{2,}:?$/.test(c));
  const header = rows[0];
  const body = isSeparator(rows[1]) ? rows.slice(2) : rows.slice(1);
  return { header, body };
}

function MarkdownProseBlock({ text }) {
  const lines = text.split('\n');
  const elements = [];
  let i = 0;

  while (i < lines.length) {
    const trimmed = lines[i].trim();

    if (!trimmed) {
      i += 1;
      continue;
    }

    // Markdown table block
    if (trimmed.startsWith('|')) {
      const tableLines = [];
      while (i < lines.length && lines[i].trim().startsWith('|')) {
        tableLines.push(lines[i]);
        i += 1;
      }
      const parsed = parseTableBlock(tableLines);
      if (parsed) {
        elements.push(
          <div
            key={`tbl-${i}`}
            className="my-3 overflow-x-auto rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80"
          >
            <table className="min-w-full text-xs text-left border-collapse">
              <thead className="bg-slate-50 dark:bg-slate-800/80 text-slate-600 dark:text-slate-300 border-b border-slate-200 dark:border-slate-700">
                <tr>
                  {parsed.header.map((h, hi) => (
                    <th key={hi} className="px-3.5 py-2.5 font-semibold whitespace-nowrap">
                      {renderInlineMarkdown(h)}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {parsed.body.map((row, ri) => (
                  <tr key={ri} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                    {row.map((cell, ci) => (
                      <td key={ci} className="px-3.5 py-2 text-slate-700 dark:text-slate-300">
                        {renderInlineMarkdown(cell)}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        );
        continue;
      }
    }

    if (trimmed === '---' || trimmed === '***') {
      elements.push(<hr key={`hr-${i}`} className="my-3 border-slate-200 dark:border-slate-800" />);
      i += 1;
      continue;
    }

    if (trimmed.startsWith('### ')) {
      elements.push(
        <h4 key={`h4-${i}`} className="text-sm font-bold text-slate-900 dark:text-white pt-3 pb-0.5">
          {renderInlineMarkdown(trimmed.slice(4))}
        </h4>
      );
      i += 1;
      continue;
    }

    if (trimmed.startsWith('## ')) {
      elements.push(
        <h3 key={`h3-${i}`} className="text-[15px] font-bold text-slate-900 dark:text-white pt-3 pb-1 border-b border-slate-100 dark:border-slate-800">
          {renderInlineMarkdown(trimmed.slice(3))}
        </h3>
      );
      i += 1;
      continue;
    }

    if (trimmed.startsWith('> ')) {
      elements.push(
        <blockquote
          key={`bq-${i}`}
          className="my-2 pl-3.5 py-1.5 border-l-2 border-indigo-500 bg-indigo-50/50 dark:bg-indigo-950/30 rounded-r-lg text-xs text-slate-700 dark:text-slate-300"
        >
          {renderInlineMarkdown(trimmed.slice(2))}
        </blockquote>
      );
      i += 1;
      continue;
    }

    if (/^\d+\.\s+/.test(trimmed)) {
      const m = trimmed.match(/^(\d+)\.\s+(.*)$/);
      elements.push(
        <div key={`ol-${i}`} className="flex gap-2.5 pl-1">
          <span className="text-xs font-bold text-indigo-600 dark:text-indigo-400 min-w-[1.1rem] pt-0.5">
            {m[1]}.
          </span>
          <div className="flex-1">{renderInlineMarkdown(m[2])}</div>
        </div>
      );
      i += 1;
      continue;
    }

    if (trimmed.startsWith('- ') || trimmed.startsWith('* ')) {
      elements.push(
        <div key={`ul-${i}`} className="flex gap-2.5 pl-1.5">
          <span className="w-1.5 h-1.5 rounded-full bg-indigo-500 mt-2 shrink-0" />
          <div className="flex-1">{renderInlineMarkdown(trimmed.slice(2))}</div>
        </div>
      );
      i += 1;
      continue;
    }

    elements.push(<p key={`p-${i}`}>{renderInlineMarkdown(lines[i])}</p>);
    i += 1;
  }

  return <div className="space-y-1.5">{elements}</div>;
}

function FormattedMessage({ content }) {
  const [copiedIdx, setCopiedIdx] = useState(null);
  if (!content) return null;

  const parts = content.split(/(```[\s\S]*?```)/g);

  const handleCopy = (code, idx) => {
    navigator.clipboard.writeText(code);
    setCopiedIdx(idx);
    setTimeout(() => setCopiedIdx(null), 1500);
  };

  return (
    <div className="space-y-2 text-[14px] leading-relaxed text-slate-700 dark:text-slate-200">
      {parts.map((part, idx) => {
        if (part.startsWith('```') && part.endsWith('```')) {
          const raw = part.slice(3, -3);
          const firstNl = raw.indexOf('\n');
          const lang = firstNl > -1 ? raw.slice(0, firstNl).trim() : '';
          const code = firstNl > -1 ? raw.slice(firstNl + 1) : raw;
          return (
            <div
              key={idx}
              className="rounded-xl overflow-hidden border border-slate-200 dark:border-slate-700/80 bg-slate-950 text-slate-100 my-2.5 shadow-xs"
            >
              <div className="flex items-center justify-between px-3.5 py-1.5 bg-slate-900 border-b border-slate-800 text-[11px] text-slate-400">
                <span className="font-mono uppercase tracking-wide">{lang || 'script'}</span>
                <button
                  type="button"
                  onClick={() => handleCopy(code, idx)}
                  className="flex items-center gap-1.5 px-2 py-0.5 rounded hover:bg-slate-800 hover:text-white transition-colors"
                >
                  {copiedIdx === idx ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                  <span>{copiedIdx === idx ? 'Copied' : 'Copy'}</span>
                </button>
              </div>
              <pre className="p-3.5 overflow-x-auto text-xs font-mono leading-relaxed text-slate-100">{code}</pre>
            </div>
          );
        }
        return <MarkdownProseBlock key={idx} text={part} />;
      })}
    </div>
  );
}

function TraceInspectorPanel({ trace, onClose }) {
  const [expandedSrc, setExpandedSrc] = useState(null);
  const [expandedKb, setExpandedKb] = useState(null);

  if (!trace) {
    return (
      <div className="h-full flex flex-col items-center justify-center text-center p-6 text-slate-400 dark:text-slate-500">
        <Database className="w-9 h-9 mb-2.5 opacity-60" />
        <p className="text-sm font-semibold text-slate-600 dark:text-slate-300">Pipeline Telemetry</p>
        <p className="text-xs mt-1 max-w-[240px]">
          Ask a question or click <span className="font-medium text-indigo-500">Inspect Trace</span> on any reply to view tool calls, RRF scores, Redis hits, and KB fixes.
        </p>
      </div>
    );
  }

  const toolCalls = trace.tool_calls || [];
  const sources = trace.sources || [];
  const kbFixes = trace.attached_kb_rules || [];
  const ragCall = toolCalls.find((t) => t.tool === 'search_compliance_rag');
  const toolMs = toolCalls.reduce((acc, t) => acc + (t.ms || 0), 0);

  return (
    <div className="h-full flex flex-col">
      <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between shrink-0">
        <div className="flex items-center gap-2">
          <Activity className="w-4 h-4 text-indigo-500" />
          <span className="text-xs font-bold uppercase tracking-wider text-slate-700 dark:text-slate-200">
            RAG Pipeline Trace
          </span>
        </div>
        <button
          type="button"
          onClick={onClose}
          className="p-1 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
          title="Hide Inspector"
        >
          <PanelRightClose className="w-4 h-4" />
        </button>
      </div>

      <div className="flex-1 overflow-y-auto p-4 space-y-4 text-xs">
        {/* Latency & Cache Summary */}
        <div className="grid grid-cols-2 gap-2">
          <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950/60 border border-slate-200/80 dark:border-slate-800">
            <p className="text-[10px] text-slate-400 uppercase font-semibold">Total</p>
            <p className="text-sm font-bold font-mono text-slate-900 dark:text-white mt-0.5">
              {(trace.total_ms / 1000).toFixed(1)}s
            </p>
          </div>
          <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950/60 border border-slate-200/80 dark:border-slate-800">
            <p className="text-[10px] text-slate-400 uppercase font-semibold">Tool I/O</p>
            <p className="text-sm font-bold font-mono text-slate-900 dark:text-white mt-0.5">
              {toolMs}ms
            </p>
          </div>
          <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950/60 border border-slate-200/80 dark:border-slate-800">
            <p className="text-[10px] text-slate-400 uppercase font-semibold">RAG Cache</p>
            <p className={`text-sm font-bold font-mono mt-0.5 ${
              ragCall
                ? (ragCall.cache_hit ? 'text-emerald-600 dark:text-emerald-400' : 'text-amber-600 dark:text-amber-400')
                : 'text-slate-400'
            }`}>
              {ragCall ? (ragCall.cache_hit ? 'Redis HIT' : 'COLD') : 'N/A'}
            </p>
          </div>
          <div className="p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950/60 border border-slate-200/80 dark:border-slate-800">
            <p className="text-[10px] text-slate-400 uppercase font-semibold">Chat Memory</p>
            <p className={`text-sm font-bold font-mono mt-0.5 ${
              trace.memory_cache_hit === true
                ? 'text-emerald-600 dark:text-emerald-400'
                : 'text-amber-600 dark:text-amber-400'
            }`}>
              {trace.memory_cache_hit === true ? 'Redis HIT' : 'DB / New'}
            </p>
          </div>
        </div>

        {/* Agent Tool Decisions */}
        {toolCalls.length > 0 && (
          <div className="space-y-2">
            <p className="text-[11px] font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400 flex items-center gap-1.5">
              <Wrench className="w-3.5 h-3.5 text-indigo-500" />
              Agent Tool Routing ({toolCalls.length})
            </p>
            {toolCalls.map((tc, idx) => (
              <div
                key={idx}
                className="p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950/60 border border-slate-200/80 dark:border-slate-800 space-y-1"
              >
                <div className="flex items-center justify-between">
                  <span className="font-mono font-semibold text-indigo-600 dark:text-indigo-400">{tc.tool}</span>
                  <span className="font-mono text-[11px] text-slate-500">{tc.ms}ms</span>
                </div>
                <pre className="text-[11px] font-mono text-slate-600 dark:text-slate-400 whitespace-pre-wrap break-all">
                  {JSON.stringify(tc.args, null, 2)}
                </pre>
              </div>
            ))}
          </div>
        )}

        {/* SQL Snapshot */}
        {trace.sql_analytics && (
          <div className="p-2.5 rounded-xl bg-emerald-50/60 dark:bg-emerald-950/20 border border-emerald-200/70 dark:border-emerald-900/50 space-y-1">
            <p className="text-[11px] font-bold text-emerald-700 dark:text-emerald-400 truncate">
              PostgreSQL Snapshot ({trace.sql_analytics.scan_name || 'Latest Scan'})
            </p>
            <p className="text-[11px] text-slate-700 dark:text-slate-300 font-mono">
              Score {trace.sql_analytics.score}% · {trace.sql_analytics.failed_checks} FAIL / {trace.sql_analytics.total_checks} total
            </p>
          </div>
        )}

        {/* Qdrant Retrieved Chunks */}
        {sources.length > 0 && (
          <div className="space-y-2">
            <p className="text-[11px] font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400 flex items-center gap-1.5">
              <Database className="w-3.5 h-3.5 text-emerald-500" />
              Qdrant Hybrid RRF ({sources.length})
            </p>
            <div className="space-y-1.5">
              {sources.map((src, idx) => {
                const isOpen = expandedSrc === idx;
                return (
                  <button
                    key={idx}
                    type="button"
                    onClick={() => setExpandedSrc(isOpen ? null : idx)}
                    className="w-full text-left p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950/60 border border-slate-200/80 dark:border-slate-800 hover:border-indigo-300 dark:hover:border-indigo-700 transition-colors"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-1.5 min-w-0">
                        <span className="font-mono font-bold text-indigo-600 dark:text-indigo-400">Rank {src.rank}</span>
                        <span className="font-mono text-[11px] font-semibold text-slate-800 dark:text-slate-200 truncate">
                          {src.rule_id}
                        </span>
                      </div>
                      <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-slate-200/80 dark:bg-slate-800 text-slate-700 dark:text-slate-300 shrink-0">
                        {src.score}
                      </span>
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5 mt-1">
                      <span className="px-1.5 py-0.5 rounded bg-blue-50 dark:bg-blue-950/50 text-blue-700 dark:text-blue-300 text-[10px]">
                        {src.source_type}
                      </span>
                      {src.resource_name && (
                        <span className="text-[11px] text-slate-500 dark:text-slate-400 truncate">{src.resource_name}</span>
                      )}
                      {src.status && (
                        <span className={`px-1.5 py-0.5 rounded text-[10px] font-semibold ${
                          src.status === 'FAIL'
                            ? 'bg-rose-100 text-rose-700 dark:bg-rose-950 dark:text-rose-300'
                            : 'bg-emerald-100 text-emerald-700 dark:bg-emerald-950 dark:text-emerald-300'
                        }`}>
                          {src.status}
                        </span>
                      )}
                    </div>
                    {isOpen && (
                      <p className="mt-2 pt-2 border-t border-slate-200 dark:border-slate-800 text-[11px] text-slate-600 dark:text-slate-400 whitespace-pre-line">
                        {src.text}
                      </p>
                    )}
                  </button>
                );
              })}
            </div>
          </div>
        )}

        {/* Attached KB Fixes */}
        {kbFixes.length > 0 && (
          <div className="space-y-2">
            <p className="text-[11px] font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400 flex items-center gap-1.5">
              <Zap className="w-3.5 h-3.5 text-amber-500" />
              Context Assembly: Attached Fixes ({kbFixes.length})
            </p>
            <div className="space-y-1.5">
              {kbFixes.map((kb, idx) => {
                const isOpen = expandedKb === idx;
                return (
                  <button
                    key={idx}
                    type="button"
                    onClick={() => setExpandedKb(isOpen ? null : idx)}
                    className="w-full text-left p-2.5 rounded-xl bg-amber-50/50 dark:bg-amber-950/20 border border-amber-200/70 dark:border-amber-900/50 transition-colors"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-[11px] font-semibold text-amber-900 dark:text-amber-300 truncate">
                        {kb.rule_id}
                      </span>
                      <span className="text-[10px] font-mono text-amber-700 dark:text-amber-400 shrink-0">
                        downtime={String(kb.downtime)}
                      </span>
                    </div>
                    {isOpen && kb.powercli_remediation && (
                      <pre className="mt-2 pt-2 border-t border-amber-200/60 dark:border-amber-900/40 text-[10px] font-mono text-slate-700 dark:text-slate-300 overflow-x-auto whitespace-pre-wrap">
                        {kb.powercli_remediation}
                      </pre>
                    )}
                  </button>
                );
              })}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

export const AIAdvisorPage = () => {
  const [statusInfo, setStatusInfo] = useState(null);
  const [sessions, setSessions] = useState([]);
  const [sessionsLoading, setSessionsLoading] = useState(false);
  const [activeSessionId, setActiveSessionId] = useState(() => localStorage.getItem(ACTIVE_SESSION_STORAGE_KEY) || null);
  const [historyOpen, setHistoryOpen] = useState(true);
  const [editingSessionId, setEditingSessionId] = useState(null);
  const [editingTitle, setEditingTitle] = useState('');
  const [messages, setMessages] = useState([]);
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [liveStage, setLiveStage] = useState('');
  const [inspectorOpen, setInspectorOpen] = useState(false);
  const [selectedTraceIdx, setSelectedTraceIdx] = useState(null);
  const [feedbackOpenIdx, setFeedbackOpenIdx] = useState(null);
  const [feedbackDraft, setFeedbackDraft] = useState('');
  const [submittingFeedbackIdx, setSubmittingFeedbackIdx] = useState(null);
  const endRef = useRef(null);

  const fetchSessions = async () => {
    setSessionsLoading(true);
    try {
      const res = await api.get('/api/v1/ai/sessions');
      setSessions(Array.isArray(res.data) ? res.data : []);
    } catch (err) {
      console.warn('Could not load AI chat sessions:', err);
    } finally {
      setSessionsLoading(false);
    }
  };

  const loadSessionMessages = async (sessionId) => {
    if (!sessionId || loading) return;
    try {
      const res = await api.get(`/api/v1/ai/sessions/${sessionId}`);
      const loaded = (res.data?.messages || []).map((m) => ({
        role: m.role,
        content: m.content,
        trace: m.trace || null,
        streaming: false,
      }));
      setActiveSessionId(sessionId);
      localStorage.setItem(ACTIVE_SESSION_STORAGE_KEY, sessionId);
      setMessages(loaded);
      setSelectedTraceIdx(null);
      setFeedbackOpenIdx(null);
      setFeedbackDraft('');
    } catch {
      localStorage.removeItem(ACTIVE_SESSION_STORAGE_KEY);
      setActiveSessionId(null);
      setMessages([]);
    }
  };

  const startNewChat = () => {
    if (loading) return;
    setActiveSessionId(null);
    localStorage.removeItem(ACTIVE_SESSION_STORAGE_KEY);
    setMessages([]);
    setSelectedTraceIdx(null);
    setFeedbackOpenIdx(null);
    setFeedbackDraft('');
  };

  const submitFeedback = async (msgIdx, score, commentText = null) => {
    const targetMsg = messages[msgIdx];
    const traceId = targetMsg?.trace?.langfuse_trace_id;
    if (!traceId || submittingFeedbackIdx !== null) return;

    setSubmittingFeedbackIdx(msgIdx);
    try {
      const cleanComment = commentText && commentText.trim() ? commentText.trim() : null;
      await api.post('/api/v1/ai/feedback', {
        trace_id: traceId,
        score,
        comment: cleanComment,
        session_id: activeSessionId || null,
      });
      setMessages((prev) =>
        prev.map((m, i) =>
          i === msgIdx && m.trace
            ? {
                ...m,
                trace: {
                  ...m.trace,
                  user_feedback: { score, comment: cleanComment },
                },
              }
            : m
        )
      );
      if (score === 1 || cleanComment) {
        setFeedbackOpenIdx(null);
        setFeedbackDraft('');
      }
    } catch (err) {
      console.warn('Could not submit AI feedback:', err);
    } finally {
      setSubmittingFeedbackIdx(null);
    }
  };

  const handleRenameSession = async (sessionId) => {
    const trimmed = editingTitle.trim();
    setEditingSessionId(null);
    if (!trimmed) return;
    try {
      const res = await api.patch(`/api/v1/ai/sessions/${sessionId}`, { title: trimmed });
      setSessions((prev) => prev.map((s) => (s.session_id === sessionId ? res.data : s)));
    } catch (err) {
      console.warn('Could not rename session:', err);
    }
  };

  const handleDeleteSession = async (e, sessionId) => {
    e.stopPropagation();
    if (loading) return;
    try {
      await api.delete(`/api/v1/ai/sessions/${sessionId}`);
      setSessions((prev) => prev.filter((s) => s.session_id !== sessionId));
      if (activeSessionId === sessionId) {
        startNewChat();
      }
    } catch (err) {
      console.warn('Could not delete session:', err);
    }
  };

  useEffect(() => {
    api.get('/api/v1/ai/status')
      .then((res) => setStatusInfo(res.data))
      .catch(() => setStatusInfo(null));

    fetchSessions();
    const savedId = localStorage.getItem(ACTIVE_SESSION_STORAGE_KEY);
    if (savedId) {
      loadSessionMessages(savedId);
    }
  }, []);

  useEffect(() => {
    endRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages, liveStage]);

  const activeTrace =
    selectedTraceIdx !== null && messages[selectedTraceIdx]?.trace
      ? messages[selectedTraceIdx].trace
      : [...messages].reverse().find((m) => m.trace)?.trace || null;

  const sendMessage = async (textOverride) => {
    const query = (textOverride ?? input).trim();
    if (!query || loading) return;

    const assistantIdx = messages.length + 1;
    setMessages((prev) => [
      ...prev,
      { role: 'user', content: query },
      { role: 'assistant', content: '', streaming: true, trace: null },
    ]);
    setSelectedTraceIdx(assistantIdx);
    if (!textOverride) setInput('');
    setLoading(true);
    setLiveStage('Analyzing query...');

    const token = localStorage.getItem('compliance_token');
    const headers = { 'Content-Type': 'application/json' };
    if (token) headers.Authorization = `Bearer ${token}`;

    try {
      const response = await fetch('/api/v1/ai/chat/stream', {
        method: 'POST',
        headers,
        body: JSON.stringify({
          message: query,
          session_id: activeSessionId,
        }),
      });

      if (!response.ok || !response.body) {
        throw new Error(`HTTP ${response.status}`);
      }

      const reader = response.body.getReader();
      const decoder = new TextDecoder('utf-8');
      let sseBuffer = '';
      let accumulated = '';
      let latestTrace = null;

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;

        sseBuffer += decoder.decode(value, { stream: true });
        const events = sseBuffer.split('\n\n');
        sseBuffer = events.pop() || '';

        for (const evt of events) {
          for (const line of evt.split('\n')) {
            if (!line.startsWith('data:')) continue;
            const jsonStr = line.slice(5).trim();
            if (!jsonStr) continue;
            try {
              const data = JSON.parse(jsonStr);
              if (data.status) setLiveStage(data.status);
              if (data.trace) latestTrace = data.trace;
              if (data.delta) {
                accumulated += data.delta;
                setMessages((prev) => {
                  const updated = [...prev];
                  const last = updated.length - 1;
                  if (last >= 0) {
                    updated[last] = {
                      ...updated[last],
                      content: accumulated,
                      trace: latestTrace,
                      streaming: true,
                    };
                  }
                  return updated;
                });
              }
              if (data.done) {
                if (data.session_id) {
                  setActiveSessionId(data.session_id);
                  localStorage.setItem(ACTIVE_SESSION_STORAGE_KEY, data.session_id);
                  fetchSessions();
                }
                setLiveStage('');
              }
            } catch (e) {
              console.warn('SSE parse skip:', e);
            }
          }
        }
      }

      setMessages((prev) => {
        const updated = [...prev];
        const last = updated.length - 1;
        if (last >= 0) {
          updated[last] = {
            ...updated[last],
            content: accumulated || '(No response returned)',
            trace: latestTrace,
            streaming: false,
          };
        }
        return updated;
      });
    } catch (err) {
      setMessages((prev) => {
        const updated = [...prev];
        const last = updated.length - 1;
        if (last >= 0) {
          updated[last] = {
            ...updated[last],
            content: `Failed to reach AI Advisor: ${err.message}`,
            streaming: false,
          };
        }
        return updated;
      });
    } finally {
      setLiveStage('');
      setLoading(false);
    }
  };

  const handleKeyDown = (e) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      sendMessage();
    }
  };

  return (
    <div className="max-w-7xl mx-auto h-[calc(100vh-7.5rem)] flex gap-4">
      {/* Left-Hand Collapsible Chat History Sidebar */}
      {historyOpen && (
        <aside className="fixed inset-y-4 left-4 z-50 w-64 max-w-[calc(100vw-2rem)] flex flex-col rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 shadow-xl lg:shadow-xs lg:static lg:inset-auto lg:z-auto lg:shrink-0 overflow-hidden">
          <div className="px-3.5 py-3 border-b border-slate-100 dark:border-slate-800 flex items-center justify-between gap-2 shrink-0">
            <div className="flex items-center gap-2 text-xs font-bold text-slate-800 dark:text-slate-100">
              <History className="w-4 h-4 text-indigo-500" />
              <span>Chat History</span>
            </div>
            <div className="flex items-center gap-1">
              <button
                type="button"
                onClick={startNewChat}
                disabled={loading}
                title="New Chat"
                className="p-1.5 rounded-lg text-slate-500 hover:text-indigo-600 dark:text-slate-400 dark:hover:text-indigo-400 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-40"
              >
                <Plus className="w-4 h-4" />
              </button>
              <button
                type="button"
                onClick={() => setHistoryOpen(false)}
                title="Close History"
                className="lg:hidden p-1.5 rounded-lg text-slate-400 hover:text-slate-600 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          </div>

          <div className="flex-1 overflow-y-auto p-2 space-y-1">
            {sessionsLoading && sessions.length === 0 ? (
              <p className="text-[11px] text-slate-400 text-center py-6">Loading conversations...</p>
            ) : sessions.length === 0 ? (
              <div className="text-center py-8 px-3">
                <MessageSquare className="w-6 h-6 text-slate-300 dark:text-slate-700 mx-auto mb-2" />
                <p className="text-[11px] text-slate-400">
                  No saved conversations yet. Ask a question to start one.
                </p>
              </div>
            ) : (
              sessions.map((sess) => {
                const isActive = sess.session_id === activeSessionId;
                const isEditing = editingSessionId === sess.session_id;
                return (
                  <div
                    key={sess.session_id}
                    onClick={() => !isEditing && loadSessionMessages(sess.session_id)}
                    className={`group rounded-xl px-2.5 py-2 cursor-pointer transition-colors border ${
                      isActive
                        ? 'bg-indigo-50/90 dark:bg-indigo-950/60 border-indigo-200 dark:border-indigo-800'
                        : 'border-transparent hover:bg-slate-50 dark:hover:bg-slate-800/60'
                    }`}
                  >
                    {isEditing ? (
                      <form
                        onSubmit={(e) => {
                          e.preventDefault();
                          handleRenameSession(sess.session_id);
                        }}
                        onClick={(e) => e.stopPropagation()}
                      >
                        <input
                          autoFocus
                          value={editingTitle}
                          onChange={(e) => setEditingTitle(e.target.value)}
                          onBlur={() => handleRenameSession(sess.session_id)}
                          onKeyDown={(e) => e.key === 'Escape' && setEditingSessionId(null)}
                          className="w-full px-2 py-1 text-xs rounded-md bg-white dark:bg-slate-900 border border-indigo-400 text-slate-900 dark:text-white focus:outline-none"
                        />
                      </form>
                    ) : (
                      <div className="flex items-start justify-between gap-1.5">
                        <div className="min-w-0 flex-1">
                          <p className={`text-xs font-medium truncate ${
                            isActive
                              ? 'text-indigo-900 dark:text-indigo-200'
                              : 'text-slate-700 dark:text-slate-300'
                          }`}>
                            {sess.title}
                          </p>
                          <div className="flex items-center gap-1.5 mt-0.5 text-[10px] text-slate-400">
                            <span>{sess.message_count} msgs</span>
                            {sess.has_summary && (
                              <span className="px-1.5 py-0.5 rounded bg-emerald-100/80 dark:bg-emerald-950/60 text-emerald-700 dark:text-emerald-400 font-medium">
                                Summarized
                              </span>
                            )}
                          </div>
                        </div>
                        <div className="hidden group-hover:flex items-center gap-0.5 shrink-0">
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              setEditingSessionId(sess.session_id);
                              setEditingTitle(sess.title);
                            }}
                            title="Rename"
                            className="p-1 rounded text-slate-400 hover:text-indigo-600 dark:hover:text-indigo-400"
                          >
                            <Pencil className="w-3 h-3" />
                          </button>
                          <button
                            type="button"
                            onClick={(e) => handleDeleteSession(e, sess.session_id)}
                            title="Delete"
                            className="p-1 rounded text-slate-400 hover:text-rose-600 dark:hover:text-rose-400"
                          >
                            <Trash2 className="w-3 h-3" />
                          </button>
                        </div>
                      </div>
                    )}
                  </div>
                );
              })
            )}
          </div>
        </aside>
      )}

      {/* Main Conversation Column */}
      <div className="flex-1 min-w-0 flex flex-col rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 shadow-xs overflow-hidden">
        {/* Compact Top Bar */}
        <div className="px-5 py-3 border-b border-slate-100 dark:border-slate-800 flex items-center justify-between gap-3 shrink-0">
          <div className="flex items-center gap-2.5 min-w-0">
            <button
              type="button"
              onClick={() => setHistoryOpen(!historyOpen)}
              title={historyOpen ? 'Hide Chat History' : 'Show Chat History'}
              className="p-1.5 rounded-lg border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors shrink-0"
            >
              {historyOpen ? <PanelLeftClose className="w-4 h-4" /> : <PanelLeftOpen className="w-4 h-4" />}
            </button>
            <div className="w-8 h-8 rounded-lg bg-indigo-600 text-white flex items-center justify-center shrink-0">
              <Sparkles className="w-4 h-4" />
            </div>
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <span className="text-sm font-bold text-slate-900 dark:text-white truncate">
                  Security Advisor
                </span>
                {statusInfo && (
                  <span className="hidden sm:inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full bg-slate-100 dark:bg-slate-800 text-[11px] font-mono text-slate-600 dark:text-slate-300">
                    <span className={`w-1.5 h-1.5 rounded-full ${statusInfo.qdrant_status === 'green' ? 'bg-emerald-500' : 'bg-amber-500'}`} />
                    {statusInfo.points_count ?? 0} vectors · {statusInfo.llm_model}
                  </span>
                )}
              </div>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {messages.length > 0 && (
              <button
                type="button"
                onClick={startNewChat}
                disabled={loading}
                className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors disabled:opacity-50"
              >
                <RotateCcw className="w-3.5 h-3.5" />
                <span>New Chat</span>
              </button>
            )}
            <button
              type="button"
              onClick={() => setInspectorOpen(!inspectorOpen)}
              className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold border transition-colors ${
                inspectorOpen
                  ? 'bg-indigo-50 dark:bg-indigo-950/60 border-indigo-200 dark:border-indigo-800 text-indigo-700 dark:text-indigo-300'
                  : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800'
              }`}
            >
              {inspectorOpen ? <PanelRightClose className="w-3.5 h-3.5" /> : <PanelRightOpen className="w-3.5 h-3.5" />}
              <span>Trace Inspector</span>
            </button>
          </div>
        </div>

        {/* Messages Area */}
        <div className="flex-1 overflow-y-auto px-4 sm:px-8 py-6">
          {messages.length === 0 ? (
            <div className="h-full max-w-2xl mx-auto flex flex-col justify-center items-center text-center py-6">
              <div className="w-12 h-12 rounded-2xl bg-indigo-50 dark:bg-indigo-950/60 text-indigo-600 dark:text-indigo-400 flex items-center justify-center mb-4 border border-indigo-100 dark:border-indigo-900">
                <Bot className="w-6 h-6" />
              </div>
              <h2 className="text-xl font-bold text-slate-900 dark:text-white tracking-tight">
                What would you like to audit or fix?
              </h2>
              <p className="text-sm text-slate-500 dark:text-slate-400 mt-1.5 max-w-lg">
                Query exact scan metrics from PostgreSQL or search live VMware findings &amp; PowerCLI fixes across Qdrant.
              </p>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 w-full mt-7 text-left">
                {STARTER_PROMPTS.map((item, idx) => {
                  const Icon = item.icon;
                  return (
                    <button
                      key={idx}
                      type="button"
                      onClick={() => sendMessage(item.prompt)}
                      className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 hover:border-indigo-400 dark:hover:border-indigo-600 bg-slate-50/50 dark:bg-slate-950/40 hover:bg-white dark:hover:bg-slate-800/60 transition-all text-left group shadow-2xs"
                    >
                      <div className="flex items-center gap-2.5 mb-2">
                        <div className={`w-7 h-7 rounded-lg flex items-center justify-center ${item.accent}`}>
                          <Icon className="w-3.5 h-3.5" />
                        </div>
                        <div>
                          <p className="text-xs font-bold text-slate-800 dark:text-slate-100 group-hover:text-indigo-600 dark:group-hover:text-indigo-400">
                            {item.title}
                          </p>
                          <p className="text-[10px] text-slate-400">{item.subtitle}</p>
                        </div>
                      </div>
                      <p className="text-xs text-slate-500 dark:text-slate-400 line-clamp-2 leading-relaxed">
                        {item.prompt}
                      </p>
                    </button>
                  );
                })}
              </div>
            </div>
          ) : (
            <div className="max-w-3xl mx-auto space-y-6">
              {messages.map((msg, idx) => (
                <div key={idx}>
                  {msg.role === 'user' ? (
                    <div className="flex justify-end">
                      <div className="max-w-[80%] px-4 py-2.5 rounded-2xl rounded-br-sm bg-indigo-600 text-white text-sm shadow-xs">
                        <p className="whitespace-pre-wrap">{msg.content}</p>
                      </div>
                    </div>
                  ) : (
                    <div className="flex items-start gap-3.5">
                      <div className="w-7 h-7 rounded-lg bg-indigo-50 dark:bg-indigo-950/70 border border-indigo-200/70 dark:border-indigo-800 text-indigo-600 dark:text-indigo-400 flex items-center justify-center shrink-0 mt-0.5">
                        <Bot className="w-4 h-4" />
                      </div>
                      <div className="flex-1 min-w-0">
                        {msg.streaming && !msg.content && (
                          <div className="flex items-center gap-2 text-xs text-indigo-600 dark:text-indigo-400 py-1 font-medium">
                            <span className="w-2 h-2 rounded-full bg-indigo-500 animate-pulse" />
                            <span>{liveStage || 'Thinking...'}</span>
                          </div>
                        )}
                        <FormattedMessage content={msg.content} />
                        {!msg.streaming && msg.trace && (
                          <div className="mt-3 space-y-2">
                            <div className="flex flex-wrap items-center gap-2">
                              <button
                                type="button"
                                onClick={() => {
                                  setSelectedTraceIdx(idx);
                                  setInspectorOpen(true);
                                }}
                                className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-medium border transition-colors ${
                                  inspectorOpen && selectedTraceIdx === idx
                                    ? 'bg-indigo-50 dark:bg-indigo-950/60 border-indigo-300 dark:border-indigo-700 text-indigo-700 dark:text-indigo-300'
                                    : 'bg-slate-50 dark:bg-slate-800/60 border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:border-indigo-300'
                                }`}
                              >
                                <Activity className="w-3 h-3 text-indigo-500" />
                                <span>
                                  Inspect Trace · {(msg.trace.tool_calls || []).map((t) => t.tool).join(' + ') || 'direct'} · {(msg.trace.total_ms / 1000).toFixed(1)}s
                                </span>
                              </button>

                              {msg.trace.langfuse_trace_id && (
                                <div className="inline-flex items-center gap-1">
                                  <button
                                    type="button"
                                    title="Helpful answer"
                                    disabled={submittingFeedbackIdx === idx}
                                    onClick={() => submitFeedback(idx, 1, null)}
                                    className={`inline-flex items-center gap-1 px-2 py-1 rounded-full text-[11px] font-medium border transition-colors ${
                                      msg.trace.user_feedback?.score === 1
                                        ? 'bg-emerald-50 dark:bg-emerald-950/60 border-emerald-300 dark:border-emerald-700 text-emerald-700 dark:text-emerald-300'
                                        : 'bg-slate-50 dark:bg-slate-800/60 border-slate-200 dark:border-slate-700 text-slate-500 dark:text-slate-400 hover:text-emerald-600 hover:border-emerald-300'
                                    }`}
                                  >
                                    <ThumbsUp className="w-3 h-3" />
                                  </button>
                                  <button
                                    type="button"
                                    title="Needs improvement"
                                    disabled={submittingFeedbackIdx === idx}
                                    onClick={() => {
                                      setFeedbackOpenIdx(idx);
                                      setFeedbackDraft(msg.trace.user_feedback?.comment || '');
                                      submitFeedback(idx, 0, msg.trace.user_feedback?.comment || null);
                                    }}
                                    className={`inline-flex items-center gap-1 px-2 py-1 rounded-full text-[11px] font-medium border transition-colors ${
                                      msg.trace.user_feedback?.score === 0
                                        ? 'bg-rose-50 dark:bg-rose-950/60 border-rose-300 dark:border-rose-700 text-rose-700 dark:text-rose-300'
                                        : 'bg-slate-50 dark:bg-slate-800/60 border-slate-200 dark:border-slate-700 text-slate-500 dark:text-slate-400 hover:text-rose-600 hover:border-rose-300'
                                    }`}
                                  >
                                    <ThumbsDown className="w-3 h-3" />
                                  </button>
                                  {msg.trace.user_feedback?.comment && feedbackOpenIdx !== idx && (
                                    <span className="text-[11px] text-slate-500 dark:text-slate-400 italic truncate max-w-[200px]">
                                      “{msg.trace.user_feedback.comment}”
                                    </span>
                                  )}
                                </div>
                              )}
                            </div>

                            {feedbackOpenIdx === idx && (
                              <form
                                onSubmit={(e) => {
                                  e.preventDefault();
                                  submitFeedback(idx, 0, feedbackDraft);
                                }}
                                className="flex items-center gap-2 max-w-md"
                              >
                                <input
                                  type="text"
                                  value={feedbackDraft}
                                  onChange={(e) => setFeedbackDraft(e.target.value)}
                                  placeholder="Optional note (e.g. wrong host, missed rule)..."
                                  maxLength={500}
                                  className="flex-1 px-2.5 py-1 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-200 focus:outline-none focus:border-rose-400"
                                />
                                <button
                                  type="submit"
                                  disabled={submittingFeedbackIdx === idx || !feedbackDraft.trim()}
                                  className="px-2.5 py-1 text-[11px] font-medium rounded-lg bg-rose-600 text-white hover:bg-rose-700 disabled:opacity-50"
                                >
                                  Save note
                                </button>
                                <button
                                  type="button"
                                  onClick={() => {
                                    setFeedbackOpenIdx(null);
                                    setFeedbackDraft('');
                                  }}
                                  className="px-2 py-1 text-[11px] text-slate-500 hover:text-slate-700 dark:hover:text-slate-300"
                                >
                                  Close
                                </button>
                              </form>
                            )}
                          </div>
                        )}
                      </div>
                    </div>
                  )}
                </div>
              ))}
              <div ref={endRef} />
            </div>
          )}
        </div>

        {/* Bottom Composer */}
        <div className="px-4 sm:px-8 pb-4 pt-2 shrink-0 bg-white dark:bg-slate-900">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              sendMessage();
            }}
            className="max-w-3xl mx-auto flex items-end gap-2 p-2 pl-4 rounded-2xl border border-slate-200 dark:border-slate-700 bg-slate-50/70 dark:bg-slate-950/60 focus-within:border-indigo-500 dark:focus-within:border-indigo-500 focus-within:bg-white dark:focus-within:bg-slate-900 transition-all shadow-xs"
          >
            <textarea
              rows={1}
              value={input}
              onChange={(e) => setInput(e.target.value)}
              onKeyDown={handleKeyDown}
              disabled={loading}
              placeholder="Ask about scan stats, failing VMs/hosts, STIG rules, or PowerCLI fixes... (Enter to send)"
              className="flex-1 py-2 bg-transparent text-sm text-slate-900 dark:text-white placeholder-slate-400 focus:outline-none resize-none max-h-32 disabled:opacity-60"
            />
            <button
              type="submit"
              disabled={loading || !input.trim()}
              title="Send"
              className="w-9 h-9 rounded-xl bg-indigo-600 hover:bg-indigo-700 text-white flex items-center justify-center shrink-0 disabled:opacity-40 transition-colors"
            >
              <ArrowUp className="w-4 h-4" />
            </button>
          </form>
        </div>
      </div>

      {/* Right-Hand Toggleable RAG Pipeline Inspector */}
      {inspectorOpen && (
        <aside className="fixed inset-y-4 right-4 z-50 w-96 max-w-[calc(100vw-2rem)] flex flex-col rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 shadow-xl lg:shadow-xs lg:static lg:inset-auto lg:z-auto lg:shrink-0 overflow-hidden">
          <TraceInspectorPanel trace={activeTrace} onClose={() => setInspectorOpen(false)} />
        </aside>
      )}
    </div>
  );
};
