'use client';

import { useState, useEffect, useRef } from 'react';
import jsPDF from 'jspdf';
import autoTable from 'jspdf-autotable';
import {
  Shield,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Download,
  Search,
  Server,
  Lock,
  History,
  Layers,
  Filter,
  AlertOctagon,
  Info,
  Copy,
  Check,
  ArrowRightLeft,
  FileCode2,
  Terminal,
  Globe,
  ChevronLeft,
  ChevronRight
} from 'lucide-react';
import { ScanResult, SecurityStatus } from '@/lib/scanner';

export default function SecurityPlatformApp() {
  const [url, setUrl] = useState('');
  const [loading, setLoading] = useState(false);
  const [streamStatus, setStreamStatus] = useState('');
  const [result, setResult] = useState<ScanResult | null>(null);
  const [compareResult, setCompareResult] = useState<ScanResult | null>(null);
  const [compareMode, setCompareMode] = useState(false);
  const [compareUrl, setCompareUrl] = useState('');
  const [history, setHistory] = useState<ScanResult[]>([]);
  const [statusFilter, setStatusFilter] = useState<'ALL' | SecurityStatus>('ALL');
  const [activeSnippetTab, setActiveSnippetTab] = useState<Record<string, 'nginx' | 'apache' | 'nextjs'>>({});
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const historyScrollRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const saved = localStorage.getItem('audit_history_v3');
    if (saved) {
      try {
        setHistory(JSON.parse(saved));
      } catch {}
    }
  }, []);

  const saveHistory = (scan: ScanResult) => {
    const updated = [scan, ...history.filter((h) => h.domain !== scan.domain)].slice(0, 10);
    setHistory(updated);
    localStorage.setItem('audit_history_v3', JSON.stringify(updated));
  };

  const scrollHistory = (direction: 'left' | 'right') => {
    if (historyScrollRef.current) {
      const scrollAmount = direction === 'left' ? -220 : 220;
      historyScrollRef.current.scrollBy({ left: scrollAmount, behavior: 'smooth' });
    }
  };

  const executeScan = async (targetUrl: string, isCompare = false) => {
    if (!targetUrl) return;
    setLoading(true);
    setStreamStatus('Connecting to scanner engine...');

    try {
      const response = await fetch('/api/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: targetUrl }),
      });

      if (!response.body) throw new Error('ReadableStream not supported.');

      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;

        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split('\n\n');
        buffer = lines.pop() || '';

        for (const line of lines) {
          const matchEvent = line.match(/^event: (.*)$/m);
          const matchData = line.match(/^data: (.*)$/m);

          if (matchEvent && matchData) {
            const eventType = matchEvent[1];
            const payload = JSON.parse(matchData[1]);

            if (eventType === 'progress') {
              setStreamStatus(payload.message);
            } else if (eventType === 'complete') {
              if (isCompare) {
                setCompareResult(payload);
              } else {
                setResult(payload);
                saveHistory(payload);
              }
            } else if (eventType === 'error') {
              throw new Error(payload.message);
            }
          }
        }
      }
    } catch (err: any) {
      alert(`Audit failed: ${err.message}`);
    } finally {
      setLoading(false);
      setStreamStatus('');
    }
  };

  const copyCode = (id: string, text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  const downloadExecutivePDF = () => {
    if (!result) return;
    const doc = new jsPDF();

    doc.setFontSize(20);
    doc.setTextColor(30, 41, 59);
    doc.text('Web Security Audit & Threat Assessment', 14, 20);

    doc.setFontSize(9);
    doc.setTextColor(100);
    doc.text(`Target URL: ${result.url}`, 14, 28);
    doc.text(`Audit Timestamp: ${new Date(result.timestamp).toUTCString()}`, 14, 34);
    doc.text(`Security Posture: Grade ${result.grade} (${result.score}/100 Score)`, 14, 40);

    const geoLine = result.geo
      ? `Host Infrastructure: ${result.geo.city}, ${result.geo.country} | ASN: ${result.geo.asn} (${result.geo.org})`
      : `Resolved IP(s): ${result.ipAddresses.join(', ') || 'N/A'}`;
    doc.text(geoLine, 14, 46);

    const techLine = `Detected Technologies: ${result.technologies.slice(0, 5).join(', ') || 'None Detected'}`;
    doc.text(techLine, 14, 52);

    const tableData = result.checks.map((c) => [
      c.status,
      c.name,
      c.category,
      c.present ? 'Yes' : 'No',
      c.owasp || 'N/A',
      c.recommendation,
    ]);

    autoTable(doc, {
      startY: 58,
      head: [['Status', 'Control', 'Category', 'Present', 'OWASP / CWE', 'Remediation']],
      body: tableData,
      theme: 'grid',
      headStyles: { fillColor: [30, 41, 59], textColor: [255, 255, 255], fontStyle: 'bold' },
      styles: { fontSize: 8, cellPadding: 2.5 },
      columnStyles: {
        0: { fontStyle: 'bold', halign: 'center', cellWidth: 20 },
        1: { cellWidth: 35 },
        2: { cellWidth: 25 },
        3: { halign: 'center', cellWidth: 15 },
        4: { cellWidth: 35 },
        5: { cellWidth: 60 },
      },
      didParseCell: (data) => {
        if (data.section === 'body' && data.column.index === 0) {
          const val = data.cell.raw;
          if (val === 'HIGH') data.cell.styles.textColor = [220, 38, 38];
          if (val === 'MEDIUM') data.cell.styles.textColor = [217, 119, 6];
          if (val === 'LOW') data.cell.styles.textColor = [37, 99, 235];
          if (val === 'PASS') data.cell.styles.textColor = [22, 163, 74];
        }
      },
    });

    doc.save(`${result.domain}_security_audit_report.pdf`);
  };

  const getStatusBadge = (status: SecurityStatus) => {
    switch (status) {
      case 'PASS':
        return (
          <span className="flex items-center gap-1 px-2 py-0.5 text-xs font-bold rounded-full bg-emerald-500/15 text-emerald-400 border border-emerald-500/30">
            <CheckCircle2 className="w-3.5 h-3.5" /> PASS
          </span>
        );
      case 'LOW':
        return (
          <span className="flex items-center gap-1 px-2 py-0.5 text-xs font-bold rounded-full bg-blue-500/15 text-blue-400 border border-blue-500/30">
            <Info className="w-3.5 h-3.5" /> LOW RISK
          </span>
        );
      case 'MEDIUM':
        return (
          <span className="flex items-center gap-1 px-2 py-0.5 text-xs font-bold rounded-full bg-amber-500/15 text-amber-400 border border-amber-500/30">
            <AlertTriangle className="w-3.5 h-3.5" /> MEDIUM
          </span>
        );
      case 'HIGH':
        return (
          <span className="flex items-center gap-1 px-2 py-0.5 text-xs font-bold rounded-full bg-rose-500/15 text-rose-400 border border-rose-500/30">
            <AlertOctagon className="w-3.5 h-3.5" /> HIGH RISK
          </span>
        );
    }
  };

  const filteredChecks = result
    ? result.checks.filter((c) => (statusFilter === 'ALL' ? true : c.status === statusFilter))
    : [];

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 p-6 md:p-12">
      <div className="max-w-6xl mx-auto space-y-8">
        {/* Top Header */}
        <header className="flex flex-col sm:flex-row sm:items-center justify-between border-b border-slate-800 pb-6 gap-4">
          <div className="flex items-center space-x-3">
            <Shield className="w-10 h-10 text-indigo-500 shrink-0" />
            <div>
              <h1 className="text-2xl font-bold tracking-tight">Enterprise Web Security Inspector</h1>
              <p className="text-slate-400 text-sm">Automated Auditing, SSRF Protection, CWE/OWASP Mapping & Live SSE</p>
            </div>
          </div>
          <button
            onClick={() => setCompareMode(!compareMode)}
            className={`px-4 py-2 rounded-xl text-sm font-semibold flex items-center gap-2 border transition ${
              compareMode
                ? 'bg-indigo-600 border-indigo-500 text-white'
                : 'bg-slate-900 border-slate-800 text-slate-300 hover:border-slate-700'
            }`}
          >
            <ArrowRightLeft className="w-4 h-4" />
            {compareMode ? 'Exit Comparison' : 'Compare Two Domains'}
          </button>
        </header>

        {/* Search Inputs */}
        <div className="space-y-3">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              executeScan(url);
            }}
            className="flex gap-3"
          >
            <div className="relative flex-1">
              <input
                type="text"
                placeholder="Enter target URL or domain (e.g. github.com, cloudflare.com)"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                className="w-full bg-slate-900 border border-slate-800 rounded-xl px-4 py-3.5 pl-11 text-white placeholder-slate-500 focus:outline-none focus:ring-2 focus:ring-indigo-500"
              />
              <Search className="absolute left-3.5 top-4 text-slate-500 w-5 h-5" />
            </div>
            <button
              type="submit"
              disabled={loading}
              className="bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 px-7 py-3.5 font-semibold rounded-xl flex items-center gap-2 transition"
            >
              {loading ? 'Running Inspection...' : 'Audit Target'}
            </button>
          </form>

          {compareMode && (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                executeScan(compareUrl, true);
              }}
              className="flex gap-3 pt-2"
            >
              <div className="relative flex-1">
                <input
                  type="text"
                  placeholder="Enter comparison domain (e.g. amazon.com, stripe.com)"
                  value={compareUrl}
                  onChange={(e) => setCompareUrl(e.target.value)}
                  className="w-full bg-slate-900 border border-indigo-500/50 rounded-xl px-4 py-3 pl-11 text-white placeholder-slate-500 focus:outline-none"
                />
                <ArrowRightLeft className="absolute left-3.5 top-3.5 text-indigo-400 w-5 h-5" />
              </div>
              <button
                type="submit"
                disabled={loading}
                className="bg-slate-800 hover:bg-slate-700 px-6 py-3 font-semibold rounded-xl flex items-center gap-2 text-sm border border-slate-700"
              >
                Audit Comparison
              </button>
            </form>
          )}
        </div>

        {/* Real-time Streaming Status */}
        {loading && (
          <div className="bg-slate-900/90 border border-indigo-500/30 p-4 rounded-xl flex items-center gap-3 animate-pulse">
            <Terminal className="w-5 h-5 text-indigo-400 shrink-0" />
            <span className="text-sm font-mono text-indigo-300">{streamStatus || 'Running security tasks...'}</span>
          </div>
        )}

        {/* Modern History Bar with Side Buttons and Hidden Native Scrollbar */}
        {history.length > 0 && !loading && (
          <div className="relative flex items-center bg-slate-900/60 border border-slate-800/80 rounded-xl px-2 py-2">
            <div className="flex items-center gap-1.5 text-xs text-slate-400 shrink-0 pl-1 pr-2">
              <History className="w-4 h-4 text-indigo-400" />
              <span className="font-semibold">History:</span>
            </div>

            {/* Left Scroll Button */}
            <button
              type="button"
              onClick={() => scrollHistory('left')}
              className="p-1.5 rounded-lg bg-slate-800/80 hover:bg-slate-700 text-slate-300 hover:text-white transition shrink-0 border border-slate-700/60 shadow-sm"
              title="Scroll left"
            >
              <ChevronLeft className="w-4 h-4" />
            </button>

            {/* Scrollable Container with Hidden Browser Scrollbar */}
            <div
              ref={historyScrollRef}
              className="flex items-center gap-2 overflow-x-auto mx-2 scroll-smooth [scrollbar-width:none] [-ms-overflow-style:none] [&::-webkit-scrollbar]:hidden"
            >
              {history.map((h, i) => (
                <button
                  key={i}
                  onClick={() => {
                    setUrl(h.url);
                    setResult(h);
                  }}
                  className="bg-slate-900 border border-slate-800 hover:border-slate-600 px-3 py-1 rounded-lg shrink-0 flex items-center gap-1.5 transition text-xs hover:bg-slate-800/60"
                >
                  <span className="text-slate-200">{h.domain}</span>
                  <span className="font-bold text-[10px] text-slate-400 bg-slate-950/60 px-1.5 py-0.5 rounded border border-slate-800">
                    {h.grade}
                  </span>
                </button>
              ))}
            </div>

            {/* Right Scroll Button */}
            <button
              type="button"
              onClick={() => scrollHistory('right')}
              className="p-1.5 rounded-lg bg-slate-800/80 hover:bg-slate-700 text-slate-300 hover:text-white transition shrink-0 border border-slate-700/60 shadow-sm"
              title="Scroll right"
            >
              <ChevronRight className="w-4 h-4" />
            </button>
          </div>
        )}

        {/* Side-by-Side Comparison Container */}
        {compareMode && result && compareResult && (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6 bg-slate-900 border border-slate-800 p-6 rounded-2xl">
            {[result, compareResult].map((res, i) => (
              <div key={i} className="space-y-4">
                <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                  <div>
                    <h3 className="text-lg font-bold">{res.domain}</h3>
                    <div className="text-xs text-slate-400">Score: {res.score}/100</div>
                  </div>
                  <div className="w-12 h-12 rounded-xl bg-indigo-500/10 border border-indigo-500/30 flex items-center justify-center font-black text-xl text-indigo-400">
                    {res.grade}
                  </div>
                </div>
                <div className="grid grid-cols-4 gap-2 text-center text-xs">
                  <div className="bg-emerald-500/10 p-2 rounded-lg border border-emerald-500/20 text-emerald-400">
                    <div className="font-bold">{res.summary.pass}</div>Pass
                  </div>
                  <div className="bg-blue-500/10 p-2 rounded-lg border border-blue-500/20 text-blue-400">
                    <div className="font-bold">{res.summary.low}</div>Low
                  </div>
                  <div className="bg-amber-500/10 p-2 rounded-lg border border-amber-500/20 text-amber-400">
                    <div className="font-bold">{res.summary.medium}</div>Med
                  </div>
                  <div className="bg-rose-500/10 p-2 rounded-lg border border-rose-500/20 text-rose-400">
                    <div className="font-bold">{res.summary.high}</div>High
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}

        {/* Results Body */}
        {result && (
          <div className="space-y-6">
            {/* Main Score Banner */}
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-6 bg-slate-900 border border-slate-800 p-6 rounded-2xl">
              <div className="flex items-center gap-6">
                <div className="w-20 h-20 rounded-2xl border-2 border-indigo-500/30 bg-indigo-500/10 flex flex-col items-center justify-center shrink-0">
                  <span className="text-3xl font-black text-indigo-400">{result.grade}</span>
                  <span className="text-[10px] font-semibold text-slate-400 mt-0.5">GRADE</span>
                </div>
                <div>
                  <h2 className="text-2xl font-bold text-white flex items-center gap-2">{result.domain}</h2>
                  <div className="flex flex-wrap items-center gap-3 text-sm text-slate-400 mt-1">
                    <span>
                      Posture Score: <strong className="text-slate-100">{result.score}/100</strong>
                    </span>
                    <span>•</span>
                    <span>{new Date(result.timestamp).toLocaleDateString()}</span>
                  </div>
                </div>
              </div>
              <button
                onClick={downloadExecutivePDF}
                className="bg-emerald-600 hover:bg-emerald-500 px-5 py-3 rounded-xl text-sm font-semibold flex items-center justify-center gap-2 shadow-lg shadow-emerald-600/20 transition"
              >
                <Download className="w-4 h-4" /> Download Executive Audit PDF
              </button>
            </div>

            {/* Filter Category Summary Badges */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
              <button
                onClick={() => setStatusFilter(statusFilter === 'PASS' ? 'ALL' : 'PASS')}
                className={`p-4 rounded-xl border text-left transition ${
                  statusFilter === 'PASS'
                    ? 'bg-emerald-500/10 border-emerald-500/60 ring-2 ring-emerald-500/30'
                    : 'bg-slate-900 border-slate-800 hover:border-slate-700'
                }`}
              >
                <div className="text-xs font-semibold text-emerald-400 flex items-center gap-1.5 mb-1">
                  <CheckCircle2 className="w-4 h-4" /> PASS
                </div>
                <div className="text-2xl font-bold">{result.summary.pass}</div>
                <div className="text-xs text-slate-500 mt-1">Controls Verified</div>
              </button>

              <button
                onClick={() => setStatusFilter(statusFilter === 'LOW' ? 'ALL' : 'LOW')}
                className={`p-4 rounded-xl border text-left transition ${
                  statusFilter === 'LOW'
                    ? 'bg-blue-500/10 border-blue-500/60 ring-2 ring-blue-500/30'
                    : 'bg-slate-900 border-slate-800 hover:border-slate-700'
                }`}
              >
                <div className="text-xs font-semibold text-blue-400 flex items-center gap-1.5 mb-1">
                  <Info className="w-4 h-4" /> LOW RISK
                </div>
                <div className="text-2xl font-bold">{result.summary.low}</div>
                <div className="text-xs text-slate-500 mt-1">Hardening Options</div>
              </button>

              <button
                onClick={() => setStatusFilter(statusFilter === 'MEDIUM' ? 'ALL' : 'MEDIUM')}
                className={`p-4 rounded-xl border text-left transition ${
                  statusFilter === 'MEDIUM'
                    ? 'bg-amber-500/10 border-amber-500/60 ring-2 ring-amber-500/30'
                    : 'bg-slate-900 border-slate-800 hover:border-slate-700'
                }`}
              >
                <div className="text-xs font-semibold text-amber-400 flex items-center gap-1.5 mb-1">
                  <AlertTriangle className="w-4 h-4" /> MEDIUM RISK
                </div>
                <div className="text-2xl font-bold">{result.summary.medium}</div>
                <div className="text-xs text-slate-500 mt-1">Action Advised</div>
              </button>

              <button
                onClick={() => setStatusFilter(statusFilter === 'HIGH' ? 'ALL' : 'HIGH')}
                className={`p-4 rounded-xl border text-left transition ${
                  statusFilter === 'HIGH'
                    ? 'bg-rose-500/10 border-rose-500/60 ring-2 ring-rose-500/30'
                    : 'bg-slate-900 border-slate-800 hover:border-slate-700'
                }`}
              >
                <div className="text-xs font-semibold text-rose-400 flex items-center gap-1.5 mb-1">
                  <AlertOctagon className="w-4 h-4" /> HIGH RISK
                </div>
                <div className="text-2xl font-bold">{result.summary.high}</div>
                <div className="text-xs text-slate-500 mt-1">Immediate Danger</div>
              </button>
            </div>

            {/* 4-Column Architecture & Infrastructure Deck */}
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
              {/* Card 1: Hosting, ASN & Location (Full Details) */}
              <div className="bg-slate-900 border border-slate-800 p-4 rounded-xl flex flex-col justify-between">
                <div className="space-y-1">
                  <div className="text-slate-400 text-xs font-semibold flex items-center gap-1.5">
                    <Globe className="w-4 h-4 text-indigo-400 shrink-0" /> HOSTING & GEO
                  </div>
                  <div className="text-sm font-bold text-white">
                    {result.geo ? `${result.geo.city}, ${result.geo.country}` : (result.ipAddresses[0] || 'Unresolved IP')}
                  </div>
                  <div className="text-[11px] text-slate-400 font-mono leading-relaxed break-words">
                    <span className="text-slate-300 font-semibold">{result.ipAddresses[0]}</span>
                    {result.geo?.asn && (
                      <span className="block text-slate-400 text-[10px] mt-0.5">
                        {result.geo.asn}
                      </span>
                    )}
                  </div>
                </div>

                <div className="mt-3 pt-2 border-t border-slate-800/80 flex items-start justify-between gap-2 text-[11px]">
                  <div className="text-slate-400 break-words leading-tight">
                    Provider: <strong className="text-slate-200">{result.geo?.org || result.geo?.isp || 'Unknown'}</strong>
                  </div>
                  {result.geo?.isDataCenter && (
                    <span className="px-1.5 py-0.5 rounded bg-indigo-500/15 text-indigo-300 border border-indigo-500/30 text-[10px] font-semibold shrink-0">
                      Cloud/DC
                    </span>
                  )}
                </div>
              </div>

              {/* Card 2: SSL / TLS Certificate Health */}
              <div className="bg-slate-900 border border-slate-800 p-4 rounded-xl flex flex-col justify-between">
                <div>
                  <div className="text-slate-400 text-xs font-semibold mb-1.5 flex items-center gap-1.5">
                    <Shield className="w-4 h-4 text-indigo-400" /> SSL / TLS HEALTH
                  </div>
                  <div className="text-sm font-semibold text-white flex items-center gap-2">
                    <span>{result.tls?.protocol || 'TLS'}</span>
                    <span className="text-xs text-slate-400">•</span>
                    <span className={result.tls?.valid ? 'text-emerald-400' : 'text-rose-400'}>
                      {result.tls?.valid ? 'Valid & Trusted' : 'Invalid / Insecure'}
                    </span>
                  </div>
                  <div className="text-xs text-slate-400 mt-1 truncate" title={result.tls?.issuer}>
                    Issuer: {result.tls?.issuer || 'Unknown Authority'}
                  </div>
                </div>

                <div className="mt-3 pt-2 border-t border-slate-800/80 flex items-center justify-between text-[11px] text-slate-400">
                  <span>
                    Expires in: <strong className="text-slate-200">{result.tls?.daysRemaining ?? 'N/A'} days</strong>
                  </span>
                  <span
                    className={`px-1.5 py-0.5 rounded text-[10px] font-medium border ${
                      (result.tls?.daysRemaining ?? 0) > 30
                        ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20'
                        : 'bg-amber-500/10 text-amber-400 border-amber-500/20'
                    }`}
                  >
                    {(result.tls?.daysRemaining ?? 0) > 30 ? 'Active' : 'Expiring Soon'}
                  </span>
                </div>
              </div>

              {/* Card 3: Stack, Edge & WAF (Full Badge Chips) */}
              <div className="bg-slate-900 border border-slate-800 p-4 rounded-xl flex flex-col justify-between">
                <div className="space-y-1.5">
                  <div className="text-slate-400 text-xs font-semibold flex items-center gap-1.5">
                    <Layers className="w-4 h-4 text-indigo-400 shrink-0" /> STACK & CLOUD EDGE
                  </div>
                  <div className="text-sm font-bold text-white">
                    {result.technologies.length > 0 ? `${result.technologies.length} Identifiers Found` : 'Obfuscated Stack'}
                  </div>

                  {/* Dynamic Tech Badges instead of single truncated text */}
                  <div className="flex flex-wrap gap-1 pt-0.5">
                    {result.technologies.length > 0 ? (
                      result.technologies.map((tech, idx) => (
                        <span
                          key={idx}
                          className="px-1.5 py-0.5 rounded text-[10px] font-medium bg-slate-800/90 text-slate-200 border border-slate-700/80 break-words"
                        >
                          {tech}
                        </span>
                      ))
                    ) : (
                      <span className="text-xs text-slate-500">No framework tokens exposed</span>
                    )}
                  </div>
                </div>

                <div className="mt-3 pt-2 border-t border-slate-800/80 flex items-center justify-between text-[11px] text-slate-400">
                  <span className="font-medium text-slate-300">
                    {result.technologies.some((t) => /cloudflare|vercel|cloudfront|fastly|akamai/i.test(t))
                      ? 'Edge Protected'
                      : 'Direct Origin'}
                  </span>
                  {result.technologies.some((t) => /cloudflare|vercel|cloudfront|fastly|akamai/i.test(t)) ? (
                    <span className="px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-400 border border-emerald-500/30 text-[10px] font-semibold shrink-0">
                      WAF / CDN
                    </span>
                  ) : (
                    <span className="px-1.5 py-0.5 rounded bg-slate-800 text-slate-400 border border-slate-700 text-[10px] font-medium shrink-0">
                      Standard
                    </span>
                  )}
                </div>
              </div>

              {/* Card 4: Perimeter & Ports */}
              <div className="bg-slate-900 border border-slate-800 p-4 rounded-xl flex flex-col justify-between">
                <div>
                  <div className="text-slate-400 text-xs font-semibold mb-1.5 flex items-center gap-1.5">
                    <Lock className="w-4 h-4 text-indigo-400" /> PERIMETER PORTS
                  </div>
                  <div className="text-sm font-semibold text-white">
                    {result.openPorts.length > 0 ? `Exposed: ${result.openPorts.join(', ')}` : 'Filtered / Stealth'}
                  </div>
                  <div className="text-xs text-slate-400 mt-1">
                    Direct TCP socket probe on standard ports
                  </div>
                </div>

                <div className="mt-3 pt-2 border-t border-slate-800/80 flex items-center justify-between text-[11px] text-slate-400">
                  <span>Perimeter Risk:</span>
                  {result.openPorts.some((p) => [21, 22, 25, 3306].includes(p)) ? (
                    <span className="px-1.5 py-0.5 rounded bg-rose-500/10 text-rose-400 border border-rose-500/20 font-medium">
                      Critical Exposure
                    </span>
                  ) : (
                    <span className="px-1.5 py-0.5 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 font-medium">
                      Clean Perimeter
                    </span>
                  )}
                </div>
              </div>
            </div>

            {/* Granular Breakdown Section */}
            <div className="bg-slate-900 border border-slate-800 rounded-2xl overflow-hidden">
              <div className="p-5 border-b border-slate-800 flex items-center justify-between flex-wrap gap-3">
                <div className="font-bold flex items-center gap-2">
                  <Filter className="w-4 h-4 text-indigo-400" />
                  Audited Controls: Presence, Threat Modeling & Remediation
                </div>
                <div className="flex items-center gap-1.5 bg-slate-950 p-1 rounded-lg border border-slate-800 text-xs">
                  {(['ALL', 'PASS', 'LOW', 'MEDIUM', 'HIGH'] as const).map((cat) => (
                    <button
                      key={cat}
                      onClick={() => setStatusFilter(cat)}
                      className={`px-3 py-1 rounded-md transition font-medium ${
                        statusFilter === cat
                          ? 'bg-indigo-600 text-white shadow'
                          : 'text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      {cat}
                    </button>
                  ))}
                </div>
              </div>

              <div className="divide-y divide-slate-800">
                {filteredChecks.map((item) => {
                  const currentTab = activeSnippetTab[item.id] || 'nginx';

                  return (
                    <div key={item.id} className="p-6 space-y-3">
                      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                        <div className="flex items-center gap-3">
                          {getStatusBadge(item.status)}
                          <h3 className="font-bold text-slate-200">{item.name}</h3>
                          <span className="text-xs px-2 py-0.5 rounded bg-slate-800 text-slate-400">
                            {item.category}
                          </span>
                        </div>
                        <span
                          className={`text-xs px-2.5 py-0.5 rounded-full font-medium flex items-center gap-1 ${
                            item.present
                              ? 'bg-emerald-500/10 text-emerald-400'
                              : 'bg-slate-800 text-slate-400'
                          }`}
                        >
                          {item.present ? <CheckCircle2 className="w-3.5 h-3.5" /> : <XCircle className="w-3.5 h-3.5" />}
                          {item.present ? 'CONTAINS / ACTIVE' : 'MISSING / INACTIVE'}
                        </span>
                      </div>

                      <p className="text-sm text-slate-400">{item.description}</p>

                      {item.value && (
                        <div className="bg-slate-950 p-2 rounded-lg border border-slate-800/80 font-mono text-xs text-slate-300 break-all">
                          <span className="text-slate-500 mr-2">Discovered:</span>
                          {item.value}
                        </div>
                      )}

                      {/* Standards Mapping */}
                      {(item.owasp || item.cwe) && (
                        <div className="flex items-center gap-2 text-xs">
                          {item.owasp && (
                            <span className="bg-indigo-950/80 text-indigo-300 border border-indigo-800/50 px-2 py-0.5 rounded">
                              {item.owasp}
                            </span>
                          )}
                          {item.cwe && (
                            <span className="bg-slate-800 text-slate-300 px-2 py-0.5 rounded font-mono">
                              {item.cwe}
                            </span>
                          )}
                        </div>
                      )}

                      {/* Threat Modeling & Code Snippets */}
                      {item.status !== 'PASS' && (
                        <div className="bg-slate-950 p-4 rounded-xl border border-slate-800/80 space-y-2 text-xs">
                          {item.potentialAttack && (
                            <div>
                              <strong className="text-rose-400 font-semibold">Potential Threat: </strong>
                              <span className="text-slate-300">{item.potentialAttack}</span>
                            </div>
                          )}
                          <div>
                            <strong className="text-emerald-400 font-semibold">Remediation: </strong>
                            <span className="text-slate-300">{item.recommendation}</span>
                          </div>

                          {item.remediation && (
                            <div className="mt-3 pt-3 border-t border-slate-800">
                              <div className="flex items-center justify-between mb-2">
                                <div className="flex items-center gap-1.5 text-slate-400 font-semibold">
                                  <FileCode2 className="w-3.5 h-3.5" />
                                  <span>Configuration Snippet:</span>
                                </div>
                                <div className="flex gap-1">
                                  {(['nginx', 'apache', 'nextjs'] as const).map((serverType) => {
                                    if (!item.remediation?.[serverType]) return null;
                                    return (
                                      <button
                                        key={serverType}
                                        onClick={() =>
                                          setActiveSnippetTab((prev) => ({ ...prev, [item.id]: serverType }))
                                        }
                                        className={`px-2 py-0.5 rounded text-[10px] font-mono uppercase ${
                                          currentTab === serverType
                                            ? 'bg-indigo-600 text-white'
                                            : 'bg-slate-800 text-slate-400 hover:text-white'
                                        }`}
                                      >
                                        {serverType}
                                      </button>
                                    );
                                  })}
                                </div>
                              </div>

                              {item.remediation[currentTab] && (
                                <div className="relative group">
                                  <pre className="bg-slate-900 border border-slate-800 p-2.5 rounded-lg font-mono text-[11px] text-indigo-300 overflow-x-auto">
                                    {item.remediation[currentTab]}
                                  </pre>
                                  <button
                                    onClick={() => copyCode(item.id, item.remediation![currentTab]!)}
                                    className="absolute right-2 top-2 p-1.5 rounded bg-slate-800 text-slate-300 hover:text-white border border-slate-700"
                                    title="Copy Code"
                                  >
                                    {copiedId === item.id ? (
                                      <Check className="w-3.5 h-3.5 text-emerald-400" />
                                    ) : (
                                      <Copy className="w-3.5 h-3.5" />
                                    )}
                                  </button>
                                </div>
                              )}
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
