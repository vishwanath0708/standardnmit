import React, { useState, useEffect, useMemo } from 'react';

interface WSEvent {
  type: string;
  data: Record<string, unknown>;
  timestamp: number;
}

interface Props {
  events: WSEvent[];
  apiUrl: string;
}

interface ThreatEntry {
  id: string;
  severity: string;
  category: string;
  description: string;
  risk_score: number;
  file_path: string;
  timestamp: number;
  mitre_technique: string;
}

export default function ThreatMap({ events, apiUrl }: Props) {
  const [threats, setThreats] = useState<ThreatEntry[]>([]);
  const [selectedThreat, setSelectedThreat] = useState<ThreatEntry | null>(null);
  const [filter, setFilter] = useState<string>('all');
  const [scanPath, setScanPath] = useState('');
  const [scanning, setScanning] = useState(false);
  const [scanResult, setScanResult] = useState<Record<string, unknown> | null>(null);
  // Directory scanner
  const [dirPath, setDirPath] = useState('');
  const [dirScanning, setDirScanning] = useState(false);
  const [dirResult, setDirResult] = useState<Record<string, unknown> | null>(null);
  // Canary files
  const [canaryStatus, setCanaryStatus] = useState<Record<string, unknown> | null>(null);
  // ML model info
  const [mlInfo, setMlInfo] = useState<Record<string, unknown> | null>(null);

  // Fetch real active threats from API
  useEffect(() => {
    fetch(`${apiUrl}/api/v1/threats/active/`)
      .then(r => r.json())
      .then(data => {
        if (data.threats && Array.isArray(data.threats)) {
          setThreats(data.threats.map((t: Record<string, unknown>, i: number) => ({
            id: (t.alert_id as string) || `t-${i}`,
            severity: (t.severity as string) || 'medium',
            category: (t.category as string) || 'unknown',
            description: (t.description as string) || '',
            risk_score: (t.risk_score as number) || 0,
            file_path: (t.file_path as string) || ((t.affected_files as string[]) || [])[0] || '',
            timestamp: (t.timestamp as number) || Date.now() / 1000,
            mitre_technique: (t.mitre_technique as string) || '',
          })));
        }
      })
      .catch(() => {});
    // Fetch canary status
    fetch(`${apiUrl}/api/v1/threats/canaries/`)
      .then(r => r.json()).then(setCanaryStatus).catch(() => {});
    // Fetch ML model info
    fetch(`${apiUrl}/api/v1/threats/ml/status/`)
      .then(r => r.json()).then(setMlInfo).catch(() => {});
  }, [apiUrl]);

  // Merge live WebSocket threat events
  useEffect(() => {
    const newThreats = events
      .filter(e => e.type === 'threat' || (e.data?.alerts && Array.isArray(e.data.alerts)))
      .flatMap(e => {
        const alerts = (e.data?.alerts as ThreatEntry[]) || [];
        return alerts.map(a => ({
          ...a,
          id: a.id || `evt-${Math.random().toString(36).slice(2, 10)}`,
          timestamp: e.timestamp,
        }));
      })
      .slice(0, 200);
    if (newThreats.length > 0) {
      setThreats(prev => [...newThreats, ...prev].slice(0, 500));
    }
  }, [events]);

  // Scan a file for real
  const handleScan = async () => {
    if (!scanPath.trim()) return;
    setScanning(true);
    setScanResult(null);
    try {
      const res = await fetch(`${apiUrl}/api/v1/threats/scan/file/`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ path: scanPath }),
      });
      const data = await res.json();

      // Handle non-OK responses (429 rate limit, 400, 404, etc.)
      if (!res.ok) {
        const errMsg = data.error || data.detail || `Server error (${res.status})`;
        setScanResult({ error: errMsg });
        setScanning(false);
        return;
      }

      setScanResult(data);

      // Add as threat if risky
      if (data.aggregate_risk > 0.3) {
        setThreats(prev => [{
          id: `scan-${Date.now()}`,
          severity: data.risk_level || 'medium',
          category: 'file_scan',
          description: `Scan result: ${data.risk_level || 'unknown'} risk (${(data.aggregate_risk * 100).toFixed(0)}%)`,
          risk_score: data.aggregate_risk,
          file_path: scanPath,
          timestamp: Date.now() / 1000,
          mitre_technique: '',
        }, ...prev]);
      }
    } catch (err) {
      setScanResult({ error: 'Scan failed — is the backend running?' });
    }
    setScanning(false);
  };

  // Snapshot protected dirs
  const handleSnapshot = async () => {
    try {
      await fetch(`${apiUrl}/api/v1/backup/snapshot/`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      });
    } catch {}
  };

  // Directory scan
  const handleDirScan = async () => {
    if (!dirPath.trim()) return;
    setDirScanning(true);
    setDirResult(null);
    try {
      const res = await fetch(`${apiUrl}/api/v1/threats/scan/directory/`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ path: dirPath }),
      });
      const data = await res.json();
      if (!res.ok) { setDirResult({ error: data.error || `Error ${res.status}` }); }
      else { setDirResult(data); }
    } catch { setDirResult({ error: 'Network error' }); }
    setDirScanning(false);
  };

  const stats = useMemo(() => ({
    critical: threats.filter(t => t.severity === 'critical').length,
    high: threats.filter(t => t.severity === 'high').length,
    medium: threats.filter(t => t.severity === 'medium').length,
    low: threats.filter(t => t.severity === 'low').length,
  }), [threats]);

  const filtered = filter === 'all' ? threats : threats.filter(t => t.severity === filter);

  const formatTime = (ts: number) => {
    const d = new Date(ts * 1000);
    return d.toLocaleTimeString('en-US', { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });
  };

  return (
    <div>
      {/* ── SCAN BAR ── */}
      <div className="card" style={{ marginBottom: 20 }}>
        <div className="card-header">
          <h2 className="card-title">File Scanner</h2>
        </div>
        <div style={{ display: 'flex', gap: 12, alignItems: 'center' }}>
          <input
            className="input-field"
            value={scanPath}
            onChange={e => setScanPath(e.target.value)}
            placeholder="Enter file path to scan (e.g. /etc/passwd)"
            style={{ flex: 1 }}
            onKeyDown={e => e.key === 'Enter' && handleScan()}
          />
          <button className="btn-primary" onClick={handleScan} disabled={scanning}>
            {scanning ? 'Scanning...' : 'Scan File'}
          </button>
          <button className="btn-secondary" onClick={handleSnapshot}>
            Snapshot Protected
          </button>
        </div>
        {/* Directory Scanner */}
        <div style={{ display: 'flex', gap: 12, alignItems: 'center', marginTop: 12 }}>
          <input
            className="input-field"
            value={dirPath}
            onChange={e => setDirPath(e.target.value)}
            placeholder="Enter directory path to scan (e.g. /home/user/docs)"
            style={{ flex: 1 }}
            onKeyDown={e => e.key === 'Enter' && handleDirScan()}
          />
          <button className="btn-primary" onClick={handleDirScan} disabled={dirScanning} style={{ background: '#7c3aed' }}>
            {dirScanning ? 'Scanning...' : 'Scan Directory'}
          </button>
        </div>
        {dirResult && (
          <div style={{ marginTop: 12, padding: 14, borderRadius: 8, background: dirResult.error ? 'rgba(239,68,68,0.08)' : 'rgba(139,92,246,0.08)', border: `1px solid ${dirResult.error ? 'rgba(239,68,68,0.2)' : 'rgba(139,92,246,0.2)'}` }}>
            {dirResult.error ? (
              <span style={{ color: '#ef4444' }}>{dirResult.error as string}</span>
            ) : (
              <div style={{ display: 'flex', gap: 24, alignItems: 'center' }}>
                <div><span style={{ fontSize: 11, color: 'var(--text-muted)', textTransform: 'uppercase' }}>Files Scanned</span><div style={{ fontSize: 20, fontWeight: 700 }}>{dirResult.files_scanned as number}</div></div>
                <div><span style={{ fontSize: 11, color: 'var(--text-muted)', textTransform: 'uppercase' }}>Threats Found</span><div style={{ fontSize: 20, fontWeight: 700, color: (dirResult.threats_found as number) > 0 ? '#ef4444' : '#10b981' }}>{dirResult.threats_found as number}</div></div>
                {(dirResult.matches as Array<Record<string, unknown>>)?.length > 0 && (
                  <div style={{ flex: 1 }}>
                    {(dirResult.matches as Array<Record<string, unknown>>).map((m, i) => (
                      <div key={i} style={{ fontSize: 12, color: '#f87171', fontFamily: "'JetBrains Mono', monospace" }}>
                        {m.file as string}: {(m.rules as string[])?.join(', ')}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        )}
        {scanResult && (
          <div style={{
            marginTop: 16, padding: 0, borderRadius: 8,
            background: (scanResult.aggregate_risk as number) > 0.5 ? 'rgba(239,68,68,0.08)' : 'rgba(16,185,129,0.08)',
            border: `1px solid ${(scanResult.aggregate_risk as number) > 0.5 ? 'rgba(239,68,68,0.3)' : 'rgba(16,185,129,0.2)'}`,
            overflow: 'hidden',
          }}>
            {scanResult.error ? (
              <span style={{ color: 'var(--danger)', padding: 16, display: 'block' }}>{scanResult.error as string}</span>
            ) : (() => {
              const details = scanResult.details as Record<string, Record<string, unknown>>;
              const yaraMatches = (details?.yara?.matches as Array<{rule: string; meta?: {severity?: string; mitre?: string}}>) || [];
              const mlData = details?.ml || {};
              const entropy = (mlData?.file_entropy as number) || 0;
              const ransomProb = (mlData?.ransomware_probability as number) || 0;
              const isRansomware = mlData?.is_ransomware as boolean;
              const risk = scanResult.aggregate_risk as number;
              const riskPct = (risk * 100).toFixed(1);
              
              return (
                <div>
                  {/* Risk header bar */}
                  <div style={{
                    display: 'flex', justifyContent: 'space-between', alignItems: 'center',
                    padding: '12px 16px',
                    background: risk > 0.85 ? 'rgba(239,68,68,0.15)' : risk > 0.5 ? 'rgba(245,158,11,0.12)' : 'rgba(16,185,129,0.1)',
                    borderBottom: `1px solid ${risk > 0.85 ? 'rgba(239,68,68,0.2)' : 'rgba(255,255,255,0.05)'}`,
                  }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
                      <span style={{ fontSize: 20 }}>{risk > 0.85 ? '🔴' : risk > 0.5 ? '🟡' : '🟢'}</span>
                      <div>
                        <span style={{ fontWeight: 700, fontSize: 15 }}>Risk: </span>
                        <span className={`badge badge-${scanResult.risk_level || 'low'}`} style={{ fontSize: 13, padding: '3px 10px' }}>
                          {((scanResult.risk_level as string) || 'unknown').toUpperCase()} ({riskPct}%)
                        </span>
                      </div>
                    </div>
                    <div style={{ fontSize: 12, color: 'var(--text-secondary)', fontFamily: 'var(--font-mono)' }}>
                      {(details?.yara?.file_hash as string || '').slice(0, 16)}
                    </div>
                  </div>

                  {/* Detection details grid */}
                  <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: 1, background: 'rgba(255,255,255,0.03)' }}>
                    {/* YARA column */}
                    <div style={{ padding: '12px 16px' }}>
                      <div style={{ fontSize: 10, textTransform: 'uppercase', letterSpacing: 1, color: 'var(--text-secondary)', marginBottom: 6 }}>
                        YARA Signature
                      </div>
                      {yaraMatches.length > 0 ? yaraMatches.map((m, i) => (
                        <div key={i} style={{ marginBottom: 4 }}>
                          <span style={{
                            display: 'inline-block', padding: '2px 8px', borderRadius: 4, fontSize: 12, fontWeight: 600,
                            background: m.meta?.severity === 'critical' ? 'rgba(239,68,68,0.2)' : 'rgba(245,158,11,0.2)',
                            color: m.meta?.severity === 'critical' ? '#f87171' : '#fbbf24',
                            border: `1px solid ${m.meta?.severity === 'critical' ? 'rgba(239,68,68,0.3)' : 'rgba(245,158,11,0.3)'}`,
                          }}>
                            {m.rule}
                          </span>
                          {m.meta?.mitre && (
                            <span style={{ fontSize: 10, marginLeft: 6, color: '#818cf8' }}>{m.meta.mitre}</span>
                          )}
                        </div>
                      )) : (
                        <span style={{ color: '#10b981', fontSize: 13 }}>✓ No signatures matched</span>
                      )}
                    </div>

                    {/* ML column */}
                    <div style={{ padding: '12px 16px', borderLeft: '1px solid rgba(255,255,255,0.05)', borderRight: '1px solid rgba(255,255,255,0.05)' }}>
                      <div style={{ fontSize: 10, textTransform: 'uppercase', letterSpacing: 1, color: 'var(--text-secondary)', marginBottom: 6 }}>
                        ML Classification
                      </div>
                      <div style={{ fontSize: 14, fontWeight: 600, color: isRansomware ? '#f87171' : '#10b981' }}>
                        {isRansomware ? '⚠ RANSOMWARE' : '✓ Benign'}
                      </div>
                      <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 4 }}>
                        Prob: {(ransomProb * 100).toFixed(4)}%
                      </div>
                      <div style={{ fontSize: 11, color: 'var(--text-secondary)', marginTop: 2, fontFamily: 'var(--font-mono)' }}>
                        v{mlData?.model_version as string || '?'}
                      </div>
                    </div>

                    {/* Entropy column */}
                    <div style={{ padding: '12px 16px' }}>
                      <div style={{ fontSize: 10, textTransform: 'uppercase', letterSpacing: 1, color: 'var(--text-secondary)', marginBottom: 6 }}>
                        Entropy Analysis
                      </div>
                      <div style={{ display: 'flex', alignItems: 'baseline', gap: 6 }}>
                        <span style={{
                          fontSize: 22, fontWeight: 700, fontFamily: 'var(--font-mono)',
                          color: entropy > 7.5 ? '#f87171' : entropy > 6 ? '#fbbf24' : '#10b981',
                        }}>
                          {entropy.toFixed(2)}
                        </span>
                        <span style={{ fontSize: 12, color: 'var(--text-secondary)' }}>/ 8.0</span>
                      </div>
                      {/* Entropy bar */}
                      <div style={{ height: 4, background: 'rgba(255,255,255,0.08)', borderRadius: 2, marginTop: 6 }}>
                        <div style={{
                          height: '100%', borderRadius: 2, width: `${(entropy / 8) * 100}%`,
                          background: entropy > 7.5 ? '#ef4444' : entropy > 6 ? '#f59e0b' : '#10b981',
                        }} />
                      </div>
                      <div style={{ fontSize: 11, marginTop: 4, color: entropy > 7.5 ? '#fca5a5' : 'var(--text-secondary)' }}>
                        {entropy > 7.5 ? '⚠ Encrypted/compressed' : entropy > 6 ? 'Moderate complexity' : 'Normal text'}
                      </div>
                    </div>
                  </div>
                </div>
              );
            })()}
          </div>
        )}
      </div>

      {/* ── STAT CARDS ── */}
      <div className="grid-4" style={{ marginBottom: 12 }}>
        {[
          { key: 'critical', label: 'Critical Threats', count: stats.critical, color: 'var(--danger)' },
          { key: 'high', label: 'High Risk', count: stats.high, color: 'var(--warning)' },
          { key: 'medium', label: 'Medium Risk', count: stats.medium, color: 'var(--info)' },
          { key: 'all', label: 'Total Events', count: threats.length, color: 'var(--accent-light)' },
        ].map(card => (
          <div key={card.key} className="stat-card" onClick={() => setFilter(filter === card.key ? '' : card.key)}
            style={{ cursor: 'pointer', borderColor: filter === card.key ? card.color : undefined, transition: 'all 0.2s' }}>
            <div className="stat-value" style={{ color: card.color }}>{card.count}</div>
            <div className="stat-label">{card.label}</div>
            {card.count > 0 && <div style={{ fontSize: 10, color: 'var(--text-muted)', marginTop: 4 }}>Click to {filter === card.key ? 'collapse' : 'expand'}</div>}
          </div>
        ))}
      </div>

      {/* ── EXPANDED FILE LIST (shown when a stat card is clicked) ── */}
      {filter && filter !== '' && (() => {
        const items = filter === 'all' ? threats : threats.filter(t => t.severity === filter);
        if (items.length === 0) return null;
        const sevColors: Record<string, string> = { critical: '#ef4444', high: '#f59e0b', medium: '#3b82f6', low: '#10b981' };
        return (
          <div className="card" style={{ marginBottom: 20 }}>
            <div className="card-header">
              <h2 className="card-title">{filter === 'all' ? 'All Detected Threats' : `${filter.charAt(0).toUpperCase() + filter.slice(1)} Threats`} — {items.length} files</h2>
              <button className="btn-secondary" onClick={() => setFilter('')} style={{ fontSize: 11, padding: '4px 12px' }}>Collapse</button>
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              {items.map(t => (
                <div key={t.id} onClick={() => setSelectedThreat(t)} style={{
                  display: 'flex', alignItems: 'center', gap: 12, padding: '10px 14px',
                  background: 'var(--bg-tertiary)', borderRadius: 8, cursor: 'pointer',
                  borderLeft: `3px solid ${sevColors[t.severity] || '#6b7280'}`,
                  transition: 'background 0.15s',
                }}>
                  <span className={`badge badge-${t.severity}`} style={{ minWidth: 60, textAlign: 'center' }}>{t.severity}</span>
                  <code style={{ fontSize: 12, color: 'var(--accent-light)', flex: 1, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{t.file_path || 'N/A'}</code>
                  <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>{t.category.replace(/_/g, ' ')}</span>
                  <span style={{ fontSize: 13, fontWeight: 700, color: t.risk_score > 0.85 ? '#ef4444' : t.risk_score > 0.5 ? '#f59e0b' : '#10b981', fontFamily: "'JetBrains Mono', monospace" }}>
                    {(t.risk_score * 100).toFixed(0)}%
                  </span>
                  {t.mitre_technique && <span style={{ fontSize: 10, color: '#818cf8', fontFamily: "'JetBrains Mono', monospace" }}>{t.mitre_technique}</span>}
                </div>
              ))}
            </div>
          </div>
        );
      })()}

      {/* ── ML MODEL & CANARY STATUS ── */}
      <div className="grid-2" style={{ marginBottom: 20 }}>
        {/* ML Model Info */}
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">ML Model Status</h2>
            <span className="badge badge-low">AI Engine</span>
          </div>
          {mlInfo ? (
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
              <div style={{ padding: '10px 14px', background: 'var(--bg-tertiary)', borderRadius: 8 }}>
                <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>Model Version</div>
                <div style={{ fontSize: 14, fontWeight: 600, fontFamily: "'JetBrains Mono', monospace", color: 'var(--accent-light)' }}>{mlInfo.model_version as string || 'v1.0'}</div>
              </div>
              <div style={{ padding: '10px 14px', background: 'var(--bg-tertiary)', borderRadius: 8 }}>
                <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>Algorithm</div>
                <div style={{ fontSize: 14, fontWeight: 600 }}>{mlInfo.algorithm as string || 'GradientBoosting'}</div>
              </div>
              <div style={{ padding: '10px 14px', background: 'var(--bg-tertiary)', borderRadius: 8 }}>
                <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>Accuracy</div>
                <div style={{ fontSize: 14, fontWeight: 600, color: '#10b981' }}>{((mlInfo.accuracy as number || 0) * 100).toFixed(1)}%</div>
              </div>
              <div style={{ padding: '10px 14px', background: 'var(--bg-tertiary)', borderRadius: 8 }}>
                <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>Features</div>
                <div style={{ fontSize: 14, fontWeight: 600 }}>{mlInfo.num_features as number || 0}</div>
              </div>
            </div>
          ) : (
            <div style={{ textAlign: 'center', padding: 30, color: 'var(--text-muted)' }}>Loading ML status...</div>
          )}
        </div>

        {/* Canary Files */}
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Canary Files</h2>
            <span className="badge badge-medium">Honeypot Trap</span>
          </div>
          {canaryStatus ? (
            <div>
              <div style={{ display: 'flex', gap: 12, marginBottom: 12 }}>
                <div style={{ padding: '10px 14px', background: 'var(--bg-tertiary)', borderRadius: 8, flex: 1 }}>
                  <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>Total Canaries</div>
                  <div style={{ fontSize: 20, fontWeight: 700, color: 'var(--accent-light)' }}>{canaryStatus.total_canaries as number || 0}</div>
                </div>
                <div style={{ padding: '10px 14px', background: 'var(--bg-tertiary)', borderRadius: 8, flex: 1 }}>
                  <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>Triggered</div>
                  <div style={{ fontSize: 20, fontWeight: 700, color: (canaryStatus.triggered as number || 0) > 0 ? '#ef4444' : '#10b981' }}>{canaryStatus.triggered as number || 0}</div>
                </div>
              </div>
              <div style={{ fontSize: 12, color: (canaryStatus.triggered as number || 0) > 0 ? '#f87171' : '#10b981', fontWeight: 600 }}>
                {(canaryStatus.triggered as number || 0) > 0 ? '⚠ Canary files tampered — possible attack!' : '✓ All canary files intact'}
              </div>
            </div>
          ) : (
            <div style={{ textAlign: 'center', padding: 30, color: 'var(--text-muted)' }}>Loading canary status...</div>
          )}
        </div>
      </div>

      {threats.length === 0 ? (
        /* ── EMPTY STATE ── */
        <div className="card" style={{ textAlign: 'center', padding: '60px 40px' }}>
          <svg width="64" height="64" viewBox="0 0 64 64" fill="none" style={{ margin: '0 auto 20px' }}>
            <path d="M32 4L8 16v16c0 15.46 10.24 29.9 24 32 13.76-2.1 24-16.54 24-32V16L32 4z" fill="rgba(16,185,129,0.1)" stroke="var(--success)" strokeWidth="2"/>
            <path d="M24 32l6 6 10-10" stroke="var(--success)" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round"/>
          </svg>
          <h3 style={{ marginBottom: 8, color: 'var(--success)' }}>No Active Threats</h3>
          <p style={{ color: 'var(--text-muted)', maxWidth: 400, margin: '0 auto' }}>
            System is clean. Use the scanner above to analyze individual files, or start the CDP watcher to monitor directories in real-time.
          </p>
        </div>
      ) : (
        <>
          <div className="grid-2">
            {/* ── DIRECTORY HEATMAP ── */}
            <div className="card">
              <div className="card-header">
                <h2 className="card-title">Directory Risk Heatmap</h2>
              </div>
              <DirectoryHeatmap threats={threats} />
            </div>

            {/* ── MITRE ATT&CK ── */}
            <div className="card">
              <div className="card-header">
                <h2 className="card-title">MITRE ATT&CK Mapping</h2>
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                {Array.from(new Set(threats.map(t => t.mitre_technique).filter(Boolean))).map(tech => {
                  const count = threats.filter(t => t.mitre_technique === tech).length;
                  return (
                    <div key={tech} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '10px 16px', background: 'var(--bg-tertiary)', borderRadius: 8 }}>
                      <span style={{ fontFamily: "'JetBrains Mono', monospace", color: 'var(--accent-light)', fontWeight: 600 }}>{tech}</span>
                      <span className={`badge ${count > 3 ? 'badge-critical' : count > 1 ? 'badge-high' : 'badge-medium'}`}>{count} events</span>
                    </div>
                  );
                })}
                {threats.every(t => !t.mitre_technique) && (
                  <div style={{ textAlign: 'center', padding: 30, color: 'var(--text-muted)' }}>No MITRE techniques mapped</div>
                )}
              </div>
            </div>
          </div>

          {/* ── LIVE THREAT FEED ── */}
          <div className="card" style={{ marginTop: 20 }}>
            <div className="card-header">
              <h2 className="card-title">Real-Time Threat Feed</h2>
              <span className="card-subtitle">{filtered.length} events</span>
            </div>
            <div className="event-feed">
              {filtered.map(t => (
                <div
                  key={t.id}
                  className={`event-item ${t.severity}`}
                  onClick={() => setSelectedThreat(t)}
                  style={{ cursor: 'pointer' }}
                >
                  <span className="event-time">{formatTime(t.timestamp)}</span>
                  <span className={`badge badge-${t.severity}`}>{t.severity}</span>
                  <span className="event-type">{t.category.replace(/_/g, ' ')}</span>
                  <span className="event-detail">{t.description}</span>
                  <span className="event-score" style={{ color: t.risk_score > 0.9 ? 'var(--danger)' : t.risk_score > 0.7 ? 'var(--warning)' : 'var(--text-secondary)' }}>
                    {(t.risk_score * 100).toFixed(0)}%
                  </span>
                </div>
              ))}
            </div>
          </div>
        </>
      )}

      {/* ── THREAT DETAIL MODAL ── */}
      {selectedThreat && (
        <div className="modal-overlay" onClick={() => setSelectedThreat(null)}>
          <div className="modal-content" onClick={e => e.stopPropagation()} style={{ maxWidth: 640 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 20 }}>
              <span style={{ fontSize: 28 }}>{selectedThreat.risk_score > 0.85 ? '🔴' : selectedThreat.risk_score > 0.5 ? '🟡' : '🟢'}</span>
              <div>
                <h2 style={{ margin: 0 }}>Threat Analysis</h2>
                <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>Detected at {new Date(selectedThreat.timestamp * 1000).toLocaleString()}</div>
              </div>
            </div>

            {/* Risk banner */}
            <div style={{ padding: '12px 16px', borderRadius: 8, marginBottom: 16, background: selectedThreat.risk_score > 0.85 ? 'rgba(239,68,68,0.1)' : 'rgba(245,158,11,0.08)', border: `1px solid ${selectedThreat.risk_score > 0.85 ? 'rgba(239,68,68,0.2)' : 'rgba(245,158,11,0.15)'}` }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span style={{ fontWeight: 700, fontSize: 18, color: selectedThreat.risk_score > 0.85 ? '#ef4444' : '#f59e0b' }}>
                  {(selectedThreat.risk_score * 100).toFixed(1)}% Risk
                </span>
                <span className={`badge badge-${selectedThreat.severity}`} style={{ fontSize: 13, padding: '4px 14px' }}>
                  {selectedThreat.severity.toUpperCase()}
                </span>
              </div>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10, marginBottom: 16 }}>
              <div style={{ padding: '10px 14px', background: 'var(--bg-tertiary)', borderRadius: 8 }}>
                <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>Attack Category</div>
                <div style={{ fontSize: 14, fontWeight: 600 }}>{selectedThreat.category.replace(/_/g, ' ')}</div>
              </div>
              <div style={{ padding: '10px 14px', background: 'var(--bg-tertiary)', borderRadius: 8 }}>
                <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>MITRE ATT&CK</div>
                <div style={{ fontSize: 14, fontWeight: 600, color: 'var(--accent-light)', fontFamily: "'JetBrains Mono', monospace" }}>{selectedThreat.mitre_technique || 'N/A'}</div>
              </div>
            </div>

            <div style={{ padding: '10px 14px', background: 'var(--bg-tertiary)', borderRadius: 8, marginBottom: 12 }}>
              <div style={{ fontSize: 11, color: 'var(--text-muted)', marginBottom: 4 }}>Affected File</div>
              <code style={{ fontSize: 13, color: 'var(--accent-light)', wordBreak: 'break-all' }}>{selectedThreat.file_path || 'N/A'}</code>
            </div>

            <div style={{ padding: '10px 14px', background: 'var(--bg-tertiary)', borderRadius: 8, marginBottom: 12 }}>
              <div style={{ fontSize: 11, color: 'var(--text-muted)', marginBottom: 4 }}>Threat Description</div>
              <div style={{ fontSize: 13, lineHeight: 1.6 }}>{selectedThreat.description}</div>
            </div>

            {selectedThreat.risk_score > 0.5 && (
              <div style={{ padding: '10px 14px', background: 'rgba(239,68,68,0.06)', borderRadius: 8, marginBottom: 12, border: '1px solid rgba(239,68,68,0.15)' }}>
                <div style={{ fontSize: 11, color: '#f87171', marginBottom: 4, fontWeight: 600 }}>⚠ Ransomware Indicators</div>
                <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                  {selectedThreat.description.includes('YARA') ? '• YARA signature match — known ransomware pattern detected' : ''}
                  {selectedThreat.risk_score > 0.85 ? '\n• High entropy content — file may be encrypted' : ''}
                  {selectedThreat.mitre_technique === 'T1486' ? '\n• MITRE T1486 — Data Encrypted for Impact' : ''}
                  {selectedThreat.description.includes('Entropy') ? '\n• Entropy analysis indicates encryption/compression' : ''}
                </div>
              </div>
            )}

            <div style={{ display: 'flex', gap: 12, marginTop: 20 }}>
              <button className="btn-danger" onClick={() => { handleSnapshot(); setSelectedThreat(null); }}>Emergency Snapshot</button>
              <button className="btn-primary" onClick={() => { setScanPath(selectedThreat.file_path); setSelectedThreat(null); }}>Re-scan File</button>
              <button className="btn-secondary" onClick={() => setSelectedThreat(null)}>Close</button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

/* ── DIRECTORY HEATMAP COMPONENT ── */
function DirectoryHeatmap({ threats }: { threats: ThreatEntry[] }) {
  const dirCounts = useMemo(() => {
    const counts: Record<string, { total: number; maxSeverity: string }> = {};
    threats.forEach(t => {
      if (!t.file_path) return;
      const parts = t.file_path.split('/').filter(Boolean);
      const dir = '/' + (parts.slice(0, 2).join('/') || 'root');
      if (!counts[dir]) counts[dir] = { total: 0, maxSeverity: 'low' };
      counts[dir].total++;
      const severityOrder = ['low', 'medium', 'high', 'critical'];
      if (severityOrder.indexOf(t.severity) > severityOrder.indexOf(counts[dir].maxSeverity)) {
        counts[dir].maxSeverity = t.severity;
      }
    });
    return Object.entries(counts).sort((a, b) => b[1].total - a[1].total);
  }, [threats]);

  const maxCount = Math.max(...dirCounts.map(d => d[1].total), 1);
  const colorMap: Record<string, string> = {
    critical: '#ef4444', high: '#f59e0b', medium: '#3b82f6', low: '#10b981',
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
      {dirCounts.map(([dir, info]) => (
        <div key={dir} style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
          <span style={{ width: 160, fontFamily: "'JetBrains Mono', monospace", fontSize: 12, color: 'var(--text-secondary)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{dir}</span>
          <div style={{ flex: 1, height: 24, background: 'var(--bg-primary)', borderRadius: 4, overflow: 'hidden' }}>
            <div style={{
              width: `${(info.total / maxCount) * 100}%`,
              height: '100%',
              background: `linear-gradient(90deg, ${colorMap[info.maxSeverity]}88, ${colorMap[info.maxSeverity]})`,
              borderRadius: 4,
              transition: 'width 0.5s ease',
              display: 'flex',
              alignItems: 'center',
              paddingLeft: 8,
            }}>
              <span style={{ fontSize: 11, fontWeight: 700, color: 'white' }}>{info.total}</span>
            </div>
          </div>
        </div>
      ))}
      {dirCounts.length === 0 && (
        <div style={{ textAlign: 'center', padding: 40, color: 'var(--text-muted)' }}>No directory activity detected</div>
      )}
    </div>
  );
}
