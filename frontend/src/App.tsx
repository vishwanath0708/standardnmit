import React, { useState, useEffect } from 'react';
import ThreatMap from './components/ThreatMap';
import DAGExplorer from './components/DAGExplorer';
import RecoveryWizard from './components/RecoveryWizard';
import PeerMesh from './components/PeerMesh';
import './App.css';

type TabId = 'threats' | 'dag' | 'recovery' | 'peers' | 'chain' | 'settings';

interface WSEvent {
  type: string;
  data: Record<string, unknown>;
  timestamp: number;
}

interface SystemStats {
  cpu_percent?: number;
  memory_percent?: number;
  memory_used_gb?: number;
  memory_total_gb?: number;
  disk_percent?: number;
  uptime_hours?: number;
  dag_total_nodes?: number;
  dag_tracked_files?: number;
  protected_files_count?: number;
  protected_directories?: string[];
}

const API_URL = import.meta.env.VITE_API_URL || 'http://localhost:8000';
const WS_URL = import.meta.env.VITE_WS_URL || 'ws://localhost:8000';

/* ── SVG ICONS ── */
const Icons = {
  shield: (
    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M12 2L3 7v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V7l-9-5z"/>
    </svg>
  ),
  gitBranch: (
    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <line x1="6" y1="3" x2="6" y2="15"/><circle cx="18" cy="6" r="3"/><circle cx="6" cy="18" r="3"/><path d="M18 9a9 9 0 0 1-9 9"/>
    </svg>
  ),
  rotateCcw: (
    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <polyline points="1 4 1 10 7 10"/><path d="M3.51 15a9 9 0 1 0 2.13-9.36L1 10"/>
    </svg>
  ),
  globe: (
    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/>
    </svg>
  ),
  settings: (
    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83-2.83l.06-.06A1.65 1.65 0 0 0 4.68 15a1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 2.83-2.83l.06.06A1.65 1.65 0 0 0 9 4.68a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 2.83l-.06.06A1.65 1.65 0 0 0 19.4 9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>
    </svg>
  ),
};

// Read initial tab from URL hash or localStorage
const getInitialTab = (): TabId => {
  const hash = window.location.hash.replace('#', '') as TabId;
  const validTabs: TabId[] = ['threats', 'dag', 'recovery', 'peers', 'chain', 'settings'];
  if (validTabs.includes(hash)) return hash;
  const saved = localStorage.getItem('vaultshield_tab') as TabId;
  if (saved && validTabs.includes(saved)) return saved;
  return 'threats';
};

export default function App() {
  const [activeTab, setActiveTab] = useState<TabId>(getInitialTab);

  // Persist active tab to localStorage + URL hash
  useEffect(() => {
    localStorage.setItem('vaultshield_tab', activeTab);
    window.location.hash = activeTab;
  }, [activeTab]);

  // Listen for browser back/forward navigation
  useEffect(() => {
    const onHashChange = () => {
      const hash = window.location.hash.replace('#', '') as TabId;
      const validTabs: TabId[] = ['threats', 'dag', 'recovery', 'peers', 'chain', 'settings'];
      if (validTabs.includes(hash)) setActiveTab(hash);
    };
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);
  const [wsConnected, setWsConnected] = useState(false);
  const [events, setEvents] = useState<WSEvent[]>([]);
  const [threatCount, setThreatCount] = useState(0);
  const [systemHealth, setSystemHealth] = useState<'healthy' | 'warning' | 'critical'>('healthy');
  const [systemStats, setSystemStats] = useState<SystemStats>({});
  const [apiHealthy, setApiHealthy] = useState(false);
  const [pipelineStats, setPipelineStats] = useState<Record<string, unknown>>({});

  // Fetch system stats
  useEffect(() => {
    const fetchStats = () => {
      fetch(`${API_URL}/api/v1/system/stats/`)
        .then(r => r.json())
        .then(setSystemStats)
        .catch(() => {});
    };
    fetchStats();
    const interval = setInterval(fetchStats, 10000);
    // Health check
    fetch(`${API_URL}/api/v1/health/`).then(r => r.ok && setApiHealthy(true)).catch(() => {});
    // Pipeline stats
    const fetchPipeline = () => {
      fetch(`${API_URL}/api/v1/pipeline/stats/`).then(r => r.json()).then(setPipelineStats).catch(() => {});
    };
    fetchPipeline();
    const pipeInterval = setInterval(fetchPipeline, 15000);
    return () => { clearInterval(interval); clearInterval(pipeInterval); };
  }, []);

  // WebSocket connection
  useEffect(() => {
    let ws: WebSocket | null = null;
    let reconnectTimer: ReturnType<typeof setTimeout>;

    const connect = () => {
      ws = new WebSocket(`${WS_URL}/ws/events/`);

      ws.onopen = () => {
        setWsConnected(true);
        ws?.send(JSON.stringify({ type: 'subscribe', topics: ['threats', 'recovery', 'system', 'pipeline'] }));
      };

      ws.onmessage = (evt) => {
        try {
          const data: WSEvent = JSON.parse(evt.data);
          setEvents(prev => [data, ...prev].slice(0, 500));

          if (data.type === 'threat') {
            setThreatCount(c => c + 1);
            const risk = (data.data as Record<string, number>)?.risk_score ?? 0;
            if (risk > 0.95) setSystemHealth('critical');
            else if (risk > 0.85) setSystemHealth('warning');
          }
        } catch { /* ignore */ }
      };

      ws.onclose = () => {
        setWsConnected(false);
        reconnectTimer = setTimeout(connect, 3000);
      };

      ws.onerror = () => ws?.close();
    };

    connect();
    return () => {
      clearTimeout(reconnectTimer);
      ws?.close();
    };
  }, []);

  const tabs: { id: TabId; label: string; icon: React.ReactNode }[] = [
    { id: 'threats', label: 'Threat Detection', icon: Icons.shield },
    { id: 'dag', label: 'Version Control', icon: Icons.gitBranch },
    { id: 'recovery', label: 'Recovery', icon: Icons.rotateCcw },
    { id: 'peers', label: 'P2P Network', icon: Icons.globe },
    { id: 'chain', label: 'Chain Integrity', icon: Icons.gitBranch },
    { id: 'settings', label: 'Settings', icon: Icons.settings },
  ];

  return (
    <div className="app">
      {/* ── HEADER ── */}
      <header className="app-header">
        <div className="header-brand">
          <div className="logo-icon">
            <svg width="28" height="28" viewBox="0 0 32 32" fill="none">
              <path d="M16 2L4 8v8c0 7.73 5.12 14.95 12 16 6.88-1.05 12-8.27 12-16V8L16 2z" fill="rgba(255,255,255,0.15)" stroke="rgba(255,255,255,0.5)" strokeWidth="1.5"/>
              <path d="M13 16l2 2 4-4" stroke="white" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round"/>
            </svg>
          </div>
          <div>
            <h1 className="header-title">VaultShield</h1>
            <p className="header-subtitle">Ransomware Defense Platform</p>
          </div>
        </div>

        <div className="header-status">
          <div className={`status-indicator ${systemHealth}`}>
            <span className="status-dot"></span>
            <span className="status-text">
              {systemHealth === 'healthy' ? 'All Systems Normal' :
               systemHealth === 'warning' ? 'Elevated Threat Level' :
               'ACTIVE THREAT DETECTED'}
            </span>
          </div>
          <div className={`ws-badge ${wsConnected ? 'connected' : 'disconnected'}`}>
            <span className="ws-dot"></span>
            {wsConnected ? 'Live' : 'Offline'}
          </div>
          <div className="threat-counter">
            <span className="threat-count">{threatCount}</span>
            <span className="threat-label">Events</span>
          </div>
        </div>
      </header>

      {/* ── NAVIGATION ── */}
      <nav className="app-nav">
        {tabs.map(tab => (
          <button
            key={tab.id}
            className={`nav-tab ${activeTab === tab.id ? 'active' : ''}`}
            onClick={() => setActiveTab(tab.id)}
          >
            <span className="nav-icon">{tab.icon}</span>
            <span className="nav-label">{tab.label}</span>
          </button>
        ))}
      </nav>

      {/* ── MAIN CONTENT ── */}
      <main className="app-main">
        {activeTab === 'threats' && <ThreatMap events={events} apiUrl={API_URL} />}
        {activeTab === 'dag' && <DAGExplorer apiUrl={API_URL} />}
        {activeTab === 'recovery' && <RecoveryWizard apiUrl={API_URL} events={events} />}
        {activeTab === 'peers' && <PeerMesh apiUrl={API_URL} />}
        {activeTab === 'chain' && <ChainIntegrity apiUrl={API_URL} />}
        {activeTab === 'settings' && <SettingsPanel apiUrl={API_URL} />}
      </main>

      {/* ── SYSTEM STATUS BAR ── */}
      <footer className="status-bar">
        <div className="status-bar-item">
          <span className="status-bar-label">CPU</span>
          <span className="status-bar-value">{systemStats.cpu_percent?.toFixed(0) ?? '—'}%</span>
        </div>
        <div className="status-bar-item">
          <span className="status-bar-label">Memory</span>
          <span className="status-bar-value">{systemStats.memory_used_gb?.toFixed(1) ?? '—'} / {systemStats.memory_total_gb?.toFixed(0) ?? '—'} GB</span>
        </div>
        <div className="status-bar-item">
          <span className="status-bar-label">Disk</span>
          <span className="status-bar-value">{systemStats.disk_percent?.toFixed(0) ?? '—'}%</span>
        </div>
        <div className="status-bar-sep" />
        <div className="status-bar-item">
          <span className="status-bar-label">DAG Nodes</span>
          <span className="status-bar-value">{systemStats.dag_total_nodes ?? 0}</span>
        </div>
        <div className="status-bar-item">
          <span className="status-bar-label">Protected Files</span>
          <span className="status-bar-value">{systemStats.protected_files_count ?? 0}</span>
        </div>
        <div className="status-bar-item">
          <span className="status-bar-label">Tracked Files</span>
          <span className="status-bar-value">{systemStats.dag_tracked_files ?? 0}</span>
        </div>
        <div className="status-bar-sep" />
        <div className="status-bar-item">
          <span className="status-bar-label">Pipeline</span>
          <span className="status-bar-value">{(pipelineStats as Record<string, number>)?.total_events ?? 0} events</span>
        </div>
        <div className="status-bar-item">
          <span className="status-bar-dot" style={{ width: 6, height: 6, borderRadius: '50%', background: apiHealthy ? '#22c55e' : '#ef4444', display: 'inline-block' }} />
          <span className="status-bar-label">{apiHealthy ? 'API Healthy' : 'API Down'}</span>
        </div>
      </footer>
    </div>
  );
}

/* ── CHAIN INTEGRITY ── */
function ChainIntegrity({ apiUrl }: { apiUrl: string }) {
  const [chainStats, setChainStats] = useState<Record<string, unknown>>({});
  const [nodeId, setNodeId] = useState('');
  const [attestation, setAttestation] = useState<Record<string, unknown> | null>(null);
  const [proof, setProof] = useState<Record<string, unknown> | null>(null);
  const [dagFiles, setDagFiles] = useState<string[]>([]);
  const [pipelineStats, setPipelineStats] = useState<Record<string, unknown>>({});
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    fetch(`${apiUrl}/api/v1/chain/stats/`).then(r => r.json()).then(setChainStats).catch(() => {});
    fetch(`${apiUrl}/api/v1/dag/files/`).then(r => r.json()).then(d => setDagFiles(d.files || [])).catch(() => {});
    fetch(`${apiUrl}/api/v1/pipeline/stats/`).then(r => r.json()).then(setPipelineStats).catch(() => {});
  }, [apiUrl]);

  const fetchAttestation = async () => {
    if (!nodeId.trim()) return;
    setLoading(true); setAttestation(null); setProof(null);
    try {
      const res = await fetch(`${apiUrl}/api/v1/chain/attest/${nodeId}/`);
      const data = await res.json();
      setAttestation(res.ok ? data : { error: data.error || 'Not found' });
    } catch { setAttestation({ error: 'Network error' }); }
    setLoading(false);
  };

  const fetchProof = async () => {
    if (!nodeId.trim()) return;
    setLoading(true); setProof(null);
    try {
      const res = await fetch(`${apiUrl}/api/v1/chain/proof/${nodeId}/`);
      const data = await res.json();
      setProof(res.ok ? data : { error: data.error || 'Not found' });
    } catch { setProof({ error: 'Network error' }); }
    setLoading(false);
  };

  const [expandPanel, setExpandPanel] = useState('');

  return (
    <div>
      {/* Chain Stats */}
      <div className="grid-4" style={{ marginBottom: 12 }}>
        {[
          { key: 'attestations', label: 'Attestations', count: (chainStats as Record<string, number>).total_attestations ?? 0, color: 'var(--accent-light)' },
          { key: 'verified', label: 'Verified', count: (chainStats as Record<string, number>).verified_count ?? 0, color: '#10b981' },
          { key: 'files', label: 'Tracked Files', count: dagFiles.length, color: '#8b5cf6' },
          { key: 'pipeline', label: 'Pipeline Events', count: (pipelineStats as Record<string, number>).total_events ?? 0, color: '#f59e0b' },
        ].map(card => (
          <div key={card.key} className="stat-card" onClick={() => setExpandPanel(expandPanel === card.key ? '' : card.key)}
            style={{ cursor: 'pointer', borderColor: expandPanel === card.key ? card.color : undefined, transition: 'all 0.2s' }}>
            <div className="stat-value" style={{ color: card.color }}>{card.count}</div>
            <div className="stat-label">{card.label}</div>
            {card.count > 0 && <div style={{ fontSize: 10, color: 'var(--text-muted)', marginTop: 4 }}>Click to {expandPanel === card.key ? 'collapse' : 'view'}</div>}
          </div>
        ))}
      </div>

      {/* Expanded file list for "Tracked Files" */}
      {expandPanel === 'files' && dagFiles.length > 0 && (
        <div className="card" style={{ marginBottom: 20 }}>
          <div className="card-header">
            <h2 className="card-title">Tracked Files — {dagFiles.length}</h2>
            <button className="btn-secondary" onClick={() => setExpandPanel('')} style={{ fontSize: 11, padding: '4px 12px' }}>Collapse</button>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
            {dagFiles.map((f, i) => (
              <div key={i} onClick={() => setNodeId(f)} style={{ padding: '8px 14px', background: 'var(--bg-tertiary)', borderRadius: 6, cursor: 'pointer', fontSize: 13 }}>
                <code style={{ color: 'var(--accent-light)' }}>{f}</code>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Expanded pipeline events */}
      {expandPanel === 'pipeline' && (
        <div className="card" style={{ marginBottom: 20 }}>
          <div className="card-header">
            <h2 className="card-title">Pipeline Event Details</h2>
            <button className="btn-secondary" onClick={() => setExpandPanel('')} style={{ fontSize: 11, padding: '4px 12px' }}>Collapse</button>
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
            {Object.entries(pipelineStats).filter(([k]) => k !== 'event_log').map(([key, val]) => (
              <div key={key} style={{ padding: '10px 14px', background: 'var(--bg-tertiary)', borderRadius: 8 }}>
                <div style={{ fontSize: 11, color: 'var(--text-muted)', textTransform: 'capitalize' }}>{key.replace(/_/g, ' ')}</div>
                <div style={{ fontSize: 15, fontWeight: 600 }}>{typeof val === 'number' ? val : String(val ?? '')}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="grid-2">
        {/* Attestation & Proof Lookup */}
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Integrity Verification</h2>
          </div>
          <div style={{ display: 'flex', gap: 8, marginBottom: 16 }}>
            <input className="input-field" value={nodeId} onChange={e => setNodeId(e.target.value)}
              placeholder="Enter DAG node ID" style={{ flex: 1 }}
              onKeyDown={e => e.key === 'Enter' && fetchAttestation()} />
            <button className="btn-primary" onClick={fetchAttestation} disabled={loading}>Attest</button>
            <button className="btn-secondary" onClick={fetchProof} disabled={loading}>Proof</button>
          </div>

          {attestation && (
            <div style={{ padding: 14, borderRadius: 8, marginBottom: 12, background: attestation.error ? 'rgba(239,68,68,0.08)' : 'rgba(16,185,129,0.08)', border: `1px solid ${attestation.error ? 'rgba(239,68,68,0.2)' : 'rgba(16,185,129,0.2)'}` }}>
              {attestation.error ? (
                <span style={{ color: '#ef4444' }}>{attestation.error as string}</span>
              ) : (
                <div style={{ fontSize: 13 }}>
                  <div style={{ marginBottom: 6 }}><strong>Status:</strong> <span className="badge badge-low">✓ Verified</span></div>
                  <div style={{ marginBottom: 4 }}><strong>File:</strong> <code style={{ color: 'var(--accent-light)' }}>{attestation.file_path as string}</code></div>
                  <div style={{ marginBottom: 4 }}><strong>Hash:</strong> <code style={{ color: 'var(--text-secondary)', fontSize: 11 }}>{(attestation.content_hash as string || '').slice(0, 32)}...</code></div>
                  <div><strong>Signature:</strong> <code style={{ color: '#10b981', fontSize: 11 }}>{(attestation.signature as string || '').slice(0, 32)}...</code></div>
                </div>
              )}
            </div>
          )}

          {proof && (
            <div style={{ padding: 14, borderRadius: 8, background: proof.error ? 'rgba(239,68,68,0.08)' : 'rgba(139,92,246,0.08)', border: `1px solid ${proof.error ? 'rgba(239,68,68,0.2)' : 'rgba(139,92,246,0.2)'}` }}>
              {proof.error ? (
                <span style={{ color: '#ef4444' }}>{proof.error as string}</span>
              ) : (
                <div style={{ fontSize: 13 }}>
                  <div style={{ marginBottom: 6 }}><strong>Proof Chain:</strong> <span className="badge badge-medium">{(proof.chain_length as number) || 0} nodes</span></div>
                  <div style={{ marginBottom: 4 }}><strong>Valid:</strong> <span style={{ color: proof.valid ? '#10b981' : '#ef4444', fontWeight: 700 }}>{proof.valid ? '✓ VALID' : '✕ INVALID'}</span></div>
                  {typeof proof.merkle_root === 'string' && <div><strong>Merkle Root:</strong> <code style={{ fontSize: 11, color: 'var(--text-secondary)' }}>{proof.merkle_root.slice(0, 32)}...</code></div>}
                </div>
              )}
            </div>
          )}
        </div>

        {/* Pipeline Activity */}
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Pipeline Activity</h2>
            <span className="badge badge-low">Event Engine</span>
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
            {Object.entries(pipelineStats).filter(([k]) => k !== 'event_log').slice(0, 8).map(([key, val]) => (
              <div key={key} style={{ padding: '10px 14px', background: 'var(--bg-tertiary)', borderRadius: 8 }}>
                <div style={{ fontSize: 11, color: 'var(--text-muted)', textTransform: 'capitalize' }}>{key.replace(/_/g, ' ')}</div>
                <div style={{ fontSize: 15, fontWeight: 600 }}>{typeof val === 'number' ? val : String(val ?? '')}</div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}

/* ── SETTINGS PANEL ── */
interface WatcherState {
  running: boolean;
  snapshots_created: number;
  chunks_stored: number;
  tracked_files: number;
  watched_directories: number;
  status?: string;
}

interface SysStatsState {
  cpu_percent: number;
  cpu_count: number;
  memory_total_gb: number;
  memory_used_gb: number;
  memory_percent: number;
  disk_total_gb: number;
  disk_used_gb: number;
  disk_percent: number;
  uptime_hours: number;
  platform: string;
  python_version: string;
  dag_total_nodes: number;
  protected_files_count: number;
  protected_directories: string[];
  chunk_store: { stored: number; deduplicated: number; bytes_saved: number; total_compressed_bytes: number };
}

function SettingsPanel({ apiUrl }: { apiUrl: string }) {
  const [protectedDirs, setProtectedDirs] = useState<string[]>(() => {
    try { const s = localStorage.getItem('vaultshield_dirs'); return s ? JSON.parse(s) : []; } catch { return []; }
  });
  const [newDir, setNewDir] = useState('');
  const [yaraRule, setYaraRule] = useState('');
  const [ruleName, setRuleName] = useState('');
  const [watcher, setWatcher] = useState<WatcherState>({ running: false, snapshots_created: 0, chunks_stored: 0, tracked_files: 0, watched_directories: 0 });
  const [yaraRules, setYaraRules] = useState<string[]>([]);
  const [yaraMsg, setYaraMsg] = useState('');
  const [sys, setSys] = useState<SysStatsState | null>(null);

  // Persist protectedDirs to localStorage whenever they change
  useEffect(() => {
    localStorage.setItem('vaultshield_dirs', JSON.stringify(protectedDirs));
  }, [protectedDirs]);

  // Load all data
  useEffect(() => {
    fetch(`${apiUrl}/api/v1/system/stats/`)
      .then(r => r.json())
      .then((data: SysStatsState) => {
        setSys(data);
        // Merge API dirs with locally saved dirs (no duplicates)
        if (data.protected_directories) {
          setProtectedDirs(prev => {
            const merged = new Set([...prev, ...data.protected_directories!]);
            return Array.from(merged);
          });
        }
      })
      .catch(() => {});

    fetch(`${apiUrl}/api/v1/watcher/status/`)
      .then(r => r.json())
      .then((data: WatcherState) => setWatcher(data))
      .catch(() => {});

    fetch(`${apiUrl}/api/v1/threats/yara/rules/`)
      .then(r => r.json())
      .then(data => { if (data.rule_names) setYaraRules(data.rule_names); })
      .catch(() => {});

  }, [apiUrl]);

  // Add directory
  const addDir = () => {
    const d = newDir.trim();
    if (d && !protectedDirs.includes(d)) {
      setProtectedDirs(prev => [...prev, d]);
      setNewDir('');
    }
  };

  // Clear all directories
  const clearDirs = () => setProtectedDirs([]);

  // Start watcher
  const startWatcher = async () => {
    try {
      const res = await fetch(`${apiUrl}/api/v1/watcher/start/`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ directories: protectedDirs }),
      });
      const data = await res.json();
      setWatcher(prev => ({ ...prev, ...data, running: true }));
    } catch {}
  };

  // Compile YARA rule
  const submitYara = async () => {
    if (!yaraRule.trim() || !ruleName.trim()) {
      setYaraMsg('⚠ Please provide both a rule name and rule body.');
      return;
    }
    setYaraMsg('Compiling...');
    try {
      const res = await fetch(`${apiUrl}/api/v1/threats/yara/rules/`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: ruleName, rule: yaraRule }),
      });
      const data = await res.json();
      if (res.ok) {
        setYaraMsg(`✓ Rule "${ruleName}" compiled successfully.`);
        setYaraRule('');
        setRuleName('');
        // Refresh rule list
        const r2 = await fetch(`${apiUrl}/api/v1/threats/yara/rules/`);
        const d2 = await r2.json();
        if (d2.rule_names) setYaraRules(d2.rule_names);
      } else {
        setYaraMsg(`✕ ${data.error || 'Compilation failed'}`);
      }
    } catch {
      setYaraMsg('✕ Network error — could not reach API.');
    }
  };

  const cpuPct = sys?.cpu_percent || 0;
  const memPct = sys?.memory_percent || 0;
  const diskPct = sys?.disk_percent || 0;
  const dagNodes = sys?.dag_total_nodes || 0;
  const protFiles = sys?.protected_files_count || 0;
  const uptime = sys?.uptime_hours || 0;

  const score = [watcher.running ? 25 : 0, dagNodes > 0 ? 25 : 0, yaraRules.length > 0 ? 25 : 0, protFiles > 0 ? 25 : 0]
    .reduce((a, b) => a + b, 0);
  const scoreColor = score >= 75 ? '#10b981' : score >= 50 ? '#f59e0b' : '#ef4444';

  return (
    <div className="settings-panel">
      {/* ═══════ LEFT COLUMN ═══════ */}
      <div className="settings-left">

        {/* CDP Watcher */}
        <div className="settings-section">
          <h2>CDP File Watcher</h2>
          <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 16 }}>
            <span className={`badge ${watcher.running ? 'badge-low' : 'badge-medium'}`}>
              {watcher.running ? 'Running' : 'Stopped'}
            </span>
            {!watcher.running && (
              <button className="btn-primary" onClick={startWatcher} style={{ fontSize: 13 }}>Start Watcher</button>
            )}
          </div>
          {watcher.running && (
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: 10 }}>
              <MiniStat label="Snapshots" value={watcher.snapshots_created} />
              <MiniStat label="Chunks" value={watcher.chunks_stored} />
              <MiniStat label="Tracked" value={watcher.tracked_files} />
            </div>
          )}
        </div>

        {/* Protected Directories */}
        <div className="settings-section">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 16 }}>
            <h2 style={{ margin: 0 }}>Protected Directories</h2>
            {protectedDirs.length > 0 && (
              <button onClick={clearDirs} style={{
                background: 'none', border: '1px solid rgba(239,68,68,0.3)', color: '#ef4444',
                padding: '4px 12px', borderRadius: 6, fontSize: 12, cursor: 'pointer',
              }}>Clear All</button>
            )}
          </div>
          {protectedDirs.length === 0 ? (
            <div style={{ textAlign: 'center', padding: '20px 0', color: 'var(--text-muted)', fontSize: 13 }}>
              No directories configured. Add one below.
            </div>
          ) : (
            <div className="dir-list">
              {protectedDirs.map((d, i) => (
                <div key={i} className="dir-item">
                  <span className="dir-path">{d}</span>
                  <button className="btn-remove" onClick={() => setProtectedDirs(prev => prev.filter((_, idx) => idx !== i))}>×</button>
                </div>
              ))}
            </div>
          )}
          <div className="dir-add" style={{ marginTop: 10 }}>
            <input
              value={newDir}
              onChange={e => setNewDir(e.target.value)}
              onKeyDown={e => e.key === 'Enter' && addDir()}
              placeholder="/path/to/protect"
              className="input-field"
            />
            <button className="btn-primary" onClick={addDir}>Add</button>
          </div>
        </div>

        {/* YARA Rules */}
        <div className="settings-section">
          <h2>YARA Rules</h2>

          {/* Active rules */}
          {yaraRules.length > 0 && (
            <div style={{ marginBottom: 16 }}>
              <div style={{ fontSize: 12, color: 'var(--text-muted)', marginBottom: 8 }}>
                {yaraRules.length} active rule{yaraRules.length !== 1 ? 's' : ''}
              </div>
              <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                {yaraRules.map(r => (
                  <span key={r} style={{
                    padding: '4px 10px', borderRadius: 6, fontSize: 12, fontWeight: 500,
                    background: 'rgba(139,92,246,0.1)', color: '#a78bfa', border: '1px solid rgba(139,92,246,0.2)',
                  }}>{r}</span>
                ))}
              </div>
            </div>
          )}

          {/* Compile new rule */}
          <input
            value={ruleName}
            onChange={e => setRuleName(e.target.value)}
            placeholder="Rule name (e.g. Custom_Ransomware)"
            className="input-field"
            style={{ marginBottom: 8 }}
          />
          <textarea
            value={yaraRule}
            onChange={e => { setYaraRule(e.target.value); setYaraMsg(''); }}
            placeholder={'rule Custom_Ransomware {\n  strings:\n    $s1 = "ENCRYPTED" nocase\n    $s2 = "bitcoin" nocase\n  condition:\n    any of them\n}'}
            className="code-editor"
            rows={8}
          />
          <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginTop: 10 }}>
            <button className="btn-primary" onClick={submitYara}>Compile Rule</button>
            {yaraMsg && (
              <span style={{
                fontSize: 12, color: yaraMsg.startsWith('✓') ? 'var(--success)' : yaraMsg.startsWith('✕') ? '#ef4444' : '#f59e0b',
              }}>{yaraMsg}</span>
            )}
          </div>
        </div>
      </div>

      {/* ═══════ RIGHT COLUMN ═══════ */}
      <div className="settings-right">

        {/* Security Posture */}
        <div className="settings-section">
          <h2>Security Posture</h2>
          <div style={{ textAlign: 'center', padding: '8px 0 20px' }}>
            <div style={{
              width: 110, height: 110, borderRadius: '50%', margin: '0 auto 10px',
              background: `conic-gradient(${scoreColor} ${score * 3.6}deg, rgba(255,255,255,0.05) 0deg)`,
              display: 'flex', alignItems: 'center', justifyContent: 'center',
            }}>
              <div style={{
                width: 88, height: 88, borderRadius: '50%', background: 'var(--bg-card)',
                display: 'flex', alignItems: 'center', justifyContent: 'center',
              }}>
                <span style={{ fontSize: 26, fontWeight: 700, color: scoreColor }}>{score}%</span>
              </div>
            </div>
            <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>Protection Score</div>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
            <CheckItem label="CDP Watcher Active" ok={watcher.running} />
            <CheckItem label="DAG Ledger Populated" ok={dagNodes > 0} />
            <CheckItem label="YARA Rules Loaded" ok={yaraRules.length > 0} />
            <CheckItem label="Files Under Protection" ok={protFiles > 0} />
          </div>
        </div>

        {/* System Resources */}
        <div className="settings-section">
          <h2>System Resources</h2>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <BarMeter label="CPU Usage" value={cpuPct} color="#3b82f6" />
            <BarMeter label="Memory" value={memPct} suffix={`${(sys?.memory_used_gb || 0).toFixed(1)} / ${(sys?.memory_total_gb || 0).toFixed(1)} GB`} color="#8b5cf6" />
            <BarMeter label="Disk" value={diskPct} suffix={`${(sys?.disk_used_gb || 0).toFixed(0)} / ${(sys?.disk_total_gb || 0).toFixed(0)} GB`} color="#f59e0b" />
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8, marginTop: 14 }}>
            <InfoBox label="Platform" value={sys?.platform || 'Linux'} />
            <InfoBox label="Uptime" value={`${uptime.toFixed(1)}h`} />
            <InfoBox label="CPU Cores" value={String(sys?.cpu_count || 0)} />
            <InfoBox label="Python" value={(sys?.python_version || '3.x').slice(0, 6)} />
          </div>
        </div>


      </div>
    </div>
  );
}

/* ── Helpers ── */
function MiniStat({ label, value }: { label: string; value: number }) {
  return (
    <div className="stat-card">
      <div className="stat-value" style={{ fontSize: 22 }}>{value}</div>
      <div className="stat-label">{label}</div>
    </div>
  );
}

function CheckItem({ label, ok }: { label: string; ok: boolean }) {
  return (
    <div style={{
      display: 'flex', alignItems: 'center', gap: 8, padding: '7px 12px',
      background: ok ? 'rgba(16,185,129,0.06)' : 'rgba(239,68,68,0.06)',
      border: `1px solid ${ok ? 'rgba(16,185,129,0.15)' : 'rgba(239,68,68,0.15)'}`,
      borderRadius: 8, fontSize: 13,
    }}>
      <span style={{ color: ok ? '#10b981' : '#ef4444', fontWeight: 600 }}>{ok ? '✓' : '✕'}</span>
      <span style={{ color: ok ? 'var(--success)' : '#ef4444' }}>{label}</span>
    </div>
  );
}

function BarMeter({ label, value, color, suffix }: { label: string; value: number; color: string; suffix?: string }) {
  return (
    <div>
      <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 4, fontSize: 13 }}>
        <span style={{ color: 'var(--text-secondary)' }}>{label}</span>
        <span style={{ fontWeight: 500 }}>{suffix || `${value.toFixed(1)}%`}</span>
      </div>
      <div style={{ height: 6, background: 'var(--bg-tertiary)', borderRadius: 3, overflow: 'hidden' }}>
        <div style={{ height: '100%', width: `${Math.min(value, 100)}%`, background: color, borderRadius: 3, transition: 'width 0.5s' }} />
      </div>
    </div>
  );
}

function InfoBox({ label, value }: { label: string; value: string }) {
  return (
    <div style={{ padding: '8px 10px', background: 'var(--bg-tertiary)', borderRadius: 8 }}>
      <div style={{ fontSize: 11, color: 'var(--text-muted)', marginBottom: 2 }}>{label}</div>
      <div style={{ fontSize: 13, fontWeight: 500 }}>{value}</div>
    </div>
  );
}


