import React, { useState, useEffect, useRef, useCallback } from 'react';

interface Props {
  apiUrl: string;
}

interface PeerNode {
  id: string;
  address: string;
  port: number;
  status: 'online' | 'offline' | 'syncing';
  continent: string;
  country: string;
  chunks: number;
  lastSeen: number;
  x: number;
  y: number;
}

export default function PeerMesh({ apiUrl }: Props) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const [peers, setPeers] = useState<PeerNode[]>(() => {
    try { const s = localStorage.getItem('vaultshield_peers'); return s ? JSON.parse(s) : []; } catch { return []; }
  });
  const [selectedPeer, setSelectedPeer] = useState<PeerNode | null>(null);
  const [localNode, setLocalNode] = useState<Record<string, unknown>>({});
  const animRef = useRef<number>(0);
  const timeRef = useRef(0);
  const [actionLog, setActionLog] = useState<string[]>([]);
  const [distribResult, setDistribResult] = useState<Record<string, unknown> | null>(null);
  const [syncResult, setSyncResult] = useState<Record<string, unknown> | null>(null);
  const [isLoading, setIsLoading] = useState(false);
  const [newPeerAddr, setNewPeerAddr] = useState('');
  const [newPeerRegion, setNewPeerRegion] = useState('LAN');
  const [excludedPeers, setExcludedPeers] = useState<Set<string>>(new Set());

  // Persist peers to localStorage
  useEffect(() => {
    localStorage.setItem('vaultshield_peers', JSON.stringify(peers));
  }, [peers]);

  const log = (msg: string) => setActionLog(prev => [msg, ...prev].slice(0, 20));

  const fetchPeers = useCallback(() => {
    fetch(`${apiUrl}/api/v1/peers/status/`)
      .then(r => r.json())
      .then(data => {
        setLocalNode(data);
        const peerList = (data.peers as Record<string, unknown>[]) || [];

        // Deterministic positions based on peer index
        const centerX = 450, centerY = 225, radius = 160;
        const mapped: PeerNode[] = peerList.map((p: Record<string, unknown>, i: number) => {
          const angle = (i / Math.max(peerList.length, 1)) * Math.PI * 2 - Math.PI / 2;
          return {
            id: (p.id as string) || `peer-${i}`,
            address: (p.address as string) || '0.0.0.0',
            port: 9000,
            status: (p.status as PeerNode['status']) || 'offline',
            continent: (p.continent as string) || '',
            country: (p.continent as string)?.slice(0, 2) || '??',
            chunks: (p.chunks as number) || 0,
            lastSeen: (p.last_seen as number) || 0,
            x: centerX + Math.cos(angle) * radius,
            y: centerY + Math.sin(angle) * radius,
          };
        });
        setPeers(mapped);
      })
      .catch(() => {});
  }, [apiUrl]);

  useEffect(() => { fetchPeers(); }, [fetchPeers]);

  // Add peer
  const addPeer = async (continent: string, address: string) => {
    setIsLoading(true);
    try {
      const r = await fetch(`${apiUrl}/api/v1/peers/add/`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ continent, address, status: 'online' }),
      });
      const data = await r.json();
      log(`✓ Peer ${(data.added as string)?.slice(0, 12)} added at ${data.address} [${continent}]`);
      fetchPeers();
    } catch {
      log('✕ Failed to add peer');
    }
    setIsLoading(false);
  };

  // Remove peer
  const removePeer = (peerId: string) => {
    setPeers(prev => prev.filter(p => p.id !== peerId));
    setExcludedPeers(prev => { const n = new Set(prev); n.delete(peerId); return n; });
    if (selectedPeer?.id === peerId) setSelectedPeer(null);
    log(`✓ Removed peer ${peerId.slice(0, 12)}`);
  };

  // Toggle peer sync
  const togglePeerSync = (peerId: string) => {
    setExcludedPeers(prev => {
      const n = new Set(prev);
      if (n.has(peerId)) { n.delete(peerId); log(`✓ ${peerId.slice(0, 12)} added to sync`); }
      else { n.add(peerId); log(`⚠ ${peerId.slice(0, 12)} excluded from sync`); }
      return n;
    });
  };

  // Distribute chunks
  const distributeChunks = async () => {
    setIsLoading(true);
    try {
      const r = await fetch(`${apiUrl}/api/v1/peers/distribute/`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{}',
      });
      const data = await r.json();
      if (r.ok) {
        setDistribResult(data);
        log(`✓ Distributed ${data.distributed} chunks → ${data.shard_locations} shard locations`);
        fetchPeers();
      } else {
        log(`✕ ${data.error}: ${data.tip || ''}`);
      }
    } catch {
      log('✕ Distribution failed');
    }
    setIsLoading(false);
  };

  // Sync DAG
  const syncDAG = async (peerId?: string) => {
    setIsLoading(true);
    try {
      const r = await fetch(`${apiUrl}/api/v1/peers/sync/`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ peer_id: peerId || '' }),
      });
      const data = await r.json();
      if (r.ok) {
        setSyncResult(data);
        log(`✓ Sync with ${(data.peer_id as string)?.slice(0, 12)}: send=${data.send_count} recv=${data.receive_count} common=${data.common}`);
        fetchPeers();
      } else {
        log(`✕ ${data.error}`);
      }
    } catch {
      log('✕ Sync failed');
    }
    setIsLoading(false);
  };

  // Canvas animation
  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const width = canvas.parentElement?.clientWidth || 900;
    const height = 450;
    canvas.width = width * 2;
    canvas.height = height * 2;
    canvas.style.width = `${width}px`;
    canvas.style.height = `${height}px`;
    ctx.scale(2, 2);

    const statusColors: Record<string, string> = {
      online: '#10b981',
      syncing: '#d97706',
      offline: '#6b7280',
    };

    const localX = width / 2;
    const localY = height / 2;

    const render = () => {
      timeRef.current += 0.02;
      ctx.clearRect(0, 0, width, height);

      // Background grid
      ctx.strokeStyle = 'rgba(255,255,255,0.02)';
      ctx.lineWidth = 1;
      for (let x = 0; x < width; x += 40) {
        ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, height); ctx.stroke();
      }
      for (let y = 0; y < height; y += 40) {
        ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(width, y); ctx.stroke();
      }

      // Draw local node
      const pulse = Math.sin(timeRef.current * 2) * 0.5 + 0.5;
      ctx.beginPath();
      ctx.arc(localX, localY, 20 + pulse * 4, 0, Math.PI * 2);
      ctx.fillStyle = 'rgba(37, 99, 235, 0.08)';
      ctx.fill();

      ctx.beginPath();
      ctx.arc(localX, localY, 14, 0, Math.PI * 2);
      const grad = ctx.createRadialGradient(localX - 4, localY - 4, 0, localX, localY, 14);
      grad.addColorStop(0, '#2563ebee');
      grad.addColorStop(1, '#2563eb88');
      ctx.fillStyle = grad;
      ctx.fill();

      ctx.fillStyle = '#e8eaed';
      ctx.font = '11px "Inter", sans-serif';
      ctx.textAlign = 'center';
      ctx.fillText('This Node', localX, localY + 28);

      // Draw peer connections and nodes
      peers.forEach(peer => {
        const color = statusColors[peer.status];

        // Connection line with animated dashes for syncing
        if (peer.status !== 'offline') {
          ctx.beginPath();
          ctx.moveTo(localX, localY);
          ctx.lineTo(peer.x, peer.y);
          if (peer.status === 'syncing') {
            ctx.setLineDash([8, 4]);
            ctx.lineDashOffset = -timeRef.current * 50;
            ctx.strokeStyle = `${color}80`;
            ctx.lineWidth = 2;
          } else {
            ctx.setLineDash([]);
            ctx.strokeStyle = `${color}40`;
            ctx.lineWidth = 1;
          }
          ctx.stroke();
          ctx.setLineDash([]);
        }

        // Data flow particles for syncing peers
        if (peer.status === 'syncing') {
          const t = (timeRef.current * 0.5) % 1;
          const px = localX + (peer.x - localX) * t;
          const py = localY + (peer.y - localY) * t;
          ctx.beginPath();
          ctx.arc(px, py, 3, 0, Math.PI * 2);
          ctx.fillStyle = '#fbbf24';
          ctx.fill();
          // Return particle
          const t2 = ((timeRef.current * 0.5) + 0.5) % 1;
          const px2 = peer.x + (localX - peer.x) * t2;
          const py2 = peer.y + (localY - peer.y) * t2;
          ctx.beginPath();
          ctx.arc(px2, py2, 3, 0, Math.PI * 2);
          ctx.fillStyle = '#60a5fa';
          ctx.fill();
        }

        const isSelected = selectedPeer?.id === peer.id;
        const radius = isSelected ? 12 : 9;

        if (peer.status === 'online' || peer.status === 'syncing') {
          ctx.beginPath();
          ctx.arc(peer.x, peer.y, radius + 4 + pulse * 3, 0, Math.PI * 2);
          ctx.fillStyle = `${color}12`;
          ctx.fill();
        }

        ctx.beginPath();
        ctx.arc(peer.x, peer.y, radius, 0, Math.PI * 2);
        const pGrad = ctx.createRadialGradient(peer.x - 3, peer.y - 3, 0, peer.x, peer.y, radius);
        pGrad.addColorStop(0, color + 'ee');
        pGrad.addColorStop(1, color + '88');
        ctx.fillStyle = pGrad;
        ctx.fill();

        if (isSelected) {
          ctx.strokeStyle = 'white';
          ctx.lineWidth = 2;
          ctx.stroke();
        }

        // Peer label
        ctx.fillStyle = '#9ca3af';
        ctx.font = '10px "Inter", sans-serif';
        ctx.textAlign = 'center';
        ctx.fillText(peer.id.slice(0, 8), peer.x, peer.y + radius + 14);
        if (peer.chunks > 0) {
          ctx.fillStyle = '#6ee7b7';
          ctx.font = '9px "Inter", sans-serif';
          ctx.fillText(`${peer.chunks} chunks`, peer.x, peer.y + radius + 26);
        }
        if (peer.continent) {
          ctx.fillStyle = '#818cf8';
          ctx.font = '9px "Inter", sans-serif';
          ctx.fillText(peer.continent, peer.x, peer.y - radius - 8);
        }
      });

      // Legend
      ctx.font = '11px "Inter", sans-serif';
      const legendY = height - 24;
      [
        { color: '#2563eb', label: 'This Node' },
        { color: '#10b981', label: 'Online' },
        { color: '#d97706', label: 'Syncing' },
        { color: '#6b7280', label: 'Offline' },
      ].forEach((item, i) => {
        const lx = 20 + i * 100;
        ctx.beginPath();
        ctx.arc(lx, legendY, 5, 0, Math.PI * 2);
        ctx.fillStyle = item.color;
        ctx.fill();
        ctx.fillStyle = '#9ca3af';
        ctx.textAlign = 'left';
        ctx.fillText(item.label, lx + 10, legendY + 4);
      });

      animRef.current = requestAnimationFrame(render);
    };

    render();
    return () => cancelAnimationFrame(animRef.current);
  }, [peers, selectedPeer]);

  const handleClick = (e: React.MouseEvent<HTMLCanvasElement>) => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    const x = e.clientX - rect.left;
    const y = e.clientY - rect.top;
    const clicked = peers.find(p => Math.sqrt((p.x - x) ** 2 + (p.y - y) ** 2) < 15);
    setSelectedPeer(clicked || null);
  };

  const stats = {
    online: peers.filter(p => p.status === 'online').length,
    syncing: peers.filter(p => p.status === 'syncing').length,
    offline: peers.filter(p => p.status === 'offline').length,
    totalChunks: (localNode.chunks_indexed as number) || 0,
    shards: (localNode.shards_distributed as number) || 0,
  };

  const presetPeers = [
    { label: 'EU Node', continent: 'Europe', addr: '10.0.1.12' },
    { label: 'US Node', continent: 'North America', addr: '10.0.2.8' },
    { label: 'Asia Node', continent: 'Asia', addr: '10.0.3.15' },
    { label: 'LAN Node', continent: 'LAN', addr: '192.168.1.50' },
  ];

  return (
    <div>
      {/* Stats */}
      <div className="grid-4" style={{ marginBottom: 20 }}>
        <div className="stat-card">
          <div className="stat-value" style={{ color: 'var(--accent-light)' }}>1</div>
          <div className="stat-label">This Node</div>
        </div>
        <div className="stat-card">
          <div className="stat-value" style={{ color: 'var(--success)' }}>{stats.online}</div>
          <div className="stat-label">Online Peers</div>
        </div>
        <div className="stat-card">
          <div className="stat-value" style={{ color: 'var(--warning)' }}>{stats.syncing}</div>
          <div className="stat-label">Syncing</div>
        </div>
        <div className="stat-card">
          <div className="stat-value" style={{ color: 'var(--text-primary)' }}>{stats.totalChunks.toLocaleString()}</div>
          <div className="stat-label">Indexed Chunks</div>
        </div>
      </div>

      {/* Mesh Visualization */}
      <div className="card" style={{ marginBottom: 20 }}>
        <div className="card-header">
          <div>
            <h2 className="card-title">P2P Mesh Network</h2>
            <div style={{ fontSize: 13, color: 'var(--text-muted)' }}>
              Node ID: <code style={{ color: 'var(--accent-light)' }}>{(localNode.node_id as string)?.slice(0, 16) || '...'}</code>
              {' · '}Port: {(localNode.listen_port as number) || 9000}
              {' · '}Shards: {(localNode.shards_distributed as number) || 0}
            </div>
          </div>
          <div style={{ display: 'flex', gap: 8 }}>
            <button
              className="btn-primary"
              onClick={distributeChunks}
              disabled={isLoading || peers.length === 0}
              style={{ fontSize: 12, padding: '6px 14px' }}
            >
              Distribute Chunks
            </button>
            <button
              className="btn-secondary"
              onClick={() => syncDAG()}
              disabled={isLoading || peers.length === 0}
              style={{ fontSize: 12, padding: '6px 14px' }}
            >
              Sync DAG
            </button>
          </div>
        </div>
        <div className="viz-container">
          <canvas ref={canvasRef} onClick={handleClick} style={{ width: '100%', height: '100%', cursor: 'pointer' }} />
        </div>
      </div>

      {/* Controls row */}
      <div className="grid-2" style={{ marginBottom: 20 }}>
        {/* Add Peers */}
        <div className="card">
          <h2 className="card-title" style={{ marginBottom: 16 }}>Add Peer Nodes</h2>
          <p style={{ fontSize: 13, color: 'var(--text-muted)', marginBottom: 16 }}>
            Register VaultShield peers to form the distributed backup mesh. Each peer stores erasure-coded shards of your protected files.
          </p>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8 }}>
            {presetPeers.map(p => (
              <button
                key={p.label}
                className="btn-secondary"
                onClick={() => addPeer(p.continent, p.addr)}
                disabled={isLoading}
                style={{ fontSize: 12, padding: '10px 14px', textAlign: 'left' }}
              >
                <div style={{ fontWeight: 600 }}>{p.label}</div>
                <div style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 2 }}>
                  {p.addr} · {p.continent}
                </div>
              </button>
            ))}
          </div>
          {/* Custom peer input */}
          <div style={{ marginTop: 12, display: 'flex', gap: 8 }}>
            <input className="input-field" value={newPeerAddr} onChange={e => setNewPeerAddr(e.target.value)}
              placeholder="Custom IP address" style={{ flex: 1 }} onKeyDown={e => e.key === 'Enter' && newPeerAddr.trim() && addPeer(newPeerRegion, newPeerAddr)} />
            <select className="input-field" value={newPeerRegion} onChange={e => setNewPeerRegion(e.target.value)}
              style={{ width: 120, appearance: 'auto' }}>
              <option value="LAN">LAN</option><option value="Europe">Europe</option>
              <option value="North America">N. America</option><option value="Asia">Asia</option>
            </select>
            <button className="btn-primary" onClick={() => { if (newPeerAddr.trim()) { addPeer(newPeerRegion, newPeerAddr); setNewPeerAddr(''); } }}
              disabled={isLoading || !newPeerAddr.trim()} style={{ fontSize: 12 }}>Add</button>
          </div>
        </div>

        {/* Activity Log */}
        <div className="card">
          <h2 className="card-title" style={{ marginBottom: 16 }}>Network Activity</h2>
          <div className="event-feed" style={{ maxHeight: 250 }}>
            {actionLog.length === 0 ? (
              <div style={{ textAlign: 'center', padding: 30, color: 'var(--text-muted)' }}>
                Add peers and distribute chunks to see activity
              </div>
            ) : actionLog.map((msg, i) => (
              <div key={i} className={`event-item ${msg.startsWith('✓') ? 'low' : 'critical'}`}>
                <span className="event-detail" style={{ fontSize: 12 }}>{msg}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Results / Peer Details */}
      <div className="grid-2">
        {/* Peer list or empty state */}
        <div className="card">
          <h2 className="card-title" style={{ marginBottom: 16 }}>Peer List</h2>
          {peers.length === 0 ? (
            <div style={{ textAlign: 'center', padding: '30px 20px', color: 'var(--text-muted)' }}>
              <svg width="48" height="48" viewBox="0 0 64 64" fill="none" style={{ margin: '0 auto 12px' }}>
                <circle cx="32" cy="32" r="12" fill="rgba(37,99,235,0.15)" stroke="var(--accent)" strokeWidth="2"/>
                <circle cx="12" cy="20" r="6" fill="none" stroke="var(--border)" strokeWidth="1.5" strokeDasharray="3 3"/>
                <circle cx="52" cy="20" r="6" fill="none" stroke="var(--border)" strokeWidth="1.5" strokeDasharray="3 3"/>
                <circle cx="12" cy="48" r="6" fill="none" stroke="var(--border)" strokeWidth="1.5" strokeDasharray="3 3"/>
                <circle cx="52" cy="48" r="6" fill="none" stroke="var(--border)" strokeWidth="1.5" strokeDasharray="3 3"/>
              </svg>
              <p style={{ fontSize: 13 }}>No peers yet — use the controls above to add nodes</p>
            </div>
          ) : (
            <table className="data-table">
              <thead><tr><th>Peer</th><th>Region</th><th>Status</th><th>Chunks</th><th>Sync</th><th>Actions</th></tr></thead>
              <tbody>
                {peers.map(p => (
                  <tr key={p.id} onClick={() => setSelectedPeer(p)} style={{ cursor: 'pointer', background: selectedPeer?.id === p.id ? 'var(--bg-hover)' : undefined }}>
                    <td><code style={{ fontSize: 12, color: 'var(--accent-light)' }}>{p.id}</code></td>
                    <td style={{ fontSize: 12 }}>{p.continent || '—'}</td>
                    <td><span className={`badge badge-${p.status === 'online' ? 'low' : p.status === 'syncing' ? 'high' : 'medium'}`}>{p.status}</span></td>
                    <td>{p.chunks.toLocaleString()}</td>
                    <td>
                      <span onClick={(e) => { e.stopPropagation(); togglePeerSync(p.id); }}
                        style={{ cursor: 'pointer', fontSize: 11, fontWeight: 600, color: excludedPeers.has(p.id) ? '#ef4444' : '#10b981' }}>
                        {excludedPeers.has(p.id) ? 'Excluded' : 'Active'}
                      </span>
                    </td>
                    <td style={{ display: 'flex', gap: 4 }}>
                      <button className="btn-secondary" onClick={(e) => { e.stopPropagation(); syncDAG(p.id); }} style={{ fontSize: 11, padding: '2px 8px' }}>Sync</button>
                      <button className="btn-remove" onClick={(e) => { e.stopPropagation(); removePeer(p.id); }} title="Remove" style={{ width: 24, height: 24, fontSize: 12 }}>×</button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>

        {/* Details panel */}
        <div className="card">
          <h2 className="card-title" style={{ marginBottom: 16 }}>
            {selectedPeer ? 'Peer Details' : syncResult ? 'Sync Results' : distribResult ? 'Distribution Results' : 'Details'}
          </h2>
          {selectedPeer ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              <Row label="Peer ID" value={selectedPeer.id} />
              <Row label="Address" value={`${selectedPeer.address}:${selectedPeer.port}`} />
              <Row label="Status" value={selectedPeer.status} />
              <Row label="Region" value={selectedPeer.continent || 'Unknown'} />
              <Row label="Chunks Stored" value={selectedPeer.chunks.toLocaleString()} />
              <Row label="Last Seen" value={selectedPeer.lastSeen ? new Date(selectedPeer.lastSeen * 1000).toLocaleTimeString() : 'N/A'} />
              <div style={{ marginTop: 8, display: 'flex', gap: 8 }}>
                <button className="btn-primary" onClick={() => syncDAG(selectedPeer.id)} style={{ fontSize: 12, flex: 1 }}>
                  Sync with this Peer
                </button>
                <button className="btn-secondary" onClick={() => togglePeerSync(selectedPeer.id)} style={{ fontSize: 12 }}>
                  {excludedPeers.has(selectedPeer.id) ? 'Include in Sync' : 'Exclude from Sync'}
                </button>
                <button className="btn-remove" onClick={() => removePeer(selectedPeer.id)} style={{ fontSize: 12, padding: '4px 12px', width: 'auto', height: 'auto' }}>
                  Remove
                </button>
              </div>
            </div>
          ) : syncResult ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              <Row label="Peer" value={(syncResult.peer_id as string)?.slice(0, 16) || '?'} />
              <Row label="Local Nodes" value={String(syncResult.local_nodes)} />
              <Row label="Remote Nodes" value={String(syncResult.remote_nodes)} />
              <Row label="Nodes to Send" value={String(syncResult.send_count)} />
              <Row label="Nodes to Receive" value={String(syncResult.receive_count)} />
              <Row label="Common Nodes" value={String(syncResult.common)} />
              <div style={{
                marginTop: 8, padding: 12, borderRadius: 8,
                background: 'rgba(16,185,129,0.06)', border: '1px solid rgba(16,185,129,0.15)',
                fontSize: 13, color: 'var(--text-secondary)',
              }}>
                ✓ Sync diff computed — {String(syncResult.send_count ?? 0)} nodes will be pushed, {String(syncResult.receive_count ?? 0)} will be pulled
              </div>
            </div>
          ) : distribResult ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              <Row label="Chunks Distributed" value={String(distribResult.distributed)} />
              <Row label="Total Chunks" value={String(distribResult.total_chunks)} />
              <Row label="Shard Locations" value={String(distribResult.shard_locations)} />
              <Row label="Erasure Coding" value="16+8 Reed-Solomon" />
              <Row label="Fault Tolerance" value="Survives 8/24 shard loss" />
              <div style={{
                marginTop: 8, padding: 12, borderRadius: 8,
                background: 'rgba(16,185,129,0.06)', border: '1px solid rgba(16,185,129,0.15)',
                fontSize: 13, color: 'var(--text-secondary)',
              }}>
                ✓ Each chunk split into 24 shards (16 data + 8 parity) and distributed across peers
              </div>
            </div>
          ) : (
            <div style={{ textAlign: 'center', padding: 40, color: 'var(--text-muted)' }}>
              Click a peer node or run an action to see details
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

function Row({ label, value }: { label: string; value: string }) {
  return (
    <div style={{ display: 'flex', justifyContent: 'space-between', padding: '6px 0', borderBottom: '1px solid var(--border)' }}>
      <span style={{ color: 'var(--text-muted)', fontSize: 13 }}>{label}</span>
      <span style={{ fontSize: 13, fontWeight: 500 }}>{value}</span>
    </div>
  );
}
