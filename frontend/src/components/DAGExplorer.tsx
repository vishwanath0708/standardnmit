import React, { useState, useEffect, useRef, useCallback } from 'react';

interface Props {
  apiUrl: string;
}

interface DAGNode {
  node_id: string;
  file_path: string;
  parent_ids: string[];
  chunk_manifest: [string, number][];
  timestamp: number;
  metadata: Record<string, unknown>;
  signature: string;
}

interface VisNode {
  id: string;
  x: number;
  y: number;
  label: string;
  timestamp: number;
  size: number;
  color: string;
  file_path: string;
}

interface VisLink {
  source: string;
  target: string;
}

export default function DAGExplorer({ apiUrl }: Props) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const [filePath, setFilePath] = useState('');
  const [nodes, setNodes] = useState<DAGNode[]>([]);
  const [visNodes, setVisNodes] = useState<VisNode[]>([]);
  const [visLinks, setVisLinks] = useState<VisLink[]>([]);
  const [selectedNode, setSelectedNode] = useState<DAGNode | null>(null);
  const [hoveredNode, setHoveredNode] = useState<string | null>(null);
  const [diffResult, setDiffResult] = useState<Record<string, unknown> | null>(null);
  const [compareNode, setCompareNode] = useState<string | null>(null);
  const [trackedFiles, setTrackedFiles] = useState<string[]>([]);
  const [loading, setLoading] = useState(false);
  const [restoreMsg, setRestoreMsg] = useState('');
  const animFrameRef = useRef<number>(0);

  // Fetch list of tracked files on mount
  useEffect(() => {
    fetch(`${apiUrl}/api/v1/dag/files/`)
      .then(r => r.json())
      .then(data => {
        if (data.files) setTrackedFiles(data.files);
      })
      .catch(() => {});
  }, [apiUrl]);

  // Load history from API
  const loadHistory = async (path?: string) => {
    const target = path || filePath;
    if (!target.trim()) return;
    setLoading(true);
    try {
      const encoded = target.startsWith('/') ? target.slice(1) : target;
      const res = await fetch(`${apiUrl}/api/v1/dag/${encoded}/history/`);
      const data = await res.json();
      if (data.versions && Array.isArray(data.versions)) {
        setNodes(data.versions.map((v: Record<string, unknown>) => ({
          node_id: v.node_id as string,
          file_path: v.file_path as string,
          parent_ids: (v.parent_ids as string[]) || [],
          chunk_manifest: (v.chunk_manifest as [string, number][]) || [],
          timestamp: v.timestamp as number,
          metadata: (v.metadata as Record<string, unknown>) || {},
          signature: (v.signature as string) || '',
        })));
      } else {
        setNodes([]);
      }
    } catch {
      setNodes([]);
    }
    setLoading(false);
  };

  // Diff two nodes via API
  const loadDiff = async (node1: string, node2: string) => {
    try {
      const res = await fetch(`${apiUrl}/api/v1/dag/diff/${node1}/${node2}/`);
      const data = await res.json();
      setDiffResult(data);
    } catch {
      setDiffResult({ error: 'Failed to load diff' });
    }
  };

  // Restore file via API
  const restoreToNode = async (node: DAGNode) => {
    setRestoreMsg('');
    try {
      const res = await fetch(`${apiUrl}/api/v1/recover/file/`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ path: node.file_path, node_id: node.node_id }),
      });
      const data = await res.json();
      setRestoreMsg(data.success ? `Restored ${data.file} (${formatSize(data.size)})` : `Error: ${data.error}`);
    } catch {
      setRestoreMsg('Restore failed — backend error');
    }
  };

  // Build visualization graph from real data
  useEffect(() => {
    if (nodes.length === 0) {
      setVisNodes([]);
      setVisLinks([]);
      return;
    }

    const colorMap: Record<string, string> = {};
    const palette = ['#2563eb', '#7c3aed', '#0891b2', '#0d9488', '#d97706', '#dc2626'];
    let colorIdx = 0;

    const vNodes: VisNode[] = nodes.map((n, i) => {
      if (!colorMap[n.file_path]) {
        colorMap[n.file_path] = palette[colorIdx % palette.length];
        colorIdx++;
      }
      const col = Math.floor(i / 5);
      const row = i % 5;
      return {
        id: n.node_id,
        x: 150 + col * 140 + (Math.random() - 0.5) * 30,
        y: 80 + row * 90 + (Math.random() - 0.5) * 20,
        label: n.node_id.slice(0, 8),
        timestamp: n.timestamp,
        size: Math.min(Math.max(n.chunk_manifest.length * 3, 8), 24),
        color: colorMap[n.file_path],
        file_path: n.file_path,
      };
    });

    const vLinks: VisLink[] = [];
    const nodeIds = new Set(nodes.map(n => n.node_id));
    nodes.forEach(n => {
      n.parent_ids.forEach(pid => {
        if (nodeIds.has(pid)) {
          vLinks.push({ source: pid, target: n.node_id });
        }
      });
    });

    // Implicit links for same file sequential versions
    const fileGroups: Record<string, DAGNode[]> = {};
    nodes.forEach(n => {
      if (!fileGroups[n.file_path]) fileGroups[n.file_path] = [];
      fileGroups[n.file_path].push(n);
    });
    Object.values(fileGroups).forEach(group => {
      group.sort((a, b) => a.timestamp - b.timestamp);
      for (let i = 1; i < group.length; i++) {
        if (!vLinks.some(l => l.source === group[i - 1].node_id && l.target === group[i].node_id)) {
          vLinks.push({ source: group[i - 1].node_id, target: group[i].node_id });
        }
      }
    });

    setVisNodes(vNodes);
    setVisLinks(vLinks);
  }, [nodes]);

  // Canvas rendering
  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas || visNodes.length === 0) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const width = canvas.parentElement?.clientWidth || 800;
    const height = 500;
    canvas.width = width * 2;
    canvas.height = height * 2;
    canvas.style.width = `${width}px`;
    canvas.style.height = `${height}px`;
    ctx.scale(2, 2);

    const nodeMap = new Map(visNodes.map(n => [n.id, { ...n }]));

    const render = () => {
      ctx.clearRect(0, 0, width, height);

      // Draw links
      visLinks.forEach(link => {
        const source = nodeMap.get(link.source);
        const target = nodeMap.get(link.target);
        if (!source || !target) return;

        ctx.beginPath();
        ctx.moveTo(source.x, source.y);
        const mx = (source.x + target.x) / 2;
        const my = (source.y + target.y) / 2 - 15;
        ctx.quadraticCurveTo(mx, my, target.x, target.y);
        ctx.strokeStyle = 'rgba(37, 99, 235, 0.2)';
        ctx.lineWidth = 1.5;
        ctx.stroke();

        const angle = Math.atan2(target.y - my, target.x - mx);
        const arrowLen = 8;
        ctx.beginPath();
        ctx.moveTo(target.x, target.y);
        ctx.lineTo(target.x - arrowLen * Math.cos(angle - 0.3), target.y - arrowLen * Math.sin(angle - 0.3));
        ctx.lineTo(target.x - arrowLen * Math.cos(angle + 0.3), target.y - arrowLen * Math.sin(angle + 0.3));
        ctx.closePath();
        ctx.fillStyle = 'rgba(37, 99, 235, 0.4)';
        ctx.fill();
      });

      // Draw nodes
      nodeMap.forEach(node => {
        const isHovered = hoveredNode === node.id;
        const isSelected = selectedNode?.node_id === node.id;
        const radius = node.size + (isHovered ? 4 : 0) + (isSelected ? 6 : 0);

        if (isSelected || isHovered) {
          ctx.beginPath();
          ctx.arc(node.x, node.y, radius + 8, 0, Math.PI * 2);
          const glow = ctx.createRadialGradient(node.x, node.y, radius, node.x, node.y, radius + 12);
          glow.addColorStop(0, node.color + '40');
          glow.addColorStop(1, 'transparent');
          ctx.fillStyle = glow;
          ctx.fill();
        }

        ctx.beginPath();
        ctx.arc(node.x, node.y, radius, 0, Math.PI * 2);
        const grad = ctx.createRadialGradient(node.x - radius * 0.3, node.y - radius * 0.3, 0, node.x, node.y, radius);
        grad.addColorStop(0, node.color + 'dd');
        grad.addColorStop(1, node.color + '88');
        ctx.fillStyle = grad;
        ctx.fill();

        if (isSelected) {
          ctx.strokeStyle = '#fff';
          ctx.lineWidth = 2;
          ctx.stroke();
        }

        ctx.fillStyle = '#e8eaed';
        ctx.font = '10px "JetBrains Mono", monospace';
        ctx.textAlign = 'center';
        ctx.fillText(node.label, node.x, node.y + radius + 14);
      });

      animFrameRef.current = requestAnimationFrame(render);
    };

    render();
    return () => cancelAnimationFrame(animFrameRef.current);
  }, [visNodes, visLinks, hoveredNode, selectedNode]);

  const handleCanvasClick = useCallback((e: React.MouseEvent<HTMLCanvasElement>) => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    const x = e.clientX - rect.left;
    const y = e.clientY - rect.top;

    const clicked = visNodes.find(n => {
      const dx = n.x - x;
      const dy = n.y - y;
      return Math.sqrt(dx * dx + dy * dy) < n.size + 5;
    });

    if (clicked) {
      const node = nodes.find(n => n.node_id === clicked.id);
      if (compareNode && node) {
        loadDiff(compareNode, node.node_id);
        setCompareNode(null);
      } else {
        setSelectedNode(node || null);
      }
    } else {
      setSelectedNode(null);
      setDiffResult(null);
    }
  }, [visNodes, nodes, compareNode]);

  const handleCanvasMove = useCallback((e: React.MouseEvent<HTMLCanvasElement>) => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    const x = e.clientX - rect.left;
    const y = e.clientY - rect.top;

    const hovered = visNodes.find(n => {
      const dx = n.x - x;
      const dy = n.y - y;
      return Math.sqrt(dx * dx + dy * dy) < n.size + 5;
    });
    setHoveredNode(hovered?.id || null);
  }, [visNodes]);

  const formatTime = (ts: number) => new Date(ts * 1000).toLocaleString();
  const formatSize = (bytes: number) => {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  };

  const fileColors = [...new Set(visNodes.map(n => n.file_path))].map(fp => ({
    path: fp,
    color: visNodes.find(n => n.file_path === fp)?.color || '#666',
    count: visNodes.filter(n => n.file_path === fp).length,
  }));

  return (
    <div>
      {/* ── SEARCH BAR ── */}
      <div className="card" style={{ marginBottom: 20 }}>
        <div style={{ display: 'flex', gap: 12, alignItems: 'center' }}>
          <input className="input-field" value={filePath} onChange={e => setFilePath(e.target.value)} placeholder="Enter file path (e.g. /home/user/document.txt)" style={{ flex: 1 }} onKeyDown={e => e.key === 'Enter' && loadHistory()} />
          <button className="btn-primary" onClick={() => loadHistory()} disabled={loading}>
            {loading ? 'Loading...' : 'Load History'}
          </button>
        </div>
        {trackedFiles.length > 0 && (
          <div style={{ marginTop: 12, display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <span style={{ fontSize: 12, color: 'var(--text-muted)', lineHeight: '28px' }}>Tracked files:</span>
            {trackedFiles.slice(0, 10).map(f => (
              <button key={f} className="badge badge-medium" style={{ cursor: 'pointer' }} onClick={() => { setFilePath(f); loadHistory(f); }}>
                {f.split('/').pop()}
              </button>
            ))}
          </div>
        )}
      </div>

      {nodes.length === 0 ? (
        /* ── EMPTY STATE ── */
        <div className="card" style={{ textAlign: 'center', padding: '60px 40px' }}>
          <svg width="64" height="64" viewBox="0 0 64 64" fill="none" style={{ margin: '0 auto 20px' }}>
            <circle cx="32" cy="32" r="28" fill="rgba(37,99,235,0.08)" stroke="var(--accent)" strokeWidth="2" strokeDasharray="4 4"/>
            <circle cx="32" cy="20" r="4" fill="var(--accent)"/>
            <circle cx="20" cy="40" r="4" fill="var(--accent)" opacity="0.6"/>
            <circle cx="44" cy="40" r="4" fill="var(--accent)" opacity="0.6"/>
            <line x1="32" y1="24" x2="20" y2="36" stroke="var(--accent)" strokeWidth="1.5" opacity="0.4"/>
            <line x1="32" y1="24" x2="44" y2="36" stroke="var(--accent)" strokeWidth="1.5" opacity="0.4"/>
          </svg>
          <h3 style={{ marginBottom: 8, color: 'var(--text-primary)' }}>No Version History</h3>
          <p style={{ color: 'var(--text-muted)', maxWidth: 440, margin: '0 auto' }}>
            {trackedFiles.length > 0
              ? 'Select a tracked file above or enter a file path to view its version history.'
              : 'Start the CDP watcher to begin tracking files, then come back to explore version history.'}
          </p>
        </div>
      ) : (
        <>
          <div className="grid-2">
            <div className="card" style={{ gridColumn: '1 / -1' }}>
              <div className="card-header">
                <h2 className="card-title">DAG Version Graph</h2>
                <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                  {fileColors.map(fc => (
                    <div key={fc.path} style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 12 }}>
                      <div style={{ width: 10, height: 10, borderRadius: '50%', background: fc.color }} />
                      <span style={{ color: 'var(--text-secondary)' }}>{fc.path.split('/').pop()} ({fc.count})</span>
                    </div>
                  ))}
                </div>
              </div>
              <div className="viz-container">
                <canvas
                  ref={canvasRef}
                  onClick={handleCanvasClick}
                  onMouseMove={handleCanvasMove}
                  style={{ cursor: hoveredNode ? 'pointer' : 'default', width: '100%', height: '100%' }}
                />
              </div>
            </div>
          </div>

          {/* ── NODE DETAIL + DIFF ── */}
          <div className="grid-2" style={{ marginTop: 20 }}>
            <div className="card">
              <h2 className="card-title" style={{ marginBottom: 16 }}>Node Details</h2>
              {selectedNode ? (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                  <DetailRow label="Node ID" value={selectedNode.node_id} mono />
                  <DetailRow label="File" value={selectedNode.file_path} mono />
                  <DetailRow label="Timestamp" value={formatTime(selectedNode.timestamp)} />
                  <DetailRow label="Chunks" value={`${selectedNode.chunk_manifest.length} chunks`} />
                  <DetailRow label="Size" value={formatSize(Number(selectedNode.metadata.size) || 0)} />
                  <DetailRow label="Parents" value={selectedNode.parent_ids.length > 0 ? selectedNode.parent_ids.map(p => p.slice(0, 12)).join(', ') : 'Root node'} mono />
                  <DetailRow label="Hash" value={(selectedNode.metadata.content_hash as string || 'N/A').slice(0, 24) + '...'} mono />
                  <div style={{ display: 'flex', gap: 8, marginTop: 12 }}>
                    <button className="btn-primary" onClick={() => setCompareNode(selectedNode.node_id)}>Compare With...</button>
                    <button className="btn-secondary" onClick={() => restoreToNode(selectedNode)}>Restore to Here</button>
                  </div>
                  {restoreMsg && <div style={{ marginTop: 8, fontSize: 13, color: restoreMsg.startsWith('Error') ? 'var(--danger)' : 'var(--success)' }}>{restoreMsg}</div>}
                </div>
              ) : (
                <div style={{ textAlign: 'center', padding: 40, color: 'var(--text-muted)' }}>Click a node in the graph to view details</div>
              )}
            </div>

            <div className="card">
              <h2 className="card-title" style={{ marginBottom: 16 }}>Version Diff</h2>
              {diffResult ? (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                  <DetailRow label="Node A" value={String(diffResult.node_1).slice(0, 16)} mono />
                  <DetailRow label="Node B" value={String(diffResult.node_2).slice(0, 16)} mono />
                  {diffResult.error ? (
                    <div style={{ color: 'var(--danger)' }}>{diffResult.error as string}</div>
                  ) : (
                    <>
                      <DetailRow label="Time Diff" value={`${Math.round(Number(diffResult.time_diff_seconds))}s`} />
                      <DetailRow label="Size Change" value={`${Number(diffResult.size_change) > 0 ? '+' : ''}${formatSize(Math.abs(Number(diffResult.size_change)))}`} />
                      <div style={{ marginTop: 12, padding: 16, background: 'var(--bg-primary)', borderRadius: 8, fontFamily: "'JetBrains Mono', monospace", fontSize: 13 }}>
                        <div style={{ color: 'var(--danger)' }}>- {(diffResult.chunks_removed as string[])?.length || 0} chunks removed</div>
                        <div style={{ color: 'var(--success)' }}>+ {(diffResult.chunks_added as string[])?.length || 0} chunks added</div>
                        <div style={{ color: 'var(--text-muted)' }}>  {(diffResult.chunks_unchanged as string[])?.length || 0} chunks unchanged</div>
                      </div>
                    </>
                  )}
                </div>
              ) : (
                <div style={{ textAlign: 'center', padding: 40, color: 'var(--text-muted)' }}>
                  {compareNode ? 'Now click a second node to compare' : 'Select a node and click "Compare With..." to see diffs'}
                </div>
              )}
            </div>
          </div>

          {/* ── VERSION TIMELINE ── */}
          <div className="card" style={{ marginTop: 20 }}>
            <h2 className="card-title" style={{ marginBottom: 16 }}>Version Timeline</h2>
            <table className="data-table">
              <thead>
                <tr>
                  <th>Node ID</th>
                  <th>File</th>
                  <th>Timestamp</th>
                  <th>Chunks</th>
                  <th>Size</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {nodes.slice(0, 20).map(n => (
                  <tr key={n.node_id} onClick={() => setSelectedNode(n)} style={{ cursor: 'pointer' }}>
                    <td><code style={{ color: 'var(--accent-light)', fontSize: 12 }}>{n.node_id.slice(0, 16)}</code></td>
                    <td style={{ fontSize: 13 }}>{n.file_path.split('/').pop()}</td>
                    <td style={{ fontSize: 13, color: 'var(--text-secondary)' }}>{formatTime(n.timestamp)}</td>
                    <td>{n.chunk_manifest.length}</td>
                    <td>{formatSize(Number(n.metadata.size) || 0)}</td>
                    <td><button className="btn-secondary" style={{ padding: '4px 12px', fontSize: 12 }} onClick={(e) => { e.stopPropagation(); restoreToNode(n); }}>Restore</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
}

function DetailRow({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <div style={{ display: 'flex', justifyContent: 'space-between', padding: '6px 0', borderBottom: '1px solid var(--border)' }}>
      <span style={{ color: 'var(--text-muted)', fontSize: 13 }}>{label}</span>
      <span style={{ fontSize: 13, fontWeight: 500, fontFamily: mono ? "'JetBrains Mono', monospace" : 'inherit', color: mono ? 'var(--accent-light)' : 'var(--text-primary)', maxWidth: '60%', textAlign: 'right', wordBreak: 'break-all' }}>{value}</span>
    </div>
  );
}
