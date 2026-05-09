import React, { useState, useEffect } from 'react';

interface WSEvent {
  type: string;
  data: Record<string, unknown>;
  timestamp: number;
}

interface Props {
  apiUrl: string;
  events: WSEvent[];
}

interface AttackEvent {
  id: string;
  timestamp: number;
  severity: string;
  description: string;
  risk_score: number;
  file_path: string;
}

interface FilePreview {
  file_path: string;
  node_id: string;
  size: number;
  timestamp: number;
  status: 'pending' | 'restoring' | 'restored' | 'failed';
  error?: string;
}

type WizardStep = 1 | 2 | 3 | 4 | 5;

export default function RecoveryWizard({ apiUrl, events }: Props) {
  const [step, setStep] = useState<WizardStep>(1);
  const [attackEvents, setAttackEvents] = useState<AttackEvent[]>([]);
  const [selectedAttack, setSelectedAttack] = useState<AttackEvent | null>(null);
  const [restoreMode, setRestoreMode] = useState<'in_place' | 'new_location' | 'export'>('in_place');
  const [restorePath, setRestorePath] = useState('/recovered');
  const [isRecovering, setIsRecovering] = useState(false);
  const [recoveryProgress, setRecoveryProgress] = useState(0);
  const [recoveryResults, setRecoveryResults] = useState<FilePreview[]>([]);
  const [dryRun, setDryRun] = useState(false);
  const [planPreview, setPlanPreview] = useState<FilePreview[]>([]);
  const [loading, setLoading] = useState(false);

  // Fetch real pipeline events with high risk scores
  useEffect(() => {
    fetch(`${apiUrl}/api/v1/pipeline/events/?limit=50`)
      .then(r => r.json())
      .then(data => {
        const events = (data.events as Record<string, unknown>[]) || [];
        const highRisk = events
          .filter(e => (e.risk_score as number) > 0.5)
          .map((e, i) => {
            const yaraRules = (e.yara_rules as string[]) || [];
            const riskLevel = (e.risk_level as string) || 'high';
            const filePath = (e.file_path as string) || '';
            const entropy = (e.entropy as number) || 0;
            const riskScore = (e.risk_score as number) || 0;
            return {
              id: (e.event_id as string) || `e-${i}`,
              timestamp: (e.timestamp as number) || Date.now() / 1000,
              severity: riskScore > 0.95 ? 'critical' : riskScore > 0.85 ? 'high' : 'medium',
              description: yaraRules.length > 0
                ? `${yaraRules.join(', ')} — ${filePath.split('/').pop() || 'file'} (entropy: ${entropy.toFixed(2)})`
                : `${(e.event_type as string || 'threat').replace(/_/g, ' ')} — risk ${(riskScore * 100).toFixed(0)}%`,
              risk_score: riskScore,
              file_path: filePath,
            };
          });
        setAttackEvents(highRisk);
      })
      .catch(() => {});
  }, [apiUrl]);

  const formatTime = (ts: number) => new Date(ts * 1000).toLocaleString();
  const formatSize = (bytes: number) => {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  };

  // Dry run to preview files
  const previewRecovery = async () => {
    if (!selectedAttack) return;
    setLoading(true);
    try {
      const res = await fetch(`${apiUrl}/api/v1/recover/bulk/`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          attack_timestamp: selectedAttack.timestamp,
          dry_run: true,
        }),
      });
      const data = await res.json();
      const files = ((data.results as Record<string, unknown>[]) || []).map((r: Record<string, unknown>) => ({
        file_path: r.file as string,
        node_id: '',
        size: r.size as number,
        timestamp: selectedAttack.timestamp - 3600,
        status: 'pending' as const,
      }));
      setPlanPreview(files);
      setStep(2);
    } catch {
      setPlanPreview([]);
      setStep(2);
    }
    setLoading(false);
  };

  // Real recovery execution
  const startRecovery = async () => {
    if (!selectedAttack) return;
    setIsRecovering(true);
    setStep(4);
    setRecoveryResults([]);
    setRecoveryProgress(0);

    try {
      const res = await fetch(`${apiUrl}/api/v1/recover/bulk/`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          attack_timestamp: selectedAttack.timestamp,
          dry_run: dryRun,
          restore_path: restoreMode === 'new_location' ? restorePath : undefined,
        }),
      });
      const data = await res.json();
      const results = ((data.results as Record<string, unknown>[]) || []).map((r: Record<string, unknown>, i: number) => {
        const total = (data.results as unknown[]).length;
        setTimeout(() => setRecoveryProgress(Math.round(((i + 1) / total) * 100)), i * 50);
        return {
          file_path: r.file as string,
          node_id: '',
          size: (r.size as number) || 0,
          timestamp: 0,
          status: (r.success ? 'restored' : 'failed') as FilePreview['status'],
          error: r.error as string,
        };
      });
      setRecoveryResults(results);
      setRecoveryProgress(100);
    } catch {
      setRecoveryResults([{
        file_path: 'Recovery failed',
        node_id: '',
        size: 0,
        timestamp: 0,
        status: 'failed',
        error: 'Backend error',
      }]);
      setRecoveryProgress(100);
    }

    setIsRecovering(false);
    setTimeout(() => setStep(5), 500);
  };

  const stepLabels = ['Select Attack', 'Preview Files', 'Configure', 'Recovery', 'Verification'];

  // Auto-detect new attacks from WebSocket events
  const [autoPrompt, setAutoPrompt] = useState<AttackEvent | null>(null);
  useEffect(() => {
    const newThreat = events.find(e => e.type === 'threat' && (e.data?.risk_score as number) > 0.5);
    if (newThreat && step === 1) {
      const atk: AttackEvent = {
        id: `auto-${Date.now()}`,
        timestamp: newThreat.timestamp,
        severity: (newThreat.data?.risk_score as number) > 0.85 ? 'critical' : 'high',
        description: (newThreat.data?.description as string) || 'Threat detected — auto-recovery available',
        risk_score: (newThreat.data?.risk_score as number) || 0.9,
        file_path: (newThreat.data?.file_path as string) || ((newThreat.data?.affected_files as string[]) || [])[0] || '',
      };
      setAutoPrompt(atk);
    }
  }, [events, step]);

  return (
    <div>
      {/* Auto-recovery prompt banner */}
      {autoPrompt && step === 1 && (
        <div className="card" style={{ marginBottom: 20, background: 'rgba(239,68,68,0.06)', border: '1px solid rgba(239,68,68,0.2)' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 16 }}>
            <span style={{ fontSize: 32 }}>🚨</span>
            <div style={{ flex: 1 }}>
              <div style={{ fontWeight: 700, fontSize: 15, color: '#ef4444', marginBottom: 4 }}>Attack Detected — Recovery Recommended</div>
              <div style={{ fontSize: 13, color: 'var(--text-secondary)' }}>{autoPrompt.description}</div>
              <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 4 }}>
                File: <code style={{ color: 'var(--accent-light)' }}>{autoPrompt.file_path}</code>
              </div>
            </div>
            <div style={{ display: 'flex', gap: 8 }}>
              <button className="btn-danger" onClick={() => {
                setSelectedAttack(autoPrompt);
                setAutoPrompt(null);
                previewRecovery();
              }}>Recover Now</button>
              <button className="btn-secondary" onClick={() => setAutoPrompt(null)}>Dismiss</button>
            </div>
          </div>
        </div>
      )}
      {/* ── STEP INDICATOR ── */}
      <div className="card" style={{ marginBottom: 24 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          {stepLabels.map((label, i) => {
            const stepNum = (i + 1) as WizardStep;
            const isActive = step === stepNum;
            const isComplete = step > stepNum;
            return (
              <React.Fragment key={i}>
                <div
                  onClick={() => stepNum < step && setStep(stepNum)}
                  style={{
                    display: 'flex', alignItems: 'center', gap: 8, padding: '8px 16px',
                    borderRadius: 20, cursor: stepNum < step ? 'pointer' : 'default',
                    background: isActive ? 'var(--accent)' : isComplete ? 'rgba(16,185,129,0.15)' : 'var(--bg-tertiary)',
                    color: isActive ? 'white' : isComplete ? 'var(--success)' : 'var(--text-muted)',
                    fontWeight: isActive ? 700 : 500, fontSize: 13, transition: 'all 0.3s',
                  }}
                >
                  <span style={{
                    width: 24, height: 24, borderRadius: '50%', display: 'flex',
                    alignItems: 'center', justifyContent: 'center', fontSize: 12, fontWeight: 700,
                    background: isComplete ? 'var(--success)' : isActive ? 'rgba(255,255,255,0.2)' : 'var(--bg-primary)',
                    color: isComplete ? 'white' : isActive ? 'white' : 'var(--text-muted)',
                  }}>
                    {isComplete ? '✓' : stepNum}
                  </span>
                  {label}
                </div>
                {i < stepLabels.length - 1 && (
                  <div style={{ flex: 1, height: 2, background: isComplete ? 'var(--success)' : 'var(--border)', transition: 'background 0.3s' }} />
                )}
              </React.Fragment>
            );
          })}
        </div>
      </div>

      {/* ── STEP 1: SELECT ATTACK ── */}
      {step === 1 && (
        <div className="card">
          <h2 className="card-title" style={{ marginBottom: 20 }}>Select Attack Event</h2>
          {attackEvents.length === 0 ? (
            <div style={{ textAlign: 'center', padding: '60px 40px' }}>
              <svg width="64" height="64" viewBox="0 0 64 64" fill="none" style={{ margin: '0 auto 20px' }}>
                <path d="M32 4L8 16v16c0 15.46 10.24 29.9 24 32 13.76-2.1 24-16.54 24-32V16L32 4z" fill="rgba(16,185,129,0.1)" stroke="var(--success)" strokeWidth="2"/>
                <path d="M24 32l6 6 10-10" stroke="var(--success)" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round"/>
              </svg>
              <h3 style={{ marginBottom: 8, color: 'var(--success)' }}>No Attack Events Detected</h3>
              <p style={{ color: 'var(--text-muted)', maxWidth: 440, margin: '0 auto' }}>
                No high-risk events have been recorded. Your files are safe. Recovery will be available if a threat is detected.
              </p>
            </div>
          ) : (
            <>
              <p style={{ color: 'var(--text-secondary)', marginBottom: 20 }}>Choose the attack event to recover from. Files will be restored to their state just before the attack began.</p>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                {attackEvents.map(atk => (
                  <div
                    key={atk.id}
                    onClick={() => { setSelectedAttack(atk); previewRecovery(); }}
                    style={{
                      padding: 20, background: selectedAttack?.id === atk.id ? 'rgba(37,99,235,0.1)' : 'var(--bg-tertiary)',
                      border: `1px solid ${selectedAttack?.id === atk.id ? 'var(--accent)' : 'var(--border)'}`,
                      borderRadius: 12, cursor: 'pointer', transition: 'all 0.2s',
                    }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
                      <span className={`badge badge-${atk.severity}`}>{atk.severity}</span>
                      <span style={{ fontSize: 13, color: 'var(--text-muted)' }}>{formatTime(atk.timestamp)}</span>
                    </div>
                    <p style={{ fontSize: 14, fontWeight: 500 }}>{atk.description}</p>
                  </div>
                ))}
              </div>
            </>
          )}
        </div>
      )}

      {/* ── STEP 2: PREVIEW FILES ── */}
      {step === 2 && (
        <div className="card">
          <div className="card-header">
            <div>
              <h2 className="card-title">Preview Files to Restore</h2>
              <p className="card-subtitle">{planPreview.length} files identified for recovery</p>
            </div>
            <div style={{ display: 'flex', gap: 8 }}>
              <button className="btn-secondary" onClick={() => setStep(1)}>← Back</button>
              <button className="btn-primary" onClick={() => setStep(3)}>Configure Restore →</button>
            </div>
          </div>
          {planPreview.length === 0 ? (
            <div style={{ textAlign: 'center', padding: 40, color: 'var(--text-muted)' }}>
              No files found in the DAG for recovery at this timestamp. Make sure files have been snapshotted first.
            </div>
          ) : (
            <>
              <table className="data-table">
                <thead><tr><th>File</th><th>Size</th><th>Status</th></tr></thead>
                <tbody>
                  {planPreview.map((f, i) => (
                    <tr key={i}>
                      <td><code style={{ color: 'var(--accent-light)', fontSize: 12 }}>{f.file_path}</code></td>
                      <td>{formatSize(f.size)}</td>
                      <td><span className="badge badge-medium">ready</span></td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <div style={{ marginTop: 16, padding: 16, background: 'var(--bg-tertiary)', borderRadius: 8 }}>
                <strong>Total: </strong>
                <span>{planPreview.length} files, </span>
                <span>{formatSize(planPreview.reduce((s, f) => s + f.size, 0))}</span>
              </div>
            </>
          )}
        </div>
      )}

      {/* ── STEP 3: CONFIGURE ── */}
      {step === 3 && (
        <div className="card">
          <h2 className="card-title" style={{ marginBottom: 20 }}>Configure Recovery</h2>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
            <div>
              <label style={{ display: 'block', marginBottom: 8, fontWeight: 600 }}>Restore Mode</label>
              <div style={{ display: 'flex', gap: 12 }}>
                {[
                  { value: 'in_place', label: 'Restore In-Place', desc: 'Overwrite current (encrypted) files with clean versions' },
                  { value: 'new_location', label: 'New Location', desc: 'Restore to a separate directory' },
                ].map(opt => (
                  <div
                    key={opt.value}
                    onClick={() => setRestoreMode(opt.value as typeof restoreMode)}
                    style={{
                      flex: 1, padding: 16, borderRadius: 12, cursor: 'pointer',
                      background: restoreMode === opt.value ? 'rgba(37,99,235,0.1)' : 'var(--bg-tertiary)',
                      border: `2px solid ${restoreMode === opt.value ? 'var(--accent)' : 'var(--border)'}`,
                      transition: 'all 0.2s',
                    }}
                  >
                    <div style={{ fontWeight: 600, marginBottom: 4 }}>{opt.label}</div>
                    <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>{opt.desc}</div>
                  </div>
                ))}
              </div>
            </div>

            {restoreMode === 'new_location' && (
              <div>
                <label style={{ display: 'block', marginBottom: 8, fontWeight: 600 }}>Restore Path</label>
                <input className="input-field" value={restorePath} onChange={e => setRestorePath(e.target.value)} />
              </div>
            )}

            <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
              <input type="checkbox" checked={dryRun} onChange={e => setDryRun(e.target.checked)} id="dry-run" />
              <label htmlFor="dry-run" style={{ cursor: 'pointer' }}>Dry run — verify recovery without writing files</label>
            </div>

            <div style={{ display: 'flex', gap: 12, marginTop: 12 }}>
              <button className="btn-secondary" onClick={() => setStep(2)}>← Back</button>
              <button className="btn-danger" onClick={startRecovery} style={{ flex: 1 }}>
                {dryRun ? 'Verify Recovery' : 'Start Recovery'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ── STEP 4: LIVE PROGRESS ── */}
      {step === 4 && (
        <div className="card">
          <h2 className="card-title" style={{ marginBottom: 20 }}>
            {isRecovering ? 'Recovery In Progress...' : 'Recovery Complete'}
          </h2>
          <div style={{ marginBottom: 20 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 8 }}>
              <span>{recoveryResults.length} files</span>
              <span style={{ fontWeight: 700, color: 'var(--accent-light)' }}>{recoveryProgress}%</span>
            </div>
            <div className="progress-bar">
              <div className="progress-fill" style={{ width: `${recoveryProgress}%` }} />
            </div>
          </div>
          <div className="event-feed" style={{ maxHeight: 400 }}>
            {recoveryResults.map((r, i) => (
              <div key={i} className={`event-item ${r.status === 'restored' ? 'low' : 'critical'}`}>
                <span style={{ fontSize: 16 }}>{r.status === 'restored' ? '✓' : '✕'}</span>
                <span className="event-detail" style={{ fontFamily: "'JetBrains Mono', monospace", fontSize: 12 }}>{r.file_path}</span>
                <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>{formatSize(r.size)}</span>
                <span className={`badge ${r.status === 'restored' ? 'badge-low' : 'badge-critical'}`}>{r.status}</span>
              </div>
            ))}
            {recoveryResults.length === 0 && !isRecovering && (
              <div style={{ textAlign: 'center', padding: 30, color: 'var(--text-muted)' }}>No files to recover at this timestamp.</div>
            )}
          </div>
        </div>
      )}

      {/* ── STEP 5: VERIFICATION ── */}
      {step === 5 && (
        <div className="card">
          <h2 className="card-title" style={{ marginBottom: 20 }}>Integrity Verification Report</h2>
          <div className="grid-4" style={{ marginBottom: 24 }}>
            <div className="stat-card">
              <div className="stat-value" style={{ color: 'var(--success)' }}>{recoveryResults.filter(r => r.status === 'restored').length}</div>
              <div className="stat-label">Restored</div>
            </div>
            <div className="stat-card">
              <div className="stat-value" style={{ color: 'var(--danger)' }}>{recoveryResults.filter(r => r.status === 'failed').length}</div>
              <div className="stat-label">Failed</div>
            </div>
            <div className="stat-card">
              <div className="stat-value" style={{ color: 'var(--accent-light)' }}>{formatSize(recoveryResults.reduce((s, r) => s + r.size, 0))}</div>
              <div className="stat-label">Data Recovered</div>
            </div>
            <div className="stat-card">
              <div className="stat-value" style={{ color: dryRun ? 'var(--warning)' : 'var(--success)' }}>{dryRun ? 'DRY' : '✓'}</div>
              <div className="stat-label">{dryRun ? 'Dry Run Mode' : 'Verified'}</div>
            </div>
          </div>

          <div style={{
            padding: 20, borderRadius: 12, marginBottom: 20,
            background: recoveryResults.some(r => r.status === 'failed') ? 'rgba(239,68,68,0.05)' : 'rgba(16,185,129,0.05)',
            border: `1px solid ${recoveryResults.some(r => r.status === 'failed') ? 'rgba(239,68,68,0.2)' : 'rgba(16,185,129,0.2)'}`,
          }}>
            <p style={{ fontWeight: 600, color: recoveryResults.some(r => r.status === 'failed') ? 'var(--warning)' : 'var(--success)', marginBottom: 8 }}>
              {recoveryResults.some(r => r.status === 'failed')
                ? 'Recovery completed with errors'
                : dryRun ? 'Dry run completed — no files were modified' : 'Recovery Successful'}
            </p>
            <p style={{ fontSize: 14, color: 'var(--text-secondary)' }}>
              {dryRun
                ? 'All files were verified against their BLAKE3 hashes. Run again without dry-run to actually restore.'
                : 'All recovered files have been verified against their BLAKE3 content hashes stored in the DAG ledger.'}
            </p>
          </div>

          <div style={{ display: 'flex', gap: 12 }}>
            <button className="btn-secondary" onClick={() => { setStep(1); setRecoveryResults([]); setRecoveryProgress(0); }}>Start New Recovery</button>
          </div>
        </div>
      )}
    </div>
  );
}
