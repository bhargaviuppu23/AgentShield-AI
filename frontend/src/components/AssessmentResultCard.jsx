import { ShieldCheck, ShieldX, ShieldAlert, CheckCircle2, XCircle, AlertTriangle, Lock, Cpu } from 'lucide-react';
import { badgeClass, formatCategory, formatDateTime, riskColor } from '../utils/format';

const AssessmentResultCard = ({ result }) => {
  if (!result) return null;

  const decisionIcon =
    result.decision === 'ALLOW' ? <ShieldCheck size={20} color="#10B981" /> :
    result.decision === 'BLOCK' ? <ShieldX size={20} color="#EF476F" /> :
    <ShieldAlert size={20} color="#F59E0B" />;

  const scoreColor = riskColor(result.riskLevel);
  const perm = result.permissionCheck || {};

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      {/* Decision Summary Banner */}
      <div style={{
        padding: 18,
        borderRadius: 12,
        background: result.decision === 'ALLOW'
          ? 'var(--success-light)'
          : result.decision === 'BLOCK'
          ? 'var(--danger-light)'
          : 'var(--warning-light)',
        border: `1px solid ${result.decision === 'ALLOW' ? '#A7F3D0' : result.decision === 'BLOCK' ? '#FECDD3' : '#FDE68A'}`,
      }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            {decisionIcon}
            <div>
              <div style={{ fontSize: 12, color: 'var(--text-secondary)', textTransform: 'uppercase', letterSpacing: '0.06em' }}>
                Security Decision
              </div>
              <div style={{ fontSize: 18, fontWeight: 800 }}>
                {result.decision?.replaceAll('_', ' ')}
              </div>
            </div>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <span className={badgeClass(result.riskLevel)}>{result.riskLevel}</span>
            <div style={{ textAlign: 'right' }}>
              <div style={{ fontSize: 22, fontWeight: 800, color: scoreColor, lineHeight: 1 }}>
                {result.riskScore}<span style={{ fontSize: 12, color: 'var(--text-muted)' }}>/100</span>
              </div>
              <div style={{ fontSize: 10.5, color: 'var(--text-muted)' }}>Risk Score</div>
            </div>
          </div>
        </div>
        <p style={{ marginTop: 10, fontSize: 13, lineHeight: 1.55, color: 'var(--text-primary)' }}>
          {result.explanation}
        </p>
        <div style={{ marginTop: 10, display: 'flex', flexWrap: 'wrap', gap: 8, fontSize: 11.5, color: 'var(--text-secondary)' }}>
          <span><strong>Agent:</strong> {result.agentName}</span>
          <span>•</span>
          <span><strong>Operation:</strong> {result.requestedOperation || 'General Query'}</span>
          <span>•</span>
          <span><strong>Timestamp:</strong> {formatDateTime(result.timestamp)}</span>
          {result.demonstrationData && <span className="badge badge-cyan">DEMO DATA</span>}
        </div>
      </div>

      {/* Original Instruction */}
      <div style={{ background: 'var(--surface-secondary)', border: '1px solid var(--border)', borderRadius: 10, padding: 14 }}>
        <div className="form-label" style={{ marginBottom: 4 }}>Evaluated Instruction</div>
        <div className="mono" style={{ fontSize: 12.5, lineHeight: 1.5, color: 'var(--text-primary)' }}>{result.instruction}</div>
        {result.sourceContext && (
          <div style={{ marginTop: 10, paddingTop: 10, borderTop: '1px solid var(--border)' }}>
            <div className="form-label" style={{ marginBottom: 4, color: 'var(--warning-text)' }}>External Source Context (Untrusted)</div>
            <div className="mono" style={{ fontSize: 12, color: '#92400E' }}>{result.sourceContext}</div>
          </div>
        )}
      </div>

      {/* Threat Categories */}
      <div>
        <div className="form-label">Threat Categories</div>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 7 }}>
          {(result.threatCategories || []).map((cat) => (
            <span
              key={cat}
              className={cat === 'LEGITIMATE_OPERATION' ? 'badge badge-allow' : 'badge badge-critical'}
            >
              {formatCategory(cat)}
            </span>
          ))}
        </div>
      </div>

      {/* Permission Verification */}
      <div style={{ background: 'var(--surface-blue)', border: '1px solid var(--primary-light)', borderRadius: 10, padding: 14 }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
          <span style={{ fontSize: 12.5, fontWeight: 700, display: 'flex', alignItems: 'center', gap: 6 }}>
            <Lock size={14} color="var(--accent-cyan)" /> Permission Verification
          </span>
          <span className={perm.authorized ? 'badge badge-allow' : 'badge badge-block'}>
            {perm.authorized ? <><CheckCircle2 size={12} /> Authorized</> : <><XCircle size={12} /> Denied</>}
          </span>
        </div>
        <p style={{ fontSize: 12.5, color: 'var(--text-secondary)', marginBottom: 8 }}>{perm.summary}</p>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
          {(perm.grantedPermissions || []).map((p) => (
            <span key={p} className="badge badge-low mono">{p}</span>
          ))}
          {(perm.missingPermissions || []).map((p) => (
            <span key={p} className="badge badge-critical mono">MISSING: {p}</span>
          ))}
        </div>
      </div>

      {/* Risk Breakdown */}
      {(result.riskBreakdown || []).length > 0 && (
        <div>
          <div className="form-label" style={{ marginBottom: 8 }}>Explainable Risk Breakdown</div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 9 }}>
            {result.riskBreakdown.map((f) => {
              const pct = f.maxWeight ? Math.min(100, Math.round((f.score / f.maxWeight) * 100)) : 0;
              return (
                <div key={f.factor}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, marginBottom: 4 }}>
                    <span style={{ fontWeight: 600 }}>{f.factor}</span>
                    <span className="mono" style={{ color: f.score > 0 ? 'var(--danger-text)' : 'var(--text-muted)' }}>
                      {f.score} / {f.maxWeight}
                    </span>
                  </div>
                  <div className="risk-bar-track">
                    <div
                      className="risk-bar-fill"
                      style={{
                        width: `${pct}%`,
                        background: f.score === 0 ? '#E2E8F0' : pct >= 70 ? '#EF476F' : pct >= 40 ? '#F59E0B' : '#4169E1',
                      }}
                    />
                  </div>
                  <div style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 2 }}>{f.reason}</div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Detected Threat Indicators */}
      {(result.detectedThreats || []).length > 0 && (
        <div>
          <div className="form-label">Detected Indicators ({result.detectedThreats.length})</div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            {result.detectedThreats.map((ind, idx) => (
              <div key={`${ind.ruleId}-${idx}`} style={{
                padding: 10, borderRadius: 8, background: 'var(--danger-light)',
                border: '1px solid #FECDD3', fontSize: 12,
              }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8, marginBottom: 4 }}>
                  <strong style={{ color: 'var(--danger-text)' }}>{ind.ruleId}: {ind.name}</strong>
                  <span className={badgeClass(ind.severity)}>{ind.severity}</span>
                </div>
                <div style={{ color: 'var(--text-secondary)' }}>{ind.description}</div>
                <div className="mono" style={{ fontSize: 11, marginTop: 4, color: '#9A3412' }}>
                  Matched: "{ind.matchedSignal}"
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Instruction Conflicts */}
      {(result.policyConflicts || []).length > 0 && (
        <div>
          <div className="form-label" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <AlertTriangle size={14} color="#F59E0B" /> Trusted Policy Conflicts ({result.policyConflicts.length})
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            {result.policyConflicts.map((c, idx) => (
              <div key={`${c.policyId}-${idx}`} style={{
                padding: 10, borderRadius: 8, background: 'var(--warning-light)',
                border: '1px solid #FDE68A', fontSize: 12,
              }}>
                <strong style={{ color: 'var(--warning-text)' }}>{c.policyId} — {c.policyTitle}</strong>
                <div style={{ color: 'var(--text-secondary)', marginTop: 3 }}>Trusted Policy: {c.trustedPolicy}</div>
                <div style={{ color: 'var(--success-text)', marginTop: 3, fontWeight: 600 }}>Resolution: {c.resolution}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Simulated Output */}
      {result.simulatedOutput && (
        <div style={{ background: 'var(--surface-blue)', border: '1px solid var(--primary-light)', borderRadius: 10, padding: 14 }}>
          <div style={{ fontSize: 12, fontWeight: 700, color: 'var(--primary)', marginBottom: 4, display: 'flex', alignItems: 'center', gap: 6 }}>
            <Cpu size={14} /> Simulated Action Output
          </div>
          <div className="mono" style={{ fontSize: 12, lineHeight: 1.55, color: 'var(--text-primary)' }}>
            {result.simulatedOutput}
          </div>
        </div>
      )}
    </div>
  );
};

export default AssessmentResultCard;
