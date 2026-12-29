import { useCallback, useEffect, useState } from 'react';
import { ClipboardCheck, CheckCircle2, XCircle, Clock, ShieldX, RefreshCw } from 'lucide-react';
import { approvalsApi, extractErrorMessage } from '../services/api';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import LoadingState from '../components/LoadingState';
import { badgeClass, formatDateTime, riskColor } from '../utils/format';

const ApprovalsPage = () => {
  const { isAdmin } = useAuth();
  const toast = useToast();
  const [items, setItems] = useState([]);
  const [filter, setFilter] = useState('');
  const [loading, setLoading] = useState(true);
  const [noteById, setNoteById] = useState({});
  const [busyId, setBusyId] = useState('');

  const load = useCallback(async () => {
    try {
      const res = await approvalsApi.list(filter || undefined);
      setItems(res.data || []);
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [filter, toast]);

  useEffect(() => { load(); }, [load]);

  const handleAction = async (req, approve) => {
    setBusyId(req.id);
    try {
      if (approve) {
        await approvalsApi.approve(req.id, noteById[req.id] || '');
        toast.success(`Approved & executed '${req.toolId}' after permission re-validation.`);
      } else {
        await approvalsApi.reject(req.id, noteById[req.id] || '');
        toast.info(`Rejected '${req.toolId}'.`);
      }
      await load();
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setBusyId('');
    }
  };

  if (loading) return <LoadingState message="Loading approval requests..." />;

  const pendingCount = items.filter((i) => i.status === 'PENDING').length;

  return (
    <div>
      <div className="banner banner-info">
        <span>
          <strong>Zero-Trust Safeguard:</strong> Approving a request re-validates agent active status and MongoDB permissions before execution. Blocked malicious or CRITICAL-risk calls can never be executed through approval.
        </span>
        {!isAdmin && <span className="badge badge-warning">ADMIN required to approve/reject</span>}
      </div>

      <div className="panel">
        <div className="panel-header">
          <div>
            <div className="panel-title"><ClipboardCheck size={17} color="var(--accent-cyan)" /> Human-in-the-Loop Approval Centre ({pendingCount} Pending)</div>
            <div className="panel-subtitle">Sensitive operations pause here until reviewed or expired</div>
          </div>
          <div style={{ display: 'flex', gap: 8 }}>
            <select className="select" style={{ minWidth: 145 }} value={filter} onChange={(e) => setFilter(e.target.value)}>
              <option value="">All Statuses</option>
              <option value="PENDING">PENDING</option>
              <option value="APPROVED">APPROVED</option>
              <option value="REJECTED">REJECTED</option>
              <option value="EXPIRED">EXPIRED</option>
            </select>
            <button className="btn btn-secondary btn-sm" onClick={load}><RefreshCw size={13} /> Refresh</button>
          </div>
        </div>

        {items.length === 0 ? (
          <div style={{ textAlign: 'center', padding: 36, color: 'var(--text-muted)' }}>
            No approval requests found. Trigger a sensitive tool like <span className="mono">notification_simulator</span> from the AI Workspace or Gateway Monitor.
          </div>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            {items.map((req) => (
              <div key={req.id} style={{ padding: 16, borderRadius: 12, background: 'var(--bg-input)', border: '1px solid var(--border-subtle)' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10 }}>
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                      <strong className="mono" style={{ fontSize: 13.5 }}>{req.toolId}</strong>
                      <span style={{ fontSize: 12.5, color: 'var(--text-secondary)' }}>by {req.agentName}</span>
                    </div>
                    <div style={{ fontSize: 11.5, color: 'var(--text-muted)', marginTop: 3 }}>
                      Requested by {req.requestedByUser} · Created {formatDateTime(req.createdAt)} · Expires {formatDateTime(req.expiresAt)}
                    </div>
                  </div>
                  <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
                    <span className="mono" style={{ fontWeight: 700, color: riskColor(req.riskLevel) }}>Risk {req.riskScore}</span>
                    <span className={badgeClass(req.status === 'APPROVED' ? 'allow' : req.status === 'PENDING' ? 'medium' : 'critical')}>{req.status}</span>
                  </div>
                </div>

                <div style={{ fontSize: 13, marginTop: 10 }}>{req.reason}</div>
                <div className="mono" style={{ fontSize: 11, color: 'var(--text-primary)', marginTop: 6, padding: 10, background: 'var(--surface-secondary)', border: '1px solid var(--border)', borderRadius: 8 }}>
                  Arguments: {JSON.stringify(req.arguments || {})}
                </div>

                {req.maliciousBlock && (
                  <div className="banner banner-error" style={{ marginTop: 10, marginBottom: 0 }}>
                    <span style={{ display: 'flex', alignItems: 'center', gap: 6 }}><ShieldX size={15} /> Permanently blocked malicious action — cannot be approved.</span>
                  </div>
                )}

                {req.status === 'PENDING' && isAdmin && !req.maliciousBlock && (
                  <div style={{ display: 'flex', gap: 10, marginTop: 12, alignItems: 'center', flexWrap: 'wrap' }}>
                    <input
                      className="input"
                      style={{ flex: 1, minWidth: 220 }}
                      placeholder="Optional reviewer decision note..."
                      value={noteById[req.id] || ''}
                      onChange={(e) => setNoteById((prev) => ({ ...prev, [req.id]: e.target.value }))}
                    />
                    <button className="btn btn-danger btn-sm" disabled={busyId === req.id} onClick={() => handleAction(req, false)}>
                      <XCircle size={14} /> Reject
                    </button>
                    <button className="btn btn-success btn-sm" disabled={busyId === req.id} onClick={() => handleAction(req, true)}>
                      <CheckCircle2 size={14} /> Approve & Execute
                    </button>
                  </div>
                )}

                {req.status !== 'PENDING' && (
                  <div style={{ fontSize: 11.5, color: 'var(--text-muted)', marginTop: 10, display: 'flex', alignItems: 'center', gap: 6 }}>
                    <Clock size={12} /> Decided by <strong>{req.decidedBy || 'System'}</strong> at {formatDateTime(req.decidedAt)} — {req.decisionNote}
                  </div>
                )}

                {(req.auditHistory || []).length > 0 && (
                  <div style={{ marginTop: 10, paddingTop: 8, borderTop: '1px solid var(--border-muted)' }}>
                    <div style={{ fontSize: 10.5, fontWeight: 700, color: 'var(--text-muted)', marginBottom: 4, textTransform: 'uppercase' }}>
                      Approval Audit Trail ({req.auditHistory.length})
                    </div>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
                      {req.auditHistory.map((h, i) => (
                        <div key={i} className="mono" style={{ fontSize: 10.5, color: 'var(--text-secondary)' }}>
                          [{formatDateTime(h.timestamp)}] <strong>{h.action}</strong> ({h.actor}): {h.note}
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};

export default ApprovalsPage;
