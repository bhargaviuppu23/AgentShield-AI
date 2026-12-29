import { useCallback, useEffect, useState } from 'react';
import { GitBranch, RefreshCw, Clock, ShieldCheck, AlertOctagon, CheckCircle2, UserX } from 'lucide-react';
import { agentsApi, investigationApi, sessionsApi, extractErrorMessage } from '../services/api';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import LoadingState from '../components/LoadingState';
import { badgeClass, formatDateTime, truncate } from '../utils/format';

const InvestigationPage = () => {
  const { isAdmin } = useAuth();
  const toast = useToast();
  const [agents, setAgents] = useState([]);
  const [traces, setTraces] = useState([]);
  const [incidents, setIncidents] = useState([]);
  const [sessionEvents, setSessionEvents] = useState([]);
  const [adminSessions, setAdminSessions] = useState([]);
  const [auditCheck, setAuditCheck] = useState(null);
  const [verifying, setVerifying] = useState(false);
  const [selectedTrace, setSelectedTrace] = useState(null);
  const [loading, setLoading] = useState(true);
  const [filters, setFilters] = useState({ agentId: '', severity: '', decision: '', search: '' });

  const loadTraces = useCallback(async () => {
    try {
      const params = {};
      Object.entries(filters).forEach(([k, v]) => { if (v) params[k] = v; });
      const [trRes, incRes, seRes] = await Promise.all([
        investigationApi.traces(params),
        investigationApi.incidents(),
        sessionsApi.adminEvents().catch(() => ({ data: [] })),
      ]);
      const list = trRes.data || [];
      setTraces(list);
      setIncidents(incRes.data || []);
      setSessionEvents(seRes.data || []);
      if (isAdmin) {
        sessionsApi.adminListAll().then((r) => setAdminSessions(r.data || [])).catch(() => {});
      }
      if (list.length > 0 && !selectedTrace) setSelectedTrace(list[0]);
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [filters, selectedTrace, toast]);

  const handleVerifyAudit = async () => {
    setVerifying(true);
    try {
      const res = await investigationApi.verifyAuditChain();
      setAuditCheck(res.data);
      if (res.data.valid) toast.success(`Audit chain intact (${res.data.totalEntries} entries).`);
      else toast.error(`Audit integrity alert: ${res.data.message}`);
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setVerifying(false);
    }
  };

  const handleResolveIncident = async (id) => {
    try {
      await investigationApi.resolveIncident(id);
      toast.success('Attack-chain incident resolved.');
      await loadTraces();
    } catch (err) {
      toast.error(extractErrorMessage(err));
    }
  };

  useEffect(() => {
    agentsApi.list().then((res) => setAgents(res.data || [])).catch(() => {});
  }, []);

  useEffect(() => {
    const t = setTimeout(loadTraces, 200);
    return () => clearTimeout(t);
  }, [loadTraces]);

  return (
    <div>
      <div className="panel" style={{ marginBottom: 18 }}>
        <div className="panel-header">
          <div>
            <div className="panel-title"><GitBranch size={17} color="var(--accent-cyan)" /> Attack Replay & Incident Investigation</div>
            <div className="panel-subtitle">Inspect ordered, timestamped security timelines across user input, tool interception, detection, risk scoring, and decisions</div>
          </div>
          <div style={{ display: 'flex', gap: 8 }}>
            <button className="btn btn-primary btn-sm" onClick={handleVerifyAudit} disabled={verifying}>
              <ShieldCheck size={14} /> {verifying ? 'Verifying...' : 'Verify SHA-256 Audit Chain'}
            </button>
            <button className="btn btn-secondary btn-sm" onClick={loadTraces}><RefreshCw size={13} /> Refresh</button>
          </div>
        </div>

        <div className="toolbar" style={{ marginBottom: 0 }}>
          <input className="input" placeholder="Search trace, title, agent..." value={filters.search} onChange={(e) => setFilters({ ...filters, search: e.target.value })} />
          <select className="select" value={filters.agentId} onChange={(e) => setFilters({ ...filters, agentId: e.target.value })}>
            <option value="">All Agents</option>
            {agents.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
          </select>
          <select className="select" value={filters.severity} onChange={(e) => setFilters({ ...filters, severity: e.target.value })}>
            <option value="">All Severities</option>
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
          </select>
          <select className="select" value={filters.decision} onChange={(e) => setFilters({ ...filters, decision: e.target.value })}>
            <option value="">All Decisions</option>
            <option value="ALLOW">ALLOW</option>
            <option value="BLOCK">BLOCK</option>
            <option value="REQUIRE_HUMAN_APPROVAL">REQUIRE APPROVAL</option>
          </select>
        </div>
      </div>

      {auditCheck && (
        <div className={`banner ${auditCheck.valid ? 'banner-info' : 'banner-error'}`}>
          <span>
            <strong>{auditCheck.valid ? 'Audit Chain INTACT:' : 'AUDIT TAMPERING DETECTED:'}</strong> {auditCheck.message}{' '}
            <span style={{ fontSize: 11.5, opacity: 0.85 }}>({auditCheck.guaranteeNote})</span>
          </span>
        </div>
      )}

      {sessionEvents.length > 0 && (
        <div className="panel" style={{ marginBottom: 18 }}>
          <div className="panel-header">
            <div className="panel-title"><UserX size={16} color="var(--secondary)" /> Compromised Account & Session Security Events ({sessionEvents.length})</div>
          </div>
          <div className="table-wrap">
            <table className="table">
              <thead><tr><th>Time</th><th>User</th><th>Event</th><th>Severity</th><th>Risk</th><th>Device / IP</th><th>Summary</th></tr></thead>
              <tbody>
                {sessionEvents.slice(0, 15).map((ev) => (
                  <tr key={ev.id}>
                    <td style={{ fontSize: 11.5, whiteSpace: 'nowrap', color: 'var(--text-muted)' }}>{formatDateTime(ev.timestamp)}</td>
                    <td className="mono" style={{ fontSize: 11.5 }}>{ev.userEmail}</td>
                    <td><span className="badge badge-info mono" style={{ fontSize: 9.5 }}>{ev.eventType}</span></td>
                    <td><span className={badgeClass(ev.severity)}>{ev.severity}</span></td>
                    <td className="mono" style={{ fontWeight: 700 }}>{ev.riskScore}</td>
                    <td style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>{ev.deviceLabel || '—'} · {ev.ipAddress || '—'}</td>
                    <td style={{ fontSize: 12, color: 'var(--text-secondary)' }}>{truncate(ev.summary, 68)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {isAdmin && adminSessions.length > 0 && (
        <div className="panel" style={{ marginBottom: 18 }}>
          <div className="panel-header">
            <div className="panel-title">Active & Flagged User Sessions ({adminSessions.length})</div>
          </div>
          <div className="table-wrap">
            <table className="table">
              <thead><tr><th>User</th><th>Role</th><th>Device / IP</th><th>Status</th><th>Risk</th><th>Action</th></tr></thead>
              <tbody>
                {adminSessions.slice(0, 15).map((s) => (
                  <tr key={s.id}>
                    <td className="mono" style={{ fontSize: 11.5 }}>{s.userEmail}</td>
                    <td><span className="badge badge-purple" style={{ fontSize: 9.5 }}>{s.role}</span></td>
                    <td style={{ fontSize: 11.5 }}>{s.deviceLabel} · {s.ipAddress}</td>
                    <td><span className={badgeClass(s.status === 'ACTIVE' ? 'active' : s.status === 'STEP_UP_REQUIRED' ? 'medium' : 'critical')}>{s.status}</span></td>
                    <td className="mono" style={{ fontWeight: 700 }}>{s.riskScore}</td>
                    <td>
                      {s.status !== 'REVOKED' && (
                        <button
                          className="btn btn-danger btn-sm"
                          onClick={async () => {
                            try {
                              await sessionsApi.adminRevokeUserAll(s.userId, 'Admin compromised-account containment');
                              toast.success(`Terminated all active sessions for ${s.userEmail}.`);
                              await loadTraces();
                            } catch (err) {
                              toast.error(extractErrorMessage(err));
                            }
                          }}
                        >
                          Terminate User
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {incidents.length > 0 && (
        <div className="panel" style={{ marginBottom: 18 }}>
          <div className="panel-header">
            <div className="panel-title"><AlertOctagon size={16} color="#EF476F" /> Correlated Attack-Chain Incidents ({incidents.length})</div>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            {incidents.map((inc) => (
              <div key={inc.id} style={{ padding: 12, borderRadius: 10, background: 'var(--danger-light)', border: '1px solid #FECDD3' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
                  <div>
                    <strong>{inc.title}</strong>
                    <span className="badge badge-critical mono" style={{ marginLeft: 8, fontSize: 9.5 }}>{inc.chainType}</span>
                  </div>
                  <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
                    <span className={badgeClass(inc.severity)}>{inc.severity}</span>
                    {inc.resolved ? (
                      <span className="badge badge-resolved">RESOLVED</span>
                    ) : (
                      <button className="btn btn-success btn-sm" onClick={() => handleResolveIncident(inc.id)}>
                        <CheckCircle2 size={13} /> Resolve
                      </button>
                    )}
                  </div>
                </div>
                <div style={{ fontSize: 12.5, color: 'var(--text-secondary)', marginTop: 5 }}>{inc.description}</div>
                <div className="mono" style={{ fontSize: 11, color: 'var(--warning-text)', marginTop: 4 }}>
                  Stages: {(inc.matchedStages || []).join(' → ')} · Session: {inc.sessionId}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {loading ? (
        <LoadingState message="Loading investigation timelines..." />
      ) : traces.length === 0 ? (
        <div className="panel" style={{ textAlign: 'center', padding: 40, color: 'var(--text-muted)' }}>
          No investigation traces recorded yet. Run a session in the AI Workspace or run tests in the Gateway Monitor.
        </div>
      ) : (
        <div className="grid-asymmetric">
          {/* Trace List */}
          <div className="panel">
            <div className="panel-title" style={{ marginBottom: 12 }}>Recorded Traces ({traces.length})</div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 9, maxHeight: 580, overflowY: 'auto' }}>
              {traces.map((tr) => {
                const active = selectedTrace?.traceId === tr.traceId;
                return (
                  <div
                    key={tr.traceId}
                    onClick={() => setSelectedTrace(tr)}
                    style={{
                      padding: 12, borderRadius: 10, cursor: 'pointer',
                      background: active ? 'var(--surface-blue)' : 'var(--bg-input)',
                      border: `1px solid ${active ? 'var(--primary)' : 'var(--border)'}`,
                    }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                      <strong style={{ fontSize: 12.5 }}>{tr.agentName}</strong>
                      <div style={{ display: 'flex', gap: 5 }}>
                        <span className={badgeClass(tr.maxSeverity)} style={{ fontSize: 9 }}>{tr.maxSeverity}</span>
                        {tr.decision !== 'INFO' && <span className={badgeClass(tr.decision)} style={{ fontSize: 9 }}>{tr.decision}</span>}
                      </div>
                    </div>
                    <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 4 }}>{truncate(tr.summary, 66)}</div>
                    <div className="mono" style={{ fontSize: 10.5, color: 'var(--text-muted)', marginTop: 4 }}>
                      {tr.traceId} · {tr.eventCount} events · {formatDateTime(tr.startedAt)}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Step-by-Step Timeline Replay */}
          <div className="panel">
            <div className="panel-title" style={{ marginBottom: 14 }}>
              Timeline Replay — <span className="mono" style={{ color: 'var(--accent-cyan)', fontSize: 13 }}>{selectedTrace?.traceId}</span>
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 0, position: 'relative', paddingLeft: 22 }}>
              <div style={{ position: 'absolute', left: 7, top: 8, bottom: 8, width: 2, background: 'var(--primary-light)' }} />
              {(selectedTrace?.events || []).map((ev, idx) => (
                <div key={ev.id || idx} style={{ position: 'relative', paddingBottom: 14 }}>
                  <div style={{
                    position: 'absolute', left: -20, top: 5, width: 12, height: 12, borderRadius: '50%',
                    background: ev.severity === 'CRITICAL' ? '#8B5CF6' : ev.severity === 'HIGH' ? '#EF476F' : ev.severity === 'MEDIUM' ? '#F59E0B' : '#4169E1',
                    border: '2px solid var(--surface)',
                  }} />
                  <div style={{ padding: 11, borderRadius: 9, background: 'var(--bg-input)', border: '1px solid var(--border-muted)' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
                      <span className="badge badge-info mono" style={{ fontSize: 9.5 }}>{ev.stage}</span>
                      <span style={{ fontSize: 10.5, color: 'var(--text-muted)', display: 'flex', alignItems: 'center', gap: 4 }}>
                        <Clock size={11} /> {formatDateTime(ev.timestamp)}
                      </span>
                    </div>
                    <div style={{ fontWeight: 600, fontSize: 13, marginTop: 6 }}>{ev.title}</div>
                    <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 3 }}>{ev.detail}</div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

export default InvestigationPage;
