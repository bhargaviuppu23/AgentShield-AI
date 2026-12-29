import { useCallback, useEffect, useState } from 'react';
import { Bell, CheckCircle, CheckCheck, Eye, RefreshCw } from 'lucide-react';
import { alertsApi, interactionsApi, extractErrorMessage } from '../services/api';
import { useToast } from '../context/ToastContext';
import Modal from '../components/Modal';
import LoadingState from '../components/LoadingState';
import AssessmentResultCard from '../components/AssessmentResultCard';
import { badgeClass, formatDateTime, truncate } from '../utils/format';

const AlertsPage = () => {
  const toast = useToast();
  const [alerts, setAlerts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [filters, setFilters] = useState({ search: '', status: '', severity: '' });
  const [selectedAlert, setSelectedAlert] = useState(null);
  const [relatedInteraction, setRelatedInteraction] = useState(null);

  const loadAlerts = useCallback(async () => {
    try {
      const params = {};
      Object.entries(filters).forEach(([k, v]) => { if (v) params[k] = v; });
      const res = await alertsApi.list(params);
      setAlerts(res.data || []);
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [filters, toast]);

  useEffect(() => {
    const t = setTimeout(loadAlerts, 200);
    return () => clearTimeout(t);
  }, [loadAlerts]);

  const handleAcknowledge = async (alert) => {
    try {
      await alertsApi.acknowledge(alert.id);
      toast.info(`Alert "${alert.alertType}" acknowledged.`);
      await loadAlerts();
      if (selectedAlert?.id === alert.id) {
        setSelectedAlert({ ...selectedAlert, status: 'ACKNOWLEDGED' });
      }
    } catch (err) {
      toast.error(extractErrorMessage(err));
    }
  };

  const handleResolve = async (alert) => {
    try {
      await alertsApi.resolve(alert.id);
      toast.success(`Alert "${alert.alertType}" marked RESOLVED.`);
      await loadAlerts();
      if (selectedAlert?.id === alert.id) {
        setSelectedAlert({ ...selectedAlert, status: 'RESOLVED' });
      }
    } catch (err) {
      toast.error(extractErrorMessage(err));
    }
  };

  const openDetails = async (alert) => {
    setSelectedAlert(alert);
    setRelatedInteraction(null);
    if (alert.interactionId) {
      try {
        const res = await interactionsApi.get(alert.interactionId);
        setRelatedInteraction(res.data);
      } catch {
        setRelatedInteraction(null);
      }
    }
  };

  const counts = {
    newCount: alerts.filter((a) => a.status === 'NEW').length,
    ackCount: alerts.filter((a) => a.status === 'ACKNOWLEDGED').length,
    resCount: alerts.filter((a) => a.status === 'RESOLVED').length,
  };

  return (
    <div>
      <div className="grid-3" style={{ marginBottom: 18 }}>
        <div className="kpi-card" style={{ '--kpi-accent': '#ef4444' }}>
          <div className="kpi-label">New Alerts</div>
          <div className="kpi-value" style={{ marginTop: 6 }}>{counts.newCount}</div>
        </div>
        <div className="kpi-card" style={{ '--kpi-accent': '#f59e0b' }}>
          <div className="kpi-label">Acknowledged</div>
          <div className="kpi-value" style={{ marginTop: 6 }}>{counts.ackCount}</div>
        </div>
        <div className="kpi-card" style={{ '--kpi-accent': '#10b981' }}>
          <div className="kpi-label">Resolved</div>
          <div className="kpi-value" style={{ marginTop: 6 }}>{counts.resCount}</div>
        </div>
      </div>

      <div className="panel">
        <div className="panel-header">
          <div>
            <div className="panel-title"><Bell size={17} color="#ef4444" /> Security Alerts ({alerts.length})</div>
            <div className="panel-subtitle">Automatically created whenever policy violations, injections, or permission denials occur</div>
          </div>
          <button className="btn btn-secondary btn-sm" onClick={loadAlerts}>
            <RefreshCw size={14} /> Refresh
          </button>
        </div>

        <div className="toolbar">
          <input
            className="input"
            placeholder="Search alert title, type, agent..."
            value={filters.search}
            onChange={(e) => setFilters({ ...filters, search: e.target.value })}
          />
          <select className="select" value={filters.status} onChange={(e) => setFilters({ ...filters, status: e.target.value })}>
            <option value="">All Statuses</option>
            <option value="NEW">NEW</option>
            <option value="ACKNOWLEDGED">ACKNOWLEDGED</option>
            <option value="RESOLVED">RESOLVED</option>
          </select>
          <select className="select" value={filters.severity} onChange={(e) => setFilters({ ...filters, severity: e.target.value })}>
            <option value="">All Severities</option>
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
          </select>
        </div>

        {loading ? (
          <LoadingState message="Loading security alerts..." />
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Alert Title</th>
                  <th>Severity</th>
                  <th>Agent</th>
                  <th>Status</th>
                  <th>Created</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {alerts.map((a) => (
                  <tr key={a.id}>
                    <td>
                      <div style={{ fontWeight: 600 }}>
                        {truncate(a.title, 44)}
                        {a.demonstrationData && <span className="badge badge-cyan" style={{ marginLeft: 6, fontSize: 9 }}>DEMO</span>}
                      </div>
                      <div style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>{truncate(a.description, 64)}</div>
                    </td>
                    <td><span className={badgeClass(a.severity)}>{a.severity}</span></td>
                    <td>{a.agentName}</td>
                    <td><span className={badgeClass(a.status)}>{a.status}</span></td>
                    <td style={{ fontSize: 11.5, color: 'var(--text-muted)', whiteSpace: 'nowrap' }}>{formatDateTime(a.createdAt)}</td>
                    <td>
                      <div style={{ display: 'flex', gap: 6, flexWrap: 'nowrap' }}>
                        <button className="btn btn-secondary btn-sm" onClick={() => openDetails(a)} title="View alert & related interaction">
                          <Eye size={13} />
                        </button>
                        {a.status === 'NEW' && (
                          <button className="btn btn-warning btn-sm" onClick={() => handleAcknowledge(a)}>
                            <CheckCircle size={13} /> Ack
                          </button>
                        )}
                        {a.status !== 'RESOLVED' && (
                          <button className="btn btn-success btn-sm" onClick={() => handleResolve(a)}>
                            <CheckCheck size={13} /> Resolve
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
                {alerts.length === 0 && (
                  <tr>
                    <td colSpan={6} style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 30 }}>
                      No security alerts match the current filter.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {selectedAlert && (
        <Modal title={selectedAlert.title} onClose={() => setSelectedAlert(null)} width={780}>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
              <span className={badgeClass(selectedAlert.severity)}>{selectedAlert.severity}</span>
              <span className={badgeClass(selectedAlert.status)}>{selectedAlert.status}</span>
              <span className="badge badge-info">{selectedAlert.alertType}</span>
              <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>Created: {formatDateTime(selectedAlert.createdAt)}</span>
            </div>
            <p style={{ fontSize: 13.5, color: 'var(--text-secondary)', lineHeight: 1.55 }}>{selectedAlert.description}</p>
            <div style={{ display: 'flex', gap: 8 }}>
              {selectedAlert.status === 'NEW' && (
                <button className="btn btn-warning btn-sm" onClick={() => handleAcknowledge(selectedAlert)}>
                  <CheckCircle size={14} /> Acknowledge Alert
                </button>
              )}
              {selectedAlert.status !== 'RESOLVED' && (
                <button className="btn btn-success btn-sm" onClick={() => handleResolve(selectedAlert)}>
                  <CheckCheck size={14} /> Resolve Alert
                </button>
              )}
            </div>

            {relatedInteraction && (
              <div style={{ marginTop: 10, paddingTop: 14, borderTop: '1px solid var(--border-subtle)' }}>
                <div className="form-label" style={{ marginBottom: 10 }}>Related Security Interaction</div>
                <AssessmentResultCard result={relatedInteraction} />
              </div>
            )}
          </div>
        </Modal>
      )}
    </div>
  );
};

export default AlertsPage;
