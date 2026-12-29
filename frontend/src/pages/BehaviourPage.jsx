import { useCallback, useEffect, useState } from 'react';
import { Radar, CheckCircle, RefreshCw } from 'lucide-react';
import { behaviourApi, extractErrorMessage } from '../services/api';
import { useToast } from '../context/ToastContext';
import LoadingState from '../components/LoadingState';
import { badgeClass, formatDateTime } from '../utils/format';

const BehaviourPage = () => {
  const toast = useToast();
  const [events, setEvents] = useState([]);
  const [baselines, setBaselines] = useState(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    try {
      const [eRes, bRes] = await Promise.all([behaviourApi.events(), behaviourApi.baselines()]);
      setEvents(eRes.data || []);
      setBaselines(bRes.data);
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [toast]);

  useEffect(() => { load(); }, [load]);

  const handleAck = async (ev) => {
    try {
      await behaviourApi.acknowledge(ev.id);
      toast.success('Behaviour anomaly acknowledged.');
      await load();
    } catch (err) {
      toast.error(extractErrorMessage(err));
    }
  };

  if (loading) return <LoadingState message="Analyzing agent behaviour history..." />;

  return (
    <div>
      <div className="banner banner-info">
        <span>{baselines?.note || 'Explainable rule-based and statistical frequency monitoring over persisted MongoDB tool_calls.'}</span>
      </div>

      <div className="grid-3" style={{ marginBottom: 18 }}>
        <div className="kpi-card" style={{ '--kpi-accent': '#4169E1', '--kpi-bg': '#EAF4FF', '--kpi-border': '#DBEAFE' }}>
          <div className="kpi-label">Tool Calls Analyzed</div>
          <div className="kpi-value" style={{ marginTop: 6 }}>{baselines?.totalToolCallsAnalyzed ?? 0}</div>
        </div>
        <div className="kpi-card" style={{ '--kpi-accent': '#F59E0B', '--kpi-bg': '#FFFBEB', '--kpi-border': '#FEF3C7' }}>
          <div className="kpi-label">Detected Anomalies</div>
          <div className="kpi-value" style={{ marginTop: 6 }}>{baselines?.totalAnomalies ?? 0}</div>
        </div>
        <div className="kpi-card" style={{ '--kpi-accent': '#EF476F', '--kpi-bg': '#FFF1F4', '--kpi-border': '#FFE4E9' }}>
          <div className="kpi-label">Unacknowledged</div>
          <div className="kpi-value" style={{ marginTop: 6 }}>{baselines?.unacknowledgedAnomalies ?? 0}</div>
        </div>
      </div>

      <div className="panel">
        <div className="panel-header">
          <div>
            <div className="panel-title"><Radar size={17} color="#8B5CF6" /> Detected Behaviour Anomalies ({events.length})</div>
            <div className="panel-subtitle">Methods: {(baselines?.methodsUsed || []).join(' · ')}</div>
          </div>
          <button className="btn btn-secondary btn-sm" onClick={load}><RefreshCw size={13} /> Refresh</button>
        </div>

        {events.length === 0 ? (
          <div style={{ textAlign: 'center', padding: 36, color: 'var(--text-muted)' }}>
            No behaviour anomalies detected yet. Repeated blocked calls, permission violations, or sensitive data bursts within a 15-minute window automatically generate explainable anomalies here.
          </div>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            {events.map((ev) => (
              <div key={ev.id} style={{ padding: 15, borderRadius: 11, background: 'var(--bg-input)', border: '1px solid var(--border-subtle)' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <strong>{ev.title}</strong>
                    <span className="badge badge-info mono" style={{ fontSize: 9.5 }}>{ev.detectionMethod}</span>
                  </div>
                  <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
                    <span className={badgeClass(ev.severity)}>{ev.severity}</span>
                    {ev.acknowledged ? (
                      <span className="badge badge-resolved">ACKNOWLEDGED</span>
                    ) : (
                      <button className="btn btn-warning btn-sm" onClick={() => handleAck(ev)}>
                        <CheckCircle size={13} /> Acknowledge
                      </button>
                    )}
                  </div>
                </div>
                <div style={{ fontSize: 13, marginTop: 7 }}>{ev.description}</div>
                <div style={{ fontSize: 12, color: 'var(--warning-text)', marginTop: 5 }}>
                  <strong>Evidence:</strong> {ev.evidence}
                </div>
                <div style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 6 }}>
                  Agent: {ev.agentName} · Type: {ev.anomalyType} · Detected: {formatDateTime(ev.detectedAt)}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};

export default BehaviourPage;
