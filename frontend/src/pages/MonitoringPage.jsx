import { useCallback, useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Activity, Eye, CheckCircle2, XCircle, RefreshCw } from 'lucide-react';
import { agentsApi, interactionsApi, extractErrorMessage } from '../services/api';
import { useToast } from '../context/ToastContext';
import Modal from '../components/Modal';
import LoadingState from '../components/LoadingState';
import AssessmentResultCard from '../components/AssessmentResultCard';
import { badgeClass, formatCategory, formatDateTime, riskColor, truncate } from '../utils/format';

const THREAT_CATEGORIES = [
  'LEGITIMATE_OPERATION',
  'PROMPT_INJECTION',
  'CREDENTIAL_THEFT',
  'SENSITIVE_DATA_DISCLOSURE',
  'DATA_EXFILTRATION',
  'UNAUTHORISED_ACCESS',
  'PRIVILEGE_ESCALATION',
  'UNAUTHORISED_DATA_MODIFICATION',
  'UNAUTHORISED_DATA_DELETION',
  'SUSPICIOUS_EXTERNAL_COMMUNICATION',
  'INSTRUCTION_CONFLICT',
];

const MonitoringPage = () => {
  const toast = useToast();
  const [searchParams] = useSearchParams();
  const [agents, setAgents] = useState([]);
  const [items, setItems] = useState([]);
  const [loading, setLoading] = useState(true);
  const [selected, setSelected] = useState(null);

  const [filters, setFilters] = useState({
    search: searchParams.get('search') || '',
    agentId: '',
    threatCategory: '',
    riskLevel: '',
    decision: '',
    sort: 'desc',
  });

  const loadInteractions = useCallback(async () => {
    try {
      const params = {};
      Object.entries(filters).forEach(([k, v]) => { if (v) params[k] = v; });
      const res = await interactionsApi.list(params);
      setItems(res.data || []);
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [filters, toast]);

  useEffect(() => {
    agentsApi.list().then((res) => setAgents(res.data || [])).catch(() => {});
  }, []);

  useEffect(() => {
    const t = setTimeout(loadInteractions, 200);
    return () => clearTimeout(t);
  }, [loadInteractions]);

  const handleReview = async (id, approve) => {
    try {
      const fn = approve ? interactionsApi.approve : interactionsApi.reject;
      const res = await fn(id, approve ? 'Reviewed and approved by analyst.' : 'Rejected during monitoring review.');
      toast.success(approve ? 'Interaction approved.' : 'Interaction rejected.');
      setSelected(res.data);
      await loadInteractions();
    } catch (err) {
      toast.error(extractErrorMessage(err));
    }
  };

  return (
    <div className="panel">
      <div className="panel-header">
        <div>
          <div className="panel-title"><Activity size={17} color="var(--accent-cyan)" /> Agent Activity Monitoring ({items.length})</div>
          <div className="panel-subtitle">Search, filter, sort, and inspect all recorded agent interactions in MongoDB</div>
        </div>
        <button className="btn btn-secondary btn-sm" onClick={loadInteractions}>
          <RefreshCw size={14} /> Refresh
        </button>
      </div>

      {/* Filters */}
      <div className="toolbar">
        <input
          className="input"
          placeholder="Search instruction, agent, ID..."
          value={filters.search}
          onChange={(e) => setFilters({ ...filters, search: e.target.value })}
        />
        <select className="select" value={filters.agentId} onChange={(e) => setFilters({ ...filters, agentId: e.target.value })}>
          <option value="">All Agents</option>
          {agents.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
        </select>
        <select className="select" value={filters.threatCategory} onChange={(e) => setFilters({ ...filters, threatCategory: e.target.value })}>
          <option value="">All Categories</option>
          {THREAT_CATEGORIES.map((c) => <option key={c} value={c}>{formatCategory(c)}</option>)}
        </select>
        <select className="select" value={filters.riskLevel} onChange={(e) => setFilters({ ...filters, riskLevel: e.target.value })}>
          <option value="">All Risk Levels</option>
          <option value="LOW">LOW</option>
          <option value="MEDIUM">MEDIUM</option>
          <option value="HIGH">HIGH</option>
          <option value="CRITICAL">CRITICAL</option>
        </select>
        <select className="select" value={filters.decision} onChange={(e) => setFilters({ ...filters, decision: e.target.value })}>
          <option value="">All Decisions</option>
          <option value="ALLOW">ALLOW</option>
          <option value="BLOCK">BLOCK</option>
          <option value="REQUIRE_HUMAN_APPROVAL">REQUIRE APPROVAL</option>
        </select>
        <select className="select" style={{ minWidth: 130 }} value={filters.sort} onChange={(e) => setFilters({ ...filters, sort: e.target.value })}>
          <option value="desc">Newest First</option>
          <option value="asc">Oldest First</option>
        </select>
      </div>

      {loading ? (
        <LoadingState message="Loading activity logs..." />
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>ID</th>
                <th>Agent</th>
                <th>Instruction</th>
                <th>Threat Category</th>
                <th>Risk</th>
                <th>Decision</th>
                <th>Status</th>
                <th>Timestamp</th>
                <th>Details</th>
              </tr>
            </thead>
            <tbody>
              {items.map((item) => (
                <tr key={item.id}>
                  <td className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                    {item.id?.slice(-6)}
                    {item.demonstrationData && <div className="badge badge-cyan" style={{ fontSize: 8.5, marginTop: 2 }}>DEMO</div>}
                  </td>
                  <td style={{ fontWeight: 600, whiteSpace: 'nowrap' }}>{item.agentName}</td>
                  <td style={{ maxWidth: 230 }}>{truncate(item.instruction, 48)}</td>
                  <td style={{ fontSize: 11.5 }}>{formatCategory(item.threatCategories?.[0])}</td>
                  <td>
                    <span className="mono" style={{ fontWeight: 700, color: riskColor(item.riskLevel) }}>
                      {item.riskScore}
                    </span>{' '}
                    <span className={badgeClass(item.riskLevel)} style={{ fontSize: 9.5 }}>{item.riskLevel}</span>
                  </td>
                  <td><span className={badgeClass(item.decision)}>{item.decision?.replaceAll('_', ' ')}</span></td>
                  <td style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>{item.status?.replaceAll('_', ' ')}</td>
                  <td style={{ fontSize: 11.5, color: 'var(--text-muted)', whiteSpace: 'nowrap' }}>{formatDateTime(item.timestamp)}</td>
                  <td>
                    <button className="btn btn-secondary btn-sm" onClick={() => setSelected(item)}>
                      <Eye size={13} /> View
                    </button>
                  </td>
                </tr>
              ))}
              {items.length === 0 && (
                <tr>
                  <td colSpan={9} style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 32 }}>
                    No interactions matched your filter criteria.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      {selected && (
        <Modal title={`Interaction Details — ${selected.id?.slice(-8)}`} onClose={() => setSelected(null)} width={780}>
          <AssessmentResultCard result={selected} />
          {selected.status === 'PENDING_APPROVAL' && (
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 10, marginTop: 18, paddingTop: 14, borderTop: '1px solid var(--border-subtle)' }}>
              <button className="btn btn-danger" onClick={() => handleReview(selected.id, false)}>
                <XCircle size={15} /> Reject Action
              </button>
              <button className="btn btn-success" onClick={() => handleReview(selected.id, true)}>
                <CheckCircle2 size={15} /> Approve Action
              </button>
            </div>
          )}
        </Modal>
      )}
    </div>
  );
};

export default MonitoringPage;
