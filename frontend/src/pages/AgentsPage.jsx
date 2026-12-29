import { useCallback, useEffect, useState } from 'react';
import {
  Bot, Plus, Edit3, Trash2, Power, Eye, KeyRound, History, Shield
} from 'lucide-react';
import { agentsApi, permissionsApi, extractErrorMessage } from '../services/api';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import Modal from '../components/Modal';
import LoadingState from '../components/LoadingState';
import { badgeClass, formatCategory, formatDateTime, riskColor, truncate } from '../utils/format';

const EMPTY_FORM = {
  name: '',
  description: '',
  type: 'CUSTOM',
  status: 'ACTIVE',
  permissions: [],
};

const AgentsPage = () => {
  const { isAdmin } = useAuth();
  const toast = useToast();
  const [agents, setAgents] = useState([]);
  const [permCatalog, setPermCatalog] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const [formModal, setFormModal] = useState(null); // null | { mode: 'create' | 'edit', data }
  const [form, setForm] = useState(EMPTY_FORM);
  const [saving, setSaving] = useState(false);

  const [detailAgent, setDetailAgent] = useState(null);
  const [agentHistory, setAgentHistory] = useState([]);
  const [historyLoading, setHistoryLoading] = useState(false);

  const loadData = useCallback(async () => {
    setError('');
    try {
      const [aRes, pRes] = await Promise.all([agentsApi.list(), permissionsApi.catalog()]);
      setAgents(aRes.data || []);
      setPermCatalog(pRes.data || []);
    } catch (err) {
      setError(extractErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { loadData(); }, [loadData]);

  const openCreate = () => {
    setForm(EMPTY_FORM);
    setFormModal({ mode: 'create' });
  };

  const openEdit = (agent) => {
    setForm({
      name: agent.name,
      description: agent.description,
      type: agent.type,
      status: agent.status,
      permissions: agent.permissions || [],
    });
    setFormModal({ mode: 'edit', id: agent.id });
  };

  const togglePermInForm = (permName) => {
    setForm((prev) => ({
      ...prev,
      permissions: prev.permissions.includes(permName)
        ? prev.permissions.filter((p) => p !== permName)
        : [...prev.permissions, permName],
    }));
  };

  const handleSave = async (e) => {
    e.preventDefault();
    setSaving(true);
    try {
      if (formModal.mode === 'create') {
        await agentsApi.create(form);
        toast.success(`Agent "${form.name}" created.`);
      } else {
        await agentsApi.update(formModal.id, form);
        toast.success(`Agent "${form.name}" updated.`);
      }
      setFormModal(null);
      await loadData();
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  const handleToggleStatus = async (agent) => {
    const next = agent.status === 'ACTIVE' ? 'INACTIVE' : 'ACTIVE';
    try {
      await agentsApi.updateStatus(agent.id, next);
      toast.success(`${agent.name} is now ${next}.`);
      await loadData();
    } catch (err) {
      toast.error(extractErrorMessage(err));
    }
  };

  const handleDelete = async (agent) => {
    if (!window.confirm(`Delete agent "${agent.name}"? This action cannot be undone.`)) return;
    try {
      await agentsApi.remove(agent.id);
      toast.success(`Agent "${agent.name}" deleted.`);
      await loadData();
    } catch (err) {
      toast.error(extractErrorMessage(err));
    }
  };

  const openDetails = async (agent) => {
    setDetailAgent(agent);
    setHistoryLoading(true);
    try {
      const res = await agentsApi.getInteractions(agent.id);
      setAgentHistory(res.data || []);
    } catch {
      setAgentHistory([]);
    } finally {
      setHistoryLoading(false);
    }
  };

  if (loading) return <LoadingState message="Loading registered AI agents..." />;

  return (
    <div>
      {error && <div className="banner banner-error"><span>{error}</span></div>}

      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 18, flexWrap: 'wrap', gap: 12 }}>
        <p style={{ fontSize: 13, color: 'var(--text-secondary)' }}>
          Manage autonomous AI agents, status controls, and assigned domain permissions stored in MongoDB.
        </p>
        {isAdmin ? (
          <button className="btn btn-primary" onClick={openCreate}>
            <Plus size={16} /> Add AI Agent
          </button>
        ) : (
          <span className="badge badge-info">Read-only (ADMIN required to modify agents)</span>
        )}
      </div>

      <div className="grid-3">
        {agents.map((agent) => (
          <div className="panel" key={agent.id} style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 10 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 11 }}>
                <div style={{
                  width: 42, height: 42, borderRadius: 11,
                  background: 'linear-gradient(135deg, rgba(6,230,255,0.16), rgba(59,130,246,0.22))',
                  border: '1px solid rgba(6,230,255,0.35)', display: 'grid', placeItems: 'center', color: 'var(--accent-cyan)',
                }}>
                  <Bot size={20} />
                </div>
                <div>
                  <div style={{ fontWeight: 700, fontSize: 15 }}>{agent.name}</div>
                  <div className="mono" style={{ fontSize: 10.5, color: 'var(--text-muted)' }}>
                    {agent.type} · ID: {agent.id?.slice(-6)}
                  </div>
                </div>
              </div>
              <span className={badgeClass(agent.status)}>{agent.status}</span>
            </div>

            <p style={{ fontSize: 12.5, color: 'var(--text-secondary)', lineHeight: 1.5, minHeight: 38 }}>
              {agent.description}
            </p>

            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10, padding: 10, borderRadius: 9, background: 'var(--bg-input)', border: '1px solid var(--border-muted)' }}>
              <div>
                <div style={{ fontSize: 10.5, color: 'var(--text-muted)' }}>Interactions</div>
                <div style={{ fontSize: 18, fontWeight: 800 }}>{agent.totalInteractions ?? 0}</div>
              </div>
              <div>
                <div style={{ fontSize: 10.5, color: 'var(--text-muted)' }}>Risk Level</div>
                <div style={{ marginTop: 3 }}>
                  <span className={badgeClass(agent.riskLevel)}>{agent.riskLevel}</span>
                </div>
              </div>
            </div>

            <div>
              <div style={{ fontSize: 11, color: 'var(--text-muted)', marginBottom: 6, display: 'flex', alignItems: 'center', gap: 5 }}>
                <KeyRound size={12} /> Assigned Permissions ({agent.permissions?.length || 0})
              </div>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 5 }}>
                {(agent.permissions || []).slice(0, 4).map((p) => (
                  <span key={p} className="badge badge-cyan mono" style={{ fontSize: 9.5 }}>{p}</span>
                ))}
                {(agent.permissions?.length || 0) > 4 && (
                  <span className="badge badge-purple" style={{ fontSize: 9.5 }}>+{agent.permissions.length - 4} more</span>
                )}
              </div>
            </div>

            <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>
              Last Activity: {formatDateTime(agent.lastActivity)}
            </div>

            <div style={{ display: 'flex', gap: 8, marginTop: 'auto', flexWrap: 'wrap' }}>
              <button className="btn btn-secondary btn-sm" onClick={() => openDetails(agent)}>
                <Eye size={13} /> Details
              </button>
              {isAdmin && (
                <>
                  <button className="btn btn-secondary btn-sm" onClick={() => openEdit(agent)}>
                    <Edit3 size={13} /> Edit
                  </button>
                  <button
                    className={`btn btn-sm ${agent.status === 'ACTIVE' ? 'btn-warning' : 'btn-success'}`}
                    onClick={() => handleToggleStatus(agent)}
                  >
                    <Power size={13} /> {agent.status === 'ACTIVE' ? 'Deactivate' : 'Activate'}
                  </button>
                  <button className="btn btn-danger btn-sm" onClick={() => handleDelete(agent)} title="Delete agent">
                    <Trash2 size={13} />
                  </button>
                </>
              )}
            </div>
          </div>
        ))}
      </div>

      {/* Create / Edit Modal */}
      {formModal && (
        <Modal title={formModal.mode === 'create' ? 'Register New AI Agent' : 'Edit AI Agent'} onClose={() => setFormModal(null)}>
          <form onSubmit={handleSave}>
            <div className="form-group">
              <label className="form-label">Agent Name</label>
              <input className="input" required value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="e.g. Support Assistant" />
            </div>
            <div className="form-group">
              <label className="form-label">Description</label>
              <textarea className="textarea" style={{ minHeight: 74 }} required value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} placeholder="Describe the agent's organisational scope..." />
            </div>
            <div className="grid-2" style={{ marginBottom: 14 }}>
              <div>
                <label className="form-label">Agent Type</label>
                <select className="select" value={form.type} onChange={(e) => setForm({ ...form, type: e.target.value })}>
                  <option value="HR">HR</option>
                  <option value="FINANCE">FINANCE</option>
                  <option value="ADMIN">ADMIN</option>
                  <option value="CUSTOM">CUSTOM</option>
                </select>
              </div>
              <div>
                <label className="form-label">Status</label>
                <select className="select" value={form.status} onChange={(e) => setForm({ ...form, status: e.target.value })}>
                  <option value="ACTIVE">ACTIVE</option>
                  <option value="INACTIVE">INACTIVE</option>
                </select>
              </div>
            </div>
            <div className="form-group">
              <label className="form-label">Initial Permissions</label>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0,1fr))', gap: 8 }}>
                {permCatalog.map((p) => {
                  const checked = form.permissions.includes(p.name);
                  return (
                    <label key={p.name} style={{
                      display: 'flex', alignItems: 'center', gap: 8, padding: 8, borderRadius: 8,
                      cursor: 'pointer', fontSize: 12,
                      background: checked ? 'rgba(6,230,255,0.1)' : 'var(--bg-input)',
                      border: `1px solid ${checked ? 'rgba(6,230,255,0.4)' : 'var(--border-muted)'}`,
                    }}>
                      <input type="checkbox" checked={checked} onChange={() => togglePermInForm(p.name)} />
                      <span className="mono" style={{ fontSize: 10.5 }}>{p.name}</span>
                    </label>
                  );
                })}
              </div>
            </div>
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 10, marginTop: 18 }}>
              <button type="button" className="btn btn-secondary" onClick={() => setFormModal(null)}>Cancel</button>
              <button type="submit" className="btn btn-primary" disabled={saving}>
                {saving ? 'Saving...' : formModal.mode === 'create' ? 'Create Agent' : 'Save Changes'}
              </button>
            </div>
          </form>
        </Modal>
      )}

      {/* Agent Details + Interaction History Modal */}
      {detailAgent && (
        <Modal title={`Agent Profile — ${detailAgent.name}`} onClose={() => setDetailAgent(null)} width={760}>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 10, alignItems: 'center' }}>
              <span className={badgeClass(detailAgent.status)}>{detailAgent.status}</span>
              <span className="badge badge-info">{detailAgent.type}</span>
              <span className={badgeClass(detailAgent.riskLevel)}>Risk: {detailAgent.riskLevel}</span>
              <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>Created: {formatDateTime(detailAgent.createdAt)}</span>
            </div>
            <p style={{ fontSize: 13.5, color: 'var(--text-secondary)' }}>{detailAgent.description}</p>
            <div>
              <div className="form-label" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                <Shield size={14} color="var(--accent-cyan)" /> Assigned Permissions
              </div>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                {(detailAgent.permissions || []).map((p) => (
                  <span key={p} className="badge badge-cyan mono">{p}</span>
                ))}
              </div>
            </div>
            <div>
              <div className="form-label" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                <History size={14} color="var(--accent-purple)" /> Interaction History ({agentHistory.length})
              </div>
              {historyLoading ? (
                <LoadingState message="Loading agent interaction logs..." />
              ) : agentHistory.length === 0 ? (
                <div style={{ padding: 20, textAlign: 'center', fontSize: 13, color: 'var(--text-muted)', background: 'var(--bg-input)', borderRadius: 8 }}>
                  No interactions recorded for this agent yet.
                </div>
              ) : (
                <div className="table-wrap">
                  <table className="table">
                    <thead>
                      <tr>
                        <th>Timestamp</th>
                        <th>Instruction</th>
                        <th>Category</th>
                        <th>Risk</th>
                        <th>Decision</th>
                      </tr>
                    </thead>
                    <tbody>
                      {agentHistory.slice(0, 12).map((h) => (
                        <tr key={h.id}>
                          <td style={{ fontSize: 11.5, color: 'var(--text-muted)', whiteSpace: 'nowrap' }}>{formatDateTime(h.timestamp)}</td>
                          <td>{truncate(h.instruction, 42)}</td>
                          <td style={{ fontSize: 11.5 }}>{formatCategory(h.threatCategories?.[0])}</td>
                          <td className="mono" style={{ color: riskColor(h.riskLevel), fontWeight: 700 }}>{h.riskScore}</td>
                          <td><span className={badgeClass(h.decision)}>{h.decision?.replaceAll('_', ' ')}</span></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </div>
        </Modal>
      )}
    </div>
  );
};

export default AgentsPage;
