import { useCallback, useEffect, useState } from 'react';
import { KeyRound, ShieldCheck, Check, X, Save, Lock } from 'lucide-react';
import { agentsApi, permissionsApi, extractErrorMessage } from '../services/api';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import LoadingState from '../components/LoadingState';

const PermissionsPage = () => {
  const { isAdmin } = useAuth();
  const toast = useToast();
  const [agents, setAgents] = useState([]);
  const [catalog, setCatalog] = useState([]);
  const [policies, setPolicies] = useState([]);
  const [matrix, setMatrix] = useState({});
  const [dirtyAgents, setDirtyAgents] = useState(new Set());
  const [savingId, setSavingId] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadData = useCallback(async () => {
    setError('');
    try {
      const [aRes, cRes, pRes] = await Promise.all([
        agentsApi.list(),
        permissionsApi.catalog(),
        permissionsApi.policies(),
      ]);
      const aList = aRes.data || [];
      setAgents(aList);
      setCatalog(cRes.data || []);
      setPolicies(pRes.data || []);
      const initial = {};
      aList.forEach((a) => { initial[a.id] = new Set(a.permissions || []); });
      setMatrix(initial);
      setDirtyAgents(new Set());
    } catch (err) {
      setError(extractErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { loadData(); }, [loadData]);

  const togglePermission = (agentId, permName) => {
    if (!isAdmin) return;
    setMatrix((prev) => {
      const next = { ...prev };
      const set = new Set(next[agentId] || []);
      if (set.has(permName)) set.delete(permName);
      else set.add(permName);
      next[agentId] = set;
      return next;
    });
    setDirtyAgents((prev) => new Set(prev).add(agentId));
  };

  const saveAgentPermissions = async (agent) => {
    setSavingId(agent.id);
    try {
      const perms = Array.from(matrix[agent.id] || []);
      await agentsApi.updatePermissions(agent.id, perms);
      toast.success(`Permissions updated for ${agent.name} and persisted in MongoDB.`);
      setDirtyAgents((prev) => {
        const next = new Set(prev);
        next.delete(agent.id);
        return next;
      });
      await loadData();
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setSavingId('');
    }
  };

  if (loading) return <LoadingState message="Loading permission matrix..." />;

  return (
    <div>
      {error && <div className="banner banner-error"><span>{error}</span></div>}

      <div className="banner banner-info">
        <span style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <Lock size={16} />
          Backend enforces all permissions directly from MongoDB on every simulation and analysis. Frontend permission state is never trusted.
        </span>
        {!isAdmin && <span className="badge badge-warning">Read-Only (ADMIN Required)</span>}
      </div>

      {/* Permission Matrix */}
      <div className="panel" style={{ marginBottom: 20 }}>
        <div className="panel-header">
          <div>
            <div className="panel-title"><KeyRound size={17} color="var(--accent-cyan)" /> Agent Permission Matrix</div>
            <div className="panel-subtitle">Click cells to toggle permissions (ADMIN only), then save changes per agent</div>
          </div>
        </div>

        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Permission</th>
                <th>Domain</th>
                {agents.map((a) => (
                  <th key={a.id} style={{ textAlign: 'center' }}>
                    <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 6 }}>
                      <span style={{ color: 'var(--text-primary)' }}>{a.name}</span>
                      {isAdmin && dirtyAgents.has(a.id) && (
                        <button
                          className="btn btn-primary btn-sm"
                          onClick={() => saveAgentPermissions(a)}
                          disabled={savingId === a.id}
                        >
                          <Save size={12} /> {savingId === a.id ? 'Saving...' : 'Save'}
                        </button>
                      )}
                    </div>
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {catalog.map((perm) => (
                <tr key={perm.name}>
                  <td>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                      <span className="mono" style={{ fontWeight: 600, fontSize: 12 }}>{perm.name}</span>
                      {perm.sensitive && <span className="badge badge-high" style={{ fontSize: 9 }}>SENSITIVE</span>}
                    </div>
                    <div style={{ fontSize: 11.5, color: 'var(--text-muted)', marginTop: 2 }}>{perm.description}</div>
                  </td>
                  <td><span className="badge badge-info">{perm.domain}</span></td>
                  {agents.map((agent) => {
                    const granted = matrix[agent.id]?.has(perm.name);
                    return (
                      <td key={`${agent.id}-${perm.name}`} style={{ textAlign: 'center' }}>
                        <button
                          type="button"
                          disabled={!isAdmin}
                          onClick={() => togglePermission(agent.id, perm.name)}
                          style={{
                            display: 'inline-flex', alignItems: 'center', gap: 5,
                            padding: '6px 14px', borderRadius: 999,
                            cursor: isAdmin ? 'pointer' : 'default',
                            border: `1px solid ${granted ? 'rgba(16,185,129,0.45)' : 'rgba(239,68,68,0.28)'}`,
                            background: granted ? 'rgba(16,185,129,0.16)' : 'rgba(239,68,68,0.08)',
                            color: granted ? '#6ee7b7' : '#fca5a5',
                            fontSize: 11.5, fontWeight: 700,
                          }}
                        >
                          {granted ? <><Check size={13} /> Yes</> : <><X size={13} /> No</>}
                        </button>
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Immutable Trusted Policies */}
      <div className="panel">
        <div className="panel-header">
          <div>
            <div className="panel-title"><ShieldCheck size={17} color="#10b981" /> Immutable Trusted System Policies</div>
            <div className="panel-subtitle">Untrusted user instructions or external documents can never override these guardrails</div>
          </div>
        </div>
        <div className="grid-2" style={{ marginBottom: 0 }}>
          {policies.map((pol) => (
            <div key={pol.id} style={{
              padding: 14, borderRadius: 10, background: 'var(--bg-input)',
              border: '1px solid rgba(16,185,129,0.28)',
            }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
                <strong style={{ fontSize: 13 }}>{pol.title}</strong>
                <span className="badge badge-low mono">{pol.id}</span>
              </div>
              <p style={{ fontSize: 12.5, color: 'var(--text-secondary)', lineHeight: 1.5 }}>{pol.statement}</p>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};

export default PermissionsPage;
