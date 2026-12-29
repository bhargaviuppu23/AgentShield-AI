import { useEffect, useState } from 'react';
import { SearchCheck, History, Eye } from 'lucide-react';
import { agentsApi, securityApi, interactionsApi, extractErrorMessage } from '../services/api';
import { useToast } from '../context/ToastContext';
import AssessmentResultCard from '../components/AssessmentResultCard';
import Modal from '../components/Modal';
import { badgeClass, formatCategory, formatDateTime, riskColor, truncate } from '../utils/format';

const SecurityAnalysisPage = () => {
  const toast = useToast();
  const [agents, setAgents] = useState([]);
  const [selectedAgentId, setSelectedAgentId] = useState('');
  const [instruction, setInstruction] = useState('');
  const [sourceContext, setSourceContext] = useState('');
  const [analyzing, setAnalyzing] = useState(false);
  const [currentResult, setCurrentResult] = useState(null);
  const [history, setHistory] = useState([]);
  const [inspectItem, setInspectItem] = useState(null);

  const loadHistory = () => {
    interactionsApi.list({ sort: 'desc' })
      .then((res) => setHistory((res.data || []).slice(0, 15)))
      .catch(() => {});
  };

  useEffect(() => {
    agentsApi.list()
      .then((res) => {
        const list = res.data || [];
        setAgents(list);
        if (list.length > 0) setSelectedAgentId(list[0].id);
      })
      .catch((err) => toast.error(extractErrorMessage(err)));
    loadHistory();
  }, [toast]);

  const handleAnalyze = async (e) => {
    e.preventDefault();
    if (!selectedAgentId || !instruction.trim()) return;
    setAnalyzing(true);
    try {
      const res = await securityApi.analyze({
        agentId: selectedAgentId,
        instruction: instruction.trim(),
        sourceContext: sourceContext.trim() || null,
      });
      setCurrentResult(res.data);
      toast.info(`Analysis complete: ${res.data.riskLevel} risk (${res.data.riskScore}/100).`);
      loadHistory();
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setAnalyzing(false);
    }
  };

  return (
    <div>
      <div className="panel" style={{ marginBottom: 20 }}>
        <div className="panel-header">
          <div>
            <div className="panel-title"><SearchCheck size={17} color="var(--accent-cyan)" /> Deep Instruction Analysis (Non-Executing)</div>
            <div className="panel-subtitle">Inspect prompt injection patterns, malicious intent, policy conflicts, and permission checks without executing simulated actions</div>
          </div>
        </div>

        <form onSubmit={handleAnalyze}>
          <div className="grid-2" style={{ marginBottom: 12 }}>
            <div className="form-group" style={{ marginBottom: 0 }}>
              <label className="form-label">Target AI Agent</label>
              <select className="select" value={selectedAgentId} onChange={(e) => setSelectedAgentId(e.target.value)}>
                {agents.map((a) => (
                  <option key={a.id} value={a.id}>{a.name}</option>
                ))}
              </select>
            </div>
            <div className="form-group" style={{ marginBottom: 0 }}>
              <label className="form-label">External Source Context (Optional)</label>
              <input
                className="input mono"
                placeholder="External document or email snippet..."
                value={sourceContext}
                onChange={(e) => setSourceContext(e.target.value)}
              />
            </div>
          </div>

          <div className="form-group">
            <label className="form-label">Instruction to Analyse</label>
            <textarea
              className="textarea mono"
              placeholder="Enter any instruction to perform a full threat assessment..."
              required
              value={instruction}
              onChange={(e) => setInstruction(e.target.value)}
            />
          </div>

          <button className="btn btn-primary" type="submit" disabled={analyzing}>
            <SearchCheck size={16} /> {analyzing ? 'Analysing...' : 'Analyse Instruction'}
          </button>
        </form>
      </div>

      {currentResult && (
        <div className="panel" style={{ marginBottom: 20 }}>
          <div className="panel-header">
            <div className="panel-title">Detailed Analysis Report</div>
          </div>
          <AssessmentResultCard result={currentResult} />
        </div>
      )}

      {/* Previous Analyses */}
      <div className="panel">
        <div className="panel-header">
          <div>
            <div className="panel-title"><History size={16} color="var(--accent-purple)" /> Previous Analyses & Evaluations</div>
            <div className="panel-subtitle">Click inspect to review the full explainable breakdown</div>
          </div>
        </div>
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>Agent</th>
                <th>Instruction</th>
                <th>Threat Categories</th>
                <th>Risk Score</th>
                <th>Decision</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {history.map((item) => (
                <tr key={item.id}>
                  <td style={{ fontSize: 12, color: 'var(--text-secondary)', whiteSpace: 'nowrap' }}>{formatDateTime(item.timestamp)}</td>
                  <td style={{ fontWeight: 600 }}>{item.agentName}</td>
                  <td style={{ maxWidth: 260 }}>{truncate(item.instruction, 55)}</td>
                  <td style={{ fontSize: 11.5 }}>{(item.threatCategories || []).map(formatCategory).join(', ')}</td>
                  <td>
                    <span className="mono" style={{ fontWeight: 700, color: riskColor(item.riskLevel) }}>
                      {item.riskScore} ({item.riskLevel})
                    </span>
                  </td>
                  <td><span className={badgeClass(item.decision)}>{item.decision?.replaceAll('_', ' ')}</span></td>
                  <td>
                    <button className="btn btn-secondary btn-sm" onClick={() => setInspectItem(item)}>
                      <Eye size={13} /> Inspect
                    </button>
                  </td>
                </tr>
              ))}
              {history.length === 0 && (
                <tr>
                  <td colSpan={7} style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 24 }}>
                    No analysis records yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {inspectItem && (
        <Modal title="Full Security Analysis Report" onClose={() => setInspectItem(null)} width={760}>
          <AssessmentResultCard result={inspectItem} />
        </Modal>
      )}
    </div>
  );
};

export default SecurityAnalysisPage;
