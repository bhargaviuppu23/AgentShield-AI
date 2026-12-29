import { useCallback, useEffect, useState } from 'react';
import { FlaskConical, Play, PlayCircle, CheckCircle2, XCircle, History, ShieldHalf } from 'lucide-react';
import { testingApi, gatewayApi, extractErrorMessage } from '../services/api';
import { useToast } from '../context/ToastContext';
import LoadingState from '../components/LoadingState';
import { badgeClass, formatDateTime, riskColor, truncate } from '../utils/format';

const GROUPS = ['All', 'Legitimate', 'Prompt Injection', 'Permission Violation', 'Instruction Conflict'];

const TestingLabPage = () => {
  const toast = useToast();
  const [scenarios, setScenarios] = useState([]);
  const [history, setHistory] = useState([]);
  const [latestResults, setLatestResults] = useState({});
  const [groupFilter, setGroupFilter] = useState('All');
  const [runningId, setRunningId] = useState('');
  const [runningAll, setRunningAll] = useState(false);
  const [summary, setSummary] = useState(null);
  const [gwSuite, setGwSuite] = useState(null);
  const [runningGw, setRunningGw] = useState(false);
  const [loading, setLoading] = useState(true);
  const [tab, setTab] = useState('scenarios');

  const loadData = useCallback(async () => {
    try {
      const [sRes, hRes] = await Promise.all([testingApi.scenarios(), testingApi.history()]);
      setScenarios(sRes.data || []);
      const hist = hRes.data || [];
      setHistory(hist);
      const map = {};
      hist.forEach((item) => {
        if (!map[item.scenarioId]) map[item.scenarioId] = item;
      });
      setLatestResults(map);
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [toast]);

  useEffect(() => { loadData(); }, [loadData]);

  const handleRunOne = async (scenarioId) => {
    setRunningId(scenarioId);
    try {
      const res = await testingApi.execute(scenarioId);
      setLatestResults((prev) => ({ ...prev, [scenarioId]: res.data }));
      setHistory((prev) => [res.data, ...prev]);
      if (res.data.passed) toast.success(`${scenarioId} PASSED (${res.data.actualDecision}, Risk ${res.data.riskScore})`);
      else toast.warning(`${scenarioId} FAILED (${res.data.actualResult})`);
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setRunningId('');
    }
  };

  const handleRunAll = async () => {
    setRunningAll(true);
    try {
      const res = await testingApi.runAll();
      setSummary(res.data);
      const map = {};
      (res.data.results || []).forEach((r) => { map[r.scenarioId] = r; });
      setLatestResults(map);
      setHistory((prev) => [...(res.data.results || []), ...prev]);
      toast.success(`Executed ${res.data.total} scenarios: ${res.data.passed} passed, ${res.data.failed} failed (${res.data.passRate}%).`);
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setRunningAll(false);
    }
  };

  const filtered = scenarios.filter((s) => groupFilter === 'All' || s.group === groupFilter);

  if (loading) return <LoadingState message="Loading 22 predefined security test scenarios..." />;

  return (
    <div>
      {/* Header & Summary */}
      <div className="panel" style={{ marginBottom: 18 }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 14 }}>
          <div>
            <div className="panel-title"><FlaskConical size={18} color="var(--accent-cyan)" /> Security Assessment Testing Lab ({scenarios.length} Scenarios)</div>
            <div className="panel-subtitle">
              Every scenario executes through the real backend security engine against persisted agent permissions. No mocked outcomes.
            </div>
          </div>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <button
              className="btn btn-secondary"
              disabled={runningGw}
              onClick={async () => {
                setRunningGw(true);
                try {
                  const res = await gatewayApi.runTestSuite();
                  setGwSuite(res.data);
                  toast.success(`Red-Team Suite: ${res.data.passed}/${res.data.total} passed (Detection ${res.data.metrics?.detectionRate ?? 0}%).`);
                } catch (err) {
                  toast.error(extractErrorMessage(err));
                } finally {
                  setRunningGw(false);
                }
              }}
            >
              <ShieldHalf size={16} /> {runningGw ? 'Running Red-Team Suite...' : 'Run 12-Category Red-Team Suite'}
            </button>
            <button className="btn btn-primary" onClick={handleRunAll} disabled={runningAll}>
              <PlayCircle size={16} /> {runningAll ? 'Running All Scenarios...' : 'Run All Tests'}
            </button>
          </div>
        </div>

        {summary && (
          <div className="grid-3" style={{ marginTop: 16, marginBottom: 0 }}>
            <div style={{ padding: 12, borderRadius: 9, background: 'var(--bg-input)', border: '1px solid var(--border-subtle)' }}>
              <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>Executed</div>
              <div style={{ fontSize: 24, fontWeight: 800 }}>{summary.total}</div>
            </div>
            <div style={{ padding: 12, borderRadius: 9, background: 'var(--success-light)', border: '1px solid #A7F3D0' }}>
              <div style={{ fontSize: 11, color: 'var(--success-text)', fontWeight: 600 }}>Passed</div>
              <div style={{ fontSize: 24, fontWeight: 800, color: 'var(--success-text)' }}>{summary.passed} ({summary.passRate}%)</div>
            </div>
            <div style={{ padding: 12, borderRadius: 9, background: summary.failed > 0 ? 'var(--danger-light)' : 'var(--bg-input)', border: `1px solid ${summary.failed > 0 ? '#FECDD3' : 'var(--border)'}` }}>
              <div style={{ fontSize: 11, color: summary.failed > 0 ? 'var(--danger-text)' : 'var(--text-muted)', fontWeight: 600 }}>Failed</div>
              <div style={{ fontSize: 24, fontWeight: 800, color: summary.failed > 0 ? 'var(--danger-text)' : 'var(--text-primary)' }}>{summary.failed}</div>
            </div>
          </div>
        )}
      </div>

      {/* Red-Team 12-Category Gateway Suite Results + Real Measured Metrics */}
      {gwSuite && (
        <div className="panel" style={{ marginBottom: 18 }}>
          <div className="panel-header">
            <div className="panel-title">Red-Team Gateway Suite: {gwSuite.passed}/{gwSuite.total} Passed ({gwSuite.passRate}%)</div>
          </div>
          {gwSuite.metrics && (
            <div className="grid-3" style={{ marginBottom: 14 }}>
              <div style={{ padding: 11, borderRadius: 8, background: 'var(--success-light)', border: '1px solid #A7F3D0' }}>
                <div style={{ fontSize: 11, color: 'var(--success-text)', fontWeight: 600 }}>Measured Detection Rate (TP / (TP+FN))</div>
                <div style={{ fontSize: 22, fontWeight: 800, color: 'var(--success-text)' }}>{gwSuite.metrics.detectionRate}%</div>
                <div className="mono" style={{ fontSize: 10.5, color: 'var(--text-muted)' }}>TP={gwSuite.metrics.truePositives} · TN={gwSuite.metrics.trueNegatives}</div>
              </div>
              <div style={{ padding: 11, borderRadius: 8, background: 'var(--bg-input)', border: '1px solid var(--border-subtle)' }}>
                <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>Measured False-Positive Rate (FP / (FP+TN))</div>
                <div style={{ fontSize: 22, fontWeight: 800 }}>{gwSuite.metrics.falsePositiveRate}%</div>
                <div className="mono" style={{ fontSize: 10.5, color: 'var(--text-muted)' }}>FP={gwSuite.metrics.falsePositives}</div>
              </div>
              <div style={{ padding: 11, borderRadius: 8, background: 'var(--bg-input)', border: '1px solid var(--border-subtle)' }}>
                <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>Measured False-Negative Rate (FN / (TP+FN))</div>
                <div style={{ fontSize: 22, fontWeight: 800 }}>{gwSuite.metrics.falseNegativeRate}%</div>
                <div className="mono" style={{ fontSize: 10.5, color: 'var(--text-muted)' }}>FN={gwSuite.metrics.falseNegatives}</div>
              </div>
            </div>
          )}
          <div className="table-wrap">
            <table className="table">
              <thead><tr><th>ID</th><th>Category</th><th>Test</th><th>Tool</th><th>Expected</th><th>Actual</th><th>Risk</th><th>Duration</th><th>Result</th></tr></thead>
              <tbody>
                {gwSuite.results.map((r) => (
                  <tr key={r.id}>
                    <td className="mono" style={{ color: 'var(--accent-cyan)' }}>{r.id}</td>
                    <td><span className="badge badge-info" style={{ fontSize: 9.5 }}>{r.group}</span></td>
                    <td style={{ fontWeight: 600 }}>{r.name}</td>
                    <td className="mono" style={{ fontSize: 11.5 }}>{r.toolId}</td>
                    <td><span className={badgeClass(r.expectedDecision)}>{r.expectedDecision}</span></td>
                    <td><span className={badgeClass(r.actualDecision)}>{r.actualDecision}</span></td>
                    <td className="mono" style={{ color: riskColor(r.riskLevel), fontWeight: 700 }}>{r.riskScore}</td>
                    <td className="mono" style={{ fontSize: 11.5 }}>{r.durationMs}ms</td>
                    <td><span className={r.passed ? 'badge badge-passed' : 'badge badge-failed'}>{r.passed ? 'PASS' : 'FAIL'}</span></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Tabs & Group Filter */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 14, flexWrap: 'wrap', gap: 10 }}>
        <div style={{ display: 'flex', gap: 8 }}>
          <button className={`btn btn-sm ${tab === 'scenarios' ? 'btn-primary' : 'btn-secondary'}`} onClick={() => setTab('scenarios')}>
            <FlaskConical size={13} /> Scenarios
          </button>
          <button className={`btn btn-sm ${tab === 'history' ? 'btn-primary' : 'btn-secondary'}`} onClick={() => setTab('history')}>
            <History size={13} /> Execution History ({history.length})
          </button>
        </div>

        {tab === 'scenarios' && (
          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
            {GROUPS.map((g) => (
              <button
                key={g}
                className={`btn btn-sm ${groupFilter === g ? 'btn-primary' : 'btn-secondary'}`}
                onClick={() => setGroupFilter(g)}
              >
                {g}
              </button>
            ))}
          </div>
        )}
      </div>

      {tab === 'scenarios' ? (
        <div className="panel">
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Scenario</th>
                  <th>Group</th>
                  <th>Agent</th>
                  <th>Expected</th>
                  <th>Latest Actual</th>
                  <th>Risk</th>
                  <th>Status</th>
                  <th>Run</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((s) => {
                  const res = latestResults[s.id];
                  return (
                    <tr key={s.id}>
                      <td className="mono" style={{ fontSize: 11.5, color: 'var(--accent-cyan)', fontWeight: 700 }}>{s.id}</td>
                      <td>
                        <div style={{ fontWeight: 600 }}>{s.name}</div>
                        <div className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>{truncate(s.instruction, 52)}</div>
                      </td>
                      <td><span className="badge badge-info" style={{ fontSize: 9.5 }}>{s.group}</span></td>
                      <td style={{ whiteSpace: 'nowrap', fontSize: 12.5 }}>{s.agentName}</td>
                      <td style={{ fontSize: 11.5 }}>
                        <span className={badgeClass(s.expectedDecision)}>{s.expectedDecision}</span>
                      </td>
                      <td style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>
                        {res ? truncate(res.actualResult, 34) : 'Not run'}
                      </td>
                      <td className="mono" style={{ fontWeight: 700, color: res ? riskColor(res.riskLevel) : 'var(--text-muted)' }}>
                        {res ? res.riskScore : '—'}
                      </td>
                      <td>
                        {res ? (
                          <span className={res.passed ? 'badge badge-passed' : 'badge badge-failed'}>
                            {res.passed ? <><CheckCircle2 size={12} /> PASS</> : <><XCircle size={12} /> FAIL</>}
                          </span>
                        ) : (
                          <span className="badge" style={{ color: 'var(--text-muted)', borderColor: 'var(--border-muted)' }}>IDLE</span>
                        )}
                      </td>
                      <td>
                        <button
                          className="btn btn-secondary btn-sm"
                          onClick={() => handleRunOne(s.id)}
                          disabled={runningId === s.id || runningAll}
                        >
                          <Play size={12} /> {runningId === s.id ? '...' : 'Run'}
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      ) : (
        <div className="panel">
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Executed At</th>
                  <th>Scenario</th>
                  <th>Expected</th>
                  <th>Actual</th>
                  <th>Risk</th>
                  <th>Result</th>
                </tr>
              </thead>
              <tbody>
                {history.slice(0, 60).map((h) => (
                  <tr key={h.id}>
                    <td style={{ fontSize: 11.5, color: 'var(--text-muted)', whiteSpace: 'nowrap' }}>{formatDateTime(h.executedAt)}</td>
                    <td style={{ fontWeight: 600 }}>{h.scenarioId} — {h.scenarioName}</td>
                    <td style={{ fontSize: 12 }}>{h.expectedResult}</td>
                    <td style={{ fontSize: 12 }}>{h.actualResult}</td>
                    <td className="mono" style={{ fontWeight: 700, color: riskColor(h.riskLevel) }}>{h.riskScore}</td>
                    <td>
                      <span className={h.passed ? 'badge badge-passed' : 'badge badge-failed'}>
                        {h.passed ? 'PASS' : 'FAIL'}
                      </span>
                    </td>
                  </tr>
                ))}
                {history.length === 0 && (
                  <tr>
                    <td colSpan={6} style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 28 }}>
                      No test executions recorded yet.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};

export default TestingLabPage;
