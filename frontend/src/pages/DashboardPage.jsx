import { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Bot, Activity, ShieldCheck, ShieldX, Clock, AlertOctagon,
  RefreshCw, Database, ArrowRight, Bell, TrendingUp
} from 'lucide-react';
import {
  ResponsiveContainer, PieChart, Pie, Cell, Tooltip,
  BarChart, Bar, XAxis, YAxis, CartesianGrid,
  AreaChart, Area, Legend
} from 'recharts';
import { dashboardApi, securityApi, extractErrorMessage } from '../services/api';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import AgentShieldLogo from '../components/AgentShieldLogo';
import LoadingState from '../components/LoadingState';
import EmptyState from '../components/EmptyState';
import { badgeClass, formatCategory, formatDateTime, riskColor, truncate } from '../utils/format';

const RISK_COLORS = {
  LOW: '#10B981',
  MEDIUM: '#F59E0B',
  HIGH: '#EF476F',
  CRITICAL: '#8B5CF6',
};

const tooltipStyle = {
  backgroundColor: '#FFFFFF',
  border: '1px solid #E2E8F0',
  borderRadius: 10,
  color: '#172554',
  fontSize: 12,
  boxShadow: '0 10px 26px rgba(23, 37, 84, 0.10)',
};

const DashboardPage = () => {
  const navigate = useNavigate();
  const { user } = useAuth();
  const toast = useToast();
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [seeding, setSeeding] = useState(false);

  const [stats, setStats] = useState(null);
  const [riskDist, setRiskDist] = useState([]);
  const [threatDist, setThreatDist] = useState([]);
  const [agentActivity, setAgentActivity] = useState([]);
  const [toolActivity, setToolActivity] = useState([]);
  const [timeline, setTimeline] = useState([]);
  const [recent, setRecent] = useState({ recentInteractions: [], recentAlerts: [] });

  const loadAll = useCallback(async () => {
    setError('');
    try {
      const [s, r, t, a, ta, tl, act] = await Promise.all([
        dashboardApi.stats(),
        dashboardApi.riskDistribution(),
        dashboardApi.threatDistribution(),
        dashboardApi.agentActivity(),
        dashboardApi.toolActivity(),
        dashboardApi.timeline(),
        dashboardApi.activity(),
      ]);
      setStats(s.data);
      setRiskDist(r.data || []);
      setThreatDist(t.data || []);
      setAgentActivity(a.data || []);
      setToolActivity(ta.data || []);
      setTimeline(tl.data || []);
      setRecent(act.data || { recentInteractions: [], recentAlerts: [] });
    } catch (err) {
      setError(extractErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const handleLoadDemo = async () => {
    setSeeding(true);
    try {
      const res = await securityApi.seedDemo();
      toast.success(res.data?.message || 'Demonstration scenarios loaded.');
      await loadAll();
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setSeeding(false);
    }
  };

  if (loading) return <LoadingState message="Fetching live security metrics from MongoDB..." />;

  const kpis = [
    { label: 'Active AI Agents', value: stats?.activeAgents ?? stats?.totalAgents ?? 0, icon: Bot, accent: '#4169E1', bg: '#EAF4FF', border: '#DBEAFE', iconBg: '#DBEAFE', hint: `${stats?.totalAgents ?? 0} total registered` },
    { label: 'Total Security Events', value: stats?.totalInteractions ?? 0, icon: Activity, accent: '#0D9488', bg: '#F0FDFA', border: '#CCFBF1', iconBg: '#CCFBF1', hint: `${stats?.actualToolCalls ?? 0} tool calls` },
    { label: 'Allowed Operations', value: stats?.allowedToolCalls ?? stats?.safeInteractions ?? 0, icon: ShieldCheck, accent: '#10B981', bg: '#ECFDF5', border: '#D1FAE5', iconBg: '#D1FAE5', hint: `${stats?.safeInteractions ?? 0} safe prompts` },
    { label: 'Blocked Operations', value: stats?.blockedToolCalls ?? stats?.blockedInteractions ?? 0, icon: ShieldX, accent: '#EF476F', bg: '#FFF1F4', border: '#FFE4E9', iconBg: '#FFE4E9', hint: `${stats?.blockedInteractions ?? 0} blocked prompts` },
    { label: 'Pending Approvals', value: stats?.pendingHumanApprovals ?? 0, icon: Clock, accent: '#F59E0B', bg: '#FFFBEB', border: '#FEF3C7', iconBg: '#FEF3C7', hint: `${stats?.behaviourAnomalies ?? 0} anomalies` },
    { label: 'High-Risk Incidents', value: stats?.criticalThreats ?? 0, icon: AlertOctagon, accent: '#8B5CF6', bg: '#F3EEFF', border: '#EDE9FE', iconBg: '#EDE9FE', hint: `${stats?.promptInjectionAttempts ?? 0} injections` },
  ];

  const isEmpty = (stats?.totalInteractions ?? 0) === 0 && (stats?.actualToolCalls ?? 0) === 0;
  const safeVsBlockedData = [
    { name: 'Allowed', count: stats?.safeInteractions ?? 0, fill: '#10B981' },
    { name: 'Blocked', count: stats?.blockedInteractions ?? 0, fill: '#EF476F' },
    { name: 'Pending', count: stats?.pendingHumanApprovals ?? 0, fill: '#F59E0B' },
  ];

  const firstName = (user?.name || 'Security Analyst').split(' ')[0];

  return (
    <div>
      {error && (
        <div className="banner banner-error">
          <span>{error}</span>
          <button className="btn btn-secondary btn-sm" onClick={loadAll}>Retry</button>
        </div>
      )}

      {stats?.hasDemonstrationData && (
        <div className="banner banner-warning">
          <span><strong>Note:</strong> Dashboard currently includes clearly labelled demonstration dataset records evaluated through the real security engine.</span>
          <button className="btn btn-secondary btn-sm" onClick={() => navigate('/monitoring')}>Inspect Logs</button>
        </div>
      )}

      {/* Welcome Hero Banner */}
      <div className="welcome-banner">
        <div>
          <div style={{ marginBottom: 10 }}>
            <AgentShieldLogo size={36} subtitle="Secure. Monitor. Protect." />
          </div>
          <h2>Welcome back, {firstName}</h2>
          <p>
            Real-time autonomous AI agent security posture backed by MongoDB interaction logs, zero-trust gateway telemetry, and explainable policy alerts.
          </p>
          <div style={{ display: 'flex', gap: 10, marginTop: 14, flexWrap: 'wrap' }}>
            <button className="btn btn-primary btn-sm" onClick={() => navigate('/workspace')}>
              AI Workspace <ArrowRight size={14} />
            </button>
            <button className="btn btn-secondary btn-sm" onClick={() => navigate('/gateway')}>
              Gateway Monitor
            </button>
            <button className="btn btn-secondary btn-sm" onClick={loadAll}>
              <RefreshCw size={14} /> Refresh
            </button>
          </div>
        </div>
        <div className="welcome-illustration" aria-hidden="true">
          <div style={{
            width: 96, height: 96, borderRadius: 24,
            background: 'linear-gradient(135deg, rgba(65,105,225,0.12), rgba(139,92,246,0.16))',
            border: '1px solid #DBEAFE',
            display: 'grid', placeItems: 'center',
            boxShadow: '0 10px 28px rgba(65,105,225,0.12)',
          }}>
            <AgentShieldLogo size={58} showText={false} />
          </div>
        </div>
      </div>

      {/* 6 Pastel KPI Cards */}
      <div className="kpi-grid">
        {kpis.map(({ label, value, icon: Icon, accent, bg, border, iconBg, hint }) => (
          <div
            className="kpi-card"
            key={label}
            style={{
              '--kpi-accent': accent,
              '--kpi-bg': bg,
              '--kpi-border': border,
              '--kpi-icon-bg': iconBg,
            }}
          >
            <div className="kpi-top">
              <span className="kpi-label">{label}</span>
              <div className="kpi-icon">
                <Icon size={17} />
              </div>
            </div>
            <div className="kpi-value">{value}</div>
            <div className="kpi-hint">{hint}</div>
          </div>
        ))}
      </div>

      {isEmpty ? (
        <div className="panel">
          <EmptyState
            icon={Database}
            title="No Security Interactions Recorded Yet"
            description="Your MongoDB database is connected and ready with 3 default agents. Run prompts in the Agent Simulator, execute the 22-scenario Testing Lab, or load a clearly labelled demonstration dataset through the real security engine."
            action={
              <div style={{ display: 'flex', gap: 10, justifyContent: 'center', flexWrap: 'wrap' }}>
                <button className="btn btn-primary" onClick={handleLoadDemo} disabled={seeding}>
                  <Database size={15} /> {seeding ? 'Evaluating Demo Scenarios...' : 'Load Labelled Demo Scenarios'}
                </button>
                <button className="btn btn-secondary" onClick={() => navigate('/simulator')}>
                  Open Agent Simulator
                </button>
              </div>
            }
          />
        </div>
      ) : (
        <>
          {/* Charts Row 1 */}
          <div className="grid-asymmetric">
            <div className="panel">
              <div className="panel-header">
                <div>
                  <div className="panel-title"><TrendingUp size={16} color="var(--accent-cyan)" /> Security Events Over Time</div>
                  <div className="panel-subtitle">Daily safe, blocked, and pending-approval interactions</div>
                </div>
              </div>
              <div style={{ height: 260 }}>
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={timeline}>
                    <defs>
                      <linearGradient id="gradSafe" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#10B981" stopOpacity={0.3} />
                        <stop offset="95%" stopColor="#10B981" stopOpacity={0.02} />
                      </linearGradient>
                      <linearGradient id="gradBlocked" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#EF476F" stopOpacity={0.28} />
                        <stop offset="95%" stopColor="#EF476F" stopOpacity={0.02} />
                      </linearGradient>
                    </defs>
                    <CartesianGrid stroke="#E2E8F0" strokeDasharray="3 3" />
                    <XAxis dataKey="date" stroke="#64748B" fontSize={11} />
                    <YAxis stroke="#64748B" fontSize={11} allowDecimals={false} />
                    <Tooltip contentStyle={tooltipStyle} />
                    <Legend wrapperStyle={{ fontSize: 12, color: '#64748B' }} />
                    <Area type="monotone" dataKey="safe" name="Allowed" stroke="#10B981" fill="url(#gradSafe)" strokeWidth={2.5} />
                    <Area type="monotone" dataKey="blocked" name="Blocked" stroke="#EF476F" fill="url(#gradBlocked)" strokeWidth={2.5} />
                    <Area type="monotone" dataKey="pending" name="Pending" stroke="#F59E0B" fill="transparent" strokeWidth={2} />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="panel">
              <div className="panel-header">
                <div>
                  <div className="panel-title">Risk Distribution</div>
                  <div className="panel-subtitle">Breakdown by explainable risk level</div>
                </div>
              </div>
              <div style={{ height: 260 }}>
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={riskDist.filter((d) => d.count > 0)}
                      dataKey="count"
                      nameKey="level"
                      cx="50%"
                      cy="50%"
                      innerRadius={56}
                      outerRadius={88}
                      paddingAngle={4}
                    >
                      {riskDist.filter((d) => d.count > 0).map((entry) => (
                        <Cell key={entry.level} fill={RISK_COLORS[entry.level] || '#3b82f6'} />
                      ))}
                    </Pie>
                    <Tooltip contentStyle={tooltipStyle} />
                    <Legend wrapperStyle={{ fontSize: 12 }} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* Charts Row 2 */}
          <div className="grid-3">
            <div className="panel">
              <div className="panel-header">
                <div className="panel-title">Safe vs Blocked Interactions</div>
              </div>
              <div style={{ height: 230 }}>
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={safeVsBlockedData}>
                    <CartesianGrid stroke="#E2E8F0" strokeDasharray="3 3" />
                    <XAxis dataKey="name" stroke="#64748B" fontSize={11} />
                    <YAxis stroke="#64748B" fontSize={11} allowDecimals={false} />
                    <Tooltip contentStyle={tooltipStyle} />
                    <Bar dataKey="count" radius={[8, 8, 0, 0]}>
                      {safeVsBlockedData.map((entry) => (
                        <Cell key={entry.name} fill={entry.fill} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="panel">
              <div className="panel-header">
                <div className="panel-title">Threat Categories</div>
              </div>
              <div style={{ height: 230 }}>
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={threatDist.slice(0, 6)} layout="vertical" margin={{ left: 10, right: 16 }}>
                    <CartesianGrid stroke="#E2E8F0" strokeDasharray="3 3" />
                    <XAxis type="number" stroke="#64748B" fontSize={11} allowDecimals={false} />
                    <YAxis type="category" dataKey="label" stroke="#64748B" fontSize={10.5} width={115} />
                    <Tooltip contentStyle={tooltipStyle} />
                    <Bar dataKey="count" fill="#8B5CF6" radius={[0, 8, 8, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="panel">
              <div className="panel-header">
                <div className="panel-title">Agent Activity</div>
              </div>
              <div style={{ height: 230 }}>
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={agentActivity}>
                    <CartesianGrid stroke="#E2E8F0" strokeDasharray="3 3" />
                    <XAxis dataKey="agentName" stroke="#64748B" fontSize={10.5} />
                    <YAxis stroke="#64748B" fontSize={11} allowDecimals={false} />
                    <Tooltip contentStyle={tooltipStyle} />
                    <Legend wrapperStyle={{ fontSize: 11 }} />
                    <Bar dataKey="safe" name="Allowed" stackId="a" fill="#10B981" />
                    <Bar dataKey="blocked" name="Blocked" stackId="a" fill="#EF476F" />
                    <Bar dataKey="pending" name="Pending" stackId="a" fill="#F59E0B" radius={[6, 6, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* Gateway & Tool Execution Summary Bar */}
          {toolActivity.length > 0 && (
            <div className="panel" style={{ marginBottom: 18 }}>
              <div className="panel-header">
                <div>
                  <div className="panel-title">Tool Execution Activity (Zero-Trust Gateway)</div>
                  <div className="panel-subtitle">Allowed vs blocked vs approval-paused calls per registered tool</div>
                </div>
                <div style={{ display: 'flex', gap: 10, fontSize: 12 }}>
                  <span className="badge badge-critical">Injections: {stats?.promptInjectionAttempts ?? 0}</span>
                  <span className="badge badge-high">Perm Violations: {stats?.permissionViolations ?? 0}</span>
                  <span className="badge badge-medium">Anomalies: {stats?.behaviourAnomalies ?? 0}</span>
                </div>
              </div>
              <div style={{ height: 220 }}>
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={toolActivity}>
                    <CartesianGrid stroke="#E2E8F0" strokeDasharray="3 3" />
                    <XAxis dataKey="toolId" stroke="#64748B" fontSize={10.5} />
                    <YAxis stroke="#64748B" fontSize={11} allowDecimals={false} />
                    <Tooltip contentStyle={tooltipStyle} />
                    <Legend wrapperStyle={{ fontSize: 11 }} />
                    <Bar dataKey="allowed" name="Allowed" stackId="t" fill="#10B981" />
                    <Bar dataKey="blocked" name="Blocked" stackId="t" fill="#EF476F" />
                    <Bar dataKey="pending" name="Pending Approval" stackId="t" fill="#F59E0B" radius={[6, 6, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          )}

          {/* Recent Activity & Recent Alerts */}
          <div className="grid-asymmetric">
            <div className="panel">
              <div className="panel-header">
                <div>
                  <div className="panel-title"><Activity size={16} color="var(--accent-blue)" /> Recent Activity</div>
                  <div className="panel-subtitle">Latest evaluated autonomous agent interactions</div>
                </div>
                <button className="btn btn-secondary btn-sm" onClick={() => navigate('/monitoring')}>
                  View All
                </button>
              </div>
              <div className="table-wrap">
                <table className="table">
                  <thead>
                    <tr>
                      <th>Timestamp</th>
                      <th>Agent</th>
                      <th>Instruction</th>
                      <th>Threat Category</th>
                      <th>Risk</th>
                      <th>Decision</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(recent.recentInteractions || []).map((item) => (
                      <tr key={item.id}>
                        <td style={{ whiteSpace: 'nowrap', fontSize: 12, color: 'var(--text-secondary)' }}>
                          {formatDateTime(item.timestamp)}
                        </td>
                        <td style={{ fontWeight: 600 }}>{item.agentName}</td>
                        <td style={{ maxWidth: 230, color: 'var(--text-secondary)' }}>{truncate(item.instruction, 48)}</td>
                        <td>
                          <span className={item.threatCategories?.[0] === 'LEGITIMATE_OPERATION' ? 'badge badge-allow' : 'badge badge-purple'}>
                            {formatCategory(item.threatCategories?.[0])}
                          </span>
                        </td>
                        <td>
                          <span className="mono" style={{ fontWeight: 700, color: riskColor(item.riskLevel) }}>
                            {item.riskScore}
                          </span>
                        </td>
                        <td><span className={badgeClass(item.decision)}>{item.decision?.replaceAll('_', ' ')}</span></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="panel">
              <div className="panel-header">
                <div>
                  <div className="panel-title"><Bell size={16} color="#EF476F" /> Recent Alerts</div>
                  <div className="panel-subtitle">Security violations requiring attention</div>
                </div>
                <button className="btn btn-secondary btn-sm" onClick={() => navigate('/alerts')}>
                  Manage
                </button>
              </div>
              {(recent.recentAlerts || []).length === 0 ? (
                <div style={{ padding: 24, textAlign: 'center', fontSize: 13, color: 'var(--text-muted)' }}>
                  No security alerts generated yet.
                </div>
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                  {recent.recentAlerts.map((alert) => (
                    <div
                      key={alert.id}
                      onClick={() => navigate('/alerts')}
                      style={{
                        padding: 12, borderRadius: 10, cursor: 'pointer',
                        background: 'var(--surface-secondary)', border: '1px solid var(--border)',
                      }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, marginBottom: 4 }}>
                        <strong style={{ fontSize: 12.5 }}>{truncate(alert.title, 34)}</strong>
                        <span className={badgeClass(alert.severity)}>{alert.severity}</span>
                      </div>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: 11.5, color: 'var(--text-muted)' }}>
                        <span>{alert.agentName} · {formatDateTime(alert.createdAt)}</span>
                        <span className={badgeClass(alert.status)} style={{ fontSize: 9.5 }}>{alert.status}</span>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </>
      )}
    </div>
  );
};

export default DashboardPage;
