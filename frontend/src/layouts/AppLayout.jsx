import { useEffect, useState } from 'react';
import { NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom';
import {
  LayoutDashboard, Bot, Terminal, SearchCheck, KeyRound,
  Activity, Bell, FileText, FlaskConical, Settings, LogOut,
  Search, Menu, X, ChevronDown, UserCheck, Sparkles, ShieldHalf,
  ClipboardCheck, FileSearch, GitBranch, Radar, PanelLeftClose, PanelLeftOpen
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { alertsApi } from '../services/api';
import { badgeClass, formatDateTime, truncate } from '../utils/format';
import AgentShieldLogo from '../components/AgentShieldLogo';
import StepUpModal from '../components/StepUpModal';

const NAV_ITEMS = [
  { to: '/dashboard', label: 'Dashboard', icon: LayoutDashboard, color: '#4169E1', bg: '#DBEAFE' },
  { to: '/workspace', label: 'AI Agent Workspace', icon: Sparkles, color: '#8B5CF6', bg: '#EDE9FE' },
  { to: '/gateway', label: 'Gateway & Tool Monitor', icon: ShieldHalf, color: '#0D9488', bg: '#CCFBF1' },
  { to: '/approvals', label: 'Approval Centre', icon: ClipboardCheck, color: '#D97706', bg: '#FEF3C7' },
  { to: '/documents', label: 'Document Security', icon: FileSearch, color: '#0284C7', bg: '#E0F2FE' },
  { to: '/investigation', label: 'Attack Investigation', icon: GitBranch, color: '#7C3AED', bg: '#F3EEFF' },
  { to: '/behaviour', label: 'Behaviour Monitoring', icon: Radar, color: '#E11D48', bg: '#FFE4E9' },
  { to: '/agents', label: 'AI Agents', icon: Bot, color: '#2563EB', bg: '#EAF4FF' },
  { to: '/simulator', label: 'Agent Simulator', icon: Terminal, color: '#0D9488', bg: '#CCFBF1' },
  { to: '/analysis', label: 'Security Analysis', icon: SearchCheck, color: '#4169E1', bg: '#DBEAFE' },
  { to: '/permissions', label: 'Permission Management', icon: KeyRound, color: '#8B5CF6', bg: '#EDE9FE' },
  { to: '/monitoring', label: 'Activity Monitoring', icon: Activity, color: '#0284C7', bg: '#E0F2FE' },
  { to: '/alerts', label: 'Security Alerts', icon: Bell, color: '#EF476F', bg: '#FFE4E9', showBadge: true },
  { to: '/reports', label: 'Assessment Reports', icon: FileText, color: '#059669', bg: '#D1FAE5' },
  { to: '/testing-lab', label: 'Testing Lab', icon: FlaskConical, color: '#7C3AED', bg: '#EDE9FE' },
  { to: '/settings', label: 'Settings', icon: Settings, color: '#475569', bg: '#F1F5F9' },
];

const PAGE_TITLES = {
  '/dashboard': 'Security Operations Dashboard',
  '/workspace': 'AI Agent Runtime Workspace',
  '/gateway': 'Security Gateway & Tool Monitor',
  '/approvals': 'Human-in-the-Loop Approval Centre',
  '/documents': 'Document Security Workspace',
  '/investigation': 'Attack Replay & Incident Investigation',
  '/behaviour': 'Agent Behaviour Monitoring',
  '/agents': 'Autonomous AI Agents',
  '/simulator': 'Agent Simulator',
  '/analysis': 'Security Analysis Engine',
  '/permissions': 'Permission Management Matrix',
  '/monitoring': 'Activity Monitoring',
  '/alerts': 'Security Alerts',
  '/reports': 'Assessment Reports',
  '/testing-lab': 'Adversarial Testing Lab',
  '/settings': 'Settings & Administration',
};

const AppLayout = () => {
  const { user, logout, sessionMeta, setStepUpPrompt } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [collapsed, setCollapsed] = useState(false);
  const [notifOpen, setNotifOpen] = useState(false);
  const [profileOpen, setProfileOpen] = useState(false);
  const [newAlerts, setNewAlerts] = useState([]);
  const [quickSearch, setQuickSearch] = useState('');

  useEffect(() => {
    setSidebarOpen(false);
    setNotifOpen(false);
    setProfileOpen(false);
  }, [location.pathname]);

  useEffect(() => {
    let active = true;
    const fetchAlerts = () => {
      alertsApi.list({ status: 'NEW' })
        .then((res) => { if (active) setNewAlerts(res.data || []); })
        .catch(() => {});
    };
    fetchAlerts();
    const timer = setInterval(fetchAlerts, 25000);
    return () => { active = false; clearInterval(timer); };
  }, [location.pathname]);

  const handleLogout = () => {
    logout();
    navigate('/login');
  };

  const handleQuickSearch = (e) => {
    e.preventDefault();
    if (quickSearch.trim()) {
      navigate(`/monitoring?search=${encodeURIComponent(quickSearch.trim())}`);
      setQuickSearch('');
    }
  };

  const initials = (user?.name || 'U')
    .split(' ')
    .map((p) => p[0])
    .join('')
    .slice(0, 2)
    .toUpperCase();

  const pageTitle = PAGE_TITLES[location.pathname] || 'AgentShield AI';

  return (
    <div className="app-shell">
      {sidebarOpen && (
        <div
          style={{ position: 'fixed', inset: 0, background: 'rgba(23,37,84,0.28)', zIndex: 35 }}
          onClick={() => setSidebarOpen(false)}
        />
      )}

      {/* Light Enterprise Sidebar */}
      <aside className={`sidebar ${sidebarOpen ? 'open' : ''} ${collapsed ? 'collapsed' : ''}`}>
        <div className="sidebar-brand">
          <AgentShieldLogo size={36} compact={collapsed} />
          <button
            type="button"
            className="sidebar-collapse-btn"
            onClick={() => setCollapsed((v) => !v)}
            title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          >
            {collapsed ? <PanelLeftOpen size={15} /> : <PanelLeftClose size={15} />}
          </button>
          <button
            className="mobile-menu-btn"
            onClick={() => setSidebarOpen(false)}
            aria-label="Close sidebar"
          >
            <X size={16} />
          </button>
        </div>

        <nav className="sidebar-nav">
          {!collapsed && <div className="nav-section-label">Security Console</div>}
          {NAV_ITEMS.map(({ to, label, icon: Icon, color, bg, showBadge }) => (
            <NavLink
              key={to}
              to={to}
              title={collapsed ? label : undefined}
              className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}
            >
              <span className="nav-icon-wrap" style={{ background: bg, color }}>
                <Icon size={15} />
              </span>
              {!collapsed && <span>{label}</span>}
              {!collapsed && showBadge && newAlerts.length > 0 && (
                <span className="nav-badge">{newAlerts.length}</span>
              )}
            </NavLink>
          ))}
        </nav>

        <div className="sidebar-footer">
          <button
            className="nav-link"
            onClick={handleLogout}
            title={collapsed ? 'Logout' : undefined}
            style={{ color: 'var(--danger-text)' }}
          >
            <span className="nav-icon-wrap" style={{ background: 'var(--danger-light)', color: 'var(--danger)' }}>
              <LogOut size={15} />
            </span>
            {!collapsed && <span>Logout</span>}
          </button>
        </div>
      </aside>

      {/* Main Content */}
      <div className={`main-area ${collapsed ? 'collapsed' : ''}`}>
        <header className="topbar">
          <div className="topbar-left">
            <button
              className="mobile-menu-btn"
              onClick={() => setSidebarOpen(true)}
              aria-label="Open menu"
            >
              <Menu size={18} />
            </button>
            <h1 className="page-title">{pageTitle}</h1>
          </div>

          <div className="topbar-right">
            <form className="topbar-search" onSubmit={handleQuickSearch}>
              <Search size={14} color="var(--text-muted)" />
              <input
                type="text"
                placeholder="Search interactions..."
                value={quickSearch}
                onChange={(e) => setQuickSearch(e.target.value)}
              />
            </form>

            <span className="live-pill" title="Connected to AgentShield Security Backend">
              <span className="live-dot" /> Live
            </span>

            {/* Notifications */}
            <div style={{ position: 'relative' }}>
              <button
                className="icon-btn"
                onClick={() => { setNotifOpen((v) => !v); setProfileOpen(false); }}
                aria-label="Security alerts notifications"
              >
                <Bell size={17} />
                {newAlerts.length > 0 && <span className="notif-dot">{newAlerts.length > 9 ? '9+' : newAlerts.length}</span>}
              </button>
              {notifOpen && (
                <div className="dropdown-menu" style={{ width: 320 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', padding: '6px 10px 8px', borderBottom: '1px solid var(--border)' }}>
                    <strong style={{ fontSize: 12.5, color: 'var(--text-primary)' }}>Open Alerts ({newAlerts.length})</strong>
                    <button
                      onClick={() => navigate('/alerts')}
                      style={{ background: 'none', border: 'none', color: 'var(--primary)', fontSize: 11.5, fontWeight: 600, cursor: 'pointer' }}
                    >
                      View all
                    </button>
                  </div>
                  {newAlerts.length === 0 ? (
                    <div style={{ padding: 16, textAlign: 'center', fontSize: 12.5, color: 'var(--text-muted)' }}>
                      No unacknowledged alerts.
                    </div>
                  ) : (
                    newAlerts.slice(0, 4).map((a) => (
                      <div
                        key={a.id}
                        onClick={() => navigate('/alerts')}
                        style={{ padding: '10px', borderRadius: 8, cursor: 'pointer', borderBottom: '1px solid #F1F5F9' }}
                      >
                        <div style={{ display: 'flex', justifyContent: 'space-between', gap: 6, marginBottom: 3 }}>
                          <span style={{ fontSize: 12, fontWeight: 600, color: 'var(--text-primary)' }}>{truncate(a.alertType, 28)}</span>
                          <span className={badgeClass(a.severity)} style={{ fontSize: 9.5 }}>{a.severity}</span>
                        </div>
                        <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                          {a.agentName} · {formatDateTime(a.createdAt)}
                        </div>
                      </div>
                    ))
                  )}
                </div>
              )}
            </div>

            {/* Profile Dropdown */}
            <div style={{ position: 'relative' }}>
              <button
                className="profile-pill"
                onClick={() => { setProfileOpen((v) => !v); setNotifOpen(false); }}
              >
                <div className="avatar">{initials}</div>
                <div className="profile-meta">
                  <span className="profile-name">{user?.name || 'User'}</span>
                  <span className="profile-role">{user?.role?.replace('_', ' ') || 'ANALYST'}</span>
                </div>
                <ChevronDown size={14} color="var(--text-muted)" />
              </button>
              {profileOpen && (
                <div className="dropdown-menu" style={{ minWidth: 225 }}>
                  <div style={{ padding: '8px 10px', borderBottom: '1px solid var(--border)', marginBottom: 6 }}>
                    <div style={{ fontSize: 12.5, fontWeight: 600, color: 'var(--text-primary)' }}>{user?.name}</div>
                    <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>{user?.email}</div>
                  </div>
                  <button className="nav-link" onClick={() => navigate('/settings')}>
                    <span className="nav-icon-wrap" style={{ background: 'var(--primary-light)', color: 'var(--primary)' }}>
                      <UserCheck size={14} />
                    </span>
                    Profile & Settings
                  </button>
                  <button className="nav-link" style={{ color: 'var(--danger-text)' }} onClick={handleLogout}>
                    <span className="nav-icon-wrap" style={{ background: 'var(--danger-light)', color: 'var(--danger)' }}>
                      <LogOut size={14} />
                    </span>
                    Logout
                  </button>
                </div>
              )}
            </div>
          </div>
        </header>

        <main className="page-content">
          {sessionMeta?.requiresStepUp && (
            <div className="banner banner-warning" style={{ marginBottom: 16 }}>
              <span>
                <strong>Session Verification Required:</strong>{' '}
                {sessionMeta.legacyToken
                  ? 'Your session token predates risk-based security. Sign out and sign in again to unlock sensitive actions.'
                  : `Session flagged ${sessionMeta.riskLevel} (risk ${sessionMeta.riskScore}/100). Sensitive operations are paused until verified.`}
              </span>
              {!sessionMeta.legacyToken && (
                <button
                  className="btn btn-warning btn-sm"
                  onClick={() => setStepUpPrompt({
                    mode: 'STEP_UP_REQUIRED',
                    message: 'Verify your identity to unlock sensitive operations on this session.',
                    challengeId: sessionMeta.challengeId,
                    method: sessionMeta.challengeMethod,
                  })}
                >
                  Verify Session
                </button>
              )}
            </div>
          )}
          <Outlet />
        </main>
        <StepUpModal />
      </div>
    </div>
  );
};

export default AppLayout;
