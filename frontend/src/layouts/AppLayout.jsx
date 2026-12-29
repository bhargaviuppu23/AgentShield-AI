import { useEffect, useState } from 'react';
import { NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom';
import {
  Shield, LayoutDashboard, Bot, Terminal, SearchCheck, KeyRound,
  Activity, Bell, FileText, FlaskConical, Settings, LogOut,
  Search, Menu, X, ChevronDown, UserCheck, Sparkles, ShieldHalf,
  ClipboardCheck, FileSearch, GitBranch, Radar
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { alertsApi } from '../services/api';
import { badgeClass, formatDateTime, truncate } from '../utils/format';

const NAV_ITEMS = [
  { to: '/dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { to: '/workspace', label: 'AI Agent Workspace', icon: Sparkles },
  { to: '/gateway', label: 'Gateway & Tool Monitor', icon: ShieldHalf },
  { to: '/approvals', label: 'Approval Centre', icon: ClipboardCheck },
  { to: '/documents', label: 'Document Security', icon: FileSearch },
  { to: '/investigation', label: 'Attack Investigation', icon: GitBranch },
  { to: '/behaviour', label: 'Behaviour Monitoring', icon: Radar },
  { to: '/agents', label: 'AI Agents', icon: Bot },
  { to: '/simulator', label: 'Agent Simulator', icon: Terminal },
  { to: '/analysis', label: 'Security Analysis', icon: SearchCheck },
  { to: '/permissions', label: 'Permission Management', icon: KeyRound },
  { to: '/monitoring', label: 'Activity Monitoring', icon: Activity },
  { to: '/alerts', label: 'Security Alerts', icon: Bell, showBadge: true },
  { to: '/reports', label: 'Assessment Reports', icon: FileText },
  { to: '/testing-lab', label: 'Testing Lab', icon: FlaskConical },
  { to: '/settings', label: 'Settings', icon: Settings },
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
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [sidebarOpen, setSidebarOpen] = useState(false);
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
      {/* Sidebar Overlay for Mobile */}
      {sidebarOpen && (
        <div
          style={{ position: 'fixed', inset: 0, background: 'rgba(0,0,0,0.6)', zIndex: 35 }}
          onClick={() => setSidebarOpen(false)}
        />
      )}

      {/* Persistent Sidebar */}
      <aside className={`sidebar ${sidebarOpen ? 'open' : ''}`}>
        <div className="sidebar-brand">
          <div className="brand-icon">
            <Shield size={21} />
          </div>
          <div>
            <div className="brand-title">AgentShield AI</div>
            <div className="brand-sub">PS 06 · SOC Console</div>
          </div>
          <button
            className="mobile-menu-btn"
            style={{ marginLeft: 'auto' }}
            onClick={() => setSidebarOpen(false)}
            aria-label="Close sidebar"
          >
            <X size={16} />
          </button>
        </div>

        <nav className="sidebar-nav">
          <div className="nav-section-label">Security Console</div>
          {NAV_ITEMS.map(({ to, label, icon: Icon, showBadge }) => (
            <NavLink
              key={to}
              to={to}
              className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}
            >
              <Icon size={17} />
              <span>{label}</span>
              {showBadge && newAlerts.length > 0 && (
                <span className="nav-badge">{newAlerts.length}</span>
              )}
            </NavLink>
          ))}
        </nav>

        <div className="sidebar-footer">
          <button className="nav-link" onClick={handleLogout} style={{ color: '#fca5a5' }}>
            <LogOut size={17} />
            <span>Logout</span>
          </button>
        </div>
      </aside>

      {/* Main Content */}
      <div className="main-area">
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
                  <div style={{ display: 'flex', justifyContent: 'space-between', padding: '6px 10px 8px', borderBottom: '1px solid var(--border-subtle)' }}>
                    <strong style={{ fontSize: 12.5 }}>Open Alerts ({newAlerts.length})</strong>
                    <button
                      onClick={() => navigate('/alerts')}
                      style={{ background: 'none', border: 'none', color: 'var(--accent-cyan)', fontSize: 11.5, cursor: 'pointer' }}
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
                        style={{ padding: '10px', borderRadius: 8, cursor: 'pointer', borderBottom: '1px solid rgba(148,163,184,0.08)' }}
                      >
                        <div style={{ display: 'flex', justifyContent: 'space-between', gap: 6, marginBottom: 3 }}>
                          <span style={{ fontSize: 12, fontWeight: 600 }}>{truncate(a.alertType, 28)}</span>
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
                <div className="dropdown-menu" style={{ minWidth: 220 }}>
                  <div style={{ padding: '8px 10px', borderBottom: '1px solid var(--border-subtle)', marginBottom: 6 }}>
                    <div style={{ fontSize: 12.5, fontWeight: 600 }}>{user?.name}</div>
                    <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>{user?.email}</div>
                  </div>
                  <button className="nav-link" onClick={() => navigate('/settings')}>
                    <UserCheck size={15} /> Profile & Settings
                  </button>
                  <button className="nav-link" style={{ color: '#fca5a5' }} onClick={handleLogout}>
                    <LogOut size={15} /> Logout
                  </button>
                </div>
              )}
            </div>
          </div>
        </header>

        <main className="page-content">
          <Outlet />
        </main>
      </div>
    </div>
  );
};

export default AppLayout;
