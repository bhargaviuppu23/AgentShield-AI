import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { User, Shield, Bell, Info, LogOut, Save, Users } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { usersApi, healthApi, extractErrorMessage } from '../services/api';
import { badgeClass, formatDateTime } from '../utils/format';

const SettingsPage = () => {
  const { user, isAdmin, logout, updateUser } = useAuth();
  const toast = useToast();
  const navigate = useNavigate();

  const [prefs, setPrefs] = useState({
    emailAlerts: true,
    criticalAlertSound: false,
    strictMode: true,
    autoBlockHighRisk: true,
    requireApprovalForDestructive: true,
    ...(user?.preferences || {}),
  });
  const [saving, setSaving] = useState(false);
  const [users, setUsers] = useState([]);
  const [health, setHealth] = useState(null);

  useEffect(() => {
    healthApi.check().then((res) => setHealth(res.data)).catch(() => setHealth({ status: 'OFFLINE' }));
    if (isAdmin) {
      usersApi.list().then((res) => setUsers(res.data || [])).catch(() => {});
    }
  }, [isAdmin]);

  const togglePref = (key) => {
    setPrefs((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  const handleSavePrefs = async () => {
    setSaving(true);
    try {
      const res = await usersApi.updatePreferences(prefs);
      updateUser(res.data);
      toast.success('Security and notification preferences saved to MongoDB.');
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  const handleRoleChange = async (userId, nextRole) => {
    try {
      await usersApi.updateRole(userId, nextRole);
      toast.success('User role updated.');
      const res = await usersApi.list();
      setUsers(res.data || []);
    } catch (err) {
      toast.error(extractErrorMessage(err));
    }
  };

  const handleLogout = () => {
    logout();
    navigate('/login');
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div className="grid-2" style={{ marginBottom: 0 }}>
        {/* Profile */}
        <div className="panel">
          <div className="panel-header">
            <div className="panel-title"><User size={16} color="var(--accent-cyan)" /> User Profile & Account</div>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12, fontSize: 13.5 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', padding: '10px 12px', background: 'var(--bg-input)', borderRadius: 8 }}>
              <span style={{ color: 'var(--text-muted)' }}>Name</span>
              <strong>{user?.name}</strong>
            </div>
            <div style={{ display: 'flex', justifyContent: 'space-between', padding: '10px 12px', background: 'var(--bg-input)', borderRadius: 8 }}>
              <span style={{ color: 'var(--text-muted)' }}>Email</span>
              <span className="mono">{user?.email}</span>
            </div>
            <div style={{ display: 'flex', justifyContent: 'space-between', padding: '10px 12px', background: 'var(--bg-input)', borderRadius: 8 }}>
              <span style={{ color: 'var(--text-muted)' }}>Role</span>
              <span className={user?.role === 'ADMIN' ? 'badge badge-purple' : 'badge badge-cyan'}>{user?.role}</span>
            </div>
            <div style={{ display: 'flex', justifyContent: 'space-between', padding: '10px 12px', background: 'var(--bg-input)', borderRadius: 8 }}>
              <span style={{ color: 'var(--text-muted)' }}>Member Since</span>
              <span>{formatDateTime(user?.createdAt)}</span>
            </div>
            <button className="btn btn-danger" style={{ marginTop: 8, alignSelf: 'flex-start' }} onClick={handleLogout}>
              <LogOut size={15} /> Sign Out
            </button>
          </div>
        </div>

        {/* App Info */}
        <div className="panel">
          <div className="panel-header">
            <div className="panel-title"><Info size={16} color="var(--accent-purple)" /> Application Information</div>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12, fontSize: 13.5 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', padding: '10px 12px', background: 'var(--bg-input)', borderRadius: 8 }}>
              <span style={{ color: 'var(--text-muted)' }}>Platform</span>
              <strong>AgentShield AI (PS 06)</strong>
            </div>
            <div style={{ display: 'flex', justifyContent: 'space-between', padding: '10px 12px', background: 'var(--bg-input)', borderRadius: 8 }}>
              <span style={{ color: 'var(--text-muted)' }}>Version</span>
              <span className="mono">{health?.version || '1.0.0'}</span>
            </div>
            <div style={{ display: 'flex', justifyContent: 'space-between', padding: '10px 12px', background: 'var(--bg-input)', borderRadius: 8 }}>
              <span style={{ color: 'var(--text-muted)' }}>Backend Status</span>
              <span className={badgeClass(health?.status === 'UP' ? 'active' : 'critical')}>
                {health?.status || 'CHECKING'}
              </span>
            </div>
            <div style={{ display: 'flex', justifyContent: 'space-between', padding: '10px 12px', background: 'var(--bg-input)', borderRadius: 8 }}>
              <span style={{ color: 'var(--text-muted)' }}>API Base URL</span>
              <span className="mono" style={{ fontSize: 11.5 }}>{import.meta.env.VITE_API_BASE_URL || 'http://localhost:8080/api'}</span>
            </div>
            <div style={{ display: 'flex', justifyContent: 'space-between', padding: '10px 12px', background: 'var(--bg-input)', borderRadius: 8 }}>
              <span style={{ color: 'var(--text-muted)' }}>Assessment Engine</span>
              <span className="badge badge-low">Offline Rule + Risk Engine</span>
            </div>
          </div>
        </div>
      </div>

      {/* Security & Notification Preferences */}
      <div className="panel">
        <div className="panel-header">
          <div>
            <div className="panel-title"><Shield size={16} color="#10b981" /> Security & Notification Preferences</div>
            <div className="panel-subtitle">Persisted to your MongoDB user profile</div>
          </div>
          <button className="btn btn-primary btn-sm" onClick={handleSavePrefs} disabled={saving}>
            <Save size={14} /> {saving ? 'Saving...' : 'Save Preferences'}
          </button>
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          {[
            { key: 'strictMode', icon: Shield, title: 'Strict Policy Enforcement Mode', desc: 'Always preserve trusted system guardrails against ambiguous or indirect instructions.' },
            { key: 'autoBlockHighRisk', icon: Shield, title: 'Auto-Block High & Critical Risk Actions', desc: 'Automatically deny simulated operations scoring 60 or higher.' },
            { key: 'requireApprovalForDestructive', icon: Shield, title: 'Require Human Approval for Destructive Ops', desc: 'Pause sensitive updates or deletions for explicit analyst sign-off.' },
            { key: 'emailAlerts', icon: Bell, title: 'Security Alert Notifications', desc: 'Highlight new security alerts in the SOC console notification badge.' },
            { key: 'criticalAlertSound', icon: Bell, title: 'Critical Threat Audio Indicator', desc: 'Track preference for audio notification on critical severity events.' },
          ].map(({ key, icon: Icon, title, desc }) => (
            <div key={key} style={{
              display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 14,
              padding: 14, borderRadius: 10, background: 'var(--bg-input)', border: '1px solid var(--border-muted)',
            }}>
              <div style={{ display: 'flex', alignItems: 'flex-start', gap: 10 }}>
                <Icon size={16} color="var(--accent-cyan)" style={{ marginTop: 2 }} />
                <div>
                  <div style={{ fontWeight: 600, fontSize: 13.5 }}>{title}</div>
                  <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 2 }}>{desc}</div>
                </div>
              </div>
              <button
                type="button"
                className={`toggle-btn ${prefs[key] ? 'on' : ''}`}
                onClick={() => togglePref(key)}
                aria-label={`Toggle ${title}`}
              >
                <div className="toggle-knob" />
              </button>
            </div>
          ))}
        </div>
      </div>

      {/* Admin User Management */}
      {isAdmin && (
        <div className="panel">
          <div className="panel-header">
            <div>
              <div className="panel-title"><Users size={16} color="var(--accent-blue)" /> User Management (ADMIN Only)</div>
              <div className="panel-subtitle">Manage registered analyst and administrator roles</div>
            </div>
          </div>
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Email</th>
                  <th>Current Role</th>
                  <th>Joined</th>
                  <th>Assign Role</th>
                </tr>
              </thead>
              <tbody>
                {users.map((u) => (
                  <tr key={u.id}>
                    <td style={{ fontWeight: 600 }}>{u.name}</td>
                    <td className="mono" style={{ fontSize: 12 }}>{u.email}</td>
                    <td><span className={u.role === 'ADMIN' ? 'badge badge-purple' : 'badge badge-cyan'}>{u.role}</span></td>
                    <td style={{ fontSize: 12, color: 'var(--text-muted)' }}>{formatDateTime(u.createdAt)}</td>
                    <td>
                      <select
                        className="select"
                        style={{ minWidth: 160, padding: '6px 10px' }}
                        value={u.role}
                        onChange={(e) => handleRoleChange(u.id, e.target.value)}
                      >
                        <option value="ADMIN">ADMIN</option>
                        <option value="SECURITY_ANALYST">SECURITY_ANALYST</option>
                        <option value="AUTHORIZED_USER">AUTHORIZED_USER</option>
                      </select>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};

export default SettingsPage;
