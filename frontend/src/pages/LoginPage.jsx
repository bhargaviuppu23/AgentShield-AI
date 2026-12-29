import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { Lock, Activity, KeyRound, AlertTriangle, ArrowRight } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { extractErrorMessage } from '../services/api';
import AgentShieldLogo from '../components/AgentShieldLogo';

const LoginPage = () => {
  const { login } = useAuth();
  const toast = useToast();
  const navigate = useNavigate();
  const [form, setForm] = useState({ email: '', password: '' });
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      await login(form);
      toast.success('Authenticated successfully. Welcome to AgentShield AI.');
      navigate('/dashboard');
    } catch (err) {
      setError(extractErrorMessage(err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="auth-page">
      <div className="auth-hero">
        <div>
          <div style={{ marginBottom: 42 }}>
            <AgentShieldLogo size={48} subtitle="Secure. Monitor. Protect." />
          </div>

          <h1>
            Defend Autonomous AI Agents<br />
            <span style={{
              background: 'linear-gradient(90deg, #4169E1, #8B5CF6)',
              WebkitBackgroundClip: 'text',
              WebkitTextFillColor: 'transparent',
            }}>Before Every Action.</span>
          </h1>
          <p>
            An enterprise security assessment and monitoring platform that detects prompt injections,
            instruction conflicts, credential theft, and privilege violations with deterministic,
            explainable risk scoring and backend-enforced permissions.
          </p>

          <div className="auth-features">
            <div className="auth-feature-card">
              <div className="kpi-icon" style={{ background: '#FFE4E9', color: '#EF476F', marginBottom: 10 }}>
                <AlertTriangle size={18} />
              </div>
              <div style={{ fontWeight: 700, fontSize: 13.5, color: 'var(--text-primary)' }}>Prompt Injection Engine</div>
              <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 4 }}>
                Detects direct overrides, system prompt leaks, jailbreaks, and indirect document injections.
              </div>
            </div>
            <div className="auth-feature-card">
              <div className="kpi-icon" style={{ background: '#DBEAFE', color: '#4169E1', marginBottom: 10 }}>
                <KeyRound size={18} />
              </div>
              <div style={{ fontWeight: 700, fontSize: 13.5, color: 'var(--text-primary)' }}>Zero-Trust Permissions</div>
              <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 4 }}>
                Server-side RBAC matrix verified against MongoDB before any tool executes.
              </div>
            </div>
            <div className="auth-feature-card">
              <div className="kpi-icon" style={{ background: '#EDE9FE', color: '#8B5CF6', marginBottom: 10 }}>
                <Lock size={18} />
              </div>
              <div style={{ fontWeight: 700, fontSize: 13.5, color: 'var(--text-primary)' }}>Explainable Risk Scoring</div>
              <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 4 }}>
                Weighted 0–100 score with clear Allow, Block, or Approval decisions.
              </div>
            </div>
            <div className="auth-feature-card">
              <div className="kpi-icon" style={{ background: '#CCFBF1', color: '#0D9488', marginBottom: 10 }}>
                <Activity size={18} />
              </div>
              <div style={{ fontWeight: 700, fontSize: 13.5, color: 'var(--text-primary)' }}>SOC Monitoring & Reports</div>
              <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 4 }}>
                Real-time alerts, SHA-256 audit chain, red-team lab, and PDF/CSV reports.
              </div>
            </div>
          </div>
        </div>

        <div style={{ fontSize: 12, color: 'var(--text-secondary)', fontWeight: 500 }}>
          AgentShield AI · Secure. Monitor. Protect. · Zero-Trust AI Agent Security Platform
        </div>
      </div>

      <div className="auth-form-side">
        <div className="auth-card">
          <div style={{ marginBottom: 24 }}>
            <div className="badge badge-info" style={{ marginBottom: 12 }}>SOC Console Access</div>
            <h2 style={{ fontSize: 24, fontWeight: 800, letterSpacing: '-0.02em', color: 'var(--text-primary)' }}>Sign in to AgentShield</h2>
            <p style={{ fontSize: 13, color: 'var(--text-secondary)', marginTop: 6 }}>
              Authenticate with your analyst or administrator credentials.
            </p>
          </div>

          {error && (
            <div className="banner banner-error" style={{ marginBottom: 16 }}>
              <span>{error}</span>
            </div>
          )}

          <form onSubmit={handleSubmit}>
            <div className="form-group">
              <label className="form-label" htmlFor="login-email">Email Address</label>
              <input
                id="login-email"
                type="email"
                className="input"
                placeholder="analyst@organisation.com"
                required
                value={form.email}
                onChange={(e) => setForm({ ...form, email: e.target.value })}
              />
            </div>

            <div className="form-group" style={{ marginBottom: 20 }}>
              <label className="form-label" htmlFor="login-password">Password</label>
              <input
                id="login-password"
                type="password"
                className="input"
                placeholder="Enter your password"
                required
                value={form.password}
                onChange={(e) => setForm({ ...form, password: e.target.value })}
              />
            </div>

            <button className="btn btn-primary btn-lg" type="submit" disabled={submitting} style={{ width: '100%' }}>
              {submitting ? 'Authenticating...' : <>Sign In <ArrowRight size={16} /></>}
            </button>
          </form>

          <p style={{ textAlign: 'center', fontSize: 13, color: 'var(--text-secondary)', marginTop: 22 }}>
            Need an account?{' '}
            <Link to="/register" style={{ color: 'var(--primary)', fontWeight: 600 }}>
              Create Account
            </Link>
          </p>

          <div style={{ marginTop: 14, paddingTop: 14, borderTop: '1px solid var(--border)', textAlign: 'center' }}>
            <Link to="/preview" className="btn btn-secondary btn-sm" style={{ width: '100%' }}>
              Preview Dashboard UI (No Database Required)
            </Link>
          </div>
        </div>
      </div>
    </div>
  );
};

export default LoginPage;
