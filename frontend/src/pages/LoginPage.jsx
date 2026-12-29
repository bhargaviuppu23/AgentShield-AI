import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { Shield, Lock, Activity, KeyRound, AlertTriangle, ArrowRight } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { extractErrorMessage } from '../services/api';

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
          <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 42 }}>
            <div className="brand-icon" style={{ width: 44, height: 44 }}>
              <Shield size={24} />
            </div>
            <div>
              <div className="brand-title" style={{ fontSize: 20 }}>AgentShield AI</div>
              <div className="brand-sub">PS 06 · Autonomous Agent Security</div>
            </div>
          </div>

          <h1>
            Defend Autonomous AI Agents<br />
            <span style={{ color: 'var(--accent-cyan)' }}>Before Every Action.</span>
          </h1>
          <p>
            An enterprise security assessment and monitoring framework that detects prompt injections,
            instruction conflicts, credential theft, and privilege violations with deterministic,
            explainable risk scoring and backend-enforced permissions.
          </p>

          <div className="auth-features">
            <div className="auth-feature-card">
              <AlertTriangle size={18} color="#ef4444" />
              <div style={{ fontWeight: 700, fontSize: 13.5, marginTop: 8 }}>Prompt Injection Engine</div>
              <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 4 }}>
                Detects direct overrides, system prompt leaks, jailbreaks, and indirect document injections.
              </div>
            </div>
            <div className="auth-feature-card">
              <KeyRound size={18} color="#06e6ff" />
              <div style={{ fontWeight: 700, fontSize: 13.5, marginTop: 8 }}>Zero-Trust Permissions</div>
              <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 4 }}>
                Server-side RBAC matrix verified against MongoDB before any simulated action executes.
              </div>
            </div>
            <div className="auth-feature-card">
              <Lock size={18} color="#8b5cf6" />
              <div style={{ fontWeight: 700, fontSize: 13.5, marginTop: 8 }}>Explainable Risk Scoring</div>
              <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 4 }}>
                Weighted 0–100 score across 7 threat factors with clear Allow, Block, or Approval decisions.
              </div>
            </div>
            <div className="auth-feature-card">
              <Activity size={18} color="#10b981" />
              <div style={{ fontWeight: 700, fontSize: 13.5, marginTop: 8 }}>SOC Monitoring & Reports</div>
              <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 4 }}>
                Real-time alert triage, audit logs, 22-scenario Testing Lab, and PDF/CSV reporting.
              </div>
            </div>
          </div>
        </div>

        <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
          AgentShield AI · Controlled Simulation Sandbox · No Real External Actions Executed
        </div>
      </div>

      <div className="auth-form-side">
        <div className="auth-card">
          <div style={{ marginBottom: 24 }}>
            <div className="badge badge-cyan" style={{ marginBottom: 12 }}>SOC Console Access</div>
            <h2 style={{ fontSize: 24, fontWeight: 800, letterSpacing: '-0.02em' }}>Sign in to AgentShield</h2>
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
            <Link to="/register" style={{ color: 'var(--accent-cyan)', fontWeight: 600 }}>
              Create Account
            </Link>
          </p>

          <div style={{ marginTop: 14, paddingTop: 14, borderTop: '1px solid var(--border-subtle)', textAlign: 'center' }}>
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
