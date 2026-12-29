import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { Shield, UserPlus, Info } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { extractErrorMessage } from '../services/api';

const RegisterPage = () => {
  const { register } = useAuth();
  const toast = useToast();
  const navigate = useNavigate();
  const [form, setForm] = useState({ name: '', email: '', password: '', confirmPassword: '' });
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    if (form.password.length < 8) {
      setError('Password must be at least 8 characters long.');
      return;
    }
    if (form.password !== form.confirmPassword) {
      setError('Passwords do not match.');
      return;
    }
    setSubmitting(true);
    try {
      const user = await register({
        name: form.name,
        email: form.email,
        password: form.password,
      });
      toast.success(`Account created with role ${user.role}.`);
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
            Deploy Secure<br />
            <span style={{ color: 'var(--accent-cyan)' }}>AI Governance.</span>
          </h1>
          <p>
            Passwords are encrypted with BCrypt and sessions are authenticated with signed JWT tokens.
            Role-based access control protects administrative agent and permission operations on both
            frontend and backend.
          </p>
        </div>

        <div className="banner banner-info" style={{ marginBottom: 0 }}>
          <Info size={16} />
          <span>The very first registered account is assigned ADMIN role; subsequent accounts default to SECURITY_ANALYST.</span>
        </div>
      </div>

      <div className="auth-form-side">
        <div className="auth-card">
          <div style={{ marginBottom: 22 }}>
            <div className="badge badge-purple" style={{ marginBottom: 12 }}>New Account</div>
            <h2 style={{ fontSize: 24, fontWeight: 800 }}>Register Analyst Account</h2>
            <p style={{ fontSize: 13, color: 'var(--text-secondary)', marginTop: 6 }}>
              Start assessing autonomous AI agent interactions.
            </p>
          </div>

          {error && (
            <div className="banner banner-error" style={{ marginBottom: 16 }}>
              <span>{error}</span>
            </div>
          )}

          <form onSubmit={handleSubmit}>
            <div className="form-group">
              <label className="form-label" htmlFor="reg-name">Full Name</label>
              <input
                id="reg-name"
                type="text"
                className="input"
                placeholder="Alex Rivera"
                required
                value={form.name}
                onChange={(e) => setForm({ ...form, name: e.target.value })}
              />
            </div>

            <div className="form-group">
              <label className="form-label" htmlFor="reg-email">Email Address</label>
              <input
                id="reg-email"
                type="email"
                className="input"
                placeholder="alex@organisation.com"
                required
                value={form.email}
                onChange={(e) => setForm({ ...form, email: e.target.value })}
              />
            </div>

            <div className="form-group">
              <label className="form-label" htmlFor="reg-password">Password (min 8 chars)</label>
              <input
                id="reg-password"
                type="password"
                className="input"
                placeholder="Create a strong password"
                required
                value={form.password}
                onChange={(e) => setForm({ ...form, password: e.target.value })}
              />
            </div>

            <div className="form-group" style={{ marginBottom: 20 }}>
              <label className="form-label" htmlFor="reg-confirm">Confirm Password</label>
              <input
                id="reg-confirm"
                type="password"
                className="input"
                placeholder="Confirm password"
                required
                value={form.confirmPassword}
                onChange={(e) => setForm({ ...form, confirmPassword: e.target.value })}
              />
            </div>

            <button className="btn btn-primary btn-lg" type="submit" disabled={submitting} style={{ width: '100%' }}>
              {submitting ? 'Creating Account...' : <><UserPlus size={16} /> Create Account</>}
            </button>
          </form>

          <p style={{ textAlign: 'center', fontSize: 13, color: 'var(--text-secondary)', marginTop: 20 }}>
            Already registered?{' '}
            <Link to="/login" style={{ color: 'var(--accent-cyan)', fontWeight: 600 }}>
              Sign In
            </Link>
          </p>
        </div>
      </div>
    </div>
  );
};

export default RegisterPage;
