import { useState } from 'react';
import { ShieldAlert, Lock } from 'lucide-react';
import Modal from './Modal';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { authApi, extractErrorMessage } from '../services/api';

const StepUpModal = () => {
  const { user, stepUpPrompt, setStepUpPrompt, refreshProfile } = useAuth();
  const toast = useToast();
  const [password, setPassword] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');

  if (!stepUpPrompt) return null;

  const isFresh = stepUpPrompt.mode === 'FRESH_AUTH_REQUIRED';
  const needsTotp = Boolean(user?.mfaEnabled || stepUpPrompt.method === 'TOTP');
  const needsPassword = isFresh || !needsTotp;

  const handleClose = () => {
    setError('');
    setPassword('');
    setTotpCode('');
    setStepUpPrompt(null);
  };

  const handleVerify = async (e) => {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      if (isFresh) {
        await authApi.freshAuth({ password, totpCode: needsTotp ? totpCode : undefined });
        toast.success('Fresh authentication verified (10-minute window active).');
      } else {
        let chId = stepUpPrompt.challengeId;
        if (!chId) {
          const chRes = await authApi.issueChallenge();
          chId = chRes.data?.challengeId;
        }
        await authApi.verifyStepUp({
          challengeId: chId,
          password: needsPassword ? password : undefined,
          totpCode: needsTotp ? totpCode : undefined,
        });
        toast.success('Additional verification succeeded. Session is now ACTIVE.');
      }
      await refreshProfile();
      handleClose();
    } catch (err) {
      setError(extractErrorMessage(err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Modal
      title={isFresh ? 'Fresh Authentication Required' : 'Additional Identity Verification'}
      onClose={handleClose}
      width={460}
    >
      <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
        <div className="banner banner-warning" style={{ marginBottom: 0 }}>
          <span style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12.5 }}>
            <ShieldAlert size={16} />
            {stepUpPrompt.message}
          </span>
        </div>

        {error && (
          <div className="banner banner-error" style={{ marginBottom: 0 }}>
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={handleVerify}>
          {needsPassword && (
            <div className="form-group">
              <label className="form-label">Confirm Account Password</label>
              <input
                type="password"
                className="input"
                required
                placeholder="Enter your password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            </div>
          )}

          {needsTotp && (
            <div className="form-group">
              <label className="form-label">6-Digit Authenticator Code (TOTP)</label>
              <input
                type="text"
                inputMode="numeric"
                pattern="[0-9]{6}"
                maxLength={6}
                className="input mono"
                required
                placeholder="123456"
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
              />
            </div>
          )}

          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 8 }}>
            <button type="button" className="btn btn-secondary" onClick={handleClose}>Cancel</button>
            <button type="submit" className="btn btn-primary" disabled={submitting}>
              <Lock size={14} /> {submitting ? 'Verifying...' : 'Verify Identity'}
            </button>
          </div>
        </form>
      </div>
    </Modal>
  );
};

export default StepUpModal;
