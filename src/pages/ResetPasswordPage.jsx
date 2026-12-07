import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { AlertCircle, CheckCircle2 } from 'lucide-react';
import { validatePasswordStrength } from '../../shared/validation.js';
import { useAuth } from '../context/AuthContext.jsx';
import { portalService } from '../services/portalService.js';

export function ResetPasswordPage() {
  const {
    user,
    loading,
    authCallbackError,
    clearPasswordRecovery,
    refreshSession,
  } = useAuth();
  const navigate = useNavigate();

  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [error, setError] = useState('');
  const [done, setDone] = useState(false);
  const [submitting, setSubmitting] = useState(false);

  async function handleSubmit(event) {
    event.preventDefault();
    setError('');

    const strength = validatePasswordStrength(newPassword, user?.email || '');
    if (!strength.valid) {
      setError(strength.error);
      return;
    }

    if (newPassword !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }

    setSubmitting(true);
    try {
      const updated = await portalService.updatePassword(newPassword);
      clearPasswordRecovery();
      await refreshSession();
      setDone(true);
      setTimeout(() => {
        navigate(
          updated?.user?.role === 'ADMIN' ? '/admin/dashboard' : '/member',
          { replace: true }
        );
      }, 1200);
    } catch (err) {
      setError(err.message || 'Unable to update password.');
    } finally {
      setSubmitting(false);
    }
  }

  if (loading) {
    return (
      <div className="auth-container">
        <div className="surface-card">
          <p className="field-hint">Verifying recovery link…</p>
        </div>
      </div>
    );
  }

  if (!user) {
    return (
      <div className="auth-container">
        <div className="surface-card form-stack">
          <div className="alert alert-error" role="alert">
            <AlertCircle size={18} style={{ flexShrink: 0, marginTop: 2 }} />
            <span>
              {authCallbackError ||
                'Your password reset session is missing or expired. Request a new link from the Sign In page (and open it in the same browser).'}
            </span>
          </div>
          <Link to="/login" className="btn btn-primary">
            Return to Sign In
          </Link>
        </div>
      </div>
    );
  }

  return (
    <div className="auth-container">
      <div className="page-intro">
        <span className="eyebrow">সৃজন সন্ধানী · Account Security</span>
        <h1 className="page-title">Choose New Password</h1>
        <p className="page-subtitle">
          Set a strong password for <strong>{user.email}</strong>.
        </p>
      </div>

      <form className="surface-card form-stack" onSubmit={handleSubmit}>
        {error && (
          <div className="alert alert-error" role="alert">
            <AlertCircle size={18} style={{ flexShrink: 0, marginTop: 2 }} />
            <span>{error}</span>
          </div>
        )}

        {done ? (
          <div className="alert alert-success" role="status">
            <CheckCircle2 size={18} style={{ flexShrink: 0, marginTop: 2 }} />
            <span>Password updated. Redirecting…</span>
          </div>
        ) : (
          <>
            <div className="field-group">
              <label className="field-label" htmlFor="reset-new-password">
                New Password
              </label>
              <input
                id="reset-new-password"
                type="password"
                autoComplete="new-password"
                className="text-input"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                placeholder="Min 10 chars, upper, lower & number"
                required
              />
            </div>

            <div className="field-group">
              <label className="field-label" htmlFor="reset-confirm-password">
                Confirm Password
              </label>
              <input
                id="reset-confirm-password"
                type="password"
                autoComplete="new-password"
                className="text-input"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                required
              />
            </div>

            <button
              type="submit"
              className="btn btn-primary"
              disabled={submitting}
              style={{ width: '100%' }}
            >
              {submitting ? 'Updating…' : 'Update Password'}
            </button>
          </>
        )}
      </form>
    </div>
  );
}
