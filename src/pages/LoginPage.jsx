import { useState } from 'react';
import { Link, Navigate, useLocation, useNavigate } from 'react-router-dom';
import { AlertCircle, CheckCircle2 } from 'lucide-react';
import { TurnstileWidget } from '../components/TurnstileWidget.jsx';
import { useAuth } from '../context/AuthContext.jsx';
import { turnstileSiteKey } from '../lib/supabaseClient.js';
import { portalService } from '../services/portalService.js';

function getSafeRedirectPath(rawPath) {
  if (
    typeof rawPath === 'string' &&
    rawPath.startsWith('/') &&
    !rawPath.startsWith('//')
  ) {
    return rawPath;
  }
  return null;
}

export function LoginPage() {
  const { user, isAdmin, passwordRecoveryPending, loading, signIn } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();

  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [captchaToken, setCaptchaToken] = useState('');
  const [captchaReset, setCaptchaReset] = useState(0);
  const [resetMode, setResetMode] = useState(false);
  const [resetNotice, setResetNotice] = useState('');
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  if (!loading && passwordRecoveryPending) {
    return <Navigate to="/reset-password" replace />;
  }

  if (!loading && user) {
    return (
      <Navigate
        to={isAdmin ? '/admin/dashboard' : '/member'}
        replace
      />
    );
  }

  async function handleSubmit(event) {
    event.preventDefault();
    setError('');
    setResetNotice('');
    if (turnstileSiteKey && !captchaToken) {
      setError('Please complete the verification challenge.');
      return;
    }

    setSubmitting(true);

    try {
      if (resetMode) {
        const res = await portalService.requestPasswordReset(
          email,
          captchaToken
        );
        setResetNotice(
          res.localMode
            ? 'Password reset emails require Supabase Auth mode.'
            : 'If an account matches this email, a password reset link has been sent.'
        );
        setCaptchaReset((n) => n + 1);
        return;
      }

      const data = await signIn(email, password, captchaToken);
      const safeFrom = getSafeRedirectPath(location.state?.from);
      if (data.user?.role === 'ADMIN') {
        navigate(safeFrom || '/admin/dashboard', { replace: true });
      } else if (safeFrom && safeFrom.startsWith('/admin')) {
        navigate('/unauthorized', { replace: true });
      } else {
        navigate('/member', { replace: true });
      }
    } catch (err) {
      setCaptchaReset((n) => n + 1);
      setError(
        err.message ||
          (resetMode
            ? 'Unable to send reset link.'
            : 'Invalid email or password.')
      );
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="auth-container">
      <div className="page-intro">
        <span className="eyebrow">সৃজন সন্ধানী · Portal Access</span>
        <h1 className="page-title">
          {resetMode ? 'Reset Password' : 'Sign In'}
        </h1>
        <p className="page-subtitle">
          {resetMode
            ? 'Enter your email address to receive a password reset link.'
            : 'Sign in with your administrator or member account credentials.'}
        </p>
      </div>

      <form className="surface-card form-stack" onSubmit={handleSubmit}>
        {portalService.configurationError && (
          <div className="alert alert-error" role="alert">
            <AlertCircle size={18} style={{ flexShrink: 0, marginTop: 2 }} />
            <span>{portalService.configurationError}</span>
          </div>
        )}

        {error && (
          <div className="alert alert-error" role="alert">
            <AlertCircle size={18} style={{ flexShrink: 0, marginTop: 2 }} />
            <span>{error}</span>
          </div>
        )}

        {resetNotice && (
          <div className="alert alert-success" role="status">
            <CheckCircle2 size={18} style={{ flexShrink: 0, marginTop: 2 }} />
            <span>{resetNotice}</span>
          </div>
        )}

        <div className="field-group">
          <label className="field-label" htmlFor="login-email">
            Email
          </label>
          <input
            id="login-email"
            type="email"
            autoComplete="email"
            className="text-input"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            required
          />
        </div>

        {!resetMode && (
          <div className="field-group">
            <label className="field-label" htmlFor="login-password">
              Password
            </label>
            <input
              id="login-password"
              type="password"
              autoComplete="current-password"
              className="text-input"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
            />
          </div>
        )}

        <TurnstileWidget
          onToken={setCaptchaToken}
          onError={(msg) => {
            if (msg) setError(msg);
          }}
          resetSignal={captchaReset}
        />

        <button
          type="submit"
          className="btn btn-primary"
          disabled={submitting}
          style={{ width: '100%' }}
        >
          {submitting
            ? resetMode
              ? 'Sending link…'
              : 'Signing in…'
            : resetMode
              ? 'Send Reset Link'
              : 'Sign In'}
        </button>

        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            gap: 12,
            flexWrap: 'wrap',
          }}
        >
          <button
            type="button"
            className="text-link-button"
            onClick={() => {
              setResetMode((prev) => !prev);
              setError('');
              setResetNotice('');
              setCaptchaReset((n) => n + 1);
            }}
          >
            {resetMode ? 'Back to sign in' : 'Forgot password?'}
          </button>

          <span className="field-hint">
            New member? <Link to="/register">Register</Link>
          </span>
        </div>
      </form>
    </div>
  );
}
