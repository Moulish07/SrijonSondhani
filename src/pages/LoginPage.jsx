import { useState } from 'react';
import { Link, Navigate, useLocation, useNavigate } from 'react-router-dom';
import { AlertCircle } from 'lucide-react';
import { useAuth } from '../context/AuthContext.jsx';
import { portalService } from '../services/portalService.js';

export function LoginPage() {
  const { user, isAdmin, loading, signIn } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();

  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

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
    setSubmitting(true);

    try {
      const data = await signIn(email, password);
      const from = location.state?.from;
      if (data.user?.role === 'ADMIN') {
        navigate(from || '/admin/dashboard', { replace: true });
      } else if (from && from.startsWith('/admin')) {
        navigate('/unauthorized', { replace: true });
      } else {
        navigate('/member', { replace: true });
      }
    } catch (err) {
      setError(err.message || 'Invalid email or password.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="auth-container">
      <div className="page-intro">
        <span className="eyebrow">সৃজন সন্ধানী · Portal Access</span>
        <h1 className="page-title">Sign In</h1>
        <p className="page-subtitle">
          Sign in with your administrator or member account credentials.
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

        <button
          type="submit"
          className="btn btn-primary"
          disabled={submitting}
          style={{ width: '100%' }}
        >
          {submitting ? 'Signing in…' : 'Sign In'}
        </button>

        <p className="field-hint" style={{ textAlign: 'center' }}>
          New member? <Link to="/register">Complete registration here</Link>.
        </p>
      </form>
    </div>
  );
}
