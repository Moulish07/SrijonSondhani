import { Link } from 'react-router-dom';
import { ShieldAlert } from 'lucide-react';
import { useAuth } from '../context/AuthContext.jsx';

export function UnauthorizedPage() {
  const { user, signOut } = useAuth();

  return (
    <div className="auth-container">
      <div className="surface-card" style={{ textAlign: 'center' }}>
        <div
          style={{
            display: 'inline-flex',
            padding: 13,
            borderRadius: 'var(--radius-photo)',
            backgroundColor: 'var(--color-glass-elevated)',
            border: '1px solid var(--color-border-strong)',
            color: 'var(--color-lavender)',
            marginBottom: 16,
          }}
        >
          <ShieldAlert size={26} />
        </div>

        <h1 className="page-title" style={{ fontSize: '1.4rem' }}>
          Unauthorized Access
        </h1>
        <p className="page-subtitle" style={{ marginBottom: 24 }}>
          This area is restricted to Srijon Sondhani administrators. Your
          current account does not have permission to view member directories or
          administrative controls.
        </p>

        <div
          style={{
            display: 'flex',
            justifyContent: 'center',
            gap: 10,
            flexWrap: 'wrap',
          }}
        >
          <Link to="/register" className="btn btn-secondary">
            Return to Registration
          </Link>
          {user ? (
            <button
              type="button"
              className="btn btn-primary"
              onClick={signOut}
            >
              Sign Out
            </button>
          ) : (
            <Link to="/login" className="btn btn-primary">
              Sign In as Admin
            </Link>
          )}
        </div>
      </div>
    </div>
  );
}
