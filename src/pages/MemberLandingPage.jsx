import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { AlertCircle, CheckCircle2, ExternalLink } from 'lucide-react';
import { calculateAge, formatDisplayDate } from '../../shared/dates.js';
import { getSafeSocialHref } from '../../shared/validation.js';
import { Avatar } from '../components/Avatar.jsx';
import { useAuth } from '../context/AuthContext.jsx';
import { portalService } from '../services/portalService.js';

/**
 * Simple member-only landing & registration confirmation page (/member).
 * Displays strictly the signed-in member's own record — never other members
 * or administrator controls.
 */
export function MemberLandingPage() {
  const { user, signOut } = useAuth();
  const [profile, setProfile] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    let active = true;
    async function loadOwnProfile() {
      try {
        const data = await portalService.getMyMemberProfile();
        if (active) setProfile(data);
      } catch (err) {
        if (active) setError(err.message || 'Unable to load your profile.');
      } finally {
        if (active) setLoading(false);
      }
    }
    loadOwnProfile();
    return () => {
      active = false;
    };
  }, []);

  if (loading) {
    return (
      <div className="narrow-container">
        <div className="surface-card">
          <p className="field-hint">Loading your membership status…</p>
        </div>
      </div>
    );
  }

  return (
    <div className="narrow-container">
      <div className="page-intro">
        <span className="eyebrow">সৃজন সন্ধানী · Member Confirmation</span>
        <h1 className="page-title">Your Membership Status</h1>
        <p className="page-subtitle">
          Signed in as <strong>{user?.email}</strong> ({user?.role}).
        </p>
      </div>

      {error && (
        <div className="alert alert-error" role="alert" style={{ marginBottom: 16 }}>
          <AlertCircle size={18} style={{ flexShrink: 0, marginTop: 2 }} />
          <span>{error}</span>
        </div>
      )}

      {!profile ? (
        <div className="surface-card">
          <p className="page-subtitle" style={{ marginBottom: 18 }}>
            Your account does not have a submitted member profile yet. Complete
            the registration form to join the Srijon Sondhani register.
          </p>
          <Link to="/register" className="btn btn-primary">
            Complete Registration
          </Link>
        </div>
      ) : (
        <article className="surface-card">
          <div className="alert alert-success" style={{ marginBottom: 22 }}>
            <CheckCircle2 size={18} style={{ flexShrink: 0, marginTop: 2 }} />
            <span>
              Your membership registration with সৃজন সন্ধানী is confirmed and
              stored securely.
            </span>
          </div>

          <div className="profile-header">
            <div className="profile-identity">
              <Avatar src={profile.photoUrl} name={profile.fullName} size={76} />
              <div className="profile-identity-text">
                <div className="profile-name-row">
                  <h2 className="profile-name">{profile.fullName}</h2>
                  <span className="badge badge-member">{profile.role}</span>
                </div>
                <p className="field-hint">
                  Registered {formatDisplayDate(profile.createdAt?.slice(0, 10))}
                </p>
              </div>
            </div>

            <div className="profile-role-controls">
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={signOut}
              >
                Sign out
              </button>
            </div>
          </div>

          <div className="profile-details-grid">
            <div>
              <div className="detail-label">Age</div>
              <div className="detail-value">
                {(() => {
                  const age = calculateAge(profile.dateOfBirth);
                  return age !== null ? `${age} years` : 'Unavailable';
                })()}
              </div>
            </div>
            <div>
              <div className="detail-label">Date of Birth</div>
              <div className="detail-value">
                {formatDisplayDate(profile.dateOfBirth)}
              </div>
            </div>
          </div>

          <div className="profile-section">
            <div className="detail-label">Selected Categories</div>
            {!profile.categories || profile.categories.length === 0 ? (
              <p className="field-hint" style={{ marginTop: 8 }}>
                No categories selected.
              </p>
            ) : (
              <div className="profile-category-list">
                {profile.categories.map((cat) => (
                  <span
                    key={cat.id}
                    className={`profile-category-chip ${
                      !cat.isActive ? 'is-inactive' : ''
                    }`}
                  >
                    <span>{cat.name}</span>
                  </span>
                ))}
              </div>
            )}
          </div>

          {profile.contributions?.length > 0 && (
            <div className="profile-section">
              <div className="detail-label">Legacy Contributions</div>
              <ul className="contribution-items">
                {profile.contributions.map((item) => (
                  <li key={item.id} className="contribution-item-card">
                    {item.content}
                  </li>
                ))}
              </ul>
            </div>
          )}

          {(profile.instagramLinks.length > 0 ||
            profile.facebookLinks.length > 0) && (
            <div className="profile-section">
              <div className="detail-label">Submitted Social Links</div>
              <ul className="social-link-list">
                {[...profile.instagramLinks, ...profile.facebookLinks].map(
                  (link) => {
                    const safeHref = getSafeSocialHref(link.url);
                    if (!safeHref) return null;
                    return (
                      <li key={link.id}>
                        <a
                          href={safeHref}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="social-external-link"
                        >
                          {safeHref}
                          <ExternalLink size={14} />
                        </a>
                      </li>
                    );
                  }
                )}
              </ul>
            </div>
          )}
        </article>
      )}
    </div>
  );
}
