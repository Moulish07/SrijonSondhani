import { useCallback, useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { AlertCircle, ArrowRight } from 'lucide-react';
import { formatDisplayDate } from '../../shared/dates.js';
import { AdminLayout } from '../components/AdminLayout.jsx';
import { Avatar } from '../components/Avatar.jsx';
import { BirthdaySection } from '../components/BirthdaySection.jsx';
import { portalService } from '../services/portalService.js';

const RECENT_MEMBERS_LIMIT = 6;

export function AdminDashboardPage() {
  const navigate = useNavigate();

  const [overview, setOverview] = useState({
    totalMembers: 0,
    totalAdmins: 0,
    totalContributions: 0,
    members: [],
  });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadOverview = useCallback(async () => {
    setError('');
    try {
      const data = await portalService.getAdminOverview();
      setOverview(data);
    } catch (err) {
      if (err.status === 403) {
        navigate('/unauthorized', { replace: true });
        return;
      }
      setError(err.message || 'Unable to load administrator dashboard.');
    } finally {
      setLoading(false);
    }
  }, [navigate]);

  useEffect(() => {
    loadOverview();
  }, [loadOverview]);

  const recentMembers = [...overview.members]
    .sort((a, b) =>
      String(b.createdAt || '').localeCompare(String(a.createdAt || ''))
    )
    .slice(0, RECENT_MEMBERS_LIMIT);

  return (
    <AdminLayout>
      <div className="page-intro">
        <span className="eyebrow">সৃজন সন্ধানী · Overview</span>
        <h1 className="page-title">Administrator Dashboard</h1>
        <p className="page-subtitle">
          Summary of membership records, administrators, member contributions,
          and upcoming birthdays.
        </p>
      </div>

      {error && (
        <div
          className="alert alert-error"
          role="alert"
          style={{ marginBottom: 20 }}
        >
          <AlertCircle size={18} style={{ flexShrink: 0, marginTop: 2 }} />
          <span>{error}</span>
        </div>
      )}

      {/* Statistics Section */}
      <div className="stats-grid" aria-label="Portal statistics">
        <div className="stat-card">
          <div className="stat-label">Total Members</div>
          <div className="stat-value">
            {loading ? '—' : overview.totalMembers}
          </div>
        </div>

        <div className="stat-card">
          <div className="stat-label">Total Administrators</div>
          <div className="stat-value">
            {loading ? '—' : overview.totalAdmins}
          </div>
        </div>

        <div className="stat-card">
          <div className="stat-label">Total Contributions</div>
          <div className="stat-value">
            {loading ? '—' : overview.totalContributions ?? 0}
          </div>
        </div>
      </div>

      <div className="dashboard-grid">
        {/* Recent Members Section */}
        <section
          className="section-card"
          aria-labelledby="recent-members-heading"
        >
          <div className="section-header">
            <h2 id="recent-members-heading" className="section-title">
              Recent Members
            </h2>
            <Link to="/admin/members" className="section-header-link">
              View all members
              <ArrowRight size={14} />
            </Link>
          </div>

          {loading ? (
            <p className="empty-state">Loading recent members…</p>
          ) : recentMembers.length === 0 ? (
            <p className="empty-state">No registered members yet.</p>
          ) : (
            <ul className="member-list">
              {recentMembers.map((member) => (
                <li key={member.id} className="member-row">
                  <Link
                    to={`/admin/members/${member.id}`}
                    className="member-row-link"
                  >
                    <Avatar
                      src={member.photoUrl}
                      name={member.fullName}
                      size={44}
                    />
                    <div className="member-meta">
                      <div className="member-name">{member.fullName}</div>
                      <div className="member-sub">
                        Registered{' '}
                        {formatDisplayDate(member.createdAt?.slice(0, 10))}
                      </div>
                    </div>
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </section>

        {/* Birthday Management Section */}
        <BirthdaySection members={overview.members} loading={loading} />
      </div>
    </AdminLayout>
  );
}
