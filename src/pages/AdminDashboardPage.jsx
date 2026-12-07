import { useCallback, useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  AlertCircle,
  ArrowRight,
  CheckCircle2,
  Pencil,
  Trash2,
} from 'lucide-react';
import { formatDisplayDate } from '../../shared/dates.js';
import { AdminLayout } from '../components/AdminLayout.jsx';
import { Avatar } from '../components/Avatar.jsx';
import { BirthdaySection } from '../components/BirthdaySection.jsx';
import { RemoveMemberDialog } from '../components/RemoveMemberDialog.jsx';
import { useAuth } from '../context/AuthContext.jsx';
import { portalService } from '../services/portalService.js';

const RECENT_MEMBERS_LIMIT = 6;

export function AdminDashboardPage() {
  const navigate = useNavigate();
  const { user } = useAuth();

  const [overview, setOverview] = useState({
    totalMembers: 0,
    totalAdmins: 0,
    totalContributions: 0,
    totalCategories: 0,
    members: [],
    categories: [],
  });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [removeTarget, setRemoveTarget] = useState(null);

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

  function canRemoveMember(member) {
    if (member.userId === user?.id) return false;
    if (member.role === 'ADMIN' && overview.totalAdmins <= 1) return false;
    return true;
  }

  async function handleMemberRemoved(removed, result) {
    setRemoveTarget(null);
    setNotice(
      result?.storageCleanupWarning ||
        `${removed.fullName} and their account have been permanently removed.`
    );
    await loadOverview();
  }

  return (
    <AdminLayout>
      <div className="page-intro">
        <span className="eyebrow">সৃজন সন্ধানী · Overview</span>
        <h1 className="page-title">Administrator Dashboard</h1>
        <p className="page-subtitle">
          Summary of membership records, categories, administrators, and
          upcoming birthdays.
        </p>
      </div>

      {notice && (
        <div
          className="alert alert-success"
          role="status"
          style={{ marginBottom: 20 }}
        >
          <CheckCircle2 size={18} style={{ flexShrink: 0, marginTop: 2 }} />
          <span>{notice}</span>
        </div>
      )}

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

        <Link to="/admin/categories" className="stat-card stat-card-link">
          <div className="stat-label">Active Categories</div>
          <div className="stat-value">
            {loading ? '—' : overview.totalCategories ?? 0}
          </div>
        </Link>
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
              {recentMembers.map((member) => {
                const removable = canRemoveMember(member);
                return (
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

                    <div className="member-row-actions">
                      <Link
                        to={`/admin/members/${member.id}?edit=1`}
                        className="btn btn-secondary btn-sm"
                        aria-label={`Edit ${member.fullName}`}
                        title="Edit Member"
                      >
                        <Pencil size={13} />
                        Edit
                      </Link>
                      <button
                        type="button"
                        className="btn btn-danger-outline btn-sm"
                        disabled={!removable}
                        aria-label={`Remove ${member.fullName}`}
                        title={
                          member.userId === user?.id
                            ? 'You cannot remove your own account'
                            : !removable
                              ? 'Cannot remove the last administrator'
                              : 'Remove Member'
                        }
                        onClick={() => setRemoveTarget(member)}
                      >
                        <Trash2 size={13} />
                      </button>
                    </div>
                  </li>
                );
              })}
            </ul>
          )}
        </section>

        {/* Birthday Management Section */}
        <BirthdaySection members={overview.members} loading={loading} />
      </div>

      {/* Category Snapshot Section */}
      {!loading && overview.categories?.length > 0 && (
        <section
          className="section-card"
          style={{ marginTop: 24 }}
          aria-labelledby="dashboard-categories-heading"
        >
          <div className="section-header">
            <h2 id="dashboard-categories-heading" className="section-title">
              Member Categories
            </h2>
            <div style={{ display: 'flex', gap: 14, flexWrap: 'wrap' }}>
              <Link to="/admin/manage-categories" className="section-header-link">
                Manage categories
              </Link>
              <Link to="/admin/categories" className="section-header-link">
                View all
                <ArrowRight size={14} />
              </Link>
            </div>
          </div>

          <div className="dashboard-category-strip">
            {overview.categories.map((cat) => (
              <Link
                key={cat.id}
                to={`/admin/categories/${cat.id}`}
                className={`dashboard-category-chip ${
                  !cat.isActive ? 'is-inactive' : ''
                }`}
              >
                <span>{cat.name}</span>
                <span className="dashboard-category-count">
                  {cat.memberCount}
                </span>
              </Link>
            ))}
          </div>
        </section>
      )}

      <RemoveMemberDialog
        member={removeTarget}
        open={Boolean(removeTarget)}
        onCancel={() => setRemoveTarget(null)}
        onRemoved={handleMemberRemoved}
      />
    </AdminLayout>
  );
}
