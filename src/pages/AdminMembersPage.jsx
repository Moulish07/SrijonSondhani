import { useCallback, useEffect, useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { AlertCircle, Search } from 'lucide-react';
import { calculateAge, formatDisplayDate } from '../../shared/dates.js';
import { AdminLayout } from '../components/AdminLayout.jsx';
import { Avatar } from '../components/Avatar.jsx';
import { portalService } from '../services/portalService.js';

export function AdminMembersPage() {
  const navigate = useNavigate();

  const [members, setMembers] = useState([]);
  const [searchQuery, setSearchQuery] = useState('');
  const [sortBy, setSortBy] = useState('newest');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadMembers = useCallback(async () => {
    setError('');
    try {
      const data = await portalService.getAdminOverview();
      setMembers(data.members || []);
    } catch (err) {
      if (err.status === 403) {
        navigate('/unauthorized', { replace: true });
        return;
      }
      setError(err.message || 'Unable to load members directory.');
    } finally {
      setLoading(false);
    }
  }, [navigate]);

  useEffect(() => {
    loadMembers();
  }, [loadMembers]);

  const visibleMembers = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const filtered = q
      ? members.filter((m) => m.fullName.toLowerCase().includes(q))
      : [...members];

    if (sortBy === 'alphabetical') {
      filtered.sort((a, b) =>
        a.fullName.localeCompare(b.fullName, undefined, { sensitivity: 'base' })
      );
    } else {
      filtered.sort((a, b) =>
        String(b.createdAt || '').localeCompare(String(a.createdAt || ''))
      );
    }

    return filtered;
  }, [members, searchQuery, sortBy]);

  return (
    <AdminLayout>
      <div className="page-intro">
        <span className="eyebrow">সৃজন সন্ধানী · Directory</span>
        <h1 className="page-title">Members Directory</h1>
        <p className="page-subtitle">
          Browse, search, and sort all registered members of Srijon Sondhani.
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

      <section className="section-card" aria-labelledby="directory-heading">
        <div className="section-header">
          <h2 id="directory-heading" className="section-title">
            All Members {!loading && `(${visibleMembers.length})`}
          </h2>

          <div className="directory-controls">
            <div className="search-box">
              <Search size={15} className="search-icon" />
              <input
                type="search"
                className="search-input"
                placeholder="Search by name…"
                aria-label="Search members by name"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
              />
            </div>

            <select
              className="sort-select"
              aria-label="Sort members"
              value={sortBy}
              onChange={(e) => setSortBy(e.target.value)}
            >
              <option value="newest">Sort: Newest registration</option>
              <option value="alphabetical">Sort: Alphabetical (A–Z)</option>
            </select>
          </div>
        </div>

        {loading ? (
          <p className="empty-state">Loading members directory…</p>
        ) : visibleMembers.length === 0 ? (
          <p className="empty-state">
            {members.length === 0
              ? 'No registered members exist yet.'
              : 'No members match your search query.'}
          </p>
        ) : (
          <ul className="member-list">
            {visibleMembers.map((member) => {
              const age = calculateAge(member.dateOfBirth);
              return (
                <li key={member.id} className="member-row">
                  <Link
                    to={`/admin/members/${member.id}`}
                    className="member-row-link"
                  >
                    <Avatar
                      src={member.photoUrl}
                      name={member.fullName}
                      size={48}
                    />
                    <div className="member-meta">
                      <div className="member-name">{member.fullName}</div>
                      <div className="member-sub">
                        {age !== null ? `Age ${age}` : 'Age unavailable'} · Born{' '}
                        {formatDisplayDate(member.dateOfBirth)}
                      </div>
                    </div>
                  </Link>

                  <div className="member-row-actions">
                    <span
                      className={`badge ${
                        member.role === 'ADMIN'
                          ? 'badge-admin'
                          : 'badge-member'
                      }`}
                    >
                      {member.role}
                    </span>
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </section>
    </AdminLayout>
  );
}
