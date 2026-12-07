import { useCallback, useEffect, useMemo, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import {
  AlertCircle,
  ArrowLeft,
  ArrowRight,
  Search,
  Users,
} from 'lucide-react';
import { calculateAge, formatDisplayDate } from '../../shared/dates.js';
import { AdminLayout } from '../components/AdminLayout.jsx';
import { Avatar } from '../components/Avatar.jsx';
import { portalService } from '../services/portalService.js';

export function AdminCategoriesPage() {
  const { categoryId } = useParams();
  const navigate = useNavigate();

  const [categories, setCategories] = useState([]);
  const [selectedCategory, setSelectedCategory] = useState(null);
  const [categoryMembers, setCategoryMembers] = useState([]);
  const [searchQuery, setSearchQuery] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadData = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      if (categoryId) {
        const data = await portalService.getCategoryMembers(categoryId);
        setSelectedCategory(data.category);
        setCategoryMembers(data.members || []);
      } else {
        const data = await portalService.getAdminCategories();
        setSelectedCategory(null);
        setCategories(data);
      }
    } catch (err) {
      if (err.status === 403) {
        navigate('/unauthorized', { replace: true });
        return;
      }
      setError(err.message || 'Unable to load category data.');
    } finally {
      setLoading(false);
    }
  }, [categoryId, navigate]);

  useEffect(() => {
    setSearchQuery('');
    loadData();
  }, [loadData]);

  const filteredMembers = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return categoryMembers;
    return categoryMembers.filter((m) =>
      m.fullName.toLowerCase().includes(q)
    );
  }, [categoryMembers, searchQuery]);

  if (categoryId) {
    return (
      <AdminLayout>
        <div className="profile-actions-bar">
          <Link to="/admin/categories" className="btn btn-secondary btn-sm">
            <ArrowLeft size={15} />
            Back to Member Categories
          </Link>
        </div>

        <div className="page-intro">
          <span className="eyebrow">সৃজন সন্ধানী · Category Members</span>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
            <h1 className="page-title" style={{ marginBottom: 0 }}>
              {selectedCategory?.name || 'Category Members'}
            </h1>
            {selectedCategory && !selectedCategory.isActive && (
              <span className="badge badge-inactive">Inactive</span>
            )}
          </div>
          <p className="page-subtitle" style={{ marginTop: 6 }}>
            {loading
              ? 'Loading members…'
              : `${categoryMembers.length} ${
                  categoryMembers.length === 1 ? 'member' : 'members'
                } assigned to this category.`}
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

        <section className="section-card" aria-labelledby="cat-members-heading">
          <div className="section-header">
            <h2 id="cat-members-heading" className="section-title">
              Assigned Members {!loading && `(${filteredMembers.length})`}
            </h2>

            <div className="search-box">
              <Search size={15} className="search-icon" />
              <input
                type="search"
                className="search-input"
                placeholder="Search by name…"
                aria-label="Search category members by name"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
              />
            </div>
          </div>

          {loading ? (
            <p className="empty-state">Loading members…</p>
          ) : filteredMembers.length === 0 ? (
            <p className="empty-state">
              {categoryMembers.length === 0
                ? 'No members have selected this category yet.'
                : 'No members match your search query.'}
            </p>
          ) : (
            <ul className="member-list">
              {filteredMembers.map((member) => {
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
                        {member.categories?.length > 0 && (
                          <div className="member-row-tags">
                            {member.categories.map((cat) => (
                              <span
                                key={cat.id}
                                className={`mini-category-pill ${
                                  cat.id === categoryId ? 'is-highlighted' : ''
                                }`}
                              >
                                {cat.name}
                              </span>
                            ))}
                          </div>
                        )}
                      </div>
                    </Link>

                    <div className="member-row-actions">
                      <Link
                        to={`/admin/members/${member.id}`}
                        className="btn btn-secondary btn-sm"
                      >
                        View Profile
                      </Link>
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

  return (
    <AdminLayout>
      <div className="page-intro">
        <span className="eyebrow">সৃজন সন্ধানী · Categorization</span>
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 12,
            flexWrap: 'wrap',
          }}
        >
          <div>
            <h1 className="page-title">Member Categories</h1>
            <p className="page-subtitle">
              Browse members dynamically grouped by their selected participation
              categories.
            </p>
          </div>
          <Link to="/admin/manage-categories" className="btn btn-secondary btn-sm">
            Manage Categories
          </Link>
        </div>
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

      {loading ? (
        <div className="surface-card">
          <p className="field-hint">Loading member categories…</p>
        </div>
      ) : categories.length === 0 ? (
        <div className="surface-card">
          <p className="page-subtitle" style={{ marginBottom: 14 }}>
            No categories exist yet.
          </p>
          <Link to="/admin/manage-categories" className="btn btn-primary btn-sm">
            Create Categories
          </Link>
        </div>
      ) : (
        <div className="category-cards-grid">
          {categories.map((cat) => (
            <article key={cat.id} className="category-overview-card">
              <div className="category-overview-top">
                <h2 className="category-overview-name">{cat.name}</h2>
                <span
                  className={`badge ${
                    cat.isActive ? 'badge-admin' : 'badge-inactive'
                  }`}
                >
                  {cat.isActive ? 'Active' : 'Inactive'}
                </span>
              </div>

              <div className="category-overview-count">
                <Users size={15} />
                <span>
                  {cat.memberCount}{' '}
                  {cat.memberCount === 1 ? 'member' : 'members'}
                </span>
              </div>

              <div className="category-overview-footer">
                <Link
                  to={`/admin/categories/${cat.id}`}
                  className="btn btn-secondary btn-sm"
                  style={{ width: '100%' }}
                >
                  <span>View Members</span>
                  <ArrowRight size={14} />
                </Link>
              </div>
            </article>
          ))}
        </div>
      )}
    </AdminLayout>
  );
}
