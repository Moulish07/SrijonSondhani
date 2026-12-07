import { useCallback, useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  AlertCircle,
  CheckCircle2,
  Pencil,
  Plus,
  Power,
  Trash2,
} from 'lucide-react';
import { validateCategoryName } from '../../shared/validation.js';
import { AdminLayout } from '../components/AdminLayout.jsx';
import { ConfirmDialog } from '../components/ConfirmDialog.jsx';
import { portalService } from '../services/portalService.js';

export function AdminManageCategoriesPage() {
  const navigate = useNavigate();

  const [categories, setCategories] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const [newName, setNewName] = useState('');
  const [creating, setCreating] = useState(false);

  const [editingId, setEditingId] = useState(null);
  const [editName, setEditName] = useState('');
  const [busyId, setBusyId] = useState(null);

  const [deleteTarget, setDeleteTarget] = useState(null);

  const loadCategories = useCallback(async () => {
    setError('');
    try {
      const data = await portalService.getAdminCategories();
      setCategories(data);
    } catch (err) {
      if (err.status === 403) {
        navigate('/unauthorized', { replace: true });
        return;
      }
      setError(err.message || 'Unable to load categories.');
    } finally {
      setLoading(false);
    }
  }, [navigate]);

  useEffect(() => {
    loadCategories();
  }, [loadCategories]);

  async function handleCreate(event) {
    event.preventDefault();
    setError('');
    setNotice('');

    const check = validateCategoryName(newName);
    if (!check.valid) {
      setError(check.error);
      return;
    }

    setCreating(true);
    try {
      const created = await portalService.createCategory(check.normalized);
      setNewName('');
      setNotice(`Category "${created.name}" created.`);
      await loadCategories();
    } catch (err) {
      setError(err.message || 'Unable to create category.');
    } finally {
      setCreating(false);
    }
  }

  function startEdit(category) {
    setError('');
    setNotice('');
    setEditingId(category.id);
    setEditName(category.name);
  }

  async function handleSaveEdit(categoryId) {
    setError('');
    setNotice('');

    const check = validateCategoryName(editName);
    if (!check.valid) {
      setError(check.error);
      return;
    }

    setBusyId(categoryId);
    try {
      const updated = await portalService.updateCategory(categoryId, {
        name: check.normalized,
      });
      setEditingId(null);
      setNotice(`Category updated to "${updated.name}".`);
      await loadCategories();
    } catch (err) {
      setError(err.message || 'Unable to update category.');
    } finally {
      setBusyId(null);
    }
  }

  async function handleToggleActive(category) {
    setError('');
    setNotice('');
    setBusyId(category.id);
    try {
      const nextActive = !category.isActive;
      await portalService.updateCategory(category.id, { isActive: nextActive });
      setNotice(
        nextActive
          ? `"${category.name}" is now active and selectable during registration.`
          : `"${category.name}" has been deactivated. Existing member selections remain intact.`
      );
      await loadCategories();
    } catch (err) {
      setError(err.message || 'Unable to update category status.');
    } finally {
      setBusyId(null);
    }
  }

  function handleRequestDelete(category) {
    setError('');
    setNotice('');
    if (category.memberCount > 0) {
      setError(
        `Cannot delete "${category.name}" because ${category.memberCount} ${
          category.memberCount === 1 ? 'member has' : 'members have'
        } selected it. Reassign or remove those selections first.`
      );
      return;
    }
    setDeleteTarget(category);
  }

  async function handleConfirmDelete() {
    if (!deleteTarget) return;
    setBusyId(deleteTarget.id);
    setError('');
    setNotice('');
    try {
      await portalService.deleteCategory(deleteTarget.id);
      setNotice(`Category "${deleteTarget.name}" deleted.`);
      setDeleteTarget(null);
      await loadCategories();
    } catch (err) {
      setDeleteTarget(null);
      setError(err.message || 'Unable to delete category.');
    } finally {
      setBusyId(null);
    }
  }

  return (
    <AdminLayout>
      <div className="page-intro">
        <span className="eyebrow">সৃজন সন্ধানী · Categories</span>
        <h1 className="page-title">Manage Categories</h1>
        <p className="page-subtitle">
          Create, rename, activate/deactivate, and safely remove participation
          categories.
        </p>
      </div>

      {notice && (
        <div
          className="alert alert-success"
          role="status"
          style={{ marginBottom: 18 }}
        >
          <CheckCircle2 size={18} style={{ flexShrink: 0, marginTop: 2 }} />
          <span>{notice}</span>
        </div>
      )}

      {error && (
        <div
          className="alert alert-error"
          role="alert"
          style={{ marginBottom: 18 }}
        >
          <AlertCircle size={18} style={{ flexShrink: 0, marginTop: 2 }} />
          <span>{error}</span>
        </div>
      )}

      {/* Create New Category */}
      <section
        className="surface-card"
        style={{ marginBottom: 22, padding: '20px 24px' }}
        aria-labelledby="create-category-heading"
      >
        <h2
          id="create-category-heading"
          className="section-title"
          style={{ marginBottom: 12 }}
        >
          Add Category
        </h2>
        <form className="inline-create-form" onSubmit={handleCreate}>
          <input
            type="text"
            className="text-input"
            value={newName}
            onChange={(e) => setNewName(e.target.value)}
            placeholder="e.g., Classical Vocal, Illustration…"
            aria-label="New category name"
            maxLength={80}
            required
          />
          <button
            type="submit"
            className="btn btn-primary"
            disabled={creating}
          >
            <Plus size={16} />
            {creating ? 'Creating…' : 'Create Category'}
          </button>
        </form>
      </section>

      {/* Existing Categories */}
      <section className="section-card" aria-labelledby="categories-list-heading">
        <div className="section-header">
          <h2 id="categories-list-heading" className="section-title">
            All Categories {!loading && `(${categories.length})`}
          </h2>
          <Link to="/admin/categories" className="section-header-link">
            View Member Categories
          </Link>
        </div>

        {loading ? (
          <p className="empty-state">Loading categories…</p>
        ) : categories.length === 0 ? (
          <p className="empty-state">
            No categories created yet. Add one above to display it on the
            registration form.
          </p>
        ) : (
          <ul className="member-list">
            {categories.map((cat) => {
              const isEditing = editingId === cat.id;
              const isBusy = busyId === cat.id;
              return (
                <li key={cat.id} className="category-manage-row">
                  <div className="category-manage-info">
                    {isEditing ? (
                      <div className="category-edit-inline">
                        <input
                          type="text"
                          className="text-input"
                          value={editName}
                          onChange={(e) => setEditName(e.target.value)}
                          aria-label={`Edit name for ${cat.name}`}
                          maxLength={80}
                        />
                        <button
                          type="button"
                          className="btn btn-primary btn-sm"
                          disabled={isBusy}
                          onClick={() => handleSaveEdit(cat.id)}
                        >
                          Save
                        </button>
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          disabled={isBusy}
                          onClick={() => setEditingId(null)}
                        >
                          Cancel
                        </button>
                      </div>
                    ) : (
                      <div className="category-manage-title-row">
                        <span className="member-name">{cat.name}</span>
                        <span
                          className={`badge ${
                            cat.isActive ? 'badge-admin' : 'badge-inactive'
                          }`}
                        >
                          {cat.isActive ? 'Active' : 'Inactive'}
                        </span>
                        <Link
                          to={`/admin/categories/${cat.id}`}
                          className="category-count-link"
                        >
                          {cat.memberCount}{' '}
                          {cat.memberCount === 1 ? 'member' : 'members'}
                        </Link>
                      </div>
                    )}
                  </div>

                  {!isEditing && (
                    <div className="category-manage-actions">
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        disabled={isBusy}
                        onClick={() => startEdit(cat)}
                      >
                        <Pencil size={13} />
                        Rename
                      </button>

                      <button
                        type="button"
                        className="btn btn-subtle btn-sm"
                        disabled={isBusy}
                        onClick={() => handleToggleActive(cat)}
                      >
                        <Power size={13} />
                        {cat.isActive ? 'Deactivate' : 'Activate'}
                      </button>

                      <button
                        type="button"
                        className="btn btn-danger-outline btn-sm"
                        disabled={isBusy}
                        title={
                          cat.memberCount > 0
                            ? `Assigned to ${cat.memberCount} member(s)`
                            : `Delete ${cat.name}`
                        }
                        onClick={() => handleRequestDelete(cat)}
                      >
                        <Trash2 size={13} />
                        Delete
                      </button>
                    </div>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </section>

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        busy={Boolean(busyId)}
        title="Delete Category"
        message={
          deleteTarget
            ? `Delete the unused category "${deleteTarget.name}"? This cannot be undone.`
            : ''
        }
        confirmLabel="Delete Category"
        onCancel={() => setDeleteTarget(null)}
        onConfirm={handleConfirmDelete}
      />
    </AdminLayout>
  );
}
