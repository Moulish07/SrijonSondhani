import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom';
import {
  AlertCircle,
  ArrowLeft,
  Camera,
  CheckCircle2,
  ChevronRight,
  ExternalLink,
  Facebook,
  Instagram,
  Pencil,
  Save,
  Trash2,
  X,
} from 'lucide-react';
import {
  calculateAge,
  formatDisplayDate,
  getLocalTodayIso,
} from '../../shared/dates.js';
import {
  getSafeSocialHref,
  validateMemberEditPayload,
} from '../../shared/validation.js';
import { AdminLayout } from '../components/AdminLayout.jsx';
import { Avatar } from '../components/Avatar.jsx';
import { CategorySelector } from '../components/CategorySelector.jsx';
import { ConfirmDialog } from '../components/ConfirmDialog.jsx';
import { DynamicInputList } from '../components/DynamicInputList.jsx';
import { RemoveMemberDialog } from '../components/RemoveMemberDialog.jsx';
import { useAuth } from '../context/AuthContext.jsx';
import { portalService } from '../services/portalService.js';
import {
  compressProfileImage,
  formatByteSize,
} from '../utils/imageCompression.js';

export function MemberProfilePage() {
  const { id } = useParams();
  const [searchParams, setSearchParams] = useSearchParams();
  const { user, isAdmin, refreshSession } = useAuth();
  const navigate = useNavigate();

  const photoInputRef = useRef(null);

  const [member, setMember] = useState(null);
  const [totalAdmins, setTotalAdmins] = useState(null);
  const [allCategories, setAllCategories] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [successNotice, setSuccessNotice] = useState('');

  const [confirmRoleOpen, setConfirmRoleOpen] = useState(false);
  const [roleBusy, setRoleBusy] = useState(false);

  const [pendingPhoto, setPendingPhoto] = useState(null);
  const [photoBusy, setPhotoBusy] = useState(false);
  const [confirmDeletePhotoOpen, setConfirmDeletePhotoOpen] = useState(false);

  const [removeDialogOpen, setRemoveDialogOpen] = useState(false);

  // Edit Member state
  const [isEditing, setIsEditing] = useState(false);
  const [editFullName, setEditFullName] = useState('');
  const [editDob, setEditDob] = useState('');
  const [editCategoryIds, setEditCategoryIds] = useState([]);
  const [editInstagramLinks, setEditInstagramLinks] = useState(['']);
  const [editFacebookLinks, setEditFacebookLinks] = useState(['']);
  const [editContributions, setEditContributions] = useState([]);
  const [editErrors, setEditErrors] = useState({});
  const [editBusy, setEditBusy] = useState(false);

  useEffect(() => {
    return () => {
      if (pendingPhoto?.previewUrl) {
        URL.revokeObjectURL(pendingPhoto.previewUrl);
      }
    };
  }, [pendingPhoto]);

  const populateEditFields = useCallback((profileData) => {
    setEditFullName(profileData.fullName || '');
    setEditDob(profileData.dateOfBirth || '');
    setEditCategoryIds((profileData.categories || []).map((c) => c.id));
    setEditInstagramLinks(
      profileData.instagramLinks?.length
        ? profileData.instagramLinks.map((l) => l.url)
        : ['']
    );
    setEditFacebookLinks(
      profileData.facebookLinks?.length
        ? profileData.facebookLinks.map((l) => l.url)
        : ['']
    );
    setEditContributions(
      (profileData.contributions || []).map((c) => c.content)
    );
    setEditErrors({});
  }, []);

  const loadMember = useCallback(async () => {
    setError('');
    try {
      const [profileData, categoriesData] = await Promise.all([
        portalService.getMemberProfile(id),
        portalService.getAdminCategories().catch(() => []),
      ]);
      setMember(profileData);
      setTotalAdmins(profileData.totalAdmins ?? null);
      setAllCategories(categoriesData || []);
      populateEditFields(profileData);
      if (searchParams.get('edit') === '1') {
        setIsEditing(true);
      }
    } catch (err) {
      if (err.status === 403) {
        navigate('/unauthorized', { replace: true });
        return;
      }
      setError(err.message || 'Unable to load member profile.');
    } finally {
      setLoading(false);
    }
  }, [id, navigate, populateEditFields, searchParams]);

  useEffect(() => {
    loadMember();
  }, [loadMember]);

  // Active categories + any already-assigned inactive categories (so admin can keep or uncheck them)
  const editableCategories = useMemo(() => {
    const assignedSet = new Set(
      (member?.categories || []).map((c) => c.id)
    );
    const merged = new Map();
    for (const cat of allCategories) {
      if (cat.isActive || assignedSet.has(cat.id)) {
        merged.set(cat.id, cat);
      }
    }
    for (const assigned of member?.categories || []) {
      if (!merged.has(assigned.id)) {
        merged.set(assigned.id, assigned);
      }
    }
    return Array.from(merged.values()).sort((a, b) =>
      a.name.localeCompare(b.name)
    );
  }, [allCategories, member]);

  function openEditMode() {
    if (!member) return;
    populateEditFields(member);
    setError('');
    setSuccessNotice('');
    setIsEditing(true);
  }

  function cancelEditMode() {
    setIsEditing(false);
    setEditErrors({});
    if (searchParams.has('edit')) {
      const next = new URLSearchParams(searchParams);
      next.delete('edit');
      setSearchParams(next, { replace: true });
    }
  }

  async function handleSaveMemberEdit(event) {
    event.preventDefault();
    if (!member) return;
    setError('');
    setSuccessNotice('');

    const validation = validateMemberEditPayload({
      fullName: editFullName,
      dateOfBirth: editDob,
      categoryIds: editCategoryIds,
      instagramLinks: editInstagramLinks,
      facebookLinks: editFacebookLinks,
      contributions:
        member.contributions?.length > 0 || editContributions.length > 0
          ? editContributions
          : undefined,
    });

    if (!validation.valid) {
      setEditErrors(validation.errors);
      setError('Please check the highlighted fields before saving.');
      return;
    }

    setEditErrors({});
    setEditBusy(true);
    try {
      const updated = await portalService.updateMemberProfile(
        member.id,
        validation.sanitized
      );
      setMember(updated);
      setTotalAdmins(updated.totalAdmins ?? totalAdmins);
      populateEditFields(updated);
      setIsEditing(false);
      if (searchParams.has('edit')) {
        const next = new URLSearchParams(searchParams);
        next.delete('edit');
        setSearchParams(next, { replace: true });
      }
      setSuccessNotice('Member details updated successfully.');
    } catch (err) {
      if (err.fieldErrors) setEditErrors(err.fieldErrors);
      setError(err.message || 'Unable to update member details.');
    } finally {
      setEditBusy(false);
    }
  }

  async function handleConfirmRoleChange() {
    if (!member) return;
    setRoleBusy(true);
    setError('');
    setSuccessNotice('');

    const nextRole = member.role === 'ADMIN' ? 'MEMBER' : 'ADMIN';
    try {
      await portalService.setMemberRole(member.userId, nextRole);
      setConfirmRoleOpen(false);
      if (member.userId === user?.id && nextRole === 'MEMBER') {
        await refreshSession();
        navigate('/unauthorized', { replace: true });
        return;
      }

      setMember((prev) => (prev ? { ...prev, role: nextRole } : prev));
      setTotalAdmins((prev) => {
        if (typeof prev !== 'number') return prev;
        return nextRole === 'ADMIN' ? prev + 1 : Math.max(0, prev - 1);
      });
      setSuccessNotice(
        `${member.fullName} has been ${
          nextRole === 'ADMIN' ? 'promoted to ADMIN' : 'demoted to MEMBER'
        }.`
      );
      await loadMember();
    } catch (err) {
      setConfirmRoleOpen(false);
      setError(err.message || 'Unable to update member role.');
    } finally {
      setRoleBusy(false);
    }
  }

  async function handleAdminPhotoSelect(event) {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;

    setError('');
    setSuccessNotice('');

    try {
      const compressed = await compressProfileImage(file);
      const previewUrl = URL.createObjectURL(compressed.file);
      setPendingPhoto({
        file: compressed.file,
        previewUrl,
        width: compressed.width,
        height: compressed.height,
        originalSize: compressed.originalSize,
        compressedSize: compressed.compressedSize,
      });
    } catch (err) {
      setError(err.message || 'Could not process the selected photograph.');
    }
  }

  async function handleConfirmPhotoUpload() {
    if (!member || !pendingPhoto) return;
    setPhotoBusy(true);
    setError('');
    setSuccessNotice('');

    try {
      const res = await portalService.updateMemberPhoto(
        member.id,
        pendingPhoto.file
      );
      setMember((prev) => (prev ? { ...prev, photoUrl: res.photoUrl } : prev));
      setPendingPhoto(null);
      setSuccessNotice('Member photograph updated successfully.');
    } catch (err) {
      setPendingPhoto(null);
      setError(
        err.message ||
          'Failed to replace member photograph. Previous photograph preserved.'
      );
    } finally {
      setPhotoBusy(false);
    }
  }

  async function handleConfirmDeletePhoto() {
    if (!member) return;
    setPhotoBusy(true);
    setError('');
    setSuccessNotice('');

    try {
      await portalService.deleteMemberPhoto(member.id);
      setMember((prev) => (prev ? { ...prev, photoUrl: null } : prev));
      setConfirmDeletePhotoOpen(false);
      setSuccessNotice('Member photograph removed.');
    } catch (err) {
      setConfirmDeletePhotoOpen(false);
      setError(err.message || 'Unable to remove member photograph.');
    } finally {
      setPhotoBusy(false);
    }
  }

  function handleRemovedMember(removed, result) {
    setRemoveDialogOpen(false);
    navigate('/admin/members', {
      replace: true,
      state: {
        notice:
          result?.storageCleanupWarning ||
          `${removed.fullName} and their account have been permanently removed.`,
      },
    });
  }

  if (loading) {
    return (
      <AdminLayout>
        <div className="surface-card">
          <p className="field-hint">Loading member profile…</p>
        </div>
      </AdminLayout>
    );
  }

  if (!member) {
    return (
      <AdminLayout>
        <div className="profile-actions-bar">
          <Link to="/admin/members" className="btn btn-secondary btn-sm">
            <ArrowLeft size={15} />
            Back to All Members
          </Link>
        </div>
        <div className="surface-card">
          <div className="alert alert-error" role="alert">
            <AlertCircle size={18} style={{ flexShrink: 0, marginTop: 2 }} />
            <span>{error || 'Member profile not found.'}</span>
          </div>
        </div>
      </AdminLayout>
    );
  }

  const age = calculateAge(member.dateOfBirth);
  const editAge = editDob ? calculateAge(editDob) : null;
  const maxDateIso = getLocalTodayIso();
  const isLastAdmin =
    member.role === 'ADMIN' && totalAdmins !== null && totalAdmins <= 1;
  const isSelf = member.userId === user?.id;
  const canRemove = !isSelf && !isLastAdmin;

  return (
    <AdminLayout>
      <nav className="breadcrumbs" aria-label="Breadcrumb">
        <Link to="/admin/dashboard">Overview</Link>
        <ChevronRight size={14} />
        <Link to="/admin/members">All Members</Link>
        <ChevronRight size={14} />
        <span className="breadcrumbs-current">{member.fullName}</span>
      </nav>

      <div className="profile-actions-bar">
        <Link to="/admin/members" className="btn btn-secondary btn-sm">
          <ArrowLeft size={15} />
          Back to All Members
        </Link>

        {isAdmin && (
          <div className="profile-toolbar-actions">
            {!isEditing && (
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={openEditMode}
              >
                <Pencil size={14} />
                Edit Member
              </button>
            )}

            <button
              type="button"
              className="btn btn-danger-outline btn-sm"
              disabled={!canRemove}
              title={
                isSelf
                  ? 'You cannot delete your own administrator account'
                  : isLastAdmin
                    ? 'Cannot remove the last remaining administrator'
                    : 'Permanently remove this member'
              }
              onClick={() => setRemoveDialogOpen(true)}
            >
              <Trash2 size={14} />
              Remove Member
            </button>
          </div>
        )}
      </div>

      {successNotice && (
        <div
          className="alert alert-success"
          role="status"
          style={{ marginBottom: 16 }}
        >
          <CheckCircle2 size={18} style={{ flexShrink: 0, marginTop: 2 }} />
          <span>{successNotice}</span>
        </div>
      )}

      {error && (
        <div
          className="alert alert-error"
          role="alert"
          style={{ marginBottom: 16 }}
        >
          <AlertCircle size={18} style={{ flexShrink: 0, marginTop: 2 }} />
          <span>{error}</span>
        </div>
      )}

      <article className="surface-card">
        {/* Personal Information Header */}
        <div className="profile-header">
          <div className="profile-identity">
            <div className="profile-photo-column">
              <Avatar src={member.photoUrl} name={member.fullName} size={96} />

              {isAdmin && (
                <div className="profile-photo-actions">
                  <input
                    ref={photoInputRef}
                    type="file"
                    accept="image/jpeg,image/png,image/webp"
                    className="visually-hidden"
                    onChange={handleAdminPhotoSelect}
                  />
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    disabled={photoBusy}
                    onClick={() => photoInputRef.current?.click()}
                  >
                    <Camera size={14} />
                    Change Photo
                  </button>
                  {member.photoUrl && (
                    <button
                      type="button"
                      className="btn btn-danger-outline btn-sm"
                      disabled={photoBusy}
                      aria-label="Remove member photograph"
                      title="Remove photograph"
                      onClick={() => setConfirmDeletePhotoOpen(true)}
                    >
                      <Trash2 size={14} />
                    </button>
                  )}
                </div>
              )}
            </div>

            <div className="profile-identity-text">
              <div className="profile-name-row">
                <h1 className="profile-name">{member.fullName}</h1>
                <span
                  className={`badge ${
                    member.role === 'ADMIN' ? 'badge-admin' : 'badge-member'
                  }`}
                >
                  {member.role}
                </span>
              </div>
              <p className="field-hint">Srijon Sondhani Member Record</p>
            </div>
          </div>

          <div className="profile-role-controls">
            <button
              type="button"
              className={
                member.role === 'ADMIN'
                  ? 'btn btn-danger-outline'
                  : 'btn btn-primary'
              }
              disabled={isLastAdmin}
              title={
                isLastAdmin
                  ? 'Cannot demote the last remaining administrator'
                  : undefined
              }
              onClick={() => setConfirmRoleOpen(true)}
            >
              {member.role === 'ADMIN'
                ? 'Demote to MEMBER'
                : 'Promote to ADMIN'}
            </button>
            {isLastAdmin && (
              <p className="field-hint">
                Last remaining administrator cannot be demoted
              </p>
            )}
          </div>
        </div>

        {isEditing ? (
          <form
            className="form-stack-compact"
            style={{ paddingTop: 22 }}
            onSubmit={handleSaveMemberEdit}
            noValidate
          >
            <div className="field-group">
              <label className="field-label" htmlFor="edit-full-name">
                Full Name <span className="required-mark">*</span>
              </label>
              <input
                id="edit-full-name"
                type="text"
                className={`text-input ${editErrors.fullName ? 'has-error' : ''}`}
                value={editFullName}
                onChange={(e) => setEditFullName(e.target.value)}
                required
              />
              {editErrors.fullName && (
                <p className="field-error">{editErrors.fullName}</p>
              )}
            </div>

            <div className="field-grid-2">
              <div className="field-group">
                <label className="field-label" htmlFor="edit-dob">
                  Date of Birth <span className="required-mark">*</span>
                </label>
                <input
                  id="edit-dob"
                  type="date"
                  max={maxDateIso}
                  min="1900-01-01"
                  className={`text-input ${editErrors.dateOfBirth ? 'has-error' : ''}`}
                  value={editDob}
                  onChange={(e) => setEditDob(e.target.value)}
                  required
                />
                {editErrors.dateOfBirth && (
                  <p className="field-error">{editErrors.dateOfBirth}</p>
                )}
              </div>

              <div className="field-group">
                <span className="field-label">Age (automatically calculated)</span>
                <div className="readonly-value-box">
                  {editAge !== null
                    ? `${editAge} ${editAge === 1 ? 'year' : 'years'}`
                    : '—'}
                </div>
              </div>
            </div>

            <div className="field-group">
              <span className="field-label">Participation Categories</span>
              <CategorySelector
                idPrefix="edit-cat"
                categories={editableCategories}
                selectedIds={editCategoryIds}
                onChange={setEditCategoryIds}
                error={editErrors.categoryIds}
                emptyMessage="No categories exist yet."
              />
            </div>

            <div className="social-profiles-panel">
              <p className="social-profiles-title">Social Profiles</p>
              <div className="social-profiles-grid">
                <DynamicInputList
                  idPrefix="edit-instagram"
                  label="Instagram"
                  items={editInstagramLinks}
                  onChange={setEditInstagramLinks}
                  placeholder="https://instagram.com/username"
                  addLabel="Add"
                  inputType="url"
                  error={editErrors.instagramLinks}
                />

                <DynamicInputList
                  idPrefix="edit-facebook"
                  label="Facebook"
                  items={editFacebookLinks}
                  onChange={setEditFacebookLinks}
                  placeholder="https://facebook.com/username"
                  addLabel="Add"
                  inputType="url"
                  error={editErrors.facebookLinks}
                />
              </div>
            </div>

            {(member.contributions?.length > 0 ||
              editContributions.length > 0) && (
              <DynamicInputList
                idPrefix="edit-contrib"
                label="Legacy Contributions"
                items={editContributions}
                onChange={setEditContributions}
                placeholder="Contribution details…"
                addLabel="Add"
                multiline
                error={editErrors.contributions}
              />
            )}

            <div className="form-submit-row">
              <button
                type="button"
                className="btn btn-secondary"
                disabled={editBusy}
                onClick={cancelEditMode}
              >
                <X size={15} />
                Cancel
              </button>

              <button
                type="submit"
                className="btn btn-primary"
                disabled={editBusy}
              >
                <Save size={15} />
                {editBusy ? 'Saving Changes…' : 'Save Changes'}
              </button>
            </div>
          </form>
        ) : (
          <>
            {/* Personal Details */}
            <div className="profile-details-grid-3">
              <div>
                <div className="detail-label">Age</div>
                <div className="detail-value">
                  {age !== null ? `${age} years` : 'Unavailable'}
                </div>
              </div>
              <div>
                <div className="detail-label">Date of Birth</div>
                <div className="detail-value">
                  {formatDisplayDate(member.dateOfBirth)}
                </div>
              </div>
              <div>
                <div className="detail-label">Registration Date</div>
                <div className="detail-value">
                  {formatDisplayDate(member.createdAt?.slice(0, 10))}
                </div>
              </div>
            </div>

            {/* Categories */}
            <div className="profile-section">
              <div className="detail-label">Participation Categories</div>
              {!member.categories || member.categories.length === 0 ? (
                <p className="field-hint" style={{ marginTop: 8 }}>
                  No categories assigned.
                </p>
              ) : (
                <div className="profile-category-list">
                  {member.categories.map((cat) => (
                    <Link
                      key={cat.id}
                      to={`/admin/categories/${cat.id}`}
                      className={`profile-category-chip ${
                        !cat.isActive ? 'is-inactive' : ''
                      }`}
                    >
                      <span>{cat.name}</span>
                      {!cat.isActive && (
                        <span className="category-chip-tag">Inactive</span>
                      )}
                    </Link>
                  ))}
                </div>
              )}
            </div>

            {/* Legacy Contributions (if any exist) */}
            {member.contributions?.length > 0 && (
              <div className="profile-section">
                <div className="detail-label">Legacy Contributions</div>
                <ul className="contribution-items">
                  {member.contributions.map((item) => (
                    <li key={item.id} className="contribution-item-card">
                      {item.content}
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {/* Social Media */}
            <div className="profile-section">
              <div className="detail-label">Instagram</div>
              {member.instagramLinks.length === 0 ? (
                <p className="field-hint" style={{ marginTop: 8 }}>
                  No Instagram links provided.
                </p>
              ) : (
                <ul className="social-link-list">
                  {member.instagramLinks.map((link) => {
                    const safeHref = getSafeSocialHref(link.url, 'instagram');
                    if (!safeHref) return null;
                    return (
                      <li key={link.id}>
                        <a
                          href={safeHref}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="social-external-link"
                        >
                          <Instagram size={15} />
                          <span>{safeHref}</span>
                          <ExternalLink size={13} />
                        </a>
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>

            <div className="profile-section">
              <div className="detail-label">Facebook</div>
              {member.facebookLinks.length === 0 ? (
                <p className="field-hint" style={{ marginTop: 8 }}>
                  No Facebook links provided.
                </p>
              ) : (
                <ul className="social-link-list">
                  {member.facebookLinks.map((link) => {
                    const safeHref = getSafeSocialHref(link.url, 'facebook');
                    if (!safeHref) return null;
                    return (
                      <li key={link.id}>
                        <a
                          href={safeHref}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="social-external-link"
                        >
                          <Facebook size={15} />
                          <span>{safeHref}</span>
                          <ExternalLink size={13} />
                        </a>
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>
          </>
        )}
      </article>

      {/* Role Management Confirmation */}
      <ConfirmDialog
        open={confirmRoleOpen}
        busy={roleBusy}
        title={
          member.role === 'ADMIN'
            ? 'Demote Administrator to Member'
            : 'Promote Member to Administrator'
        }
        message={
          member.role === 'ADMIN'
            ? `Are you sure you want to demote ${member.fullName} from ADMIN to MEMBER? They will immediately lose access to the administrator portal.`
            : `Are you sure you want to promote ${member.fullName} to ADMIN? They will gain access to all member profiles and role management.`
        }
        confirmLabel={
          member.role === 'ADMIN' ? 'Demote to Member' : 'Promote to Admin'
        }
        onCancel={() => setConfirmRoleOpen(false)}
        onConfirm={handleConfirmRoleChange}
      />

      {/* Remove Photo Confirmation */}
      <ConfirmDialog
        open={confirmDeletePhotoOpen}
        busy={photoBusy}
        title="Remove Member Photograph"
        message={`Remove the stored profile photograph for ${member.fullName}? This deletes the file from storage immediately.`}
        confirmLabel="Remove Photo"
        onCancel={() => setConfirmDeletePhotoOpen(false)}
        onConfirm={handleConfirmDeletePhoto}
      />

      {/* Remove Member (Two-Step Confirmation) */}
      <RemoveMemberDialog
        member={member}
        open={removeDialogOpen}
        onCancel={() => setRemoveDialogOpen(false)}
        onRemoved={handleRemovedMember}
      />

      {/* Preview & Confirm New Photo Modal */}
      {pendingPhoto && (
        <div
          className="modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-labelledby="change-photo-dialog-title"
        >
          <div className="modal-panel">
            <h2 id="change-photo-dialog-title" className="modal-title">
              Confirm New Profile Photograph
            </h2>
            <p className="modal-body" style={{ marginBottom: 14 }}>
              Review the compressed WebP preview before replacing{' '}
              {member.fullName}&apos;s current photograph.
            </p>

            <div className="photo-confirm-preview">
              <img
                src={pendingPhoto.previewUrl}
                alt="Preview of new compressed member photograph"
              />
              <div>
                <div className="detail-value">
                  WebP · {pendingPhoto.width} × {pendingPhoto.height} px
                </div>
                <p className="photo-meta-text" style={{ marginTop: 4 }}>
                  Compressed to {formatByteSize(pendingPhoto.compressedSize)}{' '}
                  (from {formatByteSize(pendingPhoto.originalSize)})
                </p>
              </div>
            </div>

            <div className="modal-actions">
              <button
                type="button"
                className="btn btn-secondary"
                disabled={photoBusy}
                onClick={() => setPendingPhoto(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="btn btn-primary"
                disabled={photoBusy}
                onClick={handleConfirmPhotoUpload}
              >
                {photoBusy ? 'Uploading…' : 'Save New Photo'}
              </button>
            </div>
          </div>
        </div>
      )}
    </AdminLayout>
  );
}
