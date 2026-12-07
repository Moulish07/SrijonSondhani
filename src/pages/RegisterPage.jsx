import { useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { AlertCircle, CheckCircle2, ImagePlus, MailCheck, Trash2 } from 'lucide-react';
import { calculateAge, getLocalTodayIso } from '../../shared/dates.js';
import { validateRegistrationPayload } from '../../shared/validation.js';
import { CategorySelector } from '../components/CategorySelector.jsx';
import { DynamicInputList } from '../components/DynamicInputList.jsx';
import { FallingLeavesBackground } from '../components/FallingLeavesBackground.jsx';
import { TurnstileWidget } from '../components/TurnstileWidget.jsx';
import { useAuth } from '../context/AuthContext.jsx';
import { turnstileSiteKey } from '../lib/supabaseClient.js';
import { portalService } from '../services/portalService.js';
import {
  compressProfileImage,
  formatByteSize,
} from '../utils/imageCompression.js';

export function RegisterPage() {
  const { user, isAdmin, hasRegisteredProfile, loading, refreshSession } =
    useAuth();

  const fileInputRef = useRef(null);

  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [website, setWebsite] = useState('');
  const [fullName, setFullName] = useState('');
  const [dateOfBirth, setDateOfBirth] = useState('');
  const [categories, setCategories] = useState([]);
  const [categoriesLoading, setCategoriesLoading] = useState(true);
  const [categoriesError, setCategoriesError] = useState('');
  const [categoryIds, setCategoryIds] = useState([]);
  const [instagramLinks, setInstagramLinks] = useState(['']);
  const [facebookLinks, setFacebookLinks] = useState(['']);

  const [photoFile, setPhotoFile] = useState(null);
  const [photoMeta, setPhotoMeta] = useState(null);
  const [compressingPhoto, setCompressingPhoto] = useState(false);
  const [photoPreviewUrl, setPhotoPreviewUrl] = useState('');

  const [fieldErrors, setFieldErrors] = useState({});
  const [submitError, setSubmitError] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [submittedMember, setSubmittedMember] = useState(null);
  const [confirmationEmail, setConfirmationEmail] = useState('');
  const [captchaToken, setCaptchaToken] = useState('');
  const [captchaReset, setCaptchaReset] = useState(0);

  useEffect(() => {
    if (!photoFile) {
      setPhotoPreviewUrl('');
      return undefined;
    }
    const objectUrl = URL.createObjectURL(photoFile);
    setPhotoPreviewUrl(objectUrl);
    return () => URL.revokeObjectURL(objectUrl);
  }, [photoFile]);

  useEffect(() => {
    let cancelled = false;
    portalService
      .getActiveCategories()
      .then((list) => {
        if (!cancelled) {
          setCategories(Array.isArray(list) ? list : []);
          setCategoriesError('');
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setCategories([]);
          setCategoriesError(
            err?.message || 'Unable to load participation categories.'
          );
        }
      })
      .finally(() => {
        if (!cancelled) {
          setCategoriesLoading(false);
        }
      });

    return () => {
      cancelled = true;
    };
  }, []);

  const computedAge = dateOfBirth ? calculateAge(dateOfBirth) : null;
  const maxDateIso = getLocalTodayIso();

  async function handlePhotoChange(event) {
    const file = event.target.files?.[0];
    if (!file) return;

    setCompressingPhoto(true);
    setFieldErrors((prev) => {
      const next = { ...prev };
      delete next.photo;
      return next;
    });

    try {
      const compressed = await compressProfileImage(file);
      setPhotoFile(compressed.file);
      setPhotoMeta({
        width: compressed.width,
        height: compressed.height,
        compressedSize: compressed.compressedSize,
      });
    } catch (err) {
      setPhotoFile(null);
      setPhotoMeta(null);
      event.target.value = '';
      setFieldErrors((prev) => ({
        ...prev,
        photo: err.message || 'Unable to process the selected image.',
      }));
    } finally {
      setCompressingPhoto(false);
    }
  }

  function handleRemovePhoto() {
    setPhotoFile(null);
    setPhotoMeta(null);
    if (fileInputRef.current) {
      fileInputRef.current.value = '';
    }
  }

  async function handleSubmit(event) {
    event.preventDefault();
    setSubmitError('');

    const requireCredentials = !user;
    const requireCategory = categories.length > 0;
    const validation = validateRegistrationPayload(
      {
        email,
        password,
        website,
        fullName,
        dateOfBirth,
        categoryIds,
        instagramLinks,
        facebookLinks,
      },
      { requireCredentials, requireCategory }
    );

    if (!validation.valid) {
      setFieldErrors(validation.errors);
      setSubmitError(
        validation.errors._bot || 'Please check the highlighted fields.'
      );
      return;
    }

    if (!user && turnstileSiteKey && !captchaToken) {
      setSubmitError('Please complete the verification challenge.');
      return;
    }

    setFieldErrors({});
    setSubmitting(true);

    try {
      const result = await portalService.registerMember({
        ...validation.sanitized,
        website,
        captchaToken,
        photoFile,
      });

      if (result.requiresEmailConfirmation) {
        setConfirmationEmail(result.email || validation.sanitized.email);
        return;
      }

      setSubmittedMember({
        fullName: validation.sanitized.fullName,
        memberId: result.memberId,
      });
      await refreshSession();
    } catch (err) {
      setCaptchaReset((n) => n + 1);
      if (err.fieldErrors) {
        setFieldErrors(err.fieldErrors);
      }
      setSubmitError(err.message || 'Unable to save registration.');
    } finally {
      setSubmitting(false);
    }
  }

  if (loading) {
    return (
      <>
        <FallingLeavesBackground />
        <div className="register-container">
          <div className="surface-card register-card">
            <p className="field-hint">Loading…</p>
          </div>
        </div>
      </>
    );
  }

  if (confirmationEmail) {
    return (
      <>
        <FallingLeavesBackground />
        <div className="register-container">
          <div className="surface-card register-card">
            <div className="alert alert-info" style={{ marginBottom: 18 }}>
              <MailCheck size={20} style={{ flexShrink: 0, marginTop: 2 }} />
              <div>
                <strong>Verify your email.</strong> We sent a confirmation link
                to <strong>{confirmationEmail}</strong>. Open that link or sign
                in after confirming to complete your profile.
              </div>
            </div>

            <Link to="/login" className="btn btn-primary">
              Go to Sign In
            </Link>
          </div>
        </div>
      </>
    );
  }

  if (submittedMember) {
    return (
      <>
        <FallingLeavesBackground />
        <div className="register-container">
          <div className="surface-card register-card">
            <div className="alert alert-success" style={{ marginBottom: 18 }}>
              <CheckCircle2 size={20} style={{ flexShrink: 0, marginTop: 2 }} />
              <div>
                <strong>Registration saved.</strong> Welcome to সৃজন সন্ধানী,{' '}
                {submittedMember.fullName}.
              </div>
            </div>

            <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
              <Link to="/member" className="btn btn-secondary">
                View My Profile
              </Link>
              {isAdmin && (
                <Link to="/admin/dashboard" className="btn btn-primary">
                  Admin Dashboard
                </Link>
              )}
            </div>
          </div>
        </div>
      </>
    );
  }

  if (user && hasRegisteredProfile) {
    return (
      <>
        <FallingLeavesBackground />
        <div className="register-container">
          <div className="register-intro">
            <h1 className="register-title">Join our community.</h1>
            <p className="register-subtitle">একসঙ্গে সৃষ্টির পথে।</p>
          </div>

          <div className="surface-card register-card">
            <div className="alert alert-info" style={{ marginBottom: 18 }}>
              <CheckCircle2 size={18} style={{ flexShrink: 0, marginTop: 2 }} />
              <div>
                Signed in as <strong>{user.email}</strong>. Your profile is
                already registered.
              </div>
            </div>

            <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
              <Link to="/member" className="btn btn-secondary">
                View My Profile
              </Link>
              {isAdmin && (
                <Link to="/admin/dashboard" className="btn btn-primary">
                  Admin Dashboard
                </Link>
              )}
            </div>
          </div>
        </div>
      </>
    );
  }

  return (
    <>
      <FallingLeavesBackground />

      <div className="register-container">
        <div className="register-intro">
          <h1 className="register-title">Join our community.</h1>
          <p className="register-subtitle">একসঙ্গে সৃষ্টির পথে।</p>
        </div>

        <form
          className="surface-card register-card form-stack-compact"
          onSubmit={handleSubmit}
          noValidate
        >
          {portalService.configurationError && (
            <div className="alert alert-error" role="alert">
              <AlertCircle size={18} style={{ flexShrink: 0, marginTop: 2 }} />
              <span>{portalService.configurationError}</span>
            </div>
          )}

          {submitError && (
            <div className="alert alert-error" role="alert">
              <AlertCircle size={18} style={{ flexShrink: 0, marginTop: 2 }} />
              <span>{submitError}</span>
            </div>
          )}

          {/* Anti-bot honeypot field */}
          <div className="honeypot-field" aria-hidden="true">
            <label htmlFor="reg-website">Website</label>
            <input
              id="reg-website"
              type="text"
              name="website"
              tabIndex={-1}
              autoComplete="off"
              value={website}
              onChange={(e) => setWebsite(e.target.value)}
            />
          </div>

          {/* Profile Photo */}
          <div className="field-group">
            <label className="field-label" htmlFor="member-photo-input">
              Profile Photo
            </label>
            <div className="photo-upload-row">
              <div className="photo-preview-frame">
                {photoPreviewUrl ? (
                  <img src={photoPreviewUrl} alt="Selected profile preview" />
                ) : (
                  <ImagePlus size={24} />
                )}
              </div>

              <div className="photo-actions">
                <input
                  ref={fileInputRef}
                  id="member-photo-input"
                  type="file"
                  accept="image/jpeg,image/png,image/webp"
                  className="visually-hidden"
                  onChange={handlePhotoChange}
                />
                <div className="photo-button-group">
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    disabled={compressingPhoto}
                    onClick={() => fileInputRef.current?.click()}
                  >
                    {compressingPhoto
                      ? 'Optimising…'
                      : photoPreviewUrl
                        ? 'Change'
                        : 'Upload'}
                  </button>
                  {photoPreviewUrl && (
                    <button
                      type="button"
                      className="btn btn-danger-outline btn-sm"
                      disabled={compressingPhoto}
                      onClick={handleRemovePhoto}
                    >
                      <Trash2 size={14} />
                      Remove
                    </button>
                  )}
                </div>
                {photoMeta && (
                  <p className="photo-meta-text" aria-live="polite">
                    WebP · {photoMeta.width} × {photoMeta.height} px ·{' '}
                    {formatByteSize(photoMeta.compressedSize)}
                  </p>
                )}
              </div>
            </div>
            {fieldErrors.photo && (
              <p className="field-error">{fieldErrors.photo}</p>
            )}
          </div>

          {/* Account Credentials */}
          {user ? (
            <div className="alert alert-info">
              <span>
                Signed in as <strong>{user.email}</strong>
              </span>
            </div>
          ) : (
            <div className="field-grid-2">
              <div className="field-group">
                <label className="field-label" htmlFor="reg-email">
                  Email <span className="required-mark">*</span>
                </label>
                <input
                  id="reg-email"
                  type="email"
                  autoComplete="email"
                  className={`text-input ${fieldErrors.email ? 'has-error' : ''}`}
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="you@example.com"
                  required
                />
                {fieldErrors.email && (
                  <p className="field-error">{fieldErrors.email}</p>
                )}
              </div>

              <div className="field-group">
                <label className="field-label" htmlFor="reg-password">
                  Password <span className="required-mark">*</span>
                </label>
                <input
                  id="reg-password"
                  type="password"
                  autoComplete="new-password"
                  className={`text-input ${fieldErrors.password ? 'has-error' : ''}`}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="10+ chars, upper, lower & number"
                  required
                />
                {fieldErrors.password && (
                  <p className="field-error">{fieldErrors.password}</p>
                )}
              </div>
            </div>
          )}

          {/* Full Name */}
          <div className="field-group">
            <label className="field-label" htmlFor="reg-full-name">
              Full Name <span className="required-mark">*</span>
            </label>
            <input
              id="reg-full-name"
              type="text"
              autoComplete="name"
              className={`text-input ${fieldErrors.fullName ? 'has-error' : ''}`}
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              placeholder="Your full name"
              required
            />
            {fieldErrors.fullName && (
              <p className="field-error">{fieldErrors.fullName}</p>
            )}
          </div>

          {/* Date of Birth & Age */}
          <div className="field-grid-2">
            <div className="field-group">
              <label className="field-label" htmlFor="reg-dob">
                Date of Birth <span className="required-mark">*</span>
              </label>
              <input
                id="reg-dob"
                type="date"
                max={maxDateIso}
                min="1900-01-01"
                className={`text-input ${fieldErrors.dateOfBirth ? 'has-error' : ''}`}
                value={dateOfBirth}
                onChange={(e) => setDateOfBirth(e.target.value)}
                required
              />
              {fieldErrors.dateOfBirth && (
                <p className="field-error">{fieldErrors.dateOfBirth}</p>
              )}
            </div>

            <div className="field-group">
              <span className="field-label">
                Age{' '}
                <span className="field-label-note">
                  (automatically calculated)
                </span>
              </span>
              <div className="readonly-value-box" aria-live="polite">
                {computedAge !== null
                  ? `${computedAge} ${computedAge === 1 ? 'year' : 'years'}`
                  : '—'}
              </div>
            </div>
          </div>

          {/* Participation Categories */}
          <div className="field-group">
            <span className="field-label">
              Participation Categories{' '}
              {categories.length > 0 && (
                <span className="required-mark">*</span>
              )}
            </span>
            <CategorySelector
              idPrefix="reg-cat"
              categories={categories}
              selectedIds={categoryIds}
              onChange={(nextIds) => {
                setCategoryIds(nextIds);
                setFieldErrors((prev) => {
                  if (!prev.categoryIds) return prev;
                  const next = { ...prev };
                  delete next.categoryIds;
                  return next;
                });
              }}
              loading={categoriesLoading}
              error={fieldErrors.categoryIds || categoriesError}
              emptyMessage="No active participation categories are available right now."
            />
          </div>

          {/* Compact Social Profiles */}
          <div className="social-profiles-panel">
            <p className="social-profiles-title">Social Profiles</p>
            <div className="social-profiles-grid">
              <DynamicInputList
                idPrefix="instagram"
                label="Instagram"
                items={instagramLinks}
                onChange={setInstagramLinks}
                placeholder="https://instagram.com/username"
                addLabel="Add"
                inputType="url"
                error={fieldErrors.instagramLinks}
              />

              <DynamicInputList
                idPrefix="facebook"
                label="Facebook"
                items={facebookLinks}
                onChange={setFacebookLinks}
                placeholder="https://facebook.com/username"
                addLabel="Add"
                inputType="url"
                error={fieldErrors.facebookLinks}
              />
            </div>
          </div>

          {!user && (
            <TurnstileWidget
              onToken={setCaptchaToken}
              onError={(msg) => {
                if (msg) setSubmitError(msg);
              }}
              resetSignal={captchaReset}
            />
          )}

          {/* Submit */}
          <div className="form-submit-row">
            {!user ? (
              <span className="field-hint">
                Already a member? <Link to="/login">Sign in</Link>
              </span>
            ) : (
              <span />
            )}

            <button
              type="submit"
              className="btn btn-primary"
              disabled={submitting || compressingPhoto}
            >
              {submitting
                ? 'Saving…'
                : compressingPhoto
                  ? 'Optimising…'
                  : 'Save Registration'}
            </button>
          </div>
        </form>
      </div>
    </>
  );
}
