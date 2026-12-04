import { useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { AlertCircle, CheckCircle2, ImagePlus, Trash2 } from 'lucide-react';
import { calculateAge, getLocalTodayIso } from '../../shared/dates.js';
import { validateRegistrationPayload } from '../../shared/validation.js';
import { DynamicInputList } from '../components/DynamicInputList.jsx';
import { useAuth } from '../context/AuthContext.jsx';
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
  const [fullName, setFullName] = useState('');
  const [dateOfBirth, setDateOfBirth] = useState('');
  const [contributions, setContributions] = useState(['']);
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

  // Clean up object URLs to prevent memory leaks when preview changes/unmounts
  useEffect(() => {
    if (!photoFile) {
      setPhotoPreviewUrl('');
      return undefined;
    }
    const objectUrl = URL.createObjectURL(photoFile);
    setPhotoPreviewUrl(objectUrl);
    return () => URL.revokeObjectURL(objectUrl);
  }, [photoFile]);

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
        originalSize: compressed.originalSize,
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
    const validation = validateRegistrationPayload(
      {
        email,
        password,
        fullName,
        dateOfBirth,
        contributions,
        instagramLinks,
        facebookLinks,
      },
      { requireCredentials }
    );

    if (!validation.valid) {
      setFieldErrors(validation.errors);
      setSubmitError('Please review the highlighted fields below.');
      return;
    }

    setFieldErrors({});
    setSubmitting(true);

    try {
      const result = await portalService.registerMember({
        ...validation.sanitized,
        photoFile,
      });

      setSubmittedMember({
        fullName: validation.sanitized.fullName,
        memberId: result.memberId,
      });
      await refreshSession();
    } catch (err) {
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
      <div className="narrow-container">
        <div className="surface-card">
          <p className="field-hint">Loading portal…</p>
        </div>
      </div>
    );
  }

  if (submittedMember) {
    return (
      <div className="narrow-container">
        <div className="surface-card">
          <div className="alert alert-success" style={{ marginBottom: 20 }}>
            <CheckCircle2 size={20} style={{ flexShrink: 0, marginTop: 2 }} />
            <div>
              <strong>Registration saved.</strong> Welcome to সৃজন সন্ধানী,{' '}
              {submittedMember.fullName}. Your membership profile has been
              recorded.
            </div>
          </div>

          <p className="page-subtitle" style={{ marginBottom: 20 }}>
            Your account is active as a member. Duplicate registrations from
            the same account are disabled to keep membership records accurate.
          </p>

          <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
            <Link to="/member" className="btn btn-secondary">
              View Registration Confirmation
            </Link>
            {isAdmin && (
              <Link to="/admin/dashboard" className="btn btn-primary">
                Go to Admin Dashboard
              </Link>
            )}
          </div>
        </div>
      </div>
    );
  }

  if (user && hasRegisteredProfile) {
    return (
      <div className="narrow-container">
        <div className="page-intro">
          <span className="eyebrow">সৃজন সন্ধানী · Membership</span>
          <h1 className="page-title">Registration already completed</h1>
          <p className="page-subtitle">
            Each authenticated account may submit one membership registration.
          </p>
        </div>

        <div className="surface-card">
          <div className="alert alert-info" style={{ marginBottom: 18 }}>
            <CheckCircle2 size={18} style={{ flexShrink: 0, marginTop: 2 }} />
            <div>
              You are currently signed in as <strong>{user.email}</strong>, and
              your member profile is already on file.
            </div>
          </div>

          <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
            <Link to="/member" className="btn btn-secondary">
              View My Membership Status
            </Link>
            {isAdmin && (
              <Link to="/admin/dashboard" className="btn btn-primary">
                Open Administrator Dashboard
              </Link>
            )}
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="narrow-container">
      <div className="page-intro">
        <span className="eyebrow">সৃজন সন্ধানী · Membership Application</span>
        <h1 className="page-title">Member Registration</h1>
        <p className="page-subtitle">
          Join the literary and creative community of Srijon Sondhani. Please
          fill in your details carefully below.
        </p>
      </div>

      <form className="surface-card form-stack" onSubmit={handleSubmit} noValidate>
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

        {/* 1. Profile Photo */}
        <div className="field-group">
          <label className="field-label" htmlFor="member-photo-input">
            Profile Photo
          </label>
          <div className="photo-upload-row">
            <div className="photo-preview-frame">
              {photoPreviewUrl ? (
                <img src={photoPreviewUrl} alt="Selected profile preview" />
              ) : (
                <ImagePlus size={26} />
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
                      ? 'Change photo'
                      : 'Upload photo'}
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
                  Optimised WebP ({photoMeta.width} × {photoMeta.height} px) ·{' '}
                  {formatByteSize(photoMeta.compressedSize)} (from{' '}
                  {formatByteSize(photoMeta.originalSize)})
                </p>
              )}
              <p className="field-hint">
                JPG, JPEG, PNG, or WebP up to 10 MB. Automatically resized within
                512 × 512 px and compressed to WebP before upload.
              </p>
            </div>
          </div>
          {fieldErrors.photo && (
            <p className="field-error">{fieldErrors.photo}</p>
          )}
        </div>

        <hr className="form-divider" />

        {/* Account Credentials (for new visitors) */}
        {user ? (
          <div className="alert alert-info">
            <span>
              Submitting profile under your signed-in account:{' '}
              <strong>{user.email}</strong>
            </span>
          </div>
        ) : (
          <div>
            <p className="form-section-label">Account Credentials</p>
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
                  placeholder="Minimum 8 characters"
                  required
                />
                {fieldErrors.password && (
                  <p className="field-error">{fieldErrors.password}</p>
                )}
              </div>
            </div>
            <p className="field-hint" style={{ marginTop: 8 }}>
              Creates your member account so duplicate submissions cannot be
              made. Already have an account? <Link to="/login">Sign in</Link>.
            </p>
          </div>
        )}

        <hr className="form-divider" />

        {/* 2. Full Name, 3. Age, 4. Date of Birth */}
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
            placeholder="e.g., অনির্বাণ সেন / Anirban Sen"
            required
          />
          {fieldErrors.fullName && (
            <p className="field-error">{fieldErrors.fullName}</p>
          )}
        </div>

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
            <span className="field-label">Age</span>
            <div className="readonly-value-box" aria-live="polite">
              {computedAge !== null
                ? `${computedAge} ${computedAge === 1 ? 'year' : 'years'}`
                : 'Calculated automatically'}
            </div>
            <p className="field-hint">Derived automatically from date of birth.</p>
          </div>
        </div>

        <hr className="form-divider" />

        {/* 5. Contributions */}
        <DynamicInputList
          idPrefix="contrib"
          label="What would you like to contribute to Srijon Sondhani?"
          hint="Poetry, prose, recitation, editorial curation, illustration, event organization, etc."
          items={contributions}
          onChange={setContributions}
          placeholder="Describe how you wish to contribute..."
          addLabel="Add contribution"
          multiline
          error={fieldErrors.contributions}
        />

        {/* 6. Instagram Links */}
        <DynamicInputList
          idPrefix="instagram"
          label="Instagram Links"
          hint="Optional. Enter full profile URLs (e.g., https://instagram.com/username)."
          items={instagramLinks}
          onChange={setInstagramLinks}
          placeholder="https://instagram.com/yourhandle"
          addLabel="Add Instagram link"
          inputType="url"
          error={fieldErrors.instagramLinks}
        />

        {/* 7. Facebook Links */}
        <DynamicInputList
          idPrefix="facebook"
          label="Facebook Links"
          hint="Optional. Enter full profile URLs (e.g., https://facebook.com/username)."
          items={facebookLinks}
          onChange={setFacebookLinks}
          placeholder="https://facebook.com/yourprofile"
          addLabel="Add Facebook link"
          inputType="url"
          error={fieldErrors.facebookLinks}
        />

        {/* 8. Save Button */}
        <div className="form-submit-row">
          <button
            type="submit"
            className="btn btn-primary"
            disabled={submitting || compressingPhoto}
          >
            {submitting
              ? 'Saving registration…'
              : compressingPhoto
                ? 'Optimising photo…'
                : 'Save Registration'}
          </button>
        </div>
      </form>
    </div>
  );
}
