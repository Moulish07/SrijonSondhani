import { useEffect, useState } from 'react';
import { AlertTriangle } from 'lucide-react';
import { portalService } from '../services/portalService.js';

/**
 * Two-step explicit confirmation dialog for permanently removing a member,
 * their profile records, categories, social links, stored photo, and Auth user.
 */
export function RemoveMemberDialog({ member, open, onCancel, onRemoved }) {
  const [step, setStep] = useState(1);
  const [acknowledged, setAcknowledged] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    if (open) {
      setStep(1);
      setAcknowledged(false);
      setError('');
      setBusy(false);
    }
  }, [open, member?.id]);

  useEffect(() => {
    if (!open) return undefined;
    function onKeyDown(e) {
      if (e.key === 'Escape' && !busy) {
        onCancel();
      }
    }
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, busy, onCancel]);

  if (!open || !member) return null;

  async function handlePermanentDelete() {
    setBusy(true);
    setError('');
    try {
      const result = await portalService.deleteMember(member.id);
      onRemoved(member, result);
    } catch (err) {
      setError(err.message || 'Unable to remove member.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="remove-member-title"
    >
      <div className="modal-panel">
        <div className="modal-danger-header">
          <span className="modal-danger-icon" aria-hidden="true">
            <AlertTriangle size={20} />
          </span>
          <h2 id="remove-member-title" className="modal-title" style={{ margin: 0 }}>
            {step === 1
              ? `Remove ${member.fullName}?`
              : `Confirm Permanent Deletion`}
          </h2>
        </div>

        {error && (
          <div
            className="alert alert-error"
            role="alert"
            style={{ marginBottom: 14 }}
          >
            <span>{error}</span>
          </div>
        )}

        {step === 1 ? (
          <>
            <p className="modal-body" style={{ marginBottom: 14 }}>
              This will permanently delete <strong>{member.fullName}</strong>{' '}
              and remove all associated data:
            </p>
            <ul className="modal-consequence-list">
              <li>Member profile record &amp; personal details</li>
              <li>All category assignments &amp; legacy contributions</li>
              <li>All submitted Instagram and Facebook links</li>
              <li>Stored profile photograph from private storage</li>
              <li>Authentication login account</li>
            </ul>
            <div className="modal-actions">
              <button
                type="button"
                className="btn btn-secondary"
                onClick={onCancel}
                disabled={busy}
              >
                Cancel
              </button>
              <button
                type="button"
                className="btn btn-danger-solid"
                onClick={() => setStep(2)}
              >
                Continue
              </button>
            </div>
          </>
        ) : (
          <>
            <p className="modal-body" style={{ marginBottom: 14 }}>
              This action <strong>cannot be undone</strong>. Please confirm you
              want to permanently delete <strong>{member.fullName}</strong>.
            </p>

            <label className="modal-confirm-check">
              <input
                type="checkbox"
                checked={acknowledged}
                disabled={busy}
                onChange={(e) => setAcknowledged(e.target.checked)}
              />
              <span>
                I understand this permanently deletes{' '}
                <strong>{member.fullName}</strong>&apos;s account and all
                associated records.
              </span>
            </label>

            <div className="modal-actions">
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => setStep(1)}
                disabled={busy}
              >
                Back
              </button>
              <button
                type="button"
                className="btn btn-danger-solid"
                disabled={!acknowledged || busy}
                onClick={handlePermanentDelete}
              >
                {busy ? 'Removing…' : 'Permanently Remove'}
              </button>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
