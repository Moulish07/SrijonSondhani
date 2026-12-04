import { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { AlertCircle } from 'lucide-react';
import { AdminLayout } from '../components/AdminLayout.jsx';
import { BirthdaySection } from '../components/BirthdaySection.jsx';
import { portalService } from '../services/portalService.js';

export function AdminBirthdaysPage() {
  const navigate = useNavigate();

  const [members, setMembers] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadBirthdays = useCallback(async () => {
    setError('');
    try {
      const data = await portalService.getAdminOverview();
      setMembers(data.members || []);
    } catch (err) {
      if (err.status === 403) {
        navigate('/unauthorized', { replace: true });
        return;
      }
      setError(err.message || 'Unable to load member birthdays.');
    } finally {
      setLoading(false);
    }
  }, [navigate]);

  useEffect(() => {
    loadBirthdays();
  }, [loadBirthdays]);

  return (
    <AdminLayout>
      <div className="page-intro">
        <span className="eyebrow">সৃজন সন্ধানী · Calendar</span>
        <h1 className="page-title">Birthday Management</h1>
        <p className="page-subtitle">
          Today&apos;s birthdays and chronological upcoming member birthdays.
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

      <BirthdaySection members={members} loading={loading} />
    </AdminLayout>
  );
}
