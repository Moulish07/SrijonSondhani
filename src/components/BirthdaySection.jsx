import { Cake } from 'lucide-react';
import {
  formatDisplayDate,
  formatMonthDay,
  partitionBirthdays,
} from '../../shared/dates.js';
import { Avatar } from './Avatar.jsx';

/**
 * Displays Today's Birthdays and Upcoming Birthdays strictly without
 * exposing unnecessary personal information (no contributions, social links, or emails).
 */
export function BirthdaySection({ members, loading = false }) {
  const { todaysBirthdays, upcomingBirthdays } = partitionBirthdays(members);

  return (
    <section className="section-card" aria-labelledby="birthdays-heading">
      <div className="section-header">
        <h2 id="birthdays-heading" className="section-title">
          Birthdays
        </h2>
      </div>

      {loading ? (
        <p className="empty-state">Loading birthdays…</p>
      ) : (
        <>
          <div className="birthday-group">
            <h3 className="birthday-group-title">Today&apos;s Birthdays</h3>
            {todaysBirthdays.length === 0 ? (
              <p className="field-hint">No member birthdays today.</p>
            ) : (
              <ul className="birthday-list">
                {todaysBirthdays.map((entry) => (
                  <li key={entry.id} className="birthday-item">
                    <div className="birthday-person">
                      <Avatar
                        src={entry.photoUrl}
                        name={entry.fullName}
                        size={40}
                      />
                      <div style={{ minWidth: 0 }}>
                        <div className="birthday-name">{entry.fullName}</div>
                        <div className="birthday-date">
                          {formatDisplayDate(entry.dateOfBirth)}
                        </div>
                      </div>
                    </div>
                    <span
                      className="countdown-pill countdown-pill-today"
                      aria-label="Birthday today"
                    >
                      <Cake size={13} aria-hidden="true" />
                      <span>Today</span>
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div className="birthday-group">
            <h3 className="birthday-group-title">Upcoming Birthdays</h3>
            {upcomingBirthdays.length === 0 ? (
              <p className="field-hint">No upcoming birthdays on record.</p>
            ) : (
              <ul className="birthday-list">
                {upcomingBirthdays.map((entry) => (
                  <li key={entry.id} className="birthday-item">
                    <div className="birthday-person">
                      <Avatar
                        src={entry.photoUrl}
                        name={entry.fullName}
                        size={38}
                      />
                      <div style={{ minWidth: 0 }}>
                        <div className="birthday-name">{entry.fullName}</div>
                        <div className="birthday-date">
                          {formatMonthDay(entry.nextBirthdayDate)}
                        </div>
                      </div>
                    </div>
                    <span className="countdown-pill">
                      {entry.daysRemaining === 1
                        ? 'In 1 day'
                        : `In ${entry.daysRemaining} days`}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </>
      )}
    </section>
  );
}
