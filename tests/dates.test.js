import { describe, expect, it } from 'vitest';
import {
  calculateAge,
  formatDisplayDate,
  formatMonthDay,
  getBirthdayCountdown,
  partitionBirthdays,
} from '../shared/dates.js';

describe('Date & Birthday Calculations', () => {
  it('computes age accurately before, on, and after birthday', () => {
    const ref = new Date(2026, 4, 15); // 15 May 2026
    expect(calculateAge('2000-05-15', ref)).toBe(26);
    expect(calculateAge('2000-05-16', ref)).toBe(25);
    expect(calculateAge('2000-05-14', ref)).toBe(26);
  });

  it('handles Feb 29 leap-day births consistently in non-leap and leap years', () => {
    const nonLeapBefore = new Date(2025, 1, 27); // 27 Feb 2025
    const nonLeapDay = new Date(2025, 1, 28); // 28 Feb 2025
    expect(calculateAge('2000-02-29', nonLeapBefore)).toBe(24);
    expect(calculateAge('2000-02-29', nonLeapDay)).toBe(25);
    expect(getBirthdayCountdown('2000-02-29', nonLeapBefore)).toEqual({
      isToday: false,
      daysRemaining: 1,
      nextDateIso: '2025-02-28',
    });
    expect(getBirthdayCountdown('2000-02-29', nonLeapDay)).toEqual({
      isToday: true,
      daysRemaining: 0,
      nextDateIso: '2025-02-28',
    });

    const leapDay = new Date(2028, 1, 29); // 29 Feb 2028
    expect(getBirthdayCountdown('2000-02-29', leapDay)).toEqual({
      isToday: true,
      daysRemaining: 0,
      nextDateIso: '2028-02-29',
    });
  });

  it('rejects future or malformed dates', () => {
    const ref = new Date(2026, 11, 4);
    expect(calculateAge('2026-12-05', ref)).toBeNull();
    expect(calculateAge('2025-02-30', ref)).toBeNull();
    expect(calculateAge('not-a-date', ref)).toBeNull();
  });

  it('sorts upcoming birthdays chronologically across December to January rollover', () => {
    const ref = new Date(2026, 11, 28); // 28 Dec 2026

    const members = [
      {
        id: 'm1',
        fullName: 'Ananya',
        dateOfBirth: '1994-12-28',
        photoUrl: '/api/members/m1/photo',
        contributions: ['Secret note'],
        instagramLinks: ['https://instagram.com/ananya'],
      },
      {
        id: 'm2',
        fullName: 'Bibek',
        dateOfBirth: '1992-01-03',
        photoUrl: null,
      },
      {
        id: 'm3',
        fullName: 'Chayan',
        dateOfBirth: '1998-12-30',
        photoUrl: null,
      },
      {
        id: 'm4',
        fullName: 'Debolina',
        dateOfBirth: '1990-12-27',
        photoUrl: null,
      },
    ];

    const { todaysBirthdays, upcomingBirthdays } = partitionBirthdays(
      members,
      ref
    );

    expect(todaysBirthdays).toHaveLength(1);
    expect(todaysBirthdays[0]).toMatchObject({
      id: 'm1',
      fullName: 'Ananya',
      dateOfBirth: '1994-12-28',
    });
    // Ensure private profile details are never leaked into birthday entries
    expect(todaysBirthdays[0].contributions).toBeUndefined();
    expect(todaysBirthdays[0].instagramLinks).toBeUndefined();

    expect(upcomingBirthdays.map((b) => [b.fullName, b.daysRemaining])).toEqual([
      ['Chayan', 2],
      ['Bibek', 6],
      ['Debolina', 364],
    ]);
  });

  it('formats calendar dates without timezone drift', () => {
    expect(formatDisplayDate('1996-05-01')).toBe('1 May 1996');
    expect(formatMonthDay('2027-01-03')).toBe('3 January');
  });
});
