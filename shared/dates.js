/**
 * Pure calendar date utilities for age and birthday calculations.
 * Parses YYYY-MM-DD strings into integer calendar parts rather than relying on
 * UTC Date parsing, avoiding timezone and daylight-saving off-by-one shifts.
 */

const MS_PER_DAY = 86_400_000;

/**
 * @param {number} year
 * @returns {boolean}
 */
export function isLeapYear(year) {
  return (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
}

/**
 * Parse a strict YYYY-MM-DD date string into { year, month, day } or null.
 * @param {string} dateStr
 * @returns {{ year: number, month: number, day: number } | null}
 */
export function parseCalendarDate(dateStr) {
  if (typeof dateStr !== 'string') return null;
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(dateStr.trim());
  if (!match) return null;

  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);

  if (month < 1 || month > 12 || day < 1 || day > 31) return null;

  const probe = new Date(Date.UTC(year, month - 1, day));
  if (
    probe.getUTCFullYear() !== year ||
    probe.getUTCMonth() !== month - 1 ||
    probe.getUTCDate() !== day
  ) {
    return null;
  }

  return { year, month, day };
}

/**
 * Extract local calendar parts for a Date instance.
 * @param {Date} [referenceDate]
 * @returns {{ year: number, month: number, day: number }}
 */
export function getLocalToday(referenceDate = new Date()) {
  return {
    year: referenceDate.getFullYear(),
    month: referenceDate.getMonth() + 1,
    day: referenceDate.getDate(),
  };
}

/**
 * Format local calendar today as YYYY-MM-DD for HTML date input max bounds.
 * @param {Date} [referenceDate]
 * @returns {string}
 */
export function getLocalTodayIso(referenceDate = new Date()) {
  const { year, month, day } = getLocalToday(referenceDate);
  const pad = (n) => String(n).padStart(2, '0');
  return `${year}-${pad(month)}-${pad(day)}`;
}

/**
 * Resolve the celebrated birthday month/day in a given target year.
 * Leap-day births (Feb 29) are observed on Feb 28 in non-leap years consistently
 * across age, today's birthdays, and upcoming birthday distance calculations.
 *
 * @param {number} birthMonth
 * @param {number} birthDay
 * @param {number} targetYear
 * @returns {{ month: number, day: number }}
 */
export function getObservedBirthdayInYear(birthMonth, birthDay, targetYear) {
  if (birthMonth === 2 && birthDay === 29 && !isLeapYear(targetYear)) {
    return { month: 2, day: 28 };
  }
  return { month: birthMonth, day: birthDay };
}

/**
 * Calculate completed age in years from a YYYY-MM-DD date of birth.
 * Returns null if dateStr is invalid or in the future relative to referenceDate.
 *
 * @param {string} dateOfBirth
 * @param {Date} [referenceDate]
 * @returns {number | null}
 */
export function calculateAge(dateOfBirth, referenceDate = new Date()) {
  const dob = parseCalendarDate(dateOfBirth);
  if (!dob) return null;

  const today = getLocalToday(referenceDate);
  const dobUtc = Date.UTC(dob.year, dob.month - 1, dob.day);
  const todayUtc = Date.UTC(today.year, today.month - 1, today.day);
  if (dobUtc > todayUtc) return null;

  const observed = getObservedBirthdayInYear(dob.month, dob.day, today.year);
  let age = today.year - dob.year;
  if (
    today.month < observed.month ||
    (today.month === observed.month && today.day < observed.day)
  ) {
    age -= 1;
  }
  return age;
}

/**
 * Compute days remaining until the next birthday (0 means today is the birthday).
 * Handles month transitions, Dec->Jan year rollovers, and Feb 29 leap years.
 *
 * @param {string} dateOfBirth
 * @param {Date} [referenceDate]
 * @returns {{ isToday: boolean, daysRemaining: number, nextDateIso: string } | null}
 */
export function getBirthdayCountdown(dateOfBirth, referenceDate = new Date()) {
  const dob = parseCalendarDate(dateOfBirth);
  if (!dob) return null;

  const today = getLocalToday(referenceDate);
  const todayUtc = Date.UTC(today.year, today.month - 1, today.day);

  const thisYearObs = getObservedBirthdayInYear(dob.month, dob.day, today.year);
  let nextYear = today.year;
  let nextObs = thisYearObs;
  let nextUtc = Date.UTC(nextYear, nextObs.month - 1, nextObs.day);

  if (nextUtc < todayUtc) {
    nextYear = today.year + 1;
    nextObs = getObservedBirthdayInYear(dob.month, dob.day, nextYear);
    nextUtc = Date.UTC(nextYear, nextObs.month - 1, nextObs.day);
  }

  const daysRemaining = Math.round((nextUtc - todayUtc) / MS_PER_DAY);
  const pad = (n) => String(n).padStart(2, '0');
  const nextDateIso = `${nextYear}-${pad(nextObs.month)}-${pad(nextObs.day)}`;

  return {
    isToday: daysRemaining === 0,
    daysRemaining,
    nextDateIso,
  };
}

/**
 * Partition members into Today's Birthdays and Upcoming Birthdays sorted chronologically.
 * Strictly strips non-birthday details so the birthday view never exposes extra private data.
 *
 * @param {Array<{ id: string, fullName: string, dateOfBirth: string, photoUrl?: string | null }>} members
 * @param {Date} [referenceDate]
 */
export function partitionBirthdays(members, referenceDate = new Date()) {
  const todaysBirthdays = [];
  const upcomingBirthdays = [];

  for (const member of members) {
    const countdown = getBirthdayCountdown(member.dateOfBirth, referenceDate);
    if (!countdown) continue;

    const entry = {
      id: member.id,
      fullName: member.fullName,
      dateOfBirth: member.dateOfBirth,
      photoUrl: member.photoUrl ?? null,
      daysRemaining: countdown.daysRemaining,
      nextBirthdayDate: countdown.nextDateIso,
    };

    if (countdown.isToday) {
      todaysBirthdays.push(entry);
    } else {
      upcomingBirthdays.push(entry);
    }
  }

  todaysBirthdays.sort((a, b) => a.fullName.localeCompare(b.fullName));
  upcomingBirthdays.sort(
    (a, b) =>
      a.daysRemaining - b.daysRemaining || a.fullName.localeCompare(b.fullName)
  );

  return { todaysBirthdays, upcomingBirthdays };
}

const MONTH_NAMES = [
  'January',
  'February',
  'March',
  'April',
  'May',
  'June',
  'July',
  'August',
  'September',
  'October',
  'November',
  'December',
];

/**
 * Format YYYY-MM-DD as "14 May 1996" without timezone conversion.
 * @param {string} dateStr
 * @returns {string}
 */
export function formatDisplayDate(dateStr) {
  const parsed = parseCalendarDate(dateStr);
  if (!parsed) return dateStr || '';
  return `${parsed.day} ${MONTH_NAMES[parsed.month - 1]} ${parsed.year}`;
}

/**
 * Format YYYY-MM-DD as "14 May" without revealing birth year when desired.
 * @param {string} dateStr
 * @returns {string}
 */
export function formatMonthDay(dateStr) {
  const parsed = parseCalendarDate(dateStr);
  if (!parsed) return dateStr || '';
  return `${parsed.day} ${MONTH_NAMES[parsed.month - 1]}`;
}
