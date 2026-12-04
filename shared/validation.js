import { calculateAge, parseCalendarDate } from './dates.js';

export const ALLOWED_IMAGE_TYPES = ['image/jpeg', 'image/png', 'image/webp'];
export const MAX_IMAGE_BYTES = 5 * 1024 * 1024;
export const MAX_ORIGINAL_IMAGE_BYTES = 10 * 1024 * 1024;

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

const PLATFORM_HOSTS = {
  instagram: new Set(['instagram.com', 'www.instagram.com', 'instagr.am']),
  facebook: new Set([
    'facebook.com',
    'www.facebook.com',
    'm.facebook.com',
    'fb.com',
    'www.fb.com',
  ]),
};

/**
 * Validate and normalize an Instagram or Facebook profile URL.
 * Rejects dangerous protocols (javascript:, data:, file:) and unrelated hosts.
 *
 * @param {string} rawValue
 * @param {'instagram' | 'facebook'} platform
 * @returns {{ valid: boolean, normalized: string, error?: string }}
 */
export function validateSocialUrl(rawValue, platform) {
  const trimmed = String(rawValue ?? '').trim();
  if (!trimmed) {
    return { valid: true, normalized: '' };
  }

  // Reject explicit non-HTTP schemes immediately before attempting normalization
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed) && !/^https?:\/\//i.test(trimmed)) {
    return {
      valid: false,
      normalized: trimmed,
      error: 'URL must start with https:// or http://.',
    };
  }

  const candidate = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;

  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    return {
      valid: false,
      normalized: trimmed,
      error: `Enter a valid ${platform === 'instagram' ? 'Instagram' : 'Facebook'} profile URL.`,
    };
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return {
      valid: false,
      normalized: trimmed,
      error: 'Only http:// and https:// URLs are allowed.',
    };
  }

  const host = parsed.hostname.toLowerCase();
  const allowedHosts = PLATFORM_HOSTS[platform];
  if (!allowedHosts || !allowedHosts.has(host)) {
    return {
      valid: false,
      normalized: trimmed,
      error:
        platform === 'instagram'
          ? 'Please enter an instagram.com profile URL.'
          : 'Please enter a facebook.com or fb.com profile URL.',
    };
  }

  if (parsed.pathname === '/' && !parsed.search) {
    return {
      valid: false,
      normalized: trimmed,
      error: 'Include the profile path after the domain name.',
    };
  }

  return { valid: true, normalized: parsed.toString() };
}

/**
 * Clean and validate an array of social links for a platform.
 * @param {string[]} items
 * @param {'instagram' | 'facebook'} platform
 * @returns {{ values: string[], errors: string[] }}
 */
export function validateSocialList(items, platform) {
  const list = Array.isArray(items) ? items : [];
  const values = [];
  const errors = [];

  list.forEach((raw, idx) => {
    const res = validateSocialUrl(raw, platform);
    if (!res.valid) {
      errors.push(`Entry ${idx + 1}: ${res.error}`);
    } else if (res.normalized) {
      values.push(res.normalized);
    }
  });

  return { values, errors };
}

/**
 * Clean and validate contribution entries.
 * @param {string[]} items
 * @returns {{ values: string[], error: string | null }}
 */
export function validateContributions(items) {
  const list = Array.isArray(items) ? items : [];
  const cleaned = list.map((item) => String(item ?? '').trim()).filter(Boolean);

  for (const entry of cleaned) {
    if (entry.length > 1000) {
      return {
        values: cleaned,
        error: 'Each contribution entry must be 1000 characters or fewer.',
      };
    }
  }

  return { values: cleaned, error: null };
}

/**
 * Validate complete registration payload consistently on client and server.
 *
 * @param {object} input
 * @param {boolean} [options.requireCredentials]
 * @param {Date} [options.referenceDate]
 */
export function validateRegistrationPayload(
  input,
  { requireCredentials = false, referenceDate = new Date() } = {}
) {
  const errors = {};

  const email = String(input.email ?? '').trim().toLowerCase();
  const password = String(input.password ?? '');
  if (requireCredentials) {
    if (!EMAIL_RE.test(email)) {
      errors.email = 'Please enter a valid email address.';
    }
    if (password.length < 8) {
      errors.password = 'Password must be at least 8 characters long.';
    }
  }

  const fullName = String(input.fullName ?? '').trim();
  if (fullName.length < 2 || fullName.length > 120) {
    errors.fullName = 'Full name must be between 2 and 120 characters.';
  }

  const dobStr = String(input.dateOfBirth ?? '').trim();
  const parsedDob = parseCalendarDate(dobStr);
  const age = parsedDob ? calculateAge(dobStr, referenceDate) : null;
  if (!parsedDob || parsedDob.year < 1900 || age === null || age < 0 || age > 125) {
    errors.dateOfBirth = 'Please select a valid date of birth in the past.';
  }

  const contribResult = validateContributions(input.contributions);
  if (contribResult.error) {
    errors.contributions = contribResult.error;
  }

  const igResult = validateSocialList(input.instagramLinks, 'instagram');
  if (igResult.errors.length > 0) {
    errors.instagramLinks = igResult.errors[0];
  }

  const fbResult = validateSocialList(input.facebookLinks, 'facebook');
  if (fbResult.errors.length > 0) {
    errors.facebookLinks = fbResult.errors[0];
  }

  return {
    valid: Object.keys(errors).length === 0,
    errors,
    sanitized: {
      email,
      password,
      fullName,
      dateOfBirth: dobStr,
      contributions: contribResult.values,
      instagramLinks: igResult.values,
      facebookLinks: fbResult.values,
    },
  };
}
