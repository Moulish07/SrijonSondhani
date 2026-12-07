import { calculateAge, parseCalendarDate } from './dates.js';

export const ALLOWED_IMAGE_TYPES = ['image/jpeg', 'image/png', 'image/webp'];
export const MAX_IMAGE_BYTES = 5 * 1024 * 1024;
export const MAX_ORIGINAL_IMAGE_BYTES = 10 * 1024 * 1024;
export const MAX_CONTRIBUTIONS = 20;
export const MAX_CATEGORIES = 50;
export const MIN_CATEGORY_NAME_LENGTH = 2;
export const MAX_CATEGORY_NAME_LENGTH = 80;
export const MAX_SOCIAL_LINKS_PER_PLATFORM = 10;
export const MIN_PASSWORD_LENGTH = 10;
export const MAX_PASSWORD_LENGTH = 128;

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
// Reject C0 control characters (allowing newline/tab in multiline contributions only)
const SINGLE_LINE_CONTROL_RE = /[\u0000-\u001f\u007f]/;
const MULTILINE_CONTROL_RE = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/;

const WEAK_PASSWORD_PATTERN =
  /^(password|admin|qwerty|letmein|welcome|srijonsondhani)\d*$/i;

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
 * Validate standard UUID format to reject malformed route or query parameters early.
 * @param {string} value
 * @returns {boolean}
 */
export function isValidUuid(value) {
  return typeof value === 'string' && UUID_RE.test(value.trim());
}

/**
 * Collapse repeated whitespace and trim category names consistently.
 * @param {string} rawName
 * @returns {string}
 */
export function normalizeCategoryName(rawName) {
  return String(rawName ?? '')
    .trim()
    .replace(/\s+/g, ' ');
}

/**
 * Validate a participation category name.
 * @param {string} rawName
 * @returns {{ valid: boolean, normalized: string, error?: string }}
 */
export function validateCategoryName(rawName) {
  const normalized = normalizeCategoryName(rawName);
  if (
    normalized.length < MIN_CATEGORY_NAME_LENGTH ||
    normalized.length > MAX_CATEGORY_NAME_LENGTH ||
    SINGLE_LINE_CONTROL_RE.test(normalized)
  ) {
    return {
      valid: false,
      normalized,
      error: `Category name must be between ${MIN_CATEGORY_NAME_LENGTH} and ${MAX_CATEGORY_NAME_LENGTH} valid characters.`,
    };
  }
  return { valid: true, normalized };
}

/**
 * Deduplicate and validate an array of category UUIDs.
 * @param {string[]} rawIds
 * @param {object} [options]
 * @param {boolean} [options.required]
 * @returns {{ values: string[], error: string | null }}
 */
export function validateCategoryIds(rawIds, { required = false } = {}) {
  const list = Array.isArray(rawIds) ? rawIds : [];
  const unique = [];
  const seen = new Set();

  for (const raw of list) {
    const id = String(raw ?? '').trim();
    if (!id) continue;
    if (!isValidUuid(id)) {
      return { values: unique, error: 'Invalid category selection.' };
    }
    const lower = id.toLowerCase();
    if (!seen.has(lower)) {
      seen.add(lower);
      unique.push(id);
    }
  }

  if (required && unique.length === 0) {
    return {
      values: unique,
      error: 'Please select at least one category.',
    };
  }

  if (unique.length > MAX_CATEGORIES) {
    return {
      values: unique,
      error: `You may select at most ${MAX_CATEGORIES} categories.`,
    };
  }

  return { values: unique, error: null };
}

/**
 * Enforce strong password complexity without paid external services.
 * @param {string} password
 * @param {string} [email]
 * @returns {{ valid: boolean, error?: string }}
 */
export function validatePasswordStrength(password, email = '') {
  const pwd = String(password ?? '');

  if (pwd.length < MIN_PASSWORD_LENGTH) {
    return {
      valid: false,
      error: `Password must be at least ${MIN_PASSWORD_LENGTH} characters long.`,
    };
  }
  if (pwd.length > MAX_PASSWORD_LENGTH) {
    return {
      valid: false,
      error: `Password must be ${MAX_PASSWORD_LENGTH} characters or fewer.`,
    };
  }
  if (!/[a-z]/.test(pwd) || !/[A-Z]/.test(pwd) || !/[0-9]/.test(pwd)) {
    return {
      valid: false,
      error:
        'Password must include uppercase letters, lowercase letters, and a number.',
    };
  }

  const normalizedPwd = pwd.toLowerCase();
  if (WEAK_PASSWORD_PATTERN.test(normalizedPwd)) {
    return {
      valid: false,
      error: 'Please choose a less common password.',
    };
  }

  const localPart = String(email ?? '')
    .trim()
    .toLowerCase()
    .split('@')[0];
  if (localPart && localPart.length >= 4 && normalizedPwd.includes(localPart)) {
    return {
      valid: false,
      error: 'Password must not contain your email name.',
    };
  }

  return { valid: true };
}

/**
 * Validate and normalize an Instagram or Facebook profile URL.
 * Requires strict HTTPS destinations and rejects embedded credentials,
 * non-standard ports, dangerous protocols, and unrelated hosts.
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

  if (SINGLE_LINE_CONTROL_RE.test(trimmed) || /\s/.test(trimmed)) {
    return {
      valid: false,
      normalized: trimmed,
      error: 'URL cannot contain spaces or control characters.',
    };
  }

  // Reject explicit non-HTTPS schemes immediately (including insecure http://)
  if (
    /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed) &&
    !/^https:\/\//i.test(trimmed)
  ) {
    return {
      valid: false,
      normalized: trimmed,
      error: 'URL must use https://.',
    };
  }

  const candidate = /^https:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;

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

  if (parsed.protocol !== 'https:') {
    return {
      valid: false,
      normalized: trimmed,
      error: 'Only https:// URLs are allowed.',
    };
  }

  if (parsed.username || parsed.password || parsed.port) {
    return {
      valid: false,
      normalized: trimmed,
      error: 'URL must not include credentials or custom ports.',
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

  if (
    (parsed.pathname === '/' && !parsed.search) ||
    parsed.pathname.startsWith('//')
  ) {
    return {
      valid: false,
      normalized: trimmed,
      error: 'Include the profile path after the domain name.',
    };
  }

  const normalized = parsed.toString();
  if (normalized.length > 500) {
    return {
      valid: false,
      normalized: trimmed,
      error: 'URL must be 500 characters or fewer.',
    };
  }

  return { valid: true, normalized };
}

/**
 * Defense-in-depth UI helper before rendering any external <a href> link.
 * @param {string} rawUrl
 * @param {'instagram' | 'facebook'} [platform]
 * @returns {string | null}
 */
export function getSafeSocialHref(rawUrl, platform) {
  if (platform) {
    const res = validateSocialUrl(rawUrl, platform);
    return res.valid && res.normalized ? res.normalized : null;
  }
  const ig = validateSocialUrl(rawUrl, 'instagram');
  if (ig.valid && ig.normalized) return ig.normalized;
  const fb = validateSocialUrl(rawUrl, 'facebook');
  if (fb.valid && fb.normalized) return fb.normalized;
  return null;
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

  if (values.length > MAX_SOCIAL_LINKS_PER_PLATFORM) {
    errors.push(
      `You may enter at most ${MAX_SOCIAL_LINKS_PER_PLATFORM} links per platform.`
    );
  }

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

  if (cleaned.length > MAX_CONTRIBUTIONS) {
    return {
      values: cleaned,
      error: `You may add up to ${MAX_CONTRIBUTIONS} contribution entries.`,
    };
  }

  for (const entry of cleaned) {
    if (MULTILINE_CONTROL_RE.test(entry)) {
      return {
        values: cleaned,
        error: 'Contributions contain unsupported control characters.',
      };
    }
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
 * @param {object} [options]
 * @param {boolean} [options.requireCredentials]
 * @param {boolean} [options.requireCategory]
 * @param {Date} [options.referenceDate]
 */
export function validateRegistrationPayload(
  input,
  {
    requireCredentials = false,
    requireCategory = false,
    referenceDate = new Date(),
  } = {}
) {
  const errors = {};

  if (typeof input?.website === 'string' && input.website.trim().length > 0) {
    errors._bot = 'Invalid registration submission.';
  }

  const email = String(input?.email ?? '').trim().toLowerCase();
  const password = String(input?.password ?? '');
  if (requireCredentials) {
    if (!EMAIL_RE.test(email) || email.length > 254) {
      errors.email = 'Please enter a valid email address.';
    }
    const pwdCheck = validatePasswordStrength(password, email);
    if (!pwdCheck.valid) {
      errors.password = pwdCheck.error;
    }
  }

  const fullName = String(input?.fullName ?? '').trim();
  if (
    fullName.length < 2 ||
    fullName.length > 120 ||
    SINGLE_LINE_CONTROL_RE.test(fullName)
  ) {
    errors.fullName = 'Full name must be between 2 and 120 valid characters.';
  }

  const dobStr = String(input?.dateOfBirth ?? '').trim();
  const parsedDob = parseCalendarDate(dobStr);
  const age = parsedDob ? calculateAge(dobStr, referenceDate) : null;
  if (!parsedDob || parsedDob.year < 1900 || age === null || age < 0 || age > 125) {
    errors.dateOfBirth = 'Please select a valid date of birth in the past.';
  }

  const catResult = validateCategoryIds(input?.categoryIds, {
    required: requireCategory,
  });
  if (catResult.error) {
    errors.categoryIds = catResult.error;
  }

  const contribResult = validateContributions(input?.contributions);
  if (contribResult.error) {
    errors.contributions = contribResult.error;
  }

  const igResult = validateSocialList(input?.instagramLinks, 'instagram');
  if (igResult.errors.length > 0) {
    errors.instagramLinks = igResult.errors[0];
  }

  const fbResult = validateSocialList(input?.facebookLinks, 'facebook');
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
      categoryIds: catResult.values,
      contributions: contribResult.values,
      instagramLinks: igResult.values,
      facebookLinks: fbResult.values,
    },
  };
}

/**
 * Validate administrator edits to an existing member profile.
 * @param {object} input
 * @param {object} [options]
 * @param {Date} [options.referenceDate]
 */
export function validateMemberEditPayload(
  input,
  { referenceDate = new Date() } = {}
) {
  const errors = {};

  const fullName = String(input?.fullName ?? '').trim();
  if (
    fullName.length < 2 ||
    fullName.length > 120 ||
    SINGLE_LINE_CONTROL_RE.test(fullName)
  ) {
    errors.fullName = 'Full name must be between 2 and 120 valid characters.';
  }

  const dobStr = String(input?.dateOfBirth ?? '').trim();
  const parsedDob = parseCalendarDate(dobStr);
  const age = parsedDob ? calculateAge(dobStr, referenceDate) : null;
  if (!parsedDob || parsedDob.year < 1900 || age === null || age < 0 || age > 125) {
    errors.dateOfBirth = 'Please select a valid date of birth in the past.';
  }

  const catResult = validateCategoryIds(input?.categoryIds, {
    required: false,
  });
  if (catResult.error) {
    errors.categoryIds = catResult.error;
  }

  const igResult = validateSocialList(input?.instagramLinks, 'instagram');
  if (igResult.errors.length > 0) {
    errors.instagramLinks = igResult.errors[0];
  }

  const fbResult = validateSocialList(input?.facebookLinks, 'facebook');
  if (fbResult.errors.length > 0) {
    errors.facebookLinks = fbResult.errors[0];
  }

  let contributions = null;
  if (Array.isArray(input?.contributions)) {
    const contribResult = validateContributions(input.contributions);
    if (contribResult.error) {
      errors.contributions = contribResult.error;
    } else {
      contributions = contribResult.values;
    }
  }

  return {
    valid: Object.keys(errors).length === 0,
    errors,
    sanitized: {
      fullName,
      dateOfBirth: dobStr,
      categoryIds: catResult.values,
      instagramLinks: igResult.values,
      facebookLinks: fbResult.values,
      contributions,
    },
  };
}
