// Supabase Edge Function: register-member
// Handles authenticated-once or verified-signup registration server-side.
// Uses SUPABASE_SERVICE_ROLE_KEY strictly inside Edge runtime (never exposed to browser).

import { createClient } from 'https://esm.sh/@supabase/supabase-js@2.49.1';

const MAX_IMAGE_BYTES = 5 * 1024 * 1024;
const MAX_CONTRIBUTIONS = 20;
const MAX_CATEGORIES = 50;
const MAX_SOCIAL_LINKS = 10;
const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const MIN_PASSWORD_LENGTH = 10;
const BUCKET = 'member-photos';
const RATE_WINDOW_MS = 15 * 60 * 1000;
const RATE_MAX_ATTEMPTS = 10;

const WEAK_PASSWORD_PATTERN =
  /^(password|admin|qwerty|letmein|welcome|srijonsondhani)\d*$/i;

// Best-effort in-isolate sliding-window rate limiter (supplemented by Supabase Auth rate limits)
const ipAttempts = new Map<string, number[]>();

function isRateLimited(ip: string): boolean {
  const now = Date.now();
  const recent = (ipAttempts.get(ip) ?? []).filter(
    (ts) => now - ts < RATE_WINDOW_MS
  );
  if (recent.length >= RATE_MAX_ATTEMPTS) {
    ipAttempts.set(ip, recent);
    return true;
  }
  recent.push(now);
  ipAttempts.set(ip, recent);
  return false;
}

function buildCorsHeaders(req: Request): Record<string, string> {
  const configured = (Deno.env.get('ALLOWED_ORIGINS') ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const requestOrigin = req.headers.get('Origin') ?? '';

  let allowOrigin = '';
  if (configured.length > 0) {
    allowOrigin = configured.includes(requestOrigin) ? requestOrigin : configured[0];
  } else if (requestOrigin) {
    allowOrigin = requestOrigin;
  }

  const headers: Record<string, string> = {
    'Access-Control-Allow-Headers':
      'authorization, x-client-info, apikey, content-type',
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    Vary: 'Origin',
  };
  if (allowOrigin) {
    headers['Access-Control-Allow-Origin'] = allowOrigin;
  }
  return headers;
}

function jsonResponse(
  req: Request,
  body: Record<string, unknown>,
  status = 200
) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      ...buildCorsHeaders(req),
      'Content-Type': 'application/json',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
    },
  });
}

function detectSafeImage(
  bytes: Uint8Array
): { mime: string; ext: string } | null {
  if (bytes.length === 0 || bytes.length > MAX_IMAGE_BYTES) return null;
  if (
    bytes.length >= 3 &&
    bytes[0] === 0xff &&
    bytes[1] === 0xd8 &&
    bytes[2] === 0xff
  ) {
    return { mime: 'image/jpeg', ext: 'jpg' };
  }
  if (
    bytes.length >= 8 &&
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47 &&
    bytes[4] === 0x0d &&
    bytes[5] === 0x0a &&
    bytes[6] === 0x1a &&
    bytes[7] === 0x0a
  ) {
    return { mime: 'image/png', ext: 'png' };
  }
  if (
    bytes.length >= 12 &&
    new TextDecoder().decode(bytes.slice(0, 4)) === 'RIFF' &&
    new TextDecoder().decode(bytes.slice(8, 12)) === 'WEBP'
  ) {
    return { mime: 'image/webp', ext: 'webp' };
  }
  return null;
}

function parseArrayField(raw: FormDataEntryValue | null): string[] {
  if (typeof raw !== 'string') return [];
  const trimmed = raw.trim();
  if (!trimmed) return [];
  if (trimmed.startsWith('[')) {
    try {
      const parsed = JSON.parse(trimmed);
      return Array.isArray(parsed)
        ? parsed.map((v) => String(v ?? '').trim()).filter(Boolean)
        : [];
    } catch {
      return [];
    }
  }
  return [trimmed];
}

function isAllowedSocialUrl(
  rawUrl: string,
  platform: 'Instagram' | 'Facebook'
): string | null {
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;
  if (/[\u0000-\u001f\u007f]|\s/.test(trimmed)) {
    throw new Error(`Invalid ${platform} URL.`);
  }
  if (
    /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed) &&
    !/^https:\/\//i.test(trimmed)
  ) {
    throw new Error(`${platform} URL must use https://.`);
  }
  const normalized = /^https:\/\//i.test(trimmed)
    ? trimmed
    : `https://${trimmed}`;
  const url = new URL(normalized);
  if (url.protocol !== 'https:' || url.username || url.password || url.port) {
    throw new Error(`Invalid ${platform} profile URL.`);
  }

  const host = url.hostname.toLowerCase();
  const validHosts =
    platform === 'Instagram'
      ? ['instagram.com', 'www.instagram.com', 'instagr.am']
      : ['facebook.com', 'www.facebook.com', 'm.facebook.com', 'fb.com', 'www.fb.com'];

  if (
    !validHosts.includes(host) ||
    (url.pathname === '/' && !url.search) ||
    url.pathname.startsWith('//') ||
    url.toString().length > 500
  ) {
    throw new Error(`Invalid ${platform} profile URL.`);
  }
  return url.toString();
}

function validatePassword(password: string, email: string): string | null {
  if (password.length < MIN_PASSWORD_LENGTH || password.length > 128) {
    return `Password must be between ${MIN_PASSWORD_LENGTH} and 128 characters.`;
  }
  if (!/[a-z]/.test(password) || !/[A-Z]/.test(password) || !/[0-9]/.test(password)) {
    return 'Password must include uppercase letters, lowercase letters, and a number.';
  }
  const lower = password.toLowerCase();
  if (WEAK_PASSWORD_PATTERN.test(lower)) {
    return 'Please choose a stronger password.';
  }
  const local = email.split('@')[0];
  if (local && local.length >= 4 && lower.includes(local)) {
    return 'Password must not contain your email name.';
  }
  return null;
}

async function verifyTurnstileIfConfigured(
  token: string,
  remoteIp: string
): Promise<boolean> {
  const secret = Deno.env.get('TURNSTILE_SECRET_KEY') ?? '';
  if (!secret) return true;
  if (!token) return false;

  const form = new URLSearchParams({
    secret,
    response: token,
    remoteip: remoteIp,
  });
  const res = await fetch(
    'https://challenges.cloudflare.com/turnstile/v0/siteverify',
    { method: 'POST', body: form }
  );
  const data = await res.json().catch(() => ({ success: false }));
  return Boolean(data?.success);
}

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') {
    return new Response('ok', { headers: buildCorsHeaders(req) });
  }
  if (req.method !== 'POST') {
    return jsonResponse(req, { error: 'Method not allowed' }, 405);
  }

  const clientIp =
    req.headers.get('x-forwarded-for')?.split(',')[0]?.trim() || 'unknown';
  if (isRateLimited(clientIp)) {
    return jsonResponse(
      req,
      { error: 'Too many registration attempts. Please try again later.' },
      429
    );
  }

  const supabaseUrl = Deno.env.get('SUPABASE_URL') ?? '';
  const serviceRoleKey = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') ?? '';
  const anonKey = Deno.env.get('SUPABASE_ANON_KEY') ?? '';
  if (!supabaseUrl || !serviceRoleKey) {
    return jsonResponse(req, { error: 'Registration service unavailable.' }, 500);
  }

  const adminClient = createClient(supabaseUrl, serviceRoleKey, {
    auth: { autoRefreshToken: false, persistSession: false },
  });

  try {
    const formData = await req.formData();

    const honeypot = String(formData.get('website') ?? '').trim();
    if (honeypot) {
      return jsonResponse(req, { error: 'Invalid registration request.' }, 400);
    }

    const captchaToken = String(formData.get('captchaToken') ?? '').trim();
    if (!(await verifyTurnstileIfConfigured(captchaToken, clientIp))) {
      return jsonResponse(
        req,
        { error: 'Verification challenge failed. Please try again.' },
        400
      );
    }

    let authUserId: string | null = null;
    let createdNewAuthUser = false;
    const authHeader = req.headers.get('Authorization') ?? '';
    const bearerToken = authHeader.startsWith('Bearer ')
      ? authHeader.slice(7).trim()
      : '';

    if (bearerToken && bearerToken !== anonKey) {
      const { data: userData } = await adminClient.auth.getUser(bearerToken);
      if (userData?.user) {
        authUserId = userData.user.id;
      }
    }

    const email = String(formData.get('email') ?? '').trim().toLowerCase();
    const password = String(formData.get('password') ?? '');
    const fullName = String(formData.get('fullName') ?? '').trim();
    const dateOfBirth = String(formData.get('dateOfBirth') ?? '').trim();
    const categoryIds = Array.from(
      new Set(
        parseArrayField(formData.get('categoryIds')).filter((id) =>
          UUID_RE.test(id)
        )
      )
    );
    const contributions = parseArrayField(formData.get('contributions'));
    const rawInstagram = parseArrayField(formData.get('instagramLinks'));
    const rawFacebook = parseArrayField(formData.get('facebookLinks'));
    const photoEntry = formData.get('photo');

    if (
      fullName.length < 2 ||
      fullName.length > 120 ||
      /[\u0000-\u001f\u007f]/.test(fullName)
    ) {
      return jsonResponse(
        req,
        { error: 'Full name must be between 2 and 120 valid characters.' },
        400
      );
    }
    if (!/^\d{4}-\d{2}-\d{2}$/.test(dateOfBirth)) {
      return jsonResponse(
        req,
        { error: 'Valid YYYY-MM-DD date of birth is required.' },
        400
      );
    }

    const todayIso = new Date().toISOString().slice(0, 10);
    if (dateOfBirth > todayIso || dateOfBirth < '1900-01-01') {
      return jsonResponse(
        req,
        { error: 'Date of birth must be in the past.' },
        400
      );
    }

    if (categoryIds.length > MAX_CATEGORIES) {
      return jsonResponse(
        req,
        { error: `Maximum of ${MAX_CATEGORIES} categories allowed.` },
        400
      );
    }

    if (categoryIds.length > 0) {
      const { data: activeCats, error: catErr } = await adminClient
        .from('categories')
        .select('id')
        .in('id', categoryIds)
        .eq('is_active', true);

      if (catErr || (activeCats?.length ?? 0) !== categoryIds.length) {
        return jsonResponse(
          req,
          { error: 'One or more selected categories are invalid or inactive.' },
          400
        );
      }
    }

    if (contributions.length > MAX_CONTRIBUTIONS) {
      return jsonResponse(
        req,
        { error: `Maximum of ${MAX_CONTRIBUTIONS} contribution entries allowed.` },
        400
      );
    }
    for (const c of contributions) {
      if (c.length > 1000 || /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(c)) {
        return jsonResponse(req, { error: 'Invalid contribution entry.' }, 400);
      }
    }

    const instagramLinks: string[] = [];
    for (const item of rawInstagram) {
      const normalized = isAllowedSocialUrl(item, 'Instagram');
      if (normalized) instagramLinks.push(normalized);
    }
    const facebookLinks: string[] = [];
    for (const item of rawFacebook) {
      const normalized = isAllowedSocialUrl(item, 'Facebook');
      if (normalized) facebookLinks.push(normalized);
    }
    if (
      instagramLinks.length > MAX_SOCIAL_LINKS ||
      facebookLinks.length > MAX_SOCIAL_LINKS
    ) {
      return jsonResponse(
        req,
        { error: `Maximum of ${MAX_SOCIAL_LINKS} links per platform allowed.` },
        400
      );
    }

    let photoBytes: Uint8Array | null = null;
    let photoMeta: { mime: string; ext: string } | null = null;
    if (photoEntry instanceof File && photoEntry.size > 0) {
      photoBytes = new Uint8Array(await photoEntry.arrayBuffer());
      photoMeta = detectSafeImage(photoBytes);
      if (!photoMeta) {
        return jsonResponse(
          req,
          {
            error:
              'Profile photo must be a valid JPEG, PNG, or WebP image (max 5 MB).',
          },
          400
        );
      }
    }

    let requiresEmailConfirmation = false;

    if (!authUserId) {
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email) || email.length > 254) {
        return jsonResponse(
          req,
          { error: 'Valid email address is required.' },
          400
        );
      }
      const pwdErr = validatePassword(password, email);
      if (pwdErr) {
        return jsonResponse(req, { error: pwdErr }, 400);
      }

      if (anonKey) {
        // Use standard signUp so Supabase sends confirmation email when Confirm Email is ON
        const anonClient = createClient(supabaseUrl, anonKey, {
          auth: { autoRefreshToken: false, persistSession: false },
        });
        const { data: signUpData, error: signUpErr } =
          await anonClient.auth.signUp({ email, password });

        if (signUpErr || !signUpData.user) {
          const status = /already|exists|registered/i.test(
            signUpErr?.message ?? ''
          )
            ? 409
            : 400;
          return jsonResponse(
            req,
            {
              error:
                status === 409
                  ? 'An account with this email already exists.'
                  : 'Unable to create member account.',
            },
            status
          );
        }
        authUserId = signUpData.user.id;
        createdNewAuthUser = true;
        requiresEmailConfirmation = !signUpData.session;
      } else {
        const { data: createdUser, error: createUserErr } =
          await adminClient.auth.admin.createUser({
            email,
            password,
            email_confirm: false,
          });
        if (createUserErr || !createdUser.user) {
          const status = /already|exists|registered/i.test(
            createUserErr?.message ?? ''
          )
            ? 409
            : 400;
          return jsonResponse(
            req,
            {
              error:
                status === 409
                  ? 'An account with this email already exists.'
                  : 'Unable to create member account.',
            },
            status
          );
        }
        authUserId = createdUser.user.id;
        createdNewAuthUser = true;
        requiresEmailConfirmation = true;
      }

      // Always force MEMBER role server-side regardless of client payload
      await adminClient
        .from('user_roles')
        .upsert({ user_id: authUserId, role: 'MEMBER' }, { onConflict: 'user_id' });
    } else {
      const { data: existingMember } = await adminClient
        .from('members')
        .select('id')
        .eq('auth_user_id', authUserId)
        .maybeSingle();

      if (existingMember) {
        return jsonResponse(
          req,
          {
            error:
              'This authenticated account has already registered a member profile.',
          },
          409
        );
      }
    }

    let uploadedPhotoPath: string | null = null;
    let insertedMemberId: string | null = null;

    try {
      const { data: memberRow, error: memberErr } = await adminClient
        .from('members')
        .insert({
          auth_user_id: authUserId,
          full_name: fullName,
          date_of_birth: dateOfBirth,
          profile_photo_url: null,
          photo_locked: true,
        })
        .select('id')
        .single();

      if (memberErr) throw memberErr;
      insertedMemberId = memberRow.id;

      if (photoBytes && photoMeta) {
        uploadedPhotoPath = `${insertedMemberId}/profile.${photoMeta.ext}`;
        const { error: uploadErr } = await adminClient.storage
          .from(BUCKET)
          .upload(uploadedPhotoPath, photoBytes, {
            contentType: photoMeta.mime,
            upsert: false,
          });
        if (uploadErr) throw uploadErr;

        const { error: photoPathErr } = await adminClient
          .from('members')
          .update({ profile_photo_url: uploadedPhotoPath, photo_locked: true })
          .eq('id', insertedMemberId);
        if (photoPathErr) throw photoPathErr;
      }

      if (categoryIds.length > 0) {
        const { error: catLinkErr } = await adminClient
          .from('member_categories')
          .insert(
            categoryIds.map((categoryId) => ({
              member_id: insertedMemberId,
              category_id: categoryId,
            }))
          );
        if (catLinkErr) throw catLinkErr;
      }

      if (contributions.length > 0) {
        const { error: contribErr } = await adminClient
          .from('member_contributions')
          .insert(
            contributions.map((text, idx) => ({
              member_id: insertedMemberId,
              contribution: text,
              sort_order: idx,
            }))
          );
        if (contribErr) throw contribErr;
      }

      const socialRows = [
        ...instagramLinks.map((url, idx) => ({
          member_id: insertedMemberId,
          platform: 'Instagram',
          url,
          sort_order: idx,
        })),
        ...facebookLinks.map((url, idx) => ({
          member_id: insertedMemberId,
          platform: 'Facebook',
          url,
          sort_order: idx,
        })),
      ];
      if (socialRows.length > 0) {
        const { error: socialErr } = await adminClient
          .from('member_social_links')
          .insert(socialRows);
        if (socialErr) throw socialErr;
      }

      return jsonResponse(
        req,
        {
          memberId: insertedMemberId,
          requiresEmailConfirmation,
        },
        201
      );
    } catch {
      if (insertedMemberId) {
        await adminClient.from('members').delete().eq('id', insertedMemberId);
      }
      if (uploadedPhotoPath) {
        await adminClient.storage.from(BUCKET).remove([uploadedPhotoPath]);
      }
      if (createdNewAuthUser && authUserId) {
        await adminClient.auth.admin.deleteUser(authUserId);
      }
      return jsonResponse(
        req,
        { error: 'Unable to complete registration. Please try again.' },
        400
      );
    }
  } catch (err) {
    const safeMsg =
      err instanceof Error && /URL|Invalid/i.test(err.message)
        ? err.message
        : 'Invalid registration request.';
    return jsonResponse(req, { error: safeMsg }, 400);
  }
});
