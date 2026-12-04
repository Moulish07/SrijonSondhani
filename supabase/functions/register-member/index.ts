// Supabase Edge Function: register-member
// Handles public visitor & authenticated-once registration server-side.
// Uses SUPABASE_SERVICE_ROLE_KEY strictly inside Edge runtime (never exposed to browser).

import { createClient } from 'https://esm.sh/@supabase/supabase-js@2.49.1';

const MAX_IMAGE_BYTES = 5 * 1024 * 1024;
const BUCKET = 'member-photos';

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
};

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, 'Content-Type': 'application/json' },
  });
}

function detectSafeImage(bytes: Uint8Array): { mime: string; ext: string } | null {
  if (bytes.length === 0 || bytes.length > MAX_IMAGE_BYTES) return null;
  if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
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
      return Array.isArray(parsed) ? parsed.map((v) => String(v ?? '').trim()).filter(Boolean) : [];
    } catch {
      return [];
    }
  }
  return [trimmed];
}

function isAllowedSocialUrl(rawUrl: string, platform: 'Instagram' | 'Facebook'): string | null {
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed) && !/^https?:\/\//i.test(trimmed)) {
    throw new Error(`Invalid ${platform} URL protocol.`);
  }
  const normalized = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  const url = new URL(normalized);
  const host = url.hostname.toLowerCase();

  const validHosts =
    platform === 'Instagram'
      ? ['instagram.com', 'www.instagram.com', 'instagr.am']
      : ['facebook.com', 'www.facebook.com', 'm.facebook.com', 'fb.com', 'www.fb.com'];

  if (!validHosts.includes(host) || (url.pathname === '/' && !url.search)) {
    throw new Error(`Invalid ${platform} profile URL: ${rawUrl}`);
  }
  return url.toString();
}

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') {
    return new Response('ok', { headers: corsHeaders });
  }
  if (req.method !== 'POST') {
    return jsonResponse({ error: 'Method not allowed' }, 405);
  }

  const supabaseUrl = Deno.env.get('SUPABASE_URL') ?? '';
  const serviceRoleKey = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') ?? '';
  if (!supabaseUrl || !serviceRoleKey) {
    return jsonResponse({ error: 'Server configuration missing' }, 500);
  }

  const adminClient = createClient(supabaseUrl, serviceRoleKey, {
    auth: { autoRefreshToken: false, persistSession: false },
  });

  try {
    const formData = await req.formData();

    // Determine whether caller already holds a valid user JWT
    let authUserId: string | null = null;
    let createdNewAuthUser = false;
    const authHeader = req.headers.get('Authorization') ?? '';
    const bearerToken = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';

    if (bearerToken && bearerToken !== Deno.env.get('SUPABASE_ANON_KEY')) {
      const { data: userData } = await adminClient.auth.getUser(bearerToken);
      if (userData?.user) {
        authUserId = userData.user.id;
      }
    }

    const email = String(formData.get('email') ?? '').trim().toLowerCase();
    const password = String(formData.get('password') ?? '');
    const fullName = String(formData.get('fullName') ?? '').trim();
    const dateOfBirth = String(formData.get('dateOfBirth') ?? '').trim();
    const contributions = parseArrayField(formData.get('contributions'));
    const rawInstagram = parseArrayField(formData.get('instagramLinks'));
    const rawFacebook = parseArrayField(formData.get('facebookLinks'));
    const photoEntry = formData.get('photo');

    if (fullName.length < 2 || fullName.length > 120) {
      return jsonResponse({ error: 'Full name must be between 2 and 120 characters.' }, 400);
    }
    if (!/^\d{4}-\d{2}-\d{2}$/.test(dateOfBirth)) {
      return jsonResponse({ error: 'Valid YYYY-MM-DD date of birth is required.' }, 400);
    }

    const todayIso = new Date().toISOString().slice(0, 10);
    if (dateOfBirth > todayIso || dateOfBirth < '1900-01-01') {
      return jsonResponse({ error: 'Date of birth must be in the past.' }, 400);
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

    let photoBytes: Uint8Array | null = null;
    let photoMeta: { mime: string; ext: string } | null = null;
    if (photoEntry instanceof File && photoEntry.size > 0) {
      photoBytes = new Uint8Array(await photoEntry.arrayBuffer());
      photoMeta = detectSafeImage(photoBytes);
      if (!photoMeta) {
        return jsonResponse(
          { error: 'Profile photo must be a valid JPEG, PNG, or WebP image (max 5 MB).' },
          400
        );
      }
    }

    if (!authUserId) {
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email) || password.length < 8) {
        return jsonResponse(
          { error: 'Valid email and password (min 8 characters) are required.' },
          400
        );
      }

      const { data: createdUser, error: createUserErr } = await adminClient.auth.admin.createUser({
        email,
        password,
        email_confirm: true,
      });

      if (createUserErr || !createdUser.user) {
        const msg = createUserErr?.message ?? 'Unable to create member account.';
        const status = /already|exists|registered/i.test(msg) ? 409 : 400;
        return jsonResponse({ error: msg }, status);
      }

      authUserId = createdUser.user.id;
      createdNewAuthUser = true;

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
          { error: 'This authenticated account has already registered a member profile.' },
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
        })
        .select('id')
        .single();

      if (memberErr) throw memberErr;
      insertedMemberId = memberRow.id;

      if (photoBytes && photoMeta) {
        const ext = photoMeta.ext === 'webp' ? 'webp' : photoMeta.ext;
        uploadedPhotoPath = `${insertedMemberId}/profile.${ext}`;
        const { error: uploadErr } = await adminClient.storage
          .from(BUCKET)
          .upload(uploadedPhotoPath, photoBytes, {
            contentType: photoMeta.mime,
            upsert: false,
          });
        if (uploadErr) throw uploadErr;

        const { error: photoPathErr } = await adminClient
          .from('members')
          .update({ profile_photo_url: uploadedPhotoPath })
          .eq('id', insertedMemberId);
        if (photoPathErr) throw photoPathErr;
      }

      if (contributions.length > 0) {
        const { error: contribErr } = await adminClient.from('member_contributions').insert(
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

      return jsonResponse({ memberId: insertedMemberId, authUserId }, 201);
    } catch (innerErr) {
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
        { error: innerErr?.message || 'Unable to complete registration.' },
        400
      );
    }
  } catch (err) {
    return jsonResponse({ error: err?.message || 'Invalid registration request.' }, 400);
  }
});
