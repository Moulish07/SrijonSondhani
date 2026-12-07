// Supabase Edge Function: delete-member
// Securely removes a member profile, category/social/contribution records (via CASCADE),
// private Storage photographs, and Supabase Auth account.
// Uses SUPABASE_SERVICE_ROLE_KEY strictly inside the Edge runtime.

import { createClient } from 'https://esm.sh/@supabase/supabase-js@2.49.1';

const BUCKET = 'member-photos';
const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function buildCorsHeaders(req: Request): Record<string, string> {
  const configured = (Deno.env.get('ALLOWED_ORIGINS') ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const requestOrigin = req.headers.get('Origin') ?? '';

  let allowOrigin = '';
  if (configured.length > 0) {
    allowOrigin = configured.includes(requestOrigin)
      ? requestOrigin
      : configured[0];
  } else if (requestOrigin) {
    allowOrigin = requestOrigin;
  }

  const headers: Record<string, string> = {
    'Access-Control-Allow-Headers':
      'authorization, x-client-info, apikey, content-type',
    'Access-Control-Allow-Methods': 'POST, DELETE, OPTIONS',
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

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') {
    return new Response('ok', { headers: buildCorsHeaders(req) });
  }
  if (req.method !== 'POST' && req.method !== 'DELETE') {
    return jsonResponse(req, { error: 'Method not allowed.' }, 405);
  }

  const supabaseUrl = Deno.env.get('SUPABASE_URL') ?? '';
  const serviceRoleKey = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') ?? '';
  const anonKey = Deno.env.get('SUPABASE_ANON_KEY') ?? '';
  if (!supabaseUrl || !serviceRoleKey) {
    return jsonResponse(req, { error: 'Server configuration missing.' }, 500);
  }

  const adminClient = createClient(supabaseUrl, serviceRoleKey, {
    auth: { autoRefreshToken: false, persistSession: false },
  });

  try {
    // 1. Verify caller JWT strictly server-side
    const authHeader = req.headers.get('Authorization') ?? '';
    const bearerToken = authHeader.startsWith('Bearer ')
      ? authHeader.slice(7).trim()
      : '';

    if (!bearerToken || bearerToken === anonKey) {
      return jsonResponse(req, { error: 'Authentication required.' }, 401);
    }

    const { data: callerData, error: callerErr } =
      await adminClient.auth.getUser(bearerToken);
    if (callerErr || !callerData?.user) {
      return jsonResponse(
        req,
        { error: 'Invalid or expired authentication session.' },
        401
      );
    }

    const callerUserId = callerData.user.id;

    // 2. Verify ADMIN role directly from database (never trust client-supplied role)
    const { data: callerRoleRow, error: callerRoleErr } = await adminClient
      .from('user_roles')
      .select('role')
      .eq('user_id', callerUserId)
      .maybeSingle();

    if (callerRoleErr || callerRoleRow?.role !== 'ADMIN') {
      return jsonResponse(
        req,
        { error: 'Administrator privileges required.' },
        403
      );
    }

    // 3. Parse and validate memberId
    const body = await req.json().catch(() => ({}));
    const memberId = String(body?.memberId ?? '').trim();
    if (!UUID_RE.test(memberId)) {
      return jsonResponse(req, { error: 'Invalid member identifier.' }, 400);
    }

    // 4. Load target member & enforce safeguards
    const { data: targetMember, error: targetErr } = await adminClient
      .from('members')
      .select('id, auth_user_id, full_name, profile_photo_url')
      .eq('id', memberId)
      .maybeSingle();

    if (targetErr) {
      return jsonResponse(req, { error: 'Unable to verify target member.' }, 500);
    }
    if (!targetMember) {
      return jsonResponse(req, { error: 'Member record not found.' }, 404);
    }

    // Safeguard: Administrator cannot delete their own account
    if (targetMember.auth_user_id === callerUserId) {
      return jsonResponse(
        req,
        { error: 'Administrators cannot delete their own account.' },
        403
      );
    }

    // Safeguard: Last remaining administrator cannot be deleted
    const { data: targetRoleRow } = await adminClient
      .from('user_roles')
      .select('role')
      .eq('user_id', targetMember.auth_user_id)
      .maybeSingle();

    if (targetRoleRow?.role === 'ADMIN') {
      const { count: adminCount, error: countErr } = await adminClient
        .from('user_roles')
        .select('*', { count: 'exact', head: true })
        .eq('role', 'ADMIN');

      if (countErr) {
        return jsonResponse(
          req,
          { error: 'Unable to verify administrator count.' },
          500
        );
      }
      if ((adminCount ?? 0) <= 1) {
        return jsonResponse(
          req,
          { error: 'Cannot delete the last remaining administrator account.' },
          409
        );
      }
    }

    // 5. Collect storage object paths before deleting auth user/cascade
    const pathsToRemove = new Set<string>();
    if (targetMember.profile_photo_url) {
      pathsToRemove.add(targetMember.profile_photo_url);
    }
    const { data: folderFiles } = await adminClient.storage
      .from(BUCKET)
      .list(memberId);
    for (const file of folderFiles ?? []) {
      if (file?.name) {
        pathsToRemove.add(`${memberId}/${file.name}`);
      }
    }

    // 6. Delete Supabase Auth account first (cascades to user_roles, members,
    //    member_categories, member_social_links, and member_contributions).
    //    If this fails, database and storage remain completely consistent.
    const { error: deleteAuthErr } =
      await adminClient.auth.admin.deleteUser(targetMember.auth_user_id);

    if (deleteAuthErr) {
      return jsonResponse(
        req,
        {
          error:
            'Failed to delete the member authentication account. No records were removed.',
        },
        500
      );
    }

    // Defensive check: ensure member row is removed even if cascade didn't fire
    await adminClient.from('members').delete().eq('id', memberId);

    // 7. Remove stored photographs from private bucket
    let storageCleanupError = false;
    if (pathsToRemove.size > 0) {
      const { error: storageErr } = await adminClient.storage
        .from(BUCKET)
        .remove(Array.from(pathsToRemove));
      if (storageErr) {
        storageCleanupError = true;
      }
    }

    return jsonResponse(
      req,
      {
        deletedMemberId: memberId,
        deletedAuthUserId: targetMember.auth_user_id,
        storageCleanupWarning: storageCleanupError
          ? 'Member account and records were removed, but stored photograph cleanup encountered an error.'
          : null,
      },
      200
    );
  } catch {
    return jsonResponse(
      req,
      { error: 'Unable to complete member removal.' },
      500
    );
  }
});
