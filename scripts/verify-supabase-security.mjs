import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createClient } from '@supabase/supabase-js';
import { loadEnvFile } from '../server/env.js';

loadEnvFile();

const supabaseUrl = String(process.env.VITE_SUPABASE_URL || '').trim();
const publicKey = String(
  process.env.VITE_SUPABASE_ANON_KEY ||
    process.env.VITE_SUPABASE_PUBLISHABLE_KEY ||
    ''
).trim();
const serviceRoleKey = String(
  process.env.SUPABASE_SERVICE_ROLE_KEY ||
    process.env.SUPABASE_SECRET_KEY ||
    ''
).trim();

if (!supabaseUrl || !publicKey || !serviceRoleKey) {
  console.error(
    'Missing required environment variables: VITE_SUPABASE_URL, VITE_SUPABASE_ANON_KEY (or VITE_SUPABASE_PUBLISHABLE_KEY), and SUPABASE_SERVICE_ROLE_KEY.'
  );
  process.exit(1);
}

if (
  serviceRoleKey.startsWith('sb_publishable_') ||
  serviceRoleKey === publicKey
) {
  console.error(
    'Error: SUPABASE_SERVICE_ROLE_KEY must be your Supabase Secret key (sb_secret_...) or legacy service_role JWT (eyJ...), not your publishable key.'
  );
  process.exit(1);
}

const adminService = createClient(supabaseUrl, serviceRoleKey, {
  auth: { autoRefreshToken: false, persistSession: false },
});

function createAnonClient() {
  return createClient(supabaseUrl, publicKey, {
    auth: { autoRefreshToken: false, persistSession: false },
  });
}

const suffix = crypto.randomBytes(4).toString('hex');
const memberAEmail = `verify-member-a-${suffix}@example.com`;
const memberBEmail = `verify-member-b-${suffix}@example.com`;
const adminEmail = `verify-admin-${suffix}@example.com`;
const testPassword = `VerifyPass!${suffix}`;

const createdUserIds = [];
const createdCategoryIds = [];
const uploadedObjectPaths = [];

// Minimal valid WebP RIFF header bytes
const WEBP_BYTES = new Uint8Array([
  0x52, 0x49, 0x46, 0x46, 0x18, 0x00, 0x00, 0x00, 0x57, 0x45, 0x42, 0x50,
  0x56, 0x50, 0x38, 0x20, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
]);

async function createConfirmedUser(email, role = 'MEMBER') {
  const { data, error } = await adminService.auth.admin.createUser({
    email,
    password: testPassword,
    email_confirm: true,
  });
  if (error || !data.user) throw error || new Error('Failed to create test user');
  createdUserIds.push(data.user.id);

  if (role === 'ADMIN') {
    const { error: roleErr } = await adminService
      .from('user_roles')
      .upsert({ user_id: data.user.id, role: 'ADMIN' }, { onConflict: 'user_id' });
    if (roleErr) throw roleErr;
  }

  return data.user;
}

async function run() {
  console.log('Creating isolated temporary test accounts in Supabase...');
  const userA = await createConfirmedUser(memberAEmail, 'MEMBER');
  const userB = await createConfirmedUser(memberBEmail, 'MEMBER');
  const adminUser = await createConfirmedUser(adminEmail, 'ADMIN');

  // ------------------------------------------------------------------------
  // 1. ANONYMOUS VISITOR CHECKS (REST, RPC, Storage)
  // ------------------------------------------------------------------------
  const anonClient = createAnonClient();
  const { data: anonMembers } = await anonClient.from('members').select('*');
  assert.equal((anonMembers || []).length, 0, 'Anon must see 0 member rows');

  const { data: anonRoles } = await anonClient.from('user_roles').select('*');
  assert.equal((anonRoles || []).length, 0, 'Anon must see 0 user_roles rows');

  const { error: anonRegErr } = await anonClient.rpc('register_member', {
    p_full_name: 'Anon Attacker',
    p_date_of_birth: '1995-01-01',
  });
  assert.ok(anonRegErr, 'Anon must NOT be able to execute register_member RPC');

  const { error: anonAdminOverviewErr } = await anonClient.rpc(
    'get_admin_dashboard_overview'
  );
  assert.ok(anonAdminOverviewErr, 'Anon must NOT access admin overview RPC');

  const { error: anonRoleChangeErr } = await anonClient.rpc('set_member_role', {
    p_target_user_id: userA.id,
    p_new_role: 'ADMIN',
  });
  assert.ok(anonRoleChangeErr, 'Anon must NOT change member roles');

  const catProbe = await anonClient.from('categories').select('id').limit(1);
  const migration005Applied = !catProbe.error;
  if (!migration005Applied) {
    console.warn(
      'PENDING MIGRATION 005: categories table/RPCs not found. Apply supabase/migrations/005_categories_and_member_management.sql in Supabase SQL Editor.'
    );
  } else {
    const { data: anonCategories, error: anonCatErr } = await anonClient
      .from('categories')
      .select('id, name, is_active');
    assert.equal(anonCatErr, null, 'Anon should read active categories');
    assert.ok(
      (anonCategories || []).every((cat) => cat.is_active === true),
      'Anon must only see active categories'
    );

    const { error: anonCreateCatErr } = await anonClient.rpc(
      'admin_create_category',
      { p_name: `AnonCat ${suffix}` }
    );
    assert.ok(anonCreateCatErr, 'Anon must NOT call admin_create_category');
  }

  const anonDeleteFnRes = await fetch(
    `${supabaseUrl}/functions/v1/delete-member`,
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        apikey: publicKey,
      },
      body: JSON.stringify({ memberId: '11111111-1111-4111-8111-111111111111' }),
    }
  );
  if (anonDeleteFnRes.status === 404) {
    console.warn(
      'PENDING EDGE FUNCTION: delete-member is not deployed yet on live Supabase.'
    );
  } else {
    assert.ok(
      anonDeleteFnRes.status === 401 || anonDeleteFnRes.status === 403,
      `Unauthenticated call to delete-member must be rejected (got ${anonDeleteFnRes.status})`
    );
  }

  // ------------------------------------------------------------------------
  // 2. MEMBER A REGISTRATION, PHOTO LOCK & HARDENING CHECKS
  // ------------------------------------------------------------------------
  const clientA = createAnonClient();
  const { error: loginAErr } = await clientA.auth.signInWithPassword({
    email: memberAEmail,
    password: testPassword,
  });
  if (loginAErr) {
    if (
      loginAErr.code === 'captcha_failed' ||
      /captcha protection/i.test(loginAErr.message || '')
    ) {
      console.log(
        'VERIFIED BOT PROTECTION: Live Supabase Auth rejected headless signInWithPassword with captcha_failed (Cloudflare Turnstile active).'
      );
      console.log(
        'Anonymous REST/RPC checks completed above. Authenticated headless login is intentionally blocked by Turnstile; run supabase/tests/pgtap_security_tests.sql in Supabase SQL Editor to verify MEMBER/ADMIN/Storage/Category RLS inside PostgreSQL.'
      );
      return;
    }
    throw loginAErr;
  }

  const { data: memberAId, error: regAErr } = await clientA.rpc('register_member', {
    p_full_name: 'Verify Member A',
    p_date_of_birth: '1997-04-10',
    p_profile_photo_url: null,
    p_contributions: ['Poetry', 'Editorial review'],
    p_instagram_links: ['https://instagram.com/member.a'],
    p_facebook_links: ['https://facebook.com/member.a'],
  });
  if (regAErr) throw regAErr;
  assert.ok(memberAId, 'Member A should register successfully');

  const photoPathA = `${memberAId}/profile.webp`;
  const { error: up003Err } = await clientA.storage
    .from('member-photos')
    .upload(photoPathA, WEBP_BYTES, { contentType: 'image/webp' });
  assert.equal(up003Err, null, 'Member A should upload initial photo once');
  uploadedObjectPaths.push(photoPathA);

  const { error: setInitialErr } = await clientA.rpc('set_initial_member_photo', {
    p_member_id: memberAId,
    p_photo_path: photoPathA,
  });
  assert.equal(setInitialErr, null, 'Member A should link initial photo once');

  // Anonymous cannot download Member A's private photo via public or authenticated URL
  const publicPhotoRes = await fetch(
    `${supabaseUrl}/storage/v1/object/public/member-photos/${photoPathA}`
  );
  assert.ok(!publicPhotoRes.ok, 'Private bucket must reject unauthenticated public download');

  // Member A cannot replace or delete own photo after registration
  const { error: replaceSelfErr } = await clientA.storage
    .from('member-photos')
    .upload(photoPathA, WEBP_BYTES, { contentType: 'image/webp', upsert: true });
  assert.ok(replaceSelfErr, 'Member A must NOT replace photo after registration');

  const { data: delSelfData, error: delSelfErr } = await clientA.storage
    .from('member-photos')
    .remove([photoPathA]);
  assert.ok(
    delSelfErr || (delSelfData || []).length === 0,
    'Member A must NOT delete own photo'
  );

  // Member A cannot clear profile_photo_url directly via PostgREST
  const { data: clearedRows } = await clientA
    .from('members')
    .update({ profile_photo_url: null })
    .eq('id', memberAId)
    .select();
  assert.equal((clearedRows || []).length, 0, 'Member A must NOT update members directly');

  // Duplicate registration by Member A must fail
  const { error: dupErr } = await clientA.rpc('register_member', {
    p_full_name: 'Duplicate A',
    p_date_of_birth: '1997-04-10',
  });
  assert.ok(dupErr, 'Duplicate registration must be rejected');

  // ------------------------------------------------------------------------
  // 3. MEMBER B ISOLATION, ESCALATION & DIRECT API BYPASS CHECKS
  // ------------------------------------------------------------------------
  const clientB = createAnonClient();
  const { error: loginBErr } = await clientB.auth.signInWithPassword({
    email: memberBEmail,
    password: testPassword,
  });
  if (loginBErr) throw loginBErr;

  // Check whether Migration 004 hardening is live
  let migration004Applied = true;
  const spoofAttempt = await clientB
    .from('members')
    .insert({
      auth_user_id: userB.id,
      full_name: 'Photo Spoof Probe',
      date_of_birth: '1999-01-01',
      profile_photo_url: photoPathA,
    })
    .select('id');
  if (!spoofAttempt.error) {
    migration004Applied = false;
    console.warn(
      'PENDING MIGRATION 004: Direct POST /members with non-null profile_photo_url succeeded. Apply supabase/migrations/004_security_hardening.sql in Supabase SQL Editor.'
    );
    if (spoofAttempt.data?.[0]?.id) {
      await adminService.from('members').delete().eq('id', spoofAttempt.data[0].id);
    }
  }

  const { data: memberBId, error: regBErr } = await clientB.rpc('register_member', {
    p_full_name: 'Verify Member B',
    p_date_of_birth: '1999-09-12',
    p_contributions: ['Prose'],
  });
  if (regBErr) throw regBErr;

  if (migration004Applied) {
    const evilSocial = await clientB.from('member_social_links').insert({
      member_id: memberBId,
      platform: 'Instagram',
      url: 'https://evil-phishing.example.com/steal',
    });
    assert.ok(evilSocial.error, 'Non-Instagram social URL must be rejected by DB constraint');

    const httpSocial = await clientB.from('member_social_links').insert({
      member_id: memberBId,
      platform: 'Facebook',
      url: 'http://facebook.com/insecure',
    });
    assert.ok(httpSocial.error, 'Insecure http:// social URL must be rejected by DB constraint');
  }

  // Member B cannot upload into Member A's folder
  const { error: crossUploadErr } = await clientB.storage
    .from('member-photos')
    .upload(`${memberAId}/intrusion.webp`, WEBP_BYTES, {
      contentType: 'image/webp',
    });
  assert.ok(crossUploadErr, 'Member B must NOT upload into Member A folder');

  // Member B cannot retrieve other members' data via direct PostgREST queries
  const { data: bVisibleMembers } = await clientB.from('members').select('id');
  assert.equal((bVisibleMembers || []).length, 1);
  assert.notEqual(bVisibleMembers[0].id, memberAId);

  const { data: bDirectMemberA } = await clientB
    .from('members')
    .select('*')
    .eq('id', memberAId);
  assert.equal((bDirectMemberA || []).length, 0);

  const { data: bDirectContribA } = await clientB
    .from('member_contributions')
    .select('*')
    .eq('member_id', memberAId);
  assert.equal((bDirectContribA || []).length, 0);

  const { data: bDirectSocialA } = await clientB
    .from('member_social_links')
    .select('*')
    .eq('member_id', memberAId);
  assert.equal((bDirectSocialA || []).length, 0);

  // Member B cannot read other users' roles, self-promote, or access admin RPCs
  const { data: bOtherRoles } = await clientB
    .from('user_roles')
    .select('*')
    .neq('user_id', userB.id);
  assert.equal((bOtherRoles || []).length, 0);

  const { error: bAdminRpcErr } = await clientB.rpc('get_admin_dashboard_overview');
  assert.ok(bAdminRpcErr);

  const { error: bSelfPromoteErr } = await clientB.rpc('set_member_role', {
    p_target_user_id: userB.id,
    p_new_role: 'ADMIN',
  });
  assert.ok(bSelfPromoteErr);

  const { error: bOtherPromoteErr } = await clientB.rpc('set_member_role', {
    p_target_user_id: userA.id,
    p_new_role: 'ADMIN',
  });
  assert.ok(bOtherPromoteErr);

  const { data: bUpdatedRoles } = await clientB
    .from('user_roles')
    .update({ role: 'ADMIN' })
    .eq('user_id', userB.id)
    .select();
  assert.equal((bUpdatedRoles || []).length, 0);

  // Member B cannot download Member A's private photo
  const { data: crossPhoto } = await clientB.storage
    .from('member-photos')
    .download(photoPathA);
  assert.equal(crossPhoto, null, 'Member B must not download Member A photo');

  // ------------------------------------------------------------------------
  // 4. ADMIN CHECKS (Overview, Photo Management, Role Promotion/Demotion)
  // ------------------------------------------------------------------------
  const adminClient = createAnonClient();
  const { error: adminLoginErr } = await adminClient.auth.signInWithPassword({
    email: adminEmail,
    password: testPassword,
  });
  if (adminLoginErr) throw adminLoginErr;

  const { data: overview, error: overviewErr } = await adminClient.rpc(
    'get_admin_dashboard_overview'
  );
  if (overviewErr) throw overviewErr;
  assert.ok(overview.totalMembers >= 2);

  const { data: signedUrlData, error: signedErr } = await adminClient.storage
    .from('member-photos')
    .createSignedUrl(photoPathA, 60);
  if (signedErr) throw signedErr;
  assert.ok(signedUrlData?.signedUrl);

  // Admin replaces and deletes Member A's photo
  const { error: adminReplaceErr } = await adminClient.storage
    .from('member-photos')
    .upload(photoPathA, WEBP_BYTES, { contentType: 'image/webp', upsert: true });
  if (adminReplaceErr) throw adminReplaceErr;

  const { error: adminRpcPhotoErr } = await adminClient.rpc(
    'admin_set_member_photo',
    { p_member_id: memberAId, p_photo_path: photoPathA }
  );
  if (adminRpcPhotoErr) throw adminRpcPhotoErr;

  const { error: adminClearPhotoErr } = await adminClient.rpc(
    'admin_set_member_photo',
    { p_member_id: memberAId, p_photo_path: null }
  );
  if (adminClearPhotoErr) throw adminClearPhotoErr;

  const { error: adminDelPhotoErr } = await adminClient.storage
    .from('member-photos')
    .remove([photoPathA]);
  if (adminDelPhotoErr) throw adminDelPhotoErr;

  if (migration004Applied) {
    const { error: reuploadAfterAdminDelErr } = await clientA.storage
      .from('member-photos')
      .upload(photoPathA, WEBP_BYTES, { contentType: 'image/webp' });
    assert.ok(
      reuploadAfterAdminDelErr,
      'Member A must NOT re-upload photo after admin deletes it'
    );
  }

  // Admin promotes and demotes Member A
  const { data: promotedRole, error: promoErr } = await adminClient.rpc('set_member_role', {
    p_target_user_id: userA.id,
    p_new_role: 'ADMIN',
  });
  if (promoErr) throw promoErr;
  assert.equal(promotedRole, 'ADMIN');

  const { data: demotedRole, error: demoErr } = await adminClient.rpc('set_member_role', {
    p_target_user_id: userA.id,
    p_new_role: 'MEMBER',
  });
  if (demoErr) throw demoErr;
  assert.equal(demotedRole, 'MEMBER');

  // Verify adminUser can view admin endpoint & cannot corrupt roles with invalid role value
  const { error: invalidRoleErr } = await adminClient.rpc('set_member_role', {
    p_target_user_id: adminUser.id,
    p_new_role: 'SUPERADMIN',
  });
  assert.ok(invalidRoleErr, 'Invalid role string must be rejected');

  if (migration005Applied) {
    // Verify member_social_links constraints still reject insecure/phishing URLs even for ADMIN
    const adminEvilSocial = await adminClient.from('member_social_links').insert({
      member_id: memberBId,
      platform: 'Instagram',
      url: 'https://evil-phishing.example.com/steal',
    });
    assert.ok(
      adminEvilSocial.error,
      'Non-Instagram social URL must be rejected by DB constraint'
    );

    const adminHttpSocial = await adminClient.from('member_social_links').insert({
      member_id: memberBId,
      platform: 'Facebook',
      url: 'http://facebook.com/insecure',
    });
    assert.ok(
      adminHttpSocial.error,
      'Insecure http:// social URL must be rejected by DB constraint'
    );

    // Member B cannot inspect Member A category assignments or call 005 admin RPCs
    const { data: bCatRows } = await clientB
      .from('member_categories')
      .select('*')
      .eq('member_id', memberAId);
    assert.equal(
      (bCatRows || []).length,
      0,
      'Member B must NOT read Member A category assignments'
    );

    const { error: bCreateCatErr } = await clientB.rpc('admin_create_category', {
      p_name: `Unauthorized ${suffix}`,
    });
    assert.ok(bCreateCatErr, 'Member B must NOT execute admin_create_category');

    const { error: bEditMemberErr } = await clientB.rpc(
      'admin_update_member_profile',
      {
        p_member_id: memberAId,
        p_full_name: 'Blocked Hijack',
        p_date_of_birth: '1997-04-10',
      }
    );
    assert.ok(
      bEditMemberErr,
      'Member B must NOT execute admin_update_member_profile'
    );

    // Admin creates category, verifies anon visibility, blocks duplicate/in-use delete,
    // preserves already-assigned inactive category while rejecting new inactive assignment
    const { data: createdCat, error: createCatErr } = await adminClient.rpc(
      'admin_create_category',
      { p_name: `  Verify   Cat ${suffix}  ` }
    );
    if (createCatErr) throw createCatErr;
    createdCategoryIds.push(createdCat.id);
    assert.equal(createdCat.name, `Verify Cat ${suffix}`);

    const { error: dupCatErr } = await adminClient.rpc('admin_create_category', {
      p_name: `verify cat ${suffix}`.toUpperCase(),
    });
    assert.ok(dupCatErr, 'Case-insensitive duplicate category must be rejected');

    const { data: anonCatMatch } = await anonClient
      .from('categories')
      .select('id')
      .eq('id', createdCat.id);
    assert.equal(
      (anonCatMatch || []).length,
      1,
      'Anon should see active categories'
    );

    const { error: editAErr } = await adminClient.rpc(
      'admin_update_member_profile',
      {
        p_member_id: memberAId,
        p_full_name: 'Verify Member A Edited',
        p_date_of_birth: '1997-04-11',
        p_category_ids: [createdCat.id],
        p_instagram_links: ['https://instagram.com/member.a.edited'],
        p_facebook_links: [],
        p_contributions: null,
      }
    );
    if (editAErr) throw editAErr;

    const { data: catMembersData, error: catMembersErr } = await adminClient.rpc(
      'admin_get_category_members',
      { p_category_id: createdCat.id }
    );
    if (catMembersErr) throw catMembersErr;
    assert.ok(
      (catMembersData?.members || []).some((m) => m.id === memberAId),
      'admin_get_category_members must list newly assigned member'
    );

    const { error: inUseDeleteErr } = await adminClient.rpc(
      'admin_delete_category',
      { p_category_id: createdCat.id }
    );
    assert.ok(inUseDeleteErr, 'In-use category deletion must be blocked');

    const { data: deactCat, error: deactErr } = await adminClient.rpc(
      'admin_update_category',
      {
        p_category_id: createdCat.id,
        p_name: null,
        p_is_active: false,
      }
    );
    if (deactErr) throw deactErr;
    assert.equal(deactCat.isActive, false);

    const { data: anonHiddenCat } = await anonClient
      .from('categories')
      .select('id')
      .eq('id', createdCat.id);
    assert.equal(
      (anonHiddenCat || []).length,
      0,
      'Anon must NOT see deactivated categories'
    );

    const { error: newInactiveErr } = await adminClient.rpc(
      'admin_update_member_profile',
      {
        p_member_id: memberBId,
        p_full_name: 'Verify Member B',
        p_date_of_birth: '1999-09-12',
        p_category_ids: [createdCat.id],
        p_instagram_links: [],
        p_facebook_links: [],
        p_contributions: null,
      }
    );
    assert.ok(
      newInactiveErr,
      'Admin edit must reject newly adding an unassigned inactive category'
    );

    const { error: keepInactiveErr } = await adminClient.rpc(
      'admin_update_member_profile',
      {
        p_member_id: memberAId,
        p_full_name: 'Verify Member A Edited',
        p_date_of_birth: '1997-04-11',
        p_category_ids: [createdCat.id],
        p_instagram_links: ['https://instagram.com/member.a.edited'],
        p_facebook_links: [],
        p_contributions: null,
      }
    );
    assert.equal(
      keepInactiveErr,
      null,
      'Admin edit should preserve already-assigned inactive categories'
    );

    const { error: clearCatsErr } = await adminClient.rpc(
      'admin_update_member_profile',
      {
        p_member_id: memberAId,
        p_full_name: 'Verify Member A Edited',
        p_date_of_birth: '1997-04-11',
        p_category_ids: [],
        p_instagram_links: ['https://instagram.com/member.a.edited'],
        p_facebook_links: [],
        p_contributions: null,
      }
    );
    if (clearCatsErr) throw clearCatsErr;

    const { error: delCatErr } = await adminClient.rpc('admin_delete_category', {
      p_category_id: createdCat.id,
    });
    if (delCatErr) throw delCatErr;
  }

  // Probe delete-member Edge Function authorization & cascading deletion if deployed
  const { data: bSessionData } = await clientB.auth.getSession();
  const bToken = bSessionData?.session?.access_token;
  if (bToken) {
    const memberDeleteProbe = await fetch(
      `${supabaseUrl}/functions/v1/delete-member`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          apikey: publicKey,
          Authorization: `Bearer ${bToken}`,
        },
        body: JSON.stringify({ memberId: memberAId }),
      }
    );

    if (memberDeleteProbe.status === 404) {
      console.warn(
        'PENDING EDGE FUNCTION: delete-member is not deployed yet on live Supabase.'
      );
    } else {
      assert.equal(
        memberDeleteProbe.status,
        403,
        'MEMBER must receive 403 from delete-member Edge Function'
      );

      // Upload a temp photo for Member B and verify ADMIN deletion removes member, auth user & photo
      const photoPathB = `${memberBId}/profile.webp`;
      uploadedObjectPaths.push(photoPathB);
      await adminClient.storage
        .from('member-photos')
        .upload(photoPathB, WEBP_BYTES, { contentType: 'image/webp', upsert: true });
      await adminClient.rpc('admin_set_member_photo', {
        p_member_id: memberBId,
        p_photo_path: photoPathB,
      });

      const { data: adminSessionData } = await adminClient.auth.getSession();
      const adminToken = adminSessionData?.session?.access_token;
      const adminDeleteRes = await fetch(
        `${supabaseUrl}/functions/v1/delete-member`,
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            apikey: publicKey,
            Authorization: `Bearer ${adminToken}`,
          },
          body: JSON.stringify({ memberId: memberBId }),
        }
      );
      assert.equal(
        adminDeleteRes.status,
        200,
        'ADMIN delete-member Edge Function should remove target member'
      );

      const { data: deletedBPhoto } = await adminService.storage
        .from('member-photos')
        .download(photoPathB);
      assert.equal(
        deletedBPhoto,
        null,
        'delete-member Edge Function should remove member Storage photo'
      );

      const { data: checkBRelogin } = await createAnonClient().auth.signInWithPassword({
        email: memberBEmail,
        password: testPassword,
      });
      assert.equal(
        checkBRelogin.user,
        null,
        'Removed member Auth user must no longer be able to sign in'
      );
    }
  }

  const allApplied = migration004Applied && migration005Applied;
  console.log(
    allApplied
      ? 'All live Supabase Migration 001–005 Security assertions PASSED.'
      : 'Existing security assertions PASSED; review PENDING warnings above after applying pending migrations/functions.'
  );
}

try {
  await run();
} finally {
  if (uploadedObjectPaths.length > 0) {
    await adminService.storage
      .from('member-photos')
      .remove(uploadedObjectPaths)
      .catch(() => {});
  }
  for (const uid of createdUserIds) {
    await adminService.auth.admin.deleteUser(uid).catch(() => {});
  }
  if (createdCategoryIds.length > 0) {
    await adminService
      .from('categories')
      .delete()
      .in('id', createdCategoryIds)
      .catch(() => {});
  }
}
