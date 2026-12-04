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
  console.log('Creating temporary test accounts in Supabase...');
  const userA = await createConfirmedUser(memberAEmail, 'MEMBER');
  const userB = await createConfirmedUser(memberBEmail, 'MEMBER');
  await createConfirmedUser(adminEmail, 'ADMIN');

  // 1. Anon visitor cannot read members
  const anonClient = createAnonClient();
  const { data: anonMembers } = await anonClient.from('members').select('*');
  assert.equal((anonMembers || []).length, 0, 'Anon should see 0 member rows');

  // 2. Member A signs in and registers
  const clientA = createAnonClient();
  const { error: loginAErr } = await clientA.auth.signInWithPassword({
    email: memberAEmail,
    password: testPassword,
  });
  if (loginAErr) throw loginAErr;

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

  // Detect whether migration 003 (member-UUID folder + set_initial_member_photo) is applied
  const photoPath003 = `${memberAId}/profile.webp`;
  const { error: up003Err } = await clientA.storage
    .from('member-photos')
    .upload(photoPath003, WEBP_BYTES, { contentType: 'image/webp' });

  let photoPathA;
  let migration003Applied = false;

  if (!up003Err) {
    const { error: setInitialErr } = await clientA.rpc('set_initial_member_photo', {
      p_member_id: memberAId,
      p_photo_path: photoPath003,
    });
    if (setInitialErr) throw setInitialErr;
    migration003Applied = true;
    photoPathA = photoPath003;
    uploadedObjectPaths.push(photoPathA);

    // Scenario 3: Member A cannot replace or delete own photo after initial registration
    const { error: replaceSelfErr } = await clientA.storage
      .from('member-photos')
      .upload(photoPathA, WEBP_BYTES, { contentType: 'image/webp', upsert: true });
    assert.ok(
      replaceSelfErr,
      'Member A must NOT be able to replace photo after registration'
    );

    const { data: delSelfData, error: delSelfErr } = await clientA.storage
      .from('member-photos')
      .remove([photoPathA]);
    assert.ok(
      delSelfErr || (delSelfData || []).length === 0,
      'Member A must NOT be able to delete own photo'
    );

    // Member A cannot clear profile_photo_url directly via PostgREST
    const { data: clearedRows } = await clientA
      .from('members')
      .update({ profile_photo_url: null })
      .eq('id', memberAId)
      .select();
    assert.equal(
      (clearedRows || []).length,
      0,
      'Member A must NOT be able to clear profile_photo_url directly'
    );
  } else {
    console.warn(
      'Notice: Migration 003 not yet applied on live Supabase project; testing 002 legacy auth_user_id folder fallback. Run supabase/migrations/003_storage_and_member_photos.sql in SQL Editor.'
    );
    photoPathA = `${userA.id}/verify-a.webp`;
    const { error: up002Err } = await clientA.storage
      .from('member-photos')
      .upload(photoPathA, WEBP_BYTES, { contentType: 'image/webp' });
    if (up002Err) throw up002Err;
    uploadedObjectPaths.push(photoPathA);
  }

  // Duplicate registration by Member A must fail
  const { error: dupErr } = await clientA.rpc('register_member', {
    p_full_name: 'Duplicate A',
    p_date_of_birth: '1997-04-10',
  });
  assert.ok(dupErr, 'Duplicate registration must be rejected');

  // 3. Member B signs in, registers, and attempts unauthorized cross-member/admin actions
  const clientB = createAnonClient();
  const { error: loginBErr } = await clientB.auth.signInWithPassword({
    email: memberBEmail,
    password: testPassword,
  });
  if (loginBErr) throw loginBErr;

  const { error: regBErr } = await clientB.rpc('register_member', {
    p_full_name: 'Verify Member B',
    p_date_of_birth: '1999-09-12',
    p_contributions: ['Prose'],
  });
  if (regBErr) throw regBErr;

  // Scenario 4: Member B cannot upload into Member A's folder
  const { error: crossUploadErr } = await clientB.storage
    .from('member-photos')
    .upload(`${memberAId}/intrusion.webp`, WEBP_BYTES, {
      contentType: 'image/webp',
    });
  assert.ok(
    crossUploadErr,
    'Member B must NOT be able to upload into Member A folder'
  );

  // Scenario 7: Member B cannot retrieve other members' data via direct queries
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

  // Scenario 8 & 9: Member B cannot access admin dashboard or change roles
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

  // Scenario 12: Member B cannot download Member A's private photo
  const { data: crossPhoto } = await clientB.storage
    .from('member-photos')
    .download(photoPathA);
  assert.equal(crossPhoto, null, 'Member B must not download Member A photo');

  // 4. Admin signs in, verifies overview, photo access, admin replace/delete, and role changes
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

  if (migration003Applied) {
    // Scenario 5 & 6: Admin can replace and delete Member A's photo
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
  }

  // Scenario 10: Admin promotes and demotes Member A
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

  console.log(
    migration003Applied
      ? 'All live Supabase Migration 003 RLS & Storage assertions PASSED.'
      : 'Core live Supabase RLS assertions PASSED (run 003_storage_and_member_photos.sql to activate 003 Storage checks).'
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
}
