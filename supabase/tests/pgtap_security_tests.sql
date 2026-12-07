-- ============================================================================
-- Srijon Sondhani — Automated pgTAP Database & Storage Security Test Suite
-- Run inside Supabase SQL Editor as default role `postgres` (NOT impersonating
-- anon/authenticated in the editor UI — this script switches roles internally
-- to test RLS across postgres, anon, MEMBER, and ADMIN) after migrations 001–005.
-- Executes inside a transaction and rolls back cleanly.
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS pgtap WITH SCHEMA extensions;

BEGIN;

SET LOCAL search_path = public, extensions;

-- Helper functions allow postgres to record pgTAP results in __tresults__
-- while executing each probe strictly under SET LOCAL ROLE anon/authenticated.
CREATE FUNCTION pg_temp.query_text_as(
  p_role TEXT,
  p_sub TEXT,
  p_sql TEXT
) RETURNS TEXT
LANGUAGE plpgsql
AS $$
DECLARE
  v_result TEXT;
BEGIN
  EXECUTE format('SET LOCAL ROLE %I', p_role);
  PERFORM set_config(
    'request.jwt.claims',
    CASE
      WHEN p_sub IS NULL THEN '{}'
      ELSE json_build_object('sub', p_sub, 'role', p_role)::text
    END,
    true
  );
  EXECUTE p_sql INTO v_result;
  RESET ROLE;
  RETURN v_result;
EXCEPTION WHEN OTHERS THEN
  RESET ROLE;
  RAISE;
END;
$$;

CREATE FUNCTION pg_temp.exec_count_as(
  p_role TEXT,
  p_sub TEXT,
  p_sql TEXT
) RETURNS INTEGER
LANGUAGE plpgsql
AS $$
DECLARE
  v_count INTEGER;
BEGIN
  EXECUTE format('SET LOCAL ROLE %I', p_role);
  PERFORM set_config(
    'request.jwt.claims',
    CASE
      WHEN p_sub IS NULL THEN '{}'
      ELSE json_build_object('sub', p_sub, 'role', p_role)::text
    END,
    true
  );
  EXECUTE p_sql;
  GET DIAGNOSTICS v_count = ROW_COUNT;
  RESET ROLE;
  RETURN v_count;
EXCEPTION WHEN OTHERS THEN
  RESET ROLE;
  RAISE;
END;
$$;

SELECT plan(57);

-- ----------------------------------------------------------------------------
-- 1. Schema RLS & Grant Checks
-- ----------------------------------------------------------------------------
SELECT ok(
  (SELECT relrowsecurity FROM pg_class WHERE oid = 'public.members'::regclass),
  'RLS is enabled on public.members'
);
SELECT ok(
  (SELECT relrowsecurity FROM pg_class WHERE oid = 'public.categories'::regclass),
  'RLS is enabled on public.categories'
);
SELECT ok(
  (SELECT relrowsecurity FROM pg_class WHERE oid = 'public.member_categories'::regclass),
  'RLS is enabled on public.member_categories'
);
SELECT ok(
  (SELECT relrowsecurity FROM pg_class WHERE oid = 'public.member_contributions'::regclass),
  'RLS is enabled on public.member_contributions'
);
SELECT ok(
  (SELECT relrowsecurity FROM pg_class WHERE oid = 'public.member_social_links'::regclass),
  'RLS is enabled on public.member_social_links'
);
SELECT ok(
  (SELECT relrowsecurity FROM pg_class WHERE oid = 'public.user_roles'::regclass),
  'RLS is enabled on public.user_roles'
);

SELECT ok(
  NOT has_table_privilege('anon', 'public.members', 'SELECT'),
  'anon has no SELECT privilege on public.members'
);
SELECT ok(
  NOT has_table_privilege('anon', 'public.user_roles', 'SELECT'),
  'anon has no SELECT privilege on public.user_roles'
);
SELECT ok(
  NOT has_table_privilege('authenticated', 'public.user_roles', 'INSERT')
  AND NOT has_table_privilege('authenticated', 'public.user_roles', 'UPDATE')
  AND NOT has_table_privilege('authenticated', 'public.user_roles', 'DELETE'),
  'authenticated lacks INSERT/UPDATE/DELETE privileges on public.user_roles'
);
SELECT ok(
  NOT has_function_privilege('anon', 'public.is_admin()', 'EXECUTE'),
  'anon cannot execute public.is_admin()'
);
SELECT ok(
  (SELECT NOT public FROM storage.buckets WHERE id = 'member-photos'),
  'member-photos storage bucket is private'
);

-- ----------------------------------------------------------------------------
-- 2. Provision Isolated Test Identities (rolled back at end)
-- ----------------------------------------------------------------------------
SELECT set_config('test.admin_uid', gen_random_uuid()::text, true);
SELECT set_config('test.member_a_uid', gen_random_uuid()::text, true);
SELECT set_config('test.member_b_uid', gen_random_uuid()::text, true);

INSERT INTO auth.users (
  id, instance_id, aud, role, email, encrypted_password,
  email_confirmed_at, raw_app_meta_data, raw_user_meta_data, created_at, updated_at
)
VALUES
  (current_setting('test.admin_uid')::uuid, '00000000-0000-0000-0000-000000000000', 'authenticated', 'authenticated', 'pgtap-admin@test.local', 'hash', now(), '{}', '{}', now(), now()),
  (current_setting('test.member_a_uid')::uuid, '00000000-0000-0000-0000-000000000000', 'authenticated', 'authenticated', 'pgtap-a@test.local', 'hash', now(), '{}', '{}', now(), now()),
  (current_setting('test.member_b_uid')::uuid, '00000000-0000-0000-0000-000000000000', 'authenticated', 'authenticated', 'pgtap-b@test.local', 'hash', now(), '{}', '{}', now(), now());

-- Verify trigger assigned MEMBER by default
SELECT is(
  (SELECT role FROM public.user_roles WHERE user_id = current_setting('test.member_a_uid')::uuid),
  'MEMBER',
  'new auth user receives MEMBER role by default'
);

-- Promote synthetic admin and temporarily demote other admins inside rolled-back tx for last-admin test
UPDATE public.user_roles
SET role = 'MEMBER'
WHERE role = 'ADMIN' AND user_id <> current_setting('test.admin_uid')::uuid;

UPDATE public.user_roles
SET role = 'ADMIN'
WHERE user_id = current_setting('test.admin_uid')::uuid;

INSERT INTO public.categories (name, is_active)
VALUES ('pgTAP Active Cat', true);
SELECT set_config(
  'test.active_cat_id',
  (SELECT id::text FROM public.categories WHERE name = 'pgTAP Active Cat'),
  true
);

INSERT INTO public.categories (name, is_active)
VALUES ('pgTAP Inactive Cat', false);
SELECT set_config(
  'test.inactive_cat_id',
  (SELECT id::text FROM public.categories WHERE name = 'pgTAP Inactive Cat'),
  true
);

-- ----------------------------------------------------------------------------
-- 3. Member A Registration, Initial Photo Lock & Validation Checks
-- ----------------------------------------------------------------------------
SELECT set_config(
  'test.member_a_id',
  pg_temp.query_text_as(
    'authenticated',
    current_setting('test.member_a_uid'),
    $q$
      SELECT public.register_member(
        'pgTAP Member A',
        DATE '1996-05-10',
        NULL,
        ARRAY['Poetry'],
        ARRAY['https://instagram.com/pgtap.a'],
        ARRAY['https://facebook.com/pgtap.a'],
        ARRAY[current_setting('test.active_cat_id')::uuid]
      )::text
    $q$
  ),
  true
);

SELECT ok(
  current_setting('test.member_a_id') <> '',
  'Member A can register via register_member() RPC'
);

-- Member A uploads initial photo once & locks it
SELECT is(
  pg_temp.exec_count_as(
    'authenticated',
    current_setting('test.member_a_uid'),
    format(
      $q$INSERT INTO storage.objects (bucket_id, name, owner, metadata)
         VALUES ('member-photos', %L, %L::uuid, '{"mimetype":"image/webp"}'::jsonb)$q$,
      current_setting('test.member_a_id') || '/profile.webp',
      current_setting('test.member_a_uid')
    )
  ),
  1,
  'Member A can upload initial photo once into own folder'
);

SELECT is(
  pg_temp.query_text_as(
    'authenticated',
    current_setting('test.member_a_uid'),
    format(
      $q$SELECT public.set_initial_member_photo(%L::uuid, %L)$q$,
      current_setting('test.member_a_id'),
      current_setting('test.member_a_id') || '/profile.webp'
    )
  ),
  current_setting('test.member_a_id') || '/profile.webp',
  'Member A can set initial photo once'
);

-- Member A cannot replace or delete photo afterward
SELECT throws_ok(
  $t$
    SELECT pg_temp.query_text_as(
      'authenticated',
      current_setting('test.member_a_uid'),
      format(
        $q$SELECT public.set_initial_member_photo(%L::uuid, %L)$q$,
        current_setting('test.member_a_id'),
        current_setting('test.member_a_id') || '/profile.webp'
      )
    )
  $t$,
  '42501',
  NULL,
  'Member A cannot overwrite initial photo via set_initial_member_photo'
);

SELECT ok(
  EXISTS (
    SELECT 1 FROM pg_policies
    WHERE schemaname = 'storage'
      AND tablename = 'objects'
      AND policyname = 'member_photos_delete_admin_only'
      AND cmd = 'DELETE'
      AND 'authenticated' = ANY(roles::text[])
      AND qual ~ 'is_admin\(\)'
      AND qual !~ 'auth\.uid'
  ),
  'storage.objects DELETE policy restricts member-photos deletion strictly to ADMIN'
);

SELECT is(
  (SELECT count(*)::integer FROM pg_policies
   WHERE schemaname = 'storage'
     AND tablename = 'objects'
     AND cmd = 'DELETE'
     AND (qual ~ 'member-photos' OR policyname ILIKE '%member_photos%')
     AND (qual !~ 'is_admin\(\)' OR 'anon' = ANY(roles::text[]) OR 'public' = ANY(roles::text[]))),
  0,
  'No permissive non-admin DELETE policies exist for member-photos'
);

SELECT is(
  pg_temp.exec_count_as(
    'authenticated',
    current_setting('test.member_a_uid'),
    format(
      $q$UPDATE storage.objects SET name = name WHERE bucket_id = 'member-photos' AND name = %L$q$,
      current_setting('test.member_a_id') || '/profile.webp'
    )
  ),
  0,
  'Member A cannot update own photo in storage.objects'
);

-- Member A cannot bypass registration lock by writing directly to social links or categories
SELECT throws_ok(
  $t$
    SELECT pg_temp.exec_count_as(
      'authenticated',
      current_setting('test.member_a_uid'),
      format(
        $q$INSERT INTO public.member_social_links (member_id, platform, url)
           VALUES (%L::uuid, 'Instagram', 'https://instagram.com/direct.bypass')$q$,
        current_setting('test.member_a_id')
      )
    )
  $t$,
  '42501',
  NULL,
  'Member A cannot insert directly into member_social_links post-registration'
);

SELECT throws_ok(
  $t$
    SELECT pg_temp.exec_count_as(
      'authenticated',
      current_setting('test.member_a_uid'),
      format(
        $q$INSERT INTO public.member_categories (member_id, category_id)
           VALUES (%L::uuid, %L::uuid)$q$,
        current_setting('test.member_a_id'),
        current_setting('test.active_cat_id')
      )
    )
  $t$,
  '42501',
  NULL,
  'Member A cannot insert directly into member_categories post-registration'
);

-- ----------------------------------------------------------------------------
-- 4. Member B Isolation, Spoofing & Privilege Escalation Checks
-- ----------------------------------------------------------------------------
SELECT throws_ok(
  $t$
    SELECT pg_temp.exec_count_as(
      'authenticated',
      current_setting('test.member_b_uid'),
      format(
        $q$INSERT INTO public.members (auth_user_id, full_name, date_of_birth, profile_photo_url)
           VALUES (%L::uuid, 'Spoofer', DATE '1995-01-01', %L)$q$,
        current_setting('test.member_b_uid'),
        current_setting('test.member_a_id') || '/profile.webp'
      )
    )
  $t$,
  '42501',
  NULL,
  'Member B cannot directly insert member row with non-null profile_photo_url'
);

SELECT set_config(
  'test.member_b_id',
  pg_temp.query_text_as(
    'authenticated',
    current_setting('test.member_b_uid'),
    $q$SELECT public.register_member('pgTAP Member B', DATE '1999-01-15')::text$q$
  ),
  true
);

SELECT is(
  pg_temp.query_text_as('authenticated', current_setting('test.member_b_uid'), 'SELECT count(*)::text FROM public.members'),
  '1',
  'Member B sees only own member row'
);
SELECT is(
  pg_temp.query_text_as(
    'authenticated',
    current_setting('test.member_b_uid'),
    format($q$SELECT count(*)::text FROM public.member_categories WHERE member_id = %L::uuid$q$, current_setting('test.member_a_id'))
  ),
  '0',
  'Member B cannot read Member A category assignments'
);
SELECT is(
  pg_temp.query_text_as(
    'authenticated',
    current_setting('test.member_b_uid'),
    format($q$SELECT count(*)::text FROM public.member_contributions WHERE member_id = %L::uuid$q$, current_setting('test.member_a_id'))
  ),
  '0',
  'Member B cannot read Member A contributions'
);
SELECT is(
  pg_temp.query_text_as(
    'authenticated',
    current_setting('test.member_b_uid'),
    format($q$SELECT count(*)::text FROM public.member_social_links WHERE member_id = %L::uuid$q$, current_setting('test.member_a_id'))
  ),
  '0',
  'Member B cannot read Member A social links'
);
SELECT is(
  pg_temp.query_text_as(
    'authenticated',
    current_setting('test.member_b_uid'),
    format($q$SELECT count(*)::text FROM public.user_roles WHERE user_id <> %L::uuid$q$, current_setting('test.member_b_uid'))
  ),
  '0',
  'Member B cannot read other users roles'
);
SELECT is(
  pg_temp.query_text_as(
    'authenticated',
    current_setting('test.member_b_uid'),
    format($q$SELECT count(*)::text FROM storage.objects WHERE bucket_id = 'member-photos' AND name = %L$q$, current_setting('test.member_a_id') || '/profile.webp')
  ),
  '0',
  'Member B cannot read Member A storage photo object'
);

-- Cross-folder photo upload denied
SELECT throws_ok(
  $t$
    SELECT pg_temp.exec_count_as(
      'authenticated',
      current_setting('test.member_b_uid'),
      format(
        $q$INSERT INTO storage.objects (bucket_id, name, owner, metadata)
           VALUES ('member-photos', %L, %L::uuid, '{"mimetype":"image/webp"}'::jsonb)$q$,
        current_setting('test.member_a_id') || '/intrude.webp',
        current_setting('test.member_b_uid')
      )
    )
  $t$,
  '42501',
  NULL,
  'Member B cannot upload into Member A storage folder'
);

-- Privilege escalation denied for Member B
SELECT throws_ok(
  $t$
    SELECT pg_temp.query_text_as(
      'authenticated',
      current_setting('test.member_b_uid'),
      format($q$SELECT public.set_member_role(%L::uuid, 'ADMIN')$q$, current_setting('test.member_b_uid'))
    )
  $t$,
  '42501',
  NULL,
  'Member B cannot promote self via set_member_role'
);
SELECT throws_ok(
  $t$
    SELECT pg_temp.query_text_as(
      'authenticated',
      current_setting('test.member_b_uid'),
      'SELECT public.get_admin_dashboard_overview()::text'
    )
  $t$,
  '42501',
  NULL,
  'Member B cannot call get_admin_dashboard_overview'
);
SELECT throws_ok(
  $t$
    SELECT pg_temp.query_text_as(
      'authenticated',
      current_setting('test.member_b_uid'),
      format($q$SELECT public.admin_set_member_photo(%L::uuid, NULL)$q$, current_setting('test.member_a_id'))
    )
  $t$,
  '42501',
  NULL,
  'Member B cannot call admin_set_member_photo'
);
SELECT throws_ok(
  $t$
    SELECT pg_temp.query_text_as(
      'authenticated',
      current_setting('test.member_b_uid'),
      $q$SELECT public.admin_create_category('Bypass Cat')::text$q$
    )
  $t$,
  '42501',
  NULL,
  'Member B cannot call admin_create_category'
);
SELECT throws_ok(
  $t$
    SELECT pg_temp.query_text_as(
      'authenticated',
      current_setting('test.member_b_uid'),
      format($q$SELECT public.admin_get_category_members(%L::uuid)::text$q$, current_setting('test.active_cat_id'))
    )
  $t$,
  '42501',
  NULL,
  'Member B cannot call admin_get_category_members'
);
SELECT throws_ok(
  $t$
    SELECT pg_temp.query_text_as(
      'authenticated',
      current_setting('test.member_b_uid'),
      format($q$SELECT public.admin_update_member_profile(%L::uuid, 'Bypass', DATE '1996-05-10')::text$q$, current_setting('test.member_b_id'))
    )
  $t$,
  '42501',
  NULL,
  'Member B cannot call admin_update_member_profile'
);

-- ----------------------------------------------------------------------------
-- 5. Anonymous Visitor Checks
-- ----------------------------------------------------------------------------
SELECT throws_ok(
  $t$SELECT pg_temp.query_text_as('anon', NULL, 'SELECT count(*)::text FROM public.members')$t$,
  '42501',
  NULL,
  'anon lacks table permission on public.members'
);

SELECT is(
  pg_temp.query_text_as(
    'anon',
    NULL,
    format($q$SELECT count(*)::text FROM public.categories WHERE id = %L::uuid$q$, current_setting('test.inactive_cat_id'))
  ),
  '0',
  'anon cannot read inactive categories'
);

SELECT is(
  pg_temp.query_text_as(
    'anon',
    NULL,
    format($q$SELECT count(*)::text FROM public.categories WHERE id = %L::uuid$q$, current_setting('test.active_cat_id'))
  ),
  '1',
  'anon can read active categories'
);

SELECT throws_ok(
  $t$SELECT pg_temp.exec_count_as('anon', NULL, $q$INSERT INTO public.categories (name) VALUES ('Anon Cat')$q$)$t$,
  '42501',
  NULL,
  'anon cannot insert into public.categories'
);

SELECT throws_ok(
  $t$SELECT pg_temp.query_text_as('anon', NULL, $q$SELECT public.register_member('Anon User', DATE '1995-01-01')::text$q$)$t$,
  '42501',
  NULL,
  'anon cannot execute register_member'
);

-- ----------------------------------------------------------------------------
-- 6. Administrator Capabilities & Last-Admin Guard
-- ----------------------------------------------------------------------------
SELECT ok(
  pg_temp.query_text_as(
    'authenticated',
    current_setting('test.admin_uid'),
    format(
      $q$SELECT (count(*) >= 2)::text FROM public.members WHERE id IN (%L::uuid, %L::uuid)$q$,
      current_setting('test.member_a_id'),
      current_setting('test.member_b_id')
    )
  )::boolean,
  'Admin can read all member profiles'
);

SELECT is(
  pg_temp.query_text_as(
    'authenticated',
    current_setting('test.admin_uid'),
    format($q$SELECT public.set_member_role(%L::uuid, 'ADMIN')$q$, current_setting('test.member_a_uid'))
  ),
  'ADMIN',
  'Admin can promote Member A to ADMIN'
);

SELECT is(
  pg_temp.query_text_as(
    'authenticated',
    current_setting('test.admin_uid'),
    format($q$SELECT public.set_member_role(%L::uuid, 'MEMBER')$q$, current_setting('test.member_a_uid'))
  ),
  'MEMBER',
  'Admin can demote Member A back to MEMBER'
);

SELECT throws_ok(
  $t$
    SELECT pg_temp.query_text_as(
      'authenticated',
      current_setting('test.admin_uid'),
      format($q$SELECT public.set_member_role(%L::uuid, 'MEMBER')$q$, current_setting('test.admin_uid'))
    )
  $t$,
  'P0001',
  NULL,
  'Last remaining administrator cannot be demoted'
);

SELECT is(
  pg_temp.query_text_as(
    'authenticated',
    current_setting('test.admin_uid'),
    format($q$SELECT public.admin_set_member_photo(%L::uuid, NULL)$q$, current_setting('test.member_a_id'))
  ),
  NULL::text,
  'Admin can clear member photo path while keeping photo_locked=true'
);

-- Verify Member A still cannot re-upload after Admin cleared photo
SELECT throws_ok(
  $t$
    SELECT pg_temp.exec_count_as(
      'authenticated',
      current_setting('test.member_a_uid'),
      format(
        $q$INSERT INTO storage.objects (bucket_id, name, owner, metadata)
           VALUES ('member-photos', %L, %L::uuid, '{"mimetype":"image/webp"}'::jsonb)$q$,
        current_setting('test.member_a_id') || '/profile.webp',
        current_setting('test.member_a_uid')
      )
    )
  $t$,
  '42501',
  NULL,
  'Member A cannot re-upload photo after admin removed it'
);

-- Verify ADMIN direct inserts into member_social_links still enforce HTTPS/domain constraints
SELECT throws_ok(
  $t$
    SELECT pg_temp.exec_count_as(
      'authenticated',
      current_setting('test.admin_uid'),
      format(
        $q$INSERT INTO public.member_social_links (member_id, platform, url)
           VALUES (%L::uuid, 'Instagram', 'https://evil.example.com/phish')$q$,
        current_setting('test.member_a_id')
      )
    )
  $t$,
  '23514',
  NULL,
  'member_social_links rejects non-Instagram phishing HTTPS domain'
);

SELECT throws_ok(
  $t$
    SELECT pg_temp.exec_count_as(
      'authenticated',
      current_setting('test.admin_uid'),
      format(
        $q$INSERT INTO public.member_social_links (member_id, platform, url)
           VALUES (%L::uuid, 'Facebook', 'http://facebook.com/insecure')$q$,
        current_setting('test.member_a_id')
      )
    )
  $t$,
  '23514',
  NULL,
  'member_social_links rejects insecure http:// URL'
);

-- Category lifecycle, in-use deletion block & admin complete member editing
SELECT is(
  pg_temp.query_text_as(
    'authenticated',
    current_setting('test.admin_uid'),
    $q$SELECT (public.admin_create_category('  pgTAP   Created  '))->>'name'$q$
  ),
  'pgTAP Created',
  'Admin can create whitespace-normalized category via RPC'
);

SELECT throws_ok(
  $t$
    SELECT pg_temp.query_text_as(
      'authenticated',
      current_setting('test.admin_uid'),
      $q$SELECT public.admin_create_category('PGTAP CREATED')::text$q$
    )
  $t$,
  '23505',
  NULL,
  'Admin category creation blocks case-insensitive duplicate names'
);

SELECT throws_ok(
  $t$
    SELECT pg_temp.query_text_as(
      'authenticated',
      current_setting('test.admin_uid'),
      format(
        $q$SELECT public.register_member('Blocked Inactive', DATE '1997-01-01', NULL, '{}', '{}', '{}', ARRAY[%L::uuid])::text$q$,
        current_setting('test.inactive_cat_id')
      )
    )
  $t$,
  '22023',
  NULL,
  'register_member rejects inactive category selection'
);

SELECT throws_ok(
  $t$
    SELECT pg_temp.query_text_as(
      'authenticated',
      current_setting('test.admin_uid'),
      format($q$SELECT public.admin_delete_category(%L::uuid)::text$q$, current_setting('test.active_cat_id'))
    )
  $t$,
  'P0001',
  NULL,
  'admin_delete_category blocks deleting category assigned to members'
);

-- Deactivate active category -> existing assignment stays intact and may stay during admin edit
SELECT is(
  pg_temp.query_text_as(
    'authenticated',
    current_setting('test.admin_uid'),
    format($q$SELECT (public.admin_update_category(%L::uuid, NULL, false))->>'isActive'$q$, current_setting('test.active_cat_id'))
  ),
  'false',
  'Admin can deactivate an assigned category'
);

SELECT throws_ok(
  $t$
    SELECT pg_temp.query_text_as(
      'authenticated',
      current_setting('test.admin_uid'),
      format(
        $q$SELECT public.admin_update_member_profile(%L::uuid, 'pgTAP A Edited', DATE '1996-05-11', ARRAY[%L::uuid], '{}', '{}', NULL)::text$q$,
        current_setting('test.member_a_id'),
        current_setting('test.inactive_cat_id')
      )
    )
  $t$,
  '22023',
  NULL,
  'admin_update_member_profile blocks newly adding an unassigned inactive category'
);

SELECT is(
  pg_temp.query_text_as(
    'authenticated',
    current_setting('test.admin_uid'),
    format(
      $q$SELECT public.admin_update_member_profile(%L::uuid, 'pgTAP A Edited', DATE '1996-05-11', ARRAY[%L::uuid], ARRAY['https://instagram.com/pgtap.edited'], '{}', NULL)::text$q$,
      current_setting('test.member_a_id'),
      current_setting('test.active_cat_id')
    )
  ),
  current_setting('test.member_a_id'),
  'admin_update_member_profile preserves already-assigned deactivated category'
);

SELECT is(
  pg_temp.query_text_as(
    'authenticated',
    current_setting('test.admin_uid'),
    format(
      $q$SELECT public.admin_update_member_profile(%L::uuid, 'pgTAP A Unassigned', DATE '1996-05-11', ARRAY[]::uuid[], '{}', '{}', NULL)::text$q$,
      current_setting('test.member_a_id')
    )
  ),
  current_setting('test.member_a_id'),
  'admin_update_member_profile can unassign categories from member'
);

SELECT is(
  pg_temp.query_text_as(
    'authenticated',
    current_setting('test.admin_uid'),
    format($q$SELECT public.admin_delete_category(%L::uuid)::text$q$, current_setting('test.active_cat_id'))
  ),
  'true',
  'admin_delete_category succeeds once member assignments are removed'
);

SELECT * FROM finish();

ROLLBACK;
