-- ============================================================================
-- Srijon Sondhani — PostgreSQL / Supabase RLS & Storage Security Verification
-- Run inside Supabase SQL Editor after applying migrations 001 through 005.
-- Runs inside a transaction and rolls back cleanly at the end.
-- ============================================================================

BEGIN;

DO $$
DECLARE
  v_admin_id UUID := gen_random_uuid();
  v_member_a_id UUID := gen_random_uuid();
  v_member_b_id UUID := gen_random_uuid();
  v_member_a_row UUID;
  v_member_b_row UUID;
  v_active_cat_id UUID;
  v_inactive_cat_id UUID;
  v_created_cat JSONB;
  v_count INTEGER;
  v_raised BOOLEAN;
BEGIN
  -- 1. Create synthetic auth users (trigger auto-inserts MEMBER in user_roles)
  INSERT INTO auth.users (id, instance_id, aud, role, email, encrypted_password, email_confirmed_at, raw_app_meta_data, raw_user_meta_data, created_at, updated_at)
  VALUES
    (v_admin_id, '00000000-0000-0000-0000-000000000000', 'authenticated', 'authenticated', 'rls-admin@test.local', 'hash', now(), '{}', '{}', now(), now()),
    (v_member_a_id, '00000000-0000-0000-0000-000000000000', 'authenticated', 'authenticated', 'rls-a@test.local', 'hash', now(), '{}', '{}', now(), now()),
    (v_member_b_id, '00000000-0000-0000-0000-000000000000', 'authenticated', 'authenticated', 'rls-b@test.local', 'hash', now(), '{}', '{}', now(), now());

  UPDATE public.user_roles SET role = 'ADMIN' WHERE user_id = v_admin_id;

  INSERT INTO public.categories (name, is_active)
  VALUES ('RLS Active Verification', true)
  RETURNING id INTO v_active_cat_id;

  INSERT INTO public.categories (name, is_active)
  VALUES ('RLS Inactive Verification', false)
  RETURNING id INTO v_inactive_cat_id;

  INSERT INTO public.members (auth_user_id, full_name, date_of_birth)
  VALUES (v_member_a_id, 'RLS Member A', DATE '1996-03-15')
  RETURNING id INTO v_member_a_row;

  INSERT INTO public.members (auth_user_id, full_name, date_of_birth)
  VALUES (v_member_b_id, 'RLS Member B', DATE '1998-09-20')
  RETURNING id INTO v_member_b_row;

  INSERT INTO public.member_categories (member_id, category_id)
  VALUES (v_member_b_row, v_active_cat_id);

  INSERT INTO public.member_contributions (member_id, contribution)
  VALUES (v_member_b_row, 'Member B private contribution');

  -- 2. ANON has no privileges on private tables & sees only active categories
  SET LOCAL ROLE anon;
  v_raised := false;
  BEGIN
    SELECT count(*) INTO v_count FROM public.members WHERE id IN (v_member_a_row, v_member_b_row);
    IF v_count <> 0 THEN
      RAISE EXCEPTION 'SECURITY FAIL: anon could read % member rows', v_count;
    END IF;
  EXCEPTION WHEN insufficient_privilege THEN
    v_raised := true;
  END;
  SELECT count(*) INTO v_count FROM public.categories WHERE id = v_inactive_cat_id;
  IF v_count <> 0 THEN
    RAISE EXCEPTION 'SECURITY FAIL: anon could see inactive categories';
  END IF;
  SELECT count(*) INTO v_count FROM public.categories WHERE id = v_active_cat_id;
  IF v_count <> 1 THEN
    RAISE EXCEPTION 'FUNCTIONAL FAIL: anon could not read active categories';
  END IF;
  RESET ROLE;

  -- 3. MEMBER A isolation & Storage RLS tests
  SET LOCAL ROLE authenticated;
  PERFORM set_config('request.jwt.claims', json_build_object('sub', v_member_a_id::text, 'role', 'authenticated')::text, true);

  -- Member A can read ONLY own row
  SELECT count(*) INTO v_count FROM public.members WHERE id IN (v_member_a_row, v_member_b_row);
  IF v_count <> 1 THEN
    RAISE EXCEPTION 'SECURITY FAIL: Member A saw % rows (expected 1)', v_count;
  END IF;

  -- Member A cannot read Member B contributions or category assignments
  SELECT count(*) INTO v_count FROM public.member_contributions WHERE member_id = v_member_b_row;
  IF v_count <> 0 THEN
    RAISE EXCEPTION 'SECURITY FAIL: Member A read Member B contributions';
  END IF;

  SELECT count(*) INTO v_count FROM public.member_categories WHERE member_id = v_member_b_row;
  IF v_count <> 0 THEN
    RAISE EXCEPTION 'SECURITY FAIL: Member A read Member B categories';
  END IF;

  -- Member A CANNOT directly write to member_social_links or member_categories after registration (Migration 005 ADMIN-only)
  v_raised := false;
  BEGIN
    INSERT INTO public.member_social_links (member_id, platform, url)
    VALUES (v_member_a_row, 'Instagram', 'https://instagram.com/direct.bypass');
  EXCEPTION WHEN insufficient_privilege THEN
    v_raised := true;
  END;
  IF NOT v_raised THEN
    RAISE EXCEPTION 'SECURITY FAIL: Member A wrote directly to member_social_links';
  END IF;

  v_raised := false;
  BEGIN
    INSERT INTO public.member_categories (member_id, category_id)
    VALUES (v_member_a_row, v_active_cat_id);
  EXCEPTION WHEN insufficient_privilege THEN
    v_raised := true;
  END;
  IF NOT v_raised THEN
    RAISE EXCEPTION 'SECURITY FAIL: Member A wrote directly to member_categories';
  END IF;

  v_raised := false;
  BEGIN
    PERFORM public.admin_create_category('Unauthorized Category');
  EXCEPTION WHEN insufficient_privilege THEN
    v_raised := true;
  END;
  IF NOT v_raised THEN
    RAISE EXCEPTION 'SECURITY FAIL: Member A executed admin_create_category';
  END IF;

  v_raised := false;
  BEGIN
    PERFORM public.admin_get_category_members(v_active_cat_id);
  EXCEPTION WHEN insufficient_privilege THEN
    v_raised := true;
  END;
  IF NOT v_raised THEN
    RAISE EXCEPTION 'SECURITY FAIL: Member A executed admin_get_category_members';
  END IF;

  v_raised := false;
  BEGIN
    PERFORM public.admin_update_member_profile(v_member_a_row, 'Bypass Name', DATE '1996-03-15');
  EXCEPTION WHEN insufficient_privilege THEN
    v_raised := true;
  END;
  IF NOT v_raised THEN
    RAISE EXCEPTION 'SECURITY FAIL: Member A executed admin_update_member_profile';
  END IF;

  -- Member A can upload initial {member_a_uuid}/profile.webp ONCE
  INSERT INTO storage.objects (bucket_id, name, owner, metadata)
  VALUES ('member-photos', v_member_a_row::text || '/profile.webp', v_member_a_id, '{"mimetype":"image/webp"}'::jsonb);

  IF public.set_initial_member_photo(v_member_a_row, v_member_a_row::text || '/profile.webp') <> (v_member_a_row::text || '/profile.webp') THEN
    RAISE EXCEPTION 'FUNCTIONAL FAIL: Member A could not set initial photo path';
  END IF;

  -- Member A CANNOT set initial photo a second time or clear profile_photo_url
  UPDATE public.members SET profile_photo_url = NULL WHERE id = v_member_a_row;
  GET DIAGNOSTICS v_count = ROW_COUNT;
  IF v_count <> 0 THEN
    RAISE EXCEPTION 'SECURITY FAIL: Member A cleared own profile_photo_url';
  END IF;

  v_raised := false;
  BEGIN
    PERFORM public.set_initial_member_photo(v_member_a_row, v_member_a_row::text || '/profile.webp');
  EXCEPTION WHEN insufficient_privilege THEN
    v_raised := true;
  END;
  IF NOT v_raised THEN
    RAISE EXCEPTION 'SECURITY FAIL: Member A overwrote photo via set_initial_member_photo';
  END IF;

  -- Member A CANNOT update or delete Storage object after registration
  UPDATE storage.objects SET name = name WHERE bucket_id = 'member-photos' AND name = v_member_a_row::text || '/profile.webp';
  GET DIAGNOSTICS v_count = ROW_COUNT;
  IF v_count <> 0 THEN
    RAISE EXCEPTION 'SECURITY FAIL: Member A updated own storage object';
  END IF;

  -- Verify Storage DELETE policy is strictly ADMIN-only (direct SQL DELETE blocked by Supabase storage.protect_delete; live HTTP Storage API tested by npm run verify:supabase)
  IF NOT EXISTS (
    SELECT 1 FROM pg_policies
    WHERE schemaname = 'storage'
      AND tablename = 'objects'
      AND policyname = 'member_photos_delete_admin_only'
      AND cmd = 'DELETE'
      AND 'authenticated' = ANY(roles::text[])
      AND qual ~ 'is_admin\(\)'
      AND qual !~ 'auth\.uid'
  ) THEN
    RAISE EXCEPTION 'SECURITY FAIL: member_photos_delete_admin_only policy missing or overly permissive';
  END IF;

  -- Member A CANNOT upload into Member B's folder
  v_raised := false;
  BEGIN
    INSERT INTO storage.objects (bucket_id, name, owner, metadata)
    VALUES ('member-photos', v_member_b_row::text || '/profile.webp', v_member_a_id, '{"mimetype":"image/webp"}'::jsonb);
  EXCEPTION WHEN insufficient_privilege THEN
    v_raised := true;
  END;
  IF NOT v_raised THEN
    RAISE EXCEPTION 'SECURITY FAIL: Member A uploaded into Member B folder';
  END IF;

  -- Member A cannot self-promote or execute admin RPCs
  v_raised := false;
  BEGIN
    PERFORM public.set_member_role(v_member_a_id, 'ADMIN');
  EXCEPTION WHEN insufficient_privilege THEN
    v_raised := true;
  END;
  IF NOT v_raised THEN
    RAISE EXCEPTION 'SECURITY FAIL: Member A executed set_member_role';
  END;

  v_raised := false;
  BEGIN
    PERFORM public.admin_set_member_photo(v_member_a_row, NULL);
  EXCEPTION WHEN insufficient_privilege THEN
    v_raised := true;
  END;
  IF NOT v_raised THEN
    RAISE EXCEPTION 'SECURITY FAIL: Member A executed admin_set_member_photo';
  END;
  RESET ROLE;

  -- 4. ADMIN verification: replace/delete photo, promote/demote, last-admin block
  SET LOCAL ROLE authenticated;
  PERFORM set_config('request.jwt.claims', json_build_object('sub', v_admin_id::text, 'role', 'authenticated')::text, true);

  SELECT count(*) INTO v_count FROM public.members WHERE id IN (v_member_a_row, v_member_b_row);
  IF v_count <> 2 THEN
    RAISE EXCEPTION 'FUNCTIONAL FAIL: Admin saw % rows (expected 2)', v_count;
  END IF;

  -- Storage HTTP object deletion is verified via Supabase Storage API in scripts/verify-supabase-security.mjs

  IF public.admin_set_member_photo(v_member_a_row, NULL) IS NOT NULL THEN
    RAISE EXCEPTION 'FUNCTIONAL FAIL: Admin could not clear profile_photo_url';
  END IF;

  -- Verify Member A STILL cannot re-upload after Admin cleared photo
  RESET ROLE;
  SET LOCAL ROLE authenticated;
  PERFORM set_config('request.jwt.claims', json_build_object('sub', v_member_a_id::text, 'role', 'authenticated')::text, true);
  v_raised := false;
  BEGIN
    INSERT INTO storage.objects (bucket_id, name, owner, metadata)
    VALUES ('member-photos', v_member_a_row::text || '/profile.webp', v_member_a_id, '{"mimetype":"image/webp"}'::jsonb);
  EXCEPTION WHEN insufficient_privilege THEN
    v_raised := true;
  END;
  IF NOT v_raised THEN
    RAISE EXCEPTION 'SECURITY FAIL: Member A re-uploaded photo after admin deleted it';
  END IF;
  RESET ROLE;

  SET LOCAL ROLE authenticated;
  PERFORM set_config('request.jwt.claims', json_build_object('sub', v_admin_id::text, 'role', 'authenticated')::text, true);

  IF public.set_member_role(v_member_a_id, 'ADMIN') <> 'ADMIN' THEN
    RAISE EXCEPTION 'FUNCTIONAL FAIL: Admin could not promote Member A';
  END IF;
  IF public.set_member_role(v_member_a_id, 'MEMBER') <> 'MEMBER' THEN
    RAISE EXCEPTION 'FUNCTIONAL FAIL: Admin could not demote Member A';
  END IF;

  -- Social link DB constraints enforced even for ADMIN inserts
  v_raised := false;
  BEGIN
    INSERT INTO public.member_social_links (member_id, platform, url)
    VALUES (v_member_a_row, 'Instagram', 'https://evil-phishing.example.com/test');
  EXCEPTION WHEN check_violation THEN
    v_raised := true;
  END;
  IF NOT v_raised THEN
    RAISE EXCEPTION 'SECURITY FAIL: Non-Instagram URL allowed in member_social_links';
  END IF;

  v_raised := false;
  BEGIN
    INSERT INTO public.member_social_links (member_id, platform, url)
    VALUES (v_member_a_row, 'Facebook', 'http://facebook.com/insecure');
  EXCEPTION WHEN check_violation THEN
    v_raised := true;
  END;
  IF NOT v_raised THEN
    RAISE EXCEPTION 'SECURITY FAIL: Insecure http:// URL allowed in member_social_links';
  END IF;

  -- Category management, in-use delete block & complete member edit
  v_created_cat := public.admin_create_category('  RLS  Temp  Cat ');
  IF v_created_cat->>'name' <> 'RLS Temp Cat' THEN
    RAISE EXCEPTION 'FUNCTIONAL FAIL: Category whitespace normalization failed';
  END IF;

  v_raised := false;
  BEGIN
    PERFORM public.admin_delete_category(v_active_cat_id);
  EXCEPTION WHEN raise_exception THEN
    v_raised := true;
  END;
  IF NOT v_raised THEN
    RAISE EXCEPTION 'SECURITY FAIL: In-use category deletion was not blocked';
  END IF;

  -- Cannot newly assign an unassigned inactive category via admin_update_member_profile
  v_raised := false;
  BEGIN
    PERFORM public.admin_update_member_profile(
      v_member_a_row,
      'RLS Member A Updated',
      DATE '1996-03-15',
      ARRAY[v_inactive_cat_id],
      '{}',
      '{}',
      NULL
    );
  EXCEPTION WHEN invalid_parameter_value THEN
    v_raised := true;
  END;
  IF NOT v_raised THEN
    RAISE EXCEPTION 'SECURITY FAIL: Unassigned inactive category allowed in member edit';
  END IF;

  PERFORM public.admin_update_member_profile(
    v_member_a_row,
    'RLS Member A Updated',
    DATE '1996-03-16',
    ARRAY[v_active_cat_id],
    ARRAY['https://instagram.com/rls.updated'],
    ARRAY['https://facebook.com/rls.updated'],
    NULL
  );

  IF NOT public.admin_delete_category((v_created_cat->>'id')::uuid) THEN
    RAISE EXCEPTION 'FUNCTIONAL FAIL: Unused category deletion failed';
  END IF;

  -- Verify last-administrator protection
  RESET ROLE;
  UPDATE public.user_roles SET role = 'MEMBER' WHERE role = 'ADMIN' AND user_id <> v_admin_id;
  SET LOCAL ROLE authenticated;
  PERFORM set_config('request.jwt.claims', json_build_object('sub', v_admin_id::text, 'role', 'authenticated')::text, true);
  v_raised := false;
  BEGIN
    PERFORM public.set_member_role(v_admin_id, 'MEMBER');
  EXCEPTION WHEN raise_exception THEN
    v_raised := true;
  END;
  IF NOT v_raised THEN
    RAISE EXCEPTION 'SECURITY FAIL: Last administrator was demoted';
  END IF;
  RESET ROLE;

  RAISE NOTICE 'ALL RLS AND STORAGE SECURITY CHECKS (001-005) PASSED';
END
$$;

ROLLBACK;
