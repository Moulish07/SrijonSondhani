-- ============================================================================
-- Srijon Sondhani (সৃজন সন্ধানী) — Members Portal (Phase 1)
-- Migration 002: Non-Recursive RLS Policies, Auth Triggers, RPCs & Storage
-- ============================================================================

-- 1. Automatic Default Role Assignment Trigger -------------------------------
-- Guarantees every newly registered Supabase Auth user receives MEMBER.
-- Clients can never supply or self-assign ADMIN during signup.
CREATE OR REPLACE FUNCTION public.handle_new_auth_user()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  INSERT INTO public.user_roles (user_id, role)
  VALUES (NEW.id, 'MEMBER')
  ON CONFLICT (user_id) DO NOTHING;
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS on_auth_user_created ON auth.users;
CREATE TRIGGER on_auth_user_created
  AFTER INSERT ON auth.users
  FOR EACH ROW
  EXECUTE FUNCTION public.handle_new_auth_user();

-- 2. Non-Recursive Role Checking Helpers -------------------------------------
-- SECURITY DEFINER avoids 42P17 infinite recursion when user_roles RLS policies
-- inspect roles. Parameterless functions always evaluate auth.uid() directly,
-- preventing callers from probing other users' roles.
CREATE OR REPLACE FUNCTION public.is_admin()
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM public.user_roles
    WHERE user_id = auth.uid()
      AND role = 'ADMIN'
  );
$$;

CREATE OR REPLACE FUNCTION public.current_user_role()
RETURNS TEXT
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT COALESCE(
    (SELECT role FROM public.user_roles WHERE user_id = auth.uid()),
    'MEMBER'
  );
$$;

REVOKE ALL ON FUNCTION public.is_admin() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.is_admin() TO anon, authenticated;

REVOKE ALL ON FUNCTION public.current_user_role() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.current_user_role() TO authenticated;

-- 3. Enable Row Level Security -----------------------------------------------
ALTER TABLE public.members ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.member_contributions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.member_social_links ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.user_roles ENABLE ROW LEVEL SECURITY;

-- 4. Table RLS Policies ------------------------------------------------------

-- user_roles:
-- - Authenticated user may read ONLY their own role row; admins may read all.
-- - Direct INSERT / UPDATE / DELETE from anon/authenticated clients are blocked.
DROP POLICY IF EXISTS "user_roles_select_own_or_admin" ON public.user_roles;
CREATE POLICY "user_roles_select_own_or_admin"
  ON public.user_roles
  FOR SELECT
  TO authenticated
  USING (user_id = auth.uid() OR public.is_admin());

-- members:
-- - Anonymous visitors (anon) have ZERO SELECT/UPDATE/DELETE access.
-- - Normal members can read/insert/update ONLY their own row.
-- - Admins can read/update/delete all member rows.
DROP POLICY IF EXISTS "members_select_own_or_admin" ON public.members;
CREATE POLICY "members_select_own_or_admin"
  ON public.members
  FOR SELECT
  TO authenticated
  USING (public.is_admin() OR auth_user_id = auth.uid());

DROP POLICY IF EXISTS "members_insert_self_only" ON public.members;
CREATE POLICY "members_insert_self_only"
  ON public.members
  FOR INSERT
  TO authenticated
  WITH CHECK (auth.uid() IS NOT NULL AND auth_user_id = auth.uid());

DROP POLICY IF EXISTS "members_update_own_or_admin" ON public.members;
CREATE POLICY "members_update_own_or_admin"
  ON public.members
  FOR UPDATE
  TO authenticated
  USING (public.is_admin() OR auth_user_id = auth.uid())
  WITH CHECK (public.is_admin() OR auth_user_id = auth.uid());

DROP POLICY IF EXISTS "members_delete_admin_only" ON public.members;
CREATE POLICY "members_delete_admin_only"
  ON public.members
  FOR DELETE
  TO authenticated
  USING (public.is_admin());

-- member_contributions:
DROP POLICY IF EXISTS "contributions_select_own_or_admin" ON public.member_contributions;
CREATE POLICY "contributions_select_own_or_admin"
  ON public.member_contributions
  FOR SELECT
  TO authenticated
  USING (
    public.is_admin()
    OR EXISTS (
      SELECT 1 FROM public.members m
      WHERE m.id = member_id AND m.auth_user_id = auth.uid()
    )
  );

DROP POLICY IF EXISTS "contributions_insert_own_or_admin" ON public.member_contributions;
CREATE POLICY "contributions_insert_own_or_admin"
  ON public.member_contributions
  FOR INSERT
  TO authenticated
  WITH CHECK (
    public.is_admin()
    OR EXISTS (
      SELECT 1 FROM public.members m
      WHERE m.id = member_id AND m.auth_user_id = auth.uid()
    )
  );

DROP POLICY IF EXISTS "contributions_update_own_or_admin" ON public.member_contributions;
CREATE POLICY "contributions_update_own_or_admin"
  ON public.member_contributions
  FOR UPDATE
  TO authenticated
  USING (
    public.is_admin()
    OR EXISTS (
      SELECT 1 FROM public.members m
      WHERE m.id = member_id AND m.auth_user_id = auth.uid()
    )
  )
  WITH CHECK (
    public.is_admin()
    OR EXISTS (
      SELECT 1 FROM public.members m
      WHERE m.id = member_id AND m.auth_user_id = auth.uid()
    )
  );

DROP POLICY IF EXISTS "contributions_delete_own_or_admin" ON public.member_contributions;
CREATE POLICY "contributions_delete_own_or_admin"
  ON public.member_contributions
  FOR DELETE
  TO authenticated
  USING (
    public.is_admin()
    OR EXISTS (
      SELECT 1 FROM public.members m
      WHERE m.id = member_id AND m.auth_user_id = auth.uid()
    )
  );

-- member_social_links:
DROP POLICY IF EXISTS "social_links_select_own_or_admin" ON public.member_social_links;
CREATE POLICY "social_links_select_own_or_admin"
  ON public.member_social_links
  FOR SELECT
  TO authenticated
  USING (
    public.is_admin()
    OR EXISTS (
      SELECT 1 FROM public.members m
      WHERE m.id = member_id AND m.auth_user_id = auth.uid()
    )
  );

DROP POLICY IF EXISTS "social_links_insert_own_or_admin" ON public.member_social_links;
CREATE POLICY "social_links_insert_own_or_admin"
  ON public.member_social_links
  FOR INSERT
  TO authenticated
  WITH CHECK (
    public.is_admin()
    OR EXISTS (
      SELECT 1 FROM public.members m
      WHERE m.id = member_id AND m.auth_user_id = auth.uid()
    )
  );

DROP POLICY IF EXISTS "social_links_update_own_or_admin" ON public.member_social_links;
CREATE POLICY "social_links_update_own_or_admin"
  ON public.member_social_links
  FOR UPDATE
  TO authenticated
  USING (
    public.is_admin()
    OR EXISTS (
      SELECT 1 FROM public.members m
      WHERE m.id = member_id AND m.auth_user_id = auth.uid()
    )
  )
  WITH CHECK (
    public.is_admin()
    OR EXISTS (
      SELECT 1 FROM public.members m
      WHERE m.id = member_id AND m.auth_user_id = auth.uid()
    )
  );

DROP POLICY IF EXISTS "social_links_delete_own_or_admin" ON public.member_social_links;
CREATE POLICY "social_links_delete_own_or_admin"
  ON public.member_social_links
  FOR DELETE
  TO authenticated
  USING (
    public.is_admin()
    OR EXISTS (
      SELECT 1 FROM public.members m
      WHERE m.id = member_id AND m.auth_user_id = auth.uid()
    )
  );

-- 5. Protected RPC Functions -------------------------------------------------

-- Atomic self-registration RPC for authenticated sessions
CREATE OR REPLACE FUNCTION public.register_member(
  p_full_name TEXT,
  p_date_of_birth DATE,
  p_profile_photo_url TEXT DEFAULT NULL,
  p_contributions TEXT[] DEFAULT '{}',
  p_instagram_links TEXT[] DEFAULT '{}',
  p_facebook_links TEXT[] DEFAULT '{}'
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid UUID := auth.uid();
  v_member_id UUID;
  v_item TEXT;
  v_idx INTEGER;
  v_trimmed TEXT;
BEGIN
  IF v_uid IS NULL THEN
    RAISE EXCEPTION 'Authentication required to register'
      USING ERRCODE = '42501';
  END IF;

  IF EXISTS (SELECT 1 FROM public.members WHERE auth_user_id = v_uid) THEN
    RAISE EXCEPTION 'This authenticated account is already registered'
      USING ERRCODE = '23505';
  END IF;

  v_trimmed := trim(COALESCE(p_full_name, ''));
  IF char_length(v_trimmed) < 2 OR char_length(v_trimmed) > 120 THEN
    RAISE EXCEPTION 'Full name must be between 2 and 120 characters'
      USING ERRCODE = '22023';
  END IF;

  IF p_date_of_birth IS NULL OR p_date_of_birth > CURRENT_DATE OR p_date_of_birth < DATE '1900-01-01' THEN
    RAISE EXCEPTION 'Valid past date of birth is required'
      USING ERRCODE = '22023';
  END IF;

  IF p_profile_photo_url IS NOT NULL AND trim(p_profile_photo_url) <> '' THEN
    IF left(p_profile_photo_url, char_length(v_uid::text) + 1) <> (v_uid::text || '/') THEN
      RAISE EXCEPTION 'Invalid photo storage path'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  INSERT INTO public.members (auth_user_id, full_name, date_of_birth, profile_photo_url)
  VALUES (v_uid, v_trimmed, p_date_of_birth, NULLIF(trim(COALESCE(p_profile_photo_url, '')), ''))
  RETURNING id INTO v_member_id;

  IF p_contributions IS NOT NULL THEN
    v_idx := 0;
    FOREACH v_item IN ARRAY p_contributions LOOP
      v_trimmed := trim(COALESCE(v_item, ''));
      IF v_trimmed <> '' THEN
        INSERT INTO public.member_contributions (member_id, contribution, sort_order)
        VALUES (v_member_id, v_trimmed, v_idx);
        v_idx := v_idx + 1;
      END IF;
    END LOOP;
  END IF;

  IF p_instagram_links IS NOT NULL THEN
    v_idx := 0;
    FOREACH v_item IN ARRAY p_instagram_links LOOP
      v_trimmed := trim(COALESCE(v_item, ''));
      IF v_trimmed <> '' THEN
        IF v_trimmed !~* '^https?://(www\.)?(instagram\.com|instagr\.am)(/|$)' THEN
          RAISE EXCEPTION 'Invalid Instagram URL: %', v_trimmed USING ERRCODE = '22023';
        END IF;
        INSERT INTO public.member_social_links (member_id, platform, url, sort_order)
        VALUES (v_member_id, 'Instagram', v_trimmed, v_idx);
        v_idx := v_idx + 1;
      END IF;
    END LOOP;
  END IF;

  IF p_facebook_links IS NOT NULL THEN
    v_idx := 0;
    FOREACH v_item IN ARRAY p_facebook_links LOOP
      v_trimmed := trim(COALESCE(v_item, ''));
      IF v_trimmed <> '' THEN
        IF v_trimmed !~* '^https?://(www\.|m\.)?(facebook\.com|fb\.com)(/|$)' THEN
          RAISE EXCEPTION 'Invalid Facebook URL: %', v_trimmed USING ERRCODE = '22023';
        END IF;
        INSERT INTO public.member_social_links (member_id, platform, url, sort_order)
        VALUES (v_member_id, 'Facebook', v_trimmed, v_idx);
        v_idx := v_idx + 1;
      END IF;
    END LOOP;
  END IF;

  RETURN v_member_id;
END;
$$;

REVOKE ALL ON FUNCTION public.register_member(TEXT, DATE, TEXT, TEXT[], TEXT[], TEXT[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.register_member(TEXT, DATE, TEXT, TEXT[], TEXT[], TEXT[]) TO authenticated;

-- Admin-only role promotion/demotion RPC with concurrency-safe last-admin lock
CREATE OR REPLACE FUNCTION public.set_member_role(
  p_target_user_id UUID,
  p_new_role TEXT
)
RETURNS TEXT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_current_role TEXT;
  v_admin_count INTEGER;
BEGIN
  IF NOT public.is_admin() THEN
    RAISE EXCEPTION 'Administrator privileges required'
      USING ERRCODE = '42501';
  END IF;

  IF p_new_role NOT IN ('MEMBER', 'ADMIN') THEN
    RAISE EXCEPTION 'Invalid role: %', p_new_role
      USING ERRCODE = '22023';
  END IF;

  SELECT role INTO v_current_role
  FROM public.user_roles
  WHERE user_id = p_target_user_id
  FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Target user not found'
      USING ERRCODE = 'P0002';
  END IF;

  IF v_current_role = 'ADMIN' AND p_new_role = 'MEMBER' THEN
    PERFORM user_id
    FROM public.user_roles
    WHERE role = 'ADMIN'
    FOR UPDATE;

    SELECT count(*)::INTEGER INTO v_admin_count
    FROM public.user_roles
    WHERE role = 'ADMIN';

    IF v_admin_count <= 1 THEN
      RAISE EXCEPTION 'Cannot remove the last administrator account'
        USING ERRCODE = 'P0001';
    END IF;
  END IF;

  UPDATE public.user_roles
  SET role = p_new_role
  WHERE user_id = p_target_user_id;

  RETURN p_new_role;
END;
$$;

REVOKE ALL ON FUNCTION public.set_member_role(UUID, TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.set_member_role(UUID, TEXT) TO authenticated;

-- Admin dashboard overview RPC (strictly protected by is_admin())
CREATE OR REPLACE FUNCTION public.get_admin_dashboard_overview()
RETURNS JSONB
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_total_admins INTEGER;
  v_total_members INTEGER;
  v_total_contributions INTEGER;
  v_members JSONB;
BEGIN
  IF NOT public.is_admin() THEN
    RAISE EXCEPTION 'Administrator privileges required'
      USING ERRCODE = '42501';
  END IF;

  SELECT count(*)::INTEGER INTO v_total_admins
  FROM public.user_roles
  WHERE role = 'ADMIN';

  SELECT count(*)::INTEGER INTO v_total_members
  FROM public.members;

  SELECT count(*)::INTEGER INTO v_total_contributions
  FROM public.member_contributions;

  SELECT COALESCE(
    jsonb_agg(
      jsonb_build_object(
        'id', m.id,
        'auth_user_id', m.auth_user_id,
        'full_name', m.full_name,
        'date_of_birth', m.date_of_birth,
        'profile_photo_url', m.profile_photo_url,
        'role', COALESCE(ur.role, 'MEMBER'),
        'created_at', m.created_at
      )
      ORDER BY m.created_at DESC, m.full_name ASC
    ),
    '[]'::jsonb
  ) INTO v_members
  FROM public.members m
  LEFT JOIN public.user_roles ur ON ur.user_id = m.auth_user_id;

  RETURN jsonb_build_object(
    'totalMembers', v_total_members,
    'totalAdmins', v_total_admins,
    'totalContributions', v_total_contributions,
    'members', v_members
  );
END;
$$;

REVOKE ALL ON FUNCTION public.get_admin_dashboard_overview() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.get_admin_dashboard_overview() TO authenticated;

-- 6. Private Storage Bucket & Policies (member-photos) ----------------------
INSERT INTO storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
VALUES (
  'member-photos',
  'member-photos',
  false,
  5242880,
  ARRAY['image/jpeg', 'image/png', 'image/webp']
)
ON CONFLICT (id) DO NOTHING;

DROP POLICY IF EXISTS "member_photos_upload_own_folder" ON storage.objects;
CREATE POLICY "member_photos_upload_own_folder"
  ON storage.objects
  FOR INSERT
  TO authenticated
  WITH CHECK (
    bucket_id = 'member-photos'
    AND (storage.foldername(name))[1] = auth.uid()::text
  );

DROP POLICY IF EXISTS "member_photos_select_admin_or_owner" ON storage.objects;
CREATE POLICY "member_photos_select_admin_or_owner"
  ON storage.objects
  FOR SELECT
  TO authenticated
  USING (
    bucket_id = 'member-photos'
    AND (
      public.is_admin()
      OR (storage.foldername(name))[1] = auth.uid()::text
    )
  );

DROP POLICY IF EXISTS "member_photos_update_admin_or_owner" ON storage.objects;
CREATE POLICY "member_photos_update_admin_or_owner"
  ON storage.objects
  FOR UPDATE
  TO authenticated
  USING (
    bucket_id = 'member-photos'
    AND (
      public.is_admin()
      OR (storage.foldername(name))[1] = auth.uid()::text
    )
  )
  WITH CHECK (
    bucket_id = 'member-photos'
    AND (
      public.is_admin()
      OR (storage.foldername(name))[1] = auth.uid()::text
    )
  );

DROP POLICY IF EXISTS "member_photos_delete_admin_or_owner" ON storage.objects;
CREATE POLICY "member_photos_delete_admin_or_owner"
  ON storage.objects
  FOR DELETE
  TO authenticated
  USING (
    bucket_id = 'member-photos'
    AND (
      public.is_admin()
      OR (storage.foldername(name))[1] = auth.uid()::text
    )
  );
