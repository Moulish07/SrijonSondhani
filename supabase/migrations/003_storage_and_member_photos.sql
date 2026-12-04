-- ============================================================================
-- Srijon Sondhani (সৃজন সন্ধানী) — Members Portal (Final Release Phase)
-- Migration 003: Member-UUID Storage Folder Structure & Strict Photo RLS
-- ============================================================================

-- 1. Tighten members UPDATE policy -------------------------------------------
-- Normal members must NOT be able to clear/overwrite profile_photo_url directly
-- via PostgREST after registration. Only ADMINs can update member records;
-- initial photo assignment happens once via set_initial_member_photo() RPC.
DROP POLICY IF EXISTS "members_update_own_or_admin" ON public.members;
DROP POLICY IF EXISTS "members_update_admin_only" ON public.members;
CREATE POLICY "members_update_admin_only"
  ON public.members
  FOR UPDATE
  TO authenticated
  USING (public.is_admin())
  WITH CHECK (public.is_admin());

-- 2. Initial Member Photo Assignment RPC (Set-Once) --------------------------
-- Allows an authenticated member to record {member_uuid}/profile.webp ONCE
-- right after initial registration while profile_photo_url is still NULL.
CREATE OR REPLACE FUNCTION public.set_initial_member_photo(
  p_member_id UUID,
  p_photo_path TEXT
)
RETURNS TEXT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid UUID := auth.uid();
  v_member public.members%ROWTYPE;
  v_expected_path TEXT;
BEGIN
  IF v_uid IS NULL THEN
    RAISE EXCEPTION 'Authentication required'
      USING ERRCODE = '42501';
  END IF;

  SELECT * INTO v_member
  FROM public.members
  WHERE id = p_member_id
  FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Member record not found'
      USING ERRCODE = 'P0002';
  END IF;

  IF v_member.auth_user_id <> v_uid AND NOT public.is_admin() THEN
    RAISE EXCEPTION 'Cannot assign photo for another member'
      USING ERRCODE = '42501';
  END IF;

  IF v_member.profile_photo_url IS NOT NULL AND NOT public.is_admin() THEN
    RAISE EXCEPTION 'Initial profile photo is already set; only administrators may replace it'
      USING ERRCODE = '42501';
  END IF;

  v_expected_path := p_member_id::text || '/profile.webp';
  IF p_photo_path IS DISTINCT FROM v_expected_path THEN
    RAISE EXCEPTION 'Photo path must follow {member_uuid}/profile.webp'
      USING ERRCODE = '22023';
  END IF;

  UPDATE public.members
  SET profile_photo_url = v_expected_path,
      updated_at = now()
  WHERE id = p_member_id;

  RETURN v_expected_path;
END;
$$;

REVOKE ALL ON FUNCTION public.set_initial_member_photo(UUID, TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.set_initial_member_photo(UUID, TEXT) TO authenticated;

-- 3. Administrator Photo Management RPC --------------------------------------
-- Only ADMIN users can replace or remove a member's profile photo path.
CREATE OR REPLACE FUNCTION public.admin_set_member_photo(
  p_member_id UUID,
  p_photo_path TEXT DEFAULT NULL
)
RETURNS TEXT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_expected_path TEXT;
  v_clean_path TEXT;
BEGIN
  IF NOT public.is_admin() THEN
    RAISE EXCEPTION 'Administrator privileges required'
      USING ERRCODE = '42501';
  END IF;

  IF NOT EXISTS (SELECT 1 FROM public.members WHERE id = p_member_id) THEN
    RAISE EXCEPTION 'Member record not found'
      USING ERRCODE = 'P0002';
  END IF;

  v_clean_path := NULLIF(trim(COALESCE(p_photo_path, '')), '');
  IF v_clean_path IS NOT NULL THEN
    v_expected_path := p_member_id::text || '/profile.webp';
    IF v_clean_path IS DISTINCT FROM v_expected_path THEN
      RAISE EXCEPTION 'Photo path must follow {member_uuid}/profile.webp'
        USING ERRCODE = '22023';
    END IF;
  END IF;

  UPDATE public.members
  SET profile_photo_url = v_clean_path,
      updated_at = now()
  WHERE id = p_member_id;

  RETURN v_clean_path;
END;
$$;

REVOKE ALL ON FUNCTION public.admin_set_member_photo(UUID, TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.admin_set_member_photo(UUID, TEXT) TO authenticated;

-- 4. Update register_member RPC ----------------------------------------------
-- Ensures profile_photo_url (if passed directly) cannot point outside the
-- member's folder or another user's folder.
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

  INSERT INTO public.members (auth_user_id, full_name, date_of_birth, profile_photo_url)
  VALUES (v_uid, v_trimmed, p_date_of_birth, NULL)
  RETURNING id INTO v_member_id;

  IF p_profile_photo_url IS NOT NULL AND trim(p_profile_photo_url) <> '' THEN
    IF trim(p_profile_photo_url) <> (v_member_id::text || '/profile.webp') THEN
      RAISE EXCEPTION 'Photo path must match {member_uuid}/profile.webp'
        USING ERRCODE = '42501';
    END IF;
    UPDATE public.members
    SET profile_photo_url = trim(p_profile_photo_url)
    WHERE id = v_member_id;
  END IF;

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

-- 5. Private Storage Bucket Configuration & Strict Member-UUID RLS -----------
UPDATE storage.buckets
SET public = false,
    file_size_limit = 5242880,
    allowed_mime_types = ARRAY['image/webp', 'image/jpeg', 'image/png']
WHERE id = 'member-photos';

DROP POLICY IF EXISTS "member_photos_upload_own_folder" ON storage.objects;
DROP POLICY IF EXISTS "member_photos_insert_admin_or_initial_owner" ON storage.objects;
DROP POLICY IF EXISTS "member_photos_select_admin_or_owner" ON storage.objects;
DROP POLICY IF EXISTS "member_photos_update_admin_or_owner" ON storage.objects;
DROP POLICY IF EXISTS "member_photos_update_admin_only" ON storage.objects;
DROP POLICY IF EXISTS "member_photos_delete_admin_or_owner" ON storage.objects;
DROP POLICY IF EXISTS "member_photos_delete_admin_only" ON storage.objects;

-- SELECT: Admin can read all member photos; a member can read ONLY their own folder.
CREATE POLICY "member_photos_select_admin_or_owner"
  ON storage.objects
  FOR SELECT
  TO authenticated
  USING (
    bucket_id = 'member-photos'
    AND (
      public.is_admin()
      OR EXISTS (
        SELECT 1
        FROM public.members m
        WHERE m.id::text = (storage.foldername(name))[1]
          AND m.auth_user_id = auth.uid()
      )
    )
  );

-- INSERT:
-- - Admins can upload/manage photos in any member folder.
-- - Normal members can upload ONLY once during initial registration into
--   their own {member_uuid}/profile.webp while members.profile_photo_url IS NULL.
CREATE POLICY "member_photos_insert_admin_or_initial_owner"
  ON storage.objects
  FOR INSERT
  TO authenticated
  WITH CHECK (
    bucket_id = 'member-photos'
    AND (
      public.is_admin()
      OR (
        name ~ '^[0-9a-fA-F-]{36}/profile\.webp$'
        AND EXISTS (
          SELECT 1
          FROM public.members m
          WHERE m.id::text = (storage.foldername(name))[1]
            AND m.auth_user_id = auth.uid()
            AND m.profile_photo_url IS NULL
        )
      )
    )
  );

-- UPDATE: Strictly ADMIN only (prevents members from replacing/upserting photos).
CREATE POLICY "member_photos_update_admin_only"
  ON storage.objects
  FOR UPDATE
  TO authenticated
  USING (bucket_id = 'member-photos' AND public.is_admin())
  WITH CHECK (bucket_id = 'member-photos' AND public.is_admin());

-- DELETE: Strictly ADMIN only (prevents members from deleting photos).
CREATE POLICY "member_photos_delete_admin_only"
  ON storage.objects
  FOR DELETE
  TO authenticated
  USING (bucket_id = 'member-photos' AND public.is_admin());
