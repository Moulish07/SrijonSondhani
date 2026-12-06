-- ============================================================================
-- Srijon Sondhani (সৃজন সন্ধানী) — Members Portal (Security Audit Hardening)
-- Migration 004: Defense-in-Depth Table Grants, Strict HTTPS Social Constraints,
--                Direct-Insert Photo Guard, Photo-Lock After Registration,
--                Legacy Photo Read Fix, & Deadlock-Safe Role Locking
-- ============================================================================

-- 1. Least-Privilege Database Table & Function Grants ------------------------
-- Explicitly revoke default Supabase public/anon privileges so RLS is backed
-- by PostgreSQL privilege boundaries (including TRUNCATE/TRIGGER/REFERENCES).
REVOKE ALL ON TABLE public.members FROM PUBLIC, anon;
REVOKE ALL ON TABLE public.member_contributions FROM PUBLIC, anon;
REVOKE ALL ON TABLE public.member_social_links FROM PUBLIC, anon;
REVOKE ALL ON TABLE public.user_roles FROM PUBLIC, anon;

REVOKE ALL ON TABLE public.user_roles FROM authenticated;
GRANT SELECT ON TABLE public.user_roles TO authenticated;

REVOKE TRUNCATE, REFERENCES, TRIGGER ON TABLE public.members FROM authenticated;
REVOKE TRUNCATE, REFERENCES, TRIGGER ON TABLE public.member_contributions FROM authenticated;
REVOKE TRUNCATE, REFERENCES, TRIGGER ON TABLE public.member_social_links FROM authenticated;

REVOKE ALL ON FUNCTION public.handle_new_auth_user() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.is_admin() FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.is_admin() TO authenticated;

-- Fix function search_path mutability on trigger functions
CREATE OR REPLACE FUNCTION public.touch_updated_at()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public
AS $$
BEGIN
  NEW.updated_at := now();
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION public.prevent_member_ownership_change()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public
AS $$
BEGIN
  IF NEW.auth_user_id IS DISTINCT FROM OLD.auth_user_id THEN
    RAISE EXCEPTION 'Cannot reassign member auth_user_id'
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;

-- Return NULL when caller is unauthenticated instead of defaulting to 'MEMBER'
CREATE OR REPLACE FUNCTION public.current_user_role()
RETURNS TEXT
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT CASE
    WHEN auth.uid() IS NULL THEN NULL
    ELSE COALESCE(
      (SELECT role FROM public.user_roles WHERE user_id = auth.uid()),
      'MEMBER'
    )
  END;
$$;

-- 2. Photo Lock Column & Direct Insert Hardening -----------------------------
-- Prevents normal members from injecting arbitrary/victim profile_photo_url
-- via direct PostgREST INSERT on public.members, and prevents re-uploading
-- a photo after initial registration or after an administrator deletes a photo.
ALTER TABLE public.members
  ADD COLUMN IF NOT EXISTS photo_locked BOOLEAN NOT NULL DEFAULT false;

-- Lock already-settled member records (existing photo or older than 15 minutes)
UPDATE public.members
SET photo_locked = true
WHERE photo_locked = false
  AND (
    profile_photo_url IS NOT NULL
    OR created_at < now() - interval '15 minutes'
  );

DROP POLICY IF EXISTS "members_insert_self_only" ON public.members;
CREATE POLICY "members_insert_self_only"
  ON public.members
  FOR INSERT
  TO authenticated
  WITH CHECK (
    auth.uid() IS NOT NULL
    AND auth_user_id = auth.uid()
    AND profile_photo_url IS NULL
    AND photo_locked = false
  );

-- 3. Strict HTTPS & Domain Constraints on member_social_links ----------------
-- Closes direct PostgREST bypass where members could insert http:// or arbitrary
-- phishing domains into member_social_links.
ALTER TABLE public.member_social_links
  DROP CONSTRAINT IF EXISTS member_social_links_https_platform_check;

ALTER TABLE public.member_social_links
  ADD CONSTRAINT member_social_links_https_platform_check
  CHECK (
    char_length(url) <= 500
    AND url !~ '\s'
    AND url !~* '^https://[^/]*@'
    AND (
      (platform = 'Instagram' AND url ~* '^https://(www\.)?(instagram\.com|instagr\.am)/[^/\s?#]+')
      OR
      (platform = 'Facebook' AND url ~* '^https://(www\.|m\.)?(facebook\.com|fb\.com)/[^/\s?#]+')
    )
  ) NOT VALID;

-- 4. Harden RPC Functions ----------------------------------------------------

-- Update set_initial_member_photo() to permanently lock member self-uploads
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

  IF (v_member.profile_photo_url IS NOT NULL OR v_member.photo_locked) AND NOT public.is_admin() THEN
    RAISE EXCEPTION 'Initial profile photo is already locked; only administrators may replace it'
      USING ERRCODE = '42501';
  END IF;

  v_expected_path := p_member_id::text || '/profile.webp';
  IF p_photo_path IS DISTINCT FROM v_expected_path THEN
    RAISE EXCEPTION 'Photo path must follow {member_uuid}/profile.webp'
      USING ERRCODE = '22023';
  END IF;

  UPDATE public.members
  SET profile_photo_url = v_expected_path,
      photo_locked = true,
      updated_at = now()
  WHERE id = p_member_id;

  RETURN v_expected_path;
END;
$$;

-- Update admin_set_member_photo() so removing a photo keeps photo_locked = true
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
      photo_locked = true,
      updated_at = now()
  WHERE id = p_member_id;

  RETURN v_clean_path;
END;
$$;

-- Harden register_member() RPC: HTTPS-only social URLs, bounded arrays, control-char checks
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
  IF char_length(v_trimmed) < 2 OR char_length(v_trimmed) > 120 OR v_trimmed ~ '[\x00-\x1F\x7F]' THEN
    RAISE EXCEPTION 'Full name must be between 2 and 120 valid characters'
      USING ERRCODE = '22023';
  END IF;

  IF p_date_of_birth IS NULL OR p_date_of_birth > CURRENT_DATE OR p_date_of_birth < DATE '1900-01-01' THEN
    RAISE EXCEPTION 'Valid past date of birth is required'
      USING ERRCODE = '22023';
  END IF;

  INSERT INTO public.members (auth_user_id, full_name, date_of_birth, profile_photo_url, photo_locked)
  VALUES (v_uid, v_trimmed, p_date_of_birth, NULL, false)
  RETURNING id INTO v_member_id;

  IF p_profile_photo_url IS NOT NULL AND trim(p_profile_photo_url) <> '' THEN
    IF trim(p_profile_photo_url) <> (v_member_id::text || '/profile.webp') THEN
      RAISE EXCEPTION 'Photo path must match {member_uuid}/profile.webp'
        USING ERRCODE = '42501';
    END IF;
    UPDATE public.members
    SET profile_photo_url = trim(p_profile_photo_url),
        photo_locked = true
    WHERE id = v_member_id;
  END IF;

  IF p_contributions IS NOT NULL THEN
    v_idx := 0;
    FOREACH v_item IN ARRAY p_contributions LOOP
      v_trimmed := trim(COALESCE(v_item, ''));
      IF v_trimmed <> '' THEN
        IF v_idx >= 20 THEN
          RAISE EXCEPTION 'Maximum of 20 contribution entries allowed'
            USING ERRCODE = '22023';
        END IF;
        IF v_trimmed ~ '[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]' OR char_length(v_trimmed) > 1000 THEN
          RAISE EXCEPTION 'Invalid contribution entry'
            USING ERRCODE = '22023';
        END IF;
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
        IF v_idx >= 10 THEN
          RAISE EXCEPTION 'Maximum of 10 Instagram links allowed'
            USING ERRCODE = '22023';
        END IF;
        IF v_trimmed ~ '\s'
          OR v_trimmed ~* '^https://[^/]*@'
          OR char_length(v_trimmed) > 500
          OR v_trimmed !~* '^https://(www\.)?(instagram\.com|instagr\.am)/[^/\s?#]+' THEN
          RAISE EXCEPTION 'Invalid HTTPS Instagram URL'
            USING ERRCODE = '22023';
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
        IF v_idx >= 10 THEN
          RAISE EXCEPTION 'Maximum of 10 Facebook links allowed'
            USING ERRCODE = '22023';
        END IF;
        IF v_trimmed ~ '\s'
          OR v_trimmed ~* '^https://[^/]*@'
          OR char_length(v_trimmed) > 500
          OR v_trimmed !~* '^https://(www\.|m\.)?(facebook\.com|fb\.com)/[^/\s?#]+' THEN
          RAISE EXCEPTION 'Invalid HTTPS Facebook URL'
            USING ERRCODE = '22023';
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

-- Deadlock-safe role mutation with transaction-scoped advisory lock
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

  IF p_target_user_id IS NULL OR p_new_role NOT IN ('MEMBER', 'ADMIN') THEN
    RAISE EXCEPTION 'Invalid target user or role'
      USING ERRCODE = '22023';
  END IF;

  PERFORM pg_advisory_xact_lock(hashtext('srijon_sondhani_role_lock'));

  SELECT role INTO v_current_role
  FROM public.user_roles
  WHERE user_id = p_target_user_id
  FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Target user not found'
      USING ERRCODE = 'P0002';
  END IF;

  IF v_current_role = 'ADMIN' AND p_new_role = 'MEMBER' THEN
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

-- 5. Tighten Storage Policies (Preserve Legacy Reads + Enforce Photo Lock) ---
DROP POLICY IF EXISTS "member_photos_select_admin_or_owner" ON storage.objects;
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
      OR (
        (storage.foldername(name))[1] = auth.uid()::text
        AND EXISTS (
          SELECT 1
          FROM public.members m
          WHERE m.auth_user_id = auth.uid()
            AND m.profile_photo_url = name
        )
      )
    )
  );

DROP POLICY IF EXISTS "member_photos_insert_admin_or_initial_owner" ON storage.objects;
CREATE POLICY "member_photos_insert_admin_or_initial_owner"
  ON storage.objects
  FOR INSERT
  TO authenticated
  WITH CHECK (
    bucket_id = 'member-photos'
    AND (
      public.is_admin()
      OR (
        name ~ '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}/profile\.webp$'
        AND COALESCE(metadata->>'mimetype', 'image/webp') = 'image/webp'
        AND EXISTS (
          SELECT 1
          FROM public.members m
          WHERE m.id::text = (storage.foldername(name))[1]
            AND m.auth_user_id = auth.uid()
            AND m.profile_photo_url IS NULL
            AND m.photo_locked = false
            AND m.created_at >= now() - interval '15 minutes'
        )
      )
    )
  );
