-- ============================================================================
-- Srijon Sondhani (সৃজন সন্ধানী) — Members Portal (Final Feature Release)
-- Migration 005: Admin-Managed Categories, Automatic Member Categorization,
--                Complete Admin Member Profile Editing, & Strict RLS
-- ============================================================================

-- 1. Categories Table --------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.categories (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL CHECK (
    char_length(trim(name)) BETWEEN 2 AND 80
    AND name !~ '[\x00-\x1F\x7F]'
  ),
  is_active BOOLEAN NOT NULL DEFAULT true,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Normalize repeated whitespace and trim category names consistently
CREATE OR REPLACE FUNCTION public.normalize_category_name()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public
AS $$
BEGIN
  NEW.name := regexp_replace(trim(COALESCE(NEW.name, '')), '\s+', ' ', 'g');
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_categories_normalize_name ON public.categories;
CREATE TRIGGER trg_categories_normalize_name
  BEFORE INSERT OR UPDATE ON public.categories
  FOR EACH ROW
  EXECUTE FUNCTION public.normalize_category_name();

DROP TRIGGER IF EXISTS trg_categories_updated_at ON public.categories;
CREATE TRIGGER trg_categories_updated_at
  BEFORE UPDATE ON public.categories
  FOR EACH ROW
  EXECUTE FUNCTION public.touch_updated_at();

-- Case-insensitive + whitespace-normalized uniqueness
CREATE UNIQUE INDEX IF NOT EXISTS idx_categories_normalized_name
  ON public.categories (lower(regexp_replace(trim(name), '\s+', ' ', 'g')));

CREATE INDEX IF NOT EXISTS idx_categories_active
  ON public.categories (is_active, name);

-- 2. Member Categories Join Table --------------------------------------------
-- ON DELETE CASCADE removes assignments when a member is deleted.
-- ON DELETE RESTRICT prevents deleting a category that still has members.
CREATE TABLE IF NOT EXISTS public.member_categories (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  member_id UUID NOT NULL REFERENCES public.members(id) ON DELETE CASCADE,
  category_id UUID NOT NULL REFERENCES public.categories(id) ON DELETE RESTRICT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT uq_member_categories_member_category UNIQUE (member_id, category_id)
);

CREATE INDEX IF NOT EXISTS idx_member_categories_member
  ON public.member_categories(member_id);

CREATE INDEX IF NOT EXISTS idx_member_categories_category
  ON public.member_categories(category_id);

-- 3. Seed Initial Dynamic Categories Only If Empty ---------------------------
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM public.categories) THEN
    INSERT INTO public.categories (name, is_active) VALUES
      ('Singing', true),
      ('Poetry', true),
      ('Voice Over', true),
      ('Video Editing', true),
      ('Photography', true),
      ('Writing', true),
      ('Acting', true),
      ('Script Writing', true),
      ('Graphic Design', true)
    ON CONFLICT DO NOTHING;
  END IF;
END
$$;

-- 4. Enable RLS & Least-Privilege Grants -------------------------------------
ALTER TABLE public.categories ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.member_categories ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.categories FROM PUBLIC, anon, authenticated;
GRANT SELECT ON TABLE public.categories TO anon, authenticated;
GRANT INSERT, UPDATE, DELETE ON TABLE public.categories TO authenticated;

REVOKE ALL ON TABLE public.member_categories FROM PUBLIC, anon, authenticated;
GRANT SELECT, INSERT, DELETE ON TABLE public.member_categories TO authenticated;

-- Categories RLS:
-- Separate anon vs authenticated SELECT policies so anon never evaluates is_admin()
DROP POLICY IF EXISTS "categories_select_active_anon" ON public.categories;
CREATE POLICY "categories_select_active_anon"
  ON public.categories
  FOR SELECT
  TO anon
  USING (is_active = true);

DROP POLICY IF EXISTS "categories_select_active_or_admin_auth" ON public.categories;
CREATE POLICY "categories_select_active_or_admin_auth"
  ON public.categories
  FOR SELECT
  TO authenticated
  USING (is_active = true OR public.is_admin());

DROP POLICY IF EXISTS "categories_insert_admin_only" ON public.categories;
CREATE POLICY "categories_insert_admin_only"
  ON public.categories
  FOR INSERT
  TO authenticated
  WITH CHECK (public.is_admin());

DROP POLICY IF EXISTS "categories_update_admin_only" ON public.categories;
CREATE POLICY "categories_update_admin_only"
  ON public.categories
  FOR UPDATE
  TO authenticated
  USING (public.is_admin())
  WITH CHECK (public.is_admin());

DROP POLICY IF EXISTS "categories_delete_admin_only" ON public.categories;
CREATE POLICY "categories_delete_admin_only"
  ON public.categories
  FOR DELETE
  TO authenticated
  USING (public.is_admin());

-- Member Categories RLS:
-- Normal members can read ONLY their own category selections; admins can read/manage all.
DROP POLICY IF EXISTS "member_categories_select_own_or_admin" ON public.member_categories;
CREATE POLICY "member_categories_select_own_or_admin"
  ON public.member_categories
  FOR SELECT
  TO authenticated
  USING (
    public.is_admin()
    OR EXISTS (
      SELECT 1 FROM public.members m
      WHERE m.id = member_id AND m.auth_user_id = auth.uid()
    )
  );

DROP POLICY IF EXISTS "member_categories_insert_admin_only" ON public.member_categories;
CREATE POLICY "member_categories_insert_admin_only"
  ON public.member_categories
  FOR INSERT
  TO authenticated
  WITH CHECK (
    public.is_admin()
    AND EXISTS (
      SELECT 1 FROM public.categories c
      WHERE c.id = category_id AND c.is_active = true
    )
  );

DROP POLICY IF EXISTS "member_categories_delete_admin_only" ON public.member_categories;
CREATE POLICY "member_categories_delete_admin_only"
  ON public.member_categories
  FOR DELETE
  TO authenticated
  USING (public.is_admin());

-- Lock down post-registration direct writes on social links & contributions to ADMIN-only
-- (Initial registration uses SECURITY DEFINER register_member() RPC; profile edits are admin-only)
DROP POLICY IF EXISTS "contributions_insert_own_or_admin" ON public.member_contributions;
DROP POLICY IF EXISTS "contributions_update_own_or_admin" ON public.member_contributions;
DROP POLICY IF EXISTS "contributions_delete_own_or_admin" ON public.member_contributions;

CREATE POLICY "contributions_insert_admin_only"
  ON public.member_contributions
  FOR INSERT
  TO authenticated
  WITH CHECK (public.is_admin());

CREATE POLICY "contributions_update_admin_only"
  ON public.member_contributions
  FOR UPDATE
  TO authenticated
  USING (public.is_admin())
  WITH CHECK (public.is_admin());

CREATE POLICY "contributions_delete_admin_only"
  ON public.member_contributions
  FOR DELETE
  TO authenticated
  USING (public.is_admin());

DROP POLICY IF EXISTS "social_links_insert_own_or_admin" ON public.member_social_links;
DROP POLICY IF EXISTS "social_links_update_own_or_admin" ON public.member_social_links;
DROP POLICY IF EXISTS "social_links_delete_own_or_admin" ON public.member_social_links;

CREATE POLICY "social_links_insert_admin_only"
  ON public.member_social_links
  FOR INSERT
  TO authenticated
  WITH CHECK (public.is_admin());

CREATE POLICY "social_links_update_admin_only"
  ON public.member_social_links
  FOR UPDATE
  TO authenticated
  USING (public.is_admin())
  WITH CHECK (public.is_admin());

CREATE POLICY "social_links_delete_admin_only"
  ON public.member_social_links
  FOR DELETE
  TO authenticated
  USING (public.is_admin());

-- 5. Update register_member() RPC to Save Selected Active Categories --------
DROP FUNCTION IF EXISTS public.register_member(TEXT, DATE, TEXT, TEXT[], TEXT[], TEXT[]);

CREATE OR REPLACE FUNCTION public.register_member(
  p_full_name TEXT,
  p_date_of_birth DATE,
  p_profile_photo_url TEXT DEFAULT NULL,
  p_contributions TEXT[] DEFAULT '{}',
  p_instagram_links TEXT[] DEFAULT '{}',
  p_facebook_links TEXT[] DEFAULT '{}',
  p_category_ids UUID[] DEFAULT '{}'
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
  v_cat_id UUID;
  v_clean_categories UUID[];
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

  SELECT COALESCE(array_agg(DISTINCT cid), '{}') INTO v_clean_categories
  FROM unnest(COALESCE(p_category_ids, '{}')) AS cid
  WHERE cid IS NOT NULL;

  IF array_length(v_clean_categories, 1) > 50 THEN
    RAISE EXCEPTION 'Too many categories selected'
      USING ERRCODE = '22023';
  END IF;

  FOREACH v_cat_id IN ARRAY v_clean_categories LOOP
    IF NOT EXISTS (
      SELECT 1 FROM public.categories c
      WHERE c.id = v_cat_id AND c.is_active = true
    ) THEN
      RAISE EXCEPTION 'Selected category is invalid or inactive'
        USING ERRCODE = '22023';
    END IF;
  END LOOP;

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

  FOREACH v_cat_id IN ARRAY v_clean_categories LOOP
    INSERT INTO public.member_categories (member_id, category_id)
    VALUES (v_member_id, v_cat_id)
    ON CONFLICT (member_id, category_id) DO NOTHING;
  END LOOP;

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

REVOKE ALL ON FUNCTION public.register_member(TEXT, DATE, TEXT, TEXT[], TEXT[], TEXT[], UUID[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.register_member(TEXT, DATE, TEXT, TEXT[], TEXT[], TEXT[], UUID[]) TO authenticated;

-- 6. Admin Category Management RPCs ------------------------------------------

CREATE OR REPLACE FUNCTION public.admin_get_categories_with_counts()
RETURNS JSONB
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_result JSONB;
BEGIN
  IF NOT public.is_admin() THEN
    RAISE EXCEPTION 'Administrator privileges required'
      USING ERRCODE = '42501';
  END IF;

  SELECT COALESCE(
    jsonb_agg(
      jsonb_build_object(
        'id', c.id,
        'name', c.name,
        'isActive', c.is_active,
        'memberCount', COALESCE(mc.cnt, 0),
        'createdAt', c.created_at,
        'updatedAt', c.updated_at
      )
      ORDER BY c.is_active DESC, lower(c.name) ASC
    ),
    '[]'::jsonb
  ) INTO v_result
  FROM public.categories c
  LEFT JOIN (
    SELECT category_id, count(*)::INTEGER AS cnt
    FROM public.member_categories
    GROUP BY category_id
  ) mc ON mc.category_id = c.id;

  RETURN v_result;
END;
$$;

REVOKE ALL ON FUNCTION public.admin_get_categories_with_counts() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.admin_get_categories_with_counts() TO authenticated;

CREATE OR REPLACE FUNCTION public.admin_create_category(p_name TEXT)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_clean TEXT;
  v_row public.categories%ROWTYPE;
BEGIN
  IF NOT public.is_admin() THEN
    RAISE EXCEPTION 'Administrator privileges required'
      USING ERRCODE = '42501';
  END IF;

  v_clean := regexp_replace(trim(COALESCE(p_name, '')), '\s+', ' ', 'g');
  IF char_length(v_clean) < 2 OR char_length(v_clean) > 80 OR v_clean ~ '[\x00-\x1F\x7F]' THEN
    RAISE EXCEPTION 'Category name must be between 2 and 80 valid characters'
      USING ERRCODE = '22023';
  END IF;

  IF EXISTS (
    SELECT 1 FROM public.categories
    WHERE lower(regexp_replace(trim(name), '\s+', ' ', 'g')) = lower(v_clean)
  ) THEN
    RAISE EXCEPTION 'A category with this name already exists'
      USING ERRCODE = '23505';
  END IF;

  INSERT INTO public.categories (name, is_active)
  VALUES (v_clean, true)
  RETURNING * INTO v_row;

  RETURN jsonb_build_object(
    'id', v_row.id,
    'name', v_row.name,
    'isActive', v_row.is_active,
    'memberCount', 0,
    'createdAt', v_row.created_at,
    'updatedAt', v_row.updated_at
  );
END;
$$;

REVOKE ALL ON FUNCTION public.admin_create_category(TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.admin_create_category(TEXT) TO authenticated;

CREATE OR REPLACE FUNCTION public.admin_update_category(
  p_category_id UUID,
  p_name TEXT DEFAULT NULL,
  p_is_active BOOLEAN DEFAULT NULL
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_existing public.categories%ROWTYPE;
  v_next_name TEXT;
  v_next_active BOOLEAN;
  v_member_count INTEGER;
BEGIN
  IF NOT public.is_admin() THEN
    RAISE EXCEPTION 'Administrator privileges required'
      USING ERRCODE = '42501';
  END IF;

  SELECT * INTO v_existing
  FROM public.categories
  WHERE id = p_category_id
  FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Category not found'
      USING ERRCODE = 'P0002';
  END IF;

  v_next_name := CASE
    WHEN p_name IS NULL THEN v_existing.name
    ELSE regexp_replace(trim(p_name), '\s+', ' ', 'g')
  END;

  IF char_length(v_next_name) < 2 OR char_length(v_next_name) > 80 OR v_next_name ~ '[\x00-\x1F\x7F]' THEN
    RAISE EXCEPTION 'Category name must be between 2 and 80 valid characters'
      USING ERRCODE = '22023';
  END IF;

  IF EXISTS (
    SELECT 1 FROM public.categories
    WHERE id <> p_category_id
      AND lower(regexp_replace(trim(name), '\s+', ' ', 'g')) = lower(v_next_name)
  ) THEN
    RAISE EXCEPTION 'A category with this name already exists'
      USING ERRCODE = '23505';
  END IF;

  v_next_active := COALESCE(p_is_active, v_existing.is_active);

  UPDATE public.categories
  SET name = v_next_name,
      is_active = v_next_active,
      updated_at = now()
  WHERE id = p_category_id
  RETURNING * INTO v_existing;

  SELECT count(*)::INTEGER INTO v_member_count
  FROM public.member_categories
  WHERE category_id = p_category_id;

  RETURN jsonb_build_object(
    'id', v_existing.id,
    'name', v_existing.name,
    'isActive', v_existing.is_active,
    'memberCount', v_member_count,
    'createdAt', v_existing.created_at,
    'updatedAt', v_existing.updated_at
  );
END;
$$;

REVOKE ALL ON FUNCTION public.admin_update_category(UUID, TEXT, BOOLEAN) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.admin_update_category(UUID, TEXT, BOOLEAN) TO authenticated;

CREATE OR REPLACE FUNCTION public.admin_delete_category(p_category_id UUID)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_cat public.categories%ROWTYPE;
  v_count INTEGER;
BEGIN
  IF NOT public.is_admin() THEN
    RAISE EXCEPTION 'Administrator privileges required'
      USING ERRCODE = '42501';
  END IF;

  SELECT * INTO v_cat
  FROM public.categories
  WHERE id = p_category_id
  FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Category not found'
      USING ERRCODE = 'P0002';
  END IF;

  SELECT count(*)::INTEGER INTO v_count
  FROM public.member_categories
  WHERE category_id = p_category_id;

  IF v_count > 0 THEN
    RAISE EXCEPTION 'Cannot delete category "%" because % member(s) are assigned to it. Reassign or remove their selections first.', v_cat.name, v_count
      USING ERRCODE = 'P0001';
  END IF;

  DELETE FROM public.categories WHERE id = p_category_id;
  RETURN true;
END;
$$;

REVOKE ALL ON FUNCTION public.admin_delete_category(UUID) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.admin_delete_category(UUID) TO authenticated;

-- 7. Admin Category Members & Dashboard Overview RPCs ------------------------

CREATE OR REPLACE FUNCTION public.admin_get_category_members(p_category_id UUID)
RETURNS JSONB
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_cat public.categories%ROWTYPE;
  v_members JSONB;
BEGIN
  IF NOT public.is_admin() THEN
    RAISE EXCEPTION 'Administrator privileges required'
      USING ERRCODE = '42501';
  END IF;

  SELECT * INTO v_cat FROM public.categories WHERE id = p_category_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Category not found'
      USING ERRCODE = 'P0002';
  END IF;

  SELECT COALESCE(
    jsonb_agg(
      jsonb_build_object(
        'id', m.id,
        'auth_user_id', m.auth_user_id,
        'full_name', m.full_name,
        'date_of_birth', m.date_of_birth,
        'profile_photo_url', m.profile_photo_url,
        'role', COALESCE(ur.role, 'MEMBER'),
        'created_at', m.created_at,
        'categories', COALESCE((
          SELECT jsonb_agg(
            jsonb_build_object(
              'id', c2.id,
              'name', c2.name,
              'isActive', c2.is_active
            )
            ORDER BY lower(c2.name) ASC
          )
          FROM public.member_categories mc2
          JOIN public.categories c2 ON c2.id = mc2.category_id
          WHERE mc2.member_id = m.id
        ), '[]'::jsonb)
      )
      ORDER BY lower(m.full_name) ASC, m.created_at DESC
    ),
    '[]'::jsonb
  ) INTO v_members
  FROM public.member_categories mc
  JOIN public.members m ON m.id = mc.member_id
  LEFT JOIN public.user_roles ur ON ur.user_id = m.auth_user_id
  WHERE mc.category_id = p_category_id;

  RETURN jsonb_build_object(
    'category', jsonb_build_object(
      'id', v_cat.id,
      'name', v_cat.name,
      'isActive', v_cat.is_active
    ),
    'members', v_members
  );
END;
$$;

REVOKE ALL ON FUNCTION public.admin_get_category_members(UUID) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.admin_get_category_members(UUID) TO authenticated;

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
  v_total_categories INTEGER;
  v_members JSONB;
  v_categories JSONB;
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

  SELECT count(*)::INTEGER INTO v_total_categories
  FROM public.categories
  WHERE is_active = true;

  SELECT COALESCE(
    jsonb_agg(
      jsonb_build_object(
        'id', m.id,
        'auth_user_id', m.auth_user_id,
        'full_name', m.full_name,
        'date_of_birth', m.date_of_birth,
        'profile_photo_url', m.profile_photo_url,
        'role', COALESCE(ur.role, 'MEMBER'),
        'created_at', m.created_at,
        'categories', COALESCE((
          SELECT jsonb_agg(
            jsonb_build_object(
              'id', c.id,
              'name', c.name,
              'isActive', c.is_active
            )
            ORDER BY lower(c.name) ASC
          )
          FROM public.member_categories mc
          JOIN public.categories c ON c.id = mc.category_id
          WHERE mc.member_id = m.id
        ), '[]'::jsonb)
      )
      ORDER BY m.created_at DESC, m.full_name ASC
    ),
    '[]'::jsonb
  ) INTO v_members
  FROM public.members m
  LEFT JOIN public.user_roles ur ON ur.user_id = m.auth_user_id;

  v_categories := public.admin_get_categories_with_counts();

  RETURN jsonb_build_object(
    'totalMembers', v_total_members,
    'totalAdmins', v_total_admins,
    'totalContributions', v_total_contributions,
    'totalCategories', v_total_categories,
    'members', v_members,
    'categories', v_categories
  );
END;
$$;

-- 8. Admin Member Full Profile Update RPC ------------------------------------
CREATE OR REPLACE FUNCTION public.admin_update_member_profile(
  p_member_id UUID,
  p_full_name TEXT,
  p_date_of_birth DATE,
  p_category_ids UUID[] DEFAULT '{}',
  p_instagram_links TEXT[] DEFAULT '{}',
  p_facebook_links TEXT[] DEFAULT '{}',
  p_contributions TEXT[] DEFAULT NULL
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_trimmed TEXT;
  v_cat_id UUID;
  v_clean_categories UUID[];
  v_idx INTEGER;
  v_item TEXT;
BEGIN
  IF NOT public.is_admin() THEN
    RAISE EXCEPTION 'Administrator privileges required'
      USING ERRCODE = '42501';
  END IF;

  IF NOT EXISTS (SELECT 1 FROM public.members WHERE id = p_member_id FOR UPDATE) THEN
    RAISE EXCEPTION 'Member record not found'
      USING ERRCODE = 'P0002';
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

  SELECT COALESCE(array_agg(DISTINCT cid), '{}') INTO v_clean_categories
  FROM unnest(COALESCE(p_category_ids, '{}')) AS cid
  WHERE cid IS NOT NULL;

  IF array_length(v_clean_categories, 1) > 50 THEN
    RAISE EXCEPTION 'Too many categories selected'
      USING ERRCODE = '22023';
  END IF;

  -- Active categories can always be assigned; inactive categories may only stay if already assigned
  FOREACH v_cat_id IN ARRAY v_clean_categories LOOP
    IF NOT EXISTS (SELECT 1 FROM public.categories c WHERE c.id = v_cat_id) THEN
      RAISE EXCEPTION 'Selected category does not exist'
        USING ERRCODE = '22023';
    END IF;
    IF NOT EXISTS (
      SELECT 1 FROM public.categories c
      WHERE c.id = v_cat_id
        AND (
          c.is_active = true
          OR EXISTS (
            SELECT 1 FROM public.member_categories mc
            WHERE mc.member_id = p_member_id AND mc.category_id = v_cat_id
          )
        )
    ) THEN
      RAISE EXCEPTION 'Inactive categories cannot be newly selected'
        USING ERRCODE = '22023';
    END IF;
  END LOOP;

  -- Update core member fields
  UPDATE public.members
  SET full_name = v_trimmed,
      date_of_birth = p_date_of_birth,
      updated_at = now()
  WHERE id = p_member_id;

  -- Synchronize category assignments
  DELETE FROM public.member_categories
  WHERE member_id = p_member_id
    AND NOT (category_id = ANY(v_clean_categories));

  FOREACH v_cat_id IN ARRAY v_clean_categories LOOP
    INSERT INTO public.member_categories (member_id, category_id)
    VALUES (p_member_id, v_cat_id)
    ON CONFLICT (member_id, category_id) DO NOTHING;
  END LOOP;

  -- Replace social links with strict HTTPS validation
  DELETE FROM public.member_social_links WHERE member_id = p_member_id;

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
        VALUES (p_member_id, 'Instagram', v_trimmed, v_idx);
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

  -- Replace legacy contributions only if caller explicitly passes p_contributions
  IF p_contributions IS NOT NULL THEN
    DELETE FROM public.member_contributions WHERE member_id = p_member_id;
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
        VALUES (p_member_id, v_trimmed, v_idx);
        v_idx := v_idx + 1;
      END IF;
    END LOOP;
  END IF;

  RETURN p_member_id;
END;
$$;

REVOKE ALL ON FUNCTION public.admin_update_member_profile(UUID, TEXT, DATE, UUID[], TEXT[], TEXT[], TEXT[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.admin_update_member_profile(UUID, TEXT, DATE, UUID[], TEXT[], TEXT[], TEXT[]) TO authenticated;
