-- ============================================================================
-- Srijon Sondhani (সৃজন সন্ধানী) — Members Portal (Phase 1)
-- Migration 001: Relational Schema, Foreign Keys, Indexes, Constraints & Triggers
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 1. Members Table -----------------------------------------------------------
-- Age is intentionally NOT stored; it is calculated dynamically from date_of_birth.
CREATE TABLE IF NOT EXISTS public.members (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  auth_user_id UUID NOT NULL UNIQUE REFERENCES auth.users(id) ON DELETE CASCADE,
  full_name TEXT NOT NULL CHECK (char_length(trim(full_name)) BETWEEN 2 AND 120),
  date_of_birth DATE NOT NULL CHECK (
    date_of_birth <= CURRENT_DATE
    AND date_of_birth >= DATE '1900-01-01'
  ),
  -- Stores private storage object path (<auth_user_id>/<uuid>.<ext>), never an unauthenticated CDN URL.
  profile_photo_url TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 2. Member Contributions Table ----------------------------------------------
CREATE TABLE IF NOT EXISTS public.member_contributions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  member_id UUID NOT NULL REFERENCES public.members(id) ON DELETE CASCADE,
  contribution TEXT NOT NULL CHECK (char_length(trim(contribution)) BETWEEN 1 AND 1000),
  sort_order INTEGER NOT NULL DEFAULT 0 CHECK (sort_order >= 0),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 3. Member Social Links Table -----------------------------------------------
CREATE TABLE IF NOT EXISTS public.member_social_links (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  member_id UUID NOT NULL REFERENCES public.members(id) ON DELETE CASCADE,
  platform TEXT NOT NULL CHECK (platform IN ('Instagram', 'Facebook')),
  url TEXT NOT NULL CHECK (
    char_length(url) <= 500
    AND url ~* '^https?://'
  ),
  sort_order INTEGER NOT NULL DEFAULT 0 CHECK (sort_order >= 0),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 4. User Roles Table --------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.user_roles (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL UNIQUE REFERENCES auth.users(id) ON DELETE CASCADE,
  role TEXT NOT NULL DEFAULT 'MEMBER' CHECK (role IN ('MEMBER', 'ADMIN')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 5. Indexes -----------------------------------------------------------------
CREATE INDEX IF NOT EXISTS idx_members_auth_user_id ON public.members(auth_user_id);
CREATE INDEX IF NOT EXISTS idx_members_full_name ON public.members(full_name);
CREATE INDEX IF NOT EXISTS idx_members_dob ON public.members(date_of_birth);
CREATE INDEX IF NOT EXISTS idx_contributions_member ON public.member_contributions(member_id, sort_order);
CREATE INDEX IF NOT EXISTS idx_social_links_member ON public.member_social_links(member_id, platform, sort_order);
CREATE INDEX IF NOT EXISTS idx_user_roles_user_id ON public.user_roles(user_id);
CREATE INDEX IF NOT EXISTS idx_user_roles_role ON public.user_roles(role);

-- 6. Integrity Triggers ------------------------------------------------------
CREATE OR REPLACE FUNCTION public.touch_updated_at()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
  NEW.updated_at := now();
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_members_updated_at ON public.members;
CREATE TRIGGER trg_members_updated_at
  BEFORE UPDATE ON public.members
  FOR EACH ROW
  EXECUTE FUNCTION public.touch_updated_at();

-- Prevent reassigning ownership of an existing member row
CREATE OR REPLACE FUNCTION public.prevent_member_ownership_change()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
  IF NEW.auth_user_id IS DISTINCT FROM OLD.auth_user_id THEN
    RAISE EXCEPTION 'Cannot reassign member auth_user_id'
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_members_immutable_owner ON public.members;
CREATE TRIGGER trg_members_immutable_owner
  BEFORE UPDATE ON public.members
  FOR EACH ROW
  EXECUTE FUNCTION public.prevent_member_ownership_change();
