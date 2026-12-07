# সৃজন সন্ধানী · Srijon Sondhani — Members Portal

Minimal, secure, dark-themed membership portal for the Bengali literary and creative society **সৃজন সন্ধানী (Srijon Sondhani)**. Built to operate completely within **Vercel Free** and **Supabase Free** tier limits with zero paid services.

---

## Features & Routes

- `/` & `/register` — Minimal public member registration with subtle CSS falling-leaf backdrop, browser-side WebP photo optimisation (max `512 × 512 px`, targeting `150–200 KB`), live age calculation from date of birth, admin-managed multi-select participation categories, HTTPS-only Instagram/Facebook links, strong password enforcement, and duplicate-account protection.
- `/login` — Email/password authentication with persistent PKCE sessions, inline password-reset request flow, and role-based redirection (`ADMIN` → `/admin/dashboard`, `MEMBER` → `/member`).
- `/reset-password` — Secure password recovery completion view for Supabase recovery links.
- `/member` — Member-only confirmation landing displaying strictly the signed-in member's own record.
- `/admin/dashboard` — Administrator overview with total members, total administrators, active categories, recent members (with Edit & Remove actions), category snapshot, and Today's & Upcoming Birthdays.
- `/admin/members` — Searchable and sortable directory (`Newest registration` or `Alphabetical A–Z`) showing member categories with Edit and Remove actions.
- `/admin/categories` & `/admin/categories/:id` — Admin-only dynamic member categorization view grouping members by category with member counts and category drill-down lists.
- `/admin/manage-categories` — Admin-only category management (create, rename, activate/deactivate, view member counts, and guarded delete for unused categories).
- `/admin/members/:id` — Individual member profile with full inline admin editing (name, DOB, categories, social links, legacy contributions), photo replacement/removal, role promotion/demotion with last-admin protection, and two-step permanent member removal.
- `/admin/birthdays` — Dedicated birthday management view (Today's Birthdays and chronological Upcoming Birthdays handling December–January rollovers and leap years without exposing extra private data).
- `/unauthorized` — Access denied view for unauthorized route access.

---

## Architecture & Data Organisation

```text
auth.users (Supabase Auth)
  ├── user_roles (user_id UNIQUE, role: 'MEMBER' | 'ADMIN')
  └── members (auth_user_id UNIQUE, full_name, date_of_birth, profile_photo_url)
        ├── member_categories    (member_id CASCADE, category_id RESTRICT -> categories)
        ├── member_contributions (member_id FK -> CASCADE, legacy records)
        └── member_social_links  (member_id FK -> CASCADE, 'Instagram' | 'Facebook')

Supabase Storage (private bucket: member-photos)
  └── {member_uuid}/profile.webp   (accessed strictly via short-lived signed URLs)
```

- **Zero binary images in PostgreSQL**: Only the private object path `{member_uuid}/profile.webp` is saved in `members.profile_photo_url`.
- **Browser-side compression**: Images up to 10 MB (JPG, JPEG, PNG, WebP) are resized within `512 × 512 px` preserving aspect ratio and orientation (never upscaled) and converted to WebP in the browser (`src/utils/imageCompression.js`) before upload.

---

## Supabase Database Migrations & Storage Policies

Apply the SQL migrations **in exact order** inside the Supabase **SQL Editor**:

1. [001_schema_and_tables.sql](./supabase/migrations/001_schema_and_tables.sql) — Relational tables, foreign keys, cascades, indexes, constraints, and ownership triggers.
2. [002_rls_auth_and_storage.sql](./supabase/migrations/002_rls_auth_and_storage.sql) — `on_auth_user_created` trigger forcing `'MEMBER'`, non-recursive `SECURITY DEFINER` role helpers (`public.is_admin()`), table RLS policies, `register_member`, `set_member_role` (with `FOR UPDATE` last-admin protection), and `get_admin_dashboard_overview`.
3. [003_storage_and_member_photos.sql](./supabase/migrations/003_storage_and_member_photos.sql) — Tightens `members` update policy to `ADMIN` only, adds `set_initial_member_photo` and `admin_set_member_photo` RPCs, and enforces strict Storage RLS on `member-photos/{member_uuid}/profile.webp` (members can upload once during initial registration into their own member folder and cannot replace/delete afterward; only `ADMIN` users can replace or delete photos).
4. [004_security_hardening.sql](./supabase/migrations/004_security_hardening.sql) — Revokes default table/function grants from `anon`/`PUBLIC`, closes direct PostgREST `members` photo-path injection and `member_social_links` domain/HTTP bypasses, adds `photo_locked` enforcement, preserves legacy `{auth_user_id}` read compatibility, and adds deadlock-safe advisory locking on role updates.
5. [005_categories_and_member_management.sql](./supabase/migrations/005_categories_and_member_management.sql) — Adds `categories` and `member_categories` tables with case-insensitive whitespace-normalized unique names, strict `ADMIN`-only category CRUD/overview RPCs (`admin_create_category`, `admin_update_category`, `admin_delete_category`, `admin_get_categories_with_counts`, `admin_get_category_members`), updates `register_member()` to validate active category IDs, restricts post-registration `member_categories`/`member_social_links`/`member_contributions` writes to `ADMIN`, and adds `admin_update_member_profile()` for full admin editing.

---

## Environment Variables

Copy `.env.example` to `.env` for local usage (`.env` is gitignored — **never** commit secrets to GitHub or expose `SUPABASE_SERVICE_ROLE_KEY` as a `VITE_*` variable):

- `VITE_SUPABASE_URL` — Supabase Project URL.
- `VITE_SUPABASE_ANON_KEY` or `VITE_SUPABASE_PUBLISHABLE_KEY` — Supabase public anon/publishable key.
- `VITE_SUPABASE_USE_EDGE_REGISTER` — `true` if deploying the optional `register-member` Edge Function, or `false` to use direct Supabase Auth + RPC.
- `SUPABASE_SERVICE_ROLE_KEY` — Server/CLI secret key (`sb_secret_...` or legacy `service_role` JWT), used **only** by `npm run seed:supabase` and `npm run verify:supabase`.
- `INITIAL_ADMIN_EMAIL` & `INITIAL_ADMIN_PASSWORD` — Initial administrator account credentials used **only** by the CLI seed script.

---

## Initial Administrator Provisioning

1. Set `INITIAL_ADMIN_EMAIL` and `INITIAL_ADMIN_PASSWORD` (plus `VITE_SUPABASE_URL` and `SUPABASE_SERVICE_ROLE_KEY`) in `.env`.
2. Run:
   ```bash
   npm run seed:supabase
   ```
   Public visitors cannot select `'ADMIN'` during registration; only an existing administrator can promote or demote members afterward.

---

## Running Locally

1. Install dependencies:
   ```bash
   npm install
   ```
2. Configure `.env` from `.env.example`.
3. Start the Vite development server (connected directly to your Supabase project):
   ```bash
   npm run dev
   ```
*(Local fallback mode: if `VITE_SUPABASE_URL` and public key variables are left empty, run `npm run seed:admin` and `npm run dev:all` to use the built-in Express + `node:sqlite` server.)*

---

## Security & Automated Verification

- Run local unit & integration tests (dates, compression math, URL validation, RBAC, last-admin lock, photo replacement/deletion):
  ```bash
  npm test
  ```
- Run live Supabase RLS & Storage verification (creates temporary `MEMBER` and `ADMIN` accounts, verifies all isolation and Storage policies, then cleans up):
  ```bash
  npm run verify:supabase
  ```
- Optional pgTAP automated database security suite inside Supabase SQL Editor: run [pgtap_security_tests.sql](./supabase/tests/pgtap_security_tests.sql) (or [rls_security_verification.sql](./supabase/tests/rls_security_verification.sql) if pgTAP is not enabled).

---

## Free-Tier Deployment Instructions (Vercel + Supabase)

1. Push the repository to GitHub (verify `git status` shows `.env` is ignored and not staged).
2. Ensure all five SQL migrations (`001`, `002`, `003`, `004`, `005`) have been executed in Supabase SQL Editor and `npm run seed:supabase` has provisioned your first `ADMIN`.
3. Deploy the privileged **`delete-member`** Edge Function ([supabase/functions/delete-member/index.ts](./supabase/functions/delete-member/index.ts)) so administrators can permanently delete members along with their Auth users and private Storage photos (`supabase functions deploy delete-member`). If migrating older deployments, also redeploy `register-member` (`supabase functions deploy register-member`).
4. In **Supabase Dashboard → Authentication → URL Configuration**, add your Vercel deployment URL (e.g., `https://your-portal.vercel.app`, `.../register`, `.../reset-password`) to **Site URL** and **Redirect URLs**.
   - If you keep **Confirm email** enabled alongside `register-member`, set `VITE_SUPABASE_USE_EDGE_REGISTER=true`. Otherwise, with email confirmation flows on direct sign-up (`register_member` RPC fallback), keep `VITE_SUPABASE_USE_EDGE_REGISTER=false` and configure Turnstile/redirect URLs.
4. Import the GitHub repository into **Vercel** (Hobby / Free Plan):
   - **Framework Preset**: Vite
   - **Build Command**: `npm run build`
   - **Output Directory**: `dist`
   - [vercel.json](./vercel.json) is already included to rewrite client-side routes to `index.html`.
5. In **Vercel Project Settings → Environment Variables**, add **only** the public `VITE_*` variables **before** deploying (Vite injects `VITE_*` variables at build time; if you add or update them later, trigger a **Redeploy** without build cache so the bundle uses Supabase instead of failing with HTTP 405):
   - `VITE_SUPABASE_URL`
   - `VITE_SUPABASE_PUBLISHABLE_KEY` (or `VITE_SUPABASE_ANON_KEY`)
   - `VITE_SUPABASE_USE_EDGE_REGISTER`
   *(Do **not** add `SUPABASE_SERVICE_ROLE_KEY` or `INITIAL_ADMIN_PASSWORD` to Vercel.)*
6. Deploy — no custom domain or paid tier is required.

### Note on Supabase Free Plan Inactivity Pausing

Supabase Free projects automatically **pause after 7 days (1 week) of inactivity** (no API/database requests). If the portal reports connection errors after an inactive period:

1. Log in to [https://supabase.com/dashboard](https://supabase.com/dashboard).
2. Select your **Srijon Sondhani** project.
3. Click **Restore project** / **Resume project** and wait 1–2 minutes for PostgreSQL, Auth, and Storage to wake up; all stored member data and photos remain preserved.
