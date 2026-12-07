import { isValidUuid } from '../../shared/validation.js';
import {
  supabase,
  supabasePublicKey,
  supabaseUrl,
  useEdgeRegistration,
} from '../lib/supabaseClient.js';

const BUCKET = 'member-photos';
const SIGNED_URL_TTL_SECONDS = 300;

function createSafeError(message, status = 400) {
  const err = new Error(message);
  err.status = status;
  return err;
}

function mapSupabaseDbError(error, fallbackMessage) {
  const code = error?.code;
  const raw = String(error?.message || '');
  if (code === '42501' || /privileges|permission|rls|row-level/i.test(raw)) {
    return createSafeError('You do not have permission for this action.', 403);
  }
  if (/last administrator/i.test(raw)) {
    return createSafeError(
      'Cannot remove the last administrator account.',
      409
    );
  }
  if (/cannot delete category|assigned to it/i.test(raw)) {
    return createSafeError(raw, 409);
  }
  if (/category with this name already exists/i.test(raw)) {
    return createSafeError('A category with this name already exists.', 409);
  }
  if (code === '23505' || /already registered|duplicate/i.test(raw)) {
    return createSafeError(
      'A duplicate record already exists.',
      409
    );
  }
  if (code === '23503') {
    return createSafeError(
      'This category is assigned to one or more members and cannot be deleted yet.',
      409
    );
  }
  if (code === 'P0002' || /not found/i.test(raw)) {
    return createSafeError('Requested record was not found.', 404);
  }
  if (code === '22023' || /Invalid|must be|Inactive/i.test(raw)) {
    return createSafeError(
      /Category|Inactive|Instagram|Facebook|Full name|date of birth|photo/i.test(
        raw
      )
        ? raw
        : fallbackMessage,
      400
    );
  }
  return createSafeError(fallbackMessage, 400);
}

function stripSensitiveUrlTokens() {
  if (typeof window === 'undefined') return;
  const url = new URL(window.location.href);
  let changed = false;
  for (const key of ['code', 'token_hash', 'type', 'error', 'error_description']) {
    if (url.searchParams.has(key)) {
      url.searchParams.delete(key);
      changed = true;
    }
  }
  if (
    url.hash &&
    /(access_token|refresh_token|type=recovery|error=|error_description=)/i.test(
      url.hash
    )
  ) {
    url.hash = '';
    changed = true;
  }
  if (changed) {
    window.history.replaceState({}, document.title, url.pathname + url.search);
  }
}

function readAuthCallbackHints() {
  if (typeof window === 'undefined') {
    return { errorMessage: '', isRecovery: false, tokenHash: '', otpType: '' };
  }
  const url = new URL(window.location.href);
  const hashParams = new URLSearchParams(
    url.hash.startsWith('#') ? url.hash.slice(1) : url.hash
  );
  const errorDesc =
    url.searchParams.get('error_description') ||
    hashParams.get('error_description') ||
    url.searchParams.get('error') ||
    hashParams.get('error') ||
    '';
  const otpType =
    url.searchParams.get('type') || hashParams.get('type') || '';
  const tokenHash = url.searchParams.get('token_hash') || '';

  return {
    errorMessage: errorDesc ? decodeURIComponent(errorDesc.replace(/\+/g, ' ')) : '',
    isRecovery: otpType === 'recovery',
    tokenHash,
    otpType,
  };
}

export function createSupabaseAdapter() {
  let recoveryEventObserved = false;
  let lastAuthUrlError = '';

  if (supabase) {
    supabase.auth.onAuthStateChange((event) => {
      if (event === 'PASSWORD_RECOVERY') {
        recoveryEventObserved = true;
      }
    });
  }

  async function buildSignedPhotoMap(paths) {
    const uniquePaths = Array.from(new Set(paths.filter(Boolean)));
    const signedMap = new Map();
    if (uniquePaths.length === 0) return signedMap;

    const { data: signedUrls } = await supabase.storage
      .from(BUCKET)
      .createSignedUrls(uniquePaths, SIGNED_URL_TTL_SECONDS);
    for (const item of signedUrls || []) {
      if (item.path && item.signedUrl) {
        signedMap.set(item.path, item.signedUrl);
      }
    }
    return signedMap;
  }

  async function buildSessionState() {
    if (!supabase) {
      return { user: null, hasRegisteredProfile: false, memberId: null };
    }

    const hints = readAuthCallbackHints();
    if (hints.isRecovery) {
      recoveryEventObserved = true;
    }
    if (hints.errorMessage) {
      lastAuthUrlError = hints.errorMessage;
    }

    if (hints.tokenHash && hints.otpType) {
      const { error: otpErr } = await supabase.auth.verifyOtp({
        token_hash: hints.tokenHash,
        type: hints.otpType,
      });
      if (otpErr) {
        lastAuthUrlError =
          otpErr.message || 'Recovery link is invalid or has expired.';
      }
    } else {
      await supabase.auth.getSession();
    }

    const {
      data: { user },
      error: userErr,
    } = await supabase.auth.getUser();

    if (userErr || !user) {
      return {
        user: null,
        hasRegisteredProfile: false,
        memberId: null,
        passwordRecovery: recoveryEventObserved,
        authUrlError: lastAuthUrlError,
      };
    }

    const [{ data: roleRow }, { data: memberRow }] = await Promise.all([
      supabase
        .from('user_roles')
        .select('role')
        .eq('user_id', user.id)
        .maybeSingle(),
      supabase
        .from('members')
        .select('id')
        .eq('auth_user_id', user.id)
        .maybeSingle(),
    ]);

    return {
      user: {
        id: user.id,
        email: user.email,
        role: roleRow?.role || 'MEMBER',
      },
      hasRegisteredProfile: Boolean(memberRow),
      memberId: memberRow?.id ?? null,
      passwordRecovery: recoveryEventObserved,
      authUrlError: lastAuthUrlError,
    };
  }

  async function fetchMemberDetailsByQuery(
    queryBuilder,
    { includeAdminCount = false } = {}
  ) {
    const { data: member, error } = await queryBuilder.maybeSingle();

    if (error) {
      throw mapSupabaseDbError(error, 'Unable to access member profile.');
    }
    if (!member) return null;

    const queries = [
      supabase
        .from('user_roles')
        .select('role')
        .eq('user_id', member.auth_user_id)
        .maybeSingle(),
      supabase
        .from('member_contributions')
        .select('id, contribution')
        .eq('member_id', member.id)
        .order('sort_order', { ascending: true }),
      supabase
        .from('member_social_links')
        .select('id, platform, url')
        .eq('member_id', member.id)
        .order('sort_order', { ascending: true }),
      supabase
        .from('member_categories')
        .select('category_id, categories(id, name, is_active)')
        .eq('member_id', member.id),
    ];

    if (includeAdminCount) {
      queries.push(
        supabase
          .from('user_roles')
          .select('*', { count: 'exact', head: true })
          .eq('role', 'ADMIN')
      );
    }

    const [
      { data: roleRow },
      { data: contributions },
      { data: socialLinks },
      { data: memberCatRows },
      adminCountResult,
    ] = await Promise.all(queries);

    let photoUrl = null;
    if (member.profile_photo_url) {
      const { data: signed } = await supabase.storage
        .from(BUCKET)
        .createSignedUrl(member.profile_photo_url, SIGNED_URL_TTL_SECONDS);
      photoUrl = signed?.signedUrl ?? null;
    }

    const categories = (memberCatRows || [])
      .map((row) => {
        const cat = Array.isArray(row.categories)
          ? row.categories[0]
          : row.categories;
        if (!cat) return null;
        return {
          id: cat.id,
          name: cat.name,
          isActive: Boolean(cat.is_active),
        };
      })
      .filter(Boolean)
      .sort((a, b) => a.name.localeCompare(b.name));

    const links = socialLinks || [];
    return {
      id: member.id,
      userId: member.auth_user_id,
      fullName: member.full_name,
      dateOfBirth: member.date_of_birth,
      photoUrl,
      role: roleRow?.role || 'MEMBER',
      totalAdmins: adminCountResult?.count ?? null,
      createdAt: member.created_at,
      categories,
      contributions: (contributions || []).map((c) => ({
        id: c.id,
        content: c.contribution,
      })),
      instagramLinks: links.filter((l) => l.platform === 'Instagram'),
      facebookLinks: links.filter((l) => l.platform === 'Facebook'),
    };
  }

  async function registerViaEdgeFunction(payload) {
    const {
      data: { session },
    } = await supabase.auth.getSession();

    const formData = new FormData();
    if (payload.email) formData.append('email', payload.email);
    if (payload.password) formData.append('password', payload.password);
    if (payload.website) formData.append('website', payload.website);
    if (payload.captchaToken) formData.append('captchaToken', payload.captchaToken);
    formData.append('fullName', payload.fullName);
    formData.append('dateOfBirth', payload.dateOfBirth);
    formData.append(
      'categoryIds',
      JSON.stringify(payload.categoryIds || [])
    );
    formData.append(
      'contributions',
      JSON.stringify(payload.contributions || [])
    );
    formData.append(
      'instagramLinks',
      JSON.stringify(payload.instagramLinks || [])
    );
    formData.append(
      'facebookLinks',
      JSON.stringify(payload.facebookLinks || [])
    );
    if (payload.photoFile) {
      formData.append('photo', payload.photoFile);
    }

    const headers = {
      apikey: supabasePublicKey,
    };
    if (session?.access_token) {
      headers.Authorization = `Bearer ${session.access_token}`;
    } else if (!supabasePublicKey.startsWith('sb_publishable_')) {
      headers.Authorization = `Bearer ${supabasePublicKey}`;
    }

    const res = await fetch(`${supabaseUrl}/functions/v1/register-member`, {
      method: 'POST',
      headers,
      body: formData,
    });

    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw createSafeError(
        data.error || 'Unable to save registration.',
        res.status
      );
    }

    if (data.requiresEmailConfirmation) {
      return {
        memberId: data.memberId,
        requiresEmailConfirmation: true,
        email: payload.email,
        user: null,
        hasRegisteredProfile: false,
      };
    }

    if (!session && payload.email && payload.password) {
      await supabase.auth.signInWithPassword({
        email: payload.email.trim().toLowerCase(),
        password: payload.password,
      });
    }

    const updatedSession = await buildSessionState();
    return {
      memberId: data.memberId,
      user: updatedSession.user,
      hasRegisteredProfile: true,
    };
  }

  return {
    mode: 'supabase',

    async getSession() {
      const state = await buildSessionState();
      stripSensitiveUrlTokens();
      return state;
    },

    subscribeAuthChanges(callback) {
      if (!supabase) return () => {};
      const {
        data: { subscription },
      } = supabase.auth.onAuthStateChange((event) => {
        setTimeout(async () => {
          const next = await buildSessionState();
          stripSensitiveUrlTokens();
          callback(next, event);
        }, 0);
      });
      return () => subscription.unsubscribe();
    },

    async signIn(email, password, captchaToken) {
      const { error } = await supabase.auth.signInWithPassword({
        email: email.trim().toLowerCase(),
        password,
        options: captchaToken ? { captchaToken } : undefined,
      });
      if (error) {
        const rawMsg = String(error.message || '');
        if (/captcha/i.test(rawMsg)) {
          throw createSafeError(
            'Security verification (CAPTCHA) failed. Please complete the check and try again.',
            400
          );
        }
        if (/confirm/i.test(rawMsg)) {
          throw createSafeError(
            'Please confirm your email address before signing in.',
            401
          );
        }
        if (error.status === 429 || /rate|too many/i.test(rawMsg)) {
          throw createSafeError(
            'Too many sign-in attempts. Please wait a moment and try again.',
            429
          );
        }
        if (
          error.name === 'AuthRetryableFetchError' ||
          error.status === 0 ||
          /fetch|network|timeout/i.test(rawMsg)
        ) {
          throw createSafeError(
            'Unable to reach authentication service. Please check your connection or project status.',
            503
          );
        }
        throw createSafeError('Invalid email or password.', 401);
      }
      recoveryEventObserved = false;
      return buildSessionState();
    },

    async signOut() {
      recoveryEventObserved = false;
      lastAuthUrlError = '';
      const { error } = await supabase.auth.signOut();
      if (error) {
        throw createSafeError('Unable to sign out cleanly.', 500);
      }
      return { ok: true };
    },

    async requestPasswordReset(email, captchaToken) {
      const normalized = String(email || '').trim().toLowerCase();
      if (!normalized) {
        throw createSafeError('Please enter your email address.', 400);
      }
      const redirectTo =
        typeof window !== 'undefined'
          ? `${window.location.origin}/reset-password`
          : undefined;
      const { error } = await supabase.auth.resetPasswordForEmail(normalized, {
        redirectTo,
        ...(captchaToken ? { captchaToken } : {}),
      });
      if (error) {
        const rawMsg = String(error.message || '');
        if (/captcha/i.test(rawMsg)) {
          throw createSafeError(
            'Security verification (CAPTCHA) failed. Please complete the check and try again.',
            400
          );
        }
        if (error.status === 429 || /rate|limit|too many|seconds/i.test(rawMsg)) {
          throw createSafeError(
            'Too many reset emails requested. Please wait a moment before trying again.',
            429
          );
        }
        if (
          error.name === 'AuthRetryableFetchError' ||
          error.status === 0 ||
          /fetch|network|timeout/i.test(rawMsg)
        ) {
          throw createSafeError(
            'Unable to reach authentication service. Please check your connection.',
            503
          );
        }
      }
      return { ok: true };
    },

    async updatePassword(newPassword) {
      const { error } = await supabase.auth.updateUser({
        password: newPassword,
      });
      if (error) {
        throw createSafeError(
          'Unable to update password. Please ensure your reset link is still valid.',
          400
        );
      }
      recoveryEventObserved = false;
      lastAuthUrlError = '';
      return buildSessionState();
    },

    async getActiveCategories() {
      const { data, error } = await supabase
        .from('categories')
        .select('id, name, is_active')
        .eq('is_active', true)
        .order('name', { ascending: true });

      if (error) {
        throw mapSupabaseDbError(error, 'Unable to load categories.');
      }

      return (data || []).map((c) => ({
        id: c.id,
        name: c.name,
        isActive: Boolean(c.is_active),
      }));
    },

    async registerMember(payload) {
      if (useEdgeRegistration) {
        return registerViaEdgeFunction(payload);
      }

      const {
        data: { user: existingUser },
      } = await supabase.auth.getUser();

      let activeUser = existingUser;
      if (!activeUser) {
        const email = payload.email.trim().toLowerCase();
        const emailRedirectTo =
          typeof window !== 'undefined'
            ? `${window.location.origin}/register`
            : undefined;
        const signUpOptions = {};
        if (emailRedirectTo) signUpOptions.emailRedirectTo = emailRedirectTo;
        if (payload.captchaToken) signUpOptions.captchaToken = payload.captchaToken;
        const { data: signUpData, error: signUpErr } =
          await supabase.auth.signUp({
            email,
            password: payload.password,
            options:
              Object.keys(signUpOptions).length > 0 ? signUpOptions : undefined,
          });
        if (signUpErr) {
          const rawMsg = signUpErr.message || '';
          if (/captcha/i.test(rawMsg)) {
            throw createSafeError(
              'Security verification (CAPTCHA) failed. Please complete the check and try again.',
              400
            );
          }
          const isDup = /already|exists|registered/i.test(rawMsg);
          const isRate = /rate|limit|too many/i.test(rawMsg);
          throw createSafeError(
            isDup
              ? 'An account with this email already exists. Please sign in instead.'
              : isRate
                ? 'Too many attempts. Please wait a few minutes before trying again.'
                : 'Unable to create account with the provided credentials.',
            isDup ? 409 : isRate ? 429 : 400
          );
        }
        if (!signUpData.session || !signUpData.user) {
          return {
            memberId: null,
            requiresEmailConfirmation: true,
            email,
            user: null,
            hasRegisteredProfile: false,
          };
        }
        activeUser = signUpData.user;
      }

      const { data: memberId, error: rpcErr } = await supabase.rpc(
        'register_member',
        {
          p_full_name: payload.fullName,
          p_date_of_birth: payload.dateOfBirth,
          p_profile_photo_url: null,
          p_contributions: payload.contributions || [],
          p_instagram_links: payload.instagramLinks || [],
          p_facebook_links: payload.facebookLinks || [],
          p_category_ids: payload.categoryIds || [],
        }
      );

      if (rpcErr || !memberId) {
        throw mapSupabaseDbError(rpcErr, 'Unable to save registration.');
      }

      if (payload.photoFile) {
        const objectPath = `${memberId}/profile.webp`;
        const { error: uploadErr } = await supabase.storage
          .from(BUCKET)
          .upload(objectPath, payload.photoFile, {
            contentType: 'image/webp',
            cacheControl: '3600',
            upsert: false,
          });

        if (uploadErr) {
          throw createSafeError(
            'Your profile was saved, but uploading the photograph failed.',
            400
          );
        }

        const { error: photoRpcErr } = await supabase.rpc(
          'set_initial_member_photo',
          {
            p_member_id: memberId,
            p_photo_path: objectPath,
          }
        );

        if (photoRpcErr) {
          throw createSafeError(
            'Your profile was saved, but linking your photograph failed.',
            400
          );
        }
      }

      const session = await buildSessionState();
      return {
        memberId,
        user: session.user,
        hasRegisteredProfile: true,
      };
    },

    async getMyMemberProfile() {
      const {
        data: { user },
      } = await supabase.auth.getUser();
      if (!user) return null;

      return fetchMemberDetailsByQuery(
        supabase
          .from('members')
          .select(
            'id, auth_user_id, full_name, date_of_birth, profile_photo_url, created_at'
          )
          .eq('auth_user_id', user.id),
        { includeAdminCount: false }
      );
    },

    async getAdminOverview() {
      const [{ data, error }, { count: contributionsCount, error: contribErr }] =
        await Promise.all([
          supabase.rpc('get_admin_dashboard_overview'),
          supabase
            .from('member_contributions')
            .select('*', { count: 'exact', head: true }),
        ]);

      if (error) {
        throw mapSupabaseDbError(error, 'Unable to load administrator overview.');
      }
      if (contribErr) {
        throw mapSupabaseDbError(
          contribErr,
          'Unable to load contribution summary.'
        );
      }

      const rawMembers = Array.isArray(data?.members) ? data.members : [];
      const signedMap = await buildSignedPhotoMap(
        rawMembers.map((m) => m.profile_photo_url)
      );

      return {
        totalMembers: data?.totalMembers ?? 0,
        totalAdmins: data?.totalAdmins ?? 0,
        totalContributions:
          data?.totalContributions ?? contributionsCount ?? 0,
        totalCategories:
          data?.totalCategories ??
          (Array.isArray(data?.categories)
            ? data.categories.filter((c) => c.isActive).length
            : 0),
        categories: Array.isArray(data?.categories) ? data.categories : [],
        members: rawMembers.map((m) => ({
          id: m.id,
          userId: m.auth_user_id,
          fullName: m.full_name,
          dateOfBirth: m.date_of_birth,
          photoUrl: m.profile_photo_url
            ? signedMap.get(m.profile_photo_url) || null
            : null,
          role: m.role,
          createdAt: m.created_at,
          categories: Array.isArray(m.categories) ? m.categories : [],
        })),
      };
    },

    async getAdminCategories() {
      const { data, error } = await supabase.rpc(
        'admin_get_categories_with_counts'
      );
      if (error) {
        throw mapSupabaseDbError(error, 'Unable to load categories.');
      }
      return Array.isArray(data) ? data : [];
    },

    async createCategory(name) {
      const { data, error } = await supabase.rpc('admin_create_category', {
        p_name: name,
      });
      if (error) {
        throw mapSupabaseDbError(error, 'Unable to create category.');
      }
      return data;
    },

    async updateCategory(categoryId, updates) {
      if (!isValidUuid(categoryId)) {
        throw createSafeError('Invalid category identifier.', 400);
      }
      const { data, error } = await supabase.rpc('admin_update_category', {
        p_category_id: categoryId,
        p_name: updates?.name ?? null,
        p_is_active:
          typeof updates?.isActive === 'boolean' ? updates.isActive : null,
      });
      if (error) {
        throw mapSupabaseDbError(error, 'Unable to update category.');
      }
      return data;
    },

    async deleteCategory(categoryId) {
      if (!isValidUuid(categoryId)) {
        throw createSafeError('Invalid category identifier.', 400);
      }
      const { error } = await supabase.rpc('admin_delete_category', {
        p_category_id: categoryId,
      });
      if (error) {
        throw mapSupabaseDbError(error, 'Unable to delete category.');
      }
      return { ok: true };
    },

    async getCategoryMembers(categoryId) {
      if (!isValidUuid(categoryId)) {
        throw createSafeError('Invalid category identifier.', 400);
      }
      const { data, error } = await supabase.rpc('admin_get_category_members', {
        p_category_id: categoryId,
      });
      if (error) {
        throw mapSupabaseDbError(error, 'Unable to load category members.');
      }

      const rawMembers = Array.isArray(data?.members) ? data.members : [];
      const signedMap = await buildSignedPhotoMap(
        rawMembers.map((m) => m.profile_photo_url)
      );

      return {
        category: data?.category,
        members: rawMembers.map((m) => ({
          id: m.id,
          userId: m.auth_user_id,
          fullName: m.full_name,
          dateOfBirth: m.date_of_birth,
          photoUrl: m.profile_photo_url
            ? signedMap.get(m.profile_photo_url) || null
            : null,
          role: m.role,
          createdAt: m.created_at,
          categories: Array.isArray(m.categories) ? m.categories : [],
        })),
      };
    },

    async getMemberProfile(memberId) {
      if (!isValidUuid(memberId)) {
        throw createSafeError('Invalid member identifier.', 400);
      }
      const profile = await fetchMemberDetailsByQuery(
        supabase
          .from('members')
          .select(
            'id, auth_user_id, full_name, date_of_birth, profile_photo_url, created_at'
          )
          .eq('id', memberId),
        { includeAdminCount: true }
      );
      if (!profile) {
        throw createSafeError('Member not found.', 404);
      }
      return profile;
    },

    async updateMemberProfile(memberId, payload) {
      if (!isValidUuid(memberId)) {
        throw createSafeError('Invalid member identifier.', 400);
      }

      const { error } = await supabase.rpc('admin_update_member_profile', {
        p_member_id: memberId,
        p_full_name: payload.fullName,
        p_date_of_birth: payload.dateOfBirth,
        p_category_ids: payload.categoryIds || [],
        p_instagram_links: payload.instagramLinks || [],
        p_facebook_links: payload.facebookLinks || [],
        p_contributions: Array.isArray(payload.contributions)
          ? payload.contributions
          : null,
      });

      if (error) {
        throw mapSupabaseDbError(error, 'Unable to update member details.');
      }

      return this.getMemberProfile(memberId);
    },

    async deleteMember(memberId) {
      if (!isValidUuid(memberId)) {
        throw createSafeError('Invalid member identifier.', 400);
      }

      const {
        data: { session },
      } = await supabase.auth.getSession();

      if (!session?.access_token) {
        throw createSafeError('Authentication required.', 401);
      }

      let res;
      try {
        res = await fetch(`${supabaseUrl}/functions/v1/delete-member`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            apikey: supabasePublicKey,
            Authorization: `Bearer ${session.access_token}`,
          },
          body: JSON.stringify({ memberId }),
        });
      } catch {
        throw createSafeError(
          'Member removal Edge Function (delete-member) is unreachable. Ensure it is deployed on Supabase.',
          503
        );
      }

      if (res.status === 404) {
        const body = await res.json().catch(() => null);
        if (!body?.error) {
          throw createSafeError(
            'Member removal Edge Function (delete-member) is not deployed on Supabase yet.',
            501
          );
        }
        throw createSafeError(body.error, 404);
      }

      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw createSafeError(
          data.error || 'Unable to remove member.',
          res.status
        );
      }

      return data;
    },

    async setMemberRole(targetUserId, role) {
      if (!isValidUuid(targetUserId)) {
        throw createSafeError('Invalid user identifier.', 400);
      }
      const { data, error } = await supabase.rpc('set_member_role', {
        p_target_user_id: targetUserId,
        p_new_role: role,
      });
      if (error) {
        throw mapSupabaseDbError(error, 'Unable to update member role.');
      }
      return { userId: targetUserId, role: data };
    },

    async updateMemberPhoto(memberId, photoFile) {
      if (!isValidUuid(memberId)) {
        throw createSafeError('Invalid member identifier.', 400);
      }
      const { data: member, error: fetchErr } = await supabase
        .from('members')
        .select('id, profile_photo_url')
        .eq('id', memberId)
        .single();

      if (fetchErr || !member) {
        throw createSafeError('Member record not found.', 404);
      }

      const oldPath = member.profile_photo_url || null;
      const targetPath = `${memberId}/profile.webp`;
      const backupPath = `${memberId}/profile-backup.webp`;
      let hasBackup = false;

      if (oldPath === targetPath) {
        await supabase.storage.from(BUCKET).remove([backupPath]).catch(() => {});
        const { error: copyErr } = await supabase.storage
          .from(BUCKET)
          .copy(targetPath, backupPath);
        if (!copyErr) {
          hasBackup = true;
        }
      }

      const { error: uploadErr } = await supabase.storage
        .from(BUCKET)
        .upload(targetPath, photoFile, {
          contentType: 'image/webp',
          cacheControl: '3600',
          upsert: true,
        });

      if (uploadErr) {
        if (hasBackup) {
          await supabase.storage.from(BUCKET).remove([backupPath]).catch(() => {});
        }
        throw createSafeError(
          'Failed to upload new photograph. Previous photograph preserved.',
          400
        );
      }

      const { error: dbErr } = await supabase.rpc('admin_set_member_photo', {
        p_member_id: memberId,
        p_photo_path: targetPath,
      });

      if (dbErr) {
        if (hasBackup) {
          await supabase.storage.from(BUCKET).remove([targetPath]).catch(() => {});
          await supabase.storage.from(BUCKET).copy(backupPath, targetPath).catch(() => {});
          await supabase.storage.from(BUCKET).remove([backupPath]).catch(() => {});
        } else if (oldPath !== targetPath) {
          await supabase.storage.from(BUCKET).remove([targetPath]).catch(() => {});
        }
        throw mapSupabaseDbError(
          dbErr,
          'Failed to update photo path in database. Previous photograph preserved.'
        );
      }

      if (hasBackup) {
        await supabase.storage.from(BUCKET).remove([backupPath]).catch(() => {});
      } else if (oldPath && oldPath !== targetPath) {
        await supabase.storage.from(BUCKET).remove([oldPath]).catch(() => {});
      }

      const { data: signed } = await supabase.storage
        .from(BUCKET)
        .createSignedUrl(targetPath, SIGNED_URL_TTL_SECONDS);

      return { photoUrl: signed?.signedUrl ?? null };
    },

    async deleteMemberPhoto(memberId) {
      if (!isValidUuid(memberId)) {
        throw createSafeError('Invalid member identifier.', 400);
      }
      const { data: member, error: fetchErr } = await supabase
        .from('members')
        .select('id, profile_photo_url')
        .eq('id', memberId)
        .single();

      if (fetchErr || !member) {
        throw createSafeError('Member record not found.', 404);
      }

      const oldPath = member.profile_photo_url || null;

      const { error: dbErr } = await supabase.rpc('admin_set_member_photo', {
        p_member_id: memberId,
        p_photo_path: null,
      });

      if (dbErr) {
        throw mapSupabaseDbError(dbErr, 'Unable to remove photograph.');
      }

      if (oldPath) {
        await supabase.storage.from(BUCKET).remove([oldPath]).catch(() => {});
      }

      return { photoUrl: null };
    },
  };
}
