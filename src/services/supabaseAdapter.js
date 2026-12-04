import {
  supabase,
  supabasePublicKey,
  supabaseUrl,
  useEdgeRegistration,
} from '../lib/supabaseClient.js';

const BUCKET = 'member-photos';
const SIGNED_URL_TTL_SECONDS = 300;

export function createSupabaseAdapter() {
  async function buildSessionState() {
    if (!supabase) {
      return { user: null, hasRegisteredProfile: false, memberId: null };
    }

    const {
      data: { user },
      error: userErr,
    } = await supabase.auth.getUser();

    if (userErr || !user) {
      return { user: null, hasRegisteredProfile: false, memberId: null };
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
    };
  }

  async function fetchMemberDetailsByQuery(queryBuilder) {
    const { data: member, error } = await queryBuilder.maybeSingle();

    if (error) {
      const err = new Error(error.message);
      err.status = 403;
      throw err;
    }
    if (!member) return null;

    const [
      { data: roleRow },
      { count: adminCount },
      { data: contributions },
      { data: socialLinks },
    ] = await Promise.all([
      supabase
        .from('user_roles')
        .select('role')
        .eq('user_id', member.auth_user_id)
        .maybeSingle(),
      supabase
        .from('user_roles')
        .select('*', { count: 'exact', head: true })
        .eq('role', 'ADMIN'),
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
    ]);

    let photoUrl = null;
    if (member.profile_photo_url) {
      const { data: signed } = await supabase.storage
        .from(BUCKET)
        .createSignedUrl(member.profile_photo_url, SIGNED_URL_TTL_SECONDS);
      photoUrl = signed?.signedUrl ?? null;
    }

    const links = socialLinks || [];
    return {
      id: member.id,
      userId: member.auth_user_id,
      fullName: member.full_name,
      dateOfBirth: member.date_of_birth,
      photoUrl,
      role: roleRow?.role || 'MEMBER',
      totalAdmins: adminCount ?? null,
      createdAt: member.created_at,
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
    formData.append('fullName', payload.fullName);
    formData.append('dateOfBirth', payload.dateOfBirth);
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
      const err = new Error(data.error || 'Unable to save registration.');
      err.status = res.status;
      throw err;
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
      return buildSessionState();
    },

    subscribeAuthChanges(callback) {
      if (!supabase) return () => {};
      const {
        data: { subscription },
      } = supabase.auth.onAuthStateChange(async () => {
        const next = await buildSessionState();
        callback(next);
      });
      return () => subscription.unsubscribe();
    },

    async signIn(email, password) {
      const { error } = await supabase.auth.signInWithPassword({
        email: email.trim().toLowerCase(),
        password,
      });
      if (error) {
        const err = new Error(error.message || 'Invalid email or password.');
        err.status = 401;
        throw err;
      }
      return buildSessionState();
    },

    async signOut() {
      const { error } = await supabase.auth.signOut();
      if (error) throw new Error(error.message);
      return { ok: true };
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
        const { data: signUpData, error: signUpErr } =
          await supabase.auth.signUp({
            email: payload.email.trim().toLowerCase(),
            password: payload.password,
          });
        if (signUpErr) {
          const err = new Error(signUpErr.message);
          err.status = /already|exists|registered/i.test(signUpErr.message)
            ? 409
            : 400;
          throw err;
        }
        if (!signUpData.session || !signUpData.user) {
          throw new Error(
            'Account created. Please confirm your email (or deploy the register-member Edge Function / disable email confirmation in Supabase Auth) to complete registration.'
          );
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
        }
      );

      if (rpcErr || !memberId) {
        const err = new Error(rpcErr?.message || 'Unable to register member.');
        err.status = rpcErr?.code === '23505' ? 409 : 400;
        throw err;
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
          throw new Error(
            uploadErr.message ||
              'Your profile was saved, but uploading the photo failed.'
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
          await supabase.storage.from(BUCKET).remove([objectPath]);
          throw new Error(
            photoRpcErr.message || 'Unable to link uploaded profile photograph.'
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
          .eq('auth_user_id', user.id)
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
        const err = new Error(error.message);
        err.status = error.code === '42501' ? 403 : 400;
        throw err;
      }
      if (contribErr) {
        const err = new Error(contribErr.message);
        err.status = 403;
        throw err;
      }

      const rawMembers = Array.isArray(data?.members) ? data.members : [];
      const paths = rawMembers.map((m) => m.profile_photo_url).filter(Boolean);
      const signedMap = new Map();

      if (paths.length > 0) {
        const { data: signedUrls } = await supabase.storage
          .from(BUCKET)
          .createSignedUrls(paths, SIGNED_URL_TTL_SECONDS);
        for (const item of signedUrls || []) {
          if (item.path && item.signedUrl) {
            signedMap.set(item.path, item.signedUrl);
          }
        }
      }

      return {
        totalMembers: data?.totalMembers ?? 0,
        totalAdmins: data?.totalAdmins ?? 0,
        totalContributions:
          data?.totalContributions ?? contributionsCount ?? 0,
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
        })),
      };
    },

    async getMemberProfile(memberId) {
      const profile = await fetchMemberDetailsByQuery(
        supabase
          .from('members')
          .select(
            'id, auth_user_id, full_name, date_of_birth, profile_photo_url, created_at'
          )
          .eq('id', memberId)
      );
      if (!profile) {
        const err = new Error('Member not found.');
        err.status = 404;
        throw err;
      }
      return profile;
    },

    async setMemberRole(targetUserId, role) {
      const { data, error } = await supabase.rpc('set_member_role', {
        p_target_user_id: targetUserId,
        p_new_role: role,
      });
      if (error) {
        const err = new Error(error.message);
        err.status = error.code === '42501' ? 403 : 409;
        throw err;
      }
      return { userId: targetUserId, role: data };
    },

    async updateMemberPhoto(memberId, photoFile) {
      const { data: member, error: fetchErr } = await supabase
        .from('members')
        .select('id, profile_photo_url')
        .eq('id', memberId)
        .single();

      if (fetchErr || !member) {
        throw new Error(fetchErr?.message || 'Member record not found.');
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
        throw new Error(
          uploadErr.message ||
            'Failed to upload new photograph. Previous photograph preserved.'
        );
      }

      const { error: dbErr } = await supabase.rpc('admin_set_member_photo', {
        p_member_id: memberId,
        p_photo_path: targetPath,
      });

      if (dbErr) {
        // Restore previous photograph cleanly on database update failure
        if (hasBackup) {
          await supabase.storage.from(BUCKET).remove([targetPath]).catch(() => {});
          await supabase.storage.from(BUCKET).copy(backupPath, targetPath).catch(() => {});
          await supabase.storage.from(BUCKET).remove([backupPath]).catch(() => {});
        } else if (oldPath !== targetPath) {
          await supabase.storage.from(BUCKET).remove([targetPath]).catch(() => {});
        }
        const err = new Error(
          dbErr.message ||
            'Failed to update photo path in database. Previous photograph preserved.'
        );
        err.status = dbErr.code === '42501' ? 403 : 400;
        throw err;
      }

      // Database succeeded: remove backup or legacy previous photo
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
      const { data: member, error: fetchErr } = await supabase
        .from('members')
        .select('id, profile_photo_url')
        .eq('id', memberId)
        .single();

      if (fetchErr || !member) {
        throw new Error(fetchErr?.message || 'Member record not found.');
      }

      const oldPath = member.profile_photo_url || null;

      const { error: dbErr } = await supabase.rpc('admin_set_member_photo', {
        p_member_id: memberId,
        p_photo_path: null,
      });

      if (dbErr) {
        const err = new Error(dbErr.message || 'Unable to remove photo.');
        err.status = dbErr.code === '42501' ? 403 : 400;
        throw err;
      }

      if (oldPath) {
        await supabase.storage.from(BUCKET).remove([oldPath]).catch(() => {});
      }

      return { photoUrl: null };
    },
  };
}
