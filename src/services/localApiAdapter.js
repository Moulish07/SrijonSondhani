async function parseApiResponse(response) {
  const contentType = response.headers.get('content-type') || '';
  const data = contentType.includes('application/json')
    ? await response.json().catch(() => ({}))
    : {};

  if (!response.ok) {
    const err = new Error(data.error || `Request failed (${response.status})`);
    err.status = response.status;
    if (data.fieldErrors) err.fieldErrors = data.fieldErrors;
    throw err;
  }

  return data;
}

export const localApiAdapter = {
  mode: 'local',

  async getSession() {
    const res = await fetch('/api/auth/session', { credentials: 'include' });
    return parseApiResponse(res);
  },

  async signIn(email, password) {
    const res = await fetch('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'include',
      body: JSON.stringify({ email, password }),
    });
    return parseApiResponse(res);
  },

  async signOut() {
    const res = await fetch('/api/auth/logout', {
      method: 'POST',
      credentials: 'include',
    });
    return parseApiResponse(res);
  },

  async requestPasswordReset() {
    return { ok: true, localMode: true };
  },

  async updatePassword(newPassword) {
    const res = await fetch('/api/auth/password', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'include',
      body: JSON.stringify({ newPassword }),
    });
    return parseApiResponse(res);
  },

  async getActiveCategories() {
    const res = await fetch('/api/categories', { credentials: 'include' });
    return parseApiResponse(res);
  },

  async registerMember(payload) {
    const formData = new FormData();
    if (payload.email) formData.append('email', payload.email);
    if (payload.password) formData.append('password', payload.password);
    if (payload.website) formData.append('website', payload.website);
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

    const res = await fetch('/api/register', {
      method: 'POST',
      credentials: 'include',
      body: formData,
    });
    return parseApiResponse(res);
  },

  async getMyMemberProfile() {
    const res = await fetch('/api/members/me', {
      credentials: 'include',
    });
    if (res.status === 404) return null;
    return parseApiResponse(res);
  },

  async getAdminOverview() {
    const res = await fetch('/api/admin/overview', {
      credentials: 'include',
    });
    return parseApiResponse(res);
  },

  async getAdminCategories() {
    const res = await fetch('/api/admin/categories', {
      credentials: 'include',
    });
    return parseApiResponse(res);
  },

  async createCategory(name) {
    const res = await fetch('/api/admin/categories', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'include',
      body: JSON.stringify({ name }),
    });
    return parseApiResponse(res);
  },

  async updateCategory(categoryId, updates) {
    const res = await fetch(
      `/api/admin/categories/${encodeURIComponent(categoryId)}`,
      {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify(updates),
      }
    );
    return parseApiResponse(res);
  },

  async deleteCategory(categoryId) {
    const res = await fetch(
      `/api/admin/categories/${encodeURIComponent(categoryId)}`,
      {
        method: 'DELETE',
        credentials: 'include',
      }
    );
    return parseApiResponse(res);
  },

  async getCategoryMembers(categoryId) {
    const res = await fetch(
      `/api/admin/categories/${encodeURIComponent(categoryId)}/members`,
      { credentials: 'include' }
    );
    return parseApiResponse(res);
  },

  async getMemberProfile(memberId) {
    const res = await fetch(
      `/api/admin/members/${encodeURIComponent(memberId)}`,
      {
        credentials: 'include',
      }
    );
    return parseApiResponse(res);
  },

  async updateMemberProfile(memberId, payload) {
    const res = await fetch(
      `/api/admin/members/${encodeURIComponent(memberId)}`,
      {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify(payload),
      }
    );
    return parseApiResponse(res);
  },

  async deleteMember(memberId) {
    const res = await fetch(
      `/api/admin/members/${encodeURIComponent(memberId)}`,
      {
        method: 'DELETE',
        credentials: 'include',
      }
    );
    return parseApiResponse(res);
  },

  async setMemberRole(targetUserId, role) {
    const res = await fetch(
      `/api/admin/users/${encodeURIComponent(targetUserId)}/role`,
      {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({ role }),
      }
    );
    return parseApiResponse(res);
  },

  async updateMemberPhoto(memberId, photoFile) {
    const formData = new FormData();
    formData.append('photo', photoFile);
    const res = await fetch(
      `/api/admin/members/${encodeURIComponent(memberId)}/photo`,
      {
        method: 'PATCH',
        credentials: 'include',
        body: formData,
      }
    );
    return parseApiResponse(res);
  },

  async deleteMemberPhoto(memberId) {
    const res = await fetch(
      `/api/admin/members/${encodeURIComponent(memberId)}/photo`,
      {
        method: 'DELETE',
        credentials: 'include',
      }
    );
    return parseApiResponse(res);
  },
};
