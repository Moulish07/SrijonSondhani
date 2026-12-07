import {
  isSupabaseConfigured,
  supabaseConfigError,
} from '../lib/supabaseClient.js';
import { localApiAdapter } from './localApiAdapter.js';
import { createSupabaseAdapter } from './supabaseAdapter.js';

function createUnconfiguredProductionAdapter() {
  const errorMessage = `${
    supabaseConfigError || 'Supabase configuration is missing.'
  } Add VITE_SUPABASE_URL and VITE_SUPABASE_PUBLISHABLE_KEY (or VITE_SUPABASE_ANON_KEY) in Vercel Project Settings -> Environment Variables and redeploy.`;

  const rejectUnconfigured = () => {
    const err = new Error(errorMessage);
    err.status = 500;
    return Promise.reject(err);
  };

  return {
    mode: 'unconfigured',
    configurationError: errorMessage,
    async getSession() {
      return { user: null, hasRegisteredProfile: false, memberId: null };
    },
    signIn: rejectUnconfigured,
    async signOut() {
      return { ok: true };
    },
    requestPasswordReset: rejectUnconfigured,
    updatePassword: rejectUnconfigured,
    getActiveCategories: rejectUnconfigured,
    registerMember: rejectUnconfigured,
    getMyMemberProfile: rejectUnconfigured,
    getAdminOverview: rejectUnconfigured,
    getAdminCategories: rejectUnconfigured,
    createCategory: rejectUnconfigured,
    updateCategory: rejectUnconfigured,
    deleteCategory: rejectUnconfigured,
    getCategoryMembers: rejectUnconfigured,
    getMemberProfile: rejectUnconfigured,
    updateMemberProfile: rejectUnconfigured,
    deleteMember: rejectUnconfigured,
    setMemberRole: rejectUnconfigured,
    updateMemberPhoto: rejectUnconfigured,
    deleteMemberPhoto: rejectUnconfigured,
  };
}

// Never silently fall back to local /api/* routes in a static production build;
// doing so sends POST requests to static rewrites and produces HTTP 405 errors.
export const portalService = isSupabaseConfigured
  ? createSupabaseAdapter()
  : import.meta.env.DEV
    ? localApiAdapter
    : createUnconfiguredProductionAdapter();
