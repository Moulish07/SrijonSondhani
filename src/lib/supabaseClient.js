import { createClient } from '@supabase/supabase-js';

function cleanEnvValue(raw) {
  return String(raw || '')
    .trim()
    .replace(/^['"]|['"]$/g, '');
}

function normalizeSupabaseUrl(raw) {
  const cleaned = cleanEnvValue(raw).replace(/\/+$/, '');
  // Guard against pasting /auth/v1 or /rest/v1 into VITE_SUPABASE_URL
  return cleaned.replace(/\/(auth|rest|storage|functions)\/v1$/i, '');
}

export const supabaseUrl = normalizeSupabaseUrl(
  import.meta.env.VITE_SUPABASE_URL
);

// Support both Supabase's anon key and newer publishable key env names.
// NEVER place SUPABASE_SERVICE_ROLE_KEY in frontend code.
export const supabasePublicKey = cleanEnvValue(
  import.meta.env.VITE_SUPABASE_ANON_KEY ||
    import.meta.env.VITE_SUPABASE_PUBLISHABLE_KEY ||
    import.meta.env.VITE_SUPABASE_KEY ||
    ''
);

export const useEdgeRegistration =
  cleanEnvValue(import.meta.env.VITE_SUPABASE_USE_EDGE_REGISTER).toLowerCase() ===
  'true';

export const turnstileSiteKey = cleanEnvValue(
  import.meta.env.VITE_TURNSTILE_SITE_KEY || ''
);

export const hasValidSupabaseUrl = /^https?:\/\/[^/\s]+/i.test(supabaseUrl);
export const isSupabaseConfigured = Boolean(
  hasValidSupabaseUrl && supabasePublicKey
);

export const supabaseConfigError = !hasValidSupabaseUrl
  ? 'VITE_SUPABASE_URL is missing or invalid in this deployment.'
  : !supabasePublicKey
    ? 'VITE_SUPABASE_PUBLISHABLE_KEY (or VITE_SUPABASE_ANON_KEY) is missing in this deployment.'
    : null;

export const supabase = isSupabaseConfigured
  ? createClient(supabaseUrl, supabasePublicKey, {
      auth: {
        flowType: 'pkce',
        persistSession: true,
        autoRefreshToken: true,
        detectSessionInUrl: true,
      },
    })
  : null;
