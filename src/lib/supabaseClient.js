import { createClient } from '@supabase/supabase-js';

export const supabaseUrl = String(import.meta.env.VITE_SUPABASE_URL || '').trim();

// Support both Supabase's anon key and newer publishable key env names.
// NEVER place SUPABASE_SERVICE_ROLE_KEY in frontend code.
export const supabasePublicKey = String(
  import.meta.env.VITE_SUPABASE_ANON_KEY ||
    import.meta.env.VITE_SUPABASE_PUBLISHABLE_KEY ||
    ''
).trim();

export const useEdgeRegistration =
  String(import.meta.env.VITE_SUPABASE_USE_EDGE_REGISTER || 'false')
    .trim()
    .toLowerCase() === 'true';

export const isSupabaseConfigured = Boolean(supabaseUrl && supabasePublicKey);

export const supabase = isSupabaseConfigured
  ? createClient(supabaseUrl, supabasePublicKey, {
      auth: {
        persistSession: true,
        autoRefreshToken: true,
        detectSessionInUrl: true,
      },
    })
  : null;
