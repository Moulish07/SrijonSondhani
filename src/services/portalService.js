import { isSupabaseConfigured } from '../lib/supabaseClient.js';
import { localApiAdapter } from './localApiAdapter.js';
import { createSupabaseAdapter } from './supabaseAdapter.js';

export const portalService = isSupabaseConfigured
  ? createSupabaseAdapter()
  : localApiAdapter;
