import { createClient } from '@supabase/supabase-js';
import { validatePasswordStrength } from '../shared/validation.js';
import { loadEnvFile } from '../server/env.js';

loadEnvFile();

const supabaseUrl = String(process.env.VITE_SUPABASE_URL ?? '').trim();
const publicKey = String(
  process.env.VITE_SUPABASE_ANON_KEY ||
    process.env.VITE_SUPABASE_PUBLISHABLE_KEY ||
    ''
).trim();
const serviceRoleKey = String(
  process.env.SUPABASE_SERVICE_ROLE_KEY ||
    process.env.SUPABASE_SECRET_KEY ||
    ''
).trim();
const adminEmail = String(process.env.INITIAL_ADMIN_EMAIL ?? '').trim().toLowerCase();
const adminPassword = String(process.env.INITIAL_ADMIN_PASSWORD ?? '');

if (!supabaseUrl || !serviceRoleKey) {
  console.error(
    'Error: VITE_SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY (or SUPABASE_SECRET_KEY) must be set in .env.'
  );
  process.exit(1);
}

if (
  serviceRoleKey.startsWith('sb_publishable_') ||
  (publicKey && serviceRoleKey === publicKey)
) {
  console.error(
    [
      'Error: SUPABASE_SERVICE_ROLE_KEY is currently set to a public/publishable key (sb_publishable_...).',
      'Public keys cannot create admin accounts.',
      'In Supabase Dashboard -> Project Settings -> API Keys:',
      '  - Copy your Secret key (starts with "sb_secret_...") OR legacy service_role JWT (starts with "eyJ..."),',
      '  - Paste it into SUPABASE_SERVICE_ROLE_KEY in .env, then re-run `npm run seed:supabase`.',
    ].join('\n')
  );
  process.exit(1);
}

if (!adminEmail || !adminPassword) {
  console.error(
    'Error: INITIAL_ADMIN_EMAIL and INITIAL_ADMIN_PASSWORD must be set in .env.'
  );
  process.exit(1);
}

const pwdCheck = validatePasswordStrength(adminPassword, adminEmail);
if (!pwdCheck.valid) {
  console.error(
    `Error: Weak INITIAL_ADMIN_PASSWORD rejected. ${pwdCheck.error}`
  );
  process.exit(1);
}

const supabaseAdmin = createClient(supabaseUrl, serviceRoleKey, {
  auth: { autoRefreshToken: false, persistSession: false },
});

async function seed() {
  const { data: listData, error: listErr } =
    await supabaseAdmin.auth.admin.listUsers({ perPage: 1000 });
  if (listErr) throw listErr;

  let user = listData.users.find(
    (u) => u.email?.toLowerCase() === adminEmail
  );

  if (!user) {
    const { data: created, error: createErr } =
      await supabaseAdmin.auth.admin.createUser({
        email: adminEmail,
        password: adminPassword,
        email_confirm: true,
      });
    if (createErr) throw createErr;
    user = created.user;
    console.log(`Created auth user: ${adminEmail} (${user.id})`);
  } else {
    const { error: updateErr } = await supabaseAdmin.auth.admin.updateUserById(
      user.id,
      { password: adminPassword, email_confirm: true }
    );
    if (updateErr) throw updateErr;
    console.log(`Updated existing auth user: ${adminEmail} (${user.id})`);
  }

  const { error: roleErr } = await supabaseAdmin
    .from('user_roles')
    .upsert({ user_id: user.id, role: 'ADMIN' }, { onConflict: 'user_id' });

  if (roleErr) throw roleErr;
  console.log(`Verified ADMIN role in user_roles for ${adminEmail}`);
}

seed().catch((err) => {
  console.error('Supabase admin seed failed:', err.message || err);
  process.exitCode = 1;
});
