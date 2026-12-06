import crypto from 'node:crypto';
import { validatePasswordStrength } from '../shared/validation.js';
import { loadEnvFile } from '../server/env.js';
import { createDatabase, runInTransaction } from '../server/db.js';
import { hashPassword } from '../server/auth.js';

loadEnvFile();

const email = String(process.env.INITIAL_ADMIN_EMAIL ?? '').trim().toLowerCase();
const password = String(process.env.INITIAL_ADMIN_PASSWORD ?? '');

if (!email || !password) {
  console.error(
    'Error: INITIAL_ADMIN_EMAIL and INITIAL_ADMIN_PASSWORD must be set in .env or environment variables.'
  );
  process.exit(1);
}

const pwdCheck = validatePasswordStrength(password, email);
if (!pwdCheck.valid) {
  console.error(`Error: Weak INITIAL_ADMIN_PASSWORD rejected. ${pwdCheck.error}`);
  process.exit(1);
}

const db = createDatabase();

try {
  const result = runInTransaction(db, () => {
    const existing = db
      .prepare('SELECT id, email FROM users WHERE email = ?')
      .get(email);

    let userId;
    let action;
    if (existing) {
      userId = existing.id;
      action = 'updated';
      db.prepare(
        "UPDATE users SET password_hash = ?, token_version = COALESCE(token_version, 1) + 1, updated_at = datetime('now') WHERE id = ?"
      ).run(hashPassword(password), userId);
    } else {
      userId = crypto.randomUUID();
      action = 'created';
      db.prepare(
        'INSERT INTO users (id, email, password_hash, token_version) VALUES (?, ?, ?, 1)'
      ).run(userId, email, hashPassword(password));
    }

    db.prepare(
      `INSERT INTO user_roles (id, user_id, role)
       VALUES (?, ?, 'ADMIN')
       ON CONFLICT(user_id) DO UPDATE SET role = 'ADMIN'`
    ).run(crypto.randomUUID(), userId);

    return { action, email, id: userId };
  });

  console.log(
    `Initial administrator ${result.action}: ${result.email} (${result.id})`
  );
} finally {
  db.close();
}
