import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const DEFAULT_CATEGORIES = [
  'Singing',
  'Poetry',
  'Voice Over',
  'Video Editing',
  'Photography',
  'Writing',
  'Acting',
  'Script Writing',
  'Graphic Design',
];

/**
 * Initialize SQLite database with strict foreign keys and relational schema
 * mirroring the PostgreSQL/Supabase migrations (001–005).
 *
 * @param {string} [dbPath]
 * @returns {DatabaseSync}
 */
export function createDatabase(
  dbPath = process.env.SQLITE_DB_PATH || './server/data/srijon_sondhani.db'
) {
  if (dbPath !== ':memory:') {
    fs.mkdirSync(path.dirname(path.resolve(dbPath)), { recursive: true });
  }

  const db = new DatabaseSync(dbPath);
  if (dbPath !== ':memory:') {
    db.exec('PRAGMA journal_mode = WAL;');
  }
  db.exec('PRAGMA foreign_keys = ON;');
  db.exec('PRAGMA busy_timeout = 5000;');

  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      email TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      token_version INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS user_roles (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
      role TEXT NOT NULL DEFAULT 'MEMBER' CHECK (role IN ('MEMBER', 'ADMIN')),
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS revoked_tokens (
      jti TEXT PRIMARY KEY,
      expires_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS members (
      id TEXT PRIMARY KEY,
      auth_user_id TEXT NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
      full_name TEXT NOT NULL CHECK (length(trim(full_name)) BETWEEN 2 AND 120),
      date_of_birth TEXT NOT NULL,
      profile_photo_url TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS member_contributions (
      id TEXT PRIMARY KEY,
      member_id TEXT NOT NULL REFERENCES members(id) ON DELETE CASCADE,
      contribution TEXT NOT NULL CHECK (length(trim(contribution)) BETWEEN 1 AND 1000),
      sort_order INTEGER NOT NULL DEFAULT 0 CHECK (sort_order >= 0),
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS member_social_links (
      id TEXT PRIMARY KEY,
      member_id TEXT NOT NULL REFERENCES members(id) ON DELETE CASCADE,
      platform TEXT NOT NULL CHECK (platform IN ('Instagram', 'Facebook')),
      url TEXT NOT NULL CHECK (length(url) <= 500 AND url LIKE 'https://%'),
      sort_order INTEGER NOT NULL DEFAULT 0 CHECK (sort_order >= 0),
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS categories (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL CHECK (length(trim(name)) BETWEEN 2 AND 80),
      is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS member_categories (
      id TEXT PRIMARY KEY,
      member_id TEXT NOT NULL REFERENCES members(id) ON DELETE CASCADE,
      category_id TEXT NOT NULL REFERENCES categories(id) ON DELETE RESTRICT,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      UNIQUE (member_id, category_id)
    );

    CREATE INDEX IF NOT EXISTS idx_user_roles_user_id ON user_roles(user_id);
    CREATE INDEX IF NOT EXISTS idx_user_roles_role ON user_roles(role);
    CREATE INDEX IF NOT EXISTS idx_members_auth_user_id ON members(auth_user_id);
    CREATE INDEX IF NOT EXISTS idx_members_full_name ON members(full_name);
    CREATE INDEX IF NOT EXISTS idx_contributions_member ON member_contributions(member_id, sort_order);
    CREATE INDEX IF NOT EXISTS idx_social_links_member ON member_social_links(member_id, platform, sort_order);
    CREATE UNIQUE INDEX IF NOT EXISTS idx_categories_normalized_name ON categories(lower(trim(name)));
    CREATE INDEX IF NOT EXISTS idx_categories_active ON categories(is_active, name);
    CREATE INDEX IF NOT EXISTS idx_member_categories_member ON member_categories(member_id);
    CREATE INDEX IF NOT EXISTS idx_member_categories_category ON member_categories(category_id);
  `);

  // Backward-compatible migration for existing SQLite files lacking token_version
  const userCols = db.prepare('PRAGMA table_info(users)').all();
  if (!userCols.some((c) => c.name === 'token_version')) {
    db.exec(
      'ALTER TABLE users ADD COLUMN token_version INTEGER NOT NULL DEFAULT 1;'
    );
  }

  // Seed default dynamic categories only when table is empty
  const catCountRow = db.prepare('SELECT COUNT(*) AS count FROM categories').get();
  if (Number(catCountRow.count) === 0) {
    const insertCat = db.prepare(
      'INSERT INTO categories (id, name, is_active) VALUES (?, ?, 1)'
    );
    for (const catName of DEFAULT_CATEGORIES) {
      insertCat.run(crypto.randomUUID(), catName);
    }
  }

  return db;
}

/**
 * Execute a synchronous database operation inside an IMMEDIATE transaction
 * to serialize conflicting role-demotion or duplicate-registration writes.
 *
 * @template T
 * @param {DatabaseSync} db
 * @param {() => T} fn
 * @returns {T}
 */
export function runInTransaction(db, fn) {
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = fn();
    db.exec('COMMIT');
    return result;
  } catch (err) {
    try {
      db.exec('ROLLBACK');
    } catch {
      // Ignore rollback errors after failed commit
    }
    throw err;
  }
}
