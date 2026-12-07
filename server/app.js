import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import cookieParser from 'cookie-parser';
import express from 'express';
import multer from 'multer';
import {
  MAX_IMAGE_BYTES,
  isValidUuid,
  validatePasswordStrength,
  validateRegistrationPayload,
} from '../shared/validation.js';
import {
  clearSessionCookie,
  createAuthMiddleware,
  hashPassword,
  requireAdmin,
  requireAuth,
  resolveSessionSecret,
  setSessionCookie,
  signSessionToken,
  verifyPassword,
} from './auth.js';
import { createDatabase, runInTransaction } from './db.js';
import {
  cleanupPhotoBackup,
  deleteStoredPhoto,
  detectSafeImageType,
  getMimeFromExtension,
  preparePhotoBackup,
  resolveSafePhotoPath,
  restorePhotoBackup,
  saveMemberPhoto,
} from './storage.js';

function parseStringArrayField(raw) {
  if (Array.isArray(raw)) return raw.map((v) => String(v ?? ''));
  if (typeof raw !== 'string') return [];
  const trimmed = raw.trim();
  if (!trimmed) return [];
  if (trimmed.startsWith('[')) {
    try {
      const parsed = JSON.parse(trimmed);
      return Array.isArray(parsed) ? parsed.map((v) => String(v ?? '')) : [];
    } catch {
      return [];
    }
  }
  return [trimmed];
}

function createSlidingRateLimiter({ windowMs, maxAttempts }) {
  const buckets = new Map();

  return function checkRateLimit(key) {
    const now = Date.now();
    const recent = (buckets.get(key) ?? []).filter((ts) => now - ts < windowMs);
    if (recent.length >= maxAttempts) {
      buckets.set(key, recent);
      const retryAfterSec = Math.max(
        1,
        Math.ceil((windowMs - (now - recent[0])) / 1000)
      );
      return { allowed: false, retryAfterSec };
    }
    recent.push(now);
    buckets.set(key, recent);
    if (buckets.size > 5000) {
      for (const [k, timestamps] of buckets.entries()) {
        if (timestamps.every((ts) => now - ts >= windowMs)) {
          buckets.delete(k);
        }
      }
    }
    return { allowed: true, retryAfterSec: 0 };
  };
}

// Precomputed dummy scrypt hash to keep login latency uniform on unknown emails
const DUMMY_PASSWORD_HASH = hashPassword('srijon-sondhani-timing-guard');

/**
 * Create configured Express application. Accepts injected db/uploadDir/sessionSecret
 * so automated tests can run against isolated temporary or :memory: instances.
 */
export function createApp(options = {}) {
  const dbPath =
    options.dbPath ??
    process.env.SQLITE_DB_PATH ??
    './server/data/srijon_sondhani.db';
  const uploadDir =
    options.uploadDir ?? process.env.UPLOAD_DIR ?? './server/data/uploads';
  const db = options.db ?? createDatabase(dbPath);
  const ownsDb = !options.db;
  const sessionSecret =
    options.sessionSecret ??
    resolveSessionSecret(
      dbPath === ':memory:' ? ':memory:' : path.dirname(dbPath)
    );

  const loginLimiter = createSlidingRateLimiter({
    windowMs: options.rateLimit?.loginWindowMs ?? 15 * 60 * 1000,
    maxAttempts: options.rateLimit?.loginMaxAttempts ?? 12,
  });
  const registerLimiter = createSlidingRateLimiter({
    windowMs: options.rateLimit?.registerWindowMs ?? 60 * 60 * 1000,
    maxAttempts: options.rateLimit?.registerMaxAttempts ?? 10,
  });

  const app = express();
  app.disable('x-powered-by');

  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader(
      'Permissions-Policy',
      'camera=(), microphone=(), geolocation=(), payment=(), usb=()'
    );
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self'; script-src 'self' https://challenges.cloudflare.com; frame-src 'self' https://challenges.cloudflare.com; worker-src 'self' blob:; child-src 'self' blob: https://challenges.cloudflare.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://challenges.cloudflare.com; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data: blob: https://*.supabase.co https://challenges.cloudflare.com; connect-src 'self' https://*.supabase.co https://challenges.cloudflare.com; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
    );
    if (process.env.NODE_ENV === 'production' || req.secure) {
      res.setHeader(
        'Strict-Transport-Security',
        'max-age=63072000; includeSubDomains; preload'
      );
    }
    next();
  });

  // Never cache authenticated or API responses
  app.use('/api', (_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('Pragma', 'no-cache');
    next();
  });

  // Cross-origin CSRF guard for state-changing API routes
  app.use('/api', (req, res, next) => {
    if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') {
      return next();
    }
    const origin = req.get('origin');
    const host = req.get('host');
    if (origin && host) {
      try {
        const originHost = new URL(origin).host;
        if (originHost !== host) {
          return res.status(403).json({ error: 'Cross-origin request denied.' });
        }
      } catch {
        return res.status(403).json({ error: 'Invalid request origin.' });
      }
    }
    return next();
  });

  app.use(cookieParser());
  app.use(express.json({ limit: '100kb' }));
  app.use(createAuthMiddleware(db, sessionSecret));

  const upload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: MAX_IMAGE_BYTES, files: 1 },
  });

  // Prepared queries
  const getMemberByAuthUserId = db.prepare(
    'SELECT id, auth_user_id, profile_photo_url FROM members WHERE auth_user_id = ?'
  );
  const getUserWithRoleByEmail = db.prepare(
    `SELECT u.id, u.email, u.password_hash, COALESCE(u.token_version, 1) AS token_version, COALESCE(ur.role, 'MEMBER') AS role
     FROM users u
     LEFT JOIN user_roles ur ON ur.user_id = u.id
     WHERE u.email = ?`
  );
  const insertUser = db.prepare(
    'INSERT INTO users (id, email, password_hash, token_version) VALUES (?, ?, ?, 1)'
  );
  const insertUserRole = db.prepare(
    'INSERT INTO user_roles (id, user_id, role) VALUES (?, ?, ?)'
  );
  const insertMember = db.prepare(
    'INSERT INTO members (id, auth_user_id, full_name, date_of_birth, profile_photo_url) VALUES (?, ?, ?, ?, ?)'
  );
  const insertContribution = db.prepare(
    'INSERT INTO member_contributions (id, member_id, contribution, sort_order) VALUES (?, ?, ?, ?)'
  );
  const insertSocialLink = db.prepare(
    'INSERT INTO member_social_links (id, member_id, platform, url, sort_order) VALUES (?, ?, ?, ?, ?)'
  );

  function loadMemberProfilePayload(memberId) {
    const member = db
      .prepare(
        `SELECT
          m.id,
          m.auth_user_id AS userId,
          m.full_name AS fullName,
          m.date_of_birth AS dateOfBirth,
          m.profile_photo_url AS profilePhotoUrl,
          m.created_at AS createdAt,
          m.updated_at AS updatedAt,
          COALESCE(ur.role, 'MEMBER') AS role
        FROM members m
        LEFT JOIN user_roles ur ON ur.user_id = m.auth_user_id
        WHERE m.id = ?`
      )
      .get(memberId);

    if (!member) return null;

    const contributions = db
      .prepare(
        `SELECT id, contribution
        FROM member_contributions
        WHERE member_id = ?
        ORDER BY sort_order ASC`
      )
      .all(member.id);

    const socialLinks = db
      .prepare(
        `SELECT id, platform, url
        FROM member_social_links
        WHERE member_id = ?
        ORDER BY sort_order ASC`
      )
      .all(member.id);

    return {
      id: member.id,
      userId: member.userId,
      fullName: member.fullName,
      dateOfBirth: member.dateOfBirth,
      photoUrl: member.profilePhotoUrl
        ? `/api/members/${member.id}/photo?v=${encodeURIComponent(member.updatedAt || member.createdAt || '')}`
        : null,
      role: member.role,
      createdAt: member.createdAt,
      contributions: contributions.map((c) => ({
        id: c.id,
        content: c.contribution,
      })),
      instagramLinks: socialLinks
        .filter((s) => s.platform === 'Instagram')
        .map((s) => ({ id: s.id, url: s.url })),
      facebookLinks: socialLinks
        .filter((s) => s.platform === 'Facebook')
        .map((s) => ({ id: s.id, url: s.url })),
    };
  }

  // Healthcheck
  app.get('/api/health', (_req, res) => {
    res.json({ ok: true });
  });

  // Session inspection (returns only the caller's own session metadata)
  app.get('/api/auth/session', (req, res) => {
    if (!req.user) {
      return res.json({
        user: null,
        hasRegisteredProfile: false,
        memberId: null,
      });
    }
    const existingMember = getMemberByAuthUserId.get(req.user.id);
    return res.json({
      user: {
        id: req.user.id,
        email: req.user.email,
        role: req.user.role,
      },
      hasRegisteredProfile: Boolean(existingMember),
      memberId: existingMember?.id ?? null,
    });
  });

  // Login (rate-limited + constant-time verification)
  app.post('/api/auth/login', (req, res) => {
    const email = String(req.body?.email ?? '').trim().toLowerCase();
    const password = String(req.body?.password ?? '');
    const clientIp = req.ip || req.socket?.remoteAddress || 'local';

    const rate = loginLimiter(`${clientIp}:${email}`);
    if (!rate.allowed) {
      res.setHeader('Retry-After', String(rate.retryAfterSec));
      return res.status(429).json({
        error: 'Too many sign-in attempts. Please wait before trying again.',
      });
    }

    if (!email || !password) {
      return res
        .status(400)
        .json({ error: 'Email and password are required.' });
    }

    const user = getUserWithRoleByEmail.get(email);
    const hashToCheck = user ? user.password_hash : DUMMY_PASSWORD_HASH;
    const isValid = verifyPassword(password, hashToCheck);

    if (!user || !isValid) {
      return res.status(401).json({ error: 'Invalid email or password.' });
    }

    const token = signSessionToken(
      user.id,
      sessionSecret,
      Number(user.token_version) || 1
    );
    setSessionCookie(res, token);

    const existingMember = getMemberByAuthUserId.get(user.id);
    return res.json({
      user: {
        id: user.id,
        email: user.email,
        role: user.role,
      },
      hasRegisteredProfile: Boolean(existingMember),
      memberId: existingMember?.id ?? null,
    });
  });

  // Logout (revokes the caller's specific session token JTI server-side and clears cookie)
  app.post('/api/auth/logout', (req, res) => {
    if (req.sessionClaims?.jti && req.sessionClaims?.exp) {
      db.prepare(
        'INSERT OR IGNORE INTO revoked_tokens (jti, expires_at) VALUES (?, ?)'
      ).run(req.sessionClaims.jti, req.sessionClaims.exp);
      db.prepare('DELETE FROM revoked_tokens WHERE expires_at < ?').run(
        Math.floor(Date.now() / 1000)
      );
    }
    clearSessionCookie(res);
    res.json({ ok: true });
  });

  // Authenticated password update (revokes prior tokens and rotates session cookie)
  app.post('/api/auth/password', requireAuth, (req, res) => {
    const newPassword = String(req.body?.newPassword ?? '');
    const pwdCheck = validatePasswordStrength(newPassword, req.user.email);
    if (!pwdCheck.valid) {
      return res.status(400).json({ error: pwdCheck.error });
    }

    const nextVersion = runInTransaction(db, () => {
      db.prepare(
        "UPDATE users SET password_hash = ?, token_version = COALESCE(token_version, 1) + 1, updated_at = datetime('now') WHERE id = ?"
      ).run(hashPassword(newPassword), req.user.id);
      const row = db
        .prepare('SELECT token_version FROM users WHERE id = ?')
        .get(req.user.id);
      return Number(row?.token_version) || 1;
    });

    const token = signSessionToken(req.user.id, sessionSecret, nextVersion);
    setSessionCookie(res, token);
    return res.json({ ok: true });
  });

  // Own Member Profile (returns strictly the caller's own profile)
  app.get('/api/members/me', requireAuth, (req, res) => {
    const ownMember = getMemberByAuthUserId.get(req.user.id);
    if (!ownMember) {
      return res.status(404).json({ error: 'No registration profile found.' });
    }
    const profile = loadMemberProfilePayload(ownMember.id);
    return res.json(profile);
  });

  // Public / Authenticated-Once Member Registration (rate-limited)
  app.post('/api/register', upload.single('photo'), (req, res) => {
    const clientIp = req.ip || req.socket?.remoteAddress || 'local';
    const rate = registerLimiter(clientIp);
    if (!rate.allowed) {
      res.setHeader('Retry-After', String(rate.retryAfterSec));
      return res.status(429).json({
        error: 'Too many registration requests. Please try again later.',
      });
    }

    const isExistingSession = Boolean(req.user);

    if (isExistingSession) {
      const existingMember = getMemberByAuthUserId.get(req.user.id);
      if (existingMember) {
        return res.status(409).json({
          error:
            'This authenticated account has already registered a member profile.',
        });
      }
    }

    const payload = {
      email: req.body?.email,
      password: req.body?.password,
      website: req.body?.website,
      fullName: req.body?.fullName,
      dateOfBirth: req.body?.dateOfBirth,
      contributions: parseStringArrayField(req.body?.contributions),
      instagramLinks: parseStringArrayField(req.body?.instagramLinks),
      facebookLinks: parseStringArrayField(req.body?.facebookLinks),
    };

    const validation = validateRegistrationPayload(payload, {
      requireCredentials: !isExistingSession,
    });

    if (!validation.valid) {
      return res.status(400).json({
        error: 'Please correct the highlighted fields.',
        fieldErrors: validation.errors,
      });
    }

    if (req.file) {
      const detected = detectSafeImageType(req.file.buffer);
      if (!detected) {
        return res.status(400).json({
          error:
            'Profile photo must be a valid JPEG, PNG, or WebP image (max 5 MB).',
          fieldErrors: {
            photo:
              'Profile photo must be a valid JPEG, PNG, or WebP image (max 5 MB).',
          },
        });
      }
    }

    const { sanitized } = validation;

    if (!isExistingSession) {
      const existingEmail = getUserWithRoleByEmail.get(sanitized.email);
      if (existingEmail) {
        return res.status(409).json({
          error:
            'An account with this email already exists. Please sign in instead.',
          fieldErrors: {
            email: 'An account with this email already exists.',
          },
        });
      }
    }

    let savedPhotoPath = null;
    try {
      const outcome = runInTransaction(db, () => {
        let userId = req.user?.id;
        let userEmail = req.user?.email;
        let userRole = req.user?.role ?? 'MEMBER';
        let tokenVersion = req.user?.tokenVersion ?? 1;

        if (!isExistingSession) {
          userId = crypto.randomUUID();
          userEmail = sanitized.email;
          userRole = 'MEMBER'; // Always enforced server-side
          tokenVersion = 1;
          const passwordHash = hashPassword(sanitized.password);
          insertUser.run(userId, userEmail, passwordHash);
          insertUserRole.run(crypto.randomUUID(), userId, 'MEMBER');
        } else if (getMemberByAuthUserId.get(userId)) {
          const dupErr = new Error('DUPLICATE_MEMBER');
          dupErr.statusCode = 409;
          throw dupErr;
        }

        const memberId = crypto.randomUUID();
        if (req.file) {
          savedPhotoPath = saveMemberPhoto(uploadDir, memberId, req.file.buffer);
        }

        insertMember.run(
          memberId,
          userId,
          sanitized.fullName,
          sanitized.dateOfBirth,
          savedPhotoPath
        );

        sanitized.contributions.forEach((text, idx) => {
          insertContribution.run(crypto.randomUUID(), memberId, text, idx);
        });

        sanitized.instagramLinks.forEach((url, idx) => {
          insertSocialLink.run(
            crypto.randomUUID(),
            memberId,
            'Instagram',
            url,
            idx
          );
        });

        sanitized.facebookLinks.forEach((url, idx) => {
          insertSocialLink.run(
            crypto.randomUUID(),
            memberId,
            'Facebook',
            url,
            idx
          );
        });

        return {
          memberId,
          tokenVersion,
          user: { id: userId, email: userEmail, role: userRole },
        };
      });

      if (!isExistingSession) {
        const token = signSessionToken(
          outcome.user.id,
          sessionSecret,
          outcome.tokenVersion
        );
        setSessionCookie(res, token);
      }

      return res.status(201).json({
        memberId: outcome.memberId,
        user: outcome.user,
        hasRegisteredProfile: true,
      });
    } catch (err) {
      if (savedPhotoPath) {
        deleteStoredPhoto(uploadDir, savedPhotoPath);
      }
      if (err?.statusCode === 409 || String(err?.message).includes('UNIQUE')) {
        return res.status(409).json({
          error: 'This account is already registered.',
        });
      }
      return res.status(500).json({
        error: 'Unable to complete registration. Please try again.',
      });
    }
  });

  // Protected Member Photo Access (ADMIN or Owning Member ONLY)
  app.get('/api/members/:id/photo', requireAuth, (req, res) => {
    if (!isValidUuid(req.params.id)) {
      return res.status(400).json({ error: 'Invalid member identifier.' });
    }

    const member = db
      .prepare(
        'SELECT id, auth_user_id, profile_photo_url FROM members WHERE id = ?'
      )
      .get(req.params.id);

    if (!member) {
      return res.status(404).json({ error: 'Member not found.' });
    }

    if (req.user.role !== 'ADMIN' && member.auth_user_id !== req.user.id) {
      return res.status(403).json({ error: 'Access denied.' });
    }

    if (!member.profile_photo_url) {
      return res.status(404).json({ error: 'No profile photo available.' });
    }

    const filePath = resolveSafePhotoPath(uploadDir, member.profile_photo_url);
    if (!filePath || !fs.existsSync(filePath)) {
      return res.status(404).json({ error: 'Photo file not found.' });
    }

    res.setHeader('Content-Type', getMimeFromExtension(filePath));
    res.setHeader('Content-Disposition', 'inline');
    res.setHeader('Content-Security-Policy', "default-src 'none'");
    res.setHeader('Cache-Control', 'private, no-store');
    return res.sendFile(filePath);
  });

  // Admin-Only Member Photo Replacement (with backup/restore on failure)
  app.patch(
    '/api/admin/members/:id/photo',
    requireAuth,
    requireAdmin,
    upload.single('photo'),
    (req, res) => {
      if (!isValidUuid(req.params.id)) {
        return res.status(400).json({ error: 'Invalid member identifier.' });
      }
      if (!req.file) {
        return res
          .status(400)
          .json({ error: 'Please select a photo to upload.' });
      }

      const detected = detectSafeImageType(req.file.buffer);
      if (!detected) {
        return res.status(400).json({
          error:
            'Profile photo must be a valid JPEG, PNG, or WebP image (max 5 MB).',
        });
      }

      const member = db
        .prepare('SELECT id, profile_photo_url FROM members WHERE id = ?')
        .get(req.params.id);
      if (!member) {
        return res.status(404).json({ error: 'Member not found.' });
      }

      const backup = member.profile_photo_url
        ? preparePhotoBackup(uploadDir, member.profile_photo_url)
        : null;
      let newPhotoPath = null;

      try {
        newPhotoPath = saveMemberPhoto(uploadDir, member.id, req.file.buffer);

        const updatedAt = runInTransaction(db, () => {
          const ts = new Date().toISOString();
          db.prepare(
            'UPDATE members SET profile_photo_url = ?, updated_at = ? WHERE id = ?'
          ).run(newPhotoPath, ts, member.id);
          return ts;
        });

        cleanupPhotoBackup(uploadDir, backup, newPhotoPath);

        return res.json({
          photoUrl: `/api/members/${member.id}/photo?v=${encodeURIComponent(updatedAt)}`,
        });
      } catch {
        if (backup) {
          restorePhotoBackup(backup);
        } else if (newPhotoPath) {
          deleteStoredPhoto(uploadDir, newPhotoPath);
        }
        return res.status(500).json({
          error:
            'Failed to update member photograph. Previous photograph preserved.',
        });
      }
    }
  );

  // Admin-Only Member Photo Deletion
  app.delete(
    '/api/admin/members/:id/photo',
    requireAuth,
    requireAdmin,
    (req, res) => {
      if (!isValidUuid(req.params.id)) {
        return res.status(400).json({ error: 'Invalid member identifier.' });
      }
      const member = db
        .prepare('SELECT id, profile_photo_url FROM members WHERE id = ?')
        .get(req.params.id);
      if (!member) {
        return res.status(404).json({ error: 'Member not found.' });
      }

      const oldPath = member.profile_photo_url;
      runInTransaction(db, () => {
        db.prepare(
          'UPDATE members SET profile_photo_url = NULL, updated_at = ? WHERE id = ?'
        ).run(new Date().toISOString(), member.id);
      });

      if (oldPath) {
        deleteStoredPhoto(uploadDir, oldPath);
      }

      return res.json({ photoUrl: null });
    }
  );

  // Admin Overview (Members list, counts, contributions count)
  app.get('/api/admin/overview', requireAuth, requireAdmin, (_req, res) => {
    const totalMembersRow = db
      .prepare('SELECT COUNT(*) AS count FROM members')
      .get();
    const totalAdminsRow = db
      .prepare("SELECT COUNT(*) AS count FROM user_roles WHERE role = 'ADMIN'")
      .get();
    const totalContributionsRow = db
      .prepare('SELECT COUNT(*) AS count FROM member_contributions')
      .get();

    const rows = db
      .prepare(
        `SELECT
          m.id,
          m.auth_user_id AS userId,
          m.full_name AS fullName,
          m.date_of_birth AS dateOfBirth,
          m.profile_photo_url AS profilePhotoUrl,
          m.created_at AS createdAt,
          m.updated_at AS updatedAt,
          COALESCE(ur.role, 'MEMBER') AS role
        FROM members m
        LEFT JOIN user_roles ur ON ur.user_id = m.auth_user_id
        ORDER BY m.created_at DESC, m.full_name ASC`
      )
      .all();

    const members = rows.map((row) => ({
      id: row.id,
      userId: row.userId,
      fullName: row.fullName,
      dateOfBirth: row.dateOfBirth,
      photoUrl: row.profilePhotoUrl
        ? `/api/members/${row.id}/photo?v=${encodeURIComponent(row.updatedAt || row.createdAt || '')}`
        : null,
      role: row.role,
      createdAt: row.createdAt,
    }));

    return res.json({
      totalMembers: Number(totalMembersRow.count),
      totalAdmins: Number(totalAdminsRow.count),
      totalContributions: Number(totalContributionsRow.count),
      members,
    });
  });

  // Admin Individual Member Profile
  app.get('/api/admin/members/:id', requireAuth, requireAdmin, (req, res) => {
    if (!isValidUuid(req.params.id)) {
      return res.status(400).json({ error: 'Invalid member identifier.' });
    }

    const profile = loadMemberProfilePayload(req.params.id);
    if (!profile) {
      return res.status(404).json({ error: 'Member not found.' });
    }

    const totalAdminsRow = db
      .prepare("SELECT COUNT(*) AS count FROM user_roles WHERE role = 'ADMIN'")
      .get();

    return res.json({
      ...profile,
      totalAdmins: Number(totalAdminsRow.count),
    });
  });

  // Admin-Only Role Management with Last-Admin Guard
  app.patch(
    '/api/admin/users/:userId/role',
    requireAuth,
    requireAdmin,
    (req, res) => {
      const targetUserId = req.params.userId;
      if (!isValidUuid(targetUserId)) {
        return res.status(400).json({ error: 'Invalid user identifier.' });
      }
      const newRole = req.body?.role;

      if (newRole !== 'MEMBER' && newRole !== 'ADMIN') {
        return res.status(400).json({ error: 'Invalid role specified.' });
      }

      try {
        const result = runInTransaction(db, () => {
          const target = db
            .prepare(
              `SELECT u.id, COALESCE(ur.role, 'MEMBER') AS role
               FROM users u
               LEFT JOIN user_roles ur ON ur.user_id = u.id
               WHERE u.id = ?`
            )
            .get(targetUserId);

          if (!target) {
            const notFound = new Error('USER_NOT_FOUND');
            notFound.statusCode = 404;
            throw notFound;
          }

          if (target.role === 'ADMIN' && newRole === 'MEMBER') {
            const adminCountRow = db
              .prepare(
                "SELECT COUNT(*) AS count FROM user_roles WHERE role = 'ADMIN'"
              )
              .get();
            if (Number(adminCountRow.count) <= 1) {
              const lastAdminErr = new Error(
                'Cannot remove the last administrator account.'
              );
              lastAdminErr.statusCode = 409;
              throw lastAdminErr;
            }
          }

          db.prepare(
            `INSERT INTO user_roles (id, user_id, role)
             VALUES (?, ?, ?)
             ON CONFLICT(user_id) DO UPDATE SET role = excluded.role`
          ).run(crypto.randomUUID(), targetUserId, newRole);

          return { userId: targetUserId, role: newRole };
        });

        return res.json(result);
      } catch (err) {
        if (err?.statusCode) {
          return res.status(err.statusCode).json({ error: err.message });
        }
        return res.status(500).json({ error: 'Unable to update role.' });
      }
    }
  );

  // Serve built frontend in production when dist/ exists
  if (options.serveStatic !== false) {
    const distDir = path.resolve(process.cwd(), 'dist');
    const distIndex = path.join(distDir, 'index.html');
    if (fs.existsSync(distIndex)) {
      app.use(express.static(distDir));
      app.get(/^(?!\/api(?:\/|$)).*/, (_req, res) => {
        res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
        res.sendFile(distIndex);
      });
    }
  }

  // Multer & global error handler (never leaks internal stack traces)
  app.use((err, _req, res, _next) => {
    if (err instanceof multer.MulterError) {
      if (err.code === 'LIMIT_FILE_SIZE') {
        return res
          .status(400)
          .json({ error: 'Profile photo must be 5 MB or smaller.' });
      }
      return res.status(400).json({ error: 'Invalid file upload request.' });
    }
    return res.status(500).json({ error: 'Internal server error.' });
  });

  app.locals.db = db;
  app.locals.close = () => {
    if (ownsDb) db.close();
  };

  return app;
}
