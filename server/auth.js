import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const SESSION_COOKIE_NAME = 'ss_session';
const SESSION_TTL_SECONDS = 7 * 24 * 60 * 60;

/**
 * Derive or persist a random session secret when SESSION_SECRET is unset
 * so source code never contains a hardcoded signing key.
 *
 * @param {string} [secretDir]
 * @returns {string}
 */
export function resolveSessionSecret(secretDir) {
  const configured = String(process.env.SESSION_SECRET ?? '').trim();
  if (configured.length >= 16) return configured;

  if (!secretDir || secretDir === ':memory:') {
    return crypto.randomBytes(32).toString('hex');
  }

  const secretPath = path.join(path.resolve(secretDir), '.session-secret');
  if (fs.existsSync(secretPath)) {
    const existing = fs.readFileSync(secretPath, 'utf8').trim();
    if (existing.length >= 32) return existing;
  }

  fs.mkdirSync(path.dirname(secretPath), { recursive: true });
  const generated = crypto.randomBytes(32).toString('hex');
  fs.writeFileSync(secretPath, generated, { encoding: 'utf8', mode: 0o600 });
  return generated;
}

/**
 * Hash a password using scrypt with a per-user 16-byte random salt.
 * @param {string} password
 * @returns {string}
 */
export function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

/**
 * Verify password against stored salt:hash using constant-time comparison.
 * @param {string} password
 * @param {string} storedHash
 * @returns {boolean}
 */
export function verifyPassword(password, storedHash) {
  const parts = String(storedHash ?? '').split(':');
  if (parts.length !== 2) return false;
  const [salt, hexHash] = parts;
  if (!salt || !hexHash) return false;

  const expected = Buffer.from(hexHash, 'hex');
  const actual = crypto.scryptSync(password, salt, expected.length);
  return expected.length === actual.length && crypto.timingSafeEqual(expected, actual);
}

/**
 * Create a compact HMAC-SHA256 signed session token containing only user ID and expiry.
 * Roles are always resolved freshly from the database per request.
 *
 * @param {string} userId
 * @param {string} secret
 * @returns {string}
 */
export function signSessionToken(userId, secret) {
  const nowSec = Math.floor(Date.now() / 1000);
  const payload = Buffer.from(
    JSON.stringify({ sub: userId, iat: nowSec, exp: nowSec + SESSION_TTL_SECONDS })
  ).toString('base64url');
  const signature = crypto
    .createHmac('sha256', secret)
    .update(payload)
    .digest('base64url');
  return `${payload}.${signature}`;
}

/**
 * Verify token integrity and expiration, returning payload or null.
 * @param {string} token
 * @param {string} secret
 * @returns {{ sub: string, iat: number, exp: number } | null}
 */
export function verifySessionToken(token, secret) {
  if (typeof token !== 'string' || !token.includes('.')) return null;
  const [payloadB64, sigB64] = token.split('.');
  if (!payloadB64 || !sigB64) return null;

  const expectedSig = crypto
    .createHmac('sha256', secret)
    .update(payloadB64)
    .digest('base64url');

  const sigBuf = Buffer.from(sigB64);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }

  try {
    const parsed = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
    if (!parsed?.sub || typeof parsed.exp !== 'number') return null;
    if (Math.floor(Date.now() / 1000) >= parsed.exp) return null;
    return parsed;
  } catch {
    return null;
  }
}

export function setSessionCookie(res, token) {
  res.cookie(SESSION_COOKIE_NAME, token, {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
    path: '/',
    maxAge: SESSION_TTL_SECONDS * 1000,
  });
}

export function clearSessionCookie(res) {
  res.clearCookie(SESSION_COOKIE_NAME, {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
    path: '/',
  });
}

/**
 * Attach authenticated user (with fresh DB role) to req.user when a valid cookie exists.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {string} secret
 */
export function createAuthMiddleware(db, secret) {
  const selectUserStmt = db.prepare(
    `SELECT u.id, u.email, COALESCE(ur.role, 'MEMBER') AS role
     FROM users u
     LEFT JOIN user_roles ur ON ur.user_id = u.id
     WHERE u.id = ?`
  );

  return function attachSession(req, _res, next) {
    req.user = null;
    const token = req.cookies?.[SESSION_COOKIE_NAME];
    if (!token) return next();

    const claims = verifySessionToken(token, secret);
    if (!claims) return next();

    const user = selectUserStmt.get(claims.sub);
    if (user) {
      req.user = { id: user.id, email: user.email, role: user.role };
    }
    return next();
  };
}

export function requireAuth(req, res, next) {
  if (!req.user) {
    return res.status(401).json({ error: 'Authentication required.' });
  }
  return next();
}

export function requireAdmin(req, res, next) {
  if (!req.user) {
    return res.status(401).json({ error: 'Authentication required.' });
  }
  if (req.user.role !== 'ADMIN') {
    return res.status(403).json({ error: 'Administrator privileges required.' });
  }
  return next();
}
