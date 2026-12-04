import fs from 'node:fs';
import path from 'node:path';
import { MAX_IMAGE_BYTES } from '../shared/validation.js';

const MAGIC_SIGNATURES = [
  {
    mime: 'image/jpeg',
    ext: 'jpg',
    test: (buf) => buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff,
  },
  {
    mime: 'image/png',
    ext: 'png',
    test: (buf) =>
      buf.length >= 8 &&
      buf[0] === 0x89 &&
      buf[1] === 0x50 &&
      buf[2] === 0x4e &&
      buf[3] === 0x47 &&
      buf[4] === 0x0d &&
      buf[5] === 0x0a &&
      buf[6] === 0x1a &&
      buf[7] === 0x0a,
  },
  {
    mime: 'image/webp',
    ext: 'webp',
    test: (buf) =>
      buf.length >= 12 &&
      buf.subarray(0, 4).toString('ascii') === 'RIFF' &&
      buf.subarray(8, 12).toString('ascii') === 'WEBP',
  },
];

/**
 * Inspect file buffer magic bytes rather than trusting client MIME headers.
 * Rejects SVG or non-image payloads to eliminate stored XSS via image uploads.
 *
 * @param {Buffer} buffer
 * @returns {{ mime: string, ext: string } | null}
 */
export function detectSafeImageType(buffer) {
  if (!Buffer.isBuffer(buffer) || buffer.length === 0 || buffer.length > MAX_IMAGE_BYTES) {
    return null;
  }
  for (const sig of MAGIC_SIGNATURES) {
    if (sig.test(buffer)) {
      return { mime: sig.mime, ext: sig.ext };
    }
  }
  return null;
}

/**
 * Store validated photo under <uploadDir>/<memberId>/profile.<ext>.
 * Uses WebP as canonical extension when encoded as WebP.
 * Returns relative POSIX storage path.
 */
export function saveMemberPhoto(uploadDir, memberId, fileBuffer) {
  const detected = detectSafeImageType(fileBuffer);
  if (!detected) {
    throw new Error('INVALID_IMAGE_FILE');
  }

  const baseDir = path.resolve(uploadDir);
  const safeMemberFolder = path.basename(String(memberId));
  const memberDir = path.join(baseDir, safeMemberFolder);
  fs.mkdirSync(memberDir, { recursive: true });

  const filename = `profile.${detected.ext}`;
  const fullPath = path.join(memberDir, filename);
  fs.writeFileSync(fullPath, fileBuffer);

  return `${safeMemberFolder}/${filename}`;
}

/**
 * Replace a member photo safely with backup/restore semantics so the previous
 * photograph is preserved if writing or updating fails.
 */
export function preparePhotoBackup(uploadDir, relativePath) {
  const existing = resolveSafePhotoPath(uploadDir, relativePath);
  if (!existing || !fs.existsSync(existing)) return null;
  const backupPath = `${existing}.bak`;
  fs.copyFileSync(existing, backupPath);
  return { originalPath: existing, backupPath, relativePath };
}

export function restorePhotoBackup(backup) {
  if (!backup) return;
  if (fs.existsSync(backup.backupPath)) {
    fs.copyFileSync(backup.backupPath, backup.originalPath);
    fs.unlinkSync(backup.backupPath);
  }
}

export function cleanupPhotoBackup(uploadDir, backup, newRelativePath) {
  if (!backup) return;
  if (fs.existsSync(backup.backupPath)) {
    fs.unlinkSync(backup.backupPath);
  }
  if (backup.relativePath && backup.relativePath !== newRelativePath) {
    deleteStoredPhoto(uploadDir, backup.relativePath);
  }
}

export function deleteStoredPhoto(uploadDir, relativePath) {
  if (!relativePath) return;
  const resolved = resolveSafePhotoPath(uploadDir, relativePath);
  if (resolved && fs.existsSync(resolved)) {
    fs.unlinkSync(resolved);
  }
}

/**
 * Resolve a stored relative photo path safely inside uploadDir, preventing traversal.
 */
export function resolveSafePhotoPath(uploadDir, relativePath) {
  if (!relativePath || typeof relativePath !== 'string') return null;
  const baseDir = path.resolve(uploadDir);
  const candidate = path.resolve(baseDir, relativePath);
  if (!candidate.startsWith(baseDir + path.sep)) return null;
  return candidate;
}

export function getMimeFromExtension(filePath) {
  const ext = path.extname(filePath).toLowerCase();
  if (ext === '.jpg' || ext === '.jpeg') return 'image/jpeg';
  if (ext === '.png') return 'image/png';
  if (ext === '.webp') return 'image/webp';
  return 'application/octet-stream';
}
