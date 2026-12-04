export const ALLOWED_IMAGE_TYPES = ['image/jpeg', 'image/png', 'image/webp'];
export const MAX_ORIGINAL_IMAGE_BYTES = 10 * 1024 * 1024;
export const MAX_DIMENSION_PX = 512;
export const TARGET_COMPRESSED_BYTES = 200 * 1024;

/**
 * Compute target dimensions fitting within maxDim x maxDim while preserving
 * aspect ratio and never upscaling smaller images.
 *
 * @param {number} srcWidth
 * @param {number} srcHeight
 * @param {number} [maxDim]
 * @returns {{ width: number, height: number }}
 */
export function computeTargetDimensions(
  srcWidth,
  srcHeight,
  maxDim = MAX_DIMENSION_PX
) {
  if (!srcWidth || !srcHeight || srcWidth <= 0 || srcHeight <= 0) {
    throw new Error('Image dimensions could not be determined.');
  }
  const scale = Math.min(1, maxDim / srcWidth, maxDim / srcHeight);
  return {
    width: Math.max(1, Math.round(srcWidth * scale)),
    height: Math.max(1, Math.round(srcHeight * scale)),
  };
}

/**
 * Format byte size cleanly for UI feedback.
 * @param {number} bytes
 * @returns {string}
 */
export function formatByteSize(bytes) {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

async function decodeImageSource(file) {
  if (typeof createImageBitmap === 'function') {
    try {
      const bitmap = await createImageBitmap(file, {
        imageOrientation: 'from-image',
      });
      return {
        source: bitmap,
        width: bitmap.width,
        height: bitmap.height,
        cleanup: () => bitmap.close(),
      };
    } catch {
      // Fallback below for browsers without imageOrientation option support
    }
  }

  const objectUrl = URL.createObjectURL(file);
  try {
    const img = await new Promise((resolve, reject) => {
      const el = new Image();
      el.onload = () => resolve(el);
      el.onerror = () =>
        reject(new Error('Selected file is not a valid readable image.'));
      el.src = objectUrl;
    });

    return {
      source: img,
      width: img.naturalWidth,
      height: img.naturalHeight,
      cleanup: () => URL.revokeObjectURL(objectUrl),
    };
  } catch (err) {
    URL.revokeObjectURL(objectUrl);
    throw err;
  }
}

function encodeCanvasToWebP(canvas, quality) {
  return new Promise((resolve, reject) => {
    canvas.toBlob(
      (blob) => {
        if (!blob || blob.type !== 'image/webp') {
          reject(
            new Error(
              'Your browser could not convert this image to WebP format.'
            )
          );
          return;
        }
        resolve(blob);
      },
      'image/webp',
      quality
    );
  });
}

function drawResizedCanvas(source, width, height) {
  const canvas = document.createElement('canvas');
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext('2d');
  if (!ctx) {
    throw new Error('Browser canvas context is unavailable.');
  }
  ctx.imageSmoothingEnabled = true;
  ctx.imageSmoothingQuality = 'high';
  ctx.drawImage(source, 0, 0, width, height);
  return canvas;
}

/**
 * Validate, resize (<= 512x512, never upscaled), preserve orientation,
 * and compress an uploaded JPG/JPEG/PNG/WebP image to WebP targeting <= 200 KB.
 *
 * @param {File} file
 * @returns {Promise<{ file: File, width: number, height: number, originalSize: number, compressedSize: number, qualityUsed: number }>}
 */
export async function compressProfileImage(file) {
  if (!file) {
    throw new Error('No image file selected.');
  }

  const normalizedType = String(file.type || '').toLowerCase();
  const hasAllowedExt = /\.(jpe?g|png|webp)$/i.test(file.name || '');
  if (!ALLOWED_IMAGE_TYPES.includes(normalizedType) && !hasAllowedExt) {
    throw new Error('Please choose a JPG, JPEG, PNG, or WebP image.');
  }

  if (file.size === 0) {
    throw new Error('The selected image file is empty.');
  }

  if (file.size > MAX_ORIGINAL_IMAGE_BYTES) {
    throw new Error('Original image size must be 10 MB or smaller.');
  }

  const decoded = await decodeImageSource(file);

  try {
    let { width, height } = computeTargetDimensions(
      decoded.width,
      decoded.height,
      MAX_DIMENSION_PX
    );

    let canvas = drawResizedCanvas(decoded.source, width, height);
    let quality = 0.8;
    let blob = await encodeCanvasToWebP(canvas, quality);

    // Progressively step down quality toward <= 200 KB target
    while (blob.size > TARGET_COMPRESSED_BYTES && quality > 0.36) {
      quality = Math.max(0.35, Number((quality - 0.08).toFixed(2)));
      blob = await encodeCanvasToWebP(canvas, quality);
    }

    // Fallback gentle dimension step-down if an unusually noisy photo still exceeds 200 KB
    let resizeAttempts = 0;
    while (blob.size > TARGET_COMPRESSED_BYTES && resizeAttempts < 2 && width > 192 && height > 192) {
      resizeAttempts += 1;
      width = Math.max(128, Math.round(width * 0.82));
      height = Math.max(128, Math.round(height * 0.82));
      canvas = drawResizedCanvas(decoded.source, width, height);
      quality = 0.55;
      blob = await encodeCanvasToWebP(canvas, quality);
      if (blob.size > TARGET_COMPRESSED_BYTES) {
        quality = 0.42;
        blob = await encodeCanvasToWebP(canvas, quality);
      }
    }

    const compressedFile = new File([blob], 'profile.webp', {
      type: 'image/webp',
      lastModified: Date.now(),
    });

    return {
      file: compressedFile,
      width,
      height,
      originalSize: file.size,
      compressedSize: compressedFile.size,
      qualityUsed: quality,
    };
  } finally {
    decoded.cleanup();
  }
}
