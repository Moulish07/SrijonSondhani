import { describe, expect, it } from 'vitest';
import {
  computeTargetDimensions,
  formatByteSize,
} from '../src/utils/imageCompression.js';

describe('Image Compression Geometry & Formatting', () => {
  it('resizes oversized landscape and portrait images within 512x512 preserving aspect ratio', () => {
    expect(computeTargetDimensions(2048, 1024)).toEqual({
      width: 512,
      height: 256,
    });
    expect(computeTargetDimensions(1000, 2000)).toEqual({
      width: 256,
      height: 512,
    });
    expect(computeTargetDimensions(1200, 1200)).toEqual({
      width: 512,
      height: 512,
    });
  });

  it('never upscales small images below 512x512', () => {
    expect(computeTargetDimensions(320, 240)).toEqual({
      width: 320,
      height: 240,
    });
    expect(computeTargetDimensions(512, 300)).toEqual({
      width: 512,
      height: 300,
    });
  });

  it('formats byte sizes cleanly', () => {
    expect(formatByteSize(800)).toBe('800 B');
    expect(formatByteSize(153600)).toBe('150.0 KB');
    expect(formatByteSize(2621440)).toBe('2.50 MB');
  });
});
