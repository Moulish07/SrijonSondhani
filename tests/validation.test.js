import { describe, expect, it } from 'vitest';
import {
  validateRegistrationPayload,
  validateSocialUrl,
} from '../shared/validation.js';

describe('Validation & Social URL Security', () => {
  it('accepts and normalizes valid Instagram and Facebook URLs', () => {
    expect(validateSocialUrl('instagram.com/srijon.sondhani', 'instagram')).toEqual({
      valid: true,
      normalized: 'https://instagram.com/srijon.sondhani',
    });

    expect(
      validateSocialUrl('https://www.facebook.com/srijonsondhani', 'facebook')
    ).toEqual({
      valid: true,
      normalized: 'https://www.facebook.com/srijonsondhani',
    });
  });

  it('rejects javascript:, data:, and mismatched domains', () => {
    expect(
      validateSocialUrl('javascript:alert(1)', 'instagram').valid
    ).toBe(false);
    expect(
      validateSocialUrl('data:text/html,<script>', 'facebook').valid
    ).toBe(false);
    expect(
      validateSocialUrl('https://evil.example.com/phish', 'instagram').valid
    ).toBe(false);
    expect(
      validateSocialUrl('https://instagram.com/wrongplatform', 'facebook').valid
    ).toBe(false);
  });

  it('validates required fields and trims contributions cleanly', () => {
    const ref = new Date(2026, 11, 4);
    const result = validateRegistrationPayload(
      {
        email: '  SrijonMember@Example.com ',
        password: 'StrongPassword123',
        fullName: '  সুমন চট্টোপাধ্যায়  ',
        dateOfBirth: '1997-08-19',
        contributions: ['  Poetry  ', '   ', 'Recitation'],
        instagramLinks: ['https://instagram.com/sumon.writes', ''],
        facebookLinks: ['facebook.com/sumon.writes'],
      },
      { requireCredentials: true, referenceDate: ref }
    );

    expect(result.valid).toBe(true);
    expect(result.sanitized.email).toBe('srijonmember@example.com');
    expect(result.sanitized.fullName).toBe('সুমন চট্টোপাধ্যায়');
    expect(result.sanitized.contributions).toEqual(['Poetry', 'Recitation']);
    expect(result.sanitized.instagramLinks).toEqual([
      'https://instagram.com/sumon.writes',
    ]);
    expect(result.sanitized.facebookLinks).toEqual([
      'https://facebook.com/sumon.writes',
    ]);
  });

  it('flags missing full name, future DOB, and short passwords', () => {
    const ref = new Date(2026, 11, 4);
    const result = validateRegistrationPayload(
      {
        email: 'bad-email',
        password: '123',
        fullName: ' ',
        dateOfBirth: '2029-01-01',
      },
      { requireCredentials: true, referenceDate: ref }
    );

    expect(result.valid).toBe(false);
    expect(result.errors.email).toBeDefined();
    expect(result.errors.password).toBeDefined();
    expect(result.errors.fullName).toBeDefined();
    expect(result.errors.dateOfBirth).toBeDefined();
  });
});
