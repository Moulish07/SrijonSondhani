import { describe, expect, it } from 'vitest';
import {
  getSafeSocialHref,
  isValidUuid,
  normalizeCategoryName,
  validateCategoryIds,
  validateCategoryName,
  validateMemberEditPayload,
  validatePasswordStrength,
  validateRegistrationPayload,
  validateSocialUrl,
} from '../shared/validation.js';

describe('Validation & Social URL Security', () => {
  it('accepts and normalizes valid HTTPS Instagram and Facebook URLs', () => {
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

  it('rejects http://, javascript:, data:, embedded credentials, custom ports, and mismatched domains', () => {
    expect(
      validateSocialUrl('http://instagram.com/insecure', 'instagram').valid
    ).toBe(false);
    expect(
      validateSocialUrl('http://facebook.com/insecure', 'facebook').valid
    ).toBe(false);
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
    expect(
      validateSocialUrl('https://user:pass@instagram.com/handle', 'instagram').valid
    ).toBe(false);
    expect(
      validateSocialUrl('https://instagram.com:8443/handle', 'instagram').valid
    ).toBe(false);
    expect(getSafeSocialHref('javascript:alert(1)')).toBeNull();
    expect(getSafeSocialHref('http://instagram.com/test')).toBeNull();
    expect(getSafeSocialHref('https://instagram.com/test', 'instagram')).toBe(
      'https://instagram.com/test'
    );
  });

  it('enforces strong passwords and rejects weak or email-derived passwords', () => {
    expect(validatePasswordStrength('admin123', 'admin@test.com').valid).toBe(
      false
    );
    expect(validatePasswordStrength('short1A', 'a@b.com').valid).toBe(false);
    expect(validatePasswordStrength('alllowercase12', 'a@b.com').valid).toBe(
      false
    );
    expect(
      validatePasswordStrength('MoulishSecret1', 'moulish@example.com').valid
    ).toBe(false);
    expect(
      validatePasswordStrength('StrongPassword123', 'member@example.com').valid
    ).toBe(true);
  });

  it('validates required fields, trims contributions cleanly, and detects bot honeypots', () => {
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

    const botAttempt = validateRegistrationPayload(
      {
        email: 'bot@example.com',
        password: 'StrongPassword123',
        fullName: 'Bot Account',
        dateOfBirth: '1997-08-19',
        website: 'https://spam.example.com',
      },
      { requireCredentials: true, referenceDate: ref }
    );
    expect(botAttempt.valid).toBe(false);
    expect(botAttempt.errors._bot).toBeDefined();
  });

  it('flags missing full name, future DOB, control characters, and validates UUIDs', () => {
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

    expect(isValidUuid('550e8400-e29b-41d4-a716-446655440000')).toBe(true);
    expect(isValidUuid('not-a-uuid')).toBe(false);
  });

  it('normalizes and validates category names, UUID selections, and member edit payloads', () => {
    expect(normalizeCategoryName('   Voice   Over  ')).toBe('Voice Over');
    expect(validateCategoryName('a')).toEqual({
      valid: false,
      normalized: 'a',
      error: 'Category name must be between 2 and 80 valid characters.',
    });
    expect(validateCategoryName('  Poetry  Recitation ')).toEqual({
      valid: true,
      normalized: 'Poetry Recitation',
    });

    const catA = '11111111-1111-4111-8111-111111111111';
    const catB = '22222222-2222-4222-8222-222222222222';
    expect(validateCategoryIds([], { required: true }).error).toMatch(
      /select at least one category/i
    );
    expect(validateCategoryIds([catA, catA, catB]).values).toEqual([catA, catB]);
    expect(validateCategoryIds(['not-a-uuid']).error).toMatch(/invalid/i);

    const ref = new Date(2026, 11, 4);
    const reqReg = validateRegistrationPayload(
      {
        email: 'cat.member@example.com',
        password: 'StrongPassword123',
        fullName: 'Category Member',
        dateOfBirth: '1999-05-15',
        categoryIds: [],
      },
      { requireCredentials: true, requireCategory: true, referenceDate: ref }
    );
    expect(reqReg.valid).toBe(false);
    expect(reqReg.errors.categoryIds).toBeDefined();

    const editOk = validateMemberEditPayload(
      {
        fullName: '  Updated Name  ',
        dateOfBirth: '1998-06-20',
        categoryIds: [catA, catB, catA],
        instagramLinks: ['instagram.com/updated.user'],
        facebookLinks: ['https://facebook.com/updated.user'],
      },
      { referenceDate: ref }
    );
    expect(editOk.valid).toBe(true);
    expect(editOk.sanitized.fullName).toBe('Updated Name');
    expect(editOk.sanitized.categoryIds).toEqual([catA, catB]);
    expect(editOk.sanitized.instagramLinks).toEqual([
      'https://instagram.com/updated.user',
    ]);

    const editBad = validateMemberEditPayload(
      {
        fullName: 'X',
        dateOfBirth: '2099-01-01',
        categoryIds: ['bad-id'],
        instagramLinks: ['http://instagram.com/insecure'],
      },
      { referenceDate: ref }
    );
    expect(editBad.valid).toBe(false);
    expect(editBad.errors.fullName).toBeDefined();
    expect(editBad.errors.dateOfBirth).toBeDefined();
    expect(editBad.errors.categoryIds).toBeDefined();
    expect(editBad.errors.instagramLinks).toMatch(/https:\/\//i);
  });
});
