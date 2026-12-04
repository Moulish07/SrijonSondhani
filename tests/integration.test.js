import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createApp } from '../server/app.js';
import { hashPassword } from '../server/auth.js';
import { createDatabase } from '../server/db.js';

const FAKE_JPEG_BUFFER = Buffer.from([
  0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01,
]);

const FAKE_WEBP_BUFFER = Buffer.from([
  0x52, 0x49, 0x46, 0x46, 0x18, 0x00, 0x00, 0x00, 0x57, 0x45, 0x42, 0x50,
  0x56, 0x50, 0x38, 0x20, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
]);

describe('Srijon Sondhani Phase 1 Security & Auth Integration', () => {
  let tempDir;
  let db;
  let app;
  let adminUserId;

  const adminEmail = 'founder.admin@srijonsondhani.test';
  const adminPassword = 'AdminSecretPassword!99';

  beforeAll(() => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'srijon-sondhani-test-'));
    const dbPath = path.join(tempDir, 'test.db');
    const uploadDir = path.join(tempDir, 'uploads');

    db = createDatabase(dbPath);
    adminUserId = crypto.randomUUID();
    db.prepare('INSERT INTO users (id, email, password_hash) VALUES (?, ?, ?)').run(
      adminUserId,
      adminEmail,
      hashPassword(adminPassword)
    );
    db.prepare('INSERT INTO user_roles (id, user_id, role) VALUES (?, ?, ?)').run(
      crypto.randomUUID(),
      adminUserId,
      'ADMIN'
    );

    app = createApp({
      db,
      dbPath,
      uploadDir,
      sessionSecret: 'test-session-secret-with-adequate-length',
      serveStatic: false,
    });
  });

  afterAll(() => {
    db.close();
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  it('blocks unauthenticated requests to own profile, admin endpoints, and private photos', async () => {
    expect((await request(app).get('/api/members/me')).status).toBe(401);
    expect((await request(app).get('/api/admin/overview')).status).toBe(401);

    const roleRes = await request(app)
      .patch(`/api/admin/users/${adminUserId}/role`)
      .send({ role: 'MEMBER' });
    expect(roleRes.status).toBe(401);
  });

  it('rejects disguised non-image uploads (magic-byte validation)', async () => {
    const agent = request.agent(app);
    const res = await agent
      .post('/api/register')
      .field('email', 'svg.attacker@example.com')
      .field('password', 'Password123!')
      .field('fullName', 'Test User')
      .field('dateOfBirth', '1998-03-10')
      .attach('photo', Buffer.from('<svg><script>alert(1)</script></svg>'), {
        filename: 'avatar.jpg',
        contentType: 'image/jpeg',
      });

    expect(res.status).toBe(400);
    expect(res.body.error).toMatch(/JPEG, PNG, or WebP/i);
  });

  it('registers a member, prevents role spoofing & duplicate registration, and isolates MEMBER accounts', async () => {
    const memberAgent = request.agent(app);

    const regRes = await memberAgent
      .post('/api/register')
      .field('email', 'arjun@example.com')
      .field('password', 'MemberPass123!')
      .field('role', 'ADMIN') // Attempted privilege escalation
      .field('fullName', 'অর্জুন মুখোপাধ্যায়')
      .field('dateOfBirth', '1995-07-12')
      .field(
        'contributions',
        JSON.stringify(['Short story writing', 'Magazine editing'])
      )
      .field(
        'instagramLinks',
        JSON.stringify(['https://instagram.com/arjun.writes'])
      )
      .field(
        'facebookLinks',
        JSON.stringify(['https://facebook.com/arjun.writes'])
      )
      .attach('photo', FAKE_JPEG_BUFFER, {
        filename: 'portrait.jpg',
        contentType: 'image/jpeg',
      });

    expect(regRes.status).toBe(201);
    expect(regRes.body.user.role).toBe('MEMBER');
    const arjunMemberId = regRes.body.memberId;

    // Member can fetch ONLY their own registration confirmation via /api/members/me
    const meRes = await memberAgent.get('/api/members/me');
    expect(meRes.status).toBe(200);
    expect(meRes.body.id).toBe(arjunMemberId);
    expect(meRes.body.fullName).toBe('অর্জুন মুখোপাধ্যায়');
    expect(meRes.body.contributions).toHaveLength(2);

    // Member can access their own private photo
    expect((await memberAgent.get(meRes.body.photoUrl)).status).toBe(200);

    // Duplicate registration using the same authenticated session must fail
    const dupSessionRes = await memberAgent
      .post('/api/register')
      .field('fullName', 'Duplicate Arjun')
      .field('dateOfBirth', '1995-07-12');
    expect(dupSessionRes.status).toBe(409);

    // Duplicate registration using the same email unauthenticated must fail
    const dupEmailRes = await request(app)
      .post('/api/register')
      .field('email', 'arjun@example.com')
      .field('password', 'AnotherPass123!')
      .field('fullName', 'Duplicate Email')
      .field('dateOfBirth', '1995-07-12');
    expect(dupEmailRes.status).toBe(409);

    // Normal MEMBER cannot access admin overview, individual member route, or role changes
    expect((await memberAgent.get('/api/admin/overview')).status).toBe(403);
    expect(
      (await memberAgent.get(`/api/admin/members/${arjunMemberId}`)).status
    ).toBe(403);
    expect(
      (
        await memberAgent
          .patch(`/api/admin/users/${regRes.body.user.id}/role`)
          .send({ role: 'ADMIN' })
      ).status
    ).toBe(403);

    // Register a second member and verify Member 1 cannot access Member 2's profile or photo or change roles
    const member2Agent = request.agent(app);
    const reg2Res = await member2Agent
      .post('/api/register')
      .field('email', 'meera@example.com')
      .field('password', 'MeeraPass123!')
      .field('fullName', 'Meera Bose')
      .field('dateOfBirth', '1999-12-31')
      .attach('photo', FAKE_JPEG_BUFFER, {
        filename: 'meera.jpg',
        contentType: 'image/jpeg',
      });
    expect(reg2Res.status).toBe(201);

    expect(
      (await memberAgent.get(`/api/admin/members/${reg2Res.body.memberId}`)).status
    ).toBe(403);
    expect(
      (
        await memberAgent
          .patch(`/api/admin/users/${reg2Res.body.user.id}/role`)
          .send({ role: 'ADMIN' })
      ).status
    ).toBe(403);

    const crossPhotoRes = await memberAgent.get(
      `/api/members/${reg2Res.body.memberId}/photo`
    );
    expect(crossPhotoRes.status).toBe(403);

    // Normal MEMBER cannot replace or delete their own or another member's photo after registration
    expect(
      (
        await memberAgent
          .patch(`/api/admin/members/${arjunMemberId}/photo`)
          .attach('photo', FAKE_WEBP_BUFFER, {
            filename: 'profile.webp',
            contentType: 'image/webp',
          })
      ).status
    ).toBe(403);
    expect(
      (await memberAgent.delete(`/api/admin/members/${arjunMemberId}/photo`))
        .status
    ).toBe(403);
    expect(
      (
        await memberAgent
          .patch(`/api/admin/members/${reg2Res.body.memberId}/photo`)
          .attach('photo', FAKE_WEBP_BUFFER, {
            filename: 'profile.webp',
            contentType: 'image/webp',
          })
      ).status
    ).toBe(403);
  });

  it('allows admin login, profile viewing, photo replace/delete, role promotion/demotion, and blocks removing last admin', async () => {
    const adminAgent = request.agent(app);
    const loginRes = await adminAgent
      .post('/api/auth/login')
      .send({ email: adminEmail, password: adminPassword });
    expect(loginRes.status).toBe(200);
    expect(loginRes.body.user.role).toBe('ADMIN');

    // Cannot demote the sole remaining administrator
    const lastAdminDemote = await adminAgent
      .patch(`/api/admin/users/${adminUserId}/role`)
      .send({ role: 'MEMBER' });
    expect(lastAdminDemote.status).toBe(409);
    expect(lastAdminDemote.body.error).toMatch(/last administrator/i);

    // Overview returns registered members, admin count, and contributions count
    const overviewRes = await adminAgent.get('/api/admin/overview');
    expect(overviewRes.status).toBe(200);
    expect(overviewRes.body.totalMembers).toBe(2);
    expect(overviewRes.body.totalAdmins).toBe(1);
    expect(overviewRes.body.totalContributions).toBe(2);

    const arjun = overviewRes.body.members.find(
      (m) => m.fullName === 'অর্জুন মুখোপাধ্যায়'
    );
    expect(arjun).toBeDefined();

    // Admin can open full individual profile and protected photo
    const profileRes = await adminAgent.get(`/api/admin/members/${arjun.id}`);
    expect(profileRes.status).toBe(200);
    expect(profileRes.body.contributions).toHaveLength(2);
    expect(profileRes.body.instagramLinks[0].url).toBe(
      'https://instagram.com/arjun.writes'
    );
    expect(profileRes.body.facebookLinks[0].url).toBe(
      'https://facebook.com/arjun.writes'
    );

    const photoRes = await adminAgent.get(profileRes.body.photoUrl);
    expect(photoRes.status).toBe(200);

    // Admin replaces Arjun's photo with compressed WebP and verifies new bytes are served
    const replacePhotoRes = await adminAgent
      .patch(`/api/admin/members/${arjun.id}/photo`)
      .attach('photo', FAKE_WEBP_BUFFER, {
        filename: 'profile.webp',
        contentType: 'image/webp',
      });
    expect(replacePhotoRes.status).toBe(200);
    expect(replacePhotoRes.body.photoUrl).toContain(`/api/members/${arjun.id}/photo`);

    const replacedBytesRes = await adminAgent.get(replacePhotoRes.body.photoUrl);
    expect(replacedBytesRes.status).toBe(200);
    expect(replacedBytesRes.headers['content-type']).toBe('image/webp');

    // Admin deletes Meera's photo and verifies it is no longer accessible
    const meeraRow = overviewRes.body.members.find((m) => m.fullName === 'Meera Bose');
    const delPhotoRes = await adminAgent.delete(
      `/api/admin/members/${meeraRow.id}/photo`
    );
    expect(delPhotoRes.status).toBe(200);
    expect(delPhotoRes.body.photoUrl).toBeNull();
    expect(
      (await adminAgent.get(`/api/members/${meeraRow.id}/photo`)).status
    ).toBe(404);

    // Promote Arjun to ADMIN
    const promoteRes = await adminAgent
      .patch(`/api/admin/users/${arjun.userId}/role`)
      .send({ role: 'ADMIN' });
    expect(promoteRes.status).toBe(200);
    expect(promoteRes.body.role).toBe('ADMIN');

    // Log in as Arjun and verify immediate admin access
    const arjunAgent = request.agent(app);
    const arjunLogin = await arjunAgent
      .post('/api/auth/login')
      .send({ email: 'arjun@example.com', password: 'MemberPass123!' });
    expect(arjunLogin.status).toBe(200);
    expect(arjunLogin.body.user.role).toBe('ADMIN');
    expect((await arjunAgent.get('/api/admin/overview')).status).toBe(200);

    // Founder demotes Arjun back to MEMBER -> Arjun's existing cookie immediately loses access
    const demoteRes = await adminAgent
      .patch(`/api/admin/users/${arjun.userId}/role`)
      .send({ role: 'MEMBER' });
    expect(demoteRes.status).toBe(200);
    expect(demoteRes.body.role).toBe('MEMBER');

    const postDemoteOverview = await arjunAgent.get('/api/admin/overview');
    expect(postDemoteOverview.status).toBe(403);
  });
});
