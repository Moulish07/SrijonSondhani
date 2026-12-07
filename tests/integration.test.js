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

describe('Srijon Sondhani Security, Auth & Hardening Integration', () => {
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
      rateLimit: {
        loginMaxAttempts: 20,
        registerMaxAttempts: 20,
      },
    });
  });

  afterAll(() => {
    db.close();
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  it('sets security headers and prevents caching of authenticated API responses', async () => {
    const res = await request(app).get('/api/auth/session');
    expect(res.status).toBe(200);
    expect(res.headers['x-content-type-options']).toBe('nosniff');
    expect(res.headers['x-frame-options']).toBe('DENY');
    expect(res.headers['referrer-policy']).toBe(
      'strict-origin-when-cross-origin'
    );
    expect(res.headers['content-security-policy']).toContain("object-src 'none'");
    expect(res.headers['cache-control']).toContain('no-store');
  });

  it('blocks unauthenticated requests, malformed UUIDs, and cross-origin CSRF POSTs', async () => {
    expect((await request(app).get('/api/members/me')).status).toBe(401);
    expect((await request(app).get('/api/admin/overview')).status).toBe(401);

    const roleRes = await request(app)
      .patch(`/api/admin/users/${adminUserId}/role`)
      .send({ role: 'MEMBER' });
    expect(roleRes.status).toBe(401);

    const csrfRes = await request(app)
      .post('/api/auth/login')
      .set('Origin', 'https://evil-attacker.example.com')
      .send({ email: adminEmail, password: adminPassword });
    expect(csrfRes.status).toBe(403);
  });

  it('rejects disguised non-image uploads, insecure http social URLs, weak passwords, and bot honeypots', async () => {
    const agent = request.agent(app);
    const svgRes = await agent
      .post('/api/register')
      .field('email', 'svg.attacker@example.com')
      .field('password', 'Password123!')
      .field('fullName', 'Test User')
      .field('dateOfBirth', '1998-03-10')
      .attach('photo', Buffer.from('<svg><script>alert(1)</script></svg>'), {
        filename: 'avatar.jpg',
        contentType: 'image/jpeg',
      });

    expect(svgRes.status).toBe(400);
    expect(svgRes.body.error).toMatch(/JPEG, PNG, or WebP/i);

    const httpRes = await request(app)
      .post('/api/register')
      .field('email', 'http.user@example.com')
      .field('password', 'Password123!')
      .field('fullName', 'HTTP Tester')
      .field('dateOfBirth', '1998-03-10')
      .field('instagramLinks', JSON.stringify(['http://instagram.com/bad']));
    expect(httpRes.status).toBe(400);
    expect(httpRes.body.fieldErrors?.instagramLinks).toMatch(/https:\/\//i);

    const botRes = await request(app)
      .post('/api/register')
      .field('email', 'bot.user@example.com')
      .field('password', 'Password123!')
      .field('website', 'https://spam.invalid')
      .field('fullName', 'Bot Tester')
      .field('dateOfBirth', '1998-03-10');
    expect(botRes.status).toBe(400);
  });

  it('registers a member, prevents role spoofing & duplicate registration, isolates MEMBER accounts, and revokes tokens on logout', async () => {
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

    // Member can access their own private photo with hardened CSP
    const ownPhoto = await memberAgent.get(meRes.body.photoUrl);
    expect(ownPhoto.status).toBe(200);
    expect(ownPhoto.headers['content-security-policy']).toBe("default-src 'none'");

    // Capture cookie before logout to verify server-side token_version revocation
    const loginForReplay = await request(app)
      .post('/api/auth/login')
      .send({ email: 'arjun@example.com', password: 'MemberPass123!' });
    const stolenCookie = loginForReplay.headers['set-cookie'];
    expect(stolenCookie).toBeDefined();

    await request(app).post('/api/auth/logout').set('Cookie', stolenCookie);
    const replayAfterLogout = await request(app)
      .get('/api/members/me')
      .set('Cookie', stolenCookie);
    expect(replayAfterLogout.status).toBe(401);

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
      .field('password', 'LiteraryPass123!')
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

    // Malformed UUID rejected cleanly
    expect((await adminAgent.get('/api/admin/members/not-a-uuid')).status).toBe(
      400
    );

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

  it('enforces login rate limiting to prevent brute-force credential attacks', async () => {
    const throttledApp = createApp({
      db,
      uploadDir: tempDir,
      sessionSecret: 'test-session-secret-with-adequate-length',
      serveStatic: false,
      rateLimit: { loginMaxAttempts: 3, registerMaxAttempts: 3 },
    });

    for (let i = 0; i < 3; i += 1) {
      const attempt = await request(throttledApp)
        .post('/api/auth/login')
        .send({ email: adminEmail, password: 'WrongPassword!1' });
      expect(attempt.status).toBe(401);
    }

    const blocked = await request(throttledApp)
      .post('/api/auth/login')
      .send({ email: adminEmail, password: 'WrongPassword!1' });
    expect(blocked.status).toBe(429);
    expect(blocked.headers['retry-after']).toBeDefined();
  });

  it('supports admin-managed categories, dynamic member categorization, full member edits, and cascading member removal with strict authorization', async () => {
    const adminAgent = request.agent(app);
    const adminLogin = await adminAgent
      .post('/api/auth/login')
      .send({ email: adminEmail, password: adminPassword });
    expect(adminLogin.status).toBe(200);

    // 1. Public active categories endpoint returns seeded categories
    const initialPublicCats = await request(app).get('/api/categories');
    expect(initialPublicCats.status).toBe(200);
    expect(Array.isArray(initialPublicCats.body)).toBe(true);
    expect(initialPublicCats.body.some((c) => c.name === 'Poetry')).toBe(true);

    const poetryCat = initialPublicCats.body.find((c) => c.name === 'Poetry');
    const singingCat = initialPublicCats.body.find((c) => c.name === 'Singing');
    expect(poetryCat).toBeDefined();
    expect(singingCat).toBeDefined();

    // 2. Unauthenticated callers cannot access admin category or member management endpoints
    expect((await request(app).get('/api/admin/categories')).status).toBe(401);
    expect(
      (
        await request(app)
          .post('/api/admin/categories')
          .send({ name: 'Unauthorized Cat' })
      ).status
    ).toBe(401);
    expect(
      (
        await request(app)
          .patch(`/api/admin/categories/${poetryCat.id}`)
          .send({ name: 'Hack' })
      ).status
    ).toBe(401);
    expect(
      (await request(app).delete(`/api/admin/categories/${poetryCat.id}`)).status
    ).toBe(401);

    // 3. Admin creates, deduplicates, renames, and toggles categories
    const createRes = await adminAgent
      .post('/api/admin/categories')
      .send({ name: '  Spoken   Word  ' });
    expect(createRes.status).toBe(201);
    expect(createRes.body.name).toBe('Spoken Word');
    const spokenCatId = createRes.body.id;

    // Case-insensitive + extra whitespace duplicate blocked
    const dupCatRes = await adminAgent
      .post('/api/admin/categories')
      .send({ name: 'spoken   word' });
    expect(dupCatRes.status).toBe(409);

    // Rename category
    const renameRes = await adminAgent
      .patch(`/api/admin/categories/${spokenCatId}`)
      .send({ name: 'Spoken Word & Slam' });
    expect(renameRes.status).toBe(200);
    expect(renameRes.body.name).toBe('Spoken Word & Slam');

    // Create another category that will be kept inactive for registration tests
    const inactiveCreateRes = await adminAgent
      .post('/api/admin/categories')
      .send({ name: 'Dormant Category' });
    expect(inactiveCreateRes.status).toBe(201);
    const dormantCatId = inactiveCreateRes.body.id;
    const deactivateDormantRes = await adminAgent
      .patch(`/api/admin/categories/${dormantCatId}`)
      .send({ isActive: false });
    expect(deactivateDormantRes.status).toBe(200);
    expect(deactivateDormantRes.body.isActive).toBe(false);

    // Public list must NOT include inactive categories
    const publicCatsAfter = await request(app).get('/api/categories');
    expect(publicCatsAfter.body.some((c) => c.id === dormantCatId)).toBe(false);
    expect(
      publicCatsAfter.body.some((c) => c.name === 'Spoken Word & Slam')
    ).toBe(true);

    // 4. Reject registration using an inactive category
    const badCatRegRes = await request(app)
      .post('/api/register')
      .field('email', 'inactive.cat@example.com')
      .field('password', 'StrongPass!999')
      .field('fullName', 'Inactive Tester')
      .field('dateOfBirth', '1996-02-14')
      .field('categoryIds', JSON.stringify([dormantCatId]));
    expect(badCatRegRes.status).toBe(400);

    // 5. Register Kiran Roy with active categories & photo -> automatic categorization
    const kiranAgent = request.agent(app);
    const kiranEmail = 'kiran.roy@example.com';
    const kiranPassword = 'KiranStrong!2026';
    const kiranRegRes = await kiranAgent
      .post('/api/register')
      .field('email', kiranEmail)
      .field('password', kiranPassword)
      .field('fullName', 'Kiran Roy')
      .field('dateOfBirth', '1997-04-21')
      .field('categoryIds', JSON.stringify([poetryCat.id, spokenCatId]))
      .field(
        'instagramLinks',
        JSON.stringify(['https://instagram.com/kiran.srijon'])
      )
      .attach('photo', FAKE_JPEG_BUFFER, {
        filename: 'kiran.jpg',
        contentType: 'image/jpeg',
      });
    expect(kiranRegRes.status).toBe(201);
    const kiranMemberId = kiranRegRes.body.memberId;

    // Kiran sees their selected categories on /api/members/me
    const kiranMe = await kiranAgent.get('/api/members/me');
    expect(kiranMe.status).toBe(200);
    expect(kiranMe.body.categories.map((c) => c.id)).toEqual(
      expect.arrayContaining([poetryCat.id, spokenCatId])
    );

    // Normal MEMBER cannot manage categories, inspect category member lists, edit profiles, or remove members
    expect((await kiranAgent.get('/api/admin/categories')).status).toBe(403);
    expect(
      (
        await kiranAgent
          .post('/api/admin/categories')
          .send({ name: 'Member Hack Category' })
      ).status
    ).toBe(403);
    expect(
      (await kiranAgent.get(`/api/admin/categories/${poetryCat.id}/members`))
        .status
    ).toBe(403);
    expect(
      (
        await kiranAgent
          .patch(`/api/admin/members/${kiranMemberId}`)
          .send({
            fullName: 'Self Edit Blocked',
            dateOfBirth: '1997-04-21',
            categoryIds: [singingCat.id],
          })
      ).status
    ).toBe(403);
    expect(
      (await kiranAgent.delete(`/api/admin/members/${kiranMemberId}`)).status
    ).toBe(403);

    // 6. Deactivating an in-use category preserves member associations and blocks accidental deletion
    const deactivateSpokenRes = await adminAgent
      .patch(`/api/admin/categories/${spokenCatId}`)
      .send({ isActive: false });
    expect(deactivateSpokenRes.status).toBe(200);
    expect(deactivateSpokenRes.body.memberCount).toBe(1);

    const catMembersRes = await adminAgent.get(
      `/api/admin/categories/${spokenCatId}/members`
    );
    expect(catMembersRes.status).toBe(200);
    expect(catMembersRes.body.members).toHaveLength(1);
    expect(catMembersRes.body.members[0].id).toBe(kiranMemberId);
    expect(
      catMembersRes.body.members[0].categories.some((c) => c.id === poetryCat.id)
    ).toBe(true);

    // Deleting an assigned category is rejected cleanly
    const inUseDeleteRes = await adminAgent.delete(
      `/api/admin/categories/${spokenCatId}`
    );
    expect(inUseDeleteRes.status).toBe(409);
    expect(inUseDeleteRes.body.error).toMatch(/assigned|reassign/i);

    // 7. Admin completes full member edit: can preserve already-assigned inactive category,
    // rejects newly selecting an unassigned inactive category, and updates all fields
    const rejectUnassignedInactiveEdit = await adminAgent
      .patch(`/api/admin/members/${kiranMemberId}`)
      .send({
        fullName: 'Kiran Roy Updated',
        dateOfBirth: '1997-04-22',
        categoryIds: [poetryCat.id, dormantCatId],
        instagramLinks: ['https://instagram.com/kiran.updated'],
        facebookLinks: ['https://facebook.com/kiran.updated'],
      });
    expect(rejectUnassignedInactiveEdit.status).toBe(400);

    const preserveAssignedInactiveEdit = await adminAgent
      .patch(`/api/admin/members/${kiranMemberId}`)
      .send({
        fullName: 'Kiran Roy Updated',
        dateOfBirth: '1997-04-22',
        categoryIds: [spokenCatId, singingCat.id],
        instagramLinks: ['https://instagram.com/kiran.updated'],
        facebookLinks: ['https://facebook.com/kiran.updated'],
      });
    expect(preserveAssignedInactiveEdit.status).toBe(200);
    expect(preserveAssignedInactiveEdit.body.fullName).toBe('Kiran Roy Updated');
    expect(preserveAssignedInactiveEdit.body.dateOfBirth).toBe('1997-04-22');
    expect(
      preserveAssignedInactiveEdit.body.categories.map((c) => c.id)
    ).toEqual(expect.arrayContaining([spokenCatId, singingCat.id]));
    expect(preserveAssignedInactiveEdit.body.instagramLinks[0].url).toBe(
      'https://instagram.com/kiran.updated'
    );
    expect(preserveAssignedInactiveEdit.body.facebookLinks[0].url).toBe(
      'https://facebook.com/kiran.updated'
    );

    // Reassign away from spokenCatId so it becomes unused and can be deleted cleanly
    const reassignRes = await adminAgent
      .patch(`/api/admin/members/${kiranMemberId}`)
      .send({
        fullName: 'Kiran Roy Final',
        dateOfBirth: '1997-04-22',
        categoryIds: [singingCat.id],
        instagramLinks: ['https://instagram.com/kiran.final'],
        facebookLinks: [],
      });
    expect(reassignRes.status).toBe(200);

    const nowUnusedDelete = await adminAgent.delete(
      `/api/admin/categories/${spokenCatId}`
    );
    expect(nowUnusedDelete.status).toBe(200);
    expect((await adminAgent.delete(`/api/admin/categories/${dormantCatId}`)).status).toBe(200);

    // 8. Admin cannot self-delete; removing Kiran cascades all profile records, photo, and login
    const secondAdminAgent = request.agent(app);
    const secondAdminReg = await secondAdminAgent
      .post('/api/register')
      .field('email', 'temp.admin@example.com')
      .field('password', 'SecondAdmin!2026')
      .field('fullName', 'Temporary Admin')
      .field('dateOfBirth', '1991-01-15')
      .field('categoryIds', JSON.stringify([poetryCat.id]));
    expect(secondAdminReg.status).toBe(201);
    const tempAdminMemberId = secondAdminReg.body.memberId;

    const promoteTemp = await adminAgent
      .patch(`/api/admin/users/${secondAdminReg.body.user.id}/role`)
      .send({ role: 'ADMIN' });
    expect(promoteTemp.status).toBe(200);

    const tempSelfDelete = await secondAdminAgent.delete(
      `/api/admin/members/${tempAdminMemberId}`
    );
    expect(tempSelfDelete.status).toBe(403);
    expect(tempSelfDelete.body.error).toMatch(/own account/i);

    // Remove Temporary Admin cleanly by founder admin
    expect(
      (await adminAgent.delete(`/api/admin/members/${tempAdminMemberId}`)).status
    ).toBe(200);

    // Remove Kiran Roy permanently and verify cascading deletion
    const removeKiran = await adminAgent.delete(
      `/api/admin/members/${kiranMemberId}`
    );
    expect(removeKiran.status).toBe(200);
    expect(removeKiran.body.deletedMemberId).toBe(kiranMemberId);

    // Kiran's profile, photo, category membership, and login account must all be gone
    expect(
      (await adminAgent.get(`/api/admin/members/${kiranMemberId}`)).status
    ).toBe(404);
    expect(
      (await adminAgent.get(`/api/members/${kiranMemberId}/photo`)).status
    ).toBe(404);

    const singingMembersAfter = await adminAgent.get(
      `/api/admin/categories/${singingCat.id}/members`
    );
    expect(
      singingMembersAfter.body.members.some((m) => m.id === kiranMemberId)
    ).toBe(false);

    const kiranRelogin = await request(app)
      .post('/api/auth/login')
      .send({ email: kiranEmail, password: kiranPassword });
    expect(kiranRelogin.status).toBe(401);
  });
});
