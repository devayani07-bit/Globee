const { test } = require('node:test');
const assert = require('node:assert/strict');
const { spawn, execFileSync } = require('node:child_process');
const { once } = require('node:events');
const { randomBytes } = require('node:crypto');
const { Secret, TOTP } = require('otpauth');
const random = () => randomBytes(32).toString('hex');

test(
  'team registration, TOTP, sessions, cases, role checks and audit',
  { skip: !process.env.TEST_MONGO, timeout: 30000 },
  async (t) => {
    const origin = 'http://127.0.0.1:5421';
    const env = {
      ...process.env,
      ORIGIN: origin,
      PORT: '5421',
      MONGODB_URI: process.env.TEST_MONGO,
      SESSION_SECRET: random(),
      OTP_KEY: random(),
      INVITE_CODE: random(),
      VT_KEY: '',
    };
    const child = spawn(process.execPath, ['backend/server.mjs'], {
      env,
      stdio: ['ignore', 'pipe', 'inherit'],
    });
    t.after(() => child.kill());
    await Promise.race([
      once(child.stdout, 'data'),
      once(child, 'exit').then(() => {
        throw Error('startup failed');
      }),
    ]);
    let cookie = '';
    const request = async (path, body, expected = 200, method = body ? 'POST' : 'GET') => {
      const r = await fetch(origin + '/api/' + path, {
        method,
        headers: { origin, cookie, 'content-type': 'application/json' },
        body: body ? JSON.stringify(body) : undefined,
      });
      if (r.headers.has('set-cookie')) cookie = r.headers.get('set-cookie').split(';')[0];
      assert.equal(r.status, expected, path);
      return r.json().catch(() => null);
    };
    assert.equal((await request('health')).database, 'connected');
    await request('me', null, 401);
    await request('enroll', { invite: 'wrong' }, 403);
    const { secret, qr } = await request('enroll', { invite: env.INVITE_CODE });
    const image = require('pngjs').PNG.sync.read(Buffer.from(qr.split(',')[1], 'base64'));
    const decoded = require('jsqr')(new Uint8ClampedArray(image.data), image.width, image.height);
    assert.equal(new URL(decoded.data).searchParams.get('secret'), secret);
    const otp = new TOTP({ secret: Secret.fromBase32(secret) });
    const name = 'tester' + random().slice(0, 10),
      password = random();
    await request('login', {
      name,
      password,
      register: true,
      code: otp.generate({ timestamp: Date.now() - 30000 }),
    });
    assert.equal((await request('me')).role, 'user');
    await request('cases', { host: 'example.org', score: 75 });
    const [row] = await request('cases');
    assert.equal(row.host, 'example.org');
    await request('cases/' + row._id, { status: 'Resolved' }, 403, 'PATCH');
    await request('audit', null, 403);
    execFileSync(process.execPath, ['backend/server.mjs', 'role', name, 'analyst'], { env });
    await request('cases/' + row._id, { status: 'Resolved' }, 200, 'PATCH');
    await request('audit', null, 403);
    execFileSync(process.execPath, ['backend/server.mjs', 'role', name, 'admin'], { env });
    assert.ok((await request('audit')).length >= 4);
    await request('logout', {});
    await request('me', null, 401);
    const code = otp.generate();
    await request('login', { name, password, code });
    assert.equal((await request('me')).role, 'admin');
    await request('logout', {});
    await request('login', { name, password, code }, 400);
  },
);
