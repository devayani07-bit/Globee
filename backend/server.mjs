import { check, validHost } from './intelligence.mjs';
import QRCode from 'qrcode';
import express from 'express';
import session from 'express-session';
import MongoStore, { createWebCryptoAdapter } from 'connect-mongo';
import { MongoClient, ObjectId } from 'mongodb';
import { rateLimit } from 'express-rate-limit';
import helmet from 'helmet';
import { Secret, TOTP } from 'otpauth';
import { randomBytes, scrypt, timingSafeEqual, createCipheriv, createDecipheriv } from 'node:crypto';
import { promisify } from 'node:util';
import { readFileSync } from 'node:fs';
import { isIP } from 'node:net';

const {
  MONGODB_URI,
  SESSION_SECRET,
  OTP_KEY,
  INVITE_CODE,
  VT_KEY,
  PORT = 5000,
  ORIGIN = process.env.RENDER_EXTERNAL_URL || 'http://localhost:5000',
} = process.env;
if (
  !MONGODB_URI ||
  !(SESSION_SECRET?.length >= 32) ||
  !/^[a-f0-9]{64}$/i.test(OTP_KEY) ||
  !(INVITE_CODE?.length >= 20)
)
  throw Error('Configure MongoDB, session, OTP and invitation secrets first.');
const secure = ORIGIN.startsWith('https://');
if (
  new URL(ORIGIN).origin !== ORIGIN ||
  (!secure && !/^http:\/\/(localhost|127\.0\.0\.1):\d+$/.test(ORIGIN))
)
  throw Error('Use an HTTPS origin or local development origin.');
const client = await new MongoClient(MONGODB_URI).connect();
const db = client.db(),
  users = db.collection('users'),
  cases = db.collection('cases'),
  audit = db.collection('audit');
await users.createIndex({ name: 1 }, { unique: true });
await cases.createIndex({ owner: 1, at: -1 });
await cases.createIndex({ at: -1, _id: -1 });
await cases.createIndex(
  { owner: 1, ref: 1 },
  { unique: true, partialFilterExpression: { ref: { $type: 'string' } } },
);
await audit.createIndex({ at: 1 }, { expireAfterSeconds: 90 * 86400 });
const log = (actor, event) => audit.insertOne({ actor, event, at: new Date() });
if (process.argv[2] === 'role') {
  const [, , , name, role] = process.argv;
  if (!['user', 'analyst', 'admin'].includes(role)) throw Error('Invalid role');
  if (!(await users.updateOne({ name }, { $set: { role } })).matchedCount) throw Error('Unknown user');
  await log('operator', 'Role changed: ' + name + ' → ' + role);
  await client.close();
  process.exit(0);
}
const app = express();
if (process.env.ONE_PROXY === 'true') app.set('trust proxy', 1);
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: { 'script-src': ["'self'"], 'upgrade-insecure-requests': secure ? [] : null },
    },
  }),
);
app.get('/insights.js', (_, res) => res.sendFile('dist/insights.js', { root: process.cwd() }));
for (const family of ['dm-sans', 'manrope', 'jetbrains-mono']) {
  app.get('/' + family + '.woff2', (_, res) =>
    res.sendFile(
      'node_modules/@fontsource-variable/' + family + '/files/' + family + '-latin-wght-normal.woff2',
      { root: process.cwd() },
    ),
  );
}
const html = readFileSync('index.html', 'utf8')
  .replace(/<link [^>]*fonts[.]googleapis[^>]+>/g, '')
  .replace('<head>', '<head><link rel="stylesheet" href="/fonts.css">')
  .replace('<head>', '<head><meta name="team-server" content="enabled">')
  .replace(/https:\/\/cdn\.jsdelivr\.net\/npm\/lucide[^"]+/, '/lucide.min.js')
  .replace(/https:\/\/cdn\.jsdelivr\.net\/npm\/jsqr[^"]+/, '/jsQR.js');
app.get('/', (_, res) => res.type('html').send(html));
for (const file of [
  'model.js',
  'script.js',
  'workspace.js',
  'studio.js',
  'style.css',
  'theme.css',
  'theme.js',
  'fonts.css',
  'node_modules/jsqr/dist/jsQR.js',
  'node_modules/lucide/dist/umd/lucide.min.js',
])
  app.get('/' + file.split('/').pop(), (_, res) => res.sendFile(file, { root: process.cwd() }));
const limit = (n, ms) =>
  rateLimit({
    limit: n,
    windowMs: ms,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Too many requests. Try later.' },
  });
app.use(
  '/api',
  limit(100, 60000),
  (req, res, next) => {
    res.set('Cache-Control', 'no-store');
    if (req.method !== 'GET' && (req.get('origin') !== ORIGIN || !req.is('application/json')))
      return res.sendStatus(403);
    next();
  },
  express.json({ limit: '8kb' }),
  session({
    name: 'psid',
    secret: SESSION_SECRET,
    saveUninitialized: false,
    resave: false,
    store: MongoStore.create({ client, cryptoAdapter: createWebCryptoAdapter({ secret: SESSION_SECRET }) }),
    cookie: { secure, httpOnly: true, sameSite: 'strict', maxAge: 8 * 3600000 },
  }),
);
const fail = (res, error = 'Check your credentials and current code.', status = 400) =>
  res.status(status).json({ error });
const key = Buffer.from(OTP_KEY, 'hex');
function seal(secret) {
  const iv = randomBytes(12),
    c = createCipheriv('aes-256-gcm', key, iv);
  return Buffer.concat([iv, c.update(secret, 'utf8'), c.final(), c.getAuthTag()]).toString('base64');
}
function unseal(value) {
  const b = Buffer.from(value, 'base64'),
    d = createDecipheriv('aes-256-gcm', key, b.subarray(0, 12));
  d.setAuthTag(b.subarray(-16));
  return Buffer.concat([d.update(b.subarray(12, -16)), d.final()]).toString();
}
const derive = (password, salt) =>
  promisify(scrypt)(password, salt, 64, { N: 131072, r: 8, p: 1, maxmem: 192 * 1024 * 1024 });
function counter(secret, code) {
  if (typeof code !== 'string' || !/^\d{6}$/.test(code)) return null;
  const timestamp = Date.now();
  const delta = new TOTP({ secret: Secret.fromBase32(secret) }).validate({
    token: code,
    timestamp,
    window: 1,
  });
  return delta === null ? null : Math.floor(timestamp / 30000) + delta;
}
app.get('/api/health', async (_req, res) => {
  try {
    await db.command({ ping: 1 }, { timeoutMS: 4000 });
    res.json({ status: 'ready', database: 'connected' });
  } catch {
    res.status(503).json({ status: 'unavailable' });
  }
});
app.post('/api/inspect', limit(8, 60000), async (req, res) => {
  const { host, hash } = req.body || {};
  if (!validHost(host) || typeof hash !== 'string' || !/^[0-9a-f]{64}$/.test(hash))
    return fail(res, 'Use a public domain with a recognized suffix.');
  res.json(await check(host, hash));
});
const authLimit = limit(12, 15 * 60000);
app.post('/api/enroll', authLimit, async (req, res) => {
  if (req.body?.invite !== INVITE_CODE) return fail(res, 'Invitation required.', 403);
  const secret = new Secret({ size: 20 }).base32;
  req.session.pending = { secret, expires: Date.now() + 300000 };
  const totp = new TOTP({ issuer: 'PhishShield', label: 'Team', secret: Secret.fromBase32(secret) });
  const qr = await QRCode.toDataURL(totp.toString(), { width: 240, margin: 4 });
  res.json({ secret, qr });
});
app.post('/api/login', authLimit, async (req, res) => {
  const { name, password, code, register } = req.body || {};
  if (
    typeof name !== 'string' ||
    !/^[-a-z0-9_]{3,32}$/.test(name) ||
    typeof password !== 'string' ||
    password.length < 12 ||
    password.length > 128
  )
    return fail(res);
  if (register === true) {
    const p = req.session.pending;
    if (!p || p.expires < Date.now()) return fail(res, 'Start enrollment again.');
    const last = counter(p.secret, code);
    if (last === null) return fail(res);
    const salt = randomBytes(16).toString('hex');
    const hash = (await derive(password, salt)).toString('hex');
    try {
      await users.insertOne({ name, salt, hash, otp: seal(p.secret), last, role: 'user' });
    } catch (e) {
      if (e.code === 11000) return fail(res, 'Name unavailable.');
      throw e;
    }
    delete req.session.pending;
  } else {
    const u = await users.findOne({ name });
    const candidate = await derive(password, u?.salt || 'missing');
    if (!u || !timingSafeEqual(candidate, Buffer.from(u.hash, 'hex'))) return fail(res);
    const last = counter(unseal(u.otp), code);
    if (
      last === null ||
      !(await users.updateOne({ _id: u._id, last: { $lt: last } }, { $set: { last } })).modifiedCount
    )
      return fail(res);
  }
  await promisify(req.session.regenerate.bind(req.session))();
  req.session.name = name;
  await log(name, register ? 'Registered' : 'Signed in');
  res.json({ ok: true });
});
app.post('/api/logout', async (req, res) => {
  if (req.session.name) await log(req.session.name, 'Signed out');
  await promisify(req.session.destroy.bind(req.session))();
  res.clearCookie('psid', { path: '/' }).json({ ok: true });
});
app.use('/api', async (req, res, next) => {
  const user =
    req.session.name &&
    (await users.findOne({ name: req.session.name }, { projection: { name: 1, role: 1 } }));
  if (!user) return fail(res, 'Sign in required.', 401);
  req.member = user;
  req.staff = ['admin', 'analyst'].includes(user.role);
  next();
});
app.get('/api/me', (req, res) => res.json({ ...req.member, intel: Boolean(VT_KEY) }));
app.get('/api/audit', async (req, res) =>
  req.member.role === 'admin'
    ? res.json(await audit.find().sort({ at: -1 }).limit(100).toArray())
    : res.sendStatus(403),
);
const scopeFor = (req) => (req.staff ? {} : { owner: req.member.name });
const caseLevel = (score) => (score >= 60 ? 'High' : score >= 30 ? 'Medium' : 'Low');
const presentCase = ({ _id, host, score, at, status, owner, reviewer, reviewedAt }) => ({
  _id,
  host,
  score,
  at,
  status,
  owner,
  reviewer,
  reviewedAt,
  level: caseLevel(score),
});

app.get('/api/cases', async (req, res) => {
  const scope = scopeFor(req);
  if (req.query.view !== 'workspace') {
    const rows = await cases.find(scope).sort({ at: -1, _id: -1 }).limit(100).toArray();
    return res.json(rows.map(presentCase));
  }
  // Apply permissions before calculating totals, including when no records exist.
  const [report] = await cases
    .aggregate([
      { $match: scope },
      { $sort: { at: -1, _id: -1 } },
      {
        $facet: {
          recent: [{ $limit: 100 }],
          counts: [
            {
              $group: {
                _id: null,
                total: { $sum: 1 },
                high: { $sum: { $cond: [{ $gte: ['$score', 60] }, 1, 0] } },
                open: { $sum: { $cond: [{ $eq: ['$status', 'Open'] }, 1, 0] } },
                resolved: { $sum: { $cond: [{ $eq: ['$status', 'Resolved'] }, 1, 0] } },
                dismissed: { $sum: { $cond: [{ $eq: ['$status', 'False positive'] }, 1, 0] } },
              },
            },
            { $project: { _id: 0 } },
          ],
        },
      },
    ])
    .toArray();
  res.json({
    scope: req.staff ? 'team' : 'own',
    counts: report.counts[0] ?? { total: 0, high: 0, open: 0, resolved: 0, dismissed: 0 },
    recent: report.recent.map(presentCase),
  });
});
const domain = (h) =>
  typeof h === 'string' &&
  h.length <= 253 &&
  !isIP(h) &&
  /^(?:(?!-)[a-z0-9-]{1,63}(?<!-)\.)+[a-z]{2,63}$/.test(h);
app.post('/api/cases', async (req, res) => {
  const { host, score, ref } = req.body || {};
  if (!domain(host) || !Number.isInteger(score) || score < 0 || score > 100)
    return fail(res, 'Sharing needs a public domain and a score. IP addresses stay local.');
  if (ref !== undefined && (typeof ref !== 'string' || !/^scan_[a-z0-9]{6,32}$/.test(ref)))
    return fail(res, 'Invalid scan reference.');
  const entry = { owner: req.member.name, host, score, status: 'Open', at: new Date() };
  if (ref !== undefined) {
    const filter = { owner: entry.owner, ref };
    const result = await cases.updateOne(filter, { $setOnInsert: entry }, { upsert: true });
    if (!result.upsertedCount) {
      const existing = await cases.findOne(filter);
      if (!existing || existing.host !== host || existing.score !== score)
        return fail(res, 'This scan has changed. Run a new scan to share the updated result.', 409);
      return res.json({ ok: true, duplicate: true, record: presentCase(existing) });
    }
    entry._id = result.upsertedId;
  } else entry._id = (await cases.insertOne(entry)).insertedId;
  await log(entry.owner, 'Shared case ' + entry._id);
  res.json({ ok: true, duplicate: false, record: presentCase(entry) });
});
app.patch('/api/cases/:id', async (req, res) => {
  if (!req.staff) return res.sendStatus(403);
  if (
    !ObjectId.isValid(req.params.id) ||
    !['Open', 'Resolved', 'False positive'].includes(req.body?.status)
  )
    return fail(res, 'Invalid case.');
  const update = await cases.updateOne(
    { _id: new ObjectId(req.params.id) },
    { $set: { status: req.body.status, reviewer: req.member.name, reviewedAt: new Date() } },
  );
  if (!update.matchedCount) return res.sendStatus(404);
  await log(req.member.name, req.body.status + ' ' + req.params.id);
  res.json({ ok: true });
});
app.post('/api/reputation', limit(4, 60000), async (req, res) => {
  const host = req.body?.host;
  if (!VT_KEY || !domain(host) || /\.(example|test|invalid|localhost|local|internal)$/.test(host))
    return fail(res, 'Domain lookup unavailable.');
  const response = await fetch('https://www.virustotal.com/api/v3/domains/' + encodeURIComponent(host), {
    headers: { 'x-apikey': VT_KEY },
    redirect: 'error',
    signal: AbortSignal.timeout(8000),
  });
  if (!response.ok) return fail(res, 'No provider result. Check coverage or quota.', 502);
  const a = (await response.json()).data.attributes,
    dates = a.last_https_certificate?.validity;
  const start = Date.parse(dates?.not_before),
    end = Date.parse(dates?.not_after);
  await log(req.member.name, 'Requested domain intelligence');
  res.json({
    age: a.creation_date ? Math.floor((Date.now() / 1000 - a.creation_date) / 86400) : null,
    malicious: a.last_analysis_stats?.malicious,
    suspicious: a.last_analysis_stats?.suspicious,
    checked: a.last_analysis_date,
    certObserved: a.last_https_certificate_date,
    certificate:
      Number.isFinite(start) && Number.isFinite(end)
        ? Date.now() < start
          ? 'Not yet valid'
          : Date.now() > end
            ? 'Expired'
            : 'Within dates'
        : 'Unknown',
    expiry: dates?.not_after,
  });
});
app.get(/^(?!\/api(?:\/|$)).*/, (_, res) => res.status(404).sendFile('404.html', { root: process.cwd() }));
app.use((err, req, res, next) => {
  console.error(err.name);
  fail(res, 'Request could not be completed.', err.status || 500);
});
app.listen(PORT, secure ? '0.0.0.0' : '127.0.0.1', () => console.log('Team service listening on ' + PORT));
