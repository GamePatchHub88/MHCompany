require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const jwt = require('jsonwebtoken');
const path = require('path');

const { MONGODB_URI, ADMIN_PASSWORD, JWT_SECRET, PORT = 3000 } = process.env;
if (!MONGODB_URI || !ADMIN_PASSWORD || !JWT_SECRET) {
  console.error('ناقص: MONGODB_URI / ADMIN_PASSWORD / JWT_SECRET في ملف .env');
  process.exit(1);
}

const Member = mongoose.model('Member', new mongoose.Schema({
  name: { type: String, required: true, trim: true },
  role: { type: String, required: true, trim: true },
  bio: { type: String, default: '' },
  photo: { type: String, default: '' },
  order: { type: Number, default: 0 }
}, { timestamps: true }));

const Setting = mongoose.model('Setting', new mongoose.Schema({ key: { type: String, unique: true }, value: String }));
const Img = mongoose.model('Img', new mongoose.Schema({ data: Buffer, mime: { type: String, default: 'image/jpeg' } }, { timestamps: true }));
const Application = mongoose.model('Application', new mongoose.Schema({
  name: { type: String, required: true, trim: true, maxlength: 80 },
  jobTitle: { type: String, required: true, trim: true, maxlength: 80 },
  projectsLink: { type: String, required: true, trim: true, maxlength: 500 },
  cardImage: { type: String, required: true },
  status: { type: String, enum: ['new', 'accepted', 'rejected'], default: 'new' }
}, { timestamps: true }));

const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use((req, res, next) => {
  res.set({
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'SAMEORIGIN',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
    'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
    'Content-Security-Policy': "default-src 'self'; img-src 'self' data: blob: https:; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; script-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'self'; base-uri 'self'; form-action 'self'"
  });
  next();
});
app.use(express.json({ limit: '4mb' }));

let conn;
app.use('/api', async (req, res, next) => {
  try { const t0 = Date.now(); conn = conn || mongoose.connect(MONGODB_URI); await conn; res.locals.connectMs = Date.now() - t0; next(); }
  catch (e) { conn = null; res.status(500).json({ error: 'فشل الاتصال بقاعدة البيانات' }); }
});
app.use(express.static(path.join(__dirname, 'public'), {
  maxAge: '1d',
  setHeaders: (res, f) => { if (f.endsWith('.html')) res.set('Cache-Control', 'no-cache'); }
}));

const auth = (req, res, next) => {
  try { jwt.verify((req.headers.authorization || '').replace('Bearer ', ''), JWT_SECRET); next(); }
  catch { res.status(401).json({ error: 'غير مصرح' }); }
};
const isUrl = u => /^https?:\/\/\S+$/i.test(u || '');

// حفظ صورة مرسلة كـ data URL في MongoDB وإرجاع رابطها
async function saveImage(dataUrl) {
  const m = /^data:(image\/(?:png|jpeg|webp));base64,([A-Za-z0-9+/=]+)$/.exec(dataUrl || '');
  if (!m) throw new Error('صيغة الصورة غير مدعومة (PNG / JPG / WEBP)');
  const data = Buffer.from(m[2], 'base64');
  if (data.length > 1.5 * 1024 * 1024) throw new Error('الصورة كبيرة، الحد الأقصى 1.5 ميجا');
  const img = await Img.create({ data, mime: m[1] });
  return '/api/img/' + img._id;
}

app.get('/api/img/:id', async (req, res) => {
  try {
    const img = await Img.findById(req.params.id);
    if (!img) return res.sendStatus(404);
    res.set({ 'Content-Type': img.mime || 'image/jpeg', 'Cache-Control': 'public, max-age=31536000, immutable' }).send(Buffer.from(img.data));
  } catch { res.sendStatus(404); }
});

const tries = new Map();
const same = (a, b) => { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && require('crypto').timingSafeEqual(x, y); };
app.post('/api/login', (req, res) => {
  const ip = req.ip, now = Date.now(), t = tries.get(ip) || { n: 0, at: now };
  if (now - t.at > 15 * 60e3) { t.n = 0; t.at = now; }
  if (t.n >= 6) return res.status(429).json({ error: 'محاولات كثيرة، حاول بعد 15 دقيقة' });
  if (!same(req.body.password || '', ADMIN_PASSWORD)) { t.n++; tries.set(ip, t); return res.status(401).json({ error: 'كلمة المرور خاطئة' }); }
  tries.delete(ip);
  res.json({ token: jwt.sign({ admin: true }, JWT_SECRET, { expiresIn: '7d' }) });
});

app.post('/api/upload', auth, async (req, res) => {
  try { res.json({ url: await saveImage(req.body.image) }); }
  catch (e) { res.status(400).json({ error: e.message }); }
});

// الفريق
app.get('/api/team', async (_, res) => res.json(await Member.find().sort({ order: 1, createdAt: 1 })));
app.post('/api/team', auth, async (req, res) => {
  const { name, role, bio, photo, order } = req.body;
  try { res.status(201).json(await Member.create({ name, role, bio, photo, order })); }
  catch (e) { res.status(400).json({ error: 'الاسم والمسمى مطلوبان' }); }
});
app.put('/api/team/:id', auth, async (req, res) => {
  const { name, role, bio, photo, order } = req.body;
  res.json(await Member.findByIdAndUpdate(req.params.id, { name, role, bio, photo, order }, { new: true }));
});
app.delete('/api/team/:id', auth, async (req, res) => { await Member.findByIdAndDelete(req.params.id); res.json({ ok: true }); });

// الإعدادات
app.get('/api/settings', async (_, res) => {
  const o = {};
  (await Setting.find()).forEach(s => (o[s.key] = s.value));
  res.json(o);
});
app.put('/api/settings', auth, async (req, res) => {
  for (const k of ['jobsOpen']) {
    if (k in req.body) await Setting.findOneAndUpdate({ key: k }, { value: String(req.body[k]) }, { upsert: true });
  }
  res.json({ ok: true });
});

// التقديم (عام)
app.post('/api/apply', async (req, res) => {
  try {
    const { name, jobTitle, projectsLink, cardImage, website } = req.body;
    if (website) return res.json({ ok: true }); // فخ للبوتات
    const open = await Setting.findOne({ key: 'jobsOpen' });
    if (open && open.value === 'false') return res.status(403).json({ error: 'باب التقديم مغلق حاليًا' });
    if (await Application.countDocuments({ createdAt: { $gt: new Date(Date.now() - 3600e3) } }) >= 30)
      return res.status(429).json({ error: 'طلبات كثيرة، حاول بعد قليل' });
    if (!name || name.trim().length < 2) return res.status(400).json({ error: 'اكتب اسمك' });
    if (!jobTitle || !jobTitle.trim()) return res.status(400).json({ error: 'اكتب المسمى الوظيفي' });
    if (!isUrl(projectsLink)) return res.status(400).json({ error: 'رابط المشاريع يجب أن يبدأ بـ https://' });
    const url = await saveImage(cardImage);
    await Application.create({ name, jobTitle, projectsLink, cardImage: url });
    res.status(201).json({ ok: true });
  } catch (e) { res.status(400).json({ error: e.message || 'حدث خطأ' }); }
});

// الطلبات (إدارة)
app.get('/api/applications', auth, async (_, res) => res.json(await Application.find().sort({ createdAt: -1 })));
app.put('/api/applications/:id', auth, async (req, res) => {
  if (!['new', 'accepted', 'rejected'].includes(req.body.status)) return res.status(400).json({ error: 'حالة غير صحيحة' });
  res.json(await Application.findByIdAndUpdate(req.params.id, { status: req.body.status }, { new: true }));
});
app.delete('/api/applications/:id', auth, async (req, res) => { await Application.findByIdAndDelete(req.params.id); res.json({ ok: true }); });

let served = false;
app.get('/api/health', async (req, res) => {
  const cold = !served; served = true;
  const t = Date.now();
  try { await mongoose.connection.db.admin().ping(); } catch { return res.status(503).json({ ok: false }); }
  res.set('Cache-Control', 'no-store').json({ ok: true, dbMs: Date.now() - t, connectMs: res.locals.connectMs || 0, cold, region: process.env.VERCEL_REGION || null });
});

const imgId = u => (/\/api\/img\/([a-f0-9]{24})/.exec(u || '') || [])[1];
async function orphans() {
  const used = new Set();
  (await Member.find({}, 'photo').lean()).forEach(m => used.add(imgId(m.photo)));
  (await Application.find({}, 'cardImage').lean()).forEach(a => used.add(imgId(a.cardImage)));
  const all = await Img.aggregate([{ $project: { size: { $bsonSize: '$$ROOT' }, createdAt: 1 } }]);
  return all.filter(i => !used.has(String(i._id)) && Date.now() - new Date(i.createdAt) > 3600e3);
}
app.get('/api/admin/storage', auth, async (_, res) => {
  try {
    const cols = [];
    for (const [name, M] of [['الصور', Img], ['طلبات التقديم', Application], ['أعضاء الفريق', Member], ['الإعدادات', Setting]]) {
      const r = (await M.aggregate([{ $group: { _id: null, bytes: { $sum: { $bsonSize: '$$ROOT' } }, docs: { $sum: 1 }, max: { $max: { $bsonSize: '$$ROOT' } } } }]))[0] || { bytes: 0, docs: 0, max: 0 };
      cols.push({ name, docs: r.docs, bytes: r.bytes, max: r.max });
    }
    let db = null;
    try { const s = await mongoose.connection.db.stats(); db = { dataSize: s.dataSize, storageSize: s.storageSize, indexSize: s.indexSize }; } catch {}
    const o = await orphans();
    res.json({ limitMB: Number(process.env.STORAGE_LIMIT_MB) || 512, cols, db, orphanCount: o.length, orphanBytes: o.reduce((a, i) => a + i.size, 0) });
  } catch (e) { res.status(500).json({ error: 'تعذّر قراءة حجم التخزين: ' + e.message }); }
});
app.post('/api/admin/cleanup', auth, async (_, res) => {
  const o = await orphans();
  await Img.deleteMany({ _id: { $in: o.map(i => i._id) } });
  res.json({ deleted: o.length, bytes: o.reduce((a, i) => a + i.size, 0) });
});

app.get('/robots.txt', (req, res) => res.type('text/plain').send(`User-agent: *\nAllow: /\nDisallow: /admin\nDisallow: /api/\nSitemap: ${req.protocol}://${req.get('host')}/sitemap.xml\n`));
app.get('/sitemap.xml', (req, res) => res.type('application/xml').send(`<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>${req.protocol}://${req.get('host')}/</loc></url></urlset>`));

app.get('/admin', (_, res) => res.sendFile(path.join(__dirname, 'public', 'admin.html')));

app.use('/api', (_, res) => res.status(404).json({ error: 'غير موجود' }));
app.use((_, res) => res.status(404).type('html').send('<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>404</title><body style="font-family:Tahoma,sans-serif;background:#06070d;color:#fff;display:grid;place-items:center;min-height:100vh;text-align:center" dir="rtl"><div><h1 style="font-size:64px;margin:0;color:#ee2024">404</h1><p>الصفحة غير موجودة.</p><a style="color:#fff" href="/">العودة للرئيسية</a></div>'));
app.use((err, req, res, next) => res.status(err.status || 500).json({ error: err.status === 413 ? 'حجم الطلب كبير' : 'خطأ في الخادم' }));

if (!process.env.VERCEL) app.listen(PORT, () => console.log('http://localhost:' + PORT));
module.exports = app;
