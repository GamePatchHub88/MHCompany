require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');

const { MONGODB_URI, ADMIN_PASSWORD, JWT_SECRET, PORT = 3000 } = process.env;
if (!MONGODB_URI || !ADMIN_PASSWORD || !JWT_SECRET) {
  console.error('ناقص: MONGODB_URI / ADMIN_PASSWORD / JWT_SECRET في ملف .env');
  process.exit(1);
}

/* ========== النماذج ========== */
const memberSchema = new mongoose.Schema({
  name: { type: String, required: true, trim: true, maxlength: 80 },
  role: { type: String, required: true, trim: true, maxlength: 80 },
  bio: { type: String, default: '', maxlength: 500 },
  photo: { type: String, default: '' },
  order: { type: Number, default: 0 }
}, { timestamps: true });
memberSchema.index({ order: 1, createdAt: 1 });
const Member = mongoose.model('Member', memberSchema);

const Setting = mongoose.model('Setting', new mongoose.Schema({ key: { type: String, unique: true }, value: String }));
const Img = mongoose.model('Img', new mongoose.Schema({ data: Buffer, mime: { type: String, default: 'image/jpeg' } }, { timestamps: true }));

const applicationSchema = new mongoose.Schema({
  name: { type: String, required: true, trim: true, maxlength: 80 },
  jobTitle: { type: String, required: true, trim: true, maxlength: 80 },
  projectsLink: { type: String, required: true, trim: true, maxlength: 500 },
  cardImage: { type: String, required: true },
  status: { type: String, enum: ['new', 'accepted', 'rejected'], default: 'new' }
}, { timestamps: true });
applicationSchema.index({ createdAt: -1 });
const Application = mongoose.model('Application', applicationSchema);

// الأعمال (معرض المشاريع)
const workSchema = new mongoose.Schema({
  name: { type: String, required: true, trim: true, maxlength: 80 },
  description: { type: String, required: true, trim: true, maxlength: 600 },
  image: { type: String, required: true },
  link: { type: String, default: '', maxlength: 500 },
  order: { type: Number, default: 0 }
}, { timestamps: true });
workSchema.index({ order: 1, createdAt: 1 });
const Work = mongoose.model('Work', workSchema);

// طلبات بدء العمل من العملاء
const SERVICES = ['website', 'desktop', 'pages', 'other'];
const requestSchema = new mongoose.Schema({
  name: { type: String, required: true, trim: true, maxlength: 80 },
  phone: { type: String, required: true, trim: true, maxlength: 25 },
  service: { type: String, enum: SERVICES, default: 'other' },
  budget: { type: String, default: '', maxlength: 60 },
  details: { type: String, required: true, trim: true, maxlength: 1500 },
  status: { type: String, enum: ['new', 'contacted', 'done'], default: 'new' }
}, { timestamps: true });
requestSchema.index({ createdAt: -1 });
const WorkRequest = mongoose.model('WorkRequest', requestSchema);

// العقود الصادرة من لوحة الإدارة
const contractSchema = new mongoose.Schema({
  seq: { type: Number, required: true },
  number: { type: String, required: true, unique: true },
  providerName: { type: String, required: true, trim: true, maxlength: 120 },
  clientName: { type: String, required: true, trim: true, maxlength: 120 },
  clientPhone: { type: String, default: '', maxlength: 25 },
  clientAddress: { type: String, default: '', maxlength: 200 },
  service: { type: String, enum: SERVICES, default: 'website' },
  subject: { type: String, required: true, trim: true, maxlength: 800 },
  startDate: { type: String, default: '', maxlength: 10 },
  duration: { type: String, default: '', maxlength: 120 },
  totalFee: { type: Number, default: 0, min: 0 },
  installments: [{ _id: false, amount: { type: Number, min: 0 }, due: { type: String, maxlength: 120 } }],
  monthlyFee: { type: Number, default: 0, min: 0 },
  extraTerms: { type: String, default: '', maxlength: 1500 },
  status: { type: String, enum: ['draft', 'signed', 'cancelled'], default: 'draft' }
}, { timestamps: true });
contractSchema.index({ createdAt: -1 });
const Contract = mongoose.model('Contract', contractSchema);

/* ========== أدوات مساعدة ========== */
const httpErr = (status, message) => Object.assign(new Error(message), { status, expose: true });
// Express 4 لا يلتقط أخطاء الدوال غير المتزامنة، فبدونه يتعلّق الطلب حتى انتهاء المهلة
const wrap = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const isUrl = u => { try { return /^https?:\/\/\S+$/i.test(u) && !!new URL(u); } catch { return false; } };
const PHOTO_RE = /^(https?:\/\/\S+|\/api\/img\/[a-f0-9]{24})$/i;
const sha = s => crypto.createHash('sha256').update(String(s)).digest();
const same = (a, b) => crypto.timingSafeEqual(sha(a), sha(b));

const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use((req, res, next) => {
  res.set({
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'SAMEORIGIN',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
    'Cross-Origin-Opener-Policy': 'same-origin',
    'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
    'Content-Security-Policy': "default-src 'self'; img-src 'self' data: blob: https:; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; script-src 'self' 'unsafe-inline'; connect-src 'self'; object-src 'none'; frame-ancestors 'self'; base-uri 'self'; form-action 'self'"
  });
  if (req.path.startsWith('/api/') && !req.path.startsWith('/api/img/')) res.set('X-Robots-Tag', 'noindex, nofollow');
  next();
});
// حدّ كبير فقط لمسارات رفع الصور، وحدّ صغير لباقي الطلبات
app.use(['/api/apply', '/api/upload'], express.json({ limit: '3mb' }));
app.use(express.json({ limit: '20kb' }));

/* ========== الاتصال بقاعدة البيانات (يُعاد استخدامه بين الطلبات) ========== */
let conn;
const connect = () => conn || (conn = mongoose.connect(MONGODB_URI, {
  serverSelectionTimeoutMS: 6000, // بدل 30 ثانية: فشل سريع بدل تعليق الصفحة
  socketTimeoutMS: 20000,
  maxPoolSize: 5
}).catch(e => { conn = null; throw e; }));

app.use('/api', async (req, res, next) => {
  if (req.path === '/login') return next(); // تسجيل الدخول لا يحتاج القاعدة
  try { const t0 = Date.now(); await connect(); res.locals.connectMs = Date.now() - t0; next(); }
  catch { res.set('Retry-After', '5').status(503).json({ error: 'فشل الاتصال بقاعدة البيانات' }); }
});

/* ========== الملفات الثابتة ========== */
const CDN_HTML = 'public, max-age=0, s-maxage=300, stale-while-revalidate=600';
const CDN_ASSET = 'public, max-age=86400, s-maxage=86400, stale-while-revalidate=604800';
app.get('/admin.html', (_, res) => res.redirect(301, '/admin'));
// الصفحة الرئيسية: نحقن عنوان الموقع الحقيقي في الكانونيكال وبيانات السيو
const INDEX_HTML = fs.readFileSync(path.join(__dirname, 'public', 'index.html'), 'utf8');
const originOf = req => {
  const h = req.get('host') || '';
  return (/^[a-z0-9.\-:]+$/i.test(h) ? req.protocol : 'https') + '://' + (/^[a-z0-9.\-:]+$/i.test(h) ? h : 'localhost');
};
app.get('/index.html', (_, res) => res.redirect(301, '/'));
app.get('/', (req, res) => res.set({ 'Content-Type': 'text/html; charset=utf-8', 'Content-Language': 'ar', 'Cache-Control': CDN_HTML, 'Vary': 'Host', 'Link': `<${originOf(req)}/>; rel="canonical"` }).send(INDEX_HTML.replace(/%ORIGIN%/g, originOf(req))));
app.use(express.static(path.join(__dirname, 'public'), {
  maxAge: '1d',
  setHeaders: (res, f) => res.set('Cache-Control', f.endsWith('.html') ? CDN_HTML : CDN_ASSET)
}));

/* ========== المصادقة ========== */
const auth = (req, res, next) => {
  try { jwt.verify((req.headers.authorization || '').replace(/^Bearer\s+/i, ''), JWT_SECRET, { algorithms: ['HS256'] }); next(); }
  catch { res.status(401).json({ error: 'غير مصرح' }); }
};

// بيانات عامة تُخزَّن مؤقتًا على الـ CDN لثوانٍ، وطلبات الإدارة (بها Authorization) لا تُخزَّن أبدًا
const pub = (req, res, next) => {
  res.set('Vary', 'Authorization');
  res.set('Cache-Control', req.headers.authorization ? 'no-store' : 'public, max-age=0, s-maxage=30, stale-while-revalidate=60');
  next();
};

/* ========== الصور ========== */
// حفظ صورة مرسلة كـ data URL في MongoDB وإرجاع رابطها
async function saveImage(dataUrl) {
  const m = /^data:(image\/(?:png|jpeg|webp));base64,([A-Za-z0-9+/=]+)$/.exec(dataUrl || '');
  if (!m) throw httpErr(400, 'صيغة الصورة غير مدعومة (PNG / JPG / WEBP)');
  const data = Buffer.from(m[2], 'base64');
  if (data.length > 1.5 * 1024 * 1024) throw httpErr(400, 'الصورة كبيرة، الحد الأقصى 1.5 ميجا');
  const img = await Img.create({ data, mime: m[1] });
  return '/api/img/' + img._id;
}

app.get('/api/img/:id', wrap(async (req, res) => {
  if (!/^[a-f0-9]{24}$/.test(req.params.id)) return res.sendStatus(404);
  const img = await Img.findById(req.params.id);
  if (!img) return res.sendStatus(404);
  res.set({ 'Content-Type': img.mime || 'image/jpeg', 'Cache-Control': 'public, max-age=31536000, immutable' }).send(Buffer.from(img.data));
}));

app.post('/api/upload', auth, wrap(async (req, res) => res.json({ url: await saveImage(req.body.image) })));

/* ========== تسجيل الدخول ========== */
const tries = new Map();
app.post('/api/login', (req, res) => {
  const ip = req.ip, now = Date.now();
  if (tries.size > 500) for (const [k, v] of tries) if (now - v.at > 15 * 60e3) tries.delete(k);
  const t = tries.get(ip) || { n: 0, at: now };
  if (now - t.at > 15 * 60e3) { t.n = 0; t.at = now; }
  if (t.n >= 6) return res.status(429).json({ error: 'محاولات كثيرة، حاول بعد 15 دقيقة' });
  if (!same((req.body || {}).password || '', ADMIN_PASSWORD)) { t.n++; tries.set(ip, t); return res.status(401).json({ error: 'كلمة المرور خاطئة' }); }
  tries.delete(ip);
  res.json({ token: jwt.sign({ admin: true }, JWT_SECRET, { expiresIn: '7d', algorithm: 'HS256' }) });
});

/* ========== الفريق والإعدادات ========== */
const getTeam = () => Member.find().sort({ order: 1, createdAt: 1 }).lean();
const getSettings = async () => { const o = {}; (await Setting.find().lean()).forEach(s => (o[s.key] = s.value)); return o; };

// طلب واحد للصفحة الرئيسية بدل اثنين (أسرع، ويقلّل الاتصالات بالقاعدة)
app.get('/api/public', pub, wrap(async (_, res) => {
  const [team, settings, works] = await Promise.all([
    Member.find().sort({ order: 1, createdAt: 1 }).select('name role bio photo').lean(),
    getSettings(),
    Work.find().sort({ order: 1, createdAt: -1 }).select('name description image link').lean()
  ]);
  res.json({ team, settings, works });
}));

app.get('/api/team', pub, wrap(async (_, res) => res.json(await getTeam())));
app.get('/api/settings', pub, wrap(async (_, res) => res.json(await getSettings())));

const memberBody = b => {
  const name = String(b.name ?? '').trim(), role = String(b.role ?? '').trim(), photo = String(b.photo ?? '').trim();
  if (!name || !role) throw httpErr(400, 'الاسم والمسمى مطلوبان');
  if (photo && !PHOTO_RE.test(photo)) throw httpErr(400, 'رابط الصورة غير صالح');
  return { name: name.slice(0, 80), role: role.slice(0, 80), bio: String(b.bio ?? '').trim().slice(0, 500), photo, order: Number(b.order) || 0 };
};
app.post('/api/team', auth, wrap(async (req, res) => res.status(201).json(await Member.create(memberBody(req.body)))));
app.put('/api/team/:id', auth, wrap(async (req, res) => {
  const m = await Member.findByIdAndUpdate(req.params.id, memberBody(req.body), { new: true, runValidators: true });
  if (!m) throw httpErr(404, 'العضو غير موجود');
  res.json(m);
}));
app.delete('/api/team/:id', auth, wrap(async (req, res) => { await Member.findByIdAndDelete(req.params.id); res.json({ ok: true }); }));

app.put('/api/settings', auth, wrap(async (req, res) => {
  for (const k of ['jobsOpen']) {
    if (k in req.body) await Setting.findOneAndUpdate({ key: k }, { value: String(req.body[k]) === 'false' ? 'false' : 'true' }, { upsert: true });
  }
  res.json({ ok: true });
}));

/* ========== الأعمال ========== */
app.get('/api/works', pub, wrap(async (_, res) => res.json(await Work.find().sort({ order: 1, createdAt: -1 }).lean())));
const workBody = b => {
  const name = String(b.name ?? '').trim(), description = String(b.description ?? '').trim();
  const image = String(b.image ?? '').trim(), link = String(b.link ?? '').trim();
  if (!name || !description) throw httpErr(400, 'اسم المشروع والوصف مطلوبان');
  if (!image || !PHOTO_RE.test(image)) throw httpErr(400, 'صورة المشروع مطلوبة');
  if (link && (!isUrl(link) || link.length > 500)) throw httpErr(400, 'الرابط يجب أن يبدأ بـ https://');
  return { name: name.slice(0, 80), description: description.slice(0, 600), image, link, order: Number(b.order) || 0 };
};
app.post('/api/works', auth, wrap(async (req, res) => res.status(201).json(await Work.create(workBody(req.body)))));
app.put('/api/works/:id', auth, wrap(async (req, res) => {
  const w = await Work.findByIdAndUpdate(req.params.id, workBody(req.body), { new: true, runValidators: true });
  if (!w) throw httpErr(404, 'المشروع غير موجود');
  res.json(w);
}));
app.delete('/api/works/:id', auth, wrap(async (req, res) => { await Work.findByIdAndDelete(req.params.id); res.json({ ok: true }); }));

/* ========== طلب بدء عمل (عام) ========== */
const reqTries = new Map();
app.post('/api/request', wrap(async (req, res) => {
  const { name, phone, service, budget, details, website } = req.body || {};
  if (website) return res.json({ ok: true }); // فخ للبوتات
  const ip = req.ip, now = Date.now();
  if (reqTries.size > 500) for (const [k, v] of reqTries) if (now - v.at > 3600e3) reqTries.delete(k);
  const t = reqTries.get(ip) || { n: 0, at: now };
  if (now - t.at > 3600e3) { t.n = 0; t.at = now; }
  if (t.n >= 5) throw httpErr(429, 'أرسلت طلبات كثيرة، حاول بعد قليل أو راسلنا على واتساب');
  const recent = await WorkRequest.countDocuments({ createdAt: { $gt: new Date(now - 3600e3) } });
  if (recent >= 60) throw httpErr(429, 'طلبات كثيرة، حاول بعد قليل');
  const n = String(name || '').trim(), p = String(phone || '').trim(), d = String(details || '').trim(), b = String(budget || '').trim();
  if (n.length < 2 || n.length > 80) throw httpErr(400, 'اكتب اسمك (حتى 80 حرفًا)');
  if (!/^\+?[\d\s\-()]{7,20}$/.test(p)) throw httpErr(400, 'اكتب رقم هاتف أو واتساب صحيحًا');
  if (!SERVICES.includes(service)) throw httpErr(400, 'اختر نوع الخدمة');
  if (d.length < 10) throw httpErr(400, 'اشرح فكرتك في 10 أحرف على الأقل');
  if (d.length > 1500) throw httpErr(400, 'الوصف أطول من المسموح (1500 حرف)');
  if (b.length > 60) throw httpErr(400, 'الميزانية أطول من المسموح');
  await WorkRequest.create({ name: n, phone: p, service, budget: b, details: d });
  t.n++; reqTries.set(ip, t);
  res.status(201).json({ ok: true });
}));

app.get('/api/requests', auth, wrap(async (_, res) => res.json(await WorkRequest.find().sort({ createdAt: -1 }).limit(1000).lean())));
app.put('/api/requests/:id', auth, wrap(async (req, res) => {
  if (!['new', 'contacted', 'done'].includes(req.body.status)) throw httpErr(400, 'حالة غير صحيحة');
  const r = await WorkRequest.findByIdAndUpdate(req.params.id, { status: req.body.status }, { new: true });
  if (!r) throw httpErr(404, 'الطلب غير موجود');
  res.json(r);
}));
app.delete('/api/requests/:id', auth, wrap(async (req, res) => { await WorkRequest.findByIdAndDelete(req.params.id); res.json({ ok: true }); }));

/* ========== العقود (إدارة) ========== */
const CT_STATUS = ['draft', 'signed', 'cancelled'];
const contractBody = b => {
  const str = (v, n) => String(v ?? '').trim().slice(0, n);
  const num = v => { const x = Number(v); return Number.isFinite(x) && x >= 0 ? Math.round(x * 100) / 100 : 0; };
  const o = {
    providerName: str(b.providerName, 120), clientName: str(b.clientName, 120), clientPhone: str(b.clientPhone, 25), clientAddress: str(b.clientAddress, 200),
    service: SERVICES.includes(b.service) ? b.service : 'other', subject: str(b.subject, 800),
    startDate: /^\d{4}-\d{2}-\d{2}$/.test(String(b.startDate || '')) ? b.startDate : '', duration: str(b.duration, 120),
    totalFee: num(b.totalFee), monthlyFee: num(b.monthlyFee), extraTerms: str(b.extraTerms, 1500),
    installments: (Array.isArray(b.installments) ? b.installments : []).slice(0, 12).map(i => ({ amount: num(i && i.amount), due: str(i && i.due, 120) })).filter(i => i.amount > 0),
    status: CT_STATUS.includes(b.status) ? b.status : 'draft'
  };
  if (!o.providerName) throw httpErr(400, 'اسم الطرف الأول مطلوب');
  if (!o.clientName) throw httpErr(400, 'اسم العميل مطلوب');
  if (!o.subject) throw httpErr(400, 'موضوع العقد مطلوب');
  return o;
};
app.get('/api/contracts', auth, wrap(async (_, res) => res.json(await Contract.find().sort({ createdAt: -1 }).limit(500).lean())));
app.post('/api/contracts', auth, wrap(async (req, res) => {
  const body = contractBody(req.body), year = new Date().getFullYear();
  for (let i = 0; i < 4; i++) { // إعادة المحاولة عند تزامن إصدارين بنفس الرقم
    const last = await Contract.findOne().sort({ seq: -1 }).select('seq').lean();
    const seq = (last ? last.seq : 0) + 1;
    try { return res.status(201).json(await Contract.create({ ...body, seq, number: `MH-${year}-${String(seq).padStart(3, '0')}` })); }
    catch (e) { if (e.code !== 11000) throw e; }
  }
  throw httpErr(409, 'تعذّر إصدار رقم العقد، حاول مرة أخرى');
}));
app.put('/api/contracts/:id', auth, wrap(async (req, res) => {
  const c = await Contract.findByIdAndUpdate(req.params.id, contractBody(req.body), { new: true, runValidators: true });
  if (!c) throw httpErr(404, 'العقد غير موجود');
  res.json(c);
}));
app.delete('/api/contracts/:id', auth, wrap(async (req, res) => { await Contract.findByIdAndDelete(req.params.id); res.json({ ok: true }); }));

/* ========== التقديم (عام) ========== */
app.post('/api/apply', wrap(async (req, res) => {
  const { name, jobTitle, projectsLink, cardImage, website } = req.body;
  if (website) return res.json({ ok: true }); // فخ للبوتات
  const [open, recent] = await Promise.all([
    Setting.findOne({ key: 'jobsOpen' }).lean(),
    Application.countDocuments({ createdAt: { $gt: new Date(Date.now() - 3600e3) } })
  ]);
  if (open && open.value === 'false') throw httpErr(403, 'باب التقديم مغلق حاليًا');
  if (recent >= 30) throw httpErr(429, 'طلبات كثيرة، حاول بعد قليل');
  const n = String(name || '').trim(), j = String(jobTitle || '').trim(), l = String(projectsLink || '').trim();
  if (n.length < 2) throw httpErr(400, 'اكتب اسمك');
  if (n.length > 80 || j.length > 80) throw httpErr(400, 'الاسم أو المسمى الوظيفي أطول من المسموح (80 حرفًا)');
  if (!j) throw httpErr(400, 'اكتب المسمى الوظيفي');
  if (!isUrl(l) || l.length > 500) throw httpErr(400, 'رابط المشاريع يجب أن يبدأ بـ https://');
  const url = await saveImage(cardImage);
  await Application.create({ name: n, jobTitle: j, projectsLink: l, cardImage: url });
  res.status(201).json({ ok: true });
}));

/* ========== الطلبات (إدارة) ========== */
app.get('/api/applications', auth, wrap(async (_, res) => res.json(await Application.find().sort({ createdAt: -1 }).limit(1000).lean())));
app.put('/api/applications/:id', auth, wrap(async (req, res) => {
  if (!['new', 'accepted', 'rejected'].includes(req.body.status)) throw httpErr(400, 'حالة غير صحيحة');
  const a = await Application.findByIdAndUpdate(req.params.id, { status: req.body.status }, { new: true });
  if (!a) throw httpErr(404, 'الطلب غير موجود');
  res.json(a);
}));
app.delete('/api/applications/:id', auth, wrap(async (req, res) => { await Application.findByIdAndDelete(req.params.id); res.json({ ok: true }); }));

/* ========== الفحص والتخزين ========== */
let served = false;
app.get('/api/health', wrap(async (req, res) => {
  const cold = !served; served = true;
  const t = Date.now();
  try { await mongoose.connection.db.admin().ping(); } catch { return res.status(503).json({ ok: false }); }
  res.set('Cache-Control', 'no-store').json({ ok: true, dbMs: Date.now() - t, connectMs: res.locals.connectMs || 0, cold, region: process.env.VERCEL_REGION || null });
}));

const imgId = u => (/\/api\/img\/([a-f0-9]{24})/.exec(u || '') || [])[1];
async function orphans() {
  const used = new Set();
  const [members, apps, works, all] = await Promise.all([
    Member.find({}, 'photo').lean(),
    Application.find({}, 'cardImage').lean(),
    Work.find({}, 'image').lean(),
    Img.aggregate([{ $project: { size: { $bsonSize: '$$ROOT' }, createdAt: 1 } }])
  ]);
  members.forEach(m => used.add(imgId(m.photo)));
  apps.forEach(a => used.add(imgId(a.cardImage)));
  works.forEach(w => used.add(imgId(w.image)));
  return all.filter(i => !used.has(String(i._id)) && Date.now() - new Date(i.createdAt) > 3600e3);
}
app.get('/api/admin/storage', auth, async (_, res) => {
  try {
    const stat = async ([name, M]) => {
      const r = (await M.aggregate([{ $group: { _id: null, bytes: { $sum: { $bsonSize: '$$ROOT' } }, docs: { $sum: 1 }, max: { $max: { $bsonSize: '$$ROOT' } } } }]))[0] || { bytes: 0, docs: 0, max: 0 };
      return { name, docs: r.docs, bytes: r.bytes, max: r.max };
    };
    const [cols, db, o] = await Promise.all([
      Promise.all([['الصور', Img], ['طلبات التقديم', Application], ['طلبات العمل', WorkRequest], ['العقود', Contract], ['الأعمال', Work], ['أعضاء الفريق', Member], ['الإعدادات', Setting]].map(stat)),
      mongoose.connection.db.stats().then(s => ({ dataSize: s.dataSize, storageSize: s.storageSize, indexSize: s.indexSize })).catch(() => null),
      orphans()
    ]);
    res.json({ limitMB: Number(process.env.STORAGE_LIMIT_MB) || 512, cols, db, orphanCount: o.length, orphanBytes: o.reduce((a, i) => a + i.size, 0) });
  } catch (e) { res.status(500).json({ error: 'تعذّر قراءة حجم التخزين: ' + e.message }); }
});
app.post('/api/admin/cleanup', auth, wrap(async (_, res) => {
  const o = await orphans();
  await Img.deleteMany({ _id: { $in: o.map(i => i._id) } });
  res.json({ deleted: o.length, bytes: o.reduce((a, i) => a + i.size, 0) });
}));

/* ========== SEO والصفحات ========== */
let BUILT = new Date().toISOString().slice(0, 10);
try { BUILT = fs.statSync(path.join(__dirname, 'public', 'index.html')).mtime.toISOString().slice(0, 10); } catch {}
const xe = s => String(s ?? '').replace(/[<>&'"]/g, c => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', "'": '&apos;', '"': '&quot;' }[c]));
const SEO_CACHE = 'public, max-age=3600, s-maxage=3600, stale-while-revalidate=86400';

app.get('/robots.txt', (req, res) => res.type('text/plain').set('Cache-Control', SEO_CACHE).send(
`User-agent: *
Allow: /
Allow: /api/img/
Disallow: /admin
Disallow: /api/

User-agent: Googlebot-Image
Allow: /
Allow: /api/img/
Disallow: /admin

Sitemap: ${originOf(req)}/sitemap.xml
`));

app.get('/sitemap.xml', wrap(async (req, res) => {
  const o = originOf(req);
  // صور الأعمال والفريق تدخل خريطة الموقع إن توفرت القاعدة، وإلا تبقى الخريطة سليمة بدونها
  let images = [{ loc: o + '/og.png', title: 'MH Company شركة برمجة في مصر' }];
  try {
    await connect();
    const abs = u => (/^https?:\/\//i.test(u) ? u : o + u);
    const works = await Work.find().sort({ order: 1, createdAt: -1 }).select('name description image').limit(100).lean();
    works.forEach(w => w.image && images.push({ loc: abs(w.image), title: w.name, caption: w.description }));
  } catch {}
  const img = images.map(i => `<image:image><image:loc>${xe(i.loc)}</image:loc><image:title>${xe(i.title)}</image:title>${i.caption ? `<image:caption>${xe(i.caption)}</image:caption>` : ''}</image:image>`).join('');
  res.type('application/xml').set('Cache-Control', SEO_CACHE).send(`<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:image="http://www.google.com/schemas/sitemap-image/1.1" xmlns:xhtml="http://www.w3.org/1999/xhtml">
<url><loc>${o}/</loc><lastmod>${BUILT}</lastmod><changefreq>weekly</changefreq><priority>1.0</priority><xhtml:link rel="alternate" hreflang="ar" href="${o}/"/><xhtml:link rel="alternate" hreflang="x-default" href="${o}/"/>${img}</url>
</urlset>`);
}));

app.get('/site.webmanifest', (req, res) => res.type('application/manifest+json').set('Cache-Control', SEO_CACHE).send(JSON.stringify({
  name: 'MH Company | شركة برمجة في مصر', short_name: 'MH Company',
  description: 'تصميم وتطوير مواقع وبرامج كمبيوتر وإدارة صفحات فيسبوك.',
  lang: 'ar', dir: 'rtl', start_url: '/', scope: '/', display: 'browser',
  background_color: '#06070d', theme_color: '#06070d',
  icons: [{ src: '/favicon.svg', sizes: 'any', type: 'image/svg+xml', purpose: 'any' }, { src: '/og.png', sizes: '1200x630', type: 'image/png' }]
})));

app.get('/favicon.ico', (_, res) => res.set('Cache-Control', SEO_CACHE).redirect(301, '/favicon.svg'));

// ملف تعريفي مختصر لمحركات البحث بالذكاء الاصطناعي (llms.txt)
app.get('/llms.txt', (req, res) => res.type('text/plain; charset=utf-8').set('Cache-Control', SEO_CACHE).send(
`# MH Company

> شركة برمجة في مصر: تصميم وتطوير المواقع الإلكترونية، برمجة برامج الكمبيوتر المخصصة، وإدارة صفحات فيسبوك. عقد مكتوب قبل البدء، تسليم في الموعد، ودعم بعد التسليم.

## الخدمات
- تصميم وتطوير المواقع الإلكترونية: مواقع سريعة ومتجاوبة مع لوحة تحكم لإدارة المحتوى.
- برمجة برامج الكمبيوتر المخصصة: برامج سطح المكتب التي تنظّم العمل وتوفّر الوقت.
- إدارة صفحات فيسبوك: نشر وجدولة وتنسيق المحتوى ومتابعة الأداء.

## روابط
- [الصفحة الرئيسية](${originOf(req)}/)
- [ابدأ مشروعك](${originOf(req)}/#start)
- [الأعمال](${originOf(req)}/#works)
- [الأسئلة الشائعة](${originOf(req)}/#faq)

## التواصل
- واتساب: +201110742678
- المؤسس: محمد أحمد حلمي عابورة (https://mohamedahmedhelmi.vercel.app/)
`));

app.get('/admin', (_, res) => res.set({ 'Cache-Control': 'no-store', 'X-Robots-Tag': 'noindex, nofollow' }).sendFile(path.join(__dirname, 'public', 'admin.html')));

app.use('/api', (_, res) => res.status(404).json({ error: 'غير موجود' }));
app.use((_, res) => res.status(404).type('html').send('<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>404</title><body style="font-family:Tahoma,sans-serif;background:#06070d;color:#fff;display:grid;place-items:center;min-height:100vh;text-align:center" dir="rtl"><div><h1 style="font-size:64px;margin:0;color:#ee2024">404</h1><p>الصفحة غير موجودة.</p><a style="color:#fff" href="/">العودة للرئيسية</a></div>'));

/* ========== معالج الأخطاء ========== */
const TYPE_MSG = { 'entity.too.large': 'حجم الطلب كبير', 'entity.parse.failed': 'بيانات غير صالحة' };
app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);
  const status = err.status || (err.name === 'ValidationError' || err.name === 'CastError' ? 400 : 500);
  const msg = TYPE_MSG[err.type] || (err.expose ? err.message : err.name === 'CastError' ? 'معرّف غير صالح' : err.name === 'ValidationError' ? 'بيانات غير صالحة' : 'خطأ في الخادم');
  if (status >= 500) console.error(err);
  res.status(status).json({ error: msg });
});
process.on('unhandledRejection', e => console.error('unhandledRejection:', e));

if (!process.env.VERCEL) app.listen(PORT, () => console.log('http://localhost:' + PORT));
module.exports = app;
