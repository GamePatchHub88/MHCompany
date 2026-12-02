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
app.use(express.json({ limit: '4mb' }));

let conn;
app.use('/api', async (req, res, next) => {
  try { conn = conn || mongoose.connect(MONGODB_URI); await conn; next(); }
  catch (e) { conn = null; res.status(500).json({ error: 'فشل الاتصال بقاعدة البيانات' }); }
});
app.use(express.static(path.join(__dirname, 'public')));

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

app.post('/api/login', (req, res) => {
  if (req.body.password !== ADMIN_PASSWORD) return res.status(401).json({ error: 'كلمة المرور خاطئة' });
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

app.get('/admin', (_, res) => res.sendFile(path.join(__dirname, 'public', 'admin.html')));

if (!process.env.VERCEL) app.listen(PORT, () => console.log('http://localhost:' + PORT));
module.exports = app;
