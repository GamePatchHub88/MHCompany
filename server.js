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

const Setting = mongoose.model('Setting', new mongoose.Schema({
  key: { type: String, unique: true },
  value: String
}));

const app = express();
app.use(express.json());

// اتصال مخزّن مؤقتًا ليعمل على Vercel (serverless)
let conn;
app.use('/api', async (req, res, next) => {
  try { conn = conn || mongoose.connect(MONGODB_URI); await conn; next(); }
  catch (e) { conn = null; res.status(500).json({ error: 'فشل الاتصال بقاعدة البيانات' }); }
});
app.use(express.static(path.join(__dirname, 'public')));

const auth = (req, res, next) => {
  try {
    jwt.verify((req.headers.authorization || '').replace('Bearer ', ''), JWT_SECRET);
    next();
  } catch { res.status(401).json({ error: 'غير مصرح' }); }
};

app.post('/api/login', (req, res) => {
  if (req.body.password !== ADMIN_PASSWORD) return res.status(401).json({ error: 'كلمة المرور خاطئة' });
  res.json({ token: jwt.sign({ admin: true }, JWT_SECRET, { expiresIn: '7d' }) });
});

// الفريق
app.get('/api/team', async (_, res) => res.json(await Member.find().sort({ order: 1, createdAt: 1 })));
app.post('/api/team', auth, async (req, res) => {
  const { name, role, bio, photo, order } = req.body;
  res.status(201).json(await Member.create({ name, role, bio, photo, order }));
});
app.put('/api/team/:id', auth, async (req, res) => {
  const { name, role, bio, photo, order } = req.body;
  res.json(await Member.findByIdAndUpdate(req.params.id, { name, role, bio, photo, order }, { new: true }));
});
app.delete('/api/team/:id', auth, async (req, res) => {
  await Member.findByIdAndDelete(req.params.id);
  res.json({ ok: true });
});

// الإعدادات (رابط التقديم، الواتساب...)
app.get('/api/settings', async (_, res) => {
  const o = {};
  (await Setting.find()).forEach(s => (o[s.key] = s.value));
  res.json(o);
});
app.put('/api/settings', auth, async (req, res) => {
  for (const k of ['jobLink', 'whatsapp', 'email']) {
    if (k in req.body) await Setting.findOneAndUpdate({ key: k }, { value: req.body[k] }, { upsert: true });
  }
  res.json({ ok: true });
});

app.get('/admin', (_, res) => res.sendFile(path.join(__dirname, 'public', 'admin.html')));

if (!process.env.VERCEL) app.listen(PORT, () => console.log('http://localhost:' + PORT));
module.exports = app;
