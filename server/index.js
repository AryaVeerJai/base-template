import path from 'node:path';
import express from 'express';
import rateLimit from 'express-rate-limit';
import mongoose from 'mongoose';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';

const { MONGO_URI, JWT_SECRET } = process.env;
if (!MONGO_URI || !JWT_SECRET) throw new Error('MONGO_URI and JWT_SECRET are required');

const { Schema, model } = mongoose;
const User = model('User', new Schema({
  name: String,
  email: { type: String, unique: true },
  passwordHash: String,
  role: { type: String, default: 'member' },
  status: { type: String, default: 'pending' },
}));
// Written by the management app
const Settings = model('Settings', new Schema({
  _id: String, name: String, themeColor: String, logoUrl: String, maxUsers: Number, features: [String],
}), 'settings');
const Counter = model('Counter', new Schema({ _id: String, used: Number }), 'counters');

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '100kb' }));
const limiter = rateLimit({ windowMs: 15 * 60_000, limit: 30 });

app.get('/api/health', (req, res) => res.json({ ok: true }));
app.get('/api/settings', async (req, res) => {
  const s = await Settings.findById('global').lean();
  res.json({ name: s?.name, themeColor: s?.themeColor, logoUrl: s?.logoUrl, features: s?.features ?? [] });
});

app.post('/api/register', limiter, async (req, res) => {
  const { name, email, password } = req.body ?? {};
  if (typeof name !== 'string' || typeof email !== 'string' || typeof password !== 'string'
      || !name.trim() || !email.includes('@') || password.length < 8 || password.length > 72) {
    return res.status(400).json({ message: 'Name, email and a password of 8 to 72 characters are required' });
  }
  try {
    await User.create({ name, email: email.trim().toLowerCase(), passwordHash: await bcrypt.hash(password, 12) });
  } catch (e) {
    if (e.code !== 11000) throw e;
    return res.status(409).json({ message: 'That email is already registered' });
  }
  res.status(201).json({ message: 'Registered. An admin must approve you.' });
});

app.post('/api/login', limiter, async (req, res) => {
  const { email, password } = req.body ?? {};
  const user = typeof email === 'string' && await User.findOne({ email: email.trim().toLowerCase() });
  if (!user || !(await bcrypt.compare(String(password), user.passwordHash))) {
    return res.status(401).json({ message: 'Wrong email or password' });
  }
  if (user.status !== 'approved') return res.status(403).json({ message: 'Waiting for approval' });
  res.json({ token: jwt.sign({ id: user.id }, JWT_SECRET, { expiresIn: '8h' }) });
});

// Looks the user up on every request, so removal takes effect at once
async function auth(req, res, next) {
  let id;
  try { id = jwt.verify((req.headers.authorization || '').replace('Bearer ', ''), JWT_SECRET).id; }
  catch { return res.status(401).json({ message: 'Please log in' }); }
  req.user = await User.findById(id);
  if (req.user?.status !== 'approved') return res.status(401).json({ message: 'Please log in' });
  next();
}
const admin = (req, res, next) =>
  req.user.role === 'admin' ? next() : res.status(403).json({ message: 'Admins only' });

app.get('/api/me', auth, (req, res) => res.json({ name: req.user.name, role: req.user.role }));
app.get('/api/users', auth, admin, async (req, res) => {
  const [users, counter, s] = await Promise.all([
    User.find().select('-passwordHash'), Counter.findById('users'), Settings.findById('global'),
  ]);
  res.json({ users, used: counter?.used ?? 0, maxUsers: s?.maxUsers ?? 0 });
});

app.post('/api/users/:id/approve', auth, admin, async (req, res) => {
  if (!mongoose.isValidObjectId(req.params.id)) return res.sendStatus(404);
  const { maxUsers } = await Settings.findById('global');
  // check and count in one step so two approvals cannot pass the limit
  const slot = await Counter.findOneAndUpdate({ _id: 'users', used: { $lt: maxUsers } }, { $inc: { used: 1 } });
  if (!slot) return res.status(403).json({ message: 'User limit reached' });
  let approved = false;
  try {
    const r = await User.updateOne({ _id: req.params.id, status: 'pending' }, { status: 'approved' });
    approved = r.modifiedCount === 1;
  } finally {
    if (!approved) await Counter.updateOne({ _id: 'users' }, { $inc: { used: -1 } });
  }
  res.status(approved ? 200 : 409).json({ message: approved ? 'Approved' : 'User is not pending' });
});

app.delete('/api/users/:id', auth, admin, async (req, res) => {
  if (!mongoose.isValidObjectId(req.params.id)) return res.sendStatus(404);
  if (req.params.id === req.user.id) return res.status(400).json({ message: 'You cannot remove yourself' });
  const removed = await User.findByIdAndDelete(req.params.id);
  if (removed?.status === 'approved') await Counter.updateOne({ _id: 'users' }, { $inc: { used: -1 } });
  res.json({ ok: true });
});

// Add category modules (inventory, attendance) here, behind `auth`.

const dist = path.resolve(import.meta.dirname, '../client/dist');
app.use(express.static(dist));
app.get('/{*path}', (req, res) => res.sendFile(path.join(dist, 'index.html')));
app.use((err, req, res, next) => {
  console.error(err);
  res.status(err.status || 500).json({ message: 'Request failed' });
});

await mongoose.connect(MONGO_URI);
app.listen(5000, () => console.log('Tenant app on :5000'));
