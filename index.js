// AA Data Sub - FULLY FIXED BACKEND

import express from 'express';
import cors from 'cors';
import path from 'path';
import dotenv from 'dotenv';
import fs from 'fs';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';
import axios from 'axios';
import { fileURLToPath } from 'url';

dotenv.config();

const app = express();
const PORT = process.env.PORT || 3001;

// Fix dirname
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// ================= MIDDLEWARE =================
app.use(cors({
  origin: '*',
  methods: ['GET','POST','PUT','DELETE'],
  allowedHeaders: ['Content-Type','Authorization']
}));

app.use(express.json());

// ================= AUTH =================
const JWT_SECRET = process.env.JWT_SECRET || 'aa_secret';

const hashPassword = (p) => bcrypt.hashSync(p, 10);
const comparePassword = (p, h) => bcrypt.compareSync(p, h);

const generateToken = (id, email, role='user') =>
  jwt.sign({ userId: id, email, role }, JWT_SECRET, { expiresIn: '7d' });

const verifyToken = (t) => {
  try { return jwt.verify(t, JWT_SECRET); }
  catch { return null; }
};

// ================= FILE DB =================
const DATA_DIR = path.join(__dirname, 'data');

if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

const readJSON = (file) => {
  try {
    const filePath = path.join(DATA_DIR, file);
    if (!fs.existsSync(filePath)) return [];
    return JSON.parse(fs.readFileSync(filePath, 'utf-8'));
  } catch {
    return [];
  }
};

const writeJSON = (file, data) => {
  fs.writeFileSync(path.join(DATA_DIR, file), JSON.stringify(data, null, 2));
};

const generateId = () =>
  Date.now().toString(36) + Math.random().toString(36).slice(2);

// ================= AUTH MIDDLEWARE =================
const auth = (req, res, next) => {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer '))
    return res.status(401).json({ message: 'No token' });

  const token = header.split(' ')[1];
  const decoded = verifyToken(token);

  if (!decoded)
    return res.status(401).json({ message: 'Invalid token' });

  req.user = decoded;
  next();
};

const adminAuth = (req, res, next) => {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer '))
    return res.status(401).json({ message: 'No token' });

  const token = header.split(' ')[1];
  const decoded = verifyToken(token);

  if (!decoded || decoded.role !== 'admin')
    return res.status(403).json({ message: 'Admin only' });

  req.user = decoded;
  next();
};

// ================= BASIC ROUTES =================

// Health
app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', message: 'Server running' });
});

// ================= USER =================

// Register
app.post('/api/user/register', (req, res) => {
  const { name, email, password, pin } = req.body;

  if (!name || !email || !password || !pin) {
    return res.status(400).json({ message: 'All fields required' });
  }

  const users = readJSON('users.json');

  if (users.find(u => u.email === email)) {
    return res.status(400).json({ message: 'User exists' });
  }

  const id = generateId();

  users.push({
    id,
    name,
    email,
    password: hashPassword(password),
    pin: hashPassword(pin),
    role: 'user'
  });

  writeJSON('users.json', users);

  // create wallet
  const wallets = readJSON('wallets.json');
  wallets.push({ userId: id, balance: 0 });
  writeJSON('wallets.json', wallets);

  const token = generateToken(id, email);

  res.json({ message: 'Registered', token });
});

// Login
app.post('/api/user/login', (req, res) => {
  const { email, password } = req.body;

  const users = readJSON('users.json');
  const user = users.find(u => u.email === email);

  if (!user || !comparePassword(password, user.password)) {
    return res.status(401).json({ message: 'Invalid login' });
  }

  const token = generateToken(user.id, user.email);

  res.json({ token });
});

// Profile
app.get('/api/user/profile', auth, (req, res) => {
  const users = readJSON('users.json');
  const user = users.find(u => u.id === req.user.userId);
  res.json({ user });
});

// Wallet
app.get('/api/user/wallet', auth, (req, res) => {
  const wallets = readJSON('wallets.json');
  const wallet = wallets.find(w => w.userId === req.user.userId);
  res.json({ balance: wallet?.balance || 0 });
});

// ================= ADMIN =================

// Default admin (auto create)
const adminFile = path.join(DATA_DIR, 'admin.json');
if (!fs.existsSync(adminFile)) {
  writeJSON('admin.json', {
    email: 'admin@aadatasub.com',
    password: hashPassword('085223'),
    role: 'admin'
  });
}

// Admin login
app.post('/api/admin/login', (req, res) => {
  const { email, password } = req.body;

  const admin = readJSON('admin.json');

  if (email !== admin.email || !comparePassword(password, admin.password)) {
    return res.status(401).json({ message: 'Invalid admin login' });
  }

  const token = generateToken('admin', email, 'admin');

  res.json({ token });
});

// ================= SERVER =================
app.listen(PORT, '0.0.0.0', () => {
  console.log(`Server running on port ${PORT}`);
});

export default app;
