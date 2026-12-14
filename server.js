const express = require('express');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const path = require('path');

const SECRET = process.env.JWT_SECRET || 'dev-secret-change-me';
const PORT = process.env.PORT || 3000;
if (!process.env.DATABASE_URL) { console.error('Missing DATABASE_URL environment variable.'); process.exit(1); }
const local = /localhost|127\.0\.0\.1/.test(process.env.DATABASE_URL);
const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: local ? false : { rejectUnauthorized: false } });
const q = (text, params) => pool.query(text, params);

const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// ---------- helpers ----------
const ah = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next); // async error catcher
const sign = (id) => jwt.sign({ id }, SECRET, { expiresIn: '7d' });
const month = (m) => (/^\d{4}-\d{2}$/.test(m || '') ? m : new Date().toISOString().slice(0, 7));
function auth(req, res, next) {
  const token = (req.headers.authorization || '').replace('Bearer ', '');
  try { req.userId = jwt.verify(token, SECRET).id; next(); }
  catch { res.status(401).json({ error: 'Please log in again.' }); }
}
function validTx(b) {
  const amount = Number(b.amount);
  if (!['income', 'expense'].includes(b.type)) return 'Type must be income or expense.';
  if (!(amount > 0)) return 'Amount must be greater than 0.';
  if (!String(b.category || '').trim()) return 'Category is required.';
  if (!/^\d{4}-\d{2}-\d{2}$/.test(b.date || '')) return 'Date must be YYYY-MM-DD.';
  return null;
}
const validId = (id) => /^\d+$/.test(id);

// ---------- auth ----------
app.post('/api/auth/register', ah(async (req, res) => {
  const { name, email, password } = req.body;
  if (!name || !email || !password || password.length < 6)
    return res.status(400).json({ error: 'Name, email and a password of 6+ characters are required.' });
  try {
    const r = await q('INSERT INTO users (name,email,password_hash) VALUES ($1,$2,$3) RETURNING id',
      [name.trim(), email.toLowerCase().trim(), bcrypt.hashSync(password, 10)]);
    res.status(201).json({ token: sign(r.rows[0].id), user: { name: name.trim() } });
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ error: 'That email is already registered.' });
    throw e;
  }
}));

app.post('/api/auth/login', ah(async (req, res) => {
  const { email, password } = req.body;
  const r = await q('SELECT * FROM users WHERE email = $1', [(email || '').toLowerCase().trim()]);
  const user = r.rows[0];
  if (!user || !bcrypt.compareSync(password || '', user.password_hash))
    return res.status(401).json({ error: 'Wrong email or password.' });
  res.json({ token: sign(user.id), user: { name: user.name } });
}));

// ---------- transactions (CRUD, scoped to the logged-in user) ----------
app.get('/api/transactions', auth, ah(async (req, res) => {
  const r = await q(`SELECT * FROM transactions WHERE user_id = $1 AND substr(date,1,7) = $2
    ORDER BY date DESC, id DESC`, [req.userId, month(req.query.month)]);
  res.json(r.rows);
}));
app.post('/api/transactions', auth, ah(async (req, res) => {
  const err = validTx(req.body); if (err) return res.status(400).json({ error: err });
  const { type, amount, category, note = '', date } = req.body;
  const r = await q(`INSERT INTO transactions (user_id,type,amount,category,note,date)
    VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`, [req.userId, type, Number(amount), category.trim(), note, date]);
  res.status(201).json({ id: r.rows[0].id });
}));
app.put('/api/transactions/:id', auth, ah(async (req, res) => {
  const err = validTx(req.body); if (err) return res.status(400).json({ error: err });
  if (!validId(req.params.id)) return res.status(404).json({ error: 'Transaction not found.' });
  const { type, amount, category, note = '', date } = req.body;
  const r = await q(`UPDATE transactions SET type=$1,amount=$2,category=$3,note=$4,date=$5
    WHERE id=$6 AND user_id=$7`, [type, Number(amount), category.trim(), note, date, req.params.id, req.userId]);
  r.rowCount ? res.json({ ok: true }) : res.status(404).json({ error: 'Transaction not found.' });
}));
app.delete('/api/transactions/:id', auth, ah(async (req, res) => {
  if (!validId(req.params.id)) return res.status(404).json({ error: 'Transaction not found.' });
  const r = await q('DELETE FROM transactions WHERE id=$1 AND user_id=$2', [req.params.id, req.userId]);
  r.rowCount ? res.json({ ok: true }) : res.status(404).json({ error: 'Transaction not found.' });
}));

// ---------- budgets ----------
app.get('/api/budgets', auth, ah(async (req, res) => {
  const r = await q('SELECT * FROM budgets WHERE user_id=$1 AND month=$2', [req.userId, month(req.query.month)]);
  res.json(r.rows);
}));
app.put('/api/budgets', auth, ah(async (req, res) => { // create or update a monthly limit
  const { category, limit_amount } = req.body;
  if (!String(category || '').trim() || !(Number(limit_amount) > 0))
    return res.status(400).json({ error: 'Category and a limit above 0 are required.' });
  await q(`INSERT INTO budgets (user_id,month,category,limit_amount) VALUES ($1,$2,$3,$4)
    ON CONFLICT (user_id,month,category) DO UPDATE SET limit_amount = EXCLUDED.limit_amount`,
    [req.userId, month(req.body.month), category.trim(), Number(limit_amount)]);
  res.json({ ok: true });
}));
app.delete('/api/budgets/:id', auth, ah(async (req, res) => {
  if (validId(req.params.id)) await q('DELETE FROM budgets WHERE id=$1 AND user_id=$2', [req.params.id, req.userId]);
  res.json({ ok: true });
}));

// ---------- dashboard summary ----------
app.get('/api/summary', auth, ah(async (req, res) => {
  const m = month(req.query.month);
  const t = await q(`SELECT type, SUM(amount) AS total FROM transactions
    WHERE user_id=$1 AND substr(date,1,7)=$2 GROUP BY type`, [req.userId, m]);
  const income = Number(t.rows.find((x) => x.type === 'income')?.total || 0);
  const expense = Number(t.rows.find((x) => x.type === 'expense')?.total || 0);
  const c = await q(`
    SELECT c.category, COALESCE(s.spent,0) AS spent, b.limit_amount, b.id AS budget_id FROM
      (SELECT category FROM budgets WHERE user_id=$1 AND month=$2
       UNION SELECT category FROM transactions WHERE user_id=$1 AND type='expense' AND substr(date,1,7)=$2) c
    LEFT JOIN (SELECT category, SUM(amount) AS spent FROM transactions
      WHERE user_id=$1 AND type='expense' AND substr(date,1,7)=$2 GROUP BY category) s ON s.category=c.category
    LEFT JOIN budgets b ON b.user_id=$1 AND b.month=$2 AND b.category=c.category
    ORDER BY spent DESC`, [req.userId, m]);
  res.json({ month: m, income, expense, balance: income - expense, categories: c.rows });
}));

app.use((err, req, res, next) => { console.error(err); res.status(500).json({ error: 'Server error. Please try again.' }); });

// ---------- start ----------
(async () => {
  await q(`
  CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY, name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS transactions (
    id SERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    type TEXT NOT NULL CHECK (type IN ('income','expense')),
    amount DOUBLE PRECISION NOT NULL CHECK (amount > 0),
    category TEXT NOT NULL, note TEXT DEFAULT '', date TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS budgets (
    id SERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    month TEXT NOT NULL, category TEXT NOT NULL,
    limit_amount DOUBLE PRECISION NOT NULL CHECK (limit_amount > 0),
    UNIQUE (user_id, month, category));`);
  app.listen(PORT, () => console.log(`Running on http://localhost:${PORT}`));
})().catch((e) => { console.error('Startup failed:', e.message); process.exit(1); });
