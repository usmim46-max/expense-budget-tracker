const express = require('express');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const path = require('path');

const SECRET = process.env.JWT_SECRET || 'dev-secret-change-me';
const PORT = process.env.PORT || 3000;
const db = new Database(process.env.DB_FILE || 'tracker.db');
db.pragma('foreign_keys = ON');
db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS transactions (
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  type TEXT NOT NULL CHECK (type IN ('income','expense')),
  amount REAL NOT NULL CHECK (amount > 0),
  category TEXT NOT NULL, note TEXT DEFAULT '', date TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS budgets (
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  month TEXT NOT NULL, category TEXT NOT NULL, limit_amount REAL NOT NULL CHECK (limit_amount > 0),
  UNIQUE (user_id, month, category)
);`);

const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// ---------- helpers ----------
const sign = (u) => jwt.sign({ id: u.id }, SECRET, { expiresIn: '7d' });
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

// ---------- auth ----------
app.post('/api/auth/register', (req, res) => {
  const { name, email, password } = req.body;
  if (!name || !email || !password || password.length < 6)
    return res.status(400).json({ error: 'Name, email and a password of 6+ characters are required.' });
  try {
    const info = db.prepare('INSERT INTO users (name,email,password_hash) VALUES (?,?,?)')
      .run(name.trim(), email.toLowerCase().trim(), bcrypt.hashSync(password, 10));
    const user = { id: info.lastInsertRowid, name };
    res.status(201).json({ token: sign(user), user: { name } });
  } catch { res.status(409).json({ error: 'That email is already registered.' }); }
});

app.post('/api/auth/login', (req, res) => {
  const { email, password } = req.body;
  const user = db.prepare('SELECT * FROM users WHERE email = ?').get((email || '').toLowerCase().trim());
  if (!user || !bcrypt.compareSync(password || '', user.password_hash))
    return res.status(401).json({ error: 'Wrong email or password.' });
  res.json({ token: sign(user), user: { name: user.name } });
});

// ---------- transactions (CRUD, scoped to the logged-in user) ----------
app.get('/api/transactions', auth, (req, res) => {
  res.json(db.prepare(`SELECT * FROM transactions WHERE user_id = ? AND substr(date,1,7) = ?
    ORDER BY date DESC, id DESC`).all(req.userId, month(req.query.month)));
});
app.post('/api/transactions', auth, (req, res) => {
  const err = validTx(req.body); if (err) return res.status(400).json({ error: err });
  const { type, amount, category, note = '', date } = req.body;
  const info = db.prepare('INSERT INTO transactions (user_id,type,amount,category,note,date) VALUES (?,?,?,?,?,?)')
    .run(req.userId, type, Number(amount), category.trim(), note, date);
  res.status(201).json({ id: info.lastInsertRowid });
});
app.put('/api/transactions/:id', auth, (req, res) => {
  const err = validTx(req.body); if (err) return res.status(400).json({ error: err });
  const { type, amount, category, note = '', date } = req.body;
  const info = db.prepare(`UPDATE transactions SET type=?,amount=?,category=?,note=?,date=?
    WHERE id=? AND user_id=?`).run(type, Number(amount), category.trim(), note, date, req.params.id, req.userId);
  info.changes ? res.json({ ok: true }) : res.status(404).json({ error: 'Transaction not found.' });
});
app.delete('/api/transactions/:id', auth, (req, res) => {
  const info = db.prepare('DELETE FROM transactions WHERE id=? AND user_id=?').run(req.params.id, req.userId);
  info.changes ? res.json({ ok: true }) : res.status(404).json({ error: 'Transaction not found.' });
});

// ---------- budgets ----------
app.get('/api/budgets', auth, (req, res) => {
  res.json(db.prepare('SELECT * FROM budgets WHERE user_id=? AND month=?').all(req.userId, month(req.query.month)));
});
app.put('/api/budgets', auth, (req, res) => { // create or update a monthly limit
  const { category, limit_amount } = req.body;
  if (!String(category || '').trim() || !(Number(limit_amount) > 0))
    return res.status(400).json({ error: 'Category and a limit above 0 are required.' });
  db.prepare(`INSERT INTO budgets (user_id,month,category,limit_amount) VALUES (?,?,?,?)
    ON CONFLICT(user_id,month,category) DO UPDATE SET limit_amount = excluded.limit_amount`)
    .run(req.userId, month(req.body.month), category.trim(), Number(limit_amount));
  res.json({ ok: true });
});
app.delete('/api/budgets/:id', auth, (req, res) => {
  db.prepare('DELETE FROM budgets WHERE id=? AND user_id=?').run(req.params.id, req.userId);
  res.json({ ok: true });
});

// ---------- dashboard summary ----------
app.get('/api/summary', auth, (req, res) => {
  const m = month(req.query.month);
  const totals = db.prepare(`SELECT type, SUM(amount) total FROM transactions
    WHERE user_id=? AND substr(date,1,7)=? GROUP BY type`).all(req.userId, m);
  const income = totals.find((t) => t.type === 'income')?.total || 0;
  const expense = totals.find((t) => t.type === 'expense')?.total || 0;
  const categories = db.prepare(`
    SELECT c.category, COALESCE(s.spent,0) spent, b.limit_amount, b.id budget_id FROM
      (SELECT category FROM budgets WHERE user_id=@u AND month=@m
       UNION SELECT category FROM transactions WHERE user_id=@u AND type='expense' AND substr(date,1,7)=@m) c
    LEFT JOIN (SELECT category, SUM(amount) spent FROM transactions
      WHERE user_id=@u AND type='expense' AND substr(date,1,7)=@m GROUP BY category) s ON s.category=c.category
    LEFT JOIN budgets b ON b.user_id=@u AND b.month=@m AND b.category=c.category
    ORDER BY spent DESC`).all({ u: req.userId, m });
  res.json({ month: m, income, expense, balance: income - expense, categories });
});

app.listen(PORT, () => console.log(`Running on http://localhost:${PORT}`));
