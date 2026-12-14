# Ledgerly – Multi-User Expense & Budget Tracker

A full-stack personal finance app. Each user signs up, logs income and expenses, and sets monthly budget limits per category. A dashboard shows totals and live progress bars (green → amber at 80% → red when over).

## Tech
- **Backend:** Node.js, Express, SQLite (better-sqlite3)
- **Auth:** bcrypt password hashing + JWT (7-day tokens)
- **Frontend:** Vanilla JS, HTML, CSS (no build step)

## Features
- Register / login; every query is scoped to the logged-in user
- Full CRUD for transactions (add, edit, delete, list by month)
- Monthly budgets per category with upsert (set again to update)
- Dashboard summary: income, expenses, balance, spend vs. limit
- Input validation on server, parameterised SQL, XSS-safe rendering

## Run locally
```bash
npm install
JWT_SECRET=your-long-random-string npm start
# open http://localhost:3000
```

## API
| Method | Route | Description |
|---|---|---|
| POST | /api/auth/register, /api/auth/login | Get a JWT |
| GET/POST | /api/transactions?month=YYYY-MM | List / create |
| PUT/DELETE | /api/transactions/:id | Update / delete |
| GET/PUT | /api/budgets?month=YYYY-MM | List / set a limit |
| DELETE | /api/budgets/:id | Remove a limit |
| GET | /api/summary?month=YYYY-MM | Totals + category spend vs. limit |

## Ideas to extend
Charts (Chart.js), recurring transactions, CSV export, rate limiting, tests (Jest + Supertest), deploy on Render/Railway.
