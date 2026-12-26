# Trip Expense & Settlement Manager (Multi-User + SQLite + Admin Console)

Built with Node.js's built-in `node:sqlite`, `node:http`, and `node:crypto` — **no external database server and no `npm install` required**.

## URLs (Always open via `http://`, never double-click `index.html`)

- **Sign In:** http://127.0.0.1:3000/login
- **Create Account:** http://127.0.0.1:3000/register
- **User App:** http://127.0.0.1:3000 *(redirects to `/login` when signed out)*
- **Admin Database Console:** http://127.0.0.1:3000/admin *(admin login required)*

## How to Run

```powershell
cd "c:\Users\varun\PROGRAMS\JAVA_SCRIPT\expense"
node server.js
```

## Multi-User Isolation & Security

- Every user signs up manually with their **name**, **email address (username)**, and **password**.
- Passwords are hashed with `scrypt` + per-user salt and verified with `crypto.timingSafeEqual`.
- Sessions are persisted in SQLite (`sessions` table) using `HttpOnly; SameSite=Strict` cookies.
- Every `people` and `transactions` row is scoped by `user_id` — **new users start empty and can never see or modify another user's data**.
- Regular users **never** see any database viewer links, database engine info, or admin controls.
- Pre-existing legacy rows (before multi-user login was added) are preserved as `legacy (unassigned)` and visible **only** inside `/admin`.

## Admin Database Management

- Open **http://127.0.0.1:3000/admin** and sign in with the credentials stored locally in `admin-config.json` (never exposed over HTTP).
- Admin can view all tables (`users`, `people`, `transactions`, `expense_participants` — password hashes/salts are never displayed), delete individual users/people/transactions, or reset the database.
- `GET /api/db`, `DELETE /api/admin/*`, and `POST /api/reset` return `401 Unauthorized` without an admin session cookie.
