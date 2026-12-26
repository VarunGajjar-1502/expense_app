'use strict';

const { neon } = require('@neondatabase/serverless');
const crypto = require('node:crypto');

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) {
    throw new Error('DATABASE_URL environment variable is required. Set it in your Vercel project settings.');
}

const sql = neon(DATABASE_URL);

const VALID_TYPES = new Set([
    'Expense',
    'Advance / Transfer',
    'Paid on Behalf'
]);

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

// ==========================================
// SCHEMA INIT (called once on cold start)
// ==========================================
let schemaInitialized = false;

async function initSchema() {
    if (schemaInitialized) return;
    await sql`
        CREATE TABLE IF NOT EXISTS users (
            id SERIAL PRIMARY KEY,
            email TEXT NOT NULL UNIQUE,
            name TEXT NOT NULL,
            password_hash TEXT,
            password_salt TEXT,
            auth_provider TEXT NOT NULL DEFAULT 'local' CHECK (auth_provider IN ('local', 'google')),
            google_sub TEXT UNIQUE,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
    `;
    await sql`
        CREATE TABLE IF NOT EXISTS sessions (
            token_hash TEXT PRIMARY KEY,
            role TEXT NOT NULL CHECK (role IN ('user', 'admin')),
            user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
            username TEXT NOT NULL,
            expires_at BIGINT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
    `;
    await sql`
        CREATE TABLE IF NOT EXISTS people (
            id SERIAL PRIMARY KEY,
            user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
            name TEXT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            UNIQUE(user_id, name)
        )
    `;
    await sql`
        CREATE TABLE IF NOT EXISTS transactions (
            id SERIAL PRIMARY KEY,
            user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
            type TEXT NOT NULL CHECK (type IN ('Expense', 'Advance / Transfer', 'Paid on Behalf')),
            description TEXT,
            amount REAL NOT NULL CHECK (amount > 0),
            payer_id INTEGER REFERENCES people(id) ON DELETE RESTRICT,
            from_person_id INTEGER REFERENCES people(id) ON DELETE RESTRICT,
            to_person_id INTEGER REFERENCES people(id) ON DELETE RESTRICT,
            actual_payer_id INTEGER REFERENCES people(id) ON DELETE RESTRICT,
            debt_person_id INTEGER REFERENCES people(id) ON DELETE RESTRICT,
            money_receiver_id INTEGER REFERENCES people(id) ON DELETE RESTRICT,
            details TEXT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
    `;
    await sql`
        CREATE TABLE IF NOT EXISTS expense_participants (
            transaction_id INTEGER NOT NULL REFERENCES transactions(id) ON DELETE CASCADE,
            person_id INTEGER NOT NULL REFERENCES people(id) ON DELETE RESTRICT,
            PRIMARY KEY (transaction_id, person_id)
        )
    `;
    await sql`
        CREATE TABLE IF NOT EXISTS activity_logs (
            id SERIAL PRIMARY KEY,
            action TEXT NOT NULL,
            actor TEXT NOT NULL,
            target TEXT,
            details TEXT,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
    `;
    // Indexes (IF NOT EXISTS is safe to re-run)
    await sql`CREATE INDEX IF NOT EXISTS idx_people_user_id ON people(user_id)`;
    await sql`CREATE INDEX IF NOT EXISTS idx_transactions_user_id ON transactions(user_id)`;
    await sql`CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id)`;
    schemaInitialized = true;
}

// ==========================================
// HELPERS
// ==========================================
function createHttpError(statusCode, message) {
    const err = new Error(message);
    err.statusCode = statusCode;
    return err;
}

function requireValidUserId(userId) {
    const id = Number(userId);
    if (!Number.isInteger(id) || id <= 0) {
        throw createHttpError(401, 'Authentication required.');
    }
    return id;
}

function normalizeEmail(rawEmail) {
    if (typeof rawEmail !== 'string') {
        throw createHttpError(400, 'Please enter a valid email address.');
    }
    const email = rawEmail.trim().toLowerCase();
    if (!EMAIL_REGEX.test(email) || email.length > 254) {
        throw createHttpError(400, 'Please enter a valid email address.');
    }
    return email;
}

function hashPassword(password) {
    const salt = crypto.randomBytes(16).toString('hex');
    const hash = crypto.scryptSync(password, salt, 64).toString('hex');
    return { salt, hash };
}

function verifyPasswordHash(password, saltHex, hashHex) {
    if (!saltHex || !hashHex) return false;
    const candidate = crypto.scryptSync(password, saltHex, 64);
    const stored = Buffer.from(hashHex, 'hex');
    if (candidate.length !== stored.length) return false;
    return crypto.timingSafeEqual(candidate, stored);
}

function formatSafeUser(row) {
    if (!row) return null;
    return {
        id: row.id,
        email: row.email,
        name: row.name,
        authProvider: row.auth_provider,
        createdAt: row.created_at
    };
}

// ==========================================
// USER ACCOUNTS & AUTH
// ==========================================
async function registerLocalUser({ name, email, password }) {
    await initSchema();
    const cleanEmail = normalizeEmail(email);

    if (typeof name !== 'string' || name.trim().length === 0) {
        throw createHttpError(400, 'Please enter your full name.');
    }
    const cleanName = name.trim();
    if (cleanName.length > 100) throw createHttpError(400, 'Name must be 100 characters or fewer.');
    if (typeof password !== 'string' || password.length < 6) {
        throw createHttpError(400, 'Password must be at least 6 characters long.');
    }
    if (password.length > 128) throw createHttpError(400, 'Password must be 128 characters or fewer.');

    const existing = await sql`SELECT id FROM users WHERE lower(email) = ${cleanEmail} LIMIT 1`;
    if (existing.length > 0) {
        throw createHttpError(409, 'An account with this email already exists. Please sign in.');
    }

    const { salt, hash } = hashPassword(password);
    const rows = await sql`
        INSERT INTO users (email, name, password_hash, password_salt, auth_provider)
        VALUES (${cleanEmail}, ${cleanName}, ${hash}, ${salt}, 'local')
        RETURNING id, email, name, auth_provider, created_at
    `;
    return formatSafeUser(rows[0]);
}

async function authenticateLocalUser({ email, password }) {
    await initSchema();
    const cleanEmail = normalizeEmail(email);
    if (typeof password !== 'string' || password.length === 0) {
        throw createHttpError(400, 'Please enter your password.');
    }

    const rows = await sql`SELECT * FROM users WHERE lower(email) = ${cleanEmail} LIMIT 1`;
    const user = rows[0];
    if (!user) throw createHttpError(401, 'Invalid email or password.');

    if (!user.password_hash || !user.password_salt) {
        throw createHttpError(401, 'This account uses Google Sign-In. Please continue with Google.');
    }
    if (!verifyPasswordHash(password, user.password_salt, user.password_hash)) {
        throw createHttpError(401, 'Invalid email or password.');
    }
    return formatSafeUser(user);
}

async function findOrCreateGoogleUser({ sub, email, name }) {
    await initSchema();
    if (typeof sub !== 'string' || !sub.trim()) throw createHttpError(400, 'Invalid Google account identifier.');
    const cleanEmail = normalizeEmail(email);
    const cleanName = (typeof name === 'string' && name.trim().length > 0)
        ? name.trim().slice(0, 100)
        : cleanEmail.split('@')[0];

    let rows = await sql`SELECT * FROM users WHERE google_sub = ${sub} LIMIT 1`;
    if (rows.length > 0) return formatSafeUser(rows[0]);

    rows = await sql`SELECT * FROM users WHERE lower(email) = ${cleanEmail} LIMIT 1`;
    if (rows.length > 0) {
        const user = rows[0];
        if (!user.google_sub) {
            await sql`UPDATE users SET google_sub = ${sub} WHERE id = ${user.id}`;
        }
        const updated = await sql`SELECT id, email, name, auth_provider, created_at FROM users WHERE id = ${user.id}`;
        return formatSafeUser(updated[0]);
    }

    const inserted = await sql`
        INSERT INTO users (email, name, auth_provider, google_sub)
        VALUES (${cleanEmail}, ${cleanName}, 'google', ${sub})
        RETURNING id, email, name, auth_provider, created_at
    `;
    return formatSafeUser(inserted[0]);
}

async function getUserById(id) {
    await initSchema();
    const rows = await sql`SELECT id, email, name, auth_provider, created_at FROM users WHERE id = ${Number(id)} LIMIT 1`;
    return formatSafeUser(rows[0] || null);
}

// ==========================================
// PERSISTENT SESSIONS
// ==========================================
async function createSession({ tokenHash, role, userId, username, expiresAt }) {
    await initSchema();
    // Clean expired sessions
    await sql`DELETE FROM sessions WHERE expires_at <= ${Date.now()}`;
    await sql`
        INSERT INTO sessions (token_hash, role, user_id, username, expires_at)
        VALUES (${tokenHash}, ${role}, ${userId || null}, ${username}, ${expiresAt})
    `;
}

async function getSession(tokenHash) {
    if (!tokenHash) return null;
    await initSchema();
    const rows = await sql`
        SELECT token_hash, role, user_id, username, expires_at
        FROM sessions WHERE token_hash = ${tokenHash} LIMIT 1
    `;
    const session = rows[0];
    if (!session) return null;
    if (Date.now() > Number(session.expires_at)) {
        await sql`DELETE FROM sessions WHERE token_hash = ${tokenHash}`;
        return null;
    }
    return {
        tokenHash: session.token_hash,
        role: session.role,
        userId: session.user_id,
        username: session.username,
        expiresAt: Number(session.expires_at)
    };
}

async function deleteSession(tokenHash) {
    if (!tokenHash) return;
    await sql`DELETE FROM sessions WHERE token_hash = ${tokenHash}`;
}

// ==========================================
// PEOPLE
// ==========================================
async function getPeople(userId) {
    await initSchema();
    const uid = requireValidUserId(userId);
    const rows = await sql`SELECT id, name, created_at FROM people WHERE user_id = ${uid} ORDER BY id ASC`;
    return rows.map(r => ({ id: r.id, name: r.name, createdAt: r.created_at }));
}

async function addPerson(userId, rawName) {
    await initSchema();
    const uid = requireValidUserId(userId);

    if (typeof rawName !== 'string') throw createHttpError(400, 'Please enter a valid name.');
    const name = rawName.trim();
    if (name.length === 0) throw createHttpError(400, 'Please enter a name.');
    if (name.length > 100) throw createHttpError(400, 'Name must be 100 characters or fewer.');

    const existing = await sql`SELECT id FROM people WHERE user_id = ${uid} AND lower(name) = lower(${name}) LIMIT 1`;
    if (existing.length > 0) throw createHttpError(409, 'Person already added!');

    const rows = await sql`
        INSERT INTO people (user_id, name) VALUES (${uid}, ${name})
        RETURNING id, name, created_at
    `;
    return { id: rows[0].id, name: rows[0].name, createdAt: rows[0].created_at };
}

async function deletePerson(userId, id) {
    await initSchema();
    const uid = requireValidUserId(userId);
    const personId = Number(id);
    if (!Number.isInteger(personId) || personId <= 0) throw createHttpError(400, 'Invalid person ID.');

    const existing = await sql`SELECT id, name FROM people WHERE user_id = ${uid} AND id = ${personId} LIMIT 1`;
    if (existing.length === 0) throw createHttpError(404, 'Person not found.');

    try {
        await sql`DELETE FROM people WHERE user_id = ${uid} AND id = ${personId}`;
    } catch (err) {
        if (err && String(err.message).includes('foreign key')) {
            throw createHttpError(409, `Cannot remove "${existing[0].name}" because they are part of one or more transactions. Delete those transactions first.`);
        }
        throw err;
    }
    return { deleted: true, id: personId, name: existing[0].name };
}

// ==========================================
// TRANSACTIONS
// ==========================================
async function requirePersonByUserAndName(uid, rawName, label) {
    if (typeof rawName !== 'string' || rawName.trim().length === 0) {
        throw createHttpError(400, `Please select a valid ${label}.`);
    }
    const rows = await sql`SELECT id, name FROM people WHERE user_id = ${uid} AND lower(name) = lower(${rawName.trim()}) LIMIT 1`;
    if (rows.length === 0) throw createHttpError(400, `${label} "${rawName.trim()}" does not exist in your trip.`);
    return { id: rows[0].id, name: rows[0].name };
}

function formatTransactionRow(row, participantsByTxId) {
    const tx = {
        id: row.id,
        type: row.type,
        details: row.details,
        amount: row.amount,
        createdAt: row.created_at
    };
    if (row.type === 'Expense') {
        tx.description = row.description;
        tx.payer = row.payer;
        tx.participants = participantsByTxId.get(Number(row.id)) || [];
    } else if (row.type === 'Advance / Transfer') {
        tx.from = row.from_person;
        tx.to = row.to_person;
    } else if (row.type === 'Paid on Behalf') {
        tx.actualPayer = row.actual_payer;
        tx.debtPerson = row.debt_person;
        tx.moneyReceiver = row.money_receiver;
    }
    return tx;
}

async function getTransactions(userId) {
    await initSchema();
    const uid = requireValidUserId(userId);

    const rows = await sql`
        SELECT
            t.id, t.type, t.description, t.amount, t.details, t.created_at,
            payer.name AS payer,
            from_p.name AS from_person,
            to_p.name AS to_person,
            actual_p.name AS actual_payer,
            debt_p.name AS debt_person,
            receiver_p.name AS money_receiver
        FROM transactions t
        LEFT JOIN people payer ON t.payer_id = payer.id
        LEFT JOIN people from_p ON t.from_person_id = from_p.id
        LEFT JOIN people to_p ON t.to_person_id = to_p.id
        LEFT JOIN people actual_p ON t.actual_payer_id = actual_p.id
        LEFT JOIN people debt_p ON t.debt_person_id = debt_p.id
        LEFT JOIN people receiver_p ON t.money_receiver_id = receiver_p.id
        WHERE t.user_id = ${uid}
        ORDER BY t.id ASC
    `;

    const participantRows = await sql`
        SELECT ep.transaction_id, p.name
        FROM expense_participants ep
        INNER JOIN transactions t ON ep.transaction_id = t.id
        INNER JOIN people p ON ep.person_id = p.id
        WHERE t.user_id = ${uid}
        ORDER BY ep.transaction_id ASC, p.id ASC
    `;

    const participantsByTxId = new Map();
    for (const pRow of participantRows) {
        const txId = Number(pRow.transaction_id);
        if (!participantsByTxId.has(txId)) participantsByTxId.set(txId, []);
        participantsByTxId.get(txId).push(pRow.name);
    }

    return rows.map(row => formatTransactionRow(row, participantsByTxId));
}

async function getTransactionByUserAndId(userId, id) {
    const rows = await sql`
        SELECT
            t.id, t.type, t.description, t.amount, t.details, t.created_at,
            payer.name AS payer,
            from_p.name AS from_person,
            to_p.name AS to_person,
            actual_p.name AS actual_payer,
            debt_p.name AS debt_person,
            receiver_p.name AS money_receiver
        FROM transactions t
        LEFT JOIN people payer ON t.payer_id = payer.id
        LEFT JOIN people from_p ON t.from_person_id = from_p.id
        LEFT JOIN people to_p ON t.to_person_id = to_p.id
        LEFT JOIN people actual_p ON t.actual_payer_id = actual_p.id
        LEFT JOIN people debt_p ON t.debt_person_id = debt_p.id
        LEFT JOIN people receiver_p ON t.money_receiver_id = receiver_p.id
        WHERE t.user_id = ${userId} AND t.id = ${id}
        LIMIT 1
    `;
    if (rows.length === 0) return null;

    const participants = await sql`
        SELECT p.name FROM expense_participants ep
        INNER JOIN people p ON ep.person_id = p.id
        WHERE ep.transaction_id = ${id}
        ORDER BY p.id ASC
    `;
    return formatTransactionRow(rows[0], new Map([[Number(id), participants.map(r => r.name)]]));
}

async function addTransaction(userId, payload) {
    await initSchema();
    const uid = requireValidUserId(userId);

    if (!payload || typeof payload !== 'object') throw createHttpError(400, 'Invalid transaction payload.');
    const type = payload.type;
    if (!VALID_TYPES.has(type)) throw createHttpError(400, 'Select a valid transaction type.');

    const amount = Number(payload.amount);
    if (!Number.isFinite(amount) || amount <= 0) throw createHttpError(400, 'Please enter a valid positive amount.');

    if (type === 'Expense') {
        const description = typeof payload.description === 'string' ? payload.description.trim() : '';
        if (!description) throw createHttpError(400, 'Please enter an expense description (e.g. Hotel, Food, Petrol).');
        if (description.length > 200) throw createHttpError(400, 'Description must be 200 characters or fewer.');

        const payer = await requirePersonByUserAndName(uid, payload.payer, 'payer');
        if (!Array.isArray(payload.participants) || payload.participants.length === 0) {
            throw createHttpError(400, 'Please select at least one participant.');
        }

        const seenIds = new Set();
        const participants = [];
        for (const pName of payload.participants) {
            const person = await requirePersonByUserAndName(uid, pName, 'participant');
            if (!seenIds.has(person.id)) { seenIds.add(person.id); participants.push(person); }
        }

        const details = `${description} - ${payer.name} paid for [${participants.map(p => p.name).join(', ')}]`;
        const txRows = await sql`
            INSERT INTO transactions (user_id, type, description, amount, payer_id, from_person_id, to_person_id, actual_payer_id, debt_person_id, money_receiver_id, details)
            VALUES (${uid}, ${type}, ${description}, ${amount}, ${payer.id}, NULL, NULL, NULL, NULL, NULL, ${details})
            RETURNING id
        `;
        const txId = txRows[0].id;
        for (const participant of participants) {
            await sql`INSERT INTO expense_participants (transaction_id, person_id) VALUES (${txId}, ${participant.id})`;
        }
        return getTransactionByUserAndId(uid, txId);

    } else if (type === 'Advance / Transfer') {
        const fromPerson = await requirePersonByUserAndName(uid, payload.from, 'sender');
        const toPerson = await requirePersonByUserAndName(uid, payload.to, 'receiver');
        if (fromPerson.id === toPerson.id) throw createHttpError(400, 'Please select two different people for a transfer.');
        const details = `${fromPerson.name} sent to ${toPerson.name}`;
        const txRows = await sql`
            INSERT INTO transactions (user_id, type, description, amount, payer_id, from_person_id, to_person_id, actual_payer_id, debt_person_id, money_receiver_id, details)
            VALUES (${uid}, ${type}, NULL, ${amount}, NULL, ${fromPerson.id}, ${toPerson.id}, NULL, NULL, NULL, ${details})
            RETURNING id
        `;
        return getTransactionByUserAndId(uid, txRows[0].id);

    } else if (type === 'Paid on Behalf') {
        const actualPayer = await requirePersonByUserAndName(uid, payload.actualPayer, 'actual payer');
        const debtPerson = await requirePersonByUserAndName(uid, payload.debtPerson, 'on behalf of person');
        const moneyReceiver = await requirePersonByUserAndName(uid, payload.moneyReceiver, 'money receiver');
        if (actualPayer.id === debtPerson.id) throw createHttpError(400, 'Actual payer and "on behalf of" person must be different.');
        const details = `${actualPayer.name} paid ${moneyReceiver.name} for ${debtPerson.name}`;
        const txRows = await sql`
            INSERT INTO transactions (user_id, type, description, amount, payer_id, from_person_id, to_person_id, actual_payer_id, debt_person_id, money_receiver_id, details)
            VALUES (${uid}, ${type}, NULL, ${amount}, NULL, NULL, NULL, ${actualPayer.id}, ${debtPerson.id}, ${moneyReceiver.id}, ${details})
            RETURNING id
        `;
        return getTransactionByUserAndId(uid, txRows[0].id);
    }
}

async function deleteTransaction(userId, id) {
    await initSchema();
    const uid = requireValidUserId(userId);
    const txId = Number(id);
    if (!Number.isInteger(txId) || txId <= 0) throw createHttpError(400, 'Invalid transaction ID.');
    const result = await sql`DELETE FROM transactions WHERE user_id = ${uid} AND id = ${txId} RETURNING id`;
    if (result.length === 0) throw createHttpError(404, 'Transaction not found.');
    return { deleted: true, id: txId };
}

// ==========================================
// ACTIVITY LOGGING
// ==========================================
async function logActivity({ action, actor, target, details }) {
    try {
        await sql`
            INSERT INTO activity_logs (action, actor, target, details)
            VALUES (${String(action || 'unknown')}, ${String(actor || 'system')}, ${target ? String(target) : null}, ${details ? String(details) : null})
        `;
    } catch (_) {
        // Activity logging is non-critical — never let it fail a request
    }
}

async function clearActivityLogs() {
    await sql`DELETE FROM activity_logs`;
    return { cleared: true };
}

async function getActorEmail(userId) {
    const rows = await sql`SELECT email FROM users WHERE id = ${Number(userId)} LIMIT 1`;
    return rows[0] ? rows[0].email : 'user:' + userId;
}

// ==========================================
// ADMIN DATABASE MANAGEMENT
// ==========================================
async function getRawTables() {
    await initSchema();
    const [userRows, peopleRows, transactionRows, participantRows, activityRows] = await Promise.all([
        sql`SELECT id, email, name, auth_provider, created_at FROM users ORDER BY id ASC`,
        sql`SELECT p.id, p.user_id, u.email AS owner_email, p.name, p.created_at FROM people p LEFT JOIN users u ON p.user_id = u.id ORDER BY p.id ASC`,
        sql`SELECT t.id, t.user_id, u.email AS owner_email, t.type, t.description, t.amount, t.payer_id, t.from_person_id, t.to_person_id, t.actual_payer_id, t.debt_person_id, t.money_receiver_id, t.details, t.created_at FROM transactions t LEFT JOIN users u ON t.user_id = u.id ORDER BY t.id ASC`,
        sql`SELECT transaction_id, person_id FROM expense_participants ORDER BY transaction_id ASC, person_id ASC`,
        sql`SELECT id, action, actor, target, details, created_at FROM activity_logs ORDER BY id DESC LIMIT 200`
    ]);
    return {
        dbPath: DATABASE_URL.replace(/:\/\/[^@]+@/, '://***:***@'), // mask credentials
        tables: {
            users: userRows,
            people: peopleRows,
            transactions: transactionRows,
            expense_participants: participantRows,
            activity_logs: activityRows
        }
    };
}

async function adminDeleteUser(id) {
    const userId = Number(id);
    if (!Number.isInteger(userId) || userId <= 0) throw createHttpError(400, 'Invalid user ID.');
    const existing = await sql`SELECT id, email FROM users WHERE id = ${userId} LIMIT 1`;
    if (existing.length === 0) throw createHttpError(404, 'User not found.');
    // Cascade deletes handle the rest via FK constraints
    await sql`DELETE FROM users WHERE id = ${userId}`;
    return { deleted: true, id: userId, email: existing[0].email };
}

async function adminDeletePerson(id) {
    const personId = Number(id);
    if (!Number.isInteger(personId) || personId <= 0) throw createHttpError(400, 'Invalid person ID.');
    const existing = await sql`SELECT id, name FROM people WHERE id = ${personId} LIMIT 1`;
    if (existing.length === 0) throw createHttpError(404, 'Person not found.');
    try {
        await sql`DELETE FROM people WHERE id = ${personId}`;
    } catch (err) {
        if (err && String(err.message).includes('foreign key')) {
            throw createHttpError(409, `Cannot delete "${existing[0].name}" because they are referenced in existing transactions.`);
        }
        throw err;
    }
    return { deleted: true, id: personId, name: existing[0].name };
}

async function adminDeleteTransaction(id) {
    const txId = Number(id);
    if (!Number.isInteger(txId) || txId <= 0) throw createHttpError(400, 'Invalid transaction ID.');
    const result = await sql`DELETE FROM transactions WHERE id = ${txId} RETURNING id`;
    if (result.length === 0) throw createHttpError(404, 'Transaction not found.');
    return { deleted: true, id: txId };
}

async function resetDatabase() {
    await sql`DELETE FROM expense_participants`;
    await sql`DELETE FROM transactions`;
    await sql`DELETE FROM people`;
    await sql`DELETE FROM sessions WHERE role = 'user'`;
    await sql`DELETE FROM users`;
    return { reset: true };
}

function close() {
    // No-op: Neon HTTP connections are stateless
}

module.exports = {
    initSchema,
    registerLocalUser,
    authenticateLocalUser,
    findOrCreateGoogleUser,
    getUserById,
    createSession,
    getSession,
    deleteSession,
    getPeople,
    addPerson,
    deletePerson,
    getTransactions,
    addTransaction,
    deleteTransaction,
    getRawTables,
    logActivity,
    clearActivityLogs,
    getActorEmail,
    adminDeleteUser,
    adminDeletePerson,
    adminDeleteTransaction,
    resetDatabase,
    close
};
