'use strict';

const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');

const DB_PATH = process.env.DB_PATH || path.join(__dirname, 'expense.db');

const VALID_TYPES = new Set([
    'Expense',
    'Advance / Transfer',
    'Paid on Behalf'
]);

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

const db = new DatabaseSync(DB_PATH);

db.exec('PRAGMA journal_mode = WAL;');
db.exec('PRAGMA foreign_keys = ON;');

function createCoreTables() {
    db.exec(`
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL UNIQUE COLLATE NOCASE,
            name TEXT NOT NULL,
            password_hash TEXT,
            password_salt TEXT,
            auth_provider TEXT NOT NULL DEFAULT 'local' CHECK (auth_provider IN ('local', 'google')),
            google_sub TEXT UNIQUE,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS sessions (
            token_hash TEXT PRIMARY KEY,
            role TEXT NOT NULL CHECK (role IN ('user', 'admin')),
            user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
            username TEXT NOT NULL,
            expires_at INTEGER NOT NULL,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS people (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
            name TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            UNIQUE(user_id, name COLLATE NOCASE)
        );

        CREATE TABLE IF NOT EXISTS transactions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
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
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS expense_participants (
            transaction_id INTEGER NOT NULL REFERENCES transactions(id) ON DELETE CASCADE,
            person_id INTEGER NOT NULL REFERENCES people(id) ON DELETE RESTRICT,
            PRIMARY KEY (transaction_id, person_id)
        );

        CREATE TABLE IF NOT EXISTS activity_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            action TEXT NOT NULL,
            actor TEXT NOT NULL,
            target TEXT,
            details TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );

        CREATE INDEX IF NOT EXISTS idx_people_user_id ON people(user_id);
        CREATE INDEX IF NOT EXISTS idx_transactions_user_id ON transactions(user_id);
        CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);
        CREATE INDEX IF NOT EXISTS idx_activity_logs_id ON activity_logs(id DESC);
    `);
}

function migrateLegacySchemaIfNeeded() {
    const peopleTable = db.prepare(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'people'"
    ).get();

    if (!peopleTable) {
        createCoreTables();
        return;
    }

    const columns = db.prepare('PRAGMA table_info(people)').all();
    const hasUserId = columns.some((c) => c.name === 'user_id');
    if (hasUserId) {
        createCoreTables();
        return;
    }

    // Preserve pre-existing single-tenant rows safely as unassigned (user_id = NULL)
    // so admin can inspect/manage them while new users see completely isolated data.
    db.exec('PRAGMA foreign_keys = OFF;');
    db.exec('BEGIN IMMEDIATE;');
    try {
        db.exec('ALTER TABLE expense_participants RENAME TO expense_participants_old;');
        db.exec('ALTER TABLE transactions RENAME TO transactions_old;');
        db.exec('ALTER TABLE people RENAME TO people_old;');

        createCoreTables();

        db.exec(`
            INSERT INTO people (id, user_id, name, created_at)
            SELECT id, NULL, name, created_at FROM people_old;
        `);

        db.exec(`
            INSERT INTO transactions (
                id, user_id, type, description, amount,
                payer_id, from_person_id, to_person_id,
                actual_payer_id, debt_person_id, money_receiver_id,
                details, created_at
            )
            SELECT
                id, NULL, type, description, amount,
                payer_id, from_person_id, to_person_id,
                actual_payer_id, debt_person_id, money_receiver_id,
                details, created_at
            FROM transactions_old;
        `);

        db.exec(`
            INSERT INTO expense_participants (transaction_id, person_id)
            SELECT transaction_id, person_id FROM expense_participants_old;
        `);

        db.exec('DROP TABLE expense_participants_old;');
        db.exec('DROP TABLE transactions_old;');
        db.exec('DROP TABLE people_old;');

        db.exec('COMMIT;');
    } catch (err) {
        db.exec('ROLLBACK;');
        throw err;
    } finally {
        db.exec('PRAGMA foreign_keys = ON;');
    }
}

migrateLegacySchemaIfNeeded();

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
    if (!saltHex || !hashHex) {
        return false;
    }
    const candidate = crypto.scryptSync(password, saltHex, 64);
    const stored = Buffer.from(hashHex, 'hex');
    if (candidate.length !== stored.length) {
        return false;
    }
    return crypto.timingSafeEqual(candidate, stored);
}

function formatSafeUser(row) {
    if (!row) {
        return null;
    }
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
const selectUserByEmailStmt = db.prepare('SELECT * FROM users WHERE email = ? COLLATE NOCASE');
const selectUserByGoogleSubStmt = db.prepare('SELECT * FROM users WHERE google_sub = ?');
const selectUserByIdStmt = db.prepare('SELECT * FROM users WHERE id = ?');

const insertLocalUserStmt = db.prepare(`
    INSERT INTO users (email, name, password_hash, password_salt, auth_provider)
    VALUES (?, ?, ?, ?, 'local')
`);

const insertGoogleUserStmt = db.prepare(`
    INSERT INTO users (email, name, auth_provider, google_sub)
    VALUES (?, ?, 'google', ?)
`);

const linkGoogleSubStmt = db.prepare(
    'UPDATE users SET google_sub = ? WHERE id = ?'
);

function registerLocalUser({ name, email, password }) {
    const cleanEmail = normalizeEmail(email);

    if (typeof name !== 'string' || name.trim().length === 0) {
        throw createHttpError(400, 'Please enter your full name.');
    }
    const cleanName = name.trim();
    if (cleanName.length > 100) {
        throw createHttpError(400, 'Name must be 100 characters or fewer.');
    }

    if (typeof password !== 'string' || password.length < 6) {
        throw createHttpError(400, 'Password must be at least 6 characters long.');
    }
    if (password.length > 128) {
        throw createHttpError(400, 'Password must be 128 characters or fewer.');
    }

    const existing = selectUserByEmailStmt.get(cleanEmail);
    if (existing) {
        throw createHttpError(409, 'An account with this email already exists. Please sign in.');
    }

    const { salt, hash } = hashPassword(password);
    const result = insertLocalUserStmt.run(cleanEmail, cleanName, hash, salt);
    const created = selectUserByIdStmt.get(Number(result.lastInsertRowid));
    return formatSafeUser(created);
}

function authenticateLocalUser({ email, password }) {
    const cleanEmail = normalizeEmail(email);
    if (typeof password !== 'string' || password.length === 0) {
        throw createHttpError(400, 'Please enter your password.');
    }

    const user = selectUserByEmailStmt.get(cleanEmail);
    if (!user) {
        throw createHttpError(401, 'Invalid email or password.');
    }

    if (!user.password_hash || !user.password_salt) {
        throw createHttpError(401, 'This account uses Google Sign-In. Please continue with Google.');
    }

    if (!verifyPasswordHash(password, user.password_salt, user.password_hash)) {
        throw createHttpError(401, 'Invalid email or password.');
    }

    return formatSafeUser(user);
}

function findOrCreateGoogleUser({ sub, email, name }) {
    if (typeof sub !== 'string' || !sub.trim()) {
        throw createHttpError(400, 'Invalid Google account identifier.');
    }
    const cleanEmail = normalizeEmail(email);
    const cleanName = (typeof name === 'string' && name.trim().length > 0)
        ? name.trim().slice(0, 100)
        : cleanEmail.split('@')[0];

    let user = selectUserByGoogleSubStmt.get(sub);
    if (user) {
        return formatSafeUser(user);
    }

    user = selectUserByEmailStmt.get(cleanEmail);
    if (user) {
        if (!user.google_sub) {
            linkGoogleSubStmt.run(sub, user.id);
        }
        return formatSafeUser(selectUserByIdStmt.get(user.id));
    }

    const result = insertGoogleUserStmt.run(cleanEmail, cleanName, sub);
    return formatSafeUser(selectUserByIdStmt.get(Number(result.lastInsertRowid)));
}

function getUserById(id) {
    return formatSafeUser(selectUserByIdStmt.get(Number(id)));
}

// ==========================================
// PERSISTENT SESSIONS
// ==========================================
const insertSessionStmt = db.prepare(`
    INSERT INTO sessions (token_hash, role, user_id, username, expires_at)
    VALUES (?, ?, ?, ?, ?)
`);

const selectSessionStmt = db.prepare(
    'SELECT token_hash, role, user_id, username, expires_at FROM sessions WHERE token_hash = ?'
);

const deleteSessionStmt = db.prepare('DELETE FROM sessions WHERE token_hash = ?');

const cleanupExpiredSessionsStmt = db.prepare('DELETE FROM sessions WHERE expires_at <= ?');

function createSession({ tokenHash, role, userId, username, expiresAt }) {
    cleanupExpiredSessionsStmt.run(Date.now());
    insertSessionStmt.run(tokenHash, role, userId || null, username, expiresAt);
}

function getSession(tokenHash) {
    if (!tokenHash) {
        return null;
    }
    const session = selectSessionStmt.get(tokenHash);
    if (!session) {
        return null;
    }
    if (Date.now() > session.expires_at) {
        deleteSessionStmt.run(tokenHash);
        return null;
    }
    return {
        tokenHash: session.token_hash,
        role: session.role,
        userId: session.user_id,
        username: session.username,
        expiresAt: session.expires_at
    };
}

function deleteSession(tokenHash) {
    if (tokenHash) {
        deleteSessionStmt.run(tokenHash);
    }
}

// ==========================================
// USER-SCOPED PEOPLE & TRANSACTIONS
// ==========================================
const selectPeopleByUserStmt = db.prepare(
    'SELECT id, name, created_at FROM people WHERE user_id = ? ORDER BY id ASC'
);

const selectPersonByUserAndNameStmt = db.prepare(
    'SELECT id, name, created_at FROM people WHERE user_id = ? AND name = ? COLLATE NOCASE'
);

const selectPersonByUserAndIdStmt = db.prepare(
    'SELECT id, name, created_at FROM people WHERE user_id = ? AND id = ?'
);

const insertPersonStmt = db.prepare(
    'INSERT INTO people (user_id, name) VALUES (?, ?)'
);

const deletePersonByUserStmt = db.prepare(
    'DELETE FROM people WHERE user_id = ? AND id = ?'
);

const selectTransactionsByUserStmt = db.prepare(`
    SELECT
        t.id,
        t.type,
        t.description,
        t.amount,
        t.details,
        t.created_at,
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
    WHERE t.user_id = ?
    ORDER BY t.id ASC
`);

const selectParticipantsByUserStmt = db.prepare(`
    SELECT ep.transaction_id, p.name
    FROM expense_participants ep
    INNER JOIN transactions t ON ep.transaction_id = t.id
    INNER JOIN people p ON ep.person_id = p.id
    WHERE t.user_id = ?
    ORDER BY ep.transaction_id ASC, p.id ASC
`);

const insertTransactionStmt = db.prepare(`
    INSERT INTO transactions (
        user_id,
        type,
        description,
        amount,
        payer_id,
        from_person_id,
        to_person_id,
        actual_payer_id,
        debt_person_id,
        money_receiver_id,
        details
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
`);

const insertParticipantStmt = db.prepare(
    'INSERT INTO expense_participants (transaction_id, person_id) VALUES (?, ?)'
);

const deleteTransactionByUserStmt = db.prepare(
    'DELETE FROM transactions WHERE user_id = ? AND id = ?'
);

function requirePersonByUserAndName(userId, rawName, label) {
    if (typeof rawName !== 'string' || rawName.trim().length === 0) {
        throw createHttpError(400, `Please select a valid ${label}.`);
    }
    const person = selectPersonByUserAndNameStmt.get(userId, rawName.trim());
    if (!person) {
        throw createHttpError(400, `${label} "${rawName.trim()}" does not exist in your trip.`);
    }
    return { id: person.id, name: person.name };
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
        tx.participants = participantsByTxId.get(row.id) || [];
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

function getPeople(userId) {
    const uid = requireValidUserId(userId);
    return selectPeopleByUserStmt.all(uid).map((row) => ({
        id: row.id,
        name: row.name,
        createdAt: row.created_at
    }));
}

function addPerson(userId, rawName) {
    const uid = requireValidUserId(userId);

    if (typeof rawName !== 'string') {
        throw createHttpError(400, 'Please enter a valid name.');
    }

    const name = rawName.trim();
    if (name.length === 0) {
        throw createHttpError(400, 'Please enter a name.');
    }
    if (name.length > 100) {
        throw createHttpError(400, 'Name must be 100 characters or fewer.');
    }

    const existing = selectPersonByUserAndNameStmt.get(uid, name);
    if (existing) {
        throw createHttpError(409, 'Person already added!');
    }

    const result = insertPersonStmt.run(uid, name);
    const created = selectPersonByUserAndIdStmt.get(uid, Number(result.lastInsertRowid));
    return {
        id: created.id,
        name: created.name,
        createdAt: created.created_at
    };
}

function deletePerson(userId, id) {
    const uid = requireValidUserId(userId);
    const personId = Number(id);
    if (!Number.isInteger(personId) || personId <= 0) {
        throw createHttpError(400, 'Invalid person ID.');
    }

    const existing = selectPersonByUserAndIdStmt.get(uid, personId);
    if (!existing) {
        throw createHttpError(404, 'Person not found.');
    }

    try {
        deletePersonByUserStmt.run(uid, personId);
    } catch (err) {
        if (err && String(err.message).includes('FOREIGN KEY constraint failed')) {
            throw createHttpError(
                409,
                `Cannot remove "${existing.name}" because they are part of one or more transactions. Delete those transactions first.`
            );
        }
        throw err;
    }

    return { deleted: true, id: personId, name: existing.name };
}

function getTransactions(userId) {
    const uid = requireValidUserId(userId);
    const rows = selectTransactionsByUserStmt.all(uid);
    const participantRows = selectParticipantsByUserStmt.all(uid);

    const participantsByTxId = new Map();
    for (const pRow of participantRows) {
        if (!participantsByTxId.has(pRow.transaction_id)) {
            participantsByTxId.set(pRow.transaction_id, []);
        }
        participantsByTxId.get(pRow.transaction_id).push(pRow.name);
    }

    return rows.map((row) => formatTransactionRow(row, participantsByTxId));
}

function getTransactionByUserAndId(userId, id) {
    const row = db.prepare(`
        SELECT
            t.id,
            t.type,
            t.description,
            t.amount,
            t.details,
            t.created_at,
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
        WHERE t.user_id = ? AND t.id = ?
    `).get(userId, id);

    if (!row) {
        return null;
    }

    const participants = db.prepare(`
        SELECT p.name
        FROM expense_participants ep
        INNER JOIN people p ON ep.person_id = p.id
        WHERE ep.transaction_id = ?
        ORDER BY p.id ASC
    `).all(id).map((r) => r.name);

    return formatTransactionRow(row, new Map([[id, participants]]));
}

function addTransaction(userId, payload) {
    const uid = requireValidUserId(userId);

    if (!payload || typeof payload !== 'object') {
        throw createHttpError(400, 'Invalid transaction payload.');
    }

    const type = payload.type;
    if (!VALID_TYPES.has(type)) {
        throw createHttpError(400, 'Select a valid transaction type.');
    }

    const amount = Number(payload.amount);
    if (!Number.isFinite(amount) || amount <= 0) {
        throw createHttpError(400, 'Please enter a valid positive amount.');
    }

    db.exec('BEGIN IMMEDIATE');
    try {
        let txId;

        if (type === 'Expense') {
            const description = typeof payload.description === 'string'
                ? payload.description.trim()
                : '';

            if (!description) {
                throw createHttpError(400, 'Please enter an expense description (e.g. Hotel, Food, Petrol).');
            }
            if (description.length > 200) {
                throw createHttpError(400, 'Description must be 200 characters or fewer.');
            }

            const payer = requirePersonByUserAndName(uid, payload.payer, 'payer');

            if (!Array.isArray(payload.participants) || payload.participants.length === 0) {
                throw createHttpError(400, 'Please select at least one participant.');
            }

            const seenIds = new Set();
            const participants = [];
            for (const pName of payload.participants) {
                const person = requirePersonByUserAndName(uid, pName, 'participant');
                if (!seenIds.has(person.id)) {
                    seenIds.add(person.id);
                    participants.push(person);
                }
            }

            const details = `${description} - ${payer.name} paid for [${participants.map((p) => p.name).join(', ')}]`;

            const result = insertTransactionStmt.run(
                uid,
                type,
                description,
                amount,
                payer.id,
                null,
                null,
                null,
                null,
                null,
                details
            );

            txId = Number(result.lastInsertRowid);
            for (const participant of participants) {
                insertParticipantStmt.run(txId, participant.id);
            }
        } else if (type === 'Advance / Transfer') {
            const fromPerson = requirePersonByUserAndName(uid, payload.from, 'sender');
            const toPerson = requirePersonByUserAndName(uid, payload.to, 'receiver');

            if (fromPerson.id === toPerson.id) {
                throw createHttpError(400, 'Please select two different people for a transfer.');
            }

            const details = `${fromPerson.name} sent to ${toPerson.name}`;

            const result = insertTransactionStmt.run(
                uid,
                type,
                null,
                amount,
                null,
                fromPerson.id,
                toPerson.id,
                null,
                null,
                null,
                details
            );

            txId = Number(result.lastInsertRowid);
        } else if (type === 'Paid on Behalf') {
            const actualPayer = requirePersonByUserAndName(uid, payload.actualPayer, 'actual payer');
            const debtPerson = requirePersonByUserAndName(uid, payload.debtPerson, 'on behalf of person');
            const moneyReceiver = requirePersonByUserAndName(uid, payload.moneyReceiver, 'money receiver');

            if (actualPayer.id === debtPerson.id) {
                throw createHttpError(400, 'Actual payer and "on behalf of" person must be different.');
            }

            const details = `${actualPayer.name} paid ${moneyReceiver.name} for ${debtPerson.name}`;

            const result = insertTransactionStmt.run(
                uid,
                type,
                null,
                amount,
                null,
                null,
                null,
                actualPayer.id,
                debtPerson.id,
                moneyReceiver.id,
                details
            );

            txId = Number(result.lastInsertRowid);
        }

        db.exec('COMMIT');
        return getTransactionByUserAndId(uid, txId);
    } catch (err) {
        db.exec('ROLLBACK');
        throw err;
    }
}

function deleteTransaction(userId, id) {
    const uid = requireValidUserId(userId);
    const txId = Number(id);
    if (!Number.isInteger(txId) || txId <= 0) {
        throw createHttpError(400, 'Invalid transaction ID.');
    }

    const result = deleteTransactionByUserStmt.run(uid, txId);
    if (result.changes === 0) {
        throw createHttpError(404, 'Transaction not found.');
    }

    return { deleted: true, id: txId };
}

// ==========================================
// ACTIVITY LOGGING
// ==========================================
const insertActivityLogStmt = db.prepare(`
    INSERT INTO activity_logs (action, actor, target, details)
    VALUES (?, ?, ?, ?)
`);

function logActivity({ action, actor, target, details }) {
    insertActivityLogStmt.run(
        String(action || 'unknown'),
        String(actor || 'system'),
        target ? String(target) : null,
        details ? String(details) : null
    );
}

function clearActivityLogs() {
    db.exec('DELETE FROM activity_logs;');
    db.exec("DELETE FROM sqlite_sequence WHERE name = 'activity_logs';");
    return { cleared: true };
}

function getActorEmail(userId) {
    const row = selectUserByIdStmt.get(userId);
    return row ? row.email : 'user:' + userId;
}

// ==========================================
// ADMIN DATABASE MANAGEMENT
// ==========================================
function getRawTables() {
    // Never expose password hashes or salts even to the viewer payload
    const userRows = db.prepare(`
        SELECT id, email, name, auth_provider, created_at
        FROM users
        ORDER BY id ASC
    `).all();

    const peopleRows = db.prepare(`
        SELECT p.id, p.user_id, u.email AS owner_email, p.name, p.created_at
        FROM people p
        LEFT JOIN users u ON p.user_id = u.id
        ORDER BY p.id ASC
    `).all();

    const transactionRows = db.prepare(`
        SELECT
            t.id, t.user_id, u.email AS owner_email, t.type, t.description, t.amount,
            t.payer_id, t.from_person_id, t.to_person_id,
            t.actual_payer_id, t.debt_person_id, t.money_receiver_id,
            t.details, t.created_at
        FROM transactions t
        LEFT JOIN users u ON t.user_id = u.id
        ORDER BY t.id ASC
    `).all();

    const participantRows = db.prepare(
        'SELECT transaction_id, person_id FROM expense_participants ORDER BY transaction_id ASC, person_id ASC'
    ).all();

    const activityRows = db.prepare(
        'SELECT id, action, actor, target, details, created_at FROM activity_logs ORDER BY id DESC LIMIT 200'
    ).all();

    return {
        dbPath: DB_PATH,
        tables: {
            users: userRows,
            people: peopleRows,
            transactions: transactionRows,
            expense_participants: participantRows,
            activity_logs: activityRows
        }
    };
}

function adminDeleteUser(id) {
    const userId = Number(id);
    if (!Number.isInteger(userId) || userId <= 0) {
        throw createHttpError(400, 'Invalid user ID.');
    }

    const existing = selectUserByIdStmt.get(userId);
    if (!existing) {
        throw createHttpError(404, 'User not found.');
    }

    db.exec('BEGIN IMMEDIATE');
    try {
        // Delete user's transactions first (to release RESTRICT foreign keys on people)
        db.prepare('DELETE FROM transactions WHERE user_id = ?').run(userId);
        db.prepare('DELETE FROM people WHERE user_id = ?').run(userId);
        db.prepare('DELETE FROM sessions WHERE user_id = ?').run(userId);
        db.prepare('DELETE FROM users WHERE id = ?').run(userId);
        db.exec('COMMIT');
        return { deleted: true, id: userId, email: existing.email };
    } catch (err) {
        db.exec('ROLLBACK');
        throw err;
    }
}

function adminDeletePerson(id) {
    const personId = Number(id);
    if (!Number.isInteger(personId) || personId <= 0) {
        throw createHttpError(400, 'Invalid person ID.');
    }

    const existing = db.prepare('SELECT id, name FROM people WHERE id = ?').get(personId);
    if (!existing) {
        throw createHttpError(404, 'Person not found.');
    }

    try {
        db.prepare('DELETE FROM people WHERE id = ?').run(personId);
    } catch (err) {
        if (err && String(err.message).includes('FOREIGN KEY constraint failed')) {
            throw createHttpError(
                409,
                `Cannot delete "${existing.name}" because they are referenced in existing transactions.`
            );
        }
        throw err;
    }

    return { deleted: true, id: personId, name: existing.name };
}

function adminDeleteTransaction(id) {
    const txId = Number(id);
    if (!Number.isInteger(txId) || txId <= 0) {
        throw createHttpError(400, 'Invalid transaction ID.');
    }

    const result = db.prepare('DELETE FROM transactions WHERE id = ?').run(txId);
    if (result.changes === 0) {
        throw createHttpError(404, 'Transaction not found.');
    }

    return { deleted: true, id: txId };
}

function resetDatabase() {
    db.exec('BEGIN IMMEDIATE');
    try {
        db.exec('DELETE FROM expense_participants;');
        db.exec('DELETE FROM transactions;');
        db.exec('DELETE FROM people;');
        db.exec("DELETE FROM sessions WHERE role = 'user';");
        db.exec('DELETE FROM users;');
        db.exec("DELETE FROM sqlite_sequence WHERE name IN ('users', 'people', 'transactions');");
        db.exec('COMMIT');
        return { reset: true };
    } catch (err) {
        db.exec('ROLLBACK');
        throw err;
    }
}

function close() {
    db.close();
}

module.exports = {
    DB_PATH,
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
