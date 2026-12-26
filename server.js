'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const db = require('./db');

const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || '127.0.0.1';
const MAX_BODY_BYTES = 1024 * 1024; // 1 MB

const ADMIN_CONFIG_PATH = process.env.ADMIN_CONFIG_PATH || path.join(__dirname, 'admin-config.json');
const ADMIN_COOKIE_NAME = 'expense_admin_session';
const USER_COOKIE_NAME = 'expense_user_session';
const ADMIN_SESSION_TTL_MS = 2 * 60 * 60 * 1000; // 2 hours
const USER_SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days
const MAX_FAILED_ATTEMPTS = 5;
const LOCKOUT_MS = 60 * 1000; // 1 minute

// ==========================================
// SERVER CONFIG (ADMIN CREDENTIALS)
// ==========================================
function loadServerConfig() {
    let configFromFile = {};
    if (fs.existsSync(ADMIN_CONFIG_PATH)) {
        configFromFile = JSON.parse(fs.readFileSync(ADMIN_CONFIG_PATH, 'utf8'));
    }

    let adminUsername = process.env.ADMIN_USERNAME || configFromFile.username || 'admin';
    let adminPassword = process.env.ADMIN_PASSWORD || configFromFile.password;

    if (!adminPassword) {
        adminPassword = crypto.randomBytes(12).toString('base64url');
        const nextConfig = {
            username: adminUsername,
            password: adminPassword
        };
        fs.writeFileSync(ADMIN_CONFIG_PATH, JSON.stringify(nextConfig, null, 2) + '\n', 'utf8');
    }

    const salt = crypto.randomBytes(16);
    const passwordHash = crypto.scryptSync(String(adminPassword), salt, 64);

    return {
        adminUsername: String(adminUsername),
        adminSalt: salt,
        adminPasswordHash: passwordHash
    };
}

const serverConfig = loadServerConfig();
const failedLoginMap = new Map(); // key (scope:ip) -> { count, lockedUntil }

function hashToken(token) {
    return crypto.createHash('sha256').update(token).digest('hex');
}

function parseCookies(cookieHeader) {
    const cookies = Object.create(null);
    if (!cookieHeader) {
        return cookies;
    }
    const parts = cookieHeader.split(';');
    for (const part of parts) {
        const eqIdx = part.indexOf('=');
        if (eqIdx === -1) {
            continue;
        }
        const key = part.slice(0, eqIdx).trim();
        const val = part.slice(eqIdx + 1).trim();
        cookies[key] = decodeURIComponent(val);
    }
    return cookies;
}

function getSessionFromCookie(req, cookieName, expectedRole) {
    const cookies = parseCookies(req.headers.cookie);
    const token = cookies[cookieName];
    if (!token) {
        return null;
    }
    const session = db.getSession(hashToken(token));
    if (!session || session.role !== expectedRole) {
        return null;
    }
    if (expectedRole === 'user' && !db.getUserById(session.userId)) {
        db.deleteSession(session.tokenHash);
        return null;
    }
    return session;
}

function issueSessionCookie(cookieName, role, userId, username, ttlMs) {
    const rawToken = crypto.randomBytes(32).toString('base64url');
    const tokenHash = hashToken(rawToken);
    db.createSession({
        tokenHash,
        role,
        userId,
        username,
        expiresAt: Date.now() + ttlMs
    });
    const maxAgeSeconds = Math.floor(ttlMs / 1000);
    return `${cookieName}=${encodeURIComponent(rawToken)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAgeSeconds}`;
}

function clearSessionCookie(cookieName) {
    return `${cookieName}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0`;
}

function verifyAdminPassword(username, password) {
    if (typeof username !== 'string' || typeof password !== 'string') {
        return false;
    }

    const userBuf = Buffer.from(username, 'utf8');
    const expectedUserBuf = Buffer.from(serverConfig.adminUsername, 'utf8');
    const usernameMatch =
        userBuf.length === expectedUserBuf.length &&
        crypto.timingSafeEqual(userBuf, expectedUserBuf);

    const candidateHash = crypto.scryptSync(password, serverConfig.adminSalt, 64);
    const passwordMatch = crypto.timingSafeEqual(candidateHash, serverConfig.adminPasswordHash);

    return usernameMatch && passwordMatch;
}

function checkRateLimit(key) {
    const record = failedLoginMap.get(key);
    if (!record) {
        return { allowed: true };
    }
    if (record.lockedUntil && Date.now() < record.lockedUntil) {
        return {
            allowed: false,
            retrySeconds: Math.ceil((record.lockedUntil - Date.now()) / 1000)
        };
    }
    if (record.lockedUntil && Date.now() >= record.lockedUntil) {
        failedLoginMap.delete(key);
    }
    return { allowed: true };
}

function recordFailedLogin(key) {
    const current = failedLoginMap.get(key) || { count: 0, lockedUntil: 0 };
    current.count += 1;
    if (current.count >= MAX_FAILED_ATTEMPTS) {
        current.lockedUntil = Date.now() + LOCKOUT_MS;
    }
    failedLoginMap.set(key, current);
}

// ==========================================
// STATIC FILE HELPERS
// ==========================================
const FILES = {
    app: { file: 'index.html', contentType: 'text/html; charset=utf-8' },
    script: { file: 'script.js', contentType: 'application/javascript; charset=utf-8' },
    login: { file: 'login.html', contentType: 'text/html; charset=utf-8' },
    register: { file: 'register.html', contentType: 'text/html; charset=utf-8' },
    admin: { file: 'db-viewer.html', contentType: 'text/html; charset=utf-8' }
};

function sendJson(res, statusCode, data, extraHeaders) {
    const body = JSON.stringify(data);
    res.writeHead(statusCode, {
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Length': Buffer.byteLength(body),
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        ...extraHeaders
    });
    res.end(body);
}

function redirect(res, location) {
    res.writeHead(302, {
        Location: location,
        'Cache-Control': 'no-store'
    });
    res.end();
}

function readJsonBody(req) {
    return new Promise((resolve, reject) => {
        const chunks = [];
        let totalBytes = 0;

        req.on('data', (chunk) => {
            totalBytes += chunk.length;
            if (totalBytes > MAX_BODY_BYTES) {
                const err = new Error('Request body is too large.');
                err.statusCode = 413;
                req.destroy(err);
                return;
            }
            chunks.push(chunk);
        });

        req.on('end', () => {
            if (chunks.length === 0) {
                resolve({});
                return;
            }
            const raw = Buffer.concat(chunks).toString('utf8');
            try {
                resolve(JSON.parse(raw));
            } catch {
                const err = new Error('Invalid JSON in request body.');
                err.statusCode = 400;
                reject(err);
            }
        });

        req.on('error', reject);
    });
}

function serveFile(res, entry) {
    const filePath = path.join(__dirname, entry.file);
    fs.readFile(filePath, (err, content) => {
        if (err) {
            sendJson(res, 500, { error: 'Failed to load page.' });
            return;
        }
        res.writeHead(200, {
            'Content-Type': entry.contentType,
            'Content-Length': content.length,
            'Cache-Control': 'no-store',
            'X-Content-Type-Options': 'nosniff'
        });
        res.end(content);
    });
}

function requireUser(req, res) {
    const session = getSessionFromCookie(req, USER_COOKIE_NAME, 'user');
    if (!session) {
        sendJson(res, 401, { error: 'Please sign in to access your account.' });
        return null;
    }
    return session;
}

function requireAdmin(req, res) {
    const session = getSessionFromCookie(req, ADMIN_COOKIE_NAME, 'admin');
    if (!session) {
        sendJson(res, 401, { error: 'Admin authentication required.' });
        return null;
    }
    return session;
}

async function handler(req, res) {
    try {
        const parsedUrl = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
        const pathname = parsedUrl.pathname;
        const method = req.method || 'GET';
        const clientIp = req.socket.remoteAddress || 'unknown';

        // ==========================================
        // PUBLIC HEALTH
        // ==========================================
        if (method === 'GET' && pathname === '/api/health') {
            sendJson(res, 200, { status: 'ok' });
            return;
        }

        // ==========================================
        // USER AUTHENTICATION ROUTES
        // ==========================================
        if (method === 'GET' && pathname === '/api/auth/me') {
            const session = getSessionFromCookie(req, USER_COOKIE_NAME, 'user');
            if (!session) {
                sendJson(res, 401, { authenticated: false, user: null });
                return;
            }
            const user = db.getUserById(session.userId);
            sendJson(res, 200, { authenticated: true, user });
            return;
        }

        if (method === 'POST' && pathname === '/api/auth/register') {
            const body = await readJsonBody(req);
            const user = db.registerLocalUser({
                name: body.name,
                email: body.email,
                password: body.password
            });
            const cookie = issueSessionCookie(
                USER_COOKIE_NAME,
                'user',
                user.id,
                user.email,
                USER_SESSION_TTL_MS
            );
            db.logActivity({
                action: 'user_registered',
                actor: user.email,
                target: 'users:' + user.id,
                details: 'Registered new account (' + user.name + ')'
            });
            sendJson(res, 201, { authenticated: true, user }, { 'Set-Cookie': cookie });
            return;
        }

        if (method === 'POST' && pathname === '/api/auth/login') {
            const limitKey = 'user:' + clientIp;
            const limit = checkRateLimit(limitKey);
            if (!limit.allowed) {
                sendJson(res, 429, {
                    error: `Too many failed attempts. Try again in ${limit.retrySeconds} seconds.`
                });
                return;
            }

            const body = await readJsonBody(req);
            let user;
            try {
                user = db.authenticateLocalUser({
                    email: body.email,
                    password: body.password
                });
            } catch (err) {
                if (err.statusCode === 401) {
                    recordFailedLogin(limitKey);
                    db.logActivity({
                        action: 'user_login_failed',
                        actor: typeof body.email === 'string' ? body.email.trim().toLowerCase() : 'unknown',
                        target: 'auth',
                        details: 'Failed sign-in attempt from ' + clientIp
                    });
                }
                throw err;
            }

            failedLoginMap.delete(limitKey);
            const cookie = issueSessionCookie(
                USER_COOKIE_NAME,
                'user',
                user.id,
                user.email,
                USER_SESSION_TTL_MS
            );
            db.logActivity({
                action: 'user_login',
                actor: user.email,
                target: 'users:' + user.id,
                details: 'Signed in from ' + clientIp
            });
            sendJson(res, 200, { authenticated: true, user }, { 'Set-Cookie': cookie });
            return;
        }

        if (method === 'POST' && pathname === '/api/auth/logout') {
            const session = getSessionFromCookie(req, USER_COOKIE_NAME, 'user');
            if (session) {
                db.deleteSession(session.tokenHash);
                db.logActivity({
                    action: 'user_logout',
                    actor: session.username,
                    target: 'users:' + session.userId,
                    details: 'Signed out'
                });
            }
            sendJson(
                res,
                200,
                { authenticated: false },
                { 'Set-Cookie': clearSessionCookie(USER_COOKIE_NAME) }
            );
            return;
        }

        // ==========================================
        // ADMIN AUTHENTICATION ROUTES
        // ==========================================
        if (method === 'GET' && pathname === '/api/admin/session') {
            const session = getSessionFromCookie(req, ADMIN_COOKIE_NAME, 'admin');
            sendJson(res, 200, {
                authenticated: Boolean(session),
                username: session ? session.username : null
            });
            return;
        }

        if (method === 'POST' && pathname === '/api/admin/login') {
            const limitKey = 'admin:' + clientIp;
            const limit = checkRateLimit(limitKey);
            if (!limit.allowed) {
                sendJson(res, 429, {
                    error: `Too many failed attempts. Try again in ${limit.retrySeconds} seconds.`
                });
                return;
            }

            const body = await readJsonBody(req);
            if (!verifyAdminPassword(body.username, body.password)) {
                recordFailedLogin(limitKey);
                db.logActivity({
                    action: 'admin_login_failed',
                    actor: typeof body.username === 'string' ? body.username.trim() : 'unknown',
                    target: 'admin',
                    details: 'Failed admin login from ' + clientIp
                });
                sendJson(res, 401, { error: 'Invalid admin username or password.' });
                return;
            }

            failedLoginMap.delete(limitKey);
            const cookie = issueSessionCookie(
                ADMIN_COOKIE_NAME,
                'admin',
                null,
                serverConfig.adminUsername,
                ADMIN_SESSION_TTL_MS
            );
            db.logActivity({
                action: 'admin_login',
                actor: serverConfig.adminUsername,
                target: 'admin',
                details: 'Admin signed in from ' + clientIp
            });
            sendJson(
                res,
                200,
                { authenticated: true, username: serverConfig.adminUsername },
                { 'Set-Cookie': cookie }
            );
            return;
        }

        if (method === 'POST' && pathname === '/api/admin/logout') {
            const session = getSessionFromCookie(req, ADMIN_COOKIE_NAME, 'admin');
            if (session) {
                db.deleteSession(session.tokenHash);
                db.logActivity({
                    action: 'admin_logout',
                    actor: session.username,
                    target: 'admin',
                    details: 'Admin signed out'
                });
            }
            sendJson(
                res,
                200,
                { authenticated: false },
                { 'Set-Cookie': clearSessionCookie(ADMIN_COOKIE_NAME) }
            );
            return;
        }

        // ==========================================
        // ADMIN-ONLY DATABASE MANAGEMENT ROUTES
        // ==========================================
        if (method === 'GET' && pathname === '/api/db') {
            if (!requireAdmin(req, res)) {
                return;
            }
            sendJson(res, 200, db.getRawTables());
            return;
        }

        if (method === 'DELETE' && pathname === '/api/admin/logs') {
            if (!requireAdmin(req, res)) {
                return;
            }
            sendJson(res, 200, db.clearActivityLogs());
            return;
        }

        const adminDelUserMatch = pathname.match(/^\/api\/admin\/users\/(\d+)$/);
        if (method === 'DELETE' && adminDelUserMatch) {
            const adminSession = requireAdmin(req, res);
            if (!adminSession) {
                return;
            }
            const deleted = db.adminDeleteUser(adminDelUserMatch[1]);
            db.logActivity({
                action: 'admin_user_deleted',
                actor: adminSession.username,
                target: 'users:' + deleted.id,
                details: 'Deleted user ' + deleted.email
            });
            sendJson(res, 200, deleted);
            return;
        }

        const adminDelPersonMatch = pathname.match(/^\/api\/admin\/people\/(\d+)$/);
        if (method === 'DELETE' && adminDelPersonMatch) {
            const adminSession = requireAdmin(req, res);
            if (!adminSession) {
                return;
            }
            const deleted = db.adminDeletePerson(adminDelPersonMatch[1]);
            db.logActivity({
                action: 'admin_person_deleted',
                actor: adminSession.username,
                target: 'people:' + deleted.id,
                details: 'Deleted person ' + deleted.name
            });
            sendJson(res, 200, deleted);
            return;
        }

        const adminDelTxMatch = pathname.match(/^\/api\/admin\/transactions\/(\d+)$/);
        if (method === 'DELETE' && adminDelTxMatch) {
            const adminSession = requireAdmin(req, res);
            if (!adminSession) {
                return;
            }
            const deleted = db.adminDeleteTransaction(adminDelTxMatch[1]);
            db.logActivity({
                action: 'admin_transaction_deleted',
                actor: adminSession.username,
                target: 'transactions:' + deleted.id,
                details: 'Deleted transaction #' + deleted.id
            });
            sendJson(res, 200, deleted);
            return;
        }

        if (method === 'POST' && pathname === '/api/reset') {
            const adminSession = requireAdmin(req, res);
            if (!adminSession) {
                return;
            }
            const result = db.resetDatabase();
            db.logActivity({
                action: 'database_reset',
                actor: adminSession.username,
                target: 'database',
                details: 'Cleared all users, people, and transactions'
            });
            sendJson(res, 200, result);
            return;
        }

        // ==========================================
        // USER-SCOPED APP API ROUTES (AUTHENTICATED ONLY)
        // ==========================================
        if (method === 'GET' && pathname === '/api/state') {
            const session = requireUser(req, res);
            if (!session) {
                return;
            }
            sendJson(res, 200, {
                user: db.getUserById(session.userId),
                people: db.getPeople(session.userId),
                transactions: db.getTransactions(session.userId)
            });
            return;
        }

        if (method === 'GET' && pathname === '/api/people') {
            const session = requireUser(req, res);
            if (!session) {
                return;
            }
            sendJson(res, 200, db.getPeople(session.userId));
            return;
        }

        if (method === 'POST' && pathname === '/api/people') {
            const session = requireUser(req, res);
            if (!session) {
                return;
            }
            const body = await readJsonBody(req);
            const person = db.addPerson(session.userId, body.name);
            db.logActivity({
                action: 'person_added',
                actor: session.username,
                target: 'people:' + person.id,
                details: 'Added person "' + person.name + '"'
            });
            sendJson(res, 201, person);
            return;
        }

        const deletePersonMatch = pathname.match(/^\/api\/people\/(\d+)$/);
        if (method === 'DELETE' && deletePersonMatch) {
            const session = requireUser(req, res);
            if (!session) {
                return;
            }
            const deleted = db.deletePerson(session.userId, deletePersonMatch[1]);
            db.logActivity({
                action: 'person_deleted',
                actor: session.username,
                target: 'people:' + deleted.id,
                details: 'Deleted person "' + deleted.name + '"'
            });
            sendJson(res, 200, deleted);
            return;
        }

        if (method === 'GET' && pathname === '/api/transactions') {
            const session = requireUser(req, res);
            if (!session) {
                return;
            }
            sendJson(res, 200, db.getTransactions(session.userId));
            return;
        }

        if (method === 'POST' && pathname === '/api/transactions') {
            const session = requireUser(req, res);
            if (!session) {
                return;
            }
            const body = await readJsonBody(req);
            const tx = db.addTransaction(session.userId, body);
            db.logActivity({
                action: 'transaction_added',
                actor: session.username,
                target: 'transactions:' + tx.id,
                details: tx.type + ' ₹' + tx.amount + ' (' + tx.details + ')'
            });
            sendJson(res, 201, tx);
            return;
        }

        const deleteTxMatch = pathname.match(/^\/api\/transactions\/(\d+)$/);
        if (method === 'DELETE' && deleteTxMatch) {
            const session = requireUser(req, res);
            if (!session) {
                return;
            }
            const deleted = db.deleteTransaction(session.userId, deleteTxMatch[1]);
            db.logActivity({
                action: 'transaction_deleted',
                actor: session.username,
                target: 'transactions:' + deleted.id,
                details: 'Deleted transaction #' + deleted.id
            });
            sendJson(res, 200, deleted);
            return;
        }

        // Unknown API route
        if (pathname.startsWith('/api/')) {
            sendJson(res, 404, { error: `Route not found: ${method} ${pathname}` });
            return;
        }

        // ==========================================
        // PAGE ROUTES
        // ==========================================
        if (method === 'GET' && pathname === '/script.js') {
            serveFile(res, FILES.script);
            return;
        }

        if (method === 'GET' && pathname === '/login') {
            if (getSessionFromCookie(req, USER_COOKIE_NAME, 'user')) {
                redirect(res, '/');
                return;
            }
            serveFile(res, FILES.login);
            return;
        }

        if (method === 'GET' && pathname === '/register') {
            if (getSessionFromCookie(req, USER_COOKIE_NAME, 'user')) {
                redirect(res, '/');
                return;
            }
            serveFile(res, FILES.register);
            return;
        }

        if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
            if (!getSessionFromCookie(req, USER_COOKIE_NAME, 'user')) {
                redirect(res, '/login');
                return;
            }
            serveFile(res, FILES.app);
            return;
        }

        if (method === 'GET' && pathname === '/db') {
            redirect(res, '/admin');
            return;
        }

        if (method === 'GET' && pathname === '/admin') {
            serveFile(res, FILES.admin);
            return;
        }

        sendJson(res, 404, { error: 'Not found.' });
    } catch (err) {
        const statusCode = Number.isInteger(err.statusCode) ? err.statusCode : 500;
        if (statusCode >= 500) {
            console.error('Server error:', err);
        }
        sendJson(res, statusCode, {
            error: statusCode >= 500 ? 'Internal server error.' : err.message
        });
    }
});

module.exports = handler;

// Keep the original local development workflow unchanged.
if (require.main === module) {
    const server = http.createServer(handler);

    function shutdown() {
        console.log('\nShutting down server...');
        server.close(() => {
            db.close();
            process.exit(0);
        });
    }

    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);

    server.listen(PORT, HOST, () => {
        console.log(`Trip Expense & Settlement Manager running at http://${HOST}:${PORT}`);
        console.log(`Login Page: http://${HOST}:${PORT}/login`);
        console.log(`Register Page: http://${HOST}:${PORT}/register`);
        console.log(`Admin Database Console: http://${HOST}:${PORT}/admin`);
    });
}
