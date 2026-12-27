import { createServer } from 'node:http';
import { createHash, randomBytes } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import pg from 'pg';
import {
    equalHexDigest,
    generateVerificationCode,
    hashPassword,
    hashVerificationCode,
    isValidEmail,
    isValidUsername,
    normalizeEmail,
    normalizeUsername,
    verifyPassword
} from './security.js';

const { Pool } = pg;
const pool = new Pool({ connectionString: process.env.DATABASE_URL, max: 10 });
const CODE_TTL_MS = 10 * 60 * 1000;
const CODE_RESEND_MS = 60 * 1000;
const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const MAX_BODY_BYTES = 16 * 1024;
const SESSION_COOKIE = 'collagenlab_session';
const EMPTY_PASSWORD_SALT = '00000000000000000000000000000000';
let config;

class HttpError extends Error {
    constructor(status, message) {
        super(message);
        this.status = status;
    }
}

function loadConfig() {
    const required = ['DATABASE_URL', 'RESEND_API_KEY', 'EMAIL_FROM', 'OTP_HMAC_SECRET', 'FRONTEND_ORIGINS'];
    const missing = required.filter(key => !process.env[key]);
    if (missing.length) throw new Error(`Missing required environment variables: ${missing.join(', ')}`);
    if (process.env.OTP_HMAC_SECRET.length < 64) throw new Error('OTP_HMAC_SECRET must contain at least 64 characters');
    return {
        resendApiKey: process.env.RESEND_API_KEY,
        emailFrom: process.env.EMAIL_FROM,
        otpHmacSecret: process.env.OTP_HMAC_SECRET,
        origins: new Set(process.env.FRONTEND_ORIGINS.split(',').map(origin => origin.trim()).filter(Boolean)),
        secureCookies: process.env.NODE_ENV === 'production'
    };
}

function sendJson(res, status, data, headers = {}) {
    res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', ...headers });
    res.end(JSON.stringify(data));
}

function applyCors(req, res) {
    const origin = req.headers.origin;
    if (!origin || !config.origins.has(origin)) return false;
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Access-Control-Allow-Credentials', 'true');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    res.setHeader('Vary', 'Origin');
    return true;
}

async function readJson(req) {
    if (!String(req.headers['content-type'] || '').toLowerCase().startsWith('application/json')) {
        throw new HttpError(415, 'Ожидался JSON-запрос.');
    }
    const chunks = [];
    let size = 0;
    for await (const chunk of req) {
        size += chunk.length;
        if (size > MAX_BODY_BYTES) throw new HttpError(413, 'Запрос слишком большой.');
        chunks.push(chunk);
    }
    try {
        return JSON.parse(Buffer.concat(chunks).toString('utf8'));
    } catch {
        throw new HttpError(400, 'Не удалось прочитать запрос.');
    }
}

function validateRegistration(body) {
    const email = normalizeEmail(body.email);
    const username = normalizeUsername(body.username);
    const password = String(body.password || '');
    const code = String(body.code || '').trim();
    if (!isValidEmail(email)) throw new HttpError(400, 'Введите корректный адрес почты.');
    if (!isValidUsername(username)) throw new HttpError(400, 'Логин: от 3 до 32 символов, латинские буквы, цифры, точка, дефис или подчёркивание.');
    if (password.length < 8 || password.length > 128) throw new HttpError(400, 'Пароль должен содержать от 8 до 128 символов.');
    if (!/^\d{6}$/.test(code)) throw new HttpError(400, 'Введите шестизначный код из письма.');
    return { email, username, password, code };
}

function validateLogin(body) {
    const identifier = String(body.identifier || '').trim().toLowerCase();
    const password = String(body.password || '');
    if (!identifier || identifier.length > 254 || !password || password.length > 128) {
        throw new HttpError(400, 'Введите логин или почту и пароль.');
    }
    return { identifier, password };
}

function hashSessionToken(token) {
    return createHash('sha256').update(token).digest('hex');
}

function parseCookies(header = '') {
    return Object.fromEntries(header.split(';').map(part => {
        const index = part.indexOf('=');
        if (index < 0) return ['', ''];
        return [part.slice(0, index).trim(), part.slice(index + 1).trim()];
    }).filter(([key]) => key));
}

function sessionCookie(token, secure) {
    return `${SESSION_COOKIE}=${encodeURIComponent(token)}; Path=/api/auth; HttpOnly; SameSite=Lax; Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}${secure ? '; Secure' : ''}`;
}

function clearSessionCookie(secure) {
    return `${SESSION_COOKIE}=; Path=/api/auth; HttpOnly; SameSite=Lax; Max-Age=0${secure ? '; Secure' : ''}`;
}

async function sendVerificationEmail(email, code) {
    const response = await fetch('https://api.resend.com/emails', {
        method: 'POST',
        headers: {
            Authorization: `Bearer ${config.resendApiKey}`,
            'Content-Type': 'application/json'
        },
        body: JSON.stringify({
            from: config.emailFrom,
            to: [email],
            subject: 'Код регистрации CollagenLab',
            text: `Код подтверждения CollagenLab: ${code}\n\nКод действует 10 минут. Если вы не запрашивали регистрацию, проигнорируйте это письмо.`,
            html: `<p>Код подтверждения CollagenLab:</p><p style="font-size:28px;font-weight:700;letter-spacing:6px">${code}</p><p>Код действует 10 минут. Если вы не запрашивали регистрацию, проигнорируйте это письмо.</p>`
        }),
        signal: AbortSignal.timeout(10000)
    });
    if (!response.ok) {
        console.error('Resend rejected an email request with status', response.status);
        throw new HttpError(502, 'Не удалось отправить письмо. Попробуйте позже.');
    }
}

async function requestVerificationCode(email) {
    const client = await pool.connect();
    let shouldSend = false;
    const code = generateVerificationCode();
    const codeHash = hashVerificationCode(email, code, config.otpHmacSecret);
    try {
        await client.query('BEGIN');
        await client.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 0))', [email]);
        const existingUser = await client.query('SELECT 1 FROM users WHERE email = $1', [email]);
        if (existingUser.rowCount === 0) {
            const previous = await client.query(
                'SELECT last_sent_at FROM email_verification_codes WHERE email = $1 FOR UPDATE',
                [email]
            );
            if (previous.rowCount && Date.now() - new Date(previous.rows[0].last_sent_at).getTime() < CODE_RESEND_MS) {
                throw new HttpError(429, 'Подождите минуту перед повторной отправкой кода.');
            }
            await client.query(
                `INSERT INTO email_verification_codes (email, code_hash, expires_at, attempts, last_sent_at)
                 VALUES ($1, $2, NOW() + INTERVAL '10 minutes', 0, NOW())
                 ON CONFLICT (email) DO UPDATE SET
                    code_hash = EXCLUDED.code_hash,
                    expires_at = EXCLUDED.expires_at,
                    attempts = 0,
                    last_sent_at = EXCLUDED.last_sent_at`,
                [email, codeHash]
            );
            shouldSend = true;
        }
        await client.query('COMMIT');
    } catch (error) {
        await client.query('ROLLBACK');
        throw error;
    } finally {
        client.release();
    }

    if (shouldSend) {
        try {
            await sendVerificationEmail(email, code);
        } catch (error) {
            await pool.query(
                'UPDATE email_verification_codes SET code_hash = NULL, expires_at = NULL WHERE email = $1 AND code_hash = $2',
                [email, codeHash]
            );
            throw error;
        }
    }
}

async function createSession(client, userId) {
    const token = randomBytes(32).toString('base64url');
    const expiresAt = new Date(Date.now() + SESSION_TTL_MS);
    await client.query(
        'INSERT INTO auth_sessions (token_hash, user_id, expires_at) VALUES ($1, $2, $3)',
        [hashSessionToken(token), userId, expiresAt]
    );
    return token;
}

async function registerAccount(registration) {
    const client = await pool.connect();
    let transactionOpen = false;
    let invalidCode = false;
    let result;
    try {
        await client.query('BEGIN');
        transactionOpen = true;
        const verification = await client.query(
            `SELECT code_hash, expires_at, attempts FROM email_verification_codes
             WHERE email = $1 FOR UPDATE`,
            [registration.email]
        );
        const record = verification.rows[0];
        const expected = record && record.code_hash;
        const submitted = hashVerificationCode(registration.email, registration.code, config.otpHmacSecret);
        const valid = Boolean(record && expected && record.attempts < 5
            && new Date(record.expires_at).getTime() > Date.now()
            && equalHexDigest(expected, submitted));
        if (!valid) {
            if (record && expected && record.attempts < 5) {
                await client.query(
                    `UPDATE email_verification_codes SET attempts = attempts + 1,
                     code_hash = CASE WHEN attempts + 1 >= 5 THEN NULL ELSE code_hash END
                     WHERE email = $1`,
                    [registration.email]
                );
            }
            await client.query('COMMIT');
            transactionOpen = false;
            invalidCode = true;
        } else {
            const password = await hashPassword(registration.password);
            const inserted = await client.query(
                `INSERT INTO users (username, email, password_salt, password_hash)
                 VALUES ($1, $2, $3, $4) RETURNING id, username, email`,
                [registration.username, registration.email, password.salt, password.hash]
            );
            const user = inserted.rows[0];
            const token = await createSession(client, user.id);
            await client.query('DELETE FROM email_verification_codes WHERE email = $1', [registration.email]);
            await client.query('COMMIT');
            transactionOpen = false;
            result = { user, token };
        }
    } catch (error) {
        if (transactionOpen) await client.query('ROLLBACK');
        if (error.code === '23505') throw new HttpError(409, 'Такой логин или почта уже зарегистрированы.');
        throw error;
    } finally {
        client.release();
    }
    if (invalidCode) throw new HttpError(400, 'Код неверный или устарел. Запросите новый код и попробуйте ещё раз.');
    return result;
}

async function loginAccount(identifier, password) {
    const result = await pool.query(
        `SELECT id, username, email, password_salt, password_hash FROM users
         WHERE email = $1 OR username = $1 LIMIT 1`,
        [identifier]
    );
    const user = result.rows[0];
    if (!user) {
        await hashPassword(password, EMPTY_PASSWORD_SALT);
        throw new HttpError(401, 'Неверный логин, почта или пароль.');
    }
    if (!await verifyPassword(password, user.password_salt, user.password_hash)) {
        throw new HttpError(401, 'Неверный логин, почта или пароль.');
    }
    const client = await pool.connect();
    try {
        await client.query('BEGIN');
        const token = await createSession(client, user.id);
        await client.query('COMMIT');
        return { user: { username: user.username, email: user.email }, token };
    } catch (error) {
        await client.query('ROLLBACK');
        throw error;
    } finally {
        client.release();
    }
}

async function currentSession(req) {
    const token = parseCookies(req.headers.cookie)[SESSION_COOKIE];
    if (!token) return null;
    const result = await pool.query(
        `SELECT u.username, u.email FROM auth_sessions s JOIN users u ON u.id = s.user_id
         WHERE s.token_hash = $1 AND s.expires_at > NOW()`,
        [hashSessionToken(token)]
    );
    return result.rows[0] || null;
}

async function logoutSession(req) {
    const token = parseCookies(req.headers.cookie)[SESSION_COOKIE];
    if (!token) return;
    await pool.query('DELETE FROM auth_sessions WHERE token_hash = $1', [hashSessionToken(token)]);
}

async function handleRequest(req, res) {
    const url = new URL(req.url, 'http://localhost');
    if (req.method === 'GET' && url.pathname === '/healthz') {
        try {
            await pool.query('SELECT 1');
            return sendJson(res, 200, { status: 'ok' });
        } catch {
            return sendJson(res, 503, { status: 'unavailable' });
        }
    }
    if (!applyCors(req, res)) return sendJson(res, 403, { error: 'Origin is not allowed.' });
    if (req.method === 'OPTIONS') {
        res.writeHead(204);
        return res.end();
    }

    if (req.method === 'POST' && url.pathname === '/api/auth/register/request-code') {
        const email = normalizeEmail((await readJson(req)).email);
        if (!isValidEmail(email)) throw new HttpError(400, 'Введите корректный адрес почты.');
        await requestVerificationCode(email);
        return sendJson(res, 200, { message: 'Если адрес можно зарегистрировать, мы отправили на него код.' });
    }
    if (req.method === 'POST' && url.pathname === '/api/auth/register/verify-code') {
        const registration = validateRegistration(await readJson(req));
        const result = await registerAccount(registration);
        return sendJson(res, 201, { user: result.user }, { 'Set-Cookie': sessionCookie(result.token, config.secureCookies) });
    }
    if (req.method === 'POST' && url.pathname === '/api/auth/login') {
        const credentials = validateLogin(await readJson(req));
        const result = await loginAccount(credentials.identifier, credentials.password);
        return sendJson(res, 200, { user: result.user }, { 'Set-Cookie': sessionCookie(result.token, config.secureCookies) });
    }
    if (req.method === 'GET' && url.pathname === '/api/auth/session') {
        const user = await currentSession(req);
        if (!user) throw new HttpError(401, 'Сессия истекла. Войдите снова.');
        return sendJson(res, 200, { user });
    }
    if (req.method === 'POST' && url.pathname === '/api/auth/logout') {
        await logoutSession(req);
        return sendJson(res, 200, { ok: true }, { 'Set-Cookie': clearSessionCookie(config.secureCookies) });
    }
    return sendJson(res, 404, { error: 'Маршрут не найден.' });
}

async function start() {
    config = loadConfig();
    const schema = await readFile(new URL('./schema.sql', import.meta.url), 'utf8');
    await pool.query(schema);
    await pool.query('DELETE FROM auth_sessions WHERE expires_at <= NOW()');
    const server = createServer((req, res) => {
        handleRequest(req, res).catch(error => {
            if (error instanceof HttpError) return sendJson(res, error.status, { error: error.message });
            console.error('Authentication request failed:', error.message);
            return sendJson(res, 500, { error: 'Не удалось выполнить запрос. Попробуйте позже.' });
        });
    });
    const port = Number(process.env.PORT) || 3000;
    server.listen(port, '0.0.0.0', () => console.log(`CollagenLab auth API listening on ${port}`));
    const shutdown = () => server.close(async () => {
        await pool.end();
        process.exit(0);
    });
    process.on('SIGTERM', shutdown);
    process.on('SIGINT', shutdown);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
    start().catch(error => {
        console.error('Could not start authentication API:', error.message);
        process.exitCode = 1;
    });
}
