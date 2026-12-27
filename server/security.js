import { createHmac, randomInt, randomBytes, scrypt, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';

const scryptAsync = promisify(scrypt);

export function normalizeEmail(value) {
    return String(value || '').trim().toLowerCase();
}

export function isValidEmail(email) {
    return email.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email);
}

export function normalizeUsername(value) {
    return String(value || '').trim().toLowerCase();
}

export function isValidUsername(username) {
    return /^[a-z0-9._-]{3,32}$/.test(username);
}

export function generateVerificationCode() {
    return String(randomInt(100000, 1000000));
}

export function hashVerificationCode(email, code, secret) {
    return createHmac('sha256', secret).update(`${email}:${code}`).digest('hex');
}

export function equalHexDigest(left, right) {
    if (!/^[a-f0-9]{64}$/i.test(left || '') || !/^[a-f0-9]{64}$/i.test(right || '')) return false;
    return timingSafeEqual(Buffer.from(left, 'hex'), Buffer.from(right, 'hex'));
}

export async function hashPassword(password, salt = randomBytes(16).toString('hex')) {
    const derived = await scryptAsync(password, salt, 64, { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
    return { salt, hash: derived.toString('hex') };
}

export async function verifyPassword(password, salt, hash) {
    if (!/^[a-f0-9]{32}$/i.test(salt || '') || !/^[a-f0-9]{128}$/i.test(hash || '')) return false;
    const derived = await scryptAsync(password, salt, 64, { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
    return timingSafeEqual(derived, Buffer.from(hash, 'hex'));
}
