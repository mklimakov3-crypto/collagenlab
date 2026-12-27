import test from 'node:test';
import assert from 'node:assert/strict';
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

test('normalizes and validates registration identifiers', () => {
    assert.equal(normalizeEmail('  Person@Example.com '), 'person@example.com');
    assert.equal(isValidEmail('person@example.com'), true);
    assert.equal(isValidEmail('not-an-email'), false);
    assert.equal(normalizeUsername('  New.User_1 '), 'new.user_1');
    assert.equal(isValidUsername('new.user_1'), true);
    assert.equal(isValidUsername('x'), false);
    assert.equal(isValidUsername('bad name'), false);
});

test('generates six-digit codes and compares their keyed hashes safely', () => {
    const code = generateVerificationCode();
    assert.match(code, /^\d{6}$/);
    const digest = hashVerificationCode('person@example.com', code, 'test-secret');
    assert.equal(equalHexDigest(digest, hashVerificationCode('person@example.com', code, 'test-secret')), true);
    assert.equal(equalHexDigest(digest, hashVerificationCode('person@example.com', '000000', 'test-secret')), false);
    assert.equal(equalHexDigest(digest, 'invalid'), false);
});

test('password hashes verify only the original password', async () => {
    const password = await hashPassword('a long test password');
    assert.equal(await verifyPassword('a long test password', password.salt, password.hash), true);
    assert.equal(await verifyPassword('wrong password', password.salt, password.hash), false);
});
