import { createHmac, randomBytes, randomUUID, scryptSync, timingSafeEqual, createHash, randomInt } from 'node:crypto';

const SECRET = process.env.AUTH_SECRET || '';
if (SECRET.length < 32) {
  console.error('[FATAL] AUTH_SECRET belum diset atau kurang dari 32 karakter. Lihat server/.env.example.');
  process.exit(1);
}

/** Hash password dengan scrypt + salt acak. Format: scrypt$N$saltHex$hashHex */
export function hashPassword(password) {
  const salt = randomBytes(16);
  const hash = scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 });
  return `scrypt$16384$${salt.toString('hex')}$${hash.toString('hex')}`;
}

export function verifyPassword(password, stored) {
  const [scheme, n, saltHex, hashHex] = String(stored).split('$');
  if (scheme !== 'scrypt') return false;
  const expected = Buffer.from(hashHex, 'hex');
  const actual = scryptSync(password, Buffer.from(saltHex, 'hex'), expected.length, { N: Number(n), r: 8, p: 1 });
  return expected.length === actual.length && timingSafeEqual(expected, actual);
}

export function sha256(value) {
  return createHash('sha256').update(String(value)).digest('hex');
}

export function newId(prefix) {
  return `${prefix}_${randomUUID().replace(/-/g, '').slice(0, 16)}`;
}

export function newOtp() {
  return String(randomInt(100000, 1000000));
}

const TOKEN_TTL = 30 * 24 * 3600_000;

/** Token sesi HMAC-SHA256: base64url(payload).base64url(sig) */
export function signToken(payload) {
  const body = Buffer.from(JSON.stringify({ ...payload, exp: Date.now() + TOKEN_TTL })).toString('base64url');
  const sig = createHmac('sha256', SECRET).update(body).digest('base64url');
  return `${body}.${sig}`;
}

export function verifyToken(token) {
  if (!token || !token.includes('.')) return null;
  const [body, sig] = token.split('.');
  const expected = createHmac('sha256', SECRET).update(body).digest('base64url');
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !timingSafeEqual(a, b)) return null;
  try {
    const payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    if (!payload.exp || payload.exp < Date.now()) return null;
    return payload;
  } catch {
    return null;
  }
}

export function validateEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(email || '').trim().toLowerCase());
}

export function validatePhone(phone) {
  return /^[0-9]{9,15}$/.test(String(phone || '').replace(/[\s-]/g, ''));
}

export function normalizePhone(phone) {
  return String(phone || '').replace(/[\s-]/g, '').replace(/^\+62/, '0').replace(/^62/, '0');
}
