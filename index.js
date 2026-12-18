/**
 * Server pusat Seliho Kayo — Node >= 22.5, tanpa dependensi eksternal.
 * Jalankan: npm start (di folder server/), setelah mengisi .env sesuai .env.example.
 *
 * Integrasi yang membutuhkan kredensial (ditandai jujur lewat /api/config):
 *  - QRIS resmi: MIDTRANS_SERVER_KEY + MIDTRANS_CLIENT_KEY
 *  - OTP email + lupa password: RESEND_API_KEY + EMAIL_FROM
 *  - Sinkronisasi multiperangkat & foto server: aktif otomatis saat server ini berjalan + AUTH_SECRET
 */
import http from 'node:http';
import { createHmac, createSign, timingSafeEqual, randomUUID } from 'node:crypto';
import { writeFileSync, readFileSync, existsSync } from 'node:fs';
import path from 'node:path';
import { db, DATA_DIR } from './db.js';
import {
  hashPassword, verifyPassword, sha256, newId, newOtp, signToken, verifyToken,
  validateEmail, validatePhone, normalizePhone,
} from './auth.js';

const PORT = Number(process.env.PORT || 8787);
const PUBLIC_URL = (process.env.PUBLIC_URL || `http://localhost:${PORT}`).replace(/\/$/, '');
const MIDTRANS_KEY = process.env.MIDTRANS_SERVER_KEY || '';
const MIDTRANS_CLIENT = process.env.MIDTRANS_CLIENT_KEY || '';
const MIDTRANS_PROD = process.env.MIDTRANS_IS_PRODUCTION === 'true';
const MIDTRANS_API = MIDTRANS_PROD ? 'https://api.midtrans.com' : 'https://api.sandbox.midtrans.com';
const RESEND_KEY = process.env.RESEND_API_KEY || '';
const EMAIL_FROM = process.env.EMAIL_FROM || 'Seliho Kayo <onboarding@resend.dev>';
const SNAP_URL = MIDTRANS_PROD ? 'https://app.midtrans.com/snap/snap.js' : 'https://app.sandbox.midtrans.com/snap/snap.js';

const MERCHANT_NAME = process.env.MIDTRANS_MERCHANT_NAME || 'Seliho Kayo';
const qrisActive = () => Boolean(MIDTRANS_KEY && MIDTRANS_CLIENT);
const SMS_URL = process.env.SMS_API_URL || '';
const SMS_KEY = process.env.SMS_API_KEY || '';
const smsActive = () => Boolean(SMS_URL && SMS_KEY);
const PUSH_RAW = process.env.FIREBASE_SERVICE_ACCOUNT || '';
let FIREBASE = null;
try {
  if (PUSH_RAW.trim()) {
    const txt = PUSH_RAW.trim().startsWith('{') ? PUSH_RAW : readFileSync(PUSH_RAW, 'utf8');
    FIREBASE = JSON.parse(txt);
  }
} catch { FIREBASE = null; }
const pushActive = () => Boolean(FIREBASE?.client_email && FIREBASE?.private_key && FIREBASE?.project_id);
const config = () => ({
  qrisActive: qrisActive(),
  qrisEnabled: qrisActive(),
  provider: qrisActive() ? 'midtrans' : null,
  qrisSandbox: !MIDTRANS_PROD,
  midtransClientKey: qrisActive() ? MIDTRANS_CLIENT : '',
  merchantName: MERCHANT_NAME,
  snapUrl: SNAP_URL,
  otpActive: Boolean(RESEND_KEY),
  emailOtpEnabled: Boolean(RESEND_KEY),
  smsOtpEnabled: smsActive(),
  pushEnabled: pushActive(),
  refundEnabled: qrisActive(),
  syncActive: true,
  serverTime: Date.now(),
});

const RATE_LIMITS = new Map();
function rateLimit(key, limit, windowMs) {
  const now = Date.now();
  let arr = RATE_LIMITS.get(key);
  if (!arr || arr.length === 0 || now - arr[0].t > windowMs) arr = [];
  arr = arr.filter((x) => now - x.t < windowMs);
  if (arr.length >= limit) return false;
  arr.push({ t: now });
  RATE_LIMITS.set(key, arr);
  return true;
}
function clientIp(req) {
  const xf = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  return xf || req.socket?.remoteAddress || 'unknown';
}

const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(self), geolocation=(self)',
};

const json = (res, status, data) => {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Access-Control-Allow-Methods': 'GET, POST, PUT, OPTIONS',
    'Cache-Control': 'no-store',
    ...SECURITY_HEADERS,
  });
  res.end(body);
};

const readBody = (req, limit = 2 * 1024 * 1024) =>
  new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > limit) { reject(new Error('payload_too_large')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {}); }
      catch { reject(new Error('invalid_json')); }
    });
    req.on('error', reject);
  });

function authUser(req) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  const payload = verifyToken(token);
  if (!payload) return null;
  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(payload.uid);
  if (!user || user.status === 'banned') return null;
  return user;
}

const publicUser = (u) => ({
  id: u.id, name: u.name, email: u.email, phone: u.phone, kecamatan: u.kecamatan, role: u.role,
  status: u.status, emailVerified: !!u.email_verified, phoneVerified: !!u.phone_verified, avatarUrl: u.avatar_url || null,
});

/** Throttle login: 5 percobaan gagal -> kunci 15 menit. */
function checkThrottle(identifier) {
  const row = db.prepare('SELECT * FROM login_attempts WHERE identifier = ?').get(identifier);
  if (row && row.locked_until > Date.now()) {
    return { locked: true, retryInSec: Math.ceil((row.locked_until - Date.now()) / 1000) };
  }
  return { locked: false };
}
function recordFail(identifier) {
  const row = db.prepare('SELECT * FROM login_attempts WHERE identifier = ?').get(identifier);
  const fails = (row?.fails ?? 0) + 1;
  const lockedUntil = fails >= 5 ? Date.now() + 15 * 60_000 : 0;
  db.prepare(`INSERT INTO login_attempts (identifier, fails, locked_until) VALUES (?, ?, ?)
    ON CONFLICT(identifier) DO UPDATE SET fails = excluded.fails, locked_until = excluded.locked_until`).run(identifier, fails >= 5 ? 0 : fails, lockedUntil);
}
function clearFails(identifier) {
  db.prepare('DELETE FROM login_attempts WHERE identifier = ?').run(identifier);
}

async function sendEmailOtp(to, code, purpose) {
  if (!RESEND_KEY) return { ok: false, error: 'email_not_configured' };
  const subject = purpose === 'reset' ? 'Kode Reset Password Seliho Kayo' : 'Kode Verifikasi Seliho Kayo';
  const html = `<div style="font-family:sans-serif"><h2>${subject}</h2><p>Kode OTP Anda:</p><p style="font-size:32px;font-weight:700;letter-spacing:8px">${code}</p><p>Kode berlaku 10 menit. Jangan berikan kode ini kepada siapa pun.</p></div>`;
  try {
    const r = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: { Authorization: `Bearer ${RESEND_KEY}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ from: EMAIL_FROM, to: [to], subject, html }),
    });
    if (!r.ok) return { ok: false, error: 'email_send_failed' };
    return { ok: true };
  } catch {
    return { ok: false, error: 'email_send_failed' };
  }
}

async function midtransCharge(orderId, amount) {
  const res = await fetch(`${MIDTRANS_API}/v2/charge`, {
    method: 'POST',
    headers: {
      Authorization: `Basic ${Buffer.from(`${MIDTRANS_KEY}:`).toString('base64')}`,
      'Content-Type': 'application/json',
      Accept: 'application/json',
    },
    body: JSON.stringify({
      payment_type: 'qris',
      transaction_details: { order_id: orderId, gross_amount: amount },
      qris: { acquirer: 'gopay' },
      custom_expiry: { expiry_duration: 15, unit: 'minute' },
    }),
  });
  return { ok: res.ok, status: res.status, data: await res.json().catch(() => ({})) };
}

function updatePaymentFromGateway(orderId, status, extra = {}) {
  const pay = db.prepare('SELECT * FROM payments WHERE order_id = ? ORDER BY created_at DESC LIMIT 1').get(orderId);
  if (!pay) return null;
  let next = pay.status;
  const s = String(status || '').toLowerCase();
  if (['capture', 'settlement'].includes(s)) next = 'paid';
  else if (['deny', 'failure'].includes(s)) next = 'failed';
  else if (s === 'cancel') next = 'cancelled';
  else if (s === 'expire') next = 'expired';
  else if (s === 'pending') next = 'pending';
  // Idempoten: status final tidak kembali ke pending; paid tidak ditimpa selain refund.
  const finalStates = ['paid', 'failed', 'expired', 'cancelled', 'refunded'];
  if (finalStates.includes(pay.status) && next !== pay.status) {
    if (!(pay.status === 'paid' && s === 'refund')) return pay;
  }
  if (next === pay.status) return pay;
  const now = Date.now();
  db.prepare('UPDATE payments SET status = ?, updated_at = ?, raw = ? WHERE id = ?').run(next, now, JSON.stringify(extra.raw ?? {}), pay.id);
  return { ...pay, status: next, updated_at: now };
}

/* ---------------- FCM push (butuh FIREBASE_SERVICE_ACCOUNT) ---------------- */
let googleToken = { value: '', exp: 0 };
async function getGoogleAccessToken() {
  if (googleToken.value && googleToken.exp > Date.now() + 60_000) return googleToken.value;
  const now = Math.floor(Date.now() / 1000);
  const header = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })).toString('base64url');
  const claim = Buffer.from(JSON.stringify({
    iss: FIREBASE.client_email,
    scope: 'https://www.googleapis.com/auth/firebase.messaging',
    aud: 'https://oauth2.googleapis.com/token',
    iat: now, exp: now + 3600,
  })).toString('base64url');
  const unsigned = `${header}.${claim}`;
  const signer = createSign('RSA-SHA256');
  signer.update(unsigned);
  signer.end();
  const sig = signer.sign(FIREBASE.private_key, 'base64url');
  const res = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=${unsigned}.${sig}`,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.access_token) throw new Error('google_token_failed');
  googleToken = { value: data.access_token, exp: Date.now() + Number(data.expires_in || 3600) * 1000 };
  return googleToken.value;
}
async function sendFcm(token, title, body, data = {}) {
  if (!pushActive() || !token) return false;
  try {
    const access = await getGoogleAccessToken();
    const res = await fetch(`https://fcm.googleapis.com/v1/projects/${FIREBASE.project_id}/messages:send`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${access}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        message: {
          token,
          notification: { title, body },
          data: Object.fromEntries(Object.entries(data).map(([k, v]) => [k, String(v ?? '')])),
          android: { priority: 'HIGH', notification: { channel_id: 'seliho_default' } },
        },
      }),
    });
    return res.ok;
  } catch { return false; }
}
async function sendSmsOtp(phone, code) {
  if (!smsActive()) return { ok: false, error: 'sms_not_configured' };
  try {
    const r = await fetch(SMS_URL, {
      method: 'POST',
      headers: { Authorization: `Bearer ${SMS_KEY}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ to: phone, message: `Kode OTP Seliho Kayo: ${code}. Berlaku 10 menit. Jangan berikan kode ini kepada siapa pun.` }),
    });
    return r.ok ? { ok: true } : { ok: false, error: 'sms_send_failed' };
  } catch { return { ok: false, error: 'sms_send_failed' }; }
}

/* ---------------- Otorisasi snapshot (server yang menentukan izin) ---------------- */
const DATA_KEYS = ['users', 'stores', 'products', 'posts', 'orders', 'payments', 'reports', 'bugs', 'appeals', 'activityLog', 'notifications', 'chats', 'addresses', 'history', 'carts'];
const EMPTY_STATE = () => ({ users: [], stores: [], products: [], posts: [], orders: [], payments: [], reports: [], bugs: [], appeals: [], activityLog: [], notifications: [], chats: [], addresses: [], history: [], carts: {} });

function visibleSnapshot(full, u) {
  const s = full || EMPTY_STATE();
  if (u.role === 'admin') {
    return { users: (s.users || []).map((x) => ({ ...x, passwordHash: '' })), stores: s.stores || [], products: s.products || [], posts: s.posts || [], orders: s.orders || [], payments: s.payments || [], reports: s.reports || [], bugs: s.bugs || [], appeals: s.appeals || [], activityLog: s.activityLog || [], notifications: s.notifications || [], chats: s.chats || [], addresses: s.addresses || [], history: s.history || [], carts: s.carts || {} };
  }
  const stores = s.stores || [];
  const myStoreIds = new Set(stores.filter((x) => x.ownerId === u.id).map((x) => x.id));
  const orders = (s.orders || []).filter((o) => o.buyerId === u.id || myStoreIds.has(o.storeId));
  const orderIds = new Set(orders.map((o) => o.id));
  const chats = (s.chats || []).filter((m) => m.buyerId === u.id || myStoreIds.has(m.storeId));
  const counterpart = new Set();
  for (const o of orders) {
    if (o.buyerId === u.id) { const st = stores.find((x) => x.id === o.storeId); if (st) counterpart.add(st.ownerId); }
    else counterpart.add(o.buyerId);
  }
  for (const m of chats) {
    if (m.buyerId === u.id) { const st = stores.find((x) => x.id === m.storeId); if (st) counterpart.add(st.ownerId); }
    else counterpart.add(m.buyerId);
  }
  const users = (s.users || []).map((x) => {
    const base = { ...x, passwordHash: '' };
    if (x.id === u.id || counterpart.has(x.id)) return base;
    return { id: x.id, name: x.name, avatar: x.avatar, role: x.role, status: x.status, joinedAt: x.joinedAt, kecamatan: x.kecamatan, storeId: x.storeId, blockedIds: [], favoriteStores: [], favoriteProducts: [], favoritePosts: [], notifPrefs: { orders: true, promo: true, chat: true } };
  });
  return {
    users,
    stores,
    products: s.products || [],
    posts: s.posts || [],
    orders,
    payments: (s.payments || []).filter((p) => orderIds.has(p.orderId)),
    reports: (s.reports || []).filter((r) => r.reporterId === u.id),
    bugs: (s.bugs || []).filter((b) => b.userId === u.id),
    appeals: (s.appeals || []).filter((a) => a.userId === u.id),
    activityLog: [],
    notifications: (s.notifications || []).filter((n) => n.userId === u.id),
    chats,
    addresses: (s.addresses || []).filter((a) => a.userId === u.id),
    history: (s.history || []).filter((h) => h.userId === u.id),
    carts: s.carts && s.carts[u.id] ? { [u.id]: s.carts[u.id] } : {},
  };
}

function normalizeIncoming(fullPrev, vis, incoming, u) {
  const out = { ...(incoming || {}) };
  if (!out || typeof out !== 'object') return out;
  if (u.role !== 'admin') {
    // kanonisasi pengguna lain ke versi server agar perangkat lama tidak menimpa data orang lain
    if (Array.isArray(out.users)) {
      const visById = new Map((vis.users || []).map((x) => [x.id, x]));
      const prevById = new Map((fullPrev.users || []).map((x) => [x.id, x]));
      out.users = out.users.map((x) => {
        if (x.id === u.id) return x;
        if (visById.has(x.id)) return visById.get(x.id);
        return x;
      });
      // buang entri pengguna yang tidak ada di server (data lama)
      out.users = out.users.filter((x) => x.id === u.id || prevById.has(x.id));
    }
    // koleksi terfilter: abaikan entri data lama yang tidak terlihat pengguna ini
    for (const col of ['orders', 'payments', 'notifications', 'chats', 'addresses', 'history', 'reports', 'bugs', 'appeals']) {
      if (!Array.isArray(out[col])) continue;
      const prevIds = new Set((fullPrev[col] || []).map((x) => x.id));
      const visIds = new Set((vis[col] || []).map((x) => x.id));
      out[col] = out[col].filter((x) => visIds.has(x.id) || !prevIds.has(x.id));
    }
    out.activityLog = vis.activityLog || [];
    out.carts = out.carts && Object.prototype.hasOwnProperty.call(out.carts, u.id) ? { [u.id]: out.carts[u.id] } : {};
  }
  return out;
}

function mergeSnapshot(fullPrev, incoming, vis, u) {
  const prev = fullPrev || EMPTY_STATE();
  const inc = incoming || EMPTY_STATE();
  if (u.role === 'admin') {
    const prevUsers = prev.users || [];
    const inUsers = inc.users || [];
    const byId = new Map(inUsers.map((x) => [x.id, x]));
    const users = [...inUsers, ...prevUsers.filter((x) => !byId.has(x.id))];
    return { ...EMPTY_STATE(), ...inc, users, passwordHash: undefined };
  }
  const merged = { ...EMPTY_STATE() };
  // users: hanya diri sendiri yang boleh berubah
  const inUsers = new Map((inc.users || []).map((x) => [x.id, x]));
  merged.users = (prev.users || []).map((pu) => (pu.id === u.id && inUsers.has(u.id) ? inUsers.get(u.id) : pu));
  for (const x of inc.users || []) {
    if (!(prev.users || []).some((p) => p.id === x.id)) merged.users.push(x);
  }
  for (const col of ['stores', 'products', 'posts']) {
    merged[col] = Array.isArray(inc[col]) ? inc[col] : (prev[col] || []);
  }
  for (const col of ['orders', 'payments', 'reports', 'bugs', 'appeals', 'notifications', 'chats', 'addresses', 'history']) {
    const visIds = new Set((vis[col] || []).map((x) => x.id));
    const incomingArr = Array.isArray(inc[col]) ? inc[col] : [];
    merged[col] = [...incomingArr, ...(prev[col] || []).filter((x) => !visIds.has(x.id) && !incomingArr.some((y) => y.id === x.id))];
  }
  merged.activityLog = prev.activityLog || [];
  merged.carts = { ...(prev.carts || {}) };
  if (inc.carts && Object.prototype.hasOwnProperty.call(inc.carts, u.id)) merged.carts[u.id] = inc.carts[u.id];
  else delete merged.carts[u.id];
  return merged;
}
function changedIds(prevArr = [], nextArr = []) {
  const p = new Map((prevArr || []).map((x) => [x.id, x]));
  const n = new Map((nextArr || []).map((x) => [x.id, x]));
  const ids = [];
  for (const [id, v] of n) { if (!p.has(id) || JSON.stringify(p.get(id)) !== JSON.stringify(v)) ids.push({ id, before: p.get(id), after: v }); }
  for (const id of p.keys()) { if (!n.has(id)) ids.push({ id, before: p.get(id), after: undefined }); }
  return ids;
}
function authorizeSnapshot(prev, next, u) {
  if (u.role === 'admin') return null;
  const P = prev || {}; const N = next || {};
  const orderChanges = changedIds(P.orders || [], N.orders || []);
  const newOrders = orderChanges.filter((c) => !c.before && c.after).map((c) => c.after);
  const newOrderIds = new Set(newOrders.map((o) => o.id));
  const newlyRatedOrders = orderChanges.filter((c) => c.before && c.after && !c.before.rating && c.after.rating && c.after.buyerId === u.id).map((c) => c.after);
  const cancelledOrders = orderChanges.filter((c) => c.before && c.after && c.before.status !== 'cancelled' && c.after.status === 'cancelled').map((c) => c.after);
  const newOrderProductIds = new Set();
  for (const o of newOrders) for (const it of (o.items || [])) newOrderProductIds.add(it.productId);
  const cancelledProductIds = new Set();
  for (const o of cancelledOrders) for (const it of (o.items || [])) cancelledProductIds.add(it.productId);
  const newlyRatedProductIds = new Set();
  for (const o of newlyRatedOrders) for (const it of (o.items || [])) newlyRatedProductIds.add(it.productId);
  const newlyRatedStoreIds = new Set(newlyRatedOrders.map((o) => o.storeId));
  const ownerStores = (S) => new Set((S.stores || []).filter((s) => s.ownerId === u.id).map((s) => s.id));
  const myNow = ownerStores(N), myBefore = ownerStores(P);
  const owns = (set, sid) => set.has(sid);
  const prevOrders = new Map((P.orders || []).map((o) => [o.id, o]));
  const involved = (o) => !!o && (o.buyerId === u.id || myBefore.has(o.storeId) || myNow.has(o.storeId) || (P.stores || []).some((s) => s.id === o.storeId && s.ownerId === u.id) || (N.stores || []).some((s) => s.id === o.storeId && s.ownerId === u.id));
  const storeOwnerNow = (sid) => (N.stores || []).some((s) => s.id === sid && s.ownerId === u.id);
  const storeOwnerBefore = (sid) => (P.stores || []).some((s) => s.id === sid && s.ownerId === u.id);
  for (const c of changedIds(P.users, N.users)) {
    if (c.id !== u.id) return 'Anda hanya dapat mengubah profil akun sendiri.';
    const b = c.before; const a = c.after || {};
    const ownsStore = (N.stores || []).some((s) => s.ownerId === u.id);
    if (!b) {
      // Entri pengguna baru untuk akun yang baru masuk/daftar: harus sesuai data server.
      if (a.role === 'admin' && u.role !== 'admin') return 'Peran admin tidak dapat diberikan dari perangkat.';
      if (u.role !== 'admin' && a.role === 'seller' && u.role !== 'seller' && !ownsStore) return 'Peran penjual memerlukan data toko.';
      if (u.role === 'buyer' && a.role && a.role !== 'buyer' && a.role !== 'seller') return 'Peran tidak valid.';
      const dbU = db.prepare('SELECT email_verified, phone_verified FROM users WHERE id = ?').get(u.id) || {};
      if (a.emailVerified && !dbU.email_verified) return 'Email belum diverifikasi server.';
      if (a.phoneVerified && !dbU.phone_verified) return 'Nomor HP belum diverifikasi server.';
      continue;
    }
    if (a.role !== b.role) {
      if (a.role === 'admin' || b.role === 'admin') return 'Peran admin tidak dapat diberikan dari perangkat.';
      if (!(b.role === 'buyer' && a.role === 'seller' && ownsStore)) return 'Peran hanya dapat diubah melalui alur yang sah.';
    }
    if (a.status !== b.status && u.role !== 'admin') return 'Status akun hanya dapat diubah moderator.';
    if (String(a.email || '').toLowerCase() !== String(b.email || '').toLowerCase()) return 'Email akun tidak dapat diubah dari perangkat.';
    if (normalizePhone(a.phone || '') !== normalizePhone(b.phone || '') && a.phoneVerified) return 'Verifikasi nomor HP ulang diperlukan.';
    const dbU = db.prepare('SELECT email_verified, phone_verified FROM users WHERE id = ?').get(u.id) || {};
    if (!!a.emailVerified !== !!b.emailVerified && !(a.emailVerified && dbU.email_verified)) return 'Email belum diverifikasi server.';
    if (!!a.phoneVerified !== !!b.phoneVerified && !(a.phoneVerified && dbU.phone_verified)) return 'Nomor HP belum diverifikasi server.';
  }
  for (const c of changedIds(P.stores, N.stores)) {
    const b = c.before; const a = c.after;
    if (!a && b) { if (b.ownerId !== u.id) return 'Anda hanya dapat mengelola toko sendiri.'; continue; }
    if (a && !b) { if (a.ownerId !== u.id) return 'Anda hanya dapat mengelola toko sendiri.'; if (a.verified || Number(a.rating || 0) > 0 || Number(a.ratingCount || 0) > 0) return 'Data verifikasi atau peringkat toko baru tidak valid.'; continue; }
    if (a && b) {
      if (a.ownerId !== b.ownerId) return 'Anda hanya dapat mengelola toko sendiri.';
      if (b.ownerId !== u.id) {
        const changed = Object.keys(a).filter((k) => JSON.stringify(a[k]) !== JSON.stringify(b[k]));
        if (!changed.every((f) => f === 'rating' || f === 'ratingCount')) return 'Anda hanya dapat mengelola toko sendiri.';
        if (!newlyRatedStoreIds.has(a.id)) return 'Peringkat toko hanya dapat berubah dari ulasan pembeli.';
        continue;
      }
      if (a.verified !== b.verified) return 'Verifikasi toko hanya dapat diubah moderator.';
      if (a.ownerId !== b.ownerId || a.joinedAt !== b.joinedAt || a.id !== b.id) return 'Anda hanya dapat mengelola toko sendiri.';
      if (Number(a.rating) !== Number(b.rating) || Number(a.ratingCount) !== Number(b.ratingCount)) {
        if (!newlyRatedStoreIds.has(a.id)) return 'Peringkat toko hanya dapat berubah dari ulasan pembeli.';
      }
    }
  }
  for (const c of changedIds(P.products, N.products)) {
    const b = c.before; const a = c.after;
    if (!a && b) { if (!storeOwnerBefore(b.storeId)) return 'Produk hanya dapat dikelola pemilik toko.'; continue; }
    if (a && !b) { if (!storeOwnerNow(a.storeId)) return 'Produk hanya dapat dikelola pemilik toko.'; if (Number(a.sold || 0) !== 0 || Number(a.rating || 0) !== 0 || Number(a.ratingCount || 0) !== 0) return 'Data penjualan produk baru tidak valid.'; continue; }
    if (a && b) {
      if (a.storeId !== b.storeId) { if (!storeOwnerNow(a.storeId) || !storeOwnerBefore(b.storeId)) return 'Produk hanya dapat dikelola pemilik toko.'; }
      const ownerNow = storeOwnerNow(a.storeId); const ownerBefore = storeOwnerBefore(b.storeId);
      if (ownerNow && ownerBefore) {
        if (Number(a.sold) !== Number(b.sold)) return 'Jumlah terjual produk hanya dapat berubah dari pesanan.';
        if (Number(a.rating) !== Number(b.rating) || Number(a.ratingCount) !== Number(b.ratingCount)) {
          if (!newlyRatedProductIds.has(a.id)) return 'Peringkat produk hanya dapat berubah dari ulasan pembeli.';
        }
        continue;
      }
      const changed = Object.keys(a).filter((k) => JSON.stringify(a[k]) !== JSON.stringify(b[k]));
      const allowed = new Set(['stock', 'sold', 'rating', 'ratingCount']);
      for (const f of changed) if (!allowed.has(f)) return 'Produk hanya dapat dikelola pemilik toko.';
      const isRated = newlyRatedProductIds.has(a.id);
      const isNewOrder = newOrderProductIds.has(a.id);
      const isCancelled = cancelledProductIds.has(a.id);
      if (!isRated && !isNewOrder && !isCancelled) return 'Produk hanya dapat dikelola pemilik toko.';
      if (isRated && !isNewOrder && !isCancelled) {
        if (changed.includes('stock') || changed.includes('sold')) return 'Produk hanya dapat dikelola pemilik toko.';
      }
      if ((isNewOrder || isCancelled) && !isRated) {
        if (changed.includes('rating') || changed.includes('ratingCount')) return 'Produk hanya dapat dikelola pemilik toko.';
      }
    }
  }
  for (const c of changedIds(P.posts, N.posts)) {
    const b = c.before; const a = c.after;
    if (!a && b) { if (!storeOwnerBefore(b.storeId)) return 'Postingan hanya dapat dikelola pemilik toko.'; continue; }
    if (a && !b) { if (!storeOwnerNow(a.storeId)) return 'Postingan hanya dapat dikelola pemilik toko.'; continue; }
    if (a && b) {
      if (a.storeId !== b.storeId) { if (!storeOwnerNow(a.storeId) || !storeOwnerBefore(b.storeId)) return 'Postingan hanya dapat dikelola pemilik toko.'; }
      const ownerNow = storeOwnerNow(a.storeId); const ownerBefore = storeOwnerBefore(b.storeId);
      if (ownerNow && ownerBefore) {
        if (b.status === 'removed' && a.status !== 'removed') return 'Postingan yang diturunkan moderator tidak dapat dipulihkan sendiri.';
        continue;
      }
      // non-owner: hanya boleh menyukai & berkomentar
      const changed = Object.keys(a).filter((k) => JSON.stringify(a[k]) !== JSON.stringify(b[k]));
      if (!changed.every((f) => f === 'likedBy' || f === 'comments')) return 'Postingan hanya dapat dikelola pemilik toko.';
      // likedBy: hanya boleh tambah/hapus id diri sendiri
      const prevLikes = new Set(b.likedBy || []);
      const nextLikes = new Set(a.likedBy || []);
      for (const id of nextLikes) if (id !== u.id && !prevLikes.has(id)) return 'Anda hanya dapat menyukai postingan sendiri.';
      for (const id of prevLikes) if (id !== u.id && !nextLikes.has(id)) return 'Anda hanya dapat menyukai postingan sendiri.';
      // comments: komentar baru harus milik diri sendiri; komentar lama tidak berubah
      const prevComments = b.comments || [];
      const nextComments = a.comments || [];
      if (nextComments.length < prevComments.length) return 'Komentar tidak dapat dihapus dari perangkat.';
      for (let i = 0; i < prevComments.length; i++) {
        if (JSON.stringify(prevComments[i]) !== JSON.stringify(nextComments[i])) return 'Komentar tidak dapat diubah.';
      }
      for (let i = prevComments.length; i < nextComments.length; i++) {
        if (nextComments[i].userId !== u.id) return 'Komentar harus milik akun sendiri.';
      }
    }
  }
  for (const c of changedIds(P.orders, N.orders)) {
    const b = c.before; const a = c.after;
    if (!b && a) {
      if (a.buyerId !== u.id) return 'Pesanan baru harus milik akun sendiri.';
      const st = (N.stores || []).find((x) => x.id === a.storeId) || (P.stores || []).find((x) => x.id === a.storeId);
      if (!st) return 'Toko pesanan tidak ditemukan.';
      if (st.ownerId === u.id) return 'Anda tidak dapat memesan dari toko sendiri.';
      if (!Array.isArray(a.items) || a.items.length === 0 || a.items.length > 50) return 'Item pesanan tidak valid.';
      let subtotal = 0;
      for (const it of a.items) {
        const p = (N.products || []).find((x) => x.id === it.productId) || (P.products || []).find((x) => x.id === it.productId);
        if (!p || p.storeId !== a.storeId || p.isActive === false) return 'Produk pesanan tidak valid.';
        if (!Number.isInteger(it.qty) || it.qty < 1 || it.qty > 99) return 'Jumlah item tidak valid.';
        if (Number(it.price) !== Number(p.price)) return 'Harga item tidak sesuai katalog.';
        if (it.name !== p.name) return 'Nama item tidak sesuai katalog.';
        subtotal += Number(p.price) * it.qty;
      }
      const fee = Number(a.deliveryFee);
      if (!Number.isFinite(fee) || fee < 0 || fee > 50000) return 'Biaya pengiriman tidak valid.';
      if (a.method === 'pickup' && fee !== 0) return 'Biaya pengiriman tidak valid.';
      if (Number(a.subtotal) !== subtotal) return 'Subtotal pesanan tidak valid.';
      if (Number(a.total) !== subtotal + fee) return 'Total pesanan tidak valid.';
      if (!['cod', 'qris', 'transfer'].includes(a.payment)) return 'Metode pembayaran tidak valid.';
      if (!['pickup', 'delivery'].includes(a.method)) return 'Metode pengambilan tidak valid.';
      if (a.status !== 'pending') return 'Status pesanan awal tidak valid.';
      if (!['unpaid', 'pending'].includes(a.paymentStatus)) return 'Status pembayaran awal tidak valid.';
      if (a.refund || a.complaint || a.handover || a.rating) return 'Data pesanan awal tidak valid.';
      continue;
    }
    if (b && !involved(b)) return 'Pesanan ini bukan milik Anda.';
    if (b && !a) return 'Pesanan tidak dapat dihapus.';
    if (b && a) {
      if (a.id !== b.id || a.buyerId !== b.buyerId || a.storeId !== b.storeId || a.method !== b.method || a.payment !== b.payment || a.createdAt !== b.createdAt || a.idempotencyKey !== b.idempotencyKey) return 'Data pesanan tidak boleh diubah.';
      if (JSON.stringify(a.items) !== JSON.stringify(b.items)) return 'Item pesanan tidak boleh diubah.';
      if (Number(a.subtotal) !== Number(b.subtotal) || Number(a.deliveryFee) !== Number(b.deliveryFee) || Number(a.total) !== Number(b.total)) return 'Total pesanan tidak boleh diubah.';
      const isBuyer = b.buyerId === u.id && !storeOwnerBefore(b.storeId) && !storeOwnerNow(b.storeId);
      const isSeller = storeOwnerBefore(b.storeId) || storeOwnerNow(b.storeId);
      if (a.status !== b.status) {
        const valid = { pending: ['confirmed', 'cancelled'], confirmed: ['processing', 'cancelled'], processing: ['ready', 'delivering', 'cancelled'], ready: ['completed', 'cancelled'], delivering: ['completed'], completed: [], cancelled: [] };
        if (!(valid[b.status] || []).includes(a.status)) return 'Perubahan status pesanan tidak sah.';
        if (isBuyer && !isSeller) {
          if (!( (a.status === 'cancelled' && ['pending', 'confirmed', 'processing'].includes(b.status)) || (a.status === 'completed' && ['ready', 'delivering'].includes(b.status)) )) return 'Perubahan status pesanan tidak sah.';
        }
      }
      if (isBuyer && !isSeller) {
        if (a.paymentStatus === 'paid' && b.paymentStatus !== 'paid' && b.payment !== 'cod') {
          const dbPay = db.prepare("SELECT status FROM payments WHERE order_id = ? AND method = 'qris' ORDER BY created_at DESC LIMIT 1").get(b.id);
          if (b.payment === 'qris' && dbPay?.status !== 'paid') return 'Pembayaran QRIS belum dikonfirmasi penyedia.';
        }
        if (a.refund?.status === 'refunded' && b.refund?.status !== 'refunded') return 'Pengembalian dana hanya dapat dikonfirmasi moderator.';
      }
      if (a.paymentStatus === 'paid' && b.paymentStatus !== 'paid' && b.payment === 'qris') {
        const dbPay = db.prepare("SELECT status FROM payments WHERE order_id = ? AND method = 'qris' ORDER BY created_at DESC LIMIT 1").get(b.id);
        if (dbPay?.status !== 'paid') return 'Pembayaran QRIS belum dikonfirmasi penyedia.';
      }
      if (JSON.stringify(a.rating) !== JSON.stringify(b.rating)) {
        if (!(b.buyerId === u.id && b.status === 'completed' && !b.rating)) return 'Ulasan hanya dapat diberikan pembeli setelah pesanan selesai.';
        if (a.rating && (!Number.isInteger(a.rating.stars) || a.rating.stars < 1 || a.rating.stars > 5 || String(a.rating.text || '').length > 300)) return 'Ulasan tidak valid.';
      }
      if (JSON.stringify(a.complaint) !== JSON.stringify(b.complaint)) {
        if (!b.complaint && a.complaint) {
          if (b.buyerId !== u.id || b.status !== 'completed') return 'Komplain hanya dapat diajukan pembeli setelah pesanan selesai.';
          if (a.complaint.status !== 'open') return 'Status komplain awal tidak valid.';
        } else {
          return 'Komplain hanya dapat diputuskan moderator.';
        }
      }
      if (JSON.stringify(a.refund) !== JSON.stringify(b.refund)) {
        if (a.refund?.status === 'refunded' && b.refund?.status !== 'refunded') return 'Pengembalian dana hanya dapat dikonfirmasi moderator.';
        if (a.refund && !b.refund && Number(a.refund.amount || 0) > Number(b.total)) return 'Nominal refund tidak valid.';
      }
    }
  }
  for (const c of changedIds(P.payments, N.payments)) {
    const b = c.before; const a = c.after;
    const ord = prevOrders.get((b || a)?.orderId) || (N.orders || []).find((o) => o.id === (b || a)?.orderId);
    if (!involved(ord)) return 'Transaksi ini bukan milik Anda.';
    if (!b && a) {
      if (a.orderId !== ord?.id) return 'Transaksi tidak valid.';
      if (Number(a.amount) !== Number(ord?.total)) return 'Nominal transaksi tidak sesuai total pesanan.';
      if (a.method !== ord?.payment) return 'Metode transaksi tidak sesuai pesanan.';
    }
    if (b && !a) return 'Transaksi tidak dapat dihapus.';
    if (b && a) {
      if (a.id !== b.id || a.orderId !== b.orderId || a.method !== b.method || a.provider !== b.provider || Number(a.amount) !== Number(b.amount) || a.createdAt !== b.createdAt) return 'Data transaksi tidak boleh diubah.';
      if (a.status === 'refunded' && b.status !== 'refunded') {
        const dbPay = db.prepare("SELECT status FROM payments WHERE order_id = ? AND method = 'qris' ORDER BY created_at DESC LIMIT 1").get(b.orderId);
        if (!(b.method === 'qris' && dbPay?.status === 'refunded')) return 'Status refund hanya dapat dikonfirmasi moderator atau penyedia pembayaran.';
      }
      if (b.method === 'qris' && a.status === 'paid' && b.status !== 'paid') {
        const dbPay = db.prepare("SELECT status FROM payments WHERE order_id = ? AND method = 'qris' ORDER BY created_at DESC LIMIT 1").get(b.orderId);
        if (dbPay?.status !== 'paid') return 'Pembayaran QRIS belum dikonfirmasi penyedia.';
      }
    }
  }
  for (const c of changedIds(P.reports, N.reports)) {
    const b = c.before; const a = c.after;
    if (!b && a) { if (a.reporterId !== u.id) return 'Laporan hanya dapat dibuat akun sendiri.'; continue; }
    return 'Laporan hanya dapat diperbarui moderator.';
  }
  for (const c of changedIds(P.bugs, N.bugs)) {
    const b = c.before; const a = c.after;
    if (!b && a) { if (a.userId !== u.id) return 'Laporan bug hanya dapat dibuat akun sendiri.'; continue; }
    return 'Laporan bug hanya dapat diperbarui moderator.';
  }
  for (const c of changedIds(P.appeals, N.appeals)) {
    const b = c.before; const a = c.after;
    if (!b && a) { if (a.userId !== u.id) return 'Banding hanya dapat diajukan akun sendiri.'; continue; }
    return 'Banding hanya dapat diputuskan moderator.';
  }
  if (changedIds(P.activityLog, N.activityLog).length) return 'Riwayat aktivitas hanya untuk moderator.';
  const counterpartSet = new Set();
  for (const o of (P.orders || []).concat(N.orders || [])) {
    if (o.buyerId === u.id) { const st = (P.stores || []).concat(N.stores || []).find((x) => x.id === o.storeId); if (st) counterpartSet.add(st.ownerId); }
    else if ((P.stores || []).concat(N.stores || []).some((s) => s.id === o.storeId && s.ownerId === u.id)) counterpartSet.add(o.buyerId);
  }
  for (const m of (P.chats || []).concat(N.chats || [])) {
    if (m.buyerId === u.id) { const st = (P.stores || []).concat(N.stores || []).find((x) => x.id === m.storeId); if (st) counterpartSet.add(st.ownerId); }
    else if ((P.stores || []).concat(N.stores || []).some((s) => s.id === m.storeId && s.ownerId === u.id)) counterpartSet.add(m.buyerId);
  }
  for (const c of changedIds(P.notifications, N.notifications)) {
    const b = c.before; const a = c.after;
    if (!b && a) {
      if (a.userId !== u.id && !counterpartSet.has(a.userId)) return 'Notifikasi hanya dapat dibuat untuk pihak transaksi.';
      if (!['order', 'sanction', 'report', 'promo', 'system', 'chat', 'account'].includes(a.type)) return 'Tipe notifikasi tidak valid.';
      if (typeof a.title !== 'string' || a.title.length === 0 || a.title.length > 120) return 'Judul notifikasi tidak valid.';
      if (typeof a.body !== 'string' || a.body.length > 240) return 'Isi notifikasi tidak valid.';
      if (typeof a.link !== 'undefined' && (typeof a.link !== 'string' || !/^\/[a-z0-9/_?=&-]*$/i.test(a.link) || a.link.startsWith('//'))) return 'Tautan notifikasi tidak valid.';
      if (a.userId !== u.id && !['order', 'chat'].includes(a.type)) return 'Notifikasi sistem hanya dapat dibuat moderator.';
      continue;
    }
    if (b && !a) { if (b.userId !== u.id) return 'Notifikasi akun lain tidak dapat diubah.'; continue; }
    if (b && a) {
      if (b.userId !== u.id || a.userId !== u.id) return 'Notifikasi akun lain tidak dapat diubah.';
      if (JSON.stringify({ ...b, read: undefined }) !== JSON.stringify({ ...a, read: undefined })) return 'Isi notifikasi tidak dapat diubah.';
    }
  }
  for (const c of changedIds(P.chats, N.chats)) {
    const b = c.before; const a = c.after;
    const m = a || b;
    if (!m) continue;
    const st = (N.stores || []).find((s) => s.id === m.storeId) || (P.stores || []).find((s) => s.id === m.storeId);
    if (m.buyerId !== u.id && st?.ownerId !== u.id) return 'Percakapan ini bukan milik Anda.';
    if (!b && a) {
      if (a.buyerId !== m.buyerId) return 'Percakapan tidak valid.';
      if (!['buyer', 'seller'].includes(a.from)) return 'Pengirim pesan tidak valid.';
      const isOwner = st?.ownerId === u.id && m.buyerId !== u.id;
      const expected = isOwner ? 'seller' : 'buyer';
      if (a.from !== expected) return 'Pengirim pesan tidak valid.';
      if (typeof a.text !== 'string' || a.text.trim().length === 0 || a.text.length > 500) return 'Isi pesan tidak valid.';
      continue;
    }
    if (b && !a) return 'Pesan tidak dapat dihapus.';
    if (b && a) {
      const changed = Object.keys(a).filter((k) => JSON.stringify(a[k]) !== JSON.stringify(b[k]));
      if (!changed.every((f) => f === 'readByBuyer' || f === 'readBySeller')) return 'Isi pesan tidak dapat diubah.';
      if (m.buyerId === u.id) {
        if (a.readBySeller !== b.readBySeller) return 'Anda tidak dapat mengubah status baca penjual.';
      } else if (st?.ownerId === u.id) {
        if (a.readByBuyer !== b.readByBuyer) return 'Anda tidak dapat mengubah status baca pembeli.';
      }
    }
  }
  for (const c of changedIds(P.addresses, N.addresses)) {
    const m = c.after || c.before;
    if (m && m.userId !== u.id) return 'Alamat akun lain tidak dapat diubah.';
  }
  for (const c of changedIds(P.history, N.history)) {
    const m = c.after || c.before;
    if (m && m.userId !== u.id) return 'Riwayat akun lain tidak dapat diubah.';
  }
  const pc = P.carts || {}; const nc = N.carts || {};
  for (const key of new Set([...Object.keys(pc), ...Object.keys(nc)])) {
    if (key !== u.id && JSON.stringify(pc[key]) !== JSON.stringify(nc[key])) return 'Keranjang akun lain tidak dapat diubah.';
  }
  return null;
}
function sanitizeSnapshot(s) {
  if (!s) return null;
  return { ...s, users: (s.users || []).map(({ passwordHash, ...rest }) => ({ ...rest, passwordHash: '' })) };
}
function mergeUsersIntoDb(prev, next) {
  const before = new Map(((prev && prev.users) || []).map((u) => [u.id, u]));
  for (const u of (next.users || [])) {
    if (before.has(u.id) && JSON.stringify(before.get(u.id)) === JSON.stringify(u)) continue;
    const exists = db.prepare('SELECT id FROM users WHERE id = ?').get(u.id);
    if (!exists) continue;
    const phoneChanged = normalizePhone(u.phone || '') !== normalizePhone(exists.phone || '');
    const emailChanged = String(u.email || '').trim().toLowerCase() !== String(exists.email || '').trim().toLowerCase();
    const role = exists.role === 'admin' ? 'admin' : (u.role === 'admin' ? 'admin' : u.role === 'seller' ? 'seller' : 'buyer');
    // Email tidak dapat diubah dari perangkat; gunakan email lama bila berbeda.
    const email = emailChanged ? exists.email : (String(u.email || '').trim().toLowerCase() || exists.email);
    const phoneVerified = phoneChanged ? 0 : (u.phoneVerified ? 1 : 0);
    try {
      db.prepare('UPDATE users SET name = ?, email = ?, phone = ?, kecamatan = ?, role = ?, status = ?, email_verified = ?, phone_verified = ?, avatar_url = ? WHERE id = ?')
        .run(String(u.name || exists.name || '').slice(0, 120), email, normalizePhone(u.phone) || exists.phone, u.kecamatan || null, role, u.status || exists.status || 'active', u.emailVerified && !emailChanged ? 1 : exists.email_verified, phoneVerified, u.avatar || null, u.id);
    } catch { /* email/HP bentrok dengan akun lain: biarkan data lama */ }
  }
}

const server = http.createServer(async (req, res) => {
  if (req.method === 'OPTIONS') return json(res, 204, {});
  const url = new URL(req.url, PUBLIC_URL);
  const route = `${req.method} ${url.pathname}`;
  try {
    if (route === 'GET /api/health') return json(res, 200, { ok: true, service: 'seliho-kayo-server', time: Date.now() });
    if (route === 'GET /api/config') return json(res, 200, config());

    // ---------- AUTH ----------
    if (route === 'POST /api/auth/register') {
      if (!rateLimit(`reg:${clientIp(req)}`, 15, 15 * 60_000)) return json(res, 429, { error: 'Terlalu banyak permintaan. Coba lagi nanti.' });
      const b = await readBody(req);
      const name = String(b.name || '').trim();
      const email = String(b.email || '').trim().toLowerCase();
      const phone = normalizePhone(b.phone);
      const password = String(b.password || '');
      if (name.length < 2) return json(res, 400, { error: 'Nama minimal 2 karakter.' });
      if (!validateEmail(email)) return json(res, 400, { error: 'Format email tidak valid.' });
      if (!validatePhone(phone)) return json(res, 400, { error: 'Nomor HP harus 9–15 digit angka.' });
      if (password.length < 8 || !/[A-Za-z]/.test(password) || !/\d/.test(password)) return json(res, 400, { error: 'Password minimal 8 karakter dan berisi huruf serta angka.' });
      if (db.prepare('SELECT 1 FROM users WHERE email = ?').get(email)) return json(res, 409, { error: 'Email sudah terdaftar.' });
      if (db.prepare('SELECT 1 FROM users WHERE phone = ?').get(phone)) return json(res, 409, { error: 'Nomor HP sudah terdaftar.' });
      const user = {
        id: newId('u'), name, email, phone, kecamatan: String(b.kecamatan || '').trim() || null,
        role: 'buyer', status: 'active', password_hash: hashPassword(password), created_at: Date.now(),
      };
      db.prepare(`INSERT INTO users (id, name, email, phone, kecamatan, role, status, password_hash, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`).run(user.id, user.name, user.email, user.phone, user.kecamatan, user.role, user.status, user.password_hash, user.created_at);
      return json(res, 201, { token: signToken({ uid: user.id, role: user.role }), user: publicUser(user) });
    }

    if (route === 'POST /api/auth/login') {
      if (!rateLimit(`login:${clientIp(req)}`, 30, 15 * 60_000)) return json(res, 429, { error: 'Terlalu banyak permintaan. Coba lagi nanti.' });
      const b = await readBody(req);
      const rawId = String(b.identifier || '').trim().toLowerCase();
      const identifier = rawId.includes('@') ? rawId : normalizePhone(rawId);
      const th = checkThrottle(identifier);
      if (th.locked) return json(res, 429, { error: `Terlalu banyak percobaan. Coba lagi dalam ${Math.ceil(th.retryInSec / 60)} menit.`, retryInSec: th.retryInSec });
      const user = db.prepare('SELECT * FROM users WHERE email = ? OR phone = ?').get(identifier, identifier);
      if (!user || !verifyPassword(String(b.password || ''), user.password_hash)) {
        recordFail(identifier);
        return json(res, 401, { error: 'Email/HP atau password salah.' });
      }
      if (user.status === 'banned') return json(res, 403, { error: 'Akun diblokir. Hubungi admin.' });
      clearFails(identifier);
      return json(res, 200, { token: signToken({ uid: user.id, role: user.role }), user: publicUser(user) });
    }

    if (route === 'GET /api/auth/me') {
      const u = authUser(req);
      if (!u) return json(res, 401, { error: 'Sesi tidak valid.' });
      return json(res, 200, { user: publicUser(u) });
    }

    if (route === 'POST /api/auth/otp/request') {
      if (!rateLimit(`otp:${clientIp(req)}`, 10, 15 * 60_000)) return json(res, 429, { error: 'Terlalu banyak permintaan. Coba lagi nanti.' });
      if (!RESEND_KEY) return json(res, 503, { error: 'email_not_configured', message: 'Layanan email OTP belum dikonfigurasi di server (RESEND_API_KEY).' });
      const b = await readBody(req);
      const purpose = b.purpose === 'reset' ? 'reset' : 'verify';
      const email = String(b.email || '').trim().toLowerCase();
      if (!validateEmail(email)) return json(res, 400, { error: 'Format email tidak valid.' });
      const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
      if (!user) return json(res, 404, { error: 'Email tidak terdaftar.' });
      const recent = db.prepare('SELECT created_at FROM otps WHERE email = ? AND purpose = ? ORDER BY created_at DESC LIMIT 1').get(email, purpose);
      if (recent && Date.now() - recent.created_at < 60_000) return json(res, 429, { error: 'Tunggu 60 detik sebelum meminta kode baru.' });
      const code = newOtp();
      const sent = await sendEmailOtp(email, code, purpose);
      if (!sent.ok) return json(res, 502, { error: sent.error, message: 'Gagal mengirim email OTP.' });
      db.prepare('INSERT INTO otps (id, email, purpose, code_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?)')
        .run(newId('otp'), email, purpose, sha256(code), Date.now() + 10 * 60_000, Date.now());
      return json(res, 200, { ok: true, message: 'Kode OTP dikirim ke email.' });
    }

    if (route === 'POST /api/auth/otp/verify') {
      const b = await readBody(req);
      const email = String(b.email || '').trim().toLowerCase();
      const purpose = b.purpose === 'reset' ? 'reset' : 'verify';
      const code = String(b.code || '').trim();
      const row = db.prepare('SELECT * FROM otps WHERE email = ? AND purpose = ? AND used = 0 ORDER BY created_at DESC LIMIT 1').get(email, purpose);
      if (!row) return json(res, 400, { error: 'Kode tidak ditemukan. Minta kode baru.' });
      if (row.expires_at < Date.now()) return json(res, 400, { error: 'Kode sudah kedaluwarsa. Minta kode baru.' });
      if (row.attempts >= 5) return json(res, 429, { error: 'Terlalu banyak percobaan. Minta kode baru.' });
      if (sha256(code) !== row.code_hash) {
        db.prepare('UPDATE otps SET attempts = attempts + 1 WHERE id = ?').run(row.id);
        return json(res, 400, { error: 'Kode OTP salah.' });
      }
      db.prepare('UPDATE otps SET used = 1 WHERE id = ?').run(row.id);
      const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
      if (user && purpose === 'verify') db.prepare('UPDATE users SET email_verified = 1 WHERE id = ?').run(user.id);
      return json(res, 200, { ok: true, verified: true });
    }

    if (route === 'POST /api/auth/phone/otp/request') {
      const u = authUser(req);
      if (!u) return json(res, 401, { error: 'Sesi tidak valid.' });
      if (!smsActive()) return json(res, 503, { error: 'sms_not_configured', message: 'Verifikasi nomor HP belum aktif: penyedia SMS (SMS_API_URL/SMS_API_KEY) belum dikonfigurasi di server.' });
      const b = await readBody(req);
      const phone = normalizePhone(b.phone || u.phone);
      if (!validatePhone(phone)) return json(res, 400, { error: 'Nomor HP harus 9–15 digit angka.' });
      const key = `phone:${phone}`;
      const recent = db.prepare("SELECT created_at FROM otps WHERE email = ? AND purpose = 'phone' ORDER BY created_at DESC LIMIT 1").get(key);
      if (recent && Date.now() - recent.created_at < 60_000) return json(res, 429, { error: 'Tunggu 60 detik sebelum meminta kode baru.' });
      const code = newOtp();
      const sent = await sendSmsOtp(phone, code);
      if (!sent.ok) return json(res, 502, { error: sent.error, message: 'Gagal mengirim SMS OTP.' });
      db.prepare('INSERT INTO otps (id, email, purpose, code_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?)')
        .run(newId('otp'), key, 'phone', sha256(code), Date.now() + 10 * 60_000, Date.now());
      return json(res, 200, { ok: true, message: 'Kode OTP dikirim ke nomor HP.' });
    }

    if (route === 'POST /api/auth/phone/otp/verify') {
      const u = authUser(req);
      if (!u) return json(res, 401, { error: 'Sesi tidak valid.' });
      const b = await readBody(req);
      const phone = normalizePhone(b.phone || u.phone);
      const key = `phone:${phone}`;
      const code = String(b.code || '').trim();
      const row = db.prepare("SELECT * FROM otps WHERE email = ? AND purpose = 'phone' AND used = 0 ORDER BY created_at DESC LIMIT 1").get(key);
      if (!row) return json(res, 400, { error: 'Kode tidak ditemukan. Minta kode baru.' });
      if (row.expires_at < Date.now()) return json(res, 400, { error: 'Kode sudah kedaluwarsa. Minta kode baru.' });
      if (row.attempts >= 5) return json(res, 429, { error: 'Terlalu banyak percobaan. Minta kode baru.' });
      if (sha256(code) !== row.code_hash) {
        db.prepare('UPDATE otps SET attempts = attempts + 1 WHERE id = ?').run(row.id);
        return json(res, 400, { error: 'Kode OTP salah.' });
      }
      db.prepare('UPDATE otps SET used = 1 WHERE id = ?').run(row.id);
      if (normalizePhone(u.phone) !== phone) return json(res, 400, { error: 'Nomor HP tidak cocok dengan akun.' });
      db.prepare('UPDATE users SET phone_verified = 1 WHERE id = ?').run(u.id);
      return json(res, 200, { ok: true, verified: true });
    }

    if (route === 'POST /api/auth/password/reset') {
      if (!rateLimit(`reset:${clientIp(req)}`, 10, 15 * 60_000)) return json(res, 429, { error: 'Terlalu banyak permintaan. Coba lagi nanti.' });
      const b = await readBody(req);
      const email = String(b.email || '').trim().toLowerCase();
      const code = String(b.code || '').trim();
      const password = String(b.password || b.newPassword || '');
      if (password.length < 8 || !/[A-Za-z]/.test(password) || !/\d/.test(password)) return json(res, 400, { error: 'Password minimal 8 karakter dan berisi huruf serta angka.' });
      const row = db.prepare("SELECT * FROM otps WHERE email = ? AND purpose = 'reset' AND used = 0 ORDER BY created_at DESC LIMIT 1").get(email);
      if (!row || row.expires_at < Date.now() || row.attempts >= 5) return json(res, 400, { error: 'Kode reset tidak valid atau kedaluwarsa.' });
      if (sha256(code) !== row.code_hash) {
        db.prepare('UPDATE otps SET attempts = attempts + 1 WHERE id = ?').run(row.id);
        return json(res, 400, { error: 'Kode OTP salah.' });
      }
      const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
      if (!user) return json(res, 404, { error: 'Email tidak terdaftar.' });
      db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(hashPassword(password), user.id);
      db.prepare('UPDATE otps SET used = 1 WHERE id = ?').run(row.id);
      clearFails(email);
      return json(res, 200, { ok: true });
    }

    if (route === 'POST /api/auth/password/change') {
      const u = authUser(req);
      if (!u) return json(res, 401, { error: 'Sesi tidak valid.' });
      if (!rateLimit(`chpwd:${u.id}`, 10, 15 * 60_000)) return json(res, 429, { error: 'Terlalu banyak permintaan. Coba lagi nanti.' });
      const b = await readBody(req);
      const current = String(b.currentPassword || '');
      const next = String(b.newPassword || '');
      if (!verifyPassword(current, u.password_hash)) return json(res, 403, { error: 'Kata sandi saat ini salah.' });
      if (next.length < 8 || !/[A-Za-z]/.test(next) || !/\d/.test(next)) return json(res, 400, { error: 'Kata sandi baru minimal 8 karakter dan berisi huruf serta angka.' });
      if (next === current) return json(res, 400, { error: 'Kata sandi baru tidak boleh sama dengan yang lama.' });
      db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(hashPassword(next), u.id);
      return json(res, 200, { ok: true });
    }

    // ---------- PEMBAYARAN QRIS (Midtrans) ----------
    if (route === 'POST /api/payments/qris') {
      if (!MIDTRANS_KEY || !MIDTRANS_CLIENT) return json(res, 503, { error: 'qris_not_configured', message: 'Pembayaran QRIS belum aktif: MIDTRANS_SERVER_KEY/MIDTRANS_CLIENT_KEY belum diset di server.' });
      const u = authUser(req);
      if (!u) return json(res, 401, { error: 'Sesi tidak valid.' });
      const b = await readBody(req);
      const orderId = String(b.orderId || '').trim();
      const stateRow = db.prepare('SELECT snapshot FROM app_state WHERE id = 1').get();
      const snap = stateRow ? JSON.parse(stateRow.snapshot) : null;
      const order = (snap?.orders || []).find((o) => o.id === orderId);
      if (!order) return json(res, 404, { error: 'Pesanan tidak ditemukan.' });
      if (order.buyerId !== u.id) return json(res, 403, { error: 'Akses ditolak.' });
      if (order.payment !== 'qris') return json(res, 400, { error: 'Pesanan ini bukan pembayaran QRIS.' });
      const amount = Math.round(Number(order.total));
      if (!Number.isFinite(amount) || amount < 1000) return json(res, 400, { error: 'orderId dan amount (>= 1000) wajib diisi.' });
      // Cegah transaksi ganda: pakai ulang transaksi pending yang belum kedaluwarsa.
      const existing = db.prepare("SELECT * FROM payments WHERE order_id = ? AND user_id = ? AND method = 'qris' ORDER BY created_at DESC LIMIT 1").get(orderId, u.id);
      if (existing && existing.status === 'pending' && existing.expires_at > Date.now() && existing.qr_string) {
        return json(res, 200, { ...mapPayment(existing), reused: true });
      }
      if (existing && ['paid', 'refunded'].includes(existing.status)) return json(res, 409, { error: 'Pesanan ini sudah dibayar.' });
      const pay = {
        id: newId('pay'), order_id: orderId, user_id: u.id, method: 'qris', provider: 'midtrans',
        amount, status: 'pending', created_at: Date.now(),
      };
      // order_id unik per percobaan agar tidak bentrok di Midtrans, tetapi tetap terhubung ke orderId.
      const gatewayOrderId = `${orderId}-${pay.id.slice(-6)}`;
      const charge = await midtransCharge(gatewayOrderId, amount);
      if (!charge.ok || !charge.data?.transaction_id) {
        const msg = charge.data?.error_messages?.join(', ') || `Gagal membuat transaksi QRIS (HTTP ${charge.status}).`;
        return json(res, 502, { error: 'gateway_error', message: msg });
      }
      const d = charge.data;
      const qrString = d.actions?.find((a) => a.name === 'generate-qr-code')?.url || null;
      const expiresAt = d.expiry_time ? new Date(d.expiry_time.replace(' ', 'T')).getTime() || Date.now() + 15 * 60_000 : Date.now() + 15 * 60_000;
      db.prepare(`INSERT INTO payments (id, order_id, user_id, method, provider, amount, status, gateway_txn_id, qr_string, qr_url, expires_at, raw, created_at, updated_at)
        VALUES (?, ?, ?, 'qris', 'midtrans', ?, 'pending', ?, ?, ?, ?, ?, ?, ?)`)
        .run(pay.id, orderId, u.id, amount, d.transaction_id, qrString, qrString, expiresAt, JSON.stringify(d), pay.created_at, pay.created_at);
      const saved = db.prepare('SELECT * FROM payments WHERE id = ?').get(pay.id);
      return json(res, 201, mapPayment(saved));
    }

    const qrisMatch = url.pathname.match(/^\/api\/payments\/qris\/([^/]+)\/status$/);
    if (req.method === 'GET' && qrisMatch) {
      const u = authUser(req);
      if (!u) return json(res, 401, { error: 'Sesi tidak valid.' });
      const orderId = decodeURIComponent(qrisMatch[1]);
      const pay = db.prepare("SELECT * FROM payments WHERE order_id = ? AND user_id = ? AND method = 'qris' ORDER BY created_at DESC LIMIT 1").get(orderId, u.id);
      if (!pay) return json(res, 404, { error: 'Transaksi QRIS tidak ditemukan.' });
      // Status lokal hanya berubah dari webhook. Server tidak pernah menandai lunas dari klaim klien.
      return json(res, 200, mapPayment(pay));
    }

    if (route === 'POST /api/payments/midtrans/webhook') {
      if (!MIDTRANS_KEY) return json(res, 503, { error: 'qris_not_configured' });
      const b = await readBody(req);
      const { order_id, status_code, gross_amount, signature_key } = b;
      if (!order_id || !status_code || !gross_amount || !signature_key) return json(res, 400, { error: 'Payload webhook tidak lengkap.' });
      const expected = createHmac('sha512', MIDTRANS_KEY).update(`${order_id}${status_code}${gross_amount}${MIDTRANS_KEY}`).digest('hex');
      const a = Buffer.from(String(signature_key));
      const e = Buffer.from(expected);
      if (a.length !== e.length || !timingSafeEqual(a, e)) return json(res, 401, { error: 'Signature tidak valid.' });
      // order_id gateway berformat <orderId>-<6 digit id pembayaran>
      const m = String(order_id).match(/^(.*)-([a-z0-9]{6})$/i);
      const localOrderId = m ? m[1] : null;
      let pay = localOrderId ? db.prepare('SELECT * FROM payments WHERE order_id = ? ORDER BY created_at DESC LIMIT 1').get(localOrderId) : null;
      if (!pay) {
        const byTxn = db.prepare('SELECT * FROM payments WHERE gateway_txn_id = ?').get(String(b.transaction_id || ''));
        pay = byTxn || null;
      }
      if (!pay) return json(res, 404, { error: 'Pembayaran tidak ditemukan untuk order_id ini.' });
      const gwAmount = Number(b.gross_amount);
      if (!Number.isFinite(gwAmount) || Math.round(gwAmount) !== Number(pay.amount)) return json(res, 400, { error: 'Nominal webhook tidak cocok.' });
      const updated = updatePaymentFromGateway(pay.order_id, b.transaction_status, { raw: b });
      return json(res, 200, { ok: true, status: updated?.status ?? pay.status });
    }

    // ---------- REFUND QRIS (Midtrans) ----------
    if (route === 'POST /api/payments/refund') {
      const u = authUser(req);
      if (!u) return json(res, 401, { error: 'Sesi tidak valid.' });
      if (u.role !== 'admin') return json(res, 403, { error: 'Refund hanya dapat diproses moderator.' });
      const b = await readBody(req);
      const orderId = String(b.orderId || '').trim();
      const pay = db.prepare("SELECT * FROM payments WHERE order_id = ? AND method = 'qris' ORDER BY created_at DESC LIMIT 1").get(orderId);
      if (!pay) return json(res, 404, { error: 'Transaksi QRIS tidak ditemukan.' });
      if (u.role !== 'admin' && pay.user_id !== u.id) return json(res, 403, { error: 'Akses ditolak.' });
      if (pay.status === 'refunded') return json(res, 200, { ok: true, status: 'refunded', already: true });
      if (pay.status !== 'paid') return json(res, 409, { error: 'Hanya pembayaran QRIS yang sudah lunas yang dapat direfund.' });
      if (!MIDTRANS_KEY || !MIDTRANS_CLIENT) return json(res, 503, { error: 'refund_not_configured', message: 'Refund otomatis QRIS belum aktif: kredensial Midtrans belum diatur di server.' });
      if (!pay.gateway_txn_id) return json(res, 409, { error: 'ID transaksi gateway tidak ditemukan.' });
      const amount = Number.isFinite(Number(b.amount)) ? Math.max(1, Math.round(Number(b.amount))) : pay.amount;
      let gw;
      try {
        const r = await fetch(`${MIDTRANS_API}/v2/${encodeURIComponent(pay.gateway_txn_id)}/refund`, {
          method: 'POST',
          headers: { Authorization: `Basic ${Buffer.from(`${MIDTRANS_KEY}:`).toString('base64')}`, 'Content-Type': 'application/json', Accept: 'application/json', 'X-Idempotency-Key': `refund-${orderId}` },
          body: JSON.stringify({ refund_key: `refund-${orderId}`, amount, reason: String(b.reason || 'Pembatalan pesanan').slice(0, 200) }),
        });
        gw = { ok: r.ok, status: r.status, data: await r.json().catch(() => ({})) };
      } catch { return json(res, 502, { error: 'gateway_error', message: 'Penyedia pembayaran tidak dapat dihubungi.' }); }
      const refundId = newId('rfd');
      const now = Date.now();
      if (!gw.ok) {
        db.prepare(`INSERT INTO refunds (id, order_id, user_id, amount, status, provider, reason, raw, created_at, updated_at) VALUES (?, ?, ?, ?, 'failed', 'midtrans', ?, ?, ?, ?)`)
          .run(refundId, orderId, u.id, amount, String(b.reason || ''), JSON.stringify(gw.data), now, now);
        return json(res, 502, { error: 'refund_failed', message: gw.data?.status_message || gw.data?.error_messages?.join(', ') || `Refund gagal (HTTP ${gw.status}).` });
      }
      db.prepare(`INSERT INTO refunds (id, order_id, user_id, amount, status, provider, provider_ref, reason, raw, created_at, updated_at) VALUES (?, ?, ?, ?, 'refunded', 'midtrans', ?, ?, ?, ?, ?)`)
        .run(refundId, orderId, u.id, amount, String(gw.data?.refund_key || gw.data?.transaction_id || ''), String(b.reason || ''), JSON.stringify(gw.data), now, now);
      db.prepare("UPDATE payments SET status = 'refunded', updated_at = ?, raw = ? WHERE id = ?").run(now, JSON.stringify(gw.data), pay.id);
      return json(res, 200, { ok: true, status: 'refunded', refundId });
    }

    // ---------- PUSH NOTIFICATION (FCM) ----------
    if (route === 'POST /api/push/register') {
      const u = authUser(req);
      if (!u) return json(res, 401, { error: 'Sesi tidak valid.' });
      const b = await readBody(req);
      const token = String(b.token || '').slice(0, 4096);
      if (!token) return json(res, 400, { error: 'Token push wajib diisi.' });
      const now = Date.now();
      db.prepare(`INSERT INTO push_tokens (token, user_id, platform, created_at, updated_at) VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(token) DO UPDATE SET user_id = excluded.user_id, platform = excluded.platform, updated_at = excluded.updated_at`)
        .run(token, u.id, String(b.platform || ''), now, now);
      return json(res, 200, { ok: true, pushEnabled: pushActive() });
    }
    if (route === 'POST /api/push/send') {
      const u = authUser(req);
      if (!u) return json(res, 401, { error: 'Sesi tidak valid.' });
      const b = await readBody(req);
      const userId = String(b.userId || '');
      const target = db.prepare('SELECT id FROM users WHERE id = ?').get(userId);
      if (!target) return json(res, 404, { error: 'Penerima tidak ditemukan.' });
      const title = String(b.title || 'Seliho Kayo').slice(0, 120);
      const body = String(b.body || '').slice(0, 240);
      const link = String(b.link || '');
      const type = String(b.type || 'system');
      if (!/^\/[a-z0-9/_?=&-]*$/i.test(link) || link.startsWith('//') || link.includes('\\')) return json(res, 400, { error: 'Tautan notifikasi tidak valid.' });
      if (!['order', 'sanction', 'report', 'promo', 'system', 'chat', 'account'].includes(type)) return json(res, 400, { error: 'Tipe notifikasi tidak valid.' });
      if (u.role !== 'admin' && userId !== u.id) {
        const stateRow = db.prepare('SELECT snapshot FROM app_state WHERE id = 1').get();
        const snap = stateRow ? JSON.parse(stateRow.snapshot) : null;
        const stores = snap?.stores || [];
        const myStoreIds = new Set(stores.filter((s) => s.ownerId === u.id).map((s) => s.id));
        const related = (snap?.orders || []).some((o) => (o.buyerId === u.id && myStoreIds.has(o.storeId) && o.storeId && stores.find((s) => s.id === o.storeId)?.ownerId === userId) || (myStoreIds.has(o.storeId) && o.buyerId === userId));
        const relatedChat = (snap?.chats || []).some((m) => (m.buyerId === u.id && stores.find((s) => s.id === m.storeId)?.ownerId === userId) || (myStoreIds.has(m.storeId) && m.buyerId === userId));
        if (!related && !relatedChat && !['order', 'chat'].includes(type)) return json(res, 403, { error: 'Akses ditolak.' });
        if (type === 'order' && !related) return json(res, 403, { error: 'Akses ditolak.' });
        if (type === 'chat' && !relatedChat) return json(res, 403, { error: 'Akses ditolak.' });
      }
      if (!pushActive()) return json(res, 200, { ok: true, sent: 0, pushEnabled: false });
      const tokens = db.prepare('SELECT token FROM push_tokens WHERE user_id = ?').all(userId);
      let sent = 0;
      for (const t of tokens) {
        if (await sendFcm(t.token, title, body, { link, type })) sent += 1;
      }
      return json(res, 200, { ok: true, sent, pushEnabled: true });
    }

    // ---------- SINKRONISASI & FOTO ----------
    if (route === 'GET /api/sync/state') {
      const u = authUser(req);
      if (!u) return json(res, 401, { error: 'Sesi tidak valid.' });
      const row = db.prepare('SELECT rev, updated_at, snapshot FROM app_state WHERE id = 1').get();
      const full = row ? JSON.parse(row.snapshot) : null;
      const visible = full ? visibleSnapshot({ ...EMPTY_STATE(), ...full }, u) : null;
      return json(res, 200, row ? { rev: row.rev, updatedAt: row.updated_at, snapshot: sanitizeSnapshot(visible) } : { rev: 0, snapshot: null });
    }
    if (route === 'PUT /api/sync/state') {
      const u = authUser(req);
      if (!u) return json(res, 401, { error: 'Sesi tidak valid.' });
      const b = await readBody(req, 8 * 1024 * 1024);
      if (!b.snapshot || typeof b.snapshot !== 'object') return json(res, 400, { error: 'snapshot wajib berupa objek.' });
      const cur = db.prepare('SELECT rev, snapshot FROM app_state WHERE id = 1').get();
      if (cur && Number(b.baseRev ?? -1) !== cur.rev && !b.force) return json(res, 409, { error: 'conflict', rev: cur.rev });
      const prevFull = cur ? { ...EMPTY_STATE(), ...JSON.parse(cur.snapshot) } : EMPTY_STATE();
      const vis = visibleSnapshot(prevFull, u);
      const incoming = normalizeIncoming(prevFull, vis, b.snapshot, u);
      const denied = authorizeSnapshot(vis, incoming, u);
      if (denied) return json(res, 403, { error: denied });
      const merged = mergeSnapshot(prevFull, incoming, vis, u);
      mergeUsersIntoDb(prevFull, merged, u);
      const rev = (cur?.rev ?? 0) + 1;
      db.prepare(`INSERT INTO app_state (id, rev, updated_at, updated_by, snapshot) VALUES (1, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET rev = excluded.rev, updated_at = excluded.updated_at, updated_by = excluded.updated_by, snapshot = excluded.snapshot`)
        .run(rev, Date.now(), u.id, JSON.stringify(sanitizeSnapshot(merged)));
      return json(res, 200, { rev });
    }
    if (route === 'POST /api/uploads') {
      const u = authUser(req);
      if (!u) return json(res, 401, { error: 'Sesi tidak valid.' });
      const b = await readBody(req, 3 * 1024 * 1024);
      const m = String(b.dataUrl || '').match(/^data:image\/(jpeg|png|webp);base64,([A-Za-z0-9+/=]+)$/);
      if (!m) return json(res, 400, { error: 'Format gambar harus JPEG/PNG/WebP base64.' });
      const buf = Buffer.from(m[2], 'base64');
      if (buf.length > 2 * 1024 * 1024) return json(res, 400, { error: 'Ukuran gambar maksimal 2 MB.' });
      const isJpg = buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff;
      const isPng = buf.length >= 8 && buf.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]));
      const isWebp = buf.length >= 12 && buf.subarray(0, 4).toString('latin1') === 'RIFF' && buf.subarray(8, 12).toString('latin1') === 'WEBP';
      if (m[1] === 'jpeg' && !isJpg) return json(res, 400, { error: 'Berkas gambar tidak valid.' });
      if (m[1] === 'png' && !isPng) return json(res, 400, { error: 'Berkas gambar tidak valid.' });
      if (m[1] === 'webp' && !isWebp) return json(res, 400, { error: 'Berkas gambar tidak valid.' });
      const name = `${randomUUID()}.${m[1] === 'jpeg' ? 'jpg' : m[1]}`;
      writeFileSync(path.join(DATA_DIR, 'uploads', name), buf);
      return json(res, 201, { url: `${PUBLIC_URL}/uploads/${name}` });
    }
    const upMatch = url.pathname.match(/^\/uploads\/([a-z0-9-]+\.(jpg|png|webp))$/i);
    if (req.method === 'GET' && upMatch) {
      const { readFileSync, existsSync } = await import('node:fs');
      const file = path.join(DATA_DIR, 'uploads', upMatch[1]);
      if (!existsSync(file)) return json(res, 404, { error: 'not_found' });
      const type = upMatch[2] === 'jpg' ? 'image/jpeg' : `image/${upMatch[2]}`;
      res.writeHead(200, { 'Content-Type': type, 'Access-Control-Allow-Origin': '*', 'Cache-Control': 'public, max-age=86400', ...SECURITY_HEADERS });
      return res.end(readFileSync(file));
    }

    return json(res, 404, { error: 'not_found' });
  } catch (err) {
    if (err?.message === 'invalid_json') return json(res, 400, { error: 'JSON tidak valid.' });
    if (err?.message === 'payload_too_large') return json(res, 413, { error: 'Payload terlalu besar.' });
    console.error('[ERROR]', route, err);
    return json(res, 500, { error: 'Terjadi kesalahan server.' });
  }
});

function mapPayment(p) {
  return {
    paymentId: p.id, orderId: p.order_id, method: p.method, provider: p.provider, amount: p.amount, status: p.status,
    gatewayTxnId: p.gateway_txn_id || undefined, qrString: p.qr_string || undefined, qrUrl: p.qr_url || undefined,
    merchantName: MERCHANT_NAME, expiresAt: p.expires_at || undefined,
    failureReason: p.status === 'expired' ? 'Batas waktu pembayaran QRIS habis.' : p.status === 'failed' ? 'Pembayaran ditolak penyedia.' : undefined,
  };
}

// Akun admin awal dari environment server (tidak pernah ditanam di aplikasi).
if (process.env.ADMIN_EMAIL && process.env.ADMIN_PASSWORD) {
  const em = process.env.ADMIN_EMAIL.trim().toLowerCase();
  if (validateEmail(em) && String(process.env.ADMIN_PASSWORD).length >= 8) {
    const exists = db.prepare('SELECT id FROM users WHERE email = ?').get(em);
    if (!exists) {
      db.prepare(`INSERT INTO users (id, name, email, phone, kecamatan, role, status, password_hash, email_verified, phone_verified, created_at)
        VALUES (?, 'Administrator', ?, ?, NULL, 'admin', 'active', ?, 1, 0, ?)`)
        .run(newId('u'), em, process.env.ADMIN_PHONE || `adm${Date.now().toString().slice(-9)}`, hashPassword(String(process.env.ADMIN_PASSWORD)), Date.now());
      console.log(`  Admin awal dibuat: ${em}`);
    } else {
      db.prepare('UPDATE users SET role = ?, status = ? WHERE email = ?').run('admin', 'active', em);
      console.log(`  Admin awal diperbarui: ${em}`);
    }
  }
}

server.listen(PORT, () => {
  console.log(`Seliho Kayo server berjalan di ${PUBLIC_URL} (port ${PORT})`);
  console.log(`  QRIS Midtrans : ${config().qrisActive ? `AKTIF (${config().qrisSandbox ? 'sandbox' : 'produksi'})` : 'BELUM AKTIF — set MIDTRANS_SERVER_KEY & MIDTRANS_CLIENT_KEY'}`);
  console.log(`  OTP email     : ${config().otpActive ? 'AKTIF' : 'BELUM AKTIF — set RESEND_API_KEY & EMAIL_FROM'}`);
  console.log(`  Webhook QRIS  : ${PUBLIC_URL}/api/payments/midtrans/webhook`);
});
