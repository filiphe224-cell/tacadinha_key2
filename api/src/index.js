/* eslint-disable no-console */
'use strict';

const crypto = require('crypto');
const express = require('express');
const cors = require('cors');

const PORT = Number(process.env.PORT) || 3000;
const KEY_SECRET = String(process.env.TACADINHA_KEY_SECRET || '');
const ADMIN_TOKEN = String(process.env.TACADINHA_ADMIN_TOKEN || '');

if (!KEY_SECRET) {
  console.warn('[license-api] Missing env: TACADINHA_KEY_SECRET');
}
if (!ADMIN_TOKEN) {
  console.warn('[license-api] Missing env: TACADINHA_ADMIN_TOKEN (generate endpoint will be locked)');
}

const BASE32_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const BASE32_LOOKUP = (() => {
  const map = new Map();
  for (let i = 0; i < BASE32_ALPHABET.length; i++) map.set(BASE32_ALPHABET[i], i);
  // Crockford aliases
  map.set('O', map.get('0'));
  map.set('I', map.get('1'));
  map.set('L', map.get('1'));
  return map;
})();

function base32Encode(buffer) {
  let bits = 0;
  let value = 0;
  let output = '';
  for (const byte of buffer) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

function base32Decode(input) {
  const s = String(input || '')
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, '');
  if (!s) return null;

  let bits = 0;
  let value = 0;
  const out = [];

  for (const ch of s) {
    const v = BASE32_LOOKUP.get(ch);
    if (typeof v !== 'number') return null;
    value = (value << 5) | v;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }

  // If there are leftover bits, they must be zero (no padding in our keys).
  if (bits > 0) {
    const mask = (1 << bits) - 1;
    if ((value & mask) !== 0) return null;
  }

  return Buffer.from(out);
}

function formatKeyGroups(base32, groupSize = 4) {
  const raw = String(base32 || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
  const parts = [];
  for (let i = 0; i < raw.length; i += groupSize) parts.push(raw.slice(i, i + groupSize));
  return parts.filter(Boolean).join('-');
}

function constantTimeEquals(a, b) {
  if (!Buffer.isBuffer(a) || !Buffer.isBuffer(b)) return false;
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function hmacTrunc(payload, bytes = 6) {
  return crypto.createHmac('sha256', KEY_SECRET).update(payload).digest().subarray(0, bytes);
}

function makeKey({ expiresAtSeconds }) {
  const payload = Buffer.alloc(9);
  payload[0] = 1; // version
  payload.writeUInt32BE(expiresAtSeconds >>> 0, 1);
  crypto.randomBytes(4).copy(payload, 5);

  const sig = hmacTrunc(payload, 6);
  const full = Buffer.concat([payload, sig]); // 15 bytes => 24 base32 chars
  const encoded = base32Encode(full);
  return formatKeyGroups(encoded, 4);
}

function validateKey(key) {
  if (!KEY_SECRET) return { valid: false, reason: 'Servidor sem secret configurado.' };

  const raw = String(key || '')
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, '');
  if (raw.length !== 24) return { valid: false, reason: 'Formato de key inválido.' };

  const bytes = base32Decode(raw);
  if (!bytes || bytes.length !== 15) return { valid: false, reason: 'Formato de key inválido.' };

  const payload = bytes.subarray(0, 9);
  const sig = bytes.subarray(9, 15);
  const expected = hmacTrunc(payload, 6);
  if (!constantTimeEquals(sig, expected)) return { valid: false, reason: 'Key inválida.' };

  const version = payload[0];
  if (version !== 1) return { valid: false, reason: 'Versão de key inválida.' };

  const expiresAtSeconds = payload.readUInt32BE(1);
  const expiresAtMs = expiresAtSeconds * 1000;
  const expiresAt = new Date(expiresAtMs).toISOString();

  if (!Number.isFinite(expiresAtMs) || expiresAtMs <= 0) {
    return { valid: false, reason: 'Key inválida.' };
  }

  if (Date.now() >= expiresAtMs) return { valid: false, reason: 'Key expirada.', expiresAt };

  return { valid: true, expiresAt };
}

function isAdmin(req) {
  const auth = String(req.headers.authorization || '');
  if (auth.startsWith('Bearer ')) return auth.slice('Bearer '.length).trim() === ADMIN_TOKEN;
  const token = String(req.headers['x-admin-token'] || '');
  return token === ADMIN_TOKEN;
}

const app = express();
app.disable('x-powered-by');
app.use(cors({ origin: '*', methods: ['GET', 'POST', 'OPTIONS'], allowedHeaders: ['content-type', 'authorization', 'x-admin-token'] }));
app.use(express.json({ limit: '64kb' }));

app.get('/', (_req, res) => res.json({ ok: true, service: 'tacadinha-license-api' }));
app.get('/healthz', (_req, res) => res.json({ ok: true }));

app.post('/v1/keys/validate', (req, res) => {
  const key = req && req.body && req.body.key;
  if (!key) return res.status(400).json({ error: 'Missing key.' });
  const result = validateKey(key);
  return res.json(result);
});

app.post('/v1/keys/generate', (req, res) => {
  if (!ADMIN_TOKEN) return res.status(500).json({ error: 'Admin token not configured.' });
  if (!isAdmin(req)) return res.status(401).json({ error: 'Unauthorized.' });
  if (!KEY_SECRET) return res.status(500).json({ error: 'Key secret not configured.' });

  const daysValid = Number(req && req.body && req.body.daysValid);
  const days = Number.isFinite(daysValid) ? Math.floor(daysValid) : 30;
  if (days < 1 || days > 3650) return res.status(400).json({ error: 'daysValid must be between 1 and 3650.' });

  const expiresAtSeconds = Math.floor(Date.now() / 1000) + days * 86400;
  const key = makeKey({ expiresAtSeconds });
  const expiresAt = new Date(expiresAtSeconds * 1000).toISOString();
  return res.json({ key, expiresAt });
});

app.listen(PORT, () => {
  console.log(`[license-api] listening on :${PORT}`);
});

