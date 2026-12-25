// shardkey - computational note. Figures run the shipped core (section CORE below).
// CORE-BEGIN: verbatim copy of <script id="shk-core"> from index.html (GF(256), shamirSplit, shamirCombine,
/* ==========================================================================
   shardkey core - Shamir's Secret Sharing over GF(256) + share format.
   Pure functions, no DOM access. The tests load exactly this block.
   Read it top to bottom; the cryptographic part is only sections 1-3.
   ========================================================================== */
(function (root) {
'use strict';

/* ---- 0. helpers ---------------------------------------------------------- */

class ShardkeyError extends Error {
  constructor(code, message, params) {
    super(message);
    this.name = 'ShardkeyError';
    this.code = code;            // stable identifier, the UI translates it
    this.params = params || {};
  }
}
const fail = (code, message, params) => { throw new ShardkeyError(code, message, params); };

const utf8enc = (s) => new TextEncoder().encode(s);
const utf8dec = (b) => new TextDecoder().decode(b);
const hex = (b) => Array.from(b, (v) => v.toString(16).padStart(2, '0')).join('').toUpperCase();

function concat(parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}
const equal = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);

/** Cryptographically secure random bytes - the ONLY randomness source in shardkey. */
function randomBytes(len) {
  const out = new Uint8Array(len);
  for (let o = 0; o < len; o += 65536) root.crypto.getRandomValues(out.subarray(o, Math.min(o + 65536, len)));
  return out;
}
const sha256 = async (b) => new Uint8Array(await root.crypto.subtle.digest('SHA-256', b));
const hash8 = async (b) => (await sha256(b)).subarray(0, 8);  // integrity tag for the shared payload

/* ---- 1. GF(256) arithmetic ------------------------------------------------
   Bytes are elements of GF(2^8) = GF(2)[x] / (x^8 + x^4 + x^3 + x + 1)  (0x11B, as in AES).
   Addition and subtraction are both XOR. Multiplication uses log/exp tables
   built from the generator 3 (which has multiplicative order 255). */

const EXP = new Uint8Array(510);  // EXP[i] = 3^i, doubled so that EXP[a + b] never needs "% 255"
const LOG = new Uint8Array(256);  // LOG[3^i] = i   (LOG[0] is unused)
for (let i = 0, x = 1; i < 255; i++) {
  EXP[i] = EXP[i + 255] = x;
  LOG[x] = i;
  let x2 = x << 1;               // x * 2
  if (x2 & 0x100) x2 ^= 0x11b;   // reduce modulo the field polynomial
  x = x2 ^ x;                    // x * 3 = x * 2 + x
}
const gmul = (a, b) => (a && b ? EXP[LOG[a] + LOG[b]] : 0);
const ginv = (a) => { if (!a) fail('INTERNAL', 'inverse of 0'); return EXP[255 - LOG[a]]; };
const gdiv = (a, b) => gmul(a, ginv(b));

/* ---- 2. Shamir split / combine --------------------------------------------
   For every byte s of the secret we pick a random polynomial of degree k-1
        f(x) = s + c1*x + c2*x^2 + ... + c(k-1)*x^(k-1)        (all in GF(256))
   with s = f(0) and c1..c(k-1) uniformly random. Share i is the point (i, f(i)).
   Any k points determine f (Lagrange), and with it s = f(0).
   With k-1 points every possible s is equally likely -> they reveal nothing. */

const MAX_N = 16;
function checkKN(k, n) {
  if (!Number.isInteger(k) || !Number.isInteger(n) || k < 2 || n < k || n > MAX_N)
    fail('BAD_PARAMS', `need 2 <= k <= n <= ${MAX_N}`, { k, n });
}

/** secret: Uint8Array -> array of n Uint8Arrays; share i belongs to x = i + 1 (x = 0 is the secret itself). */
function shamirSplit(secret, k, n) {
  checkKN(k, n);
  const L = secret.length;
  const coef = randomBytes(L * (k - 1));                     // c1..c(k-1) for every byte
  const shares = Array.from({ length: n }, () => new Uint8Array(L));
  for (let b = 0; b < L; b++) {
    for (let i = 0; i < n; i++) {
      const x = i + 1;
      let y = 0;                                              // Horner: ((c(k-1)*x + ...)*x + c1)*x + s
      for (let j = k - 1; j >= 1; j--) y = gmul(y, x) ^ coef[b * (k - 1) + j - 1];
      shares[i][b] = gmul(y, x) ^ secret[b];
    }
  }
  coef.fill(0);
  return shares;
}

/** points: [{ x, y: Uint8Array }] with distinct x in 1..255 -> f(0) via Lagrange interpolation. */
function shamirCombine(points) {
  const L = points[0].y.length;
  const out = new Uint8Array(L);
  const seen = new Set();
  for (const p of points) {
    if (!p.x || p.x > 255 || seen.has(p.x) || p.y.length !== L) fail('INTERNAL', 'bad points');
    seen.add(p.x);
  }
  for (let i = 0; i < points.length; i++) {
    // basis polynomial at 0:  l_i(0) = prod_{j != i}  x_j / (x_i - x_j)   (minus = XOR)
    let num = 1, den = 1;
    for (let j = 0; j < points.length; j++) {
      if (j === i) continue;
      num = gmul(num, points[j].x);
      den = gmul(den, points[i].x ^ points[j].x);
    }
    const li = gdiv(num, den);
    for (let b = 0; b < L; b++) out[b] ^= gmul(points[i].y[b], li);
  }
  return out;
}

/* ---- 3. Checksums and Base32 ----------------------------------------------- */

const CRC_TABLE = new Uint32Array(256);
for (let n = 0; n < 256; n++) {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  CRC_TABLE[n] = c >>> 0;
}
function crc32(bytes) {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) c = CRC_TABLE[(c ^ bytes[i]) & 255] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
function withCrc(body) {            // body + big-endian CRC-32
  const out = new Uint8Array(body.length + 4);
  out.set(body);
  new DataView(out.buffer).setUint32(body.length, crc32(body));
  return out;
}
const crcOk = (b) => b.length > 4 && new DataView(b.buffer, b.byteOffset, b.length).getUint32(b.length - 4) === crc32(b.subarray(0, b.length - 4));

// RFC 4648 Base32, no padding. Upper-case A-Z2-7 is QR "alphanumeric" mode compatible (5.5 bits/char),
// case-insensitive for humans and free of look-alikes such as 0/O and 1/l.
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function b32enc(bytes) {
  let out = '', bits = 0, val = 0;
  for (const b of bytes) {
    val = (val << 8) | b; bits += 8;
    while (bits >= 5) { out += B32[(val >>> (bits - 5)) & 31]; bits -= 5; }
    val &= (1 << bits) - 1;
  }
  return bits ? out + B32[(val << (5 - bits)) & 31] : out;
}
function b32dec(s) {
  const out = [];
  let bits = 0, val = 0;
  for (let i = 0; i < s.length; i++) {
    const v = B32.indexOf(s[i]);
    if (v < 0) fail('BAD_ENCODING', `invalid character "${s[i]}" at position ${i + 1}`, { char: s[i], pos: i + 1 });
    val = (val << 5) | v; bits += 5;
    if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; val &= (1 << bits) - 1; }
  }
  if (bits >= 5 || val) fail('TRUNCATED', 'share text is incomplete');
  return Uint8Array.from(out);
}

/* ---- 4. Share format (version 1) ---------------------------------------------
   Text:   "SHK1-" + Base32( header | payload | CRC32 )

   offset  size  field
   0       1     flags   bit0 = payload is an AES key (else: the secret itself)
                         bit1 = AES ciphertext is embedded in the share
   1       6     set id  (random, identical in all shares of one split)
   7       1     ((k-1) << 4) | (n-1)
   8       1     x       share index 1..n   (x = 0 would be the secret and is never used)
   9       L     Shamir share bytes
                   direct mode: L = len(secret payload) + 8
                   AES mode:    L = 40   (32-byte key + 8-byte hash)
   9+L     ...   AES mode with bit1: iv(12) | ciphertext | GCM tag(16)
   end-4   4     CRC-32 of everything before it

   The Shamir-shared payload ("secret payload") is
        type(1) | [file: nameLen(1) name] | data | hash8      (direct mode)
        key(32) | hash8                                       (AES mode)
   where hash8 = first 8 bytes of SHA-256 of what precedes it (direct) or of the
   plaintext (AES). The hash is part of the *shared* bytes, so it leaks nothing below k shares. */

const VERSION = 1;
const PREFIX = 'SHK' + VERSION + '-';
const MAX_QR_CHARS = 700;               // keep QR codes at roughly version <= 17: easy to scan from paper
const MAX_DATA_BYTES = 50 * 1024 * 1024;

function encodeShare(s) {
  const flags = (s.aes ? 1 : 0) | (s.embedded ? 2 : 0);
  const body = concat([[flags], s.setId, [((s.k - 1) << 4) | (s.n - 1), s.x], s.data, s.ct || new Uint8Array(0)]);
  return PREFIX + b32enc(withCrc(body));
}

/** Text -> share object. Throws ShardkeyError with a specific code on any problem. */
function parseShare(text) {
  const t = String(text).replace(/\s+/g, '').toUpperCase();     // tolerate spaces, line breaks, lower case
  const m = /^SHK(\d+)-/.exec(t);
  if (!m) fail('BAD_PREFIX', 'not a shardkey share (must start with "SHK1-")');
  if (Number(m[1]) !== VERSION) fail('UNSUPPORTED_VERSION', `unsupported share version ${m[1]}`, { version: m[1] });
  const body = t.slice(m[0].length).replace(/-/g, '');
  const b = b32dec(body);
  if (b.length < 9 + 4 + 1) fail('TRUNCATED', 'share text is incomplete');
  if (!crcOk(b)) fail('BAD_CHECKSUM', 'checksum mismatch - typo or scan error');

  const flags = b[0], aes = !!(flags & 1), embedded = !!(flags & 2);
  const k = (b[7] >> 4) + 1, n = (b[7] & 15) + 1, x = b[8];
  if (flags & ~3 || (embedded && !aes) || k < 2 || n < k || x < 1 || x > n)
    fail('BAD_HEADER', 'share header is invalid');
  const payload = b.subarray(9, b.length - 4);
  let data, ct = null;
  if (aes) {
    if (payload.length < 40 + (embedded ? 28 : 0)) fail('TRUNCATED', 'share text is incomplete');
    if (!embedded && payload.length !== 40) fail('BAD_HEADER', 'share header is invalid');
    data = payload.slice(0, 40);
    if (embedded) ct = payload.slice(40);
  } else {
    if (payload.length < 9) fail('TRUNCATED', 'share text is incomplete');
    data = payload.slice();
  }
  const setId = b.slice(1, 7);
  return { aes, embedded, setId, setIdHex: hex(setId), k, n, x, data, ct, text: PREFIX + body };
}

/** Split pasted text that may contain several shares into one string per share. */
const extractShares = (text) => String(text).split(/(?=SHK\d+-)/i).map((s) => s.trim()).filter(Boolean);

/** Add a parsed share to a collection (mutates it). Returns 'added' or 'duplicate'; throws on conflicts. */
function addShare(list, share) {
  if (list.length) {
    const f = list[0];
    if (share.setIdHex !== f.setIdHex) fail('MIXED_SETS', 'share belongs to a different set', { a: f.setIdHex, b: share.setIdHex });
    if (share.k !== f.k || share.n !== f.n || share.aes !== f.aes || share.embedded !== f.embedded || share.data.length !== f.data.length)
      fail('INCONSISTENT', 'shares of one set disagree on their parameters', { x: share.x });
    const same = list.find((s) => s.x === share.x);
    if (same) {
      if (same.text === share.text) return 'duplicate';
      fail('DUPLICATE_INDEX', `two different shares claim index ${share.x}`, { x: share.x });
    }
  }
  list.push(share);
  return 'added';
}

/* ---- 5. Ciphertext file (large secrets) -------------------------------------
   "SHKC" | version(1) | set id(6) | iv(12) | ciphertext+tag | CRC32          */

function encodeCtFile(setId, blob) {
  return withCrc(concat([utf8enc('SHKC'), [VERSION], setId, blob]));
}
function parseCtFile(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (b.length < 4 + 1 + 6 + 12 + 16 + 4 || utf8dec(b.subarray(0, 4)) !== 'SHKC' || b[4] !== VERSION || !crcOk(b))
    fail('BAD_CT_FILE', 'not a (valid) shardkey ciphertext file');
  const setId = b.slice(5, 11);
  return { setId, setIdHex: hex(setId), blob: b.slice(11, b.length - 4) };
}

/* ---- 6. High level: split and recover ---------------------------------------- */

const aad = (setId) => concat([utf8enc('SHK' + VERSION), setId]);   // binds the ciphertext to its set
async function aesKey(raw, usage) { return root.crypto.subtle.importKey('raw', raw, 'AES-GCM', false, [usage]); }

function clampUtf8(str, max) {
  let b = utf8enc(str);
  while (b.length > max) { str = Array.from(str).slice(0, -1).join(''); b = utf8enc(str); }
  return b;
}
function packPlain(kind, name, data) {
  if (kind === 'text') return concat([[0], data]);
  const nb = clampUtf8(name || 'file', 255);
  return concat([[1, nb.length], nb, data]);
}
function unpackPlain(p) {
  if (p.length >= 1 && p[0] === 0) return { kind: 'text', name: '', data: p.slice(1) };
  if (p.length >= 2 && p[0] === 1 && p.length >= 2 + p[1]) return { kind: 'file', name: utf8dec(p.subarray(2, 2 + p[1])), data: p.slice(2 + p[1]) };
  fail('BAD_PAYLOAD', 'unknown payload type');
}

/**
 * opts: { data: Uint8Array, kind: 'text'|'file', name?, k, n, mode?: 'auto'|'aes', maxChars? }
 * auto: share the data directly if every share fits into one QR code, otherwise encrypt with AES-256-GCM
 *       and share only the key. In AES mode the ciphertext is embedded in each share when that fits,
 *       otherwise it is returned separately as `ciphertextFile`.
 * returns { setId, k, n, mode: 'direct'|'aes', embedded, shares: [{ index, text }], ciphertextFile: Uint8Array|null }
 */
async function split(opts) {
  const { k, n, kind, name, data } = opts;
  const mode = opts.mode || 'auto', maxChars = opts.maxChars || MAX_QR_CHARS;
  checkKN(k, n);
  if (!(data instanceof Uint8Array)) fail('BAD_PARAMS', 'data must be a Uint8Array');
  if (data.length > MAX_DATA_BYTES) fail('TOO_LARGE', 'secret is too large', { max: MAX_DATA_BYTES });
  const setId = randomBytes(6);
  const plain = packPlain(kind, name, data);
  const make = (aes, embedded, ct, payload) =>
    shamirSplit(payload, k, n).map((d, i) => ({ index: i + 1, text: encodeShare({ aes, embedded, setId, k, n, x: i + 1, data: d, ct }) }));
  const result = (mode, embedded, shares, ciphertextFile) => ({ setId: hex(setId), k, n, mode, embedded, shares, ciphertextFile });

  if (mode === 'auto') {                                      // direct mode
    const shares = make(false, false, null, concat([plain, await hash8(plain)]));
    if (shares[0].text.length <= maxChars) return result('direct', false, shares, null);
  }
  const key = randomBytes(32), iv = randomBytes(12);          // AES mode: the random key is what gets shared
  const ct = new Uint8Array(await root.crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad(setId) }, await aesKey(key, 'encrypt'), plain));
  const blob = concat([iv, ct]);
  const payload = concat([key, await hash8(plain)]);
  key.fill(0);
  let shares = make(true, true, blob, payload);
  if (shares[0].text.length <= maxChars) return result('aes', true, shares, null);
  shares = make(true, false, null, payload);
  return result('aes', false, shares, encodeCtFile(setId, blob));
}

/** shares: parsed share objects; ctFile: optional bytes of a .shkc file. Resolves to { kind, name, data }. */
async function recover(shares, ctFile) {
  const list = [];
  for (const s of shares) if (addShare(list, s) === 'duplicate') fail('DUPLICATE_INDEX', `share ${s.x} was given twice`, { x: s.x });
  if (!list.length) fail('TOO_FEW', 'no shares given', { have: 0, need: null });
  const f = list[0];
  if (list.length < f.k) fail('TOO_FEW', `${list.length} of ${f.k} shares`, { have: list.length, need: f.k });

  const use = list.slice().sort((a, b) => a.x - b.x).slice(0, f.k);
  const secret = shamirCombine(use.map((s) => ({ x: s.x, y: s.data })));
  if (!f.aes) {
    const body = secret.subarray(0, secret.length - 8);
    if (!equal(secret.subarray(secret.length - 8), await hash8(body))) fail('VERIFY_FAILED', 'recovered data does not match its hash');
    return unpackPlain(body);
  }
  let blob = f.ct;
  if (!blob) {
    if (!ctFile) fail('NEED_CIPHERTEXT', 'the ciphertext file is required', { setId: f.setIdHex });
    const c = parseCtFile(ctFile);
    if (c.setIdHex !== f.setIdHex) fail('CT_MISMATCH', 'ciphertext file belongs to another set', { a: f.setIdHex, b: c.setIdHex });
    blob = c.blob;
  }
  let plain;
  try {
    plain = new Uint8Array(await root.crypto.subtle.decrypt({ name: 'AES-GCM', iv: blob.subarray(0, 12), additionalData: aad(f.setId) },
      await aesKey(secret.subarray(0, 32), 'decrypt'), blob.subarray(12)));
  } catch (e) { fail('DECRYPT_FAILED', 'decryption failed - wrong shares or damaged ciphertext'); }
  if (!equal(secret.subarray(32), await hash8(plain))) fail('VERIFY_FAILED', 'recovered data does not match its hash');
  return unpackPlain(plain);
}

/**
 * Rehearsal: check that the shares restore the secret, without handing it to the caller.
 * recover() proves the first k shares (by index) with the hash. Every further share replaces one of those k: if it lies on
 * the same curve, the result is the same. recover() alone never looks at the extra shares.
 * Resolves to { used, bad }: the indices that were proven together, and the extra or inconsistent ones that do not fit.
 */
async function rehearse(shares, ctFile) {
  (await recover(shares, ctFile)).data.fill(0);
  const f = shares[0], sorted = shares.slice().sort((a, b) => a.x - b.x);
  const used = sorted.slice(0, f.k), pt = (s) => ({ x: s.x, y: s.data });
  const secret = shamirCombine(used.map(pt)), bad = [];
  sorted.forEach((s, i) => {
    let fits = !s.ct || equal(s.ct, f.ct);                    // every sheet carries its own copy of an embedded ciphertext
    if (i >= f.k) {
      const again = shamirCombine([...used.slice(1), s].map(pt));
      fits = equal(again, secret) && fits;
      again.fill(0);
    }
    if (!fits) bad.push(s.x);
  });
  secret.fill(0);
  return { used: used.map((s) => s.x), bad };
}

root.SHK = {
  ShardkeyError, VERSION, PREFIX, MAX_N, MAX_QR_CHARS, MAX_DATA_BYTES,
  gf: { EXP, LOG, mul: gmul, inv: ginv, div: gdiv },
  shamirSplit, shamirCombine, randomBytes,
  crc32, b32enc, b32dec, utf8enc, utf8dec, hex, concat,
  encodeShare, parseShare, extractShares, addShare, encodeCtFile, parseCtFile,
  split, recover, rehearse,
};
})(globalThis);
// CORE-END

const CORE = globalThis.SHK;

// Fixed demonstration data. Figure 1 and 2: the byte s = 0x53 ("S"), k = 3, n = 5, with the
// coefficients c1 = 0xA7 and c2 = 0x1C that the original shamirSplit drew when its random source
// was replaced by these two bytes. Figure 4: shares made by the original split() with real
// randomness from the fictional text below; the "foreign" share comes from a second split of it.
const DEMO = {
  secret: 0x53, c: [0xa7, 0x1c], k: 3, n: 5,
  order: [1, 3, 4],
  text: "fictional demo secret: tulip-harbor-7391",
  shares: [
    "SHK1-ADY3LXWGCV7SGAJYMGDDI6XDJ37UJT3F5LPV7I6JZSJ7KHGMOGEGQXEN2YAR5C3CYSQ4F37EBQIZ5I7A57G5Q7QZKTJQCUE5ZSFA",
    "SHK1-ADY3LXWGCV7SGASQU6P2SJD3KLINEBKWB2LWN4S3ZVSSOIE6B74EFSKBESCZXJANXAVWBTRGE6YVYGINAZENUCHTFUIYFNNCVVGA",
    "SHK1-ADY3LXWGCV7SGA3IUBYP4KXRONA7PJQTQAWVIPVSOKJ3CTRXBJFAVYNZT3W7KAQHDX4MATVQA2L7DA64RYU6A7W75YXD76JQGDPA",
    "SHK1-ADY3LXWGCV7SGBBA5ZJGP7ZZ6IR5K3QRD7MNYNRIKWKDZWDWLVTQDDCMMBNGC4L53Z6RT2CNAISVKRLLC3T3TFPMMQ32OMBT3INQ"
  ],
  foreign: "SHK1-ABGBQKK7CSKCGBD6J2YYW36GVYJ3ZYEV7BC7RGYXFBZAN3SK3WV7TFEFYEIYTHFOXPXMYTZXOOZP2GNNEMISWH7AKSNALJLQJ7XA"
};

// Page helpers built on the core (not part of shardkey itself; checked against it, see footer).
const NOTE = (() => {
  const { mul, div } = CORE.gf;
  // f(x) = s + c1 x + c2 x^2 + ... by Horner, exactly as in shamirSplit
  function poly(s, c, x) {
    let y = 0;
    for (let j = c.length; j >= 1; j--) y = mul(y, x) ^ c[j - 1];
    return mul(y, x) ^ s;
  }
  // Lagrange basis l_i(t) = prod_{j != i} (t - x_j) / (x_i - x_j), minus = XOR
  function basis(xs, i, t) {
    let num = 1, den = 1;
    xs.forEach((xj, j) => { if (j !== i) { num = mul(num, t ^ xj); den = mul(den, xs[i] ^ xj); } });
    return div(num, den);
  }
  const evalAt = (pts, t) => pts.reduce((acc, p, i) => acc ^ mul(p.y, basis(pts.map(q => q.x), i, t)), 0);
  // length of one share text, Equations (5) and (6)
  const chars = (bodyBytes) => CORE.PREFIX.length + Math.ceil(8 * bodyBytes / 5);
  function lengths(d, M) {
    const direct = chars(9 + (1 + d + 8) + 4);
    const embedded = chars(9 + 40 + (12 + 1 + d + 16) + 4);
    const separate = chars(9 + 40 + 4);
    const mode = direct <= M ? "direct" : embedded <= M ? "aes-embedded" : "aes-file";
    return { direct, embedded, separate, mode, used: mode === "direct" ? direct : mode === "aes-embedded" ? embedded : separate };
  }
  return { poly, basis, evalAt, lengths };
})();

const TEX = {
  "tex-1": String.raw`\begin{aligned} f(x) &= s \oplus c_1 x \oplus c_2 x^{2} \oplus \cdots \oplus c_{k-1} x^{k-1},\\ \text{share}_i &= \bigl(i,\; f(i)\bigr), \qquad i = 1,\dots,n \end{aligned}`,
  "tex-2": String.raw`\begin{aligned} a \oplus b &= a \;\mathtt{xor}\; b,\\ a \cdot b &= E\bigl[\Lambda[a] + \Lambda[b]\bigr] \quad (a,b \neq 0),\\ E[i] &= 3^{i} \bmod \mathtt{0x11B},\\ a^{-1} &= E\bigl[255 - \Lambda[a]\bigr] \end{aligned}`,
  "tex-3": String.raw`s = f(0) = \bigoplus_{i \in S} y_i \cdot \ell_i(0), \qquad \ell_i(0) = \prod_{j \in S,\, j \neq i} \frac{x_j}{x_i \oplus x_j}`,
  "tex-4": String.raw`\begin{aligned} &\#\bigl\{ f : \deg f < k,\; f(0) = s',\; f(x_i) = y_i \;\forall i \in S \bigr\} = 1\\ &\text{for every } s' \in \mathrm{GF}(2^8) \text{ and } |S| = k-1 \end{aligned}`,
  "tex-5": String.raw`\begin{aligned} |T| &= 5 + \bigl\lceil \tfrac{8}{5}\,(9 + L + |C| + 4) \bigr\rceil,\\ \text{direct:}\quad L &= 1 + d + 8,\;\; |C| = 0,\\ \text{AES, embedded:}\quad L &= 40,\;\; |C| = 12 + 1 + d + 16 \end{aligned}`,
  "tex-6": String.raw`\text{mode} = \begin{cases} \text{direct} & |T_{\mathrm{direct}}| \le M\\ \text{AES, embedded} & \text{else, } |T_{\mathrm{AES}}| \le M\\ \text{AES} + \texttt{.shkc} & \text{otherwise} \end{cases}`,
  "tex-7": String.raw`\begin{aligned} \text{accept } \hat p &\iff \mathrm{tail}_8(\hat p) = \mathrm{SHA256}\bigl(\mathrm{head}(\hat p)\bigr)_{0..7},\\ \text{accept share} &\iff \mathrm{CRC32}(\text{body}) = \text{last 4 bytes} \end{aligned}`
};

// ---------- helpers ----------
const SVGNS = "http://www.w3.org/2000/svg";
const FONT = "Latin Modern Roman, serif";
function el(name, attrs, text) {
  const node = document.createElementNS(SVGNS, name);
  for (const k in attrs) node.setAttribute(k, attrs[k]);
  if (text !== undefined) node.textContent = text;
  return node;
}
function txt(x, y, s, extra) {
  return el("text", Object.assign({ x, y, "font-family": FONT, "font-size": 13, fill: "#000", "text-anchor": "middle" }, extra || {}), s);
}
function mark(kind, x, y, s) {
  if (kind === "square") return el("rect", { x: x - s * 0.95, y: y - s * 0.95, width: s * 1.9, height: s * 1.9, fill: "#000" });
  if (kind === "triangle") return el("polygon", { points: `${x},${y - s - 1} ${x + s + 1.2},${y + s} ${x - s - 1.2},${y + s}`, fill: "#000" });
  if (kind === "diamond") return el("polygon", { points: `${x},${y - s - 1} ${x + s + 1},${y} ${x},${y + s + 1} ${x - s - 1},${y}`, fill: "#000" });
  if (kind === "open") return el("circle", { cx: x, cy: y, r: s * 0.9, fill: "#fff", stroke: "#000", "stroke-width": 1.1 });
  if (kind === "grey") return el("circle", { cx: x, cy: y, r: s * 0.9, fill: "#fff", stroke: "#9a9a9a", "stroke-width": 1.1 });
  return el("circle", { cx: x, cy: y, r: s, fill: "#000" });
}
function hatch(svg, id) {
  const defs = el("defs", {});
  const p = el("pattern", { id, width: 5, height: 5, patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)" });
  p.append(el("line", { x1: 0, y1: 0, x2: 0, y2: 5, stroke: "#000", "stroke-width": 1.3 }));
  defs.append(p); svg.append(defs);
}
function frame(svg, F, yTicks, fmt) {
  svg.append(el("rect", { x: F.l, y: F.t, width: F.r - F.l, height: F.b - F.t, fill: "none", stroke: "#000", "stroke-width": 0.9 }));
  const yAt = v => F.b - (v - F.y0) / (F.y1 - F.y0) * (F.b - F.t);
  yTicks.forEach(v => {
    svg.append(el("line", { x1: F.l, y1: yAt(v), x2: F.l + 6, y2: yAt(v), stroke: "#000", "stroke-width": 0.8 }));
    svg.append(el("line", { x1: F.r - 6, y1: yAt(v), x2: F.r, y2: yAt(v), stroke: "#000", "stroke-width": 0.8 }));
    svg.append(txt(F.l - 10, yAt(v) + 4.5, fmt(v), { "text-anchor": "end" }));
  });
  return yAt;
}
function xTicks(svg, F, xAt, ticks, fmt) {
  ticks.forEach(v => {
    svg.append(el("line", { x1: xAt(v), y1: F.b, x2: xAt(v), y2: F.b - 6, stroke: "#000", "stroke-width": 0.8 }));
    svg.append(el("line", { x1: xAt(v), y1: F.t, x2: xAt(v), y2: F.t + 6, stroke: "#000", "stroke-width": 0.8 }));
    svg.append(txt(xAt(v), F.b + 19, fmt(v)));
  });
}
function animate({ svg, steps, draw, pauseBtn, resetBtn, stepMs = 1700, holdMs = 4000 }) {
  const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  let shown = 0, wait = 500, last = 0, userPaused = reduce, visible = true, raf = null;
  const running = () => !userPaused && visible;
  function loop(ts) {
    raf = null;
    if (!running()) { last = 0; return; }
    const dt = last ? Math.min(ts - last, 100) : 0; last = ts;
    wait -= dt;
    if (wait <= 0) {
      if (shown < steps()) { shown += 1; wait = shown === steps() ? holdMs : stepMs; } else { shown = 0; wait = 700; }
      draw(shown);
    }
    raf = requestAnimationFrame(loop);
  }
  const kick = () => { if (running() && !raf) raf = requestAnimationFrame(loop); };
  const api = {
    restart() { shown = userPaused ? steps() : 0; wait = 500; draw(shown); kick(); },
    pause() { userPaused = true; pauseBtn.textContent = "Play"; },
  };
  pauseBtn.addEventListener("click", () => { userPaused = !userPaused; pauseBtn.textContent = userPaused ? "Play" : "Pause"; kick(); });
  resetBtn.addEventListener("click", api.restart);
  new IntersectionObserver(([e]) => { visible = e.isIntersecting; kick(); }).observe(svg);
  if (reduce) { shown = steps(); pauseBtn.textContent = "Play"; }
  draw(shown); kick();
  return api;
}
const h2 = v => "0x" + v.toString(16).toUpperCase().padStart(2, "0");

// ---------- equations ----------
for (const id in TEX) {
  const node = document.getElementById(id);
  if (node && window.katex) window.katex.render(TEX[id], node, { displayMode: true, throwOnError: false, output: "html" });
}

// ---------- Figure 1: split one byte, recover it from k shares ----------
(() => {
  const svg = document.getElementById("fig1");
  if (!svg) return;
  const $ = id => document.getElementById(id);
  const protocol = $("protocol1");
  const { secret, c, k, n } = DEMO;
  const ys = Array.from({ length: n }, (_, i) => NOTE.poly(secret, c, i + 1));
  const F = { l: 64, r: 640, t: 16, b: 250, y0: 0, y1: 255 };
  const xAt = x => F.l + 40 + x * (F.r - F.l - 80) / n;
  let manual = null;   // a set of indices chosen with the chips, or null while the animation runs

  function draw(shown) {
    const have = manual ? [...manual].sort((a, b) => a - b) : DEMO.order.slice(0, shown);
    svg.textContent = "";
    const yAt = frame(svg, F, [0, 64, 128, 192, 255], v => String(v));
    xTicks(svg, F, xAt, [0, 1, 2, 3, 4, 5], v => String(v));
    svg.append(txt(F.r - 4, F.b + 37, "x", { "font-style": "italic", "font-size": 15, "text-anchor": "end" }));
    svg.append(txt(22, (F.t + F.b) / 2 + 5, "y", { "font-style": "italic", "font-size": 15 }));
    svg.append(el("line", { x1: xAt(0), y1: F.t + 6, x2: xAt(0), y2: F.b - 6, stroke: "#aaa", "stroke-width": 0.8, "stroke-dasharray": "3 3" }));
    ys.forEach((y, i) => {
      const x = i + 1, got = have.includes(x);
      svg.append(mark(got ? "circle" : "open", xAt(x), yAt(y), 4.8));
      svg.append(txt(xAt(x) + 10, yAt(y) + 4.5, String(y), { "font-size": 12.5, "text-anchor": "start", fill: got ? "#000" : "#777" }));
    });
    const btns = document.querySelectorAll("#chips1 button");
    btns.forEach(b => b.setAttribute("aria-pressed", have.includes(+b.dataset.x) ? "true" : "false"));
    btns.forEach(b => { b.style.background = have.includes(+b.dataset.x) ? "#000" : "#fff"; b.style.color = have.includes(+b.dataset.x) ? "#fff" : "#000"; });
    if (have.length >= k) {
      const use = have.slice(0, k);   // the first k by index, as recover() does
      const pts = use.map(x => ({ x, y: Uint8Array.of(ys[x - 1]) }));
      const s = CORE.shamirCombine(pts)[0];
      svg.append(mark("diamond", xAt(0), yAt(s), 5.6));
      svg.append(txt(xAt(0) + 11, yAt(s) + 4.5, s + " = " + h2(s), { "font-size": 12.5, "text-anchor": "start", "font-weight": 700 }));
      const xs = use;
      const terms = use.map((x, i) => ({ x, y: ys[x - 1], l: NOTE.basis(xs, i, 0) }));
      const prods = terms.map(t => CORE.gf.mul(t.y, t.l));
      protocol.textContent = "Shares " + use.join(", ") + (have.length > k ? " (the first " + k + " of " + have.length + ")" : "") +
        ": ℓ(0) = " + terms.map(t => t.l).join(", ") + ". s = " + terms.map(t => t.y + "·" + t.l).join(" ⊕ ") +
        " = " + prods.join(" ⊕ ") + " = " + s + " (" + h2(s) + ", the letter “" + String.fromCharCode(s) + "”).";
    } else {
      protocol.textContent = have.length === 0
        ? "Five shares exist. None is collected yet; the secret at x = 0 is unknown."
        : have.length + " of " + k + " shares collected (" + have.join(", ") + "). Every value of s from 0 to 255 is still consistent with them; Figure 2 shows why.";
    }
  }
  const anim = animate({ svg, steps: () => DEMO.order.length, draw: s => { if (!manual) draw(s); }, pauseBtn: $("pause1"), resetBtn: $("reset1") });
  $("reset1").addEventListener("click", () => { manual = null; anim.restart(); });
  document.querySelectorAll("#chips1 button").forEach(b => b.addEventListener("click", () => {
    if (!manual) { manual = new Set(); anim.pause(); }
    const x = +b.dataset.x;
    manual.has(x) ? manual.delete(x) : manual.add(x);
    draw(0);
  }));
})();

// ---------- Figure 2: two shares, 256 candidate secrets ----------
(() => {
  const svg = document.getElementById("fig2");
  if (!svg) return;
  const $ = id => document.getElementById(id);
  const slider = $("cand"), out = $("cand-out"), protocol = $("protocol2");
  const { secret, c } = DEMO;
  const known = [1, 3].map(x => ({ x, y: NOTE.poly(secret, c, x) }));
  // for each candidate s', the unique polynomial through (0, s'), (1, y1), (3, y3), evaluated at x = 4
  const f4 = Array.from({ length: 256 }, (_, s) => NOTE.evalAt([{ x: 0, y: s }, ...known], 4));
  const distinct = new Set(f4).size;
  const F = { l: 64, r: 640, t: 14, b: 262, y0: 0, y1: 255 };
  const xAt = v => F.l + 8 + v * (F.r - F.l - 16) / 255;
  function draw() {
    const s = +slider.value;
    out.textContent = String(s);
    svg.textContent = "";
    const yAt = frame(svg, F, [0, 64, 128, 192, 255], v => String(v));
    xTicks(svg, F, xAt, [0, 64, 128, 192, 255], v => String(v));
    svg.append(txt(F.r - 4, F.b + 37, "candidate secret s′", { "font-style": "italic", "font-size": 14, "text-anchor": "end" }));
    svg.append(txt(20, (F.t + F.b) / 2 + 5, "f(4)", { "font-style": "italic", "font-size": 14, transform: `rotate(-90 20 ${(F.t + F.b) / 2})` }));
    f4.forEach((y, v) => svg.append(el("circle", { cx: xAt(v), cy: yAt(y), r: 1.7, fill: v === s ? "#fff" : "#000" })));
    svg.append(el("line", { x1: xAt(s), y1: F.t + 6, x2: xAt(s), y2: F.b - 6, stroke: "#000", "stroke-width": 0.8, "stroke-dasharray": "4 3" }));
    svg.append(mark("square", xAt(s), yAt(f4[s]), 4.6));
    const right = s > 190;
    svg.append(txt(xAt(s) + (right ? -10 : 10), yAt(f4[s]) + (yAt(f4[s]) < F.t + 20 ? 16 : -8), "f(4) = " + f4[s], { "font-size": 12.5, "text-anchor": right ? "end" : "start", "font-weight": 700 }));
    const ok = CORE.shamirCombine([...known, { x: 4, y: f4[s] }].map(p => ({ x: p.x, y: Uint8Array.of(p.y) })))[0];
    protocol.textContent = "Known: f(1) = " + known[0].y + ", f(3) = " + known[1].y + ". If the secret were s′ = " + s +
      ", share 4 would read " + f4[s] + "; shamirCombine on shares 1, 3 and that value returns " + ok +
      ". Over all 256 candidates the third share takes " + distinct + " distinct values: one polynomial per candidate." +
      (s === secret ? " (This is the real secret of Figure 1.)" : "");
  }
  slider.addEventListener("input", draw);
  draw();
})();

// ---------- Figure 3: share length and mode against secret size ----------
(() => {
  const svg = document.getElementById("fig3");
  if (!svg) return;
  const $ = id => document.getElementById(id);
  const slider = $("maxc"), out = $("maxc-out"), protocol = $("protocol3");
  const F = { l: 64, r: 640, t: 14, b: 250, y0: 0, y1: 1800 };
  const D = 1000;
  const xAt = d => F.l + d * (F.r - F.l) / D;
  function draw() {
    const M = +slider.value;
    out.textContent = String(M);
    svg.textContent = "";
    hatch(svg, "h3");
    const yAt = frame(svg, F, [0, 400, 800, 1200, 1600], v => String(v));
    xTicks(svg, F, xAt, [0, 200, 400, 600, 800, 1000], v => String(v));
    svg.append(txt(F.r - 4, F.b + 37, "secret size d (bytes)", { "font-style": "italic", "font-size": 14, "text-anchor": "end" }));
    svg.append(txt(20, (F.t + F.b) / 2 + 5, "|T|", { "font-style": "italic", "font-size": 14, transform: `rotate(-90 20 ${(F.t + F.b) / 2})` }));
    const line = key => Array.from({ length: D / 5 + 1 }, (_, i) => i * 5).map(d => xAt(d) + "," + yAt(Math.min(F.y1, NOTE.lengths(d, M)[key]))).join(" ");
    svg.append(el("polyline", { points: line("direct"), fill: "none", stroke: "#9a9a9a", "stroke-width": 1 }));
    svg.append(el("polyline", { points: line("embedded"), fill: "none", stroke: "#9a9a9a", "stroke-width": 1, "stroke-dasharray": "2 3" }));
    // the length actually produced in auto mode: thick black
    let prev = null, seg = [];
    const flush = () => { if (seg.length > 1) svg.append(el("polyline", { points: seg.join(" "), fill: "none", stroke: "#000", "stroke-width": 2.2 })); seg = []; };
    for (let d = 0; d <= D; d++) {
      const r = NOTE.lengths(d, M);
      if (prev && prev !== r.mode) flush();
      seg.push(xAt(d) + "," + yAt(r.used)); prev = r.mode;
    }
    flush();
    svg.append(el("line", { x1: F.l, y1: yAt(M), x2: F.r, y2: yAt(M), stroke: "#000", "stroke-width": 1, "stroke-dasharray": "5 4" }));
    svg.append(txt(F.l + 10, yAt(M) - 7, "M = " + M, { "font-style": "italic", "font-size": 13.5, "text-anchor": "start" }));
    let dDirect = -1, dEmb = -1;
    for (let d = 0; d <= 100000 && (dDirect < 0 || dEmb < 0); d++) {
      const r = NOTE.lengths(d, M);
      if (dDirect < 0 && r.mode !== "direct") dDirect = d;
      if (dEmb < 0 && NOTE.lengths(d, M).embedded > M) dEmb = d;
    }
    if (dDirect >= 0 && dDirect <= D) {
      const r = NOTE.lengths(dDirect, M);
      svg.append(mark("triangle", xAt(dDirect), yAt(r.used), 4.6));
      svg.append(txt(xAt(dDirect) + 9, yAt(r.used) - 12, "d = " + dDirect + ": AES, |T| = " + r.used, { "font-size": 12.5, "text-anchor": "start" }));
    }
    const lim = NOTE.lengths(dDirect, M);
    protocol.textContent = "With M = " + M + ", text up to " + (dDirect - 1) + " bytes is shared directly (" + NOTE.lengths(dDirect - 1, M).direct +
      " characters at the limit). From " + dDirect + " bytes on, " + (lim.mode === "aes-embedded"
        ? "the share carries the AES key and the embedded ciphertext (" + lim.embedded + " characters)."
        : "the embedded variant would also exceed M (" + lim.embedded + " > " + M + "), so each share holds only the key (" + lim.separate + " characters) and the ciphertext goes into a .shkc file.");
  }
  slider.addEventListener("input", draw);
  draw();
})();

// ---------- Figure 4: recover() on presets ----------
(() => {
  const svg = document.getElementById("fig4");
  if (!svg) return;
  const $ = id => document.getElementById(id);
  const protocol = $("protocol4"), listing = $("listing4");
  // a share whose payload byte was changed and whose CRC was then recomputed: passes the checksum, fails hash8
  const forged = (() => {
    const p = CORE.parseShare(DEMO.shares[1]);
    const data = p.data.slice(); data[3] ^= 0x01;
    return CORE.encodeShare({ aes: p.aes, embedded: p.embedded, setId: p.setId, k: p.k, n: p.n, x: p.x, data, ct: p.ct });
  })();
  const typo = (() => { const s = DEMO.shares[1]; const i = 40; return s.slice(0, i) + (s[i] === "A" ? "B" : "A") + s.slice(i + 1); })();
  const PRESETS = [
    { id: "p1", label: "Shares 1, 2, 3", use: [{ t: DEMO.shares[0], x: 1 }, { t: DEMO.shares[1], x: 2 }, { t: DEMO.shares[2], x: 3 }] },
    { id: "p2", label: "Shares 2, 4", use: [{ t: DEMO.shares[1], x: 2 }, { t: DEMO.shares[3], x: 4 }] },
    { id: "p3", label: "Shares 1, 3, 4", use: [{ t: DEMO.shares[0], x: 1 }, { t: DEMO.shares[2], x: 3 }, { t: DEMO.shares[3], x: 4 }] },
    { id: "p4", label: "Typo in share 2", use: [{ t: DEMO.shares[0], x: 1 }, { t: typo, x: 2, bad: "typo" }, { t: DEMO.shares[2], x: 3 }] },
    { id: "p5", label: "Share from another set", use: [{ t: DEMO.shares[0], x: 1 }, { t: DEMO.shares[2], x: 3 }, { t: DEMO.foreign, x: 4, bad: "foreign" }] },
    { id: "p6", label: "Forged share 2, valid CRC", use: [{ t: DEMO.shares[0], x: 1 }, { t: forged, x: 2, bad: "forged" }, { t: DEMO.shares[2], x: 3 }] }
  ];
  const chips = $("chips4");
  PRESETS.forEach(p => { const b = document.createElement("button"); b.type = "button"; b.textContent = p.label; b.dataset.id = p.id; chips.append(b); });

  function cards(preset, failedAt) {
    svg.textContent = "";
    hatch(svg, "h4");
    const items = [1, 2, 3, 4].map(x => ({ x, label: "share " + x })).concat([{ x: 0, label: "other set" }]);
    const W = 108, gap = 14, x0 = (660 - (5 * W + 4 * gap)) / 2;
    items.forEach((it, i) => {
      const u = preset.use.find(q => (it.x === 0 ? q.bad === "foreign" : q.x === it.x && q.bad !== "foreign"));
      const X = x0 + i * (W + gap);
      const fill = !u ? "#fff" : u.bad ? "url(#h4)" : "#000";
      svg.append(el("rect", { x: X, y: 10, width: W, height: 54, fill: "#fff", stroke: u ? "#000" : "#aaa", "stroke-width": u ? 1.1 : 0.8 }));
      svg.append(el("rect", { x: X, y: 10, width: W, height: 16, fill, stroke: u ? "#000" : "#aaa", "stroke-width": u ? 1.1 : 0.8 }));
      svg.append(txt(X + W / 2, 47, it.label, { "font-size": 13, fill: u ? "#000" : "#777" }));
      if (u && u.bad) svg.append(txt(X + W / 2, 82, u.bad, { "font-size": 12.5, "font-style": "italic" }));
      if (failedAt && u && failedAt === u) svg.append(mark("triangle", X + W - 10, 52, 4));
    });
  }
  async function run(id) {
    const preset = PRESETS.find(p => p.id === id);
    chips.querySelectorAll("button").forEach(b => { const on = b.dataset.id === id; b.style.background = on ? "#000" : "#fff"; b.style.color = on ? "#fff" : "#000"; b.setAttribute("aria-pressed", on ? "true" : "false"); });
    listing.textContent = preset.use.map(u => u.t.replace("-", "\u2011")).join("\n");   // non-breaking hyphen after SHK1
    let failedAt = null;
    const parsed = [];
    try {
      for (const u of preset.use) { failedAt = u; parsed.push(CORE.parseShare(u.t)); }
      failedAt = null;
      const res = await CORE.recover(parsed);
      cards(preset, null);
      protocol.textContent = "recover() used shares " + parsed.map(p => p.x).join(", ") + ", combined them with (3), and the hash check (7) passed. Result (" + res.kind + "): “" + CORE.utf8dec(res.data) + "”.";
    } catch (e) {
      cards(preset, failedAt);
      const stage = failedAt ? "parseShare() rejected the share marked with a triangle" : "recover() stopped";
      protocol.textContent = stage + ": " + (e.code || "ERROR") + " – " + e.message + (e.params && e.params.a ? " (set ids " + e.params.a + " and " + e.params.b + ")" : "") + ".";
    }
  }
  chips.addEventListener("click", ev => { const b = ev.target.closest("button"); if (b) run(b.dataset.id); });
  if (!(window.crypto && window.crypto.subtle)) { protocol.textContent = "This figure needs the Web Crypto API (SHA-256), which the browser only offers on https or local pages."; return; }
  run("p1");
})();

// ---------- copy button ----------
(() => {
  const b = document.getElementById("copy");
  if (!b) return;
  b.addEventListener("click", async () => {
    const text = document.getElementById("command").textContent.trim();
    try { await navigator.clipboard.writeText(text); b.textContent = "Copied"; } catch (e) { b.textContent = "Select and copy manually"; }
    setTimeout(() => (b.textContent = "Copy the commands"), 1600);
  });
})();
