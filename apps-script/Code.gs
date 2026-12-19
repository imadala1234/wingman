/* WingMan push server for Google Apps Script.
   The app registers this phone here (doPost). A time trigger (tick) checks live flight status and sends Web Push alerts.
   Web Push needs P-256 and AES-GCM, which Apps Script lacks, so they are implemented below in plain JavaScript (BigInt). */

/* BigInt constants (the Apps Script editor rejects 123n literals) */
var B0 = BigInt(0);
var B1 = BigInt(1);
var B2 = BigInt(2);
var B3 = BigInt(3);
var B4 = BigInt(4);
var B8 = BigInt(8);
var B64 = BigInt(64);
/* ---------- P-256 + AES-GCM + HKDF in plain JS ---------- */
var P = BigInt('0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff');
var N = BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551');
var GX = BigInt('0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296');
var GY = BigInt('0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5');
function mod(a, m) { var r = a % m; return r >= B0 ? r : r + m; }
function powmod(b, e, m) { var r = B1; b = mod(b, m); while (e > B0) { if (e & B1) r = r * b % m; b = b * b % m; e >>= B1; } return r; }
function inv(a, m) { return powmod(a, m - B2, m); }
function pdbl(p) {
  if (!p || p[1] === B0) return null;
  var X = p[0], Y = p[1], Z = p[2], d = Z * Z % P, g = Y * Y % P, b = X * g % P, a = B3 * mod(X - d, P) * ((X + d) % P) % P;
  var X3 = mod(a * a - B8 * b, P), Z3 = mod((Y + Z) * (Y + Z) - g - d, P), Y3 = mod(a * (B4 * b - X3) - B8 * g * g, P);
  return [X3, Y3, Z3];
}
function padd(p, q) {
  if (!p) return q; if (!q) return p;
  var Z1 = p[2], Z2 = q[2], Z1Z1 = Z1 * Z1 % P, Z2Z2 = Z2 * Z2 % P, U1 = p[0] * Z2Z2 % P, U2 = q[0] * Z1Z1 % P, S1 = p[1] * Z2 * Z2Z2 % P, S2 = q[1] * Z1 * Z1Z1 % P;
  if (U1 === U2) { return S1 === S2 ? pdbl(p) : null; }
  var H = mod(U2 - U1, P), I = B4 * H * H % P, J = H * I % P, r = B2 * mod(S2 - S1, P) % P, V = U1 * I % P;
  var X3 = mod(r * r - J - B2 * V, P), Y3 = mod(r * (V - X3) - B2 * S1 * J, P), Z3 = mod(((Z1 + Z2) * (Z1 + Z2) - Z1Z1 - Z2Z2) * H, P);
  return [X3, Y3, Z3];
}
function pmul(k, x, y) {
  var q = [x, y, B1], r = null, bits = k.toString(2);
  for (var i = 0; i < bits.length; i++) { r = pdbl(r); if (bits[i] === '1') r = padd(r, q); }
  if (!r) return null; var zi = inv(r[2], P), z2 = zi * zi % P; return [r[0] * z2 % P, r[1] * z2 * zi % P];
}
function b2i(a) { var h = '0x'; a.forEach(function (b) { h += ('0' + b.toString(16)).slice(-2); }); return BigInt(h.length > 2 ? h : '0x0'); }
function i2b(n, len) { var h = n.toString(16); while (h.length < len * 2) h = '0' + h; var o = []; for (var i = 0; i < h.length; i += 2) o.push(parseInt(h.substr(i, 2), 16)); return o; }
function cat() { var o = []; for (var i = 0; i < arguments.length; i++) o = o.concat(Array.prototype.slice.call(arguments[i])); return o; }
function u8(s) { var o = [], e = unescape(encodeURIComponent(s)); for (var i = 0; i < e.length; i++) o.push(e.charCodeAt(i)); return o; }
function b64u(a) { return Utilities.base64EncodeWebSafe(a.map(function (x) { return x > 127 ? x - 256 : x; })).replace(/=+$/, ''); }
function unb64u(s) { return Utilities.base64DecodeWebSafe(s + '===='.slice(s.length % 4 || 4)).map(function (x) { return x & 255; }); }
function hmac(key, data) { return Array.prototype.slice.call(Utilities.computeHmacSha256Signature(data.map(function (x) { return x > 127 ? x - 256 : x; }), key.map(function (x) { return x > 127 ? x - 256 : x; }))).map(function (x) { return x & 255; }); }
function sha256(data) { return Array.prototype.slice.call(Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256, data.map(function (x) { return x > 127 ? x - 256 : x; }))).map(function (x) { return x & 255; }); }
function hkdf(salt, ikm, info, len) { var prk = hmac(salt, ikm), t = [], o = [], c = 1; while (o.length < len) { t = hmac(prk, cat(t, info, [c++])); o = o.concat(t); } return o.slice(0, len); }
function randBytes(n) { var o = []; while (o.length < n) { o = o.concat(sha256(u8(Utilities.getUuid() + Utilities.getUuid() + Date.now() + Math.random()))); } return o.slice(0, n); }
function randScalar() { for (;;) { var k = b2i(randBytes(32)); if (k > B0 && k < N) return k; } }
function rfc6979(d, h) {
  var x = i2b(d, 32), h1 = i2b(mod(b2i(h), N), 32), V = []; for (var i = 0; i < 32; i++) V.push(1); var K = []; for (i = 0; i < 32; i++) K.push(0);
  K = hmac(K, cat(V, [0], x, h1)); V = hmac(K, V); K = hmac(K, cat(V, [1], x, h1)); V = hmac(K, V);
  for (;;) { V = hmac(K, V); var k = b2i(V); if (k > B0 && k < N) return k; K = hmac(K, cat(V, [0])); V = hmac(K, V); }
}
function ecdsaSign(d, msg) {
  var h = sha256(msg), z = b2i(h);
  for (;;) { var k = rfc6979(d, h), R = pmul(k, GX, GY), r = mod(R[0], N); if (r === B0) continue; var s = mod(inv(k, N) * (z + r * d), N); if (s === B0) continue; return i2b(r, 32).concat(i2b(s, 32)); }
}
var SBOX = (function () { var s = [], p = 1, q = 1; do { p = p ^ ((p << 1) & 255) ^ (p & 128 ? 0x1b : 0); q ^= q << 1; q ^= q << 2; q ^= q << 4; q &= 255; if (q & 128) q ^= 0x09; var x = q ^ ((q << 1) | (q >> 7)) ^ ((q << 2) | (q >> 6)) ^ ((q << 3) | (q >> 5)) ^ ((q << 4) | (q >> 4)); s[p] = (x ^ 0x63) & 255; } while (p !== 1); s[0] = 0x63; return s; })();
function xt(a) { return ((a << 1) ^ (a & 128 ? 0x1b : 0)) & 255; }
function aesKey(key) {
  var w = [], i, t, rc = 1; for (i = 0; i < 16; i++) w.push(key[i]);
  for (i = 16; i < 176; i += 4) { t = w.slice(i - 4, i); if (i % 16 === 0) { t = [SBOX[t[1]] ^ rc, SBOX[t[2]], SBOX[t[3]], SBOX[t[0]]]; rc = xt(rc); } for (var j = 0; j < 4; j++) w.push(w[i - 16 + j] ^ t[j]); }
  return w;
}
function aesBlock(w, inp) {
  var s = inp.slice(), r, i; for (i = 0; i < 16; i++) s[i] ^= w[i];
  for (r = 1; r <= 10; r++) {
    var t = []; for (i = 0; i < 16; i++) t[i] = SBOX[s[i]];
    s = [t[0], t[5], t[10], t[15], t[4], t[9], t[14], t[3], t[8], t[13], t[2], t[7], t[12], t[1], t[6], t[11]];
    if (r < 10) { for (var c = 0; c < 16; c += 4) { var a0 = s[c], a1 = s[c + 1], a2 = s[c + 2], a3 = s[c + 3], x = a0 ^ a1 ^ a2 ^ a3; s[c] = a0 ^ x ^ xt(a0 ^ a1); s[c + 1] = a1 ^ x ^ xt(a1 ^ a2); s[c + 2] = a2 ^ x ^ xt(a2 ^ a3); s[c + 3] = a3 ^ x ^ xt(a3 ^ a0); } }
    for (i = 0; i < 16; i++) s[i] ^= w[r * 16 + i];
  }
  return s;
}
function gmul(x, y) { var z = B0, v = y, R = BigInt('0xe1000000000000000000000000000000'); for (var i = 127; i >= 0; i--) { if ((x >> BigInt(i)) & B1) z ^= v; v = (v & B1) ? (v >> B1) ^ R : v >> B1; } return z; }
function gcmEncrypt(key, iv, pt) {
  var w = aesKey(key), H = b2i(aesBlock(w, new Array(16).fill(0))), ct = [], ctr = cat(iv, [0, 0, 0, 1]), j0 = ctr.slice(), n, i;
  for (var off = 0; off < pt.length; off += 16) {
    n = (ctr[15] | (ctr[14] << 8) | (ctr[13] << 16) | (ctr[12] << 24)) + 1 >>> 0; ctr[12] = n >>> 24; ctr[13] = (n >>> 16) & 255; ctr[14] = (n >>> 8) & 255; ctr[15] = n & 255;
    var ks = aesBlock(w, ctr), blk = pt.slice(off, off + 16); for (i = 0; i < blk.length; i++) ct.push(blk[i] ^ ks[i]);
  }
  var X = B0; for (off = 0; off < ct.length; off += 16) { var c = ct.slice(off, off + 16); while (c.length < 16) c.push(0); X = gmul(X ^ b2i(c), H); }
  X = gmul(X ^ ((B0 << B64) | BigInt(ct.length * 8)), H);
  var tag = i2b(X ^ b2i(aesBlock(w, j0)), 16); return ct.concat(tag);
}
/* RFC 8291 aes128gcm Web Push payload */
function encryptPayload(sub, text) {
  var ua = unb64u(sub.keys.p256dh), auth = unb64u(sub.keys.auth), d = randScalar(), A = pmul(d, GX, GY), asPub = cat([4], i2b(A[0], 32), i2b(A[1], 32));
  var S = pmul(d, b2i(ua.slice(1, 33)), b2i(ua.slice(33, 65))), secret = i2b(S[0], 32);
  var ikm = hkdf(auth, secret, cat(u8('WebPush: info\0'), ua, asPub), 32), salt = randBytes(16);
  var cek = hkdf(salt, ikm, u8('Content-Encoding: aes128gcm\0'), 16), nonce = hkdf(salt, ikm, u8('Content-Encoding: nonce\0'), 12);
  return cat(salt, [0, 0, 16, 0, 65], asPub, gcmEncrypt(cek, nonce, cat(u8(text), [2])));
}
function vapidKeys() {
  var props = PropertiesService.getScriptProperties(), d = props.getProperty('VAPID_D');
  if (!d) { d = i2b(randScalar(), 32).map(function (x) { return ('0' + x.toString(16)).slice(-2); }).join(''); props.setProperty('VAPID_D', d); }
  var dd = BigInt('0x' + d), Q = pmul(dd, GX, GY); return { d: dd, pub: cat([4], i2b(Q[0], 32), i2b(Q[1], 32)) };
}
function vapidHeader(endpoint) {
  var k = vapidKeys(), aud = endpoint.match(/^https:\/\/[^\/]+/)[0];
  var head = b64u(u8(JSON.stringify({ typ: 'JWT', alg: 'ES256' }))), body = b64u(u8(JSON.stringify({ aud: aud, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: 'mailto:' + (Session.getEffectiveUser().getEmail() || 'admin@example.com') })));
  return 'vapid t=' + head + '.' + body + '.' + b64u(ecdsaSign(k.d, u8(head + '.' + body))) + ', k=' + b64u(k.pub);
}
function sendPush(sub, payload) {
  var body = encryptPayload(sub, JSON.stringify(payload));
  return UrlFetchApp.fetch(sub.endpoint, { method: 'post', contentType: 'application/octet-stream', payload: body.map(function (x) { return x > 127 ? x - 256 : x; }), muteHttpExceptions: true, headers: { Authorization: vapidHeader(sub.endpoint), 'Content-Encoding': 'aes128gcm', TTL: '86400', Urgency: 'high' } });
}

/* ---------- flight checks ---------- */
function tsOf(t) { if (!t) return 0; var u = t.utc || t.scheduledTimeUtc, l = t.local, x = u ? Date.parse(u.replace(' ', 'T').replace(/Z?$/, 'Z')) : l ? Date.parse(l.replace(' ', 'T')) : 0; return isNaN(x) ? 0 : x; }
function mvT(m) { m = m || {}; return { s: tsOf(m.scheduledTime || { utc: m.scheduledTimeUtc, local: m.scheduledTimeLocal }), r: tsOf(m.revisedTime || m.predictedTime || { utc: m.revisedTimeUtc, local: m.revisedTimeLocal }) }; }
function hm(ts, tz) { return Utilities.formatDate(new Date(ts), tz, 'HH:mm'); }
/* Live status source. With an AEROAPI_KEY in Script Properties the alert checks use FlightAware AeroAPI (Personal tier,
   up to US$5 of free use a month at US$0.005 per check). Without one they fall back to AeroDataBox (ADB_KEY from the app).
   Keys live only in Script Properties, never in this code. */
var FA_MONTH_CAP = 900; /* about US$4.50 of AeroAPI checks a month, to stay inside the free US$5 */
var FA_TICK_CAP = 8;    /* AeroAPI Personal allows 10 result sets a minute; one tick makes at most 8 calls */
var ICAO_AL = { QF: 'QFA', VA: 'VOZ', JQ: 'JST', ZL: 'RXA', SQ: 'SIA', TR: 'TGW', AI: 'AIC', IX: 'AXB', '6E': 'IGO', SG: 'SEJ', QP: 'AKJ', UL: 'ALK', EK: 'UAE', QR: 'QTR', EY: 'ETD',
  MH: 'MAS', OD: 'MXD', AK: 'AXM', D7: 'XAX', TG: 'THA', CX: 'CPA', NZ: 'ANZ', GA: 'GIA', PR: 'PAL', VN: 'HVN', CZ: 'CSN', MU: 'CES', CA: 'CCA', NH: 'ANA', JL: 'JAL',
  KE: 'KAL', OZ: 'AAR', BR: 'EVA', CI: 'CAL', FJ: 'FJI', BA: 'BAW', LH: 'DLH', AF: 'AFR', KL: 'KLM', TK: 'THY', UA: 'UAL', AA: 'AAL', DL: 'DAL' };
/* A FlightAware answer is kept for a few minutes and shared by the alert checks, every phone and Refresh, so one flight is never paid for twice. */
function flightKey(f) { return String(f.no).replace(/\s+/g, '').toUpperCase() + '|' + f.from + '|' + f.dep; }
function cachedStatus(f, src, ttlSec) {
  var c = CacheService.getScriptCache(), ck = 'live:' + flightKey(f), hit = c.get(ck);
  if (hit) return JSON.parse(hit);
  var nw = fetchStatus(f, src);
  c.put(ck, JSON.stringify(nw), ttlSec);
  return nw;
}
function applyStatus(st, nw, now, srcName) {
  st.delay = nw.delay; st.gate = nw.gate || st.gate; st.terminal = nw.terminal || st.terminal; st.cancelled = nw.cancelled; st.belt = nw.belt || st.belt || '';
  st.aterm = nw.aterm || st.aterm || ''; st.agate = nw.agate || st.agate || ''; st.adelay = nw.adelay != null ? nw.adelay : st.adelay; st.status = nw.status || st.status || ''; st.acm = nw.acm || st.acm || ''; st.ok = now; st.src = srcName;
}
/* Refresh from the app: checks one flight now, from 48 hours before departure until 3 hours after landing,
   at most every 5 minutes near departure and in the air, and every 20 minutes before that. */
function checkNow(rec, f, src, now) {
  rec.st = rec.st || {};
  var st = rec.st[f.id] = rec.st[f.id] || { delay: f.delay || 0, gate: f.gate || '', terminal: f.terminal || '', cancelled: !!f.cancelled, chk: 0 };
  if (now < f.dep - 48 * 3600000) return 'early';
  if (now > f.arr + 3 * 3600000) return 'over';
  var near = now >= f.dep - 3 * 3600000;
  if (now - (st.chk || 0) < (near ? 5 : 20) * 60000) return 'recent';
  var nw;
  try { nw = cachedStatus(f, src, near ? 300 : 1200); } catch (e) { return /quota/.test(e.message) ? 'quota' : 'error'; }
  st.chk = now;
  if (!nw) return 'notfound';
  applyStatus(st, nw, now, src.name);
  return 'ok';
}
function liveSource() {
  var p = PropertiesService.getScriptProperties(), fa = p.getProperty('AEROAPI_KEY'), adb = p.getProperty('ADB_KEY');
  return fa ? { name: 'aeroapi', key: String(fa).trim() } : adb ? { name: 'aerodatabox', key: adb } : null;
}
function faMonthKey() { return 'fa:used:' + Utilities.formatDate(new Date(), 'UTC', 'yyyy-MM'); }
function faUsed() { return +(PropertiesService.getScriptProperties().getProperty(faMonthKey()) || 0); }
function faIso(ts) { return new Date(ts).toISOString().replace(/\.\d{3}Z$/, 'Z'); }
function fetchStatusFA(f, key) {
  var props = PropertiesService.getScriptProperties(), mk = faMonthKey(), used = +(props.getProperty(mk) || 0);
  if (used >= FA_MONTH_CAP) throw new Error('quota');
  var no = String(f.no).replace(/\s+/g, '').toUpperCase(), m = no.match(/^([A-Z0-9]{2})(\d{1,4})$/), ident = m && ICAO_AL[m[1]] ? ICAO_AL[m[1]] + m[2] : no;
  var now = Date.now(), start = Math.max(f.dep - 12 * 3600000, now - 9 * 86400000), end = Math.min(f.dep + 12 * 3600000, now + 47 * 3600000);
  if (end <= start) return null;
  var r = UrlFetchApp.fetch('https://aeroapi.flightaware.com/aeroapi/flights/' + encodeURIComponent(ident) + '?ident_type=designator&max_pages=1&start=' + encodeURIComponent(faIso(start)) + '&end=' + encodeURIComponent(faIso(end)), { muteHttpExceptions: true, headers: { 'x-apikey': key, Accept: 'application/json' } });
  props.setProperty(mk, String(used + 1));
  var code = r.getResponseCode();
  if (code === 429) throw new Error('quota');
  if (code !== 200) return null;
  var j = JSON.parse(r.getContentText()), list = (j && j.flights) || [];
  var x = list.filter(function (q) { return q.origin && String(q.origin.code_iata || '').toUpperCase() === f.from; })
    .sort(function (a, b) { return Math.abs(Date.parse(a.scheduled_out || a.scheduled_off || 0) - f.dep) - Math.abs(Date.parse(b.scheduled_out || b.scheduled_off || 0) - f.dep); })[0];
  if (!x) return null;
  var st = String(x.status || '');
  return {
    delay: x.departure_delay != null ? Math.round(x.departure_delay / 60) : 0,
    adelay: x.arrival_delay != null ? Math.round(x.arrival_delay / 60) : null,
    gate: x.gate_origin || '', terminal: x.terminal_origin || '',
    agate: x.gate_destination || '', aterm: x.terminal_destination || '',
    belt: x.baggage_claim ? String(x.baggage_claim).slice(0, 8) : '',
    cancelled: /cancel/i.test(st), status: st.slice(0, 40), acm: x.aircraft_type ? String(x.aircraft_type).slice(0, 12) : ''
  };
}
function fetchStatus(f, src) {
  return src.name === 'aeroapi' ? fetchStatusFA(f, src.key) : fetchStatusADB(f, src.key);
}
function fetchStatusADB(f, key) {
  var date = Utilities.formatDate(new Date(f.dep), f.tz || 'UTC', 'yyyy-MM-dd');
  var r = UrlFetchApp.fetch('https://aerodatabox.p.rapidapi.com/flights/number/' + encodeURIComponent(f.no) + '/' + date + '?withAircraftImage=false&withLocation=false', { muteHttpExceptions: true, headers: { 'X-RapidAPI-Key': key, 'X-RapidAPI-Host': 'aerodatabox.p.rapidapi.com' } });
  if (r.getResponseCode() === 429) throw new Error('quota');
  if (r.getResponseCode() !== 200) return null;
  var j = JSON.parse(r.getContentText()), x = (Array.isArray(j) ? j : []).filter(function (q) { return q.departure && q.departure.airport && String(q.departure.airport.iata).toUpperCase() === f.from; })[0];
  if (!x) return null; var d = x.departure, dt = mvT(d), st = x.status || '', a = x.arrival || {};
  return { delay: dt.s && dt.r ? Math.round((dt.r - dt.s) / 60000) : 0, gate: d.gate || '', terminal: d.terminal || '', cancelled: /cancel/i.test(st), belt: a.baggageBelt ? String(a.baggageBelt).slice(0, 8) : '', aterm: a.terminal || '', agate: a.gate || '', status: String(st).slice(0, 40) };
}
function changes(f, old, nw) {
  var out = [], eff = f.dep + nw.delay * 60000;
  if (nw.cancelled && !old.cancelled) out.push({ k: 'x', title: f.no + ' cancelled', body: f.fromName + ' to ' + f.toName + ' has been cancelled.' });
  else if (Math.abs(nw.delay - old.delay) >= 5) out.push({ k: 'd' + nw.delay, title: nw.delay > 0 ? f.no + ' delayed ' + nw.delay + ' min' : f.no + ' is back on time', body: 'New departure ' + hm(eff, f.tz) + ' from ' + f.fromName + '.' });
  if (nw.gate && nw.gate !== old.gate) out.push({ k: 'g' + nw.gate, title: old.gate ? 'Gate change for ' + f.no : 'Gate assigned for ' + f.no, body: old.gate ? 'Gate ' + old.gate + ' is now ' + nw.gate + '.' : 'Gate ' + nw.gate + (nw.terminal ? ', Terminal ' + nw.terminal : '') + '.' });
  else if (nw.terminal && nw.terminal !== old.terminal) out.push({ k: 't' + nw.terminal, title: 'Terminal change for ' + f.no, body: 'Terminal ' + nw.terminal + '.' });
  if (nw.belt && nw.belt !== old.belt && Date.now() > f.arr + nw.delay * 60000 - 90 * 60000) out.push({ k: 'b' + nw.belt, title: 'Bags on belt ' + nw.belt, body: f.no + ' from ' + f.fromName + ' at ' + f.toName + (nw.aterm ? ', Terminal ' + nw.aterm : '') + '.' });
  return out;
}
function reminders(f, st, set, now) {
  var out = [], eff = f.dep + (st.delay || 0) * 60000, M = 60000;
  if (st.cancelled || now > eff) return out;
  function due(t) { return now >= t && now < t + 30 * M; }
  if (set.checkin !== false && due(f.dep - (set.checkinHrs || 24) * 3600000)) out.push({ k: 'ci' + f.dep, title: 'Check-in is open for ' + f.no, body: f.fromName + ' to ' + f.toName + '. Tap to check in.' });
  if (set.leave !== false && due(eff - ((set.leaveMins || 150) + (f.intl ? 90 : 0)) * M)) out.push({ k: 'lv' + f.dep, title: 'Time to leave for the airport', body: f.no + ' departs ' + hm(eff, f.tz) + (f.gate ? ', gate ' + f.gate : '') + '.' });
  if (set.boarding !== false && due(eff - 40 * M)) out.push({ k: 'bd' + f.dep, title: 'Boarding soon for ' + f.no, body: 'Departs ' + hm(eff, f.tz) + (f.gate ? ' from gate ' + f.gate : '') + '.' });
  return out;
}
function runDevice(rec, now, ctx) {
  ctx = ctx || { cache: {}, calls: 0, src: liveSource() };
  rec.st = rec.st || {}; rec.sent = rec.sent || {}; var pushes = [], src = ctx.src, key = !!src;
  (rec.flights || []).forEach(function (f) {
    var st = rec.st[f.id] = rec.st[f.id] || { delay: f.delay || 0, gate: f.gate || '', terminal: f.terminal || '', cancelled: !!f.cancelled, chk: 0 };
    var win = f.dep - now, gap = now >= f.dep - 3 * 3600000 ? 19 * 60000 : win < 48 * 3600000 ? 59 * 60000 : Infinity, mine = [];
    if (key && win < 48 * 3600000 && now < f.arr + 3 * 3600000 && now - st.chk >= gap) {
      /* One check per flight per tick, shared by every phone that watches it (for example yours and your wife's). */
      var ck = flightKey(f), nw = ctx.cache[ck];
      if (nw === undefined && !ctx.quota && !(src.name === 'aeroapi' && ctx.calls >= FA_TICK_CAP)) {
        ctx.calls++;
        try { nw = ctx.cache[ck] = cachedStatus(f, src, now >= f.dep - 3 * 3600000 ? 300 : 1200); } catch (e) { nw = null; if (/quota/.test(e.message)) ctx.quota = true; }
      }
      if (nw !== undefined) {
        st.chk = now;
        if (nw) {
          mine = changes(f, st, nw); applyStatus(st, nw, now, src.name);
        }
      }
    }
    mine = mine.concat(reminders(f, st, rec.settings || {}, now)); mine.forEach(function (c) { c.fid = f.id; pushes.push(c); });
  });
  rec.pp = rec.pp || {}; var ppLive = {};
  (rec.passports || []).forEach(function (p) {
    var t = Date.parse(p.exp + 'T00:00:00Z'); if (isNaN(t)) return; var d = Math.ceil((t - now) / 86400000); if (d < 0) return;
    var mark = [30, 90, 183, 270].filter(function (m) { return d <= m; })[0]; if (!mark) return;
    var key = 'pp:' + p.id + ':' + mark; ppLive[key] = 1; if (rec.pp[key]) return;
    pushes.push({ fid: 'pp', k: key, title: 'Passport expires in ' + (d >= 60 ? Math.round(d / 30) + ' months' : d + ' days'), body: p.holder + '\u2019s ' + p.country + ' passport expires ' + p.exp + '. Many countries want 6 months left on arrival.', pp: key });
  });
  (rec.tks || []).forEach(function (t) {
    (t.l || []).forEach(function (m) {
      var due = t.at - m * 60000; if (!(now >= due && now < t.at && now - due < 3 * 3600000)) return;
      var lead = m >= 1440 ? Math.round(m / 1440) + (m >= 2880 || m === 10080 ? ' days' : ' day') : m >= 60 ? Math.round(m / 60) + (m >= 120 ? ' hours' : ' hour') : m + ' minutes';
      pushes.push({ fid: 'tk:' + t.id, k: ':' + m, title: t.k + ' ticket in ' + lead, body: t.t, url: '#tickets' });
    });
  });
  var gone = false;
  pushes.forEach(function (c) {
    var k = c.fid + c.k; if (c.pp ? rec.pp[c.pp] : rec.sent[k]) return; if (gone) return; if (c.pp) rec.pp[c.pp] = now; else rec.sent[k] = now;
    var r = sendPush(rec.sub, { title: c.title, body: c.body, tag: k, url: c.url || (c.fid && c.fid !== 'pp' ? '#flight-' + c.fid : '#alerts') }); if (r.getResponseCode() === 404 || r.getResponseCode() === 410) gone = true;
  });
  if (rec.shareTok) {
    var sp = PropertiesService.getScriptProperties(), sk = 'share:' + rec.shareTok, sr = sp.getProperty(sk);
    if (sr) { try { var so = JSON.parse(sr), sch = false; (so.flights || []).forEach(function (sf) { var s2 = rec.st[sf.id]; if (s2 && (sf.delay !== s2.delay || sf.gate !== s2.gate || sf.terminal !== s2.terminal || sf.cancelled !== s2.cancelled)) { sf.delay = s2.delay; sf.gate = s2.gate; sf.terminal = s2.terminal; sf.cancelled = s2.cancelled; sch = true; } }); if (sch) { so.at = now; sp.setProperty(sk, JSON.stringify(so)); } } catch (e) {} }
  }
  Object.keys(rec.pp).forEach(function (k) { if (!ppLive[k] && now - rec.pp[k] > 400 * 86400000) delete rec.pp[k]; });
  Object.keys(rec.sent).forEach(function (k) { if (now - rec.sent[k] > 5 * 86400000) delete rec.sent[k]; });
  return gone;
}

/* ---------- web app + trigger ---------- */
function out(o) { return ContentService.createTextOutput(JSON.stringify(o)).setMimeType(ContentService.MimeType.JSON); }

/* ---------- always-on Google sync: this script runs as you, so the app never needs a Google sign-in ---------- */
function syncKey() {
  var p = PropertiesService.getScriptProperties(), k = p.getProperty('SYNC_KEY');
  if (!k) { k = Utilities.getUuid().replace(/-/g, '') + Utilities.getUuid().replace(/-/g, ''); p.setProperty('SYNC_KEY', k); }
  return k;
}
function showSyncKey() { Logger.log('Your sync key (paste it into WingMan, Settings, Google and backup):\n' + syncKey()); }
function sameStr(a, b) { if (a.length !== b.length) return false; var d = 0; for (var i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i); return d === 0; }
function wmFolder() {
  var p = PropertiesService.getScriptProperties(), id = p.getProperty('FOLDER_ID');
  if (id) { try { var f = DriveApp.getFolderById(id); if (!f.isTrashed()) return f; } catch (e) {} }
  var it = DriveApp.getFoldersByName('WingMan'), fo = it.hasNext() ? it.next() : DriveApp.createFolder('WingMan');
  p.setProperty('FOLDER_ID', fo.getId()); return fo;
}
function wmSheet() {
  var p = PropertiesService.getScriptProperties(), id = p.getProperty('SHEET_ID');
  if (id) { try { var s0 = SpreadsheetApp.openById(id); if (!DriveApp.getFileById(id).isTrashed()) return s0; } catch (e) {} }
  var it = DriveApp.getFilesByName('WingMan'), ss = null;
  while (it.hasNext()) { var f = it.next(); if (f.getMimeType() === 'application/vnd.google-apps.spreadsheet' && !f.isTrashed()) { ss = SpreadsheetApp.openById(f.getId()); break; } }
  if (!ss) {
    ss = SpreadsheetApp.create('WingMan'); var names = ['Flights', 'Travellers', 'Passports', '_data'], first = ss.getSheets()[0];
    names.forEach(function (n, i) { if (i === 0) first.setName(n); else ss.insertSheet(n); });
    var file = DriveApp.getFileById(ss.getId()); try { file.moveTo(wmFolder()); } catch (e) { wmFolder().addFile(file); try { DriveApp.getRootFolder().removeFile(file); } catch (e2) {} }
  }
  p.setProperty('SHEET_ID', ss.getId()); return ss;
}
function tab(ss, n) { return ss.getSheetByName(n) || ss.insertSheet(n); }
function putRows(sh, rows) {
  sh.clear(); if (!rows || !rows.length) return;
  var w = 1; rows.forEach(function (r) { if (r.length > w) w = r.length; });
  var v = rows.map(function (r) { var o = r.map(function (x) { return x == null ? '' : x; }); while (o.length < w) o.push(''); return o; });
  sh.getRange(1, 1, v.length, w).setValues(v);
}
function bridge(b) {
  if (!b.key || !sameStr(String(b.key), syncKey())) return out({ error: 'Wrong sync key.' });
  var lock = LockService.getScriptLock(); lock.waitLock(30000);
  try {
    if (b.action === '/g/share' || b.action === '/g/unshare') {
      var tk = String(b.token || ''); if (!/^[A-Za-z0-9]{20,40}$/.test(tk)) return out({ error: 'bad token' });
      var P = PropertiesService.getScriptProperties();
      if (b.action === '/g/unshare') { P.deleteProperty('share:' + tk); return out({ ok: true }); }
      var fl = (Array.isArray(b.flights) ? b.flights : []).slice(0, 12).map(function (f) { return { id: String(f.id), no: String(f.no).slice(0, 10), airline: String(f.airline || '').slice(0, 40), from: String(f.from).slice(0, 4), to: String(f.to).slice(0, 4), fromName: String(f.fromName || '').slice(0, 40), toName: String(f.toName || '').slice(0, 40), dep: +f.dep, arr: +f.arr, tz: String(f.tz || 'UTC'), tzTo: String(f.tzTo || 'UTC'), delay: +f.delay || 0, gate: String(f.gate || '').slice(0, 8), terminal: String(f.terminal || '').slice(0, 8), cancelled: !!f.cancelled }; });
      P.setProperty('share:' + tk, JSON.stringify({ at: Date.now(), name: String(b.name || '').slice(0, 30), flights: fl }));
      return out({ ok: true, n: fl.length });
    }
    if (b.action === '/g/ping') return out({ ok: true, email: Session.getEffectiveUser().getEmail() || '' });
    if (b.action === '/g/read') {
      var sh = tab(wmSheet(), '_data'), n = sh.getLastRow(), txt = '';
      if (n > 0) txt = sh.getRange(1, 1, n, 1).getValues().map(function (r) { return r[0]; }).join('');
      return out({ ok: true, state: txt, sheet: wmSheet().getId() });
    }
    if (b.action === '/g/write') {
      var ss = wmSheet();
      putRows(tab(ss, 'Flights'), b.flights); putRows(tab(ss, 'Travellers'), b.travellers); putRows(tab(ss, 'Passports'), b.passports);
      putRows(tab(ss, '_data'), (Array.isArray(b.chunks) ? b.chunks : []).map(function (x) { return [String(x)]; }));
      return out({ ok: true, sheet: ss.getId() });
    }
    if (b.action === '/g/upload') {
      var name = String(b.name || 'file').replace(/[\\\/]/g, '_').slice(0, 120), blob = Utilities.newBlob(Utilities.base64Decode(String(b.b64 || '')), String(b.mime || 'application/octet-stream'), name);
      var fl = wmFolder().createFile(blob); return out({ ok: true, id: fl.getId(), name: fl.getName(), url: fl.getUrl() });
    }
    if (b.action === '/g/list') {
      var lf = [], li2 = wmFolder().getFiles();
      while (li2.hasNext() && lf.length < 400) { var q = li2.next(), mt = q.getMimeType(); if (q.isTrashed() || q.getName().indexOf('wingman-backup-') === 0 || mt === 'application/vnd.google-apps.spreadsheet') continue; lf.push({ id: q.getId(), name: q.getName(), mime: mt, size: q.getSize(), t: q.getDateCreated().getTime(), url: q.getUrl() }); }
      return out({ ok: true, files: lf });
    }
    if (b.action === '/g/trash') {
      var wid = wmFolder().getId(), n2 = 0, idl = Array.isArray(b.ids) ? b.ids.slice(0, 200) : [];
      idl.forEach(function (x) { x = String(x); if (!/^[A-Za-z0-9_-]{10,80}$/.test(x)) return; try { var ff = DriveApp.getFileById(x), ps = ff.getParents(), ok = false; while (ps.hasNext()) { if (ps.next().getId() === wid) ok = true; } if (ok && !ff.isTrashed() && ff.getName().indexOf('wingman-backup-') !== 0) { ff.setTrashed(true); n2++; } } catch (e) {} });
      return out({ ok: true, trashed: n2 });
    }
    if (b.action === '/g/file') {
      var fid = String(b.id || ''); if (!/^[A-Za-z0-9_-]{10,80}$/.test(fid)) return out({ error: 'bad id' });
      var df; try { df = DriveApp.getFileById(fid); } catch (e) { return out({ error: 'File not found in Drive.' }); }
      var inside = false, par = df.getParents(), wf = wmFolder().getId(); while (par.hasNext()) { if (par.next().getId() === wf) inside = true; }
      if (!inside || df.isTrashed()) return out({ error: 'File is not in your WingMan folder.' });
      if (df.getSize() > 12 * 1024 * 1024) return out({ error: 'File is over 12 MB.' });
      var bl = df.getBlob(); return out({ ok: true, name: df.getName(), mime: bl.getContentType(), b64: Utilities.base64Encode(bl.getBytes()) });
    }
    if (b.action === '/g/backup') {
      var nm = String(b.name || '').replace(/[^A-Za-z0-9._-]/g, ''); if (!/^wingman-backup-[0-9-]+\.json$/.test(nm)) return out({ error: 'bad name' });
      var fo = wmFolder(), it = fo.getFilesByName(nm);
      if (it.hasNext()) it.next().setContent(String(b.text || '')); else fo.createFile(nm, String(b.text || ''), 'application/json');
      var all = [], li = fo.getFiles(); while (li.hasNext()) { var f = li.next(); if (f.getName().indexOf('wingman-backup-') === 0 && !f.isTrashed()) all.push(f); }
      all.sort(function (x, y) { return x.getName() < y.getName() ? 1 : -1; }); all.slice(7).forEach(function (f) { f.setTrashed(true); });
      return out({ ok: true, kept: Math.min(7, all.length) });
    }
    return out({ error: 'not found' });
  } finally { lock.releaseLock(); }
}
function shareData(tok) {
  tok = String(tok || ''); if (!/^[A-Za-z0-9]{20,40}$/.test(tok)) return { error: 'This link is not valid.' };
  var r = PropertiesService.getScriptProperties().getProperty('share:' + tok); if (!r) return { error: 'Sharing has been turned off.' };
  return JSON.parse(r);
}
function sharePageClient(T) {
  function tm(t, z) { return new Intl.DateTimeFormat('en-AU', { timeZone: z, hour: '2-digit', minute: '2-digit', hour12: false }).format(t); }
  function dt(t, z) { return new Intl.DateTimeFormat('en-AU', { timeZone: z, weekday: 'short', day: 'numeric', month: 'short' }).format(t); }
  function esc(x) { return String(x == null ? '' : x).replace(/[&<>"]/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]; }); }
  function until(ms) { var m = Math.round(ms / 60000), a = Math.abs(m), h = Math.floor(a / 60), d = Math.floor(h / 24); return d >= 2 ? d + ' days' : h >= 1 ? h + 'h ' + (a % 60) + 'm' : a + ' min'; }
  function draw(r) {
    var o = document.getElementById('o'), s0 = document.getElementById('s');
    if (r.error) { s0.textContent = r.error; o.innerHTML = ''; return; }
    var now = Date.now(), fl = (r.flights || []).filter(function (f) { return f.arr + f.delay * 60000 > now - 6 * 3600000; }).sort(function (a, b) { return a.dep - b.dep; });
    document.getElementById('h').textContent = r.name ? r.name + '’s flights' : 'Flights';
    s0.textContent = fl.length ? 'Updated ' + tm(r.at, Intl.DateTimeFormat().resolvedOptions().timeZone) : 'No upcoming flights shared.';
    o.innerHTML = fl.map(function (f) {
      var d = f.dep + f.delay * 60000, a = f.arr + f.delay * 60000, s, c;
      if (f.cancelled) { s = 'Cancelled'; c = 'x'; } else if (now > a) { s = 'Landed'; c = 'ok'; } else if (now > d) { s = 'In the air. Lands in ' + until(a - now); c = 'ok'; }
      else if (f.delay >= 5) { s = 'Delayed ' + f.delay + ' min. Departs in ' + until(d - now); c = 'w'; } else { s = 'On time. Departs in ' + until(d - now); c = 'ok'; }
      var gate = (f.gate || f.terminal) ? '<div><div class="k">Gate</div><div class="v">' + esc((f.terminal ? 'T' + String(f.terminal).replace(/^T/i, '') + ' ' : '') + (f.gate || '-')) + '</div></div>' : '';
      return '<div class="c"><div class="top"><span>' + esc(f.airline || '') + ' ' + esc(f.no) + '</span><span>' + dt(d, f.tz) + '</span></div>' +
        '<div class="rt"><div><div class="code">' + esc(f.from) + '</div><div class="city">' + esc(f.fromName) + '</div></div><div class="arr">→</div><div style="text-align:right"><div class="code">' + esc(f.to) + '</div><div class="city">' + esc(f.toName) + '</div></div></div>' +
        '<div class="g"><div><div class="k">Departs</div><div class="v">' + tm(d, f.tz) + '</div></div><div style="text-align:right"><div class="k">Lands</div><div class="v">' + tm(a, f.tzTo) + '</div></div>' + gate + '</div>' +
        '<div class="st ' + c + '">' + s + '</div><div class="f"><a href="https://www.flightaware.com/live/flight/' + encodeURIComponent(f.no) + '" target="_blank" rel="noopener">Live map</a></div></div>';
    }).join('');
  }
  function go() { google.script.run.withSuccessHandler(draw).withFailureHandler(function () { document.getElementById('s').textContent = 'Could not load. Retrying...'; }).shareData(T); }
  go(); setInterval(go, 60000);
}
function sharePage(tok) {
  return '<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>WingMan</title><style>' +
  ':root{--bg:#f4f6fa;--c:#fff;--t:#0f1a2b;--m:#5b6b82;--l:#dde3ee;--ok:#12805c;--w:#b45309;--x:#b91c1c}@media(prefers-color-scheme:dark){:root{--bg:#0b1220;--c:#131d31;--t:#eaf0fb;--m:#93a3bd;--l:#26334d;--ok:#4ade80;--w:#fbbf24;--x:#f87171}}' +
  'body{margin:0;background:var(--bg);color:var(--t);font:15px/1.4 -apple-system,system-ui,sans-serif;padding:max(16px,env(safe-area-inset-top)) 16px 32px}h1{font-size:20px;margin:4px 0 2px}.sub{color:var(--m);margin-bottom:14px;font-size:13px}' +
  '.c{background:var(--c);border:1px solid var(--l);border-radius:16px;padding:14px;margin-bottom:12px}.top{display:flex;justify-content:space-between;color:var(--m);font-size:13px}.rt{display:flex;align-items:center;justify-content:space-between;margin:10px 0}.code{font-size:30px;font-weight:700;letter-spacing:1px}.city{color:var(--m);font-size:12px}.arr{color:var(--m);font-size:22px}' +
  '.g{display:grid;grid-template-columns:1fr 1fr;gap:8px}.k{color:var(--m);font-size:11px;text-transform:uppercase;letter-spacing:.08em}.v{font-weight:600;font-size:17px}.st{margin-top:10px;font-weight:600}.ok{color:var(--ok)}.w{color:var(--w)}.x{color:var(--x)}a{color:inherit}.f{color:var(--m);font-size:12px;margin-top:10px}</style></head><body><h1 id="h">Flights</h1><div class="sub" id="s">Loading...</div><div id="o"></div><div class="f" style="margin-top:16px">Updates every minute. Powered by WingMan.</div>' +
  '<script>(' + sharePageClient.toString() + ')(' + JSON.stringify(tok) + ');</scr' + 'ipt></body></html>';
}
function doGet(e) {
  var t = e && e.parameter && e.parameter.t;
  if (t) { if (!/^[A-Za-z0-9]{20,40}$/.test(String(t))) return HtmlService.createHtmlOutput('Invalid link'); return HtmlService.createHtmlOutput(sharePage(String(t))).setTitle('WingMan').addMetaTag('viewport', 'width=device-width, initial-scale=1'); }
  return out({ ok: true, name: 'wingman-push', publicKey: b64u(vapidKeys().pub) });
}
function doPost(e) {
  var b; try { b = JSON.parse(e.postData.contents); } catch (x) { return out({ error: 'bad json' }); }
  if (String(b.action || '').indexOf('/g/') === 0) return bridge(b);
  var id = String(b.id || ''); if (!/^[A-Za-z0-9_-]{16,64}$/.test(id)) return out({ error: 'bad id' });
  var props = PropertiesService.getScriptProperties(), k = 'dev:' + id, lock = LockService.getScriptLock(); lock.waitLock(20000);
  try {
    var raw = props.getProperty(k), rec = raw ? JSON.parse(raw) : null;
    if (b.action === '/off') { props.deleteProperty(k); return out({ ok: true }); }
    if (b.action === '/sync') {
      var sub = b.sub || (rec && rec.sub); if (!sub || !sub.endpoint || !sub.keys) return out({ error: 'no subscription' });
      if (!rec && Object.keys(props.getProperties()).filter(function (x) { return x.indexOf('dev:') === 0; }).length >= 5) return out({ error: 'too many devices' });
      if (b.adbKey) props.setProperty('ADB_KEY', String(b.adbKey));
      var flights = (Array.isArray(b.flights) ? b.flights : []).slice(0, 20).map(function (f) { return { id: String(f.id), no: String(f.no), from: String(f.from), to: String(f.to), dep: +f.dep, arr: +f.arr, tz: String(f.tz || 'UTC'), fromName: String(f.fromName || f.from), toName: String(f.toName || f.to), intl: !!f.intl, delay: +f.delay || 0, gate: String(f.gate || ''), terminal: String(f.terminal || ''), cancelled: !!f.cancelled }; });
      var old = (rec && rec.st) || {}, st = {}; flights.forEach(function (f) { if (old[f.id]) st[f.id] = old[f.id]; });
      var pps = (Array.isArray(b.passports) ? b.passports : []).slice(0, 12).map(function (p) { return { id: String(p.id), holder: String(p.holder || '').slice(0, 60), country: String(p.country || '').slice(0, 40), exp: String(p.exp || '').slice(0, 10) }; });
      var tks = (Array.isArray(b.tickets) ? b.tickets : []).slice(0, 12).map(function (t) { return { id: String(t.id).slice(0, 20), t: String(t.t || '').slice(0, 40), k: String(t.k || '').slice(0, 12), at: +t.at || 0, l: (Array.isArray(t.l) ? t.l : []).slice(0, 7).map(Number).filter(function (x) { return x > 0; }) }; }).filter(function (t) { return t.at; });
      props.setProperty(k, JSON.stringify({ tks: tks, shareTok: /^[A-Za-z0-9]{20,40}$/.test(String(b.shareTok || '')) ? String(b.shareTok) : '', sub: sub, flights: flights, passports: pps, settings: b.settings || {}, st: st, sent: (rec && rec.sent) || {}, pp: (rec && rec.pp) || {} }));
      return out({ ok: true, flights: flights.length });
    }
    if (b.action === '/status') {
      /* Lets the app show what the alert checks found, so the phone does not spend its own flight data allowance on the same flights. */
      if (!rec) return out({ error: 'not registered' });
      var src = liveSource();
      return out({ ok: true, live: !!src, src: src ? src.name : '', used: src && src.name === 'aeroapi' ? faUsed() : null, cap: src && src.name === 'aeroapi' ? FA_MONTH_CAP : null, st: rec.st || {} });
    }
    if (b.action === '/check') {
      /* Refresh button in the app: one check for one flight, through the same FlightAware allowance as the alert checks. */
      if (!rec) return out({ error: 'not registered' });
      var src2 = liveSource(); if (!src2) return out({ ok: true, live: false });
      var fid = String(b.fid || ''), cf = (rec.flights || []).filter(function (q) { return q.id === fid; })[0];
      var why = cf ? checkNow(rec, cf, src2, Date.now()) : 'unsynced';
      if (cf) props.setProperty(k, JSON.stringify(rec));
      return out({ ok: true, live: true, src: src2.name, used: src2.name === 'aeroapi' ? faUsed() : null, cap: src2.name === 'aeroapi' ? FA_MONTH_CAP : null, why: why, s: cf ? rec.st[cf.id] : null });
    }
    if (b.action === '/test') {
      if (!rec) return out({ error: 'not registered' });
      var r = sendPush(rec.sub, { title: 'WingMan alerts are on', body: 'You will get delay, gate and reminder alerts here.', tag: 'test', url: '#alerts' });
      return out({ ok: r.getResponseCode() < 300, status: r.getResponseCode(), detail: r.getResponseCode() < 300 ? '' : r.getContentText().slice(0, 200) });
    }
    return out({ error: 'not found' });
  } finally { lock.releaseLock(); }
}
function tick() {
  var props = PropertiesService.getScriptProperties(), all = props.getProperties(), now = Date.now(), ctx = { cache: {}, calls: 0, src: liveSource() };
  Object.keys(all).filter(function (k) { return k.indexOf('dev:') === 0; }).forEach(function (k) {
    var rec = JSON.parse(all[k]), gone = runDevice(rec, now, ctx);
    if (gone) props.deleteProperty(k); else props.setProperty(k, JSON.stringify(rec));
  });
}
/* Run from the editor to see this month's FlightAware AeroAPI checks. */
function showFlightAwareUsage() {
  var src = liveSource();
  Logger.log(!src ? 'No live flight data key yet. Add AEROAPI_KEY in Project Settings > Script Properties.' : src.name !== 'aeroapi' ? 'Using AeroDataBox (no AEROAPI_KEY set).' : 'FlightAware checks this month: ' + faUsed() + ' of ' + FA_MONTH_CAP + ' (about US$' + (faUsed() * 0.005).toFixed(2) + ').');
}
/* Run once from the editor: creates the 10-minute trigger and the push keys. */
function setup() {
  ScriptApp.getProjectTriggers().forEach(function (t) { if (t.getHandlerFunction() === 'tick') ScriptApp.deleteTrigger(t); });
  ScriptApp.newTrigger('tick').timeBased().everyMinutes(10).create();
  Logger.log('Ready. Public key: ' + b64u(vapidKeys().pub));
  Logger.log('Sync key: ' + syncKey());
}
