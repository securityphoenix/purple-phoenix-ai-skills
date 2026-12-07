// Phoenix Security - Quantum Readiness Probe (Vercel Node function, Node 22+/OpenSSL 3.5+)
// GET /api/pq-scan?host=example.com
// Real TLS handshakes against the target's public edge. Same JSON contract as scanner.py.
'use strict';
const tls = require('tls');
const dns = require('dns').promises;
const net = require('net');
const crypto = require('crypto');

const TIMEOUT = 7000;
const WORKERS = 5;
const ALLOW_PRIVATE = process.env.PQ_ALLOW_PRIVATE === '1';
const PORTS = new Set([443, 8443]);
const HOST_RE = /^(?=.{1,253}$)(?!-)([a-z0-9-]{1,63}(?<!-)\.)+[a-z]{2,63}$/;
const CHROME_OFFER = 'X25519MLKEM768:X25519:P-256:P-384';

const GROUPS = [
  ['X25519MLKEM768', 'ready', 'Post-quantum hybrid (RFC 10024). Recommended by Chrome, Edge and Mozilla.'],
  ['SecP256r1MLKEM768', 'ready', 'Post-quantum hybrid.'],
  ['SecP384r1MLKEM1024', 'ready', 'Post-quantum hybrid, CNSA 2.0-adjacent parameter set.'],
  ['X25519', 'warning', 'Classical only. Keep as fallback, deploy the hybrid in front of it.'],
  ['secp256r1', 'deprecated', 'ECDH P-256 on its own. Replace with hybrid key exchange.', 'P-256'],
  ['secp384r1', 'ok', 'Classical fallback the NSA names. Not post-quantum.', 'P-384'],
  ['secp521r1', 'ok', 'Classical, allowed. Not post-quantum.', 'P-521'],
  ['X448', 'warning', 'Classical only. No published break.'],
  ['ffdhe2048', 'legacy', 'Finite-field DH. Slow, classical, drop where clients allow.'],
];
let MLKEM = true;
try { tls.createSecureContext({ ecdhCurve: 'X25519MLKEM768' }); } catch { MLKEM = false; }
const GROUP_STATUS = Object.fromEntries(GROUPS.map(g => [g[0], g[1]]));
const CURVE_NAME = { prime256v1: 'secp256r1', 'P-256': 'secp256r1', 'P-384': 'secp384r1', 'P-521': 'secp521r1' };

// ------------------------------------------------------------ net helpers
function isPublic(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return !(a === 0 || a === 10 || a === 127 || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 192 && b === 0) ||
      (a === 198 && (b === 18 || b === 19)) || a >= 224);
  }
  const v = ip.toLowerCase();
  if (v.startsWith('::ffff:')) return isPublic(v.slice(7));
  return !(v === '::' || v === '::1' || /^f[cd]/.test(v) || /^fe[89ab]/.test(v) || v.startsWith('ff') || v.startsWith('2001:db8'));
}

async function resolve(host) {
  const addrs = await dns.lookup(host, { all: true, verbatim: true });
  const ips = [...new Set(addrs.map(a => a.address))].sort((x, y) => net.isIPv6(x) - net.isIPv6(y));
  if (!ips.length) throw Object.assign(new Error('host does not resolve'), { status: 400 });
  if (!ALLOW_PRIVATE && ips.some(ip => !isPublic(ip))) throw Object.assign(new Error(`${host} resolves to a non-public address`), { status: 400 });
  return ips;
}

// one handshake, pinned to the resolved IP (no DNS rebinding)
function hs(ip, host, port, opts = {}, payload) {
  return new Promise(done => {
    let settled = false, buf = '', sock;
    const finish = r => { if (!settled) { settled = true; clearTimeout(t); sock && sock.destroy(); done(r); } };
    const t = setTimeout(() => finish({ ok: false, error: 'timeout' }), TIMEOUT);
    try { sock = tls.connect({ host: ip, port, servername: host, rejectUnauthorized: false, ALPNProtocols: ['http/1.1'], ...opts }, () => {
      const info = {
        ok: true, protocol: sock.getProtocol(), cipher: sock.getCipher()?.name,
        eph: sock.getEphemeralKeyInfo() || {}, peer: opts.wantChain ? sock.getPeerCertificate(true) : null,
      };
      if (!payload) return finish(info);
      sock.write(payload);
      sock.on('data', d => { buf += d.toString('latin1'); if (buf.includes('\r\n\r\n') || buf.length > 32768) finish({ ...info, http: buf }); });
      sock.on('end', () => finish({ ...info, http: buf }));
    });
    } catch (e) { return finish({ ok: false, error: 'client-unsupported' }); } // e.g. 3DES absent from this OpenSSL build
    sock.on('error', e => finish({ ok: false, error: e.code || e.message }));
  });
}

async function pool(tasks, n = WORKERS) {
  const out = new Array(tasks.length); let i = 0;
  await Promise.all(Array.from({ length: n }, async () => { while (i < tasks.length) { const k = i++; out[k] = await tasks[k](); } }));
  return out;
}

const negotiated = (r, offeredSingle) => {
  if (!r.ok) return null;
  const e = r.eph;
  if (!e || !e.name) return r.protocol === 'TLSv1.3' ? (offeredSingle || 'X25519MLKEM768') : null; // Node 22 returns {} for hybrid groups
  return CURVE_NAME[e.name] || e.name;
};

// ------------------------------------------------------------ probes
async function probeProtocols(ip, host, port) {
  const rules = {
    'TLS 1.3': ['TLSv1.3', 'ready', 'warning', 'Required for hybrid post-quantum key exchange.'],
    'TLS 1.2': ['TLSv1.2', 'ok', 'ok', 'Fine as a fallback for legacy clients.'],
    'TLS 1.1': ['TLSv1.1', 'broken', 'ok', 'Deprecated by RFC 8996. Must be off.'],
    'TLS 1.0': ['TLSv1', 'broken', 'ok', 'Deprecated by RFC 8996. Must be off.'],
  };
  const names = Object.keys(rules);
  const res = await pool(names.map(n => () => hs(ip, host, port, {
    minVersion: rules[n][0], maxVersion: rules[n][0], ...(/1\.[01]/.test(n) ? { ciphers: 'DEFAULT@SECLEVEL=0' } : {}),
  })));
  return names.map((n, i) => ({ name: n, accepted: res[i].ok, status: res[i].ok ? rules[n][1] : rules[n][2], note: rules[n][3] }));
}

async function probeGroups(ip, host, port, tls13) {
  const res = await pool(GROUPS.map(([g, , , alias]) => async () => {
    const isPq = /MLKEM/.test(g);
    if (isPq && (!tls13 || !MLKEM)) return false;
    const r = await hs(ip, host, port, { ecdhCurve: alias || g, ...(tls13 ? { minVersion: 'TLSv1.3' } : { maxVersion: 'TLSv1.2' }) });
    if (!r.ok) return false;
    if (isPq) return !r.eph.name || /MLKEM/i.test(r.eph.name); // Node 22 returns {} for hybrids, Node 24 names them
    if (g === 'ffdhe2048') return true;
    return (CURVE_NAME[r.eph.name] || r.eph.name) === g;
  }));
  const rows = GROUPS.map(([g, st, note], i) => (/MLKEM/.test(g) && !MLKEM)
    ? { name: g, accepted: null, status: 'unknown', note: 'Probe runtime lacks ML-KEM (needs OpenSSL 3.5+). Not tested.' }
    : { name: g, accepted: res[i], status: res[i] ? st : 'absent', note });
  const d = await hs(ip, host, port, { ecdhCurve: MLKEM ? CHROME_OFFER : CHROME_OFFER.split(':').slice(1).join(':') });
  const grp = negotiated(d);
  return { rows, def: { group: grp, status: grp ? (GROUP_STATUS[grp] || 'unknown') : 'unknown', offer: CHROME_OFFER } };
}

async function probeLegacy(ip, host, port) {
  const checks = [
    ['Static RSA key exchange', 'kRSA:@SECLEVEL=0', 'weak', 'No forward secrecy: recorded traffic decrypts if the RSA key ever leaks.'],
    ['3DES', '3DES:@SECLEVEL=0', 'broken', 'Sweet32. Remove.'],
    ['CBC with SHA-1 MAC', 'ECDHE+AES+SHA1:@SECLEVEL=0', 'legacy', 'Prefer AEAD (GCM/ChaCha20).'],
  ];
  const res = await pool(checks.map(c => () => hs(ip, host, port, { maxVersion: 'TLSv1.2', ciphers: c[1] })));
  return checks.map((c, i) => res[i].error === 'client-unsupported'
    ? { name: c[0], accepted: null, status: 'unknown', note: "The probe's TLS library can't offer this suite, so it wasn't tested." }
    : { name: c[0], accepted: res[i].ok, status: res[i].ok ? c[2] : 'ok', note: res[i].ok ? c[3] : 'Not offered.' });
}

let TRUST;
function trustStore() {
  if (!TRUST) {
    TRUST = new Map();
    for (const pem of tls.rootCertificates) { try { const c = new crypto.X509Certificate(pem); TRUST.set(c.subject, c); } catch { /* skip */ } }
  }
  return TRUST;
}

function keyInfo(x) {
  const k = x.publicKey, d = k.asymmetricKeyDetails || {};
  switch (k.asymmetricKeyType) {
    case 'rsa': case 'rsa-pss': return { fam: 'RSA', p: d.modulusLength, label: `RSA-${d.modulusLength}` };
    case 'ec': { const c = CURVE_NAME[d.namedCurve] || d.namedCurve; return { fam: 'EC', p: c, label: { secp256r1: 'ECDSA P-256', secp384r1: 'ECDSA P-384', secp521r1: 'ECDSA P-521' }[c] || `ECDSA ${c}` }; }
    case 'ed25519': return { fam: 'EdDSA', label: 'Ed25519' };
    case 'ed448': return { fam: 'EdDSA', label: 'Ed448' };
    default: return /ml-dsa/i.test(k.asymmetricKeyType || '') ? { fam: 'PQ', label: 'ML-DSA' } : { fam: 'other', label: k.asymmetricKeyType || 'unknown' };
  }
}

function classify(x, isCa) {
  const { fam, p, label } = keyInfo(x);
  if (new Date(x.validTo) < new Date()) return ['broken', label, ['Certificate expired.']];
  if (fam === 'EC' && p === 'secp256r1') return isCa
    ? ['deprecated', label, ['P-256 CA key. Chrome and Edge stop trusting this chain on 15 March 2027. Replace the issuing CA (P-384 or RSA), not just the leaf.']]
    : ['warning', label, ['P-256 leaf. Move to P-384 (or RSA) at next renewal. Recommended, not enforced by the CA-key rule.']];
  if (fam === 'RSA') {
    if (p < 1024) return ['broken', label, ['RSA below 1024 bits.']];
    if (p < 2048) return ['weak', label, ['RSA below 2048 bits.']];
    if (p === 2048) return ['legacy', label, ['No public break. NIST deprecation after 2030, disallowed after 2035, and a faster timeline is coming. Plan to leave.']];
    return ['ok', label, ['Classical. Fine for new roots (RSA-3072+).']];
  }
  if (fam === 'EC') return ['ok', label, ['Classical fallback. Not post-quantum.']];
  if (fam === 'EdDSA') return ['warning', label, ['Classical EdDSA. Avoid new long-lived dependencies.']];
  if (fam === 'PQ') return ['ready', label, ['Post-quantum signature.']];
  return ['unknown', label, []];
}

const subj = s => (s || '').split('\n').reverse().join(', ');
function certRow(x, role, served, extra = []) {
  const [status, key, notes] = classify(x, role !== 'leaf');
  return { role, subject: subj(x.subject), issuer: subj(x.issuer), key, not_after: new Date(x.validTo).toISOString().slice(0, 10), served, status, notes: [...notes, ...extra] };
}

async function probeChain(ip, host, port) {
  const r = await hs(ip, host, port, { wantChain: true });
  if (!r.ok || !r.peer || !r.peer.raw) return { error: 'No certificate chain returned.' };
  const list = []; const seen = new Set();
  for (let c = r.peer; c && c.raw && !seen.has(c.fingerprint256); c = c.issuerCertificate) { seen.add(c.fingerprint256); list.push(new crypto.X509Certificate(c.raw)); }
  // A served cross-sign of a trusted root (e.g. GTS Root R4 signed by GlobalSign): browsers stop at the self-signed
  // root in their store, so cut the path there and report that root.
  for (let i = 1; i < list.length; i++) {
    const anchor = trustStore().get(list[i].subject);
    if (anchor && anchor.subject === anchor.issuer && list[i].issuer !== list[i].subject) {
      const crossNote = [`Server also sends a cross-sign by ${subj(list[i].issuer)}; browsers stop at the trusted root below.`];
      const rows = list.slice(0, i).map((x, k) => certRow(x, k === 0 ? 'leaf' : 'intermediate', true));
      rows.push(certRow(anchor, 'root', false, ['Trust anchor from the client store.', ...crossNote]));
      return { certs: rows, p256_ca: rows.some(c => c.status === 'deprecated') };
    }
  }
  // Node appends the trusted root from its own store; a self-signed tail is the client's root, not necessarily served.
  const certs = list.map((x, i) => (i > 0 && x.subject === x.issuer)
    ? certRow(x, 'root', false, ['Root from the client trust store. Cross-signs can change the path a client builds.'])
    : certRow(x, i === 0 ? 'leaf' : 'intermediate', true));
  const top = list[list.length - 1];
  if (top.subject !== top.issuer) {
    const root = trustStore().get(top.issuer);
    certs.push(root ? certRow(root, 'root', false, ['Resolved from trust store, not served. Cross-signs can change the path a client builds.'])
      : { role: 'root', subject: subj(top.issuer), key: 'unknown', served: false, status: 'unknown', notes: ['Root not served and not in the probe trust store. Check its key type manually.'] });
  }
  return { certs, p256_ca: certs.some(c => c.status === 'deprecated') };
}

const EDGE = [
  ['Cloudflare', h => 'cf-ray' in h || (h.server || '').toLowerCase() === 'cloudflare'],
  ['AWS CloudFront', h => 'x-amz-cf-id' in h || /cloudfront/i.test(h.via || '')],
  ['AWS ELB/ALB', h => /^awselb/i.test(h.server || '')],
  ['Akamai', h => /akamai/i.test(h.server || '') || Object.keys(h).some(k => k.startsWith('x-akamai'))],
  ['Fastly', h => /fastly/i.test(h['x-served-by'] || '') || 'x-fastly-request-id' in h],
  ['Azure Front Door', h => 'x-azure-ref' in h],
  ['Google Front End', h => /^(gws|gfe|google frontend)$/i.test(h.server || '')],
  ['Vercel', h => 'x-vercel-id' in h],
  ['Netlify', h => 'x-nf-request-id' in h],
  ['Imperva', h => 'x-iinfo' in h],
  ['Sucuri', h => 'x-sucuri-id' in h],
];

async function probeHttp(ip, host, port) {
  const r = await hs(ip, host, port, {}, `GET / HTTP/1.1\r\nHost: ${host}\r\nUser-Agent: PhoenixPQProbe/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n`);
  const raw = (r.http || '').split('\r\n\r\n')[0].split('\r\n');
  const m = /^HTTP\/[\d.]+ (\d{3})/.exec(raw[0] || '');
  const h = {};
  for (const line of raw.slice(1)) { const i = line.indexOf(':'); if (i > 0) h[line.slice(0, i).trim().toLowerCase()] = line.slice(i + 1).trim(); }
  const keep = {}; for (const k of ['server', 'via', 'strict-transport-security', 'alt-svc']) if (h[k]) keep[k] = h[k].slice(0, 200);
  return { status: m ? +m[1] : null, edge: EDGE.filter(([, t]) => t(h)).map(([n]) => n), headers: keep, hsts: 'strict-transport-security' in h };
}

// ------------------------------------------------------------ verdict
function grade(rep) {
  let s = 100; const acts = [];
  const kx = Object.fromEntries(rep.key_exchange.map(g => [g.name, g]));
  const pr = Object.fromEntries(rep.protocols.map(p => [p.name, p.accepted]));
  const certs = rep.chain.certs || [];
  if (rep.chain.p256_ca) { s -= 35; acts.push({ status: 'deprecated', what: 'Replace the P-256 CA in your public chain', by: 'Before 15 March 2027', proof: 'Served chain re-tested; renewal does not bring back the old issuer.' }); }
  if (certs.some(c => c.status === 'broken')) s -= 50;
  if (!['X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024'].some(g => kx[g]?.accepted)) { s -= 25; acts.push({ status: 'warning', what: 'Turn on hybrid TLS 1.3 with X25519MLKEM768', by: 'This quarter', proof: 'Negotiated group is X25519MLKEM768 on client-to-edge and edge-to-origin.' }); }
  if (certs.some(c => c.role === 'leaf' && c.key === 'ECDSA P-256')) { s -= 10; acts.push({ status: 'warning', what: 'Move the leaf key off P-256', by: 'Next renewal', proof: 'Leaf key type checked on every endpoint.' }); }
  if (!pr['TLS 1.3']) s -= 20;
  if (pr['TLS 1.0'] || pr['TLS 1.1']) { s -= 15; acts.push({ status: 'broken', what: 'Disable TLS 1.0 and 1.1', by: 'Now', proof: 'Handshakes pinned to TLS 1.0 / 1.1 fail.' }); }
  if (rep.legacy_ciphers.some(c => c.accepted && c.name.startsWith('Static RSA'))) { s -= 10; acts.push({ status: 'weak', what: 'Remove static-RSA cipher suites', by: 'Next change window', proof: 'kRSA handshake fails. Rotate credentials that crossed this transport.' }); }
  if (rep.edge.edge.length) acts.push({ status: 'unknown', what: `Check the edge-to-origin leg behind ${rep.edge.edge.join(', ')}`, by: 'With the hybrid rollout', proof: "Origin probed directly or via the CDN's origin TLS settings." });
  s = Math.max(s, 0);
  return { grade: s >= 90 ? 'A' : s >= 75 ? 'B' : s >= 60 ? 'C' : s >= 40 ? 'D' : 'F', score: s, actions: acts };
}

async function scan(host, port) {
  const t0 = Date.now();
  const ips = await resolve(host);
  const ip = ips[0];
  const [protocols, chain, edge, legacy] = await Promise.all([
    probeProtocols(ip, host, port), probeChain(ip, host, port), probeHttp(ip, host, port), probeLegacy(ip, host, port)]);
  const tls13 = protocols[0].accepted;
  const { rows, def } = await probeGroups(ip, host, port, tls13);
  const rep = {
    host, port, ip, addresses: ips, scanned_at: new Date().toISOString().replace(/\.\d+Z$/, 'Z'),
    probe: { openssl: `Node ${process.version} / OpenSSL ${process.versions.openssl}`, mlkem: MLKEM },
    p256_deadline: '2027-03-15', protocols, key_exchange: rows, negotiated_default: def, legacy_ciphers: legacy, chain, edge,
  };
  Object.assign(rep, grade(rep), { duration_s: +((Date.now() - t0) / 1000).toFixed(1) });
  return rep;
}

// ------------------------------------------------------------ handler
const hits = new Map();
module.exports = async (req, res) => {
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  const u = new URL(req.url, 'http://x');
  let host = (u.searchParams.get('host') || '').trim().toLowerCase().replace(/^https?:\/\//, '').split(/[/?#:]/)[0].replace(/\.$/, '');
  const port = +(u.searchParams.get('port') || 443);
  const send = (code, body) => { res.statusCode = code; res.end(JSON.stringify(body)); };
  if (!PORTS.has(port)) return send(400, { error: 'port not allowed' });
  if (!(HOST_RE.test(host) || (ALLOW_PRIVATE && host === 'localhost'))) return send(400, { error: 'enter a public hostname, e.g. example.com' });
  const ipKey = (req.headers['x-forwarded-for'] || '').split(',')[0] || 'x';
  const now = Date.now(); const h = (hits.get(ipKey) || []).filter(t => now - t < 60000);
  if (h.length >= 6) return send(429, { error: 'rate limited, try again in a minute' });
  hits.set(ipKey, [...h, now]);
  try {
    const rep = await scan(host, port);
    res.setHeader('Cache-Control', 'public, s-maxage=600, max-age=0');
    return send(200, rep);
  } catch (e) {
    return send(e.status || (e.code === 'ENOTFOUND' ? 400 : 500), { error: e.code === 'ENOTFOUND' ? 'host does not resolve' : e.message });
  }
};
module.exports.scan = scan;
module.exports.isPublic = isPublic;
