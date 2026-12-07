// Paynix - naya earnings system (alag server file)
// Node 18+ (built-in fetch). Dependencies: express
// Env: SUPABASE_URL, SUPABASE_KEY (service role), PN_SECRET, PN_ADMIN_KEY,
//      PN_LINK_BASE (e.g. https://pn.example.com), PN_LANDING_URL (Paynix frontend /landing),
//      PN_POSTBACK_SECRET, RESEND_API_KEY, PN_MAIL_FROM (e.g. "Paynix <no-reply@yourdomain>")
// Tables: paynix_setup.sql (pn_* tables). Existing cashflix tables ko ye file nahi chhoti.
//
// Flow ek nazar me:
//  Share:   /pn/i/:code -> landing (user UPI + Gmail) -> POST /pn/share/submit
//           -> click row banta hai (click_id = uska id) -> offer link par click_id ke saath redirect
//  Donot:   /pn/i/:code -> click row -> offer link par click_id ke saath redirect
//  Postback: /pn/postback?click_id=<id>&event=install&amount=..&secret=..
//           -> click_id se link + user Gmail/UPI milta hai -> event + split + mail + wallet

const express = require('express');
const crypto = require('crypto');

const app = express();
app.use(express.json({ limit: '100kb' }));

const SB = process.env.SUPABASE_URL;
const SBKEY = process.env.SUPABASE_KEY;
const PN_SECRET = process.env.PN_SECRET || 'change-me';
const ADMIN_KEY = process.env.PN_ADMIN_KEY || '';
const LINK_BASE = process.env.PN_LINK_BASE || '';
const LANDING = process.env.PN_LANDING_URL || '';
const PB_SECRET = process.env.PN_POSTBACK_SECRET || '';
const RESEND = process.env.RESEND_API_KEY || '';
const MAIL_FROM = process.env.PN_MAIL_FROM || 'Paynix <no-reply@example.com>';

// ---------- CORS ----------
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, x-admin-key');
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});

// ---------- Supabase (PostgREST) helpers ----------
const sbH = (extra = {}) => ({
  apikey: SBKEY,
  Authorization: 'Bearer ' + SBKEY,
  'Content-Type': 'application/json',
  ...extra,
});
const enc = encodeURIComponent;

async function sbGet(path) {
  const r = await fetch(SB + '/rest/v1/' + path, { headers: sbH() });
  if (!r.ok) throw new Error('GET ' + path + ' ' + r.status);
  return r.json();
}
async function sbInsert(table, row) {
  const r = await fetch(SB + '/rest/v1/' + table, {
    method: 'POST',
    headers: sbH({ Prefer: 'return=representation' }),
    body: JSON.stringify(row),
  });
  if (!r.ok) throw new Error('INSERT ' + table + ' ' + r.status + ' ' + (await r.text()));
  const j = await r.json();
  return Array.isArray(j) ? j[0] : j;
}
async function sbPatch(table, filter, body) {
  const r = await fetch(SB + '/rest/v1/' + table + '?' + filter, {
    method: 'PATCH',
    headers: sbH({ Prefer: 'return=representation' }),
    body: JSON.stringify(body),
  });
  if (!r.ok) throw new Error('PATCH ' + table + ' ' + r.status + ' ' + (await r.text()));
  return r.json();
}

// ---------- Auth (HMAC token) ----------
function signTok(uid) {
  const exp = Date.now() + 30 * 24 * 3600 * 1000;
  const body = uid + '.' + exp;
  const sig = crypto.createHmac('sha256', PN_SECRET).update(body).digest('hex');
  return Buffer.from(body + '.' + sig).toString('base64url');
}
function readTok(tok) {
  try {
    const raw = Buffer.from(tok, 'base64url').toString();
    const [uid, exp, sig] = raw.split('.');
    const want = crypto.createHmac('sha256', PN_SECRET).update(uid + '.' + exp).digest('hex');
    if (sig !== want || Date.now() > +exp) return null;
    return uid;
  } catch (e) { return null; }
}
function auth(req, res, next) {
  const h = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
  const uid = readTok(h);
  if (!uid) return res.status(401).json({ error: 'login chahiye' });
  req.uid = uid;
  next();
}
function adminAuth(req, res, next) {
  if (!ADMIN_KEY || req.headers['x-admin-key'] !== ADMIN_KEY)
    return res.status(401).json({ error: 'admin key galat' });
  next();
}

// ---------- Password hashing ----------
function hashPw(pw) {
  const salt = crypto.randomBytes(16).toString('hex');
  const h = crypto.scryptSync(pw, salt, 64).toString('hex');
  return salt + ':' + h;
}
function checkPw(pw, stored) {
  const [salt, h] = String(stored).split(':');
  const t = crypto.scryptSync(pw, salt, 64).toString('hex');
  return crypto.timingSafeEqual(Buffer.from(t), Buffer.from(h));
}

// ---------- Mail (Resend) ----------
async function sendMail(to, subject, html) {
  if (!RESEND || !to) return false;
  try {
    const r = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: { Authorization: 'Bearer ' + RESEND, 'Content-Type': 'application/json' },
      body: JSON.stringify({ from: MAIL_FROM, to: [to], subject, html }),
    });
    return r.ok;
  } catch (e) { return false; }
}

// ---------- Helpers ----------
const GMAIL_RE = /^[a-z0-9._%+-]+@gmail\.com$/i;
const UPI_RE = /^[a-zA-Z0-9.\-_]{2,256}@[a-zA-Z]{2,64}$/;
const money = n => Math.round((Number(n) || 0) * 100) / 100;
const code = () => crypto.randomBytes(6).toString('hex');
const withClick = (url, id) => url + (url.includes('?') ? '&' : '?') + 'click_id=' + enc(id);

async function getWallet(uid) {
  const rows = await sbGet('pn_wallets?user_id=eq.' + enc(uid) + '&select=*');
  if (rows[0]) return rows[0];
  return sbInsert('pn_wallets', { user_id: uid, pending: 0, payable: 0, paid: 0 });
}
async function walletAdd(uid, field, amt) {
  const w = await getWallet(uid);
  const next = money((Number(w[field]) || 0) + amt);
  await sbPatch('pn_wallets', 'user_id=eq.' + enc(uid), { [field]: next, updated_at: new Date().toISOString() });
}
async function txAdd(uid, kind, amount, note) {
  await sbInsert('pn_transactions', { user_id: uid, kind, amount: money(amount), note: note || '' });
}
async function offerPayoutMode(offerKey) {
  const rows = await sbGet('pn_offer_settings?offer_key=eq.' + enc(offerKey) + '&select=payout_mode');
  return rows[0] ? rows[0].payout_mode : 'manual';
}
async function offerDest(offerKey) {
  const rows = await sbGet('offers?name=eq.' + enc(offerKey) + '&select=link');
  return rows[0] && rows[0].link ? rows[0].link : '';
}

// ---------- Auth routes ----------
app.post('/pn/signup', async (req, res) => {
  try {
    const { email, password, first_name, last_name, mobile, upi } = req.body || {};
    if (!email || !GMAIL_RE.test(email)) return res.status(400).json({ error: 'Valid Gmail do' });
    if (!password || password.length < 6) return res.status(400).json({ error: 'Password kam se kam 6 characters' });
    const exists = await sbGet('pn_users?email=eq.' + enc(email.toLowerCase()) + '&select=id');
    if (exists.length) return res.status(409).json({ error: 'Ye Gmail already registered hai' });
    const u = await sbInsert('pn_users', {
      email: email.toLowerCase(),
      password_hash: hashPw(password),
      first_name: first_name || '',
      last_name: last_name || '',
      mobile: mobile || '',
      upi: upi || '',
    });
    await getWallet(u.id);
    res.json({ token: signTok(u.id) });
  } catch (e) { res.status(500).json({ error: 'Server error' }); }
});

app.post('/pn/login', async (req, res) => {
  try {
    const { email, password } = req.body || {};
    const rows = await sbGet('pn_users?email=eq.' + enc(String(email || '').toLowerCase()) + '&select=*');
    const u = rows[0];
    if (!u || u.blocked || !checkPw(String(password || ''), u.password_hash))
      return res.status(401).json({ error: 'Email ya password galat' });
    res.json({ token: signTok(u.id) });
  } catch (e) { res.status(500).json({ error: 'Server error' }); }
});

app.get('/pn/me', auth, async (req, res) => {
  const rows = await sbGet('pn_users?id=eq.' + enc(req.uid) + '&select=id,email,first_name,last_name,mobile,upi,telegram');
  res.json(rows[0] || {});
});

app.post('/pn/profile', auth, async (req, res) => {
  const { first_name, last_name, mobile, upi, telegram } = req.body || {};
  await sbPatch('pn_users', 'id=eq.' + enc(req.uid), { first_name, last_name, mobile, upi, telegram });
  res.json({ ok: true });
});

// ---------- Link banana (referrer) ----------
app.post('/pn/link', auth, async (req, res) => {
  try {
    const { offer_key, mode, share_pct } = req.body || {};
    if (!offer_key) return res.status(400).json({ error: 'offer chuno' });
    if (mode !== 'share' && mode !== 'donot') return res.status(400).json({ error: 'mode galat' });
    const pct = mode === 'share' ? Math.min(100, Math.max(0, Number(share_pct) || 0)) : 0;
    const row = await sbInsert('pn_links', {
      user_id: req.uid, offer_key, mode, share_pct: pct, code: code(),
    });
    res.json({ id: row.id, code: row.code, url: LINK_BASE + '/i/' + row.code, mode, share_pct: pct });
  } catch (e) { res.status(500).json({ error: 'Link nahi bana' }); }
});

// ---------- Link open (user side) ----------
// share  -> Paynix landing par (user UPI + Gmail dalega)
// donot  -> click row banakar offer link par click_id ke saath redirect
app.get('/pn/i/:code', async (req, res) => {
  try {
    const rows = await sbGet('pn_links?code=eq.' + enc(req.params.code) + '&select=*');
    const L = rows[0];
    if (!L) return res.status(404).send('Link nahi mila');
    if (L.mode === 'share') {
      return res.redirect(LANDING + '?code=' + enc(L.code));
    }
    const dest = await offerDest(L.offer_key);
    if (!dest) return res.status(404).send('Offer link nahi mila');
    const ev = await sbInsert('pn_events', {
      link_id: L.id, user_id: L.user_id, type: 'click', amount: 0, status: 'approved',
    });
    res.redirect(withClick(dest, ev.id));
  } catch (e) { res.status(500).send('Error'); }
});

// ---------- Share mode: user UPI + Gmail submit (landing page) ----------
// Response me redirect URL milta hai (offer link + click_id). Frontend usi par bhejega.
app.post('/pn/share/submit', async (req, res) => {
  try {
    const { code: c, user_gmail, user_upi } = req.body || {};
    if (!GMAIL_RE.test(String(user_gmail || ''))) return res.status(400).json({ error: 'Valid Gmail dalo' });
    if (!UPI_RE.test(String(user_upi || '').trim())) return res.status(400).json({ error: 'Valid UPI ID dalo' });
    const rows = await sbGet('pn_links?code=eq.' + enc(String(c || '')) + '&select=*');
    const L = rows[0];
    if (!L || L.mode !== 'share') return res.status(404).json({ error: 'Link galat' });
    const dest = await offerDest(L.offer_key);
    if (!dest) return res.status(404).json({ error: 'Offer link nahi mila' });
    const ev = await sbInsert('pn_events', {
      link_id: L.id, user_id: L.user_id, type: 'click', amount: 0, status: 'approved',
      user_gmail: user_gmail.toLowerCase(), user_upi: user_upi.trim(),
    });
    res.json({ ok: true, redirect: withClick(dest, ev.id) });
  } catch (e) { res.status(500).json({ error: 'Error' }); }
});

// ---------- Postback (advertiser se install / recharge) ----------
// GET /pn/postback?click_id=<click id>&event=install|recharge&amount=100&secret=...
app.get('/pn/postback', async (req, res) => {
  try {
    const { click_id, event, amount, secret } = req.query;
    if (!PB_SECRET || secret !== PB_SECRET) return res.status(403).send('forbidden');
    if (!['install', 'recharge'].includes(event)) return res.status(400).send('event galat');

    const cl = (await sbGet('pn_events?id=eq.' + enc(String(click_id || '')) + '&type=eq.click&select=*'))[0];
    if (!cl) return res.status(404).send('click nahi mila');

    // Dedupe: ek click par ek hi install / recharge
    const dup = await sbGet('pn_events?click_ref=eq.' + enc(cl.id) + '&type=eq.' + enc(event) + '&select=id');
    if (dup.length) return res.send('already');

    const L = (await sbGet('pn_links?id=eq.' + enc(cl.link_id) + '&select=*'))[0];
    if (!L) return res.status(404).send('link nahi');

    const amt = money(amount);
    const userShare = L.mode === 'share' ? money(amt * L.share_pct / 100) : 0;
    const refShare = money(amt - userShare);
    const mode = await offerPayoutMode(L.offer_key);
    const status = mode === 'auto' ? 'approved' : 'pending';

    await sbInsert('pn_events', {
      link_id: L.id, user_id: L.user_id, type: event, amount: amt,
      user_share: userShare, referrer_share: refShare,
      user_gmail: cl.user_gmail, user_upi: cl.user_upi, click_ref: cl.id,
      status,
    });

    // Mail: share -> user ke Gmail par; donot -> referrer ke account Gmail par
    if (L.mode === 'share') {
      await sendMail(cl.user_gmail, 'Install tracked - Paynix',
        '<p>Aapka <b>' + event + '</b> track ho gaya hai.</p><p>Offer: ' + L.offer_key + '</p>');
    } else {
      const u = (await sbGet('pn_users?id=eq.' + enc(L.user_id) + '&select=email'))[0];
      await sendMail(u && u.email, 'Install tracked - Paynix',
        '<p>Aapke link se <b>' + event + '</b> track hua.</p><p>Offer: ' + L.offer_key + '</p>');
    }

    // Auto payout: referrer ke wallet me seedha credit
    if (mode === 'auto' && refShare > 0) {
      await walletAdd(L.user_id, 'payable', refShare);
      await txAdd(L.user_id, 'earning', refShare, event + ' - ' + L.offer_key);
    }
    res.send('ok');
  } catch (e) { res.status(500).send('error'); }
});

// ---------- Earnings (referrer dashboard) ----------
app.get('/pn/earnings', auth, async (req, res) => {
  try {
    const w = await getWallet(req.uid);
    const links = await sbGet('pn_links?user_id=eq.' + enc(req.uid) + '&select=*&order=created_at.desc');
    const events = await sbGet('pn_events?user_id=eq.' + enc(req.uid) + '&select=*');
    const txs = await sbGet('pn_transactions?user_id=eq.' + enc(req.uid) + '&select=*&order=created_at.desc&limit=100');
    const cards = links.map(L => {
      const E = events.filter(e => e.link_id === L.id);
      const cnt = t => E.filter(e => e.type === t).length;
      const sum = (t, k) => money(E.filter(e => e.type === t && e.status !== 'declined').reduce((a, e) => a + (Number(e[k]) || 0), 0));
      return {
        id: L.id, code: L.code, offer_key: L.offer_key, mode: L.mode, share_pct: L.share_pct,
        url: LINK_BASE + '/i/' + L.code,
        clicks: cnt('click'), installs: cnt('install'), recharges: cnt('recharge'),
        your_pending: money(E.filter(e => e.status === 'pending').reduce((a, e) => a + (+e.referrer_share || 0), 0)),
        your_confirmed: sum('install', 'referrer_share') + sum('recharge', 'referrer_share'),
        user_confirmed: sum('install', 'user_share') + sum('recharge', 'user_share'),
      };
    });
    res.json({
      wallet: { pending: money(w.pending), payable: money(w.payable), paid: money(w.paid) },
      links: cards,
      transactions: txs,
    });
  } catch (e) { res.status(500).json({ error: 'Error' }); }
});

// ---------- Withdraw (referrer -> payout request) ----------
app.post('/pn/payout', auth, async (req, res) => {
  try {
    const amt = money((req.body || {}).amount);
    const u = (await sbGet('pn_users?id=eq.' + enc(req.uid) + '&select=upi'))[0];
    if (!u || !u.upi) return res.status(400).json({ error: 'Pehle UPI ID save karo' });
    const w = await getWallet(req.uid);
    if (amt <= 0 || amt > Number(w.payable)) return res.status(400).json({ error: 'Amount galat' });
    await walletAdd(req.uid, 'payable', -amt);
    await sbInsert('pn_payouts', { user_id: req.uid, amount: amt, upi: u.upi, status: 'pending' });
    await txAdd(req.uid, 'payout', -amt, 'Payout request');
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: 'Error' }); }
});

// Offers list (home / offer page)
app.get('/pn/offers', async (req, res) => {
  try {
    const rows = await sbGet('offers?select=name,link,is_active&is_active=eq.true');
    res.json(rows.map(o => ({ key: o.name, name: o.name, link: o.link })));
  } catch (e) { res.status(500).json({ error: 'Error' }); }
});

// ---------- Admin ----------
// Manual offer: admin event ko "mark paid" karta hai -> referrer wallet me credit
app.post('/pn/admin/event/paid', adminAuth, async (req, res) => {
  try {
    const { id } = req.body || {};
    const e = (await sbGet('pn_events?id=eq.' + enc(id) + '&select=*'))[0];
    if (!e) return res.status(404).json({ error: 'event nahi mila' });
    if (e.status === 'approved' && e.referrer_share) return res.json({ ok: true, note: 'pehle se paid' });
    await sbPatch('pn_events', 'id=eq.' + enc(id), { status: 'approved' });
    if (e.referrer_share > 0) {
      await walletAdd(e.user_id, 'payable', Number(e.referrer_share));
      await txAdd(e.user_id, 'earning', Number(e.referrer_share), e.type + ' (admin paid)');
    }
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: 'Error' }); }
});

app.post('/pn/admin/event/decline', adminAuth, async (req, res) => {
  const { id } = req.body || {};
  await sbPatch('pn_events', 'id=eq.' + enc(id), { status: 'declined' });
  res.json({ ok: true });
});

// Payout list
app.get('/pn/admin/payouts', adminAuth, async (req, res) => {
  const st = req.query.status || 'pending';
  const rows = await sbGet('pn_payouts?status=eq.' + enc(st) + '&select=*&order=created_at.desc');
  res.json(rows);
});

// Payout mark paid (UTR optional). Existing UPI system se pay karne ke baad admin yahan mark karega
app.post('/pn/admin/payout', adminAuth, async (req, res) => {
  try {
    const { id, status, utr } = req.body || {};
    if (!['paid', 'failed'].includes(status)) return res.status(400).json({ error: 'status galat' });
    const p = (await sbGet('pn_payouts?id=eq.' + enc(id) + '&select=*'))[0];
    if (!p) return res.status(404).json({ error: 'payout nahi mila' });
    await sbPatch('pn_payouts', 'id=eq.' + enc(id), {
      status, utr: utr || null, paid_at: status === 'paid' ? new Date().toISOString() : null,
    });
    if (status === 'paid') {
      await walletAdd(p.user_id, 'paid', Number(p.amount));
    } else {
      await walletAdd(p.user_id, 'payable', Number(p.amount));
      await txAdd(p.user_id, 'payout', Number(p.amount), 'Payout failed - refund');
    }
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: 'Error' }); }
});

// Offer ki payout setting
app.post('/pn/admin/offer-mode', adminAuth, async (req, res) => {
  const { offer_key, payout_mode } = req.body || {};
  if (!['auto', 'manual'].includes(payout_mode)) return res.status(400).json({ error: 'mode galat' });
  const r = await fetch(SB + '/rest/v1/pn_offer_settings', {
    method: 'POST',
    headers: sbH({ Prefer: 'resolution=merge-duplicates,return=representation' }),
    body: JSON.stringify({ offer_key, payout_mode, updated_at: new Date().toISOString() }),
  });
  res.json({ ok: r.ok });
});

app.get('/pn/health', (req, res) => res.json({ ok: true, system: 'paynix' }));

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log('Paynix server on ' + PORT));
