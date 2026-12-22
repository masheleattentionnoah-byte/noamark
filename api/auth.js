// /api/auth.js
//
// SECURITY FIX — consolidated version of what was previously 4 separate
// files (auth-login.js, auth-change-password.js, auth-forgot-password.js,
// admin-resets.js). Vercel's Hobby plan caps a project at 12 serverless
// functions total, and adding those 4 alongside the existing 9 pushed this
// project to 13 — this merge brings it back down to 10, with room to spare.
//
// UPDATE (session tokens for business logins):
// Previously only admin logins got a signed session token — business
// logins just returned a user object the frontend trusted blindly, which
// meant any server endpoint that needed to know "is this really a logged-
// in business, and which one" had no way to check. Now business (and
// admin) logins both get a signed token, using the same HMAC pattern that
// was already trusted for admin. Nothing about password verification
// changes — this only adds a verifiable "who is calling" proof that other
// endpoints (like netcash-payment-request.js) can require.
//
// SETUP NEEDED IN VERCEL (unchanged from before):
//   SUPABASE_URL, SUPABASE_SERVICE_KEY, ADMIN_EMAIL, ADMIN_PASSWORD,
//   ADMIN_SESSION_SECRET

import crypto from 'crypto';

// ── shared helpers ──

function pbkdf2Hex(password, saltHex) {
  const salt = Buffer.from(saltHex, 'hex');
  return crypto.pbkdf2Sync(password, salt, 100000, 32, 'sha256').toString('hex');
}
function verifyStoredPassword(password, storedStr) {
  if (!storedStr || !storedStr.includes(':')) return storedStr === password;
  try {
    const [saltHex] = storedStr.split(':');
    return (saltHex + ':' + pbkdf2Hex(password, saltHex)) === storedStr;
  } catch (e) { return false; }
}
function hashNewPassword(password) {
  const saltHex = crypto.randomBytes(16).toString('hex');
  return saltHex + ':' + pbkdf2Hex(password, saltHex);
}

// Generalized session token — works for admin AND business (and could be
// extended to subscriber/guest later the same way). Same HMAC-signed,
// timing-safe-compared approach that was already used for admin only.
function issueSessionToken(claims) {
  const secret = process.env.ADMIN_SESSION_SECRET || process.env.ADMIN_PASSWORD || '';
  const expires = Date.now() + 12 * 60 * 60 * 1000; // 12 hours
  const payload = Buffer.from(JSON.stringify({ ...claims, exp: expires })).toString('base64url');
  const sig = crypto.createHmac('sha256', secret).update(payload).digest('hex');
  return `${payload}.${sig}`;
}
function verifySessionToken(token) {
  if (!token || typeof token !== 'string' || !token.includes('.')) return null;
  const secret = process.env.ADMIN_SESSION_SECRET || process.env.ADMIN_PASSWORD || '';
  const [payload, sig] = token.split('.');
  const expected = crypto.createHmac('sha256', secret).update(payload).digest('hex');
  const sigBuf = Buffer.from(sig || '', 'hex');
  const expBuf = Buffer.from(expected, 'hex');
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) return null;
  try {
    const claims = JSON.parse(Buffer.from(payload, 'base64url').toString());
    if (Date.now() >= claims.exp) return null;
    return claims; // { role, id, email, exp }
  } catch (e) { return null; }
}

async function supaFetch(path, opts = {}) {
  const base = process.env.SUPABASE_URL;
  const key = process.env.SUPABASE_SERVICE_KEY;
  const res = await fetch(`${base}/rest/v1/${path}`, {
    ...opts,
    headers: {
      apikey: key,
      Authorization: `Bearer ${key}`,
      'Content-Type': 'application/json',
      Prefer: opts.prefer || 'return=representation',
      ...(opts.headers || {}),
    },
  });
  return res;
}

// ── mode handlers ──

async function handleLogin(body) {
  const { role, email, name, password } = body;
  if (!role || !password) return { status: 400, json: { ok: false, reason: 'Missing role or password' } };

  if (role === 'admin') {
    const adminEmail = process.env.ADMIN_EMAIL || '';
    const adminPassword = process.env.ADMIN_PASSWORD || '';
    if (!adminEmail || !adminPassword) {
      console.error('ADMIN_EMAIL / ADMIN_PASSWORD not set.');
      return { status: 200, json: { ok: false, reason: 'Admin login not configured.' } };
    }
    if ((email || '').toLowerCase() !== adminEmail.toLowerCase() || password !== adminPassword) {
      return { status: 200, json: { ok: false, reason: 'Incorrect email or password.' } };
    }
    return { status: 200, json: {
      ok: true,
      user: { type: 'admin', name: 'NoaMark Admin', owner: 'NoaMark', email: adminEmail, plan: 'Admin', id: 'admin-001' },
      sessionToken: issueSessionToken({ role: 'admin', id: 'admin-001', email: adminEmail }),
      // adminToken kept as an alias so existing frontend code that reads
      // `data.adminToken` doesn't break before you update it to sessionToken.
      adminToken: issueSessionToken({ role: 'admin', id: 'admin-001', email: adminEmail }),
    }};
  }

  if (role === 'business') {
    if (!email || !name) return { status: 400, json: { ok: false, reason: 'Missing email or business name' } };
    const r = await supaFetch(`users?role=eq.business&email=ilike.${encodeURIComponent(email)}&select=*&limit=1`);
    const rows = await r.json();
    const biz = rows[0];
    if (!biz) return { status: 200, json: { ok: false, reason: 'no_account' } };
    if (biz.name.trim().toLowerCase() !== name.trim().toLowerCase()) return { status: 200, json: { ok: false, reason: 'name_mismatch' } };
    if (!verifyStoredPassword(password, biz.password)) return { status: 200, json: { ok: false, reason: 'bad_password' } };
    return { status: 200, json: {
      ok: true,
      user: { type: 'business', name: biz.name, owner: biz.owner || biz.name, email: biz.email, plan: 'Business', id: biz.id, joinedAt: biz.joinedAt || biz.created_at },
      sessionToken: issueSessionToken({ role: 'business', id: biz.id, email: biz.email }),
    }};
  }

  if (role === 'subscriber') {
    if (!email || !name) return { status: 400, json: { ok: false, reason: 'Missing email or name' } };
    const r = await supaFetch(`users?role=eq.subscriber&name=ilike.${encodeURIComponent(name)}&select=*&limit=1`);
    const rows = await r.json();
    const sub = rows[0];
    if (!sub) return { status: 200, json: { ok: false, reason: 'no_account' } };
    if (sub.email.toLowerCase() !== email.toLowerCase()) return { status: 200, json: { ok: false, reason: 'email_mismatch' } };
    if (!verifyStoredPassword(password, sub.password)) return { status: 200, json: { ok: false, reason: 'bad_password' } };
    return { status: 200, json: {
      ok: true,
      user: { type: 'subscriber', name: sub.name, email: sub.email, plan: sub.plan || 'Free', id: sub.id },
      sessionToken: issueSessionToken({ role: 'subscriber', id: sub.id, email: sub.email }),
    }};
  }

  if (role === 'guest') {
    if (!name) return { status: 400, json: { ok: false, reason: 'Missing name' } };
    const r = await supaFetch(`users?role=eq.guest&name=ilike.${encodeURIComponent(name)}&select=*&limit=1`);
    const rows = await r.json();
    const guest = rows[0];
    if (!guest) return { status: 200, json: { ok: false, reason: 'no_account' } };
    if (!verifyStoredPassword(password, guest.password)) return { status: 200, json: { ok: false, reason: 'bad_password' } };
    return { status: 200, json: { ok: true, user: { type: 'guest', name: guest.name, location: guest.email || '', plan: 'Explorer', id: guest.id } } };
  }

  return { status: 400, json: { ok: false, reason: 'Unknown role' } };
}

async function handleChangePassword(body) {
  const { email, currentPassword, newPassword } = body;
  if (!email || !currentPassword || !newPassword) return { status: 400, json: { ok: false, reason: 'Missing email, current password, or new password' } };
  if (newPassword.length < 8) return { status: 200, json: { ok: false, reason: 'New password must be at least 8 characters.' } };

  const lookupRes = await supaFetch(`users?email=ilike.${encodeURIComponent(email)}&select=id,password&limit=1`);
  const rows = await lookupRes.json();
  const row = rows[0];
  if (!row) return { status: 200, json: { ok: false, reason: 'Could not find your account. Please contact support.' } };
  if (!verifyStoredPassword(currentPassword, row.password)) return { status: 200, json: { ok: false, reason: 'Your current password is incorrect.' } };

  const newStored = hashNewPassword(newPassword);
  const updateRes = await supaFetch(`users?id=eq.${encodeURIComponent(row.id)}`, { method: 'PATCH', body: JSON.stringify({ password: newStored }) });
  const updated = await updateRes.json().catch(() => null);
  if (!updateRes.ok || !updated || updated.length === 0) return { status: 200, json: { ok: false, reason: 'The update did not go through. Please contact support.' } };

  return { status: 200, json: { ok: true } };
}

async function handleForgotPassword(body) {
  const email = String(body.email || '').trim();
  const name = String(body.name || '').trim();
  if (!email || !name) return { status: 400, json: { ok: false, reason: 'Missing email or name' } };

  // Input hygiene. Rejecting % and * matters: these are wildcards in the
  // ilike lookup below, so an "email" of just % would match ANY account.
  if (email.length > 254 || name.length > 120 || !/^[^\s@%*]+@[^\s@%*]+\.[^\s@%*]+$/.test(email)) {
    return { status: 200, json: { ok: false, reason: 'Please enter a valid email address.' } };
  }

  const lookupRes = await supaFetch(`users?email=ilike.${encodeURIComponent(email)}&select=id,role&limit=1`);
  const rows = await lookupRes.json();
  const row = rows[0];
  if (!row) return { status: 200, json: { ok: false, reason: 'No account found with that email address. Please check the email and try again.' } };

  // Anti-spam: if this email already has a pending request, don't add another.
  // The person still sees success (their request IS in the admin's list), but
  // repeated submissions can no longer flood the Password Resets list/badge.
  const pendingRes = await supaFetch(`password_resets?email=ilike.${encodeURIComponent(email)}&status=eq.pending&select=id&limit=1`);
  if (pendingRes.ok) {
    const pending = await pendingRes.json().catch(() => []);
    if (Array.isArray(pending) && pending.length > 0) {
      return { status: 200, json: { ok: true } };
    }
  }

  const insertRes = await supaFetch('password_resets', {
    method: 'POST',
    body: JSON.stringify({ email, name, user_role: row.role || 'unknown', requested_at: new Date().toISOString(), status: 'pending' }),
  });
  if (!insertRes.ok) {
    console.error('forgot-password: insert failed', await insertRes.text());
    return { status: 200, json: { ok: false, reason: 'Something went wrong. Please try again or contact support@noamark.com directly.' } };
  }

  return { status: 200, json: { ok: true } };
}

async function handleAdmin(req, body) {
  const adminToken = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
  const claims = verifySessionToken(adminToken);
  if (!claims || claims.role !== 'admin') {
    return { status: 401, json: { ok: false, reason: 'Admin session expired or invalid. Please log in again.' } };
  }

  const { action } = body;

  if (action === 'list') {
    const r = await supaFetch('password_resets?select=*&order=requested_at.desc');
    const resets = await r.json();
    return { status: 200, json: { ok: true, resets } };
  }

  if (action === 'mark-done') {
    const { id } = body;
    if (!id) return { status: 400, json: { ok: false, reason: 'Missing id' } };
    const upd = await supaFetch(`password_resets?id=eq.${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify({ status: 'done' }) });
    if (!upd.ok) throw new Error(await upd.text());
    return { status: 200, json: { ok: true } };
  }

  if (action === 'delete') {
    const { id } = body;
    if (!id) return { status: 400, json: { ok: false, reason: 'Missing id' } };
    const del = await supaFetch(`password_resets?id=eq.${encodeURIComponent(id)}`, { method: 'DELETE' });
    if (!del.ok) throw new Error(await del.text());
    return { status: 200, json: { ok: true } };
  }

  if (action === 'reset-password') {
    const { email, newPassword } = body;
    if (!email || !newPassword) return { status: 400, json: { ok: false, reason: 'Missing email or new password' } };
    if (newPassword.length < 8) return { status: 200, json: { ok: false, reason: 'Password must be at least 8 characters.' } };

    const stored = hashNewPassword(newPassword);
    const updRes = await supaFetch(`users?email=ilike.${encodeURIComponent(email)}`, { method: 'PATCH', body: JSON.stringify({ password: stored }) });
    const updated = await updRes.json().catch(() => null);
    if (!updRes.ok || !updated || updated.length === 0) return { status: 200, json: { ok: false, reason: 'No account found with that email.' } };

    await supaFetch(`password_resets?email=eq.${encodeURIComponent(email)}&status=eq.pending`, { method: 'PATCH', body: JSON.stringify({ status: 'done' }) });
    return { status: 200, json: { ok: true } };
  }

  if (action === 'lookup') {
    const { email } = body;
    if (!email) return { status: 400, json: { ok: false, reason: 'Missing email' } };
    const r = await supaFetch(`users?email=ilike.${encodeURIComponent(email)}&select=id,name,owner,email,role,plan,created_at,joinedAt,password`);
    const rows = await r.json();
    const safeRows = rows.map(row => ({ ...row, password: undefined, hasPassword: !!row.password }));
    return { status: 200, json: { ok: true, rows: safeRows } };
  }

  // Transport roles waiting for approval (owners and drivers start as "pending")
  if (action === 'transport-roles-list') {
    const status = ['pending', 'active', 'suspended', 'rejected'].includes(body.status) ? body.status : 'pending';
    const r = await supaFetch(`user_roles?role=in.(owner,driver)&status=eq.${status}&select=id,user_id,role,status,created_at&order=created_at.desc&limit=200`);
    if (r.status === 404) return NOT_SET_UP;
    if (!r.ok) throw new Error(await r.text());
    const rows = await r.json();
    let users = [];
    if (rows.length) {
      const ids = [...new Set(rows.map(x => String(x.user_id)))].map(encodeURIComponent).join(',');
      const ur = await supaFetch(`users?id=in.(${ids})&select=id,name,owner,email`);
      users = ur.ok ? await ur.json() : [];
    }
    const byId = Object.fromEntries(users.map(u => [String(u.id), u]));
    return { status: 200, json: { ok: true, roles: rows.map(x => ({ ...x, user: byId[String(x.user_id)] || null })) } };
  }

  if (action === 'transport-role-set') {
    const { id, status } = body;
    if (!/^[0-9a-f-]{36}$/i.test(String(id || ''))) return { status: 400, json: { ok: false, reason: 'Missing or invalid id' } };
    if (!['pending', 'active', 'suspended', 'rejected'].includes(status)) return { status: 400, json: { ok: false, reason: 'Invalid status' } };
    const upd = await supaFetch(`user_roles?id=eq.${id}&role=in.(owner,driver)`, { method: 'PATCH', body: JSON.stringify({ status }) });
    if (!upd.ok) throw new Error(await upd.text());
    const done = await upd.json().catch(() => []);
    if (!done.length) return { status: 200, json: { ok: false, reason: 'Role not found.' } };
    await logAudit(claims.id, 'admin', 'role.status', 'user_roles', id, { role: done[0].role, status });
    return { status: 200, json: { ok: true, role: done[0] } };
  }

  return { status: 400, json: { ok: false, reason: 'Unknown action' } };
}


// ── Transport: one account, several roles (NoaMark Transport, Phase 2) ──
// A person keeps ONE users row and can hold passenger, owner and driver roles at the same time.
// Passenger starts active. Owner and driver start "pending" until an admin approves them.
// Needs the tables from noamark-transport-phase2.sql. Admin accounts are not users rows, so they have no roles here.

const TRANSPORT_ROLES = ['passenger', 'owner', 'driver'];
const PROFILE_TABLES = { passenger: 'passenger_profiles', owner: 'owner_profiles', driver: 'driver_profiles' };
const PROFILE_FIELDS = {
  passenger: ['full_name', 'phone', 'email', 'photo_url', 'emergency_contact_name', 'emergency_contact_phone', 'saved_locations'],
  owner: ['legal_name', 'phone', 'email', 'address'],
  driver: ['full_name', 'phone', 'photo_url', 'emergency_contact_name', 'emergency_contact_phone'],
};
const NAME_FIELD = { passenger: 'full_name', owner: 'legal_name', driver: 'full_name' };

function cleanText(v, max) {
  return String(v == null ? '' : v).replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, max);
}
// Returns { ok:true, value } or { ok:false, reason }. Only whitelisted fields are ever accepted.
function cleanProfile(role, input) {
  const out = {};
  const allowed = PROFILE_FIELDS[role];
  for (const key of Object.keys(input || {})) {
    if (!allowed.includes(key)) continue; // verification_status, availability etc. can never be set by the user
    const raw = input[key];
    if (key === 'phone' || key === 'emergency_contact_phone') {
      const v = cleanText(raw, 20);
      if (v && !/^[+0-9 ()-]{7,20}$/.test(v)) return { ok: false, reason: 'Please enter a valid phone number.' };
      out[key] = v || null;
    } else if (key === 'email') {
      const v = cleanText(raw, 254);
      if (v && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v)) return { ok: false, reason: 'Please enter a valid email address.' };
      out[key] = v || null;
    } else if (key === 'photo_url') {
      const v = cleanText(raw, 500);
      if (v && !/^https:\/\//i.test(v)) return { ok: false, reason: 'The photo link must start with https://' };
      out[key] = v || null;
    } else if (key === 'saved_locations') {
      if (!Array.isArray(raw) || raw.length > 10) return { ok: false, reason: 'You can save up to 10 locations.' };
      out[key] = raw.map(l => ({
        label: cleanText(l && l.label, 60),
        address: cleanText(l && l.address, 200),
        lat: Number.isFinite(Number(l && l.lat)) ? Number(l.lat) : null,
        lng: Number.isFinite(Number(l && l.lng)) ? Number(l.lng) : null,
      })).filter(l => l.address);
    } else if (key === 'address') {
      out[key] = cleanText(raw, 300) || null;
    } else {
      out[key] = cleanText(raw, 120) || null;
    }
  }
  return { ok: true, value: out };
}

async function logAudit(actorId, actorRole, action, entity, entityId, details) {
  try {
    await supaFetch('audit_logs', {
      method: 'POST',
      prefer: 'return=minimal',
      body: JSON.stringify({ actor_user_id: String(actorId), actor_role: actorRole, action, entity, entity_id: entityId == null ? null : String(entityId), details: details || {} }),
    });
  } catch (e) { console.error('audit log failed:', e.message); } // never block the real action
}

const NOT_SET_UP = { status: 200, json: { ok: false, reason: 'Transport is not set up yet.' } };

async function handleTransport(req, body) {
  const token = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
  const claims = verifySessionToken(token);
  if (!claims || !claims.id) return { status: 401, json: { ok: false, reason: 'Please sign in again.' } };
  if (claims.role === 'admin') return { status: 403, json: { ok: false, reason: 'Admin accounts do not have transport roles.' } };
  const uid = encodeURIComponent(claims.id);
  const { action } = body;

  if (action === 'me') {
    const rr = await supaFetch(`user_roles?user_id=eq.${uid}&select=role,status,created_at`);
    if (rr.status === 404) return NOT_SET_UP;
    if (!rr.ok) throw new Error(await rr.text());
    const roles = await rr.json();
    const profiles = {};
    await Promise.all(roles.map(async (r) => {
      const t = PROFILE_TABLES[r.role];
      if (!t) return;
      const pr = await supaFetch(`${t}?user_id=eq.${uid}&select=*&limit=1`);
      const rows = pr.ok ? await pr.json() : [];
      if (rows[0]) { const { user_id, ...rest } = rows[0]; profiles[r.role] = rest; }
    }));
    return { status: 200, json: { ok: true, roles, profiles } };
  }

  if (action === 'add-role') {
    const role = String(body.role || '');
    if (!TRANSPORT_ROLES.includes(role)) return { status: 400, json: { ok: false, reason: 'Unknown role.' } };
    const existing = await supaFetch(`user_roles?user_id=eq.${uid}&role=eq.${role}&select=role,status&limit=1`);
    if (existing.status === 404) return NOT_SET_UP;
    if (!existing.ok) throw new Error(await existing.text());
    const rows = await existing.json();
    if (rows[0]) return { status: 200, json: { ok: true, role: rows[0], existed: true } }; // never a duplicate role

    const status = role === 'passenger' ? 'active' : 'pending';
    const ins = await supaFetch('user_roles', { method: 'POST', body: JSON.stringify({ user_id: claims.id, role, status }) });
    if (!ins.ok) throw new Error(await ins.text());
    const created = (await ins.json())[0] || { role, status };

    // start the profile with what the account already knows
    const ur = await supaFetch(`users?id=eq.${uid}&select=name,owner,email&limit=1`);
    const u = ur.ok ? ((await ur.json())[0] || {}) : {};
    const seed = { user_id: claims.id, email: u.email || claims.email || null, [NAME_FIELD[role]]: cleanText(u.owner || u.name, 120) || null };
    if (role === 'owner') delete seed.email; // owner email is collected in the owner registration step
    await supaFetch(`${PROFILE_TABLES[role]}?on_conflict=user_id`, { method: 'POST', prefer: 'resolution=ignore-duplicates,return=minimal', body: JSON.stringify(seed) });

    await logAudit(claims.id, claims.role, 'role.add', 'user_roles', claims.id, { role, status });
    return { status: 200, json: { ok: true, role: { role: created.role, status: created.status }, existed: false } };
  }

  if (action === 'save-profile') {
    const role = String(body.role || '');
    if (!TRANSPORT_ROLES.includes(role)) return { status: 400, json: { ok: false, reason: 'Unknown role.' } };
    const rr = await supaFetch(`user_roles?user_id=eq.${uid}&role=eq.${role}&select=status&limit=1`);
    if (rr.status === 404) return NOT_SET_UP;
    if (!rr.ok) throw new Error(await rr.text());
    const have = (await rr.json())[0];
    if (!have) return { status: 403, json: { ok: false, reason: 'You do not have this role yet.' } };
    if (have.status === 'suspended' || have.status === 'rejected') return { status: 403, json: { ok: false, reason: 'This role is not active, please contact support.' } };

    const cleaned = cleanProfile(role, body.profile);
    if (!cleaned.ok) return { status: 200, json: { ok: false, reason: cleaned.reason } };
    if (Object.keys(cleaned.value).length === 0) return { status: 400, json: { ok: false, reason: 'Nothing to save.' } };

    const up = await supaFetch(`${PROFILE_TABLES[role]}?on_conflict=user_id`, {
      method: 'POST',
      prefer: 'resolution=merge-duplicates,return=representation',
      body: JSON.stringify({ user_id: claims.id, ...cleaned.value }),
    });
    if (!up.ok) throw new Error(await up.text());
    const saved = (await up.json())[0] || {};
    const { user_id, ...profile } = saved;
    // log which fields changed, never their values (data minimisation)
    await logAudit(claims.id, claims.role, 'profile.save', PROFILE_TABLES[role], claims.id, { role, fields: Object.keys(cleaned.value) });
    return { status: 200, json: { ok: true, profile } };
  }


  return { status: 400, json: { ok: false, reason: 'Unknown action' } };
}

// ── entry point ──

export default async function handler(req, res) {
  const origin = req.headers.origin || '';
  const allowedOrigins = ['https://noamark.com', 'https://www.noamark.com'];
  const isVercelPreview = /\.vercel\.app$/.test(origin.replace(/^https?:\/\//, ''));
  if (allowedOrigins.includes(origin) || isVercelPreview) {
    res.setHeader('Access-Control-Allow-Origin', origin);
  }
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  if (req.method === 'OPTIONS') return res.status(204).end();
  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    return res.status(405).json({ ok: false, reason: 'Method not allowed' });
  }

  const body = req.body || {};
  const mode = body.mode;

  try {
    let result;
    if (mode === 'login') result = await handleLogin(body);
    else if (mode === 'change-password') result = await handleChangePassword(body);
    else if (mode === 'forgot-password') result = await handleForgotPassword(body);
    else if (mode === 'admin') result = await handleAdmin(req, body);
    else if (mode === 'transport') result = await handleTransport(req, body);
    else result = { status: 400, json: { ok: false, reason: 'Unknown or missing mode' } };

    return res.status(result.status).json(result.json);
  } catch (e) {
    console.error('auth.js error:', e);
    return res.status(500).json({ ok: false, reason: 'Server error — please try again.' });
  }
}
