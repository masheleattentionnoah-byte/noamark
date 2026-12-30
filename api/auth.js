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


  // ── Phase 3: businesses and vehicles (admin review) ──
  if (action === 'transport-businesses-list') {
    const status = ['submitted', 'approved', 'rejected', 'suspended'].includes(body.status) ? body.status : 'submitted';
    const r = await supaFetch(`businesses?status=eq.${status}&select=*&order=created_at.desc&limit=200`);
    if (r.status === 404) return NOT_SET_UP;
    if (!r.ok) throw new Error(await r.text());
    const rows = await r.json();
    let users = [];
    if (rows.length) {
      const ids = [...new Set(rows.map(x => String(x.owner_user_id)))].map(encodeURIComponent).join(',');
      const ur = await supaFetch(`users?id=in.(${ids})&select=id,name,owner,email`);
      users = ur.ok ? await ur.json() : [];
    }
    const byId = Object.fromEntries(users.map(u => [String(u.id), u]));
    return { status: 200, json: { ok: true, businesses: rows.map(x => ({ ...x, owner: byId[String(x.owner_user_id)] || null })) } };
  }

  if (action === 'transport-business-set') {
    const { id, status, note } = body;
    if (!UUID_RE.test(String(id || ''))) return { status: 400, json: { ok: false, reason: 'Missing or invalid id' } };
    if (!ADMIN_BUSINESS_TARGETS.includes(status)) return { status: 400, json: { ok: false, reason: 'Invalid status' } };
    if ((status === 'rejected' || status === 'suspended') && !cleanText(note, 500)) return { status: 200, json: { ok: false, reason: 'Please give a reason.' } };
    const upd = await supaFetch(`businesses?id=eq.${id}`, { method: 'PATCH', body: JSON.stringify({ status, review_note: cleanText(note, 500) || null, reviewed_by: claims.email || 'admin', reviewed_at: new Date().toISOString() }) });
    if (!upd.ok) throw new Error(await upd.text());
    const done = await upd.json().catch(() => []);
    if (!done.length) return { status: 200, json: { ok: false, reason: 'Business not found.' } };
    await logAudit(claims.id, 'admin', 'business.status', 'businesses', id, { status });
    return { status: 200, json: { ok: true, business: done[0] } };
  }

  if (action === 'transport-vehicles-list') {
    const allowed = ['submitted', 'documents_pending', 'identity_review', 'valuation_pending', 'inspection_pending', 'correction_required', 'approved', 'suspended', 'rejected'];
    const status = allowed.includes(body.status) ? body.status : 'submitted';
    const r = await supaFetch(`vehicles?status=eq.${status}&select=*&order=submitted_at.desc.nullslast&limit=200`);
    if (r.status === 404) return NOT_SET_UP;
    if (!r.ok) throw new Error(await r.text());
    const rows = await r.json();
    let businesses = [];
    if (rows.length) {
      const bids = [...new Set(rows.map(x => x.business_id))].join(',');
      const br = await supaFetch(`businesses?id=in.(${bids})&select=id,name,status,owner_user_id`);
      businesses = br.ok ? await br.json() : [];
    }
    const byId = Object.fromEntries(businesses.map(b => [b.id, b]));
    return { status: 200, json: { ok: true, vehicles: rows.map(x => ({ ...x, business: byId[x.business_id] || null })) } };
  }

  if (action === 'transport-vehicle-set') {
    const { id, status, note } = body;
    if (!UUID_RE.test(String(id || ''))) return { status: 400, json: { ok: false, reason: 'Missing or invalid id' } };
    // "active" is deliberately NOT available here: a vehicle only becomes active after valuation, inspection and compliance checks exist (Phase 4)
    if (!ADMIN_VEHICLE_TARGETS.includes(status)) return { status: 400, json: { ok: false, reason: 'Invalid status' } };
    const cleanNote = cleanText(note, 500);
    if ((status === 'correction_required' || status === 'rejected' || status === 'suspended') && !cleanNote) return { status: 200, json: { ok: false, reason: 'Please give a reason or tell the owner what to correct.' } };
    const cur = await supaFetch(`vehicles?id=eq.${id}&select=*&limit=1`);
    if (!cur.ok) throw new Error(await cur.text());
    const vehicle = (await cur.json())[0];
    if (!vehicle) return { status: 200, json: { ok: false, reason: 'Vehicle not found.' } };
    if (vehicle.status === 'draft') return { status: 200, json: { ok: false, reason: 'This vehicle is still a draft. The owner has not submitted it.' } };
    if (status === 'approved') {
      const dr = await supaFetch(`vehicle_documents?vehicle_id=eq.${vehicle.id}&select=kind,status,expires_on`);
      const docs = dr.ok ? await dr.json() : [];
      const bad = [...REQUIRED_DOC_KINDS, ...(vehicle.operating_licence_required ? ['operating_licence'] : [])].filter(k => { const d = docs.find(x => x.kind === k); return !d || d.status !== 'accepted' || (d.expires_on && d.expires_on < todayStr()); });
      if (bad.length) return { status: 200, json: { ok: false, reason: 'All required photos and documents must be accepted (and not expired) before approval.', unmet: bad.map(k => k.replace(/_/g, ' ')) } };
      const br = await supaFetch(`businesses?id=eq.${vehicle.business_id}&select=status&limit=1`);
      const biz = br.ok ? (await br.json())[0] : null;
      if (!biz || biz.status !== 'approved') return { status: 200, json: { ok: false, reason: 'The business must be approved before its vehicles can be approved.' } };
    }
    const upd = await supaFetch(`vehicles?id=eq.${id}`, { method: 'PATCH', body: JSON.stringify({ status, review_note: cleanNote || null, reviewed_by: claims.email || 'admin', reviewed_at: new Date().toISOString() }) });
    if (!upd.ok) throw new Error(await upd.text());
    await recordVehicleStatus(id, vehicle.status, status, claims.id, 'admin', cleanNote);
    await logAudit(claims.id, 'admin', 'vehicle.status', 'vehicles', id, { from: vehicle.status, to: status });
    return { status: 200, json: { ok: true, vehicle: (await upd.json())[0] } };
  }


  // ── Phase 4: vehicle review tools (admin side) ──
  if (action === 'transport-vehicle-detail') {
    if (!UUID_RE.test(String(body.id || ''))) return { status: 400, json: { ok: false, reason: 'Missing or invalid id' } };
    const vr = await supaFetch(`vehicles?id=eq.${body.id}&select=*&limit=1`);
    if (!vr.ok) throw new Error(await vr.text());
    const vehicle = (await vr.json())[0];
    if (!vehicle) return { status: 200, json: { ok: false, reason: 'Vehicle not found.' } };
    const get = async (q) => { const r = await supaFetch(q); return r.ok ? await r.json() : []; };
    const [documents, valuations, flags, inspections, history, cats] = await Promise.all([
      get(`vehicle_documents?vehicle_id=eq.${vehicle.id}&select=id,kind,mime_type,size_bytes,expires_on,status,review_note,created_at&order=created_at.asc`),
      get(`vehicle_valuations?vehicle_id=eq.${vehicle.id}&select=*&order=created_at.desc`),
      get(`fraud_flags?vehicle_id=eq.${vehicle.id}&select=*&order=created_at.desc`),
      get(`vehicle_inspections?vehicle_id=eq.${vehicle.id}&select=*&order=inspected_on.desc`),
      get(`vehicle_status_history?vehicle_id=eq.${vehicle.id}&select=*&order=created_at.desc`),
      get('vehicle_categories?select=id,name'),
    ]);
    const unmet = vehicle.status === 'approved' || vehicle.status === 'active' ? await activationCheck(vehicle) : null;
    const category = cats.find(c => c.id === vehicle.category_id) || null;
    return { status: 200, json: { ok: true, vehicle, documents, valuations, flags, inspections, history, category, required: [...REQUIRED_DOC_KINDS, ...(vehicle.operating_licence_required ? ['operating_licence'] : [])], unmet } };
  }

  if (action === 'transport-doc-url') {
    if (!UUID_RE.test(String(body.id || ''))) return { status: 400, json: { ok: false, reason: 'Missing or invalid id' } };
    const dr = await supaFetch(`vehicle_documents?id=eq.${body.id}&select=storage_path,mime_type&limit=1`);
    const doc = dr.ok ? (await dr.json())[0] : null;
    if (!doc) return { status: 200, json: { ok: false, reason: 'File not found.' } };
    return { status: 200, json: { ok: true, url: await storageSign(doc.storage_path, 300), mime_type: doc.mime_type } };
  }

  if (action === 'transport-doc-set') {
    const { id, status, note } = body;
    if (!UUID_RE.test(String(id || ''))) return { status: 400, json: { ok: false, reason: 'Missing or invalid id' } };
    if (!['accepted', 'rejected'].includes(status)) return { status: 400, json: { ok: false, reason: 'Invalid status' } };
    const n = cleanText(note, 500);
    if (status === 'rejected' && !n) return { status: 200, json: { ok: false, reason: 'Please tell the owner why this file was rejected.' } };
    const upd = await supaFetch(`vehicle_documents?id=eq.${id}`, { method: 'PATCH', body: JSON.stringify({ status, review_note: n || null, reviewed_by: claims.email || 'admin', reviewed_at: new Date().toISOString() }) });
    if (!upd.ok) throw new Error(await upd.text());
    const done = await upd.json().catch(() => []);
    if (!done.length) return { status: 200, json: { ok: false, reason: 'File not found.' } };
    await logAudit(claims.id, 'admin', 'document.review', 'vehicle_documents', id, { status, kind: done[0].kind });
    return { status: 200, json: { ok: true } };
  }

  if (action === 'transport-valuation-save') {
    const vr = await supaFetch(`vehicles?id=eq.${body.vehicle_id}&select=*&limit=1`);
    const vehicle = UUID_RE.test(String(body.vehicle_id || '')) && vr.ok ? (await vr.json())[0] : null;
    if (!vehicle) return { status: 200, json: { ok: false, reason: 'Vehicle not found.' } };
    const f = {}; const names = [['estimated_low', 'estimated_low_cents', 'Estimated low'], ['estimated_high', 'estimated_high_cents', 'Estimated high'], ['verified_value', 'verified_value_cents', 'Verified value'], ['insured_value', 'insured_value_cents', 'Insured value'], ['expected_resale', 'expected_resale_cents', 'Expected resale value']];
    for (const [k, col, label] of names) { const r = randToCents(body[k], label); if (!r.ok) return { status: 200, json: { ok: false, reason: r.reason } }; f[col] = r.value; }
    if (f.estimated_low_cents != null && f.estimated_high_cents != null && f.estimated_low_cents > f.estimated_high_cents) return { status: 200, json: { ok: false, reason: 'The low estimate cannot be above the high estimate.' } };
    if (f.verified_value_cents == null && f.estimated_high_cents == null) return { status: 200, json: { ok: false, reason: 'Enter a verified value or a market estimate.' } };
    // review trigger: declared value more than 15% above the top of the market estimate (a prompt to look closer, not proof of fraud)
    const flagged = f.estimated_high_cents != null && vehicle.declared_value_cents != null && vehicle.declared_value_cents * 100 > f.estimated_high_cents * 115;
    const ins = await supaFetch('vehicle_valuations', { method: 'POST', body: JSON.stringify({ vehicle_id: vehicle.id, ...f, declared_value_cents: vehicle.declared_value_cents, flagged, source_note: cleanText(body.note, 500) || null, reviewer: claims.email || 'admin' }) });
    if (!ins.ok) throw new Error(await ins.text());
    const valuation = (await ins.json())[0];
    if (flagged) {
      const open = await supaFetch(`fraud_flags?vehicle_id=eq.${vehicle.id}&kind=eq.value_mismatch&status=eq.open&select=id&limit=1`);
      const exists = open.ok ? (await open.json())[0] : null;
      if (!exists) {
        const pct = Math.round((vehicle.declared_value_cents / f.estimated_high_cents - 1) * 100);
        await supaFetch('fraud_flags', { method: 'POST', prefer: 'return=minimal', body: JSON.stringify({ vehicle_id: vehicle.id, kind: 'value_mismatch', status: 'open', details: `Declared value is ${pct}% above the top of the market estimate.`, raised_by: claims.email || 'admin' }) });
      }
    }
    const category = await assignCategory(vehicle.id, f.verified_value_cents != null ? f.verified_value_cents : vehicle.declared_value_cents);
    await logAudit(claims.id, 'admin', 'valuation.save', 'vehicles', vehicle.id, { flagged });
    return { status: 200, json: { ok: true, valuation, flagged, category: category ? category.name : null } };
  }

  if (action === 'transport-flag-add') {
    const kinds = ['value_mismatch', 'duplicate_vin', 'duplicate_registration', 'document_suspect', 'other'];
    if (!UUID_RE.test(String(body.vehicle_id || '')) || !kinds.includes(body.kind)) return { status: 400, json: { ok: false, reason: 'Invalid flag.' } };
    const details = cleanText(body.details, 500);
    if (!details) return { status: 200, json: { ok: false, reason: 'Please describe the concern.' } };
    const ins = await supaFetch('fraud_flags', { method: 'POST', body: JSON.stringify({ vehicle_id: body.vehicle_id, kind: body.kind, status: 'open', details, raised_by: claims.email || 'admin' }) });
    if (!ins.ok) throw new Error(await ins.text());
    await logAudit(claims.id, 'admin', 'flag.add', 'vehicles', body.vehicle_id, { kind: body.kind });
    return { status: 200, json: { ok: true } };
  }

  if (action === 'transport-flag-set') {
    const { id, status, note } = body;
    if (!UUID_RE.test(String(id || ''))) return { status: 400, json: { ok: false, reason: 'Missing or invalid id' } };
    if (!['cleared', 'confirmed'].includes(status)) return { status: 400, json: { ok: false, reason: 'Invalid status' } };
    const n = cleanText(note, 500);
    if (!n) return { status: 200, json: { ok: false, reason: 'Please record how this was resolved.' } };
    const upd = await supaFetch(`fraud_flags?id=eq.${id}`, { method: 'PATCH', body: JSON.stringify({ status, resolution_note: n, resolved_by: claims.email || 'admin', resolved_at: new Date().toISOString() }) });
    if (!upd.ok) throw new Error(await upd.text());
    if (!(await upd.json().catch(() => [])).length) return { status: 200, json: { ok: false, reason: 'Flag not found.' } };
    await logAudit(claims.id, 'admin', 'flag.resolve', 'fraud_flags', id, { status });
    return { status: 200, json: { ok: true } };
  }

  if (action === 'transport-inspection-save') {
    if (!UUID_RE.test(String(body.vehicle_id || ''))) return { status: 400, json: { ok: false, reason: 'Missing or invalid id' } };
    if (!['pass', 'fail', 'conditional'].includes(body.result)) return { status: 200, json: { ok: false, reason: 'Please choose pass, fail or conditional.' } };
    const date = String(body.inspected_on || '');
    if (!/^\d{4}-\d{2}-\d{2}$/.test(date) || isNaN(Date.parse(date)) || date > todayStr()) return { status: 200, json: { ok: false, reason: 'Please enter a valid inspection date (not in the future).' } };
    const rw = body.roadworthy_expiry ? String(body.roadworthy_expiry) : null;
    if (rw && (!/^\d{4}-\d{2}-\d{2}$/.test(rw) || isNaN(Date.parse(rw)))) return { status: 200, json: { ok: false, reason: 'Invalid roadworthy expiry date.' } };
    const ins = await supaFetch('vehicle_inspections', { method: 'POST', body: JSON.stringify({ vehicle_id: body.vehicle_id, inspector: cleanText(body.inspector, 120) || claims.email || 'admin', inspected_on: date, result: body.result, notes: cleanText(body.notes, 800) || null, roadworthy_expiry: rw }) });
    if (!ins.ok) throw new Error(await ins.text());
    await logAudit(claims.id, 'admin', 'inspection.save', 'vehicles', body.vehicle_id, { result: body.result });
    return { status: 200, json: { ok: true } };
  }

  if (action === 'transport-vehicle-oplic') {
    if (!UUID_RE.test(String(body.id || ''))) return { status: 400, json: { ok: false, reason: 'Missing or invalid id' } };
    const upd = await supaFetch(`vehicles?id=eq.${body.id}`, { method: 'PATCH', body: JSON.stringify({ operating_licence_required: body.required === true }) });
    if (!upd.ok) throw new Error(await upd.text());
    await logAudit(claims.id, 'admin', 'vehicle.oplic', 'vehicles', body.id, { required: body.required === true });
    return { status: 200, json: { ok: true } };
  }

  if (action === 'transport-vehicle-activate') {
    if (!UUID_RE.test(String(body.id || ''))) return { status: 400, json: { ok: false, reason: 'Missing or invalid id' } };
    const vr = await supaFetch(`vehicles?id=eq.${body.id}&select=*&limit=1`);
    const vehicle = vr.ok ? (await vr.json())[0] : null;
    if (!vehicle) return { status: 200, json: { ok: false, reason: 'Vehicle not found.' } };
    const unmet = await activationCheck(vehicle);
    if (unmet.length) return { status: 200, json: { ok: false, reason: 'This vehicle cannot be activated yet.', unmet } };
    const upd = await supaFetch(`vehicles?id=eq.${vehicle.id}`, { method: 'PATCH', body: JSON.stringify({ status: 'active', review_note: null, reviewed_by: claims.email || 'admin', reviewed_at: new Date().toISOString() }) });
    if (!upd.ok) throw new Error(await upd.text());
    await recordVehicleStatus(vehicle.id, vehicle.status, 'active', claims.id, 'admin', 'All checks complete');
    await logAudit(claims.id, 'admin', 'vehicle.activate', 'vehicles', vehicle.id, {});
    return { status: 200, json: { ok: true, vehicle: (await upd.json())[0] } };
  }

  // vehicles whose required papers have expired stop being active (run whenever the review screen opens)
  if (action === 'transport-expiry-sweep') {
    const dr = await supaFetch(`vehicle_documents?expires_on=lt.${todayStr()}&kind=in.(roadworthy,insurance,operating_licence,licence_disc)&select=vehicle_id,kind`);
    if (dr.status === 404) return NOT_SET_UP;
    const docs = dr.ok ? await dr.json() : [];
    const ids = [...new Set(docs.map(d => d.vehicle_id))];
    let expired = 0;
    if (ids.length) {
      const vr = await supaFetch(`vehicles?id=in.(${ids.join(',')})&status=eq.active&select=id,status`);
      for (const v of (vr.ok ? await vr.json() : [])) {
        await supaFetch(`vehicles?id=eq.${v.id}`, { method: 'PATCH', prefer: 'return=minimal', body: JSON.stringify({ status: 'expired', review_note: 'A required document has expired. Upload a valid one and resubmit.' }) });
        await recordVehicleStatus(v.id, 'active', 'expired', 'system', 'system', 'Document expired');
        expired++;
      }
    }
    return { status: 200, json: { ok: true, expired } };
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

// ── Transport Phase 3 (part 1): businesses and vehicles ──
const BUSINESS_TYPES = ['sole_proprietor', 'company', 'partnership', 'other'];
// statuses in which the owner may change details, upload files and (re)submit
const VEHICLE_EDITABLE = ['draft', 'correction_required', 'documents_pending', 'expired'];
const ADMIN_VEHICLE_TARGETS = ['documents_pending', 'identity_review', 'valuation_pending', 'inspection_pending', 'correction_required', 'approved', 'rejected', 'suspended'];
const ADMIN_BUSINESS_TARGETS = ['submitted', 'approved', 'rejected', 'suspended'];
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const VEHICLE_REQUIRED = ['registration_number', 'vin', 'make', 'model', 'year', 'mileage_km', 'transmission', 'fuel_type', 'passenger_capacity', 'colour', 'declared_value_cents'];

function randToCents(v, label) {
  if (v === undefined || v === null || v === '') return { ok: true, value: null };
  const n = Number(v);
  if (!Number.isFinite(n) || n < 0 || n > 100000000) return { ok: false, reason: `${label} must be a valid amount in rand.` };
  return { ok: true, value: Math.round(n * 100) }; // money is always kept as whole cents
}
function intIn(v, min, max, label) {
  if (v === undefined || v === null || v === '') return { ok: true, value: null };
  const n = Number(v);
  if (!Number.isInteger(n) || n < min || n > max) return { ok: false, reason: `${label} is not valid.` };
  return { ok: true, value: n };
}
function cleanBusiness(input) {
  const out = {};
  const b = input || {};
  if ('name' in b) { const v = cleanText(b.name, 120); if (v.length < 2) return { ok: false, reason: 'Please enter the business name.' }; out.name = v; }
  if ('business_type' in b) { if (!BUSINESS_TYPES.includes(b.business_type)) return { ok: false, reason: 'Please choose a business type.' }; out.business_type = b.business_type; }
  if ('registration_number' in b) out.registration_number = cleanText(b.registration_number, 40) || null;
  if ('phone' in b) { const v = cleanText(b.phone, 20); if (v && !/^[+0-9 ()-]{7,20}$/.test(v)) return { ok: false, reason: 'Please enter a valid phone number.' }; out.phone = v || null; }
  if ('email' in b) { const v = cleanText(b.email, 254); if (v && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v)) return { ok: false, reason: 'Please enter a valid email address.' }; out.email = v || null; }
  if ('address' in b) out.address = cleanText(b.address, 300) || null;
  if ('city' in b) out.city = cleanText(b.city, 80) || null;
  return { ok: true, value: out };
}
function cleanVehicle(input) {
  const out = {};
  const v = input || {};
  const txt = (k, max, upper) => { if (k in v) { let t = cleanText(v[k], max); if (upper) t = t.toUpperCase(); out[k] = t || null; } };
  if ('registration_number' in v) {
    const t = cleanText(v.registration_number, 20).toUpperCase();
    if (t && !/^[A-Z0-9 -]{3,20}$/.test(t)) return { ok: false, reason: 'Please enter a valid registration number.' };
    out.registration_number = t || null;
  }
  if ('vin' in v) {
    const t = cleanText(v.vin, 25).toUpperCase().replace(/\s+/g, '');
    if (t && !/^[A-Z0-9]{5,25}$/.test(t)) return { ok: false, reason: 'The VIN or chassis number must be letters and numbers only.' };
    out.vin = t || null;
  }
  txt('engine_number', 40, true); txt('make', 60); txt('model', 60); txt('variant', 60); txt('colour', 40); txt('accident_history', 300); txt('service_history', 300);
  const ints = [['year', 1980, 2100, 'The year'], ['mileage_km', 0, 3000000, 'The mileage'], ['passenger_capacity', 1, 60, 'The passenger capacity']];
  for (const [k, min, max, label] of ints) { if (k in v) { const r = intIn(v[k], min, max, label); if (!r.ok) return r; out[k] = r.value; } }
  if ('transmission' in v) { if (v.transmission && !['manual', 'automatic'].includes(v.transmission)) return { ok: false, reason: 'Please choose manual or automatic.' }; out.transmission = v.transmission || null; }
  if ('fuel_type' in v) { if (v.fuel_type && !['petrol', 'diesel', 'hybrid', 'electric', 'lpg'].includes(v.fuel_type)) return { ok: false, reason: 'Please choose a fuel type.' }; out.fuel_type = v.fuel_type || null; }
  if ('vehicle_condition' in v) { if (v.vehicle_condition && !['excellent', 'good', 'fair', 'poor'].includes(v.vehicle_condition)) return { ok: false, reason: 'Please choose the vehicle condition.' }; out.vehicle_condition = v.vehicle_condition || null; }
  const money = [['purchase_price', 'purchase_price_cents', 'The purchase price'], ['declared_value', 'declared_value_cents', 'The declared value'], ['estimated_replacement', 'estimated_replacement_cents', 'The replacement price']];
  for (const [k, col, label] of money) { if (k in v) { const r = randToCents(v[k], label); if (!r.ok) return r; out[col] = r.value; } }
  return { ok: true, value: out };
}
async function activeOwnerOrError(uid) {
  const r = await supaFetch(`user_roles?user_id=eq.${uid}&role=eq.owner&select=status&limit=1`);
  if (r.status === 404) return { err: NOT_SET_UP };
  if (!r.ok) throw new Error(await r.text());
  const row = (await r.json())[0];
  if (!row) return { err: { status: 403, json: { ok: false, reason: 'Please add the Vehicle owner role first.' } } };
  if (row.status !== 'active') return { err: { status: 403, json: { ok: false, reason: 'Your owner account is waiting for NoaMark approval. You can register a business once it is approved.' } } };
  return { ok: true };
}
async function ownedBusiness(uid, businessId) {
  if (!UUID_RE.test(String(businessId || ''))) return null;
  const r = await supaFetch(`businesses?id=eq.${businessId}&owner_user_id=eq.${uid}&select=*&limit=1`);
  if (!r.ok) throw new Error(await r.text());
  return (await r.json())[0] || null;
}
// vehicle that belongs to one of the caller's businesses (returns { vehicle, business } or null)
async function ownedVehicle(uid, vehicleId) {
  if (!UUID_RE.test(String(vehicleId || ''))) return null;
  const vr = await supaFetch(`vehicles?id=eq.${vehicleId}&select=*&limit=1`);
  if (!vr.ok) throw new Error(await vr.text());
  const vehicle = (await vr.json())[0];
  if (!vehicle) return null;
  const business = await ownedBusiness(uid, vehicle.business_id);
  return business ? { vehicle, business } : null;
}
async function recordVehicleStatus(vehicleId, from, to, actorId, actorRole, note) {
  try {
    await supaFetch('vehicle_status_history', { method: 'POST', prefer: 'return=minimal', body: JSON.stringify({ vehicle_id: vehicleId, from_status: from, to_status: to, actor_user_id: String(actorId), actor_role: actorRole, note: note || null }) });
  } catch (e) { console.error('vehicle history failed:', e.message); }
}
const DUPLICATE = { status: 200, json: { ok: false, reason: 'A vehicle with this VIN or registration number is already registered on NoaMark. If this is your vehicle, please contact support.' } };

// ── Transport Phase 4: documents, photos, valuation, inspections, activation ──
const DOC_BUCKET = 'transport-docs';
const PHOTO_KINDS = ['photo_front', 'photo_rear', 'photo_left', 'photo_right', 'photo_interior', 'photo_dashboard'];
const DOC_KINDS = ['registration_papers', 'roadworthy', 'insurance', 'operating_licence', 'licence_disc', 'service_history', 'other_evidence'];
const EXPIRY_KINDS = ['roadworthy', 'insurance', 'operating_licence', 'licence_disc'];
const REQUIRED_DOC_KINDS = [...PHOTO_KINDS, 'registration_papers', 'roadworthy', 'insurance'];
const DOC_UPLOAD_STATUSES = VEHICLE_EDITABLE;
const MAX_FILE_BYTES = 3000000;
const todayStr = () => new Date().toISOString().slice(0, 10);

async function storageFetch(path, opts = {}) {
  const base = process.env.SUPABASE_URL, key = process.env.SUPABASE_SERVICE_KEY;
  return fetch(`${base}/storage/v1/${path}`, { ...opts, headers: { apikey: key, Authorization: `Bearer ${key}`, ...(opts.headers || {}) } });
}
async function storagePut(path, buffer, mime) {
  const r = await storageFetch(`object/${DOC_BUCKET}/${path}`, { method: 'POST', headers: { 'Content-Type': mime, 'x-upsert': 'false' }, body: buffer });
  if (!r.ok) throw new Error('storage upload failed: ' + (await r.text()));
}
async function storageRemove(path) {
  try { await storageFetch(`object/${DOC_BUCKET}/${path}`, { method: 'DELETE' }); } catch (e) { console.error('storage delete failed:', e.message); }
}
async function storageSign(path, seconds = 300) {
  const r = await storageFetch(`object/sign/${DOC_BUCKET}/${path}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ expiresIn: seconds }) });
  if (!r.ok) throw new Error('storage sign failed: ' + (await r.text()));
  const d = await r.json();
  const u = d.signedURL || d.signedUrl || '';
  if (!u) throw new Error('storage sign returned no link');
  if (/^https?:/i.test(u)) return u;
  return `${process.env.SUPABASE_URL}/storage/v1${u.replace(/^\/storage\/v1/, '')}`;
}
function sniffMime(buf) {
  if (buf.length > 4 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return 'image/jpeg';
  if (buf.length > 8 && buf.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return 'image/png';
  if (buf.length > 5 && buf.subarray(0, 5).toString('latin1') === '%PDF-') return 'application/pdf';
  return null;
}
const EXT = { 'image/jpeg': 'jpg', 'image/png': 'png', 'application/pdf': 'pdf' };
const randToCentsOrNull = (v, label) => randToCents(v, label);

// everything that still stands between a vehicle and "active"
async function activationCheck(vehicle) {
  const unmet = [];
  if (vehicle.status !== 'approved') unmet.push('The vehicle must be approved first.');
  const [br, dr, vr, fr, ir] = await Promise.all([
    supaFetch(`businesses?id=eq.${vehicle.business_id}&select=status,owner_user_id&limit=1`),
    supaFetch(`vehicle_documents?vehicle_id=eq.${vehicle.id}&select=kind,status,expires_on`),
    supaFetch(`vehicle_valuations?vehicle_id=eq.${vehicle.id}&select=*&order=created_at.desc&limit=1`),
    supaFetch(`fraud_flags?vehicle_id=eq.${vehicle.id}&status=eq.open&select=id,kind`),
    supaFetch(`vehicle_inspections?vehicle_id=eq.${vehicle.id}&select=*&order=inspected_on.desc&limit=1`),
  ]);
  const biz = br.ok ? (await br.json())[0] : null;
  if (!biz || biz.status !== 'approved') unmet.push('The business must be approved.');
  if (biz) {
    const rr = await supaFetch(`user_roles?user_id=eq.${encodeURIComponent(biz.owner_user_id)}&role=eq.owner&select=status&limit=1`);
    const role = rr.ok ? (await rr.json())[0] : null;
    if (!role || role.status !== 'active') unmet.push('The owner account must be active.');
  }
  const docs = dr.ok ? await dr.json() : [];
  const t = todayStr();
  const need = [...REQUIRED_DOC_KINDS];
  if (vehicle.operating_licence_required) need.push('operating_licence');
  for (const kind of need) {
    const d = docs.find(x => x.kind === kind);
    if (!d) unmet.push(`Missing: ${kind.replace(/_/g, ' ')}.`);
    else if (d.status !== 'accepted') unmet.push(`Not yet accepted: ${kind.replace(/_/g, ' ')}.`);
    else if (d.expires_on && d.expires_on < t) unmet.push(`Expired: ${kind.replace(/_/g, ' ')}.`);
  }
  for (const d of docs) { if (d.expires_on && d.expires_on < t && !need.includes(d.kind) && d.kind !== 'other_evidence' && d.kind !== 'service_history') unmet.push(`Expired: ${d.kind.replace(/_/g, ' ')}.`); }
  const val = vr.ok ? (await vr.json())[0] : null;
  if (!val) unmet.push('A valuation must be recorded.');
  else if (val.verified_value_cents == null && val.estimated_high_cents == null) unmet.push('The valuation needs a verified value or a market estimate.');
  const flags = fr.ok ? await fr.json() : [];
  if (flags.length) unmet.push(`${flags.length} open review flag${flags.length > 1 ? 's' : ''} must be resolved.`);
  const insp = ir.ok ? (await ir.json())[0] : null;
  if (!insp) unmet.push('An inspection must be recorded.');
  else if (insp.result !== 'pass') unmet.push('The latest inspection did not pass.');
  else if (insp.inspected_on < new Date(Date.now() - 365 * 86400000).toISOString().slice(0, 10)) unmet.push('The latest inspection is older than 12 months.');
  return unmet;
}
async function assignCategory(vehicleId, cents) {
  if (cents == null) return null;
  const r = await supaFetch('vehicle_categories?active=eq.true&select=id,name,min_value_cents,max_value_cents&order=sort_order.asc');
  if (!r.ok) return null;
  const cats = await r.json();
  const hit = cats.find(c => cents >= c.min_value_cents && (c.max_value_cents == null || cents < c.max_value_cents));
  await supaFetch(`vehicles?id=eq.${vehicleId}`, { method: 'PATCH', prefer: 'return=minimal', body: JSON.stringify({ category_id: hit ? hit.id : null }) });
  return hit || null;
}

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



  // ── Phase 3: businesses and vehicles (owner side) ──
  if (action === 'business-create') {
    const gate = await activeOwnerOrError(uid); if (gate.err) return gate.err;
    const b = body.business || {};
    if (b.authority_declared !== true) return { status: 200, json: { ok: false, reason: 'Please confirm that you own this business or are authorised to represent it.' } };
    const cleaned = cleanBusiness(b); if (!cleaned.ok) return { status: 200, json: { ok: false, reason: cleaned.reason } };
    if (!cleaned.value.name) return { status: 200, json: { ok: false, reason: 'Please enter the business name.' } };
    const ins = await supaFetch('businesses', { method: 'POST', body: JSON.stringify({ ...cleaned.value, owner_user_id: claims.id, authority_declared: true, authority_declared_at: new Date().toISOString(), status: 'submitted' }) });
    if (!ins.ok) throw new Error(await ins.text());
    const business = (await ins.json())[0];
    await logAudit(claims.id, claims.role, 'business.create', 'businesses', business.id, { name: business.name });
    return { status: 200, json: { ok: true, business } };
  }

  if (action === 'business-list') {
    const r = await supaFetch(`businesses?owner_user_id=eq.${uid}&select=*&order=created_at.desc`);
    if (r.status === 404) return NOT_SET_UP;
    if (!r.ok) throw new Error(await r.text());
    const businesses = await r.json();
    const counts = {};
    if (businesses.length) {
      const ids = businesses.map(x => x.id).join(',');
      const vr = await supaFetch(`vehicles?business_id=in.(${ids})&select=business_id,status`);
      (vr.ok ? await vr.json() : []).forEach(v => { const c = counts[v.business_id] || (counts[v.business_id] = { total: 0, active: 0, pending: 0 }); c.total++; if (v.status === 'active') c.active++; else if (!['approved', 'rejected', 'suspended', 'expired', 'draft'].includes(v.status)) c.pending++; });
    }
    return { status: 200, json: { ok: true, businesses: businesses.map(b => ({ ...b, vehicle_counts: counts[b.id] || { total: 0, active: 0, pending: 0 } })) } };
  }

  if (action === 'business-update') {
    const biz = await ownedBusiness(uid, body.id);
    if (!biz) return { status: 404, json: { ok: false, reason: 'Business not found.' } };
    if (biz.status === 'suspended') return { status: 403, json: { ok: false, reason: 'This business is suspended. Please contact support.' } };
    const cleaned = cleanBusiness(body.business); if (!cleaned.ok) return { status: 200, json: { ok: false, reason: cleaned.reason } };
    if (!Object.keys(cleaned.value).length) return { status: 400, json: { ok: false, reason: 'Nothing to save.' } };
    const patch = { ...cleaned.value };
    // changing the name or registration of an approved business sends it back for review
    const changedId = ('name' in patch && patch.name !== biz.name) || ('registration_number' in patch && patch.registration_number !== biz.registration_number);
    if (biz.status === 'approved' && changedId) { patch.status = 'submitted'; patch.reviewed_at = null; patch.reviewed_by = null; }
    const up = await supaFetch(`businesses?id=eq.${biz.id}&owner_user_id=eq.${uid}`, { method: 'PATCH', body: JSON.stringify(patch) });
    if (!up.ok) throw new Error(await up.text());
    const business = (await up.json())[0];
    await logAudit(claims.id, claims.role, 'business.update', 'businesses', biz.id, { fields: Object.keys(cleaned.value), resubmitted: !!patch.status });
    return { status: 200, json: { ok: true, business } };
  }

  if (action === 'vehicle-create') {
    const gate = await activeOwnerOrError(uid); if (gate.err) return gate.err;
    const biz = await ownedBusiness(uid, body.business_id);
    if (!biz) return { status: 404, json: { ok: false, reason: 'Business not found.' } };
    if (biz.status === 'rejected' || biz.status === 'suspended') return { status: 403, json: { ok: false, reason: 'This business cannot register vehicles right now.' } };
    const cleaned = cleanVehicle(body.vehicle); if (!cleaned.ok) return { status: 200, json: { ok: false, reason: cleaned.reason } };
    if (!cleaned.value.registration_number || !cleaned.value.vin) return { status: 200, json: { ok: false, reason: 'The registration number and VIN are required.' } };
    const ins = await supaFetch('vehicles', { method: 'POST', body: JSON.stringify({ ...cleaned.value, business_id: biz.id, status: 'draft' }) });
    if (ins.status === 409) { await logAudit(claims.id, claims.role, 'vehicle.duplicate_attempt', 'businesses', biz.id, {}); return DUPLICATE; }
    if (!ins.ok) throw new Error(await ins.text());
    const vehicle = (await ins.json())[0];
    await recordVehicleStatus(vehicle.id, null, 'draft', claims.id, claims.role, 'Vehicle created');
    await logAudit(claims.id, claims.role, 'vehicle.create', 'vehicles', vehicle.id, { business_id: biz.id });
    return { status: 200, json: { ok: true, vehicle } };
  }

  if (action === 'vehicle-list') {
    let bizIds;
    if (body.business_id) { const biz = await ownedBusiness(uid, body.business_id); if (!biz) return { status: 404, json: { ok: false, reason: 'Business not found.' } }; bizIds = [biz.id]; }
    else {
      const br = await supaFetch(`businesses?owner_user_id=eq.${uid}&select=id`);
      if (br.status === 404) return NOT_SET_UP;
      if (!br.ok) throw new Error(await br.text());
      bizIds = (await br.json()).map(x => x.id);
    }
    if (!bizIds.length) return { status: 200, json: { ok: true, vehicles: [] } };
    const vr = await supaFetch(`vehicles?business_id=in.(${bizIds.join(',')})&select=*&order=created_at.desc`);
    if (!vr.ok) throw new Error(await vr.text());
    return { status: 200, json: { ok: true, vehicles: await vr.json() } };
  }

  if (action === 'vehicle-update') {
    const own = await ownedVehicle(uid, body.id);
    if (!own) return { status: 404, json: { ok: false, reason: 'Vehicle not found.' } };
    if (!VEHICLE_EDITABLE.includes(own.vehicle.status)) return { status: 403, json: { ok: false, reason: 'This vehicle is already with NoaMark for review and can no longer be edited.' } };
    const cleaned = cleanVehicle(body.vehicle); if (!cleaned.ok) return { status: 200, json: { ok: false, reason: cleaned.reason } };
    if (!Object.keys(cleaned.value).length) return { status: 400, json: { ok: false, reason: 'Nothing to save.' } };
    const up = await supaFetch(`vehicles?id=eq.${own.vehicle.id}`, { method: 'PATCH', body: JSON.stringify(cleaned.value) });
    if (up.status === 409) return DUPLICATE;
    if (!up.ok) throw new Error(await up.text());
    await logAudit(claims.id, claims.role, 'vehicle.update', 'vehicles', own.vehicle.id, { fields: Object.keys(cleaned.value) });
    return { status: 200, json: { ok: true, vehicle: (await up.json())[0] } };
  }

  if (action === 'vehicle-submit') {
    const own = await ownedVehicle(uid, body.id);
    if (!own) return { status: 404, json: { ok: false, reason: 'Vehicle not found.' } };
    const v = own.vehicle;
    if (!VEHICLE_EDITABLE.includes(v.status)) return { status: 403, json: { ok: false, reason: 'This vehicle has already been submitted.' } };
    if (own.business.status !== 'approved') return { status: 200, json: { ok: false, reason: 'Your business must be approved by NoaMark before you can submit a vehicle.' } };
    const missing = VEHICLE_REQUIRED.filter(k => v[k] === null || v[k] === undefined || v[k] === '');
    if (missing.length) return { status: 200, json: { ok: false, reason: 'Please complete all required vehicle details before submitting.', missing } };
    const dr = await supaFetch(`vehicle_documents?vehicle_id=eq.${v.id}&select=kind,expires_on`);
    const docs = dr.ok ? await dr.json() : [];
    const have = new Set(docs.map(d => d.kind));
    const missingDocs = [...REQUIRED_DOC_KINDS, ...(v.operating_licence_required ? ['operating_licence'] : [])].filter(k => !have.has(k));
    if (missingDocs.length) return { status: 200, json: { ok: false, reason: 'Please upload all the required photos and documents before submitting.', missing_docs: missingDocs } };
    if (docs.some(d => d.expires_on && d.expires_on < todayStr())) return { status: 200, json: { ok: false, reason: 'One of your documents has expired. Please upload a valid one.' } };
    const up = await supaFetch(`vehicles?id=eq.${v.id}`, { method: 'PATCH', body: JSON.stringify({ status: 'submitted', submitted_at: new Date().toISOString(), review_note: null }) });
    if (!up.ok) throw new Error(await up.text());
    await recordVehicleStatus(v.id, v.status, 'submitted', claims.id, claims.role, null);
    await logAudit(claims.id, claims.role, 'vehicle.submit', 'vehicles', v.id, {});
    return { status: 200, json: { ok: true, vehicle: (await up.json())[0] } };
  }

  if (action === 'vehicle-delete') {
    const own = await ownedVehicle(uid, body.id);
    if (!own) return { status: 404, json: { ok: false, reason: 'Vehicle not found.' } };
    if (own.vehicle.status !== 'draft') return { status: 403, json: { ok: false, reason: 'Only drafts can be deleted. Submitted vehicles are kept for the record.' } };
    await supaFetch(`vehicle_status_history?vehicle_id=eq.${own.vehicle.id}`, { method: 'DELETE' });
    const del = await supaFetch(`vehicles?id=eq.${own.vehicle.id}&status=eq.draft`, { method: 'DELETE' });
    if (!del.ok) throw new Error(await del.text());
    await logAudit(claims.id, claims.role, 'vehicle.delete', 'vehicles', own.vehicle.id, {});
    return { status: 200, json: { ok: true } };
  }


  // ── Phase 4: photos and documents (owner side) ──
  if (action === 'doc-upload') {
    const own = await ownedVehicle(uid, body.vehicle_id);
    if (!own) return { status: 404, json: { ok: false, reason: 'Vehicle not found.' } };
    const vehicle = own.vehicle;
    if (!DOC_UPLOAD_STATUSES.includes(vehicle.status)) return { status: 403, json: { ok: false, reason: 'This vehicle is with NoaMark for review. Files can be changed when NoaMark asks for a correction or more documents.' } };
    const kind = String(body.kind || '');
    if (![...PHOTO_KINDS, ...DOC_KINDS].includes(kind)) return { status: 400, json: { ok: false, reason: 'Unknown file type.' } };
    const b64 = String(body.data || '');
    if (!b64 || b64.length > 4400000) return { status: 200, json: { ok: false, reason: 'The file is too large. The limit is 3 MB.' } };
    const buf = Buffer.from(b64, 'base64');
    if (!buf.length || buf.length > MAX_FILE_BYTES) return { status: 200, json: { ok: false, reason: 'The file is too large. The limit is 3 MB.' } };
    const mime = sniffMime(buf); // judged by the file's real content, never by its name or the type the browser claims
    if (!mime) return { status: 200, json: { ok: false, reason: 'Please upload a JPG or PNG image, or a PDF.' } };
    if (PHOTO_KINDS.includes(kind) && mime === 'application/pdf') return { status: 200, json: { ok: false, reason: 'Photos must be JPG or PNG images.' } };
    let expires = null;
    if (EXPIRY_KINDS.includes(kind)) {
      expires = String(body.expires_on || '');
      if (!/^\d{4}-\d{2}-\d{2}$/.test(expires) || isNaN(Date.parse(expires))) return { status: 200, json: { ok: false, reason: 'Please enter the expiry date of this document.' } };
      if (expires < todayStr()) return { status: 200, json: { ok: false, reason: 'This document has already expired. Please upload a valid one.' } };
    }
    const path = `vehicles/${vehicle.id}/${kind}-${crypto.randomUUID()}.${EXT[mime]}`;
    await storagePut(path, buf, mime);
    let old = null;
    if (kind !== 'other_evidence') {
      const er = await supaFetch(`vehicle_documents?vehicle_id=eq.${vehicle.id}&kind=eq.${kind}&select=id,storage_path&limit=1`);
      old = er.ok ? (await er.json())[0] : null;
      if (old) await supaFetch(`vehicle_documents?id=eq.${old.id}`, { method: 'DELETE', prefer: 'return=minimal' });
    }
    const ins = await supaFetch('vehicle_documents', { method: 'POST', body: JSON.stringify({ vehicle_id: vehicle.id, kind, storage_path: path, mime_type: mime, size_bytes: buf.length, expires_on: expires, status: 'uploaded', uploaded_by: String(claims.id) }) });
    if (!ins.ok) { await storageRemove(path); throw new Error(await ins.text()); }
    if (old) await storageRemove(old.storage_path);
    const doc = (await ins.json())[0];
    await logAudit(claims.id, claims.role, 'document.upload', 'vehicle_documents', doc.id, { vehicle_id: vehicle.id, kind });
    return { status: 200, json: { ok: true, document: { id: doc.id, kind: doc.kind, mime_type: doc.mime_type, size_bytes: doc.size_bytes, expires_on: doc.expires_on, status: doc.status } } };
  }

  if (action === 'doc-list') {
    const own = await ownedVehicle(uid, body.vehicle_id);
    if (!own) return { status: 404, json: { ok: false, reason: 'Vehicle not found.' } };
    const r = await supaFetch(`vehicle_documents?vehicle_id=eq.${own.vehicle.id}&select=id,kind,mime_type,size_bytes,expires_on,status,review_note,created_at&order=created_at.asc`);
    if (r.status === 404) return NOT_SET_UP;
    if (!r.ok) throw new Error(await r.text());
    const documents = await r.json();
    const have = new Set(documents.map(d => d.kind));
    const need = [...REQUIRED_DOC_KINDS];
    if (own.vehicle.operating_licence_required) need.push('operating_licence');
    return { status: 200, json: { ok: true, documents, required: need, missing: need.filter(k => !have.has(k)), editable: DOC_UPLOAD_STATUSES.includes(own.vehicle.status) } };
  }

  if (action === 'doc-url' || action === 'doc-delete') {
    if (!UUID_RE.test(String(body.id || ''))) return { status: 400, json: { ok: false, reason: 'Missing or invalid id' } };
    const dr = await supaFetch(`vehicle_documents?id=eq.${body.id}&select=*&limit=1`);
    if (!dr.ok) throw new Error(await dr.text());
    const doc = (await dr.json())[0];
    const own = doc ? await ownedVehicle(uid, doc.vehicle_id) : null;
    if (!own) return { status: 404, json: { ok: false, reason: 'File not found.' } };
    if (action === 'doc-url') return { status: 200, json: { ok: true, url: await storageSign(doc.storage_path, 300) } };
    if (!DOC_UPLOAD_STATUSES.includes(own.vehicle.status)) return { status: 403, json: { ok: false, reason: 'Files cannot be removed while NoaMark is reviewing the vehicle.' } };
    await supaFetch(`vehicle_documents?id=eq.${doc.id}`, { method: 'DELETE', prefer: 'return=minimal' });
    await storageRemove(doc.storage_path);
    await logAudit(claims.id, claims.role, 'document.delete', 'vehicle_documents', doc.id, { vehicle_id: doc.vehicle_id, kind: doc.kind });
    return { status: 200, json: { ok: true } };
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
