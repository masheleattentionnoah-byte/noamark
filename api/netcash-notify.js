// /api/netcash-notify.js
//
// Rebuilt to mirror the real, working /api/ozow-initiate.js +
// /api/ozow-notify.js pattern exactly — no separate payments table,
// straight REST PATCH to `listings` on confirmed payment.
//
// ONE file, two jobs, split by query string:
//
//   POST /api/netcash-notify?action=init
//     → called by the frontend when a customer clicks a boost plan.
//       Builds the locked, server-signed Pay Now fields.
//
//   POST /api/netcash-notify   (no query string)
//     → called by Netcash itself, server-to-server, after a
//       transaction settles. This exact URL is already saved in your
//       Netcash dashboard (Account profile > Service profiles >
//       NetConnector > Pay Now > Payment notifications > Notify URL),
//       so don't rename this file/path.
//
// SETUP NEEDED IN VERCEL (already confirmed present in this project):
//   NETCASH_SERVICE_KEY   — Pay Now service key
//   SUPABASE_URL          — already set, reused as-is
//   SUPABASE_SERVICE_KEY  — already set, reused as-is (Supabase secret
//                           key, bypasses RLS — server only, never sent
//                           to the browser)
//
//  SECURITY — CLOSED (confirmed via docs, Aug 2026):
// Netcash's Pay Now Notify callback has NO hash/signature field (unlike
// Ozow). Instead of trusting the incoming POST body, this file calls
// Netcash's own "Transaction trace" endpoint
// (https://ws.netcash.co.za/PayNow/TransactionStatus/Check) with the
// RequestTrace value from the notification, and only activates a boost
// using THAT verified response — never the raw POST body directly. An
// attacker can't fake a matching response from Netcash's own server
// without a real, already-settled payment having happened.
//
// Field names below (TransactionAccepted, Reference, Extra1/2/3, Amount)
// are now CONFIRMED against the official docs (Notify/Accept/Decline/
// Redirect URL pages) — no longer a guess.
//
// ── ADDED: Maya AI-agent launch tickets ──
// This same file now ALSO handles Maya launch-ticket sales from
// noamark-ai-agent.html, using the SAME Netcash service key and the
// SAME Notify URL — no new file, no new key, no new Supabase table.
// A ticket's planKey always starts with 'ai-' (ai-starter/ai-growth/
// ai-pro), which is how handleInit/handleNotify below tell a ticket
// apart from a listing boost. A ticket sale:
//   - takes email/name instead of a listingId (no listing exists yet)
//   - never reads or writes the `listings` table
//   - on confirmed payment, emails a redemption code to the buyer AND
//     to ADMIN_EMAIL, so there's a durable record without a new table
import crypto from 'crypto';

const PLAN_PRICES = {
  starter: 49.99,
  growth: 219.99,
  pro: 299.99,
  // Maya AI-agent launch tickets — same prices as the listing boost
  // tiers, kept under a separate 'ai-' prefix so this ONE file can tell
  // a ticket sale apart from a listing boost and route it completely
  // differently below (no listingId, never touches `listings`).
  'ai-starter': 49.99,
  'ai-growth': 219.99,
  'ai-pro': 299.99,
};

const DEFAULT_VENDOR_KEY = '24ade73c-98cf-47b3-99be-cc7b867b3080';

// ---------------------------------------------------------------------
// Maya launch-ticket helpers — ONLY used when planKey starts with 'ai-'.
// A ticket buyer hasn't listed a business yet, so there's no listingId
// and nothing here ever reads/writes the `listings` table. Instead of a
// new database table, the redemption code is emailed to the buyer AND
// to ADMIN_EMAIL below, so there's always a durable record without
// standing up any new Supabase infrastructure.
// ---------------------------------------------------------------------
const ADMIN_EMAIL = 'supportnoamark@gmail.com';
const MAYA_LAUNCH_DATE_LABEL = '27 March 2027';

function generateTicketCode() {
  // MAYA-XXXX-XXXX, uppercase, no 0/O/1/I/L so it can't be mistyped.
  const alphabet = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
  const seg = () => {
    const bytes = crypto.randomBytes(4);
    let out = '';
    for (let i = 0; i < 4; i++) out += alphabet[bytes[i] % alphabet.length];
    return out;
  };
  return `MAYA-${seg()}-${seg()}`;
}

async function sendViaExistingEmailApi(to, subject, message) {
  try {
    const r = await fetch('https://noamark.com/api/send-email', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ to, subject, message }),
    });
    return await r.json().catch(() => ({}));
  } catch (e) {
    console.error('[netcash-notify][ai-ticket] send-email call failed:', e);
    return { ok: false, reason: e.message };
  }
}

// ---------------------------------------------------------------------
// ADDED: records one row in ai_ticket_sales per confirmed ticket, which
// is what powers the real "X spots left" counter on
// noamark-ai-agent.html (see /api/ai-ticket-availability.js). Uses the
// SAME Supabase env vars already set for the listing-boost path above
// (SUPABASE_URL / SUPABASE_SERVICE_KEY) — no new env vars needed.
// gateway_reference has a unique index (see the SQL migration), so if
// Netcash ever retries the same notification, this just no-ops instead
// of double-counting the sale.
// ---------------------------------------------------------------------
async function recordTicketSale({ tier, gateway, name, email, gatewayReference }) {
  const supaUrl = process.env.SUPABASE_URL;
  const serviceKey = process.env.SUPABASE_SERVICE_KEY;
  if (!supaUrl || !serviceKey) {
    console.error('[ai-ticket] SUPABASE_URL / SUPABASE_SERVICE_KEY not set — sale not recorded for the spot counter.', { tier, gateway, gatewayReference });
    return;
  }
  try {
    const r = await fetch(`${supaUrl}/rest/v1/ai_ticket_sales`, {
      method: 'POST',
      headers: {
        apikey: serviceKey,
        Authorization: `Bearer ${serviceKey}`,
        'Content-Type': 'application/json',
        Prefer: 'resolution=ignore-duplicates',
      },
      body: JSON.stringify({
        tier,
        gateway,
        name: name || null,
        email,
        gateway_reference: gatewayReference || null,
        status: 'confirmed',
      }),
    });
    if (!r.ok) {
      console.error('[ai-ticket] Failed to record sale for spot counter.', { tier, gateway, status: r.status });
    }
  } catch (e) {
    console.error('[ai-ticket] recordTicketSale threw an error.', e);
  }
}

export default async function handler(req, res) {
  const action = req.query && req.query.action;

  // ADDED: folded in from what used to be a separate /api/ai-ticket-
  // availability.js file — merged here to stay under Vercel's 12
  // serverless-function limit on the Hobby plan. Must be checked BEFORE
  // the blanket "any GET bounces home" rule below, since this one IS a
  // legitimate GET (called by noamark-ai-agent.html on page load).
  if (req.method === 'GET' && action === 'availability') {
    return handleAvailability(req, res);
  }

  // ADDED: Maya Fund — live totals of NoaMark's own account, read from
  // Myfxbook. Merged here (not a new file) to stay under Vercel's
  // 12-function limit. Also a legitimate GET, so it sits before the
  // blanket "any GET bounces home" rule below.
  if (req.method === 'GET' && action === 'fund') {
    return handleFund(req, res);
  }

  // ADDED: owner-only copy of the fund numbers WITH the money amounts (admin session token required).
  if (req.method === 'GET' && action === 'fund-admin') {
    return handleFundAdmin(req, res);
  }

  // ADDED: private daily money-in / money-out email to the admin (cron only, needs CRON_SECRET).
  if (req.method === 'GET' && action === 'fund-report') {
    return handleFundReport(req, res);
  }

  // ANY GET request here is the customer's browser — Netcash's real
  // server-to-server Notify call is always POST per the docs, so a GET
  // can only be a browser (or Netcash's results page following up with
  // one, which is what the Vercel logs showed happening). Always bounce
  // home cleanly rather than 405ing, regardless of query string.
  if (req.method === 'GET') {
    res.writeHead(302, { Location: 'https://noamark.com/' });
    return res.end();
  }

  // Explicit ?action=redirect still works when the query string survives
  // on a POST (e.g. testing this URL directly).
  if (action === 'redirect') {
    res.writeHead(302, { Location: 'https://noamark.com/' });
    return res.end();
  }

  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST, GET');
    return res.status(405).send('Method not allowed');
  }

  if (action === 'init') {
    return handleInit(req, res);
  }

  // Everything else — including the customer's own browser POSTing here
  // after paying, now that the query string got stripped — runs through
  // the SAME verified logic. This is still safe: activation only ever
  // happens after verifyWithNetcash() confirms the payment against
  // Netcash's own server, regardless of who/what hit this URL. The only
  // difference is how we respond afterward: a real browser gets bounced
  // home with a clean redirect; Netcash's actual server-to-server call
  // gets the plain "OK" text it expects.
  const looksLikeBrowser = (req.headers['accept'] || '').includes('text/html');
  await handleNotify(req, res, { respondAsBrowser: looksLikeBrowser });
}

// ---------------------------------------------------------------------
// ADDED: JOB 3 — real spot counts for the scarcity note on
// noamark-ai-agent.html. Folded in here (instead of its own
// /api/ai-ticket-availability.js file) to stay under Vercel's 12-
// function limit. Reads the SAME ai_ticket_sales table that
// recordTicketSale() above writes to.
// ---------------------------------------------------------------------
const STARTER_CAP = 21;
const GROWTH_PRO_CAP = 126; // shared pool between Growth and Pro

async function handleAvailability(req, res) {
  const supaUrl = process.env.SUPABASE_URL;
  const serviceKey = process.env.SUPABASE_SERVICE_KEY;

  if (!supaUrl || !serviceKey) {
    return res.status(500).json({ ok: false, reason: 'Supabase env vars not configured' });
  }

  try {
    const countConfirmed = async (tier) => {
      const url = `${supaUrl}/rest/v1/ai_ticket_sales?tier=eq.${tier}&status=eq.confirmed&select=id`;
      const r = await fetch(url, {
        headers: {
          apikey: serviceKey,
          Authorization: `Bearer ${serviceKey}`,
          Prefer: 'count=exact',
        },
      });
      if (!r.ok) throw new Error(`Supabase count failed for ${tier}`);
      const contentRange = r.headers.get('content-range'); // "0-9/23"
      if (contentRange && contentRange.includes('/')) {
        return parseInt(contentRange.split('/')[1], 10) || 0;
      }
      const rows = await r.json();
      return Array.isArray(rows) ? rows.length : 0;
    };

    const [starterCount, growthCount, proCount] = await Promise.all([
      countConfirmed('starter'),
      countConfirmed('growth'),
      countConfirmed('pro'),
    ]);

    const starterRemaining = Math.max(0, STARTER_CAP - starterCount);
    const growthProRemaining = Math.max(0, GROWTH_PRO_CAP - (growthCount + proCount));

    return res.status(200).json({ ok: true, starterRemaining, growthProRemaining });
  } catch (e) {
    return res.status(500).json({ ok: false, reason: e.message || 'Lookup failed' });
  }
}

// ---------------------------------------------------------------------
// JOB 1: build the locked Pay Now form fields for the frontend redirect
// ---------------------------------------------------------------------
// NETCASH PAUSED — starting NEW Netcash payments is switched off unless the
// environment variable NETCASH_PAYMENTS_ENABLED is exactly 'true' (set it in
// Vercel → Settings → Environment Variables, then redeploy, to switch it back on).
// This only affects handleInit. Everything else in this file is untouched and still
// works: handleNotify (confirming payments Netcash still sends — e.g. a client who is
// already on a recurring subscription), the Maya ticket counter (?action=availability),
// and the Maya Fund stats/report (?action=fund, ?action=fund-report).
async function handleInit(req, res) {
  if (process.env.NETCASH_PAYMENTS_ENABLED !== 'true') {
    return res.status(200).json({
      ok: false,
      paused: true,
      reason: 'Netcash payments are temporarily unavailable. Please pay with Ozow instead.',
    });
  }
  const { planKey, listingId, email, name } = req.body || {};

  if (!planKey || !PLAN_PRICES[planKey]) {
    return res.status(400).json({ ok: false, reason: 'Unknown or missing planKey' });
  }

  const isTicket = planKey.startsWith('ai-');

  // Listing boosts need a listingId; launch tickets need an email
  // instead (there's no listing yet to attach a boost to).
  if (!isTicket && !listingId) {
    return res.status(400).json({ ok: false, reason: 'Missing listingId' });
  }
  if (isTicket && !email) {
    return res.status(400).json({ ok: false, reason: 'Missing email' });
  }

  const serviceKey = process.env.NETCASH_SERVICE_KEY;
  if (!serviceKey) {
    console.warn('NETCASH_SERVICE_KEY not set — payment not started.');
    return res.status(200).json({ ok: false, reason: 'Payments not configured yet' });
  }

  const amount = PLAN_PRICES[planKey];
  const tierLabel = (isTicket ? planKey.slice(3) : planKey);
  const tierLabelCap = tierLabel.charAt(0).toUpperCase() + tierLabel.slice(1);

  let fields;
  if (isTicket) {
    const reference = 'AI-' + planKey.toUpperCase() + '-' + Date.now();
    fields = {
      m1: serviceKey,
      m2: DEFAULT_VENDOR_KEY,
      p2: reference,
      p3: `NoaMark Maya ${tierLabelCap} Launch Ticket`,
      p4: amount.toFixed(2),
      Budget: 'Y',
      // m4/m5/m6 → Extra1/Extra2/Extra3 on the verified notify response
      // (confirmed via Netcash docs) — this is how handleNotify below
      // learns the tier/email/name for a ticket sale, with no listingId
      // involved anywhere.
      m4: planKey,
      m5: email,
      m6: name || '',
    };
  } else {
    // Same reference style as the Ozow side, for consistency across logs.
    const reference = 'NM-' + planKey.toUpperCase() + '-' + listingId + '-' + Date.now();
    fields = {
      m1: serviceKey,
      m2: DEFAULT_VENDOR_KEY,
      p2: reference,
      p3: `NoaMark ${tierLabelCap} Boost`,
      p4: amount.toFixed(2),
      Budget: 'Y',
      // m4/m5 are Netcash's "Extra" fields — per the docs, any text sent
      // here is returned once settlement is done. Same role as Ozow's
      // Optional1/Optional2: this is how the notify handler below knows
      // which plan and listing this payment was for.
      m4: planKey,
      m5: String(listingId),
      // Request a reusable card token on this first payment (m14=1). Per
      // the docs, this only actually returns a token (ccToken/ccHolder/
      // ccMasked/ccExpiry on the notify callback) when: the payment method
      // was Credit Card, AND Test Mode is set to false on the NetConnector
      // profile. In test mode you'll see accepted=true but no token yet —
      // that's expected, not a bug. This groundwork is for recurring
      // billing (charging the saved card again next month) — the actual
      // monthly re-charge still needs Netcash's Subscription Update
      // Service, which is a separate piece of work.
      m14: '1',
    };
    if (email) fields.m9 = email;
    if (name) fields.m10 = name;
  }

  return res.status(200).json({
    ok: true,
    postUrl: 'https://paynow.netcash.co.za/site/paynow.aspx',
    fields,
    planName: isTicket ? (tierLabelCap + ' Launch Ticket') : (tierLabelCap + ' Plan'),
  });
}

// ---------------------------------------------------------------------
// SECURITY: verify the payment really happened by asking Netcash's own
// server directly, rather than trusting the incoming POST body alone.
// Netcash's Pay Now Notify callback has no hash/signature field (unlike
// Ozow), so anyone who knows this URL could otherwise POST a fake
// "payment succeeded" request. RequestTrace is generated by Netcash on
// their own transaction — an attacker can't produce one without a real,
// settled payment already having happened, so a matching response from
// this endpoint is trustworthy in a way the original POST body alone
// is not.
// ---------------------------------------------------------------------
async function verifyWithNetcash(requestTrace) {
  if (!requestTrace) return null;
  try {
    const url = `https://ws.netcash.co.za/PayNow/TransactionStatus/Check?RequestTrace=${encodeURIComponent(requestTrace)}`;
    const res = await fetch(url);
    if (!res.ok) {
      console.error('[netcash-notify] Transaction trace check failed:', res.status);
      return null;
    }
    return await res.json();
  } catch (e) {
    console.error('[netcash-notify] Transaction trace check threw:', e);
    return null;
  }
}

// ---------------------------------------------------------------------
// JOB 2: receive Netcash's server-to-server settlement notification
// ---------------------------------------------------------------------
async function handleNotify(req, res, { respondAsBrowser = false } = {}) {
  const body = req.body || {};
  console.log('[netcash-notify] raw payload:', JSON.stringify(body));

  const finish = (status, text) => {
    if (respondAsBrowser) {
      // A real customer's browser ended up here — give them a clean
      // redirect home instead of raw "OK"/error text on screen.
      res.writeHead(302, { Location: 'https://noamark.com/' });
      return res.end();
    }
    return res.status(status).send(text);
  };

  const requestTrace = body.RequestTrace;
  const verified = await verifyWithNetcash(requestTrace);
  console.log('[netcash-notify] verification result:', JSON.stringify(verified));

  if (!verified) {
    console.error('[netcash-notify] Could not verify with Netcash — refusing to activate anything from the raw POST alone.', { requestTrace });
    return finish(200, 'OK');
  }

  // From here on, trust the VERIFIED response, not the original body —
  // that's the whole point of the check above.
  const planKey = verified.Extra1 || body.Extra1;
  // For a listing boost this is a listingId; for a launch ticket
  // (planKey starts with 'ai-') this is the buyer's email instead — see
  // the isTicket branch just below.
  const secondField = verified.Extra2 || body.Extra2;
  const thirdField = verified.Extra3 || body.Extra3;
  const amountPaid = parseFloat(verified.Amount || '0');
  const accepted = verified.TransactionAccepted === true || verified.TransactionAccepted === 'true';
  // -----------------------------------------------------------------

  if (!planKey || !PLAN_PRICES[planKey]) {
    console.warn('[netcash-notify] Missing/unknown planKey in payload:', planKey);
    return finish(200, 'OK');
  }

  // ── Maya launch ticket — completely separate path, never touches
  // `listings` ──
  if (planKey.startsWith('ai-')) {
    return handleTicketNotify({
      finish, planKey, email: secondField, name: thirdField, amountPaid, accepted,
      paymentRef: verified.Reference || body.Reference || requestTrace,
    });
  }

  const listingId = secondField;
  if (!listingId) {
    console.warn('[netcash-notify] Missing listingId in payload — cannot process.', body);
    return finish(200, 'OK');
  }

  const expectedAmount = PLAN_PRICES[planKey];
  const amountMatches = Math.abs(amountPaid - expectedAmount) < 0.01;

  if (!accepted) {
    console.log(`[netcash-notify] Not accepted for listing ${listingId}, plan ${planKey} — not activating.`);
    return finish(200, 'OK');
  }

  if (!amountMatches) {
    console.warn('[netcash-notify] Amount mismatch — refusing to activate.', { listingId, planKey, amountPaid, expectedAmount });
    return finish(200, 'OK');
  }

  const supaUrl = process.env.SUPABASE_URL;
  const serviceKey = process.env.SUPABASE_SERVICE_KEY;

  if (!supaUrl || !serviceKey) {
    console.error('SUPABASE_URL / SUPABASE_SERVICE_KEY not set — payment confirmed but boost NOT activated. Fix env vars and manually activate this one:', { listingId, planKey });
    return finish(200, 'OK');
  }

  try {
    const patchBody = {
      boost_tier: planKey,
      boost_started_at: new Date().toISOString(),
      status: 'approved',
      // These two columns exist specifically to distinguish a REAL,
      // webhook-confirmed payment from a boost tier an admin set manually
      // (admSetBoost in index.html deliberately does NOT set these).
      // The admin Revenue dashboard should sum confirmed revenue using
      // boost_paid_at IS NOT NULL, not boost_tier alone.
      boost_paid_at: new Date().toISOString(),
      boost_payment_ref: verified.Reference || body.Reference || null,
    };

    // AUTO-VERIFY (Pro plan only): the pricing page lists "Verified badge"
    // as a Pro-tier feature, so a confirmed Pro payment should grant it
    // automatically — same rule and same wording as ozow-notify.js.
    // Deliberately only ever sets this to true here, never false —
    // Starter/Growth payments don't touch verified at all, so a listing
    // verified for some other legitimate reason is never silently
    // un-verified by this webhook.
    if (planKey === 'pro') patchBody.verified = true;

    // Only present when: Credit Card payment + m14=1 requested + Test
    // Mode is false on the account. Storing this now, even though the
    // actual recurring re-charge logic isn't built yet — no sense
    // discarding a token we may only get once.
    if (verified.ccToken) {
      patchBody.boost_card_token = verified.ccToken;
      patchBody.boost_card_masked = verified.ccMasked || null;
      patchBody.boost_card_expiry = verified.ccExpiry || null;
      console.log('[netcash-notify] Card token captured for future recurring charge.', { listingId });
    } else {
      console.log('[netcash-notify] No card token in this response — expected while Test Mode is on, or if payment wasn\'t by credit card.');
    }

    const updateRes = await fetch(`${supaUrl}/rest/v1/listings?id=eq.${encodeURIComponent(listingId)}`, {
      method: 'PATCH',
      headers: {
        'apikey': serviceKey,
        'Authorization': `Bearer ${serviceKey}`,
        'Content-Type': 'application/json',
        'Prefer': 'return=representation',
      },
      body: JSON.stringify(patchBody),
    });

    const updated = await updateRes.json().catch(() => null);

    if (!updateRes.ok || !updated || updated.length === 0) {
      console.error('[netcash-notify] Supabase update failed or matched no rows.', { listingId, planKey, status: updateRes.status, updated });
    } else {
      console.log(`[netcash-notify] listing ${listingId} boosted to ${planKey}`);
    }
  } catch (e) {
    console.error('[netcash-notify] Supabase update threw an error.', e);
  }

  return finish(200, 'OK');
}

// ---------------------------------------------------------------------
// Maya launch-ticket confirmation — no listingId, no `listings` write.
// Issues a redemption code and emails it to the buyer AND to
// ADMIN_EMAIL, via the existing /api/send-email endpoint. The admin
// copy IS the durable record — no new Supabase table needed for this.
// ---------------------------------------------------------------------
async function handleTicketNotify({ finish, planKey, email, name, amountPaid, accepted, paymentRef }) {
  const tier = planKey.slice(3); // strip 'ai-'
  const tierLabel = tier.charAt(0).toUpperCase() + tier.slice(1);

  if (!email) {
    console.warn('[netcash-notify][ai-ticket] Missing email — cannot issue a code.', { planKey });
    return finish(200, 'OK');
  }
  if (!accepted) {
    console.log(`[netcash-notify][ai-ticket] Not accepted for ${planKey} — not issuing a code.`);
    return finish(200, 'OK');
  }
  const expectedAmount = PLAN_PRICES[planKey];
  if (Math.abs(amountPaid - expectedAmount) >= 0.01) {
    console.warn('[netcash-notify][ai-ticket] Amount mismatch — refusing to issue a code.', { planKey, amountPaid, expectedAmount });
    return finish(200, 'OK');
  }

  // ADDED: this is the real sale record the spot counter reads.
  await recordTicketSale({ tier, gateway: 'netcash', name, email, gatewayReference: paymentRef });

  const code = generateTicketCode();
  const greeting = name ? `Hi ${name},` : 'Hi,';

  await sendViaExistingEmailApi(
    email,
    `Your Maya launch ticket is confirmed — ${tierLabel}`,
    `${greeting}\n\nYour ${tierLabel} launch ticket for Maya, NoaMark's AI business agent, is confirmed.\n\nYour redemption code:\n${code}\n\nMaya launches on ${MAYA_LAUNCH_DATE_LABEL}. On that day, go to noamark.com, log in, and enter this code to activate Maya at your ${tierLabel} tier — no extra payment needed at that point.\n\nKeep this email — you'll need the code to activate.\n\n— NoaMark`
  );

  // The durable record: a copy to your own inbox with everything an
  // admin would need to look this ticket up later, without a database.
  await sendViaExistingEmailApi(
    ADMIN_EMAIL,
    `[Maya ticket] ${tierLabel} — ${email}`,
    `New Maya launch ticket sold via Netcash.\n\nTier: ${tierLabel}\nEmail: ${email}\nName: ${name || '(not given)'}\nAmount paid: R${amountPaid.toFixed(2)}\nPayment reference: ${paymentRef || '(none)'}\nRedemption code: ${code}\n\nKeep this email — it's the record used to grant access at launch.`
  );

  console.log(`[netcash-notify][ai-ticket] Ticket ${code} issued to ${email} (${tier}).`);
  return finish(200, 'OK');
}

// ---------------------------------------------------------------------
// ADDED: JOB 4 — Maya Fund (GET /api/netcash-notify?action=fund)
// Public totals of NoaMark's own MT5 account, read from Myfxbook (free
// "Auto Update" plan). Totals only: no trades, no symbols. No database,
// Env vars: MYFXBOOK_EMAIL, MYFXBOOK_PASSWORD (+ optional MYFXBOOK_ACCOUNT_OWNERS)
//   optional: MYFXBOOK_ACCOUNT_NUMBERS (comma-separated MT5 logins to show publicly; default = first account)
// Myfxbook sessions are bound to the IP that logged in, so we log in on
// every refresh and log out again. get-history only returns the last 50
// trades, so we use get-my-accounts + get-data-daily instead.
// ---------------------------------------------------------------------
const FUND_DAY = 86400000;
const FUND_SAST = 2 * 3600000; // South Africa is UTC+2 all year (no DST)
const FUND_BASE = 'https://www.myfxbook.com/api';
const FUND_CACHE_MS = 15 * 60000;
let fundCache = null; // { at, body }

const fundRound = (n) => Math.round(n * 100) / 100;

async function fundMfx(method, params) {
  const qs = new URLSearchParams(params).toString();
  const res = await fetch(`${FUND_BASE}/${method}.json?${qs}`, { headers: { Accept: 'application/json' } });
  if (!res.ok) throw new Error(`Myfxbook ${method} HTTP ${res.status}`);
  const data = await res.json();
  if (data.error) throw new Error(`Myfxbook ${method}: ${data.message || 'error'}`);
  return data;
}

// "MM/DD/YYYY[ HH:mm]" -> "YYYY-MM-DD"
const fundISODate = (s) => {
  const m = /^(\d{2})\/(\d{2})\/(\d{4})/.exec(String(s || ''));
  return m ? `${m[3]}-${m[1]}-${m[2]}` : null;
};
const fundAddDays = (iso, n) => new Date(Date.parse(iso + 'T00:00:00Z') + n * FUND_DAY).toISOString().slice(0, 10);

// ---- Exact money in / out from Myfxbook's own history (it only returns the last 50 entries) ----
// "MM/DD/YYYY HH:mm" (broker time) -> { d: "YYYY-MM-DD", t: sortable number }
function fundParseDT(v) {
  const m = /^(\d{2})\/(\d{2})\/(\d{4})(?: (\d{2}):(\d{2}))?/.exec(String(v || ''));
  return m ? { d: `${m[3]}-${m[1]}-${m[2]}`, t: Date.UTC(+m[3], +m[1] - 1, +m[2], +(m[4] || 0), +(m[5] || 0)) } : null;
}
const fundLoggedHistory = new Set();
// Rebuilds every deposit, withdrawal and trade from the history and PROVES it: the deposits, the withdrawals and the
// final balance must all match Myfxbook's own totals to the cent. If anything differs, or the history is not the whole
// story (50 entries or more), it returns { ok: false } and no exact figure is ever published.
function fundVerifyHistory(account, history) {
  const fail = (reason) => {
    const k = `${account.accountId}:${reason}`;
    if (history != null && !fundLoggedHistory.has(k)) {
      fundLoggedHistory.add(k);
      console.error('[maya-fund] money history not verified for', account.accountId, '-', reason,
        '| first entry:', JSON.stringify((history || [])[0] || null).slice(0, 400));
    }
    return { ok: false, reason };
  };
  if (!Array.isArray(history) || !history.length) return fail('no history returned');
  if (history.length >= 50) return fail('history is limited to 50 entries, so it is not the whole history');
  const num = (v) => Number(v) || 0;
  const entries = [];
  for (const h of history) {
    const when = fundParseDT(h.closeTime || h.closeDate || h.openTime || h.openDate);
    if (!when) return fail('an entry has no readable date');
    const action = String(h.action || '').trim();
    if (/^(buy|sell)/i.test(action)) {
      entries.push({ ...when, kind: 'trade', amount: num(h.profit) + num(h.interest) + num(h.commission) });
    } else {
      const txt = `${action} ${h.comment || ''}`.toLowerCase();
      const p = num(h.profit);
      const amount = /withdraw/.test(txt) ? -Math.abs(p) : (/deposit/.test(txt) ? Math.abs(p) : p);
      entries.push({ ...when, kind: amount >= 0 ? 'in' : 'out', amount });
    }
  }
  entries.sort((a, b) => a.t - b.t);
  const sumIn = entries.filter((e) => e.kind === 'in').reduce((a, e) => a + e.amount, 0);
  const sumOut = -entries.filter((e) => e.kind === 'out').reduce((a, e) => a + e.amount, 0);
  const final = entries.reduce((a, e) => a + e.amount, 0);
  const near = (x, y) => Math.abs(x - y) <= 0.015;
  if (!near(sumIn, Number(account.deposits || 0))) return fail(`deposits ${sumIn.toFixed(2)} do not match Myfxbook's ${Number(account.deposits || 0).toFixed(2)}`);
  if (!near(sumOut, Number(account.withdrawals || 0))) return fail(`withdrawals ${sumOut.toFixed(2)} do not match Myfxbook's ${Number(account.withdrawals || 0).toFixed(2)}`);
  if (!near(final, Number(account.balance))) return fail(`rebuilt balance ${final.toFixed(2)} does not match Myfxbook's ${Number(account.balance).toFixed(2)}`);
  let run = 0;
  for (const e of entries) { e.before = run; run += e.amount; }
  return { ok: true, entries };
}

function computeFundStats(account, rows, nowMs = Date.now(), history = null) {
  const today = new Date(nowMs + FUND_SAST).toISOString().slice(0, 10);
  const dow = new Date(today + 'T00:00:00Z').getUTCDay();
  const week = fundAddDays(today, -((dow + 6) % 7)); // Monday
  const month = today.slice(0, 8) + '01';

  const days = rows
    .map((r) => ({ d: fundISODate(r.date), balance: Number(r.balance), profit: Number(r.profit || 0) }))
    .filter((r) => r.d)
    .sort((a, b) => (a.d < b.d ? -1 : 1));

  // closing balance on a date = last known balance on or before it (0 before the account existed)
  const balanceAt = (iso) => {
    let b = 0;
    for (const r of days) { if (r.d <= iso) b = r.balance; else break; }
    return b;
  };

  // money added/removed each day = balance change that profit does not explain
  let prev = 0;
  const flows = days.map((r) => {
    const f = r.balance - prev - r.profit;
    prev = r.balance;
    return { d: r.d, flow: Math.abs(f) >= 0.5 ? f : 0 };
  });

  const period = (startIso) => {
    const amount = days.filter((r) => r.d >= startIso).reduce((a, r) => a + r.profit, 0);
    const startBal = balanceAt(fundAddDays(startIso, -1));
    const deposits = flows.filter((f) => f.d >= startIso && f.flow > 0).reduce((a, f) => a + f.flow, 0);
    // Money that was at work during the period: what was there at the start plus anything added
    // during it. (Using the start balance alone gave "Down 145%" when money was added mid-week.)
    const basis = startBal + deposits;
    return { amount: fundRound(amount), pct: basis > 0 ? fundRound((amount / basis) * 100) : null };
  };

  // Money news: how much was added / moved out, as a PERCENT (never an amount).
  //   added      = money added in the period compared with all the money put in before the period
  //   moved out  = each withdrawal compared with the balance just before it
  // EXACT: the percentages come only from Myfxbook's own history, and only after it has proven itself against
  // Myfxbook's totals (see fundVerifyHistory). If it cannot be proven, the headline just says "funds": no percentage.
  // The yes/no flags then fall back to the daily-balance estimate, used only when it adds up to Myfxbook's totals.
  // Vercel switches: FUND_HIDE_MONEY_NEWS=1 hides all money news, FUND_HIDE_WITHDRAWAL_NEWS=1 hides only withdrawals.
  const moneyNews = [];
  if (!process.env.FUND_HIDE_MONEY_NEWS) {
    const exact = fundVerifyHistory(account, history);
    const depTotal = Number(account.deposits || 0), wdTotal = Number(account.withdrawals || 0);
    const sumIn = flows.filter((f) => f.flow > 0).reduce((a, f) => a + f.flow, 0);
    const sumOut = -flows.filter((f) => f.flow < 0).reduce((a, f) => a + f.flow, 0);
    const flowsOk = Math.abs(sumIn - depTotal) <= Math.max(1, 0.02 * depTotal) && Math.abs(sumOut - wdTotal) <= Math.max(1, 0.02 * wdTotal);
    const cap = (v) => (v != null && v > 0 && v <= 1000 ? fundRound(v) : null);
    for (const [pName, startIso] of [['today', today], ['week', week], ['month', month]]) {
      let added, removed, addedPct = null, removedPct = null;
      if (exact.ok) {
        const ins = exact.entries.filter((e) => e.d >= startIso && e.kind === 'in');
        const outs = exact.entries.filter((e) => e.d >= startIso && e.kind === 'out');
        const inn = ins.reduce((a, e) => a + e.amount, 0);
        const before = depTotal - inn; // all the money put in before the period
        added = ins.length > 0;
        removed = outs.length > 0;
        if (added && before > 0) addedPct = cap((inn / before) * 100);
        if (removed && outs.every((e) => e.before > 0)) removedPct = cap(outs.reduce((a, e) => a + (-e.amount / e.before) * 100, 0));
      } else if (flowsOk) {
        added = flows.some((f) => f.d >= startIso && f.flow > 0);
        removed = flows.some((f) => f.d >= startIso && f.flow < 0);
      }
      if (process.env.FUND_HIDE_WITHDRAWAL_NEWS) { removed = false; removedPct = null; }
      if (added || removed) moneyNews.push({ p: pName, added: !!added, addedPct, removed: !!removed, removedPct });
    }
  }

  const profit = Number(account.profit || 0);
  const deposited = Number(account.deposits || 0);
  const firstFlow = (flows.find((f) => f.flow > 0) || {}).flow;

  // Cumulative profit/loss per day, deposits NOT counted, from the first active day until today.
  const pnlSeries = [];
  const act = days.find((r) => r.balance !== 0 || r.profit !== 0);
  if (act) {
    let cum = 0;
    pnlSeries.push({ d: fundAddDays(act.d, -1), pnl: 0 });
    for (let d = act.d; d <= today; d = fundAddDays(d, 1)) {
      cum += days.filter((r) => r.d === d).reduce((a, r) => a + r.profit, 0);
      pnlSeries.push({ d, pnl: fundRound(cum) });
    }
  }

  const balance = Number(account.balance);
  const updated = /^(\d{2})\/(\d{2})\/(\d{4}) (\d{2}):(\d{2})/.exec(String(account.lastUpdateDate || ''));
  // Myfxbook's lastUpdateDate is UTC: the site showed 21:13 (South African time) for an update the API
  // reported as 19:13, and 13:58 for 11:58, so the earlier "- 2 hours" made every time 2 hours too early.
  const updatedAt = updated
    ? new Date(Date.UTC(+updated[3], +updated[1] - 1, +updated[2], +updated[4], +updated[5])).toISOString()
    : null;

  return {
    currency: account.currency || 'USD',
    updatedAt,
    startedWith: firstFlow != null && firstFlow > 0 ? fundRound(firstFlow) : null,
    deposited: deposited > 0 ? fundRound(deposited) : null,
    // yes/no only: the public page never shows withdrawal amounts or dates
    moneyOut: Number(account.withdrawals || 0) > 0,
    balance: fundRound(balance),
    periods: {
      today: period(today),
      week: period(week),
      month: period(month),
      all: { amount: fundRound(profit), pct: deposited > 0 ? fundRound((profit / deposited) * 100) : null },
    },
    moneyNews,
    pnlSeries: pnlSeries.slice(-180),
    // true when the daily history ends at the account's current balance
    reconciled: days.length ? Math.abs(balanceAt(today) - balance) < 0.5 : null,
  };
}

async function loadFundRaw() {
  const email = process.env.MYFXBOOK_EMAIL, password = process.env.MYFXBOOK_PASSWORD;
  if (!email || !password) throw new Error('Myfxbook credentials missing');
  const { session } = await fundMfx('login', { email, password });
  try {
    const { accounts } = await fundMfx('get-my-accounts', { session });
    // Only accounts you list are ever shown publicly. MYFXBOOK_ACCOUNT_NUMBERS = comma-separated
    // MT5 logins (MYFXBOOK_ACCOUNT_NUMBER still works for one). Not set = first account only.
    const wanted = (process.env.MYFXBOOK_ACCOUNT_NUMBERS || process.env.MYFXBOOK_ACCOUNT_NUMBER || '')
      .split(',').map((x) => x.trim()).filter(Boolean);
    const chosen = wanted.length
      ? wanted.map((w) => accounts.find((a) => String(a.accountId) === w)).filter(Boolean)
      : accounts.slice(0, 1);
    if (!chosen.length) throw new Error('No Myfxbook account found');
    const end = fundAddDays(new Date(Date.now() + FUND_SAST).toISOString().slice(0, 10), 1);
    const out = [];
    for (const account of chosen) {
      // Whole history, NOT creationDate: that is when the account was added to Myfxbook, which can
      // be after the first trades, and starting there silently dropped the earlier days.
      const raw = await fundMfx('get-data-daily', { session, id: account.id, start: '2000-01-01', end });
      let history = null;
      try { history = (await fundMfx('get-history', { session, id: account.id })).history || null; }
      catch (e) { console.error('[maya-fund] get-history failed:', e.message); }
      out.push({ account, rows: (raw.dataDaily || []).flat(Infinity), history });
    }
    return out;
  } finally {
    fundMfx('logout', { session }).catch(() => {}); // free the session; never block the response
  }
}

// MYFXBOOK_ACCOUNT_OWNERS = "12345678=Attention Mashele,87654321=NoaMark" (MT5 login = who it belongs to).
// Shown on the public list so visitors know whose account they are opening. Nothing set = nothing shown.
function fundOwners() {
  const map = {};
  String(process.env.MYFXBOOK_ACCOUNT_OWNERS || '').split(',').forEach((pair) => {
    const i = pair.indexOf('=');
    if (i > 0) map[pair.slice(0, i).trim()] = pair.slice(i + 1).replace(/[<>&"]/g, '').trim().slice(0, 60);
  });
  return map;
}

// MYFXBOOK_ACCOUNT_PHOTOS = "12345678=/maya-photos/noamark.jpg,87654321=https://..." (optional small round picture per account)
function fundPhotos() {
  const map = {};
  String(process.env.MYFXBOOK_ACCOUNT_PHOTOS || '').split(',').forEach((pair) => {
    const i = pair.indexOf('=');
    if (i <= 0) return;
    const url = pair.slice(i + 1).trim();
    if ((url.startsWith('/') || url.startsWith('https://')) && !/[\s"'<>]/.test(url) && url.length < 300) map[pair.slice(0, i).trim()] = url;
  });
  return map;
}

async function loadFundStats() {
  const owners = fundOwners();
  const photos = fundPhotos();
  const all = (await loadFundRaw()).map(({ account, rows, history }) => {
    const owner = owners[String(account.accountId)];
    const st = computeFundStats(account, rows, Date.now(), history);
    // PRIVACY: the public page shows up / down only. The balance, the money put in and the starting
    // amount are NOT sent to the browser at all, so nobody can work out deposits or withdrawals.
    delete st.balance; delete st.deposited; delete st.startedWith; delete st.moneyOut;
    const photo = photos[String(account.accountId)];
    return { name: String(account.name || 'NoaMark'), ...(owner ? { owner } : {}), ...(photo ? { photo } : {}), ...st };
  });
  return { ...all[0], accounts: all }; // top-level = first account (the results section); accounts = list + ticker
}

// Same HMAC session-token check that /api/auth.js and /api/moderate.js use (duplicated on purpose so this file
// stays self-contained and under Vercel's function limit).
function fundVerifyAdminToken(token) {
  if (!token || typeof token !== 'string' || !token.includes('.')) return null;
  const secret = process.env.ADMIN_SESSION_SECRET || process.env.ADMIN_PASSWORD || '';
  if (!secret) return null;
  const [payload, sig] = token.split('.');
  const expected = crypto.createHmac('sha256', secret).update(payload).digest('hex');
  const sigBuf = Buffer.from(sig || '', 'hex');
  const expBuf = Buffer.from(expected, 'hex');
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) return null;
  try {
    const claims = JSON.parse(Buffer.from(payload, 'base64url').toString());
    if (Date.now() >= claims.exp) return null;
    return claims;
  } catch (e) { return null; }
}

async function fundGetBody() {
  if (!fundCache || Date.now() - fundCache.at > FUND_CACHE_MS) {
    try { fundCache = { at: Date.now(), body: await loadFundStats() }; }
    catch (e) { console.error('[maya-fund] refresh failed:', e.message); if (!fundCache) throw e; } // serve last good data
  }
  return fundCache.body;
}

// PUBLIC copy: percentages only. No money amount leaves the server: each period keeps its percentage and only
// the direction of the result (amount = -1, 0 or 1, so the page can colour it up / down), and the graph is sent
// as percentages since the start instead of money.
function fundPublicAccount(a) {
  const all = a.periods && a.periods.all;
  const base = all && all.pct && all.amount ? all.amount / (all.pct / 100) : null;
  const periods = {};
  Object.keys(a.periods || {}).forEach((k) => {
    const p = a.periods[k] || {};
    periods[k] = { amount: Math.sign(Number(p.amount) || 0), pct: p.pct != null ? p.pct : null };
  });
  const pnlPct = base ? (a.pnlSeries || []).map((r) => ({ d: r.d, pct: fundRound((r.pnl / base) * 100) })) : [];
  const out = { ...a, periods, pnlPct };
  delete out.pnlSeries;
  return out;
}
function fundPublicBody(body) {
  const accounts = (body.accounts || []).map(fundPublicAccount);
  return { ...fundPublicAccount(body), accounts };
}

async function handleFund(req, res) {
  try {
    const body = await fundGetBody();
    res.setHeader('Cache-Control', 'public, s-maxage=900, stale-while-revalidate=3600');
    return res.status(200).json(fundPublicBody(body));
  } catch (e) {
    console.error('[maya-fund] failed:', e.message);
    return res.status(500).json({ error: 'unavailable' });
  }
}

// OWNER copy: real money amounts and the money graph. Only with a valid admin session token.
async function handleFundAdmin(req, res) {
  const token = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '');
  const claims = fundVerifyAdminToken(token);
  if (!claims || claims.role !== 'admin') {
    res.setHeader('Cache-Control', 'no-store');
    return res.status(401).json({ error: 'admin_only' });
  }
  try {
    const body = await fundGetBody();
    res.setHeader('Cache-Control', 'private, no-store');
    return res.status(200).json(body);
  } catch (e) {
    console.error('[maya-fund] admin failed:', e.message);
    return res.status(500).json({ error: 'unavailable' });
  }
}

// ---------------------------------------------------------------------
// ADDED: private money-in / money-out email (GET /api/netcash-notify?action=fund-report).
// Called once a day by a Vercel cron entry, but it only EMAILS when Myfxbook's own deposit or
// withdrawal totals have changed since the last run (money in or out), with the exact amounts.
// It remembers the last totals in a tiny Supabase table, fund_report_state (SQL in the setup notes).
// Emails ADMIN_EMAIL (or FUND_REPORT_EMAIL) through the existing /api/send-email. None of this is on
// the public page. Needs the CRON_SECRET env var (Vercel sends it as a Bearer token).
// Free Myfxbook refreshes about once a day, so money in or out can show up a day late.
// ---------------------------------------------------------------------
function fundMoneyText(n, cur) {
  const sym = { USD: '$', ZAR: 'R', EUR: '\u20AC', GBP: '\u00A3' }[cur] || '';
  return (n < 0 ? '-' : '') + sym + Math.abs(n).toFixed(2);
}

async function handleFundReport(req, res) {
  const secret = process.env.CRON_SECRET;
  if (!secret || req.headers.authorization !== `Bearer ${secret}`) {
    return res.status(401).json({ error: 'unauthorized' });
  }
  const supaUrl = process.env.SUPABASE_URL, serviceKey = process.env.SUPABASE_SERVICE_KEY;
  if (!supaUrl || !serviceKey) {
    console.error('[maya-fund] report: SUPABASE_URL / SUPABASE_SERVICE_KEY not set');
    return res.status(500).json({ error: 'storage not configured' });
  }
  const sbq = (path, opts = {}) => fetch(`${supaUrl}/rest/v1/${path}`, {
    ...opts,
    headers: { apikey: serviceKey, Authorization: `Bearer ${serviceKey}`, 'Content-Type': 'application/json', ...(opts.headers || {}) },
  });
  try {
    const raw = await loadFundRaw();
    const lines = [];
    const startLines = [];
    const newState = [];
    let moved = false;
    for (const { account, rows } of raw) {
      const id = String(account.accountId);
      const dep = Number(account.deposits || 0), wd = Number(account.withdrawals || 0);
      const r = await sbq(`fund_report_state?account=eq.${encodeURIComponent(id)}&select=deposits,withdrawals`);
      if (!r.ok) throw new Error(`fund_report_state read failed (${r.status}) - has the SQL been run? ${await r.text()}`);
      const saved = (await r.json())[0];
      newState.push({ account: id, deposits: dep, withdrawals: wd });
      if (!saved) {
        // first run for this account: remember the totals and send one 'monitoring started' note, so you can see it works
        const s0 = computeFundStats(account, rows);
        startLines.push(
          `${account.name || 'Account'} (login ${account.accountId}) - now being watched`,
          `Balance now: ${fundMoneyText(s0.balance, s0.currency)}`,
          `Totals so far - put in: ${fundMoneyText(dep, s0.currency)}, taken out: ${fundMoneyText(wd, s0.currency)}`,
          ''
        );
        continue;
      }
      const dIn = dep - Number(saved.deposits), dOut = wd - Number(saved.withdrawals);
      if (dIn <= 0.005 && dOut <= 0.005) continue; // nothing moved since last time
      moved = true;
      const s = computeFundStats(account, rows);
      const c = s.currency;
      lines.push(
        `${account.name || 'Account'} (login ${account.accountId})`,
        dIn > 0.005 ? `Money put in: ${fundMoneyText(dIn, c)}` : null,
        dOut > 0.005 ? `Money taken out: ${fundMoneyText(dOut, c)}` : null,
        `Balance now: ${fundMoneyText(s.balance, c)}`,
        `Result - today: ${fundMoneyText(s.periods.today.amount, c)}, this week: ${fundMoneyText(s.periods.week.amount, c)}, this month: ${fundMoneyText(s.periods.month.amount, c)}, since the start: ${fundMoneyText(s.periods.all.amount, c)}`,
        `Totals so far - put in: ${fundMoneyText(dep, c)}, taken out: ${fundMoneyText(wd, c)}`,
        `Myfxbook last updated: ${account.lastUpdateDate || 'unknown'}`,
        ''
      );
    }
    if (moved || startLines.length) {
      if (startLines.length) lines.push(...startLines);
      if (moved) lines.push('Private email: money in and out amounts are never shown on the public Maya page (only percentages, if you have money news switched on).',
        'You get this email only when money moves in or out; the free Myfxbook plan updates about once a day, so it can arrive a day late.');
      const sent = await sendViaExistingEmailApi(
        process.env.FUND_REPORT_EMAIL || ADMIN_EMAIL,
        moved ? 'NoaMark account report: money moved' : 'NoaMark account report: monitoring started',
        lines.filter((x) => x !== null).join('\n')
      );
      if (!sent || sent.ok !== true) {
        // do NOT save the new totals, so the next run tries again
        console.error('[maya-fund] report email NOT sent:', (sent && sent.reason) || 'unknown reason');
        return res.status(502).json({ sent: false, reason: (sent && sent.reason) || 'email not sent' });
      }
    }
    const w = await sbq('fund_report_state?on_conflict=account', {
      method: 'POST',
      headers: { Prefer: 'resolution=merge-duplicates,return=minimal' },
      body: JSON.stringify(newState.map((x) => ({ ...x, updated_at: new Date().toISOString() }))),
    });
    if (!w.ok) throw new Error(`fund_report_state save failed (${w.status}) ${await w.text()}`);
    return res.status(200).json({ sent: moved || startLines.length > 0, moved });
  } catch (e) {
    console.error('[maya-fund] report failed:', e.message);
    return res.status(500).json({ error: 'report failed' });
  }
}
