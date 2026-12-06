"use strict";

// Email intelligence for a single address.
// Classifies the domain (disposable / remailer / free provider / custom)
// and pulls key DNS records (MX, SPF, DMARC, A) using the built-in dns
// module. Session-gated + rate-limited, read-only, defensive.

const dns     = require("dns").promises;
const kv      = require("../lib/kv");
const { kvRateLimit, getCorsHeaders } = require("../lib/middleware");
const { verifySessionToken, isTokenBlacklisted } = require("../lib/session");
const { appendLookup, makeEntry } = require("../lib/lookuplog");

const EMAIL_RE = /^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$/;

// Disposable / temporary mail domains.
const DISPOSABLE = new Set([
  "mailinator.com","guerrillamail.com","guerrillamail.info","guerrillamail.net",
  "guerrillamailblock.com","guerrillamail.de","guerrillamail.org","guerrillamail.biz",
  "10minutemail.com","10minutemail.net","tempmail.com","temp-mail.org","tempmailo.com",
  "throwawaymail.com","yopmail.com","spam4.me","dispostable.com","getnada.com",
  "maildrop.cc","mohmal.com","tempmail.plus","tempmailo.com","mailnesia.com",
  "tempmailo.com","grr.la","sharklasers.com","mail7.io","tempr.email","emailondeck.com",
  "mailcatch.com","tempmailaddress.com","fakeinbox.com","trashmail.com","trashmail.de",
  "moakt.com","tempinbox.com","tempmail.email","1secmail.com","1secmail.org","1secmail.net",
]);

// Anonymous / remailer forwarding domains.
const REMAILER = new Set([
  "mailnesia.com","anonbox.net","onionmail.net","onionmail.onion","remailer.com",
  "epa.cc","mail.gw","anonmails.de","anonmail.de","seal.pm","protonmailrelay.com",
  "onion.mail","mail.seal.pm","anonbox.net",
]);

// Common free webmail providers.
const FREE_PROVIDER = new Set([
  "gmail.com","googlemail.com","yahoo.com","ymail.com","rocketmail.com","outlook.com",
  "hotmail.com","live.com","msn.com","icloud.com","me.com","mac.com","protonmail.com",
  "proton.me","tutanota.com","tuta.io","zoho.com","aol.com","gmx.com","gmx.de","web.de",
  "qq.com","163.com","126.com","yeah.net","foxmail.com","yandex.com","yandex.ru",
  "mail.ru","rambler.ru","bk.ru","inbox.com","mail.com","gmx.at","gmx.ch",
]);

function json(res, status, body) {
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");
  res.status(status).send(JSON.stringify(body));
}
function parseCookies(req) {
  const raw = String(req.headers["cookie"] || "");
  const out = {};
  raw.split(/;\s*/).forEach(part => {
    const idx = part.indexOf("=");
    if (idx > 0) out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
  });
  return out;
}
function sanitizeEmail(e) {
  const email = String(e || "").trim().toLowerCase().slice(0, 254);
  return EMAIL_RE.test(email) ? email : "";
}

function classifyDomain(domain) {
  if (DISPOSABLE.has(domain)) return { key: "disposable", label: "Disposable email" };
  if (REMAILER.has(domain)) return { key: "remailer", label: "Remailer / anonymous" };
  if (FREE_PROVIDER.has(domain)) return { key: "free_provider", label: "Free webmail" };
  return { key: "custom", label: "Custom / own domain" };
}

async function dnsLookup(domain) {
  const out = { mx: [], spf: null, dmarc: null, a: [] };
  try {
    const mx = await dns.resolveMx(domain);
    out.mx = (mx || []).map(r => ({ exchange: String(r.exchange || "").slice(0, 120), priority: r.priority })).slice(0, 6);
  } catch (_) { /* no MX */ }
  try {
    const txt = await dns.resolveTxt(domain);
    const spf = (txt || []).map(r => (r || []).join(" ")).find(r => /v=spf1/i.test(r));
    out.spf = spf ? spf.slice(0, 200) : null;
  } catch (_) { /* no TXT */ }
  try {
    const dtxt = await dns.resolveTxt("_dmarc." + domain);
    const dmarc = (dtxt || []).map(r => (r || []).join(" ")).find(r => /v=dmarc1/i.test(r));
    out.dmarc = dmarc ? dmarc.slice(0, 200) : null;
  } catch (_) { /* no DMARC */ }
  try {
    const a = await dns.resolve4(domain);
    out.a = (a || []).map(String).slice(0, 4);
  } catch (_) {
    try { const a6 = await dns.resolve6(domain); out.a = (a6 || []).map(String).slice(0, 4); } catch (_) { /* no A/AAAA */ }
  }
  return out;
}

async function handler(req, res) {
  Object.entries(getCorsHeaders(req)).forEach(([k, v]) => res.setHeader(k, v));
  res.setHeader("Cache-Control", "no-store");
  if (req.method === "OPTIONS") return res.status(204).end();
  if (req.method !== "POST") return json(res, 405, { error: "Method not allowed" });

  const cookies = parseCookies(req);
  const rawToken = cookies["mono_session"] || String(req.headers["x-session-token"] || "").trim();
  const session = verifySessionToken(rawToken);
  if (!session.ok) return json(res, 401, { error: session.error || "Login required" });
  if (await isTokenBlacklisted(rawToken)) return json(res, 401, { error: "Session revoked — please log in again" });

  let userBlocked = false;
  for (let i = 1; i <= 50; i++) { const id = String(process.env[`BLACKLISTED_USER${i}`] || "").trim(); if (id === session.userId) { userBlocked = true; break; } }
  if (!userBlocked) { try { const bl = await kv.get(`mono:kv_blacklist:${session.userId}`); if (bl) userBlocked = true; } catch (_) {} }
  if (userBlocked) return json(res, 403, { error: "Your account is not allowed to use this service." });

  let body;
  try {
    const chunks = []; for await (const chunk of req) chunks.push(chunk);
    const raw = Buffer.concat(chunks).toString();
    if (raw.length > 4096) return json(res, 413, { error: "Request body too large" });
    body = JSON.parse(raw || "{}");
  } catch (_) { return json(res, 400, { error: "Invalid JSON" }); }

  const email = sanitizeEmail(body.email);
  if (!email) return json(res, 400, { error: "Invalid email address" });

  const limited = await kvRateLimit(`rl:emailintel:${session.userId}`, 6, 60);
  if (limited) return json(res, 429, { error: "Rate limit reached. Wait a moment." });

  const started = Date.now();
  const domain = String(email.split("@")[1] || "").toLowerCase();
  const classification = classifyDomain(domain);
  const dns = await dnsLookup(domain);
  const durationMs = Date.now() - started;

  await appendLookup(session.userId, makeEntry("email_intel", email, classification.key, durationMs)).catch(() => {});

  return json(res, 200, {
    email,
    domain,
    classification: classification.key,
    classificationLabel: classification.label,
    dns,
    durationMs,
  });
}

module.exports = handler;
module.exports.config = { maxDuration: 30 };
