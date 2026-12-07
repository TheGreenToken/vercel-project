"use strict";

// TEMPORARY diagnostic endpoint — verifies DATABASE_URL presence and Neon
// connectivity at runtime. Returns HTML so it can be read via a page fetch.
// Removed after verification.
const { getDatabaseUrl, initDb } = require("../lib/db");
const { appendLookup, getLookups, makeEntry, clearLookups } = require("../lib/lookuplog");

function esc(s) { return String(s == null ? "" : s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;"); }

module.exports = async function handler(req, res) {
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");
  const url = getDatabaseUrl();
  const rows = [];
  const add = (k, v) => rows.push(`<tr><td>${esc(k)}</td><td>${esc(v)}</td></tr>`);
  add("hasUrl", !!url);
  if (url) { try { add("urlHost", new URL(url.replace("postgresql://", "postgres://")).host); } catch (_) { add("urlHost", "parse-error"); } }
  try {
    await initDb();
    add("initDb", "ok");
    const uid = "000000000000000000";
    await clearLookups(uid).catch((e) => add("clearErr", String(e && e.message)));
    await appendLookup(uid, makeEntry("dbcheck", "diag", "ok", 1));
    const entries = await getLookups(uid);
    add("writeReadCount", entries.length);
    add("entry", JSON.stringify(entries[0] || null));
    await clearLookups(uid).catch(() => {});
    add("cleaned", "true");
  } catch (e) {
    add("error", String(e && e.message || e));
    add("stack", String(e && e.stack || "").slice(0, 400));
  }
  const body = `<!doctype html><html><head><meta charset="utf-8"><title>dbcheck</title>
<style>body{font-family:monospace;background:#0a0a0b;color:#f4f4f3;padding:24px}table{border-collapse:collapse}td{padding:6px 12px;border-bottom:1px solid #262629}td:first-child{color:#828286;width:200px}</style>
</head><body><h3>DB diagnostic</h3><table>${rows.join("")}</table></body></html>`;
  res.statusCode = 200;
  res.end(body);
};
