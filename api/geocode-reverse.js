"use strict";

// Reverse Geocode (key-free). Accepts latitude + longitude and resolves them
// to a human-readable address via OpenStreetMap Nominatim (the key-free,
// open reverse-geocoder). Returns structured address components, the full
// display name, a bounding box and a map link. Session-gated, rate-limited,
// defensive OSINT — read-only public geodata.

const { kvRateLimit, getCorsHeaders } = require("../lib/middleware");
const { verifySessionToken, isTokenBlacklisted } = require("../lib/session");
const { appendLookup, makeEntry } = require("../lib/lookuplog");

function json(res, status, body) {
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");
  res.status(status).send(JSON.stringify(body));
}
function parseCookies(req) {
  const raw = String(req.headers["cookie"] || "");
  const out = {};
  raw.split(/;\s*/).forEach(part => { const idx = part.indexOf("="); if (idx > 0) out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim()); });
  return out;
}

async function fetchWithTimeout(url, opts = {}, ms = 12000) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), ms);
  try {
    return await fetch(url, {
      ...opts,
      signal: ctrl.signal,
      redirect: opts.redirect || "follow",
      headers: {
        "User-Agent": "mono-osint/1.0 (reverse-geocode research tool)",
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": "en-US,en;q=0.9",
        ...(opts.headers || {}),
      },
    });
  } finally { clearTimeout(t); }
}

function parseNum(v, min, max) {
  const n = Number(String(v || "").trim());
  if (!isFinite(n)) return null;
  if (n < min || n > max) return null;
  return n;
}

async function reverseGeocode(lat, lon) {
  // Primary: BigDataCloud reverse-geocode-client — key-free, no auth, reliable
  // server-side. Fallback: OpenStreetMap Nominatim (key-free, stricter usage).
  const errors = [];

  // --- Primary: BigDataCloud ---
  try {
    const url = "https://api.bigdatacloud.net/data/reverse-geocode-client?latitude=" +
      encodeURIComponent(lat) + "&longitude=" + encodeURIComponent(lon) + "&localityLanguage=en";
    const r = await fetchWithTimeout(url, {}, 12000);
    const text = await r.text().catch(() => "");
    if (r.status === 200) {
      let data;
      try { data = JSON.parse(text); } catch { errors.push("BigDataCloud: invalid response"); }
      if (data) {
        const out = normalizeBigDataCloud(data, lat, lon);
        if (out && (out.displayName || out.country || out.city)) {
          return { ok: true, data: out, source: "BigDataCloud" };
        }
        errors.push("BigDataCloud: no address data");
      }
    } else {
      errors.push("BigDataCloud: HTTP " + r.status);
    }
  } catch (e) {
    errors.push("BigDataCloud: " + (e && e.name === "AbortError" ? "timeout" : "network"));
  }

  // --- Fallback: Nominatim ---
  try {
    const url = "https://nominatim.openstreetmap.org/reverse?format=jsonv2&lat=" +
      encodeURIComponent(lat) + "&lon=" + encodeURIComponent(lon) +
      "&zoom=18&addressdetails=1";
    const r = await fetchWithTimeout(url, {}, 12000);
    const text = await r.text().catch(() => "");
    if (r.status === 404) return { ok: true, data: null, note: "No address found at this coordinate", source: "Nominatim" };
    if (r.status !== 200) { errors.push("Nominatim: HTTP " + r.status); }
    else {
      let data;
      try { data = JSON.parse(text); } catch { errors.push("Nominatim: invalid response"); }
      if (data) {
        const a = data.address || {};
        const out = {
          displayName: data.display_name || "",
          osmType: data.osm_type || "",
          osmId: data.osm_id != null ? data.osm_id : "",
          placeId: data.place_id != null ? data.place_id : "",
          houseNumber: a.house_number || "",
          road: a.road || "",
          neighbourhood: a.neighbourhood || a.suburb || a.hamlet || "",
          city: a.city || a.town || a.village || a.municipality || "",
          county: a.county || "",
          state: a.state || "",
          stateDistrict: a.state_district || "",
          postcode: a.postcode || "",
          country: a.country || "",
          countryCode: a.country_code || "",
          lat: data.lat != null ? data.lat : String(lat),
          lon: data.lon != null ? data.lon : String(lon),
          boundingBox: (Array.isArray(data.boundingbox) && data.boundingbox.length === 4)
            ? data.boundingbox : [],
          type: data.type || "",
          category: data.category || "",
          raw: Object.keys(a).length,
        };
        if (out.displayName || out.country || out.city) {
          return { ok: true, data: out, source: "Nominatim" };
        }
        errors.push("Nominatim: no address data");
      }
    }
  } catch (e) {
    errors.push("Nominatim: " + (e && e.name === "AbortError" ? "timeout" : "network"));
  }

  return { ok: false, detail: errors.join(" · ") || "Geocode failed" };
}

// Normalize a BigDataCloud reverse-geocode-client response into our shape.
function normalizeBigDataCloud(d, lat, lon) {
  const li = d.localityInfo || {};
  const grab = (obj) => (obj && typeof obj === "object" && obj.name) ? obj.name : "";
  const road = grab(li.road) || grab(li.thoroughfare) || "";
  const houseNumber = grab(li.houseNumber) || "";
  const neighbourhood = grab(li.neighbourhood) || grab(li.subLocality) || grab(li.locality) || "";
  const city = d.city || grab(li.city) || d.locality || grab(li.locality) || "";
  const state = d.principalSubdivision || grab(li.administrativeArea) || "";
  const county = grab(li.county) || "";
  const postcode = d.localityInfo && d.localityInfo.postcode ? grab(d.localityInfo.postcode) : (d.postcode || "");
  const country = d.countryName || "";
  const countryCode = d.countryCode || "";
  const parts = [houseNumber, road, neighbourhood, city, state, postcode, country].filter(Boolean);
  return {
    displayName: d.localityInfoSummary || (parts.length ? parts.join(", ") : ""),
    osmType: "",
    osmId: "",
    placeId: "",
    houseNumber,
    road,
    neighbourhood,
    city,
    county,
    state,
    stateDistrict: "",
    postcode,
    country,
    countryCode,
    lat: d.latitude != null ? String(d.latitude) : String(lat),
    lon: d.longitude != null ? String(d.longitude) : String(lon),
    boundingBox: [],
    type: d.localityType || "",
    category: "",
    raw: Object.keys(d).length,
  };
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
  if (!userBlocked) { try { const kv = require("../lib/kv"); const bl = await kv.get(`mono:kv_blacklist:${session.userId}`); if (bl) userBlocked = true; } catch (_) {} }
  if (userBlocked) return json(res, 403, { error: "Your account is not allowed to use this service." });

  const limited = await kvRateLimit(`rl:geocode:${session.userId}`, 30, 60);
  if (limited) return json(res, 429, { error: "Rate limit reached. Wait a moment." });

  let body;
  try {
    const chunks = []; for await (const chunk of req) chunks.push(chunk);
    const raw = Buffer.concat(chunks).toString();
    if (raw.length > 4096) return json(res, 413, { error: "Request body too large" });
    body = JSON.parse(raw || "{}");
  } catch (_) { return json(res, 400, { error: "Invalid JSON" }); }

  const lat = parseNum(body.lat, -90, 90);
  const lon = parseNum(body.lon, -180, 180);
  if (lat == null || lon == null) {
    return json(res, 400, { error: "Enter valid coordinates (lat -90..90, lon -180..180)" });
  }

  const started = Date.now();
  const result = await reverseGeocode(lat, lon);
  const durationMs = Date.now() - started;

  if (!result.ok) {
    await appendLookup(session.userId, makeEntry("geocode", `${lat},${lon}`, "error", durationMs)).catch(() => {});
    return json(res, 502, { lat, lon, status: "error", detail: result.detail, durationMs });
  }

  const status = result.data ? "found" : "partial";
  await appendLookup(session.userId, makeEntry("geocode", `${lat},${lon}`, status, durationMs)).catch(() => {});
  return json(res, 200, {
    lat, lon,
    status,
    note: result.note || "",
    source: result.source || "",
    address: result.data,
    durationMs,
  });
}

module.exports = handler;
module.exports.config = { maxDuration: 20 };
