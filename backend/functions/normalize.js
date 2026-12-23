// Normalising community submissions. The desktop app (netwarden/community.py) does exactly the same, so
// the same site, IP, link or file always gets the same document id: sha1("<type>:<normalised value>").
// That id is how duplicate submissions are merged.
"use strict";
const crypto = require("crypto");
const net = require("net");

const TYPES = ["domain", "ip", "url", "hash"];
const CATEGORIES = ["malware", "ransomware", "phishing", "scam", "botnet", "spyware", "adware", "tracker", "other"];
const DOMAIN_RE = /^(?=.{4,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

function normDomain(v) {
  let s = String(v || "").trim().toLowerCase();
  s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//, "").split(/[/?#]/)[0].replace(/:\d+$/, "").replace(/\.$/, "");
  if (s.startsWith("*.")) s = s.slice(2);
  if (s.startsWith("www.")) s = s.slice(4);
  return DOMAIN_RE.test(s) ? s : null;
}

function normIp(v) {
  let s = String(v || "").trim().toLowerCase();
  let prefix = null;
  if (s.includes("/")) {
    const parts = s.split("/");
    if (parts.length !== 2 || !/^\d{1,3}$/.test(parts[1])) return null;
    [s, prefix] = [parts[0], parseInt(parts[1], 10)];
  }
  const kind = net.isIP(s);
  if (!kind) return null;
  if (kind === 4) {
    const o = s.split(".").map((x) => parseInt(x, 10));
    if (s.split(".").some((x) => x.length > 1 && x.startsWith("0"))) return null;   // no octal-looking octets
    s = o.join(".");
    if (prefix !== null && (prefix < 8 || prefix > 32)) return null;
    if (prefix === 32) prefix = null;
    if (prefix !== null) {                       // network address of the range
      const n = o.reduce((a, b) => (a << 8 | b) >>> 0, 0) & (prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0);
      s = [24, 16, 8, 0].map((sh) => (n >>> sh) & 255).join(".");
    }
  } else {
    s = new URL(`http://[${s}]/`).hostname.slice(1, -1);   // RFC 5952 compressed form
    if (prefix !== null && (prefix < 16 || prefix > 128)) return null;
    if (prefix === 128) prefix = null;
    if (prefix !== null) return null;            // IPv6 ranges: not supported (yet)
  }
  return prefix === null ? s : `${s}/${prefix}`;
}

function normUrl(v) {
  let s = String(v || "").trim();
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) s = "http://" + s;
  let u;
  try { u = new URL(s); } catch (e) { return null; }
  if (!["http:", "https:"].includes(u.protocol)) return null;
  const ipn = normIp(u.hostname.replace(/^\[|\]$/g, ""));
  const host = normDomain(u.hostname) || (ipn && (ipn.includes(":") ? `[${ipn}]` : ipn));
  if (!host) return null;
  const path = u.pathname.replace(/\/+$/, "");
  const out = `${u.protocol}//${host}${u.port ? ":" + u.port : ""}${path}${u.search}`;
  return out.length <= 2000 ? out : null;
}

function normHash(v) {
  const s = String(v || "").trim().toLowerCase();
  return /^[0-9a-f]{64}$/.test(s) ? s : null;
}

function normalize(type, value) {
  switch (type) {
    case "domain": return normDomain(value);
    case "ip": return normIp(value);
    case "url": return normUrl(value);
    case "hash": return normHash(value);
    default: return null;
  }
}

function docId(type, norm) {
  return crypto.createHash("sha1").update(`${type}:${norm}`).digest("hex");
}

module.exports = { TYPES, CATEGORIES, normalize, docId };
