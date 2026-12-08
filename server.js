// Huss Huss Hub – Web-Proxy v15 · Node.js 18+, keine Abhängigkeiten.
// Neu in v15: Diagnose-Seite /__dbg?u=<Adresse>: ruft eine Adresse wie der Proxy ab und zeigt Anfrage, Antwort (inkl. Umleitung) und Inhaltsanfang.
// Neu in v14: Skripte/Stylesheets mit falschem Dateityp laden wieder (kein nosniff mehr, Typ nach Endung korrigiert), genauere Ladefehler-Diagnose.
// Neu in v13: Logins (OAuth) über den Proxy: redirect_uri wird auf die echte Adresse umgeschrieben, JS-Weiterleitungen (location.href = ...) bleiben im Proxy.
// Neu in v12: GeForce NOW (WebRTC für NVIDIA-Seiten automatisch erlaubt, echte Browser-Kennung auch im WebSocket).
// Neu in v11: CrazyGames-SDK-Ersatz (sdk.crazygames.com/crazygames-sdk-v3.js wird durch eine lokale Attrappe ersetzt: Spiele starten, keine Werbung).
// Neu in v10: Spiele-Fix (Skripte sehen die echte Adresse, nötig für Domain-Prüfungen wie bei CrazyGames), Werbe-SDK-Adressprüfung (IMA),
//   Fehlerdiagnose: bei fehlgeschlagenen Skripten zeigt die Konsole den HTTP-Status.
// Neu in v9: richtige Einstellungen (⚙ auf der Startseite): Start, Verlauf, Sprache, Suchmaschine, Design, Seitenzoom,
//   Tracker/Tracking-Parameter, WebRTC, JavaScript, Cookies & Websitedaten löschen.
// Start: node server.js  →  http://localhost:3000
//
// Neu in v6:
//   • Eigene Request-Header (z. B. x-csrf-token) und Antwort-Header werden jetzt durchgereicht (Roblox-Login & Co.)
//   • document.cookie funktioniert (Cookies der Seite werden mit dem Proxy abgeglichen)
//   • Web Worker laden Daten wieder über den Proxy (Spiele)
//   • Formular-Aktionen werden umgeschrieben (action/formaction)
//   • Konsolen-Button (</>) in der Leiste: öffnet eine Entwicklerkonsole (Eruda) inkl. Fehlern aus Iframes
//
// Umgebungsvariablen (alle optional):
//   PORT=3000            Port
//   PROXY_PASSWORD=...   Passwortschutz (Browser-Login, Benutzername egal)
//   NO_JS=1              Skripte der Zielseiten entfernen (maximal sicher, weniger kompatibel)
//   SPOOF_PATH=0         Adresszeile nicht auf den echten Pfad der Zielseite setzen
//   ALLOW_TRACKERS=1     Werbe-/Tracking-Domains NICHT blockieren
//   ALLOW_WEBRTC=1       WebRTC erlauben (verrät sonst die echte IP, daher standardmäßig aus)
//   RATE_LIMIT=6000      Max. Anfragen pro Minute und IP
//   LOG=1                Fehler mit Adresse ins Log schreiben (Standard: keine Protokolle)
const http = require("http");
const fs = require("fs");
const tlsMod = require("tls");
const dns = require("dns").promises;
const net = require("net");
const zlib = require("zlib");
const crypto = require("crypto");
const { Readable } = require("stream");
const { promisify } = require("util");
const gzip = promisify(zlib.gzip);

const NAME = "Huss Huss Hub // Alpha";
const PORT = process.env.PORT || 3000;
const MAX_TEXT_BYTES = 25 * 1024 * 1024;
const CONNECT_TIMEOUT_MS = 12000;
const TEXT_BODY_TIMEOUT_MS = 30000;
const PASSWORD = process.env.PROXY_PASSWORD || "";
const NO_JS = process.env.NO_JS === "1";
const SPOOF = process.env.SPOOF_PATH !== "0";
const ALLOW_TRACKERS = process.env.ALLOW_TRACKERS === "1";
const ALLOW_WEBRTC = process.env.ALLOW_WEBRTC === "1";
const RATE = Number(process.env.RATE_LIMIT || 6000);
const LOG = process.env.LOG === "1";
const ALLOW_PRIVATE = process.env.ALLOW_PRIVATE === "1"; // nur für lokale Tests!
const log = (...a) => { if (LOG) console.log(...a); };

// Einheitliche, unauffällige Browser-Kennung (keine Daten des echten Browsers an Zielseiten)
const UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36";
const ACCEPT_LANG = "en-US,en;q=0.9";
// Roblox und sein Captcha (Arkose Labs) bekommen die echte Browser-Kennung, weil das Captcha sie mit dem Gerät abgleicht
const REAL_UA_HOSTS = /(^|\.)(roblox\.com|rbxcdn\.com|robloxlabs\.com|arkoselabs\.com|funcaptcha\.com|geforcenow\.com|nvidia\.com|nvidiagrid\.net|nvidia\.cn|geo-fs\.com)$/i;
const uaFor = (host, req) => (REAL_UA_HOSTS.test(host) && req && req.headers["user-agent"]) || UA;

// Header, die NICHT zur Zielseite weitergereicht werden (Privatsphäre bzw. vom Proxy selbst gesetzt).
// Alles andere (z. B. x-csrf-token, x-requested-with, authorization) geht durch.
const DROP_REQ = /^(host|connection|keep-alive|content-length|transfer-encoding|upgrade|te|trailer|cookie|referer|origin|user-agent|accept-language|accept-encoding|upgrade-insecure-requests|if-.+|range|dnt|sec-.+|cf-.+|x-forwarded-.+|x-real-ip|x-original-.+|x-request-.+|x-client-ip|x-cluster-client-ip|x-envoy-.+|x-render-.+|rndr-.+|fastly-.+|true-client-ip|client-ip|forwarded|via|proxy-.+|expect|priority|purpose|x-hhh-.+)$/i;
// Antwort-Header, die NICHT zum Browser durchgereicht werden (würden den Proxy aushebeln oder sind nutzlos)
const DROP_RES = /^(set-cookie2?|content-security-policy(-report-only)?|x-frame-options|strict-transport-security|content-encoding|content-length|transfer-encoding|connection|keep-alive|location|access-control-.+|cross-origin-.+|permissions-policy|feature-policy|document-policy|report-to|reporting-endpoints|nel|alt-svc|clear-site-data|origin-agent-cluster|x-content-type-options|referrer-policy|server|via|vary|date|age|expect-ct|link|refresh|accept-ch|critical-ch|www-authenticate|proxy-.+|upgrade|trailer|content-md5|digest|x-powered-by|x-xss-protection)$/i;

const esc = (s) =>
  String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

const ENT = { amp: "&", quot: '"', lt: "<", gt: ">", apos: "'", "#39": "'", "#x27": "'", "#x2f": "/", "#47": "/", "#38": "&", "#x26": "&" };
const decodeEntities = (s) => s.replace(/&(amp|quot|lt|gt|apos|#39|#x27|#x2F|#47|#38|#x26);/gi, (m, e) => ENT[e.toLowerCase()]);

// Schema: /p/<http|https>/<host[:port]>/<pfad>?<query>
const proxify = (abs) => {
  const u = new URL(abs);
  return `/p/${u.protocol.slice(0, -1)}/${u.host}${u.pathname}${u.search}${u.hash}`;
};
const PROXY_PATH_RE = /^\/p\/(https?)\/([^/?#]+)([^?#]*)(\?[^#]*)?/;

// ---------- Neutrales Tab-Symbol (PNG, wird beim Start erzeugt – läuft in allen Browsern) ----------
function makeFaviconPng() {
  const crcT = [];
  for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; crcT[n] = c >>> 0; }
  const crc32 = (b) => { let c = 0xffffffff; for (const x of b) c = crcT[(c ^ x) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };
  const chunk = (type, data) => {
    const len = Buffer.alloc(4); len.writeUInt32BE(data.length);
    const td = Buffer.concat([Buffer.from(type), data]);
    const crc = Buffer.alloc(4); crc.writeUInt32BE(crc32(td));
    return Buffer.concat([len, td, crc]);
  };
  const S = 32, raw = Buffer.alloc((S * 4 + 1) * S);
  for (let y = 0; y < S; y++) {
    raw[y * (S * 4 + 1)] = 0;
    for (let x = 0; x < S; x++) {
      const inner = x >= 9 && x < 23 && y >= 9 && y < 23;
      const v = inner ? 205 : 64;
      const o = y * (S * 4 + 1) + 1 + x * 4;
      raw[o] = raw[o + 1] = raw[o + 2] = v; raw[o + 3] = 255;
    }
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(S, 0); ihdr.writeUInt32BE(S, 4); ihdr[8] = 8; ihdr[9] = 6;
  return Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), chunk("IHDR", ihdr), chunk("IDAT", zlib.deflateSync(raw)), chunk("IEND", Buffer.alloc(0))]);
}
const FAVICON_PNG = makeFaviconPng();
const FAVICON = "data:image/png;base64," + FAVICON_PNG.toString("base64");

// ---------- Werbe-/Tracking-Domains (werden sofort blockiert) ----------
const TRACKERS = [
  "google-analytics.com", "googletagmanager.com", "googletagservices.com", "googlesyndication.com", "doubleclick.net",
  "googleadservices.com", "adservice.google.com", "imasdk.googleapis.com", "2mdn.net", "facebook.net", "hotjar.com", "hotjar.io",
  "segment.io", "segment.com", "mixpanel.com", "amplitude.com", "clarity.ms", "scorecardresearch.com", "quantserve.com",
  "quantcount.com", "adnxs.com", "criteo.com", "criteo.net", "taboola.com", "outbrain.com", "amazon-adsystem.com",
  "adsrvr.org", "rubiconproject.com", "pubmatic.com", "openx.net", "casalemedia.com", "moatads.com", "adform.net",
  "smartadserver.com", "indexww.com", "bidswitch.net", "demdex.net", "krxd.net", "bluekai.com", "everesttech.net",
  "nr-data.net", "fullstory.com", "mouseflow.com", "crazyegg.com", "appsflyer.com", "adjust.com", "branch.io",
  "adinplay.com", "advertising.com", "yieldmo.com", "sharethrough.com", "33across.com", "lijit.com", "sovrn.com",
  "contextweb.com", "gumgum.com", "teads.tv", "media.net", "tiktok.com/analytics", "analytics.tiktok.com", "ads-twitter.com",
  "licdn.com/analytics", "snap.licdn.com", "bat.bing.com", "stats.g.doubleclick.net", "trafficjunky.net", "exoclick.com",
];
const TRACKER_HOSTS = TRACKERS.filter((d) => !d.includes("/"));
// Werbe-SDKs, die Spieleportale zum Starten brauchen (Google IMA/GPT). Mit BLOCK_AD_SDK=1 wieder blockieren.
const AD_SDK = ["doubleclick.net", "googlesyndication.com", "googletagservices.com", "imasdk.googleapis.com", "2mdn.net", "adservice.google.com", "googleadservices.com"];
const AD_SDK_OK = process.env.BLOCK_AD_SDK !== "1";
const isAdSdk = (host) => AD_SDK.some((d) => host === d || host.endsWith("." + d));
const isTracker = (host) => !ALLOW_TRACKERS && !(AD_SDK_OK && isAdSdk(host)) && TRACKER_HOSTS.some((d) => host === d || host.endsWith("." + d));

const TRACK_PARAMS = /^(utm_[a-z0-9_]+|fbclid|gclid|gclsrc|dclid|msclkid|yclid|twclid|ttclid|igshid|mc_eid|mc_cid|_ga|_gl|vero_id|s_kwcid|ef_id|wickedid)$/i;
function stripTracking(u) {
  const bad = [...u.searchParams.keys()].filter((k) => TRACK_PARAMS.test(k));
  for (const k of bad) u.searchParams.delete(k);
}

// ---------- Sicherheit ----------
function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split(".").map(Number);
    return (
      a === 0 || a === 10 || a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127) ||
      a >= 224
    );
  }
  const l = ip.toLowerCase();
  return l === "::1" || l === "::" || l.startsWith("fc") || l.startsWith("fd") || l.startsWith("fe80") || l.startsWith("::ffff:");
}

async function assertPublicHost(hostname) {
  if (ALLOW_PRIVATE) return;
  const addrs = await dns.lookup(hostname, { all: true });
  if (!addrs.length || addrs.some((a) => isPrivateIp(a.address))) {
    throw new Error("Zugriff auf interne Adressen ist nicht erlaubt.");
  }
}

const sha = (s) => crypto.createHash("sha256").update(s).digest();
function authorized(req) {
  if (!PASSWORD) return true;
  const h = req.headers.authorization || "";
  if (!h.startsWith("Basic ")) return false;
  const pass = Buffer.from(h.slice(6), "base64").toString().split(":").slice(1).join(":");
  return crypto.timingSafeEqual(sha(pass), sha(PASSWORD));
}

// Einfache Mengenbegrenzung pro IP (nur im Arbeitsspeicher, 1 Minute, nie protokolliert)
const buckets = new Map();
function limited(req) {
  const ip = (req.headers["x-forwarded-for"] || "").split(",")[0].trim() || req.socket.remoteAddress || "?";
  const now = Date.now();
  let b = buckets.get(ip);
  if (!b || now - b.t > 60000) { b = { n: 0, t: now }; buckets.set(ip, b); }
  return ++b.n > RATE;
}

function normalizeInput(raw) {
  let u = (raw || "").trim();
  if (!u) throw new Error("Keine URL angegeben.");
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(u)) u = "https://" + u;
  const url = new URL(u);
  if (!["http:", "https:"].includes(url.protocol)) throw new Error("Nur http/https erlaubt.");
  return url;
}

const SEARCH = {
  ddg: "https://duckduckgo.com/html/?q=",
  google: "https://www.google.com/search?q=",
  bing: "https://www.bing.com/search?q=",
  brave: "https://search.brave.com/search?q=",
  startpage: "https://www.startpage.com/do/search?q=",
  ecosia: "https://www.ecosia.org/search?q=",
};
// Einstellungen aus dem Cookie hhh_cfg (setzt das Einstellungsmenü); nur bekannte Werte werden übernommen
// Adress-Tarnung: Skripte bestimmter Seiten sehen location.hostname/host/origin/href der ECHTEN Seite statt der Proxy-Adresse
// (Spiele prüfen oft "läuft das auf crazygames.com?"). Einstellung fix: "games" (Standard), "all", "off".
const FIX_HOSTS = /(^|\.)(crazygames\.com|poki\.com|poki-gdn\.com|gamedistribution\.com|y8\.com|kongregate\.com|armorgames\.com|miniclip\.com|newgrounds\.com|ngfiles\.com|itch\.io|itch\.zone|gamemonetize\.com|coolmathgames\.com|silvergames\.com|kiz10\.com|addictinggames\.com|geforcenow\.com|nvidia\.com|nvidiagrid\.net)$/i;
// Streaming-Dienste (GeForce NOW) laufen über WebRTC: dort wird es automatisch erlaubt, überall sonst bleibt es aus (Einstellung "WebRTC erlauben" gilt für alle Seiten).
const RTC_HOSTS = /(^|\.)(geforcenow\.com|nvidia\.com|nvidiagrid\.net|nvidia\.cn)$/i;
// CrazyGames-SDK v3 funktioniert laut CrazyGames nur auf crazygames.com/localhost (sonst "disabled", jeder Aufruf wirft einen Fehler).
// Darum liefert der Proxy eine Attrappe: init() klappt, Werbung ist sofort "fertig", Speicherstände liegen im Browser.
function cgStub() {
  var noop = function () {};
  var P = function (v) { return Promise.resolve(v); };
  var pre = "__cgdata:";
  var SDK = {
    environment: "crazygames",
    init: function () { return P(); },
    game: {
      gameplayStart: noop, gameplayStop: noop, loadingStart: noop, loadingStop: noop, happytime: noop,
      isInstantMultiplayer: false,
      settings: { disableChat: false, muteAudio: false },
      addSettingsChangeListener: noop, removeSettingsChangeListener: noop,
      inviteLink: function () { return ""; }, showInviteButton: function () { return ""; }, hideInviteButton: noop,
      getInviteParam: function () { return null; },
    },
    ad: {
      requestAd: function (type, cb) {
        cb = cb || {};
        setTimeout(function () {
          try { if (cb.adStarted) cb.adStarted(); } catch (e) {}
          setTimeout(function () { try { if (cb.adFinished) cb.adFinished(); } catch (e) {} }, 0);
        }, 0);
      },
      hasAdblock: function () { return P(false); },
      prefetchAd: noop,
    },
    banner: {
      requestBanner: function () { return P(); }, requestResponsiveBanner: function () { return P(); },
      clearBanner: noop, clearAllBanners: noop,
    },
    user: {
      isUserAccountAvailable: false,
      systemInfo: { countryCode: "US", locale: "en-US", browser: { name: "Chrome", version: "124" }, os: { name: "Windows", version: "10" }, device: { type: "desktop" } },
      getUser: function () { return P(null); }, getUserToken: function () { return P(""); },
      showAuthPrompt: function () { return P(null); }, showAccountLinkPrompt: function () { return P(null); },
      addAuthListener: noop, removeAuthListener: noop,
    },
    data: {
      getItem: function (k) { try { return localStorage.getItem(pre + k); } catch (e) { return null; } },
      setItem: function (k, v) { try { localStorage.setItem(pre + k, String(v)); } catch (e) {} },
      removeItem: function (k) { try { localStorage.removeItem(pre + k); } catch (e) {} },
      clear: function () {
        try {
          var ks = [], i, k;
          for (i = 0; i < localStorage.length; i++) { k = localStorage.key(i); if (k && k.indexOf(pre) === 0) ks.push(k); }
          ks.forEach(function (x) { localStorage.removeItem(x); });
        } catch (e) {}
      },
    },
    analytics: { trackOrder: noop },
  };
  window.CrazyGames = window.CrazyGames || {};
  window.CrazyGames.SDK = SDK;
}
const CG_STUB = "(" + cgStub.toString() + ")();\n";
const locFix = (host, cfg) => (cfg.fix === "off" ? false : cfg.fix === "all" ? true : FIX_HOSTS.test(host));
const LOC_RE = /(?<![\w$.])(?:(?:window|self|globalThis|document)\s*\.\s*)?location\s*\.\s*(hostname|host|origin)\b(?!\s*(?:=(?!=)|\+=))/g;
const HREF_RE = /(?<![\w$.])(?:(?:window|self|globalThis|document)\s*\.\s*)?location\s*\.\s*href\b/g;
const ASSIGN_RE = /(?<![\w$.])(?:window|self|globalThis|document)\s*\.\s*location\s*=(?!=)/g;
const CALL_RE = /(?<![\w$.])(?:(?:window|self|globalThis|document)\s*\.\s*)?location\s*\.\s*(assign|replace)\s*\(/g;
const LOCX = "(globalThis.__hhhLoc||location)";
const fixLoc = (js) => {
  if (js.indexOf("location") < 0) return js;
  return js.replace(LOC_RE, LOCX + ".$1").replace(HREF_RE, LOCX + ".href").replace(ASSIGN_RE, LOCX + ".href=").replace(CALL_RE, LOCX + ".$1(");
};
// OAuth & Co.: Adressen, die auf den Proxy selbst zeigen (z. B. redirect_uri), werden auf die echte Adresse der Seite umgeschrieben,
// sonst lehnt der Login-Server sie ab ("invalid redirect_uri").
function realOriginOf(req, cookies) {
  try { const m = PROXY_PATH_RE.exec(new URL(req.headers.referer || "").pathname); if (m) return validOrigin(`${m[1]}://${m[2]}`); } catch {}
  try { if (cookies.hhh_t) return validOrigin(decodeURIComponent(cookies.hhh_t)); } catch {}
  return null;
}
const OAUTH_KEYS = ["redirect_uri", "redirect_url", "post_logout_redirect_uri", "return_to", "returnTo", "callback_url", "redirectUri", "redirect"];
function fixOauth(target, req, cookies) {
  const ph = String(req.headers.host || "");
  if (!ph) return;
  for (const k of OAUTH_KEYS) {
    const v = target.searchParams.get(k);
    if (!v || !v.includes(ph)) continue;
    try {
      const ru = new URL(v);
      if (ru.host !== ph) continue;
      const pm = PROXY_PATH_RE.exec(ru.pathname + ru.search);
      let real = null;
      if (pm) real = `${pm[1]}://${pm[2]}${pm[3] || "/"}${pm[4] || ""}`;
      else { const ro = realOriginOf(req, cookies); if (ro) real = ro + ru.pathname + ru.search; }
      if (real) target.searchParams.set(k, real);
    } catch {}
  }
}
function readCfg(raw) {
  let j = {};
  try { j = JSON.parse(decodeURIComponent(raw || "")) || {}; } catch {}
  const o = {};
  if (typeof j.se === "string" && SEARCH[j.se]) o.se = j.se;
  if (j.start === "home") o.start = "home";
  if (j.hist === false) o.hist = false;
  if (j.trk === false) o.trk = false;
  if (j.params === false) o.params = false;
  if (typeof j.rtc === "boolean") o.rtc = j.rtc;
  if (j.js === false) o.js = false;
  if (j.fix === "all" || j.fix === "off") o.fix = j.fix;
  if (j.sdk === false) o.sdk = false;
  const z = Number(j.zoom);
  if (z >= 50 && z <= 200) o.zoom = Math.round(z);
  if (typeof j.lang === "string" && /^[a-z]{2}(-[A-Za-z]{2})?$/.test(j.lang)) o.lang = j.lang;
  return o;
}
function resolveQuery(q, se) {
  q = (q || "").trim();
  if (!q) return null;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(q)) return q;
  if (!/\s/.test(q) && /^[^\s/]+\.[a-z]{2,}(:\d+)?([/?#].*)?$/i.test(q)) return "https://" + q;
  return (SEARCH[se] || SEARCH.ddg) + encodeURIComponent(q);
}

// ---------- Cookies ----------
// Browser ↔ Proxy: nur hhh_sid (Sitzung) und hhh_t (zuletzt geöffnete Seite). Beides Sitzungs-Cookies.
// Proxy ↔ Zielseiten: eigener Cookie-Speicher im Arbeitsspeicher; nach 2 h Inaktivität gelöscht.
function parseCookies(h) {
  const o = {};
  (h || "").split(/;\s*/).forEach((p) => {
    const i = p.indexOf("=");
    if (i > 0) o[p.slice(0, i)] = p.slice(i + 1);
  });
  return o;
}
function cookieStr(req, name, value, maxAge) {
  const secure = req.socket.encrypted || req.headers["x-forwarded-proto"] === "https";
  return `${name}=${value}; Path=/; HttpOnly; SameSite=Lax${maxAge != null ? `; Max-Age=${maxAge}` : ""}${secure ? "; Secure" : ""}`;
}

const SESSIONS = new Map();
function getSession(id) {
  let s = id && SESSIONS.get(id);
  if (!s) s = { id: crypto.randomBytes(16).toString("hex"), jar: [], t: 0, nav: new Map() };
  s.t = Date.now();
  SESSIONS.delete(s.id);
  SESSIONS.set(s.id, s);
  while (SESSIONS.size > 1000) SESSIONS.delete(SESSIONS.keys().next().value);
  return s;
}
setInterval(() => {
  const now = Date.now();
  for (const [k, s] of SESSIONS) if (now - s.t > 2 * 3600 * 1000) SESSIONS.delete(k);
  for (const [k, b] of buckets) if (now - b.t > 60000) buckets.delete(k);
}, 60000).unref();

const hostMatch = (host, c) => (c.hostOnly ? host === c.domain : host === c.domain || host.endsWith("." + c.domain));
// fromJs: Cookie kam von document.cookie der Seite (darf keine HttpOnly-Cookies überschreiben, kann selbst nie HttpOnly sein)
function storeCookies(sess, host, list, fromJs) {
  for (const sc of list) {
    const [nv, ...attrs] = sc.split(";");
    const i = nv.indexOf("=");
    if (i <= 0) continue;
    const c = { name: nv.slice(0, i).trim(), value: nv.slice(i + 1).trim(), domain: host.toLowerCase(), hostOnly: true, path: "/", expires: null, secure: false, httpOnly: false };
    for (const a of attrs) {
      const [k, ...v] = a.trim().split("=");
      const key = k.toLowerCase();
      const val = v.join("=").trim();
      if (key === "domain" && val) { c.domain = val.replace(/^\./, "").toLowerCase(); c.hostOnly = false; }
      else if (key === "path" && val.startsWith("/")) c.path = val;
      else if (key === "max-age") { const n = parseInt(val, 10); if (!isNaN(n)) c.expires = Date.now() + n * 1000; }
      else if (key === "expires" && c.expires === null) { const d = Date.parse(val); if (!isNaN(d)) c.expires = d; }
      else if (key === "secure") c.secure = true;
      else if (key === "httponly" && !fromJs) c.httpOnly = true;
    }
    if (!c.hostOnly && !(host === c.domain || host.endsWith("." + c.domain))) continue;
    if (fromJs && sess.jar.some((x) => x.httpOnly && x.name === c.name && x.domain === c.domain && x.path === c.path)) continue;
    sess.jar = sess.jar.filter((x) => !(x.name === c.name && x.domain === c.domain && x.path === c.path));
    if (c.expires !== null && c.expires <= Date.now()) continue;
    sess.jar.push(c);
  }
  if (sess.jar.length > 1000) sess.jar.splice(0, sess.jar.length - 1000);
}
// jsOnly: nur Cookies, die auch document.cookie sehen dürfte (ohne HttpOnly)
function cookieHeader(sess, url, jsOnly) {
  const now = Date.now();
  return sess.jar
    .filter((c) => (c.expires === null || c.expires > now) && hostMatch(url.hostname, c) && url.pathname.startsWith(c.path) && (!c.secure || url.protocol === "https:") && !(jsOnly && c.httpOnly))
    .map((c) => `${c.name}=${c.value}`)
    .join("; ");
}
const getSetCookie = (h) => (typeof h.getSetCookie === "function" ? h.getSetCookie() : []);

// ---------- Umschreiben ----------
function toProxy(v, base) {
  v = decodeEntities(String(v)).trim();
  if (!v || /^(#|data:|javascript:|mailto:|tel:|blob:|about:)/i.test(v)) return null;
  try {
    const u = new URL(v, base);
    return /^https?:$/.test(u.protocol) ? proxify(u.href) : null;
  } catch {
    return null;
  }
}

function rewriteCss(css, base) {
  const enc = (p) => p.replace(/['()]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase());
  css = css.replace(
    /url\(\s*(?:&quot;|&#39;|["'])?([^"')\s][^"')]*?)(?:&quot;|&#39;|["'])?\s*\)/gi,
    (m, v) => {
      const p = toProxy(v, base);
      return p ? `url(${enc(p)})` : m;
    }
  );
  css = css.replace(/@import\s+(["'])([^"']+)\1/gi, (m, q, v) => {
    const p = toProxy(v, base);
    return p ? `@import "${p}"` : m;
  });
  return css;
}

// === Läuft im Browser der Zielseite (auch in iframes) ===
function shimMain(B, SPOOF, NAME, WEBRTC, CK0, UA0, LANG) {
  var ORIGIN = location.origin;
  var REAL = new URL(B);
  var isTop = window.top === window.self;
  var spoof = SPOOF && isTop;
  var PROXIED = /^\/p\/https?\/[^\/?#]+/;
  var RAWFETCH = window.fetch ? window.fetch.bind(window) : null; // unverändertes fetch (für /__cookie)
  window.__hhhOrigin = REAL.origin;
  window.__hhhURL = B;
  try {
    window.__hhhLoc = {
      hostname: REAL.hostname, host: REAL.host, origin: REAL.origin,
      set href(v) { try { location.href = px(v); } catch (e) {} },
      assign: function (u) { location.assign(px(u)); },
      replace: function (u) { location.replace(px(u)); },
      reload: function () { location.reload(); },
      get href() { var m = /^\/p\/(https?)\/([^\/?#]+)(.*)$/.exec(location.pathname + location.search); return (m ? m[1] + "://" + m[2] + m[3] : REAL.origin + location.pathname + location.search) + location.hash; },
    };
  } catch (e) {}

  if (isTop) {
    try { window.name = "__hhh:" + REAL.origin; } catch (e) {}
    if (spoof) {
      try { history.replaceState(history.state, "", REAL.pathname + REAL.search + location.hash); } catch (e) {}
    }
    try {
      Object.defineProperty(Document.prototype, "title", {
        get: function () { return NAME; },
        set: function () {},
        configurable: true,
      });
    } catch (e) {}
  }

  // --- Privatsphäre: keine IP-/Geräte-/Standortdaten an Zielseiten ---
  if (!WEBRTC) {
    ["RTCPeerConnection", "webkitRTCPeerConnection", "RTCSessionDescription", "RTCIceCandidate"].forEach(function (k) {
      try { Object.defineProperty(window, k, { value: undefined, configurable: true, writable: true }); } catch (e) {}
    });
  }
  try {
    if (navigator.geolocation) {
      navigator.geolocation.getCurrentPosition = function (ok, err) { if (err) err({ code: 1, message: "Denied" }); };
      navigator.geolocation.watchPosition = function (ok, err) { if (err) err({ code: 1, message: "Denied" }); return 0; };
    }
    if (navigator.mediaDevices) {
      navigator.mediaDevices.getUserMedia = function () { return Promise.reject(new DOMException("Denied", "NotAllowedError")); };
      navigator.mediaDevices.enumerateDevices = function () { return Promise.resolve([]); };
    }
    if ("getBattery" in navigator) Object.defineProperty(Navigator.prototype, "getBattery", { value: undefined, configurable: true });
    Object.defineProperty(Navigator.prototype, "language", { get: function () { return LANG || "en-US"; }, configurable: true });
    var LANGS = Object.freeze(LANG ? [LANG, LANG.split("-")[0]] : ["en-US", "en"]);
    try {
      if (UA0) {
        var uaV = (/Chrome\/(\d+)/.exec(UA0) || [])[1] || "124";
        var uaD = function (k, v) { Object.defineProperty(Navigator.prototype, k, { get: function () { return v; }, configurable: true }); };
        uaD("userAgent", UA0);
        uaD("appVersion", UA0.replace(/^Mozilla\//, ""));
        uaD("platform", "Win32");
        uaD("vendor", "Google Inc.");
        var uaB = [{ brand: "Chromium", version: uaV }, { brand: "Google Chrome", version: uaV }, { brand: "Not-A.Brand", version: "99" }];
        uaD("userAgentData", {
          brands: uaB, mobile: false, platform: "Windows",
          getHighEntropyValues: function () { return Promise.resolve({ brands: uaB, mobile: false, platform: "Windows", platformVersion: "10.0.0", architecture: "x86", bitness: "64", model: "", uaFullVersion: uaV + ".0.0.0" }); },
          toJSON: function () { return { brands: uaB, mobile: false, platform: "Windows" }; },
        });
      }
    } catch (e2) {}
    Object.defineProperty(Navigator.prototype, "languages", { get: function () { return LANGS; }, configurable: true });
  } catch (e) {}

  function base() { return spoof ? REAL.origin + location.pathname + location.search : B; }

  function px(u) {
    try {
      if (u == null) return u;
      u = String(u).trim();
      if (!u || /^(data:|blob:|javascript:|mailto:|tel:|about:|#)/i.test(u)) return u;
      if (PROXIED.test(u)) return u;
      if (/^https?:\/\//i.test(u)) {
        var x = new URL(u);
        if (x.origin === ORIGIN) {
          if (PROXIED.test(x.pathname)) return x.pathname + x.search + x.hash;
          u = x.pathname + x.search + x.hash;
        }
      }
      var a = new URL(u, base());
      if (!/^https?:$/.test(a.protocol)) return u;
      return "/p/" + a.protocol.slice(0, -1) + "/" + a.host + a.pathname + a.search + a.hash;
    } catch (e) {
      return u;
    }
  }
  function unpx(u) {
    var m = /^\/p\/(https?)\/([^\/?#]+)(.*)$/.exec(u);
    return m ? m[1] + "://" + m[2] + m[3] : null;
  }
  function pxSrcset(v) {
    return String(v).replace(/(\S+)(\s+[\d.]+[wx])?(\s*,\s*|\s*$)/g, function (m, u, d, s) {
      return px(u) + (d || "") + (s ? ", " : "");
    });
  }
  // Für Fehlermeldungen: Proxy-Adresse zurück in die echte Adresse übersetzen
  function real(u) {
    try {
      u = String(u);
      if (/^https?:\/\//i.test(u)) {
        var x = new URL(u);
        if (x.origin === ORIGIN) u = x.pathname + x.search;
      }
      return unpx(u) || u;
    } catch (e) { return String(u); }
  }

  // --- Fehlerprotokoll (für den Konsolen-Button): sammelt Fehler aus allen Frames im obersten Fenster ---
  var T = null;
  try { T = window.top; void T.document; } catch (e) { T = null; }
  // dup=true: Meldung stammt aus console/error-Ereignis, die Eruda im obersten Fenster ohnehin selbst anzeigt
  function rep(level, args, dup) {
    try {
      if (!T) return;
      var now = Date.now();
      if (now - (rep.t || 0) > 1000) { rep.t = now; rep.n = 0; }
      if (++rep.n > 30) return; // max. 30 Meldungen/s, sonst kostet das Protokollieren selbst Bildrate
      if (dup && isTop && T.__hhhLive) return;
      var e = { t: Date.now(), l: level, f: isTop ? "" : REAL.host, a: [] };
      for (var i = 0; i < args.length; i++) {
        var v = args[i];
        try { e.a.push(v instanceof Error ? ((v.name || "Error") + ": " + v.message + "\n" + (v.stack || "")) : (v && typeof v === "object" ? (v.message ? (v.name || "Error") + ": " + v.message + "\n" + (v.stack || "") : JSON.stringify(v)) : String(v))); }
        catch (x) { try { e.a.push(String(v)); } catch (y) { e.a.push("[?]"); } }
      }
      var b = T.__hhhBuf || (T.__hhhBuf = []);
      b.push(e);
      if (b.length > 400) b.shift();
      if (T.__hhhLive) T.__hhhLive(e);
    } catch (x) {}
  }
  // Diagnose: schlägt ein Skript/Stylesheet fehl, wird es einmal erneut abgefragt und der HTTP-Status in der Konsole gezeigt
  var PROBES = 0;
  function probe(t) {
    try {
      if (!RAWFETCH || PROBES >= 12 || !/^(SCRIPT|LINK)$/.test(t.tagName)) return;
      var u = t.src || t.href;
      if (!u) return;
      PROBES++;
      RAWFETCH(px(u), { credentials: "same-origin" }).then(
        function (r) {
          var ct = r.headers.get("content-type") || "?";
          r.text().then(
            function (tx) { rep("warn", ["→ HTTP " + r.status + (r.headers.get("x-hhh-blocked") ? " (vom Proxy blockiert)" : "") + " · " + ct + " · " + tx.length + " Zeichen · Anfang: " + tx.slice(0, 70).replace(/\s+/g, " ") + " · " + real(u)]); },
            function () { rep("warn", ["→ HTTP " + r.status + " · " + ct + " · Inhalt unvollständig (Verbindung abgebrochen) · " + real(u)]); }
          );
        },
        function (x) { rep("warn", ["→ Netzwerkfehler beim erneuten Abruf: " + real(u) + " – " + x]); }
      );
    } catch (x) {}
  }
  ["error", "warn"].forEach(function (m) {
    var o = console[m];
    if (!o) return;
    console[m] = function () {
      try { rep(m, arguments, true); } catch (e) {}
      return o.apply(this, arguments);
    };
  });
  window.addEventListener("error", function (e) {
    try {
      var t = e.target;
      if (t && t !== window && t.tagName) { rep("error", ["Laden fehlgeschlagen: <" + t.tagName.toLowerCase() + "> " + real(t.src || t.href || "")], true); probe(t); }
      else rep("error", [(e.message || "Fehler") + (e.filename ? " (" + real(e.filename) + ":" + e.lineno + ")" : "")], true);
    } catch (x) {}
  }, true);
  window.addEventListener("unhandledrejection", function (e) {
    try { rep("error", ["Unbehandelte Promise-Ablehnung:", e.reason], true); } catch (x) {}
  });

  // --- document.cookie: Cookies der Seite mit dem Proxy abgleichen ---
  var CK = {}, ckT = Date.now(), XOPEN = XMLHttpRequest.prototype.open;
  function ckParse(s) {
    var o = {};
    String(s || "").split(/;\s*/).forEach(function (p) { var i = p.indexOf("="); if (i > 0) o[p.slice(0, i)] = p.slice(i + 1); });
    return o;
  }
  var ckBusy = false, ckGen = 0;
  function ckSync() {
    if (ckBusy || Date.now() - ckT < 1000) return;
    ckT = Date.now(); ckBusy = true;
    var gen = ckGen;
    try {
      var x = new XMLHttpRequest();
      XOPEN.call(x, "GET", "/__cookie?u=" + encodeURIComponent(base()), true); // asynchron: blockiert nie das Bild
      x.onload = function () { ckBusy = false; if (x.status === 200 && gen === ckGen) CK = ckParse(x.responseText); };
      x.onerror = x.onabort = function () { ckBusy = false; };
      x.send();
    } catch (e) { ckBusy = false; }
  }
  String(CK0 || "").split(/;\s*/).forEach(function (p) {
    var i = p.indexOf("=");
    if (i > 0) CK[p.slice(0, i)] = p.slice(i + 1);
  });
  try {
    if (Object.getOwnPropertyDescriptor(Document.prototype, "cookie")) {
      Object.defineProperty(Document.prototype, "cookie", {
        configurable: true,
        get: function () { ckSync(); var o = []; for (var k in CK) o.push(k + "=" + CK[k]); return o.join("; "); },
        set: function (v) {
          try {
            v = String(v);
            var nv = v.split(";")[0], i = nv.indexOf("=");
            var name = i > 0 ? nv.slice(0, i).trim() : "", val = i > 0 ? nv.slice(i + 1).trim() : nv.trim();
            var ma = /max-age\s*=\s*(-?\d+)/i.exec(v), ex = /expires\s*=\s*([^;]+)/i.exec(v);
            var gone = (ma && parseInt(ma[1], 10) <= 0) || (!ma && ex && Date.parse(ex[1]) <= Date.now());
            if (gone) delete CK[name]; else CK[name] = val;
            ckT = Date.now();
            ckGen++;
            if (RAWFETCH) {
              RAWFETCH("/__cookie", { method: "POST", body: JSON.stringify({ u: B, c: v }), keepalive: true, credentials: "same-origin", headers: { "content-type": "text/plain" } }).catch(function () {});
            }
          } catch (e) {}
        },
      });
    }
  } catch (e) {}

  // --- Speicher: localStorage/sessionStorage pro Zielseite getrennt (sonst überschreiben sich Logins verschiedener Seiten) ---
  try {
    var NSP = "\u0001" + REAL.origin + "\u0001";
    var nsMake = function (st) {
      var keys = function () {
        var o = [];
        for (var i = 0; i < st.length; i++) { var k = st.key(i); if (k && k.indexOf(NSP) === 0) o.push(k.slice(NSP.length)); }
        return o;
      };
      var api = {
        getItem: function (k) { return st.getItem(NSP + k); },
        setItem: function (k, v) { st.setItem(NSP + k, v); },
        removeItem: function (k) { st.removeItem(NSP + k); },
        clear: function () { keys().forEach(function (k) { st.removeItem(NSP + k); }); },
        key: function (i) { var a = keys(); return a[i] === undefined ? null : a[i]; },
      };
      return new Proxy(api, {
        get: function (t, p) {
          if (p === "length") return keys().length;
          if (p in t) return t[p];
          if (typeof p === "string") { var v = st.getItem(NSP + p); return v === null ? undefined : v; }
        },
        set: function (t, p, v) { st.setItem(NSP + String(p), String(v)); return true; },
        deleteProperty: function (t, p) { st.removeItem(NSP + String(p)); return true; },
        has: function (t, p) { return p in t || (typeof p === "string" && st.getItem(NSP + p) !== null); },
        ownKeys: function () { return keys(); },
        getOwnPropertyDescriptor: function (t, p) {
          if (typeof p === "string" && st.getItem(NSP + p) !== null) return { value: st.getItem(NSP + p), writable: true, enumerable: true, configurable: true };
        },
      });
    };
    var nLS = nsMake(window.localStorage), nSS = nsMake(window.sessionStorage);
    Object.defineProperty(window, "localStorage", { get: function () { return nLS; }, configurable: true });
    Object.defineProperty(window, "sessionStorage", { get: function () { return nSS; }, configurable: true });
  } catch (e) {}

  // --- Netzwerk ---
  if (window.fetch) {
    var of = window.fetch;
    window.fetch = function (i, o) {
      var self = this, shown = "", go = null;
      try {
        if (typeof i === "string" || i instanceof URL) { shown = real(i); i = px(i); }
        else if (i && i.url) {
          shown = real(i.url);
          var nu = px(i.url), rq = i;
          if (rq.method === "GET" || rq.method === "HEAD") i = new Request(nu, rq);
          else {
            go = rq.clone().arrayBuffer().then(function (b) {
              return of.call(self, new Request(nu, { method: rq.method, headers: rq.headers, body: b.byteLength ? b : undefined, credentials: rq.credentials, cache: rq.cache, redirect: rq.redirect, signal: rq.signal }), o);
            });
          }
        }
      } catch (e) {}
      var p = go || of.call(self, i, o);
      return p.then(function (r) {
        try {
          if (r.headers.get("x-hhh-blocked")) rep("warn", ["Vom Proxy blockiert (Werbung/Tracker): " + shown]);
          else if (r.status >= 400) rep("warn", ["HTTP " + r.status + ": " + shown]);
        } catch (e) {}
        return r;
      }, function (err) {
        rep("error", ["fetch fehlgeschlagen: " + shown + " – " + err]);
        throw err;
      });
    };
  }
  var xo = XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open = function (m, u) {
    var shown = "";
    try { shown = real(u); } catch (e) {}
    arguments[1] = px(u);
    try {
      this.addEventListener("loadend", function () {
        try {
          if (this.status === 0) rep("error", ["XHR fehlgeschlagen: " + m + " " + shown]);
          else if (this.getResponseHeader("x-hhh-blocked")) rep("warn", ["Vom Proxy blockiert (Werbung/Tracker): " + shown]);
          else if (this.status >= 400) rep("warn", ["HTTP " + this.status + ": " + shown]);
        } catch (e) {}
      });
    } catch (e) {}
    return xo.apply(this, arguments);
  };
  if (navigator.sendBeacon) {
    var sb = navigator.sendBeacon.bind(navigator);
    navigator.sendBeacon = function (u, d) { return sb(px(u), d); };
  }
  var wo = window.open;
  window.open = function (u) {
    arguments[0] = px(u);
    return wo.apply(window, arguments);
  };
  // Worker-Skripte werden mit ?__hhhw=1 markiert; der Server setzt dann einen kleinen Proxy-Vorspann davor,
  // damit auch fetch/XHR/importScripts/WebSocket innerhalb des Workers durch den Proxy laufen.
  function wpx(u) {
    var p = px(u);
    if (typeof p !== "string" || !PROXIED.test(p)) return p;
    var h = p.indexOf("#"), hash = "";
    if (h >= 0) { hash = p.slice(h); p = p.slice(0, h); }
    return p + (p.indexOf("?") < 0 ? "?" : "&") + "__hhhw=1" + hash;
  }
  if (window.Worker) {
    var OW = window.Worker;
    window.Worker = function (u, o) { return new OW(wpx(u), o); };
    window.Worker.prototype = OW.prototype;
  }
  if (window.SharedWorker) {
    var OSW = window.SharedWorker;
    window.SharedWorker = function (u, o) { return new OSW(wpx(u), o); };
    window.SharedWorker.prototype = OSW.prototype;
  }
  if (window.EventSource) {
    var OE = window.EventSource;
    window.EventSource = function (u, o) { return new OE(px(u), o); };
    window.EventSource.prototype = OE.prototype;
  }
  var OA = window.Audio;
  window.Audio = function (u) { var a = new OA(); if (u != null) a.src = px(u); return a; };
  window.Audio.prototype = OA.prototype;

  var OWS = window.WebSocket;
  if (OWS) {
    var PWS = function (u, p) {
      var a;
      try { a = new URL(u, base()); } catch (e) { return p === undefined ? new OWS(u) : new OWS(u, p); }
      var pu = (location.protocol === "https:" ? "wss:" : "ws:") + "//" + location.host + "/__ws?url=" + encodeURIComponent(a.href) + "&o=" + encodeURIComponent(REAL.origin);
      var wso = p === undefined ? new OWS(pu) : new OWS(pu, p);
      try {
        wso.addEventListener("close", function (ev) { if (ev.code !== 1000 && ev.code !== 1001) rep("warn", ["WebSocket geschlossen (Code " + ev.code + "): " + a.href]); });
        wso.addEventListener("error", function () { rep("error", ["WebSocket-Fehler: " + a.href]); });
      } catch (x) {}
      return wso;
      return p === undefined ? new OWS(pu) : new OWS(pu, p);
    };
    PWS.prototype = OWS.prototype;
    ["CONNECTING", "OPEN", "CLOSING", "CLOSED"].forEach(function (k) { PWS[k] = OWS[k]; });
    window.WebSocket = PWS;
  }

  var opm = window.postMessage;
  window.postMessage = function (m, a) {
    var args = [m];
    if (arguments.length > 1) {
      try {
        if (typeof a === "string") { if (a !== "*" && a !== "/") a = ORIGIN; }
        else if (a && typeof a === "object" && a.targetOrigin && a.targetOrigin !== "*" && a.targetOrigin !== "/") {
          a = Object.assign({}, a, { targetOrigin: ORIGIN });
        }
      } catch (e) {}
      args.push(a);
    }
    if (arguments.length > 2) args.push(arguments[2]);
    return opm.apply(this, args);
  };
  try {
    var od = Object.getOwnPropertyDescriptor(MessageEvent.prototype, "origin");
    Object.defineProperty(MessageEvent.prototype, "origin", {
      configurable: true,
      get: function () {
        var o = od.get.call(this);
        if (o !== ORIGIN) return o;
        try { var s = this.source; if (s && s.__hhhOrigin) return s.__hhhOrigin; } catch (e) {}
        return o;
      },
    });
  } catch (e) {}
  try {
    var rd = Object.getOwnPropertyDescriptor(Document.prototype, "referrer");
    Object.defineProperty(Document.prototype, "referrer", {
      configurable: true,
      get: function () {
        try { if (window.parent !== window && window.parent.__hhhURL) return window.parent.__hhhURL; } catch (e) {}
        return rd.get.call(this);
      },
    });
  } catch (e) {}

  var osa = Element.prototype.setAttribute;
  var URL_ATTRS = { src: 1, href: 1, poster: 1, action: 1, formaction: 1, "data-src": 1, "data-original": 1, "data-lazy-src": 1 };
  Element.prototype.setAttribute = function (n, v) {
    var l = String(n).toLowerCase();
    if (URL_ATTRS[l]) v = px(v);
    else if (l === "srcset" || l === "data-srcset") v = pxSrcset(v);
    return osa.call(this, n, v);
  };
  [
    [HTMLImageElement, "src"], [HTMLScriptElement, "src"], [HTMLLinkElement, "href"],
    [HTMLAnchorElement, "href"], [HTMLIFrameElement, "src"], [HTMLSourceElement, "src"],
    [HTMLMediaElement, "src"], [HTMLEmbedElement, "src"], [HTMLFormElement, "action"],
  ].forEach(function (p) {
    var d = Object.getOwnPropertyDescriptor(p[0].prototype, p[1]);
    if (!d || !d.set) return;
    Object.defineProperty(p[0].prototype, p[1], {
      get: d.get,
      set: function (v) { d.set.call(this, px(v)); },
      configurable: true,
      enumerable: d.enumerable,
    });
  });
  // Werbe-SDKs (Google IMA) prüfen, ob ihr Skript von einer Google-Adresse kommt: also die echte Adresse zeigen
  try {
    var ssd = Object.getOwnPropertyDescriptor(HTMLScriptElement.prototype, "src");
    if (ssd && ssd.get) {
      Object.defineProperty(HTMLScriptElement.prototype, "src", {
        get: function () { try { return real(ssd.get.call(this)); } catch (e) { return ssd.get.call(this); } },
        set: ssd.set, configurable: true, enumerable: ssd.enumerable,
      });
    }
    var oga = Element.prototype.getAttribute;
    Element.prototype.getAttribute = function (n) {
      var v = oga.apply(this, arguments);
      try { if (v && this.tagName === "SCRIPT" && String(n).toLowerCase() === "src") { var r = unpx(v); if (r) return r; } } catch (e) {}
      return v;
    };
  } catch (e) {}
  var ds = Object.getOwnPropertyDescriptor(HTMLImageElement.prototype, "srcset");
  if (ds && ds.set) {
    Object.defineProperty(HTMLImageElement.prototype, "srcset", {
      get: ds.get,
      set: function (v) { ds.set.call(this, pxSrcset(v)); },
      configurable: true,
    });
  }

  ["pushState", "replaceState"].forEach(function (m) {
    var o = history[m];
    history[m] = function (s, t, u) {
      try {
        if (u == null) return o.call(history, s, t);
        if (spoof) {
          var s2 = String(u);
          if (/^https?:\/\//i.test(s2)) {
            var x = new URL(s2);
            if (x.origin !== REAL.origin && x.origin !== ORIGIN) return o.call(history, s, t);
            s2 = x.pathname + x.search + x.hash;
          }
          if (PROXIED.test(s2)) {
            try { var ux = new URL(unpx(s2)); if (ux.origin === REAL.origin) s2 = ux.pathname + ux.search + ux.hash; } catch (e3) {}
          }
          return o.call(history, s, t, s2);
        }
        return o.call(history, s, t, px(u));
      } catch (e) {
        return o.call(history, s, t);
      }
    };
  });
  try {
    if (navigator.serviceWorker) {
      navigator.serviceWorker.register = function () { return Promise.reject(new Error("vom Proxy blockiert")); };
    }
  } catch (e) {}

  // __hhhNavFix: Weiterleitungen per JS (location.href = ..., top.location, ...) zurück in den Proxy holen
  try {
    if (window.navigation && navigation.addEventListener) {
      navigation.addEventListener("navigate", function (e) {
        try {
          if (e.navigationType === "reload" || e.navigationType === "traverse") return;
          if (e.hashChange || e.downloadRequest !== null || e.formData) return;
          if (e.destination.sameDocument || !e.cancelable) return;
          var d = new URL(e.destination.url);
          if (!/^https?:$/.test(d.protocol)) return;
          if (d.origin === ORIGIN && (PROXIED.test(d.pathname) || /^\/__/.test(d.pathname) || d.pathname === "/favicon.ico")) return;
          var t = px(d.href);
          if (!t || t === d.href) return;
          e.preventDefault();
          location.href = t;
        } catch (err) {}
      });
    }
  } catch (e) {}

  document.addEventListener("submit", function (e) {
    try {
      var f = e.target;
      if (e.defaultPrevented || !f || f.tagName !== "FORM") return;
      var act = f.getAttribute("action") || "";
      var real2 = unpx(act) || new URL(act || base(), base()).href;
      if ((f.method || "get").toLowerCase() === "post") {
        osa.call(f, "action", px(real2));
        return;
      }
      e.preventDefault();
      var u = new URL(real2);
      u.search = new URLSearchParams(new FormData(f)).toString();
      location.href = px(u.href);
    } catch (err) {}
  }, false);

  function fix(el) {
    if (!el || el.nodeType !== 1) return;
    if (el instanceof HTMLTitleElement && !el.hasAttribute("data-hhh")) { el.remove(); return; }
    if (el instanceof HTMLLinkElement && /icon|manifest/i.test(el.getAttribute("rel") || "") && !el.hasAttribute("data-hhh")) { el.remove(); return; }
    var list = [el].concat([].slice.call(el.querySelectorAll("[src],[href],[srcset],[poster],[data-src]")));
    list.forEach(function (n) {
      ["src", "href", "poster", "data-src"].forEach(function (a) {
        var v = oga ? oga.call(n, a) : n.getAttribute(a);
        if (v != null) { var p = px(v); if (p !== v) osa.call(n, a, p); }
      });
      var s = n.getAttribute("srcset");
      if (s) { var q = pxSrcset(s); if (q !== s) osa.call(n, "srcset", q); }
    });
  }
  new MutationObserver(function (ms) {
    ms.forEach(function (m) { m.addedNodes.forEach(fix); });
  }).observe(document.documentElement, { childList: true, subtree: true });
}
const SHIM_SRC = shimMain.toString();

// === Läuft IM Web Worker (wird vor das Worker-Skript gesetzt, B = echte Adresse des Worker-Skripts) ===
function workerMain(B) {
  var O = self.location.origin;
  var P = /^\/p\/https?\/[^\/?#]+/;
  function px(u) {
    try {
      u = String(u).trim();
      if (!u || /^(data:|blob:|about:|javascript:)/i.test(u)) return u;
      if (P.test(u)) return u;
      if (/^https?:\/\//i.test(u)) {
        var x = new URL(u);
        if (x.origin === O) {
          if (P.test(x.pathname)) return x.pathname + x.search + x.hash;
          u = x.pathname + x.search + x.hash;
        }
      }
      var a = new URL(u, B);
      if (!/^https?:$/.test(a.protocol)) return u;
      return "/p/" + a.protocol.slice(0, -1) + "/" + a.host + a.pathname + a.search + a.hash;
    } catch (e) {
      return u;
    }
  }
  if (self.fetch) {
    var of = self.fetch;
    self.fetch = function (i, o) {
      try {
        if (typeof i === "string" || i instanceof URL) i = px(i);
        else if (i && i.url) {
          var rq = i, nu = px(rq.url);
          if (rq.method === "GET" || rq.method === "HEAD") i = new Request(nu, rq);
          else {
            return rq.clone().arrayBuffer().then(function (b) {
              return of.call(self, new Request(nu, { method: rq.method, headers: rq.headers, body: b.byteLength ? b : undefined, credentials: rq.credentials }), o);
            });
          }
        }
      } catch (e) {}
      return of.call(self, i, o);
    };
  }
  if (self.XMLHttpRequest) {
    var xo = XMLHttpRequest.prototype.open;
    XMLHttpRequest.prototype.open = function (m, u) {
      arguments[1] = px(u);
      return xo.apply(this, arguments);
    };
  }
  if (typeof self.importScripts === "function") {
    var oi = self.importScripts;
    self.importScripts = function () {
      return oi.apply(self, [].map.call(arguments, px));
    };
  }
  if (self.WebSocket) {
    var OWS = self.WebSocket;
    var PWS = function (u, p) {
      var a;
      try { a = new URL(u, B); } catch (e) { return p === undefined ? new OWS(u) : new OWS(u, p); }
      var pu = (self.location.protocol === "https:" ? "wss:" : "ws:") + "//" + self.location.host + "/__ws?url=" + encodeURIComponent(a.href) + "&o=" + encodeURIComponent(new URL(B).origin);
      return p === undefined ? new OWS(pu) : new OWS(pu, p);
    };
    PWS.prototype = OWS.prototype;
    ["CONNECTING", "OPEN", "CLOSING", "CLOSED"].forEach(function (k) { PWS[k] = OWS[k]; });
    self.WebSocket = PWS;
  }
}
const WORKER_SRC = workerMain.toString();
const workerPrelude = (realUrl) => `(${WORKER_SRC})(${JSON.stringify(realUrl).replace(/</g, "\\u003c")});\n`;

// === Schlichte Leiste (nur im obersten Fenster) ===
function barMain(B) {
  if (window.top !== window.self) return;
  var CSS =
    "*{box-sizing:border-box;font-family:system-ui,-apple-system,'Segoe UI',Helvetica,Arial,sans-serif}" +
    ".wrap{pointer-events:auto;margin:8px;display:flex;align-items:stretch;gap:0;background:#1b1b1b;border:1px solid #4a4a4a;" +
    "color:#e6e6e6;max-width:calc(100vw - 16px);box-shadow:0 2px 10px rgba(0,0,0,.35)}" +
    "button{all:unset;cursor:pointer;width:34px;height:34px;display:grid;place-items:center;font-size:14px;color:#cfcfcf;flex:none}" +
    "button:hover{background:#333;color:#fff}" +
    "#dv{font-size:11px;font-weight:700;letter-spacing:-.04em}" +
    ".sep{width:1px;background:#4a4a4a;flex:none}" +
    ".brand{font-size:11px;font-weight:600;letter-spacing:.12em;text-transform:uppercase;padding:0 12px;display:flex;align-items:center;" +
    "cursor:pointer;white-space:nowrap;color:#bdbdbd}" +
    ".brand:hover{color:#fff}" +
    "input{border:0;outline:0;width:min(36vw,380px);min-width:80px;padding:0 12px;height:34px;background:#262626;font-size:13px;color:#eee;border-radius:0}" +
    "input:focus{background:#303030}" +
    ".mini{pointer-events:auto;margin:8px;width:34px;height:34px;background:#1b1b1b;border:1px solid #4a4a4a;color:#cfcfcf;font-size:14px}" +
    ".hide{display:none!important}" +
    "@media(max-width:560px){.brand{display:none}}";
  var HTML =
    '<div class="wrap" id="w">' +
    '<button id="b" title="Zurück">←</button><button id="f" title="Vor">→</button><button id="r" title="Neu laden">↻</button>' +
    '<span class="sep"></span><span class="brand" id="h" title="Startseite">Huss Huss Hub</span><span class="sep"></span>' +
    '<input id="u" spellcheck="false" autocomplete="off" placeholder="Suche oder Adresse">' +
    '<span class="sep"></span><button id="dv" title="Entwicklerkonsole (F12)">&lt;/&gt;</button><button id="fs" title="Vollbild">⛶</button><button id="x" title="Ausblenden">–</button></div>' +
    '<button class="mini hide" id="m" title="Leiste einblenden">⋯</button>';

  // Entwicklerkonsole: Eruda (kleine F12-Alternative für Handy/Tablet), wird erst beim ersten Klick geladen
  var dvOpen = false, dvLoading = false, dvReady = false;
  function LIVE(e) {
    try { console[e.l === "error" ? "error" : "warn"]((e.f ? "[" + e.f + "] " : "") + e.a.join(" ")); } catch (x) {}
  }
  function dvToggle() {
    if (dvLoading) return;
    if (dvReady && window.eruda) {
      if (dvOpen) { window.eruda.hide(); dvOpen = false; } else { window.eruda.show(); dvOpen = true; }
      return;
    }
    dvLoading = true;
    var s = document.createElement("script");
    s.src = "/p/https/cdn.jsdelivr.net/npm/eruda@3";
    s.onload = function () {
      try {
        window.eruda.init({ defaults: { displaySize: 55, transparency: 0.95, theme: "Dark" } });
        try { window.eruda._entryBtn.hide(); window.eruda._entryBtn.show = function () {}; } catch (e) {}
        window.__hhhLive = LIVE;
        (window.__hhhBuf || []).slice().forEach(LIVE);
        window.eruda.show();
        dvReady = true;
        dvOpen = true;
      } catch (e) { alert("Konsole konnte nicht gestartet werden: " + e); }
      dvLoading = false;
    };
    s.onerror = function () { dvLoading = false; alert("Konsole konnte nicht geladen werden."); };
    (document.head || document.documentElement).appendChild(s);
  }

  function mk() {
    if (document.getElementById("hhh-bar")) return;
    var host = document.createElement("div");
    host.id = "hhh-bar";
    host.style.cssText = "all:initial;position:fixed;top:0;left:0;right:0;z-index:2147483647;pointer-events:none;display:flex;justify-content:center;";
    var root = host.attachShadow({ mode: "open" });
    root.innerHTML = "<style>" + CSS + "</style>" + HTML;
    var $ = function (id) { return root.getElementById(id); };
    function realNow() {
      var m = /^\/p\/(https?)\/([^\/?#]+)(.*)$/.exec(location.pathname + location.search);
      if (m) return m[1] + "://" + m[2] + m[3] + location.hash;
      return (window.__hhhOrigin || new URL(B).origin) + location.pathname + location.search + location.hash;
    }
    function cur() {
      var m = /^(https?):\/\/([^\/?#]+)(.*)$/.exec(realNow());
      return m ? "/p/" + m[1] + "/" + m[2] + m[3] : "/__hub";
    }
    $("u").value = B;
    $("u").addEventListener("focus", function () { try { $("u").value = realNow(); } catch (e) {} });
    ["keydown", "keyup", "keypress"].forEach(function (ev) {
      $("u").addEventListener(ev, function (e) {
        e.stopPropagation();
        if (ev === "keydown" && e.key === "Enter") { location.href = "/__go?q=" + encodeURIComponent($("u").value); return; var fm = document.createElement("form"); fm.method = "post"; fm.setAttribute("action", "/__go"); var iq = document.createElement("input"); iq.type = "hidden"; iq.name = "q"; iq.value = $("u").value; fm.appendChild(iq); document.documentElement.appendChild(fm); fm.submit(); }
      });
    });
    $("b").onclick = function () { history.back(); };
    $("f").onclick = function () { history.forward(); };
    $("r").onclick = function () { location.replace(cur()); };
    $("h").onclick = function () { location.href = "/__hub"; };
    $("dv").onclick = dvToggle;
    $("fs").onclick = function () {
      var d = document;
      if (d.fullscreenElement) d.exitFullscreen();
      else if (d.documentElement.requestFullscreen) d.documentElement.requestFullscreen();
    };
    function setMin(v) {
      $("w").classList.toggle("hide", v);
      $("m").classList.toggle("hide", !v);
      host.style.justifyContent = v ? "flex-end" : "center";
      try { sessionStorage.setItem("hhh_min", v ? "1" : "0"); } catch (e) {}
    }
    $("x").onclick = function () { setMin(true); };
    $("m").onclick = function () { setMin(false); };
    try { if (sessionStorage.getItem("hhh_min") === "1") setMin(true); } catch (e) {}
    document.documentElement.appendChild(host);
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", mk);
  else mk();
}
const BAR_SRC = barMain.toString();

// Platzhalter für Skript-Inhalte (private Unicode-Zeichen, kommen in echtem HTML praktisch nie vor)
const PH_O = "\uE000", PH_C = "\uE001";

function rewriteHtml(html, base, topLevel, ck, o) {
  o = o || {};
  const NO_JS = process.env.NO_JS === "1" || o.js === false;
  const ALLOW_WEBRTC = o.rtc != null ? o.rtc : process.env.ALLOW_WEBRTC === "1" || RTC_HOSTS.test(new URL(base).hostname);
  const FIXLOC = !NO_JS && locFix(new URL(base).hostname, o);
  if (NO_JS) {
    html = html
      .replace(/<script(?:\s[^>]*)?>[\s\S]*?<\/script\s*>/gi, "")
      .replace(/\son[a-z]+\s*=\s*("[^"]*"|'[^']*')/gi, "");
  }

  // Inhalt von <script>-Blöcken wird NIE verändert (sonst werden Inline-Code/JSON zerstört)
  const bodies = [];
  html = html.replace(/(<script(?:\s[^>]*)?>)([\s\S]*?)(<\/script\s*>)/gi, (m, o, b, c) => {
    bodies.push(b);
    return o + PH_O + (bodies.length - 1) + PH_C + c;
  });

  html = html
    .replace(/<base\b[^>]*>/gi, "")
    .replace(/<meta[^>]+http-equiv=["']?content-security-policy["']?[^>]*>/gi, "")
    .replace(/<meta[^>]+name=["']?referrer["']?[^>]*>/gi, "")
    .replace(/<meta[^>]+name=["']?(?:msapplication-[a-z]+|application-name|apple-mobile-web-app-title)["']?[^>]*>/gi, "")
    .replace(/<title\b[^>]*>[\s\S]*?<\/title\s*>/i, "")
    .replace(/<link\b[^>]*\brel\s*=\s*["']?[^"'>]*(?:icon|manifest)[^>]*>/gi, "")
    .replace(/\s(?:integrity|nonce)\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)/gi, "");

  const ATTR = "href|src|poster|action|formaction|data-src|data-original|data-lazy-src|data-lazy|data-url|data-image";
  html = html.replace(
    new RegExp(`(\\s(?:${ATTR})\\s*=\\s*)(?:"([^"]*)"|'([^']*)'|([^\\s"'>]+))`, "gi"),
    (m, pre, d, s, n) => {
      const p = toProxy(d ?? s ?? n, base);
      return p ? `${pre}"${esc(p)}"` : m;
    }
  );
  html = html.replace(/(\s(?:srcset|data-srcset)\s*=\s*)(?:"([^"]*)"|'([^']*)')/gi, (m, pre, d, s) => {
    const out = decodeEntities(d ?? s).replace(/(\S+)(\s+[\d.]+[wx])?(\s*,\s*|\s*$)/g, (mm, u, desc, sep) => {
      return (toProxy(u, base) || u) + (desc || "") + (sep ? ", " : "");
    });
    return `${pre}"${esc(out)}"`;
  });
  html = html.replace(
    /(<meta[^>]+http-equiv=["']?refresh["']?[^>]*content=["'][^"']*?url=\s*['"]?)([^"'>]+)/i,
    (m, pre, v) => pre + (toProxy(v, base) || v)
  );
  html = rewriteCss(html, base);

  const j = JSON.stringify(base).replace(/</g, "\\u003c");
  const ckJ = JSON.stringify(ck || "").replace(/</g, "\\u003c");
  let inject = (SPOOF && !NO_JS && topLevel ? `<script>try{var u=new URL(${j});history.replaceState(history.state,"",u.pathname+u.search+location.hash);}catch(e){}</script>` : "") + `<title data-hhh>${NAME}</title><link rel="icon" type="image/png" data-hhh href="${FAVICON}"><link rel="shortcut icon" type="image/png" data-hhh href="${FAVICON}">`;
  if (!NO_JS) inject += `<script>(${SHIM_SRC})(${j},${SPOOF},${JSON.stringify(NAME)},${ALLOW_WEBRTC},${ckJ},${JSON.stringify(REAL_UA_HOSTS.test(new URL(base).hostname) ? "" : UA)},${JSON.stringify(o.lang || "en-US")});</script>`;
  if (topLevel && !NO_JS) inject += `<script>(${BAR_SRC})(${j});</script>`;

  if (topLevel && o.zoom && o.zoom !== 100) inject += `<style data-hhh>body{zoom:${o.zoom / 100}}</style>`;
  const headRe = /<head(?:\s[^>]*)?>/i;
  const htmlRe = /<html(?:\s[^>]*)?>/i;
  if (headRe.test(html)) html = html.replace(headRe, (m) => m + inject);
  else if (htmlRe.test(html)) html = html.replace(htmlRe, (m) => m + inject);
  else {
    const dm = /^\s*<!doctype[^>]*>/i.exec(html); // nie vor den Doctype schreiben (sonst Quirks-Modus)
    html = dm ? dm[0] + inject + html.slice(dm[0].length) : inject + html;
  }

  if (topLevel && NO_JS) {
    const pill = `<a href="/__hub" style="position:fixed;top:8px;left:8px;z-index:2147483647;background:#1b1b1b;border:1px solid #4a4a4a;color:#ddd;font:600 11px system-ui;letter-spacing:.12em;text-transform:uppercase;padding:9px 12px;text-decoration:none">← ${NAME}</a>`;
    const bodyRe = /<body(?:\s[^>]*)?>/i;
    html = bodyRe.test(html) ? html.replace(bodyRe, (m) => m + pill) : html + pill;
  }

  return html.replace(new RegExp(`${PH_O}(\\d+)${PH_C}`, "g"), (m, i) => (FIXLOC ? fixLoc(bodies[i]) : bodies[i]));
}

function decodeBuf(buf, type) {
  let cs = (/charset=["']?([\w-]+)/i.exec(type || "") || [])[1];
  if (!cs) cs = (/<meta[^>]+charset=["']?([\w-]+)/i.exec(buf.subarray(0, 2048).toString("latin1")) || [])[1];
  try { return new TextDecoder(cs || "utf-8").decode(buf); } catch { return buf.toString("utf8"); }
}

// ---------- Oberfläche (grau, eckig, ohne Schnörkel) ----------
const BASE_CSS = `
:root{color-scheme:light dark;--bg:#f3f3f3;--fg:#1a1a1a;--mut:#6d6d6d;--line:#cdcdcd;--card:#fff;--btn:#1a1a1a;--btnfg:#f3f3f3}
@media (prefers-color-scheme:dark){:root{--bg:#161616;--fg:#e8e8e8;--mut:#8c8c8c;--line:#3a3a3a;--card:#1e1e1e;--btn:#e8e8e8;--btnfg:#161616}}
:root[data-theme=light]{color-scheme:light;--bg:#f3f3f3;--fg:#1a1a1a;--mut:#6d6d6d;--line:#cdcdcd;--card:#fff;--btn:#1a1a1a;--btnfg:#f3f3f3}
:root[data-theme=dark]{color-scheme:dark;--bg:#161616;--fg:#e8e8e8;--mut:#8c8c8c;--line:#3a3a3a;--card:#1e1e1e;--btn:#e8e8e8;--btnfg:#161616}
*{box-sizing:border-box;border-radius:0}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:var(--bg);color:var(--fg);
font:15px/1.55 system-ui,-apple-system,"Segoe UI",Helvetica,Arial,sans-serif}
main{width:min(560px,90vw)}
h1{margin:0 0 26px;font-size:12px;font-weight:600;letter-spacing:.16em;text-transform:uppercase}
main{position:relative;z-index:1}
.bg{position:fixed;inset:0;overflow:hidden;pointer-events:none;z-index:0}
.bg .s{position:absolute;display:block;opacity:var(--o,.1);border:2px solid var(--fg);animation:hhhf 24s ease-in-out infinite alternate;will-change:transform}
.bg .c{border-radius:50%}
.bg .f{background:var(--fg);border-color:transparent}
.bg .t{border:0;background:var(--fg);clip-path:polygon(50% 0,100% 100%,0 100%)}
.bg .d{border:0;background:var(--fg);clip-path:polygon(50% 0,100% 50%,50% 100%,0 50%)}
.bg .x{border:0;background:var(--fg);clip-path:polygon(35% 0,65% 0,65% 35%,100% 35%,100% 65%,65% 65%,65% 100%,35% 100%,35% 65%,0 65%,0 35%,35% 35%)}
@keyframes hhhf{0%{transform:translate(0,0) rotate(0) scale(1)}50%{transform:translate(var(--dx),var(--dy)) rotate(calc(var(--r)*.5)) scale(1.18)}100%{transform:translate(calc(var(--dx)*-.7),calc(var(--dy)*.6)) rotate(var(--r)) scale(.85)}}
@media (prefers-reduced-motion:reduce){.bg .s{animation:none}}
.bg .s{border-color:var(--c,var(--fg))}
.bg .f{background:var(--c,var(--fg));border-color:transparent}
.bg .t,.bg .d,.bg .x{background:var(--c,var(--fg))}
html[data-anim=off] .bg .s{animation:none}
`;

// Zufällig floatende Formen im Hintergrund (jedes Laden anders)
const BG = `<div class="bg" aria-hidden="true"></div><script>window.hhhBg=function(){var c=document.querySelector(".bg");if(!c)return;c.innerHTML="";var S={};try{S=JSON.parse(localStorage.getItem("hhh_set")||"{}")}catch(e){}var de=document.documentElement;if(S.theme==="light"||S.theme==="dark")de.setAttribute("data-theme",S.theme);else de.removeAttribute("data-theme");if(S.anim===false)de.setAttribute("data-anim","off");else de.removeAttribute("data-anim");if(S.shapes===false)return;var PAL=S.colors===false?null:["#ff4d4d","#ff9f1c","#ffd23f","#3ddc84","#18c8e0","#4d8dff","#a66bff","#ff5ca8"];var T=["c","c f","r","r f","t","d","x"],n=Math.round(Math.min(30,Math.round(innerWidth*innerHeight/38000)+10)*(S.density||1));for(var i=0;i<n;i++){var e=document.createElement("i"),s=16+Math.random()*80,y=e.style;e.className="s "+T[Math.random()*T.length|0];y.left=Math.random()*100+"%";y.top=Math.random()*100+"%";y.width=y.height=s+"px";y.setProperty("--dx",(Math.random()*220-110)+"px");y.setProperty("--dy",(Math.random()*220-110)+"px");y.setProperty("--r",(Math.random()*360-180)+"deg");y.setProperty("--o",(PAL ? .14+Math.random()*.2 : .05+Math.random()*.1).toFixed(2));if(PAL)y.setProperty("--c",PAL[Math.random()*PAL.length|0]);y.animationDuration=(16+Math.random()*26)+"s";y.animationDelay=(-Math.random()*40)+"s";c.appendChild(e);}};window.hhhBg();<\/script>`;
const meta = [
  "Keine Protokolle",
  ALLOW_TRACKERS ? null : "Tracker blockiert",
  ALLOW_WEBRTC ? null : "WebRTC aus",
  "Neutraler Tab",
].filter(Boolean);

// Weiterleitung auf die zuletzt geöffnete Seite dieses Tabs (window.name) – sonst Startseite
const RESUME_JS =
  'try{var n=window.name;if(n&&n.indexOf("__hhh:")===0){var o=n.slice(6),i=o.indexOf("://");' +
  'if(i>0){window.__hhhR=1;location.replace("/p/"+o.slice(0,i)+"/"+o.slice(i+3)+location.pathname+location.search+location.hash);}}}catch(e){}';

function indexHtml(resume) {
  return `<!doctype html><html lang="de"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer">
<title>${NAME}</title><link rel="icon" type="image/png" href="${FAVICON}">
<script>${resume ? RESUME_JS : 'try{window.name="";}catch(e){}'}</script>
<style>${BASE_CSS}
form{display:flex;border:1px solid var(--fg);background:var(--card)}
input{flex:1;min-width:0;padding:15px 16px;border:0;background:transparent;color:var(--fg);font:inherit;outline:0}
button{padding:0 24px;border:0;background:var(--btn);color:var(--btnfg);font:inherit;font-weight:600;cursor:pointer}
button:hover{opacity:.85}
.meta{margin-top:20px;display:flex;flex-wrap:wrap;gap:6px 20px;color:var(--mut);font-size:12.5px}
.banner{border:1px solid var(--fg);border-left-width:6px;background:var(--card);padding:12px 14px;margin:0 0 14px;display:flex;flex-wrap:wrap;gap:4px 10px;align-items:baseline;font-size:14px}.banner.warn{border-left-color:#d4a017}.banner.alert{border-left-color:#c62828}.banner.info{border-left-color:var(--mut)}.banner a{color:var(--fg);font-weight:600;margin-left:auto}
.meta span::before{content:"";display:inline-block;width:6px;height:6px;margin-right:8px;background:var(--mut)}
.hist{margin-top:14px;border:1px solid var(--line);background:var(--card)}
.hist-h{display:flex;justify-content:space-between;padding:8px 14px;font-size:11px;font-weight:600;letter-spacing:.12em;text-transform:uppercase;color:var(--mut);border-bottom:1px solid var(--line)}
.hist-h a{color:var(--mut);text-decoration:none}.hist-h a:hover{color:var(--fg)}
.hist .row{display:flex;justify-content:space-between;gap:12px;padding:10px 14px;color:var(--fg);text-decoration:none;font-size:14px}
.hist .row+.row{border-top:1px solid var(--line)}
.hist .row:hover{background:var(--bg)}
.hist .row b{font-weight:600;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.hist .row span{flex:none;color:var(--mut);font-size:12.5px;white-space:nowrap}
#sg{position:fixed;top:12px;right:12px;z-index:5;width:38px;height:38px;padding:0;border:1px solid var(--fg);background:var(--card);color:var(--fg);font-size:18px;cursor:pointer}
#sg:hover{background:var(--bg);opacity:1}
#sp{position:fixed;inset:0;z-index:10;background:rgba(0,0,0,.45);display:flex;align-items:center;justify-content:center}
#sp[hidden]{display:none}
#sp .box{width:min(660px,94vw);height:min(540px,88vh);border:1px solid var(--fg);background:var(--card);display:flex;overflow:hidden}
#sp h2{margin:0 0 14px;font-size:12px;font-weight:600;letter-spacing:.16em;text-transform:uppercase}
#sp label,#sp .row{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:11px 0;border-top:1px solid var(--line);font-size:14px}
#sp small{display:block;color:var(--mut);font-size:12px;font-weight:400;margin-top:2px}
#sp .snav{flex:none;width:168px;border-right:1px solid var(--line);padding:18px 0;display:flex;flex-direction:column}
#sp .snav h2{padding:0 18px}
#sp .snav button{display:block;width:100%;text-align:left;padding:10px 18px;border:0;border-left:3px solid transparent;background:transparent;color:var(--mut);font:inherit;font-size:14px;cursor:pointer}
#sp .snav button:hover{color:var(--fg);background:var(--bg);opacity:1}
#sp .snav button.on{color:var(--fg);border-left-color:var(--fg);font-weight:600}
#sp .scont{flex:1;min-width:0;overflow-y:auto;padding:18px 22px}
#sp .scont section{display:none}
#sp .scont section.on{display:block}
#sp .scont h3{margin:0 0 8px;font-size:17px}
#sp .row .act{margin:0;justify-content:flex-end}
@media(max-width:560px){#sp .box{flex-direction:column;height:92vh}#sp .snav{width:auto;flex-direction:row;overflow-x:auto;border-right:0;border-bottom:1px solid var(--line);padding:0}#sp .snav h2{display:none}#sp .snav button{width:auto;white-space:nowrap;border-left:0;border-bottom:3px solid transparent}#sp .snav button.on{border-bottom-color:var(--fg)}}
#sp select{font:inherit;color:var(--fg);background:var(--bg);border:1px solid var(--line);padding:5px 8px}
#sp input[type=checkbox]{flex:none;width:18px;height:18px;padding:0;accent-color:var(--fg)}
#sp .act{display:flex;flex-wrap:wrap;gap:10px;margin-top:16px}
#sp .act a,#sp .act button{padding:9px 16px;border:1px solid var(--fg);background:transparent;color:var(--fg);font:inherit;font-size:13px;font-weight:600;cursor:pointer;text-decoration:none}
#sp .act .pri{background:var(--btn);color:var(--btnfg)}
</style></head><body>${BG}<main>
<h1>${NAME}</h1>
<!--BANNER--><form action="/__go" method="post">
<input name="q" placeholder="Adresse oder Suchbegriff" autofocus required autocomplete="off" spellcheck="false">
<button>Öffnen</button>
</form>
<!--HISTORY-->
<div class="meta">${meta.map((m) => `<span>${m}</span>`).join("")}</div>
<button id="sg" type="button" title="Einstellungen" aria-label="Einstellungen">⚙</button><div id="sp" hidden><div class="box"><div class="snav"><h2>Einstellungen</h2><button type="button" data-t="allg" class="on">Allgemein</button><button type="button" data-t="suche">Suche</button><button type="button" data-t="design">Darstellung</button><button type="button" data-t="priv">Datenschutz</button><button type="button" data-t="daten">Daten</button><button type="button" id="s-close" style="margin-top:auto">Schließen</button></div><div class="scont"><section id="t-allg" class="on"><h3>Allgemein</h3><label><span>Beim Start<small>Was beim Öffnen des Hubs passiert</small></span><select id="s-start"><option value="resume">Letzte Seite fortsetzen</option><option value="home">Startseite zeigen</option></select></label><label><span>Verlauf speichern<small>„Zuletzt besucht“ auf der Startseite</small></span><input type="checkbox" id="s-hist"></label><label><span>Sprache der Webseiten<small>Wird an Webseiten gemeldet</small></span><select id="s-lang"><option value="en-US">English (US)</option><option value="en-GB">English (UK)</option><option value="de-DE">Deutsch</option><option value="fr-FR">Français</option><option value="es-ES">Español</option><option value="it-IT">Italiano</option><option value="pt-BR">Português (Brasil)</option><option value="nl-NL">Nederlands</option><option value="pl-PL">Polski</option><option value="tr-TR">Türkçe</option></select></label></section><section id="t-suche"><h3>Suche</h3><label><span>Suchmaschine<small>Google und Bing sperren Proxys manchmal mit Bot-Prüfungen</small></span><select id="s-se"><option value="ddg">DuckDuckGo</option><option value="google">Google</option><option value="bing">Bing</option><option value="brave">Brave Search</option><option value="startpage">Startpage</option><option value="ecosia">Ecosia</option></select></label></section><section id="t-design"><h3>Darstellung</h3><label><span>Design<small>Hell, dunkel oder wie das Gerät</small></span><select id="s-theme"><option value="auto">Automatisch</option><option value="light">Hell</option><option value="dark">Dunkel</option></select></label><label><span>Seitenzoom<small>Größe der geöffneten Webseiten</small></span><select id="s-zoom"><option value="75">75 %</option><option value="90">90 %</option><option value="100">100 %</option><option value="110">110 %</option><option value="125">125 %</option><option value="150">150 %</option><option value="175">175 %</option></select></label><label><span>Hintergrundformen<small>Schwebende Formen auf der Startseite</small></span><input type="checkbox" id="s-shapes"></label><label><span>Bunte Farben<small>Aus = Formen in Grau</small></span><input type="checkbox" id="s-colors"></label><label><span>Animationen<small>Formen bewegen sich</small></span><input type="checkbox" id="s-anim"></label><label><span>Menge der Formen<small></small></span><select id="s-density"><option value="0.5">Wenig</option><option value="1">Normal</option><option value="1.7">Viel</option></select></label></section><section id="t-priv"><h3>Datenschutz</h3><label><span>Werbung &amp; Tracker blockieren<small>Bekannte Tracking-Server werden gar nicht erst geladen</small></span><input type="checkbox" id="s-trk"></label><label><span>Tracking-Parameter entfernen<small>z. B. utm_, fbclid, gclid aus Adressen</small></span><input type="checkbox" id="s-params"></label><label><span>WebRTC erlauben<small>Aus = die echte IP-Adresse bleibt verborgen (Videochats gehen dann nicht)</small></span><input type="checkbox" id="s-rtc"></label><label><span>JavaScript auf Webseiten<small>Aus = sicherer, aber viele Seiten und Spiele funktionieren dann nicht</small></span><input type="checkbox" id="s-js"></label><label><span>Adress-Tarnung in Skripten<small>Skripte sehen die echte Adresse statt der Proxy-Adresse (nötig für Spiele mit Domain-Prüfung)</small></span><select id="s-fix"><option value="games">Nur Spieleseiten</option><option value="all">Alle Seiten</option><option value="off">Aus</option></select></label><label><span>CrazyGames-SDK ersetzen<small>Spiele starten ohne CrazyGames-Anbindung (keine Werbung, Spielstände nur in diesem Browser)</small></span><input type="checkbox" id="s-sdk"></label></section><section id="t-daten"><h3>Daten</h3><div class="row"><span>Verlauf<small>Die Liste „Zuletzt besucht“</small></span><span class="act"><a href="/__clear">Löschen</a></span></div><div class="row"><span>Cookies &amp; Websitedaten<small>Meldet dich auf allen Webseiten ab</small></span><span class="act"><button type="button" id="s-wipe">Löschen</button></span></div><div class="row"><span>Alle Einstellungen<small>Zurück auf Standard</small></span><span class="act"><button type="button" id="s-reset">Zurücksetzen</button></span></div></section></div></div></div>
<script>(function(){
var K="hhh_set",$=function(i){return document.getElementById(i)};
var D={start:"resume",hist:true,lang:"en-US",se:"ddg",theme:"auto",zoom:100,shapes:true,colors:true,anim:true,density:1,trk:true,params:true,rtc:false,js:true,fix:"games",sdk:true};
var SEL=["start","lang","se","theme","zoom","density","fix"],CHK=["hist","shapes","colors","anim","trk","params","rtc","js","sdk"];
function ld(){var s={};try{s=JSON.parse(localStorage.getItem(K)||"{}")}catch(e){}var o={};for(var k in D)o[k]=s[k]===undefined?D[k]:s[k];return o;}
function ck(o){var c={se:o.se,start:o.start,lang:o.lang,zoom:o.zoom,fix:o.fix};if(!o.hist)c.hist=false;if(!o.trk)c.trk=false;if(!o.params)c.params=false;if(o.rtc)c.rtc=true;if(!o.js)c.js=false;if(!o.sdk)c.sdk=false;
document.cookie="hhh_cfg="+encodeURIComponent(JSON.stringify(c))+"; Path=/; Max-Age=31536000; SameSite=Lax"+(location.protocol==="https:"?"; Secure":"");}
function ui(){var o=ld();SEL.forEach(function(k){$("s-"+k).value=String(o[k])});CHK.forEach(function(k){$("s-"+k).checked=!!o[k]});}
function go(){var o={};SEL.forEach(function(k){var v=$("s-"+k).value;o[k]=(k==="zoom"||k==="density")?Number(v):v});CHK.forEach(function(k){o[k]=$("s-"+k).checked});
try{localStorage.setItem(K,JSON.stringify(o))}catch(e){}ck(o);if(window.hhhBg)window.hhhBg();}
function tab(n){[].forEach.call(document.querySelectorAll("#sp .snav button[data-t]"),function(b){b.className=b.getAttribute("data-t")===n?"on":""});
[].forEach.call(document.querySelectorAll("#sp section"),function(s){s.className=s.id==="t-"+n?"on":""});}
SEL.concat(CHK).forEach(function(k){$("s-"+k).addEventListener("change",go)});
[].forEach.call(document.querySelectorAll("#sp .snav button[data-t]"),function(b){b.onclick=function(){tab(b.getAttribute("data-t"))}});
$("sg").onclick=function(){ui();tab("allg");$("sp").hidden=false;};
$("s-close").onclick=function(){$("sp").hidden=true;};
$("sp").addEventListener("click",function(e){if(e.target===$("sp"))$("sp").hidden=true;});
document.addEventListener("keydown",function(e){if(e.key==="Escape")$("sp").hidden=true;});
$("s-reset").onclick=function(){if(!confirm("Alle Einstellungen zurücksetzen?"))return;try{localStorage.removeItem(K)}catch(e){}document.cookie="hhh_cfg=; Path=/; Max-Age=0";ui();if(window.hhhBg)window.hhhBg();};
$("s-wipe").onclick=function(){if(!confirm("Alle Cookies und Websitedaten löschen? Du wirst auf allen Webseiten abgemeldet."))return;
fetch("/__wipe",{method:"POST"}).catch(function(){}).then(function(){var p=String.fromCharCode(1),i,k;
[localStorage,sessionStorage].forEach(function(st){for(i=st.length-1;i>=0;i--){k=st.key(i);if(k&&k.indexOf(p)===0)st.removeItem(k);}});
$("s-wipe").textContent="Gelöscht ✓";setTimeout(function(){$("s-wipe").textContent="Löschen"},1800);});};
})();<\/script>
</main></body></html>`;
}
// banner.json neben server.js: {"enabled":true,"type":"info|warn|alert","title":"","text":"","link":"","linkText":""} oder eine Liste davon
function bannerHtml() {
  try {
    let j = JSON.parse(fs.readFileSync(require("path").join(__dirname, "banner.json"), "utf8"));
    if (!Array.isArray(j)) j = [j];
    return j.filter((b) => b && b.enabled !== false && (b.title || b.text)).slice(0, 5).map((b) => {
      const t = ["warn", "alert"].includes(b.type) ? b.type : "info";
      let a = "";
      try { const u = new URL(b.link); if (/^https?:$/.test(u.protocol)) a = `<a href="${esc(proxify(u.href))}">${esc(b.linkText || "Mehr")}</a>`; } catch {}
      return `<div class="banner ${t}">${b.title ? `<b>${esc(b.title)}</b>` : ""}${b.text ? `<span>${esc(b.text)}</span>` : ""}${a}</div>`;
    }).join("");
  } catch { return ""; }
}
const INDEX_RESUME = indexHtml(true);
const INDEX_HUB = indexHtml(false);

const BOOTSTRAP = `<!doctype html><meta charset="utf-8"><title>${NAME}</title><link rel="icon" type="image/png" href="${FAVICON}">
<body style="background:#161616"><script>${RESUME_JS}if(!window.__hhhR)location.replace("/__hub");</script>`;

// ---------- Neue Fehlerseiten ----------
const ERR_KINDS = {
  input: ["Ungültige Eingabe", "Das sieht nicht wie eine Adresse aus. Prüfe den Link oder gib einen Suchbegriff ein."],
  404: ["Nicht gefunden", "Diese Seite gibt es hier nicht."],
  dns: ["Adresse nicht gefunden", "Diese Domain existiert nicht oder ist gerade nicht erreichbar. Vielleicht ein Tippfehler?"],
  timeout: ["Zu langsam", "Die Seite hat nicht rechtzeitig geantwortet. Versuch es gleich nochmal."],
  refused: ["Verbindung abgelehnt", "Der Server nimmt gerade keine Verbindungen an."],
  reset: ["Verbindung abgebrochen", "Die Verbindung wurde mittendrin unterbrochen."],
  tls: ["Sicherheitsproblem", "Das Zertifikat der Seite ist ungültig oder die verschlüsselte Verbindung kam nicht zustande."],
  bot: ["Bot-Schutz", ""],
  private: ["Gesperrt", "Interne und private Adressen sind aus Sicherheitsgründen nicht erlaubt."],
  big: ["Zu groß", "Diese Seite ist für den Proxy zu groß."],
  rate: ["Langsam, langsam", "Von dieser Verbindung kamen zu viele Anfragen. Warte kurz und versuch es dann erneut."],
  generic: ["Das hat nicht geklappt", ""],
};
function sendError(res, code, msg, kind, detail) {
  if (!kind) kind = code === 400 ? "input" : code === 404 ? "404" : code === 429 ? "rate" : "generic";
  const k = ERR_KINDS[kind] || ERR_KINDS.generic;
  const text = k[1] || msg || "Unbekannter Fehler.";
  const tech = [code, kind, detail, msg].filter(Boolean).join(" · ");
  const retry = kind === "input" ? "" : `<button class="btn alt" onclick="location.reload()">Nochmal versuchen</button>`;
  res.writeHead(code, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
  res.end(`<!doctype html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${NAME}</title><link rel="icon" type="image/png" href="${FAVICON}"><style>${BASE_CSS}
.err{border:1px solid var(--fg);background:var(--card);padding:26px}
.code{font-size:clamp(64px,22vw,110px);font-weight:800;line-height:1;letter-spacing:-.04em;color:transparent;-webkit-text-stroke:2px var(--fg);animation:hhhw 3.4s ease-in-out infinite}
@keyframes hhhw{0%,100%{transform:translateY(0) skewX(0)}40%{transform:translateY(-7px) skewX(-4deg)}60%{transform:translateY(-7px) skewX(4deg)}}
.tag{margin:8px 0 16px;font-size:11px;font-weight:600;letter-spacing:.16em;text-transform:uppercase;color:var(--mut)}
h2{margin:0 0 8px;font-size:18px}p{margin:0 0 22px;color:var(--mut)}
.btns{display:flex;flex-wrap:wrap;gap:10px}
.btn{display:inline-block;padding:10px 20px;background:var(--btn);color:var(--btnfg);text-decoration:none;font:inherit;font-weight:600;border:0;cursor:pointer}
.btn.alt{background:transparent;color:var(--fg);border:1px solid var(--fg)}
details{margin-top:20px;font-size:12.5px;color:var(--mut)}summary{cursor:pointer}
details code{display:block;margin-top:8px;padding:8px 10px;border:1px solid var(--line);word-break:break-all}
</style></head><body>${BG}<main><h1>${NAME}</h1><div class="err"><div class="code">${esc(code)}</div><div class="tag">Fehler · ${esc(k[0])}</div><h2>${esc(k[0])}</h2><p>${esc(text)}</p><div class="btns"><a class="btn" href="/__hub">Zur Startseite</a>${retry}<button class="btn alt" onclick="history.back()">Zurück</button></div><details><summary>Technische Details</summary><code>${esc(tech)}</code></details></div></main></body></html>`);
}
function sendErrorOld(res, code, msg) {
  res.writeHead(code, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
  res.end(`<!doctype html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${NAME}</title><link rel="icon" type="image/png" href="${FAVICON}"><style>${BASE_CSS}
.box{border:1px solid var(--fg);background:var(--card);padding:26px}
h2{margin:0 0 8px;font-size:16px}p{margin:0 0 22px;color:var(--mut)}
a{display:inline-block;padding:10px 20px;background:var(--btn);color:var(--btnfg);text-decoration:none;font-weight:600}
</style></head><body>${BG}<main><h1>${NAME}</h1><div class="box"><h2>Das hat nicht geklappt</h2><p>${esc(msg)}</p><a href="/__hub">Zur Startseite</a></div></main></body></html>`);
}

// ---------- Verlauf ("Zuletzt besucht") ----------
// Liegt nur im eigenen Browser (HttpOnly-Cookie hhh_h, 30 Tage), nie auf dem Server und für Skripte der Zielseiten unsichtbar.
const HIST_MAX = 8;
function histRead(raw) {
  try {
    const a = JSON.parse(decodeURIComponent(raw || ""));
    return Array.isArray(a) ? a.filter((e) => e && typeof e.u === "string").slice(0, HIST_MAX) : [];
  } catch { return []; }
}
function histAdd(list, url, title) {
  const u = url.length > 200 ? url.split(/[?#]/)[0] : url;
  list = list.filter((e) => e.u !== u);
  list.unshift({ u, t: String(title || "").slice(0, 50) });
  list = list.slice(0, HIST_MAX);
  while (list.length > 1 && encodeURIComponent(JSON.stringify(list)).length > 3600) list.pop();
  return list;
}
function histHtml(raw) {
  const items = histRead(raw).map((e) => {
    try {
      const x = new URL(e.u);
      if (!/^https?:$/.test(x.protocol)) return "";
      return `<a class="row" href="${esc(proxify(x.href))}"><b>${esc(e.t || x.host)}</b><span>${esc(x.host)}</span></a>`;
    } catch { return ""; }
  }).join("");
  if (!items) return "";
  return `<div class="hist"><div class="hist-h"><span>Zuletzt besucht</span><a href="/__clear">Löschen</a></div>${items}</div>`;
}

// Schleifenbremse: lädt sich dieselbe Seite mehrfach hintereinander neu (typisch bei Bot-Prüfungen), wird abgebrochen
function loopPage(href) {
  const retry = "/__go?retry=1&q=" + encodeURIComponent(href);
  let host = "";
  try { host = new URL(href).host; } catch {}
  return `<!doctype html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${NAME}</title><link rel="icon" type="image/png" href="${FAVICON}"><style>${BASE_CSS}
.box{border:1px solid var(--fg);background:var(--card);padding:26px}
h2{margin:0 0 8px;font-size:16px}p{margin:0 0 22px;color:var(--mut)}
.btns{display:flex;flex-wrap:wrap;gap:10px}
a{display:inline-block;padding:10px 20px;background:var(--btn);color:var(--btnfg);text-decoration:none;font-weight:600}
a.alt{background:transparent;color:var(--fg);border:1px solid var(--fg)}
</style></head><body>${BG}<main><h1>${NAME}</h1><div class="box"><h2>Die Seite lädt sich ständig neu</h2><p>${esc(host)} hat sich mehrfach hintereinander neu geladen. Meist ist das eine Bot-Prüfung der Seite, die der Proxy nicht bestehen kann. Der Proxy hat die Schleife gestoppt.</p><div class="btns"><a href="/__hub">Zur Startseite</a><a class="alt" href="${esc(retry)}">Trotzdem nochmal versuchen</a></div></div></main></body></html>`;
}

function validOrigin(o) {
  try { const u = new URL(o); return /^https?:$/.test(u.protocol) ? u.origin : null; } catch { return null; }
}

function fallback(req, res, cookies) {
  const dest = req.headers["sec-fetch-dest"];
  const accept = req.headers.accept || "";
  const isDoc = dest === "document" || (!dest && /text\/html/.test(accept) && !req.headers.referer);
  if (isDoc) {
    res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
    return res.end(BOOTSTRAP);
  }
  let origin = null;
  try {
    const m = PROXY_PATH_RE.exec(new URL(req.headers.referer || "").pathname);
    if (m) origin = validOrigin(`${m[1]}://${m[2]}`);
  } catch {}
  if (!origin && cookies.hhh_t) {
    try { origin = validOrigin(decodeURIComponent(cookies.hhh_t)); } catch {}
  }
  if (origin) {
    res.writeHead(307, { location: proxify(origin + req.url) });
    return res.end();
  }
  sendError(res, 404, "Seite nicht gefunden.");
}

// Referer an Zielseiten minimieren: gleiche Herkunft → Pfad ohne Query; fremde Herkunft → nur Domain
function outgoingReferer(req, target, cookies) {
  try {
    const ref = new URL(req.headers.referer || "");
    let m = PROXY_PATH_RE.exec(ref.pathname + ref.search);
    if (!m && cookies && cookies.hhh_t && ref.pathname !== "/__hub") {
      const o = validOrigin(decodeURIComponent(cookies.hhh_t));
      if (o) { const q = new URL(o + ref.pathname + ref.search); m = [null, q.protocol.slice(0, -1), q.host, q.pathname, q.search]; }
    }
    if (m) {
      const real = new URL(`${m[1]}://${m[2]}${m[3] || "/"}${m[4] || ""}`);
      return real.origin === target.origin ? real.origin + real.pathname : real.origin + "/";
    }
  } catch {}
  return target.origin + "/";
}

function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let n = 0;
    req.on("data", (c) => {
      n += c.length;
      if (n > limit) { reject(new Error("Anfrage zu groß.")); req.destroy(); } else chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

const compressible = (t) => /^(text\/(?!event-stream)|application\/(javascript|x-javascript|json|xml|wasm|manifest\+json)|image\/svg)/i.test(t || "");
const acceptsGzip = (req) => /\bgzip\b/.test(req.headers["accept-encoding"] || "");

async function sendBuf(req, res, status, out, buf) {
  if (buf.length > 1024 && acceptsGzip(req) && compressible(out["content-type"]) && status !== 206) {
    buf = await gzip(buf);
    out["content-encoding"] = "gzip";
    out.vary = "Accept-Encoding";
  }
  out["content-length"] = buf.length;
  res.writeHead(status, out);
  res.end(req.method === "HEAD" ? undefined : buf);
}

const timeoutAfter = (ms, p) =>
  Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(Object.assign(new Error("timeout"), { name: "TimeoutError" })), ms).unref())]);

const server = http.createServer(async (req, res) => {
  if (!authorized(req)) {
    res.writeHead(401, { "www-authenticate": `Basic realm="${NAME}"` });
    return res.end("Login nötig");
  }
  // Nur Seitenaufrufe zählen: Spiele wie GeoFS laden hunderte Kacheln/Modelle pro Sekunde
  const fd = req.headers["sec-fetch-dest"];
  const docLike = fd ? fd === "document" || fd === "iframe" : /text\/html/.test(req.headers.accept || "");
  if (docLike && limited(req)) {
    res.setHeader("retry-after", "30");
    return sendError(res, 429, "Zu viele Anfragen.", "rate");
  }
  const reqUrl = new URL(req.url, "http://localhost");
  const cookies = parseCookies(req.headers.cookie);
  const cfg = readCfg(cookies.hhh_cfg);

  if (reqUrl.pathname === "/favicon.ico") {
    res.writeHead(200, { "content-type": "image/png", "cache-control": "no-store" });
    return res.end(FAVICON_PNG);
  }
  if (reqUrl.pathname === "/__hub") {
    res.writeHead(200, {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "set-cookie": [cookieStr(req, "hhh_t", "", 0)],
    });
    return res.end(INDEX_HUB.replace("<!--BANNER-->", () => bannerHtml()).replace("<!--HISTORY-->", () => histHtml(cookies.hhh_h)));
  }
  if (reqUrl.pathname === "/__ws") {
    res.writeHead(200, { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" });
    return res.end("Normale HTTP-Anfrage an /__ws angekommen, kein Upgrade. connection: " + (req.headers.connection || "-") + " | upgrade: " + (req.headers.upgrade || "-"));
  }
  if (reqUrl.pathname === "/__wsdbgpage") {
    res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
    return res.end(`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>WS-Debug</title><body style="font:13px/1.5 monospace;background:#161616;color:#e8e8e8;padding:16px"><script>
function p(s){var d=document.createElement("pre");d.style.whiteSpace="pre-wrap";d.style.wordBreak="break-all";d.textContent=s;document.body.appendChild(d)}
p("Frage Discord mit genau den Headern deines Browsers ...");
var w=new WebSocket((location.protocol==="https:"?"wss:":"ws:")+"//"+location.host+"/__wsdbg?o="+encodeURIComponent("https://discord.com")+"&url="+encodeURIComponent("wss://gateway.discord.gg/?encoding=json&v=9&compress=zlib-stream"));
w.onmessage=function(e){p(e.data)};
w.onclose=function(e){p("CLOSE Code "+e.code)};
<\/script>`);
  }
  if (reqUrl.pathname === "/__wsdiag") {
    res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
    return res.end(`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>WS-Diagnose</title><body style="font:15px/1.6 monospace;background:#161616;color:#e8e8e8;padding:16px"><script>
function p(s){var d=document.createElement("div");d.textContent=s;document.body.appendChild(d)}
var base=(location.protocol==="https:"?"wss:":"ws:")+"//"+location.host;
function t1(next){p("Test 1: Browser -> Server (Echo)");var ok=0,w=new WebSocket(base+"/__wsecho");w.onmessage=function(e){ok=1;p("1 OK: "+e.data)};w.onclose=function(e){p("1 CLOSE Code "+e.code+(ok?"":" -> Server per WebSocket NICHT erreichbar"));next()}}
function t2(next){p("Test 2: Browser -> Proxy -> Discord");var ok=0,w=new WebSocket(base+"/__ws?o="+encodeURIComponent("https://discord.com")+"&url="+encodeURIComponent("wss://gateway.discord.gg/?encoding=json&v=9&compress=zlib-stream"));w.onmessage=function(){ok=1;p("2 OK: Discord antwortet");w.close()};w.onclose=function(e){p("2 CLOSE Code "+e.code+(ok?"":" -> kein Erfolg"));next()}}
function t3(){p("Test 3: normale Anfrage an /__ws");fetch("/__ws").then(function(r){return r.text()}).then(function(x){p("3 "+x)}).catch(function(e){p("3 Fehler: "+e)})}
t1(function(){t2(t3)});
<\/script>`);
  }
  if (reqUrl.pathname === "/__wscheck") {
    res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
    return res.end(`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>WS-Test</title><body style="font:15px/1.6 monospace;background:#161616;color:#e8e8e8;padding:16px"><script>
function p(s){var d=document.createElement("div");d.textContent=s;document.body.appendChild(d)}
p("Test: Browser -> Proxy -> gateway.discord.gg");
var w=new WebSocket((location.protocol==="https:"?"wss:":"ws:")+"//"+location.host+"/__ws?o="+encodeURIComponent("https://discord.com")+"&url="+encodeURIComponent("wss://gateway.discord.gg/?encoding=json&v=9&compress=zlib-stream"));
w.binaryType="arraybuffer";
w.onopen=function(){p("OPEN: Tunnel steht")};
w.onmessage=function(e){p("OK: Discord hat geantwortet, der Tunnel funktioniert");w.close()};
w.onerror=function(){p("FEHLER: Verbindung kam nicht zustande")};
w.onclose=function(e){p("CLOSE, Code "+e.code)};
setTimeout(function(){p("(10 s um)")},10000);
<\/script>`);
  }
  if (reqUrl.pathname === "/__wstest") {
    const hostT = (reqUrl.searchParams.get("h") || "gateway.discord.gg").replace(/[^a-z0-9.-]/gi, "");
    const lines = [];
    const done = (x) => {
      if (x) lines.push(x);
      if (res.headersSent) return;
      res.writeHead(200, { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" });
      res.end(lines.join("\n") + "\n");
    };
    try {
      await assertPublicHost(hostT);
      const key = crypto.randomBytes(16).toString("base64");
      const up = tlsMod.connect({ host: hostT, port: 443, servername: hostT });
      let buf = "";
      const timer = setTimeout(() => { up.destroy(); done("TIMEOUT nach 10 s" + (buf ? "\nAntwort bisher:\n" + buf : "")); }, 10000);
      up.on("error", (e) => { clearTimeout(timer); done("FEHLER: " + e.message); });
      up.once("secureConnect", () => {
        lines.push("Server -> " + hostT + ": TLS ok");
        up.write("GET /?encoding=json&v=9&compress=zlib-stream HTTP/1.1\r\nHost: " + hostT + "\r\nOrigin: https://discord.com\r\nUser-Agent: " + UA + "\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " + key + "\r\n\r\n");
      });
      up.on("data", (d) => {
        buf += d.toString("latin1");
        if (buf.includes("\r\n\r\n")) { clearTimeout(timer); up.destroy(); done("Antwort:\n" + buf.split("\r\n\r\n")[0]); }
      });
    } catch (e) { done("FEHLER: " + e.message); }
    return;
  }
  if (reqUrl.pathname === "/__dbg") {
    // Diagnose: ruft eine Adresse so ab wie der Proxy (mit den Sitzungs-Cookies) und zeigt Anfrage, Antwort und den Anfang des Inhalts.
    // Nutzung: /__dbg?u=https://beispiel.de/datei.js  (Cookie-Werte werden nicht angezeigt, nur ihre Namen)
    let dbg = "";
    try {
      const t = new URL(reqUrl.searchParams.get("u"));
      if (!/^https?:$/.test(t.protocol)) throw new Error("nur http/https");
      await assertPublicHost(t.hostname);
      const ds = SESSIONS.get(cookies.hhh_sid);
      const ck = ds ? cookieHeader(ds, t) : "";
      const hh = { "user-agent": uaFor(t.hostname, req), accept: "*/*", "accept-language": ACCEPT_LANG, referer: reqUrl.searchParams.get("r") || t.origin + "/" };
      if (ck) hh.cookie = ck;
      dbg += "ANFRAGE GET " + t.href + "\n";
      for (const [k, v] of Object.entries(hh)) dbg += k + ": " + (k === "cookie" ? ck.split("; ").map((x) => x.split("=")[0]).join(", ") + "  (nur Namen)" : v) + "\n";
      const dr = await fetch(t, { redirect: "manual", headers: hh, signal: AbortSignal.timeout(15000) });
      dbg += "\nANTWORT " + dr.status + "\n";
      dr.headers.forEach((v, k) => { dbg += k + ": " + (k === "set-cookie" ? v.replace(/=[^;,]*/g, "=…") : v) + "\n"; });
      dbg += "\nINHALT (Anfang)\n" + (await dr.text()).slice(0, 600) + "\n";
    } catch (e) { dbg += "FEHLER: " + e.message + "\n"; }
    res.writeHead(200, { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" });
    return res.end(dbg);
  }
  if (reqUrl.pathname === "/__wipe" && req.method === "POST") {
    const ws = SESSIONS.get(cookies.hhh_sid);
    if (ws) { ws.jar = []; ws.nav.clear(); }
    res.writeHead(204, { "cache-control": "no-store" });
    return res.end();
  }
  if (reqUrl.pathname === "/__clear") {
    res.writeHead(302, { location: "/__hub", "cache-control": "no-store", "set-cookie": [cookieStr(req, "hhh_h", "", 0)] });
    return res.end();
  }
  if (reqUrl.pathname === "/__go") {
    try {
      if (reqUrl.searchParams.get("retry") === "1") {
        const s = SESSIONS.get(cookies.hhh_sid);
        if (s && s.nav) s.nav.clear();
      }
      let qv = reqUrl.searchParams.get("q");
      if (req.method === "POST") qv = new URLSearchParams((await readBody(req, 65536)).toString()).get("q");
      const resolved = resolveQuery(qv, cfg.se);
      if (!resolved) throw new Error("Bitte eine Adresse. (Ganzer Link)");
      res.writeHead(302, { location: proxify(normalizeInput(resolved).href), "cache-control": "no-store" });
      return res.end();
    } catch (e) {
      return sendError(res, 400, e.message);
    }
  }
  if (reqUrl.pathname === "/__cookie" && req.method === "GET") {
    let txt = "";
    try {
      const t = new URL(reqUrl.searchParams.get("u"));
      const s = SESSIONS.get(cookies.hhh_sid);
      if (s && /^https?:$/.test(t.protocol)) txt = cookieHeader(s, t, true);
    } catch {}
    res.writeHead(200, { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" });
    return res.end(txt);
  }
  // document.cookie = "..." einer Seite → in den Cookie-Speicher des Proxys übernehmen
  if (reqUrl.pathname === "/__cookie" && req.method === "POST") {
    try {
      const j = JSON.parse((await readBody(req, 8192)).toString());
      const t = new URL(j.u);
      if (/^https?:$/.test(t.protocol) && typeof j.c === "string" && j.c.length < 4096) {
        storeCookies(getSession(cookies.hhh_sid), t.hostname, [j.c], true);
      }
    } catch {}
    res.writeHead(204, { "cache-control": "no-store" });
    return res.end();
  }

  const m = PROXY_PATH_RE.exec(req.url);
  if (!m) {
    if (reqUrl.pathname === "/") {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
      return res.end((cfg.start === "home" ? INDEX_HUB : INDEX_RESUME).replace("<!--BANNER-->", () => bannerHtml()).replace("<!--HISTORY-->", () => histHtml(cookies.hhh_h)));
    }
    return fallback(req, res, cookies);
  }
  if (!m[3]) {
    res.writeHead(302, { location: `/p/${m[1]}/${m[2]}/${m[4] || ""}` });
    return res.end();
  }

  const ac = new AbortController();
  res.on("close", () => ac.abort());
  const sess = getSession(cookies.hhh_sid);
  const setCookies = [];
  if (cookies.hhh_sid !== sess.id) setCookies.push(cookieStr(req, "hhh_sid", sess.id, null));
  const secure = req.socket.encrypted || req.headers["x-forwarded-proto"] === "https";
  const baseHeaders = {
    
    "referrer-policy": "same-origin",
    "permissions-policy": "geolocation=(), camera=(), microphone=(), interest-cohort=(), browsing-topics=(), payment=(), usb=()",
  };
  if (secure) baseHeaders["strict-transport-security"] = "max-age=31536000";
  const withCookies = (o) => ({ ...baseHeaders, ...o, ...(setCookies.length ? { "set-cookie": setCookies } : {}) });

  let target;
  try {
    target = new URL(`${m[1]}://${m[2]}${m[3]}${m[4] || ""}`);
    {
      // Seiten bauen Adressen oft aus dem Hostnamen (z. B. "apis." + Domain): Proxy-Domain -> echte Domain der aktuellen Seite
      const ph = String(req.headers.host || "").split(":")[0].toLowerCase();
      const th = target.hostname.toLowerCase();
      if (ph && th.endsWith("." + ph)) {
        let site = "";
        try { const rm = PROXY_PATH_RE.exec(new URL(req.headers.referer || "").pathname); if (rm) site = rm[2].split(":")[0]; } catch {}
        if (!site && cookies.hhh_t) { try { site = new URL(decodeURIComponent(cookies.hhh_t)).hostname; } catch {} }
        if (site && site !== ph) {
          const labels = site.split(".");
          const base = labels.length > 2 ? labels.slice(1).join(".") : site;
          target.hostname = th.slice(0, th.length - ph.length) + base;
        }
      }
    }

    // Worker-Skripte sind vom Seiten-Shim mit ?__hhhw=1 markiert (Marker wird entfernt)
    const isWorker = target.searchParams.get("__hhhw") === "1";
    if (isWorker) target.searchParams.delete("__hhhw");
    // GeoFS: Daten/Sounds/Modelle liegen im Hauptordner, nicht unter /backend/accounts/
    if (/(^|\.)geo-fs\.com$/i.test(target.hostname)) {
      target.pathname = target.pathname.replace(/^\/backend\/accounts\/(data|sounds|models|images|textures|shaders|icons)\//i, "/$1/");
    }

    // Werbe-/Tracking-Server: sofort blockieren (schneller, privater)
    if (cfg.trk !== false && isTracker(target.hostname)) {
      if (req.headers["sec-fetch-dest"] === "script") {
      const stub = "/* hhh: blocked */\n";
      res.writeHead(200, withCookies({ "x-hhh-blocked": "tracker", "content-type": "application/javascript; charset=utf-8", "cache-control": "no-store", "content-length": Buffer.byteLength(stub) }));
      return res.end(stub);
    }
    res.writeHead(403, withCookies({ "x-hhh-blocked": "tracker", "content-length": "0" }));
      return res.end();
    }
    if (cfg.params !== false) stripTracking(target);
    fixOauth(target, req, cookies);
    if (cfg.sdk !== false && target.hostname === "sdk.crazygames.com" && /crazygames-sdk-v3(\.min)?\.js$/.test(target.pathname)) {
      res.writeHead(200, withCookies({ "content-type": "application/javascript; charset=utf-8", "cache-control": "no-store" }));
      return res.end(CG_STUB);
    }
    await assertPublicHost(target.hostname);

    const dest = req.headers["sec-fetch-dest"];
    const isNav = dest === "document" || (!dest && /text\/html/.test(req.headers.accept || ""));
    if (isNav && !isWorker) {
      const key = target.origin + target.pathname + target.search;
      const now = Date.now();
      const hits = (sess.nav.get(key) || []).filter((t) => now - t < 30000);
      hits.push(now);
      sess.nav.set(key, hits);
      if (sess.nav.size > 50) sess.nav.delete(sess.nav.keys().next().value);
      if (false) { // Schleifenbremse entfernt
        res.writeHead(200, withCookies({ "content-type": "text/html; charset=utf-8", "cache-control": "no-store" }));
        return res.end(loopPage(target.href));
      }
    }
    const headers = {
      "user-agent": uaFor(target.hostname, req),
      accept: req.headers.accept || "*/*",
      "accept-language": cfg.lang ? cfg.lang + "," + cfg.lang.split("-")[0] + ";q=0.9" : ACCEPT_LANG,
      referer: outgoingReferer(req, target, cookies),
      dnt: "1",
      "sec-gpc": "1",
    };
    if (isNav) headers["upgrade-insecure-requests"] = "1";
    if (req.headers.range) headers.range = req.headers.range;
    if (req.headers.origin || !["GET", "HEAD"].includes(req.method)) {
      headers.origin = new URL(headers.referer).origin;
    }
    // Eigene Header der Seite (x-csrf-token, x-requested-with, ...) durchreichen – ohne identifizierende Header
    for (const [k, v] of Object.entries(req.headers)) {
      if (k in headers || DROP_REQ.test(k)) continue;
      if (k === "authorization" && PASSWORD) continue; // gehört dann dem Proxy-Login, nicht der Zielseite
      headers[k] = v;
    }
    const ch = cookieHeader(sess, target);
    if (ch) headers.cookie = ch;
    let body;
    if (!["GET", "HEAD"].includes(req.method)) {
      body = await readBody(req, 8 * 1024 * 1024);
      if (body.length && body.length < 262144 && /urlencoded|json|text\/plain/i.test(req.headers["content-type"] || "")) {
        const ph = String(req.headers.host || "");
        const ro = ph && body.includes(ph) ? realOriginOf(req, cookies) : null;
        if (ro) {
          let bt = body.toString("utf8");
          for (const sch of ["https://", "http://"]) bt = bt.split(encodeURIComponent(sch + ph)).join(encodeURIComponent(ro)).split(sch + ph).join(ro);
          body = Buffer.from(bt);
        }
      }
      if (req.headers["content-type"]) headers["content-type"] = req.headers["content-type"];
    }

    const timer = setTimeout(() => ac.abort(new Error("timeout")), CONNECT_TIMEOUT_MS);
    let upstream;
    try {
      upstream = await fetch(target, { method: req.method, body, redirect: "manual", signal: ac.signal, headers });
    } finally {
      clearTimeout(timer);
    }
    storeCookies(sess, target.hostname, getSetCookie(upstream.headers));
    if (upstream.status >= 400) log(`[${upstream.status}] ${req.method} ${target.href}`);

    if (upstream.status >= 300 && upstream.status < 400 && upstream.headers.get("location")) {
      const loc = new URL(upstream.headers.get("location"), target).href;
      res.writeHead(upstream.status, withCookies({ location: proxify(loc) }));
      return res.end();
    }

    let type = upstream.headers.get("content-type") || "application/octet-stream";
    if (/^(application\/octet-stream|binary\/octet-stream|text\/plain|application\/x-unknown)\s*(;|$)/i.test(type)) {
      const EXT_MIME = { js: "application/javascript", mjs: "application/javascript", css: "text/css", json: "application/json", wasm: "application/wasm", svg: "image/svg+xml" };
      const em = /\.(js|mjs|css|json|wasm|svg)$/i.exec(target.pathname);
      if (em) type = EXT_MIME[em[1].toLowerCase()];
    }
    const isHtml = /text\/html|application\/xhtml/i.test(type);
    const isCss = /text\/css/i.test(type);
    const isWorkerJs = isWorker && /javascript|ecmascript/i.test(type);

    const srv = (upstream.headers.get("server") || "").toLowerCase();
    if (isHtml && [403, 429, 503].includes(upstream.status) && (upstream.headers.get("cf-mitigated") || srv.includes("cloudflare"))) {
      throw new Error(
        `${target.host} blockiert Anfragen von diesem Server (Bot-Schutz, Status ${upstream.status}). ` +
        "Das lässt sich im Proxy nicht umgehen. Manchmal klappt es, wenn der Proxy von einer privaten Internetverbindung statt aus einem Rechenzentrum läuft."
      );
    }

    const out = { "content-type": type };
    for (const h of ["content-range", "accept-ranges", "content-disposition", "cache-control", "last-modified", "etag"]) {
      if (upstream.headers.get(h)) out[h] = upstream.headers.get(h);
    }
    // Alle übrigen Antwort-Header (z. B. x-csrf-token) durchreichen, außer den sicherheitsrelevanten
    upstream.headers.forEach((v, k) => {
      if (!(k in out) && !DROP_RES.test(k)) out[k] = v;
    });
    if (NO_JS || cfg.js === false) out["content-security-policy"] = "script-src 'none'; object-src 'none'";

    const isFixJs = !isWorkerJs && upstream.status === 200 && req.method === "GET" && !NO_JS && cfg.js !== false && /javascript|ecmascript/i.test(type) && locFix(target.hostname, cfg);
    if (isHtml || isCss || isWorkerJs || isFixJs) {
      const buf = Buffer.from(await timeoutAfter(TEXT_BODY_TIMEOUT_MS, upstream.arrayBuffer()));
      if (buf.length > MAX_TEXT_BYTES) throw new Error("Seite zu groß.");
      let payload;
      if (isHtml) {
        const topLevel = !["iframe", "frame", "embed", "object"].includes(dest);
        const text = decodeBuf(buf, type);
        payload = Buffer.from(rewriteHtml(text, target.href, topLevel, cookieHeader(sess, target, true), cfg));
        out["content-type"] = "text/html; charset=utf-8";
        out["cache-control"] = "no-store";
        delete out.etag;
        delete out["last-modified"];
        if (topLevel && isNav) {
          setCookies.push(cookieStr(req, "hhh_t", encodeURIComponent(target.origin), null));
          if (req.method === "GET" && upstream.status < 400 && cfg.hist !== false) {
            const tm = /<title\b[^>]*>([\s\S]*?)<\/title\s*>/i.exec(text);
            const title = tm ? decodeEntities(tm[1]).replace(/\s+/g, " ").trim() : "";
            const h = new URL(target.href);
            h.hash = "";
            setCookies.push(cookieStr(req, "hhh_h", encodeURIComponent(JSON.stringify(histAdd(histRead(cookies.hhh_h), h.href, title))), 2592000));
          }
        }
      } else if (isCss) {
        payload = Buffer.from(rewriteCss(decodeBuf(buf, type), target.href));
        out["content-type"] = "text/css; charset=utf-8";
      } else {
        payload = Buffer.from(isWorkerJs ? workerPrelude(target.href) + decodeBuf(buf, type) : fixLoc(decodeBuf(buf, type)));
        out["content-type"] = "application/javascript; charset=utf-8";
        out["cache-control"] = "no-store";
        delete out.etag;
        delete out["last-modified"];
      }
      if (isFixJs) { if (upstream.headers.get("cache-control")) out["cache-control"] = upstream.headers.get("cache-control"); else delete out["cache-control"]; }
      return await sendBuf(req, res, upstream.status, withCookies(out), payload);
    }

    // Alles andere (Bilder, Audio, WASM, Spieldaten …) wird gestreamt.
    const gz = upstream.status === 200 && acceptsGzip(req) && compressible(type) && req.method !== "HEAD";
    if (gz) {
      out["content-encoding"] = "gzip";
      out.vary = "Accept-Encoding";
    } else if (!upstream.headers.get("content-encoding") && upstream.headers.get("content-length")) {
      out["content-length"] = upstream.headers.get("content-length");
    }
    res.writeHead(upstream.status, withCookies(out));
    if (!upstream.body || req.method === "HEAD") return res.end();
    const src = Readable.fromWeb(upstream.body);
    src.on("error", () => res.destroy());
    if (gz) {
      const z = zlib.createGzip();
      z.on("error", () => res.destroy());
      src.pipe(z).pipe(res);
    } else {
      src.pipe(res);
    }
  } catch (e) {
    log(`[ERR] ${req.method} ${target ? target.href : req.url} – ${e.message}`);
    if (res.headersSent) return res.destroy();
    const timeout = e.name === "AbortError" || e.name === "TimeoutError" || /timeout/.test(e.message || "");
    const cc = String((e.cause && e.cause.code) || e.code || "");
    const msg0 = String(e.message || "");
    const kind = timeout ? "timeout" : /ENOTFOUND|EAI_AGAIN/.test(cc) ? "dns" : cc === "ECONNREFUSED" ? "refused" : /ECONNRESET|EPIPE|UND_ERR|ECONNABORTED/.test(cc) ? "reset" : /CERT|SSL|TLS|DEPTH_ZERO|UNABLE_TO_VERIFY|HOSTNAME_MISMATCH/.test(cc) ? "tls" : /Bot-Schutz/.test(msg0) ? "bot" : /interne Adressen/.test(msg0) ? "private" : /zu groß/.test(msg0) ? "big" : "generic";
    sendError(res, 502, msg0 === "fetch failed" && cc ? "Verbindung fehlgeschlagen (" + cc + ")." : msg0, kind, target && target.host);
  }
});

// WebSocket-Tunnel: /__ws?url=wss://...
server.on("upgrade", (req, socket, head) => {
  (async () => {
    try {
      if (!authorized(req)) { socket.end("HTTP/1.1 401 Unauthorized\r\n\r\n"); return; }
      const u = new URL(req.url, "http://x");
      if (u.pathname === "/__wsdbg") {
        let said = false;
        const say = (txt) => {
          if (said) return;
          said = true;
          const wk = req.headers["sec-websocket-key"] || "";
          const acc = crypto.createHash("sha1").update(wk + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest("base64");
          const b = Buffer.from(String(txt).slice(0, 30000));
          let hd;
          if (b.length < 126) hd = Buffer.from([0x81, b.length]);
          else { hd = Buffer.alloc(4); hd[0] = 0x81; hd[1] = 126; hd.writeUInt16BE(b.length, 2); }
          socket.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + acc + "\r\n\r\n");
          socket.write(Buffer.concat([hd, b]));
          setTimeout(() => socket.end(), 1500);
        };
        try {
          const t2 = new URL(u.searchParams.get("url"));
          await assertPublicHost(t2.hostname);
          const h2 = { ...req.headers, host: t2.host, origin: validOrigin(u.searchParams.get("o") || "") || "https://discord.com" };
          for (const k of Object.keys(h2)) if (!/^(host|origin|upgrade|connection|sec-websocket-(key|version|extensions|protocol)|pragma|cache-control)$/i.test(k)) delete h2[k];
          h2["user-agent"] = UA;
          h2["accept-language"] = ACCEPT_LANG;
          const s2 = SESSIONS.get(parseCookies(req.headers.cookie).hhh_sid);
          const ck2 = s2 ? cookieHeader(s2, new URL(t2.href.replace(/^ws/, "http"))) : "";
          if (ck2) h2.cookie = ck2;
          let sent = "GET " + t2.pathname + t2.search + " HTTP/1.1\r\n";
          for (const [k, v] of Object.entries(h2)) sent += k + ": " + v + "\r\n";
          sent += "\r\n";
          const shown = sent.replace(/\r\ncookie: [^\r]*/i, "\r\ncookie: (" + ck2.length + " Zeichen, nicht angezeigt)");
          const up2 = tlsMod.connect({ host: t2.hostname, port: 443, servername: t2.hostname });
          let buf2 = "";
          const tm = setTimeout(() => { up2.destroy(); say("TIMEOUT\n\nGesendet:\n" + shown + "\nAntwort bisher:\n" + buf2); }, 8000);
          up2.on("error", (e) => { clearTimeout(tm); say("FEHLER: " + e.message + "\n\nGesendet:\n" + shown); });
          up2.once("secureConnect", () => up2.write(sent));
          up2.on("data", (d) => {
            buf2 += d.toString("latin1");
            if (buf2.includes("\r\n\r\n")) { clearTimeout(tm); up2.destroy(); say("Gesendet:\n" + shown + "\nAntwort:\n" + buf2.split("\r\n\r\n")[0].replace(/set-cookie:[^\r]*/gi, "set-cookie: (gekürzt)")); }
          });
        } catch (e) { say("FEHLER: " + e.message); }
        return;
      }
      if (u.pathname === "/__wsecho") {
        const wk = req.headers["sec-websocket-key"] || "";
        const acc = crypto.createHash("sha1").update(wk + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest("base64");
        const msg = Buffer.from("Tunnel ok: Browser erreicht den Server per WebSocket");
        socket.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + acc + "\r\n\r\n");
        socket.write(Buffer.concat([Buffer.from([0x81, msg.length]), msg]));
        setTimeout(() => socket.end(), 1500);
        return;
      }
      if (u.pathname !== "/__ws") throw new Error("bad path");
      const t = new URL(u.searchParams.get("url"));
      if (!/^(ws|wss|http|https):$/.test(t.protocol)) throw new Error("bad protocol");
      if (isTracker(t.hostname)) throw new Error("blocked");
      const wsSess = SESSIONS.get(parseCookies(req.headers.cookie).hhh_sid);
      const wsCk = wsSess ? cookieHeader(wsSess, new URL(t.href.replace(/^ws/, "http"))) : "";
      await assertPublicHost(t.hostname);
      const secure = /^(wss|https):$/.test(t.protocol);
      const port = Number(t.port) || (secure ? 443 : 80);
      const up = secure
        ? tlsMod.connect({ host: t.hostname, port, servername: t.hostname })
        : net.connect(port, t.hostname);
      up.on("error", (e) => { log("[WS-ERR]", t.host, e.message); socket.destroy(); });
      socket.setNoDelay(true);
      socket.setKeepAlive(true, 30000);
      socket.on("error", () => up.destroy());
      up.once(secure ? "secureConnect" : "connect", () => {
        const po = validOrigin(u.searchParams.get("o") || "") || t.origin.replace(/^ws/, "http");
        const h = { ...req.headers, host: t.host, origin: po };
        for (const k of ["authorization", "cookie", "x-forwarded-for", "x-forwarded-proto", "x-forwarded-host", "x-real-ip", "forwarded", "via", "referer", "user-agent", "accept-language"]) delete h[k];
        for (const k of Object.keys(h)) if (!/^(host|origin|upgrade|connection|sec-websocket-(key|version|extensions|protocol)|pragma|cache-control)$/i.test(k)) delete h[k];
        h["user-agent"] = uaFor(t.hostname, req);
        if (wsCk) h.cookie = wsCk;
        h.connection = "Upgrade";
        h.upgrade = "websocket";
        let raw = `GET ${t.pathname}${t.search} HTTP/1.1\r\n`;
        const WSN = { host: "Host", origin: "Origin", "user-agent": "User-Agent", connection: "Connection", upgrade: "Upgrade", "sec-websocket-version": "Sec-WebSocket-Version", "sec-websocket-key": "Sec-WebSocket-Key", "sec-websocket-protocol": "Sec-WebSocket-Protocol", cookie: "Cookie" };
        for (const k of Object.keys(WSN)) if (h[k]) raw += `${WSN[k]}: ${h[k]}\r\n`;
        up.write(raw + "\r\n");
        if (head && head.length) up.write(head);
        if (LOG) up.once("data", (d) => log("[WS]", t.href, String(d).split("\r\n")[0]));
        up.pipe(socket);
        socket.pipe(up);
      });
    } catch {
      socket.destroy();
    }
  })();
});

server.keepAliveTimeout = 65000; // länger als typische Hosting-Proxys, vermeidet 502-Fehler
server.headersTimeout = 70000;
process.on("uncaughtException", (e) => log("[uncaught]", e.message));
process.on("unhandledRejection", (e) => log("[unhandled]", e && e.message));

server.listen(PORT, () =>
  console.log(`${NAME} läuft auf http://localhost:${PORT}${PASSWORD ? " · Passwortschutz an" : ""}${NO_JS ? " · ohne JS" : ""}${LOG ? " · Logging an" : " · keine Protokolle"}`)
);
