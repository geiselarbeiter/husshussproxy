// Huss Huss Hub – Web-Proxy v4 · Node.js 18+, keine Abhängigkeiten.
// Start: node server.js  →  http://localhost:3000
// Optionale Umgebungsvariablen:
//   PORT=3000            Port
//   PROXY_PASSWORD=...   Passwortschutz (Browser-Login, Benutzername egal)
//   NO_JS=1              Skripte der Zielseiten entfernen (sicherer, weniger kompatibel)
//   SPOOF_PATH=0         URL-Leiste nicht auf den echten Pfad der Zielseite setzen
const http = require("http");
const tlsMod = require("tls");
const dns = require("dns").promises;
const net = require("net");
const crypto = require("crypto");
const { Readable } = require("stream");

const NAME = "Huss Huss Hub";
const PORT = process.env.PORT || 3000;
const MAX_TEXT_BYTES = 25 * 1024 * 1024; // nur für HTML/CSS (wird umgeschrieben)
const CONNECT_TIMEOUT_MS = 20000;
const PASSWORD = process.env.PROXY_PASSWORD || "";
const NO_JS = process.env.NO_JS === "1";
const SPOOF = process.env.SPOOF_PATH !== "0";
const ALLOW_PRIVATE = process.env.ALLOW_PRIVATE === "1"; // nur für lokale Tests!
const UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36";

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

const FAVICON_SVG =
  "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'><defs><linearGradient id='g' x1='0' y1='0' x2='1' y2='1'>" +
  "<stop offset='0' stop-color='#8b7bff'/><stop offset='1' stop-color='#40c4ff'/></linearGradient></defs>" +
  "<rect width='64' height='64' rx='18' fill='url(#g)'/>" +
  "<text x='32' y='45' font-size='34' text-anchor='middle' fill='white' font-family='Arial' font-weight='800'>H</text></svg>";
const FAVICON = "data:image/svg+xml," + encodeURIComponent(FAVICON_SVG);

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

function normalizeInput(raw) {
  let u = (raw || "").trim();
  if (!u) throw new Error("Keine URL angegeben.");
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(u)) u = "https://" + u;
  const url = new URL(u);
  if (!["http:", "https:"].includes(url.protocol)) throw new Error("Nur http/https erlaubt.");
  return url;
}

function resolveQuery(q) {
  q = (q || "").trim();
  if (!q) return null;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(q)) return q;
  if (!/\s/.test(q) && /^[^\s/]+\.[a-z]{2,}(:\d+)?([/?#].*)?$/i.test(q)) return "https://" + q;
  return "https://duckduckgo.com/html/?q=" + encodeURIComponent(q);
}

// ---------- Cookies ----------
// Browser ↔ Proxy: hhh_sid (Sitzung), hhh_t (zuletzt geöffnete Seite, für Notfall-Zuordnung).
// Proxy ↔ Zielseiten: eigener Cookie-Speicher pro Sitzung (Zielseiten-Cookies landen nie im Browser).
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
  if (!s) s = { id: crypto.randomBytes(16).toString("hex"), jar: [] };
  SESSIONS.delete(s.id);
  SESSIONS.set(s.id, s);
  while (SESSIONS.size > 1000) SESSIONS.delete(SESSIONS.keys().next().value);
  return s;
}
const hostMatch = (host, c) => (c.hostOnly ? host === c.domain : host === c.domain || host.endsWith("." + c.domain));
function storeCookies(sess, host, list) {
  for (const sc of list) {
    const [nv, ...attrs] = sc.split(";");
    const i = nv.indexOf("=");
    if (i <= 0) continue;
    const c = { name: nv.slice(0, i).trim(), value: nv.slice(i + 1).trim(), domain: host.toLowerCase(), hostOnly: true, path: "/", expires: null, secure: false };
    for (const a of attrs) {
      const [k, ...v] = a.trim().split("=");
      const key = k.toLowerCase();
      const val = v.join("=").trim();
      if (key === "domain" && val) { c.domain = val.replace(/^\./, "").toLowerCase(); c.hostOnly = false; }
      else if (key === "path" && val.startsWith("/")) c.path = val;
      else if (key === "max-age") { const n = parseInt(val, 10); if (!isNaN(n)) c.expires = Date.now() + n * 1000; }
      else if (key === "expires" && c.expires === null) { const d = Date.parse(val); if (!isNaN(d)) c.expires = d; }
      else if (key === "secure") c.secure = true;
    }
    if (!c.hostOnly && !(host === c.domain || host.endsWith("." + c.domain))) continue;
    sess.jar = sess.jar.filter((x) => !(x.name === c.name && x.domain === c.domain && x.path === c.path));
    if (c.expires !== null && c.expires <= Date.now()) continue;
    sess.jar.push(c);
  }
  if (sess.jar.length > 200) sess.jar.splice(0, sess.jar.length - 200);
}
function cookieHeader(sess, url) {
  const now = Date.now();
  return sess.jar
    .filter((c) => (c.expires === null || c.expires > now) && hostMatch(url.hostname, c) && url.pathname.startsWith(c.path) && (!c.secure || url.protocol === "https:"))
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
function shimMain(B, SPOOF, NAME) {
  var ORIGIN = location.origin;
  var REAL = new URL(B);
  var isTop = window.top === window.self;
  var spoof = SPOOF && isTop;
  var PROXIED = /^\/p\/https?\/[^\/?#]+/;
  window.__hhhOrigin = REAL.origin;
  window.__hhhURL = B;

  if (isTop) {
    // Fenster merkt sich die Zielseite (für Reload/Navigation auf "/pfad" ohne /p/-Präfix)
    try { window.name = "__hhh:" + REAL.origin; } catch (e) {}
    // URL-Leiste zeigt den echten Pfad, damit Single-Page-Apps (Router) richtig starten
    if (spoof) {
      try { history.replaceState(history.state, "", REAL.pathname + REAL.search + location.hash); } catch (e) {}
    }
    // Tab-Titel bleibt fest
    try {
      Object.defineProperty(Document.prototype, "title", {
        get: function () { return NAME; },
        set: function () {},
        configurable: true,
      });
    } catch (e) {}
  }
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

  if (window.fetch) {
    var of = window.fetch;
    window.fetch = function (i, o) {
      try {
        if (typeof i === "string" || i instanceof URL) i = px(i);
        else if (i && i.url) i = new Request(px(i.url), i);
      } catch (e) {}
      return of.call(this, i, o);
    };
  }
  var xo = XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open = function (m, u) {
    arguments[1] = px(u);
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
  if (window.Worker) {
    var OW = window.Worker;
    window.Worker = function (u, o) { return new OW(px(u), o); };
    window.Worker.prototype = OW.prototype;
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
      var pu = (location.protocol === "https:" ? "wss:" : "ws:") + "//" + location.host + "/__ws?url=" + encodeURIComponent(a.href);
      return p === undefined ? new OWS(pu) : new OWS(pu, p);
    };
    PWS.prototype = OWS.prototype;
    ["CONNECTING", "OPEN", "CLOSING", "CLOSED"].forEach(function (k) { PWS[k] = OWS[k]; });
    window.WebSocket = PWS;
  }

  // postMessage zwischen Seite und eingebettetem Spiel: Herkunftsprüfungen sollen weiter klappen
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
  // document.referrer in iframes = echte Adresse der einbettenden Seite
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
  var URL_ATTRS = { src: 1, href: 1, poster: 1, "data-src": 1, "data-original": 1, "data-lazy-src": 1 };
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

  document.addEventListener("submit", function (e) {
    try {
      var f = e.target;
      if (e.defaultPrevented || !f || f.tagName !== "FORM") return;
      var act = f.getAttribute("action") || "";
      var real = unpx(act) || new URL(act || base(), base()).href;
      if ((f.method || "get").toLowerCase() === "post") {
        osa.call(f, "action", px(real));
        return;
      }
      e.preventDefault();
      var u = new URL(real);
      u.search = new URLSearchParams(new FormData(f)).toString();
      location.href = px(u.href);
    } catch (err) {}
  }, false);

  // nachträglich eingefügte Elemente; fremde <title>/Favicons werden entfernt
  function fix(el) {
    if (!el || el.nodeType !== 1) return;
    if (el instanceof HTMLTitleElement && !el.hasAttribute("data-hhh")) { el.remove(); return; }
    if (el instanceof HTMLLinkElement && /icon/i.test(el.getAttribute("rel") || "") && !el.hasAttribute("data-hhh")) { el.remove(); return; }
    var list = [el].concat([].slice.call(el.querySelectorAll("[src],[href],[srcset],[poster],[data-src]")));
    list.forEach(function (n) {
      ["src", "href", "poster", "data-src"].forEach(function (a) {
        var v = n.getAttribute(a);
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

// === Schwebende Leiste (nur im obersten Fenster) ===
function barMain(B) {
  if (window.top !== window.self) return;
  var CSS =
    "*{box-sizing:border-box;font-family:system-ui,-apple-system,Segoe UI,sans-serif}" +
    ".wrap{pointer-events:auto;margin:10px;display:flex;align-items:center;gap:4px;padding:5px;border-radius:16px;" +
    "background:rgba(18,20,30,.84);backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);" +
    "border:1px solid rgba(255,255,255,.12);box-shadow:0 8px 30px rgba(0,0,0,.35);color:#fff;max-width:calc(100vw - 20px)}" +
    "button{all:unset;cursor:pointer;width:32px;height:32px;display:grid;place-items:center;border-radius:10px;font-size:15px;color:#dfe3ff;flex:none}" +
    "button:hover{background:rgba(255,255,255,.14)}" +
    ".brand{font-weight:700;font-size:13px;padding:0 8px;background:linear-gradient(90deg,#a99cff,#5cc8ff);" +
    "-webkit-background-clip:text;background-clip:text;color:transparent;cursor:pointer;white-space:nowrap}" +
    "input{border:0;outline:0;width:min(36vw,380px);min-width:80px;padding:8px 12px;border-radius:10px;" +
    "background:rgba(255,255,255,.09);font-size:13px;color:#fff}" +
    "input:focus{background:rgba(255,255,255,.17)}" +
    ".mini{pointer-events:auto;margin:10px;width:38px;height:38px;border-radius:12px;background:rgba(18,20,30,.84);" +
    "border:1px solid rgba(255,255,255,.12);font-weight:800;color:#fff;font-size:15px}" +
    ".hide{display:none!important}" +
    "@media(max-width:560px){.brand{display:none}}";
  var HTML =
    '<div class="wrap" id="w">' +
    '<button id="b" title="Zurück">←</button><button id="f" title="Vor">→</button><button id="r" title="Neu laden">⟳</button>' +
    '<span class="brand" id="h" title="Startseite">Huss Huss Hub</span>' +
    '<input id="u" spellcheck="false" autocomplete="off" placeholder="Suche oder Adresse">' +
    '<button id="fs" title="Vollbild">⛶</button><button id="x" title="Ausblenden">–</button></div>' +
    '<button class="mini hide" id="m" title="Leiste einblenden">H</button>';

  try {
    var r = JSON.parse(localStorage.getItem("hhh_recent") || "[]").filter(function (x) { return x !== B; });
    r.unshift(B);
    localStorage.setItem("hhh_recent", JSON.stringify(r.slice(0, 8)));
  } catch (e) {}

  function mk() {
    if (document.getElementById("hhh-bar")) return;
    var host = document.createElement("div");
    host.id = "hhh-bar";
    host.style.cssText = "all:initial;position:fixed;top:0;left:0;right:0;z-index:2147483647;pointer-events:none;display:flex;justify-content:center;";
    var root = host.attachShadow({ mode: "open" });
    root.innerHTML = "<style>" + CSS + "</style>" + HTML;
    var $ = function (id) { return root.getElementById(id); };
    $("u").value = B;
    ["keydown", "keyup", "keypress"].forEach(function (ev) {
      $("u").addEventListener(ev, function (e) {
        e.stopPropagation();
        if (ev === "keydown" && e.key === "Enter") location.href = "/__go?q=" + encodeURIComponent($("u").value);
      });
    });
    $("b").onclick = function () { history.back(); };
    $("f").onclick = function () { history.forward(); };
    $("r").onclick = function () { location.reload(); };
    $("h").onclick = function () { location.href = "/__hub"; };
    $("fs").onclick = function () {
      var d = document;
      if (d.fullscreenElement) d.exitFullscreen();
      else if (d.documentElement.requestFullscreen) d.documentElement.requestFullscreen();
    };
    function setMin(v) {
      $("w").classList.toggle("hide", v);
      $("m").classList.toggle("hide", !v);
      host.style.justifyContent = v ? "flex-end" : "center";
      try { localStorage.setItem("hhh_min", v ? "1" : "0"); } catch (e) {}
    }
    $("x").onclick = function () { setMin(true); };
    $("m").onclick = function () { setMin(false); };
    try { if (localStorage.getItem("hhh_min") === "1") setMin(true); } catch (e) {}
    document.documentElement.appendChild(host);
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", mk);
  else mk();
}
const BAR_SRC = barMain.toString();

function rewriteHtml(html, base, topLevel) {
  if (NO_JS) {
    html = html
      .replace(/<script\b[\s\S]*?<\/script\s*>/gi, "")
      .replace(/\son[a-z]+\s*=\s*("[^"]*"|'[^']*')/gi, "");
  }
  html = html
    .replace(/<base\b[^>]*>/gi, "")
    .replace(/<meta[^>]+http-equiv=["']?content-security-policy["']?[^>]*>/gi, "")
    .replace(/<meta[^>]+name=["']?referrer["']?[^>]*>/gi, "")
    .replace(/<title\b[^>]*>[\s\S]*?<\/title\s*>/i, "") // Titel der Zielseite entfernen
    .replace(/<link\b[^>]*\brel\s*=\s*["']?[^"'>]*icon[^>]*>/gi, "") // Favicons der Zielseite entfernen
    .replace(/\s(?:integrity|nonce)\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)/gi, "");

  const ATTR = "href|src|poster|data-src|data-original|data-lazy-src|data-lazy|data-url|data-image";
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
    /(<meta[^>]+http-equiv=["']?refresh["']?[^>]*content=["'][^"']*?url=)([^"'>]+)/i,
    (m, pre, v) => pre + (toProxy(v, base) || v)
  );
  html = rewriteCss(html, base);

  const j = JSON.stringify(base).replace(/</g, "\\u003c");
  let inject = `<title data-hhh>${NAME}</title><link rel="icon" type="image/svg+xml" data-hhh href="${FAVICON}">`;
  if (!NO_JS) inject += `<script>(${SHIM_SRC})(${j},${SPOOF},${JSON.stringify(NAME)});</script>`;
  if (topLevel && !NO_JS) inject += `<script>(${BAR_SRC})(${j});</script>`;
  html = /<head[^>]*>/i.test(html) ? html.replace(/<head[^>]*>/i, (m) => m + inject) : inject + html;

  if (topLevel && NO_JS) {
    const pill = `<a href="/__hub" style="position:fixed;top:10px;left:10px;z-index:2147483647;background:#14161f;color:#cfd4ff;font:600 13px system-ui;padding:8px 12px;border-radius:12px;text-decoration:none">← ${NAME}</a>`;
    html = /<body[^>]*>/i.test(html) ? html.replace(/<body[^>]*>/i, (m) => m + pill) : html + pill;
  }
  return html;
}

function decodeBuf(buf, type) {
  let cs = (/charset=["']?([\w-]+)/i.exec(type || "") || [])[1];
  if (!cs) cs = (/<meta[^>]+charset=["']?([\w-]+)/i.exec(buf.subarray(0, 2048).toString("latin1")) || [])[1];
  try { return new TextDecoder(cs || "utf-8").decode(buf); } catch { return buf.toString("utf8"); }
}

// ---------- Oberfläche ----------
const BASE_CSS = `
:root{color-scheme:dark;--bg:#0b0d14;--card:rgba(255,255,255,.055);--line:rgba(255,255,255,.1);--txt:#eef0ff;--mut:#9aa1c7;--a:#8b7bff;--b:#40c4ff}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;font-family:system-ui,-apple-system,"Segoe UI",sans-serif;color:var(--txt);background:var(--bg);
background-image:radial-gradient(900px 500px at 15% -10%,rgba(139,123,255,.28),transparent 60%),radial-gradient(800px 500px at 100% 0%,rgba(64,196,255,.2),transparent 60%),radial-gradient(700px 500px at 50% 120%,rgba(255,92,200,.12),transparent 60%)}
`;

const SITES = [
  ["🔎", "DuckDuckGo", "https://duckduckgo.com/html/"],
  ["📚", "Wikipedia", "https://de.wikipedia.org/"],
  ["🎮", "CrazyGames", "https://www.crazygames.com/"],
  ["🕹️", "Poki", "https://poki.com/"],
  ["👾", "Y8 Games", "https://www.y8.com/"],
  ["🧩", "itch.io", "https://itch.io/games/html5"],
];

// Weiterleitung auf die zuletzt geöffnete Seite dieses Tabs (window.name) – oder Startseite
const RESUME_JS =
  'try{var n=window.name;if(n&&n.indexOf("__hhh:")===0){var o=n.slice(6),i=o.indexOf("://");' +
  'if(i>0){location.replace("/p/"+o.slice(0,i)+"/"+o.slice(i+3)+location.pathname+location.search+location.hash);}}}catch(e){}';

function indexHtml(resume) {
  return `<!doctype html><html lang="de"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${NAME}</title><link rel="icon" type="image/svg+xml" href="${FAVICON}">
<script>${resume ? RESUME_JS : 'try{window.name="";}catch(e){}'}</script>
<style>${BASE_CSS}
main{width:min(760px,92vw);margin:0 auto;padding:12vh 0 40px;text-align:center}
.logo{width:76px;height:76px;margin:0 auto 18px;border-radius:24px;display:grid;place-items:center;font-size:40px;font-weight:800;
background:linear-gradient(135deg,var(--a),var(--b));box-shadow:0 14px 50px rgba(100,120,255,.45)}
h1{margin:0;font-size:clamp(34px,7vw,56px);letter-spacing:-.02em;line-height:1.05;
background:linear-gradient(90deg,#fff,#bfc6ff 55%,#7fd8ff);-webkit-background-clip:text;background-clip:text;color:transparent}
.tag{margin:12px 0 34px;color:var(--mut);font-size:17px}
form{position:relative}
form input{width:100%;padding:19px 130px 19px 54px;border-radius:20px;border:1px solid var(--line);background:rgba(255,255,255,.07);
color:var(--txt);font-size:17px;outline:0;backdrop-filter:blur(10px);transition:.2s}
form input:focus{border-color:var(--a);box-shadow:0 0 0 4px rgba(139,123,255,.25);background:rgba(255,255,255,.1)}
form .ic{position:absolute;left:20px;top:50%;transform:translateY(-50%);font-size:19px;opacity:.7}
form button{position:absolute;right:8px;top:8px;bottom:8px;padding:0 24px;border:0;border-radius:14px;cursor:pointer;color:#fff;font-size:16px;font-weight:600;
background:linear-gradient(135deg,var(--a),var(--b));transition:.15s}
form button:hover{filter:brightness(1.1);transform:translateY(-1px)}
.grid{margin:34px 0 0;display:grid;grid-template-columns:repeat(auto-fill,minmax(140px,1fr));gap:12px}
.card{display:flex;flex-direction:column;align-items:center;gap:8px;padding:18px 10px;border-radius:18px;background:var(--card);
border:1px solid var(--line);color:var(--txt);text-decoration:none;font-weight:600;font-size:14px;transition:.18s}
.card:hover{transform:translateY(-3px);border-color:rgba(139,123,255,.6);background:rgba(255,255,255,.09)}
.ico{font-size:28px}
#recent{margin-top:30px;text-align:left}
#recent h2{font-size:13px;font-weight:600;color:var(--mut);text-transform:uppercase;letter-spacing:.08em;margin:0 0 10px;display:flex;justify-content:space-between}
#recent button{all:unset;cursor:pointer;color:var(--mut);font-size:12px;text-transform:none;letter-spacing:0}
#recent button:hover{color:var(--txt)}
.chip{display:inline-block;margin:0 8px 8px 0;padding:8px 14px;border-radius:999px;background:var(--card);border:1px solid var(--line);
color:var(--txt);text-decoration:none;font-size:13px}
.chip:hover{border-color:var(--a)}
footer{margin-top:44px;color:var(--mut);font-size:12.5px;line-height:1.6}
</style></head><body><main>
<div class="logo">H</div>
<h1>${NAME}</h1>
<p class="tag">Dein Tor ins Netz – Adresse eingeben oder einfach suchen.</p>
<form action="/__go" method="get">
<span class="ic">🔍</span>
<input name="q" placeholder="Suche oder Adresse eingeben …" autofocus required autocomplete="off" spellcheck="false">
<button>Los</button>
</form>
<div class="grid">
${SITES.map(([i, n, u]) => `<a class="card" href="/__go?q=${encodeURIComponent(u)}"><span class="ico">${i}</span>${n}</a>`).join("\n")}
</div>
<section id="recent" hidden><h2><span>Zuletzt besucht</span><button id="clear">Verlauf löschen</button></h2><div id="rlist"></div></section>
<footer>Seitentitel und Symbol im Tab bleiben immer „${NAME}“. Spiele laufen je nach Seite unterschiedlich gut.</footer>
</main>
<script>
(function(){
  var box=document.getElementById("recent"),list=document.getElementById("rlist"),r=[];
  try{r=JSON.parse(localStorage.getItem("hhh_recent")||"[]");}catch(e){}
  r=r.filter(function(u){return typeof u==="string"&&u.indexOf("http")===0;}).slice(0,6);
  if(!r.length)return;
  box.hidden=false;
  r.forEach(function(u){
    var a=document.createElement("a");a.className="chip";a.href="/__go?q="+encodeURIComponent(u);a.title=u;
    try{a.textContent=new URL(u).host;}catch(e){a.textContent=u;}
    list.appendChild(a);
  });
  document.getElementById("clear").onclick=function(){try{localStorage.removeItem("hhh_recent");}catch(e){}box.hidden=true;};
})();
</script></body></html>`;
}
const INDEX_RESUME = indexHtml(true);
const INDEX_HUB = indexHtml(false);

// Kleine Seite für Navigationen auf "/irgendwas" ohne /p/-Präfix (z. B. location.href = "/spiel")
const BOOTSTRAP = `<!doctype html><meta charset="utf-8"><title>${NAME}</title><link rel="icon" type="image/svg+xml" href="${FAVICON}">
<body style="background:#0b0d14"><script>${RESUME_JS}location.replace("/__hub");</script>`;

function sendError(res, code, msg) {
  res.writeHead(code, { "content-type": "text/html; charset=utf-8" });
  res.end(`<!doctype html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${NAME}</title><link rel="icon" type="image/svg+xml" href="${FAVICON}"><style>${BASE_CSS}
.box{width:min(520px,90vw);margin:18vh auto;padding:32px;border-radius:22px;background:var(--card);border:1px solid var(--line);text-align:center}
h2{margin:0 0 8px}p{color:var(--mut);margin:0 0 22px;line-height:1.5}
a{display:inline-block;padding:11px 22px;border-radius:14px;background:linear-gradient(135deg,var(--a),var(--b));color:#fff;text-decoration:none;font-weight:600}
</style></head><body><div class="box"><div style="font-size:44px">😵</div><h2>Das hat nicht geklappt</h2><p>${esc(msg)}</p><a href="/__hub">Zur Startseite</a></div></body></html>`);
}

function validOrigin(o) {
  try { const u = new URL(o); return /^https?:$/.test(u.protocol) ? u.origin : null; } catch { return null; }
}

// Anfragen außerhalb von /p/: Navigationen → Bootstrap (window.name); Teilressourcen → Referer/Cookie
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

// Echte URL der einbettenden Seite (für Hotlink-Schutz/CORS auf Spiele-CDNs)
function realReferer(req) {
  try {
    const ref = new URL(req.headers.referer || "");
    const m = PROXY_PATH_RE.exec(ref.pathname + ref.search);
    if (m) return `${m[1]}://${m[2]}${m[3] || "/"}${m[4] || ""}`;
  } catch {}
  return null;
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

const server = http.createServer(async (req, res) => {
  if (!authorized(req)) {
    res.writeHead(401, { "www-authenticate": `Basic realm="${NAME}"` });
    return res.end("Login nötig");
  }
  const reqUrl = new URL(req.url, "http://localhost");
  const cookies = parseCookies(req.headers.cookie);

  if (reqUrl.pathname === "/favicon.ico") {
    res.writeHead(200, { "content-type": "image/svg+xml", "cache-control": "public, max-age=86400" });
    return res.end(FAVICON_SVG);
  }
  if (reqUrl.pathname === "/__hub") {
    res.writeHead(200, {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "set-cookie": [cookieStr(req, "hhh_t", "", 0)],
    });
    return res.end(INDEX_HUB);
  }
  if (reqUrl.pathname === "/__go") {
    try {
      const resolved = resolveQuery(reqUrl.searchParams.get("q"));
      if (!resolved) throw new Error("Bitte eine Adresse oder einen Suchbegriff eingeben.");
      res.writeHead(302, { location: proxify(normalizeInput(resolved).href) });
      return res.end();
    } catch (e) {
      return sendError(res, 400, e.message);
    }
  }

  const m = PROXY_PATH_RE.exec(req.url);
  if (!m) {
    if (reqUrl.pathname === "/") {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
      return res.end(INDEX_RESUME);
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
  if (cookies.hhh_sid !== sess.id) setCookies.push(cookieStr(req, "hhh_sid", sess.id, 60 * 60 * 24 * 30));
  const withCookies = (o) => (setCookies.length ? { ...o, "set-cookie": setCookies } : o);

  let target;
  try {
    target = new URL(`${m[1]}://${m[2]}${m[3]}${m[4] || ""}`);
    await assertPublicHost(target.hostname);

    const dest = req.headers["sec-fetch-dest"];
    const isNav = dest === "document" || (!dest && /text\/html/.test(req.headers.accept || ""));
    const refReal = realReferer(req);
    const headers = {
      "user-agent": UA,
      accept: req.headers.accept || "*/*",
      "accept-language": req.headers["accept-language"] || "en",
      referer: refReal || target.origin + "/",
    };
    if (isNav) headers["upgrade-insecure-requests"] = "1";
    if (req.headers.range) headers.range = req.headers.range;
    if (req.headers.origin || !["GET", "HEAD"].includes(req.method)) {
      headers.origin = refReal ? new URL(refReal).origin : target.origin;
    }
    const ch = cookieHeader(sess, target);
    if (ch) headers.cookie = ch;
    let body;
    if (!["GET", "HEAD"].includes(req.method)) {
      body = await readBody(req, 8 * 1024 * 1024);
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
    if (upstream.status >= 400) console.log(`[${upstream.status}] ${req.method} ${target.href}`);

    if (upstream.status >= 300 && upstream.status < 400 && upstream.headers.get("location")) {
      const loc = new URL(upstream.headers.get("location"), target).href;
      res.writeHead(upstream.status, withCookies({ location: proxify(loc) }));
      return res.end();
    }

    const type = upstream.headers.get("content-type") || "application/octet-stream";
    const isHtml = /text\/html|application\/xhtml/i.test(type);
    const isCss = /text\/css/i.test(type);

    // Bot-Schutz erkannt (z. B. Cloudflare-Challenge)? Dann verständliche Meldung statt kaputter Seite.
    const srv = (upstream.headers.get("server") || "").toLowerCase();
    if (isHtml && [403, 429, 503].includes(upstream.status) && (upstream.headers.get("cf-mitigated") || srv.includes("cloudflare"))) {
      throw new Error(
        `${target.host} blockiert Anfragen von diesem Server (Bot-Schutz, Status ${upstream.status}). ` +
        "Das lässt sich im Proxy nicht umgehen. Manchmal klappt es, wenn der Proxy von einer privaten Internetverbindung (z. B. zuhause) statt aus dem Rechenzentrum läuft."
      );
    }

    const out = { "content-type": type, "x-content-type-options": "nosniff", "referrer-policy": "same-origin" };
    for (const h of ["content-range", "accept-ranges", "content-disposition", "cache-control", "last-modified", "etag"]) {
      if (upstream.headers.get(h)) out[h] = upstream.headers.get(h);
    }
    if (NO_JS) out["content-security-policy"] = "script-src 'none'; object-src 'none'";

    if (isHtml || isCss) {
      const buf = Buffer.from(await upstream.arrayBuffer());
      if (buf.length > MAX_TEXT_BYTES) throw new Error("Seite zu groß.");
      let payload;
      if (isHtml) {
        const topLevel = !["iframe", "frame", "embed", "object"].includes(dest);
        payload = Buffer.from(rewriteHtml(decodeBuf(buf, type), target.href, topLevel));
        out["content-type"] = "text/html; charset=utf-8";
        out["cache-control"] = "no-store";
        delete out.etag;
        delete out["last-modified"];
        if (topLevel && isNav) setCookies.push(cookieStr(req, "hhh_t", encodeURIComponent(target.origin), null));
      } else {
        payload = Buffer.from(rewriteCss(decodeBuf(buf, type), target.href));
        out["content-type"] = "text/css; charset=utf-8";
      }
      res.writeHead(upstream.status, withCookies(out));
      return res.end(req.method === "HEAD" ? undefined : payload);
    }

    // Alles andere (Bilder, Audio, WASM, Spieldaten …) wird gestreamt.
    if (!upstream.headers.get("content-encoding") && upstream.headers.get("content-length")) {
      out["content-length"] = upstream.headers.get("content-length");
    }
    res.writeHead(upstream.status, withCookies(out));
    if (!upstream.body || req.method === "HEAD") return res.end();
    Readable.fromWeb(upstream.body).on("error", () => res.destroy()).pipe(res);
  } catch (e) {
    console.log(`[ERR] ${req.method} ${target ? target.href : req.url} – ${e.message}`);
    if (res.headersSent) return res.destroy();
    const timeout = e.name === "AbortError" || e.name === "TimeoutError" || /timeout/.test(e.message || "");
    sendError(res, 502, timeout ? "Zeitüberschreitung beim Laden der Seite." : e.message);
  }
});

// WebSocket-Tunnel: /__ws?url=wss://...
server.on("upgrade", (req, socket, head) => {
  (async () => {
    try {
      if (!authorized(req)) { socket.end("HTTP/1.1 401 Unauthorized\r\n\r\n"); return; }
      const u = new URL(req.url, "http://x");
      if (u.pathname !== "/__ws") throw new Error("bad path");
      const t = new URL(u.searchParams.get("url"));
      if (!/^(ws|wss|http|https):$/.test(t.protocol)) throw new Error("bad protocol");
      await assertPublicHost(t.hostname);
      const secure = /^(wss|https):$/.test(t.protocol);
      const port = Number(t.port) || (secure ? 443 : 80);
      const up = secure
        ? tlsMod.connect({ host: t.hostname, port, servername: t.hostname })
        : net.connect(port, t.hostname);
      up.on("error", () => socket.destroy());
      socket.on("error", () => up.destroy());
      up.once(secure ? "secureConnect" : "connect", () => {
        const h = { ...req.headers, host: t.host, origin: t.origin.replace(/^ws/, "http") };
        delete h.authorization;
        delete h.cookie;
        let raw = `GET ${t.pathname}${t.search} HTTP/1.1\r\n`;
        for (const [k, v] of Object.entries(h)) raw += `${k}: ${v}\r\n`;
        up.write(raw + "\r\n");
        if (head && head.length) up.write(head);
        up.pipe(socket);
        socket.pipe(up);
      });
    } catch {
      socket.destroy();
    }
  })();
});

server.listen(PORT, () =>
  console.log(`${NAME} läuft auf http://localhost:${PORT}${PASSWORD ? " (Passwortschutz an)" : ""}${NO_JS ? " (ohne JS)" : ""}`)
);
