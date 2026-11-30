// Web-Proxy v2 – Node.js 18+, keine Abhängigkeiten.
// Start: node server.js  →  http://localhost:3000
// Optionale Umgebungsvariablen:
//   PORT=3000            Port
//   PROXY_PASSWORD=...   Passwortschutz (Browser-Login, Benutzername egal)
//   NO_JS=1              Skripte der Zielseiten entfernen (sicherer, weniger kompatibel)
const http = require("http");
const dns = require("dns").promises;
const net = require("net");
const crypto = require("crypto");

const PORT = process.env.PORT || 3000;
const MAX_BYTES = 25 * 1024 * 1024;
const TIMEOUT_MS = 20000;
const PASSWORD = process.env.PROXY_PASSWORD || "";
const NO_JS = process.env.NO_JS === "1";
const ALLOW_PRIVATE = process.env.ALLOW_PRIVATE === "1"; // nur für lokale Tests!
const UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36";

const esc = (s) =>
  String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

const ENT = { amp: "&", quot: '"', lt: "<", gt: ">", apos: "'", "#39": "'", "#x27": "'", "#x2f": "/", "#47": "/", "#38": "&", "#x26": "&" };
const decodeEntities = (s) => s.replace(/&(amp|quot|lt|gt|apos|#39|#x27|#x2F|#47|#38|#x26);/gi, (m, e) => ENT[e.toLowerCase()]);

const proxify = (abs) => "/proxy?url=" + encodeURIComponent(abs);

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

// Läuft im Browser der Zielseite: biegt dynamisch erzeugte Anfragen auf den Proxy um.
function shimMain(B) {
  var ORIGIN = location.origin;
  function px(u) {
    try {
      if (u == null) return u;
      u = String(u).trim();
      if (!u || /^(data:|blob:|javascript:|mailto:|tel:|about:|#)/i.test(u)) return u;
      if (u.indexOf("/proxy?url=") === 0) return u;
      if (/^https?:\/\//i.test(u)) {
        var x = new URL(u);
        if (x.origin === ORIGIN) {
          if (x.pathname === "/proxy") return x.pathname + x.search;
          u = x.pathname + x.search + x.hash;
        }
      }
      var a = new URL(u, B);
      if (!/^https?:$/.test(a.protocol)) return u;
      return "/proxy?url=" + encodeURIComponent(a.href);
    } catch (e) {
      return u;
    }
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

  // URL-Leiste nicht verändern (sonst zeigt sie auf eine kaputte Proxy-Adresse)
  ["pushState", "replaceState"].forEach(function (m) {
    var o = history[m];
    history[m] = function (s, t) { return o.call(history, s, t); };
  });
  try {
    if (navigator.serviceWorker) {
      navigator.serviceWorker.register = function () { return Promise.reject(new Error("vom Proxy blockiert")); };
    }
  } catch (e) {}

  // Formulare: action wird nicht serverseitig umgeschrieben, daher hier.
  document.addEventListener("submit", function (e) {
    try {
      var f = e.target;
      if (e.defaultPrevented || !f || f.tagName !== "FORM") return;
      var act = f.getAttribute("action") || "";
      var real = act.indexOf("/proxy?url=") === 0 ? decodeURIComponent(act.slice(11)) : new URL(act || B, B).href;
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

  // Per innerHTML & Co. nachgeladene Elemente nachträglich umschreiben
  function fix(el) {
    if (!el || el.nodeType !== 1) return;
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

function rewriteHtml(html, base) {
  if (NO_JS) {
    html = html
      .replace(/<script\b[\s\S]*?<\/script\s*>/gi, "")
      .replace(/\son[a-z]+\s*=\s*("[^"]*"|'[^']*')/gi, "");
  }
  html = html
    .replace(/<base\b[^>]*>/gi, "")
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

  const shimTag = NO_JS ? "" : `<script>(${SHIM_SRC})(${JSON.stringify(base).replace(/</g, "\\u003c")});</script>`;
  html = /<head[^>]*>/i.test(html) ? html.replace(/<head[^>]*>/i, (m) => m + shimTag) : shimTag + html;

  const bar = `<div style="position:fixed;top:0;left:0;right:0;z-index:2147483647;background:#111;color:#fff;font:13px system-ui;padding:6px 10px;display:flex;gap:8px">
<a href="/" style="color:#8cf">← Proxy</a><span style="opacity:.7;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(base)}</span></div><div style="height:32px"></div>`;
  return /<body[^>]*>/i.test(html) ? html.replace(/<body[^>]*>/i, (m) => m + bar) : html + bar;
}

function decodeBuf(buf, type) {
  let cs = (/charset=["']?([\w-]+)/i.exec(type || "") || [])[1];
  if (!cs) cs = (/<meta[^>]+charset=["']?([\w-]+)/i.exec(buf.subarray(0, 2048).toString("latin1")) || [])[1];
  try { return new TextDecoder(cs || "utf-8").decode(buf); } catch { return buf.toString("utf8"); }
}

// ---------- Server ----------
const INDEX = `<!doctype html><html lang="de"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Web Proxy</title>
<style>
body{font-family:system-ui,sans-serif;background:#0f1115;color:#eee;display:grid;place-items:center;min-height:100vh;margin:0}
form{width:min(560px,92vw)}h1{font-weight:600}
input{width:100%;box-sizing:border-box;padding:14px;border-radius:10px;border:1px solid #333;background:#1a1d24;color:#fff;font-size:16px}
button{margin-top:12px;padding:12px 20px;border:0;border-radius:10px;background:#4f8cff;color:#fff;font-size:16px;cursor:pointer}
small{display:block;margin-top:14px;opacity:.6}
</style>
<form action="/proxy" method="get">
<h1>🌐 Web Proxy</h1>
<input name="url" placeholder="https://example.com" autofocus required>
<button>Seite laden</button>
<small>Cookies/Logins werden nicht weitergegeben. Komplexe Web-Apps funktionieren nur teilweise.</small>
</form></html>`;

function sendError(res, code, msg) {
  res.writeHead(code, { "content-type": "text/html; charset=utf-8" });
  res.end(`<!doctype html><meta charset="utf-8"><body style="font-family:system-ui;padding:2rem"><h2>Fehler</h2><p>${esc(msg)}</p><a href="/">Zurück</a>`);
}

// Anfragen, die am Proxy vorbei auf "/irgendwas" gehen (z.B. von JS/CSS erzeugt):
// über den Referer der echten Seite zuordnen und umleiten.
function fallback(req, res, reqUrl) {
  try {
    const ref = new URL(req.headers.referer || "");
    const real = ref.pathname === "/proxy" ? ref.searchParams.get("url") : null;
    if (real) {
      const target = new URL(reqUrl.pathname + reqUrl.search, real).href;
      res.writeHead(307, { location: proxify(target) });
      return res.end();
    }
  } catch {}
  sendError(res, 404, "Nicht gefunden.");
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

http
  .createServer(async (req, res) => {
    if (!authorized(req)) {
      res.writeHead(401, { "www-authenticate": 'Basic realm="proxy"' });
      return res.end("Login nötig");
    }
    const reqUrl = new URL(req.url, "http://localhost");
    if (reqUrl.pathname === "/") {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      return res.end(INDEX);
    }
    if (reqUrl.pathname !== "/proxy") return fallback(req, res, reqUrl);

    try {
      const target = normalizeInput(reqUrl.searchParams.get("url"));
      await assertPublicHost(target.hostname);

      const headers = {
        "user-agent": UA,
        accept: req.headers.accept || "*/*",
        "accept-language": req.headers["accept-language"] || "en",
        referer: target.origin + "/",
      };
      if (req.headers.range) headers.range = req.headers.range;
      let body;
      if (!["GET", "HEAD"].includes(req.method)) {
        body = await readBody(req, 5 * 1024 * 1024);
        if (req.headers["content-type"]) headers["content-type"] = req.headers["content-type"];
      }

      const upstream = await fetch(target, {
        method: req.method,
        body,
        redirect: "manual",
        signal: AbortSignal.timeout(TIMEOUT_MS),
        headers,
      });

      if (upstream.status >= 300 && upstream.status < 400 && upstream.headers.get("location")) {
        const loc = new URL(upstream.headers.get("location"), target).href;
        res.writeHead(upstream.status, { location: proxify(loc) });
        return res.end();
      }

      const buf = Buffer.from(await upstream.arrayBuffer());
      if (buf.length > MAX_BYTES) throw new Error("Antwort zu groß.");

      const type = upstream.headers.get("content-type") || "application/octet-stream";
      const out = {
        "content-type": type,
        "x-content-type-options": "nosniff",
        "referrer-policy": "same-origin",
      };
      for (const h of ["content-range", "accept-ranges", "content-disposition", "cache-control"]) {
        if (upstream.headers.get(h)) out[h] = upstream.headers.get(h);
      }
      if (NO_JS) out["content-security-policy"] = "script-src 'none'; object-src 'none'";

      let payload = buf;
      if (/text\/html|application\/xhtml/i.test(type)) {
        payload = Buffer.from(rewriteHtml(decodeBuf(buf, type), target.href));
        out["content-type"] = "text/html; charset=utf-8";
      } else if (/text\/css/i.test(type)) {
        payload = Buffer.from(rewriteCss(decodeBuf(buf, type), target.href));
        out["content-type"] = "text/css; charset=utf-8";
      }

      res.writeHead(upstream.status, out);
      res.end(req.method === "HEAD" ? undefined : payload);
    } catch (e) {
      sendError(res, 502, e.name === "TimeoutError" ? "Zeitüberschreitung." : e.message);
    }
  })
  .listen(PORT, () => console.log(`Proxy läuft auf http://localhost:${PORT}${PASSWORD ? " (Passwortschutz an)" : ""}${NO_JS ? " (ohne JS)" : ""}`));
