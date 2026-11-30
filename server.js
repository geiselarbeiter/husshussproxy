// Einfacher Web-Proxy – Node.js 18+, keine Abhängigkeiten.
// Start: node server.js  →  http://localhost:3000
const http = require("http");
const dns = require("dns").promises;
const net = require("net");

const PORT = process.env.PORT || 3000;
const MAX_BYTES = 10 * 1024 * 1024; // 10 MB
const TIMEOUT_MS = 15000;

const esc = (s) =>
  String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

const proxify = (abs) => "/proxy?url=" + encodeURIComponent(abs);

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

// Schutz vor SSRF: keine internen/lokalen Adressen erlauben
async function assertPublicHost(hostname) {
  const addrs = await dns.lookup(hostname, { all: true });
  if (!addrs.length || addrs.some((a) => isPrivateIp(a.address))) {
    throw new Error("Zugriff auf interne Adressen ist nicht erlaubt.");
  }
}

function normalizeInput(raw) {
  let u = (raw || "").trim();
  if (!u) throw new Error("Keine URL angegeben.");
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(u)) u = "https://" + u;
  const url = new URL(u);
  if (!["http:", "https:"].includes(url.protocol)) throw new Error("Nur http/https erlaubt.");
  return url;
}

function rewriteHtml(html, base) {
  const abs = (v) => {
    try { return proxify(new URL(v, base).href); } catch { return v; }
  };
  const skip = (v) => /^(#|data:|javascript:|mailto:|tel:|blob:)/i.test(v.trim());

  html = html
    .replace(/<script\b[\s\S]*?<\/script\s*>/gi, "") // Skripte entfernen (Sicherheit)
    .replace(/<base\b[^>]*>/gi, "")
    .replace(/\son[a-z]+\s*=\s*("[^"]*"|'[^']*')/gi, ""); // Inline-Events entfernen

  html = html.replace(
    /(\s(?:href|src|action|poster|data-src)\s*=\s*)("([^"]*)"|'([^']*)')/gi,
    (m, pre, quoted, d, s) => {
      const v = d !== undefined ? d : s;
      if (skip(v)) return m;
      return `${pre}"${esc(abs(v))}"`;
    }
  );
  html = html.replace(/(\ssrcset\s*=\s*)("([^"]*)"|'([^']*)')/gi, (m, pre, q, d, s) => {
    const v = d !== undefined ? d : s;
    const out = v.split(",").map((part) => {
      const [u, ...rest] = part.trim().split(/\s+/);
      return [u && !skip(u) ? abs(u) : u, ...rest].join(" ");
    }).join(", ");
    return `${pre}"${esc(out)}"`;
  });
  html = rewriteCss(html, base);

  const bar = `<div style="position:fixed;top:0;left:0;right:0;z-index:2147483647;background:#111;color:#fff;font:13px system-ui;padding:6px 10px;display:flex;gap:8px">
<a href="/" style="color:#8cf">← Proxy</a><span style="opacity:.7;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(base)}</span></div><div style="height:32px"></div>`;
  return /<body[^>]*>/i.test(html) ? html.replace(/<body[^>]*>/i, (m) => m + bar) : bar + html;
}

function rewriteCss(css, base) {
  return css.replace(/url\(\s*(['"]?)([^'")]+)\1\s*\)/gi, (m, q, v) => {
    if (/^(data:|#)/i.test(v)) return m;
    try { return `url("${proxify(new URL(v, base).href)}")`; } catch { return m; }
  });
}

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
<small>Skripte werden aus Sicherheitsgründen entfernt, daher funktionieren manche dynamische Seiten nur eingeschränkt.</small>
</form></html>`;

function sendError(res, code, msg) {
  res.writeHead(code, { "content-type": "text/html; charset=utf-8" });
  res.end(`<!doctype html><meta charset="utf-8"><body style="font-family:system-ui;padding:2rem"><h2>Fehler</h2><p>${esc(msg)}</p><a href="/">Zurück</a>`);
}

http
  .createServer(async (req, res) => {
    const reqUrl = new URL(req.url, "http://localhost");
    if (reqUrl.pathname === "/") {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      return res.end(INDEX);
    }
    if (reqUrl.pathname !== "/proxy") return sendError(res, 404, "Nicht gefunden.");

    try {
      const target = normalizeInput(reqUrl.searchParams.get("url"));
      await assertPublicHost(target.hostname);

      const upstream = await fetch(target, {
        redirect: "manual",
        signal: AbortSignal.timeout(TIMEOUT_MS),
        headers: {
          "user-agent": "Mozilla/5.0 (compatible; SimpleWebProxy/1.0)",
          accept: req.headers["accept"] || "*/*",
          "accept-language": req.headers["accept-language"] || "en",
        },
      });

      // Weiterleitungen wieder durch den Proxy schicken
      if (upstream.status >= 300 && upstream.status < 400 && upstream.headers.get("location")) {
        const loc = new URL(upstream.headers.get("location"), target).href;
        res.writeHead(302, { location: proxify(loc) });
        return res.end();
      }

      const buf = Buffer.from(await upstream.arrayBuffer());
      if (buf.length > MAX_BYTES) throw new Error("Antwort zu groß.");

      const type = upstream.headers.get("content-type") || "application/octet-stream";
      const headers = {
        "content-type": type,
        "content-security-policy": "script-src 'none'; object-src 'none'",
        "x-content-type-options": "nosniff",
        "referrer-policy": "no-referrer",
      };

      let body = buf;
      if (/text\/html/i.test(type)) body = Buffer.from(rewriteHtml(buf.toString("utf8"), target.href));
      else if (/text\/css/i.test(type)) body = Buffer.from(rewriteCss(buf.toString("utf8"), target.href));

      res.writeHead(upstream.status, headers);
      res.end(body);
    } catch (e) {
      sendError(res, 502, e.name === "TimeoutError" ? "Zeitüberschreitung." : e.message);
    }
  })
  .listen(PORT, () => console.log(`Proxy läuft auf http://localhost:${PORT}`));
