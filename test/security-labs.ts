import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { createServer as createHttp, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { createServer as createHttps } from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";

/**
 * KONTROLLÜ TEST HEDEFLERİ (controlled targets)
 *
 * İki küçük lab uygulaması — internete açılmaz, yalnızca 127.0.0.1'de dinler.
 *
 *  1) ZAYIF LAB  ("weak"):  kasıtlı olarak her kontrolü başarısız edecek
 *     şekilde yapılandırılmış. HTTP, başlık yok, bayraksız çerez, rate limit
 *     yok, kullanıcıyı ele veren hata mesajı, kısa parola kuralı, yansıyan
 *     XSS, SQL hata mesajı, açık yönlendirme, açıkta .env, dizin listeleme,
 *     eski jQuery, CORS yansıtma, stack trace.
 *
 *  2) SAĞLAM LAB ("hardened"): aynı uygulamanın düzeltilmiş hali. HTTPS
 *     (test sırasında üretilen lab CA'sı ile imzalı), tüm güvenlik başlıkları,
 *     HttpOnly+Secure+SameSite çerez, 5 denemeden sonra 429, genel hata
 *     mesajı, 12 karakter parola kuralı, MFA alanı, kaçışlanmış çıktı.
 *
 * Aracın doğruluğu bu iki hedefin sonuçlarının farkıyla ölçülür:
 * zayıf lab'da beklenen her bulgu çıkmalı (doğru pozitif), sağlam lab'da
 * çıkmamalı (yanlış pozitif yok).
 *
 *   npm run lab          # ikisini de elle incelemek için ayağa kaldırır
 */

const esc = (s: string) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

function page(title: string, body: string, head = ""): string {
  return `<!doctype html><html lang="tr"><head><meta charset="utf-8"><title>${title}</title>${head}</head><body>
<nav><a href="/">Ana sayfa</a> <a href="/login">Giriş</a> <a href="/register">Kayıt ol</a> <a href="/search?q=kitap">Ara</a> <a href="/go?url=/">Yönlendir</a></nav>
${body}</body></html>`;
}

/* ------------------------------------------------------------------ */
/* ZAYIF LAB                                                           */
/* ------------------------------------------------------------------ */

function weakHandler(req: IncomingMessage, res: ServerResponse): void {
  const url = new URL(req.url ?? "/", "http://lab");
  const send = (status: number, body: string, headers: Record<string, string> = {}) => {
    res.writeHead(status, { "Content-Type": "text/html; charset=utf-8", "X-Powered-By": "Express 4.17.1", Server: "nginx/1.14.0", ...headers });
    res.end(body);
  };

  // CORS: gelen Origin'i aynen yansıtır + kimlik bilgisine izin verir
  const origin = req.headers.origin;
  if (origin) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Access-Control-Allow-Credentials", "true");
  }

  switch (url.pathname) {
    case "/":
      return send(
        200,
        page(
          "Zayıf Lab",
          `<h1>Kitap Mağazası (zayıf lab)</h1>
           <form action="/search" method="get"><input type="search" name="q"><button>Ara</button></form>
           <!-- TODO: admin şifresi geçici olarak admin123 -->
           <script>fetch('/api/items?q=a').catch(()=>{})</script>`,
          `<script src="/static/jquery-1.12.4.min.js"></script><script src="https://cdn.example.invalid/lib.js"></script>`,
        ),
        { "Set-Cookie": "sessionid=abc123; Path=/" },
      );
    case "/static/jquery-1.12.4.min.js":
      res.writeHead(200, { "Content-Type": "application/javascript" });
      return void res.end("window.jQuery = { fn: { jquery: '1.12.4' } };");
    case "/login":
      if (req.method === "POST") {
        return readBody(req, (body) => {
          const p = new URLSearchParams(body);
          // Kullanıcıyı ele veren hata mesajı + rate limit yok
          const msg = p.get("username") === "alice" ? "Wrong password for this account" : "User not found";
          send(401, page("Giriş", `<p class="error" role="alert">${msg}</p>${loginForm()}`));
        });
      }
      return send(200, page("Giriş", loginForm()));
    case "/register":
      return send(
        200,
        page(
          "Kayıt ol",
          `<h1>Register</h1><form method="post" action="/register">
             <input type="email" name="email"><input type="password" name="password" minlength="4">
             <input type="password" name="password2"><button type="submit">Kayıt ol</button></form>`,
        ),
      );
    case "/search": {
      const q = url.searchParams.get("q") ?? "";
      if (q.includes("'")) {
        // SQL hatası ve stack trace kullanıcıya sızar
        return send(500, `<pre>Error: SQLITE_ERROR: unrecognized token: "'${esc(q)}"<br> &nbsp; &nbsp;at Database.all (/usr/src/app/db.js:42:7)</pre>`);
      }
      return send(200, page("Arama", `<p>Sonuçlar: ${q}</p>`)); // kaçışsız yansıma
    }
    case "/api/items":
      res.writeHead(200, { "Content-Type": "application/json" });
      return void res.end(JSON.stringify({ items: [], q: url.searchParams.get("q") }));
    case "/go":
      res.writeHead(302, { Location: url.searchParams.get("url") ?? "/" }); // açık yönlendirme
      return void res.end();
    case "/.env":
      res.writeHead(200, { "Content-Type": "text/plain" });
      return void res.end("DB_PASSWORD=supersecret\nAPI_KEY=xyz\n");
    case "/uploads/":
      return send(200, `<html><head><title>Index of /uploads/</title></head><body><h1>Index of /uploads/</h1><a href="yedek.sql">yedek.sql</a></body></html>`);
    default:
      return send(404, `<pre>NotFoundError: ${esc(url.pathname)}\n    at Layer.handle (/usr/src/app/node_modules/express/lib/router/layer.js:95:5)</pre>`);
  }
}

function loginForm(): string {
  return `<h1>Giriş</h1><form method="post" action="/login">
    <input type="text" name="username" placeholder="Kullanıcı adı">
    <input type="password" name="password"><button type="submit">Giriş</button></form>`;
}

/* ------------------------------------------------------------------ */
/* SAĞLAM LAB                                                          */
/* ------------------------------------------------------------------ */

const SECURE_HEADERS = {
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
  "Content-Security-Policy": "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
  "X-Frame-Options": "DENY",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
};

function hardenedHandler(): (req: IncomingMessage, res: ServerResponse) => void {
  const failures = new Map<string, number>();
  return (req, res) => {
    const url = new URL(req.url ?? "/", "https://lab");
    const send = (status: number, body: string, headers: Record<string, string> = {}) => {
      res.writeHead(status, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", ...SECURE_HEADERS, ...headers });
      res.end(body);
    };
    switch (url.pathname) {
      case "/":
        return send(200, page("Sağlam Lab", `<h1>Kitap Mağazası (sağlam lab)</h1><form action="/search" method="get"><input type="search" name="q"><button>Ara</button></form>`), {
          "Set-Cookie": "sid=r4nd0m; Path=/; HttpOnly; Secure; SameSite=Strict",
        });
      case "/login": {
        if (req.method === "POST") {
          const ip = req.socket.remoteAddress ?? "?";
          const n = (failures.get(ip) ?? 0) + 1;
          failures.set(ip, n);
          if (n > 5) return send(429, page("Giriş", `<p role="alert">Çok fazla deneme. Lütfen daha sonra tekrar deneyin.</p>`), { "Retry-After": "900" });
          return readBody(req, () => send(401, page("Giriş", `<p class="error" role="alert">Kullanıcı adı veya parola hatalı.</p>${secureLogin()}`)));
        }
        return send(200, page("Giriş", secureLogin()));
      }
      case "/register":
        return send(
          200,
          page(
            "Kayıt ol",
            `<h1>Register</h1><p>Parola en az 12 karakter olmalıdır.</p><form method="post" action="/register">
              <input type="hidden" name="csrf_token" value="t0k3n">
              <input type="email" name="email"><input type="password" name="password" minlength="12">
              <input type="password" name="password2" minlength="12"><button type="submit">Kayıt ol</button></form>`,
          ),
        );
      case "/search":
        return send(200, page("Arama", `<p>Sonuçlar: ${esc(url.searchParams.get("q") ?? "")}</p>`));
      case "/go": {
        const target = url.searchParams.get("url") ?? "/";
        res.writeHead(302, { Location: target.startsWith("/") && !target.startsWith("//") ? target : "/", ...SECURE_HEADERS });
        return void res.end();
      }
      case "/.well-known/security.txt":
        res.writeHead(200, { "Content-Type": "text/plain", ...SECURE_HEADERS });
        return void res.end("Contact: mailto:security@lab.test\nExpires: 2030-01-01T00:00:00Z\n");
      default:
        return send(404, page("Bulunamadı", `<p>Sayfa bulunamadı.</p>`));
    }
  };
}

function secureLogin(): string {
  return `<h1>Giriş</h1><form method="post" action="/login">
    <input type="hidden" name="csrf_token" value="t0k3n">
    <input type="email" name="email" autocomplete="username">
    <input type="password" name="password" autocomplete="current-password">
    <p>İki adımlı doğrulama (2FA) etkinse kimlik doğrulayıcı uygulamanızdaki kodu girin:</p>
    <input type="text" name="otp" autocomplete="one-time-code" inputmode="numeric">
    <button type="submit">Giriş</button></form>`;
}

/* ------------------------------------------------------------------ */

function readBody(req: IncomingMessage, cb: (body: string) => void): void {
  let data = "";
  req.on("data", (c) => (data += c));
  req.on("end", () => cb(data));
}

/** openssl ile geçici lab CA'sı ve localhost sertifikası üretir. */
export function makeLabCertificates(): { key: string; cert: string; caFile: string } | null {
  try {
    const dir = mkdtempSync(join(tmpdir(), "wqa-lab-"));
    const run = (...args: string[]) => execFileSync("openssl", args, { cwd: dir, stdio: "ignore" });
    run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "365", "-subj", "/CN=WQA Lab CA");
    run("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "srv.key", "-out", "srv.csr", "-subj", "/CN=localhost");
    writeFileSync(join(dir, "ext.cnf"), "subjectAltName=DNS:localhost,IP:127.0.0.1\n");
    run("x509", "-req", "-in", "srv.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "srv.pem", "-days", "365", "-extfile", "ext.cnf");
    return { key: readFileSync(join(dir, "srv.key"), "utf8"), cert: readFileSync(join(dir, "srv.pem"), "utf8"), caFile: join(dir, "ca.pem") };
  } catch {
    return null;
  }
}

export interface Lab {
  url: string;
  caFile?: string;
  close(): Promise<void>;
}

function listen(server: Server, proto: string, port = 0): Promise<Lab> {
  return new Promise((resolve) => {
    server.listen(port, "127.0.0.1", () => {
      const addr = server.address();
      const p = typeof addr === "object" && addr ? addr.port : 0;
      resolve({ url: `${proto}://localhost:${p}`, close: () => new Promise((r) => server.close(() => r())) });
    });
  });
}

export async function startWeakLab(port = 0): Promise<Lab> {
  return listen(createHttp(weakHandler), "http", port);
}

export async function startHardenedLab(port = 0): Promise<Lab> {
  const certs = makeLabCertificates();
  if (!certs) {
    // openssl yoksa HTTP'ye düşer (TLS kontrolleri bu durumda başarısız görünür)
    return listen(createHttp(hardenedHandler()), "http", port);
  }
  const lab = await listen(createHttps({ key: certs.key, cert: certs.cert }, hardenedHandler()), "https", port);
  return { ...lab, caFile: certs.caFile };
}

if (process.argv[1]?.endsWith("security-labs.ts")) {
  const weak = await startWeakLab(4401);
  const hard = await startHardenedLab(4402);
  console.log(`Zayıf lab:  ${weak.url}`);
  console.log(`Sağlam lab: ${hard.url}${hard.caFile ? `  (CA: ${hard.caFile})` : ""}`);
  console.log("Durdurmak için Ctrl+C");
}
