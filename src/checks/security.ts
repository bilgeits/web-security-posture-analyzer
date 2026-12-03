import * as cheerio from "cheerio";
import { config } from "../config.js";
import type {
  Finding,
  PageCheck,
  PageContext,
  ScanOptions,
  Severity,
  SiteCheck,
  SiteContext,
} from "../types.js";
import { findingFactory, sample, truncate } from "./helpers.js";

/**
 * Bu bir sızma testi değil. Ajansın müşteri sitesini teslim etmeden önce
 * fark etmesi gereken, dışarıdan bakınca görülen hijyen sorunlarını arıyoruz:
 * eksik güvenlik başlıkları, HTTPS yapılandırması, açıkta kalan dosyalar,
 * sürüm bilgisi sızıntısı.
 */

const HEADERS: Array<{ name: string; rule: string; severity: Severity; why: string }> = [
  {
    name: "strict-transport-security",
    rule: "missing_hsts",
    severity: "major",
    why: "Tarayıcıya siteye her zaman HTTPS ile bağlanmasını söyleyen başlık yok",
  },
  {
    name: "content-security-policy",
    rule: "missing_csp",
    severity: "major",
    why: "İçerik güvenlik politikası yok — XSS saldırılarına karşı ek koruma katmanı eksik",
  },
  {
    name: "x-content-type-options",
    rule: "missing_nosniff",
    severity: "minor",
    why: "Tarayıcı dosya tipini tahmin edebilir, bu bazı saldırı vektörleri açar",
  },
  {
    name: "x-frame-options",
    rule: "missing_frame_protection",
    severity: "minor",
    why: "Site başka bir sayfada iframe içine gömülüp tıklama hırsızlığına açık",
  },
  {
    name: "referrer-policy",
    rule: "missing_referrer_policy",
    severity: "info",
    why: "Dış sitelere gidilirken tam URL sızıyor",
  },
];

export const securityPageCheck: PageCheck = {
  id: "security",
  category: "security",

  async run(ctx: PageContext): Promise<Finding[]> {
    const out: Finding[] = [];
    const add = findingFactory("security", ctx.url);
    const $ = cheerio.load(ctx.html);

    /* --- 1) Karışık içerik: HTTPS sayfada HTTP kaynak --- */
    const mixed = await ctx.page
      .evaluate(() => {
        if (location.protocol !== "https:") return [];
        const found: string[] = [];
        const check = (url: string | null) => {
          if (url?.startsWith("http://")) found.push(url.slice(0, 120));
        };
        document.querySelectorAll<HTMLImageElement>("img[src]").forEach((e) => check(e.getAttribute("src")));
        document.querySelectorAll<HTMLScriptElement>("script[src]").forEach((e) => check(e.getAttribute("src")));
        document.querySelectorAll<HTMLLinkElement>("link[href]").forEach((e) => check(e.getAttribute("href")));
        document.querySelectorAll<HTMLIFrameElement>("iframe[src]").forEach((e) => check(e.getAttribute("src")));
        return found.slice(0, 10);
      })
      .catch(() => []);

    if (mixed.length > 0) {
      // Script/iframe karışık içeriği tarayıcı tarafından bloklanır → kritik
      const hasActiveMixed = mixed.some((u) => /\.js(\?|$)/.test(u));
      out.push(
        add("mixed_content", hasActiveMixed ? "critical" : "major", {
          count: mixed.length,
          samples: sample(mixed),
          note: "HTTPS sayfada HTTP kaynak var — tarayıcı 'güvenli değil' uyarısı gösterebilir",
        }),
      );
    }

    /* --- 2) target="_blank" güvenlik açığı --- */
    const unsafeBlank = $('a[target="_blank"]')
      .filter((_, el) => {
        const rel = $(el).attr("rel") ?? "";
        return !/noopener/.test(rel);
      })
      .toArray();
    if (unsafeBlank.length > 0) {
      out.push(
        add("target_blank_without_noopener", "minor", {
          count: unsafeBlank.length,
          samples: sample(unsafeBlank.map((el) => $(el).attr("href") ?? "")),
          note: 'rel="noopener" eksik — açılan sayfa kaynak sekmeyi yönlendirebilir',
        }),
      );
    }

    /* --- 3) Kaynak kodda sızmış anahtarlar --- */
    const secrets = findExposedSecrets(ctx.html);
    if (secrets.length > 0) {
      out.push(
        add("exposed_secret", "blocker", {
          findings: secrets,
          note: "Sayfa kaynağında API anahtarı/gizli değer görünüyor — hemen iptal edilip yenilenmeli",
        }),
      );
    }

    /* --- 4) Yorum satırında kalan geliştirici notları --- */
    const comments = ctx.html.match(/<!--([\s\S]*?)-->/g) ?? [];
    const suspicious = comments
      .filter((c) => /todo|fixme|hack|password|şifre|sifre|test|debug|geçici|gecici/i.test(c))
      .map((c) => truncate(c, 120));
    if (suspicious.length > 0) {
      out.push(
        add("developer_comments_in_source", "minor", {
          count: suspicious.length,
          samples: sample(suspicious, 3),
        }),
      );
    }

    return out;
  },
};

/* ------------------------------------------------------------------ */
/* Site seviyesi güvenlik                                              */
/* ------------------------------------------------------------------ */

export const securitySiteCheck: SiteCheck = {
  id: "security-site",
  category: "security",

  async run(ctx: SiteContext, opts: ScanOptions): Promise<Finding[]> {
    const out: Finding[] = [];
    const add = findingFactory("security", ctx.origin);

    /* --- 1) Güvenlik başlıkları --- */
    let headers: Record<string, string> = {};
    try {
      const res = await fetch(ctx.origin, {
        redirect: "follow",
        headers: { "User-Agent": config.USER_AGENT },
        signal: AbortSignal.timeout(15_000),
      });
      headers = Object.fromEntries([...res.headers.entries()].map(([k, v]) => [k.toLowerCase(), v]));
    } catch {
      return out;
    }

    for (const h of HEADERS) {
      if (!headers[h.name]) out.push(add(h.rule, h.severity, { header: h.name, note: h.why }));
    }

    /* --- 2) Sunucu sürüm bilgisi sızıntısı --- */
    for (const key of ["server", "x-powered-by", "x-aspnet-version", "x-generator"]) {
      const value = headers[key];
      if (value && /\d+\.\d+/.test(value)) {
        out.push(
          add("version_disclosure", "minor", {
            header: key,
            value,
            note: "Sunucu yazılımının sürümü açıkça yayınlanıyor — saldırganlara bilinen açıkları arama kolaylığı",
          }),
        );
      }
    }

    /* --- 3) HTTP → HTTPS yönlendirmesi --- */
    if (ctx.origin.startsWith("https://")) {
      const httpUrl = ctx.origin.replace("https://", "http://");
      try {
        const res = await fetch(httpUrl, {
          redirect: "manual",
          headers: { "User-Agent": config.USER_AGENT },
          signal: AbortSignal.timeout(12_000),
        });
        const location = res.headers.get("location") ?? "";
        if (res.status === 200) {
          out.push(
            add("http_serves_content", "critical", {
              note: "Site HTTP üzerinden de içerik sunuyor — trafiğin şifresiz gitmesi mümkün",
            }),
          );
        } else if (res.status >= 300 && res.status < 400 && !location.startsWith("https://")) {
          out.push(add("http_redirect_not_https", "major", { status: res.status, location }));
        }
      } catch {
        /* HTTP tamamen kapalıysa en iyisi */
      }
    } else {
      out.push(
        add("site_not_https", "blocker", {
          note: "Site HTTPS kullanmıyor — tarayıcılar 'Güvenli Değil' uyarısı gösterir",
        }),
      );
    }

    /* --- 4) SSL sertifika süresi --- */
    const cert = await checkCertificate(ctx.origin);
    if (cert && cert.daysLeft < 30) {
      out.push(
        add("ssl_expiring_soon", cert.daysLeft < 7 ? "blocker" : "critical", {
          daysLeft: cert.daysLeft,
          validTo: cert.validTo,
          issuer: cert.issuer,
          note: "Sertifika süresi dolduğunda site tarayıcıda tamamen erişilemez hale gelir",
        }),
      );
    }

    /* --- 5) Açıkta kalmaması gereken yollar (MÜDAHALECİ) --- */
    // Sitenin yayınlamadığı yolları denemek güvenlik açığı taraması sayılır.
    // Yalnızca sahipliği doğrulanmış sitelerde çalışır.
    if (opts.allowIntrusive) {
      const exposed = await probeSensitivePaths(ctx.origin);
      for (const e of exposed) {
        out.push(add(e.rule, e.severity, { url: e.url, status: e.status, note: e.note }));
      }
    }

    return out;
  },
};

/* ------------------------------------------------------------------ */

const SECRET_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: "AWS Access Key", regex: /AKIA[0-9A-Z]{16}/ },
  { label: "Google API Key", regex: /AIza[0-9A-Za-z_-]{35}/ },
  { label: "Stripe Secret Key", regex: /sk_live_[0-9a-zA-Z]{24,}/ },
  { label: "Slack Token", regex: /xox[baprs]-[0-9A-Za-z-]{10,}/ },
  { label: "Özel anahtar (PEM)", regex: /-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/ },
  { label: "Genel API anahtarı ataması", regex: /["'](?:api[_-]?key|apikey|secret|password|token)["']\s*:\s*["'][A-Za-z0-9_\-]{20,}["']/i },
];

export function findExposedSecrets(html: string): Array<{ type: string; preview: string }> {
  const out: Array<{ type: string; preview: string }> = [];
  for (const p of SECRET_PATTERNS) {
    const m = p.regex.exec(html);
    if (m) {
      const raw = m[0];
      // Değeri asla tam yazma — rapor paylaşılabilir bir belge
      out.push({ type: p.label, preview: raw.slice(0, 8) + "…" + raw.slice(-4) });
    }
  }
  return out;
}

async function checkCertificate(
  origin: string,
): Promise<{ daysLeft: number; validTo: string; issuer: string } | null> {
  const { hostname, port } = new URL(origin);
  try {
    const tls = await import("node:tls");
    return await new Promise((resolve) => {
      const socket = tls.connect(
        { host: hostname, port: port ? Number(port) : 443, servername: hostname, timeout: 10_000 },
        () => {
          const cert = socket.getPeerCertificate();
          socket.destroy();
          if (!cert?.valid_to) return resolve(null);
          const validTo = new Date(cert.valid_to);
          const issuerOrg = cert.issuer?.O;
          resolve({
            daysLeft: Math.floor((validTo.getTime() - Date.now()) / 86_400_000),
            validTo: validTo.toISOString().slice(0, 10),
            issuer: Array.isArray(issuerOrg) ? issuerOrg.join(", ") : (issuerOrg ?? "bilinmiyor"),
          });
        },
      );
      socket.on("error", () => resolve(null));
      socket.on("timeout", () => {
        socket.destroy();
        resolve(null);
      });
    });
  } catch {
    return null;
  }
}

const SENSITIVE_PATHS: Array<{ path: string; rule: string; severity: Severity; note: string }> = [
  { path: "/.env", rule: "exposed_env_file", severity: "blocker", note: "Ortam değişkenleri dosyası herkese açık — veritabanı şifreleri sızmış olabilir" },
  { path: "/.git/config", rule: "exposed_git_dir", severity: "blocker", note: "Git deposu web'den erişilebilir — tüm kaynak kod indirilebilir" },
  { path: "/wp-config.php.bak", rule: "exposed_config_backup", severity: "blocker", note: "Yapılandırma yedeği açıkta" },
  { path: "/phpinfo.php", rule: "exposed_phpinfo", severity: "critical", note: "Sunucu yapılandırması detaylarıyla yayında" },
  { path: "/.DS_Store", rule: "exposed_ds_store", severity: "minor", note: "macOS klasör dosyası yüklenmiş — dosya yapısı sızıyor" },
  { path: "/backup.zip", rule: "exposed_backup", severity: "blocker", note: "Site yedeği indirilebilir durumda" },
  { path: "/.well-known/security.txt", rule: "missing_security_txt", severity: "info", note: "Güvenlik açığı bildirimi için iletişim dosyası yok", },
];

export async function probeSensitivePaths(origin: string) {
  const results: Array<{ rule: string; severity: Severity; url: string; status: number; note: string }> = [];

  await Promise.all(
    SENSITIVE_PATHS.map(async (p) => {
      const url = `${origin}${p.path}`;
      try {
        const res = await fetch(url, {
          headers: { "User-Agent": config.USER_AGENT },
          signal: AbortSignal.timeout(10_000),
        });
        const isMissingCheck = p.rule.startsWith("missing_");

        if (isMissingCheck) {
          if (!res.ok) results.push({ ...p, url, status: res.status });
          return;
        }
        if (!res.ok) return;

        // 200 dönüyor ama içerik gerçekten o dosya mı? SPA'lar her yola 200 döner.
        const body = (await res.text()).slice(0, 500);
        if (/<!doctype html|<html/i.test(body) && !p.path.endsWith(".php")) return;
        if (body.trim().length === 0) return;

        results.push({ ...p, url, status: res.status });
      } catch {
        /* erişilemiyor = iyi */
      }
    }),
  );

  return results;
}
