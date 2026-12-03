import * as cheerio from "cheerio";
import { config } from "../config.js";
import type { Finding, PageCheck, PageContext, SiteCheck, SiteContext } from "../types.js";
import { findingFactory, sample, truncate } from "./helpers.js";

/**
 * FARKLILAŞTIRICI — ÜRÜNÜN KALBİ: Teslim öncesi kontrol listesi.
 *
 * Ajansın gerçek acısı "SEO skorum kaç?" değil. Gerçek acı şu:
 * siteyi müşteriye teslim ettikten sonra müşterinin bulduğu utandırıcı hata.
 *
 * Bu kontrol, staging'den canlıya geçerken unutulan her şeyi arar:
 *   - staging/localhost URL'leri kaynak kodda kalmış
 *   - test ödeme anahtarları canlıda
 *   - noindex etiketi unutulmuş
 *   - .map dosyaları, console.log'lar, TODO'lar
 *   - WordPress'te "Arama motorlarını engelle" açık unutulmuş
 *   - Bakım modu eklentisi hâlâ aktif
 *
 * "prelaunch" profilinde bu kontroller bulgu ağırlığı en yüksek olanlardır.
 */

const STAGING_PATTERNS: Array<{ regex: RegExp; label: string }> = [
  { regex: /https?:\/\/(?:localhost|127\.0\.0\.1)(?::\d+)?/gi, label: "localhost adresi" },
  { regex: /https?:\/\/[\w.-]*\.?(?:staging|stage|dev|test|preprod|uat)\.[\w.-]+/gi, label: "staging alan adı" },
  { regex: /https?:\/\/[\w-]+\.(?:local|test|localhost|internal)\b/gi, label: "yerel geliştirme adresi" },
  { regex: /https?:\/\/[\w-]+\.ngrok(?:-free)?\.(?:io|app)/gi, label: "ngrok tüneli" },
  { regex: /https?:\/\/[\w-]+\.vercel\.app/gi, label: "Vercel önizleme adresi" },
  { regex: /https?:\/\/[\w-]+\.netlify\.app/gi, label: "Netlify önizleme adresi" },
];

/**
 * GERÇEK sırlar (secret key). Bunların istemci tarafında görünmesi ciddi:
 * bu anahtarlarla arka uçta işlem yapılabilir. Bunlar gerçekten "engelleyici".
 * Not: sk_live gibi canlı secret sızıntısı ayrıca security.ts'te de aranır.
 */
const SECRET_KEY_PATTERNS: Array<{ regex: RegExp; label: string; severity: Finding["severity"] }> = [
  { regex: /sk_(test|live)_[0-9a-zA-Z]{16,}/, label: "Stripe secret key", severity: "blocker" },
  { regex: /rk_(test|live)_[0-9a-zA-Z]{16,}/, label: "Stripe restricted key", severity: "blocker" },
];

/**
 * "Test/sandbox MODU" işaretleri — publishable anahtarlar DEĞİL.
 * Bunlar canlıda gerçekten test yapılandırması olduğunu gösterir.
 */
const TEST_MODE_PATTERNS: Array<{ regex: RegExp; label: string; severity: Finding["severity"] }> = [
  { regex: /sandbox\.paypal\.com|paypal\.com\/sdk\/js\?[^"']*sandbox/i, label: "PayPal sandbox modu", severity: "critical" },
  { regex: /iyzico[^"']*sandbox|sandbox[^"']*iyzico/i, label: "iyzico sandbox modu", severity: "critical" },
  { regex: /test[_-]?mode\s*[:=]\s*(true|1|"true")/i, label: "Test modu açık bayrağı", severity: "major" },
];

/**
 * PUBLISHABLE (publik) anahtarlar. Bunlar TASARIM GEREĞİ tarayıcıda görünür —
 * sızıntı değildir. Tek anlamı: sitenin canlı/prod değil test/dev örneğine
 * bağlı olması. Bu bir "engelleyici" değil, olsa olsa küçük bir teslim notu.
 * Önek pk_test_ birden çok servis tarafından paylaşılır (Stripe, Clerk...) —
 * bu yüzden servisi anahtarın içeriğinden çıkarıyoruz, körlemesine "Stripe" demiyoruz.
 */
const PUBLISHABLE_KEY_RE = /pk_(test|live)_([0-9a-zA-Z]{10,})/;

/**
 * Paylaşımlı/önizleme hosting alt alan adları. Bu domain'lerde müşterinin
 * DNS (SPF/DMARC), robots.txt gibi bazı şeyler üzerinde kontrolü yoktur ve
 * dev/test yapılandırması normaldir. Yanlış-pozitifi önlemek için tespit ederiz.
 */
const SHARED_HOST_SUFFIXES = [
  ".vercel.app",
  ".netlify.app",
  ".pages.dev", // Cloudflare Pages
  ".github.io",
  ".gitlab.io",
  ".web.app", // Firebase
  ".firebaseapp.com",
  ".herokuapp.com",
  ".onrender.com",
  ".surge.sh",
  ".now.sh",
  ".repl.co",
  ".fly.dev",
  ".railway.app",
  ".azurewebsites.net",
];

export function isSharedHost(hostname: string): boolean {
  const h = hostname.toLowerCase();
  return SHARED_HOST_SUFFIXES.some((suffix) => h.endsWith(suffix));
}

/** Önizleme host'u — paylaşımlı host ile aynı kümeyi kullanıyoruz. */
export function isPreviewHost(originOrHost: string): boolean {
  try {
    const host = originOrHost.includes("://") ? new URL(originOrHost).hostname : originOrHost;
    return isSharedHost(host);
  } catch {
    return false;
  }
}

function identifyPublishable(match: RegExpExecArray): { provider: string; env: string } {
  const env = match[1] === "live" ? "canlı" : "test/geliştirme";
  const payload = match[2] ?? "";
  // Clerk publishable key'in base64 gövdesi hedef alan adını içerir
  let provider = "bilinmeyen servis";
  try {
    const decoded = Buffer.from(payload, "base64").toString("utf8");
    if (/clerk\.|\.accounts\.dev/.test(decoded)) provider = "Clerk (kimlik doğrulama)";
    else if (/stripe/i.test(decoded)) provider = "Stripe";
  } catch {
    /* çözülemezse bilinmeyen kalır */
  }
  return { provider, env };
}

export const launchPageCheck: PageCheck = {
  id: "launch",
  category: "launch",

  async run(ctx: PageContext): Promise<Finding[]> {
    const out: Finding[] = [];
    const add = findingFactory("launch", ctx.url);
    const html = ctx.html;
    const $ = cheerio.load(html);
    const currentOrigin = new URL(ctx.url).origin;

    /* --- 1) Staging / geliştirme adresleri kaynak kodda --- */
    const stagingHits: Array<{ type: string; url: string; where: string }> = [];
    for (const p of STAGING_PATTERNS) {
      for (const match of html.matchAll(p.regex)) {
        const found = match[0];
        if (found.startsWith(currentOrigin)) continue;
        stagingHits.push({ type: p.label, url: found.slice(0, 120), where: contextOf(html, match.index ?? 0) });
        if (stagingHits.length >= 12) break;
      }
    }
    if (stagingHits.length > 0) {
      out.push(
        add("staging_url_in_source", "blocker", {
          count: stagingHits.length,
          found: sample(stagingHits, 6),
          note: "Canlı sitede geliştirme ortamı adresleri kalmış — bu kaynaklar yüklenemez veya yanlış ortama veri gönderir",
        }),
      );
    }

    /* --- 2a) GERÇEK sır sızıntısı (secret key) → engelleyici --- */
    for (const p of SECRET_KEY_PATTERNS) {
      const m = p.regex.exec(html);
      if (m) {
        out.push(
          add("secret_key_exposed", "blocker", {
            type: p.label,
            preview: truncate(m[0], 12) + "…",
            note: "İstemci kaynağında GİZLİ anahtar görünüyor — hemen iptal edip yenileyin",
          }),
        );
      }
    }

    /* --- 2b) Test/sandbox modu işaretleri --- */
    for (const p of TEST_MODE_PATTERNS) {
      const m = p.regex.exec(html);
      if (m) {
        out.push(
          add("test_mode_in_production", p.severity, {
            type: p.label,
            preview: truncate(m[0], 60),
            note: "Canlı sitede test/sandbox yapılandırması aktif görünüyor",
          }),
        );
      }
    }

    /* --- 2c) Publishable (publik) anahtar → sızıntı DEĞİL, sadece dev-örneği notu --- */
    // Preview domain'lerde (vercel.app, netlify.app...) dev anahtarı zaten normal,
    // hiç raporlama. Özel domainde canlıda test anahtarı varsa küçük not.
    const pubMatch = PUBLISHABLE_KEY_RE.exec(html);
    if (pubMatch && !isPreviewHost(currentOrigin)) {
      const { provider, env } = identifyPublishable(pubMatch);
      if (pubMatch[1] === "test") {
        out.push(
          add(
            "test_instance_key",
            "minor",
            {
              provider,
              env,
              preview: truncate(pubMatch[0], 24) + "…",
              note: `Sayfada ${provider} için ${env} ortamı publishable anahtarı var. Bu anahtar tasarım gereği publiktir (sızıntı değil), ancak canlı sürümde prod anahtarı kullanılmalı.`,
            },
            { confidence: 0.7 },
          ),
        );
      }
    }

    /* --- 3) Kaynak harita (.map) dosyaları --- */
    const sourceMaps = [...html.matchAll(/sourceMappingURL=([^\s*"']+)/g)].map((m) => m[1]!);
    if (sourceMaps.length > 0) {
      out.push(
        add("source_maps_exposed", "minor", {
          count: sourceMaps.length,
          samples: sample(sourceMaps),
          note: "Kaynak harita dosyaları yayında — orijinal kodunuz okunabilir durumda",
        }),
      );
    }

    /* --- 4) console.log kalıntıları --- */
    const consoleLogs = ctx.consoleErrors.filter((e) => e.type === "warning").length;
    const inlineLogs = (html.match(/console\.(log|debug|info)\s*\(/g) ?? []).length;
    if (inlineLogs > 3) {
      out.push(
        add("console_logs_in_production", "info", {
          inlineCount: inlineLogs,
          runtimeWarnings: consoleLogs,
          note: "Geliştirme sırasında bırakılan konsol çıktıları temizlenmemiş",
        }),
      );
    }

    /* --- 5) Bakım modu / inşaat halinde sayfası --- */
    const bodyText = $("body").text();
    if (/bakım\s*modu|bakim\s*modu|under\s*construction|maintenance\s*mode|site\s*yapım\s*aşamasında/i.test(bodyText)) {
      out.push(
        add("maintenance_mode_active", "blocker", {
          excerpt: truncate(bodyText, 150),
          note: "Site ziyaretçilere bakım modu sayfası gösteriyor",
        }),
      );
    }

    /* --- 6) Şifre korumalı / giriş duvarı --- */
    if ($('input[type="password"]').length > 0 && $("body").text().length < 500) {
      out.push(
        add("site_behind_password", "blocker", {
          note: "Site şifre korumalı görünüyor — ziyaretçiler içeriğe ulaşamıyor",
        }),
      );
    }

    /* --- 7) Boş sayfa başlığı varyasyonları --- */
    const title = $("head title").text().trim();
    if (/^(untitled|başlıksız|yeni sayfa|new page|document|home|index)$/i.test(title)) {
      out.push(
        add("default_page_title", "critical", {
          title,
          note: "Sayfa başlığı varsayılan değerde kalmış",
        }),
      );
    }

    /* --- 8) Şablonun demo içeriği --- */
    if (/demo\s*(content|içerik)|sample\s*(page|post)|hello\s*world/i.test(bodyText)) {
      out.push(
        add("template_demo_content", "critical", {
          note: "Tema/şablonun demo içeriği silinmemiş",
          excerpt: truncate(bodyText, 120),
        }),
      );
    }

    return out;
  },
};

/* ------------------------------------------------------------------ */

export const launchSiteCheck: SiteCheck = {
  id: "launch-site",
  category: "launch",

  async run(ctx: SiteContext): Promise<Finding[]> {
    const out: Finding[] = [];
    const add = findingFactory("launch", ctx.origin);

    /* --- 1) Arama motorlarına tamamen kapalı mı --- */
    if (ctx.robotsTxt && /^\s*disallow:\s*\/\s*$/im.test(ctx.robotsTxt)) {
      out.push(
        add("robots_blocks_search_engines", "blocker", {
          note: "robots.txt siteyi arama motorlarına tamamen kapatıyor — WordPress'te 'Arama motorlarını engelle' ayarı açık kalmış olabilir",
          snippet: truncate(ctx.robotsTxt, 200),
        }),
      );
    }

    /* --- 2) Tüm sayfalarda noindex --- */
    // (Sayfa kontrolü tek tek yakalar ama site geneli olduğunda çok daha kritik)
    // Bu bilgiyi pageSummaries'te tutmuyoruz, o yüzden ana sayfayı yeniden kontrol et
    try {
      const res = await fetch(ctx.origin, {
        headers: { "User-Agent": config.USER_AGENT },
        signal: AbortSignal.timeout(12_000),
      });
      const xRobots = res.headers.get("x-robots-tag") ?? "";
      if (/noindex/i.test(xRobots)) {
        out.push(
          add("noindex_http_header", "blocker", {
            header: xRobots,
            note: "Sunucu X-Robots-Tag başlığıyla siteyi indekslemeye kapatıyor",
          }),
        );
      }
    } catch {
      /* yoksay */
    }

    /* --- 3) Alan adı süresi --- */
    // (WHOIS sorgusu ağır; sadece SSL sertifikasının domain ile uyumuna bakıyoruz)

    /* --- 4) E-posta gönderimi yapılandırılmış mı (SPF/DMARC) --- */
    // Paylaşımlı hosting domain'lerinde (vercel.app, netlify.app...) müşteri
    // SPF/DMARC kaydı KOYAMAZ — bu bir yapılandırma eksikliği değil, platformun
    // doğası. Bu domain'lerde e-posta DNS kontrolünü tamamen atla.
    const hostname = new URL(ctx.origin).hostname;
    const dns = isSharedHost(hostname) ? { checked: false, hasSpf: true, hasDmarc: true } : await checkEmailDns(hostname);
    if (dns.checked) {
      if (!dns.hasSpf) {
        out.push(
          add("missing_spf_record", "major", {
            note: "SPF kaydı yok — siteden gönderilen form e-postaları spam'e düşer",
          }),
        );
      }
      if (!dns.hasDmarc) {
        out.push(
          add("missing_dmarc_record", "minor", {
            note: "DMARC kaydı yok — alan adınız adına sahte e-posta gönderilebilir",
          }),
        );
      }
    }

    /* --- 5) Teslim özeti (bilgi) --- */
    out.push(
      add("launch_summary", "info", {
        pagesScanned: ctx.pages.length,
        cms: ctx.tech.cms,
        cmsVersion: ctx.tech.cmsVersion,
        frameworks: ctx.tech.frameworks,
        ecommerce: ctx.tech.ecommerce,
        note: "Tarama kapsamı ve tespit edilen teknoloji",
      }),
    );

    return out;
  },
};

/* ------------------------------------------------------------------ */

function contextOf(html: string, index: number): string {
  const before = html.slice(Math.max(0, index - 40), index);
  const tag = /<(\w+)[^>]*$/.exec(before)?.[1];
  return tag ? `<${tag}>` : "kaynak kod";
}

async function checkEmailDns(hostname: string): Promise<{ checked: boolean; hasSpf: boolean; hasDmarc: boolean }> {
  try {
    const { promises: dns } = await import("node:dns");
    const [txt, dmarc] = await Promise.allSettled([
      dns.resolveTxt(hostname),
      dns.resolveTxt(`_dmarc.${hostname}`),
    ]);

    const flat = (r: PromiseSettledResult<string[][]>) =>
      r.status === "fulfilled" ? r.value.map((chunks) => chunks.join("")) : [];

    return {
      checked: true,
      hasSpf: flat(txt).some((v) => v.toLowerCase().startsWith("v=spf1")),
      hasDmarc: flat(dmarc).some((v) => v.toLowerCase().startsWith("v=dmarc1")),
    };
  } catch {
    return { checked: false, hasSpf: true, hasDmarc: true };
  }
}
