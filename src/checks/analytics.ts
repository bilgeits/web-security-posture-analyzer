import type { Finding, SiteCheck, SiteContext } from "../types.js";
import { findingFactory } from "./helpers.js";

/**
 * FARKLILAŞTIRICI: Ölçüm altyapısı kontrolü.
 *
 * Ajansların en pahalı sessiz hatası: site canlıya alınır, analitik kodu
 * eklenmez ya da staging'de kalır. Aylar sonra müşteri "kaç ziyaretçi geldi?"
 * diye sorduğunda veri yoktur. Hiçbir SEO aracı bunu bir "sorun" olarak
 * raporlamaz çünkü teknik bir hata değil — operasyonel bir hata.
 */

export const analyticsCheck: SiteCheck = {
  id: "analytics",
  category: "analytics",

  async run(ctx: SiteContext): Promise<Finding[]> {
    const out: Finding[] = [];
    const add = findingFactory("analytics", ctx.origin);
    const { tags } = ctx.tech;

    /* --- 1) Hiç ölçüm yok --- */
    const anyAnalytics = tags.ga4 || tags.gtm || tags.yandexMetrica;
    if (!anyAnalytics) {
      out.push(
        add("no_analytics_installed", "critical", {
          note: "Sitede hiçbir ziyaretçi analiz aracı kurulu değil — trafik verisi hiç toplanmıyor",
          checked: ["Google Analytics 4", "Google Tag Manager", "Yandex Metrica"],
        }),
      );
    }

    /* --- 2) E-ticaret ama dönüşüm takibi yok --- */
    if (ctx.tech.ecommerce && !tags.metaPixel && !tags.ga4) {
      out.push(
        add("ecommerce_without_conversion_tracking", "critical", {
          note: "E-ticaret sitesinde dönüşüm takibi yok — reklam bütçesinin geri dönüşü ölçülemez",
        }),
      );
    }

    /* --- 3) Google Search Console doğrulaması --- */
    const hasSearchConsole = await checkSearchConsoleVerification(ctx.origin);
    if (!hasSearchConsole) {
      out.push(
        add("no_search_console_verification", "minor", {
          note: "Google Search Console doğrulaması bulunamadı — arama performansı izlenemiyor",
        }),
      );
    }

    /* --- 4) Etiket her sayfada mı --- */
    // Tek sayfada kurulup diğerlerinde unutulan GTM sık görülür.
    if (anyAnalytics) {
      const missing = await findPagesMissingTag(ctx);
      if (missing.length > 0) {
        out.push(
          add("analytics_missing_on_some_pages", "major", {
            missingCount: missing.length,
            totalPages: ctx.pages.length,
            samples: missing.slice(0, 5),
            note: "Analitik kodu bazı sayfalarda yok — bu sayfaların trafiği kayıt edilmiyor",
          }),
        );
      }
    }

    /* --- 5) Aynı anda hem GA4 hem GTM içinde GA4 (çift sayım) --- */
    if (tags.ga4 && tags.gtm) {
      out.push(
        add("possible_duplicate_tracking", "minor", {
          note: "Hem doğrudan GA4 hem GTM kurulu — GTM içinde de GA4 varsa ziyaretler iki kez sayılır",
        }),
      );
      out[out.length - 1]!.confidence = 0.5;
    }

    /* --- 6) Kurulu olan araçların özeti (bilgi amaçlı) --- */
    const installed = Object.entries(tags)
      .filter(([, v]) => v)
      .map(([k]) => k);
    if (installed.length > 0) {
      out.push(
        add("analytics_inventory", "info", {
          installed,
          frameworks: ctx.tech.frameworks,
          cms: ctx.tech.cms,
          note: "Sitede tespit edilen ölçüm ve pazarlama araçları",
        }),
      );
    }

    return out;
  },
};

/* ------------------------------------------------------------------ */

async function checkSearchConsoleVerification(origin: string): Promise<boolean> {
  // İki yaygın doğrulama yöntemi: meta etiketi veya HTML dosyası
  try {
    const res = await fetch(origin, { signal: AbortSignal.timeout(12_000) });
    if (res.ok) {
      const html = await res.text();
      if (/name=["']google-site-verification["']/i.test(html)) return true;
    }
  } catch {
    /* yoksay */
  }
  return false;
}

async function findPagesMissingTag(ctx: SiteContext): Promise<string[]> {
  const missing: string[] = [];
  // Örneklem al — her sayfayı tekrar indirmek pahalı
  const samplePages = ctx.pages.slice(0, 12);

  await Promise.all(
    samplePages.map(async (url) => {
      try {
        const res = await fetch(url, { signal: AbortSignal.timeout(12_000) });
        if (!res.ok) return;
        const html = (await res.text()).toLowerCase();
        const hasTag =
          /googletagmanager\.com\/(gtag|gtm)/.test(html) || /mc\.yandex\.(ru|com)\/metrika/.test(html);
        if (!hasTag) missing.push(url);
      } catch {
        /* yoksay */
      }
    }),
  );

  return missing;
}
