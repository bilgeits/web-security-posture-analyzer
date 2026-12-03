import { config } from "../config.js";
import type { Finding, PageCheck, PageContext } from "../types.js";
import { findingFactory, sample } from "./helpers.js";

/**
 * İki kaynaktan performans verisi:
 *
 *  1. Playwright'ın kendi ölçümleri (her sayfada, ücretsiz, hızlı) —
 *     ağır görsel, aşırı istek, blocking script gibi somut kalemler.
 *  2. PageSpeed Insights API (sadece ilk birkaç sayfa, PSI_API_KEY varsa) —
 *     gerçek Core Web Vitals.
 *
 * PSI kotalı ve yavaş olduğu için pipeline onu sadece öncelikli sayfalara uygular.
 */

const CWV = {
  lcp: { good: 2500, poor: 4000 },
  cls: { good: 0.1, poor: 0.25 },
  tbt: { good: 200, poor: 600 },
  inp: { good: 200, poor: 500 },
};

export const performanceCheck: PageCheck = {
  id: "perf",
  category: "perf",

  async run(ctx: PageContext): Promise<Finding[]> {
    const out: Finding[] = [];
    const add = findingFactory("perf", ctx.url);

    /* --- 1) Sayfa ağırlığı ve istek sayısı --- */
    const weight = await measureWeight(ctx);
    if (weight.totalKb > 3000) {
      out.push(
        add("page_too_heavy", weight.totalKb > 6000 ? "critical" : "major", {
          totalKb: weight.totalKb,
          requestCount: weight.requestCount,
          breakdown: weight.byType,
          note: "Mobil veride bu sayfayı açmak pahalı ve yavaş",
        }),
      );
    }
    if (weight.requestCount > 100) {
      out.push(
        add("too_many_requests", "minor", {
          requestCount: weight.requestCount,
          note: "Her istek ek gecikme demek — dosyaları birleştirmeyi değerlendirin",
        }),
      );
    }

    /* --- 2) Optimize edilmemiş görseller (en sık ve en kolay kazanç) --- */
    const images = await analyzeImages(ctx);
    if (images.oversized.length > 0) {
      const savingsKb = images.oversized.reduce((s, i) => s + i.wastedKb, 0);
      out.push(
        add("oversized_images", savingsKb > 1000 ? "critical" : "major", {
          count: images.oversized.length,
          potentialSavingsKb: Math.round(savingsKb),
          samples: sample(images.oversized, 5),
          note: "Görseller gösterildikleri boyuttan çok daha büyük yükleniyor",
        }),
      );
    }
    if (images.legacyFormat.length > 0) {
      out.push(
        add("legacy_image_format", "minor", {
          count: images.legacyFormat.length,
          samples: sample(images.legacyFormat, 5),
          note: "JPEG/PNG yerine WebP veya AVIF kullanmak dosya boyutunu yarıya indirir",
        }),
      );
    }
    if (images.missingDimensions.length > 0) {
      out.push(
        add("images_without_dimensions", "major", {
          count: images.missingDimensions.length,
          samples: sample(images.missingDimensions, 5),
          note: "width/height verilmemiş görseller sayfa yüklenirken içeriği zıplatıyor (CLS)",
        }),
      );
    }
    if (images.eagerBelowFold > 3) {
      out.push(
        add("no_lazy_loading", "minor", {
          count: images.eagerBelowFold,
          note: "Ekranın altındaki görseller hemen yükleniyor — loading=\"lazy\" ekleyin",
        }),
      );
    }

    /* --- 3) Render'ı bloklayan kaynaklar --- */
    const blocking = await findBlockingResources(ctx);
    if (blocking.scripts.length > 0) {
      out.push(
        add("render_blocking_scripts", "major", {
          count: blocking.scripts.length,
          samples: sample(blocking.scripts, 5),
          note: "Bu scriptler yüklenene kadar sayfa boş görünür — defer/async ekleyin",
        }),
      );
    }

    /* --- 4) Font yükleme stratejisi --- */
    if (blocking.fontsWithoutDisplay > 0) {
      out.push(
        add("font_display_missing", "minor", {
          count: blocking.fontsWithoutDisplay,
          note: "font-display: swap yok — yazı fontlar inene kadar görünmez",
        }),
      );
    }

    /* --- 5) Sunucu yanıt süresi --- */
    if (ctx.loadTimeMs > 3000) {
      out.push(
        add("slow_page_load", ctx.loadTimeMs > 6000 ? "critical" : "major", {
          loadTimeMs: ctx.loadTimeMs,
        }),
      );
    }

    /* --- 6) Sıkıştırma ve önbellek başlıkları --- */
    const encoding = ctx.headers["content-encoding"] ?? "";
    if (!encoding) {
      out.push(
        add("no_compression", "major", {
          note: "HTML gzip/brotli ile sıkıştırılmıyor — transfer boyutu 3-4 kat fazla",
        }),
      );
    }
    // Statik varlıkların GERÇEK Cache-Control başlığını doğrudan fetch ile ölç.
    // (Resource Timing alt kaynakların başlığını vermez; ilk ziyaret ölçümü
    //  yanıltıcıdır. Bu yüzden örnek birkaç dosyayı fetch edip başlığa bakarız.)
    const cacheStatus = await checkStaticCaching(weight.staticAssets);
    if (cacheStatus.checked >= 3 && cacheStatus.uncached >= cacheStatus.checked) {
      out.push(
        add("static_assets_not_cached", "minor", {
          checked: cacheStatus.checked,
          uncached: cacheStatus.uncached,
          samples: cacheStatus.samples,
          note: "Statik dosyalar (CSS/JS/görsel) uzun süreli önbelleğe alınmıyor — tekrar ziyaretler yavaşlar",
        }),
      );
    }

    return out;
  },
};

/* ------------------------------------------------------------------ */
/* PageSpeed Insights — pipeline sadece öncelikli sayfalara uygular    */
/* ------------------------------------------------------------------ */

export async function runPageSpeedInsights(url: string): Promise<Finding[]> {
  if (!config.PSI_API_KEY) return [];

  const api = new URL("https://www.googleapis.com/pagespeedonline/v5/runPagespeed");
  api.searchParams.set("url", url);
  api.searchParams.set("strategy", "mobile");
  api.searchParams.set("key", config.PSI_API_KEY);
  api.searchParams.append("category", "performance");

  let data: any;
  try {
    const res = await fetch(api, { signal: AbortSignal.timeout(90_000) });
    if (!res.ok) return [];
    data = await res.json();
  } catch {
    return [];
  }

  const audits = data?.lighthouseResult?.audits ?? {};
  const score = Math.round((data?.lighthouseResult?.categories?.performance?.score ?? 0) * 100);
  const out: Finding[] = [];
  const add = findingFactory("perf", url);
  const metric = (id: string): number | undefined => audits[id]?.numericValue;

  const lcp = metric("largest-contentful-paint");
  if (lcp && lcp > CWV.lcp.good) {
    out.push(
      add("slow_lcp", lcp > CWV.lcp.poor ? "critical" : "major", {
        lcpMs: Math.round(lcp),
        threshold: CWV.lcp.good,
        element: audits["largest-contentful-paint-element"]?.details?.items?.[0]?.items?.[0]?.node?.snippet,
        note: "Sayfanın en büyük içeriği görünene kadar geçen süre",
      }),
    );
  }

  const cls = metric("cumulative-layout-shift");
  if (cls !== undefined && cls > CWV.cls.good) {
    out.push(
      add("layout_shift", cls > CWV.cls.poor ? "major" : "minor", {
        cls: Number(cls.toFixed(3)),
        threshold: CWV.cls.good,
        note: "Sayfa yüklenirken içerik zıplıyor, kullanıcı yanlış yere tıklıyor",
      }),
    );
  }

  const tbt = metric("total-blocking-time");
  if (tbt && tbt > CWV.tbt.good) {
    out.push(
      add("high_blocking_time", tbt > CWV.tbt.poor ? "major" : "minor", {
        tbtMs: Math.round(tbt),
        threshold: CWV.tbt.good,
        note: "JavaScript ana iş parçacığını meşgul ediyor, sayfa tıklamalara geç yanıt veriyor",
      }),
    );
  }

  if (score > 0 && score < 50) {
    out.push(
      add("low_performance_score", "critical", {
        lighthouseScore: score,
        note: "Google performans skoru 50'nin altında",
      }),
    );
  }

  return out;
}

/* ------------------------------------------------------------------ */

async function measureWeight(ctx: PageContext) {
  return ctx.page
    .evaluate(() => {
      const entries = performance.getEntriesByType("resource") as PerformanceResourceTiming[];
      const byType: Record<string, number> = {};
      const staticAssets: string[] = [];
      let total = 0;

      for (const e of entries) {
        const size = e.transferSize || e.encodedBodySize || 0;
        total += size;
        const type = e.initiatorType || "other";
        byType[type] = Math.round(((byType[type] ?? 0) + size / 1024) * 10) / 10;
        // Cache-Control kontrolü için statik varlık URL'lerini topla
        if (/img|css|script|link/.test(type) && staticAssets.length < 8) {
          staticAssets.push(e.name);
        }
      }

      const nav = performance.getEntriesByType("navigation")[0] as PerformanceNavigationTiming | undefined;
      total += nav?.transferSize ?? 0;

      return {
        totalKb: Math.round(total / 1024),
        requestCount: entries.length + 1,
        byType,
        staticAssets,
      };
    })
    .catch(() => ({ totalKb: 0, requestCount: 0, byType: {}, staticAssets: [] as string[] }));
}

/**
 * Statik varlıkların gerçek Cache-Control başlığını fetch ile ölçer.
 * "Önbelleksiz" = max-age yok/0 ve immutable değil.
 */
async function checkStaticCaching(
  assets: string[],
): Promise<{ checked: number; uncached: number; samples: Array<{ url: string; cacheControl: string }> }> {
  const sampled = assets.slice(0, 5);
  const samples: Array<{ url: string; cacheControl: string }> = [];
  let checked = 0;
  let uncached = 0;

  await Promise.all(
    sampled.map(async (url) => {
      try {
        const res = await fetch(url, {
          method: "HEAD",
          headers: { "User-Agent": config.USER_AGENT },
          signal: AbortSignal.timeout(10_000),
        });
        const cc = (res.headers.get("cache-control") ?? "").toLowerCase();
        checked++;
        const maxAge = /max-age=(\d+)/.exec(cc)?.[1];
        const wellCached = cc.includes("immutable") || (maxAge !== undefined && Number(maxAge) >= 3600);
        if (!wellCached) {
          uncached++;
          if (samples.length < 4) samples.push({ url: url.slice(0, 100), cacheControl: cc || "(başlık yok)" });
        }
      } catch {
        /* erişilemeyen varlığı sayma */
      }
    }),
  );

  return { checked, uncached, samples };
}

async function analyzeImages(ctx: PageContext) {
  return ctx.page
    .evaluate(() => {
      const oversized: Array<{ src: string; naturalPx: string; displayedPx: string; wastedKb: number }> = [];
      const legacyFormat: string[] = [];
      const missingDimensions: string[] = [];
      let eagerBelowFold = 0;

      const resourceSize = new Map<string, number>();
      for (const e of performance.getEntriesByType("resource") as PerformanceResourceTiming[]) {
        if (e.initiatorType === "img") resourceSize.set(e.name, e.transferSize || e.encodedBodySize || 0);
      }

      for (const img of Array.from(document.images)) {
        const rect = img.getBoundingClientRect();
        const src = img.currentSrc || img.src;
        if (!src || src.startsWith("data:")) continue;
        const short = src.length > 100 ? src.slice(0, 100) + "…" : src;

        // Gösterilen boyutun 2 katından fazla doğal boyut = boşa transfer
        const dpr = window.devicePixelRatio || 1;
        if (rect.width > 0 && img.naturalWidth > rect.width * dpr * 1.5) {
          const bytes = resourceSize.get(src) ?? 0;
          const ratio = (img.naturalWidth * img.naturalHeight) / Math.max(rect.width * rect.height * dpr * dpr, 1);
          oversized.push({
            src: short,
            naturalPx: `${img.naturalWidth}×${img.naturalHeight}`,
            displayedPx: `${Math.round(rect.width)}×${Math.round(rect.height)}`,
            wastedKb: Math.round(((bytes * (1 - 1 / Math.max(ratio, 1))) / 1024) * 10) / 10,
          });
        }

        if (/\.(jpe?g|png)(\?|$)/i.test(src) && !img.closest("picture")) legacyFormat.push(short);

        const hasDims =
          (img.getAttribute("width") && img.getAttribute("height")) ||
          getComputedStyle(img).aspectRatio !== "auto";
        if (!hasDims) missingDimensions.push(short);

        if (rect.top > window.innerHeight && img.loading !== "lazy") eagerBelowFold++;
      }

      return { oversized, legacyFormat, missingDimensions, eagerBelowFold };
    })
    .catch(() => ({ oversized: [], legacyFormat: [], missingDimensions: [], eagerBelowFold: 0 }));
}

async function findBlockingResources(ctx: PageContext) {
  return ctx.page
    .evaluate(() => {
      const scripts = Array.from(document.querySelectorAll("head script[src]"))
        .filter((s) => !s.hasAttribute("defer") && !s.hasAttribute("async") && (s as HTMLScriptElement).type !== "module")
        .map((s) => {
          const src = (s as HTMLScriptElement).src;
          return src.length > 100 ? src.slice(0, 100) + "…" : src;
        });

      let fontsWithoutDisplay = 0;
      for (const sheet of Array.from(document.styleSheets)) {
        try {
          for (const rule of Array.from(sheet.cssRules)) {
            if (rule.constructor.name === "CSSFontFaceRule") {
              const text = rule.cssText;
              if (!/font-display/.test(text)) fontsWithoutDisplay++;
            }
          }
        } catch {
          /* cross-origin stylesheet — okunamaz, sorun değil */
        }
      }

      return { scripts, fontsWithoutDisplay };
    })
    .catch(() => ({ scripts: [] as string[], fontsWithoutDisplay: 0 }));
}
