import * as cheerio from "cheerio";
import type { CmsKind, TechFingerprint } from "../types.js";

/**
 * Sayfanın HTML'inden CMS, analitik etiketleri ve e-ticaret sinyalini çıkarır.
 * CMS'e özel kontroller (checks/cms.ts) bu çıktıya göre dallanır.
 */
export function fingerprint(html: string, headers: Record<string, string> = {}): TechFingerprint {
  const $ = cheerio.load(html);
  const lower = html.toLowerCase();
  const generator = $('meta[name="generator"]').attr("content") ?? "";

  const cms = detectCms(lower, generator, headers);

  return {
    cms,
    cmsVersion: detectCmsVersion(cms, generator, lower),
    tags: {
      ga4: /gtag\/js\?id=g-|googletagmanager\.com\/gtag/.test(lower),
      gtm: /googletagmanager\.com\/gtm\.js|gtm-[a-z0-9]+/.test(lower),
      metaPixel: /connect\.facebook\.net\/[^"']*fbevents\.js|fbq\('init'/.test(lower),
      hotjar: /static\.hotjar\.com/.test(lower),
      clarity: /clarity\.ms\/tag/.test(lower),
      yandexMetrica: /mc\.yandex\.(ru|com)\/metrika/.test(lower),
    },
    ecommerce: detectEcommerce($, lower),
    frameworks: detectFrameworks(lower, $),
  };
}

function detectCms(lower: string, generator: string, headers: Record<string, string>): CmsKind {
  const gen = generator.toLowerCase();
  if (gen.includes("wordpress") || /\/wp-(content|includes|json)\//.test(lower)) return "wordpress";
  if (
    /cdn\.shopify\.com|shopify\.theme|window\.shopify/.test(lower) ||
    (headers["x-shopid"] ?? headers["x-shopify-stage"]) !== undefined
  ) {
    return "shopify";
  }
  if (gen.includes("wix") || /static\.wixstatic\.com/.test(lower)) return "wix";
  if (gen.includes("squarespace") || /static1\.squarespace\.com/.test(lower)) return "squarespace";
  if (gen.includes("webflow") || /assets\.website-files\.com|webflow\.js/.test(lower)) return "webflow";
  return "unknown";
}

function detectCmsVersion(cms: CmsKind, generator: string, lower: string): string | undefined {
  if (cms === "wordpress") {
    // İki sızıntı noktası: generator meta ve asset ?ver= parametresi
    const fromGenerator = /wordpress\s+([\d.]+)/i.exec(generator)?.[1];
    if (fromGenerator) return fromGenerator;
    return /wp-(?:includes|content)\/[^"']*\?ver=([\d.]+)/.exec(lower)?.[1];
  }
  const generic = /([\d]+\.[\d.]+)/.exec(generator)?.[1];
  return generic;
}

function detectEcommerce($: cheerio.CheerioAPI, lower: string): boolean {
  const signals = [
    /woocommerce/.test(lower),
    /cdn\.shopify\.com/.test(lower),
    /add[-_]?to[-_]?cart/.test(lower),
    /sepete\s*ekle/.test(lower),
    $('script[type="application/ld+json"]')
      .toArray()
      .some((el) => /"@type"\s*:\s*"Product"/i.test($(el).html() ?? "")),
    $('meta[property="product:price:amount"]').length > 0,
  ];
  return signals.filter(Boolean).length >= 1;
}

function detectFrameworks(lower: string, $: cheerio.CheerioAPI): string[] {
  const found: string[] = [];
  if ($("#__next").length || /\/_next\/static\//.test(lower)) found.push("Next.js");
  if ($("#__nuxt").length || /\/_nuxt\//.test(lower)) found.push("Nuxt");
  if (/data-reactroot|react(?:-dom)?\.production/.test(lower)) found.push("React");
  if (/ng-version=|angular\.min\.js/.test(lower)) found.push("Angular");
  if (/data-v-[a-f0-9]{8}|vue\.runtime/.test(lower)) found.push("Vue");
  if (/jquery[.-]/.test(lower)) found.push("jQuery");
  if (/bootstrap(?:\.min)?\.(css|js)/.test(lower)) found.push("Bootstrap");
  if (/tailwind/.test(lower)) found.push("Tailwind");
  if (/elementor/.test(lower)) found.push("Elementor");
  return found;
}

/** Birden çok sayfanın parmak izini birleştirir — bir sayfada GTM varsa sitede var sayılır. */
export function mergeFingerprints(prints: TechFingerprint[]): TechFingerprint {
  const first = prints[0];
  if (!first) {
    return {
      cms: "unknown",
      tags: { ga4: false, gtm: false, metaPixel: false, hotjar: false, clarity: false, yandexMetrica: false },
      ecommerce: false,
      frameworks: [],
    };
  }
  return {
    cms: prints.find((p) => p.cms !== "unknown")?.cms ?? "unknown",
    cmsVersion: prints.find((p) => p.cmsVersion)?.cmsVersion,
    tags: {
      ga4: prints.some((p) => p.tags.ga4),
      gtm: prints.some((p) => p.tags.gtm),
      metaPixel: prints.some((p) => p.tags.metaPixel),
      hotjar: prints.some((p) => p.tags.hotjar),
      clarity: prints.some((p) => p.tags.clarity),
      yandexMetrica: prints.some((p) => p.tags.yandexMetrica),
    },
    ecommerce: prints.some((p) => p.ecommerce),
    frameworks: [...new Set(prints.flatMap((p) => p.frameworks))],
  };
}
