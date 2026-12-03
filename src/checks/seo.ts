import * as cheerio from "cheerio";
import type { Finding, PageCheck, PageContext, SiteCheck, SiteContext } from "../types.js";
import { normalizeUrl, pathOf } from "../util/url.js";
import { finding, findingFactory, sample, truncate } from "./helpers.js";

export const seoPageCheck: PageCheck = {
  id: "seo",
  category: "seo",

  async run(ctx: PageContext): Promise<Finding[]> {
    const $ = cheerio.load(ctx.html);
    const out: Finding[] = [];
    const add = findingFactory("seo", ctx.url);
    const push = (...f: Finding[]) => out.push(...f);

    /* --- Title --- */
    const title = $("head title").first().text().trim();
    if (!title) push(add("missing_title", "critical"));
    else if (title.length < 10) push(add("title_too_short", "major", { title, length: title.length }));
    else if (title.length > 60) push(add("title_too_long", "minor", { title: truncate(title), length: title.length }));

    /* --- Meta description --- */
    const desc = $('meta[name="description"]').attr("content")?.trim() ?? "";
    if (!desc) push(add("missing_meta_description", "major"));
    else if (desc.length < 50) push(add("meta_description_too_short", "minor", { length: desc.length }));
    else if (desc.length > 160) push(add("meta_description_too_long", "minor", { length: desc.length }));

    /* --- Başlık hiyerarşisi --- */
    const h1s = $("h1")
      .map((_, el) => $(el).text().trim())
      .get()
      .filter(Boolean);
    if (h1s.length === 0) push(add("missing_h1", "major"));
    else if (h1s.length > 1) push(add("multiple_h1", "minor", { count: h1s.length, samples: sample(h1s, 3) }));

    // Atlanan seviye (h2 → h4) hem SEO hem ekran okuyucu sorunu
    const levels = $("h1,h2,h3,h4,h5,h6")
      .map((_, el) => Number.parseInt(el.tagName.slice(1), 10))
      .get();
    const skipped = levels.find((lvl, i) => i > 0 && lvl - levels[i - 1]! > 1);
    if (skipped) push(add("heading_level_skipped", "minor", { sequence: levels.slice(0, 12) }));

    /* --- Canonical --- */
    const canonical = $('link[rel="canonical"]').attr("href");
    if (!canonical) push(add("missing_canonical", "minor"));
    else if ($('link[rel="canonical"]').length > 1) {
      push(add("multiple_canonical", "major", { count: $('link[rel="canonical"]').length }));
    }

    /* --- Indexlemeyi engelleyen etiket (canlıda kaza eseri kalır) --- */
    const robotsMeta = $('meta[name="robots"]').attr("content") ?? "";
    if (/noindex/i.test(robotsMeta)) {
      push(add("noindex_on_live_page", "blocker", { robots: robotsMeta }));
    }
    if (/nofollow/i.test(robotsMeta)) {
      push(add("nofollow_on_live_page", "major", { robots: robotsMeta }));
    }

    /* --- Open Graph / Twitter (sosyal paylaşım görünümü) --- */
    const missingOg = ["og:title", "og:description", "og:image"].filter(
      (p) => !$(`meta[property="${p}"]`).attr("content"),
    );
    if (missingOg.length > 0) {
      push(add("missing_og_tags", missingOg.length === 3 ? "major" : "minor", { missing: missingOg }));
    }

    /* --- Görsel alt metinleri --- */
    const imgs = $("img").toArray();
    const noAlt = imgs.filter((el) => {
      const alt = $(el).attr("alt");
      // alt="" dekoratif görsel için geçerli — sadece attribute'un yokluğu sorun
      return alt === undefined;
    });
    if (noAlt.length > 0) {
      push(
        add("images_without_alt", "major", {
          count: noAlt.length,
          totalImages: imgs.length,
          samples: sample(noAlt.map((el) => $(el).attr("src") ?? "")),
        }),
      );
    }

    /* --- html lang --- */
    const lang = $("html").attr("lang");
    if (!lang) push(add("missing_html_lang", "minor"));

    /* --- Yapılandırılmış veri --- */
    const ldJson = $('script[type="application/ld+json"]').toArray();
    let invalidSchema = 0;
    for (const el of ldJson) {
      try {
        JSON.parse($(el).html() ?? "");
      } catch {
        invalidSchema++;
      }
    }
    if (invalidSchema > 0) {
      push(add("invalid_structured_data", "minor", { invalidBlocks: invalidSchema }));
    }
    if (ldJson.length === 0 && ctx.tech.ecommerce) {
      push(
        add("missing_product_schema", "major", {
          note: "E-ticaret sayfasında ürün şeması yok — Google'da fiyat/stok görünmez",
        }),
      );
    }

    /* --- İçerik hacmi (thin content) --- */
    const bodyText = $("body").text().replace(/\s+/g, " ").trim();
    const words = bodyText ? bodyText.split(" ").length : 0;
    if (words < 100 && pathOf(ctx.url) !== "/") {
      push(add("thin_content", "minor", { wordCount: words }));
    }

    return out;
  },
};

/* ------------------------------------------------------------------ */
/* Site seviyesi SEO                                                   */
/* ------------------------------------------------------------------ */

export const seoSiteCheck: SiteCheck = {
  id: "seo-site",
  category: "seo",

  async run(ctx: SiteContext): Promise<Finding[]> {
    const out: Finding[] = [];
    const add = findingFactory("seo", ctx.origin);

    /* --- robots.txt / sitemap.xml varlığı --- */
    if (!ctx.robotsTxt) {
      out.push(add("missing_robots_txt", "minor", { url: `${ctx.origin}/robots.txt` }));
    } else if (/^\s*disallow:\s*\/\s*$/im.test(ctx.robotsTxt)) {
      out.push(
        add("robots_blocks_everything", "blocker", {
          note: "robots.txt tüm siteyi arama motorlarına kapatıyor",
          snippet: truncate(ctx.robotsTxt, 200),
        }),
      );
    }

    const sitemapOk = await headOk(`${ctx.origin}/sitemap.xml`);
    if (!sitemapOk) out.push(add("missing_sitemap", "major", { url: `${ctx.origin}/sitemap.xml` }));

    /* --- Yinelenen title / meta description --- */
    out.push(...duplicates(ctx, "title", (p) => p.title, "duplicate_title", "major"));
    out.push(
      ...duplicates(ctx, "metaDescription", (p) => p.metaDescription, "duplicate_meta_description", "minor"),
    );

    /* --- Öksüz sayfalar: sitemap'te var ama hiçbir sayfadan link yok --- */
    // En az 3 sayfa taranmadıysa öksüzlük anlamsız (tek sayfa hiçbir yere
    // link vermez, kendisi de öksüz sayılamaz). Karşılaştırmayı normalize et
    // ki sondaki eğik çizgi farkı ana sayfayı yanlışlıkla öksüz göstermesin.
    if (ctx.pages.length >= 3) {
      const linked = new Set(ctx.pageSummaries.flatMap((p) => p.links.map((l) => normalizeUrl(l))));
      const home = normalizeUrl(ctx.baseUrl);
      const orphans = ctx.pages
        .map((u) => normalizeUrl(u))
        .filter((url) => url && url !== home && !linked.has(url));
      if (orphans.length > 0) {
        out.push(
          add("orphan_pages", "minor", {
            count: orphans.length,
            samples: sample(orphans),
            note: "Bu sayfalara sitenin hiçbir yerinden link verilmemiş",
          }),
        );
      }
    }

    /* --- Özel 404 sayfası var mı --- */
    const notFound = await probe404(ctx.origin);
    if (notFound.status === 200) {
      out.push(
        add("soft_404", "major", {
          note: "Olmayan sayfa 200 dönüyor — Google bunu yinelenen içerik sayar",
          testedUrl: notFound.url,
        }),
      );
    } else if (notFound.status === 404 && notFound.length < 500) {
      out.push(
        add("generic_404_page", "minor", {
          note: "404 sayfası özelleştirilmemiş görünüyor — ziyaretçiyi siteye geri döndürmüyor",
          contentLength: notFound.length,
        }),
      );
    }

    /* --- www / www olmayan çift erişim --- */
    const dupeHost = await checkHostDuplication(ctx.origin);
    if (dupeHost) out.push(add("www_duplication", "major", dupeHost));

    return out;
  },
};

function duplicates(
  ctx: SiteContext,
  label: string,
  pick: (p: SiteContext["pageSummaries"][number]) => string,
  rule: string,
  severity: Finding["severity"],
): Finding[] {
  const groups = new Map<string, string[]>();
  for (const p of ctx.pageSummaries) {
    const value = pick(p).trim();
    if (!value) continue;
    groups.set(value, [...(groups.get(value) ?? []), p.url]);
  }
  const dupes = [...groups.entries()].filter(([, urls]) => urls.length > 1);
  if (dupes.length === 0) return [];

  return [
    finding("seo", rule, severity, ctx.origin, {
      field: label,
      duplicateGroups: dupes.length,
      samples: dupes.slice(0, 3).map(([value, urls]) => ({
        value: truncate(value, 80),
        pages: sample(urls, 4),
      })),
    }),
  ];
}

async function headOk(url: string): Promise<boolean> {
  try {
    const res = await fetch(url, { method: "HEAD", signal: AbortSignal.timeout(10_000) });
    return res.ok;
  } catch {
    return false;
  }
}

async function probe404(origin: string): Promise<{ url: string; status: number; length: number }> {
  const url = `${origin}/webqa-bu-sayfa-yok-${Date.now()}`;
  try {
    const res = await fetch(url, { signal: AbortSignal.timeout(12_000) });
    const body = await res.text();
    return { url, status: res.status, length: body.length };
  } catch {
    return { url, status: 0, length: 0 };
  }
}

async function checkHostDuplication(origin: string): Promise<Record<string, unknown> | null> {
  const u = new URL(origin);
  const other = u.hostname.startsWith("www.")
    ? `${u.protocol}//${u.hostname.slice(4)}`
    : `${u.protocol}//www.${u.hostname}`;

  try {
    const res = await fetch(other, { redirect: "manual", signal: AbortSignal.timeout(12_000) });
    // 200 dönüyorsa aynı içerik iki adresten servis ediliyor demektir
    if (res.status === 200) {
      return {
        primary: origin,
        duplicate: other,
        note: "Site hem www'lu hem www'suz adresten 200 dönüyor — biri diğerine yönlenmeli",
      };
    }
  } catch {
    /* alan adı yoksa sorun yok */
  }
  return null;
}
