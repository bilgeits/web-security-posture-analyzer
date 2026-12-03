import type { Browser } from "playwright";
import { newBrowserContext } from "../browser.js";
import { config } from "../config.js";
import { logger } from "../logger.js";
import { RobotsRules } from "../util/robots.js";
import { isDocumentUrl, normalizeUrl, originOf, sameSite } from "../util/url.js";

export interface CrawlResult {
  pages: string[];
  robots: RobotsRules;
  /** robots.txt tarafından engellendiği için atlanan sayfalar */
  blocked: string[];
}

export interface CrawlInput {
  baseUrl: string;
  browser: Browser;
  maxPages: number;
  respectRobots: boolean;
}

/**
 * Sayfa listesini çıkarır. Strateji:
 *  1) sitemap.xml (varsa) — hızlı ve eksiksiz
 *  2) ana sayfadan başlayarak iç link takibi (BFS) — sitemap eksikse tamamlar
 *
 * Not: Burada sayfa *taranmaz*, sadece URL listesi çıkarılır. Asıl analiz
 * pipeline'da tek geçişte yapılır ki sayfa iki kez yüklenmesin.
 */
export async function crawl({ baseUrl, browser, maxPages, respectRobots }: CrawlInput): Promise<CrawlResult> {
  const origin = originOf(baseUrl);
  const robots = await RobotsRules.fetch(origin);
  const start = normalizeUrl(baseUrl);

  const seen = new Set<string>([start]);
  const queue: string[] = [start];
  const pages: string[] = [];
  const blocked: string[] = [];

  // 1) Sitemap'ten besle
  const sitemapUrls = await collectSitemapUrls(origin, robots.sitemaps);
  logger.debug({ count: sitemapUrls.length }, "sitemap URL sayısı");
  for (const url of sitemapUrls) {
    if (seen.size >= maxPages * 3) break; // kuyruğu şişirme
    if (!seen.has(url) && sameSite(url, baseUrl)) {
      seen.add(url);
      queue.push(url);
    }
  }

  // 2) Link takibiyle tamamla
  const ctx = await newBrowserContext(browser);

  try {
    while (queue.length > 0 && pages.length < maxPages) {
      const url = queue.shift()!;

      if (respectRobots && !robots.isAllowed(url)) {
        blocked.push(url);
        continue;
      }

      const page = await ctx.newPage();
      try {
        const res = await page.goto(url, {
          waitUntil: "domcontentloaded",
          timeout: config.PAGE_TIMEOUT_MS,
        });
        // Yönlendirme sonrası gerçek URL'i kullan
        const finalUrl = normalizeUrl(page.url());
        // Dış siteye yönlendiren iç linkler (ör. /redirect?to=github.com) taranmaz
        if (!finalUrl || !sameSite(finalUrl, baseUrl)) continue;
        if (!pages.includes(finalUrl)) pages.push(finalUrl);

        // 4xx/5xx sayfadan link toplamaya çalışma
        if ((res?.status() ?? 0) < 400) {
          const hrefs = await page
            .$$eval("a[href]", (as) => as.map((a) => (a as HTMLAnchorElement).href))
            .catch(() => [] as string[]);

          for (const href of hrefs) {
            const n = normalizeUrl(href);
            if (!n || seen.has(n)) continue;
            if (!sameSite(n, baseUrl)) continue; // sadece iç sayfalar
            if (!isDocumentUrl(n)) continue; // pdf/jpg vb. atla
            // Etik/kararlılık: oturumu kapatan veya durum değiştiren linkleri izleme
            if (UNSAFE_LINK.test(n)) continue;
            seen.add(n);
            queue.push(n);
          }
        }
      } catch (err) {
        logger.debug({ url, err: String(err) }, "crawl: sayfa yüklenemedi");
      } finally {
        await page.close().catch(() => {});
      }

      if (robots.delayMs > 0) await sleep(robots.delayMs);
    }
  } finally {
    await ctx.close().catch(() => {});
  }

  return { pages, robots, blocked };
}

/* ------------------------------------------------------------------ */

async function collectSitemapUrls(origin: string, declared: string[]): Promise<string[]> {
  const candidates = [
    ...declared,
    `${origin}/sitemap.xml`,
    `${origin}/sitemap_index.xml`,
    `${origin}/wp-sitemap.xml`,
  ];

  const out = new Set<string>();
  const visited = new Set<string>();

  // Sitemap index → alt sitemap'ler için tek seviye derinlik
  for (const candidate of candidates) {
    if (visited.has(candidate) || out.size > 500) continue;
    visited.add(candidate);

    const xml = await fetchText(candidate);
    if (!xml) continue;

    const isIndex = /<sitemapindex/i.test(xml);
    const locs = [...xml.matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/gi)].map((m) => m[1]!);

    if (isIndex) {
      for (const child of locs.slice(0, 10)) {
        if (visited.has(child)) continue;
        visited.add(child);
        const childXml = await fetchText(child);
        if (!childXml) continue;
        for (const m of childXml.matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/gi)) {
          const n = normalizeUrl(m[1]!);
          if (n && isDocumentUrl(n)) out.add(n);
        }
      }
    } else {
      for (const loc of locs) {
        const n = normalizeUrl(loc);
        if (n && isDocumentUrl(n)) out.add(n);
      }
    }
    if (out.size > 0) break; // ilk çalışan sitemap yeterli
  }

  return [...out];
}

async function fetchText(url: string): Promise<string | null> {
  try {
    const res = await fetch(url, {
      headers: { "User-Agent": config.USER_AGENT },
      signal: AbortSignal.timeout(12_000),
    });
    if (!res.ok) return null;
    const type = res.headers.get("content-type") ?? "";
    if (!/xml|text/.test(type)) return null;
    return await res.text();
  } catch {
    return null;
  }
}

/** Ziyaret edilmesi oturumu kapatabilecek veya veri değiştirebilecek GET linkleri */
export const UNSAFE_LINK = /log-?out|sign-?out|cikis|çıkış|delete|remove|destroy|drop|reset|setup\.php|security\.php|uninstall|unsubscribe/i;

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
