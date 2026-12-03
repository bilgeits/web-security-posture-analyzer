import * as cheerio from "cheerio";
import { newBrowserContext } from "../browser.js";
import { config } from "../config.js";
import type { Finding, PageCheck, PageContext } from "../types.js";
import { findingFactory, sample } from "./helpers.js";

const MOBILE = { width: 390, height: 844, name: "iPhone 14" };
const TABLET = { width: 768, height: 1024, name: "iPad" };

/**
 * Mobil kontrolü ayrı bir tarayıcı bağlamında koşar çünkü viewport
 * değiştirmek sayfayı yeniden yüklemeyi gerektirir. Bu, tarama süresinin
 * en büyük kalemi — bu yüzden sadece iki viewport kullanıyoruz.
 */
export const mobileCheck: PageCheck = {
  id: "mobile",
  category: "mobile",

  async run(ctx: PageContext): Promise<Finding[]> {
    const out: Finding[] = [];
    const add = findingFactory("mobile", ctx.url);

    /* --- viewport meta: HTML'den okunur, tarayıcı gerekmez --- */
    const $ = cheerio.load(ctx.html);
    const viewportMeta = $('meta[name="viewport"]').attr("content");
    if (!viewportMeta) {
      out.push(
        add("missing_viewport_meta", "blocker", {
          note: "Sayfa mobilde masaüstü genişliğinde açılır, her şey küçücük görünür",
        }),
      );
    } else if (/user-scalable\s*=\s*(no|0)|maximum-scale\s*=\s*1(\.0)?\b/.test(viewportMeta)) {
      out.push(
        add("zoom_disabled", "major", {
          viewport: viewportMeta,
          note: "Yakınlaştırma kapatılmış — görme güçlüğü olan kullanıcılar için erişilebilirlik ihlali",
        }),
      );
    }

    /* --- Gerçek cihaz emülasyonu --- */
    const browser = ctx.page.context().browser();
    if (!browser) return out;

    const mobileCtx = await newBrowserContext(browser, {
      viewport: { width: MOBILE.width, height: MOBILE.height },
      deviceScaleFactor: 3,
      isMobile: true,
      hasTouch: true,
    });

    try {
      const page = await mobileCtx.newPage();
      await page.goto(ctx.url, { waitUntil: "networkidle", timeout: config.PAGE_TIMEOUT_MS }).catch(() => {});
      // Lazy-load içerik ve sticky bar'lar için kısa bekleme
      await page.waitForTimeout(600);

      /* 1) Yatay taşma — mobilde en görünür ve en sık hata */
      const overflow = await page.evaluate(() => {
        const doc = document.documentElement;
        const slack = 2; // yuvarlama payı
        if (doc.scrollWidth <= window.innerWidth + slack) return null;

        const culprits: Array<{ tag: string; cls: string; right: number; text: string }> = [];
        for (const el of Array.from(document.body.querySelectorAll<HTMLElement>("*"))) {
          const r = el.getBoundingClientRect();
          if (r.width === 0 || r.height === 0) continue;
          if (r.right <= window.innerWidth + slack) continue;
          // Sadece en dıştaki suçluyu al — iç içe elemanlarda tekrar etmesin
          if (culprits.some((c) => el.closest(`.${c.cls.split(" ")[0]}`))) continue;
          culprits.push({
            tag: el.tagName.toLowerCase(),
            cls: typeof el.className === "string" ? el.className.slice(0, 60) : "",
            right: Math.round(r.right),
            text: (el.textContent ?? "").trim().slice(0, 40),
          });
          if (culprits.length >= 3) break;
        }
        return { scrollWidth: doc.scrollWidth, viewportWidth: window.innerWidth, culprits };
      });

      if (overflow) {
        out.push(
          add("horizontal_overflow", "critical", {
            device: MOBILE.name,
            overflowPx: overflow.scrollWidth - overflow.viewportWidth,
            ...overflow,
          }),
        );
      }

      /* 2) Küçük dokunma alanları (Google önerisi: en az 48×48 CSS px) */
      const smallTargets = await page.evaluate(() => {
        const MIN = 44;
        const seen: Array<{ text: string; w: number; h: number; tag: string }> = [];
        const els = document.querySelectorAll<HTMLElement>(
          "a[href], button, input[type=submit], input[type=button], [role=button], select",
        );
        for (const el of Array.from(els)) {
          const r = el.getBoundingClientRect();
          if (r.width === 0 || r.height === 0) continue;
          const style = getComputedStyle(el);
          if (style.display === "none" || style.visibility === "hidden") continue;
          // İç içe metin linkleri (paragraf içi) hariç — bunlar 44px olmak zorunda değil
          if (el.tagName === "A" && el.closest("p, li")) continue;
          if (r.width < MIN || r.height < MIN) {
            seen.push({
              text: (el.textContent ?? "").trim().slice(0, 40) || el.getAttribute("aria-label") || "(metin yok)",
              w: Math.round(r.width),
              h: Math.round(r.height),
              tag: el.tagName.toLowerCase(),
            });
          }
          if (seen.length >= 15) break;
        }
        return seen;
      });

      if (smallTargets.length > 0) {
        out.push(
          add("small_tap_targets", smallTargets.length > 5 ? "major" : "minor", {
            device: MOBILE.name,
            count: smallTargets.length,
            minimumPx: 44,
            samples: sample(smallTargets, 6),
          }),
        );
      }

      /* 3) Okunmayacak kadar küçük yazı */
      const tinyText = await page.evaluate(() => {
        let count = 0;
        const samples: string[] = [];
        for (const el of Array.from(document.querySelectorAll<HTMLElement>("p, li, td, span, div"))) {
          const own = Array.from(el.childNodes)
            .filter((n) => n.nodeType === Node.TEXT_NODE)
            .map((n) => n.textContent ?? "")
            .join("")
            .trim();
          if (own.length < 25) continue;
          const size = Number.parseFloat(getComputedStyle(el).fontSize);
          if (size < 12) {
            count++;
            if (samples.length < 3) samples.push(`${size}px: ${own.slice(0, 50)}`);
          }
        }
        return { count, samples };
      });

      if (tinyText.count > 0) {
        out.push(add("font_too_small", "minor", { device: MOBILE.name, ...tinyText }));
      }

      /* 4) Sabit konumlu elementlerin ekranı yutması (çerez barı + sticky header) */
      const fixedCoverage = await page.evaluate(() => {
        let covered = 0;
        const items: string[] = [];
        for (const el of Array.from(document.body.querySelectorAll<HTMLElement>("*"))) {
          const style = getComputedStyle(el);
          if (style.position !== "fixed" && style.position !== "sticky") continue;
          const r = el.getBoundingClientRect();
          if (r.height < 20 || r.width < window.innerWidth * 0.5) continue;
          covered += r.height;
          items.push(`${el.tagName.toLowerCase()}.${String(el.className).split(" ")[0]} (${Math.round(r.height)}px)`);
        }
        return { coveredPx: Math.round(covered), viewportHeight: window.innerHeight, items: items.slice(0, 4) };
      });

      if (fixedCoverage.coveredPx > fixedCoverage.viewportHeight * 0.35) {
        out.push(
          add("fixed_elements_cover_screen", "major", {
            device: MOBILE.name,
            percentCovered: Math.round((fixedCoverage.coveredPx / fixedCoverage.viewportHeight) * 100),
            elements: fixedCoverage.items,
            note: "Sabit başlık/çerez barı mobil ekranın büyük kısmını kaplıyor",
          }),
        );
      }

      /* 5) Yatay kaydırmalı tablolar */
      const wideTables = await page.evaluate(() =>
        Array.from(document.querySelectorAll("table")).filter((t) => {
          const r = t.getBoundingClientRect();
          const parent = t.parentElement;
          const scrollable = parent && getComputedStyle(parent).overflowX !== "visible";
          return r.width > window.innerWidth + 2 && !scrollable;
        }).length,
      );
      if (wideTables > 0) {
        out.push(
          add("table_not_responsive", "minor", {
            count: wideTables,
            note: "Tablo mobil ekrana sığmıyor ve kaydırma sarmalayıcısı yok",
          }),
        );
      }

      await page.close().catch(() => {});
    } finally {
      await mobileCtx.close().catch(() => {});
    }

    return out;
  },
};

export { MOBILE as MOBILE_VIEWPORT, TABLET as TABLET_VIEWPORT };
