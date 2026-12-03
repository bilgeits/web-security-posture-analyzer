import * as cheerio from "cheerio";
import type { Finding, PageCheck, PageContext, SiteCheck, SiteContext } from "../types.js";
import { findingFactory, sample } from "./helpers.js";

/**
 * FARKLILAŞTIRICI: KVKK / GDPR / e-ticaret mevzuat kontrolü.
 *
 * Yabancı QA araçlarında bu kategori yok. Türkiye pazarında ise ajansın
 * müşterisini gerçekten cezadan koruyan kontroller bunlar:
 *
 *  - KVKK md. 10: aydınlatma yükümlülüğü
 *  - Çerez politikası ve açık rıza
 *  - Mesafeli Satış Sözleşmesi (e-ticaret için zorunlu)
 *  - ETBIS kaydı ibaresi
 *  - Şirket bilgilerinin sitede bulunma zorunluluğu (6563 sayılı kanun)
 */

interface PolicyLink {
  rule: string;
  patterns: RegExp;
  label: string;
  severity: Finding["severity"];
  /** Sadece e-ticaret sitelerinde zorunlu */
  ecommerceOnly?: boolean;
}

const REQUIRED_POLICIES: PolicyLink[] = [
  {
    rule: "missing_privacy_policy",
    patterns: /gizlilik|privacy|kişisel\s*veri|kisisel\s*veri|kvkk|aydınlatma|aydinlatma/i,
    label: "Gizlilik / KVKK Aydınlatma Metni",
    severity: "critical",
  },
  {
    rule: "missing_cookie_policy",
    patterns: /çerez|cerez|cookie/i,
    label: "Çerez Politikası",
    severity: "major",
  },
  {
    rule: "missing_terms",
    patterns: /kullanım\s*koşul|kullanim\s*kosul|şartlar|sartlar|terms/i,
    label: "Kullanım Koşulları",
    severity: "minor",
  },
  {
    rule: "missing_distance_sales_contract",
    patterns: /mesafeli\s*satış|mesafeli\s*satis|satış\s*sözleşme|satis\s*sozlesme/i,
    label: "Mesafeli Satış Sözleşmesi",
    severity: "critical",
    ecommerceOnly: true,
  },
  {
    rule: "missing_return_policy",
    patterns: /iade|cayma|geri\s*ödeme|geri\s*odeme|refund|return/i,
    label: "İade ve Cayma Hakkı",
    severity: "critical",
    ecommerceOnly: true,
  },
  {
    rule: "missing_delivery_policy",
    patterns: /teslimat|kargo|shipping|delivery/i,
    label: "Teslimat Koşulları",
    severity: "major",
    ecommerceOnly: true,
  },
];

export const legalPageCheck: PageCheck = {
  id: "legal",
  category: "legal",

  async run(ctx: PageContext): Promise<Finding[]> {
    const out: Finding[] = [];
    const add = findingFactory("legal", ctx.url);

    /* --- 1) Çerez onay bandı --- */
    const cookieBanner = await detectCookieBanner(ctx);
    if (cookieBanner.hasTrackingCookies && !cookieBanner.bannerVisible) {
      out.push(
        add("tracking_without_consent", "critical", {
          trackers: cookieBanner.trackers,
          note: "Analitik/pazarlama çerezleri kullanıcı onayı alınmadan yükleniyor (KVKK ve GDPR ihlali)",
        }),
      );
    } else if (cookieBanner.bannerVisible && !cookieBanner.hasRejectOption) {
      out.push(
        add("cookie_banner_without_reject", "major", {
          bannerText: cookieBanner.bannerText,
          note: "Çerez bandında 'Reddet' seçeneği yok — açık rıza geçerli sayılmaz",
        }),
      );
    }

    /* --- 2) Kişisel veri toplayan formda aydınlatma linki --- */
    const $ = cheerio.load(ctx.html);
    const hasForm = $("form").length > 0;
    if (hasForm) {
      const formArea = $("form").parent().text();
      const hasKvkkReference = /kvkk|aydınlat|aydinlat|kişisel veri|kisisel veri|gizlilik/i.test(formArea);
      const collectsPersonal = /mail|telefon|tel|ad|isim|name|phone/i.test($("form").html() ?? "");
      if (collectsPersonal && !hasKvkkReference) {
        out.push(
          add("form_without_privacy_notice", "major", {
            note: "Kişisel veri toplayan formun yanında aydınlatma metnine link yok",
          }),
        );
      }
    }

    return out;
  },
};

/* ------------------------------------------------------------------ */

export const legalSiteCheck: SiteCheck = {
  id: "legal-site",
  category: "legal",

  async run(ctx: SiteContext): Promise<Finding[]> {
    const out: Finding[] = [];
    const add = findingFactory("legal", ctx.origin);

    // Tüm sitedeki link metinlerini ve URL'lerini topla
    const allLinks = ctx.pageSummaries.flatMap((p) => p.links);
    const linkHaystack = allLinks.join(" ").toLowerCase();
    const titleHaystack = ctx.pageSummaries.map((p) => `${p.title} ${p.url}`).join(" ").toLowerCase();
    const haystack = `${linkHaystack} ${titleHaystack}`;

    /* --- 1) Zorunlu politika sayfaları --- */
    // Politika linkleri genelde footer'da ve iç sayfalarda olur. Az sayfa
    // tarandıysa (SPA'da crawler ilerleyememiş olabilir) "yok" demek riskli;
    // güveni düşür ki rapor "gözden geçirin" bölümüne koysun, kritik demesin.
    const lowConfidence = ctx.pages.length < 3;
    for (const policy of REQUIRED_POLICIES) {
      if (policy.ecommerceOnly && !ctx.tech.ecommerce) continue;
      if (!policy.patterns.test(haystack)) {
        out.push(
          add(
            policy.rule,
            lowConfidence && policy.severity === "critical" ? "major" : policy.severity,
            {
              missingPage: policy.label,
              pagesScanned: ctx.pages.length,
              note: lowConfidence
                ? `${policy.label} linkine taranan ${ctx.pages.length} sayfada rastlanmadı — iç sayfalarda/footer'da olabilir, doğrulayın`
                : policy.ecommerceOnly
                  ? "E-ticaret sitesi için mevzuat gereği zorunlu"
                  : "KVKK kapsamında yayınlanması gereken metin",
            },
            { confidence: lowConfidence ? 0.45 : 1 },
          ),
        );
      }
    }

    /* --- 2) Şirket bilgileri (6563 sayılı kanun md. 3) --- */
    // E-ticaret sitelerinde ticaret unvanı, MERSİS no ve adres bulunmalı
    if (ctx.tech.ecommerce) {
      const bodyHaystack = ctx.pageSummaries.map((p) => p.title).join(" ");
      const hasMersis = /mersis/i.test(haystack) || /mersis/i.test(bodyHaystack);
      if (!hasMersis) {
        out.push(
          add("missing_mersis_number", "major", {
            note: "E-ticaret sitesinde MERSİS numarası görünmüyor (6563 sayılı kanun)",
          }),
        );
      }
      if (!/etbis/i.test(haystack)) {
        out.push(
          add("missing_etbis_badge", "minor", {
            note: "ETBİS kayıt ibaresi/logosu bulunamadı — e-ticaret sitelerinde zorunlu",
          }),
        );
      }
    }

    /* --- 3) Politika sayfaları gerçekten dolu mu --- */
    const policyPages = ctx.pageSummaries.filter((p) =>
      /gizlilik|kvkk|cerez|çerez|kullanim|kullanım|mesafeli|iade/i.test(p.url),
    );
    const emptyPolicies = policyPages.filter((p) => p.wordCount < 150);
    if (emptyPolicies.length > 0) {
      out.push(
        add("policy_page_too_short", "major", {
          pages: sample(
            emptyPolicies.map((p) => ({ url: p.url, wordCount: p.wordCount })),
            5,
          ),
          note: "Yasal metin sayfası neredeyse boş — şablon doldurulmamış olabilir",
        }),
      );
    }

    return out;
  },
};

/* ------------------------------------------------------------------ */

async function detectCookieBanner(ctx: PageContext) {
  return ctx.page
    .evaluate(() => {
      const BANNER_HINTS = /çerez|cerez|cookie|kvkk|gizlilik|privacy|consent/i;
      const ACCEPT_HINTS = /kabul|onayla|accept|allow|tamam|anladım|anladim/i;
      const REJECT_HINTS = /reddet|red\b|reject|decline|sadece\s*gerekli|only\s*necessary|zorunlu\s*çerez/i;

      let bannerVisible = false;
      let bannerText = "";
      let hasRejectOption = false;

      const candidates = Array.from(
        document.querySelectorAll<HTMLElement>(
          '[class*="cookie"], [id*="cookie"], [class*="consent"], [id*="consent"], ' +
            '[class*="cerez"], [class*="gdpr"], [class*="kvkk"], [role="dialog"], [aria-modal="true"]',
        ),
      );

      for (const el of candidates) {
        const r = el.getBoundingClientRect();
        if (r.height < 30 || r.width < 100) continue;
        const style = getComputedStyle(el);
        if (style.display === "none" || style.visibility === "hidden" || Number(style.opacity) < 0.1) continue;

        const text = (el.textContent ?? "").trim();
        if (!BANNER_HINTS.test(text)) continue;

        bannerVisible = true;
        bannerText = text.slice(0, 200);

        const buttons = Array.from(el.querySelectorAll("button, a, input[type=button]"));
        const labels = buttons.map((b) => (b.textContent ?? "") + " " + (b.getAttribute("aria-label") ?? ""));
        hasRejectOption = labels.some((l) => REJECT_HINTS.test(l));
        // Sadece "Kabul et" varsa reddetme seçeneği yok demektir
        if (!hasRejectOption && labels.some((l) => ACCEPT_HINTS.test(l))) hasRejectOption = false;
        break;
      }

      // Onay öncesi hangi izleyiciler zaten yüklendi?
      const html = document.documentElement.innerHTML.toLowerCase();
      const trackers: string[] = [];
      if (/googletagmanager\.com\/gtag|gtag\(/.test(html)) trackers.push("Google Analytics");
      if (/googletagmanager\.com\/gtm/.test(html)) trackers.push("Google Tag Manager");
      if (/connect\.facebook\.net|fbq\(/.test(html)) trackers.push("Meta Pixel");
      if (/static\.hotjar\.com/.test(html)) trackers.push("Hotjar");
      if (/mc\.yandex\./.test(html)) trackers.push("Yandex Metrica");

      // Gerçekten çerez yazılmış mı?
      const cookieNames = document.cookie.split(";").map((c) => c.split("=")[0]?.trim() ?? "");
      const trackingCookies = cookieNames.filter((n) => /^(_ga|_gid|_fbp|_fbc|_ym|_hj)/.test(n));

      return {
        bannerVisible,
        bannerText,
        hasRejectOption,
        trackers,
        hasTrackingCookies: trackers.length > 0 || trackingCookies.length > 0,
        trackingCookies,
      };
    })
    .catch(() => ({
      bannerVisible: false,
      bannerText: "",
      hasRejectOption: false,
      trackers: [] as string[],
      hasTrackingCookies: false,
      trackingCookies: [] as string[],
    }));
}
