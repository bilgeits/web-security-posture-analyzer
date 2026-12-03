import * as cheerio from "cheerio";
import type { Finding, PageCheck, PageContext, SiteCheck, SiteContext } from "../types.js";
import { findingFactory, sample, truncate } from "./helpers.js";

/**
 * FARKLILAŞTIRICI: İçerik hijyeni.
 *
 * Genel SEO araçları "meta description eksik" der ama "ana sayfada hâlâ
 * lorem ipsum var" demez. Ajansın müşteriye teslim ettiği sitede en utandırıcı
 * hatalar bunlar — ve hiçbir teknik araç bunları yakalamıyor.
 */

const PLACEHOLDER_PATTERNS: Array<{ regex: RegExp; label: string }> = [
  { regex: /lorem\s+ipsum|dolor\s+sit\s+amet|consectetur\s+adipiscing/i, label: "Lorem ipsum dolgu metni" },
  { regex: /\byazı\s*(buraya|gelecek)\b|buraya\s+(metin|yazı|içerik)/i, label: "Türkçe dolgu notu" },
  { regex: /\b(coming soon|çok yakında|yakında hizmetinizde)\b/i, label: "\"Yakında\" metni" },
  { regex: /\bplaceholder\b|\bdummy\s+(text|content)\b/i, label: "Placeholder etiketi" },
  { regex: /\btest\s+(sayfası|page|içerik)\b/i, label: "Test içeriği" },
  { regex: /\bxxx+\b|\baaa+\b|\bqwerty\b|\basdf\b/i, label: "Klavye dolgusu" },
  { regex: /\b(şirket|firma)\s*(adı|ismi)\s*(buraya|girin)/i, label: "Doldurulmamış şirket adı" },
  { regex: /\byour\s+(company|business|brand)\s+name\b/i, label: "Şablon varsayılan metni" },
  { regex: /©\s*(19\d{2}|20[01]\d)\b/, label: "Eski telif yılı" },
];

const TEST_CONTACT_PATTERNS: Array<{ regex: RegExp; label: string }> = [
  { regex: /\b(test|deneme|ornek|örnek|demo|asdf|noreply|no-reply)@/i, label: "Test e-posta adresi" },
  { regex: /\b(example|test|domain)\.(com|org|net)\b/i, label: "Örnek alan adı" },
  { regex: /\b0?\s*\(?555\)?\s*\d{3}\s*\d{2}\s*\d{2}\b/, label: "555'li örnek telefon" },
  { regex: /\b(123\s*456\s*78\s*90|000\s*000\s*00\s*00|111\s*111\s*11\s*11)\b/, label: "Dolgu telefon numarası" },
];

const PHONE_RE = /(?:\+90|0)?\s*\(?5\d{2}\)?[\s.-]?\d{3}[\s.-]?\d{2}[\s.-]?\d{2}|(?:\+90|0)?\s*\(?(?:2\d{2}|3\d{2}|4\d{2})\)?[\s.-]?\d{3}[\s.-]?\d{2}[\s.-]?\d{2}/g;
const EMAIL_RE = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g;

export const contentPageCheck: PageCheck = {
  id: "content",
  category: "content",

  async run(ctx: PageContext): Promise<Finding[]> {
    const out: Finding[] = [];
    const add = findingFactory("content", ctx.url);
    const $ = cheerio.load(ctx.html);
    const visibleText = $("body").text().replace(/\s+/g, " ");

    /* --- 1) Dolgu / şablon metni --- */
    const placeholders = PLACEHOLDER_PATTERNS.filter((p) => p.regex.test(visibleText)).map((p) => ({
      type: p.label,
      excerpt: truncate(p.regex.exec(visibleText)?.[0] ?? "", 80),
    }));
    if (placeholders.length > 0) {
      out.push(
        add("placeholder_content", "blocker", {
          found: placeholders,
          note: "Site canlıda ama şablon metni hâlâ duruyor — müşteri bunu görürse güven kaybı",
        }),
      );
    }

    /* --- 2) Test iletişim bilgisi --- */
    const testContacts = TEST_CONTACT_PATTERNS.filter((p) => p.regex.test(visibleText)).map((p) => ({
      type: p.label,
      excerpt: truncate(p.regex.exec(visibleText)?.[0] ?? "", 60),
    }));
    if (testContacts.length > 0) {
      out.push(
        add("test_contact_info", "critical", {
          found: testContacts,
          note: "Gerçek olmayan iletişim bilgisi yayında — müşteri adayları ulaşamıyor",
        }),
      );
    }

    /* --- 3) Bozuk görseller (yüklenemeyen) --- */
    const brokenImages = await ctx.page
      .evaluate(() =>
        Array.from(document.images)
          .filter((img) => img.complete && img.naturalWidth === 0 && !!img.currentSrc)
          .slice(0, 10)
          .map((img) => ({
            src: img.currentSrc.slice(0, 120),
            alt: img.alt.slice(0, 60),
          })),
      )
      .catch(() => []);
    if (brokenImages.length > 0) {
      out.push(
        add("broken_images", "critical", {
          count: brokenImages.length,
          samples: sample(brokenImages),
          note: "Bu görseller sayfada kırık ikon olarak görünüyor",
        }),
      );
    }

    /* --- 4) Boş bölümler / iskelet kalıntısı --- */
    const emptyBlocks = await ctx.page
      .evaluate(() => {
        const suspects = Array.from(document.querySelectorAll<HTMLElement>("section, article, main > div"));
        return suspects
          .filter((el) => {
            const text = (el.textContent ?? "").trim();
            const hasMedia = el.querySelector("img, video, iframe, svg, canvas");
            const r = el.getBoundingClientRect();
            return text.length === 0 && !hasMedia && r.height > 80;
          })
          .slice(0, 5)
          .map((el) => ({
            tag: el.tagName.toLowerCase(),
            cls: String(el.className).slice(0, 60),
            heightPx: Math.round(el.getBoundingClientRect().height),
          }));
      })
      .catch(() => []);
    if (emptyBlocks.length > 0) {
      out.push(
        add("empty_content_block", "major", {
          count: emptyBlocks.length,
          samples: emptyBlocks,
          note: "Sayfada içi doldurulmamış boş bölümler var",
        }),
      );
    }

    /* --- 5) Konsol hataları (JS bozuk mu) --- */
    if (ctx.consoleErrors.length > 0) {
      const errors = ctx.consoleErrors.filter((e) => e.type === "error" || e.type === "pageerror");
      if (errors.length > 0) {
        out.push(
          add("javascript_errors", errors.length > 3 ? "critical" : "major", {
            count: errors.length,
            samples: sample(
              errors.map((e) => ({ message: truncate(e.text, 160), location: e.location })),
              5,
            ),
            note: "Sayfada JavaScript hatası var — bazı özellikler çalışmıyor olabilir",
          }),
        );
      }
    }

    /* --- 6) Yüklenemeyen kaynaklar (404 asset) --- */
    if (ctx.failedRequests.length > 0) {
      const byType = ctx.failedRequests.reduce<Record<string, number>>((acc, r) => {
        acc[r.resourceType] = (acc[r.resourceType] ?? 0) + 1;
        return acc;
      }, {});
      out.push(
        add("failed_resources", "major", {
          count: ctx.failedRequests.length,
          byType,
          samples: sample(
            ctx.failedRequests.map((r) => ({ url: truncate(r.url, 110), status: r.status, type: r.resourceType })),
            6,
          ),
          note: "Sayfanın istediği bazı dosyalar sunucudan gelmiyor",
        }),
      );
    }

    /* --- 7) Favicon --- */
    const hasFavicon =
      $('link[rel="icon"], link[rel="shortcut icon"], link[rel="apple-touch-icon"]').length > 0;
    if (!hasFavicon && new URL(ctx.url).pathname === "/") {
      out.push(
        add("missing_favicon", "minor", {
          note: "Sekmede site ikonu görünmüyor — profesyonellik algısını düşürür",
        }),
      );
    }

    return out;
  },
};

/* ------------------------------------------------------------------ */
/* Site seviyesi: iletişim bilgisi tutarlılığı                         */
/* ------------------------------------------------------------------ */

export const contentSiteCheck: SiteCheck = {
  id: "content-site",
  category: "content",

  async run(ctx: SiteContext): Promise<Finding[]> {
    const out: Finding[] = [];
    const add = findingFactory("content", ctx.origin);

    /* --- Telefon tutarlılığı --- */
    // Ajansların en sık kaçırdığı hata: müşteri telefonunu değiştirir,
    // footer'da güncellenir ama iletişim sayfasında eski numara kalır.
    const phoneMap = new Map<string, string[]>();
    for (const p of ctx.pageSummaries) {
      for (const phone of p.phones) {
        const normalized = phone.replace(/\D/g, "").replace(/^90/, "").replace(/^0/, "");
        if (normalized.length < 10) continue;
        phoneMap.set(normalized, [...(phoneMap.get(normalized) ?? []), p.url]);
      }
    }
    if (phoneMap.size > 1) {
      out.push(
        add("inconsistent_phone_numbers", "major", {
          distinctNumbers: phoneMap.size,
          numbers: [...phoneMap.entries()].slice(0, 5).map(([num, pages]) => ({
            number: formatTrPhone(num),
            pageCount: pages.length,
            samplePages: sample(pages, 3),
          })),
          note: "Sitede birden fazla telefon numarası var — biri eski kalmış olabilir",
        }),
      );
    }

    /* --- E-posta tutarlılığı --- */
    const emailMap = new Map<string, string[]>();
    for (const p of ctx.pageSummaries) {
      for (const email of p.emails) {
        const key = email.toLowerCase();
        emailMap.set(key, [...(emailMap.get(key) ?? []), p.url]);
      }
    }
    if (emailMap.size > 3) {
      out.push(
        add("many_email_addresses", "minor", {
          distinctEmails: emailMap.size,
          emails: [...emailMap.keys()].slice(0, 8),
          note: "Sitede çok sayıda farklı e-posta adresi geçiyor — hepsi aktif mi?",
        }),
      );
    }

    /* --- İletişim bilgisi hiç yok mu --- */
    // Az sayfa tarandıysa (SPA'da crawler iç sayfalara ulaşamamış olabilir)
    // bu bulgu güvenilir değil — iletişim bilgisi footer/iç sayfada olabilir.
    const hasAnyContact = ctx.pageSummaries.some((p) => p.phones.length > 0 || p.emails.length > 0);
    if (!hasAnyContact) {
      const lowConfidence = ctx.pages.length < 3;
      out.push(
        add(
          "no_contact_info",
          lowConfidence ? "minor" : "critical",
          {
            pagesScanned: ctx.pages.length,
            note: lowConfidence
              ? "Taranan sayfalarda iletişim bilgisi bulunamadı — ancak az sayıda sayfa tarandı, iç sayfalarda olabilir"
              : "Sitenin hiçbir sayfasında telefon veya e-posta bulunamadı",
          },
          { confidence: lowConfidence ? 0.4 : 1 },
        ),
      );
    }

    return out;
  },
};

export function extractContacts(html: string): { phones: string[]; emails: string[] } {
  const $ = cheerio.load(html);
  const text = $("body").text();

  const phones = [...new Set((text.match(PHONE_RE) ?? []).map((p) => p.trim()))];

  const mailtoLinks: string[] = $('a[href^="mailto:"]')
    .map((_, el) => ($(el).attr("href") ?? "").replace("mailto:", "").split("?")[0] ?? "")
    .get();
  const inlineEmails: string[] = text.match(EMAIL_RE) ?? [];

  const emails = [
    ...new Set(
      [...inlineEmails, ...mailtoLinks]
        .filter((e) => e.length > 0 && !/\.(png|jpg|jpeg|gif|webp|svg)$/i.test(e))
        .map((e) => e.toLowerCase()),
    ),
  ];

  return { phones: phones.slice(0, 10), emails: emails.slice(0, 10) };
}

function formatTrPhone(digits: string): string {
  if (digits.length !== 10) return digits;
  return `0${digits.slice(0, 3)} ${digits.slice(3, 6)} ${digits.slice(6, 8)} ${digits.slice(8)}`;
}
