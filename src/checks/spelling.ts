import { config } from "../config.js";
import type { Finding, PageCheck, PageContext, ScanOptions } from "../types.js";
import { findingFactory, sample } from "./helpers.js";

/**
 * LanguageTool ile yazım/dilbilgisi kontrolü.
 *
 * Gürültü yönetimi bu kontrolde her şeydir. Ham LanguageTool çıktısı
 * marka adlarını, teknik terimleri ve İngilizce alıntıları hata sayar.
 * Üç katman filtre uyguluyoruz:
 *   1. Sadece "misspelling" tipindeki kurallar (stil önerileri değil)
 *   2. Bilinen yanlış-pozitif sözlüğü (marka/teknik terimler)
 *   3. Sitede 3+ kez geçen kelimeler → kasıtlı yazım sayılır, elenir
 *
 * Kalan bulgular yine de confidence 0.7 ile işaretlenir; rapor bunları
 * "gözden geçirin" bölümüne koyar.
 */

const IGNORE_WORDS = new Set(
  [
    // Teknik / web
    "online", "email", "e-mail", "web", "site", "blog", "link", "click", "banner",
    "instagram", "facebook", "whatsapp", "youtube", "linkedin", "tiktok", "twitter",
    "iphone", "android", "ios", "app", "wifi", "bluetooth", "qr", "pdf", "url",
    "seo", "crm", "b2b", "b2c", "kvkk", "gdpr", "iban", "vkn", "tckn",
    // Sık kullanılan yabancı kelimeler
    "shop", "store", "premium", "pro", "plus", "basic", "start", "home", "about",
    "contact", "menu", "search", "login", "logout", "admin",
  ].map((w) => w.toLowerCase()),
);

interface LtMatch {
  message: string;
  offset: number;
  length: number;
  replacements: Array<{ value: string }>;
  context?: { text: string; offset: number; length: number };
  rule?: { id: string; issueType?: string; category?: { id: string } };
}

/** Tarama boyunca görülen "hatalı" kelimelerin sayacı — tekrarlayanlar kasıtlıdır. */
const wordFrequency = new Map<string, number>();
export function resetSpellingState(): void {
  wordFrequency.clear();
}

export const spellingCheck: PageCheck = {
  id: "spelling",
  category: "spelling",
  requiresEnv: "LANGUAGETOOL_URL",

  async run(ctx: PageContext, opts: ScanOptions): Promise<Finding[]> {
    if (!config.LANGUAGETOOL_URL) return [];

    const text = await extractVisibleText(ctx);
    if (text.length < 80) return [];

    const matches = await queryLanguageTool(text, opts.language);
    if (matches.length === 0) return [];

    const candidates = matches
      .filter((m) => m.rule?.issueType === "misspelling" || m.rule?.category?.id === "TYPOS")
      .map((m) => ({
        wrong: text.slice(m.offset, m.offset + m.length),
        suggestions: m.replacements.slice(0, 3).map((r) => r.value),
        context: m.context?.text ?? "",
      }))
      .filter((m) => {
        const w = m.wrong.toLowerCase();
        if (w.length < 3) return false;
        if (IGNORE_WORDS.has(w)) return false;
        if (/^\d+$/.test(w)) return false;
        if (/^[A-ZÇĞİÖŞÜ]/.test(m.wrong) && m.wrong.length > 3) return false; // özel isim varsayımı
        if (/[@/\\]/.test(m.wrong)) return false; // e-posta / yol parçası
        return true;
      });

    // Tekrar eden "hata"lar kasıtlıdır (marka adı, ürün adı)
    const kept = candidates.filter((m) => {
      const key = m.wrong.toLowerCase();
      const count = (wordFrequency.get(key) ?? 0) + 1;
      wordFrequency.set(key, count);
      return count <= 2;
    });

    if (kept.length === 0) return [];

    const add = findingFactory("spelling", ctx.url);
    return [
      add(
        "spelling_errors",
        kept.length > 8 ? "major" : "minor",
        {
          count: kept.length,
          samples: sample(kept, 12),
          note: "Yazım denetimi sonuçları — marka ve ürün adlarını gözden geçirin",
        },
        { confidence: 0.7 },
      ),
    ];
  },
};

/* ------------------------------------------------------------------ */

async function extractVisibleText(ctx: PageContext): Promise<string> {
  return ctx.page
    .evaluate(() => {
      const SKIP = new Set(["SCRIPT", "STYLE", "NOSCRIPT", "CODE", "PRE", "SVG", "TEMPLATE"]);
      const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, {
        acceptNode(node) {
          const parent = node.parentElement;
          if (!parent) return NodeFilter.FILTER_REJECT;
          if (SKIP.has(parent.tagName)) return NodeFilter.FILTER_REJECT;
          if (parent.offsetParent === null && getComputedStyle(parent).position !== "fixed") {
            return NodeFilter.FILTER_REJECT; // görünmeyen metin
          }
          return NodeFilter.FILTER_ACCEPT;
        },
      });

      const chunks: string[] = [];
      let node: Node | null;
      while ((node = walker.nextNode())) {
        const t = (node.textContent ?? "").replace(/\s+/g, " ").trim();
        if (t.length > 20) chunks.push(t);
      }
      return chunks.join("\n");
    })
    .then((t) => t.slice(0, 18_000)) // LanguageTool istek limiti
    .catch(() => "");
}

async function queryLanguageTool(text: string, language: "tr" | "en"): Promise<LtMatch[]> {
  try {
    const res = await fetch(config.LANGUAGETOOL_URL!, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        text,
        language: language === "tr" ? "tr" : "en-US",
        enabledCategories: "TYPOS",
        level: "default",
      }),
      signal: AbortSignal.timeout(45_000),
    });
    if (!res.ok) return [];
    const data = (await res.json()) as { matches?: LtMatch[] };
    return data.matches ?? [];
  } catch {
    return [];
  }
}
