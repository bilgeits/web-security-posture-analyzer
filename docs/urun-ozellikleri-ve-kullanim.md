# Web QA AI — Ürün Özellikleri, Kodlamalar ve Kullanım Rehberi

Bu doküman `Web_QA_AI_Hizmeti.pdf` içindeki iş fikrini **çalışan bir ürüne** dönüştürmek için
gereken teknik kapsamı anlatır: hangi kontrol nasıl kodlanır, hangi kütüphane kullanılır,
mimari nasıl kurulur ve ürünle neler yapabilirsin.

> Kısa özet: URL gir → otomatik testler koş → bulguları önem sırasına diz → AI teknik
> bulguları müşteri diliyle açıklasın → white-label PDF/HTML rapor çıksın.

---

## İçindekiler

1. [Neler yapabilirsin (özellik kataloğu)](#1-neler-yapabilirsin-özellik-kataloğu)
2. [Sistem mimarisi](#2-sistem-mimarisi)
3. [Teknoloji seçimi](#3-teknoloji-seçimi)
4. [Veri modeli](#4-veri-modeli)
5. [Kontrollerin kodlanması (her modül için örnek kod)](#5-kontrollerin-kodlanması)
6. [Önem derecelendirme ve skorlama](#6-önem-derecelendirme-ve-skorlama)
7. [AI katmanı: bulguları açıklama ve rapor üretme](#7-ai-katmanı)
8. [Rapor üretimi (white-label)](#8-rapor-üretimi-white-label)
9. [API tasarımı](#9-api-tasarımı)
10. [MVP yol haritası (4 hafta)](#10-mvp-yol-haritası)
11. [Paketleme ve fiyat eşlemesi](#11-paketleme-ve-fiyat-eşlemesi)
12. [Riskler ve farklılaşma](#12-riskler-ve-farklılaşma)

---

## 1. Neler yapabilirsin (özellik kataloğu)

Aşağıdaki tablo, ürünün **satabileceğin yetenek listesi**. `MVP` işaretliler ilk sürümde,
diğerleri sonraki fazlarda.

| # | Yetenek | Ne yapar | Faz |
|---|---------|----------|-----|
| 1 | **Site tarama (crawl)** | sitemap.xml + iç link takibi ile sayfa listesi çıkarır | MVP |
| 2 | **Kırık link kontrolü** | 4xx/5xx dönen iç ve dış linkleri bulur | MVP |
| 3 | **Form testi** | Formları bulur, test verisiyle doldurur, validasyon/hata mesajı kontrolü yapar | MVP |
| 4 | **Mobil / responsive kontrol** | 3 viewport'ta yatay taşma, küçük dokunma alanı, okunmaz font tespiti | MVP |
| 5 | **Temel SEO** | title, meta description, H1, canonical, OG, robots, sitemap, alt metin | MVP |
| 6 | **Performans** | Lighthouse / PSI ile LCP, CLS, INP, TBT, ağır görseller | MVP |
| 7 | **Yazım hatası kontrolü** | LanguageTool ile TR/EN yazım ve dilbilgisi | MVP |
| 8 | **AI raporlama** | Teknik bulguyu "müşteriye anlatılabilir" hale çevirir | MVP |
| 9 | **Erişilebilirlik (a11y)** | axe-core ile WCAG ihlalleri (kontrast, label, ARIA) | Faz 2 |
| 10 | **Güvenlik başlıkları** | CSP, HSTS, X-Frame-Options, HTTPS/karışık içerik, sertifika süresi | Faz 2 |
| 11 | **Görsel regresyon** | Önceki taramanın ekran görüntüsüyle piksel farkı | Faz 2 |
| 12 | **Konsol/JS hataları** | Sayfa yüklenirken oluşan JS hataları ve 404 asset'ler | Faz 2 |
| 13 | **Zamanlanmış izleme** | Haftalık/aylık otomatik tarama + değişiklik özeti | Faz 3 |
| 14 | **White-label rapor** | Ajansın logosu/renkleriyle PDF + paylaşılabilir link | Faz 3 |
| 15 | **Çoklu site paneli** | Ajansın tüm müşteri sitelerinin sağlık skoru tek ekranda | Faz 3 |
| 16 | **Slack / e-posta bildirimi** | Kritik bulguda anında haber | Faz 3 |

**Ajans iş akışına özel farklılaştırıcılar (rakiplerde zayıf olan taraf):**

- Teslim öncesi "launch checklist" modu — siteyi müşteriye teslim etmeden önce tek tık kontrol.
- Müşteriye gönderilebilir dil: rapor teknik değil, **"bu sorun ziyaretçinizi nasıl etkiliyor"** dilinde.
- Ajans logosu ile white-label rapor.
- Aynı ajansın 30 sitesini tek panelden izleme.

---

## 2. Sistem mimarisi

```
                ┌────────────────────────┐
   Kullanıcı ──▶│  Web Panel (Next.js)   │
                └───────────┬────────────┘
                            │ REST
                ┌───────────▼────────────┐
                │   API (Node/Fastify)   │──── PostgreSQL (projeler, taramalar, bulgular)
                └───────────┬────────────┘
                            │ job ekle
                ┌───────────▼────────────┐
                │  Kuyruk (BullMQ+Redis) │
                └───────────┬────────────┘
                            │
            ┌───────────────┼───────────────┐
            ▼               ▼               ▼
      Crawler Worker   Audit Worker    Report Worker
      (Playwright)     (link/SEO/      (AI + PDF)
                        form/a11y/perf)
                            │
                     S3 / R2 (ekran görüntüleri, PDF raporlar)
```

**Neden kuyruk?** Bir site taraması 2–10 dakika sürer. HTTP isteği içinde yapamazsın.
Kullanıcı "Tara" der, iş kuyruğa girer, panel ilerlemeyi poll eder veya SSE ile dinler.

---

## 3. Teknoloji seçimi

| Katman | Seçim | Neden |
|--------|-------|-------|
| Tarayıcı otomasyonu | **Playwright** (Node) | Chromium/WebKit/Firefox, viewport emülasyonu, screenshot, network intercept |
| Backend | **Node.js + TypeScript + Fastify** | Playwright ile aynı dil, hızlı |
| Kuyruk | **BullMQ + Redis** | Retry, concurrency, zamanlanmış iş desteği |
| Veritabanı | **PostgreSQL + Prisma** | İlişkisel bulgu/tarama yapısı |
| Erişilebilirlik | **@axe-core/playwright** | WCAG standardı, endüstri standardı |
| Performans | **lighthouse** (npm) veya **PageSpeed Insights API** | Core Web Vitals |
| Yazım | **LanguageTool** (self-host veya API) | TR + EN dilbilgisi |
| HTML parse | **cheerio** | Statik SEO kontrolleri için hızlı |
| Görsel fark | **pixelmatch + pngjs** | Görsel regresyon |
| AI | **Anthropic Claude (`claude-opus-5`)** | Bulgu açıklama + rapor metni |
| PDF | **Playwright `page.pdf()`** | HTML şablonu → PDF, ekstra bağımlılık yok |
| Depolama | **S3 / Cloudflare R2** | Ekran görüntüleri, raporlar |
| Panel | **Next.js + Tailwind** | Hızlı geliştirme |

Kurulum:

```bash
npm init -y
npm i fastify playwright @axe-core/playwright cheerio bullmq ioredis \
      @prisma/client zod @anthropic-ai/sdk pixelmatch pngjs
npm i -D typescript tsx prisma @types/node
npx playwright install chromium
```

---

## 4. Veri modeli

```prisma
// prisma/schema.prisma

model Agency {
  id        String    @id @default(cuid())
  name      String
  logoUrl   String?
  brandHex  String?   @default("#2563eb")
  plan      String    @default("trial")   // trial | starter | agency
  projects  Project[]
  createdAt DateTime  @default(now())
}

model Project {
  id        String   @id @default(cuid())
  agencyId  String
  agency    Agency   @relation(fields: [agencyId], references: [id])
  name      String
  baseUrl   String
  scans     Scan[]
  createdAt DateTime @default(now())
}

model Scan {
  id          String    @id @default(cuid())
  projectId   String
  project     Project   @relation(fields: [projectId], references: [id])
  status      String    @default("queued") // queued|running|done|failed
  score       Int?                          // 0-100 genel sağlık skoru
  pagesTested Int       @default(0)
  startedAt   DateTime?
  finishedAt  DateTime?
  findings    Finding[]
  report      Report?
  createdAt   DateTime  @default(now())
}

model Finding {
  id          String  @id @default(cuid())
  scanId      String
  scan        Scan    @relation(fields: [scanId], references: [id])
  category    String  // links | forms | mobile | seo | perf | spelling | a11y | security
  rule        String  // broken_link | missing_title | horizontal_overflow ...
  severity    String  // blocker | critical | major | minor | info
  pageUrl     String
  selector    String?
  evidence    Json    // ham teknik veri
  aiTitle     String? // AI'nin ürettiği müşteri dostu başlık
  aiExplain   String? // "Bu ne demek, ziyaretçiyi nasıl etkiler"
  aiFix       String? // "Nasıl düzeltilir"
  screenshot  String?
  createdAt   DateTime @default(now())
}

model Report {
  id        String   @id @default(cuid())
  scanId    String   @unique
  scan      Scan     @relation(fields: [scanId], references: [id])
  pdfUrl    String?
  publicKey String   @unique  // paylaşılabilir link için
  summary   String?           // AI yönetici özeti
  createdAt DateTime @default(now())
}
```

---

## 5. Kontrollerin kodlanması

### 5.0 Ortak: Crawler

```ts
// src/crawler.ts
import { chromium, type Browser } from "playwright";

export interface CrawlOptions {
  baseUrl: string;
  maxPages?: number;      // MVP: 25 sayfa yeterli
  timeoutMs?: number;
}

export async function crawl({ baseUrl, maxPages = 25, timeoutMs = 20000 }: CrawlOptions) {
  const origin = new URL(baseUrl).origin;
  const seen = new Set<string>([normalize(baseUrl)]);
  const queue = [normalize(baseUrl)];
  const pages: string[] = [];

  // 1) Önce sitemap.xml dene — çok daha hızlı ve eksiksiz
  for (const url of await readSitemap(origin)) {
    if (seen.size >= maxPages) break;
    if (!seen.has(url)) { seen.add(url); queue.push(url); }
  }

  const browser: Browser = await chromium.launch();
  const ctx = await browser.newContext({ userAgent: "WebQA-Bot/1.0 (+https://webqa.example)" });

  try {
    while (queue.length && pages.length < maxPages) {
      const url = queue.shift()!;
      const page = await ctx.newPage();
      try {
        await page.goto(url, { waitUntil: "domcontentloaded", timeout: timeoutMs });
        pages.push(url);

        // 2) İç linkleri kuyruğa ekle
        const hrefs = await page.$$eval("a[href]", (as) => as.map((a) => (a as HTMLAnchorElement).href));
        for (const href of hrefs) {
          const n = normalize(href);
          if (!n || seen.has(n)) continue;
          if (new URL(n).origin !== origin) continue;   // sadece iç sayfalar
          seen.add(n);
          queue.push(n);
        }
      } catch {
        // erişilemeyen sayfayı atla; bulgu olarak link kontrolü zaten yakalayacak
      } finally {
        await page.close();
      }
    }
  } finally {
    await browser.close();
  }
  return pages;
}

function normalize(raw: string): string {
  try {
    const u = new URL(raw);
    if (!/^https?:$/.test(u.protocol)) return "";
    u.hash = "";
    // takip parametrelerini at → aynı sayfayı iki kez tarama
    ["utm_source", "utm_medium", "utm_campaign", "gclid", "fbclid"].forEach((p) => u.searchParams.delete(p));
    return u.toString().replace(/\/$/, "");
  } catch { return ""; }
}

async function readSitemap(origin: string): Promise<string[]> {
  try {
    const res = await fetch(`${origin}/sitemap.xml`, { signal: AbortSignal.timeout(10000) });
    if (!res.ok) return [];
    const xml = await res.text();
    return [...xml.matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/g)].map((m) => normalize(m[1])).filter(Boolean);
  } catch { return []; }
}
```

---

### 5.1 Kırık link kontrolü

```ts
// src/checks/links.ts
import type { Finding } from "../types";

export async function checkLinks(pageUrl: string, hrefs: string[]): Promise<Finding[]> {
  const findings: Finding[] = [];
  const unique = [...new Set(hrefs.filter((h) => /^https?:/.test(h)))];

  // Aynı anda 8 istek — hedef siteyi boğmamak için sınırla
  const results = await pool(unique, 8, async (url) => {
    try {
      // Önce HEAD dene; bazı sunucular HEAD desteklemez → GET'e düş
      let res = await fetch(url, { method: "HEAD", redirect: "follow", signal: AbortSignal.timeout(12000) });
      if (res.status === 405 || res.status === 501) {
        res = await fetch(url, { method: "GET", redirect: "follow", signal: AbortSignal.timeout(12000) });
      }
      return { url, status: res.status };
    } catch (e) {
      return { url, status: 0, error: String(e) };   // 0 = bağlantı kurulamadı
    }
  });

  for (const r of results) {
    const isInternal = new URL(r.url).origin === new URL(pageUrl).origin;
    if (r.status === 0) {
      findings.push(mk(pageUrl, r, isInternal ? "critical" : "minor", "unreachable_link"));
    } else if (r.status >= 500) {
      findings.push(mk(pageUrl, r, "critical", "server_error_link"));
    } else if (r.status >= 400) {
      // İç kırık link ciddi (SEO + kullanıcı), dış kırık link daha az kritik
      findings.push(mk(pageUrl, r, isInternal ? "critical" : "major", "broken_link"));
    }
  }
  return findings;
}

function mk(pageUrl: string, r: { url: string; status: number }, severity: string, rule: string): Finding {
  return {
    category: "links", rule, severity, pageUrl,
    evidence: { targetUrl: r.url, statusCode: r.status },
  };
}

// Basit eşzamanlılık havuzu
async function pool<T, R>(items: T[], limit: number, fn: (i: T) => Promise<R>): Promise<R[]> {
  const out: R[] = [];
  let idx = 0;
  await Promise.all(
    Array.from({ length: Math.min(limit, items.length) }, async () => {
      while (idx < items.length) out.push(await fn(items[idx++]));
    })
  );
  return out;
}
```

---

### 5.2 Form testi

> **Dikkat:** Gerçek formlara test verisi göndermek müşterinin CRM'ine çöp kayıt düşürür.
> Varsayılan mod **`dry-run`**: form gönderilmez, sadece yapısal ve validasyon kontrolü yapılır.
> Gerçek gönderim ancak müşteri açıkça izin verirse (`submitMode: "live"`) yapılır.

```ts
// src/checks/forms.ts
import type { Page } from "playwright";
import type { Finding } from "../types";

export async function checkForms(page: Page, opts: { submit?: boolean } = {}): Promise<Finding[]> {
  const findings: Finding[] = [];
  const url = page.url();
  const forms = await page.$$("form");

  for (const [i, form] of forms.entries()) {
    const sel = `form:nth-of-type(${i + 1})`;

    // 1) action / method yapısal kontrolü
    const action = await form.getAttribute("action");
    const method = (await form.getAttribute("method"))?.toLowerCase() ?? "get";
    if (action && action.startsWith("http://")) {
      findings.push({ category: "forms", rule: "insecure_form_action", severity: "critical",
        pageUrl: url, selector: sel, evidence: { action } });
    }
    if (method === "get" && (await form.$('input[type="password"]'))) {
      findings.push({ category: "forms", rule: "password_over_get", severity: "blocker",
        pageUrl: url, selector: sel, evidence: { method } });
    }

    // 2) Etiketsiz alan → hem erişilebilirlik hem kullanılabilirlik sorunu
    const inputs = await form.$$("input:not([type=hidden]), textarea, select");
    for (const input of inputs) {
      const [id, aria, name] = await Promise.all([
        input.getAttribute("id"), input.getAttribute("aria-label"), input.getAttribute("name"),
      ]);
      const hasLabel = (id && (await page.$(`label[for="${id}"]`))) || aria;
      if (!hasLabel) {
        findings.push({ category: "forms", rule: "input_without_label", severity: "major",
          pageUrl: url, selector: sel, evidence: { name, id } });
      }
    }

    // 3) Boş gönderim → validasyon var mı?
    //    Formu boş bırakıp submit dene: sayfa değişmemeli, hata mesajı çıkmalı.
    const submitBtn = await form.$('button[type="submit"], input[type="submit"], button:not([type])');
    if (submitBtn) {
      const before = page.url();
      await submitBtn.click({ trial: !opts.submit }).catch(() => {});
      await page.waitForTimeout(1200);
      const validationVisible = await page.evaluate(() =>
        !!document.querySelector('[aria-invalid="true"], .error, .invalid-feedback, .field-error')
      );
      const nativeInvalid = await form.evaluate((f: HTMLFormElement) => !f.checkValidity());
      if (page.url() !== before && !validationVisible && !nativeInvalid) {
        findings.push({ category: "forms", rule: "no_client_validation", severity: "major",
          pageUrl: url, selector: sel, evidence: { note: "Boş form gönderilebiliyor, uyarı gösterilmiyor" } });
      }
    } else {
      findings.push({ category: "forms", rule: "no_submit_button", severity: "critical",
        pageUrl: url, selector: sel, evidence: {} });
    }
  }
  return findings;
}
```

---

### 5.3 Mobil / responsive kontrol

```ts
// src/checks/mobile.ts
import type { Browser } from "playwright";
import type { Finding } from "../types";

const VIEWPORTS = [
  { name: "mobile", width: 375, height: 812 },
  { name: "tablet", width: 768, height: 1024 },
  { name: "desktop", width: 1440, height: 900 },
];

export async function checkMobile(browser: Browser, url: string): Promise<Finding[]> {
  const findings: Finding[] = [];

  for (const vp of VIEWPORTS) {
    const ctx = await browser.newContext({
      viewport: { width: vp.width, height: vp.height },
      isMobile: vp.name === "mobile",
      deviceScaleFactor: 2,
    });
    const page = await ctx.newPage();
    await page.goto(url, { waitUntil: "networkidle", timeout: 25000 }).catch(() => {});

    // 1) Yatay taşma — mobilde en sık ve en görünür sorun
    const overflow = await page.evaluate(() => {
      const doc = document.documentElement;
      if (doc.scrollWidth <= window.innerWidth + 1) return null;
      // Taşmaya sebep olan elementi bul
      const culprits = [...document.querySelectorAll<HTMLElement>("body *")]
        .filter((el) => el.getBoundingClientRect().right > window.innerWidth + 1)
        .slice(0, 3)
        .map((el) => el.tagName.toLowerCase() + (el.className ? "." + String(el.className).split(" ")[0] : ""));
      return { scrollWidth: doc.scrollWidth, viewportWidth: window.innerWidth, culprits };
    });
    if (overflow && vp.name === "mobile") {
      findings.push({ category: "mobile", rule: "horizontal_overflow", severity: "critical",
        pageUrl: url, evidence: { viewport: vp.name, ...overflow } });
    }

    if (vp.name === "mobile") {
      // 2) viewport meta etiketi
      const hasViewportMeta = await page.$('meta[name="viewport"]');
      if (!hasViewportMeta) {
        findings.push({ category: "mobile", rule: "missing_viewport_meta", severity: "blocker",
          pageUrl: url, evidence: {} });
      }

      // 3) Çok küçük dokunma alanları (Google önerisi: min 48x48 px)
      const smallTargets = await page.evaluate(() =>
        [...document.querySelectorAll<HTMLElement>("a, button, input[type=submit], [role=button]")]
          .map((el) => ({ el, r: el.getBoundingClientRect() }))
          .filter(({ r }) => r.width > 0 && r.height > 0 && (r.width < 48 || r.height < 48))
          .slice(0, 10)
          .map(({ el, r }) => ({
            text: (el.textContent ?? "").trim().slice(0, 40),
            width: Math.round(r.width), height: Math.round(r.height),
          }))
      );
      if (smallTargets.length) {
        findings.push({ category: "mobile", rule: "small_tap_targets", severity: "major",
          pageUrl: url, evidence: { count: smallTargets.length, samples: smallTargets } });
      }

      // 4) Okunmayacak kadar küçük yazı (<12px)
      const tinyText = await page.evaluate(() =>
        [...document.querySelectorAll<HTMLElement>("p, li, span, td")]
          .filter((el) => (el.textContent ?? "").trim().length > 20)
          .filter((el) => parseFloat(getComputedStyle(el).fontSize) < 12).length
      );
      if (tinyText > 0) {
        findings.push({ category: "mobile", rule: "font_too_small", severity: "minor",
          pageUrl: url, evidence: { elementCount: tinyText } });
      }
    }

    await ctx.close();
  }
  return findings;
}
```

---

### 5.4 Temel SEO

```ts
// src/checks/seo.ts
import * as cheerio from "cheerio";
import type { Finding } from "../types";

export function checkSeo(url: string, html: string): Finding[] {
  const $ = cheerio.load(html);
  const f: Finding[] = [];
  const add = (rule: string, severity: string, evidence: object = {}) =>
    f.push({ category: "seo", rule, severity, pageUrl: url, evidence });

  // Title
  const title = $("head title").text().trim();
  if (!title) add("missing_title", "critical");
  else if (title.length < 10) add("title_too_short", "major", { title, length: title.length });
  else if (title.length > 60) add("title_too_long", "minor", { title, length: title.length });

  // Meta description
  const desc = $('meta[name="description"]').attr("content")?.trim() ?? "";
  if (!desc) add("missing_meta_description", "major");
  else if (desc.length > 160) add("meta_description_too_long", "minor", { length: desc.length });

  // H1
  const h1s = $("h1");
  if (h1s.length === 0) add("missing_h1", "major");
  else if (h1s.length > 1) add("multiple_h1", "minor", { count: h1s.length });

  // Canonical
  if (!$('link[rel="canonical"]').attr("href")) add("missing_canonical", "minor");

  // Open Graph — sosyal paylaşımda görünüm
  for (const p of ["og:title", "og:description", "og:image"]) {
    if (!$(`meta[property="${p}"]`).attr("content")) add("missing_og_tag", "minor", { property: p });
  }

  // Alt metni olmayan görseller (hem SEO hem erişilebilirlik)
  const imgsNoAlt = $("img").filter((_, el) => !$(el).attr("alt")).length;
  if (imgsNoAlt > 0) add("images_without_alt", "major", { count: imgsNoAlt });

  // Indexlenmeyi engelleyen etiket — canlı sitede genelde kaza eseri kalır
  const robots = $('meta[name="robots"]').attr("content") ?? "";
  if (/noindex/i.test(robots)) add("noindex_on_live_page", "blocker", { robots });

  // Dil etiketi
  if (!$("html").attr("lang")) add("missing_html_lang", "minor");

  return f;
}

// Site geneli kontroller (sayfa başına değil, tarama başına bir kez)
export async function checkSiteLevelSeo(origin: string): Promise<Finding[]> {
  const f: Finding[] = [];
  const [robots, sitemap] = await Promise.all([
    fetch(`${origin}/robots.txt`).then((r) => r.ok).catch(() => false),
    fetch(`${origin}/sitemap.xml`).then((r) => r.ok).catch(() => false),
  ]);
  if (!robots) f.push({ category: "seo", rule: "missing_robots_txt", severity: "minor", pageUrl: origin, evidence: {} });
  if (!sitemap) f.push({ category: "seo", rule: "missing_sitemap", severity: "major", pageUrl: origin, evidence: {} });
  return f;
}
```

---

### 5.5 Performans

En pratik yol: **PageSpeed Insights API** (ücretsiz, kotalı, sunucu kurmadan). Ölçek büyürse
kendi Lighthouse worker'ına geç.

```ts
// src/checks/performance.ts
import type { Finding } from "../types";

const THRESHOLDS = {
  lcp: { good: 2500, poor: 4000 },   // ms
  cls: { good: 0.1,  poor: 0.25 },
  tbt: { good: 200,  poor: 600 },    // ms
};

export async function checkPerformance(url: string, apiKey: string): Promise<Finding[]> {
  const api = new URL("https://www.googleapis.com/pagespeedonline/v5/runPagespeed");
  api.searchParams.set("url", url);
  api.searchParams.set("strategy", "mobile");
  api.searchParams.set("key", apiKey);
  ["performance", "seo", "accessibility"].forEach((c) => api.searchParams.append("category", c));

  const res = await fetch(api, { signal: AbortSignal.timeout(60000) });
  if (!res.ok) return [];
  const data = await res.json();
  const audits = data.lighthouseResult?.audits ?? {};
  const perfScore = Math.round((data.lighthouseResult?.categories?.performance?.score ?? 0) * 100);

  const f: Finding[] = [];
  const metric = (id: string) => audits[id]?.numericValue as number | undefined;

  const lcp = metric("largest-contentful-paint");
  if (lcp && lcp > THRESHOLDS.lcp.good) {
    f.push({ category: "perf", rule: "slow_lcp",
      severity: lcp > THRESHOLDS.lcp.poor ? "critical" : "major",
      pageUrl: url, evidence: { lcpMs: Math.round(lcp), threshold: THRESHOLDS.lcp.good } });
  }

  const cls = metric("cumulative-layout-shift");
  if (cls && cls > THRESHOLDS.cls.good) {
    f.push({ category: "perf", rule: "layout_shift",
      severity: cls > THRESHOLDS.cls.poor ? "major" : "minor",
      pageUrl: url, evidence: { cls: Number(cls.toFixed(3)) } });
  }

  // En büyük kazanç kalemleri: optimize edilmemiş görseller
  const oversizedImages = audits["uses-optimized-images"]?.details?.items ?? [];
  if (oversizedImages.length) {
    f.push({ category: "perf", rule: "unoptimized_images", severity: "major", pageUrl: url,
      evidence: {
        count: oversizedImages.length,
        potentialSavingsKb: Math.round((audits["uses-optimized-images"].details.overallSavingsBytes ?? 0) / 1024),
        samples: oversizedImages.slice(0, 5).map((i: any) => i.url),
      } });
  }

  if (perfScore < 50) {
    f.push({ category: "perf", rule: "low_performance_score", severity: "critical",
      pageUrl: url, evidence: { score: perfScore } });
  }
  return f;
}
```

---

### 5.6 Yazım hatası kontrolü

```ts
// src/checks/spelling.ts
import type { Page } from "playwright";
import type { Finding } from "../types";

// LanguageTool'u Docker ile self-host et:
//   docker run -d -p 8010:8010 erikvl87/languagetool
const LT_URL = process.env.LANGUAGETOOL_URL ?? "http://localhost:8010/v2/check";

export async function checkSpelling(page: Page, lang = "tr"): Promise<Finding[]> {
  // Sadece görünür metni al — script/style/nav gürültüsünü dışarıda bırak
  const text = await page.evaluate(() => {
    const skip = new Set(["SCRIPT", "STYLE", "NOSCRIPT", "CODE", "PRE"]);
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    const out: string[] = [];
    let n: Node | null;
    while ((n = walker.nextNode())) {
      if (skip.has(n.parentElement?.tagName ?? "")) continue;
      const t = (n.textContent ?? "").trim();
      if (t.length > 15) out.push(t);
    }
    return out.join("\n").slice(0, 20000);  // LanguageTool istek limiti
  });
  if (!text) return [];

  const res = await fetch(LT_URL, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ text, language: lang === "tr" ? "tr" : "en-US" }),
    signal: AbortSignal.timeout(30000),
  });
  if (!res.ok) return [];
  const data = await res.json();

  // Gürültüyü azalt: sadece yazım hatalarını al, stil önerilerini eleme
  const matches = (data.matches ?? []).filter(
    (m: any) => m.rule?.issueType === "misspelling" || m.rule?.category?.id === "TYPOS"
  );
  if (!matches.length) return [];

  return [{
    category: "spelling",
    rule: "spelling_errors",
    severity: matches.length > 10 ? "major" : "minor",
    pageUrl: page.url(),
    evidence: {
      count: matches.length,
      samples: matches.slice(0, 15).map((m: any) => ({
        wrong: text.slice(m.offset, m.offset + m.length),
        suggestions: (m.replacements ?? []).slice(0, 3).map((r: any) => r.value),
        context: m.context?.text,
      })),
    },
  }];
}
```

---

### 5.7 Erişilebilirlik (Faz 2, ama kodu çok kısa)

```ts
// src/checks/a11y.ts
import AxeBuilder from "@axe-core/playwright";
import type { Page } from "playwright";
import type { Finding } from "../types";

const AXE_TO_SEVERITY: Record<string, string> = {
  critical: "critical", serious: "major", moderate: "minor", minor: "info",
};

export async function checkA11y(page: Page): Promise<Finding[]> {
  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa"])
    .analyze();

  return results.violations.map((v) => ({
    category: "a11y",
    rule: v.id,
    severity: AXE_TO_SEVERITY[v.impact ?? "minor"] ?? "minor",
    pageUrl: page.url(),
    selector: v.nodes[0]?.target?.[0]?.toString(),
    evidence: {
      help: v.help,
      helpUrl: v.helpUrl,
      nodeCount: v.nodes.length,
      samples: v.nodes.slice(0, 3).map((n) => n.html),
    },
  }));
}
```

---

### 5.8 Güvenlik başlıkları (Faz 2)

```ts
// src/checks/security.ts
import type { Finding } from "../types";

const REQUIRED = [
  { header: "strict-transport-security", rule: "missing_hsts",       severity: "major" },
  { header: "content-security-policy",   rule: "missing_csp",        severity: "major" },
  { header: "x-content-type-options",    rule: "missing_nosniff",    severity: "minor" },
  { header: "x-frame-options",           rule: "missing_frame_deny", severity: "minor" },
  { header: "referrer-policy",           rule: "missing_referrer",   severity: "info"  },
];

export async function checkSecurityHeaders(url: string): Promise<Finding[]> {
  const f: Finding[] = [];
  const res = await fetch(url, { redirect: "follow", signal: AbortSignal.timeout(15000) });

  for (const r of REQUIRED) {
    if (!res.headers.get(r.header)) {
      f.push({ category: "security", rule: r.rule, severity: r.severity, pageUrl: url,
        evidence: { header: r.header } });
    }
  }

  // HTTP → HTTPS yönlendirmesi var mı?
  if (url.startsWith("https://")) {
    const httpUrl = url.replace("https://", "http://");
    try {
      const httpRes = await fetch(httpUrl, { redirect: "manual", signal: AbortSignal.timeout(10000) });
      const loc = httpRes.headers.get("location") ?? "";
      if (!loc.startsWith("https://")) {
        f.push({ category: "security", rule: "no_https_redirect", severity: "critical",
          pageUrl: url, evidence: { status: httpRes.status, location: loc } });
      }
    } catch { /* HTTP tamamen kapalıysa sorun yok */ }
  }
  return f;
}
```

---

## 6. Önem derecelendirme ve skorlama

Ajansın raporu müşteriye gösterebilmesi için bulguların **sıralı** olması şart.
Sabit bir ağırlık tablosu kullan:

```ts
// src/scoring.ts
import type { Finding } from "./types";

const WEIGHT = { blocker: 25, critical: 10, major: 4, minor: 1, info: 0 } as const;

/** 0-100 arası sağlık skoru. 100 = hiç bulgu yok. */
export function healthScore(findings: Finding[]): number {
  const penalty = findings.reduce((sum, f) => sum + (WEIGHT[f.severity as keyof typeof WEIGHT] ?? 0), 0);
  return Math.max(0, Math.round(100 - Math.min(100, penalty)));
}

/** Raporda gösterim sırası: önce en kritik, sonra kategori, sonra sayfa. */
export function sortFindings(findings: Finding[]): Finding[] {
  const order = ["blocker", "critical", "major", "minor", "info"];
  return [...findings].sort(
    (a, b) => order.indexOf(a.severity) - order.indexOf(b.severity) || a.category.localeCompare(b.category)
  );
}

/** Aynı kuralın 40 sayfada tekrarı raporu boğar → grupla. */
export function groupFindings(findings: Finding[]) {
  const map = new Map<string, { rule: string; category: string; severity: string; pages: string[]; evidence: unknown[] }>();
  for (const f of findings) {
    const key = `${f.category}:${f.rule}`;
    const g = map.get(key) ?? { rule: f.rule, category: f.category, severity: f.severity, pages: [], evidence: [] };
    g.pages.push(f.pageUrl);
    g.evidence.push(f.evidence);
    map.set(key, g);
  }
  return [...map.values()];
}
```

**Önem derecesi rehberi:**

| Derece | Anlamı | Örnek |
|--------|--------|-------|
| `blocker` | Site iş yapamıyor | `noindex` canlıda, viewport meta yok, şifre GET ile gidiyor |
| `critical` | Ziyaretçi kaybı doğuruyor | Kırık iç link, mobilde yatay taşma, LCP > 4s, HTTPS yönlendirmesi yok |
| `major` | Dönüşüm/SEO'yu düşürür | Meta description yok, alt metin yok, form validasyonu yok |
| `minor` | İyileştirme fırsatı | Title uzun, OG etiketi eksik, ufak yazım hatası |
| `info` | Bilgilendirme | Referrer-Policy yok |

---

## 7. AI katmanı

AI'nin işi **test koşmak değil**, teknik bulguyu ajansın müşterisine anlatılabilir hale
getirmek. İki görevi var:

1. Her bulgu grubu için: müşteri dostu başlık + etki açıklaması + düzeltme adımı
2. Tüm rapor için: yönetici özeti

Model: **`claude-opus-5`**. Yapılandırılmış çıktı (`output_config.format`) kullan ki
dönen JSON şemaya uysun — böylece parse hatası yaşamazsın.

```ts
// src/ai/explain.ts
import Anthropic from "@anthropic-ai/sdk";

const client = new Anthropic();   // ANTHROPIC_API_KEY ortam değişkeninden okur

const FINDING_SCHEMA = {
  type: "object",
  properties: {
    items: {
      type: "array",
      items: {
        type: "object",
        properties: {
          rule:    { type: "string", description: "Girdideki rule değeriyle aynı olmalı" },
          title:   { type: "string", description: "Müşterinin anlayacağı kısa başlık" },
          impact:  { type: "string", description: "Bu sorun ziyaretçiyi/işi nasıl etkiliyor, 1-2 cümle" },
          fix:     { type: "string", description: "Geliştiricinin uygulayacağı somut düzeltme adımı" },
          effort:  { type: "string", enum: ["dusuk", "orta", "yuksek"] },
        },
        required: ["rule", "title", "impact", "fix", "effort"],
        additionalProperties: false,
      },
    },
  },
  required: ["items"],
  additionalProperties: false,
} as const;

const SYSTEM = `Sen bir web QA uzmanısın. Sana teknik test bulguları verilecek.
Her bulgu için web ajansının KENDİ MÜŞTERİSİNE gönderebileceği bir açıklama yaz.

Kurallar:
- Türkçe yaz.
- "impact" alanında jargon kullanma. Teknik terim yerine sonucunu anlat.
  Kötü: "LCP değeri 4.2s, TBT yüksek."
  İyi:  "Sayfanın ana içeriği görünene kadar 4 saniyeden fazla geçiyor.
         Mobil ziyaretçilerin önemli bir kısmı bu süreyi beklemeden siteden çıkar."
- "fix" alanı geliştiriciye yönelik ve uygulanabilir olsun; genel tavsiye verme.
- Abartma. Bulgu küçükse küçük olduğunu belli et.
- Sana verilen kanıt verisinin dışına çıkma, veri uydurma.`;

export interface FindingGroup {
  rule: string; category: string; severity: string; pages: string[]; evidence: unknown[];
}

export async function explainFindings(groups: FindingGroup[]) {
  const payload = groups.map((g) => ({
    rule: g.rule,
    category: g.category,
    severity: g.severity,
    affectedPageCount: g.pages.length,
    samplePages: g.pages.slice(0, 3),
    evidence: g.evidence.slice(0, 3),
  }));

  const response = await client.messages.create({
    model: "claude-opus-5",
    max_tokens: 16000,
    system: [{ type: "text", text: SYSTEM, cache_control: { type: "ephemeral" } }], // sistem promptu sabit → cache'le
    output_config: { format: { type: "json_schema", schema: FINDING_SCHEMA } },
    messages: [{ role: "user", content: `Bulgular:\n${JSON.stringify(payload, null, 2)}` }],
  });

  if (response.stop_reason === "refusal") {
    throw new Error("AI açıklama üretmeyi reddetti");
  }
  const textBlock = response.content.find((b) => b.type === "text");
  return JSON.parse(textBlock!.text).items as Array<{
    rule: string; title: string; impact: string; fix: string; effort: string;
  }>;
}
```

Yönetici özeti:

```ts
// src/ai/summary.ts
import Anthropic from "@anthropic-ai/sdk";

const client = new Anthropic();

export async function writeSummary(input: {
  siteUrl: string; score: number; pagesTested: number;
  counts: Record<string, number>;      // severity -> adet
  topIssues: string[];                 // en kritik 5 bulgu başlığı
}) {
  const response = await client.messages.create({
    model: "claude-opus-5",
    max_tokens: 2000,
    system: `Web ajansının müşterisine gönderilecek QA raporunun yönetici özetini yaz.
3-4 cümle. Türkçe. Önce genel durum, sonra en acil 2 konu, sonra tek cümle sonuç.
Panik yaratma ama sorunları da küçültme. Madde işareti kullanma, akıcı paragraf yaz.`,
    messages: [{ role: "user", content: JSON.stringify(input, null, 2) }],
  });

  const textBlock = response.content.find((b) => b.type === "text");
  return textBlock?.text ?? "";
}
```

**Maliyet notu:** Sistem promptu her taramada aynı olduğu için `cache_control` ile
önbelleğe alınır; tekrar eden istekler girdi tarafında ~%90 daha ucuza gelir.
20 bulgulu bir rapor tipik olarak birkaç sentlik maliyet üretir — site başına 300–800 TL
fiyatlarken bu maliyet önemsizdir.

---

## 8. Rapor üretimi (white-label)

HTML şablonu üret → Playwright ile PDF'e çevir. Ekstra PDF kütüphanesi gerekmez.

```ts
// src/report/render.ts
import { chromium } from "playwright";

export interface ReportData {
  agency: { name: string; logoUrl?: string; brandHex: string };
  site: { url: string; scannedAt: string; pagesTested: number };
  score: number;
  summary: string;
  sections: Array<{
    category: string;
    items: Array<{ title: string; impact: string; fix: string; severity: string; effort: string; pages: string[] }>;
  }>;
}

export function renderHtml(d: ReportData): string {
  const badge = (s: string) => {
    const colors: Record<string, string> = {
      blocker: "#7f1d1d", critical: "#dc2626", major: "#ea580c", minor: "#ca8a04", info: "#64748b",
    };
    const labels: Record<string, string> = {
      blocker: "ENGELLEYİCİ", critical: "KRİTİK", major: "ÖNEMLİ", minor: "KÜÇÜK", info: "BİLGİ",
    };
    return `<span class="badge" style="background:${colors[s]}">${labels[s]}</span>`;
  };

  return `<!doctype html><html lang="tr"><head><meta charset="utf-8">
<style>
  @page { margin: 20mm 15mm; }
  body { font: 14px/1.6 -apple-system, "Segoe UI", Roboto, sans-serif; color: #1e293b; }
  header { border-bottom: 3px solid ${d.agency.brandHex}; padding-bottom: 16px; margin-bottom: 28px;
           display: flex; justify-content: space-between; align-items: center; }
  .logo { max-height: 44px; }
  .score { font-size: 52px; font-weight: 700; color: ${d.agency.brandHex}; line-height: 1; }
  .summary { background: #f8fafc; border-left: 4px solid ${d.agency.brandHex};
             padding: 16px 20px; margin-bottom: 32px; border-radius: 0 6px 6px 0; }
  h2 { font-size: 17px; margin: 28px 0 12px; text-transform: capitalize; }
  .item { border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px 16px; margin-bottom: 12px;
          page-break-inside: avoid; }
  .item h3 { font-size: 15px; margin: 0 0 8px; }
  .badge { color: #fff; font-size: 10px; font-weight: 700; padding: 2px 8px;
           border-radius: 999px; letter-spacing: .5px; }
  .meta { font-size: 12px; color: #64748b; margin-top: 8px; }
  .fix { background: #f0fdf4; border-radius: 6px; padding: 10px 12px; margin-top: 10px; font-size: 13px; }
  footer { margin-top: 40px; font-size: 11px; color: #94a3b8; text-align: center; }
</style></head><body>
<header>
  <div>
    ${d.agency.logoUrl ? `<img class="logo" src="${d.agency.logoUrl}" alt="">` : `<strong>${d.agency.name}</strong>`}
    <h1 style="font-size:20px;margin:8px 0 0">Web Sitesi Kalite Raporu</h1>
    <div class="meta">${d.site.url} · ${d.site.scannedAt} · ${d.site.pagesTested} sayfa tarandı</div>
  </div>
  <div style="text-align:center">
    <div class="score">${d.score}</div>
    <div class="meta">/ 100</div>
  </div>
</header>

<div class="summary">${d.summary}</div>

${d.sections.map((s) => `
  <h2>${s.category}</h2>
  ${s.items.map((i) => `
    <div class="item">
      <h3>${badge(i.severity)} ${i.title}</h3>
      <p>${i.impact}</p>
      <div class="fix"><strong>Öneri:</strong> ${i.fix}</div>
      <div class="meta">Etkilenen sayfa: ${i.pages.length} · Tahmini efor: ${i.effort}</div>
    </div>`).join("")}
`).join("")}

<footer>Bu rapor ${d.agency.name} tarafından hazırlanmıştır.</footer>
</body></html>`;
}

export async function renderPdf(d: ReportData): Promise<Buffer> {
  const browser = await chromium.launch();
  const page = await browser.newPage();
  await page.setContent(renderHtml(d), { waitUntil: "networkidle" });
  const pdf = await page.pdf({ format: "A4", printBackground: true });
  await browser.close();
  return pdf;
}
```

---

## 9. API tasarımı

```
POST   /v1/projects                    { name, baseUrl }        → proje oluştur
GET    /v1/projects                                             → ajansın projeleri
POST   /v1/projects/:id/scans          { maxPages?, checks? }   → tarama başlat (202 + scanId)
GET    /v1/scans/:id                                            → durum + skor + ilerleme
GET    /v1/scans/:id/findings          ?severity=&category=     → bulgu listesi
POST   /v1/scans/:id/report            { format: "pdf"|"html" } → rapor üret
GET    /r/:publicKey                                            → paylaşılabilir rapor (auth yok)
GET    /v1/scans/:id/stream                                     → SSE canlı ilerleme
```

Tarama başlatma:

```ts
// src/routes/scans.ts
import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { scanQueue } from "../queue";
import { prisma } from "../db";

const StartScan = z.object({
  maxPages: z.number().int().min(1).max(200).default(25),
  checks: z.array(z.enum(["links", "forms", "mobile", "seo", "perf", "spelling", "a11y", "security"]))
           .default(["links", "forms", "mobile", "seo", "perf", "spelling"]),
  submitForms: z.boolean().default(false),   // gerçek form gönderimi — varsayılan kapalı
});

export async function scanRoutes(app: FastifyInstance) {
  app.post("/v1/projects/:id/scans", async (req, reply) => {
    const body = StartScan.parse(req.body);
    const project = await prisma.project.findUniqueOrThrow({ where: { id: (req.params as any).id } });

    const scan = await prisma.scan.create({ data: { projectId: project.id, status: "queued" } });
    await scanQueue.add("scan", { scanId: scan.id, baseUrl: project.baseUrl, ...body },
      { attempts: 2, backoff: { type: "exponential", delay: 5000 } });

    return reply.code(202).send({ scanId: scan.id, status: "queued" });
  });

  app.get("/v1/scans/:id", async (req) => {
    return prisma.scan.findUniqueOrThrow({
      where: { id: (req.params as any).id },
      include: { _count: { select: { findings: true } }, report: true },
    });
  });
}
```

Worker:

```ts
// src/worker.ts
import { Worker } from "bullmq";
import { chromium } from "playwright";
import { crawl } from "./crawler";
import { checkLinks } from "./checks/links";
import { checkForms } from "./checks/forms";
import { checkMobile } from "./checks/mobile";
import { checkSeo, checkSiteLevelSeo } from "./checks/seo";
import { checkPerformance } from "./checks/performance";
import { checkSpelling } from "./checks/spelling";
import { healthScore, groupFindings } from "./scoring";
import { explainFindings } from "./ai/explain";
import { writeSummary } from "./ai/summary";
import { prisma } from "./db";
import type { Finding } from "./types";

new Worker("scan", async (job) => {
  const { scanId, baseUrl, maxPages, checks, submitForms } = job.data;
  await prisma.scan.update({ where: { id: scanId }, data: { status: "running", startedAt: new Date() } });

  const findings: Finding[] = [];
  const pages = await crawl({ baseUrl, maxPages });
  const browser = await chromium.launch();

  try {
    if (checks.includes("seo")) findings.push(...(await checkSiteLevelSeo(new URL(baseUrl).origin)));

    for (const [i, url] of pages.entries()) {
      await job.updateProgress(Math.round(((i + 1) / pages.length) * 90));

      const ctx = await browser.newContext();
      const page = await ctx.newPage();
      await page.goto(url, { waitUntil: "networkidle", timeout: 25000 }).catch(() => {});
      const html = await page.content();

      if (checks.includes("seo")) findings.push(...checkSeo(url, html));
      if (checks.includes("links")) {
        const hrefs = await page.$$eval("a[href]", (as) => as.map((a) => (a as HTMLAnchorElement).href));
        findings.push(...(await checkLinks(url, hrefs)));
      }
      if (checks.includes("forms")) findings.push(...(await checkForms(page, { submit: submitForms })));
      if (checks.includes("spelling")) findings.push(...(await checkSpelling(page)));

      await ctx.close();

      // Mobil kontrol kendi context'ini açar
      if (checks.includes("mobile")) findings.push(...(await checkMobile(browser, url)));
    }

    // Performans pahalı → sadece ana sayfa ve ilk 2 iç sayfa
    if (checks.includes("perf") && process.env.PSI_API_KEY) {
      for (const url of pages.slice(0, 3)) {
        findings.push(...(await checkPerformance(url, process.env.PSI_API_KEY)));
      }
    }
  } finally {
    await browser.close();
  }

  // Kaydet + AI ile zenginleştir
  const groups = groupFindings(findings);
  const explanations = await explainFindings(groups);
  const byRule = new Map(explanations.map((e) => [e.rule, e]));

  await prisma.finding.createMany({
    data: findings.map((f) => ({
      scanId, category: f.category, rule: f.rule, severity: f.severity,
      pageUrl: f.pageUrl, selector: f.selector, evidence: f.evidence as any,
      aiTitle: byRule.get(f.rule)?.title,
      aiExplain: byRule.get(f.rule)?.impact,
      aiFix: byRule.get(f.rule)?.fix,
    })),
  });

  const score = healthScore(findings);
  const counts = findings.reduce<Record<string, number>>((a, f) => ({ ...a, [f.severity]: (a[f.severity] ?? 0) + 1 }), {});
  const summary = await writeSummary({
    siteUrl: baseUrl, score, pagesTested: pages.length, counts,
    topIssues: explanations.slice(0, 5).map((e) => e.title),
  });

  await prisma.scan.update({
    where: { id: scanId },
    data: { status: "done", score, pagesTested: pages.length, finishedAt: new Date() },
  });
  await prisma.report.create({
    data: { scanId, summary, publicKey: crypto.randomUUID() },
  });

  await job.updateProgress(100);
}, { connection: { host: "localhost", port: 6379 }, concurrency: 3 });
```

---

## 10. MVP yol haritası

PDF'teki "İlk sürümde her şeyi çözmeye çalışma" uyarısına uygun 4 haftalık plan:

| Hafta | Hedef | Çıktı |
|-------|-------|-------|
| **1** | Çekirdek tarama | Crawler + kırık link + SEO kontrolleri, CLI'dan çalışan tarama |
| **2** | Zenginleştirme | Mobil + form + yazım + performans kontrolleri, skorlama |
| **3** | AI + rapor | Claude entegrasyonu, HTML/PDF rapor, paylaşılabilir link |
| **4** | Panel + satış | Basit Next.js paneli, kuyruk, ilk 5 demo raporu |

**Hafta 4'ten sonra ürün geliştirmeyi durdur, satışa geç.** PDF'teki plan doğru:
20–50 ajansa ücretsiz örnek rapor gönder, hangi bulguların ilgi çektiğini gör,
sonra en çok konuşulan özelliği derinleştir.

**Kod yazmadan doğrulama yolu:** İlk 10 raporu elle üret (Lighthouse + gözle kontrol +
Claude ile metin yazdırma). Talep varsa otomatikleştir. Bu 2 hafta kazandırır.

---

## 11. Paketleme ve fiyat eşlemesi

| Paket | Kapsam | Teknik sınır | Fiyat aralığı |
|-------|--------|--------------|---------------|
| **Tek Rapor** | 1 site, 25 sayfa, tüm MVP kontrolleri, PDF | tek seferlik iş | site başı ücret |
| **Ajans Başlangıç** | 5 site, aylık 1 tarama, white-label | `maxPages: 50` | aylık abonelik |
| **Ajans Pro** | 25 site, haftalık otomatik tarama, Slack bildirimi, görsel regresyon | `maxPages: 100`, zamanlanmış job | aylık abonelik |
| **Kurumsal** | Sınırsız site, API erişimi, özel kural setleri | dedicated worker | görüşmeli |

Fiyat kararını PDF'in dediği gibi **ücretli pilotla** doğrula; teknik taraf zaten paket
sınırlarını (`maxPages`, `checks[]`, tarama sıklığı) parametre olarak destekliyor.

---

## 12. Riskler ve farklılaşma

**Risk 1 — Genel araçlarla rekabet (Screaming Frog, Ahrefs, Sitebulb, Lighthouse CI)**

Bunlar teknik kullanıcı için yapılmış. Farkın:
- Onların çıktısı ham veri; senin çıktın **müşteriye gönderilebilir rapor**.
- Onlarda white-label yok; sende var.
- Onlar tek site odaklı; sen **ajansın 25 sitesini** tek panelde yönetiyorsun.
- AI açıklama katmanı ajansın rapor yazma süresini sıfırlıyor — asıl sattığın şey bu.

**Risk 2 — Yanlış pozitif bulgular**
Ajans müşterisine yanlış bulgu içeren rapor gönderirse itibar kaybeder. Önlem:
- Her bulgu için `evidence` alanında ham kanıt sakla, raporda gösterilebilir yap.
- AI'ye "veri uydurma, sana verilen kanıtın dışına çıkma" talimatını sistem promptunda tut.
- Güven skoru düşük bulguları (örn. yazım kontrolü) ayrı bölümde "gözden geçirin" notuyla ver.

**Risk 3 — Hedef siteyi rahatsız etme**
- `User-Agent` kimliği ver, `robots.txt` kurallarına uy.
- Eşzamanlılığı sınırla (8 paralel istek üstüne çıkma).
- Form gönderimi **varsayılan olarak kapalı** olsun (`submitForms: false`).
- Tarama öncesi domain sahipliği doğrulaması iste (DNS TXT veya dosya yükleme).

**Risk 4 — AI maliyeti**
Sistem promptunu `cache_control` ile önbellekle, bulguları gruplayarak tek istekte gönder
(sayfa başına ayrı istek atma). Bu ikisi maliyeti bir kat azaltır.

---

## Hızlı başlangıç özeti

```bash
# 1. Bağımlılıklar
npm i fastify playwright cheerio bullmq ioredis @prisma/client zod @anthropic-ai/sdk
npx playwright install chromium

# 2. Servisler
docker run -d -p 6379:6379 redis
docker run -d -p 8010:8010 erikvl87/languagetool
docker run -d -p 5432:5432 -e POSTGRES_PASSWORD=dev postgres

# 3. Ortam değişkenleri
export ANTHROPIC_API_KEY=...
export PSI_API_KEY=...            # Google PageSpeed Insights
export LANGUAGETOOL_URL=http://localhost:8010/v2/check

# 4. Çalıştır
npx prisma migrate dev
npx tsx src/worker.ts &
npx tsx src/server.ts
```

İlk taramanı at, çıkan raporu bir ajansa ücretsiz gönder. Geri bildirim ürünün yol haritasıdır.
