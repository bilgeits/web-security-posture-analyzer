import * as cheerio from "cheerio";
import type { Browser } from "playwright";
import { installFetchProxy } from "../util/egress.js";
import { launchBrowser, newBrowserContext, setSessionCookies } from "../browser.js";
import { aiAvailable } from "../ai/client.js";
import { explainFindings } from "../ai/explain.js";
import { fallbackSummary, writeSummary } from "../ai/summary.js";
import {
  captureAndCompare,
  checksForProfile,
  extractContacts,
  pageChecksFor,
  resetLinkCache,
  resetSpellingState,
  runPageSpeedInsights,
  siteChecksFor,
} from "../checks/index.js";
import { config, hasEnv } from "../config.js";
import { crawl } from "../crawler/index.js";
import { fingerprint, mergeFingerprints } from "../crawler/fingerprint.js";
import { logger } from "../logger.js";
import { computeScore, groupFindings, prioritize, quickWins } from "../scoring.js";
import type {
  AiExplanation,
  ConsoleError,
  FailedRequest,
  Finding,
  PageContext,
  PageSummary,
  ScanOptions,
  SiteContext,
  TechFingerprint,
} from "../types.js";
import { mapPool, safeRun } from "../util/concurrency.js";
import { collectSecurityData } from "../security/collect.js";
import { checklistStats, evaluateChecklist, type ChecklistRow } from "../security/controls.js";
import { ActiveProber } from "../security/prober.js";
import { kbExplanation } from "../security/remediation.js";
import { applyCvss } from "../security/severity.js";
import { decideActiveScope, isLabHost, type ScopeDecision } from "../security/scope.js";

export interface PipelineInput extends ScanOptions {
  scanId: string;
  onProgress?: (percent: number, stage: string) => void | Promise<void>;
}

export interface PipelineResult {
  findings: Finding[];
  groups: ReturnType<typeof prioritize>;
  score: ReturnType<typeof computeScore>;
  summary: Awaited<ReturnType<typeof writeSummary>>;
  quickWins: string[];
  tech: TechFingerprint;
  pagesScanned: string[];
  screenshots: Record<string, string>;
  durationMs: number;
  /** Güvenlik kontrol listesi (her kontrolün PASS/FAIL/... durumu) */
  checklist: ChecklistRow[];
  /** Aktif test yetki kararı */
  scope: ScopeDecision;
  /** Aktif testlerde hedefe gönderilen her isteğin kaydı */
  audit: import("../types.js").AuditEntry[];
  categoriesRun: import("../types.js").Category[];
}

/**
 * Tam tarama hattı.
 *
 * Tasarım kararı: her sayfa TEK KEZ yüklenir ve tüm sayfa-seviyesi kontroller
 * aynı Page nesnesi üzerinde koşar. Bu, taramayı 5-6 kat hızlandırır ve hedef
 * siteye bindirilen yükü aynı oranda azaltır. Tek istisna mobil kontrolü —
 * viewport değişimi yeniden yükleme gerektirir.
 */
export async function runScan(input: PipelineInput): Promise<PipelineResult> {
  await installFetchProxy();
  const startedAt = Date.now();
  const progress = async (p: number, stage: string) => {
    logger.debug({ scanId: input.scanId, p, stage }, "ilerleme");
    await input.onProgress?.(p, stage);
  };

  // Tarama başına durumu sıfırla (worker süreç boyunca yaşıyor)
  resetLinkCache();
  resetSpellingState();

  const categories = checksForProfile(input.profile, input.checks);
  const pageChecks = pageChecksFor(categories).filter((c) => hasEnv(c.requiresEnv));
  const siteChecks = siteChecksFor(categories).filter((c) => hasEnv(c.requiresEnv));
  const wantsVisual = categories.includes("visual");
  const wantsPsi = categories.includes("perf") && Boolean(config.PSI_API_KEY);

  logger.info(
    {
      scanId: input.scanId,
      url: input.baseUrl,
      profile: input.profile,
      pageChecks: pageChecks.map((c) => c.id),
      siteChecks: siteChecks.map((c) => c.id),
    },
    "tarama başlıyor",
  );

  /* Etik koruma: aktif testler yalnızca yetki + kapsam koşulları sağlanınca */
  const scope = decideActiveScope(input.baseUrl, input.allowIntrusive, input.authorizedScope ?? []);
  const prober = scope.allowed ? new ActiveProber(input.baseUrl, input.authorizedScope ?? []) : null;
  logger.info({ active: scope.allowed, reason: scope.reason }, "aktif test kararı");
  // Kapsam dışı hedefte eski "müdahaleci" kontroller de kapalı kalsın
  const effectiveInput: PipelineInput = { ...input, allowIntrusive: scope.allowed };

  // Lab hedefleri çoğunlukla kendinden imzalı sertifika kullanır. Sertifika
  // güveni tls kontrolünde AYRICA raporlanır; aktif/pasif HTTP istekleri
  // yalnızca lab hedefinde doğrulamasız yapılır.
  const prevTlsSetting = process.env.NODE_TLS_REJECT_UNAUTHORIZED;
  const relaxTls = input.baseUrl.startsWith("https://") && isLabHost(new URL(input.baseUrl).hostname);
  if (relaxTls) process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";

  const browser: Browser = await launchBrowser();
  setSessionCookies(browser, input.baseUrl, input.sessionCookie);
  prober?.setCookie(input.sessionCookie);

  const findings: Finding[] = [];
  const pageSummaries: PageSummary[] = [];
  const fingerprints: TechFingerprint[] = [];
  const screenshots: Record<string, string> = {};
  const checkErrors: Array<{ check: string; error: string }> = [];
  const onCheckError = (label: string, err: unknown) => {
    logger.warn({ check: label, err: String(err) }, "kontrol hata verdi, atlanıyor");
    checkErrors.push({ check: label, error: String(err).slice(0, 200) });
  };

  try {
    /* ---------------- 1) Tarama (crawl) ---------------- */
    await progress(5, "Sayfalar keşfediliyor");
    const { pages, robots, blocked } = await crawl({
      baseUrl: input.baseUrl,
      browser,
      maxPages: input.maxPages,
      respectRobots: input.respectRobots,
    });

    if (pages.length === 0) {
      throw new Error(
        blocked.length > 0
          ? `Tüm sayfalar robots.txt ile engellendi (${blocked.length}). Yetkili bir lab hedefiyse --authorized --ignore-robots kullanın.`
          : `Hiçbir sayfa taranamadı. Site erişilebilir mi? (${input.baseUrl})`,
      );
    }
    if (blocked.length > 0) {
      logger.info({ count: blocked.length }, "robots.txt tarafından engellenen sayfalar atlandı");
    }

    /* ---------------- 2) Sayfa seviyesi kontroller ---------------- */
    const total = pages.length;
    let done = 0;

    for (const url of pages) {
      const ctx = await loadPage(browser, url);
      if (!ctx) {
        done++;
        continue;
      }

      try {
        fingerprints.push(ctx.tech);

        for (const check of pageChecks) {
          const results = await safeRun(`${check.id}@${url}`, () => check.run(ctx, effectiveInput), onCheckError);
          findings.push(...results);
        }

        if (wantsVisual) {
          const visual = await safeRun(
            `visual@${url}`,
            async () => {
              const r = await captureAndCompare(ctx, input.scanId, input.baselineScanId);
              if (r.key) screenshots[url] = r.key;
              return r.finding ? [r.finding] : [];
            },
            onCheckError,
          );
          findings.push(...visual);
        }

        pageSummaries.push(summarize(ctx));
      } finally {
        await ctx.page.context().close().catch(() => {});
      }

      done++;
      await progress(5 + Math.round((done / total) * 60), `Sayfalar analiz ediliyor (${done}/${total})`);
    }

    /* ---------------- 3) PageSpeed Insights (seçili sayfalar) ---------------- */
    if (wantsPsi) {
      await progress(68, "Google performans ölçümü");
      // PSI yavaş ve kotalı — ana sayfa + en çok linklenen 2 sayfa yeterli
      const priorityPages = pickPriorityPages(pages, pageSummaries, 3);
      const psiResults = await mapPool(priorityPages, 2, (url) =>
        safeRun(`psi@${url}`, () => runPageSpeedInsights(url), onCheckError),
      );
      findings.push(...psiResults.flat());
    }

    /* ---------------- 4) Site seviyesi kontroller ---------------- */
    await progress(75, "Site geneli kontroller");
    const tech = mergeFingerprints(fingerprints);
    const siteCtx: SiteContext = {
      baseUrl: input.baseUrl,
      origin: new URL(input.baseUrl).origin,
      browser,
      pages,
      pageSummaries,
      tech,
      robotsTxt: robots.raw,
      active: prober,
    };

    for (const check of siteChecks) {
      const results = await safeRun(check.id, () => check.run(siteCtx, effectiveInput), onCheckError);
      findings.push(...results);
    }

    /* ---------------- 5) Skorlama ve gruplama ---------------- */
    await progress(85, "Bulgular değerlendiriliyor");
    // Önem derecesi = CVSS v3.1 nitel ölçeği (src/security/severity.ts)
    applyCvss(findings);
    const rawGroups = groupFindings(findings);
    const score = computeScore(rawGroups);
    const checklist = evaluateChecklist(rawGroups, categories, scope.allowed);

    /* ---------------- 6) AI zenginleştirme ---------------- */
    await progress(90, "Rapor metni hazırlanıyor");
    let explanations = new Map<string, AiExplanation>();
    if (aiAvailable()) {
      explanations = await safeRunMap(() =>
        explainFindings(rawGroups, {
          siteUrl: input.baseUrl,
          cms: tech.cms,
          ecommerce: tech.ecommerce,
        }),
      );
    }

    // Yanlış pozitif olduğu düşünülen bulguların güvenini düşür.
    // LLM yoksa veya bir kuralı atladıysa statik bilgi tabanı devreye girer.
    const enriched = rawGroups.map((g) => {
      const kb = kbExplanation(g.rule);
      const fromAi = explanations.get(g.rule);
      const ai = fromAi ? { ...fromAi, owasp: fromAi.owasp || kb?.owasp, cwe: fromAi.cwe || kb?.cwe, source: "ai" as const } : kb;
      if (fromAi?.likelyFalsePositive) g.confidence = Math.min(g.confidence, 0.5);
      return { ...g, ai };
    });

    const prioritized = prioritize(enriched);
    const wins = quickWins(prioritized);

    const summaryInput = {
      siteUrl: input.baseUrl,
      score: score.score,
      grade: score.grade,
      pagesScanned: pages.length,
      counts: score.counts,
      categoryScores: score.categoryScores,
      topFindings: prioritized
        .filter((g) => g.severity !== "info")
        .slice(0, 6)
        .map((g) => ({
          title: g.ai?.title ?? g.rule,
          severity: g.severity,
          pages: g.pages.length,
          impact: g.ai?.impact,
        })),
      quickWins: wins,
      diff: null,
      checklist: checklistStats(checklist),
      activeTesting: scope.allowed
        ? `Aktif testler yetkili kapsamda çalıştırıldı (${prober?.audit.length ?? 0} istek).`
        : `Aktif testler çalıştırılmadı: ${scope.reason}`,
    };

    const summary = aiAvailable()
      ? await writeSummary(summaryInput).catch((err) => {
          logger.warn({ err: String(err) }, "AI özet üretemedi, şablon kullanılıyor");
          return fallbackSummary(summaryInput);
        })
      : fallbackSummary(summaryInput);

    await progress(100, "Tamamlandı");

    if (checkErrors.length > 0) {
      logger.warn({ count: checkErrors.length, errors: checkErrors.slice(0, 5) }, "bazı kontroller hata verdi");
    }

    return {
      checklist,
      scope,
      audit: prober?.audit ?? [],
      categoriesRun: categories,
      findings,
      groups: prioritized,
      score,
      summary,
      quickWins: wins,
      tech,
      pagesScanned: pages,
      screenshots,
      durationMs: Date.now() - startedAt,
    };
  } finally {
    await browser.close().catch(() => {});
    if (relaxTls) {
      if (prevTlsSetting === undefined) delete process.env.NODE_TLS_REJECT_UNAUTHORIZED;
      else process.env.NODE_TLS_REJECT_UNAUTHORIZED = prevTlsSetting;
    }
  }
}

/* ------------------------------------------------------------------ */

/**
 * Sayfayı yükler ve tüm kontrollerin ihtiyaç duyduğu bağlamı toplar.
 * Konsol hataları ve başarısız istekler yükleme sırasında dinlenir —
 * sonradan sorgulanamaz.
 */
async function loadPage(browser: Browser, url: string): Promise<PageContext | null> {
  const ctx = await newBrowserContext(browser, { viewport: { width: 1440, height: 900 } });

  const consoleErrors: ConsoleError[] = [];
  const failedRequests: FailedRequest[] = [];
  const page = await ctx.newPage();

  page.on("console", (msg) => {
    const type = msg.type();
    if (type !== "error" && type !== "warning") return;
    if (consoleErrors.length >= 30) return;
    consoleErrors.push({
      type: type === "error" ? "error" : "warning",
      text: msg.text().slice(0, 300),
      location: msg.location()?.url?.slice(0, 150),
    });
  });

  page.on("pageerror", (err) => {
    if (consoleErrors.length >= 30) return;
    consoleErrors.push({ type: "pageerror", text: String(err.message).slice(0, 300) });
  });

  const setCookies: Array<{ url: string; raw: string }> = [];
  const apiRequests: Array<{ method: string; url: string; status: number }> = [];
  const pageHost = safeHost(url);

  page.on("response", async (res) => {
    // Güvenlik analizi: aynı siteden gelen çerezler ve API çağrıları
    if (safeHost(res.url()) === pageHost) {
      try {
        for (const h of await res.headersArray()) {
          if (h.name.toLowerCase() === "set-cookie" && setCookies.length < 50) {
            for (const line of h.value.split("\n")) setCookies.push({ url: res.url().slice(0, 200), raw: line.slice(0, 500) });
          }
        }
      } catch {
        /* yanıt kapanmış olabilir */
      }
      const rt = res.request().resourceType();
      if ((rt === "xhr" || rt === "fetch") && apiRequests.length < 60) {
        apiRequests.push({ method: res.request().method(), url: res.url().slice(0, 300), status: res.status() });
      }
    }
    if (res.status() < 400) return;
    if (failedRequests.length >= 30) return;
    // Ana belgenin kendi durumu ayrıca kaydediliyor
    if (res.url() === url) return;
    failedRequests.push({
      url: res.url().slice(0, 200),
      status: res.status(),
      resourceType: res.request().resourceType(),
    });
  });

  const started = Date.now();
  try {
    const response = await page.goto(url, {
      waitUntil: "networkidle",
      timeout: config.PAGE_TIMEOUT_MS,
    });
    // networkidle bazı sitelerde hiç gelmez; DOM hazırsa devam et
    const loadTimeMs = Date.now() - started;
    const html = await page.content();
    const headers = response ? normalizeHeaders(response.headers()) : {};
    // Yükleme sonrası küçük bir bekleme: SPA'lar API çağrılarını geç yapabilir
    await page.waitForTimeout(300);
    const libraries = await detectLibraries(page);

    return {
      url: page.url(),
      html,
      page,
      status: response?.status() ?? 0,
      headers,
      consoleErrors,
      failedRequests,
      tech: fingerprint(html, headers),
      links: await page
        .$$eval("a[href]", (as) => as.map((a) => (a as HTMLAnchorElement).href))
        .catch(() => []),
      loadTimeMs,
      setCookies,
      apiRequests,
      libraries,
    };
  } catch (err) {
    logger.debug({ url, err: String(err) }, "sayfa yüklenemedi, atlanıyor");
    await ctx.close().catch(() => {});
    return null;
  }
}

function safeHost(u: string): string {
  try {
    return new URL(u).host;
  } catch {
    return "";
  }
}

/** Bilinen istemci kütüphanelerinin sürümünü tarayıcı içinden okur (OWASP A06). */
async function detectLibraries(page: import("playwright").Page): Promise<Array<{ name: string; version: string }>> {
  return page
    .evaluate(() => {
      const w = window as unknown as Record<string, any>;
      const out: Array<{ name: string; version: string }> = [];
      const jq = w.jQuery?.fn?.jquery;
      if (typeof jq === "string") out.push({ name: "jquery", version: jq });
      const ng = w.angular?.version?.full;
      if (typeof ng === "string") out.push({ name: "angularjs", version: ng });
      const bs = w.jQuery?.fn?.tooltip?.Constructor?.VERSION ?? w.bootstrap?.Tooltip?.VERSION;
      if (typeof bs === "string") out.push({ name: "bootstrap", version: bs });
      const lo = w._?.VERSION;
      if (typeof lo === "string") out.push({ name: "lodash", version: lo });
      const ngAttr = document.querySelector("[ng-version]")?.getAttribute("ng-version");
      if (ngAttr) out.push({ name: "angular", version: ngAttr });
      return out;
    })
    .catch(() => []);
}

function normalizeHeaders(h: Record<string, string>): Record<string, string> {
  return Object.fromEntries(Object.entries(h).map(([k, v]) => [k.toLowerCase(), v]));
}

function summarize(ctx: PageContext): PageSummary {
  const $ = cheerio.load(ctx.html);
  const bodyText = $("body").text().replace(/\s+/g, " ").trim();
  const contacts = extractContacts(ctx.html);

  return {
    url: ctx.url,
    status: ctx.status,
    title: $("head title").first().text().trim(),
    metaDescription: $('meta[name="description"]').attr("content")?.trim() ?? "",
    h1: $("h1")
      .map((_, el) => $(el).text().trim())
      .get(),
    canonical: $('link[rel="canonical"]').attr("href") ?? null,
    wordCount: bodyText ? bodyText.split(" ").length : 0,
    links: ctx.links,
    phones: contacts.phones,
    emails: contacts.emails,
    loadTimeMs: ctx.loadTimeMs,
    ...collectSecurityData(ctx),
  };
}

/** En çok iç link alan sayfalar en önemli sayfalardır — PSI'yi onlara harca. */
function pickPriorityPages(pages: string[], summaries: PageSummary[], limit: number): string[] {
  const inbound = new Map<string, number>();
  for (const s of summaries) {
    for (const link of s.links) {
      inbound.set(link, (inbound.get(link) ?? 0) + 1);
    }
  }
  const home = pages[0]!;
  const rest = pages
    .filter((p) => p !== home)
    .sort((a, b) => (inbound.get(b) ?? 0) - (inbound.get(a) ?? 0))
    .slice(0, limit - 1);
  return [home, ...rest];
}

async function safeRunMap<K, V>(fn: () => Promise<Map<K, V>>): Promise<Map<K, V>> {
  try {
    return await fn();
  } catch (err) {
    logger.warn({ err: String(err) }, "AI açıklama katmanı başarısız, ham bulgularla devam ediliyor");
    return new Map();
  }
}
