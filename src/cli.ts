#!/usr/bin/env node
import { mkdir, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { PROFILES } from "./checks/index.js";
import { logger } from "./logger.js";
import { renderReportHtml } from "./report/render.js";
import { renderReportPdf } from "./report/pdf.js";
import { CATEGORY_LABELS, SEVERITY_LABELS } from "./scoring.js";
import { checklistStats } from "./security/controls.js";
import type { Category, ScanProfile, Severity } from "./types.js";
import { SCAN_PROFILES } from "./types.js";
import { runScan } from "./worker/pipeline.js";

/**
 * Veritabanı ve Redis olmadan tek seferlik tarama.
 *
 * Bu, ürünün ilk günden işe yarayan hali: panel yazmadan önce 10 ajansa
 * elle rapor gönderip talebi doğrulamak için bunu kullan.
 *
 *   npm run scan -- https://ornek.com --profile prelaunch --out ./rapor
 */

interface Args {
  url: string;
  profile: ScanProfile;
  maxPages?: number;
  out: string;
  agency: string;
  logo?: string;
  brand: string;
  client?: string;
  language: "tr" | "en";
  submitForms: boolean;
  allowIntrusive: boolean;
  json: boolean;
  checks?: Category[];
  scope: string[];
  loginUrl?: string;
  registerUrl?: string;
  knownUser?: string;
  attempts?: number;
  cookie?: string;
  ignoreRobots: boolean;
  caFile?: string;
}

function parseArgs(argv: string[]): Args | null {
  const positional = argv.filter((a) => !a.startsWith("--"));
  const url = positional[0];
  if (!url) return null;

  const flag = (name: string): string | undefined => {
    const idx = argv.indexOf(`--${name}`);
    if (idx === -1) return undefined;
    const value = argv[idx + 1];
    return value && !value.startsWith("--") ? value : undefined;
  };
  const bool = (name: string): boolean => argv.includes(`--${name}`);

  const authorized = bool("authorized") || bool("allow-intrusive") || bool("i-own-this-site");
  let profile = (flag("profile") ?? (authorized ? "active" : "passive")) as ScanProfile;
  if (profile === "active" && !authorized) {
    console.error("\n  'active' profili için --authorized bayrağı ile yetkili olduğunuzu beyan etmelisiniz.\n");
    process.exit(1);
  }
  if (profile === "passive" && authorized) profile = "active";
  if (!SCAN_PROFILES.includes(profile)) {
    console.error(`Geçersiz profil: ${profile}. Seçenekler: ${SCAN_PROFILES.join(", ")}`);
    process.exit(1);
  }

  const maxPagesRaw = flag("max-pages");
  const checksRaw = flag("checks");

  return {
    url: url.startsWith("http") ? url : `https://${url}`,
    profile,
    maxPages: maxPagesRaw ? Number.parseInt(maxPagesRaw, 10) : undefined,
    out: flag("out") ?? "./guvenlik-raporu",
    agency: flag("agency") ?? "Web Security Posture Analyzer",
    logo: flag("logo"),
    brand: flag("brand") ?? "#2563eb",
    client: flag("client"),
    language: (flag("lang") ?? "tr") as "tr" | "en",
    submitForms: bool("submit-forms"),
    allowIntrusive: authorized,
    json: true,
    checks: checksRaw ? (checksRaw.split(",") as Category[]) : undefined,
    scope: (flag("scope") ?? "").split(",").filter(Boolean),
    loginUrl: flag("login-url"),
    registerUrl: flag("register-url"),
    knownUser: flag("known-user"),
    cookie: flag("cookie"),
    ignoreRobots: bool("ignore-robots"),
    caFile: flag("ca-file"),
    attempts: flag("attempts") ? Number.parseInt(flag("attempts")!, 10) : undefined,
  };
}

function usage(): void {
  console.log(`
AI-Assisted Ethical Hacker — Web Security Posture Analyzer
Yalnızca SAHİBİ OLDUĞUNUZ veya YAZILI İZİN aldığınız / lab ortamındaki uygulamalarda kullanın.

Kullanım:
  npm run scan -- <url> [seçenekler]

Modlar:
  (varsayılan)        PASİF: yalnızca normal ziyaretçinin gördüğü sayfa, başlık,
                      çerez ve TLS bilgisi okunur.
  --authorized        AKTİF: gizli dosya denemesi, başarısız giriş denemeleri
                      (rate limit), hata mesajı tetikleme, zararsız XSS/SQLi
                      işaretçileri. Yalnızca lab/yerel hedeflerde veya --scope
                      ile yetkilendirilmiş alan adlarında çalışır.

Seçenekler:
  --profile <ad>      ${Object.entries(PROFILES)
                        .map(([id, p]) => `${id.padEnd(10)} ${p.label}`)
                        .join("\n                      ")}
  --scope a.com,b.com Aktif test için yetkili alan adları (lab dışı hedefler)
  --login-url <url>   Giriş sayfası (SPA'larda gerekli olabilir, örn. http://localhost:3000/#/login)
  --register-url <url> Kayıt sayfası (parola politikası testi)
  --known-user <e>    Lab'da var olduğu bilinen kullanıcı (kullanıcı numaralandırma testi)
  --cookie "a=b; c=d" Lab'da oturum açılmış tarama için çerez (yalnızca hedefe gönderilir)
  --ignore-robots     (yalnızca --authorized ile) robots.txt'yi yok say — lab uygulamaları
                      (ör. DVWA) genelde tüm yolları robots.txt ile kapatır
  --ca-file <pem>     Lab CA sertifikası (kendi CA'nızla imzalı sertifikayı güvenilir say)
  --attempts <n>      Rate limit testi için başarısız giriş sayısı (varsayılan 8, en fazla 20)
  --checks a,b,c      Sadece bu kategoriler: tls,headers,cookies,auth,errors,owasp
  --max-pages <n>     Taranacak maksimum sayfa (varsayılan 15)
  --out <klasör>      Çıktı klasörü (varsayılan: ./guvenlik-raporu)
  --agency <ad>       Raporu hazırlayan ekip/kurum adı
  --client <ad>       Hedef uygulama sahibi

Örnekler:
  npm run scan -- https://ornek.com                                   # pasif
  npm run scan -- http://localhost:3000 --authorized --login-url "http://localhost:3000/#/login"
  npm run scan -- https://staging.ornek.com --authorized --scope staging.ornek.com
`);
}

async function main(): Promise<void> {
  const args = parseArgs(process.argv.slice(2));
  if (!args) {
    usage();
    process.exit(1);
  }

  const profileConfig = PROFILES[args.profile];
  console.log(`\n  ${args.url}`);
  console.log(`  Profil: ${profileConfig.label}`);
  console.log(`  Kontroller: ${(args.checks ?? profileConfig.checks).join(", ")}`);
  if (args.allowIntrusive) {
    console.log(
      `\n  ⚠ AKTİF MOD: yetki beyanı verildi. Aktif testler yalnızca hedef lab/yerel adresse\n` +
        `    veya --scope listesindeyse çalışır; her istek denetim kaydına yazılır.`,
    );
  }
  console.log();

  let lastStage = "";
  const started = Date.now();

  const result = await runScan({
    scanId: `cli-${Date.now()}`,
    baseUrl: args.url,
    profile: args.profile,
    checks: args.checks ?? [],
    maxPages: args.maxPages ?? profileConfig.maxPages,
    language: args.language,
    submitForms: args.submitForms,
    // robots.txt bir tarayıcı (crawler) sözleşmesidir; yalnızca site sahibinin
    // yetki verdiği değerlendirmede ve açıkça istenirse yok sayılır.
    respectRobots: !(args.ignoreRobots && args.allowIntrusive),
    allowIntrusive: args.allowIntrusive,
    authorizedScope: args.scope,
    loginUrl: args.loginUrl,
    registerUrl: args.registerUrl,
    knownUser: args.knownUser,
    rateLimitAttempts: args.attempts,
    sessionCookie: args.cookie,
    caFile: args.caFile,
    onProgress(percent, stage) {
      if (stage !== lastStage) {
        lastStage = stage;
        process.stdout.write(`\r  [${String(percent).padStart(3)}%] ${stage.padEnd(50)}`);
      }
    },
  });

  process.stdout.write("\r" + " ".repeat(70) + "\r");

  /* --- Terminal özeti --- */
  const { score, grade, counts, categoryScores } = result.score;
  const bar = "█".repeat(Math.round(score / 5)).padEnd(20, "░");

  console.log(`  Skor: ${bar} ${score}/100  (${grade})`);
  console.log(`  Süre: ${Math.round(result.durationMs / 1000)} sn · ${result.pagesScanned.length} sayfa\n`);

  const severities: Severity[] = ["blocker", "critical", "major", "minor"];
  console.log(
    "  " +
      severities
        .filter((s) => counts[s] > 0)
        .map((s) => `${SEVERITY_LABELS[s]}: ${counts[s]}`)
        .join("   "),
  );

  const weak = Object.entries(categoryScores)
    .filter(([cat, s]) => s < 80 && result.groups.some((g) => g.category === cat))
    .sort(([, a], [, b]) => a - b)
    .slice(0, 5);
  if (weak.length > 0) {
    console.log("\n  Zayıf alanlar:");
    for (const [cat, s] of weak) {
      console.log(`    ${String(s).padStart(3)}/100  ${CATEGORY_LABELS[cat as Category]}`);
    }
  }

  const top = result.groups.filter((g) => g.severity !== "info").slice(0, 8);
  if (top.length > 0) {
    console.log("\n  Öncelikli bulgular:");
    for (const g of top) {
      const label = SEVERITY_LABELS[g.severity].padEnd(10);
      const title = g.ai?.title ?? g.rule;
      const win = g.isQuickWin ? " ⚡" : "";
      console.log(`    ${label} ${title} (${g.pages.length} sayfa)${win}`);
    }
  }

  const cl = checklistStats(result.checklist);
  console.log(`\n  Kontrol listesi: ${result.checklist.length} kontrol — ` +
    `GEÇTİ ${cl.PASS} · BAŞARISIZ ${cl.FAIL} · UYARI ${cl.WARN} · MANUEL ${cl.MANUAL} · UYGULANAMAZ ${cl["N/A"]} · TEST EDİLMEDİ ${cl.NOT_TESTED}`);
  console.log(`  Aktif test: ${result.scope.allowed ? `EVET (${result.audit.length} istek)` : "HAYIR"} — ${result.scope.reason}`);

  if (result.quickWins.length > 0) {
    console.log("\n  ⚡ Hızlı kazanımlar:");
    result.quickWins.forEach((w, i) => console.log(`    ${i + 1}. ${w}`));
  }

  /* --- Rapor dosyaları --- */
  const outDir = resolve(args.out);
  await mkdir(outDir, { recursive: true });

  const reportData = {
    agency: { name: args.agency, logoUrl: args.logo ?? null, brandHex: args.brand, website: null },
    project: { name: hostnameOf(args.url), clientName: args.client ?? null, baseUrl: args.url },
    scan: {
      id: "cli",
      profileLabel: profileConfig.label,
      scannedAt: new Intl.DateTimeFormat("tr-TR", {
        dateStyle: "long",
        timeStyle: "short",
        timeZone: "Europe/Istanbul",
      }).format(new Date()),
      pagesScanned: result.pagesScanned.length,
      durationMs: result.durationMs,
    },
    score,
    grade,
    categoryScores,
    counts,
    summary: result.summary.summary,
    topPriorities: result.summary.topPriorities,
    groups: result.groups,
    tech: result.tech,
    diff: null,
    checklist: result.checklist,
    scope: result.scope,
    audit: result.audit,
    categoriesRun: result.categoriesRun,
    mode: args.allowIntrusive && result.scope.allowed ? ("active" as const) : ("passive" as const),
  };

  const htmlPath = `${outDir}/guvenlik-raporu.html`;
  await writeFile(htmlPath, renderReportHtml(reportData), "utf8");

  let pdfPath: string | null = null;
  try {
    const pdf = await renderReportPdf(reportData);
    pdfPath = `${outDir}/guvenlik-raporu.pdf`;
    await writeFile(pdfPath, pdf);
  } catch (err) {
    logger.warn({ err: String(err) }, "PDF üretilemedi");
  }

  const emailPath = `${outDir}/bildirim-epostasi.txt`;
  await writeFile(
    emailPath,
    `Konu: ${result.summary.emailSubject}\n\n` +
      result.summary.clientEmail.replace(/\[AJANS\]/g, args.agency).replace(/\[MÜŞTERİ\]/g, args.client ?? "[MÜŞTERİ]"),
    "utf8",
  );

  if (args.json) {
    await writeFile(
      `${outDir}/sonuc.json`,
      JSON.stringify(
        {
          target: args.url,
          scannedAt: new Date().toISOString(),
          mode: reportData.mode,
          scope: result.scope,
          score: result.score,
          checklist: result.checklist.map((c) => ({ id: c.id, title: c.title, owasp: c.owasp, mode: c.mode, status: c.status, evidenceRules: c.evidenceRules })),
          groups: result.groups,
          audit: result.audit,
          pagesScanned: result.pagesScanned,
        },
        null,
        2,
      ),
      "utf8",
    );
    await writeFile(
      `${outDir}/kontrol-listesi.csv`,
      "id,kontrol,owasp,mod,durum,kanit\n" +
        result.checklist.map((c) => [c.id, `"${c.title}"`, c.owasp, c.mode, c.status, c.evidenceRules.join(" ")].join(",")).join("\n") + "\n",
      "utf8",
    );
  }

  console.log("\n  Çıktılar:");
  console.log(`    ${htmlPath}`);
  if (pdfPath) console.log(`    ${pdfPath}`);
  console.log(`    ${emailPath}   ← geliştirici ekibine sorumlu bildirim e-postası`);
  console.log(`    ${outDir}/sonuc.json`);
  console.log(`    ${outDir}/kontrol-listesi.csv`);
  console.log(`\n  Toplam: ${Math.round((Date.now() - started) / 1000)} sn\n`);
}

function hostnameOf(url: string): string {
  try {
    return new URL(url).hostname.replace(/^www\./, "");
  } catch {
    return url;
  }
}

main().catch((err) => {
  console.error("\n  Tarama başarısız:", err instanceof Error ? err.message : String(err));
  if (process.env.LOG_LEVEL === "debug") console.error(err);
  process.exit(1);
});
