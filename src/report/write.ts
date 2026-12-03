import { mkdir, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { logger } from "../logger.js";
import type { PipelineResult } from "../worker/pipeline.js";
import { renderReportHtml } from "./render.js";
import { renderReportPdf } from "./pdf.js";

/**
 * Bir taramanın tüm çıktı dosyalarını yazar: HTML/PDF rapor, bildirim
 * e-postası, sonuc.json ve kontrol-listesi.csv.
 *
 * Komut satırı (src/cli.ts) ve yerel arayüz (src/ui/server.ts) aynı
 * fonksiyonu kullanır; böylece iki yoldan da birebir aynı rapor çıkar.
 */

export interface ReportMeta {
  url: string;
  profileLabel: string;
  allowIntrusive: boolean;
  agency: string;
  logo?: string;
  brand?: string;
  client?: string;
}

export interface WrittenReport {
  outDir: string;
  htmlPath: string;
  pdfPath: string | null;
  emailPath: string;
  jsonPath: string;
  csvPath: string;
}

export async function writeReportFiles(result: PipelineResult, meta: ReportMeta, out: string): Promise<WrittenReport> {
  const outDir = resolve(out);
  await mkdir(outDir, { recursive: true });

  const { score, grade, counts, categoryScores } = result.score;
  const mode = meta.allowIntrusive && result.scope.allowed ? ("active" as const) : ("passive" as const);

  const reportData = {
    agency: { name: meta.agency, logoUrl: meta.logo ?? null, brandHex: meta.brand ?? "#2563eb", website: null },
    project: { name: hostnameOf(meta.url), clientName: meta.client ?? null, baseUrl: meta.url },
    scan: {
      id: "cli",
      profileLabel: meta.profileLabel,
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
    mode,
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
      result.summary.clientEmail.replace(/\[AJANS\]/g, meta.agency).replace(/\[MÜŞTERİ\]/g, meta.client ?? "[MÜŞTERİ]"),
    "utf8",
  );

  const jsonPath = `${outDir}/sonuc.json`;
  await writeFile(
    jsonPath,
    JSON.stringify(
      {
        target: meta.url,
        scannedAt: new Date().toISOString(),
        mode,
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

  const csvPath = `${outDir}/kontrol-listesi.csv`;
  await writeFile(
    csvPath,
    "id,kontrol,owasp,mod,durum,kanit\n" +
      result.checklist.map((c) => [c.id, `"${c.title}"`, c.owasp, c.mode, c.status, c.evidenceRules.join(" ")].join(",")).join("\n") + "\n",
    "utf8",
  );

  return { outDir, htmlPath, pdfPath, emailPath, jsonPath, csvPath };
}

export function hostnameOf(url: string): string {
  try {
    return new URL(url).hostname.replace(/^www\./, "");
  } catch {
    return url;
  }
}
