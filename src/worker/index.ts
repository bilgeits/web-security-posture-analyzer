import { Worker } from "bullmq";
import { config } from "../config.js";
import { prisma, disconnect } from "../db.js";
import { logger } from "../logger.js";
import { SCAN_QUEUE, createRedis, type ScanJobData } from "../queue.js";
import { evaluateAlerts } from "../alerts/evaluate.js";
import { PROFILES } from "../checks/index.js";
import { diffScans, type PrioritizedGroup } from "../scoring.js";
import { artifactKey, storage } from "../storage.js";
import { renderReportHtml } from "../report/render.js";
import { renderReportPdf } from "../report/pdf.js";
import { ensureCronJobs, startScheduler } from "../scheduler.js";
import type { FindingGroup, ScanProfile } from "../types.js";
import { runScan } from "./pipeline.js";

const worker = new Worker<ScanJobData>(
  SCAN_QUEUE,
  async (job) => {
    const { scanId } = job.data;
    logger.info({ scanId, url: job.data.baseUrl }, "iş alındı");

    await prisma.scan.update({
      where: { id: scanId },
      data: { status: "RUNNING", startedAt: new Date(), progress: 0 },
    });

    try {
      const result = await runScan({
        scanId,
        baseUrl: job.data.baseUrl,
        profile: job.data.profile,
        checks: job.data.checks,
        maxPages: job.data.maxPages,
        language: job.data.language,
        submitForms: job.data.submitForms,
        respectRobots: job.data.respectRobots,
        allowIntrusive: job.data.allowIntrusive,
        // Platformda tarama yalnızca sahipliği doğrulanmış projede başlar;
        // doğrulanmış alan adı aktif test kapsamına eklenir.
        authorizedScope: [new URL(job.data.baseUrl).hostname],
        baselineScanId: job.data.baselineScanId,
        async onProgress(percent, stage) {
          await job.updateProgress(percent);
          await prisma.scan
            .update({ where: { id: scanId }, data: { progress: percent, stage } })
            .catch(() => {});
        },
      });

      /* --- Bulguları kaydet --- */
      await prisma.finding.deleteMany({ where: { scanId } });
      await prisma.finding.createMany({
        data: result.groups.map((g) => ({
          scanId,
          category: g.category,
          rule: g.rule,
          severity: g.severity,
          pages: g.pages,
          evidence: g.evidence as never,
          confidence: g.confidence,
          aiTitle: g.ai?.title ?? null,
          aiImpact: g.ai?.impact ?? null,
          aiFix: g.ai?.fix ?? null,
          aiSnippet: g.ai?.codeSnippet ?? null,
          effort: g.ai?.effort ?? null,
          businessImpact: g.ai?.businessImpact ?? null,
          priorityScore: g.priorityScore,
          isQuickWin: g.isQuickWin,
          screenshot: result.screenshots[g.pages[0] ?? ""] ?? null,
        })),
        skipDuplicates: true,
      });

      /* --- Önceki taramayla karşılaştır --- */
      const diff = await buildDiff(scanId, job.data.projectId, result.groups, result.score.score);

      /* --- Tarama kaydını tamamla --- */
      await prisma.scan.update({
        where: { id: scanId },
        data: {
          status: "DONE",
          score: result.score.score,
          grade: result.score.grade,
          categoryScores: result.score.categoryScores as never,
          pagesScanned: result.pagesScanned.length,
          tech: result.tech as never,
          durationMs: result.durationMs,
          progress: 100,
          stage: "Tamamlandı",
          finishedAt: new Date(),
        },
      });

      /* --- Raporu üret --- */
      const report = await buildReport(scanId, result, diff);

      /* --- Alarmları değerlendir ve ilgili kişilere e-posta gönder --- */
      const alerts = await evaluateAlerts({
        scanId,
        projectId: job.data.projectId,
        score: result.score.score,
        grade: result.score.grade,
        groups: result.groups,
      }).catch((err) => {
        logger.error({ scanId, err: String(err) }, "alarm değerlendirmesi başarısız");
        return { created: 0, resolved: 0, notified: 0 };
      });

      logger.info(
        {
          scanId,
          score: result.score.score,
          findings: result.groups.length,
          durationSec: Math.round(result.durationMs / 1000),
          reportUrl: report.publicUrl,
          alerts,
        },
        "tarama tamamlandı",
      );

      return {
        score: result.score.score,
        findings: result.groups.length,
        reportUrl: report.publicUrl,
        alerts,
      };
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      logger.error({ scanId, err: message }, "tarama başarısız");

      await prisma.scan
        .update({
          where: { id: scanId },
          data: { status: "FAILED", error: message.slice(0, 500), finishedAt: new Date() },
        })
        .catch(() => {});

      throw err;
    }
  },
  {
    connection: createRedis(),
    concurrency: config.WORKER_CONCURRENCY,
    // Tarama uzun sürebilir; kilidi düzenli yenile
    lockDuration: 15 * 60_000,
    stalledInterval: 60_000,
  },
);

/* ------------------------------------------------------------------ */

async function buildDiff(
  scanId: string,
  projectId: string,
  currentGroups: PrioritizedGroup[],
  currentScore: number,
) {
  const previous = await prisma.scan.findFirst({
    where: { projectId, status: "DONE", id: { not: scanId } },
    orderBy: { createdAt: "desc" },
    include: { findings: true },
  });

  if (!previous || previous.score === null) return null;

  const previousGroups: FindingGroup[] = previous.findings.map((f) => ({
    key: `${f.category}:${f.rule}`,
    category: f.category as FindingGroup["category"],
    rule: f.rule,
    severity: f.severity as FindingGroup["severity"],
    pages: f.pages,
    evidence: [],
    confidence: f.confidence,
  }));

  return diffScans(previousGroups, currentGroups, previous.score, currentScore);
}

async function buildReport(
  scanId: string,
  result: Awaited<ReturnType<typeof runScan>>,
  diff: Awaited<ReturnType<typeof buildDiff>>,
) {
  const scan = await prisma.scan.findUniqueOrThrow({
    where: { id: scanId },
    include: { project: { include: { agency: true } } },
  });

  const { project } = scan;
  const { agency } = project;

  const reportData = {
    agency: {
      name: agency.name,
      logoUrl: agency.logoUrl,
      brandHex: agency.brandHex,
      website: agency.website,
    },
    project: {
      name: project.name,
      clientName: project.clientName,
      baseUrl: project.baseUrl,
    },
    scan: {
      id: scanId,
      profileLabel: PROFILES[scan.profile as ScanProfile]?.label ?? scan.profile,
      scannedAt: new Intl.DateTimeFormat("tr-TR", {
        dateStyle: "long",
        timeStyle: "short",
        timeZone: "Europe/Istanbul",
      }).format(scan.createdAt),
      pagesScanned: result.pagesScanned.length,
      durationMs: result.durationMs,
    },
    score: result.score.score,
    grade: result.score.grade,
    categoryScores: result.score.categoryScores,
    counts: result.score.counts,
    summary: result.summary.summary,
    topPriorities: result.summary.topPriorities,
    groups: result.groups,
    tech: result.tech,
    diff,
    checklist: result.checklist,
    scope: result.scope,
    audit: result.audit,
    categoriesRun: result.categoriesRun,
    mode: result.scope.allowed ? ("active" as const) : ("passive" as const),
  };

  const html = renderReportHtml(reportData);
  const htmlKey = artifactKey(scanId, "report", "report.html");
  await storage.put(htmlKey, Buffer.from(html, "utf8"), "text/html; charset=utf-8");

  let pdfUrl: string | null = null;
  try {
    const pdf = await renderReportPdf(reportData);
    const pdfKey = artifactKey(scanId, "report", "report.pdf");
    pdfUrl = await storage.put(pdfKey, pdf, "application/pdf");
  } catch (err) {
    logger.warn({ scanId, err: String(err) }, "PDF üretilemedi, HTML rapor mevcut");
  }

  const report = await prisma.report.upsert({
    where: { scanId },
    create: {
      scanId,
      summary: result.summary.summary,
      clientEmail: result.summary.clientEmail,
      emailSubject: result.summary.emailSubject,
      topPriorities: result.summary.topPriorities,
      htmlUrl: storage.urlFor(htmlKey),
      pdfUrl,
    },
    update: {
      summary: result.summary.summary,
      clientEmail: result.summary.clientEmail,
      emailSubject: result.summary.emailSubject,
      topPriorities: result.summary.topPriorities,
      htmlUrl: storage.urlFor(htmlKey),
      pdfUrl,
    },
  });

  return { ...report, publicUrl: `${config.PUBLIC_BASE_URL}/r/${report.publicKey}` };
}

/* ------------------------------------------------------------------ */

worker.on("completed", (job) => logger.info({ jobId: job.id }, "iş tamamlandı"));
worker.on("failed", (job, err) => logger.error({ jobId: job?.id, err: err.message }, "iş başarısız"));
worker.on("error", (err) => logger.error({ err: err.message }, "worker hatası"));

// Zamanlanmış tarama tetikleyicisini worker sürecinde çalıştır
const scheduler = startScheduler();
await ensureCronJobs().catch((err) => logger.warn({ err: String(err) }, "cron kurulamadı"));

logger.info({ concurrency: config.WORKER_CONCURRENCY }, "worker hazır, iş bekleniyor");

async function shutdown(signal: string) {
  logger.info({ signal }, "kapatılıyor, aktif işlerin bitmesi bekleniyor");
  await worker.close();
  await scheduler.close();
  await disconnect();
  process.exit(0);
}

process.on("SIGTERM", () => void shutdown("SIGTERM"));
process.on("SIGINT", () => void shutdown("SIGINT"));
