import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { PROFILES } from "../../checks/index.js";
import { prisma } from "../../db.js";
import { scanQueue } from "../../queue.js";
import { CATEGORY_LABELS, SEVERITY_LABELS } from "../../scoring.js";
import { CATEGORIES, SCAN_PROFILES, type Category, type ScanProfile } from "../../types.js";
import { checkScanQuota, requireAgency } from "../auth.js";

const StartScan = z.object({
  profile: z.enum(SCAN_PROFILES).optional(),
  checks: z.array(z.enum(CATEGORIES)).optional(),
  maxPages: z.number().int().min(1).max(200).optional(),
  /**
   * Formların gerçekten gönderilmesi. VARSAYILAN KAPALI.
   * Müşterinin CRM'ine test kaydı düşmemesi için açık izin gerektirir.
   */
  submitForms: z.boolean().default(false),
  respectRobots: z.boolean().default(true),
  /**
   * Müdahaleci güvenlik kontrolleri (/.env, /.git, xmlrpc, kullanıcı listesi vb.).
   * VARSAYILAN KAPALI. Yalnızca doğrulanmış projede kabul edilir — bu bir
   * güvenlik açığı taraması niteliğindedir ve site sahipliği şarttır.
   */
  allowIntrusive: z.boolean().default(false),
  /** Görsel regresyon için karşılaştırılacak tarama; "auto" son taramayı kullanır */
  baseline: z.union([z.string(), z.literal("auto")]).optional(),
});

export async function scanRoutes(app: FastifyInstance): Promise<void> {
  app.addHook("preHandler", requireAgency);

  /* --- Tarama başlat --- */
  app.post("/v1/projects/:id/scans", async (req, reply) => {
    const { id: projectId } = req.params as { id: string };
    const body = StartScan.parse(req.body ?? {});
    const agency = req.agency!;

    const project = await prisma.project.findFirst({ where: { id: projectId, agencyId: agency.id } });
    if (!project) return reply.code(404).send({ error: "Proje bulunamadı" });

    // Doğrulama tüm taramalar için şart. Müdahaleci güvenlik kontrolleri
    // (allowIntrusive) da bu kapıdan geçer — doğrulanmamış projede zaten
    // hiçbir tarama başlamaz, dolayısıyla sahipsiz siteye güvenlik taraması
    // yapılması mümkün değildir.
    if (!project.verified) {
      return reply.code(403).send({
        error: "Alan adı sahipliği doğrulanmamış",
        hint: `POST /v1/projects/${projectId}/verify ile doğrulayın`,
      });
    }

    const quota = await checkScanQuota(agency.id, agency.maxScansPerMonth);
    if (!quota.ok) {
      return reply.code(402).send({
        error: "Aylık tarama kotanız doldu",
        used: quota.used,
        limit: agency.maxScansPerMonth,
      });
    }

    // Aynı proje için zaten koşan tarama varsa yenisini kuyruğa alma
    const running = await prisma.scan.findFirst({
      where: { projectId, status: { in: ["QUEUED", "RUNNING"] } },
    });
    if (running) {
      return reply.code(409).send({ error: "Bu proje için zaten devam eden bir tarama var", scanId: running.id });
    }

    const profile = (body.profile ?? project.profile) as ScanProfile;
    const profileConfig = PROFILES[profile];

    let baselineScanId: string | undefined;
    if (body.baseline === "auto") {
      const last = await prisma.scan.findFirst({
        where: { projectId, status: "DONE" },
        orderBy: { createdAt: "desc" },
        select: { id: true },
      });
      baselineScanId = last?.id;
    } else if (body.baseline) {
      baselineScanId = body.baseline;
    }

    const scan = await prisma.scan.create({
      data: { projectId, profile, status: "QUEUED", baselineScanId: baselineScanId ?? null },
    });

    await scanQueue().add(
      "scan",
      {
        scanId: scan.id,
        projectId,
        baseUrl: project.baseUrl,
        profile,
        checks: (body.checks ?? profileConfig.checks) as Category[],
        maxPages: body.maxPages ?? profileConfig.maxPages,
        language: project.language as "tr" | "en",
        submitForms: body.submitForms,
        respectRobots: body.respectRobots,
        allowIntrusive: body.allowIntrusive,
        baselineScanId,
      },
      { jobId: scan.id },
    );

    return reply.code(202).send({
      scanId: scan.id,
      status: "QUEUED",
      profile,
      profileLabel: profileConfig.label,
      estimatedSeconds: Math.round((body.maxPages ?? profileConfig.maxPages) * 8),
      statusUrl: `/v1/scans/${scan.id}`,
    });
  });

  /* --- Tarama durumu --- */
  app.get("/v1/scans/:id", async (req, reply) => {
    const { id } = req.params as { id: string };
    const scan = await prisma.scan.findFirst({
      where: { id, project: { agencyId: req.agency!.id } },
      include: {
        project: { select: { name: true, baseUrl: true } },
        report: { select: { publicKey: true, pdfUrl: true, htmlUrl: true, emailSubject: true } },
        _count: { select: { findings: true } },
      },
    });
    if (!scan) return reply.code(404).send({ error: "Tarama bulunamadı" });

    return {
      id: scan.id,
      status: scan.status,
      progress: scan.progress,
      stage: scan.stage,
      score: scan.score,
      grade: scan.grade,
      categoryScores: scan.categoryScores,
      pagesScanned: scan.pagesScanned,
      findingCount: scan._count.findings,
      tech: scan.tech,
      durationMs: scan.durationMs,
      error: scan.error,
      project: scan.project,
      report: scan.report
        ? {
            publicUrl: `/r/${scan.report.publicKey}`,
            pdfUrl: scan.report.pdfUrl,
            htmlUrl: scan.report.htmlUrl,
          }
        : null,
      createdAt: scan.createdAt,
      finishedAt: scan.finishedAt,
    };
  });

  /* --- Bulgular --- */
  app.get("/v1/scans/:id/findings", async (req, reply) => {
    const { id } = req.params as { id: string };
    const query = z
      .object({
        severity: z.enum(["blocker", "critical", "major", "minor", "info"]).optional(),
        category: z.enum(CATEGORIES).optional(),
        quickWinsOnly: z.coerce.boolean().optional(),
        minConfidence: z.coerce.number().min(0).max(1).optional(),
      })
      .parse(req.query);

    const scan = await prisma.scan.findFirst({
      where: { id, project: { agencyId: req.agency!.id } },
      select: { id: true },
    });
    if (!scan) return reply.code(404).send({ error: "Tarama bulunamadı" });

    const findings = await prisma.finding.findMany({
      where: {
        scanId: id,
        ...(query.severity ? { severity: query.severity } : {}),
        ...(query.category ? { category: query.category } : {}),
        ...(query.quickWinsOnly ? { isQuickWin: true } : {}),
        ...(query.minConfidence !== undefined ? { confidence: { gte: query.minConfidence } } : {}),
      },
      orderBy: [{ priorityScore: "desc" }, { severity: "asc" }],
    });

    return {
      total: findings.length,
      findings: findings.map((f) => ({
        id: f.id,
        category: f.category,
        categoryLabel: CATEGORY_LABELS[f.category as Category] ?? f.category,
        rule: f.rule,
        severity: f.severity,
        severityLabel: SEVERITY_LABELS[f.severity as keyof typeof SEVERITY_LABELS] ?? f.severity,
        title: f.aiTitle,
        impact: f.aiImpact,
        fix: f.aiFix,
        codeSnippet: f.aiSnippet,
        effort: f.effort,
        businessImpact: f.businessImpact,
        priorityScore: f.priorityScore,
        isQuickWin: f.isQuickWin,
        confidence: f.confidence,
        affectedPages: f.pages.length,
        pages: f.pages.slice(0, 10),
        evidence: f.evidence,
        screenshot: f.screenshot,
      })),
    };
  });

  /* --- FARKLILAŞTIRICI: hazır müşteri e-postası --- */
  app.get("/v1/scans/:id/client-email", async (req, reply) => {
    const { id } = req.params as { id: string };
    const scan = await prisma.scan.findFirst({
      where: { id, project: { agencyId: req.agency!.id } },
      include: { report: true, project: { include: { agency: true } } },
    });
    if (!scan?.report) return reply.code(404).send({ error: "Rapor henüz hazır değil" });

    // Yer tutucuları gerçek isimlerle doldur
    const body = scan.report.clientEmail
      .replace(/\[AJANS\]/g, scan.project.agency.name)
      .replace(/\[MÜŞTERİ\]/g, scan.project.clientName ?? "");

    return {
      subject: scan.report.emailSubject,
      body,
      reportUrl: `/r/${scan.report.publicKey}`,
      pdfUrl: scan.report.pdfUrl,
      topPriorities: scan.report.topPriorities,
    };
  });

  /* --- Tarama geçmişi ve trend --- */
  app.get("/v1/projects/:id/scans", async (req, reply) => {
    const { id: projectId } = req.params as { id: string };
    const project = await prisma.project.findFirst({
      where: { id: projectId, agencyId: req.agency!.id },
      select: { id: true },
    });
    if (!project) return reply.code(404).send({ error: "Proje bulunamadı" });

    const scans = await prisma.scan.findMany({
      where: { projectId },
      orderBy: { createdAt: "desc" },
      take: 24,
      select: {
        id: true, status: true, score: true, grade: true, profile: true,
        pagesScanned: true, createdAt: true, finishedAt: true, durationMs: true,
      },
    });

    return {
      scans,
      trend: scans
        .filter((s) => s.score !== null)
        .reverse()
        .map((s) => ({ date: s.createdAt, score: s.score })),
    };
  });

  /* --- Taramayı iptal et --- */
  app.delete("/v1/scans/:id", async (req, reply) => {
    const { id } = req.params as { id: string };
    const scan = await prisma.scan.findFirst({
      where: { id, project: { agencyId: req.agency!.id } },
    });
    if (!scan) return reply.code(404).send({ error: "Tarama bulunamadı" });

    const job = await scanQueue().getJob(id);
    await job?.remove().catch(() => {});
    await prisma.scan.update({
      where: { id },
      data: { status: "FAILED", error: "Kullanıcı tarafından iptal edildi", finishedAt: new Date() },
    });

    return reply.code(204).send();
  });
}
