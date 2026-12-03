import { SCAN_PROFILES } from "../../types.js";
import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { prisma } from "../../db.js";
import { normalizeUrl } from "../../util/url.js";
import { requireAgency } from "../auth.js";

const CreateProject = z.object({
  name: z.string().min(1).max(120),
  baseUrl: z.string().url(),
  clientName: z.string().max(120).optional(),
  profile: z.enum(SCAN_PROFILES).default("passive"),
  language: z.enum(["tr", "en"]).default("tr"),
  schedule: z.enum(["weekly", "monthly"]).nullable().optional(),
});

export async function projectRoutes(app: FastifyInstance): Promise<void> {
  app.addHook("preHandler", requireAgency);

  /* --- Projeleri listele (ajans paneli ana ekranı) --- */
  app.get("/v1/projects", async (req) => {
    const projects = await prisma.project.findMany({
      where: { agencyId: req.agency!.id },
      orderBy: { createdAt: "desc" },
      include: {
        scans: {
          where: { status: "DONE" },
          orderBy: { createdAt: "desc" },
          take: 2,
          select: { id: true, score: true, grade: true, createdAt: true, pagesScanned: true },
        },
      },
    });

    // FARKLILAŞTIRICI: portföy görünümü — ajansın tüm sitelerinin sağlığı tek ekranda
    return {
      projects: projects.map((p) => {
        const [latest, previous] = p.scans;
        return {
          id: p.id,
          name: p.name,
          baseUrl: p.baseUrl,
          clientName: p.clientName,
          profile: p.profile,
          schedule: p.schedule,
          verified: p.verified,
          latestScore: latest?.score ?? null,
          latestGrade: latest?.grade ?? null,
          lastScannedAt: latest?.createdAt ?? null,
          trend:
            latest?.score != null && previous?.score != null ? latest.score - previous.score : null,
        };
      }),
      portfolioAverage:
        projects.length > 0
          ? Math.round(
              projects
                .map((p) => p.scans[0]?.score ?? 0)
                .reduce((a, b) => a + b, 0) / projects.length,
            )
          : null,
    };
  });

  /* --- Proje oluştur --- */
  app.post("/v1/projects", async (req, reply) => {
    const body = CreateProject.parse(req.body);
    const agency = req.agency!;

    const count = await prisma.project.count({ where: { agencyId: agency.id } });
    if (count >= agency.maxSites) {
      return reply.code(402).send({
        error: "Paket site limiti doldu",
        limit: agency.maxSites,
        current: count,
        hint: "Paketinizi yükseltin",
      });
    }

    const baseUrl = normalizeUrl(body.baseUrl);
    if (!baseUrl) return reply.code(400).send({ error: "Geçersiz URL" });

    const project = await prisma.project.create({
      data: { ...body, baseUrl, agencyId: agency.id },
    });

    return reply.code(201).send({
      ...project,
      verification: {
        method: "meta-tag",
        token: project.verifyToken,
        instruction: `Sitenizin <head> bölümüne şunu ekleyin: <meta name="webqa-verification" content="${project.verifyToken}">`,
      },
    });
  });

  /* --- Alan adı sahipliği doğrulama --- */
  // Başkasının sitesini taramayı engelleyen kritik adım.
  app.post("/v1/projects/:id/verify", async (req, reply) => {
    const { id } = req.params as { id: string };
    const project = await prisma.project.findFirst({ where: { id, agencyId: req.agency!.id } });
    if (!project) return reply.code(404).send({ error: "Proje bulunamadı" });
    if (project.verified) return { verified: true, alreadyVerified: true };

    try {
      const res = await fetch(project.baseUrl, { signal: AbortSignal.timeout(15_000) });
      const html = await res.text();
      const found =
        html.includes(`name="webqa-verification" content="${project.verifyToken}"`) ||
        html.includes(`content="${project.verifyToken}"`);

      if (!found) {
        return reply.code(400).send({
          verified: false,
          error: "Doğrulama etiketi bulunamadı",
          expected: `<meta name="webqa-verification" content="${project.verifyToken}">`,
        });
      }

      await prisma.project.update({ where: { id }, data: { verified: true } });
      return { verified: true };
    } catch (err) {
      return reply.code(400).send({ verified: false, error: `Siteye erişilemedi: ${String(err)}` });
    }
  });

  /* --- Proje güncelle / sil --- */
  app.patch("/v1/projects/:id", async (req, reply) => {
    const { id } = req.params as { id: string };
    const body = CreateProject.partial().parse(req.body);
    const owned = await prisma.project.findFirst({ where: { id, agencyId: req.agency!.id } });
    if (!owned) return reply.code(404).send({ error: "Proje bulunamadı" });

    return prisma.project.update({ where: { id }, data: body });
  });

  app.delete("/v1/projects/:id", async (req, reply) => {
    const { id } = req.params as { id: string };
    const owned = await prisma.project.findFirst({ where: { id, agencyId: req.agency!.id } });
    if (!owned) return reply.code(404).send({ error: "Proje bulunamadı" });

    await prisma.project.delete({ where: { id } });
    return reply.code(204).send();
  });
}
