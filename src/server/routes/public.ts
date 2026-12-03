import { createReadStream } from "node:fs";
import { stat } from "node:fs/promises";
import { join, resolve } from "node:path";
import type { FastifyInstance } from "fastify";
import { config } from "../../config.js";
import { prisma } from "../../db.js";
import { storage } from "../../storage.js";

/**
 * Kimlik doğrulaması gerektirmeyen uçlar:
 *  - /r/:publicKey  → ajansın müşterisine gönderdiği paylaşılabilir rapor
 *  - /artifacts/*   → yerel depolamada tutulan ekran görüntüleri ve PDF'ler
 */
export async function publicRoutes(app: FastifyInstance): Promise<void> {
  /* --- Paylaşılabilir rapor --- */
  app.get("/r/:publicKey", async (req, reply) => {
    const { publicKey } = req.params as { publicKey: string };

    const report = await prisma.report.findUnique({
      where: { publicKey },
      include: { scan: { include: { project: { include: { agency: true } } } } },
    });

    if (!report || !report.isPublic) {
      return reply.code(404).type("text/html; charset=utf-8").send(notFoundPage());
    }

    // Görüntülenme sayacı — ajans müşterisinin raporu açıp açmadığını görür
    void prisma.report.update({ where: { id: report.id }, data: { viewCount: { increment: 1 } } }).catch(() => {});

    if (report.htmlUrl) {
      const key = report.htmlUrl.split("/artifacts/")[1];
      if (key) {
        const html = await storage.get(key);
        if (html) return reply.type("text/html; charset=utf-8").send(html.toString("utf8"));
      }
    }

    return reply.code(404).type("text/html; charset=utf-8").send(notFoundPage());
  });

  /* --- Rapor PDF'ini indir --- */
  app.get("/r/:publicKey/pdf", async (req, reply) => {
    const { publicKey } = req.params as { publicKey: string };
    const report = await prisma.report.findUnique({
      where: { publicKey },
      include: { scan: { include: { project: true } } },
    });
    if (!report?.isPublic || !report.pdfUrl) return reply.code(404).send({ error: "PDF bulunamadı" });

    const key = report.pdfUrl.split("/artifacts/")[1];
    if (!key) return reply.redirect(report.pdfUrl);

    const pdf = await storage.get(key);
    if (!pdf) return reply.code(404).send({ error: "PDF bulunamadı" });

    const filename = `${slug(report.scan.project.name)}-rapor.pdf`;
    return reply
      .type("application/pdf")
      .header("Content-Disposition", `inline; filename="${filename}"`)
      .send(pdf);
  });

  /* --- Yerel artefakt sunumu (geliştirme / self-host) --- */
  if (config.STORAGE_DRIVER === "local") {
    const root = resolve(config.STORAGE_LOCAL_DIR);

    app.get("/artifacts/*", async (req, reply) => {
      const raw = (req.params as Record<string, string>)["*"] ?? "";
      // Yol enjeksiyonu koruması
      const safe = raw.replace(/\.\./g, "").replace(/^\/+/, "");
      const path = join(root, safe);
      if (!path.startsWith(root)) return reply.code(400).send({ error: "Geçersiz yol" });

      try {
        const info = await stat(path);
        if (!info.isFile()) return reply.code(404).send({ error: "Bulunamadı" });
      } catch {
        return reply.code(404).send({ error: "Bulunamadı" });
      }

      const type = path.endsWith(".png")
        ? "image/png"
        : path.endsWith(".pdf")
          ? "application/pdf"
          : path.endsWith(".html")
            ? "text/html; charset=utf-8"
            : "application/octet-stream";

      return reply
        .type(type)
        .header("Cache-Control", "public, max-age=86400")
        .send(createReadStream(path));
    });
  }

  /* --- Sağlık kontrolü --- */
  app.get("/health", async () => {
    const checks = { database: false, redis: false };
    try {
      await prisma.$queryRaw`SELECT 1`;
      checks.database = true;
    } catch {
      /* aşağıda raporlanır */
    }
    const healthy = checks.database;
    return { status: healthy ? "ok" : "degraded", checks, version: "0.1.0" };
  });
}

function slug(s: string): string {
  return s
    .toLowerCase()
    .replace(/ğ/g, "g").replace(/ü/g, "u").replace(/ş/g, "s")
    .replace(/ı/g, "i").replace(/ö/g, "o").replace(/ç/g, "c")
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "")
    .slice(0, 60);
}

function notFoundPage(): string {
  return `<!doctype html><html lang="tr"><head><meta charset="utf-8">
<title>Rapor bulunamadı</title>
<style>body{font:16px/1.6 -apple-system,sans-serif;display:grid;place-items:center;
height:100vh;margin:0;color:#0f172a;background:#f8fafc}
div{text-align:center}h1{font-size:20px;margin:0 0 8px}p{color:#64748b;margin:0}</style>
</head><body><div><h1>Rapor bulunamadı</h1>
<p>Bu bağlantı geçersiz veya rapor paylaşımdan kaldırılmış olabilir.</p></div></body></html>`;
}
