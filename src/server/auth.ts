import type { FastifyReply, FastifyRequest } from "fastify";
import { prisma } from "../db.js";

declare module "fastify" {
  interface FastifyRequest {
    agency?: { id: string; name: string; plan: string; maxSites: number; maxScansPerMonth: number };
  }
}

/**
 * API anahtarı doğrulaması.
 * Panel ileride oturum tabanlı olacak; API anahtarı entegrasyonlar için kalır.
 */
export async function requireAgency(req: FastifyRequest, reply: FastifyReply): Promise<void> {
  const header = req.headers.authorization ?? "";
  const key = header.startsWith("Bearer ") ? header.slice(7) : (req.headers["x-api-key"] as string | undefined);

  if (!key) {
    return reply.code(401).send({ error: "API anahtarı gerekli", hint: "Authorization: Bearer <anahtar>" });
  }

  const agency = await prisma.agency.findUnique({
    where: { apiKey: key },
    select: { id: true, name: true, plan: true, maxSites: true, maxScansPerMonth: true },
  });

  if (!agency) return reply.code(401).send({ error: "Geçersiz API anahtarı" });

  req.agency = agency;
}

/** Bu ajans aylık tarama kotasını doldurmuş mu? */
export async function checkScanQuota(agencyId: string, maxScansPerMonth: number): Promise<{ ok: boolean; used: number }> {
  const monthStart = new Date();
  monthStart.setDate(1);
  monthStart.setHours(0, 0, 0, 0);

  const used = await prisma.scan.count({
    where: {
      project: { agencyId },
      createdAt: { gte: monthStart },
      status: { in: ["QUEUED", "RUNNING", "DONE"] },
    },
  });

  return { ok: used < maxScansPerMonth, used };
}
