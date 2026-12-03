import { PrismaClient } from "@prisma/client";
import { config } from "./config.js";
import { logger } from "./logger.js";

/**
 * Tek Prisma örneği. tsx watch her yeniden yüklemede yeni bağlantı havuzu
 * açmasın diye global üzerinde saklıyoruz.
 */
const globalForPrisma = globalThis as unknown as { prisma?: PrismaClient };

export const prisma =
  globalForPrisma.prisma ??
  new PrismaClient({
    log: config.LOG_LEVEL === "debug" ? ["query", "warn", "error"] : ["warn", "error"],
  });

if (process.env.NODE_ENV !== "production") globalForPrisma.prisma = prisma;

export async function disconnect(): Promise<void> {
  await prisma.$disconnect().catch((err) => logger.warn({ err }, "prisma bağlantısı kapatılamadı"));
}
