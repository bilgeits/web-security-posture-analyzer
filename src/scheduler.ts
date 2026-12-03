import { Worker } from "bullmq";
import { PROFILES } from "./checks/index.js";
import { prisma } from "./db.js";
import { logger } from "./logger.js";
import { createRedis, scanQueue } from "./queue.js";
import { pruneSessions } from "./auth/session.js";
import type { Category, ScanProfile } from "./types.js";

/**
 * Zamanlanmış tarama tetikleyicisi.
 *
 * Ayrı bir "cron" kuyruğunda saatte bir çalışan tek bir tekrarlı iş var.
 * Her tetiklendiğinde, zamanı gelmiş projeleri bulup tarama kuyruğuna atar.
 *
 * Neden cron içinde her projeye ayrı repeatable iş değil: projeler eklenip
 * silindikçe repeatable işleri yönetmek kırılgan. Tek bir tarayıcı çok daha
 * dayanıklı — hangi projenin ne zaman taranacağını DB'den okur.
 */

const CRON_QUEUE = "cron";

export function startScheduler(): Worker {
  const worker = new Worker(
    CRON_QUEUE,
    async (job) => {
      if (job.name === "tick") return runTick();
      if (job.name === "prune") {
        const n = await pruneSessions();
        logger.debug({ pruned: n }, "süresi geçmiş oturumlar temizlendi");
        return { pruned: n };
      }
    },
    { connection: createRedis() },
  );

  worker.on("error", (err) => logger.error({ err: err.message }, "scheduler hatası"));
  logger.info("scheduler hazır");
  return worker;
}

/**
 * Zamanı gelmiş projeleri bulur ve tarama başlatır.
 *
 * "Zamanı geldi" = son başarılı taramanın üstünden schedule aralığı geçmiş
 * VE şu an aktif bir tarama yok.
 */
async function runTick(): Promise<{ triggered: number }> {
  const projects = await prisma.project.findMany({
    where: { schedule: { not: null }, verified: true },
    include: {
      scans: {
        where: { status: { in: ["DONE", "QUEUED", "RUNNING"] } },
        orderBy: { createdAt: "desc" },
        take: 1,
      },
    },
  });

  const now = Date.now();
  let triggered = 0;

  for (const project of projects) {
    const interval = intervalMs(project.schedule!);
    if (!interval) continue;

    const last = project.scans[0];
    // Aktif tarama varsa dokunma
    if (last && (last.status === "QUEUED" || last.status === "RUNNING")) continue;
    // Son taramadan bu yana yeterli süre geçti mi?
    if (last && now - last.createdAt.getTime() < interval) continue;

    await triggerScan(project);
    triggered++;
  }

  if (triggered > 0) logger.info({ triggered }, "zamanlanmış taramalar başlatıldı");
  return { triggered };
}

async function triggerScan(project: {
  id: string;
  baseUrl: string;
  profile: string;
  language: string;
}): Promise<void> {
  const profile = project.profile as ScanProfile;
  const profileConfig = PROFILES[profile] ?? PROFILES.health;

  // Zamanlanmış taramalar önceki taramayı otomatik referans alır (regresyon için)
  const previous = await prisma.scan.findFirst({
    where: { projectId: project.id, status: "DONE" },
    orderBy: { createdAt: "desc" },
    select: { id: true },
  });

  const scan = await prisma.scan.create({
    data: { projectId: project.id, profile, status: "QUEUED", baselineScanId: previous?.id ?? null },
  });

  await scanQueue().add(
    "scan",
    {
      scanId: scan.id,
      projectId: project.id,
      baseUrl: project.baseUrl,
      profile,
      checks: profileConfig.checks as Category[],
      maxPages: profileConfig.maxPages,
      language: project.language as "tr" | "en",
      submitForms: false,
      respectRobots: true,
      allowIntrusive: false, // zamanlanmış taramalar pasif kalır
      baselineScanId: previous?.id,
    },
    { jobId: scan.id },
  );
}

function intervalMs(schedule: string): number | null {
  switch (schedule) {
    case "daily":
      return 24 * 3_600_000;
    case "weekly":
      return 7 * 24 * 3_600_000;
    case "monthly":
      return 30 * 24 * 3_600_000;
    default:
      return null;
  }
}

/**
 * Cron kuyruğuna tekrarlı işleri kaydeder. Idempotent — aynı jobId ile
 * tekrar eklemek çakışmaz. Server veya worker açılışında bir kez çağrılır.
 */
export async function ensureCronJobs(): Promise<void> {
  const { Queue } = await import("bullmq");
  const queue = new Queue(CRON_QUEUE, { connection: createRedis() });

  await queue.add("tick", {}, {
    repeat: { every: 3_600_000 }, // saatte bir
    jobId: "scheduled-scan-tick",
    removeOnComplete: 24,
    removeOnFail: 24,
  });

  await queue.add("prune", {}, {
    repeat: { every: 6 * 3_600_000 }, // 6 saatte bir oturum temizliği
    jobId: "session-prune",
    removeOnComplete: 8,
    removeOnFail: 8,
  });

  await queue.close();
  logger.info("cron işleri kaydedildi (saatlik tarama tetikleyici + oturum temizliği)");
}
