import { Queue, QueueEvents } from "bullmq";
import IORedis from "ioredis";
import { config } from "./config.js";
import type { ScanProfile, Category } from "./types.js";

export const SCAN_QUEUE = "scan";

export interface ScanJobData {
  scanId: string;
  projectId: string;
  baseUrl: string;
  profile: ScanProfile;
  checks: Category[];
  maxPages: number;
  language: "tr" | "en";
  submitForms: boolean;
  respectRobots: boolean;
  allowIntrusive: boolean;
  baselineScanId?: string;
}

/**
 * BullMQ, blocking komutlar için maxRetriesPerRequest: null ister.
 * Bu ayar olmadan worker uzun beklemelerde bağlantıyı düşürür.
 */
export function createRedis(): IORedis {
  return new IORedis(config.REDIS_URL, {
    maxRetriesPerRequest: null,
    enableReadyCheck: false,
  });
}

let queueInstance: Queue<ScanJobData> | null = null;

export function scanQueue(): Queue<ScanJobData> {
  if (!queueInstance) {
    queueInstance = new Queue<ScanJobData>(SCAN_QUEUE, {
      connection: createRedis(),
      defaultJobOptions: {
        attempts: 2,
        backoff: { type: "exponential", delay: 10_000 },
        removeOnComplete: { age: 86_400, count: 500 },
        removeOnFail: { age: 604_800 },
      },
    });
  }
  return queueInstance;
}

let eventsInstance: QueueEvents | null = null;

export function scanQueueEvents(): QueueEvents {
  if (!eventsInstance) {
    eventsInstance = new QueueEvents(SCAN_QUEUE, { connection: createRedis() });
  }
  return eventsInstance;
}

export async function closeQueue(): Promise<void> {
  await queueInstance?.close();
  await eventsInstance?.close();
  queueInstance = null;
  eventsInstance = null;
}
