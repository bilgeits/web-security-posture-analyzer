import { createRequire } from "node:module";
import pino from "pino";
import { config } from "./config.js";

/**
 * pino-pretty sadece geliştirmede ve kuruluysa kullanılır.
 * Üretimde JSON log daha kullanışlı; eksik bağımlılık yüzünden süreç ölmemeli.
 */
function prettyTransport(): pino.TransportSingleOptions | undefined {
  if (process.env.NODE_ENV === "production") return undefined;
  try {
    createRequire(import.meta.url).resolve("pino-pretty");
    return {
      target: "pino-pretty",
      options: { colorize: true, translateTime: "HH:MM:ss", ignore: "pid,hostname" },
    };
  } catch {
    return undefined;
  }
}

export const logger = pino({
  level: config.LOG_LEVEL,
  transport: prettyTransport(),
});

export type Logger = typeof logger;
