import { randomBytes } from "node:crypto";
import cookie from "@fastify/cookie";
import cors from "@fastify/cors";
import formbody from "@fastify/formbody";
import rateLimit from "@fastify/rate-limit";
import Fastify from "fastify";
import { ZodError } from "zod";
import { loadUser } from "../auth/session.js";
import { PROFILES } from "../checks/index.js";
import { config } from "../config.js";
import { disconnect } from "../db.js";
import { logger } from "../logger.js";
import { closeQueue } from "../queue.js";
import { CATEGORY_LABELS } from "../scoring.js";
import { alertRoutes } from "./routes/alerts.js";
import { authRoutes } from "./routes/auth.js";
import { dashboardRoutes } from "./routes/dashboard.js";
import { projectRoutes } from "./routes/projects.js";
import { publicRoutes } from "./routes/public.js";
import { scanRoutes } from "./routes/scans.js";
import { settingsRoutes } from "./routes/settings.js";

const app = Fastify({
  loggerInstance: logger,
  bodyLimit: 1_048_576,
  trustProxy: true,
});

// Oturum çerezini imzalamak için gizli anahtar. Üretimde COOKIE_SECRET verilmeli;
// yoksa süreç ömrü boyunca rastgele — yeniden başlatınca oturumlar düşer.
await app.register(cookie, {
  secret: process.env.COOKIE_SECRET ?? randomBytes(32).toString("hex"),
});
// HTML form gönderimleri (application/x-www-form-urlencoded) için gövde ayrıştırıcı
await app.register(formbody);
await app.register(cors, { origin: true, credentials: true });
await app.register(rateLimit, {
  max: 240,
  timeWindow: "1 minute",
  keyGenerator: (req) => (req.headers["x-api-key"] as string) ?? req.ip,
  // Panel sayfaları ve statik varlıklar için rate-limit'i gevşet
  allowList: (req) => req.url.startsWith("/artifacts/"),
});

/* --- Her istekte oturumu yükle (varsa) --- */
app.addHook("preHandler", async (req) => {
  await loadUser(req);
});

/* --- Hata biçimlendirme --- */
app.setErrorHandler((error: unknown, req, reply) => {
  if (error instanceof ZodError) {
    return reply.code(400).send({
      error: "Geçersiz istek",
      details: error.issues.map((i) => ({ field: i.path.join("."), message: i.message })),
    });
  }

  const err = error as { statusCode?: number; message?: string };
  if (err.statusCode && err.statusCode < 500) {
    return reply.code(err.statusCode).send({ error: err.message ?? "İstek reddedildi" });
  }

  req.log.error({ err: error }, "beklenmeyen hata");
  return reply.code(500).send({ error: "Sunucu hatası" });
});

/* --- Kök: girişe veya panele yönlendir --- */
app.get("/", async (req, reply) => {
  return reply.redirect(req.user ? "/dashboard" : "/login");
});

/* --- Panel (HTML, oturum tabanlı) --- */
await app.register(authRoutes);
await app.register(dashboardRoutes);
await app.register(alertRoutes);
await app.register(settingsRoutes);

/* --- Genel (rapor linkleri, sağlık) --- */
await app.register(publicRoutes);

/* --- API (API anahtarı tabanlı, entegrasyonlar için) --- */
await app.register(projectRoutes);
await app.register(scanRoutes);

/* --- Meta: hangi profiller ve kategoriler var --- */
app.get("/v1/meta", async () => ({
  profiles: Object.entries(PROFILES).map(([id, p]) => ({
    id,
    label: p.label,
    checks: p.checks,
    defaultMaxPages: p.maxPages,
  })),
  categories: Object.entries(CATEGORY_LABELS).map(([id, label]) => ({ id, label })),
  features: {
    aiExplanations: Boolean(config.ANTHROPIC_API_KEY),
    pageSpeedInsights: Boolean(config.PSI_API_KEY),
    spellCheck: Boolean(config.LANGUAGETOOL_URL),
    visualRegression: true,
  },
}));

/* --- Başlat --- */
// Not: cron işleri (zamanlanmış tarama) worker sürecinde kurulur, burada değil.
try {
  await app.listen({ port: config.PORT, host: config.HOST });
  logger.info({ url: config.PUBLIC_BASE_URL }, "sunucu hazır");
} catch (err) {
  logger.error({ err }, "sunucu başlatılamadı");
  process.exit(1);
}

async function shutdown(signal: string) {
  logger.info({ signal }, "sunucu kapatılıyor");
  await app.close();
  await closeQueue();
  await disconnect();
  process.exit(0);
}

process.on("SIGTERM", () => void shutdown("SIGTERM"));
process.on("SIGINT", () => void shutdown("SIGINT"));
