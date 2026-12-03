import { z } from "zod";

const bool = (def: boolean) =>
  z
    .string()
    .optional()
    .transform((v) => (v === undefined || v === "" ? def : v === "true" || v === "1"));

const int = (def: number) =>
  z
    .string()
    .optional()
    .transform((v) => (v === undefined || v === "" ? def : Number.parseInt(v, 10)))
    .pipe(z.number().int().positive());

const Schema = z.object({
  DATABASE_URL: z.string().optional(),
  REDIS_URL: z.string().default("redis://localhost:6379"),
  ANTHROPIC_API_KEY: z.string().optional(),

  PSI_API_KEY: z.string().optional(),
  LANGUAGETOOL_URL: z.string().optional(),

  PORT: int(3000),
  HOST: z.string().default("0.0.0.0"),
  PUBLIC_BASE_URL: z.string().default("http://localhost:3000"),
  LOG_LEVEL: z.string().default("info"),

  WORKER_CONCURRENCY: int(2),
  REQUEST_CONCURRENCY: int(6),
  PAGE_TIMEOUT_MS: int(25_000),
  USER_AGENT: z.string().default("WebQA-Bot/0.1 (+https://webqa.example/bot)"),

  STORAGE_DRIVER: z.enum(["local", "s3"]).default("local"),
  STORAGE_LOCAL_DIR: z.string().default("./.artifacts"),
  S3_BUCKET: z.string().optional(),
  S3_REGION: z.string().optional(),
  S3_ENDPOINT: z.string().optional(),
  S3_ACCESS_KEY_ID: z.string().optional(),
  S3_SECRET_ACCESS_KEY: z.string().optional(),

  HEADLESS: bool(true),
  /** Sistem chromium'u kullanmak için (Docker / self-host). Boşsa Playwright kendi sürümünü bulur. */
  PLAYWRIGHT_EXECUTABLE_PATH: z.string().optional(),

  /** --- E-posta gönderimi (hiçbiri yoksa log sürücüsü) --- */
  SMTP_FROM: z.string().default("Web QA <bildirim@webqa.example>"),
  RESEND_API_KEY: z.string().optional(),
  SMTP_HOST: z.string().optional(),
  SMTP_PORT: int(587),
  SMTP_USER: z.string().optional(),
  SMTP_PASS: z.string().optional(),
});

const parsed = Schema.safeParse(process.env);

if (!parsed.success) {
  console.error("Geçersiz ortam değişkenleri:\n", parsed.error.flatten().fieldErrors);
  process.exit(1);
}

export const config = parsed.data;

/** Bir kontrolün gerektirdiği ortam değişkeni tanımlı mı? */
export function hasEnv(key?: string): boolean {
  if (!key) return true;
  const value = (config as Record<string, unknown>)[key];
  return typeof value === "string" && value.length > 0;
}
