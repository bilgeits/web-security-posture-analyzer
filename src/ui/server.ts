import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import { readdir, readFile, stat } from "node:fs/promises";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { connect } from "node:net";
import { delimiter, extname, join, normalize, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { PROFILES } from "../checks/index.js";
import { writeReportFiles } from "../report/write.js";
import { isLabHost } from "../security/scope.js";
import { checklistStats } from "../security/controls.js";
import { runScan, type PipelineResult } from "../worker/pipeline.js";

/**
 * YEREL ARAYÜZ — terminal komutu yazmadan tarama.
 *
 *   npm run arayuz        →  http://localhost:4500
 *
 * - Adres yapıştır → tarama başlar → ilerleme canlı görünür → rapor açılır.
 * - Zayıf lab (:4401) ve sağlam lab (:4402) arayüzle birlikte otomatik başlar.
 * - Juice Shop (:3000) ve DVWA (:8080) Docker ile ayrıca çalıştırılır; arayüz
 *   bunların açık olup olmadığını gösterir.
 *
 * Etik kurallar aynen geçerli: aktif testler yalnızca "yetkiliyim" kutusu
 * işaretlenirse VE hedef lab/yerel adres ise çalışır (karar pipeline'daki
 * decideActiveScope'ta, arayüz bunu atlatamaz). Sunucu yalnızca 127.0.0.1'i
 * dinler; aynı ağdaki başka bir bilgisayar bu arayüzü kullanamaz.
 */

const PORT = Number(process.env.UI_PORT ?? 4500);
const ROOT = resolve(fileURLToPath(new URL("../..", import.meta.url)));
const REPORTS_DIR = join(ROOT, "raporlar");
const EXAMPLES_DIR = join(ROOT, "test-sonuclari");
const PAGE_FILE = join(ROOT, "src", "ui", "page.html");

/* ------------------------------------------------------------------ */
/* Windows: Git ile gelen openssl'i PATH'e ekle (sağlam lab HTTPS için) */
/* ------------------------------------------------------------------ */

function ensureOpenSsl(): void {
  if (process.platform !== "win32") return;
  const candidates = [
    "C:\\Program Files\\Git\\usr\\bin",
    "C:\\Program Files\\Git\\mingw64\\bin",
    "C:\\Program Files\\OpenSSL-Win64\\bin",
    "C:\\Program Files (x86)\\Git\\usr\\bin",
  ];
  const current = process.env.PATH ?? "";
  for (const dir of candidates) {
    if (existsSync(join(dir, "openssl.exe")) && !current.toLowerCase().includes(dir.toLowerCase())) {
      process.env.PATH = `${current}${delimiter}${dir}`;
      return;
    }
  }
}

/* ------------------------------------------------------------------ */
/* Hedefler (hazır seçenekler)                                         */
/* ------------------------------------------------------------------ */

interface Target {
  id: string;
  name: string;
  url: string;
  guestUrl: string;
  kind: "lab" | "docker" | "real";
  active: boolean;
  description: string;
  howToStart?: string;
  guestNote?: string;
  options: { knownUser?: string; loginUrl?: string; registerUrl?: string; maxPages?: number; ignoreRobots?: boolean; needsCookie?: boolean };
}

let hardenedCaFile: string | undefined;
let hardenedUrl = "https://localhost:4402";

function targets(): Target[] {
  return [
    {
      id: "zayif",
      name: "Zayıf lab",
      url: "http://localhost:4401",
      guestUrl: "http://localhost:4401",
      kind: "lab",
      active: true,
      description: "Bilerek 20 açık bırakılmış kitap mağazası. Arayüzle birlikte otomatik başlar.",
      guestNote: "Giriş sayfası: /login (kullanıcı: alice). Arama: /search?q=kitap",
      options: { knownUser: "alice", maxPages: 8 },
    },
    {
      id: "saglam",
      name: "Sağlam lab",
      url: hardenedUrl,
      guestUrl: hardenedUrl,
      kind: "lab",
      active: true,
      description: "Aynı mağazanın doğru yapılandırılmış hali. Yanlış alarm olmadığını göstermek için.",
      guestNote: hardenedUrl.startsWith("https")
        ? "Kendi imzaladığımız sertifika kullandığı için tarayıcı uyarı verir: Gelişmiş → Devam et."
        : "OpenSSL bulunamadığı için HTTP ile açıldı (TLS kontrolleri bu durumda kalır).",
      options: { maxPages: 8 },
    },
    {
      id: "juice",
      name: "OWASP Juice Shop",
      url: "http://localhost:3000",
      guestUrl: "http://localhost:3000",
      kind: "docker",
      active: true,
      description: "OWASP'ın bilerek zafiyetli e-ticaret uygulaması (Angular SPA).",
      howToStart: "docker run -d -p 3000:3000 bkimminich/juice-shop",
      guestNote: "Giriş: /#/login · Ürün arama: /#/search?q=apple",
      options: {
        knownUser: "admin@juice-sh.op",
        loginUrl: "http://localhost:3000/#/login",
        registerUrl: "http://localhost:3000/#/register",
        maxPages: 15,
      },
    },
    {
      id: "dvwa",
      name: "DVWA",
      url: "http://localhost:8080",
      guestUrl: "http://localhost:8080/login.php",
      kind: "docker",
      active: true,
      description: "Bilerek zafiyetli PHP/MySQL uygulaması. Oturum çerezi olmadan sadece giriş sayfası taranır.",
      howToStart: "docker run -d -p 8080:80 vulnerables/web-dvwa",
      guestNote: "İlk açılışta /setup.php → Create / Reset Database. Giriş: admin / password",
      options: { knownUser: "admin", loginUrl: "http://localhost:8080/login.php", maxPages: 25, ignoreRobots: true, needsCookie: true },
    },
    {
      id: "python",
      name: "python.org (gerçek site)",
      url: "https://www.python.org",
      guestUrl: "https://www.python.org",
      kind: "real",
      active: false,
      description: "Gerçek site: yalnızca pasif tarama yapılır.",
      options: { maxPages: 8 },
    },
  ];
}

/* ------------------------------------------------------------------ */
/* Tarama işleri                                                        */
/* ------------------------------------------------------------------ */

interface ScanRequest {
  url: string;
  maxPages?: number;
  authorized?: boolean;
  knownUser?: string;
  loginUrl?: string;
  registerUrl?: string;
  cookie?: string;
  ignoreRobots?: boolean;
}

interface Job {
  id: string;
  request: ScanRequest;
  status: "running" | "done" | "error";
  events: Array<{ at: number; percent: number; stage: string }>;
  result?: ReturnType<typeof summarize>;
  error?: string;
  listeners: Set<ServerResponse>;
}

const jobs = new Map<string, Job>();
let running: Job | null = null;

function normalizeUrl(raw: string): string {
  const t = raw.trim();
  const u = new URL(/^https?:\/\//i.test(t) ? t : `https://${t}`);
  if (u.protocol !== "http:" && u.protocol !== "https:") throw new Error("Yalnızca http/https adresleri taranabilir");
  return u.toString().replace(/\/$/, "");
}

function stamp(): string {
  const d = new Date();
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}`;
}

function startJob(req: ScanRequest): Job {
  const url = normalizeUrl(req.url);
  const id = `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`;
  const job: Job = { id, request: { ...req, url }, status: "running", events: [], listeners: new Set() };
  jobs.set(id, job);
  running = job;

  const host = new URL(url).hostname;
  const allowIntrusive = Boolean(req.authorized);
  const profile = allowIntrusive ? "active" : "passive";
  const profileConfig = PROFILES[profile];
  const isHardened = new URL(url).port === "4402" && isLabHost(host);
  const outDir = join(REPORTS_DIR, `${host.replace(/[^a-z0-9.-]/gi, "_")}-${new URL(url).port || "443"}-${stamp()}`);

  const push = (percent: number, stage: string) => {
    const ev = { at: Date.now(), percent, stage };
    const last = job.events[job.events.length - 1];
    if (last && last.stage === stage) {
      last.percent = percent;
    } else {
      job.events.push(ev);
    }
    broadcast(job, "progress", ev);
  };

  push(0, allowIntrusive ? "Aktif tarama başlıyor (yetki beyanı verildi)" : "Pasif tarama başlıyor");

  (async () => {
    try {
      const result = await runScan({
        scanId: `ui-${id}`,
        baseUrl: url,
        profile,
        checks: [],
        maxPages: clampPages(req.maxPages ?? profileConfig.maxPages),
        language: "tr",
        submitForms: false,
        respectRobots: !(req.ignoreRobots && allowIntrusive),
        allowIntrusive,
        authorizedScope: [],
        loginUrl: req.loginUrl || undefined,
        registerUrl: req.registerUrl || undefined,
        knownUser: req.knownUser || undefined,
        sessionCookie: req.cookie || undefined,
        caFile: isHardened ? hardenedCaFile : undefined,
        // Pipeline kendi "Tamamlandı"sını rapor yazılmadan önce bildirir
        onProgress: (p, s) => push(Math.min(p, 98), s === "Tamamlandı" ? "Analiz tamamlandı" : s),
      });
      push(99, "Rapor dosyaları yazılıyor (HTML + PDF)");
      const files = await writeReportFiles(
        result,
        { url, profileLabel: profileConfig.label, allowIntrusive, agency: "Web Security Posture Analyzer" },
        outDir,
      );
      job.result = summarize(result, rel(files.outDir));
      job.status = "done";
      push(100, "Tamamlandı");
      broadcast(job, "done", job.result);
    } catch (err) {
      job.status = "error";
      job.error = err instanceof Error ? err.message : String(err);
      broadcast(job, "fail", { error: job.error });
    } finally {
      running = null;
      for (const l of job.listeners) l.end();
      job.listeners.clear();
    }
  })();

  return job;
}

function clampPages(n: number): number {
  return Math.max(1, Math.min(40, Math.round(Number(n) || 15)));
}

/** Arayüzde gösterilecek özet: skor, kontrol listesi, bulgular, aktif istekler. */
function summarize(r: PipelineResult, reportDir: string) {
  return {
    reportDir,
    reportHtml: `/${reportDir}/guvenlik-raporu.html`,
    reportPdf: `/${reportDir}/guvenlik-raporu.pdf`,
    score: r.score.score,
    grade: r.score.grade,
    counts: r.score.counts,
    categoryScores: Object.fromEntries(r.categoriesRun.map((c) => [c, r.score.categoryScores[c]])),
    durationMs: r.durationMs,
    pagesScanned: r.pagesScanned,
    scope: r.scope,
    checklistStats: checklistStats(r.checklist),
    checklist: r.checklist.map((c) => ({ id: c.id, title: c.title, owasp: c.owasp, owasp2021: c.owasp2021, mode: c.mode, status: c.status, evidenceRules: c.evidenceRules })),
    findings: r.groups
      .filter((g) => g.severity !== "info")
      .map((g) => ({
        rule: g.rule,
        title: g.ai?.title ?? g.rule,
        severity: g.severity,
        category: g.category,
        pages: g.pages.length,
        owasp: g.ai?.owasp,
        cwe: g.ai?.cwe,
        cvss: g.cvss ? { score: g.cvss.score, vector: g.cvss.vector, rating: g.cvss.rating, source: g.cvss.source, ids: g.cvss.ids } : null,
        confidence: g.confidence,
      })),
    audit: r.audit.map((a) => ({ check: a.check, method: a.method, url: a.url, purpose: a.purpose, status: a.status })),
  };
}

function broadcast(job: Job, event: string, data: unknown): void {
  const payload = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
  for (const l of job.listeners) l.write(payload);
}

/* ------------------------------------------------------------------ */
/* Raporlar listesi                                                     */
/* ------------------------------------------------------------------ */

async function listReports(dir: string) {
  if (!existsSync(dir)) return [];
  const out: Array<{ dir: string; target: string; score: number; grade: string; mode: string; scannedAt: string; hasPdf: boolean }> = [];
  for (const name of await readdir(dir)) {
    const full = join(dir, name);
    const jsonPath = join(full, "sonuc.json");
    if (!existsSync(jsonPath)) continue;
    try {
      const j = JSON.parse(await readFile(jsonPath, "utf8"));
      out.push({
        dir: rel(full),
        target: j.target,
        score: j.score?.score,
        grade: j.score?.grade,
        mode: j.mode,
        scannedAt: j.scannedAt ?? (await stat(jsonPath)).mtime.toISOString(),
        hasPdf: existsSync(join(full, "guvenlik-raporu.pdf")),
      });
    } catch {
      /* bozuk dosya: atla */
    }
  }
  return out.sort((a, b) => b.scannedAt.localeCompare(a.scannedAt));
}

function rel(p: string): string {
  return p.slice(ROOT.length + 1).split(sep).join("/");
}

/* ------------------------------------------------------------------ */
/* Hedeflerin açık olup olmadığı                                        */
/* ------------------------------------------------------------------ */

/** Yerel hedefler için yalnızca TCP bağlantısı denenir (HTTP isteği atılmaz). */
function reachable(url: string): Promise<boolean> {
  const u = new URL(url);
  if (!isLabHost(u.hostname)) return Promise.resolve(true); // gerçek siteler: kontrol edilmez
  const port = Number(u.port || (u.protocol === "https:" ? 443 : 80));
  return new Promise((ok) => {
    const sock = connect({ host: "127.0.0.1", port });
    const done = (v: boolean) => {
      sock.destroy();
      ok(v);
    };
    sock.setTimeout(1000, () => done(false));
    sock.once("connect", () => done(true));
    sock.once("error", () => done(false));
  });
}

/* ------------------------------------------------------------------ */
/* HTTP sunucusu                                                        */
/* ------------------------------------------------------------------ */

const MIME: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".pdf": "application/pdf",
  ".json": "application/json; charset=utf-8",
  ".csv": "text/csv; charset=utf-8",
  ".txt": "text/plain; charset=utf-8",
  ".png": "image/png",
  ".md": "text/plain; charset=utf-8",
};

function sendJson(res: ServerResponse, status: number, data: unknown): void {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" });
  res.end(JSON.stringify(data));
}

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((ok, fail) => {
    let data = "";
    req.on("data", (c) => {
      data += c;
      if (data.length > 100_000) req.destroy();
    });
    req.on("end", () => ok(data));
    req.on("error", fail);
  });
}

async function serveFile(res: ServerResponse, baseDir: string, relPath: string): Promise<void> {
  const target = normalize(join(baseDir, decodeURIComponent(relPath)));
  if (!target.startsWith(baseDir + sep) || !existsSync(target) || !(await stat(target)).isFile()) {
    res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
    res.end("Bulunamadı");
    return;
  }
  res.writeHead(200, { "Content-Type": MIME[extname(target).toLowerCase()] ?? "application/octet-stream" });
  res.end(await readFile(target));
}

const server = createServer(async (req, res) => {
  try {
    const url = new URL(req.url ?? "/", `http://localhost:${PORT}`);
    const path = url.pathname;

    if (req.method === "GET" && (path === "/" || path === "/index.html")) {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
      res.end(await readFile(PAGE_FILE, "utf8"));
      return;
    }

    if (req.method === "GET" && path === "/api/targets") {
      const list = targets();
      const status = await Promise.all(list.map((t) => reachable(t.url)));
      sendJson(res, 200, {
        targets: list.map((t, i) => ({ ...t, online: status[i] })),
        running: running ? { id: running.id, url: running.request.url } : null,
      });
      return;
    }

    if (req.method === "GET" && path === "/api/reports") {
      sendJson(res, 200, { reports: await listReports(REPORTS_DIR), examples: await listReports(EXAMPLES_DIR) });
      return;
    }

    if (req.method === "POST" && path === "/api/scan") {
      if (running) {
        sendJson(res, 409, { error: "Şu anda bir tarama sürüyor; bitmesini bekleyin." });
        return;
      }
      let body: ScanRequest;
      try {
        body = JSON.parse(await readBody(req));
        normalizeUrl(body.url ?? "");
      } catch {
        sendJson(res, 400, { error: "Geçerli bir adres girin (ör. https://www.python.org)" });
        return;
      }
      const job = startJob(body);
      sendJson(res, 200, { id: job.id, url: job.request.url });
      return;
    }

    const ev = /^\/api\/scan\/([a-z0-9]+)\/events$/.exec(path);
    if (req.method === "GET" && ev) {
      const job = jobs.get(ev[1]!);
      if (!job) {
        sendJson(res, 404, { error: "İş bulunamadı" });
        return;
      }
      res.writeHead(200, { "Content-Type": "text/event-stream", "Cache-Control": "no-store", Connection: "keep-alive" });
      for (const e of job.events) res.write(`event: progress\ndata: ${JSON.stringify(e)}\n\n`);
      if (job.status === "done") {
        res.end(`event: done\ndata: ${JSON.stringify(job.result)}\n\n`);
        return;
      }
      if (job.status === "error") {
        res.end(`event: fail\ndata: ${JSON.stringify({ error: job.error })}\n\n`);
        return;
      }
      job.listeners.add(res);
      req.on("close", () => job.listeners.delete(res));
      return;
    }

    if (req.method === "GET" && path.startsWith("/raporlar/")) {
      await serveFile(res, REPORTS_DIR, path.slice("/raporlar/".length));
      return;
    }
    if (req.method === "GET" && path.startsWith("/test-sonuclari/")) {
      await serveFile(res, EXAMPLES_DIR, path.slice("/test-sonuclari/".length));
      return;
    }

    res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
    res.end("Bulunamadı");
  } catch (err) {
    sendJson(res, 500, { error: err instanceof Error ? err.message : String(err) });
  }
});

/* ------------------------------------------------------------------ */
/* Başlat                                                               */
/* ------------------------------------------------------------------ */

async function startLabs(): Promise<string[]> {
  const notes: string[] = [];
  const { startWeakLab, startHardenedLab } = await import("../../test/security-labs.js");

  if (await reachable("http://localhost:4401")) {
    notes.push("Zayıf lab zaten çalışıyor (:4401)");
  } else {
    const weak = await startWeakLab(4401);
    notes.push(`Zayıf lab:  ${weak.url}`);
  }

  if (await reachable("http://localhost:4402")) {
    notes.push("Sağlam lab zaten çalışıyor (:4402). En doğru sonuç için diğer terminaldeki 'npm run lab'ı kapatın.");
  } else {
    const hard = await startHardenedLab(4402);
    hardenedUrl = hard.url;
    hardenedCaFile = hard.caFile;
    notes.push(`Sağlam lab: ${hard.url}${hard.caFile ? "" : "  (OpenSSL yok → HTTP)"}`);
  }
  return notes;
}

function openBrowser(url: string): void {
  if (process.env.NO_OPEN) return;
  const cmd = process.platform === "win32" ? "cmd" : process.platform === "darwin" ? "open" : "xdg-open";
  const args = process.platform === "win32" ? ["/c", "start", "", url] : [url];
  execFile(cmd, args, () => {});
}

ensureOpenSsl();
const notes = await startLabs();

server.on("error", (err: NodeJS.ErrnoException) => {
  if (err.code === "EADDRINUSE") {
    console.error(`\n  ${PORT} portu kullanımda. Arayüz zaten açık olabilir: http://localhost:${PORT}\n`);
    process.exit(1);
  }
  throw err;
});

server.listen(PORT, "127.0.0.1", () => {
  const url = `http://localhost:${PORT}`;
  console.log("\n  Web Security Posture Analyzer — yerel arayüz");
  console.log(`  ${url}\n`);
  for (const n of notes) console.log(`  ${n}`);
  console.log("\n  Raporlar: ./raporlar/   ·   Kapatmak için Ctrl+C\n");
  openBrowser(url);
});
