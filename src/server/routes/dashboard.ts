import { SCAN_PROFILES } from "../../types.js";
import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { displayTitle } from "../../alerts/evaluate.js";
import { PROFILES } from "../../checks/index.js";
import { prisma } from "../../db.js";
import { scanQueue } from "../../queue.js";
import { CATEGORY_LABELS, SEVERITY_LABELS } from "../../scoring.js";
import { normalizeUrl } from "../../util/url.js";
import { requireUser } from "../../auth/session.js";
import { esc, layout, scoreColor, severityColor, timeAgo } from "../views/layout.js";

export async function dashboardRoutes(app: FastifyInstance): Promise<void> {
  app.addHook("preHandler", requireUser());

  /* --- Site portföyü --- */
  app.get("/dashboard", async (req, reply) => {
    const user = req.user!;
    const projects = await prisma.project.findMany({
      where: { agencyId: user.agencyId },
      orderBy: { createdAt: "desc" },
      include: {
        scans: {
          where: { status: "DONE" },
          orderBy: { createdAt: "desc" },
          take: 2,
          select: { id: true, score: true, grade: true, createdAt: true },
        },
        _count: { select: { alerts: { where: { status: { in: ["NEW", "NOTIFIED"] } } } } },
      },
    });

    const scores = projects.map((p) => p.scans[0]?.score).filter((s): s is number => s != null);
    const avg = scores.length ? Math.round(scores.reduce((a, b) => a + b, 0) / scores.length) : null;
    const openAlerts = projects.reduce((sum, p) => sum + p._count.alerts, 0);

    const cards = projects
      .map((p) => {
        const latest = p.scans[0];
        const prev = p.scans[1];
        const score = latest?.score ?? null;
        const trend = latest?.score != null && prev?.score != null ? latest.score - prev.score : null;
        const trendHtml =
          trend === null
            ? ""
            : `<span style="color:${trend >= 0 ? "#16a34a" : "#dc2626"};font-size:13px">
                ${trend >= 0 ? "▲" : "▼"} ${Math.abs(trend)}</span>`;

        return `<a href="/projects/${p.id}" class="card" style="display:block;color:inherit">
          <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:12px">
            <div style="min-width:0">
              <div style="font-weight:700;font-size:15px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(p.name)}</div>
              <div class="muted" style="font-size:13px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(p.baseUrl)}</div>
            </div>
            <div class="score-badge" style="background:${scoreColor(score)}">${score ?? "—"}</div>
          </div>
          <div style="display:flex;justify-content:space-between;align-items:center;margin-top:16px;font-size:13px">
            <span class="muted">${latest ? timeAgo(latest.createdAt) : "Henüz taranmadı"} ${trendHtml}</span>
            ${
              p._count.alerts > 0
                ? `<span class="pill" style="background:#dc2626">${p._count.alerts} alarm</span>`
                : `<span class="muted">${p.verified ? "✓ doğrulandı" : "doğrulanmadı"}</span>`
            }
          </div>
        </a>`;
      })
      .join("");

    return reply.type("text/html").send(
      layout({
        title: "Siteler",
        user,
        active: "dashboard",
        body: `
        <div class="page-head">
          <div>
            <h1>Siteler</h1>
            <p class="muted" style="margin:4px 0 0">
              ${projects.length} site${avg !== null ? ` · ortalama skor ${avg}/100` : ""}${
                openAlerts > 0 ? ` · ${openAlerts} açık alarm` : ""
              }
            </p>
          </div>
          <a href="/projects/new" class="btn">+ Site ekle</a>
        </div>
        ${
          projects.length === 0
            ? `<div class="card empty">
                <p>Henüz site eklemediniz.</p>
                <a href="/projects/new" class="btn">İlk sitenizi ekleyin</a>
              </div>`
            : `<div class="grid grid-3">${cards}</div>`
        }`,
      }),
    );
  });

  /* --- Yeni site formu --- */
  app.get("/projects/new", async (req, reply) => {
    const profileOptions = Object.entries(PROFILES)
      .map(([id, p]) => `<option value="${id}">${esc(p.label)}</option>`)
      .join("");

    return reply.type("text/html").send(
      layout({
        title: "Site ekle",
        user: req.user!,
        active: "dashboard",
        body: `
        <div class="page-head"><h1>Yeni site ekle</h1></div>
        <div class="card" style="max-width:560px">
          <form method="post" action="/projects">
            <div class="field"><label>Site adı</label><input name="name" required placeholder="Örn. Acme Mobilya"></div>
            <div class="field"><label>Site adresi</label><input name="baseUrl" type="url" required placeholder="https://ornek.com"></div>
            <div class="field"><label>Müşteri adı (opsiyonel)</label><input name="clientName"></div>
            <div class="field"><label>Tarama profili</label><select name="profile">${profileOptions}</select></div>
            <div class="field"><label>Otomatik tarama</label>
              <select name="schedule">
                <option value="">Kapalı (elle tara)</option>
                <option value="daily">Günlük</option>
                <option value="weekly" selected>Haftalık</option>
                <option value="monthly">Aylık</option>
              </select>
            </div>
            <button type="submit" class="btn">Ekle</button>
            <a href="/dashboard" class="btn btn-ghost">İptal</a>
          </form>
        </div>`,
      }),
    );
  });

  const CreateProject = z.object({
    name: z.string().min(1).max(120),
    baseUrl: z.string().url(),
    clientName: z.string().max(120).optional().or(z.literal("")),
    profile: z.enum(SCAN_PROFILES).default("passive"),
    schedule: z.enum(["daily", "weekly", "monthly"]).optional().or(z.literal("")),
  });

  app.post("/projects", async (req, reply) => {
    const user = req.user!;
    const body = CreateProject.parse(req.body);

    const agency = await prisma.agency.findUniqueOrThrow({ where: { id: user.agencyId } });
    const count = await prisma.project.count({ where: { agencyId: user.agencyId } });
    if (count >= agency.maxSites) {
      return reply.type("text/html").send(
        layout({
          title: "Limit",
          user,
          active: "dashboard",
          body: `<div class="flash flash-error">Paket site limitiniz (${agency.maxSites}) dolu.</div>
            <a href="/dashboard" class="btn btn-ghost">Geri dön</a>`,
        }),
      );
    }

    const project = await prisma.project.create({
      data: {
        agencyId: user.agencyId,
        name: body.name,
        baseUrl: normalizeUrl(body.baseUrl) || body.baseUrl,
        clientName: body.clientName || null,
        profile: body.profile,
        schedule: body.schedule || null,
      },
    });

    return reply.redirect(`/projects/${project.id}`);
  });

  /* --- Proje detayı --- */
  app.get("/projects/:id", async (req, reply) => {
    const user = req.user!;
    const { id } = req.params as { id: string };

    const project = await prisma.project.findFirst({
      where: { id, agencyId: user.agencyId },
      include: {
        scans: { orderBy: { createdAt: "desc" }, take: 10, include: { report: true } },
        recipients: { orderBy: { createdAt: "asc" } },
        alerts: { where: { status: { in: ["NEW", "NOTIFIED"] } }, orderBy: { createdAt: "desc" } },
      },
    });
    if (!project) return reply.code(404).type("text/html").send(notFound(user));

    const latest = project.scans.find((s) => s.status === "DONE");
    const running = project.scans.find((s) => s.status === "QUEUED" || s.status === "RUNNING");

    const flash = (req.query as { msg?: string }).msg;

    return reply.type("text/html").send(
      layout({
        title: project.name,
        user,
        active: "dashboard",
        head: running ? `<meta http-equiv="refresh" content="5">` : "",
        body: `
        <div class="page-head">
          <div>
            <h1>${esc(project.name)}</h1>
            <p class="muted" style="margin:4px 0 0"><a href="${esc(project.baseUrl)}" target="_blank" rel="noopener">${esc(project.baseUrl)}</a></p>
          </div>
          <div style="display:flex;gap:8px;align-items:center">
            ${
              latest?.report
                ? `<a href="/r/${latest.report.publicKey}" target="_blank" class="btn btn-ghost btn-sm">Son rapor</a>`
                : ""
            }
            ${scanButton(project.id, project.verified, Boolean(running))}
          </div>
        </div>

        ${flash ? `<div class="flash flash-ok">${esc(flash)}</div>` : ""}
        ${
          !project.verified
            ? verificationCard(project.id, project.baseUrl, project.verifyToken)
            : ""
        }
        ${running ? `<div class="flash flash-ok">Tarama sürüyor… (%${running.progress}) ${esc(running.stage ?? "")}</div>` : ""}

        <div class="grid" style="grid-template-columns:1fr 1fr;align-items:start">
          <div>
            ${
              latest
                ? `<div class="card">
                    <div style="display:flex;align-items:center;gap:16px">
                      <div class="score-badge" style="width:64px;height:64px;font-size:24px;background:${scoreColor(latest.score)}">${latest.score}</div>
                      <div>
                        <div style="font-weight:700">${latest.grade} · ${latest.pagesScanned} sayfa</div>
                        <div class="muted" style="font-size:13px">${timeAgo(latest.createdAt)}</div>
                      </div>
                    </div>
                    ${categoryBars(latest.categoryScores as Record<string, number> | null)}
                  </div>`
                : `<div class="card empty">Henüz tamamlanmış tarama yok.</div>`
            }

            <h2>Açık alarmlar (${project.alerts.length})</h2>
            ${
              project.alerts.length === 0
                ? `<div class="card muted">Açık alarm yok.</div>`
                : project.alerts
                    .map(
                      (a) => `<div class="card" style="border-left:4px solid ${severityColor(a.severity)};margin-bottom:10px">
                        <div style="display:flex;justify-content:space-between;gap:8px">
                          <strong>${esc(displayTitle(a))}</strong>
                          <span class="pill" style="background:${severityColor(a.severity)}">${SEVERITY_LABELS[a.severity as keyof typeof SEVERITY_LABELS] ?? a.severity}</span>
                        </div>
                        <p class="muted" style="font-size:13px;margin:8px 0 0">${a.findingCount} sayfa · ${timeAgo(a.createdAt)} · ${a.notifiedCount} kişiye bildirildi</p>
                      </div>`,
                    )
                    .join("")
            }
          </div>

          <div>
            <h2 style="margin-top:0">Alarm alıcıları</h2>
            <div class="card">
              ${recipientList(project.recipients)}
              <form method="post" action="/projects/${project.id}/recipients" class="inline" style="margin-top:12px">
                <input type="email" name="email" placeholder="ekip@sirket.com" required style="flex:1;min-width:160px">
                <select name="minSeverity" style="width:auto">
                  <option value="critical">Kritik+</option>
                  <option value="blocker">Sadece engelleyici</option>
                  <option value="major">Önemli+</option>
                </select>
                <button type="submit" class="btn btn-sm">Ekle</button>
              </form>
              <p class="muted" style="font-size:12px;margin:10px 0 0">
                Alarm eşiği: <strong>${SEVERITY_LABELS[project.alertMinSeverity as keyof typeof SEVERITY_LABELS] ?? project.alertMinSeverity}</strong> ve üstü.
                Otomatik tarama: <strong>${scheduleLabel(project.schedule)}</strong>
              </p>
            </div>

            <h2>Tarama geçmişi</h2>
            <div class="card" style="padding:0">
              <table>
                <tbody>
                ${
                  project.scans.length === 0
                    ? `<tr><td class="muted">Henüz tarama yok</td></tr>`
                    : project.scans
                        .map(
                          (s) => `<tr>
                            <td>
                              <div style="font-weight:600">${statusLabel(s.status)}</div>
                              <div class="muted" style="font-size:12px">${timeAgo(s.createdAt)}</div>
                            </td>
                            <td style="text-align:right">
                              ${s.score != null ? `<span class="score-badge" style="width:34px;height:34px;font-size:13px;background:${scoreColor(s.score)}">${s.score}</span>` : `<span class="muted">${s.progress ? "%" + s.progress : "—"}</span>`}
                            </td>
                            <td style="text-align:right;width:80px">
                              ${s.report ? `<a href="/r/${s.report.publicKey}" target="_blank" class="btn btn-ghost btn-sm">Rapor</a>` : ""}
                            </td>
                          </tr>`,
                        )
                        .join("")
                }
                </tbody>
              </table>
            </div>
          </div>
        </div>`,
      }),
    );
  });

  /* --- Elle tarama başlat --- */
  app.post("/projects/:id/scan", async (req, reply) => {
    const user = req.user!;
    const { id } = req.params as { id: string };
    const project = await prisma.project.findFirst({ where: { id, agencyId: user.agencyId } });
    if (!project) return reply.code(404).type("text/html").send(notFound(user));

    if (!project.verified) {
      return reply.redirect(`/projects/${id}?msg=${encodeURIComponent("Önce alan adı sahipliğini doğrulayın")}`);
    }

    const running = await prisma.scan.findFirst({
      where: { projectId: id, status: { in: ["QUEUED", "RUNNING"] } },
    });
    if (running) return reply.redirect(`/projects/${id}`);

    const previous = await prisma.scan.findFirst({
      where: { projectId: id, status: "DONE" },
      orderBy: { createdAt: "desc" },
      select: { id: true },
    });
    const profileConfig = PROFILES[project.profile as keyof typeof PROFILES] ?? PROFILES.full;
    const scan = await prisma.scan.create({
      data: { projectId: id, profile: project.profile, status: "QUEUED", baselineScanId: previous?.id ?? null },
    });

    await scanQueue().add(
      "scan",
      {
        scanId: scan.id,
        projectId: id,
        baseUrl: project.baseUrl,
        profile: project.profile as never,
        checks: profileConfig.checks,
        maxPages: profileConfig.maxPages,
        language: project.language as "tr" | "en",
        submitForms: false,
        respectRobots: true,
        allowIntrusive: false,
        baselineScanId: previous?.id,
      },
      { jobId: scan.id },
    );

    return reply.redirect(`/projects/${id}?msg=${encodeURIComponent("Tarama başlatıldı")}`);
  });

  /* --- Doğrulama --- */
  app.post("/projects/:id/verify", async (req, reply) => {
    const user = req.user!;
    const { id } = req.params as { id: string };
    const project = await prisma.project.findFirst({ where: { id, agencyId: user.agencyId } });
    if (!project) return reply.code(404).type("text/html").send(notFound(user));

    try {
      const res = await fetch(project.baseUrl, { signal: AbortSignal.timeout(15_000) });
      const html = await res.text();
      if (html.includes(`content="${project.verifyToken}"`)) {
        await prisma.project.update({ where: { id }, data: { verified: true } });
        return reply.redirect(`/projects/${id}?msg=${encodeURIComponent("Doğrulama başarılı")}`);
      }
      return reply.redirect(`/projects/${id}?msg=${encodeURIComponent("Doğrulama etiketi bulunamadı")}`);
    } catch {
      return reply.redirect(`/projects/${id}?msg=${encodeURIComponent("Siteye erişilemedi")}`);
    }
  });

  /* --- Alıcı ekle/sil --- */
  app.post("/projects/:id/recipients", async (req, reply) => {
    const user = req.user!;
    const { id } = req.params as { id: string };
    const body = z
      .object({ email: z.string().email(), minSeverity: z.string().default("critical") })
      .parse(req.body);

    const project = await prisma.project.findFirst({ where: { id, agencyId: user.agencyId } });
    if (!project) return reply.code(404).type("text/html").send(notFound(user));

    await prisma.recipient
      .create({ data: { projectId: id, email: body.email.toLowerCase(), minSeverity: body.minSeverity } })
      .catch(() => {}); // zaten varsa yoksay

    return reply.redirect(`/projects/${id}`);
  });

  app.post("/projects/:id/recipients/:rid/delete", async (req, reply) => {
    const user = req.user!;
    const { id, rid } = req.params as { id: string; rid: string };
    const project = await prisma.project.findFirst({ where: { id, agencyId: user.agencyId } });
    if (!project) return reply.code(404).type("text/html").send(notFound(user));

    await prisma.recipient.deleteMany({ where: { id: rid, projectId: id } });
    return reply.redirect(`/projects/${id}`);
  });
}

/* ------------------------------------------------------------------ */

function scanButton(id: string, verified: boolean, running: boolean): string {
  if (running) return `<button class="btn" disabled style="opacity:.6">Taranıyor…</button>`;
  if (!verified) return `<span class="muted" style="font-size:13px">Doğrulama bekliyor</span>`;
  return `<form method="post" action="/projects/${id}/scan" style="display:inline">
    <button type="submit" class="btn">Şimdi tara</button></form>`;
}

function verificationCard(id: string, baseUrl: string, token: string): string {
  return `<div class="card" style="border-left:4px solid #ea580c;margin-bottom:20px">
    <strong>Alan adı sahipliğini doğrulayın</strong>
    <p class="muted" style="font-size:13px;margin:8px 0">
      Başkasının sitesini taramamak için, ${esc(baseUrl)} sitesinin sahibi olduğunuzu kanıtlayın.
      Sitenizin <code>&lt;head&gt;</code> bölümüne şu etiketi ekleyin:
    </p>
    <code style="display:block;background:#0f172a;color:#e2e8f0;padding:10px 12px;border-radius:6px;font-size:12px;overflow-x:auto">&lt;meta name="webqa-verification" content="${esc(token)}"&gt;</code>
    <form method="post" action="/projects/${id}/verify" style="margin-top:12px">
      <button type="submit" class="btn btn-sm">Doğrulamayı kontrol et</button>
    </form>
  </div>`;
}

function recipientList(recipients: Array<{ id: string; email: string; minSeverity: string; projectId: string }>): string {
  if (recipients.length === 0) return `<p class="muted" style="margin:0">Henüz alıcı yok. Alarm geldiğinde kimseye e-posta gitmez.</p>`;
  return recipients
    .map(
      (r) => `<div style="display:flex;justify-content:space-between;align-items:center;padding:6px 0;border-bottom:1px solid var(--line)">
        <span>${esc(r.email)} <span class="muted" style="font-size:12px">(${SEVERITY_LABELS[r.minSeverity as keyof typeof SEVERITY_LABELS] ?? r.minSeverity}+)</span></span>
        <form method="post" action="/projects/${r.projectId}/recipients/${r.id}/delete" style="display:inline">
          <button type="submit" class="link-btn" style="font-size:13px">kaldır</button>
        </form>
      </div>`,
    )
    .join("");
}

function categoryBars(scores: Record<string, number> | null): string {
  if (!scores) return "";
  const weak = Object.entries(scores)
    .filter(([, s]) => s < 100)
    .sort(([, a], [, b]) => a - b)
    .slice(0, 5);
  if (weak.length === 0) return "";
  return `<div style="margin-top:16px">${weak
    .map(([cat, s]) => {
      const color = s >= 75 ? "#16a34a" : s >= 50 ? "#ea580c" : "#dc2626";
      return `<div style="display:flex;align-items:center;gap:10px;margin-bottom:6px;font-size:13px">
        <span class="muted" style="flex:0 0 42%">${CATEGORY_LABELS[cat as keyof typeof CATEGORY_LABELS] ?? cat}</span>
        <span style="flex:1;height:6px;background:var(--line);border-radius:3px;overflow:hidden">
          <span style="display:block;height:100%;width:${s}%;background:${color}"></span></span>
        <span style="font-weight:600;width:28px;text-align:right">${s}</span>
      </div>`;
    })
    .join("")}</div>`;
}

function scheduleLabel(s: string | null): string {
  return { daily: "Günlük", weekly: "Haftalık", monthly: "Aylık" }[s ?? ""] ?? "Kapalı";
}

function statusLabel(s: string): string {
  return { QUEUED: "Kuyrukta", RUNNING: "Taranıyor", DONE: "Tamamlandı", FAILED: "Başarısız" }[s] ?? s;
}

function notFound(user: import("../../auth/session.js").SessionUser): string {
  return layout({
    title: "Bulunamadı",
    user,
    body: `<div class="empty"><h1>Bulunamadı</h1><a href="/dashboard" class="btn">Panele dön</a></div>`,
  });
}
