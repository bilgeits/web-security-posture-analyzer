import type { FastifyInstance } from "fastify";
import { displayTitle } from "../../alerts/evaluate.js";
import { prisma } from "../../db.js";
import { SEVERITY_LABELS } from "../../scoring.js";
import { requireUser } from "../../auth/session.js";
import { esc, layout, severityColor, timeAgo } from "../views/layout.js";

export async function alertRoutes(app: FastifyInstance): Promise<void> {
  app.addHook("preHandler", requireUser());

  /* --- Navbar rozeti için açık alarm sayısı (JSON) --- */
  app.get("/api/alerts/count", async (req) => {
    const open = await prisma.alert.count({
      where: { project: { agencyId: req.user!.agencyId }, status: { in: ["NEW", "NOTIFIED"] } },
    });
    return { open };
  });

  /* --- Alarm gelen kutusu --- */
  app.get("/alerts", async (req, reply) => {
    const user = req.user!;
    const filter = (req.query as { status?: string }).status ?? "open";

    const statusFilter =
      filter === "resolved"
        ? { in: ["RESOLVED" as const] }
        : filter === "all"
          ? undefined
          : { in: ["NEW" as const, "NOTIFIED" as const] };

    const alerts = await prisma.alert.findMany({
      where: {
        project: { agencyId: user.agencyId },
        ...(statusFilter ? { status: statusFilter } : {}),
      },
      orderBy: { createdAt: "desc" },
      take: 100,
      include: {
        project: { select: { id: true, name: true, baseUrl: true } },
        emails: { select: { to: true, status: true } },
      },
    });

    const tab = (id: string, label: string) =>
      `<a href="/alerts?status=${id}" class="btn btn-sm ${filter === id ? "" : "btn-ghost"}">${label}</a>`;

    const rows = alerts
      .map((a) => {
        const sentCount = a.emails.filter((e) => e.status === "sent").length;
        return `<div class="card" style="border-left:4px solid ${severityColor(a.severity)};margin-bottom:12px">
          <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:12px">
            <div style="min-width:0">
              <div style="display:flex;align-items:center;gap:8px;margin-bottom:4px">
                <span class="pill" style="background:${severityColor(a.severity)}">${SEVERITY_LABELS[a.severity as keyof typeof SEVERITY_LABELS] ?? a.severity}</span>
                <strong>${esc(displayTitle(a))}</strong>
                ${a.status === "RESOLVED" ? `<span class="pill" style="background:#16a34a">Çözüldü</span>` : ""}
              </div>
              <p class="muted" style="font-size:13px;margin:0">
                <a href="/projects/${a.project.id}">${esc(a.project.name)}</a> ·
                ${a.findingCount} sayfa · ${timeAgo(a.createdAt)} ·
                ${sentCount > 0 ? `${sentCount} kişiye e-posta gönderildi` : "e-posta gönderilmedi"}
              </p>
            </div>
            ${
              a.status === "NEW" || a.status === "NOTIFIED"
                ? `<form method="post" action="/alerts/${a.id}/ack" style="flex-shrink:0">
                    <button type="submit" class="btn btn-ghost btn-sm">Gördüm</button></form>`
                : ""
            }
          </div>
          <details style="margin-top:10px">
            <summary class="muted" style="font-size:13px;cursor:pointer">Detay</summary>
            <p style="white-space:pre-wrap;font-size:13px;margin:8px 0 0">${esc(a.summary)}</p>
          </details>
        </div>`;
      })
      .join("");

    return reply.type("text/html").send(
      layout({
        title: "Alarmlar",
        user,
        active: "alerts",
        body: `
        <div class="page-head">
          <h1>Alarmlar</h1>
          <div style="display:flex;gap:6px">
            ${tab("open", "Açık")} ${tab("resolved", "Çözülen")} ${tab("all", "Tümü")}
          </div>
        </div>
        ${
          alerts.length === 0
            ? `<div class="card empty">${filter === "open" ? "Açık alarm yok. Her şey yolunda." : "Kayıt yok."}</div>`
            : rows
        }`,
      }),
    );
  });

  /* --- Alarmı "gördüm" işaretle --- */
  app.post("/alerts/:id/ack", async (req, reply) => {
    const user = req.user!;
    const { id } = req.params as { id: string };
    await prisma.alert.updateMany({
      where: { id, project: { agencyId: user.agencyId } },
      data: { status: "ACKNOWLEDGED", acknowledgedAt: new Date(), acknowledgedBy: user.email },
    });
    return reply.redirect("/alerts");
  });
}
