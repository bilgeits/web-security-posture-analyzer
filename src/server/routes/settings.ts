import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { prisma } from "../../db.js";
import { activeEmailDriver } from "../../email/sender.js";
import { requireUser } from "../../auth/session.js";
import { esc, layout } from "../views/layout.js";

export async function settingsRoutes(app: FastifyInstance): Promise<void> {
  app.addHook("preHandler", requireUser());

  app.get("/settings", async (req, reply) => {
    const user = req.user!;
    const agency = await prisma.agency.findUniqueOrThrow({
      where: { id: user.agencyId },
      include: { _count: { select: { projects: true, users: true } } },
    });

    const flash = (req.query as { msg?: string }).msg;
    const driver = activeEmailDriver();
    const driverLabel =
      driver === "log"
        ? "Log modu (e-posta gerçekten gönderilmiyor — RESEND_API_KEY veya SMTP_* ayarlayın)"
        : driver === "resend"
          ? "Resend (aktif)"
          : "SMTP (aktif)";

    return reply.type("text/html").send(
      layout({
        title: "Ayarlar",
        user,
        active: "settings",
        body: `
        <div class="page-head"><h1>Ayarlar</h1></div>
        ${flash ? `<div class="flash flash-ok">${esc(flash)}</div>` : ""}

        <div class="grid" style="grid-template-columns:1fr 1fr;align-items:start">
          <div>
            <h2 style="margin-top:0">Marka (white-label rapor)</h2>
            <div class="card">
              <form method="post" action="/settings/brand">
                <div class="field"><label>Şirket / Ajans adı</label><input name="name" value="${esc(agency.name)}" required></div>
                <div class="field"><label>Logo URL</label><input name="logoUrl" value="${esc(agency.logoUrl ?? "")}" placeholder="https://..."></div>
                <div class="field"><label>Marka rengi</label>
                  <input name="brandHex" type="text" value="${esc(agency.brandHex)}" pattern="#[0-9a-fA-F]{6}" placeholder="#2563eb">
                </div>
                <div class="field"><label>Web sitesi</label><input name="website" value="${esc(agency.website ?? "")}"></div>
                <button type="submit" class="btn">Kaydet</button>
              </form>
            </div>
          </div>

          <div>
            <h2 style="margin-top:0">Hesap</h2>
            <div class="card">
              <table>
                <tr><td class="muted">Plan</td><td style="text-align:right">${esc(agency.plan)}</td></tr>
                <tr><td class="muted">Site limiti</td><td style="text-align:right">${agency._count.projects} / ${agency.maxSites}</td></tr>
                <tr><td class="muted">Aylık tarama</td><td style="text-align:right">${agency.maxScansPerMonth}</td></tr>
                <tr><td class="muted">Kullanıcı</td><td style="text-align:right">${agency._count.users}</td></tr>
                <tr><td class="muted">E-posta gönderimi</td><td style="text-align:right;font-size:12px">${esc(driverLabel)}</td></tr>
              </table>
            </div>

            <h2>API anahtarı</h2>
            <div class="card">
              <p class="muted" style="font-size:13px;margin-top:0">Entegrasyonlar için. Gizli tutun.</p>
              <code style="display:block;background:#0f172a;color:#e2e8f0;padding:10px 12px;border-radius:6px;font-size:12px;overflow-x:auto;word-break:break-all">${esc(agency.apiKey)}</code>
              <form method="post" action="/settings/rotate-key" style="margin-top:12px"
                onsubmit="return confirm('Eski anahtar geçersiz olacak. Emin misiniz?')">
                <button type="submit" class="btn btn-ghost btn-sm">Anahtarı yenile</button>
              </form>
            </div>
          </div>
        </div>`,
      }),
    );
  });

  app.post("/settings/brand", async (req, reply) => {
    const user = req.user!;
    const body = z
      .object({
        name: z.string().min(1).max(120),
        logoUrl: z.string().url().optional().or(z.literal("")),
        brandHex: z
          .string()
          .regex(/^#[0-9a-fA-F]{6}$/)
          .optional()
          .or(z.literal("")),
        website: z.string().optional(),
      })
      .parse(req.body);

    await prisma.agency.update({
      where: { id: user.agencyId },
      data: {
        name: body.name,
        logoUrl: body.logoUrl || null,
        brandHex: body.brandHex || "#2563eb",
        website: body.website || null,
      },
    });
    return reply.redirect("/settings?msg=" + encodeURIComponent("Marka ayarları kaydedildi"));
  });

  app.post("/settings/rotate-key", async (req, reply) => {
    const { randomBytes } = await import("node:crypto");
    await prisma.agency.update({
      where: { id: req.user!.agencyId },
      data: { apiKey: `wqa_${randomBytes(24).toString("hex")}` },
    });
    return reply.redirect("/settings?msg=" + encodeURIComponent("API anahtarı yenilendi"));
  });
}
