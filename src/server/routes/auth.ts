import { randomBytes } from "node:crypto";
import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { hashPassword, validatePassword, verifyPassword } from "../../auth/password.js";
import { createSession, destroySession } from "../../auth/session.js";
import { prisma } from "../../db.js";
import { esc, layout } from "../views/layout.js";

const RegisterBody = z.object({
  agencyName: z.string().min(2).max(120),
  name: z.string().min(2).max(120),
  email: z.string().email(),
  password: z.string(),
});

const LoginBody = z.object({
  email: z.string().email(),
  password: z.string(),
  next: z.string().optional(),
});

export async function authRoutes(app: FastifyInstance): Promise<void> {
  /* --- Giriş sayfası --- */
  app.get("/login", async (req, reply) => {
    if (req.user) return reply.redirect("/dashboard");
    const next = (req.query as { next?: string }).next ?? "";
    return reply.type("text/html").send(loginPage({ next }));
  });

  app.post("/login", async (req, reply) => {
    const parsed = LoginBody.safeParse(req.body);
    if (!parsed.success) {
      return reply.type("text/html").send(loginPage({ error: "E-posta ve şifre gerekli" }));
    }
    const { email, password, next } = parsed.data;

    const user = await prisma.user.findUnique({ where: { email: email.toLowerCase() } });
    if (!user || !(await verifyPassword(password, user.passwordHash))) {
      return reply.type("text/html").send(loginPage({ email, error: "E-posta veya şifre hatalı" }));
    }

    await createSession(reply, user.id);
    await prisma.user.update({ where: { id: user.id }, data: { lastLoginAt: new Date() } });

    const dest = next && next.startsWith("/") ? next : "/dashboard";
    return reply.redirect(dest);
  });

  /* --- Kayıt sayfası (ilk kullanıcı = şirket sahibi) --- */
  app.get("/register", async (req, reply) => {
    if (req.user) return reply.redirect("/dashboard");
    return reply.type("text/html").send(registerPage({}));
  });

  app.post("/register", async (req, reply) => {
    const parsed = RegisterBody.safeParse(req.body);
    if (!parsed.success) {
      return reply.type("text/html").send(
        registerPage({ error: "Tüm alanları doldurun", values: req.body as Record<string, string> }),
      );
    }
    const { agencyName, name, email, password } = parsed.data;

    const pwError = validatePassword(password);
    if (pwError) {
      return reply.type("text/html").send(registerPage({ error: pwError, values: parsed.data }));
    }

    const existing = await prisma.user.findUnique({ where: { email: email.toLowerCase() } });
    if (existing) {
      return reply
        .type("text/html")
        .send(registerPage({ error: "Bu e-posta zaten kayıtlı", values: parsed.data }));
    }

    // Ajans + ilk kullanıcı (OWNER) tek işlemde
    const agency = await prisma.agency.create({
      data: {
        name: agencyName,
        email: email.toLowerCase(),
        apiKey: `wqa_${randomBytes(24).toString("hex")}`,
        users: {
          create: {
            name,
            email: email.toLowerCase(),
            passwordHash: await hashPassword(password),
            role: "OWNER",
          },
        },
      },
      include: { users: true },
    });

    await createSession(reply, agency.users[0]!.id);
    return reply.redirect("/dashboard");
  });

  /* --- Çıkış --- */
  app.post("/logout", async (req, reply) => {
    await destroySession(req, reply);
    return reply.redirect("/login");
  });
}

/* ------------------------------------------------------------------ */

function loginPage(o: { email?: string; error?: string; next?: string }): string {
  return layout({
    title: "Giriş",
    body: `<div class="auth-wrap">
      <div class="auth-card">
        <div class="auth-logo">Web QA</div>
        <p class="muted" style="text-align:center;margin-top:0">Hesabınıza giriş yapın</p>
        ${o.error ? `<div class="flash flash-error">${esc(o.error)}</div>` : ""}
        <form method="post" action="/login">
          <input type="hidden" name="next" value="${esc(o.next ?? "")}">
          <div class="field">
            <label>E-posta</label>
            <input type="email" name="email" required autofocus value="${esc(o.email ?? "")}">
          </div>
          <div class="field">
            <label>Şifre</label>
            <input type="password" name="password" required>
          </div>
          <button type="submit" class="btn" style="width:100%">Giriş yap</button>
        </form>
        <p class="muted" style="text-align:center;margin-bottom:0">
          Hesabınız yok mu? <a href="/register">Kayıt olun</a>
        </p>
      </div>
    </div>`,
  });
}

function registerPage(o: { error?: string; values?: Record<string, string> }): string {
  const v = o.values ?? {};
  return layout({
    title: "Kayıt",
    body: `<div class="auth-wrap">
      <div class="auth-card">
        <div class="auth-logo">Web QA</div>
        <p class="muted" style="text-align:center;margin-top:0">Şirket hesabınızı oluşturun</p>
        ${o.error ? `<div class="flash flash-error">${esc(o.error)}</div>` : ""}
        <form method="post" action="/register">
          <div class="field">
            <label>Şirket / Ajans adı</label>
            <input name="agencyName" required value="${esc(v.agencyName ?? "")}">
          </div>
          <div class="field">
            <label>Adınız</label>
            <input name="name" required value="${esc(v.name ?? "")}">
          </div>
          <div class="field">
            <label>E-posta</label>
            <input type="email" name="email" required value="${esc(v.email ?? "")}">
          </div>
          <div class="field">
            <label>Şifre</label>
            <input type="password" name="password" required>
            <p class="muted" style="font-size:12px;margin:6px 0 0">En az 8 karakter, harf ve rakam</p>
          </div>
          <button type="submit" class="btn" style="width:100%">Hesap oluştur</button>
        </form>
        <p class="muted" style="text-align:center;margin-bottom:0">
          Zaten hesabınız var mı? <a href="/login">Giriş yapın</a>
        </p>
      </div>
    </div>`,
  });
}
