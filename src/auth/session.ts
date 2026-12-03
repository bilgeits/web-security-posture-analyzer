import { randomBytes } from "node:crypto";
import type { FastifyReply, FastifyRequest } from "fastify";
import { prisma } from "../db.js";

const COOKIE_NAME = "webqa_session";
const SESSION_DAYS = 30;

export interface SessionUser {
  id: string;
  email: string;
  name: string;
  role: string;
  agencyId: string;
  agencyName: string;
}

declare module "fastify" {
  interface FastifyRequest {
    user?: SessionUser;
  }
}

/** Yeni oturum oluşturur ve çereze yazar. */
export async function createSession(reply: FastifyReply, userId: string): Promise<void> {
  const token = randomBytes(32).toString("hex");
  const expiresAt = new Date(Date.now() + SESSION_DAYS * 86_400_000);

  await prisma.session.create({ data: { token, userId, expiresAt } });

  reply.setCookie(COOKIE_NAME, token, {
    path: "/",
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    maxAge: SESSION_DAYS * 86_400,
  });
}

/** Çerezdeki oturumu siler. */
export async function destroySession(req: FastifyRequest, reply: FastifyReply): Promise<void> {
  const token = req.cookies[COOKIE_NAME];
  if (token) {
    await prisma.session.deleteMany({ where: { token } }).catch(() => {});
  }
  reply.clearCookie(COOKIE_NAME, { path: "/" });
}

/**
 * Oturumu çözer ve req.user'a yerleştirir. Bulamazsa sessizce geçer —
 * koruma requireUser ile yapılır. Süresi geçmiş oturumları temizler.
 */
export async function loadUser(req: FastifyRequest): Promise<void> {
  const token = req.cookies[COOKIE_NAME];
  if (!token) return;

  const session = await prisma.session.findUnique({
    where: { token },
    include: { user: { include: { agency: { select: { name: true } } } } },
  });

  if (!session) return;
  if (session.expiresAt < new Date()) {
    await prisma.session.delete({ where: { id: session.id } }).catch(() => {});
    return;
  }

  req.user = {
    id: session.user.id,
    email: session.user.email,
    name: session.user.name,
    role: session.user.role,
    agencyId: session.user.agencyId,
    agencyName: session.user.agency.name,
  };
}

/** Sayfa/route koruması — giriş yoksa login'e yönlendirir (HTML) veya 401 (API). */
export function requireUser(redirectTo = "/login") {
  return async (req: FastifyRequest, reply: FastifyReply): Promise<void> => {
    if (req.user) return;

    const wantsJson =
      req.headers.accept?.includes("application/json") || req.url.startsWith("/api/");
    if (wantsJson) {
      return reply.code(401).send({ error: "Giriş gerekli" });
    }
    return reply.redirect(`${redirectTo}?next=${encodeURIComponent(req.url)}`);
  };
}

/** Süresi geçmiş oturumları toplu temizler (zamanlanmış görev çağırır). */
export async function pruneSessions(): Promise<number> {
  const result = await prisma.session.deleteMany({ where: { expiresAt: { lt: new Date() } } });
  return result.count;
}
