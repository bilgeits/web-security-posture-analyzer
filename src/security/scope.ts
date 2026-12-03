import { isIP } from "node:net";

/**
 * YETKİ KAPSAMI (authorization scope)
 *
 * Bu araç yalnızca savunma amaçlıdır ve yalnızca yetkili hedeflerde aktif
 * test yapar. Aktif test = sitenin normal ziyaretçiye sunmadığı istekleri
 * göndermek (gizli dosya denemesi, başarısız giriş denemeleri, parametreye
 * zararsız işaretçi koymak vb.).
 *
 * Kural: aktif test için İKİ koşul birden sağlanmalı:
 *   1) Kullanıcı açıkça izin verdiğini beyan etmiş olmalı (allowIntrusive)
 *   2) Hedef ana makine kapsamda olmalı:
 *        - yerel / özel ağ / lab adresi  (localhost, 127.0.0.0/8, 10/8,
 *          172.16/12, 192.168/16, ::1, *.local, *.lab, *.test, *.localhost)
 *        - VEYA açıkça yetkilendirilmiş alan adı listesinde
 *          (CLI --scope, AUTHORIZED_TARGETS ortam değişkeni, platformda
 *          sahipliği doğrulanmış alan adı)
 */

const LAB_SUFFIXES = [".local", ".lab", ".test", ".localhost", ".internal", ".example"];

export function isLabHost(hostname: string): boolean {
  const host = hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (host === "localhost" || host === "host.docker.internal") return true;
  if (LAB_SUFFIXES.some((s) => host.endsWith(s))) return true;

  const ipType = isIP(host);
  if (ipType === 4) {
    const [a, b] = host.split(".").map(Number) as [number, number];
    if (a === 127 || a === 10) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    return false;
  }
  if (ipType === 6) {
    return host === "::1" || host.startsWith("fc") || host.startsWith("fd");
  }
  return false;
}

/** "ornek.com" kapsamdaysa "www.ornek.com" ve "app.ornek.com" de kapsamdadır. */
export function hostInList(hostname: string, list: string[]): boolean {
  const host = hostname.toLowerCase();
  return list
    .map((h) => h.trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, ""))
    .filter(Boolean)
    .some((h) => host === h || host.endsWith(`.${h}`));
}

export interface ScopeDecision {
  allowed: boolean;
  reason: string;
}

export function decideActiveScope(baseUrl: string, allowIntrusive: boolean, scope: string[] = []): ScopeDecision {
  if (!allowIntrusive) {
    return { allowed: false, reason: "Pasif mod: aktif testler için açık yetki beyanı verilmedi." };
  }
  let hostname: string;
  try {
    hostname = new URL(baseUrl).hostname;
  } catch {
    return { allowed: false, reason: "Geçersiz hedef adresi." };
  }
  const envScope = (process.env.AUTHORIZED_TARGETS ?? "").split(",");
  if (isLabHost(hostname)) {
    return { allowed: true, reason: `Lab/yerel hedef (${hostname}) — aktif testler yetkili.` };
  }
  if (hostInList(hostname, [...scope, ...envScope])) {
    return { allowed: true, reason: `${hostname} yetkilendirilmiş kapsam listesinde.` };
  }
  return {
    allowed: false,
    reason:
      `${hostname} yetkili kapsamda değil. Aktif testler yalnızca lab/yerel hedeflerde ` +
      `veya --scope / AUTHORIZED_TARGETS ile açıkça yetkilendirilmiş alan adlarında çalışır.`,
  };
}
