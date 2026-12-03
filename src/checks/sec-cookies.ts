import { config } from "../config.js";
import type { Finding, ScanOptions, SiteCheck, SiteContext } from "../types.js";
import { findingFactory, sample } from "./helpers.js";

/**
 * Çerez bayrakları — OWASP A05 / A07.
 *
 * Tamamen pasif: sayfalar yüklenirken sunucunun gönderdiği Set-Cookie
 * başlıkları okunur. Oturum çerezleri (isimden tahmin) daha ağır puanlanır.
 */

const SESSION_NAME = /sess|sid|auth|token|jwt|login|remember|connect\.sid|phpsessid|jsessionid|asp\.net_sessionid|laravel_session|csrf|xsrf/i;

export interface ParsedCookie {
  name: string;
  secure: boolean;
  httpOnly: boolean;
  sameSite: string | null;
  expires: string | null;
  maxAge: number | null;
  domain: string | null;
  path: string | null;
}

export function parseSetCookie(raw: string): ParsedCookie | null {
  const parts = raw.split(";").map((p) => p.trim());
  const first = parts.shift();
  if (!first || !first.includes("=")) return null;
  const name = first.slice(0, first.indexOf("=")).trim();
  const attrs = new Map<string, string>();
  for (const p of parts) {
    const i = p.indexOf("=");
    attrs.set((i === -1 ? p : p.slice(0, i)).toLowerCase(), i === -1 ? "" : p.slice(i + 1));
  }
  return {
    name,
    secure: attrs.has("secure"),
    httpOnly: attrs.has("httponly"),
    sameSite: attrs.get("samesite") ?? null,
    expires: attrs.get("expires") ?? null,
    maxAge: attrs.has("max-age") ? Number(attrs.get("max-age")) : null,
    domain: attrs.get("domain") ?? null,
    path: attrs.get("path") ?? null,
  };
}

export const cookiesSiteCheck: SiteCheck = {
  id: "cookies",
  category: "cookies",
  async run(ctx: SiteContext, opts: ScanOptions): Promise<Finding[]> {
    const out: Finding[] = [];
    const add = findingFactory("cookies", ctx.origin);
    const isHttps = ctx.origin.startsWith("https://");

    // İsim başına son görülen çerez
    const cookies = new Map<string, ParsedCookie & { seenAt: string }>();
    for (const p of ctx.pageSummaries) {
      for (const sc of p.setCookies) {
        const c = parseSetCookie(sc.raw);
        if (c) cookies.set(c.name, { ...c, seenAt: sc.url });
      }
    }

    // Oturumsuz (anonim) ilk ziyarette sunucunun ayarladığı çerezler — pasif GET
    const anonUrls = new Set<string>([ctx.origin + "/"]);
    if (opts.loginUrl) anonUrls.add(opts.loginUrl.replace(/#.*$/, ""));
    for (const p of ctx.pageSummaries) if (p.forms.some((f) => f.passwordFields.length > 0)) anonUrls.add(p.url);
    for (const u of [...anonUrls].slice(0, 4)) {
      try {
        const res = await fetch(u, { redirect: "manual", headers: { "User-Agent": config.USER_AGENT }, signal: AbortSignal.timeout(10_000) });
        for (const raw of res.headers.getSetCookie()) {
          const c = parseSetCookie(raw);
          if (c && !cookies.has(c.name)) cookies.set(c.name, { ...c, seenAt: u });
        }
      } catch {
        /* erişilemedi */
      }
    }

    if (cookies.size === 0) {
      out.push(add("no_cookies_observed", "info", { note: "Taranan sayfalarda sunucu çerez ayarlamadı (giriş sonrası çerezler test edilemedi)" }));
      return out;
    }

    const list = [...cookies.values()];
    out.push(
      add("cookie_inventory", "info", {
        cookies: list.map((c) => ({
          name: c.name,
          secure: c.secure,
          httpOnly: c.httpOnly,
          sameSite: c.sameSite ?? "(yok)",
          session: SESSION_NAME.test(c.name),
        })),
      }),
    );

    const noSecure = list.filter((c) => !c.secure);
    const noHttpOnly = list.filter((c) => !c.httpOnly && SESSION_NAME.test(c.name) && !/csrf|xsrf/i.test(c.name));
    const noSameSite = list.filter((c) => !c.sameSite);
    const noneInsecure = list.filter((c) => c.sameSite?.toLowerCase() === "none" && !c.secure);

    if (noSecure.length > 0) {
      const sessionish = noSecure.some((c) => SESSION_NAME.test(c.name));
      out.push(
        add("cookie_missing_secure", sessionish ? "major" : "minor", {
          cookies: sample(noSecure.map((c) => c.name), 10),
          note: isHttps
            ? "Secure bayrağı yok — çerez şifresiz HTTP bağlantısında da gönderilebilir"
            : "Site HTTP üzerinden çalıştığı için Secure bayrağı kullanılamıyor; önce HTTPS gerekli",
        }),
      );
    }
    if (noHttpOnly.length > 0) {
      out.push(
        add("cookie_missing_httponly", "major", {
          cookies: sample(noHttpOnly.map((c) => c.name), 10),
          note: "Oturum çerezi JavaScript ile okunabilir — XSS durumunda oturum çalınabilir",
        }),
      );
    }
    if (noSameSite.length > 0) {
      out.push(
        add("cookie_missing_samesite", "minor", {
          cookies: sample(noSameSite.map((c) => c.name), 10),
          note: "SameSite özniteliği yok — CSRF'e karşı tarayıcı korumasına güveniliyor (varsayılan Lax)",
        }),
      );
    }
    if (noneInsecure.length > 0) {
      out.push(add("cookie_samesite_none_insecure", "major", { cookies: noneInsecure.map((c) => c.name) }));
    }

    return out;
  },
};
