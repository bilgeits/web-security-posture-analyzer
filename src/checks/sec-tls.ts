import { goesThroughProxy } from "../util/egress.js";
import { readFileSync } from "node:fs";
import type { Finding, PageCheck, PageContext, ScanOptions, SiteCheck, SiteContext } from "../types.js";
import { config } from "../config.js";
import { findingFactory, sample } from "./helpers.js";

/**
 * HTTPS / TLS kontrolleri — OWASP A04:2025 Kriptografik Hatalar
 * (2021 karşılığı A02). Kural bazında kategori ve CVSS: src/security/remediation.ts
 *
 * Hepsi PASİF: siteye normal bir tarayıcının yaptığı bağlantılar kurulur,
 * sertifika ve el sıkışma bilgisi okunur.
 */

/* ---------------- Sayfa seviyesi: karışık içerik ---------------- */

export const tlsPageCheck: PageCheck = {
  id: "tls-page",
  category: "tls",
  async run(ctx: PageContext): Promise<Finding[]> {
    const add = findingFactory("tls", ctx.url);
    if (!ctx.url.startsWith("https://")) return [];
    const mixed = await ctx.page
      .evaluate(() => {
        const found: string[] = [];
        const check = (u: string | null) => {
          if (u?.startsWith("http://")) found.push(u.slice(0, 120));
        };
        document.querySelectorAll("img[src],script[src],iframe[src]").forEach((e) => check(e.getAttribute("src")));
        document.querySelectorAll("link[href][rel=stylesheet]").forEach((e) => check(e.getAttribute("href")));
        document.querySelectorAll("form[action]").forEach((e) => check(e.getAttribute("action")));
        return found.slice(0, 10);
      })
      .catch(() => [] as string[]);
    if (mixed.length === 0) return [];
    const active = mixed.some((u) => /\.js(\?|$)/.test(u));
    return [
      add("mixed_content", active ? "critical" : "major", {
        count: mixed.length,
        samples: sample(mixed),
        note: "HTTPS sayfada HTTP üzerinden yüklenen kaynak/form hedefi var",
      }),
    ];
  },
};

/* ---------------- Site seviyesi ---------------- */

export const tlsSiteCheck: SiteCheck = {
  id: "tls-site",
  category: "tls",
  async run(ctx: SiteContext, opts: ScanOptions): Promise<Finding[]> {
    const out: Finding[] = [];
    const add = findingFactory("tls", ctx.origin);
    const isHttps = ctx.origin.startsWith("https://");

    if (!isHttps) {
      out.push(
        add("site_not_https", "blocker", {
          origin: ctx.origin,
          note: "Uygulama şifresiz HTTP üzerinden sunuluyor; oturum çerezleri ve parolalar ağda açık metin gider",
        }),
      );
      // Giriş formu HTTP üzerinden mi?
      const loginOverHttp = ctx.pageSummaries.flatMap((p) => p.forms).filter((f) => f.passwordFields.length > 0);
      if (loginOverHttp.length > 0) {
        out.push(
          add("credentials_over_http", "blocker", {
            pages: sample(loginOverHttp.map((f) => f.pageUrl)),
            note: "Parola alanı içeren form şifresiz bağlantı üzerinden sunuluyor",
          }),
        );
      }
      return out;
    }

    /* Vekil TLS'i yeniden sonlandırıyorsa sertifika/protokol hedefe ait olmaz */
    if (goesThroughProxy(ctx.origin)) {
      out.push(
        add("tls_measurement_unavailable", "info", {
          note:
            "Tarama bir HTTPS vekili üzerinden yapıldı; vekil TLS'i yeniden sonlandırdığı için sertifika, " +
            "protokol sürümü ve HTTP→HTTPS yönlendirmesi ölçülemedi (TLS-02/03 TEST EDİLMEDİ). HSTS başlığı yine de değerlendirildi.",
        }),
      );
    } else {
    /* 1) HTTP → HTTPS yönlendirmesi */
    const httpUrl = ctx.origin.replace("https://", "http://");
    try {
      const res = await fetch(httpUrl, {
        redirect: "manual",
        headers: { "User-Agent": config.USER_AGENT },
        signal: AbortSignal.timeout(10_000),
      });
      const location = res.headers.get("location") ?? "";
      if (res.status === 200) {
        out.push(add("http_serves_content", "critical", { url: httpUrl, note: "HTTP isteği HTTPS'e yönlendirilmiyor" }));
      } else if (res.status >= 300 && res.status < 400 && !location.startsWith("https://")) {
        out.push(add("http_redirect_not_https", "major", { status: res.status, location }));
      }
    } catch {
      /* HTTP portu kapalı: en güvenli durum */
    }

    /* 2) Sertifika + protokol */
    const info = await inspectTls(ctx.origin, opts.caFile);
    if (info) {
      out.push(
        add("tls_configuration", "info", {
          protocol: info.protocol,
          cipher: info.cipher,
          issuer: info.issuer,
          validTo: info.validTo,
          daysLeft: info.daysLeft,
          trusted: info.authorized,
        }),
      );
      if (!info.authorized) {
        out.push(
          add("tls_cert_untrusted", "critical", {
            error: info.authorizationError,
            note: "Sertifika tarayıcılar tarafından güvenilir değil (kendinden imzalı, süresi dolmuş veya ad uyuşmazlığı)",
          }),
        );
      }
      if (info.daysLeft < 30) {
        out.push(
          add("ssl_expiring_soon", info.daysLeft < 7 ? "blocker" : "critical", {
            daysLeft: info.daysLeft,
            validTo: info.validTo,
          }),
        );
      }
      if (info.protocol && /TLSv1(\.1)?$/.test(info.protocol)) {
        out.push(add("tls_weak_protocol_negotiated", "major", { protocol: info.protocol }));
      }
    }

    /* 3) Eski protokol desteği (TLS 1.0 / 1.1) */
    const legacy = await acceptsLegacyTls(ctx.origin);
    if (legacy.length > 0) {
      out.push(
        add("tls_legacy_protocol", "major", {
          accepted: legacy,
          note: "Sunucu kullanımdan kaldırılmış TLS sürümlerini kabul ediyor (RFC 8996)",
        }),
      );
    }

    }

    /* 4) HSTS kalitesi */
    const hsts = ctx.pageSummaries[0]?.headers["strict-transport-security"];
    if (!hsts) {
      out.push(add("missing_hsts", "major", { note: "Strict-Transport-Security başlığı yok — SSL stripping saldırısına açık" }));
    } else {
      const maxAge = Number(/max-age=(\d+)/i.exec(hsts)?.[1] ?? 0);
      if (maxAge < 15_552_000) {
        out.push(add("weak_hsts", "minor", { value: hsts, note: "max-age 180 günden (15552000 sn) kısa" }));
      }
      if (!/includesubdomains/i.test(hsts)) {
        out.push(add("hsts_without_subdomains", "info", { value: hsts }));
      }
    }

    return out;
  },
};

/* ------------------------------------------------------------------ */

interface TlsInfo {
  protocol: string | null;
  cipher: string | null;
  authorized: boolean;
  authorizationError: string | null;
  issuer: string;
  validTo: string;
  daysLeft: number;
}

export async function inspectTls(origin: string, caFile?: string): Promise<TlsInfo | null> {
  const { hostname, port } = new URL(origin);
  const tls = await import("node:tls");
  let ca: string[] | undefined;
  if (caFile) {
    try {
      ca = [...tls.rootCertificates, readFileSync(caFile, "utf8")];
    } catch {
      ca = undefined;
    }
  }
  return new Promise((resolve) => {
    const socket = tls.connect(
      {
        host: hostname,
        port: port ? Number(port) : 443,
        servername: isIpLike(hostname) ? undefined : hostname,
        rejectUnauthorized: false,
        ca,
        timeout: 10_000,
      },
      () => {
        const cert = socket.getPeerCertificate();
        const validTo = cert?.valid_to ? new Date(cert.valid_to) : new Date(0);
        const org = cert?.issuer?.O ?? cert?.issuer?.CN;
        resolve({
          protocol: socket.getProtocol(),
          cipher: socket.getCipher()?.name ?? null,
          authorized: socket.authorized,
          authorizationError: socket.authorizationError ? String(socket.authorizationError) : null,
          issuer: Array.isArray(org) ? org.join(", ") : (org ?? "bilinmiyor"),
          validTo: validTo.toISOString().slice(0, 10),
          daysLeft: Math.floor((validTo.getTime() - Date.now()) / 86_400_000),
        });
        socket.destroy();
      },
    );
    socket.on("error", () => resolve(null));
    socket.on("timeout", () => {
      socket.destroy();
      resolve(null);
    });
  });
}

/**
 * TLS 1.0/1.1 ile el sıkışmayı dener. Not: istemci tarafı OpenSSL bu
 * sürümleri derleme zamanında kapatmışsa test "desteklenmiyor" der —
 * bu bir yanlış negatif olabilir (rapordaki kısıtlamalar bölümüne bakın).
 */
async function acceptsLegacyTls(origin: string): Promise<string[]> {
  const { hostname, port } = new URL(origin);
  const tls = await import("node:tls");
  const accepted: string[] = [];
  for (const version of ["TLSv1", "TLSv1.1"] as const) {
    const ok = await new Promise<boolean>((resolve) => {
      try {
        const socket = tls.connect(
          {
            host: hostname,
            port: port ? Number(port) : 443,
            servername: isIpLike(hostname) ? undefined : hostname,
            rejectUnauthorized: false,
            minVersion: version,
            maxVersion: version,
            ciphers: "DEFAULT@SECLEVEL=0",
            timeout: 6_000,
          },
          () => {
            resolve(socket.getProtocol() === version);
            socket.destroy();
          },
        );
        socket.on("error", () => resolve(false));
        socket.on("timeout", () => {
          socket.destroy();
          resolve(false);
        });
      } catch {
        resolve(false);
      }
    });
    if (ok) accepted.push(version);
  }
  return accepted;
}

function isIpLike(h: string): boolean {
  return /^[\d.]+$/.test(h) || h.includes(":");
}
