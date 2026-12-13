import type { Finding, Severity, SiteCheck, SiteContext } from "../types.js";
import { findingFactory, sample } from "./helpers.js";

/**
 * HTTP güvenlik başlıkları — OWASP A02:2025 Güvenlik Yanlış Yapılandırması
 * (CSP/XFO/nosniff gibi koruma mekanizması eksikleri CWE-693 üzerinden A06:2025).
 * Kural bazında kategori ve CVSS: src/security/remediation.ts
 *
 * Pasif kısım: taranan sayfaların yanıt başlıkları okunur.
 * Aktif kısım (yalnızca yetkili hedefte): CORS politikası sahte bir Origin
 * ile tek istek gönderilerek test edilir.
 */

const REQUIRED: Array<{ name: string; rule: string; severity: Severity; note: string; alt?: (h: Record<string, string>) => boolean }> = [
  {
    name: "content-security-policy",
    rule: "missing_csp",
    severity: "major",
    note: "Content-Security-Policy yok — XSS etkisini sınırlayan ikinci savunma katmanı eksik",
  },
  {
    name: "x-frame-options",
    rule: "missing_frame_protection",
    severity: "major",
    note: "Sayfa başka sitelerde iframe içine gömülebilir (clickjacking)",
    alt: (h) => /frame-ancestors/i.test(h["content-security-policy"] ?? ""),
  },
  {
    name: "x-content-type-options",
    rule: "missing_nosniff",
    severity: "minor",
    note: "X-Content-Type-Options: nosniff yok — MIME türü tahmini saldırılarına açık",
  },
  {
    name: "referrer-policy",
    rule: "missing_referrer_policy",
    severity: "minor",
    note: "Referrer-Policy yok — URL'deki token/parametreler üçüncü taraflara sızabilir",
  },
  {
    name: "permissions-policy",
    rule: "missing_permissions_policy",
    severity: "info",
    note: "Permissions-Policy yok — kamera/mikrofon/konum gibi API'ler kısıtlanmamış",
  },
];

export const headersSiteCheck: SiteCheck = {
  id: "headers",
  category: "headers",
  async run(ctx: SiteContext): Promise<Finding[]> {
    const out: Finding[] = [];
    const first = ctx.pageSummaries[0];
    if (!first) return out;
    const add = findingFactory("headers", first.url);
    const h = first.headers;

    for (const r of REQUIRED) {
      if (!h[r.name] && !(r.alt?.(h) ?? false)) out.push(add(r.rule, r.severity, { header: r.name, note: r.note }));
    }

    /* CSP kalitesi */
    const csp = h["content-security-policy"];
    if (csp) {
      const issues = analyzeCsp(csp);
      if (issues.length > 0) out.push(add("weak_csp", "minor", { csp: csp.slice(0, 300), issues }));
    } else if (h["content-security-policy-report-only"]) {
      out.push(add("csp_report_only", "minor", { note: "CSP yalnızca rapor modunda — engelleme yapmıyor" }));
    }

    /* Sürüm bilgisi sızıntısı */
    for (const key of ["server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"]) {
      const v = h[key];
      if (!v) continue;
      if (key === "x-powered-by" || /\d+(\.\d+)+/.test(v)) {
        out.push(
          add("version_disclosure", "minor", {
            header: key,
            value: v.slice(0, 80),
            note: "Sunucu/çerçeve bilgisi yayınlanıyor — saldırgan bilinen açıkları hedefleyebilir (OWASP A06)",
          }),
        );
      }
    }

    /* Sayfalar arası tutarlılık: bazı sayfalarda başlık eksik mi? */
    const htmlPages = ctx.pageSummaries.filter((p) => p.status < 400);
    const inconsistent = htmlPages.filter((p) => !p.headers["content-security-policy"] && csp);
    if (inconsistent.length > 0) {
      out.push(add("inconsistent_security_headers", "minor", { pages: sample(inconsistent.map((p) => p.url)) }));
    }

    /* Auth sayfalarında önbellek kontrolü */
    for (const p of ctx.pageSummaries.filter((s) => s.forms.some((f) => f.passwordFields.length > 0))) {
      const cc = p.headers["cache-control"] ?? "";
      if (!/no-store/i.test(cc)) {
        out.push(
          findingFactory("headers", p.url)("auth_page_cacheable", "minor", {
            cacheControl: cc || "(yok)",
            note: "Giriş sayfası Cache-Control: no-store göndermiyor — paylaşılan bilgisayarda önbellekte kalabilir",
          }),
        );
      }
    }

    /* Pasif CORS gözlemi */
    if (h["access-control-allow-origin"] === "*" && /true/i.test(h["access-control-allow-credentials"] ?? "")) {
      out.push(add("cors_wildcard_with_credentials", "major", { note: "ACAO: * ile ACAC: true birlikte" }));
    }

    /* --- AKTİF: CORS yansıtma testi --- */
    if (ctx.active) {
      const targets = new Set<string>([ctx.origin + "/"]);
      for (const p of ctx.pageSummaries) {
        for (const r of p.apiRequests) if (r.method === "GET" && targets.size < 4) targets.add(stripQuery(r.url));
      }
      const evil = "https://wqa-cors-probe.invalid";
      for (const url of targets) {
        const res = await ctx.active.fetch("headers/cors", url, "CORS: sahte Origin yansıtılıyor mu?", {
          headers: { Origin: evil },
        });
        if (!res) continue;
        const acao = res.headers.get("access-control-allow-origin");
        const acac = res.headers.get("access-control-allow-credentials");
        if (acao === evil) {
          out.push(
            findingFactory("headers", url)("cors_origin_reflected", acac === "true" ? "critical" : "major", {
              sentOrigin: evil,
              acao,
              acac,
              note: "Sunucu herhangi bir Origin'i izinli olarak yansıtıyor; kötü niyetli site kullanıcı adına veri okuyabilir",
            }),
          );
        } else if (acao === "*") {
          out.push(findingFactory("headers", url)("cors_wildcard", "minor", { acao, note: "Tüm kökenlere açık CORS" }));
        }
      }
    }

    return out;
  },
};

export function analyzeCsp(csp: string): string[] {
  const issues: string[] = [];
  const directives = new Map<string, string>();
  for (const part of csp.split(";")) {
    const [name, ...vals] = part.trim().split(/\s+/);
    if (name) directives.set(name.toLowerCase(), vals.join(" "));
  }
  const script = directives.get("script-src") ?? directives.get("default-src") ?? "";
  if (!directives.has("script-src") && !directives.has("default-src")) issues.push("script-src/default-src tanımlı değil");
  if (/'unsafe-inline'/.test(script) && !/'nonce-|'sha(256|384|512)-|'strict-dynamic'/.test(script))
    issues.push("script-src 'unsafe-inline' içeriyor");
  if (/'unsafe-eval'/.test(script)) issues.push("script-src 'unsafe-eval' içeriyor");
  if (/(^|\s)(\*|https?:|data:)(\s|$)/.test(script)) issues.push("script-src joker/şema kaynağı içeriyor (*, https:, data:)");
  if (!directives.has("object-src") && !/'none'/.test(directives.get("default-src") ?? "")) issues.push("object-src 'none' yok");
  if (!directives.has("base-uri")) issues.push("base-uri tanımlı değil");
  return issues;
}

function stripQuery(u: string): string {
  try {
    const x = new URL(u);
    x.search = "";
    return x.toString();
  } catch {
    return u;
  }
}
