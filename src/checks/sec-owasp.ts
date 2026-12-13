import * as cheerio from "cheerio";
import type { Finding, PageCheck, PageContext, Severity, SiteCheck, SiteContext } from "../types.js";
import { findingFactory, sample, truncate } from "./helpers.js";
import { errorSignatures } from "./sec-errors.js";
import { findExposedSecrets } from "./security.js";
import { UNSAFE_LINK } from "../crawler/index.js";
import { cvss3BaseScore, ratingOf } from "../security/cvss.js";
import { KB } from "../security/remediation.js";
import { lookupOsv, worstScore } from "../security/osv.js";

/**
 * Seçili OWASP Top 10:2025 zayıflıkları (https://owasp.org/Top10/2025/).
 * Kuralların kategori ve CVSS eşlemesi: src/security/remediation.ts
 *
 *  PASİF:
 *   A02  Kaynak kodda sızmış anahtar
 *   A05  Dizin listeleme, geliştirici yorumları
 *   A03  Tedarik zinciri: zafiyetli istemci kütüphaneleri (jQuery, AngularJS, Bootstrap,
 *        Lodash). Açıklar ve CVSS puanları OSV.dev'den canlı alınır.
 *   A08  Üçüncü taraf script'lerde SRI (integrity) eksikliği
 *   A01  POST formlarında CSRF token eksikliği
 *  AKTİF (yalnızca yetkili hedef, bütçeli):
 *   A03  Yansıyan XSS — parametreye ZARARSIZ bir işaretçi etiket (<wqaXXXX>)
 *        konur, yanıtta kaçışsız dönüp dönmediğine bakılır. Script çalıştırılmaz.
 *   A03  SQL enjeksiyonu (hata tabanlı) — parametreye tek tırnak eklenir,
 *        veritabanı hata imzası aranır. Veri okuma/yazma denenmez.
 *   A01  Açık yönlendirme — redirect/next/url parametrelerine .invalid alan adı
 *   A05  Açıkta kalmış hassas dosya/dizin (/.env, /.git, /ftp, /backup.zip …)
 */

/* ---------------- Pasif sayfa kontrolü ---------------- */

export const owaspPageCheck: PageCheck = {
  id: "owasp-page",
  category: "owasp",
  async run(ctx: PageContext): Promise<Finding[]> {
    const out: Finding[] = [];
    const add = findingFactory("owasp", ctx.url);
    const $ = cheerio.load(ctx.html);

    const secrets = findExposedSecrets(ctx.html);
    if (secrets.length > 0) {
      out.push(add("exposed_secret", "blocker", { findings: secrets, note: "Sayfa kaynağında gizli anahtar görünüyor (değer maskelendi)" }));
    }

    if (/<title>\s*(Index of \/|listing directory)/i.test(ctx.html)) {
      out.push(add("directory_listing", "major", { note: "Sunucu dizin içeriğini listeliyor" }));
    }

    const comments = (ctx.html.match(/<!--([\s\S]*?)-->/g) ?? []).filter((c) =>
      /todo|fixme|hack|password|passwd|şifre|parola|api[_-]?key|secret|debug|admin/i.test(c),
    );
    if (comments.length > 0) {
      out.push(add("developer_comments_in_source", "minor", { count: comments.length, samples: sample(comments.map((c) => truncate(c, 100)), 3) }));
    }

    const origin = new URL(ctx.url).origin;
    const missingSri = $("script[src]")
      .filter((_, el) => !$(el).attr("integrity"))
      .map((_, el) => {
        try {
          return new URL($(el).attr("src") ?? "", ctx.url);
        } catch {
          return null;
        }
      })
      .get()
      .filter((u: URL | null): u is URL => !!u && u.origin !== origin)
      .map((u: URL) => u.toString());
    if (missingSri.length > 0) {
      out.push(add("third_party_script_without_sri", "minor", { scripts: sample(missingSri, 5), note: "Üçüncü taraf script'te Subresource Integrity yok — CDN ele geçirilirse kod değiştirilebilir" }));
    }

    const scriptSrcs = $("script[src]").map((_, el) => $(el).attr("src") ?? "").get();
    out.push(...(await libraryFindings(ctx.url, ctx.libraries, scriptSrcs)));

    const csrfLess = $("form")
      .filter((_, el) => ($(el).attr("method") ?? "get").toLowerCase() === "post")
      .filter((_, el) => $(el).find("input[type=hidden]").filter((__, h) => /csrf|xsrf|token|authenticity|nonce|__requestverification/i.test($(h).attr("name") ?? "")).length === 0)
      .map((_, el) => $(el).attr("action") ?? "(aynı sayfa)")
      .get();
    if (csrfLess.length > 0) {
      out.push(
        add("form_without_csrf_token", "minor", { forms: sample(csrfLess), note: "POST formunda CSRF token alanı görülmedi (SameSite çerezleri kısmi koruma sağlar)" }, { confidence: 0.6 }),
      );
    }

    return out;
  },
};

/* ---------------- Aktif site kontrolü ---------------- */

const REDIRECT_PARAM = /^(redirect|redirect_?uri|redirect_?url|return|return_?to|returnurl|next|url|to|goto|dest|destination|continue|target|r)$/i;

interface ParamTarget {
  url: string; // parametreli tam URL
  param: string;
  original: string;
}

export const owaspSiteCheck: SiteCheck = {
  id: "owasp-site",
  category: "owasp",
  async run(ctx: SiteContext): Promise<Finding[]> {
    const out: Finding[] = [];
    if (!ctx.active) return out;
    const prober = ctx.active;

    /* 1) Hassas dosya / dizin denemesi */
    for (const p of SENSITIVE) {
      const url = ctx.origin + p.path;
      const res = await prober.fetch("owasp/sensitive-path", url, `Hassas yol açıkta mı: ${p.path}`);
      if (!res) continue;
      if (p.rule === "missing_security_txt") {
        if (res.status >= 400) out.push(findingFactory("owasp", url)(p.rule, p.severity, { note: p.note }));
        continue;
      }
      if (res.status !== 200 || res.body.trim().length === 0) continue;
      if (p.expect && !p.expect.test(res.body)) continue;
      if (!p.expect && /<!doctype html|<html/i.test(res.body.slice(0, 500))) continue; // SPA'nın her yola döndüğü index
      out.push(findingFactory("owasp", url)(p.rule, p.severity, { status: res.status, preview: truncate(res.body.replace(/[A-Za-z0-9+/=]{24,}/g, "…"), 120), note: p.note }));
    }

    /* 2) Parametre hedeflerini topla */
    const targets = collectParamTargets(ctx).slice(0, 12);

    for (const t of targets) {
      const add = findingFactory("owasp", stripValue(t.url));
      const tag = `wqa${Math.random().toString(36).slice(2, 7)}`;

      // 2a) Açık yönlendirme
      if (REDIRECT_PARAM.test(t.param)) {
        const res = await prober.fetch("owasp/open-redirect", withParam(t.url, t.param, "https://wqa-redirect.invalid/"), `Açık yönlendirme: ${t.param}`);
        const loc = res?.headers.get("location") ?? "";
        if (res && res.status >= 300 && res.status < 400 && /^(https?:)?\/\/wqa-redirect\.invalid/i.test(loc)) {
          out.push(add("open_redirect", "major", { param: t.param, location: loc, note: "Parametre ile kullanıcı dış alan adına yönlendirilebiliyor (oltalama)" }));
        }
        continue;
      }

      // 2b) Temel çizgi (orijinal değer)
      const base = await prober.fetch("owasp/baseline", t.url, `Temel yanıt: ${t.param}`);
      if (!base) break;
      const baseSigs = new Set(errorSignatures(base.body));

      // 2c) Yansıyan XSS (zararsız işaretçi)
      const xss = await prober.fetch("owasp/reflected-xss", withParam(t.url, t.param, `${tag}"<${tag}>`), `Yansıyan XSS işaretçisi: ${t.param}`);
      if (xss && /html/i.test(xss.headers.get("content-type") ?? "") && xss.body.includes(`<${tag}>`)) {
        out.push(
          add("reflected_xss", "critical", { param: t.param, marker: `<${tag}>`, note: "Kullanıcı girdisi HTML yanıtına kaçışsız (escape edilmeden) yansıyor" }, { confidence: 0.8 }),
        );
      }

      // 2d) Hata tabanlı SQL enjeksiyonu: sırayla birkaç sözdizimi bozucu karakter
      //     dener; ilk hata imzasında durur. XSS işaretçisi de tırnak içerdiği
      //     için onun yanıtı da incelenir.
      let sqli = xss && errorSignatures(xss.body).some((x) => x.startsWith("SQL")) ? xss : null;
      for (const suffix of ["'", "')", "\"'", '"']) {
        if (sqli) break;
        const r = await prober.fetch("owasp/sqli-error", withParam(t.url, t.param, `${t.original}${suffix}`), `SQL hata imzası (${suffix}): ${t.param}`);
        if (!r) break;
        if (errorSignatures(r.body).some((x) => x.startsWith("SQL")) || suffix === '"') sqli = r;
      }
      if (sqli) {
        const sigs = errorSignatures(sqli.body).filter((s) => !baseSigs.has(s));
        const sqlSig = sigs.filter((s) => s.startsWith("SQL"));
        if (sqlSig.length > 0) {
          out.push(
            add("sql_injection_error_based", "blocker", { param: t.param, status: sqli.status, signatures: sqlSig, note: "Tek tırnak veritabanı hatasına yol açıyor — sorgu parametreli değil" }, { confidence: 0.85 }),
          );
        } else if (sqli.status >= 500 && base.status < 500) {
          out.push(add("input_causes_server_error", "minor", { param: t.param, baselineStatus: base.status, status: sqli.status }, { confidence: 0.5 }));
        }
        if (sigs.length > sqlSig.length) {
          out.push(findingFactory("errors", stripValue(t.url))("verbose_error_message", "major", { param: t.param, signatures: sigs.slice(0, 4), where: "beklenmeyen girdi yanıtı" }));
        }
      }
    }

    if (targets.length === 0) {
      out.push(findingFactory("owasp", ctx.origin)("no_injection_targets", "info", { note: "Parametre alan GET uç noktası bulunamadı; enjeksiyon testleri uygulanamadı" }));
    }

    return out;
  },
};

/* ------------------------------------------------------------------ */

const SENSITIVE: Array<{ path: string; rule: string; severity: Severity; note: string; expect?: RegExp }> = [
  { path: "/.env", rule: "exposed_env_file", severity: "blocker", note: "Ortam değişkenleri dosyası herkese açık", expect: /^[A-Z_]+=/m },
  { path: "/.git/HEAD", rule: "exposed_git_dir", severity: "blocker", note: "Git deposu web'den indirilebilir", expect: /^ref: refs\// },
  { path: "/backup.zip", rule: "exposed_backup", severity: "blocker", note: "Yedek dosyası indirilebilir", expect: /^PK/ },
  { path: "/phpinfo.php", rule: "exposed_phpinfo", severity: "critical", note: "phpinfo() sayfası yayında", expect: /phpinfo\(\)|PHP Version/ },
  { path: "/server-status", rule: "exposed_server_status", severity: "major", note: "Apache server-status açık", expect: /Apache Server Status/ },
  { path: "/ftp/", rule: "directory_listing", severity: "major", note: "Dizin listeleme açık", expect: /Index of \/|listing directory/i },
  { path: "/uploads/", rule: "directory_listing", severity: "major", note: "Dizin listeleme açık", expect: /Index of \/|listing directory/i },
  { path: "/backup/", rule: "directory_listing", severity: "major", note: "Dizin listeleme açık", expect: /Index of \/|listing directory/i },
  { path: "/actuator/env", rule: "exposed_actuator", severity: "critical", note: "Spring Boot actuator ortam bilgisi açık", expect: /propertySources|activeProfiles/ },
  { path: "/api-docs", rule: "exposed_api_docs", severity: "info", note: "API dokümantasyonu herkese açık (bilinçli olabilir)", expect: /swagger|openapi/i },
  { path: "/.well-known/security.txt", rule: "missing_security_txt", severity: "info", note: "Güvenlik bildirimi iletişim dosyası (RFC 9116) yok" },
];

function collectParamTargets(ctx: SiteContext): ParamTarget[] {
  const seen = new Set<string>();
  const out: ParamTarget[] = [];
  const push = (raw: string) => {
    let u: URL;
    try {
      u = new URL(raw);
    } catch {
      return;
    }
    if (!ctx.active?.inScope(u.toString())) return;
    if (/\/socket\.io\/|\/sockjs|\/_next\/|\/hot-update/.test(u.pathname)) return;
    // Durum değiştirebilecek uç noktalara (silme, çıkış, parola değiştirme) dokunma
    if (UNSAFE_LINK.test(u.pathname + u.search) || /password|passwd|pwd|change/i.test(u.search)) return;
    for (const [param, value] of u.searchParams) {
      if (/^(t|_|cb|v|ver|ts|timestamp|sid|eio|transport|nocache)$/i.test(param)) continue;
      const key = `${u.pathname}?${param}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({ url: u.toString(), param, original: value });
    }
  };
  for (const p of ctx.pageSummaries) {
    for (const r of p.apiRequests) if (r.method === "GET") push(r.url);
    push(p.url);
    for (const l of p.links) push(l.replace(/#.*$/, ""));
    for (const f of p.forms) {
      if (f.method !== "get" || f.passwordFields.length > 0 || !f.action) continue;
      try {
        const u = new URL(f.action);
        for (const name of f.fieldNames.slice(0, 3)) if (!u.searchParams.has(name)) u.searchParams.set(name, "test");
        push(u.toString());
      } catch {
        /* geçersiz action */
      }
    }
  }
  return out;
}

function withParam(url: string, param: string, value: string): string {
  const u = new URL(url);
  u.searchParams.set(param, value);
  return u.toString();
}

function stripValue(url: string): string {
  try {
    const u = new URL(url);
    return u.origin + u.pathname;
  } catch {
    return url;
  }
}

/* ---------------- A06: eski kütüphaneler ---------------- */

function cmp(a: string, b: string): number {
  const pa = a.split(/[.-]/).map((x) => Number.parseInt(x, 10) || 0);
  const pb = b.split(/[.-]/).map((x) => Number.parseInt(x, 10) || 0);
  for (let i = 0; i < 3; i++) {
    if ((pa[i] ?? 0) !== (pb[i] ?? 0)) return (pa[i] ?? 0) - (pb[i] ?? 0);
  }
  return 0;
}

/** Sayfada bulunan kütüphane adı → sürüm (çalışma anında okunan sürüm öncelikli). */
export function detectLibraries(detected: Array<{ name: string; version: string }>, scriptSrcs: string[]): Map<string, string> {
  const libs = new Map<string, string>();
  for (const d of detected) libs.set(d.name, d.version);
  for (const src of scriptSrcs) {
    const m = /jquery[-.@/]?(\d+\.\d+\.\d+)/i.exec(src);
    if (m && !libs.has("jquery")) libs.set("jquery", m[1]!);
    const b = /bootstrap[-.@/]?(\d+\.\d+\.\d+)/i.exec(src);
    if (b && !libs.has("bootstrap")) libs.set("bootstrap", b[1]!);
  }
  return libs;
}

/**
 * A03:2025 bulguları. Her kütüphane için önce OSV.dev sorgulanır:
 *  - OSV açık döndürürse: bulgu, tüm CVE/GHSA kimlikleri ve en yüksek CVSS ile.
 *  - OSV "açık yok" derse: bulgu yok.
 *  - OSV'ye ulaşılamazsa: aşağıdaki yerel yedek liste (outdatedLibraries).
 */
async function libraryFindings(
  pageUrl: string,
  detected: Array<{ name: string; version: string }>,
  scriptSrcs: string[],
): Promise<Finding[]> {
  const add = findingFactory("owasp", pageUrl);
  const out: Finding[] = [];
  const libs = detectLibraries(detected, scriptSrcs);
  const fallback = new Map(outdatedLibraries(detected, scriptSrcs).map((v) => [v.name, v]));

  for (const [name, version] of libs) {
    const osv = await lookupOsv(name, version);
    if (osv) {
      if (osv.vulns.length === 0) continue;
      const w = worstScore(osv);
      const cves = [...new Set(osv.vulns.flatMap((v) => v.cves))].sort();
      const f = add("vulnerable_js_library", "major", {
        library: name,
        version,
        source: "OSV.dev (GitHub Advisory Database)",
        vulnerabilityCount: osv.vulns.length,
        cves,
        worst: { id: osv.worst?.id, cves: osv.worst?.cves, cvss: w.score, vector: w.vector, summary: osv.worst?.summary },
        advisories: osv.vulns.slice(0, 10).map((v) => ({ id: v.id, cves: v.cves, cvss: v.cvss?.score ?? null, summary: v.summary, url: v.url })),
      });
      f.cvss = {
        score: w.score,
        vector: w.vector,
        rating: ratingOf(w.score),
        source: "osv",
        ids: [osv.worst?.id, ...(osv.worst?.cves ?? [])].filter((x): x is string => !!x),
      };
      out.push(f);
      continue;
    }
    const fb = fallback.get(name);
    if (!fb) continue;
    const kb = KB.vulnerable_js_library ? cvss3BaseScore(KB.vulnerable_js_library.cvss) : null;
    const f = add("vulnerable_js_library", fb.severity, { library: name, version, reason: fb.reason, source: "yerel yedek liste (OSV'ye ulaşılamadı)" });
    if (kb) f.cvss = { score: kb.score, vector: kb.vector, rating: kb.rating, source: "yerel-liste", ids: fb.reason.match(/CVE-\d{4}-\d+/g) ?? [] };
    out.push(f);
  }
  return out;
}

/** Yerel yedek liste: yalnızca OSV.dev'e ulaşılamadığında kullanılır. */
export function outdatedLibraries(
  detected: Array<{ name: string; version: string }>,
  scriptSrcs: string[],
): Array<{ name: string; version: string; severity: Severity; reason: string }> {
  const libs = detectLibraries(detected, scriptSrcs);
  const out: Array<{ name: string; version: string; severity: Severity; reason: string }> = [];
  for (const [name, version] of libs) {
    if (name === "jquery" && cmp(version, "3.5.0") < 0) out.push({ name, version, severity: "major", reason: "jQuery < 3.5.0: XSS açıkları (CVE-2020-11022, CVE-2020-11023)" });
    if (name === "angularjs") out.push({ name, version, severity: "major", reason: "AngularJS 1.x Aralık 2021'de destek dışı kaldı; yamalanmayan açıklar var" });
    if (name === "bootstrap" && (cmp(version, "3.4.1") < 0 || (version.startsWith("4.") && cmp(version, "4.3.1") < 0)))
      out.push({ name, version, severity: "minor", reason: "Bootstrap < 3.4.1 / 4.3.1: tooltip/data-template XSS (CVE-2019-8331)" });
    if (name === "lodash" && cmp(version, "4.17.21") < 0) out.push({ name, version, severity: "minor", reason: "Lodash < 4.17.21: prototype pollution / komut enjeksiyonu (CVE-2021-23337)" });
  }
  return out;
}
