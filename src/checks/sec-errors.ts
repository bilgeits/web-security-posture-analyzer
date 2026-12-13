import type { Finding, PageCheck, PageContext, SiteCheck, SiteContext } from "../types.js";
import { findingFactory } from "./helpers.js";

/**
 * Genel (generic) hata mesajları — OWASP A10:2025 İstisnai Durumların Yanlış
 * Ele Alınması (CWE-209: hata mesajında hassas bilgi; 2021 karşılığı A05/A04).
 *
 *  PASİF : taranan sayfaların HTML'inde stack trace / debug sayfası / SQL hatası
 *  AKTİF : var olmayan bir yol ve bozuk kodlanmış bir parametre ile hata
 *          sayfasını tetikleyip içeriğini incelemek (2-3 istek)
 */

const SIGNATURES: Array<{ label: string; re: RegExp }> = [
  { label: "Node.js stack trace", re: /\bat [\w.<>$]+ \((\/|[A-Z]:\\)[^)]+:\d+:\d+\)/ },
  { label: "Node.js stack trace", re: /\n\s+at (Object|Module|Layer|Function|process)\.[\w<>]+/ },
  { label: "Python traceback", re: /Traceback \(most recent call last\)/ },
  { label: "Java exception", re: /(java|javax|org\.springframework)\.[\w.]+(Exception|Error)\b/ },
  { label: ".NET hata sayfası", re: /Server Error in '\/' Application|System\.[\w.]+Exception/ },
  { label: "PHP hatası", re: /(Fatal error|Parse error|Warning|Notice|Deprecated)<\/b>:|PHP (Fatal|Warning|Notice)/ },
  { label: "Django debug sayfası", re: /You're seeing this error because you have <code>DEBUG = True/ },
  { label: "Laravel/Whoops debug sayfası", re: /Whoops, looks like something went wrong|Illuminate\\[A-Z]/ },
  { label: "Rails hata sayfası", re: /ActionController::|ActiveRecord::\w+Error/ },
  { label: "Express hata yığını", re: /<pre>(Error|TypeError|URIError|SyntaxError):[^<]*<br> &nbsp; &nbsp;at / },
  { label: "SQL hata mesajı", re: /SQLITE_ERROR|SQL syntax.*MySQL|mysql_fetch|mysqli_|ORA-\d{5}|PG::SyntaxError|SQLSTATE\[|Unclosed quotation mark|unterminated quoted string|SequelizeDatabaseError|You have an error in your SQL syntax/i },
  { label: "Sunucu dosya yolu", re: /(\/var\/www\/|\/home\/\w+\/|\/usr\/src\/app\/|C:\\inetpub\\|C:\\Users\\)[\w./\\-]+/ },
];

export function errorSignatures(body: string): string[] {
  const out: string[] = [];
  for (const s of SIGNATURES) {
    const m = s.re.exec(body);
    if (m) out.push(`${s.label}: ${m[0].slice(0, 90)}`);
  }
  return out;
}

export const errorsPageCheck: PageCheck = {
  id: "errors-page",
  category: "errors",
  async run(ctx: PageContext): Promise<Finding[]> {
    const sigs = errorSignatures(ctx.html);
    if (sigs.length === 0) return [];
    return [
      findingFactory("errors", ctx.url)("verbose_error_message", ctx.status >= 500 ? "major" : "minor", {
        status: ctx.status,
        signatures: sigs.slice(0, 5),
        note: "Sayfada iç yapıyı ele veren hata ayrıntısı görünüyor",
      }),
    ];
  },
};

export const errorsSiteCheck: SiteCheck = {
  id: "errors-site",
  category: "errors",
  async run(ctx: SiteContext): Promise<Finding[]> {
    const out: Finding[] = [];
    if (!ctx.active) return out;
    const rand = Math.random().toString(36).slice(2, 8);
    const probes = [
      { url: `${ctx.origin}/wqa-not-found-${rand}`, purpose: "Var olmayan yol: 404 sayfası genel mi?" },
      { url: `${ctx.origin}/wqa-${rand}/%E0%A4%A`, purpose: "Bozuk URL kodlaması: hata sayfası ayrıntı veriyor mu?" },
      { url: `${ctx.origin}/?wqa=${encodeURIComponent("'\"<>{{")}`, purpose: "Beklenmeyen karakterler: hata sayfası ayrıntı veriyor mu?" },
    ];
    for (const p of probes) {
      const res = await ctx.active.fetch("errors/probe", p.url, p.purpose);
      if (!res) continue;
      const sigs = errorSignatures(res.body);
      const banner = /<address>[^<]*(Apache|nginx)\/[\d.]+[^<]*<\/address>|<center>nginx\/[\d.]+<\/center>/i.exec(res.body);
      if (sigs.length > 0) {
        out.push(
          findingFactory("errors", p.url)("verbose_error_message", "major", {
            status: res.status,
            signatures: sigs.slice(0, 5),
            note: "Hata yanıtı stack trace / iç yol / veritabanı hatası içeriyor",
          }),
        );
      } else if (banner) {
        out.push(findingFactory("errors", p.url)("default_error_page_version", "minor", { status: res.status, banner: banner[0].slice(0, 100) }));
      }
      if (p.url.includes("wqa-not-found") && res.status === 200 && !/not found|bulunamadı|404/i.test(res.body.slice(0, 5000))) {
        out.push(findingFactory("errors", p.url)("soft_404", "info", { note: "Var olmayan yol 200 döndürüyor (SPA olabilir)" }));
      }
    }
    return out;
  },
};
