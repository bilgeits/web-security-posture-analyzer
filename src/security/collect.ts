import * as cheerio from "cheerio";
import type { FormSummary, PageContext, PageSummary } from "../types.js";

/**
 * Sayfa kapanmadan önce güvenlik kontrollerinin ihtiyaç duyduğu PASİF
 * verileri toplar. Hiçbir ek istek atılmaz — tarayıcının sayfayı açarken
 * zaten gördüğü HTML, başlık ve ağ trafiği okunur.
 */
export function collectSecurityData(
  ctx: PageContext,
): Pick<PageSummary, "headers" | "setCookies" | "apiRequests" | "scripts" | "forms" | "libraries" | "textSample"> {
  const $ = cheerio.load(ctx.html);
  const pageOrigin = safeOrigin(ctx.url);

  const scripts = $("script[src]")
    .map((_, el) => {
      const src = absolute($(el).attr("src") ?? "", ctx.url);
      return {
        src,
        integrity: Boolean($(el).attr("integrity")),
        crossOrigin: safeOrigin(src) !== pageOrigin,
      };
    })
    .get()
    .filter((s) => s.src);

  const forms: FormSummary[] = [];
  $("form").each((_, el) => {
    forms.push(describeForm($, $(el), ctx.url));
  });
  // SPA'larda parola alanı <form> dışında olabilir → sayfa düzeyinde sahte form
  const orphanPasswords = $("input[type=password]").filter((_, el) => $(el).closest("form").length === 0);
  if (orphanPasswords.length > 0) {
    forms.push(describeForm($, $("body"), ctx.url, true));
  }

  const textSample = $("body").text().replace(/\s+/g, " ").trim().slice(0, 4000);

  return {
    headers: ctx.headers,
    setCookies: ctx.setCookies,
    apiRequests: ctx.apiRequests,
    scripts,
    forms,
    libraries: ctx.libraries,
    textSample,
  };
}

export function describeForm(
  $: cheerio.CheerioAPI,
  form: cheerio.Cheerio<any>,
  pageUrl: string,
  pseudo = false,
): FormSummary {
  const pw = form.find("input[type=password]");
  const passwordFields = pw
    .map((_, el) => {
      const e = $(el);
      const ml = e.attr("minlength");
      return {
        name: e.attr("name") || e.attr("id") || "(isimsiz)",
        minLength: ml ? Number.parseInt(ml, 10) : null,
        pattern: e.attr("pattern") ?? null,
        autocomplete: e.attr("autocomplete") ?? null,
      };
    })
    .get();

  const fieldNames = form
    .find("input:not([type=hidden]), textarea, select")
    .map((_, el) => $(el).attr("name") || $(el).attr("id") || $(el).attr("type") || "")
    .get()
    .filter(Boolean)
    .slice(0, 20);

  const text = (form.text() + " " + (form.attr("action") ?? "") + " " + (form.attr("id") ?? "") + " " + pageUrl).toLowerCase();
  let kind: FormSummary["kind"] = "other";
  if (passwordFields.length >= 2 || /regist|sign ?up|kay[ıi]t ol|üye ol|create account|hesap olu[şs]tur/.test(text)) {
    kind = /change|new.?password|yeni (şifre|parola)|değiştir/.test(text) ? "password_change" : "register";
  } else if (passwordFields.length === 1) {
    kind = "login";
  } else if (form.find("input[type=search], input[name=q], input[name=s], input[name=search]").length > 0) {
    kind = "search";
  }

  const hiddenNames = form
    .find("input[type=hidden]")
    .map((_, el) => ($(el).attr("name") ?? "").toLowerCase())
    .get();

  return {
    pageUrl,
    action: pseudo ? "" : absolute(form.attr("action") ?? "", pageUrl) || pageUrl,
    method: pseudo ? "post" : (form.attr("method") ?? "get").toLowerCase(),
    kind,
    passwordFields,
    hasCsrfToken: hiddenNames.some((n) => /csrf|xsrf|token|authenticity|nonce|__requestverification/.test(n)),
    hasCaptcha:
      form.find('[class*="captcha"], [id*="captcha"], .g-recaptcha, .h-captcha, [data-sitekey]').length > 0,
    hasOtpField:
      form.find('input[autocomplete="one-time-code"], input[name*="otp" i], input[name*="totp" i], input[name*="2fa" i]')
        .length > 0,
    fieldNames,
  };
}

function absolute(href: string, base: string): string {
  if (!href) return "";
  try {
    return new URL(href, base).toString();
  } catch {
    return "";
  }
}

function safeOrigin(u: string): string {
  try {
    return new URL(u).origin;
  } catch {
    return "";
  }
}
