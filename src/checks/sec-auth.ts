import type { Page } from "playwright";
import { newBrowserContext } from "../browser.js";
import { config } from "../config.js";
import { logger } from "../logger.js";
import type { Finding, FormSummary, ScanOptions, SiteCheck, SiteContext } from "../types.js";
import { findingFactory, sample, truncate } from "./helpers.js";
import { errorSignatures } from "./sec-errors.js";

/**
 * Kimlik doğrulama kontrolleri — OWASP A07:2021 Tanımlama ve Kimlik
 * Doğrulama Hataları.
 *
 *  PASİF  : giriş/kayıt formu keşfi, MFA izleri, istemci tarafı parola kuralları
 *  AKTİF  : (yalnızca yetkili hedefte)
 *           - kayıt formunda zayıf parola denemesi (FORM GÖNDERİLMEZ, sadece
 *             doğrulama mesajı okunur)
 *           - var olmayan kullanıcıyla N adet başarısız giriş → rate limiting
 *           - hata mesajının genel olup olmadığı (kullanıcı numaralandırma)
 *
 * Giriş denemelerinde kullanılan kullanıcı adı her zaman RASTGELE ve var
 * olmayan bir değerdir (wqa-probe-xxxx@invalid.example). Gerçek bir hesabı
 * kilitleme riski yoktur. --known-user verilirse yalnızca BİR deneme o
 * kullanıcıyla yapılır.
 */

const MFA_PATTERN =
  /two[- ]?factor|2fa|multi[- ]?factor|\bmfa\b|authenticator|one[- ]time (code|password)|\btotp\b|webauthn|passkey|security key|iki (adımlı|aşamalı|faktörlü)|doğrulama kodu|tek kullanımlık/i;

const ENUMERATION_PATTERN =
  /(user|account|e-?mail|username)[^.]{0,30}(not found|does ?n[o']t exist|not registered|unknown|no such)|no (account|user) (found|with)|(wrong|incorrect|invalid) password|password (is )?(wrong|incorrect)|kullanıcı (bulunamadı|yok|mevcut değil)|böyle bir (kullanıcı|hesap)|kayıtlı değil|(şifre|parola) (yanlış|hatalı)|yanlış (şifre|parola)/i;

const THROTTLE_PATTERN =
  /too many|try again (later|in)|rate limit|temporarily (locked|blocked)|account (is )?locked|locked out|captcha|çok fazla|daha sonra tekrar|kilitlendi|geçici olarak/i;

const LOGIN_LINK = /log-?in|sign-?in|giri[sş]|oturum|account\/login|auth/i;
const REGISTER_LINK = /regist|sign-?up|kay[ıi]t|uye-?ol|üye/i;

const COMMON_LOGIN_PATHS = ["/login", "/signin", "/user/login", "/account/login", "/auth/login", "/login.php", "/#/login"];
const COMMON_REGISTER_PATHS = ["/register", "/signup", "/user/register", "/account/register", "/#/register"];

export const authSiteCheck: SiteCheck = {
  id: "auth",
  category: "auth",
  async run(ctx: SiteContext, opts: ScanOptions): Promise<Finding[]> {
    const out: Finding[] = [];
    const add = findingFactory("auth", ctx.origin);
    const allForms = ctx.pageSummaries.flatMap((p) => p.forms);

    /* ---------- 1) Giriş ve kayıt sayfalarını bul ---------- */
    const loginUrl =
      opts.loginUrl ??
      allForms.find((f) => f.kind === "login")?.pageUrl ??
      (await discover(ctx, LOGIN_LINK, ctx.active ? COMMON_LOGIN_PATHS : [], "password"));
    const registerUrl =
      opts.registerUrl ??
      allForms.find((f) => f.kind === "register")?.pageUrl ??
      (await discover(ctx, REGISTER_LINK, ctx.active ? COMMON_REGISTER_PATHS : [], "register"));

    /* ---------- 2) MFA izleri (pasif) ---------- */
    const mfa = await detectMfa(ctx, loginUrl);
    if (mfa.length > 0) {
      out.push(add("mfa_indicators_found", "info", { indicators: sample(mfa, 6), note: "MFA desteğine işaret eden izler bulundu" }));
    } else if (loginUrl) {
      out.push(
        add(
          "mfa_not_detected",
          "major",
          {
            loginUrl,
            note:
              "Giriş akışında ve herkese açık sayfalarda çok faktörlü kimlik doğrulama (MFA/2FA) izine rastlanmadı. " +
              "Oturum açıldıktan sonraki ayarlar dışarıdan görülemediği için manuel doğrulama gerekir.",
          },
          { confidence: 0.6 },
        ),
      );
    }

    if (!loginUrl) {
      out.push(add("login_form_not_found", "info", { note: "Giriş formu bulunamadı — kimlik doğrulama testleri uygulanamadı" }));
    }

    /* ---------- 3) Parola politikası ---------- */
    const regForm = allForms.find((f) => f.kind === "register");
    if (registerUrl) {
      out.push(...(await checkPasswordPolicy(ctx, registerUrl, regForm)));
    } else {
      out.push(add("registration_form_not_found", "info", { note: "Kayıt formu bulunamadı — parola politikası dışarıdan doğrulanamadı" }));
    }

    /* ---------- 4) AKTİF: rate limiting + genel hata mesajı ---------- */
    if (loginUrl && ctx.active) {
      out.push(...(await probeLogin(ctx, loginUrl, opts)));
    }

    /* ---------- 5) Pasif form hijyeni ---------- */
    for (const f of allForms.filter((x) => x.kind === "login" || x.kind === "register")) {
      if (f.method === "get" && f.passwordFields.length > 0) {
        out.push(
          findingFactory("auth", f.pageUrl)("password_form_uses_get", "critical", {
            action: f.action,
            note: "Parola GET ile gönderiliyor — URL'de, sunucu loglarında ve tarayıcı geçmişinde kalır",
          }),
        );
      }
      if (f.action.startsWith("http://") && ctx.origin.startsWith("https://")) {
        out.push(findingFactory("auth", f.pageUrl)("credentials_over_http", "blocker", { action: f.action }));
      }
    }

    return out;
  },
};

/* ------------------------------------------------------------------ */
/* Keşif                                                               */
/* ------------------------------------------------------------------ */

/**
 * Sitede yayınlanmış bir bağlantıdan giriş/kayıt sayfasını bulur (pasif).
 * Aktif modda yaygın yolları da dener.
 */
async function discover(
  ctx: SiteContext,
  linkPattern: RegExp,
  extraPaths: string[],
  want: "password" | "register",
): Promise<string | undefined> {
  const linked = new Set<string>();
  for (const p of ctx.pageSummaries) {
    for (const l of p.links) {
      try {
        const u = new URL(l);
        if (u.origin !== ctx.origin) continue;
        if (linkPattern.test(u.pathname + u.hash)) linked.add(u.toString());
      } catch {
        /* geçersiz */
      }
    }
  }
  const candidates = [...linked].slice(0, 3);
  for (const path of extraPaths) candidates.push(ctx.origin + path);

  const bctx = await newBrowserContext(ctx.browser, {}, { anonymous: true });
  try {
    for (const url of candidates) {
      const isLinked = linked.has(url);
      if (!isLinked && ctx.active && !(await ctx.active.reserve("auth/discover", "GET", url, "Giriş/kayıt sayfası keşfi"))) break;
      const page = await bctx.newPage();
      try {
        await page.goto(url, { waitUntil: "domcontentloaded", timeout: config.PAGE_TIMEOUT_MS });
        const ok = await page
          .waitForSelector("input[type=password]", { timeout: 6_000 })
          .then(() => true)
          .catch(() => false);
        if (!ok) continue;
        const count = await page.locator("input[type=password]").count();
        const text = (await page.innerText("body").catch(() => "")).toLowerCase();
        // URL'e değil sayfa içeriğine bak: SPA yönlendirmeleri URL'de "register" bırakabilir
        const isRegister = count >= 2 || /\b(register|sign up|create (an )?account)\b|kayıt ol|üye ol/.test(text.slice(0, 1500));
        if (want === "register" ? isRegister : !isRegister || count === 1) return page.url();
      } catch {
        /* sayfa yok */
      } finally {
        await page.close().catch(() => {});
      }
    }
  } finally {
    await bctx.close().catch(() => {});
  }
  return undefined;
}

/* ------------------------------------------------------------------ */
/* MFA                                                                 */
/* ------------------------------------------------------------------ */

async function detectMfa(ctx: SiteContext, loginUrl?: string): Promise<string[]> {
  const hits = new Set<string>();
  for (const p of ctx.pageSummaries) {
    const m = MFA_PATTERN.exec(p.textSample);
    if (m) hits.add(`metin: "${m[0]}" (${p.url})`);
    if (p.forms.some((f) => f.hasOtpField)) hits.add(`OTP alanı (${p.url})`);
  }
  if (loginUrl) {
    const bctx = await newBrowserContext(ctx.browser, {}, { anonymous: true });
    try {
      const page = await bctx.newPage();
      await page.goto(loginUrl, { waitUntil: "networkidle", timeout: config.PAGE_TIMEOUT_MS }).catch(() => {});
      const text = await page.innerText("body").catch(() => "");
      const m = MFA_PATTERN.exec(text);
      if (m) hits.add(`giriş sayfası metni: "${m[0]}"`);
      if (await page.locator('input[autocomplete="one-time-code"]').count().catch(() => 0)) hits.add("giriş sayfasında one-time-code alanı");
    } finally {
      await bctx.close().catch(() => {});
    }
  }
  // Tarayıcının zaten indirdiği aynı-site JS paketlerinde MFA akışı var mı? (SPA'lar)
  const scripts = [...new Set(ctx.pageSummaries.flatMap((p) => p.scripts).filter((s) => !s.crossOrigin).map((s) => s.src))].slice(0, 6);
  for (const src of scripts) {
    try {
      const res = await fetch(src, { headers: { "User-Agent": config.USER_AGENT }, signal: AbortSignal.timeout(10_000) });
      if (!res.ok) continue;
      const js = (await res.text()).slice(0, 5_000_000);
      const m = /two-?factor|totp|2fa|authenticator|webauthn/i.exec(js);
      if (m) hits.add(`JS paketi (${src.split("/").pop()}): "${m[0]}"`);
    } catch {
      /* yok say */
    }
  }
  return [...hits];
}

/* ------------------------------------------------------------------ */
/* Parola politikası                                                   */
/* ------------------------------------------------------------------ */

async function checkPasswordPolicy(ctx: SiteContext, registerUrl: string, form?: FormSummary): Promise<Finding[]> {
  const out: Finding[] = [];
  const add = findingFactory("auth", registerUrl);

  const bctx = await newBrowserContext(ctx.browser, {}, { anonymous: true });
  try {
    const page = await bctx.newPage();
    await page.goto(registerUrl, { waitUntil: "networkidle", timeout: config.PAGE_TIMEOUT_MS }).catch(() => {});
    await dismissOverlays(page);
    const pw = page.locator("input[type=password]");
    if ((await pw.count().catch(() => 0)) === 0) return out;

    const attrs = await pw.first().evaluate((el) => {
      const i = el as HTMLInputElement;
      return { minLength: i.minLength > 0 ? i.minLength : null, pattern: i.pattern || null };
    });
    const bodyText = await page.innerText("body").catch(() => "");
    const stated = /(at least|minimum|min\.?|en az)\s*(\d+)\s*(characters|chars|karakter)/i.exec(bodyText);

    let observedMin: number | null = attrs.minLength ?? (stated ? Number(stated[2]) : null);
    const evidence: Record<string, unknown> = {
      registerUrl,
      htmlMinLength: attrs.minLength ?? form?.passwordFields[0]?.minLength ?? null,
      htmlPattern: attrs.pattern,
      statedPolicy: stated?.[0] ?? null,
    };

    /* AKTİF (yetkili hedef): zayıf parolayı yaz, doğrulama mesajını oku. Form GÖNDERİLMEZ. */
    if (ctx.active && (await ctx.active.reserve("auth/password-policy", "TYPE", registerUrl, "Kayıt formuna zayıf parola yazıp istemci doğrulamasını okuma (gönderim yok)"))) {
      const results: Record<string, { rejected: boolean; message: string }> = {};
      for (const candidate of ["abc", "12345", "password"]) {
        results[candidate] = await tryPasswordValue(page, candidate);
      }
      evidence.clientValidation = results;
      const lenMsg = Object.values(results)
        .map((r) => /(\d+)\s*(?:-|–|to|ile)?\s*\d*\s*(characters|chars|karakter)/i.exec(r.message))
        .find(Boolean);
      if (!observedMin && lenMsg) observedMin = Number(lenMsg[1]);
      if (!results.abc?.rejected) {
        out.push(
          add("weak_password_accepted_client", "major", { ...evidence, note: "3 karakterlik parola istemci tarafında reddedilmedi (sunucu tarafı ayrıca doğrulanmalı)" }, { confidence: 0.7 }),
        );
      }
      if (!results.password?.rejected) {
        out.push(
          add("common_password_not_blocked", "minor", { ...evidence, note: "'password' gibi yaygın bir parola istemci tarafında engellenmedi (NIST SP 800-63B: yaygın parolalar reddedilmeli)" }, { confidence: 0.6 }),
        );
      }
    }

    evidence.observedMinLength = observedMin;
    if (observedMin !== null && observedMin < 8) {
      out.push(add("weak_password_min_length", "major", { ...evidence, note: `Minimum parola uzunluğu ${observedMin}; en az 8 (tercihen 12+) olmalı` }));
    } else if (observedMin === null && !ctx.active) {
      out.push(
        add("password_policy_not_visible", "minor", { ...evidence, note: "Kayıt formunda görünür bir parola kuralı (minlength, açıklama) yok" }, { confidence: 0.5 }),
      );
    } else {
      out.push(add("password_policy_observed", "info", evidence));
    }
  } catch (err) {
    logger.debug({ err: String(err) }, "parola politikası kontrolü başarısız");
  } finally {
    await bctx.close().catch(() => {});
  }
  return out;
}

async function tryPasswordValue(page: Page, value: string): Promise<{ rejected: boolean; message: string }> {
  const fields = page.locator("input[type=password]");
  const n = await fields.count();
  for (let i = 0; i < n; i++) {
    await fields.nth(i).fill(value).catch(() => {});
    await fields.nth(i).blur().catch(() => {});
  }
  await page.waitForTimeout(400);
  return fields.first().evaluate((el) => {
    const input = el as HTMLInputElement;
    // Yalnızca ALAN düzeyindeki hata durumuna bakılır. Formun gönder düğmesinin
    // pasif olması diğer boş alanlardan kaynaklanabilir, bu yüzden sayılmaz.
    const field =
      input.closest("mat-form-field") ?? input.closest(".form-group, .field, .input-group") ?? input.parentElement?.parentElement ?? null;
    const errorSel = 'mat-error, .mat-error, .mat-mdc-form-field-error, .invalid-feedback, .field-error, .error-message, [role=alert]';
    const scope = field ?? document;
    const messages = Array.from(scope.querySelectorAll<HTMLElement>(errorSel))
      .filter((e) => e.offsetParent !== null && (e.innerText ?? "").trim().length > 0)
      .map((e) => e.innerText.trim());
    const invalid =
      !input.checkValidity() ||
      input.getAttribute("aria-invalid") === "true" ||
      (input.classList.contains("ng-invalid") && input.classList.contains("ng-touched"));
    return {
      rejected: invalid || messages.length > 0,
      message: messages.join(" | ").slice(0, 300),
    };
  });
}

/* ------------------------------------------------------------------ */
/* Aktif giriş testleri: rate limiting + genel hata mesajı             */
/* ------------------------------------------------------------------ */

interface AttemptResult {
  n: number;
  message: string;
  statuses: number[];
  throttled: boolean;
  throttleSignal?: string;
  bodySnippets: string[];
}

async function probeLogin(ctx: SiteContext, loginUrl: string, opts: ScanOptions): Promise<Finding[]> {
  const out: Finding[] = [];
  const add = findingFactory("auth", loginUrl);
  const maxAttempts = Math.min(Math.max(opts.rateLimitAttempts ?? 8, 3), 20);
  const rand = () => Math.random().toString(36).slice(2, 8);

  const bctx = await newBrowserContext(ctx.browser, {}, { anonymous: true });
  const attempts: AttemptResult[] = [];
  const started = Date.now();
  try {
    const page = await bctx.newPage();
    await page.goto(loginUrl, { waitUntil: "networkidle", timeout: config.PAGE_TIMEOUT_MS }).catch(() => {});
    await dismissOverlays(page);

    const attempt = async (n: number, user: string): Promise<AttemptResult | null> => {
      if (!(await ctx.active!.reserve("auth/login-probe", "POST", loginUrl, `Başarısız giriş denemesi #${n} (kullanıcı: ${user})`))) return null;
      // SPA'larda giriş sayfası her denemeden sonra yerinde kalır; klasik
      // formlarda sayfa yenilenir. Her iki durumda da alanları yeniden bul.
      if (!(await page.locator("input[type=password]").count().catch(() => 0))) {
        await page.goto(loginUrl, { waitUntil: "networkidle", timeout: config.PAGE_TIMEOUT_MS }).catch(() => {});
        await dismissOverlays(page);
      }
      const before = await visibleLines(page);
      const statuses: number[] = [];
      const bodies: string[] = [];
      let throttleSignal: string | undefined;
      const onResponse = async (res: import("playwright").Response) => {
        const req = res.request();
        if (req.method() === "GET" && req.resourceType() !== "document") return;
        if (!ctx.active!.inScope(res.url())) return;
        statuses.push(res.status());
        const h = res.headers();
        if (res.status() === 429) throttleSignal = "HTTP 429";
        else if (h["retry-after"]) throttleSignal = `Retry-After: ${h["retry-after"]}`;
        else if (Object.keys(h).some((k) => /^(x-)?ratelimit-remaining$/.test(k)) && Number(h["ratelimit-remaining"] ?? h["x-ratelimit-remaining"]) === 0)
          throttleSignal = "RateLimit-Remaining: 0";
        if (res.status() >= 400) {
          const b = await res.text().catch(() => "");
          if (b) bodies.push(b.slice(0, 2000));
        }
      };
      page.on("response", onResponse);
      try {
        await markLoginElements(page);
        const pw = page.locator("[data-wqa-pass]").first();
        await page.locator("[data-wqa-user]").first().fill(user, { timeout: 5_000 }).catch(() => {});
        await pw.fill(`Wqa!probe-${rand()}`, { timeout: 5_000 }).catch(() => {});
        await page.waitForTimeout(150);
        const submit = page.locator("[data-wqa-submit]").first();
        if (await submit.count()) {
          await submit.evaluate((b) => (b as HTMLElement).click()).catch(() => {});
        } else {
          await pw.press("Enter").catch(() => {});
        }
        await page.waitForLoadState("networkidle", { timeout: 5_000 }).catch(() => {});
        await page.waitForTimeout(700);
      } finally {
        page.off("response", onResponse);
      }
      const after = await visibleLines(page);
      const newLines = after.filter((l) => !before.includes(l));
      const message = truncate(newLines.join(" | ") || (await errorText(page)), 240);
      if (!throttleSignal && THROTTLE_PATTERN.test(message)) throttleSignal = `mesaj: "${truncate(message, 80)}"`;
      if (!throttleSignal && (await page.locator('.g-recaptcha, .h-captcha, iframe[src*="captcha"]').count().catch(() => 0)))
        throttleSignal = "CAPTCHA belirdi";
      return { n, message, statuses, throttled: Boolean(throttleSignal), throttleSignal, bodySnippets: bodies };
    };

    for (let i = 1; i <= maxAttempts; i++) {
      const r = await attempt(i, `wqa-probe-${rand()}@invalid.example`);
      if (!r) break;
      attempts.push(r);
      if (r.throttled) break;
    }

    /* Genel hata mesajı: var olan kullanıcı + yanlış parola ile karşılaştır */
    let knownResult: AttemptResult | null = null;
    if (opts.knownUser && !attempts.some((a) => a.throttled)) {
      knownResult = await attempt(attempts.length + 1, opts.knownUser);
    }

    const elapsed = Math.round((Date.now() - started) / 1000);
    const throttled = attempts.find((a) => a.throttled);
    const first = attempts[0];

    if (attempts.length === 0) return out;

    if (throttled) {
      out.push(
        add("login_rate_limit_detected", "info", {
          afterAttempts: throttled.n,
          signal: throttled.throttleSignal,
          note: "Başarısız giriş denemeleri sonrası sınırlama/kilitleme gözlendi",
        }),
      );
    } else {
      out.push(
        add(
          "no_login_rate_limiting",
          "major",
          {
            attempts: attempts.length,
            seconds: elapsed,
            statuses: [...new Set(attempts.flatMap((a) => a.statuses))],
            note: `${attempts.length} başarısız giriş denemesinde (${elapsed} sn) HTTP 429, Retry-After, kilitleme mesajı veya CAPTCHA görülmedi — kaba kuvvet / credential stuffing'e açık`,
          },
          { confidence: 0.8 },
        ),
      );
    }

    const messages = attempts.map((a) => a.message).filter(Boolean);
    // "Kullanıcı adı VEYA parola hatalı" genel mesajdır; numaralandırma sayılmaz
    const GENERIC = /(kullanıcı adı|e-?posta|username|e-?mail|login)[^.]{0,25}\b(veya|ya da|or|and\/or)\b[^.]{0,25}(parola|şifre|password)/i;
    if (first && ENUMERATION_PATTERN.test(first.message) && !GENERIC.test(first.message)) {
      out.push(
        add("login_error_reveals_account", "major", {
          message: first.message,
          note: "Hata mesajı hangi bilginin (kullanıcı adı mı parola mı) yanlış olduğunu söylüyor — kullanıcı numaralandırma",
        }),
      );
    } else if (first && knownResult) {
      const norm = (s: string) => s.toLowerCase().replace(/\s+/g, " ").trim();
      const statusA = first.statuses.join(",");
      const statusB = knownResult.statuses.join(",");
      if (norm(first.message) !== norm(knownResult.message) || statusA !== statusB) {
        out.push(
          add("user_enumeration_login", "major", {
            unknownUser: { message: first.message, statuses: first.statuses },
            knownUser: { message: knownResult.message, statuses: knownResult.statuses },
            note: "Var olan ve olmayan kullanıcı için farklı yanıt dönüyor",
          }),
        );
      } else {
        out.push(add("generic_login_error", "info", { message: first.message, comparedWithKnownUser: true }));
      }
    } else if (first) {
      out.push(add("generic_login_error", "info", { message: first.message || "(görünür mesaj yok)", comparedWithKnownUser: false }));
    }

    /* Giriş yanıtında ayrıntılı hata (stack trace, SQL hatası) var mı? */
    const leaks = [...new Set(attempts.concat(knownResult ?? []).flatMap((a) => a.bodySnippets.concat(a.message)).flatMap(errorSignatures))];
    if (leaks.length > 0) {
      out.push(
        findingFactory("errors", loginUrl)("verbose_error_message", "major", {
          where: "giriş isteği yanıtı",
          signatures: leaks.slice(0, 5),
        }),
      );
    }

    if (messages.length === 0) logger.debug({ loginUrl }, "giriş denemelerinde görünür mesaj yakalanamadı");
  } catch (err) {
    logger.warn({ err: String(err) }, "giriş testi başarısız");
  } finally {
    await bctx.close().catch(() => {});
  }
  return out;
}

/**
 * Giriş formunun kullanıcı adı, parola ve gönder öğelerini işaretler.
 * Sayfadaki ilk metin kutusu (ör. arama çubuğu) yerine parola alanına
 * en yakın, ondan ÖNCE gelen e-posta/metin alanı seçilir.
 */
async function markLoginElements(page: Page): Promise<void> {
  await page
    .evaluate(() => {
      document.querySelectorAll("[data-wqa-user],[data-wqa-pass],[data-wqa-submit]").forEach((e) => {
        e.removeAttribute("data-wqa-user");
        e.removeAttribute("data-wqa-pass");
        e.removeAttribute("data-wqa-submit");
      });
      const visible = (e: Element) => (e as HTMLElement).offsetParent !== null;
      const pw = Array.from(document.querySelectorAll<HTMLInputElement>("input[type=password]")).find(visible);
      if (!pw) return;
      pw.setAttribute("data-wqa-pass", "1");
      const root = pw.closest("form") ?? document;
      const inputs = Array.from(root.querySelectorAll<HTMLInputElement>("input"));
      const idx = inputs.indexOf(pw);
      const user = inputs
        .slice(0, idx)
        .reverse()
        .find((i) => visible(i) && ["text", "email", "tel", ""].includes(i.type) && i.type !== "search");
      user?.setAttribute("data-wqa-user", "1");
      const buttons = Array.from(root.querySelectorAll<HTMLElement>('button, input[type=submit]')).filter(visible);
      const after = buttons.filter((b) => pw.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING);
      const btn =
        document.querySelector<HTMLElement>("#loginButton") ??
        after.find((b) => (b as HTMLButtonElement).type === "submit") ??
        after.find((b) => /log ?in|sign ?in|giriş|oturum aç/i.test(b.innerText || (b as HTMLInputElement).value || "")) ??
        after[0];
      btn?.setAttribute("data-wqa-submit", "1");
    })
    .catch(() => {});
}

async function visibleLines(page: Page): Promise<string[]> {
  const text = await page.innerText("body").catch(() => "");
  return text
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l.length > 2 && l.length < 200);
}

async function errorText(page: Page): Promise<string> {
  return page
    .evaluate(() => {
      const sel = '[role=alert], .error, .alert, .message, .invalid-feedback, mat-error, .mat-error, [class*="error"], .flash, .notification';
      return Array.from(document.querySelectorAll<HTMLElement>(sel))
        .filter((e) => e.offsetParent !== null)
        .map((e) => e.innerText.trim())
        .filter(Boolean)
        .join(" | ");
    })
    .catch(() => "");
}

/** Hoş geldin / çerez banner'ları tıklamaları engellemesin. */
async function dismissOverlays(page: Page): Promise<void> {
  for (const sel of [
    'button[aria-label="Close Welcome Banner"]',
    'button:has-text("Dismiss")',
    'a[aria-label="dismiss cookie message"]',
    'button:has-text("Kabul")',
    'button:has-text("Accept")',
  ]) {
    const el = page.locator(sel).first();
    if (await el.count().catch(() => 0)) await el.click({ timeout: 1_500 }).catch(() => {});
  }
  await page.keyboard.press("Escape").catch(() => {});
}
