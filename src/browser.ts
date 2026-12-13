import type { Browser, BrowserContext, BrowserContextOptions, LaunchOptions } from "playwright";
import { chromium } from "playwright";
import { config } from "./config.js";
import { logger } from "./logger.js";
import { playwrightProxy } from "./util/egress.js";

/**
 * Tüm tarayıcı başlatmaları buradan geçer.
 *
 * Neden tek nokta: kurulum ortamları değişkendir. Docker imajında sistem
 * chromium'u, CI'da Playwright'ın indirdiği sürüm, self-host kurulumlarda
 * dağıtımın kendi paketi olabilir. PLAYWRIGHT_EXECUTABLE_PATH verildiğinde
 * onu kullanırız; verilmezse Playwright kendi indirdiği sürümü bulur.
 */
export async function launchBrowser(extra: LaunchOptions = {}): Promise<Browser> {
  const options: LaunchOptions = {
    headless: config.HEADLESS,
    args: [
      "--disable-dev-shm-usage", // konteynerlerde /dev/shm küçük olur, çökmeyi önler
      "--no-sandbox",
      "--disable-gpu",
      "--disable-blink-features=AutomationControlled",
    ],
    ...extra,
  };
  const proxy = playwrightProxy();
  if (proxy && !options.proxy) options.proxy = proxy;

  if (config.PLAYWRIGHT_EXECUTABLE_PATH) {
    options.executablePath = config.PLAYWRIGHT_EXECUTABLE_PATH;
  }

  try {
    return await chromium.launch(options);
  } catch (err) {
    logger.error(
      { err: String(err), executablePath: options.executablePath ?? "(playwright varsayılanı)" },
      "tarayıcı başlatılamadı",
    );
    throw new Error(
      "Chromium başlatılamadı. `npx playwright install chromium` çalıştırın veya " +
        "PLAYWRIGHT_EXECUTABLE_PATH ile mevcut bir chromium yolunu belirtin.",
    );
  }
}

/**
 * esbuild (tsx, tsup, vite) `keepNames` açıkken isimli fonksiyonları
 * `__name(...)` sarmalayıcısıyla derler. `page.evaluate()` içindeki kod
 * tarayıcıya string olarak gider ve orada `__name` tanımlı olmadığı için
 * "ReferenceError: __name is not defined" ile patlar.
 *
 * Shim'i string olarak veriyoruz — aksi halde bu fonksiyonun kendisi de
 * aynı dönüşüme uğrardı.
 */
/**
 * Tarayıcı başına oturum çerezleri (CLI --cookie). Tarama başına ayrı
 * tarayıcı açıldığı için WeakMap ile tarayıcıya bağlanır; eşzamanlı
 * taramalar arasında sızmaz.
 */
const SESSION = new WeakMap<Browser, Array<{ name: string; value: string; url: string }>>();

export function setSessionCookies(browser: Browser, baseUrl: string, cookieHeader?: string): void {
  if (!cookieHeader) return;
  const url = new URL(baseUrl).origin + "/";
  const cookies = cookieHeader
    .split(";")
    .map((p) => p.trim())
    .filter((p) => p.includes("="))
    .map((p) => ({ name: p.slice(0, p.indexOf("=")).trim(), value: p.slice(p.indexOf("=") + 1).trim(), url }));
  SESSION.set(browser, cookies);
}

const ESBUILD_NAME_SHIM = "globalThis.__name = globalThis.__name || function (fn) { return fn; };";

/**
 * Tarayıcı bağlamı oluşturmanın tek yolu.
 * Ortak ayarları (user agent, sertifika toleransı) ve evaluate shim'ini uygular.
 */
export async function newBrowserContext(
  browser: Browser,
  options: BrowserContextOptions = {},
  { anonymous = false }: { anonymous?: boolean } = {},
): Promise<BrowserContext> {
  const context = await browser.newContext({
    userAgent: config.USER_AGENT,
    ignoreHTTPSErrors: true,
    ...options,
  });

  // Lab'da kimliği doğrulanmış tarama: oturum çerezi yalnızca hedef adrese eklenir
  const session = SESSION.get(browser);
  if (session && !anonymous) await context.addCookies(session).catch(() => {});

  await context.addInitScript({ content: ESBUILD_NAME_SHIM });
  return context;
}
