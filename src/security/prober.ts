import { config } from "../config.js";
import { logger } from "../logger.js";
import type { AuditEntry } from "../types.js";
import { hostInList } from "./scope.js";

/**
 * Aktif testlerin TEK çıkış kapısı.
 *
 * Aktif kontrol yazan biri doğrudan `fetch` çağırmaz, bu sınıfı kullanır.
 * Böylece üç etik koruma merkezi olarak garanti edilir:
 *
 *  1) KAPSAM: her istek, hedef ana makineye veya yetkili listeye gitmeli.
 *     Kapsam dışı URL'e istek atılmaya çalışılırsa istek gönderilmez.
 *  2) BÜTÇE: tarama başına toplam aktif istek sayısı sınırlıdır
 *     (varsayılan 150). Bütçe bitince aktif testler durur — DoS riski yok.
 *  3) NEZAKET: istekler arasında en az `minDelayMs` beklenir, istekler sıralıdır.
 *
 * Her istek denetim kaydına (audit log) yazılır ve raporda gösterilir;
 * "araç hedefe tam olarak ne gönderdi" sorusunun cevabı her zaman vardır.
 */
export class ActiveProber {
  readonly audit: AuditEntry[] = [];
  private used = 0;
  private lastAt = 0;
  private readonly host: string;

  constructor(
    baseUrl: string,
    private readonly scope: string[] = [],
    readonly budget = 150,
    private readonly minDelayMs = 120,
  ) {
    this.host = new URL(baseUrl).hostname;
  }

  private cookie?: string;

  /** Kimliği doğrulanmış lab taraması için oturum çerezi (yalnızca hedefe gider). */
  setCookie(cookie?: string): void {
    this.cookie = cookie;
  }

  get remaining(): number {
    return Math.max(0, this.budget - this.used);
  }

  inScope(url: string): boolean {
    try {
      const h = new URL(url).hostname;
      return h === this.host || hostInList(h, this.scope);
    } catch {
      return false;
    }
  }

  /** Tarayıcı ile yapılan aktif adımlar (ör. giriş denemesi) için bütçe ayırır ve kaydeder. */
  async reserve(check: string, method: string, url: string, purpose: string): Promise<boolean> {
    if (!this.inScope(url)) {
      logger.warn({ url, check }, "kapsam dışı aktif istek engellendi");
      return false;
    }
    if (this.used >= this.budget) return false;
    await this.pace();
    this.used++;
    this.audit.push({ at: new Date().toISOString(), check, method, url: url.slice(0, 300), purpose });
    return true;
  }

  /** Bütçe ve kapsam kontrollü fetch. Kapsam dışı veya bütçe bittiyse null döner. */
  async fetch(
    check: string,
    url: string,
    purpose: string,
    init: RequestInit = {},
  ): Promise<{ status: number; headers: Headers; body: string; elapsedMs: number } | null> {
    const method = (init.method ?? "GET").toUpperCase();
    if (!(await this.reserve(check, method, url, purpose))) return null;
    const entry = this.audit[this.audit.length - 1]!;
    const started = Date.now();
    try {
      const res = await fetch(url, {
        redirect: "manual",
        ...init,
        headers: {
          "User-Agent": config.USER_AGENT,
          ...(this.cookie && new URL(url).hostname === this.host ? { Cookie: this.cookie } : {}),
          ...(init.headers ?? {}),
        },
        signal: AbortSignal.timeout(12_000),
      });
      const body = (await res.text()).slice(0, 200_000);
      entry.status = res.status;
      return { status: res.status, headers: res.headers, body, elapsedMs: Date.now() - started };
    } catch (err) {
      logger.debug({ url, err: String(err) }, "aktif istek başarısız");
      return null;
    }
  }

  private async pace(): Promise<void> {
    const wait = this.lastAt + this.minDelayMs - Date.now();
    if (wait > 0) await new Promise((r) => setTimeout(r, wait));
    this.lastAt = Date.now();
  }
}
