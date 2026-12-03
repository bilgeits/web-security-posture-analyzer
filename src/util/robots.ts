import { config } from "../config.js";

/**
 * robots.txt'in minimal ama doğru bir yorumlayıcısı.
 * Bizim botumuza (veya *'a) uygulanan Disallow/Allow kurallarını değerlendirir.
 * En uzun eşleşen kural kazanır (robots.txt standardı).
 */
export class RobotsRules {
  private disallow: string[] = [];
  private allow: string[] = [];
  private crawlDelaySec = 0;
  readonly sitemaps: string[] = [];
  readonly raw: string | null;

  private constructor(raw: string | null, userAgent: string) {
    this.raw = raw;
    if (raw) this.parse(raw, userAgent);
  }

  static async fetch(origin: string, userAgent = config.USER_AGENT): Promise<RobotsRules> {
    try {
      const res = await fetch(`${origin}/robots.txt`, {
        headers: { "User-Agent": userAgent },
        signal: AbortSignal.timeout(10_000),
      });
      if (!res.ok) return new RobotsRules(null, userAgent);
      return new RobotsRules(await res.text(), userAgent);
    } catch {
      return new RobotsRules(null, userAgent);
    }
  }

  private parse(text: string, userAgent: string): void {
    const botToken = userAgent.split("/")[0]!.toLowerCase();
    let applies = false;
    let sawSpecificGroup = false;

    // İki geçiş: önce bize özel grup var mı bak, yoksa * grubunu kullan
    for (const pass of [0, 1]) {
      applies = false;
      for (const line of text.split(/\r?\n/)) {
        const clean = line.split("#")[0]!.trim();
        if (!clean) continue;
        const idx = clean.indexOf(":");
        if (idx === -1) continue;
        const key = clean.slice(0, idx).trim().toLowerCase();
        const value = clean.slice(idx + 1).trim();

        if (key === "sitemap") {
          if (pass === 0 && value) this.sitemaps.push(value);
          continue;
        }
        if (key === "user-agent") {
          const ua = value.toLowerCase();
          applies = pass === 0 ? ua.includes(botToken) : ua === "*";
          if (pass === 0 && applies) sawSpecificGroup = true;
          continue;
        }
        if (!applies) continue;
        if (pass === 1 && sawSpecificGroup) continue; // bize özel grup varsa * yoksayılır

        if (key === "disallow" && value) this.disallow.push(value);
        else if (key === "allow" && value) this.allow.push(value);
        else if (key === "crawl-delay") {
          const n = Number.parseFloat(value);
          if (Number.isFinite(n)) this.crawlDelaySec = Math.min(n, 10); // 10sn üstünü yok say
        }
      }
      if (sawSpecificGroup) break;
    }
  }

  /** Bu yolu tarayabilir miyiz? */
  isAllowed(url: string): boolean {
    if (!this.raw) return true;
    let path: string;
    try {
      const u = new URL(url);
      path = u.pathname + u.search;
    } catch {
      return true;
    }

    const bestAllow = this.longestMatch(path, this.allow);
    const bestDisallow = this.longestMatch(path, this.disallow);
    if (bestDisallow === null) return true;
    if (bestAllow === null) return false;
    return bestAllow >= bestDisallow; // eşitlikte Allow kazanır
  }

  get delayMs(): number {
    return this.crawlDelaySec * 1000;
  }

  private longestMatch(path: string, patterns: string[]): number | null {
    let best: number | null = null;
    for (const pattern of patterns) {
      if (this.matches(path, pattern) && (best === null || pattern.length > best)) {
        best = pattern.length;
      }
    }
    return best;
  }

  private matches(path: string, pattern: string): boolean {
    // robots.txt joker karakterleri: * (herhangi) ve $ (satır sonu)
    if (!pattern.includes("*") && !pattern.includes("$")) return path.startsWith(pattern);
    const escaped = pattern.replace(/[.+?^{}()|[\]\\]/g, "\\$&");
    const regex = new RegExp("^" + escaped.replace(/\*/g, ".*").replace(/\$$/, "$"));
    return regex.test(path);
  }
}
