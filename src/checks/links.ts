import { config } from "../config.js";
import type { Finding, PageCheck, PageContext } from "../types.js";
import { mapPool } from "../util/concurrency.js";
import { normalizeUrl, sameSite } from "../util/url.js";
import { finding, sample } from "./helpers.js";

/**
 * Link durum önbelleği — aynı link 30 sayfada geçiyorsa 30 kez sorgulama.
 * Tarama başına sıfırlanır (pipeline çağırır).
 */
const linkCache = new Map<string, LinkStatus>();
export function resetLinkCache(): void {
  linkCache.clear();
}

interface LinkStatus {
  url: string;
  status: number;
  redirectedTo?: string;
  redirectCount: number;
  error?: string;
}

export const linksCheck: PageCheck = {
  id: "links",
  category: "links",

  async run(ctx: PageContext): Promise<Finding[]> {
    const findings: Finding[] = [];
    const add = (rule: string, severity: Finding["severity"], evidence: Record<string, unknown>) =>
      findings.push(finding("links", rule, severity, ctx.url, evidence));

    // 1) Boş / placeholder linkler — teslim edilmemiş site göstergesi
    const placeholders = await ctx.page
      .$$eval('a[href="#"], a[href=""], a[href="javascript:void(0)"], a[href="javascript:;"]', (as) =>
        as
          .filter((a) => {
            // Menü açıcı ve sekme tetikleyicileri meşru — onları eleme
            const el = a as HTMLAnchorElement;
            return !(
              el.hasAttribute("data-toggle") ||
              el.hasAttribute("data-bs-toggle") ||
              el.getAttribute("role") === "button" ||
              el.closest("[data-toggle], [data-bs-toggle]") !== null
            );
          })
          .slice(0, 20)
          .map((a) => ({ text: (a.textContent ?? "").trim().slice(0, 60), href: a.getAttribute("href") })),
      )
      .catch(() => []);

    if (placeholders.length > 0) {
      add("placeholder_link", "major", {
        count: placeholders.length,
        samples: sample(placeholders),
        note: "Bu linkler hiçbir yere gitmiyor — muhtemelen tamamlanmamış menü öğeleri",
      });
    }

    // 2) Gerçek HTTP kontrolü
    const targets = [...new Set(ctx.links.map((l) => normalizeUrl(l)).filter(Boolean))];
    const statuses = await mapPool(targets, config.REQUEST_CONCURRENCY, (url) => probe(url));

    for (const s of statuses) {
      const internal = sameSite(s.url, ctx.url);

      if (s.status === 0) {
        // Bağlantı kurulamadı. Dış sitede geçici olabilir → güven düşük.
        add("unreachable_link", internal ? "critical" : "minor", {
          targetUrl: s.url,
          error: s.error,
          internal,
        });
        findings[findings.length - 1]!.confidence = internal ? 0.8 : 0.5;
      } else if (s.status >= 500) {
        add("server_error_link", "critical", { targetUrl: s.url, statusCode: s.status, internal });
      } else if (s.status === 404 || s.status === 410) {
        add("broken_link", internal ? "critical" : "major", {
          targetUrl: s.url,
          statusCode: s.status,
          internal,
        });
      } else if (s.status >= 400) {
        // 401/403 çoğu zaman kasıtlı (üye alanı) → düşük güven
        add("blocked_link", "minor", { targetUrl: s.url, statusCode: s.status, internal });
        findings[findings.length - 1]!.confidence = 0.4;
      } else if (s.redirectCount >= 3) {
        add("redirect_chain", "minor", {
          targetUrl: s.url,
          finalUrl: s.redirectedTo,
          hops: s.redirectCount,
        });
      } else if (internal && s.redirectCount > 0 && s.url.startsWith("http://")) {
        add("internal_http_link", "major", {
          targetUrl: s.url,
          finalUrl: s.redirectedTo,
          note: "İç link HTTP ile yazılmış, HTTPS'e yönleniyor — gereksiz ek istek",
        });
      }
    }

    return findings;
  },
};

/* ------------------------------------------------------------------ */

async function probe(url: string): Promise<LinkStatus> {
  const cached = linkCache.get(url);
  if (cached) return cached;

  const result = await probeUncached(url);
  linkCache.set(url, result);
  return result;
}

async function probeUncached(url: string): Promise<LinkStatus> {
  const headers = { "User-Agent": config.USER_AGENT, Accept: "*/*" };

  try {
    // Yönlendirmeleri elle takip et ki zincir uzunluğunu ölçebilelim
    let current = url;
    let redirectCount = 0;

    for (let hop = 0; hop <= 5; hop++) {
      let res = await fetch(current, {
        method: hop === 0 ? "HEAD" : "GET",
        redirect: "manual",
        headers,
        signal: AbortSignal.timeout(15_000),
      });

      // Bazı sunucular HEAD'i reddeder — GET'e düş
      if (res.status === 405 || res.status === 501 || res.status === 403) {
        res = await fetch(current, {
          method: "GET",
          redirect: "manual",
          headers,
          signal: AbortSignal.timeout(15_000),
        });
      }

      const isRedirect = res.status >= 300 && res.status < 400;
      if (!isRedirect) {
        return { url, status: res.status, redirectCount, redirectedTo: redirectCount ? current : undefined };
      }

      const location = res.headers.get("location");
      if (!location) return { url, status: res.status, redirectCount };

      const next = normalizeUrl(location, current);
      if (!next || next === current) return { url, status: res.status, redirectCount };

      current = next;
      redirectCount++;
    }

    return { url, status: 310, redirectCount, redirectedTo: current, error: "Çok fazla yönlendirme" };
  } catch (err) {
    return { url, status: 0, redirectCount: 0, error: errorLabel(err) };
  }
}

function errorLabel(err: unknown): string {
  const msg = String(err);
  if (msg.includes("TimeoutError") || msg.includes("timeout")) return "Zaman aşımı";
  if (msg.includes("ENOTFOUND") || msg.includes("getaddrinfo")) return "Alan adı çözümlenemedi";
  if (msg.includes("ECONNREFUSED")) return "Bağlantı reddedildi";
  if (msg.includes("certificate") || msg.includes("SSL")) return "SSL sertifika hatası";
  return msg.slice(0, 120);
}
