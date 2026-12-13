import { logger } from "../logger.js";
import { cvss3BaseScore, ratingOf, type CvssResult } from "./cvss.js";

/**
 * OSV.dev (Open Source Vulnerabilities) sorgusu — OWASP A03:2025 Yazılım
 * Tedarik Zinciri Hataları.
 *
 * Sitede tespit edilen bir istemci kütüphanesinin (ör. jQuery 1.8.2) bilinen
 * açıklarını Google/OpenSSF'in açık veritabanından alır:
 *   POST https://api.osv.dev/v1/query
 *   { "package": { "name": "jquery", "ecosystem": "npm" }, "version": "1.8.2" }
 * API belgesi: https://google.github.io/osv.dev/post-v1-query/
 *
 * OSV, npm paketleri için GitHub Advisory Database kayıtlarını sunar; her
 * kayıtta CVE takma adı (alias) ve CVSS vektörü bulunur. CVSS puanı bu
 * vektörden FIRST formülüyle (cvss.ts) hesaplanır.
 *
 * Ağ yoksa veya OSV_OFFLINE=1 ise null döner; çağıran taraf yerel yedek
 * listeye düşer ve raporda kaynağı "yerel liste" olarak yazar.
 */

/** Tarayıcıda tespit edilen ad → npm paket adı */
const NPM_NAME: Record<string, string> = {
  jquery: "jquery",
  bootstrap: "bootstrap",
  lodash: "lodash",
  angularjs: "angular",
  angular: "@angular/core",
};

export interface OsvVuln {
  /** OSV kimliği, genellikle GHSA-xxxx */
  id: string;
  /** CVE kimlikleri (aliases içinden) */
  cves: string[];
  summary: string;
  cvss: CvssResult | null;
  /** CVSS vektörü yoksa GitHub'ın nitel şiddeti (LOW/MODERATE/HIGH/CRITICAL) */
  severityText?: string;
  url: string;
}

export interface OsvResult {
  package: string;
  version: string;
  vulns: OsvVuln[];
  /** En yüksek CVSS puanlı kayıt */
  worst: OsvVuln | null;
}

const cache = new Map<string, Promise<OsvResult | null>>();
const TEXT_SCORE: Record<string, number> = { CRITICAL: 9.0, HIGH: 7.0, MODERATE: 4.0, MEDIUM: 4.0, LOW: 0.1 };

export function npmNameOf(detected: string): string | undefined {
  return NPM_NAME[detected];
}

export function lookupOsv(detectedName: string, version: string): Promise<OsvResult | null> {
  const pkg = NPM_NAME[detectedName];
  if (!pkg || process.env.OSV_OFFLINE === "1") return Promise.resolve(null);
  const key = `${pkg}@${version}`;
  let p = cache.get(key);
  if (!p) {
    p = query(pkg, version);
    cache.set(key, p);
  }
  return p;
}

async function query(pkg: string, version: string): Promise<OsvResult | null> {
  try {
    const res = await fetch("https://api.osv.dev/v1/query", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ package: { name: pkg, ecosystem: "npm" }, version }),
      signal: AbortSignal.timeout(8000),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = (await res.json()) as { vulns?: RawVuln[] };
    return parseOsv(pkg, version, data.vulns ?? []);
  } catch (err) {
    logger.warn({ pkg, version, err: String(err) }, "OSV sorgusu başarısız, yerel listeye düşülüyor");
    return null;
  }
}

interface RawVuln {
  id: string;
  summary?: string;
  aliases?: string[];
  severity?: Array<{ type: string; score: string }>;
  database_specific?: { severity?: string };
}

/** OSV yanıtını ayrıştırır (testlerde örnek yanıtla da çağrılır). */
export function parseOsv(pkg: string, version: string, raw: RawVuln[]): OsvResult {
  const vulns: OsvVuln[] = raw.map((v) => {
    const v3 = (v.severity ?? []).find((s) => s.type === "CVSS_V3");
    const cvss = v3 ? cvss3BaseScore(v3.score) : null;
    return {
      id: v.id,
      cves: (v.aliases ?? []).filter((a) => /^CVE-\d{4}-\d+$/.test(a)),
      summary: v.summary ?? "",
      cvss,
      severityText: v.database_specific?.severity,
      url: `https://osv.dev/vulnerability/${v.id}`,
    };
  });
  const scoreOf = (v: OsvVuln) => v.cvss?.score ?? TEXT_SCORE[(v.severityText ?? "").toUpperCase()] ?? 0;
  const worst = vulns.length > 0 ? vulns.reduce((a, b) => (scoreOf(b) > scoreOf(a) ? b : a)) : null;
  return { package: pkg, version, vulns, worst };
}

/** En kötü kaydın puanı; vektör yoksa GitHub'ın nitel şiddetinin alt sınırı. */
export function worstScore(r: OsvResult): { score: number; vector: string } {
  const w = r.worst;
  if (!w) return { score: 0, vector: "" };
  if (w.cvss) return { score: w.cvss.score, vector: w.cvss.vector };
  const s = TEXT_SCORE[(w.severityText ?? "").toUpperCase()] ?? 0;
  return { score: s, vector: `(vektör yok; GitHub şiddeti: ${w.severityText ?? "?"} → ${ratingOf(s)})` };
}
