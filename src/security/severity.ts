import type { Finding, Severity } from "../types.js";
import { cvss3BaseScore } from "./cvss.js";
import { KB } from "./remediation.js";

/**
 * Bulguların önem derecesini CVSS v3.1 puanından türetir.
 *
 * Öncelik sırası:
 *  1) Bulgu kendi CVSS'ini taşıyorsa (ör. OSV'den gelen CVE puanı) o kullanılır.
 *  2) Yoksa kuralın bilgi tabanındaki (remediation.ts) CVSS v3.1 vektörü
 *     FIRST formülüyle puanlanır. Bu vektörler kural başına gerekçesiyle
 *     birlikte yazılmıştır (cvssWhy) ve raporda gösterilir.
 *  3) Kuralın bilgi tabanı kaydı yoksa (envanter/bilgi bulguları) kontrolün
 *     verdiği önem derecesi değişmeden kalır.
 *
 * Önem derecesi = CVSS v3.1 nitel ölçeği (FIRST, spesifikasyon Bölüm 5):
 *   9.0–10.0 Kritik · 7.0–8.9 Yüksek · 4.0–6.9 Orta · 0.1–3.9 Düşük · 0.0 Yok
 */

export function severityFromCvss(score: number): Severity {
  if (score >= 9) return "blocker"; // Kritik
  if (score >= 7) return "critical"; // Yüksek
  if (score >= 4) return "major"; // Orta
  if (score > 0) return "minor"; // Düşük
  return "info"; // Yok
}

export function applyCvss(findings: Finding[]): Finding[] {
  for (const f of findings) {
    if (!f.cvss) {
      const kb = KB[f.rule];
      const r = kb ? cvss3BaseScore(kb.cvss) : null;
      if (!r) continue;
      f.cvss = { score: r.score, vector: r.vector, rating: r.rating, source: "kb" };
    }
    f.severity = severityFromCvss(f.cvss.score);
  }
  return findings;
}
