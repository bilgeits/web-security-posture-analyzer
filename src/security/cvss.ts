/**
 * CVSS v3.0 / v3.1 temel puan (Base Score) hesaplayıcısı.
 *
 * Kaynak: FIRST, "Common Vulnerability Scoring System v3.1: Specification
 * Document", Bölüm 7.1 (Base Metrics Equations) ve Bölüm 7.4 (Metric Values).
 * https://www.first.org/cvss/v3.1/specification-document
 *
 * Vektör örneği: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N  → 6.1 (Orta)
 * Sonuçlar FIRST'ün resmi hesaplayıcısıyla birebir aynıdır:
 * https://www.first.org/cvss/calculator/3.1
 */

const AV: Record<string, number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
const AC: Record<string, number> = { L: 0.77, H: 0.44 };
const UI: Record<string, number> = { N: 0.85, R: 0.62 };
const CIA: Record<string, number> = { H: 0.56, L: 0.22, N: 0 };
const PR_U: Record<string, number> = { N: 0.85, L: 0.62, H: 0.27 };
const PR_C: Record<string, number> = { N: 0.85, L: 0.68, H: 0.5 };

export type CvssRating = "Yok" | "Düşük" | "Orta" | "Yüksek" | "Kritik";

export interface CvssResult {
  vector: string;
  version: "3.0" | "3.1";
  score: number;
  rating: CvssRating;
}

/** CVSS v3.1 Ek A'daki "Roundup": bir ondalık basamağa yukarı yuvarlama. */
function roundup(x: number): number {
  const i = Math.round(x * 100000);
  return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10;
}

export function ratingOf(score: number): CvssRating {
  if (score === 0) return "Yok";
  if (score < 4) return "Düşük";
  if (score < 7) return "Orta";
  if (score < 9) return "Yüksek";
  return "Kritik";
}

/** Geçersiz ya da v3 olmayan vektörde null döner. */
export function cvss3BaseScore(vector: string): CvssResult | null {
  const m = /^CVSS:(3\.[01])\/(.+)$/.exec(vector.trim());
  if (!m) return null;
  const version = m[1] as "3.0" | "3.1";
  const metrics = Object.fromEntries(m[2]!.split("/").map((p) => p.split(":") as [string, string]));
  const { AV: av, AC: ac, PR: pr, UI: ui, S: s, C: c, I: i, A: a } = metrics;
  if (!av || !ac || !pr || !ui || !s || !c || !i || !a) return null;
  if (AV[av] === undefined || AC[ac] === undefined || UI[ui] === undefined || CIA[c] === undefined || CIA[i] === undefined || CIA[a] === undefined) return null;
  if (s !== "U" && s !== "C") return null;

  const changed = s === "C";
  const prValue = (changed ? PR_C : PR_U)[pr];
  if (prValue === undefined) return null;

  const iss = 1 - (1 - CIA[c]!) * (1 - CIA[i]!) * (1 - CIA[a]!);
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss;
  const exploitability = 8.22 * AV[av]! * AC[ac]! * prValue * UI[ui]!;

  let score: number;
  if (impact <= 0) score = 0;
  else if (changed) score = roundup(Math.min(1.08 * (impact + exploitability), 10));
  else score = roundup(Math.min(impact + exploitability, 10));

  return { vector, version, score, rating: ratingOf(score) };
}
