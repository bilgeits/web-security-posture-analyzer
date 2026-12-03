import type { Category, Finding, Severity } from "../types.js";

/** Bulgu üretmek için kısa yol. Her kontrol bunu kullanır. */
export function finding(
  category: Category,
  rule: string,
  severity: Severity,
  pageUrl: string,
  evidence: Record<string, unknown> = {},
  extra: Partial<Pick<Finding, "selector" | "screenshot" | "confidence">> = {},
): Finding {
  return { category, rule, severity, pageUrl, evidence, confidence: 1, ...extra };
}

/** Kontrol içinde tekrarlayan "kategori sabit" durumu için fabrika. */
export function findingFactory(category: Category, pageUrl: string) {
  return (
    rule: string,
    severity: Severity,
    evidence: Record<string, unknown> = {},
    extra: Partial<Pick<Finding, "selector" | "screenshot" | "confidence">> = {},
  ) => finding(category, rule, severity, pageUrl, evidence, extra);
}

/** Uzun metin listelerini rapora sığacak boyuta indirir. */
export function sample<T>(items: T[], n = 5): T[] {
  return items.slice(0, n);
}

export function truncate(text: string, n = 120): string {
  const clean = text.replace(/\s+/g, " ").trim();
  return clean.length > n ? clean.slice(0, n) + "…" : clean;
}
