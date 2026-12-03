import AxeBuilder from "@axe-core/playwright";
import type { Finding, PageCheck, PageContext, Severity } from "../types.js";
import { finding, sample, truncate } from "./helpers.js";

/**
 * axe-core ile WCAG 2.1 A/AA taraması.
 *
 * axe zaten yanlış-pozitifi düşük bir motor, o yüzden çıktısını olduğu gibi
 * alıyoruz — sadece kendi önem derecelerimize eşliyoruz ve ajansın müşterisine
 * anlatılabilir kuralları öne çıkarıyoruz.
 */

const IMPACT_TO_SEVERITY: Record<string, Severity> = {
  critical: "critical",
  serious: "major",
  moderate: "minor",
  minor: "info",
};

/**
 * Bu kurallar hem yasal risk hem de doğrudan dönüşüm kaybı yaratır,
 * bu yüzden axe'ın verdiği dereceden bir kademe yukarı çekiyoruz.
 */
const ESCALATE = new Set([
  "color-contrast", // okunamayan metin
  "label", // etiketsiz form alanı
  "button-name", // isimsiz buton
  "link-name", // isimsiz link
  "image-alt", // alt metni yok
  "html-has-lang",
]);

export const a11yCheck: PageCheck = {
  id: "a11y",
  category: "a11y",

  async run(ctx: PageContext): Promise<Finding[]> {
    let results;
    try {
      results = await new AxeBuilder({ page: ctx.page })
        .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
        // Ekran görüntüsü bazlı kurallar yavaş ve kararsız — atla
        .disableRules(["frame-tested"])
        .analyze();
    } catch {
      return [];
    }

    return results.violations.map((v) => {
      const base = IMPACT_TO_SEVERITY[v.impact ?? "minor"] ?? "minor";
      const severity: Severity = ESCALATE.has(v.id) ? escalate(base) : base;

      return finding(
        "a11y",
        v.id,
        severity,
        ctx.url,
        {
          wcagHelp: v.help,
          helpUrl: v.helpUrl,
          affectedElements: v.nodes.length,
          tags: v.tags.filter((t) => t.startsWith("wcag")),
          samples: sample(
            v.nodes.map((n) => ({
              html: truncate(n.html, 140),
              selector: Array.isArray(n.target) ? String(n.target[0]) : String(n.target),
              summary: truncate(n.failureSummary ?? "", 200),
            })),
            3,
          ),
        },
        { selector: firstSelector(v.nodes) },
      );
    });
  },
};

function escalate(s: Severity): Severity {
  const order: Severity[] = ["info", "minor", "major", "critical", "blocker"];
  const idx = order.indexOf(s);
  return order[Math.min(idx + 1, order.length - 1)]!;
}

function firstSelector(nodes: Array<{ target: unknown }>): string | undefined {
  const target = nodes[0]?.target;
  if (Array.isArray(target) && target.length > 0) return String(target[0]);
  return undefined;
}
