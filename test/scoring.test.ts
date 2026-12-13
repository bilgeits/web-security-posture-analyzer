import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { computeScore, diffScans, groupFindings, prioritize, quickWins } from "../src/scoring.js";
import type { AiExplanation, Category, Finding, FindingGroup, Severity } from "../src/types.js";

function f(
  rule: string,
  severity: Severity,
  pageUrl: string,
  category: Category = "seo",
): Finding {
  return { category, rule, severity, pageUrl, evidence: {}, confidence: 1 };
}

function group(
  rule: string,
  severity: Severity,
  pageCount: number,
  category: Category = "seo",
): FindingGroup {
  return {
    key: `${category}:${rule}`,
    category,
    rule,
    severity,
    pages: Array.from({ length: pageCount }, (_, i) => `https://x.com/p${i}`),
    evidence: [],
    confidence: 1,
  };
}

describe("gruplama", () => {
  it("aynı kuralı tek grupta toplar", () => {
    const groups = groupFindings([
      f("missing_title", "critical", "https://x.com/a"),
      f("missing_title", "critical", "https://x.com/b"),
      f("missing_h1", "major", "https://x.com/a"),
    ]);

    assert.equal(groups.length, 2);
    const title = groups.find((g) => g.rule === "missing_title")!;
    assert.equal(title.pages.length, 2);
  });

  it("aynı sayfayı iki kez saymaz", () => {
    const groups = groupFindings([
      f("broken_link", "critical", "https://x.com/a"),
      f("broken_link", "critical", "https://x.com/a"),
    ]);
    assert.equal(groups[0]!.pages.length, 1);
  });

  it("grubun önem derecesi en yükseği alır", () => {
    const groups = groupFindings([
      f("x", "minor", "https://x.com/a"),
      f("x", "blocker", "https://x.com/b"),
    ]);
    assert.equal(groups[0]!.severity, "blocker");
  });
});

describe("skorlama", () => {
  it("bulgu yoksa 100 verir", () => {
    assert.equal(computeScore([]).score, 100);
    assert.equal(computeScore([]).grade, "A");
  });

  it("info bulgular skoru etkilemez", () => {
    assert.equal(computeScore([group("inventory", "info", 3)]).score, 100);
  });

  it("temiz siteye yüksek not verir", () => {
    // Küçük eksikleri olan iyi bir site
    const { score, grade } = computeScore([group("missing_og_tags", "minor", 3)]);
    assert.ok(score >= 90, `beklenen >=90, gelen ${score}`);
    assert.equal(grade, "A");
  });

  it("orta düzey siteyi ortada tutar", () => {
    const { score } = computeScore([
      group("missing_meta_description", "major", 10),
      group("images_without_alt", "major", 8),
      group("slow_lcp", "major", 3, "perf"),
      group("missing_canonical", "minor", 12),
    ]);
    assert.ok(score > 30 && score < 75, `beklenen 30-75 arası, gelen ${score}`);
  });

  it("ağır bozuk siteyi düşük tutar ama 0'a çakmaz", () => {
    const many = [
      ...Array.from({ length: 6 }, (_, i) => group(`b${i}`, "blocker", 2)),
      ...Array.from({ length: 10 }, (_, i) => group(`c${i}`, "critical", 4)),
      ...Array.from({ length: 25 }, (_, i) => group(`m${i}`, "major", 5)),
    ];
    const { score, grade } = computeScore(many);
    assert.ok(score > 0, "skor tam 0 olmamalı — kötü siteler arasında da fark görünmeli");
    assert.ok(score < 25, `beklenen <25, gelen ${score}`);
    assert.equal(grade, "F");
  });

  it("daha bozuk site daha düşük skor alır (ayırt edicilik)", () => {
    const az = computeScore([group("a", "critical", 2), group("b", "major", 3)]).score;
    const cok = computeScore([
      group("a", "critical", 2),
      group("b", "major", 3),
      group("c", "blocker", 1),
      group("d", "critical", 5),
    ]).score;
    assert.ok(cok < az, `daha bozuk site daha düşük olmalı: ${cok} < ${az}`);
  });

  it("tekrarı azalan getiriyle cezalandırır", () => {
    const bir = computeScore([group("x", "major", 1)]).score;
    const kirk = computeScore([group("x", "major", 40)]).score;
    assert.ok(kirk < bir, "40 sayfada olan daha çok düşürmeli");
    assert.ok(kirk > bir - 30, "ama 40 kat değil — azalan getiri uygulanmalı");
  });

  it("düşük güvenli bulgular daha az ceza verir", () => {
    const kesin = computeScore([{ ...group("x", "critical", 3), confidence: 1 }]).score;
    const supheli = computeScore([{ ...group("x", "critical", 3), confidence: 0.4 }]).score;
    assert.ok(supheli > kesin);
  });

  it("kategori skorlarını ayrı hesaplar", () => {
    const { categoryScores } = computeScore([
      group("x", "blocker", 3, "seo"),
      group("y", "minor", 1, "perf"),
    ]);
    // CVSS ölçeğinde: 3 sayfada Kritik (9.5) bulgu kategoriyi belirgin düşürür, Düşük (2.0) bulgu az etkiler
    assert.ok(categoryScores.seo < 80, `seo skoru: ${categoryScores.seo}`);
    assert.ok(categoryScores.seo < categoryScores.perf, "kritik bulgulu kategori daha düşük olmalı");
    assert.ok(categoryScores.perf > 80, `perf skoru: ${categoryScores.perf}`);
    assert.equal(categoryScores.a11y, 100, "bulgusu olmayan kategori 100 kalmalı");
  });
});

describe("önceliklendirme", () => {
  const ai = (impact: number, effort: AiExplanation["effort"]): AiExplanation => ({
    rule: "x",
    title: "t",
    impact: "i",
    fix: "f",
    effort,
    businessImpact: impact,
    likelyFalsePositive: false,
  });

  it("düşük eforlu yüksek etkiyi öne alır", () => {
    const sorted = prioritize([
      { ...group("zor", "critical", 1), ai: ai(5, "yuksek") },
      { ...group("kolay", "major", 1), ai: ai(4, "dusuk") },
    ]);
    assert.equal(sorted[0]!.rule, "kolay");
  });

  it("tek sayfadaki engelleyiciyi çok sayfadaki 'önemli'nin üstünde tutar", () => {
    const sorted = prioritize([
      group("major_yaygin", "major", 5),
      group("blocker_tek", "blocker", 1),
    ]);
    assert.equal(sorted[0]!.rule, "blocker_tek");
  });

  it("hızlı kazanımları işaretler", () => {
    const sorted = prioritize([{ ...group("kolay", "critical", 2), ai: ai(4, "dusuk") }]);
    assert.equal(sorted[0]!.isQuickWin, true);
    assert.deepEqual(quickWins(sorted), ["t"]);
  });

  it("info bulguları hızlı kazanım saymaz", () => {
    const sorted = prioritize([{ ...group("env", "info", 1), ai: ai(1, "dusuk") }]);
    assert.equal(sorted[0]!.isQuickWin, false);
  });
});

describe("tarama karşılaştırması", () => {
  it("çözülen, yeni çıkan ve kötüleşen bulguları ayırır", () => {
    const onceki = [group("a", "critical", 2), group("b", "major", 1)];
    const simdiki = [group("b", "major", 5), group("c", "blocker", 1)];

    const diff = diffScans(onceki, simdiki, 60, 45);

    assert.equal(diff.scoreDelta, -15);
    assert.deepEqual(diff.fixed.map((g) => g.rule), ["a"]);
    assert.deepEqual(diff.introduced.map((g) => g.rule), ["c"]);
    assert.equal(diff.worsened.length, 1);
    assert.equal(diff.worsened[0]!.currentPages, 5);
  });

  it("info bulguları çözüldü/yeni çıktı saymaz", () => {
    const diff = diffScans([group("i", "info", 1)], [group("j", "info", 1)], 80, 80);
    assert.equal(diff.fixed.length, 0);
    assert.equal(diff.introduced.length, 0);
  });
});
