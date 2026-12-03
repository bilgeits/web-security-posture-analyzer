import type { AiExplanation, Category, Finding, FindingGroup, Severity } from "./types.js";
import { CATEGORIES } from "./types.js";

/** Her bulgunun genel skordan düşürdüğü puan. */
const SEVERITY_WEIGHT: Record<Severity, number> = {
  blocker: 30,
  critical: 12,
  major: 5,
  minor: 1.5,
  info: 0,
};

/**
 * Aynı kuralın tekrarı azalan getiriyle cezalandırılır.
 * 40 sayfada eksik meta description = 40 × 5 puan değil.
 * Bu olmadan büyük siteler her zaman 0 alır ve skor anlamsızlaşır.
 */
function groupPenalty(severity: Severity, occurrences: number, confidence: number): number {
  const base = SEVERITY_WEIGHT[severity];
  const scaled = base * (1 + Math.log10(Math.max(occurrences, 1)));
  return scaled * confidence;
}

/**
 * Cezayı 0-100 skoruna çeviren doyum eğrisi.
 *
 * Doğrusal çıkarma (100 - ceza) işe yaramıyor: 20 bulgulu bir site de
 * 60 bulgulu bir site de 0 alıyor, skor ayırt edici olmaktan çıkıyor.
 * Bu eğri ile skor asla tam 0'a inmez ve kötü siteler arasında bile
 * fark görünür kalır.
 *
 * K = eğrinin yarılanma noktası: ceza K'ya eşitken skor 50 olur.
 */
function penaltyToScore(penalty: number, halfPoint: number): number {
  return Math.round((100 * halfPoint) / (halfPoint + Math.max(penalty, 0)));
}

/** Genel skor için yarılanma noktası — kalibrasyon buradan ayarlanır. */
const OVERALL_HALF_POINT = 80;
/** Kategori skorları daha az bulgu içerdiği için daha hassas eşik. */
const CATEGORY_HALF_POINT = 40;

export interface ScoreResult {
  score: number;
  grade: "A" | "B" | "C" | "D" | "F";
  categoryScores: Record<Category, number>;
  counts: Record<Severity, number>;
}

export function computeScore(groups: FindingGroup[]): ScoreResult {
  let totalPenalty = 0;
  const categoryPenalty = {} as Record<Category, number>;
  const categoryHasFindings = {} as Record<Category, boolean>;
  const counts: Record<Severity, number> = { blocker: 0, critical: 0, major: 0, minor: 0, info: 0 };

  for (const cat of CATEGORIES) {
    categoryPenalty[cat] = 0;
    categoryHasFindings[cat] = false;
  }

  for (const g of groups) {
    if (g.severity === "info") continue;
    const penalty = groupPenalty(g.severity, g.pages.length, g.confidence);
    totalPenalty += penalty;
    categoryPenalty[g.category] += penalty;
    categoryHasFindings[g.category] = true;
    counts[g.severity] += g.pages.length;
  }

  const score = clamp(penaltyToScore(totalPenalty, OVERALL_HALF_POINT));

  const categoryScores = {} as Record<Category, number>;
  for (const cat of CATEGORIES) {
    // Hiç bulgu yoksa 100; varsa kendi cezasına göre eğriden geçirilir
    categoryScores[cat] = categoryHasFindings[cat]
      ? clamp(penaltyToScore(categoryPenalty[cat], CATEGORY_HALF_POINT))
      : 100;
  }

  return { score, grade: toGrade(score), categoryScores, counts };
}

function clamp(n: number): number {
  return Math.max(0, Math.min(100, n));
}

function toGrade(score: number): ScoreResult["grade"] {
  if (score >= 90) return "A";
  if (score >= 75) return "B";
  if (score >= 60) return "C";
  if (score >= 40) return "D";
  return "F";
}

/* ------------------------------------------------------------------ */
/* Gruplama                                                            */
/* ------------------------------------------------------------------ */

/**
 * Aynı kuralın farklı sayfalardaki tekrarını tek bulguda toplar.
 * Rapor "40 sayfada meta description eksik" der, 40 satır yazmaz.
 */
export function groupFindings(findings: Finding[]): FindingGroup[] {
  const map = new Map<string, FindingGroup>();

  for (const f of findings) {
    const key = `${f.category}:${f.rule}`;
    const existing = map.get(key);

    if (existing) {
      if (!existing.pages.includes(f.pageUrl)) existing.pages.push(f.pageUrl);
      if (existing.evidence.length < 5) existing.evidence.push(f.evidence);
      // En yüksek önem derecesi grubu temsil eder
      if (severityRank(f.severity) > severityRank(existing.severity)) existing.severity = f.severity;
      existing.confidence = Math.max(existing.confidence, f.confidence ?? 1);
    } else {
      map.set(key, {
        key,
        category: f.category,
        rule: f.rule,
        severity: f.severity,
        pages: [f.pageUrl],
        evidence: [f.evidence],
        confidence: f.confidence ?? 1,
      });
    }
  }

  return [...map.values()].sort(compareGroups);
}

function severityRank(s: Severity): number {
  return { info: 0, minor: 1, major: 2, critical: 3, blocker: 4 }[s];
}

export function compareGroups(a: FindingGroup, b: FindingGroup): number {
  const bySeverity = severityRank(b.severity) - severityRank(a.severity);
  if (bySeverity !== 0) return bySeverity;
  const byReach = b.pages.length - a.pages.length;
  if (byReach !== 0) return byReach;
  return a.category.localeCompare(b.category);
}

/* ------------------------------------------------------------------ */
/* FARKLILAŞTIRICI: Öncelik matrisi ve hızlı kazanımlar                */
/* ------------------------------------------------------------------ */

const EFFORT_SCORE: Record<AiExplanation["effort"], number> = { dusuk: 1, orta: 2, yuksek: 3 };

export interface PrioritizedGroup extends FindingGroup {
  ai?: AiExplanation;
  /** Etki / efor oranı — yüksek olan önce yapılmalı */
  priorityScore: number;
  /** Az emekle çok kazandıran iş mi */
  isQuickWin: boolean;
}

/**
 * Ajansın "neyi önce yapayım" sorusuna cevap veren sıralama.
 * Genel araçlar sadece önem derecesine göre sıralar; biz eforu da hesaba katıyoruz.
 */
export function prioritize(groups: Array<FindingGroup & { ai?: AiExplanation }>): PrioritizedGroup[] {
  return groups
    .map((g) => {
      const impact = g.ai?.businessImpact ?? severityRank(g.severity) + 1;
      const effort = EFFORT_SCORE[g.ai?.effort ?? "orta"];
      // Yayılım önemli ama önem derecesini bastırmamalı: tek sayfadaki bir
      // engelleyici, beş sayfadaki bir "önemli"den öncelikli kalmalı.
      const reach = 1 + Math.log10(Math.max(g.pages.length, 1)) * 0.5;
      const priorityScore = Number(((impact * reach) / effort).toFixed(2));

      return {
        ...g,
        priorityScore,
        isQuickWin:
          effort === 1 && (severityRank(g.severity) >= 2 || impact >= 3) && g.severity !== "info",
      };
    })
    .sort((a, b) => b.priorityScore - a.priorityScore);
}

/** Rapor başına "önce bunları yapın" listesi. */
export function quickWins(groups: PrioritizedGroup[], limit = 5): string[] {
  return groups
    .filter((g) => g.isQuickWin)
    .slice(0, limit)
    .map((g) => g.ai?.title ?? g.rule);
}

/* ------------------------------------------------------------------ */
/* FARKLILAŞTIRICI: Tarama karşılaştırması (regresyon tespiti)         */
/* ------------------------------------------------------------------ */

export interface ScanDiff {
  scoreDelta: number;
  fixed: FindingGroup[];
  introduced: FindingGroup[];
  worsened: Array<{ group: FindingGroup; previousPages: number; currentPages: number }>;
  unchanged: number;
}

/**
 * İki taramayı karşılaştırır. Aylık izleme paketinin satış argümanı bu:
 * "Geçen aya göre 3 sorun çözüldü, 1 yeni sorun çıktı."
 */
export function diffScans(
  previous: FindingGroup[],
  current: FindingGroup[],
  previousScore: number,
  currentScore: number,
): ScanDiff {
  const prevMap = new Map(previous.map((g) => [g.key, g]));
  const currMap = new Map(current.map((g) => [g.key, g]));

  const fixed = previous.filter((g) => !currMap.has(g.key) && g.severity !== "info");
  const introduced = current.filter((g) => !prevMap.has(g.key) && g.severity !== "info");

  const worsened: ScanDiff["worsened"] = [];
  let unchanged = 0;

  for (const g of current) {
    const prev = prevMap.get(g.key);
    if (!prev) continue;
    if (g.pages.length > prev.pages.length * 1.2) {
      worsened.push({ group: g, previousPages: prev.pages.length, currentPages: g.pages.length });
    } else {
      unchanged++;
    }
  }

  return {
    scoreDelta: currentScore - previousScore,
    fixed: fixed.sort(compareGroups),
    introduced: introduced.sort(compareGroups),
    worsened,
    unchanged,
  };
}

/* ------------------------------------------------------------------ */

export const CATEGORY_LABELS: Record<Category, string> = {
  tls: "HTTPS / TLS",
  headers: "Güvenlik Başlıkları",
  cookies: "Çerez Güvenliği",
  auth: "Kimlik Doğrulama",
  errors: "Hata Yönetimi",
  owasp: "OWASP Zayıflıkları",
  links: "Bağlantılar",
  forms: "Formlar",
  mobile: "Mobil Uyumluluk",
  seo: "Arama Motoru Optimizasyonu",
  perf: "Hız ve Performans",
  spelling: "Yazım Denetimi",
  a11y: "Erişilebilirlik",
  security: "Güvenlik",
  content: "İçerik Kalitesi",
  legal: "Yasal Uyumluluk",
  analytics: "Ölçüm ve Analitik",
  launch: "Teslim Kontrolü",
  cms: "CMS Yapılandırması",
  visual: "Görsel Değişiklikler",
};

export const SEVERITY_LABELS: Record<Severity, string> = {
  blocker: "Engelleyici",
  critical: "Kritik",
  major: "Önemli",
  minor: "Küçük",
  info: "Bilgi",
};
