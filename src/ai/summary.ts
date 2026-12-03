import type { AiExplanation, Category, FindingGroup, Severity } from "../types.js";
import { CATEGORY_LABELS } from "../scoring.js";
import type { ScanDiff } from "../scoring.js";
import { MODEL, createStructured, parseJson, textOf } from "./client.js";

/**
 * FARKLILAŞTIRICI: Ajansın müşterisine gönderebileceği HAZIR e-posta.
 *
 * Rakip araçlar rapor üretir; ajans o raporu okuyup e-postayı kendi yazar.
 * Biz e-postayı da yazıyoruz. Ajansın tek yapması gereken kopyalayıp göndermek.
 */

const SCHEMA = {
  type: "object",
  properties: {
    summary: {
      type: "string",
      description: "Raporun başındaki yönetici özeti. 3-4 cümle, akıcı paragraf, madde işareti yok.",
    },
    clientEmail: {
      type: "string",
      description:
        "Ajansın müşterisine gönderebileceği e-posta gövdesi. Selamlama ile başlar, " +
        "kısa durum özeti, en acil 2-3 madde, sonra kapanış. Ajans adı için [AJANS] " +
        "yer tutucusu kullan.",
    },
    emailSubject: { type: "string", description: "E-posta konu satırı" },
    topPriorities: {
      type: "array",
      maxItems: 3,
      items: { type: "string" },
      description: "Bu hafta yapılması gereken 3 iş, kısa cümleler",
    },
  },
  required: ["summary", "clientEmail", "emailSubject", "topPriorities"],
  additionalProperties: false,
} as const;

const SYSTEM = `Yetkili bir lab/test web uygulaması için hazırlanan GÜVENLİK DURUM
(security posture) raporunun metinlerini yazıyorsun.

"summary" (yönetici özeti):
  3-5 cümle, akıcı paragraf, madde işareti yok.
  Sırayla: genel güvenlik durumu (skor + kontrol listesi sonucu) → en kritik risk
  → öncelikli düzeltme. Sayıları veriden al, uydurma. Aktif testlerin yapılıp
  yapılmadığını ve kapsamı belirt.

"clientEmail":
  Uygulamanın geliştirici ekibine gönderilecek sorumlu bildirim e-postası:
    - Kısa selamlama
    - Değerlendirmenin yetkili kapsamda yapıldığını belirten bir cümle
    - Genel durum (bir cümle)
    - En acil 2-3 bulgu, her biri tek satır, düzeltme yönüyle
    - Ayrıntılı raporun ekte olduğu ve yeniden test önerisiyle kapanış
  Gönderen yerine [AJANS], alıcı yerine [MÜŞTERİ] yaz. 120-180 kelime.
  İstismar ayrıntısı verme.

"emailSubject": 6-10 kelime.

"topPriorities": Önce yapılacak 3 düzeltme, emir kipinde tek cümle.

Kurallar: Türkçe yaz. Verilen veriden başka bilgi uydurma. Panik yaratma ama
riskleri küçültme.`;

export interface SummaryInput {
  siteUrl: string;
  score: number;
  grade: string;
  pagesScanned: number;
  counts: Record<Severity, number>;
  categoryScores: Record<Category, number>;
  topFindings: Array<{ title: string; severity: Severity; pages: number; impact?: string }>;
  quickWins: string[];
  diff?: ScanDiff | null;
  /** Güvenlik kontrol listesi özeti */
  checklist?: Record<string, number>;
  activeTesting?: string;
}

export interface SummaryOutput {
  summary: string;
  clientEmail: string;
  emailSubject: string;
  topPriorities: string[];
}

export async function writeSummary(input: SummaryInput): Promise<SummaryOutput> {
  const worstCategories = Object.entries(input.categoryScores)
    .filter(([, score]) => score < 80)
    .sort(([, a], [, b]) => a - b)
    .slice(0, 4)
    .map(([cat, score]) => ({ alan: CATEGORY_LABELS[cat as Category], skor: score }));

  const payload = {
    site: input.siteUrl,
    genelSkor: input.score,
    harfNotu: input.grade,
    taranenSayfa: input.pagesScanned,
    bulguSayilari: input.counts,
    zayifAlanlar: worstCategories,
    enOnemliBulgular: input.topFindings.slice(0, 6),
    hizliKazanimlar: input.quickWins,
    kontrolListesi: input.checklist ?? null,
    aktifTest: input.activeTesting ?? null,
    oncekiTaramayaGore: input.diff
      ? {
          skorDegisimi: input.diff.scoreDelta,
          cozulen: input.diff.fixed.length,
          yeniCikan: input.diff.introduced.length,
          kotulesen: input.diff.worsened.length,
        }
      : null,
  };

  const response = await createStructured({
    model: MODEL,
    max_tokens: 4_000,
    system: [{ type: "text", text: SYSTEM, cache_control: { type: "ephemeral" } }],
    schema: SCHEMA,
    messages: [{ role: "user", content: JSON.stringify(payload, null, 2) }],
  });

  return parseJson<SummaryOutput>(textOf(response), "writeSummary");
}

/* ------------------------------------------------------------------ */

/** AI kullanılamadığında rapor yine de üretilsin diye şablon metin. */
export function fallbackSummary(input: SummaryInput): SummaryOutput {
  const { score, counts, pagesScanned } = input;
  const durum =
    score >= 90 ? "güçlü" : score >= 75 ? "iyi" : score >= 60 ? "orta" : score >= 40 ? "zayıf" : "kritik derecede zayıf";
  const acil = counts.blocker + counts.critical;
  const cl = input.checklist;
  const clText = cl ? ` Güvenlik kontrol listesinde ${cl.PASS ?? 0} kontrol geçti, ${cl.FAIL ?? 0} kontrol başarısız, ${cl.WARN ?? 0} kontrol uyarı verdi.` : "";
  const top = input.topFindings.slice(0, 3).map((f) => f.title);

  return {
    summary:
      `${pagesScanned} sayfa üzerinde yapılan değerlendirmede uygulamanın güvenlik durumu ${durum} (${score}/100).` +
      clText +
      (acil > 0
        ? ` ${acil} adet engelleyici/kritik bulgu var; öncelik: ${top.join(", ")}.`
        : ` Engelleyici veya kritik seviyede bulgu tespit edilmedi.`) +
      ` ${input.activeTesting ?? ""}`.trimEnd(),
    emailSubject: "Web uygulaması güvenlik değerlendirme sonuçları",
    clientEmail:
      `Merhaba [MÜŞTERİ],\n\n` +
      `Yetkilendirilmiş kapsamda uygulamanızın güvenlik durum değerlendirmesini tamamladık. Genel durum: ${durum} (${score}/100).\n\n` +
      (top.length > 0 ? `Öncelikli konular:\n${top.map((t) => `- ${t}`).join("\n")}\n\n` : "") +
      `Ayrıntılı bulgular, kanıtlar ve düzeltme önerileri ekteki raporda. Düzeltmeler sonrası yeniden test öneririz.\n\n` +
      `İyi çalışmalar,\n[AJANS]`,
    topPriorities: (input.quickWins.length > 0 ? input.quickWins : top).slice(0, 3),
  };
}
