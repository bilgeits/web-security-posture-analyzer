import { logger } from "../logger.js";
import type { AiExplanation, FindingGroup } from "../types.js";
import { MODEL, createStructured, parseJson, textOf } from "./client.js";
import { kbExplanation } from "../security/remediation.js";

/**
 * Teknik bulguyu ajansın MÜŞTERİSİNE anlatılabilir hale getirir.
 *
 * Bu ürünün asıl sattığı şey burası. Screaming Frog da kırık link bulur;
 * fark, ajansın raporu yazmak için harcadığı 2 saati sıfıra indirmek.
 *
 * Yapılandırılmış çıktı kullanıyoruz ki parse hatası yaşamayalım.
 */

const SCHEMA = {
  type: "object",
  properties: {
    items: {
      type: "array",
      items: {
        type: "object",
        properties: {
          rule: { type: "string", description: "Girdideki rule değeriyle birebir aynı olmalı" },
          title: { type: "string", description: "Müşterinin anlayacağı, 3-8 kelimelik başlık" },
          impact: {
            type: "string",
            description: "Bu sorun ziyaretçiyi veya işi nasıl etkiliyor. 1-2 cümle, jargonsuz.",
          },
          fix: {
            type: "string",
            description: "Geliştiricinin uygulayacağı somut adım. Genel tavsiye değil.",
          },
          codeSnippet: {
            type: "string",
            description: "Uygulanabilir kod parçası varsa. Yoksa boş string.",
          },
          effort: { type: "string", enum: ["dusuk", "orta", "yuksek"] },
          businessImpact: {
            type: "integer",
            minimum: 1,
            maximum: 5,
            description: "İş etkisi: 1 kozmetik, 5 doğrudan gelir/itibar kaybı",
          },
          likelyFalsePositive: {
            type: "boolean",
            description: "Kanıt zayıfsa veya bulgu kasıtlı bir tasarım tercihi olabilirse true",
          },
        },
        required: ["rule", "title", "impact", "fix", "codeSnippet", "effort", "businessImpact", "likelyFalsePositive"],
        additionalProperties: false,
      },
    },
  },
  required: ["items"],
  additionalProperties: false,
} as const;

const SYSTEM = `Sen savunma odaklı bir uygulama güvenliği uzmanısın (AppSec). Sana YETKİLİ bir
lab/test web uygulamasına karşı çalıştırılmış otomatik güvenlik değerlendirmesinin
bulguları verilecek. Her bulgu için risk açıklaması ve DÜZELTME (remediation) rehberi yaz.

Hedef okuyucu: uygulamanın geliştirici ekibi ve proje yöneticisi.

Alanların yazım kuralları:

"title": 3-8 kelime, sorunu söyle. Kural adını tekrarlama.
  Kötü: "no_login_rate_limiting"   İyi: "Giriş denemelerinde hız sınırı yok"

"impact": 1-2 cümle. Gerçekçi saldırı senaryosunu ve sonucunu anlat
  (ör. "Saldırgan sızdırılmış parola listeleriyle sınırsız deneme yapabilir").
  Kanıttaki gerçek değerleri kullan (deneme sayısı, başlık değeri), uydurma.

"fix": Geliştiricinin uygulayacağı somut, test edilebilir adım. Mümkünse ilgili
  standarda atıf yap (OWASP ASVS, NIST SP 800-63B, RFC). "Güvenliği artırın" gibi
  boş tavsiye verme.

"codeSnippet": Yapılandırma/kod düzeltmesi (nginx, Apache, Express/helmet,
  Set-Cookie satırı, parametreli sorgu vb.). Yoksa boş string.

"businessImpact": 1-5 RİSK puanı.
  5 = veri sızıntısı / hesap ele geçirme doğrudan mümkün (SQLi, açık .env, HTTPS yok)
  4 = ciddi saldırı kolaylaştırıcı (rate limit yok, HttpOnly yok, CORS yansıtma)
  3 = savunma katmanı eksik (CSP yok, clickjacking koruması yok)
  2 = bilgi sızıntısı / hijyen (sürüm bilgisi, SameSite yok)
  1 = en iyi uygulama önerisi

"likelyFalsePositive": Kanıt zayıfsa (ör. SPA'nın her yola 200 dönmesi, kasıtlı
  herkese açık API) true yap.

Mutlak kurallar:
- Türkçe yaz.
- YALNIZCA savunma ve düzeltme rehberi ver. İstismar (exploit) adımı, saldırı
  payload'u, atlatma tekniği YAZMA.
- Kanıtın dışına çıkma; görmediğin bir şeyi iddia etme. Abartma.
- Kullanıcı mesajında her bulgu için "referans" alanında bilgi tabanı metni
  olabilir: onunla çelişme, kanıta göre özelleştir.`;

export async function explainFindings(
  groups: FindingGroup[],
  context: { siteUrl: string; cms: string; ecommerce: boolean },
): Promise<Map<string, AiExplanation>> {
  if (groups.length === 0) return new Map();

  // info seviyesindeki envanter bulguları açıklama gerektirmez
  const explainable = groups.filter((g) => g.severity !== "info");
  if (explainable.length === 0) return new Map();

  const payload = explainable.map((g) => ({
    rule: g.rule,
    category: g.category,
    severity: g.severity,
    affectedPageCount: g.pages.length,
    samplePages: g.pages.slice(0, 3),
    evidence: g.evidence.slice(0, 3),
    referans: kbExplanation(g.rule) ?? null,
  }));

  const response = await createStructured({
    model: MODEL,
    max_tokens: 16_000,
    // Sistem promptu her taramada aynı → önbelleğe alınır, tekrar eden
    // isteklerde girdi maliyeti ~%90 düşer.
    system: [{ type: "text", text: SYSTEM, cache_control: { type: "ephemeral" } }],
    schema: SCHEMA,
    messages: [
      {
        role: "user",
        content:
          `Site: ${context.siteUrl}\n` +
          `CMS: ${context.cms}\n` +
          `E-ticaret: ${context.ecommerce ? "evet" : "hayır"}\n\n` +
          `Bulgular:\n${JSON.stringify(payload, null, 2)}`,
      },
    ],
  });

  const parsed = parseJson<{ items: AiExplanation[] }>(textOf(response), "explainFindings");
  const map = new Map<string, AiExplanation>();

  for (const item of parsed.items) {
    map.set(item.rule, {
      ...item,
      codeSnippet: item.codeSnippet?.trim() || undefined,
    });
  }

  const missing = explainable.filter((g) => !map.has(g.rule));
  if (missing.length > 0) {
    logger.warn({ rules: missing.map((m) => m.rule) }, "AI bazı bulgular için açıklama üretmedi");
  }

  return map;
}
