import type { Browser, Page } from "playwright";

/* ------------------------------------------------------------------ */
/* Bulgu modeli                                                        */
/* ------------------------------------------------------------------ */

export const SEVERITIES = ["blocker", "critical", "major", "minor", "info"] as const;
export type Severity = (typeof SEVERITIES)[number];

export const CATEGORIES = [
  /* --- Güvenlik durum analizörü kategorileri (ana odak) --- */
  "tls", // HTTPS/TLS: yönlendirme, sertifika, protokol, HSTS, karışık içerik
  "headers", // güvenlik başlıkları, CSP kalitesi, CORS, sürüm sızıntısı
  "cookies", // Secure / HttpOnly / SameSite bayrakları
  "auth", // giriş/kayıt: parola politikası, MFA, rate limiting, genel hata mesajı
  "errors", // ayrıntılı hata mesajı / stack trace / debug sayfası
  "owasp", // seçili OWASP Top 10 zayıflıkları (XSS, SQLi, açık yönlendirme, ...)
  /* --- Eski Web QA kategorileri (legacy, "full" profilinde) --- */
  "links", // kırık link, yönlendirme zinciri
  "forms", // form yapısı ve validasyon
  "mobile", // responsive davranış
  "seo", // arama motoru temelleri
  "perf", // hız / Core Web Vitals
  "spelling", // yazım ve dilbilgisi
  "a11y", // erişilebilirlik (WCAG)
  "security", // başlıklar, HTTPS, bilgi sızıntısı
  "content", // eksik görsel, placeholder metin, iletişim tutarlılığı
  "legal", // KVKK / GDPR / mesafeli satış
  "analytics", // GA4, GTM, Meta Pixel vb.
  "launch", // teslim öncesi kontrol listesi
  "cms", // WordPress / Shopify'a özel
  "visual", // görsel regresyon
] as const;
export type Category = (typeof CATEGORIES)[number];

export interface Finding {
  category: Category;
  /** Makine okunur kural kimliği, örn. "broken_link". Gruplama anahtarı. */
  rule: string;
  severity: Severity;
  pageUrl: string;
  /** Sorunlu elementin CSS seçicisi (varsa) */
  selector?: string;
  /** Ham teknik kanıt — raporda "kanıtı göster" bölümünde kullanılır */
  evidence: Record<string, unknown>;
  /** Artefakt anahtarı (ekran görüntüsü) */
  screenshot?: string;
  /**
   * 0–1 arası güven. 1 = kesin (HTTP 404 döndü).
   * 0.6 altındaki bulgular rapora "gözden geçirin" notuyla girer.
   */
  confidence?: number;
  /** CVSS v3.1 şiddet puanı (güvenlik bulguları için; src/security/severity.ts atar) */
  cvss?: CvssInfo;
}

export interface CvssInfo {
  /** 0.0–10.0 temel puan */
  score: number;
  /** Ör. "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" */
  vector: string;
  /** Yok / Düşük / Orta / Yüksek / Kritik (CVSS v3.1 nitel ölçeği) */
  rating: string;
  /** Puanın kaynağı: "osv" = OSV/GitHub Advisory CVE kaydı, "kb" = bu projenin değerlendirici vektörü */
  source: "osv" | "kb" | "yerel-liste";
  /** Puanın dayandığı CVE / GHSA kimlikleri (varsa) */
  ids?: string[];
}

/* ------------------------------------------------------------------ */
/* Teknoloji parmak izi                                                */
/* ------------------------------------------------------------------ */

export type CmsKind = "wordpress" | "shopify" | "wix" | "squarespace" | "webflow" | "unknown";

export interface TechFingerprint {
  cms: CmsKind;
  cmsVersion?: string;
  /** Tespit edilen analitik/pazarlama etiketleri */
  tags: {
    ga4: boolean;
    gtm: boolean;
    metaPixel: boolean;
    hotjar: boolean;
    clarity: boolean;
    yandexMetrica: boolean;
  };
  /** E-ticaret sinyali görüldü mü (sepet, ürün şeması, ödeme) */
  ecommerce: boolean;
  frameworks: string[];
}

/* ------------------------------------------------------------------ */
/* Tarama girdileri                                                    */
/* ------------------------------------------------------------------ */

export const SCAN_PROFILES = ["passive", "active", "full", "prelaunch", "health", "seo"] as const;
export type ScanProfile = (typeof SCAN_PROFILES)[number];

export interface ScanOptions {
  baseUrl: string;
  profile: ScanProfile;
  /** Açıkça çalıştırılacak kontroller. Boşsa profil belirler. */
  checks: Category[];
  maxPages: number;
  /** Sayfa dili — yazım kontrolü ve AI çıktısı için */
  language: "tr" | "en";
  /**
   * Formlar gerçekten gönderilsin mi?
   * VARSAYILAN KAPALI — müşterinin CRM'ine test kaydı düşürmemek için.
   */
  submitForms: boolean;
  /** robots.txt kurallarına uy (varsayılan açık) */
  respectRobots: boolean;
  /**
   * "Müdahaleci" kontroller çalışsın mı? VARSAYILAN KAPALI.
   *
   * Pasif kontroller sitenin normal ziyaretçi gibi eriştiği sayfaları okur —
   * bir tarayıcının veya Googlebot'un yaptığından farksızdır.
   *
   * Müdahaleci kontroller ise sitenin YAYINLAMADIĞI yolları dener:
   * /.env, /.git/config, /wp-config.php.bak, /backup.zip, xmlrpc.php'ye POST,
   * kullanıcı listesi çekme. Bunlar güvenlik açığı taraması sayılır ve
   * site sahibinin açık izni olmadan yapılması hukuken sorun yaratabilir.
   *
   * Yalnızca sahipliği doğrulanmış sitelerde açılmalıdır.
   */
  allowIntrusive: boolean;
  /**
   * Aktif güvenlik testlerinin gönderilebileceği, YETKİ VERİLMİŞ alan adları.
   * Yerel/lab adresleri (localhost, 127.x, 10.x, 192.168.x, *.lab, *.test…)
   * her zaman kapsamdadır. Platformda doğrulanmış alan adı otomatik eklenir.
   */
  authorizedScope?: string[];
  /** Giriş sayfasının adresi (SPA'larda keşfedilemeyebilir), örn. http://localhost:3000/#/login */
  loginUrl?: string;
  /** Kayıt sayfasının adresi (parola politikası testi için) */
  registerUrl?: string;
  /**
   * Lab ortamında var olduğu BİLİNEN bir kullanıcı adı/e-posta.
   * Verilirse "genel hata mesajı" testi bu kullanıcı + yanlış parola ile
   * var olmayan kullanıcının yanıtını karşılaştırır (kullanıcı numaralandırma).
   */
  knownUser?: string;
  /**
   * Lab ortamında kimliği doğrulanmış tarama için oturum çerezi
   * ("PHPSESSID=...; security=low"). Yalnızca hedef adrese gönderilir.
   * Giriş denemeleri her zaman ANONİM yapılır.
   */
  sessionCookie?: string;
  /** Lab CA sertifikası (PEM dosya yolu): kendi CA'nızla imzalı lab sertifikasını güvenilir say */
  caFile?: string;
  /** Rate limiting testi için en fazla kaç başarısız giriş denemesi (varsayılan 8, üst sınır 20) */
  rateLimitAttempts?: number;
  /** Görsel regresyon için karşılaştırılacak önceki tarama */
  baselineScanId?: string;
  /** Rakip kıyaslaması için ikinci bir site */
  competitorUrl?: string;
}

/* ------------------------------------------------------------------ */
/* Kontrol bağlamları                                                  */
/* ------------------------------------------------------------------ */

export interface ConsoleError {
  type: "error" | "warning" | "pageerror";
  text: string;
  location?: string;
}

export interface FailedRequest {
  url: string;
  status: number;
  resourceType: string;
}

/** Tek bir sayfa için toplanan her şey. Sayfa seviyesi kontrollere verilir. */
export interface PageContext {
  url: string;
  /** Yükleme sonrası DOM (JS çalıştıktan sonra) */
  html: string;
  page: Page;
  status: number;
  headers: Record<string, string>;
  consoleErrors: ConsoleError[];
  failedRequests: FailedRequest[];
  tech: TechFingerprint;
  /** Sayfadaki tüm mutlak href'ler */
  links: string[];
  /** Yükleme süresi (ms) */
  loadTimeMs: number;
  /** Aynı siteden gelen Set-Cookie başlıkları (yükleme sırasında dinlenir) */
  setCookies: Array<{ url: string; raw: string }>;
  /** Sayfanın yaptığı aynı-site XHR/fetch istekleri */
  apiRequests: Array<{ method: string; url: string; status: number }>;
  /** Tarayıcıda tespit edilen istemci kütüphaneleri */
  libraries: Array<{ name: string; version: string }>;
}

/** Tüm tarama için ortak bağlam. Site seviyesi kontrollere verilir. */
export interface SiteContext {
  baseUrl: string;
  origin: string;
  browser: Browser;
  /** Taranan sayfaların URL listesi */
  pages: string[];
  /** Sayfa seviyesi kontrollerden toplanan özet veriler */
  pageSummaries: PageSummary[];
  tech: TechFingerprint;
  robotsTxt: string | null;
  /**
   * Aktif testler için yetki/kapsam/bütçe kontrollü istek aracı.
   * null ise aktif testler ÇALIŞMAZ (pasif mod ya da kapsam dışı hedef).
   */
  active: import("./security/prober.js").ActiveProber | null;
}

/** Sayfa kapandıktan sonra elde tutulan hafif özet (bellek için) */
export interface PageSummary {
  url: string;
  status: number;
  title: string;
  metaDescription: string;
  h1: string[];
  canonical: string | null;
  wordCount: number;
  links: string[];
  /** İletişim tutarlılığı kontrolü için */
  phones: string[];
  emails: string[];
  loadTimeMs: number;
  /* --- Güvenlik analizi için toplanan pasif veriler --- */
  /** Ana belge yanıt başlıkları (küçük harf) */
  headers: Record<string, string>;
  /** Bu sayfa yüklenirken aynı siteden gelen Set-Cookie başlıkları */
  setCookies: Array<{ url: string; raw: string }>;
  /** Sayfanın yaptığı aynı-site XHR/fetch istekleri (API uç noktaları) */
  apiRequests: Array<{ method: string; url: string; status: number }>;
  /** <script src> adresleri */
  scripts: Array<{ src: string; integrity: boolean; crossOrigin: boolean }>;
  /** Formların güvenlik açısından özeti */
  forms: FormSummary[];
  /** Tarayıcıda tespit edilen istemci kütüphane sürümleri (jQuery vb.) */
  libraries: Array<{ name: string; version: string }>;
  /** Görünür metnin kısaltılmış hali (MFA / parola politikası ipuçları için) */
  textSample: string;
}

export interface FormSummary {
  pageUrl: string;
  action: string;
  method: string;
  /** login | register | password_change | search | other */
  kind: "login" | "register" | "password_change" | "search" | "other";
  passwordFields: Array<{ name: string; minLength: number | null; pattern: string | null; autocomplete: string | null }>;
  hasCsrfToken: boolean;
  hasCaptcha: boolean;
  hasOtpField: boolean;
  fieldNames: string[];
}

/** Aktif test sırasında gönderilen her isteğin kaydı (rapora girer). */
export interface AuditEntry {
  at: string;
  check: string;
  method: string;
  url: string;
  purpose: string;
  status?: number;
}

/* ------------------------------------------------------------------ */
/* Kontrol arayüzleri                                                  */
/* ------------------------------------------------------------------ */

export interface PageCheck {
  id: string;
  category: Category;
  /** Bu kontrolün çalışması için gereken ortam değişkeni (yoksa atlanır) */
  requiresEnv?: string;
  run(ctx: PageContext, opts: ScanOptions): Promise<Finding[]>;
}

export interface SiteCheck {
  id: string;
  category: Category;
  requiresEnv?: string;
  run(ctx: SiteContext, opts: ScanOptions): Promise<Finding[]>;
}

/* ------------------------------------------------------------------ */
/* AI çıktı modeli                                                     */
/* ------------------------------------------------------------------ */

export interface FindingGroup {
  key: string; // "category:rule"
  category: Category;
  rule: string;
  severity: Severity;
  pages: string[];
  evidence: Record<string, unknown>[];
  confidence: number;
  /** Gruptaki en yüksek CVSS puanı */
  cvss?: CvssInfo;
}

export interface AiExplanation {
  rule: string;
  /** Müşterinin anlayacağı başlık */
  title: string;
  /** "Bu sorun ziyaretçinizi nasıl etkiliyor" */
  impact: string;
  /** Geliştiriciye somut düzeltme adımı */
  fix: string;
  /** Varsa uygulanabilir kod parçası */
  codeSnippet?: string;
  effort: "dusuk" | "orta" | "yuksek";
  /** 1–5, iş etkisi. Öncelik matrisinde kullanılır. */
  businessImpact: number;
  /** AI bu bulgunun yanlış pozitif olabileceğini düşünüyorsa true */
  likelyFalsePositive: boolean;
  /** OWASP Top 10:2025 eşlemesi (güvenlik bulguları için) */
  owasp?: string;
  /** İlgili CWE kimliği */
  cwe?: string;
  /** Metnin kaynağı: LLM mi statik bilgi tabanı mı */
  source?: "ai" | "kb";
}

export interface ScanReport {
  score: number;
  grade: "A" | "B" | "C" | "D" | "F";
  summary: string;
  /** Ajansın müşterisine gönderebileceği hazır e-posta metni */
  clientEmail: string;
  categoryScores: Record<Category, number>;
  quickWins: string[];
  groups: Array<FindingGroup & { ai?: AiExplanation }>;
}
