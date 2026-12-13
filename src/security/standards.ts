/**
 * KAYNAKLAR VE STANDARTLAR
 *
 * Araçtaki her zafiyet kimliği (OWASP kategorisi, CWE numarası, CVE ve CVSS
 * puanı) aşağıdaki herkese açık, uluslararası kabul görmüş kaynaklara
 * dayanır. Rapor "Kaynaklar ve standartlar" bölümünü bu listeden üretir;
 * kaynak eklemek/güncellemek için yalnızca bu dosya değiştirilir.
 *
 * Kimlik türleri:
 *   OWASP Top 10  → risk KATEGORİSİ   (ör. A05:2025 Injection)
 *   CWE           → zayıflık TÜRÜ     (ör. CWE-89 SQL Injection)
 *   CVE           → belirli bir ürün sürümündeki SOMUT açık (ör. CVE-2020-11023)
 *   CVSS          → bir açığın 0-10 arası şiddet puanı
 */

export interface Source {
  id: string;
  name: string;
  publisher: string;
  version: string;
  url: string;
  usedFor: string;
}

export const SOURCES: Source[] = [
  {
    id: "owasp-top10-2025",
    name: "OWASP Top 10:2025",
    publisher: "OWASP Foundation",
    version: "2025 (güncel sürüm)",
    url: "https://owasp.org/Top10/2025/",
    usedFor: "Her bulgunun risk kategorisi (A01–A10). Kategori, OWASP'ın her kategori sayfasında yayımladığı CWE eşleme listesine göre atanır.",
  },
  {
    id: "owasp-top10-2021",
    name: "OWASP Top 10:2021",
    publisher: "OWASP Foundation",
    version: "2021",
    url: "https://owasp.org/Top10/2021/",
    usedFor: "Yalnızca karşılaştırma: kontrol listesinde her satırın 2021 karşılığı da gösterilir.",
  },
  {
    id: "cwe",
    name: "Common Weakness Enumeration (CWE)",
    publisher: "MITRE Corporation (ABD CISA desteğiyle)",
    version: "CWE List 4.x",
    url: "https://cwe.mitre.org/",
    usedFor: "Her kuralın zayıflık türü numarası (ör. CWE-79, CWE-307).",
  },
  {
    id: "osv",
    name: "OSV — Open Source Vulnerabilities veritabanı",
    publisher: "Google / OpenSSF (açık kaynak)",
    version: "Canlı API (api.osv.dev/v1)",
    url: "https://osv.dev/",
    usedFor: "Sitede tespit edilen JavaScript kütüphanesi sürümlerinin bilinen açıkları (CVE/GHSA kimlikleri ve CVSS vektörleri). GitHub Advisory Database ve NVD verilerini birleştirir.",
  },
  {
    id: "ghsa",
    name: "GitHub Advisory Database",
    publisher: "GitHub",
    version: "Canlı (OSV üzerinden)",
    url: "https://github.com/advisories",
    usedFor: "OSV'nin npm paketleri için kullandığı birincil kaynak; her açığa insan tarafından incelenmiş CVSS vektörü atar.",
  },
  {
    id: "nvd",
    name: "National Vulnerability Database (NVD)",
    publisher: "NIST (ABD Ulusal Standartlar ve Teknoloji Enstitüsü)",
    version: "Canlı",
    url: "https://nvd.nist.gov/",
    usedFor: "Raporda her CVE kimliği NVD kaydına bağlanır.",
  },
  {
    id: "cvss31",
    name: "Common Vulnerability Scoring System v3.1",
    publisher: "FIRST.org",
    version: "3.1 (Haziran 2019)",
    url: "https://www.first.org/cvss/v3.1/specification-document",
    usedFor: "CVE'lerin şiddet puanı. Vektörden puan, spesifikasyonun 7. bölümündeki formülle hesaplanır (src/security/cvss.ts).",
  },
];

/* ------------------------------------------------------------------ */
/* OWASP Top 10:2025                                                   */
/* ------------------------------------------------------------------ */

export const OWASP_2025: Record<string, string> = {
  A01: "Broken Access Control",
  A02: "Security Misconfiguration",
  A03: "Software Supply Chain Failures",
  A04: "Cryptographic Failures",
  A05: "Injection",
  A06: "Insecure Design",
  A07: "Authentication Failures",
  A08: "Software or Data Integrity Failures",
  A09: "Security Logging and Alerting Failures",
  A10: "Mishandling of Exceptional Conditions",
};

/** Raporda kısa Türkçe açıklama. */
export const OWASP_2025_TR: Record<string, string> = {
  A01: "Erişim Kontrolü Hataları",
  A02: "Güvenlik Yanlış Yapılandırması",
  A03: "Yazılım Tedarik Zinciri Hataları",
  A04: "Kriptografik Hatalar",
  A05: "Enjeksiyon",
  A06: "Güvensiz Tasarım",
  A07: "Kimlik Doğrulama Hataları",
  A08: "Yazılım veya Veri Bütünlüğü Hataları",
  A09: "Güvenlik Loglama ve Alarm Hataları",
  A10: "İstisnai Durumların Yanlış Ele Alınması",
};

export const OWASP_2021: Record<string, string> = {
  A01: "Broken Access Control",
  A02: "Cryptographic Failures",
  A03: "Injection",
  A04: "Insecure Design",
  A05: "Security Misconfiguration",
  A06: "Vulnerable and Outdated Components",
  A07: "Identification and Authentication Failures",
  A08: "Software and Data Integrity Failures",
  A09: "Security Logging and Monitoring Failures",
  A10: "Server-Side Request Forgery",
};

/** "A05" → "A05:2025 Injection" */
export function owasp2025Label(code: string): string {
  return `${code}:2025 ${OWASP_2025[code] ?? ""}`.trim();
}

/**
 * Kategorisi doğrudan OWASP'ın CWE listesinden GELMEYEN kurallar.
 * Bu kuralların CWE'si OWASP 2025 listelerinde yer almadığı (ya da kuralın
 * CWE'si olmadığı) için kategori, OWASP'ın kategori TANIMINA göre atanmıştır.
 * Diğer tüm kurallarda kategori = kuralın CWE'sinin bulunduğu OWASP listesi.
 */
export const MAPPED_BY_DESCRIPTION = new Set<string>([
  "http_redirect_not_https",
  "ssl_expiring_soon",
  "weak_hsts",
  "weak_csp",
  "csp_report_only",
  "missing_referrer_policy",
  "missing_permissions_policy",
  "inconsistent_security_headers",
  "cors_wildcard",
  "cookie_samesite_none_insecure",
  "login_error_reveals_account",
  "user_enumeration_login",
  "exposed_git_dir",
  "exposed_backup",
  "exposed_server_status",
  "exposed_actuator",
  "missing_security_txt",
]);

/**
 * OWASP Top 10:2025 kapsamında olup dışarıdan (kara kutu) taramayla
 * ölçülemeyen kategoriler. Raporda açıkça "kapsam dışı" yazılır.
 */
export const OUT_OF_SCOPE_2025: Record<string, string> = {
  A09: "Loglama ve alarm sunucunun içinde gerçekleşir; dışarıdan gönderilen bir istek, saldırının kaydedilip kaydedilmediğini veya birine alarm gidip gitmediğini göremez. Bu kategori yalnızca sunucu/log sistemine erişimle denetlenebilir.",
};
