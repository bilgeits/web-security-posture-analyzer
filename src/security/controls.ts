import type { Category, FindingGroup } from "../types.js";
import { OWASP_2021, OWASP_2025_TR } from "./standards.js";

/**
 * GÜVENLİK KONTROL LİSTESİ (security checklist)
 *
 * Her kontrol; hangi kurallar tetiklenirse BAŞARISIZ, hangi kurallar
 * "uygulanamaz" anlamına gelir ve pasif mi aktif mi olduğu bilgisini taşır.
 * Raporun kontrol listesi tablosu ve akademik rapordaki test matrisi buradan
 * üretilir.
 *
 * Durumlar:
 *   PASS        kontrol çalıştı, sorun bulunmadı
 *   FAIL        kritik/önemli bulgu var
 *   WARN        yalnızca küçük veya düşük güvenli bulgu var
 *   MANUAL      dışarıdan kesin karar verilemez, manuel doğrulama gerekir
 *   N/A         hedefte ilgili yüzey yok (ör. giriş formu bulunamadı)
 *   NOT_TESTED  kategori çalışmadı ya da aktif test yetkisi yoktu
 */

export type ControlStatus = "PASS" | "FAIL" | "WARN" | "MANUAL" | "N/A" | "NOT_TESTED";

export interface Control {
  id: string;
  title: string;
  category: Category;
  /** OWASP Top 10:2025 kodu (ilk failRule'un resmi CWE eşlemesinden; bkz. standards.ts) */
  owasp: string;
  /** Aynı kontrolün OWASP Top 10:2021 karşılığı (eski kaynaklarla karşılaştırma için) */
  owasp2021: string;
  mode: "pasif" | "aktif";
  failRules: string[];
  naRules?: string[];
  /** Bu kural görülürse kontrol GEÇTİ sayılır (ör. rate limit tespit edildi) */
  passRules?: string[];
  /** Aktif kontrolün aktif mod olmadan da kısmen çalışan pasif bir parçası varsa */
  partialPassive?: boolean;
  /** Kural tetiklenmese bile sonucun dışarıdan kesin olmadığını belirtir */
  manualIfClean?: boolean;
  /** Bu kural görülürse ölçüm yapılamadı demektir: TEST EDİLMEDİ */
  skipRules?: string[];
}

export const CONTROLS: Control[] = [
  { id: "TLS-01", title: "Uygulama yalnızca HTTPS üzerinden sunuluyor", category: "tls", owasp: "A04", owasp2021: "A02", mode: "pasif", failRules: ["site_not_https", "http_serves_content", "http_redirect_not_https", "credentials_over_http"] },
  { id: "TLS-02", skipRules: ["tls_measurement_unavailable"], title: "Geçerli ve güvenilir TLS sertifikası", category: "tls", owasp: "A07", owasp2021: "A02", mode: "pasif", failRules: ["tls_cert_untrusted", "ssl_expiring_soon"], naRules: ["site_not_https"] },
  { id: "TLS-03", skipRules: ["tls_measurement_unavailable"], title: "Yalnızca TLS 1.2+ protokolleri", category: "tls", owasp: "A04", owasp2021: "A02", mode: "pasif", failRules: ["tls_legacy_protocol", "tls_weak_protocol_negotiated"], naRules: ["site_not_https"] },
  { id: "TLS-04", title: "HSTS etkin ve yeterli süreli", category: "tls", owasp: "A04", owasp2021: "A05", mode: "pasif", failRules: ["missing_hsts", "weak_hsts"], naRules: ["site_not_https"] },
  { id: "TLS-05", title: "Karışık içerik (mixed content) yok", category: "tls", owasp: "A06", owasp2021: "A02", mode: "pasif", failRules: ["mixed_content"], naRules: ["site_not_https"] },

  { id: "HDR-01", title: "Content-Security-Policy tanımlı ve güçlü", category: "headers", owasp: "A06", owasp2021: "A05", mode: "pasif", failRules: ["missing_csp", "weak_csp", "csp_report_only"] },
  { id: "HDR-02", title: "Clickjacking koruması (XFO / frame-ancestors)", category: "headers", owasp: "A06", owasp2021: "A05", mode: "pasif", failRules: ["missing_frame_protection"] },
  { id: "HDR-03", title: "X-Content-Type-Options: nosniff", category: "headers", owasp: "A06", owasp2021: "A05", mode: "pasif", failRules: ["missing_nosniff"] },
  { id: "HDR-04", title: "Referrer-Policy / Permissions-Policy", category: "headers", owasp: "A02", owasp2021: "A05", mode: "pasif", failRules: ["missing_referrer_policy", "missing_permissions_policy"] },
  { id: "HDR-05", title: "Sunucu/çerçeve sürüm bilgisi gizli", category: "headers", owasp: "A01", owasp2021: "A05", mode: "pasif", failRules: ["version_disclosure", "default_error_page_version"] },
  { id: "HDR-06", title: "CORS politikası kısıtlı", category: "headers", owasp: "A02", owasp2021: "A05", mode: "aktif", failRules: ["cors_origin_reflected", "cors_wildcard_with_credentials", "cors_wildcard"], partialPassive: true },

  { id: "CK-01", title: "Çerezlerde Secure bayrağı", category: "cookies", owasp: "A02", owasp2021: "A05", mode: "pasif", failRules: ["cookie_missing_secure", "cookie_samesite_none_insecure"], naRules: ["no_cookies_observed"] },
  { id: "CK-02", title: "Oturum çerezlerinde HttpOnly", category: "cookies", owasp: "A02", owasp2021: "A05", mode: "pasif", failRules: ["cookie_missing_httponly"], naRules: ["no_cookies_observed"] },
  { id: "CK-03", title: "Çerezlerde SameSite özniteliği", category: "cookies", owasp: "A01", owasp2021: "A01", mode: "pasif", failRules: ["cookie_missing_samesite"], naRules: ["no_cookies_observed"] },

  { id: "AUTH-01", title: "Çok faktörlü kimlik doğrulama (MFA) mevcut", category: "auth", owasp: "A07", owasp2021: "A07", mode: "pasif", failRules: ["mfa_not_detected"], passRules: ["mfa_indicators_found"], naRules: ["login_form_not_found"], manualIfClean: true },
  { id: "AUTH-02", title: "Parola politikası (min. 8 karakter, yaygın parola engeli)", category: "auth", owasp: "A07", owasp2021: "A07", mode: "pasif", failRules: ["weak_password_min_length", "weak_password_accepted_client", "common_password_not_blocked", "password_policy_not_visible"], naRules: ["registration_form_not_found"] },
  { id: "AUTH-03", title: "Giriş denemelerinde hız sınırlaması (rate limiting)", category: "auth", owasp: "A07", owasp2021: "A07", mode: "aktif", failRules: ["no_login_rate_limiting"], passRules: ["login_rate_limit_detected"], naRules: ["login_form_not_found"] },
  { id: "AUTH-04", title: "Genel giriş hata mesajı (kullanıcı numaralandırma yok)", category: "auth", owasp: "A07", owasp2021: "A07", mode: "aktif", failRules: ["login_error_reveals_account", "user_enumeration_login"], passRules: ["generic_login_error"], naRules: ["login_form_not_found"] },
  { id: "AUTH-05", title: "Kimlik bilgileri güvenli taşınıyor (POST + HTTPS)", category: "auth", owasp: "A06", owasp2021: "A04", mode: "pasif", failRules: ["password_form_uses_get", "credentials_over_http"], naRules: ["login_form_not_found"] },

  { id: "ERR-01", title: "Hata mesajları genel (stack trace / iç yol yok)", category: "errors", owasp: "A10", owasp2021: "A05", mode: "aktif", failRules: ["verbose_error_message"], partialPassive: true },

  { id: "OWA-01", title: "SQL enjeksiyonu (hata tabanlı) yok", category: "owasp", owasp: "A05", owasp2021: "A03", mode: "aktif", failRules: ["sql_injection_error_based", "input_causes_server_error"], naRules: ["no_injection_targets"] },
  { id: "OWA-02", title: "Yansıyan XSS yok", category: "owasp", owasp: "A05", owasp2021: "A03", mode: "aktif", failRules: ["reflected_xss"], naRules: ["no_injection_targets"] },
  { id: "OWA-03", title: "Açık yönlendirme yok", category: "owasp", owasp: "A01", owasp2021: "A01", mode: "aktif", failRules: ["open_redirect"] },
  { id: "OWA-04", title: "Hassas dosya/dizin açıkta değil, dizin listeleme kapalı", category: "owasp", owasp: "A01", owasp2021: "A05", mode: "aktif", failRules: ["exposed_env_file", "exposed_git_dir", "exposed_backup", "exposed_phpinfo", "exposed_server_status", "exposed_actuator", "directory_listing"], partialPassive: true },
  { id: "OWA-05", title: "Kaynak kodda sır/anahtar yok", category: "owasp", owasp: "A07", owasp2021: "A02", mode: "pasif", failRules: ["exposed_secret", "developer_comments_in_source"] },
  { id: "OWA-06", title: "Bilinen açıklı istemci kütüphanesi yok", category: "owasp", owasp: "A03", owasp2021: "A06", mode: "pasif", failRules: ["vulnerable_js_library"] },
  { id: "OWA-07", title: "Üçüncü taraf script bütünlüğü (SRI)", category: "owasp", owasp: "A08", owasp2021: "A08", mode: "pasif", failRules: ["third_party_script_without_sri"] },
  { id: "OWA-08", title: "Formlarda CSRF koruması", category: "owasp", owasp: "A01", owasp2021: "A01", mode: "pasif", failRules: ["form_without_csrf_token"] },
];

/** Kontrol listesinde gösterilen OWASP Top 10:2025 başlıkları (Türkçe). Kaynak: https://owasp.org/Top10/2025/ */
export const OWASP_TITLES: Record<string, string> = OWASP_2025_TR;
/** 2021 karşılık sütunu için başlıklar. Kaynak: https://owasp.org/Top10/2021/ */
export const OWASP_TITLES_2021: Record<string, string> = OWASP_2021;

export interface ChecklistRow extends Control {
  status: ControlStatus;
  evidenceRules: string[];
  pages: number;
}

export function evaluateChecklist(
  groups: FindingGroup[],
  categoriesRun: Category[],
  activeEnabled: boolean,
): ChecklistRow[] {
  const byRule = new Map(groups.map((g) => [g.rule, g]));
  const ran = new Set(categoriesRun);

  return CONTROLS.map((c) => {
    const failed = c.failRules.map((r) => byRule.get(r)).filter((g): g is FindingGroup => !!g);
    const base = { ...c, evidenceRules: failed.map((g) => g.rule), pages: failed.reduce((n, g) => n + g.pages.length, 0) };

    if (!ran.has(c.category)) return { ...base, status: "NOT_TESTED" as const };
    if (c.skipRules?.some((r) => byRule.has(r))) return { ...base, status: "NOT_TESTED" as const };
    if (failed.length > 0) {
      const serious = failed.some((g) => ["blocker", "critical", "major"].includes(g.severity) && g.confidence >= 0.6);
      return { ...base, status: serious ? ("FAIL" as const) : ("WARN" as const) };
    }
    if (c.passRules?.some((r) => byRule.has(r))) return { ...base, status: "PASS" as const };
    if (c.naRules?.some((r) => byRule.has(r))) return { ...base, status: "N/A" as const };
    if (c.mode === "aktif" && !activeEnabled && !c.partialPassive) return { ...base, status: "NOT_TESTED" as const };
    if (c.manualIfClean) return { ...base, status: "MANUAL" as const };
    return { ...base, status: "PASS" as const };
  });
}

export function checklistStats(rows: ChecklistRow[]): Record<ControlStatus, number> {
  const s: Record<ControlStatus, number> = { PASS: 0, FAIL: 0, WARN: 0, MANUAL: 0, "N/A": 0, NOT_TESTED: 0 };
  for (const r of rows) s[r.status]++;
  return s;
}
