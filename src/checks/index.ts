import type { Category, PageCheck, ScanProfile, SiteCheck } from "../types.js";
import { a11yCheck } from "./a11y.js";
import { analyticsCheck } from "./analytics.js";
import { cmsCheck } from "./cms.js";
import { contentPageCheck, contentSiteCheck } from "./content.js";
import { formsCheck } from "./forms.js";
import { launchPageCheck, launchSiteCheck } from "./launch.js";
import { legalPageCheck, legalSiteCheck } from "./legal.js";
import { linksCheck } from "./links.js";
import { mobileCheck } from "./mobile.js";
import { performanceCheck } from "./performance.js";
import { seoPageCheck, seoSiteCheck } from "./seo.js";
import { securityPageCheck, securitySiteCheck } from "./security.js";
import { spellingCheck } from "./spelling.js";
import { authSiteCheck } from "./sec-auth.js";
import { cookiesSiteCheck } from "./sec-cookies.js";
import { errorsPageCheck, errorsSiteCheck } from "./sec-errors.js";
import { headersSiteCheck } from "./sec-headers.js";
import { owaspPageCheck, owaspSiteCheck } from "./sec-owasp.js";
import { tlsPageCheck, tlsSiteCheck } from "./sec-tls.js";

export const PAGE_CHECKS: PageCheck[] = [
  tlsPageCheck,
  errorsPageCheck,
  owaspPageCheck,
  linksCheck,
  seoPageCheck,
  mobileCheck,
  formsCheck,
  performanceCheck,
  spellingCheck,
  a11yCheck,
  securityPageCheck,
  contentPageCheck,
  legalPageCheck,
  launchPageCheck,
];

export const SITE_CHECKS: SiteCheck[] = [
  tlsSiteCheck,
  headersSiteCheck,
  cookiesSiteCheck,
  // Sıra önemli: giriş denemeleri oturumu düşürebileceği için en sonda
  errorsSiteCheck,
  owaspSiteCheck,
  authSiteCheck,
  seoSiteCheck,
  securitySiteCheck,
  contentSiteCheck,
  legalSiteCheck,
  analyticsCheck,
  launchSiteCheck,
  cmsCheck,
];

/**
 * Tarama profilleri.
 *
 * Ajans her seferinde her şeyi taramak istemez:
 *  - prelaunch: siteyi teslim etmeden önce. Utandırıcı hatalara odaklanır.
 *  - health:    aylık düzenli izleme. Bozulmaları yakalar.
 *  - seo:       içerik ekibi için. Sadece arama görünürlüğü.
 *  - full:      her şey. İlk tarama ve derin denetim.
 */
/** Güvenlik durum analizörünün kategorileri */
export const SECURITY_CATEGORIES: Category[] = ["tls", "headers", "cookies", "auth", "errors", "owasp"];

export const PROFILES: Record<ScanProfile, { label: string; checks: Category[]; maxPages: number }> = {
  passive: {
    label: "Pasif Güvenlik Değerlendirmesi",
    checks: SECURITY_CATEGORIES,
    maxPages: 15,
  },
  active: {
    label: "Aktif Güvenlik Değerlendirmesi (yetkili hedef)",
    checks: SECURITY_CATEGORIES,
    maxPages: 15,
  },
  prelaunch: {
    label: "(Eski QA) Teslim Öncesi Kontrol",
    checks: ["launch", "content", "links", "forms", "mobile", "seo", "legal", "analytics", "security"],
    maxPages: 25,
  },
  health: {
    label: "(Eski QA) Aylık Sağlık Taraması",
    checks: ["links", "perf", "mobile", "content", "security", "visual", "analytics"],
    maxPages: 40,
  },
  seo: {
    label: "(Eski QA) SEO Denetimi",
    checks: ["seo", "perf", "links", "content", "mobile"],
    maxPages: 60,
  },
  full: {
    label: "(Eski QA) Tam Denetim",
    checks: [
      "links", "forms", "mobile", "seo", "perf", "spelling",
      "a11y", "security", "content", "legal", "analytics", "launch", "cms", "visual",
    ],
    maxPages: 40,
  },
};

export function checksForProfile(profile: ScanProfile, override?: Category[]): Category[] {
  if (override && override.length > 0) return override;
  return PROFILES[profile].checks;
}

export function pageChecksFor(categories: Category[]): PageCheck[] {
  const set = new Set(categories);
  return PAGE_CHECKS.filter((c) => set.has(c.category));
}

export function siteChecksFor(categories: Category[]): SiteCheck[] {
  const set = new Set(categories);
  return SITE_CHECKS.filter((c) => set.has(c.category));
}

export { resetLinkCache } from "./links.js";
export { resetSpellingState } from "./spelling.js";
export { captureAndCompare } from "./visual.js";
export { runPageSpeedInsights } from "./performance.js";
export { extractContacts } from "./content.js";
