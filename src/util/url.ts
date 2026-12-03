const TRACKING_PARAMS = [
  "utm_source",
  "utm_medium",
  "utm_campaign",
  "utm_term",
  "utm_content",
  "utm_id",
  "gclid",
  "fbclid",
  "msclkid",
  "mc_cid",
  "mc_eid",
  "_ga",
  "ref",
];

/** Aynı sayfayı iki kez taramamak için URL'i kanonik hale getirir. Geçersizse "" döner. */
export function normalizeUrl(raw: string, base?: string): string {
  try {
    const u = base ? new URL(raw, base) : new URL(raw);
    if (u.protocol !== "http:" && u.protocol !== "https:") return "";
    u.hash = "";
    for (const p of TRACKING_PARAMS) u.searchParams.delete(p);
    u.hostname = u.hostname.toLowerCase();
    // Kök dışındaki sondaki eğik çizgiyi kaldır: /a/ ve /a aynı sayfa
    if (u.pathname.length > 1 && u.pathname.endsWith("/")) {
      u.pathname = u.pathname.slice(0, -1);
    }
    return u.toString();
  } catch {
    return "";
  }
}

export function sameOrigin(a: string, b: string): boolean {
  try {
    return new URL(a).origin === new URL(b).origin;
  } catch {
    return false;
  }
}

/** www farkını yok sayarak aynı siteye ait mi kontrol eder. */
export function sameSite(a: string, b: string): boolean {
  try {
    const strip = (h: string) => h.replace(/^www\./, "");
    return strip(new URL(a).hostname) === strip(new URL(b).hostname);
  } catch {
    return false;
  }
}

/** Sayfa mı yoksa indirilebilir dosya mı? Crawler dosyaları atlamalı. */
export function isDocumentUrl(url: string): boolean {
  const ext = new URL(url).pathname.split(".").pop()?.toLowerCase() ?? "";
  const assets = new Set([
    "pdf", "zip", "rar", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
    "jpg", "jpeg", "png", "gif", "webp", "svg", "avif", "ico",
    "mp4", "webm", "mp3", "wav", "css", "js", "json", "xml", "txt",
  ]);
  return !assets.has(ext);
}

export function pathOf(url: string): string {
  try {
    return new URL(url).pathname || "/";
  } catch {
    return url;
  }
}

export function originOf(url: string): string {
  return new URL(url).origin;
}
