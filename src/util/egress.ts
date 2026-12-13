/**
 * Kurumsal / bulut ortamlarında dış trafik bir HTTPS vekilinden (proxy)
 * geçmek zorunda olabilir. Bu durumda:
 *  - Node `fetch` ve Playwright vekili kullanacak şekilde ayarlanır,
 *  - vekil TLS'i yeniden sonlandırıyorsa (MITM CA) sertifika / protokol
 *    ölçümü hedefin değil vekilin değerlerini verir. Bu yüzden TLS-02/03
 *    kontrolleri "TEST EDİLMEDİ" işaretlenir; yanlış sonuç üretilmez.
 * Vekil yoksa (normal kullanıcı bilgisayarı) hiçbir şey değişmez.
 */
export function egressProxy(): string | undefined {
  return process.env.HTTPS_PROXY || process.env.https_proxy || undefined;
}

function noProxyList(): string[] {
  return (process.env.NO_PROXY || process.env.no_proxy || "")
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
}

/** Bu adrese giden trafik vekilden geçiyor mu? */
export function goesThroughProxy(url: string): boolean {
  if (!egressProxy()) return false;
  const host = new URL(url).hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (["localhost", "127.0.0.1", "::1"].includes(host)) return false;
  return !noProxyList().some((e) => {
    const d = e.replace(/^\*?\./, "");
    return host === d || host.endsWith("." + d);
  });
}

let installed = false;
/** Node'un yerleşik fetch'ini ortamdaki vekile yönlendirir (NO_PROXY'ye uyar). */
export async function installFetchProxy(): Promise<void> {
  if (installed || !egressProxy()) return;
  installed = true;
  const { EnvHttpProxyAgent, setGlobalDispatcher } = await import("undici");
  setGlobalDispatcher(new EnvHttpProxyAgent());
}

/** Playwright `launch({ proxy })` ayarı. */
export function playwrightProxy(): { server: string; bypass?: string } | undefined {
  const server = egressProxy();
  if (!server) return undefined;
  const bypass = noProxyList().filter((e) => !e.includes("/")).join(",");
  return { server, bypass: bypass || undefined };
}
