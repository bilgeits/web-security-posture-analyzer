import { config } from "../config.js";
import type { Finding, ScanOptions, SiteCheck, SiteContext } from "../types.js";
import { findingFactory, sample } from "./helpers.js";

/**
 * FARKLILAŞTIRICI: CMS'e özel kontroller.
 *
 * PDF'teki hedef müşteri "WordPress/Shopify ajansları". Genel araçlar
 * WordPress'i bir web sitesi olarak görür; biz WordPress olarak görüyoruz:
 * xmlrpc açık mı, sürüm sızıyor mu, kullanıcı adı enumerate edilebiliyor mu,
 * eklenti klasörü listeleniyor mu.
 *
 * Bu kontroller ajansın "biz WordPress uzmanıyız" iddiasını destekleyen
 * somut çıktı üretir.
 */

export const cmsCheck: SiteCheck = {
  id: "cms",
  category: "cms",

  async run(ctx: SiteContext, opts: ScanOptions): Promise<Finding[]> {
    switch (ctx.tech.cms) {
      case "wordpress":
        return checkWordPress(ctx, opts);
      case "shopify":
        return checkShopify(ctx, opts);
      default:
        return [];
    }
  },
};

/* ------------------------------------------------------------------ */
/* WordPress                                                           */
/* ------------------------------------------------------------------ */

async function checkWordPress(ctx: SiteContext, opts: ScanOptions): Promise<Finding[]> {
  const out: Finding[] = [];
  const add = findingFactory("cms", ctx.origin);
  const origin = ctx.origin;

  /* --- 1) Sürüm sızıntısı (PASİF: kaynak kodda zaten görünür) --- */
  if (ctx.tech.cmsVersion) {
    out.push(
      add("wp_version_disclosed", "minor", {
        version: ctx.tech.cmsVersion,
        note: "WordPress sürümü kaynak kodda görünüyor — saldırganlar bu sürüme ait bilinen açıkları dener",
      }),
    );
  }

  /*
   * Aşağıdakiler MÜDAHALECİ: sitenin normal ziyaretçiye sunmadığı uçları
   * dener (xmlrpc'ye POST, kullanıcı listesi çekme, config yedekleri deneme,
   * dizin listeleme). Bunlar güvenlik açığı taraması sayılır ve site
   * sahipliği doğrulanmadan çalıştırılmamalıdır.
   */
  if (opts.allowIntrusive) {
    /* xmlrpc.php açık mı (brute-force ve DDoS vektörü) */
    const xmlrpc = await probePost(`${origin}/xmlrpc.php`, "<methodCall><methodName>system.listMethods</methodName></methodCall>");
    if (xmlrpc.ok && /methodResponse|params/i.test(xmlrpc.body)) {
      out.push(
        add("wp_xmlrpc_enabled", "major", {
          url: `${origin}/xmlrpc.php`,
          note: "XML-RPC açık — parola deneme saldırılarını hızlandırır, kullanılmıyorsa kapatılmalı",
        }),
      );
    }

    /* Kullanıcı adı enumerate edilebiliyor mu */
    const users = await probe(`${origin}/wp-json/wp/v2/users`);
    if (users.ok && users.body.trim().startsWith("[")) {
      try {
        const list = JSON.parse(users.body) as Array<{ name?: string; slug?: string }>;
        if (list.length > 0) {
          out.push(
            add("wp_user_enumeration", "major", {
              exposedUsers: sample(
                list.map((u) => u.slug ?? u.name ?? "?"),
                5,
              ),
              count: list.length,
              note: "REST API kullanıcı adlarını herkese açıyor — parola saldırısının yarısı hazır",
            }),
          );
        }
      } catch {
        /* JSON değilse yoksay */
      }
    }

    /* Dizin listeleme açık mı */
    for (const dir of ["/wp-content/uploads/", "/wp-content/plugins/", "/wp-includes/"]) {
      const res = await probe(`${origin}${dir}`);
      if (res.ok && /<title>Index of|Directory listing for/i.test(res.body)) {
        out.push(
          add("wp_directory_listing", "major", {
            url: `${origin}${dir}`,
            note: "Klasör içeriği listeleniyor — yüklenen dosyalar ve kullanılan eklentiler görünüyor",
          }),
        );
      }
    }

    /* Yapılandırma yedekleri */
    for (const path of ["/wp-config.php.bak", "/wp-config.php~", "/wp-config.php.save", "/.wp-config.php.swp"]) {
      const res = await probe(`${origin}${path}`);
      if (res.ok && /DB_PASSWORD|DB_NAME/i.test(res.body)) {
        out.push(
          add("wp_config_backup_exposed", "blocker", {
            url: `${origin}${path}`,
            note: "Veritabanı şifresini içeren yedek dosya herkese açık — ACİL",
          }),
        );
      }
    }

    /* Giriş sayfası korumasız */
    const login = await probe(`${origin}/wp-login.php`);
    if (login.ok && /user_login|wp-submit/i.test(login.body)) {
      out.push(
        add("wp_login_unprotected", "minor", {
          url: `${origin}/wp-login.php`,
          note: "Yönetici giriş sayfası varsayılan adreste ve korumasız — IP kısıtlaması veya 2FA önerilir",
        }),
      );
    }
  }

  /* --- Eklenti envanteri (PASİF: kaynak koddaki asset yollarından okunur) --- */
  const plugins = await detectPlugins(ctx);
  if (plugins.length > 0) {
    out.push(
      add("wp_plugin_inventory", "info", {
        count: plugins.length,
        plugins: sample(plugins, 15),
        note: "Kaynak koddan tespit edilen eklentiler",
      }),
    );

    // Bilinen ağır/sorunlu eklentiler
    const heavy = plugins.filter((p) => /revslider|visual-composer|js_composer|wp-bakery/i.test(p.slug));
    if (heavy.length > 0) {
      out.push(
        add("wp_heavy_plugin", "minor", {
          plugins: heavy.map((p) => p.slug),
          note: "Bu eklentiler sayfa hızını belirgin şekilde düşürür",
        }),
      );
    }
  }

  /* --- 8) Önbellek eklentisi var mı --- */
  const hasCachePlugin = plugins.some((p) =>
    /w3-total-cache|wp-super-cache|wp-rocket|litespeed-cache|wp-fastest-cache|autoptimize/i.test(p.slug),
  );
  if (!hasCachePlugin) {
    out.push(
      add("wp_no_cache_plugin", "minor", {
        note: "Önbellek eklentisi tespit edilmedi — sayfa hızı için en kolay kazanç",
      }),
    );
  }

  return out;
}

async function detectPlugins(ctx: SiteContext): Promise<Array<{ slug: string; version?: string }>> {
  const found = new Map<string, string | undefined>();

  try {
    const res = await fetch(ctx.origin, {
      headers: { "User-Agent": config.USER_AGENT },
      signal: AbortSignal.timeout(15_000),
    });
    const html = await res.text();
    for (const m of html.matchAll(/wp-content\/plugins\/([a-z0-9_-]+)[^"']*?(?:\?ver=([\d.]+))?["']/gi)) {
      const slug = m[1]!;
      if (!found.has(slug)) found.set(slug, m[2]);
    }
  } catch {
    /* yoksay */
  }

  return [...found.entries()].map(([slug, version]) => ({ slug, version }));
}

/* ------------------------------------------------------------------ */
/* Shopify                                                             */
/* ------------------------------------------------------------------ */

// Shopify kontrolleri pasiftir: /password ve /cart Shopify'ın herkese
// sunduğu standart mağaza sayfalarıdır, gizli uç değildir. opts imza
// tutarlılığı için alınır.
async function checkShopify(ctx: SiteContext, _opts: ScanOptions): Promise<Finding[]> {
  const out: Finding[] = [];
  const add = findingFactory("cms", ctx.origin);
  const origin = ctx.origin;

  /* --- 1) Mağaza şifre korumalı mı (canlıya alınmamış) --- */
  const password = await probe(`${origin}/password`);
  if (password.ok && /password|şifre/i.test(password.body) && password.body.length < 50_000) {
    out.push(
      add("shopify_store_password_protected", "blocker", {
        note: "Mağaza şifre korumasında — ziyaretçiler ürünleri göremiyor",
      }),
    );
  }

  /* --- 2) Varsayılan tema metinleri --- */
  const home = await probe(origin);
  if (home.ok) {
    if (/example product|örnek ürün|my store|mağazam\b/i.test(home.body)) {
      out.push(
        add("shopify_default_content", "critical", {
          note: "Shopify varsayılan içeriği (örnek ürün / mağaza adı) temizlenmemiş",
        }),
      );
    }
    // Tema adı ve sürümü
    const theme = /Shopify\.theme\s*=\s*\{[^}]*"name"\s*:\s*"([^"]+)"/i.exec(home.body)?.[1];
    if (theme) {
      out.push(add("shopify_theme_info", "info", { theme, note: "Kullanılan tema" }));
    }
  }

  /* --- 3) Ürün sayfası zorunlu alanları --- */
  const productPages = ctx.pageSummaries.filter((p) => /\/products\//.test(p.url));
  const thinProducts = productPages.filter((p) => p.wordCount < 80);
  if (thinProducts.length > 0) {
    out.push(
      add("shopify_thin_product_descriptions", "major", {
        count: thinProducts.length,
        totalProducts: productPages.length,
        samples: sample(
          thinProducts.map((p) => ({ url: p.url, wordCount: p.wordCount })),
          5,
        ),
        note: "Ürün açıklamaları çok kısa — hem satış hem Google sıralaması için yetersiz",
      }),
    );
  }

  /* --- 4) Koleksiyon sayfalarında açıklama --- */
  const collections = ctx.pageSummaries.filter((p) => /\/collections\//.test(p.url));
  const emptyCollections = collections.filter((p) => !p.metaDescription);
  if (emptyCollections.length > 0) {
    out.push(
      add("shopify_collections_without_description", "minor", {
        count: emptyCollections.length,
        samples: sample(emptyCollections.map((p) => p.url), 5),
      }),
    );
  }

  /* --- 5) Checkout erişilebilir mi --- */
  const cart = await probe(`${origin}/cart`);
  if (!cart.ok) {
    out.push(
      add("shopify_cart_unreachable", "critical", {
        status: cart.status,
        note: "Sepet sayfasına erişilemiyor",
      }),
    );
  }

  return out;
}

/* ------------------------------------------------------------------ */

async function probe(url: string): Promise<{ ok: boolean; status: number; body: string }> {
  try {
    const res = await fetch(url, {
      headers: { "User-Agent": config.USER_AGENT },
      redirect: "follow",
      signal: AbortSignal.timeout(12_000),
    });
    const body = (await res.text()).slice(0, 60_000);
    return { ok: res.ok, status: res.status, body };
  } catch {
    return { ok: false, status: 0, body: "" };
  }
}

async function probePost(url: string, payload: string): Promise<{ ok: boolean; status: number; body: string }> {
  try {
    const res = await fetch(url, {
      method: "POST",
      headers: { "User-Agent": config.USER_AGENT, "Content-Type": "text/xml" },
      body: payload,
      signal: AbortSignal.timeout(12_000),
    });
    const body = (await res.text()).slice(0, 8_000);
    return { ok: res.ok, status: res.status, body };
  } catch {
    return { ok: false, status: 0, body: "" };
  }
}
