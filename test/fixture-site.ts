import { createServer, type Server } from "node:http";

/**
 * Kasıtlı olarak hatalarla dolu test sitesi.
 *
 * Her sayfa belirli kontrolleri tetiklemek için tasarlandı. Bir kontrol
 * değiştiğinde burada karşılığı olan bulgunun hâlâ üretildiğini doğrularız.
 */

const PAGES: Record<string, { status?: number; headers?: Record<string, string>; body: string }> = {
  /* Ana sayfa: SEO + içerik + mobil hataları bir arada */
  "/": {
    body: html({
      title: "", // missing_title
      head: `
        <!-- viewport meta yok → missing_viewport_meta -->
        <meta name="description" content="Kısa"> <!-- meta_description_too_short -->
      `,
      body: `
        <h2>Alt başlıkla başlıyor</h2> <!-- missing_h1 + heading_level_skipped -->
        <p>Lorem ipsum dolor sit amet, consectetur adipiscing elit.</p> <!-- placeholder_content -->
        <p>İletişim: test@example.com · 0555 123 45 67</p> <!-- test_contact_info -->
        <img src="/gorsel-yok.jpg"> <!-- images_without_alt + broken_images + failed_resources -->
        <div style="width:2000px;background:#eee">Çok geniş kutu</div> <!-- horizontal_overflow -->
        <a href="#">Boş link</a> <!-- placeholder_link -->
        <a href="/olmayan-sayfa">Kırık iç link</a> <!-- broken_link -->
        <a href="/hakkimizda">Hakkımızda</a>
        <a href="/iletisim">İletişim</a>
        <a href="/gizlilik">Gizlilik</a>
        <a href="http://127.0.0.1:PORT/hakkimizda">HTTP iç link</a>
        <button style="width:20px;height:20px">x</button> <!-- small_tap_targets -->
        <script src="https://staging.eskisite.com/analytics.js"></script> <!-- staging_url_in_source -->
        <script>console.log("debug 1");console.log("debug 2");console.log("debug 3");console.log("d4");</script>
        <script>window.STRIPE_SECRET = "sk_live_51ABCdefGHIjklMNOpqrSTUvwxYZ0123";</script> <!-- secret_key_exposed (gerçek sır) -->
        <script>window.CFG = { test_mode: true };</script> <!-- test_mode_in_production -->
        <!-- TODO: burayı düzelt, şifre: 1234 -->
      `,
    }),
  },

  /* Yinelenen title + thin content */
  "/hakkimizda": {
    body: html({
      title: "Sayfa",
      head: `<meta name="viewport" content="width=device-width, initial-scale=1">`,
      body: `<h1>Hakkımızda</h1><p>Kısa metin.</p>`,
    }),
  },

  /* Form hataları */
  "/iletisim": {
    body: html({
      title: "Sayfa", // duplicate_title (/hakkimizda ile aynı)
      head: `<meta name="viewport" content="width=device-width, initial-scale=1">`,
      body: `
        <h1>İletişim</h1>
        <p>Telefon: 0212 444 55 66</p> <!-- inconsistent_phone_numbers -->
        <form action="http://insecure.example.com/gonder" method="post">
          <input type="text" name="eposta" placeholder="E-posta">
          <input type="text" name="telefon" placeholder="Telefon">
          <textarea name="mesaj"></textarea>
          <button type="submit">Gönder</button>
        </form>
      `,
    }),
  },

  /* Neredeyse boş yasal sayfa */
  "/gizlilik": {
    body: html({
      title: "Gizlilik Politikası",
      head: `<meta name="viewport" content="width=device-width, initial-scale=1">`,
      body: `<h1>Gizlilik</h1><p>Yakında eklenecektir.</p>`,
    }),
  },

  "/robots.txt": { headers: { "content-type": "text/plain" }, body: "User-agent: *\nAllow: /\n" },

  /* Açıkta kalmış gizli dosya — sadece müdahaleci (allowIntrusive) mod denemeli */
  "/.env": {
    headers: { "content-type": "text/plain" },
    body: "DB_PASSWORD=supersecret\nAPI_KEY=abc123\n",
  },
};

function html({ title, head, body }: { title: string; head: string; body: string }): string {
  return `<!doctype html>
<html lang="tr">
<head>
<meta charset="utf-8">
<title>${title}</title>
${head}
</head>
<body>
${body}
</body>
</html>`;
}

export function startFixtureSite(port = 0): Promise<{ server: Server; url: string }> {
  const server = createServer((req, res) => {
    const path = (req.url ?? "/").split("?")[0]!;
    const page = PAGES[path];

    if (!page) {
      res.writeHead(404, { "content-type": "text/html; charset=utf-8" });
      res.end("<html><body>404</body></html>");
      return;
    }

    const address = server.address();
    const actualPort = typeof address === "object" && address ? address.port : port;

    res.writeHead(page.status ?? 200, {
      "content-type": "text/html; charset=utf-8",
      ...page.headers,
      // Kasıtlı: güvenlik başlıkları yok → missing_hsts, missing_csp vb.
    });
    res.end(page.body.replace(/PORT/g, String(actualPort)));
  });

  return new Promise((resolve) => {
    server.listen(port, "127.0.0.1", () => {
      const address = server.address();
      const actualPort = typeof address === "object" && address ? address.port : port;
      resolve({ server, url: `http://127.0.0.1:${actualPort}` });
    });
  });
}

/** Doğrudan çalıştırıldığında elle test için sunucuyu ayakta tutar. */
if (import.meta.url === `file://${process.argv[1]}`) {
  const { url } = await startFixtureSite(4321);
  console.log(`Test sitesi: ${url}`);
}
