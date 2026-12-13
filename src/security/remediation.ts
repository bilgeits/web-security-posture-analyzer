import type { AiExplanation } from "../types.js";
import { MAPPED_BY_DESCRIPTION, owasp2025Label } from "./standards.js";

/**
 * Statik düzeltme bilgi tabanı (knowledge base).
 *
 * LLM erişimi yoksa (ANTHROPIC_API_KEY tanımsız) ya da LLM bir kural için
 * açıklama üretmezse rapor bu metinlerle doldurulur. LLM varsa bu kayıtlar
 * LLM'e "referans" olarak da verilir; LLM bulgunun kanıtına göre
 * kişiselleştirir. Böylece model EĞİTİMİ gerekmez: alan bilgisi burada,
 * dil/yorum LLM'de.
 *
 * owasp: OWASP Top 10 2021 kategorisi. cwe: ilgili CWE numarası.
 */

export interface KbEntry {
  title: string;
  impact: string;
  fix: string;
  codeSnippet?: string;
  effort: AiExplanation["effort"];
  businessImpact: number;
  /** OWASP Top 10:2025 kategorisi, ör. "A05:2025 Injection" */
  owasp: string;
  /** Aynı kuralın OWASP Top 10:2021 karşılığı (yalnızca karşılaştırma için) */
  owasp2021: string;
  /** Kategori nasıl atandı: "cwe" = OWASP'ın resmi CWE listesi, "tanim" = kategori tanımı */
  owaspBasis: "cwe" | "tanim";
  cwe?: string;
  /** CVSS v3.1 temel vektörü (FIRST) — puan src/security/cvss.ts ile hesaplanır */
  cvss: string;
  /** Vektördeki metrik seçimlerinin gerekçesi */
  cvssWhy: string;
}


const HEADERS_SNIPPET = `# nginx
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
add_header Content-Security-Policy "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'" always;
add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "DENY" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;

// Express (Node.js)
import helmet from "helmet";
app.use(helmet());`;

export const KB: Record<string, KbEntry> = {
  /* ---------------- TLS ---------------- */
  site_not_https: {
    title: "Uygulama HTTPS kullanmıyor",
    impact: "Tüm trafik (parolalar, oturum çerezleri, kişisel veriler) ağda açık metin olarak gider; aynı ağdaki biri bunları okuyabilir veya değiştirebilir.",
    fix: "Sunucuya geçerli bir TLS sertifikası kurun (ör. Let's Encrypt), HTTP'yi 301 ile HTTPS'e yönlendirin ve ardından HSTS ekleyin.",
    codeSnippet: `server { listen 80; return 301 https://$host$request_uri; }`,
    effort: "orta", businessImpact: 5, owasp: owasp2025Label("A04"), owasp2021: "A02:2021", owaspBasis: "cwe", cwe: "CWE-319",
    cvss: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
    cvssWhy: "Ağdaki saldırgan trafiği okuyup değiştirebilir (C:H, I:H); ağ üzerinde araya girme konumu gerektirdiği için AC:H.",
  },
  credentials_over_http: {
    title: "Parolalar şifresiz bağlantıyla gönderiliyor",
    impact: "Giriş formu HTTP üzerinden çalıştığı için kullanıcı adı ve parola ağda düz metin olarak taşınır.",
    fix: "Giriş/kayıt sayfalarını ve form action adreslerini yalnızca HTTPS üzerinden sunun.",
    effort: "orta", businessImpact: 5, owasp: owasp2025Label("A04"), owasp2021: "A02:2021", owaspBasis: "cwe", cwe: "CWE-523",
    cvss: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
    cvssWhy: "Parolalar açık metin taşınır: hesap ele geçirilebilir (C:H, I:H); araya girme konumu gerekir (AC:H).",
  },
  mixed_content: {
    title: "HTTPS sayfada HTTP kaynak yükleniyor",
    impact: "Şifresiz yüklenen script/stil dosyası araya giren biri tarafından değiştirilebilir; tarayıcı uyarı gösterir veya kaynağı engeller.",
    fix: "Tüm kaynak adreslerini https:// veya göreli yol yapın; CSP'ye upgrade-insecure-requests ekleyin.",
    codeSnippet: `Content-Security-Policy: upgrade-insecure-requests`,
    effort: "dusuk", businessImpact: 3, owasp: owasp2025Label("A06"), owasp2021: "A02:2021", owaspBasis: "cwe", cwe: "CWE-311",
    cvss: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
    cvssWhy: "HTTP ile yüklenen kaynak araya giren saldırganca okunup değiştirilebilir; etki o kaynakla sınırlı (C:L, I:L), kullanıcının sayfayı açması gerekir (UI:R).",
  },
  http_serves_content: {
    title: "HTTP isteği HTTPS'e yönlendirilmiyor",
    impact: "Kullanıcı adresi http:// ile yazarsa şifresiz bağlantıda kalır ve oturumu ele geçirilebilir.",
    fix: "80 portundaki tüm istekleri 301 ile HTTPS'e yönlendirin.",
    codeSnippet: `server { listen 80; return 301 https://$host$request_uri; }`,
    effort: "dusuk", businessImpact: 4, owasp: owasp2025Label("A04"), owasp2021: "A02:2021", owaspBasis: "cwe", cwe: "CWE-319",
    cvss: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:L/A:N",
    cvssWhy: "HTTP sürümü de içerik sunduğu için kullanıcı şifresiz sürüme düşürülebilir; oturum verisi açığa çıkabilir (C:H).",
  },
  http_redirect_not_https: {
    title: "HTTP yönlendirmesi HTTPS'e gitmiyor",
    impact: "Yönlendirme zinciri şifresiz bir adrese gidiyor; trafik açıkta kalıyor.",
    fix: "Yönlendirme hedefini doğrudan https:// adresine çevirin.",
    effort: "dusuk", businessImpact: 3, owasp: owasp2025Label("A04"), owasp2021: "A02:2021", owaspBasis: "tanim",
    cvss: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
    cvssWhy: "İlk HTTP isteği şifresiz kalır; araya giren saldırgan yönlendirmeyi değiştirebilir (C:L, I:L).",
  },
  tls_cert_untrusted: {
    title: "TLS sertifikası güvenilir değil",
    impact: "Tarayıcılar tam sayfa uyarı gösterir; kullanıcılar uyarıyı geçmeye alışırsa gerçek bir ortadaki adam saldırısını fark etmezler.",
    fix: "Güvenilir bir CA'dan (ör. Let's Encrypt) alan adıyla eşleşen sertifika alın; zincirdeki ara sertifikaları da sunun.",
    effort: "dusuk", businessImpact: 4, owasp: owasp2025Label("A07"), owasp2021: "A02:2021", owaspBasis: "cwe", cwe: "CWE-295",
    cvss: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N",
    cvssWhy: "Kullanıcılar sertifika uyarısını geçmeye alışır; sahte sertifikalı araya girme mümkün olur (UI:R, C:H, I:H).",
  },
  ssl_expiring_soon: {
    title: "Sertifikanın süresi dolmak üzere",
    impact: "Süre dolduğunda site tarayıcılarda erişilemez hale gelir.",
    fix: "Sertifikayı yenileyin ve otomatik yenileme (certbot renew zamanlayıcısı) kurun.",
    effort: "dusuk", businessImpact: 4, owasp: owasp2025Label("A04"), owasp2021: "A02:2021", owaspBasis: "tanim",
    cvss: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L",
    cvssWhy: "Sertifika süresi dolarsa site tarayıcılarda erişilemez hale gelir (A:L); saldırgan kontrolünde değil (AC:H).",
  },
  tls_weak_protocol_negotiated: {
    title: "Zayıf TLS sürümü kullanılıyor",
    impact: "TLS 1.0/1.1 bilinen zafiyetlere sahiptir ve modern tarayıcılarca desteklenmez.",
    fix: "Sunucuda yalnızca TLS 1.2 ve 1.3'ü etkinleştirin.",
    codeSnippet: `ssl_protocols TLSv1.2 TLSv1.3;`,
    effort: "dusuk", businessImpact: 3, owasp: owasp2025Label("A04"), owasp2021: "A02:2021", owaspBasis: "cwe", cwe: "CWE-326",
    cvss: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
    cvssWhy: "Eski protokoldeki bilinen kriptografik zayıflıklar (ör. BEAST, POODLE) trafiğin çözülmesine yol açabilir; pratikte zor (AC:H).",
  },
  tls_legacy_protocol: {
    title: "Sunucu eski TLS sürümlerini kabul ediyor",
    impact: "Saldırgan bağlantıyı zayıf protokole düşürmeye (downgrade) çalışabilir; uyumluluk denetimlerinde (PCI-DSS) başarısızlık nedenidir.",
    fix: "TLS 1.0 ve 1.1'i kapatın; yalnızca TLS 1.2/1.3 bırakın.",
    codeSnippet: `ssl_protocols TLSv1.2 TLSv1.3;`,
    effort: "dusuk", businessImpact: 3, owasp: owasp2025Label("A04"), owasp2021: "A02:2021", owaspBasis: "cwe", cwe: "CWE-326",
    cvss: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
    cvssWhy: "TLS 1.0/1.1 desteği eski protokol saldırılarına kapı açar; pratikte zor (AC:H), gizlilik etkisi (C:H).",
  },
  missing_hsts: {
    title: "HSTS başlığı yok",
    impact: "Tarayıcı ilk bağlantıyı HTTP ile kurabilir; SSL stripping saldırısıyla kullanıcı şifresiz bağlantıya düşürülebilir.",
    fix: "Tüm HTTPS yanıtlarına Strict-Transport-Security başlığı ekleyin (en az 1 yıl).",
    codeSnippet: `add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;`,
    effort: "dusuk", businessImpact: 3, owasp: owasp2025Label("A04"), owasp2021: "A05:2021", owaspBasis: "cwe", cwe: "CWE-319",
    cvss: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
    cvssWhy: "HSTS yoksa SSL-strip ile kullanıcı HTTP'ye düşürülebilir; araya girme ve kullanıcının siteyi açması gerekir.",
  },
  weak_hsts: {
    title: "HSTS süresi çok kısa",
    impact: "Kısa max-age ile koruma kısa süre sonra düşer.",
    fix: "max-age değerini en az 31536000 (1 yıl) yapın.",
    effort: "dusuk", businessImpact: 2, owasp: owasp2025Label("A04"), owasp2021: "A05:2021", owaspBasis: "tanim",
    cvss: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
    cvssWhy: "HSTS süresi kısa: koruma pencereleri arasında düşürme saldırısı mümkün; etkisi eksik HSTS'den düşük.",
  },

  /* ---------------- Başlıklar ---------------- */
  missing_csp: {
    title: "İçerik Güvenlik Politikası (CSP) yok",
    impact: "Bir XSS açığı oluşursa saldırganın script'i hiçbir kısıtlama olmadan çalışır.",
    fix: "Önce Content-Security-Policy-Report-Only ile başlayıp ihlalleri izleyin, sonra engelleyici moda geçin. 'unsafe-inline' yerine nonce kullanın.",
    codeSnippet: `Content-Security-Policy: default-src 'self'; script-src 'self' 'nonce-{RASTGELE}'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'`,
    effort: "orta", businessImpact: 3, owasp: owasp2025Label("A06"), owasp2021: "A05:2021", owaspBasis: "cwe", cwe: "CWE-693",
    cvss: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N",
    cvssWhy: "CSP tek başına açık değil, XSS'in etkisini sınırlayan savunma katmanıdır: XSS olursa kurbanın tarayıcısında kod çalışır (S:C); ayrı bir XSS açığı gerektiği için AC:H.",
  },
  weak_csp: {
    title: "CSP var ama zayıf",
    impact: "'unsafe-inline', 'unsafe-eval' veya joker kaynaklar CSP'nin XSS'e karşı korumasını büyük ölçüde etkisizleştirir.",
    fix: "Satır içi script'leri nonce/hash ile işaretleyin, 'unsafe-*' ifadelerini kaldırın, object-src 'none' ve base-uri 'self' ekleyin.",
    effort: "orta", businessImpact: 2, owasp: owasp2025Label("A06"), owasp2021: "A05:2021", owaspBasis: "tanim",
    cvss: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
    cvssWhy: "CSP var ama 'unsafe-inline' vb. ile delinmiş; koruma kısmi, etki eksik CSP'den düşük.",
  },
  csp_report_only: {
    title: "CSP yalnızca rapor modunda",
    impact: "İhlaller raporlanıyor ama engellenmiyor.",
    fix: "İhlal raporları temizlendiğinde başlığı Content-Security-Policy olarak değiştirin.",
    effort: "dusuk", businessImpact: 2, owasp: owasp2025Label("A06"), owasp2021: "A05:2021", owaspBasis: "tanim",
    cvss: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N",
    cvssWhy: "Report-Only modu hiçbir şeyi engellemez: koruma açısından CSP yokmuş gibidir, aynı vektör.",
  },
  missing_frame_protection: {
    title: "Clickjacking koruması yok",
    impact: "Uygulama görünmez bir iframe içine gömülerek kullanıcıya fark ettirmeden tıklama yaptırılabilir (ör. ayar değiştirme).",
    fix: "X-Frame-Options: DENY ya da CSP frame-ancestors 'none' ekleyin.",
    codeSnippet: `add_header X-Frame-Options "DENY" always;`,
    effort: "dusuk", businessImpact: 3, owasp: owasp2025Label("A06"), owasp2021: "A05:2021", owaspBasis: "cwe", cwe: "CWE-1021",
    cvss: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
    cvssWhy: "Clickjacking: kurban görünmez çerçevedeki düğmeye tıklatılır (UI:R), istemediği bir işlem yapılır (I:L). NVD'nin CWE-1021 kayıtlarındaki yaygın vektör.",
  },
  missing_nosniff: {
    title: "X-Content-Type-Options eksik",
    impact: "Tarayıcı dosya türünü tahmin ederek yüklenen bir dosyayı script olarak çalıştırabilir.",
    fix: "Tüm yanıtlara X-Content-Type-Options: nosniff ekleyin.",
    codeSnippet: `add_header X-Content-Type-Options "nosniff" always;`,
    effort: "dusuk", businessImpact: 2, owasp: owasp2025Label("A06"), owasp2021: "A05:2021", owaspBasis: "cwe", cwe: "CWE-693",
    cvss: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
    cvssWhy: "Tarayıcı içerik türünü tahmin edip bir dosyayı script olarak çalıştırabilir; yükleme özelliği vb. ek koşul gerekir (AC:H).",
  },
  missing_referrer_policy: {
    title: "Referrer-Policy eksik",
    impact: "URL'de taşınan token veya kişisel veriler dış sitelere Referer başlığıyla sızabilir.",
    fix: "Referrer-Policy: strict-origin-when-cross-origin ekleyin.",
    codeSnippet: `add_header Referrer-Policy "strict-origin-when-cross-origin" always;`,
    effort: "dusuk", businessImpact: 1, owasp: owasp2025Label("A02"), owasp2021: "A05:2021", owaspBasis: "tanim",
    cvss: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
    cvssWhy: "URL'deki hassas parametreler (token vb.) dış sitelere Referer ile sızabilir; yalnızca URL'de sır varsa (AC:H).",
  },
  missing_permissions_policy: {
    title: "Permissions-Policy eksik",
    impact: "Gömülü üçüncü taraf içerik kamera, mikrofon gibi tarayıcı özelliklerini isteyebilir.",
    fix: "Kullanılmayan özellikleri Permissions-Policy ile kapatın.",
    effort: "dusuk", businessImpact: 1, owasp: owasp2025Label("A02"), owasp2021: "A05:2021", owaspBasis: "tanim",
    cvss: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:N/A:N",
    cvssWhy: "En iyi uygulama önerisi: tek başına gizlilik/bütünlük/erişilebilirlik etkisi yok, CVSS puanı 0.0 (Yok).",
  },
  version_disclosure: {
    title: "Sunucu yazılımı ve sürümü açıkça görünüyor",
    impact: "Saldırgan sürümü bilerek o sürüme ait bilinen açıkları doğrudan hedefleyebilir.",
    fix: "Server/X-Powered-By başlıklarını kaldırın veya sürüm bilgisini gizleyin.",
    codeSnippet: `# nginx\nserver_tokens off;\n// Express\napp.disable("x-powered-by");`,
    effort: "dusuk", businessImpact: 2, owasp: owasp2025Label("A01"), owasp2021: "A05:2021", owaspBasis: "cwe", cwe: "CWE-200",
    cvss: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    cvssWhy: "Sunucu/çerçeve sürümü sızar; saldırgan bilinen açıkları hedefleyebilir. Bilgi ifşası için NVD'de yaygın vektör (5.3).",
  },
  inconsistent_security_headers: {
    title: "Güvenlik başlıkları bazı sayfalarda eksik",
    impact: "Koruma yalnızca bazı sayfalarda var; saldırgan korumasız sayfayı hedefler.",
    fix: "Başlıkları uygulama koduna değil, ters vekil (reverse proxy) katmanına ekleyerek tüm yanıtlara uygulayın.",
    effort: "dusuk", businessImpact: 2, owasp: owasp2025Label("A02"), owasp2021: "A05:2021", owaspBasis: "tanim",
    cvss: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
    cvssWhy: "Bazı sayfalarda başlıklar eksik: saldırgan korumasız sayfayı hedefleyebilir; etki sınırlı.",
  },
  auth_page_cacheable: {
    title: "Giriş sayfası önbelleğe alınabiliyor",
    impact: "Ortak kullanılan bilgisayarda tarayıcı geçmişinden hassas sayfalar geri açılabilir.",
    fix: "Kimlik doğrulama sayfalarına Cache-Control: no-store ekleyin.",
    effort: "dusuk", businessImpact: 1, owasp: owasp2025Label("A06"), owasp2021: "A04:2021", owaspBasis: "cwe", cwe: "CWE-525",
    cvss: "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    cvssWhy: "Ortak bilgisayarda tarayıcı önbelleğindeki oturumlu sayfa başkası tarafından görülebilir; fiziksel erişim gerekir (AV:P).",
  },
  cors_origin_reflected: {
    title: "CORS her kökene izin veriyor",
    impact: "Herhangi bir kötü niyetli site, oturum açmış kullanıcının tarayıcısı üzerinden API'den veri okuyabilir.",
    fix: "Access-Control-Allow-Origin değerini sabit bir izin listesiyle karşılaştırın; Origin başlığını doğrudan yansıtmayın.",
    codeSnippet: `app.use(cors({ origin: ["https://app.ornek.com"], credentials: true }));`,
    effort: "dusuk", businessImpact: 4, owasp: owasp2025Label("A02"), owasp2021: "A05:2021", owaspBasis: "cwe", cwe: "CWE-942",
    cvss: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
    cvssWhy: "Herhangi bir site, oturum açmış kurban adına API yanıtlarını okuyabilir (C:H); kurbanın saldırgan sitesini açması gerekir (UI:R).",
  },
  cors_wildcard_with_credentials: {
    title: "CORS joker karakter + kimlik bilgisi",
    impact: "Yanlış yapılandırma; tarayıcılar engellese de niyet hatalı ve bir değişiklikle açığa dönüşebilir.",
    fix: "credentials gerekiyorsa açık köken listesi kullanın.",
    effort: "dusuk", businessImpact: 3, owasp: owasp2025Label("A02"), owasp2021: "A05:2021", owaspBasis: "cwe", cwe: "CWE-942",
    cvss: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N",
    cvssWhy: "Joker karakter + kimlik bilgisi yapılandırması; güncel tarayıcılar bu birleşimi engellediği için sömürü ek koşul ister (AC:H).",
  },
  cors_wildcard: {
    title: "CORS tüm kökenlere açık",
    impact: "Herkese açık veri için sorun değildir; kimlik doğrulamalı uç noktalarda veri sızıntısına yol açabilir.",
    fix: "Yalnızca herkese açık uç noktalarda * kullanın, diğerlerinde izin listesi uygulayın.",
    effort: "dusuk", businessImpact: 1, owasp: owasp2025Label("A02"), owasp2021: "A05:2021", owaspBasis: "tanim",
    cvss: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
    cvssWhy: "Herkese açık yanıtlar her siteden okunabilir; çerez gönderilmediği için yalnızca kimliksiz veri (C:L).",
  },

  /* ---------------- Çerezler ---------------- */
  cookie_missing_secure: {
    title: "Çerezlerde Secure bayrağı yok",
    impact: "Çerez şifresiz bağlantıda da gönderilebilir; oturum çerezi ağda yakalanabilir.",
    fix: "Tüm çerezleri Secure bayrağıyla ayarlayın (önce HTTPS zorunlu olmalı).",
    codeSnippet: `res.cookie("sid", value, { secure: true, httpOnly: true, sameSite: "lax" });`,
    effort: "dusuk", businessImpact: 3, owasp: owasp2025Label("A02"), owasp2021: "A05:2021", owaspBasis: "cwe", cwe: "CWE-614",
    cvss: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N",
    cvssWhy: "Çerez HTTP isteğinde de gönderilir; araya giren saldırgan oturum çerezini çalabilir (C:H, AC:H).",
  },
  cookie_missing_httponly: {
    title: "Oturum çerezi JavaScript ile okunabiliyor",
    impact: "Bir XSS açığı oluşursa saldırgan oturum çerezini çalıp kullanıcının hesabını devralabilir.",
    fix: "Oturum/kimlik çerezlerine HttpOnly bayrağı ekleyin.",
    codeSnippet: `Set-Cookie: sid=...; HttpOnly; Secure; SameSite=Lax; Path=/`,
    effort: "dusuk", businessImpact: 4, owasp: owasp2025Label("A02"), owasp2021: "A05:2021", owaspBasis: "cwe", cwe: "CWE-1004",
    cvss: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N",
    cvssWhy: "Bir XSS açığı olursa oturum çerezi JavaScript ile çalınabilir (C:H); ayrı bir XSS gerektiği için AC:H.",
  },
  cookie_missing_samesite: {
    title: "Çerezlerde SameSite özniteliği yok",
    impact: "Siteler arası istek sahteciliğine (CSRF) karşı tarayıcı korumasına açıkça başvurulmuyor.",
    fix: "Çerezlere SameSite=Lax (veya mümkünse Strict) ekleyin.",
    effort: "dusuk", businessImpact: 2, owasp: owasp2025Label("A01"), owasp2021: "A01:2021", owaspBasis: "cwe", cwe: "CWE-1275",
    cvss: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
    cvssWhy: "Çerez başka sitelerden gelen isteklerle de gider; CSRF'i kolaylaştırır (I:L). Tarayıcıların Lax varsayılanı kısmi koruma sağlar (AC:H).",
  },
  cookie_samesite_none_insecure: {
    title: "SameSite=None çerez Secure değil",
    impact: "Modern tarayıcılar bu çerezi reddeder; ayrıca üçüncü taraf bağlamda şifresiz gönderilebilir.",
    fix: "SameSite=None kullanılan çerezlere mutlaka Secure ekleyin.",
    effort: "dusuk", businessImpact: 2, owasp: owasp2025Label("A02"), owasp2021: "A05:2021", owaspBasis: "tanim",
    cvss: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
    cvssWhy: "SameSite=None ama Secure yok: tarayıcı çerezi reddedebilir veya HTTP'de gönderebilir; etki sınırlı.",
  },

  /* ---------------- Kimlik doğrulama ---------------- */
  mfa_not_detected: {
    title: "Çok faktörlü kimlik doğrulama (MFA) görünmüyor",
    impact: "Parola sızdırıldığında (oltalama, veri ihlali) hesabı koruyan ikinci bir katman yok.",
    fix: "TOTP (Google Authenticator vb.) veya WebAuthn/passkey tabanlı MFA ekleyin; en azından yönetici hesaplarında zorunlu kılın. Bu bulgu dışarıdan tespit edildiği için manuel doğrulayın.",
    effort: "yuksek", businessImpact: 4, owasp: owasp2025Label("A07"), owasp2021: "A07:2021", owaspBasis: "cwe", cwe: "CWE-308",
    cvss: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
    cvssWhy: "MFA yoksa çalınmış/tahmin edilmiş parola tek başına yeterlidir; parolanın önce ele geçirilmesi gerekir (AC:H).",
  },
  no_login_rate_limiting: {
    title: "Giriş denemelerinde hız sınırlaması yok",
    impact: "Saldırgan sınırsız parola denemesi yapabilir; sızdırılmış parola listeleriyle (credential stuffing) hesaplar ele geçirilebilir.",
    fix: "IP ve hesap bazında başarısız giriş sınırı koyun (ör. 5 deneme/15 dk), aşımda HTTP 429 + Retry-After döndürün, artan bekleme veya CAPTCHA ekleyin.",
    codeSnippet: `import rateLimit from "express-rate-limit";\napp.use("/login", rateLimit({ windowMs: 15 * 60_000, limit: 5, standardHeaders: true }));`,
    effort: "dusuk", businessImpact: 4, owasp: owasp2025Label("A07"), owasp2021: "A07:2021", owaspBasis: "cwe", cwe: "CWE-307",
    cvss: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
    cvssWhy: "Saldırgan sınırsız parola denemesi yapabilir (AV:N, AC:L, PR:N); hesap ele geçirilirse veriler okunur (C:H) ve sınırlı değişiklik yapılır (I:L).",
  },
  login_error_reveals_account: {
    title: "Giriş hata mesajı hesabın varlığını ele veriyor",
    impact: "Saldırgan hangi e-postaların kayıtlı olduğunu öğrenip hedefli saldırı yapabilir.",
    fix: "Her durumda aynı genel mesajı gösterin: \"E-posta veya parola hatalı\". Yanıt süresini ve HTTP durum kodunu da eşitleyin.",
    effort: "dusuk", businessImpact: 3, owasp: owasp2025Label("A07"), owasp2021: "A07:2021", owaspBasis: "tanim", cwe: "CWE-204",
    cvss: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    cvssWhy: "Hata mesajı hesabın var olup olmadığını söyler: kullanıcı listesi çıkarılabilir (C:L). NVD'de CWE-204 için yaygın vektör (5.3).",
  },
  user_enumeration_login: {
    title: "Var olan ve olmayan kullanıcıya farklı yanıt",
    impact: "Yanıt farkından kayıtlı kullanıcılar tespit edilebilir (kullanıcı numaralandırma).",
    fix: "Mesajı, durum kodunu ve yanıt süresini kullanıcının var olup olmamasından bağımsız hale getirin.",
    effort: "dusuk", businessImpact: 3, owasp: owasp2025Label("A07"), owasp2021: "A07:2021", owaspBasis: "tanim", cwe: "CWE-204",
    cvss: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    cvssWhy: "Yanıt farkından kullanıcı adı numaralandırılabilir (C:L).",
  },
  weak_password_min_length: {
    title: "Minimum parola uzunluğu yetersiz",
    impact: "Kısa parolalar kaba kuvvet ve sözlük saldırılarıyla kısa sürede kırılır.",
    fix: "NIST SP 800-63B'ye göre en az 8 (tercihen 12+) karakter isteyin, yaygın/sızmış parolaları reddedin; bu kontrolü sunucu tarafında da yapın.",
    effort: "dusuk", businessImpact: 3, owasp: owasp2025Label("A07"), owasp2021: "A07:2021", owaspBasis: "cwe", cwe: "CWE-521",
    cvss: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
    cvssWhy: "Kısa parolalar tahmin edilebilir; yine de kullanıcının zayıf parola seçmesine bağlı (AC:H).",
  },
  weak_password_accepted_client: {
    title: "Çok kısa parola istemci tarafında kabul ediliyor",
    impact: "Kayıt formu 3 karakterlik parolaya itiraz etmiyor; sunucu da kontrol etmiyorsa hesaplar kolayca kırılır.",
    fix: "Sunucu tarafında minimum uzunluk ve yaygın parola kontrolü yapın; istemcide de aynı kuralı gösterin.",
    effort: "dusuk", businessImpact: 3, owasp: owasp2025Label("A07"), owasp2021: "A07:2021", owaspBasis: "cwe", cwe: "CWE-521",
    cvss: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
    cvssWhy: "Form zayıf parolayı kabul ediyor; tahmin saldırısı kullanıcının seçimine bağlı (AC:H).",
  },
  common_password_not_blocked: {
    title: "Yaygın parolalar engellenmiyor",
    impact: "\"password\", \"123456\" gibi parolalar ilk denenen değerlerdir.",
    fix: "Kayıt ve parola değişiminde parolayı sızmış parola listelerine (ör. HIBP k-anonymity API) karşı kontrol edin.",
    effort: "orta", businessImpact: 2, owasp: owasp2025Label("A07"), owasp2021: "A07:2021", owaspBasis: "cwe", cwe: "CWE-521",
    cvss: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
    cvssWhy: "Yaygın parolalar engellenmiyor; sızdırılmış parola listeleriyle tahmin kolaylaşır (AC:H).",
  },
  password_policy_not_visible: {
    title: "Parola kuralı görünmüyor",
    impact: "Kullanıcıya bir kural gösterilmiyor; sunucuda da kural olmayabilir.",
    fix: "Kayıt formunda kuralı açıkça yazın ve sunucu tarafında uygulayın.",
    effort: "dusuk", businessImpact: 2, owasp: owasp2025Label("A07"), owasp2021: "A07:2021", owaspBasis: "cwe", cwe: "CWE-521",
    cvss: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
    cvssWhy: "Parola kuralı dışarıdan görülemedi; zayıf parola olasılığı (C:L). Bulgu düşük güvenle raporlanır.",
  },
  password_form_uses_get: {
    title: "Parola URL içinde gönderiliyor",
    impact: "Parola sunucu loglarında, vekil sunucularda ve tarayıcı geçmişinde kalır.",
    fix: "Formu method=\"post\" yapın.",
    effort: "dusuk", businessImpact: 4, owasp: owasp2025Label("A06"), owasp2021: "A04:2021", owaspBasis: "cwe", cwe: "CWE-598",
    cvss: "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
    cvssWhy: "Parola URL'de taşınır; tarayıcı geçmişi, sunucu ve proxy loglarında kalır. Bu kayıtlara erişim gerekir (AV:L, PR:L).",
  },

  /* ---------------- Hata yönetimi ---------------- */
  verbose_error_message: {
    title: "Hata mesajları iç yapıyı ele veriyor",
    impact: "Stack trace, dosya yolu veya veritabanı hatası saldırgana kullanılan teknolojiyi ve zayıf noktaları gösterir.",
    fix: "Üretimde debug modunu kapatın; merkezi bir hata yakalayıcı ile kullanıcıya genel mesaj + hata kimliği gösterin, ayrıntıyı yalnızca sunucu loguna yazın.",
    codeSnippet: `app.use((err, req, res, next) => {\n  const id = crypto.randomUUID();\n  logger.error({ id, err });\n  res.status(500).json({ error: "Beklenmeyen bir hata oluştu", id });\n});`,
    effort: "dusuk", businessImpact: 3, owasp: owasp2025Label("A10"), owasp2021: "A05:2021", owaspBasis: "cwe", cwe: "CWE-209",
    cvss: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    cvssWhy: "Stack trace, dosya yolu ve kütüphane bilgisi sızar; saldırının hazırlığını kolaylaştırır (C:L).",
  },
  default_error_page_version: {
    title: "Varsayılan hata sayfası sunucu sürümünü gösteriyor",
    impact: "Sunucu yazılımının sürümü bilinen açıkları aramayı kolaylaştırır.",
    fix: "Özel hata sayfaları tanımlayın ve server_tokens/ServerSignature'ı kapatın.",
    effort: "dusuk", businessImpact: 1, owasp: owasp2025Label("A01"), owasp2021: "A05:2021", owaspBasis: "cwe", cwe: "CWE-200",
    cvss: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    cvssWhy: "Varsayılan hata sayfası sunucu sürümünü gösterir (C:L).",
  },

  /* ---------------- OWASP ---------------- */
  sql_injection_error_based: {
    title: "Olası SQL enjeksiyonu",
    impact: "Kullanıcı girdisi veritabanı sorgusuna doğrudan ekleniyor; saldırgan veritabanındaki verileri okuyabilir veya değiştirebilir.",
    fix: "Tüm sorgularda parametreli sorgu/hazır ifade (prepared statement) veya ORM bağlama kullanın; girdiyi asla string birleştirme ile sorguya eklemeyin.",
    codeSnippet: `// Yanlış\ndb.query("SELECT * FROM products WHERE name LIKE '%" + q + "%'");\n// Doğru\ndb.query("SELECT * FROM products WHERE name LIKE ?", [\`%\${q}%\`]);`,
    effort: "orta", businessImpact: 5, owasp: owasp2025Label("A05"), owasp2021: "A03:2021", owaspBasis: "cwe", cwe: "CWE-89",
    cvss: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    cvssWhy: "Kimlik doğrulamasız SQL enjeksiyonu: veritabanı okunabilir, değiştirilebilir, silinebilir. NVD'nin CWE-89 kayıtlarındaki standart vektör (9.8).",
  },
  reflected_xss: {
    title: "Olası yansıyan XSS",
    impact: "Hazırlanmış bir bağlantıya tıklayan kullanıcının tarayıcısında saldırganın kodu çalışabilir (oturum çalma, sahte form).",
    fix: "Çıktıyı bağlama uygun şekilde kaçışlayın (HTML entity encoding), şablon motorunun otomatik kaçışını kapatmayın, ek katman olarak CSP uygulayın.",
    effort: "orta", businessImpact: 5, owasp: owasp2025Label("A05"), owasp2021: "A03:2021", owaspBasis: "cwe", cwe: "CWE-79",
    cvss: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    cvssWhy: "Kurban hazırlanmış linke tıklar (UI:R); kod onun tarayıcısında çalışır (S:C). NVD'nin yansıyan XSS (CWE-79) kayıtlarındaki standart vektör (6.1).",
  },
  open_redirect: {
    title: "Açık yönlendirme",
    impact: "Güvenilir alan adınız oltalama bağlantılarında aracı olarak kullanılabilir.",
    fix: "Yönlendirme hedefini izin listesiyle doğrulayın veya yalnızca göreli yollara izin verin.",
    effort: "dusuk", businessImpact: 3, owasp: owasp2025Label("A01"), owasp2021: "A01:2021", owaspBasis: "cwe", cwe: "CWE-601",
    cvss: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    cvssWhy: "Güvenilir alan adıyla başlayan link kurbanı oltalama sitesine götürür. NVD'nin CWE-601 kayıtlarındaki standart vektör (6.1).",
  },
  input_causes_server_error: {
    title: "Beklenmeyen girdi sunucu hatasına yol açıyor",
    impact: "Girdi doğrulaması eksik; daha ciddi bir enjeksiyon açığının işareti olabilir.",
    fix: "Girdiyi şema ile doğrulayın (tür, uzunluk, karakter seti) ve hataları yakalayın.",
    effort: "dusuk", businessImpact: 2, owasp: owasp2025Label("A05"), owasp2021: "A03:2021", owaspBasis: "cwe", cwe: "CWE-20",
    cvss: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
    cvssWhy: "Beklenmeyen girdi sunucu hatasına yol açıyor; erişilebilirliği kısmen etkileyebilir (A:L).",
  },
  exposed_secret: {
    title: "Kaynak kodda gizli anahtar açıkta",
    impact: "Anahtar ile ödeme, bulut veya API hesabınız kötüye kullanılabilir.",
    fix: "Anahtarı hemen iptal edip yenileyin; gizli değerleri yalnızca sunucu tarafında ortam değişkeninde tutun.",
    effort: "dusuk", businessImpact: 5, owasp: owasp2025Label("A07"), owasp2021: "A02:2021", owaspBasis: "cwe", cwe: "CWE-798",
    cvss: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    cvssWhy: "API anahtarı/gizli değer sayfa kaynağında herkese açık (C:H).",
  },
  directory_listing: {
    title: "Dizin listeleme açık",
    impact: "Sunucudaki dosyalar (yedekler, belgeler) listelenip indirilebilir.",
    fix: "Web sunucusunda dizin listelemeyi kapatın.",
    codeSnippet: `# nginx\nautoindex off;\n# Apache\nOptions -Indexes`,
    effort: "dusuk", businessImpact: 3, owasp: owasp2025Label("A01"), owasp2021: "A05:2021", owaspBasis: "cwe", cwe: "CWE-548",
    cvss: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    cvssWhy: "Dizindeki dosya adları ve içerikleri listelenir (C:L). NVD'nin CWE-548 kayıtlarındaki yaygın vektör (5.3).",
  },
  exposed_env_file: {
    title: ".env dosyası herkese açık",
    impact: "Veritabanı parolaları ve API anahtarları doğrudan indirilebilir.",
    fix: "Dosyayı web kökünden çıkarın, sunucuda nokta ile başlayan dosyalara erişimi engelleyin ve içindeki tüm sırları yenileyin.",
    codeSnippet: `location ~ /\\. { deny all; }`,
    effort: "dusuk", businessImpact: 5, owasp: owasp2025Label("A01"), owasp2021: "A05:2021", owaspBasis: "cwe", cwe: "CWE-538",
    cvss: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    cvssWhy: ".env dosyasındaki veritabanı parolaları ve API anahtarları herkesçe indirilebilir (C:H).",
  },
  exposed_git_dir: {
    title: ".git dizini herkese açık",
    impact: "Tüm kaynak kod ve geçmişteki sırlar indirilebilir.",
    fix: "Dağıtımda .git klasörünü sunmayın; nokta dosyalarına erişimi engelleyin.",
    codeSnippet: `location ~ /\\.git { deny all; }`,
    effort: "dusuk", businessImpact: 5, owasp: owasp2025Label("A01"), owasp2021: "A05:2021", owaspBasis: "tanim", cwe: "CWE-527",
    cvss: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    cvssWhy: "Git deposundan tüm kaynak kod ve geçmişteki sırlar indirilebilir (C:H).",
  },
  exposed_backup: { title: "Yedek dosyası indirilebilir", impact: "Sitenin tam yedeği (kod + veritabanı) ele geçirilebilir.", fix: "Yedekleri web kökü dışında saklayın.", effort: "dusuk", businessImpact: 5, owasp: owasp2025Label("A01"), owasp2021: "A05:2021", owaspBasis: "tanim", cwe: "CWE-530",
    cvss: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    cvssWhy: "Yedek arşivi indirilebilir; kaynak kod/veritabanı içerebilir (C:H)." },
  exposed_phpinfo: { title: "phpinfo sayfası yayında", impact: "Sunucu yapılandırması ve ortam değişkenleri görünür.", fix: "Dosyayı silin.", effort: "dusuk", businessImpact: 3, owasp: owasp2025Label("A01"), owasp2021: "A05:2021", owaspBasis: "cwe", cwe: "CWE-200",
    cvss: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    cvssWhy: "phpinfo() sunucu yapılandırmasını ve yolları gösterir (C:L)." },
  exposed_server_status: { title: "Sunucu durum sayfası açık", impact: "Aktif istekler ve istemci IP'leri görünür.", fix: "server-status'u yalnızca yerel ağdan erişilebilir yapın.", effort: "dusuk", businessImpact: 2, owasp: owasp2025Label("A02"), owasp2021: "A05:2021", owaspBasis: "tanim",
    cvss: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    cvssWhy: "Apache server-status anlık istekleri ve istemci IP'lerini gösterir (C:L)." },
  exposed_actuator: { title: "Spring actuator uç noktası açık", impact: "Ortam değişkenleri ve yapılandırma sızar.", fix: "management.endpoints.web.exposure.include ayarını kısıtlayın ve kimlik doğrulama ekleyin.", effort: "dusuk", businessImpact: 4, owasp: owasp2025Label("A02"), owasp2021: "A05:2021", owaspBasis: "tanim",
    cvss: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    cvssWhy: "Spring Boot /actuator/env ortam değişkenlerini (çoğu zaman parolalar dahil) gösterir (C:H)." },
  developer_comments_in_source: {
    title: "Kaynak kodda geliştirici notları",
    impact: "HTML yorumları iç bilgiler (parola ipuçları, yönetici yolları) içerebilir.",
    fix: "Derleme sırasında HTML yorumlarını temizleyin.",
    effort: "dusuk", businessImpact: 1, owasp: owasp2025Label("A01"), owasp2021: "A05:2021", owaspBasis: "cwe", cwe: "CWE-615",
    cvss: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
    cvssWhy: "HTML yorumlarında iç bilgi (TODO, geçici parola notu) görülebilir; yararlı olup olmadığı içeriğe bağlı (AC:H).",
  },
  third_party_script_without_sri: {
    title: "Üçüncü taraf script'lerde bütünlük kontrolü yok",
    impact: "CDN ele geçirilirse sitenize zararlı kod enjekte edilebilir (tedarik zinciri saldırısı).",
    fix: "Sabit sürümlü dış script'lere integrity ve crossorigin öznitelikleri ekleyin.",
    codeSnippet: `<script src="https://cdn.example/lib@1.2.3.min.js" integrity="sha384-..." crossorigin="anonymous"></script>`,
    effort: "dusuk", businessImpact: 2, owasp: owasp2025Label("A08"), owasp2021: "A08:2021", owaspBasis: "cwe", cwe: "CWE-353",
    cvss: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N",
    cvssWhy: "CDN ele geçirilirse değiştirilmiş script kullanıcıların tarayıcısında çalışır (S:C); CDN'in ele geçirilmesi gerekir (AC:H).",
  },
  vulnerable_js_library: {
    title: "Bilinen açığı olan JavaScript kütüphanesi",
    impact: "Kütüphanedeki bilinen açıklar doğrudan sitenize taşınır.",
    fix: "Kütüphaneyi güncel sürüme yükseltin ve bağımlılıkları düzenli tarayın (npm audit, Dependabot).",
    effort: "orta", businessImpact: 3, owasp: owasp2025Label("A03"), owasp2021: "A06:2021", owaspBasis: "cwe", cwe: "CWE-1104",
    cvss: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    cvssWhy: "Yedek değer: OSV'ye ulaşılamazsa kullanılır (jQuery/Bootstrap XSS CVE'lerinin tipik vektörü, 6.1). Normalde puan OSV'den, kütüphanenin gerçek CVE kayıtlarından gelir.",
  },
  form_without_csrf_token: {
    title: "Formda CSRF koruması görünmüyor",
    impact: "Kullanıcı başka bir siteyi ziyaret ederken onun adına form gönderilebilir.",
    fix: "Durum değiştiren tüm formlara senkronize CSRF token ekleyin ve çerezlerde SameSite=Lax kullanın.",
    effort: "orta", businessImpact: 3, owasp: owasp2025Label("A01"), owasp2021: "A01:2021", owaspBasis: "cwe", cwe: "CWE-352",
    cvss: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
    cvssWhy: "Kurban saldırgan sitesini açarsa (UI:R) onun adına form gönderilebilir; formun yaptığı işi bilmediğimiz için bütünlük etkisi düşük (I:L) alındı.",
  },
  missing_security_txt: {
    title: "security.txt yok",
    impact: "Açık bulan araştırmacılar size nasıl ulaşacağını bilemez.",
    fix: "/.well-known/security.txt dosyası oluşturun (RFC 9116).",
    codeSnippet: `Contact: mailto:guvenlik@ornek.com\nExpires: 2027-12-31T23:59:59Z`,
    effort: "dusuk", businessImpact: 1, owasp: owasp2025Label("A02"), owasp2021: "A05:2021", owaspBasis: "tanim",
    cvss: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:N",
    cvssWhy: "En iyi uygulama önerisi (RFC 9116): doğrudan güvenlik etkisi yok, CVSS puanı 0.0 (Yok).",
  },
};

export function kbExplanation(rule: string): AiExplanation | undefined {
  const e = KB[rule];
  if (!e) return undefined;
  return {
    rule,
    title: e.title,
    impact: e.impact,
    fix: e.fix,
    codeSnippet: e.codeSnippet,
    effort: e.effort,
    businessImpact: e.businessImpact,
    likelyFalsePositive: false,
    owasp: e.owasp,
    cwe: e.cwe,
    source: "kb",
  };
}

export function owaspOf(rule: string): string | undefined {
  return KB[rule]?.owasp;
}

export { HEADERS_SNIPPET };
