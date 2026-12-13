# Güvenlik Kontrol Listesi

Aracın değerlendirdiği 28 kontrol. Kaynak: `src/security/controls.ts`
(kurallar) ve `src/security/remediation.ts` (düzeltme + OWASP/CWE/CVSS eşlemesi).
OWASP kodları güncel **OWASP Top 10:2025** sürümüne göredir (her satırın 2021 karşılığı raporda ayrı sütunda gösterilir).

**Durumlar:** GEÇTİ (PASS) · BAŞARISIZ (FAIL: CVSS ≥ 4,0, yani Orta/Yüksek/Kritik ve güven ≥ %60) ·
UYARI (WARN: yalnızca Düşük (CVSS < 4,0) veya düşük güvenli bulgu) · MANUEL · UYGULANAMAZ (N/A: hedefte ilgili
yüzey yok, ör. HTTP sitede HSTS) · TEST EDİLMEDİ (kategori çalışmadı veya aktif mod kapalı).

**Mod:** *pasif* = normal ziyaretçinin gördüğü veriler okunur · *aktif* = yalnızca yetkili hedefte,
bütçeli ve denetim kayıtlı istekler.

## HTTPS / TLS — OWASP A04:2025 Kriptografik Hatalar (TLS-02: A07, TLS-05: A06)

| ID | Kontrol | Mod | Yöntem | Başarısız sayılan kurallar |
|---|---|---|---|---|
| TLS-01 | Uygulama yalnızca HTTPS üzerinden sunuluyor | pasif | Hedef şeması; aynı adrese `http://` ile istek, yönlendirme hedefi; parola formunun HTTP'de olup olmadığı | `site_not_https`, `http_serves_content`, `http_redirect_not_https`, `credentials_over_http` |
| TLS-02 | Geçerli ve güvenilir TLS sertifikası | pasif | `tls.connect` → `socket.authorized`, `authorizationError`, kalan gün (<30 kritik, <7 engelleyici) | `tls_cert_untrusted`, `ssl_expiring_soon` |
| TLS-03 | Yalnızca TLS 1.2+ | pasif | Anlaşılan protokol + TLS 1.0 ve 1.1 ile ayrı el sıkışma denemesi | `tls_legacy_protocol`, `tls_weak_protocol_negotiated` |
| TLS-04 | HSTS etkin ve yeterli süreli | pasif | `Strict-Transport-Security` var mı, `max-age ≥ 15552000` | `missing_hsts`, `weak_hsts` |
| TLS-05 | Karışık içerik yok | pasif | HTTPS sayfada `http://` script/stil/iframe/form hedefi | `mixed_content` |

## Güvenlik başlıkları — OWASP A06:2025 Güvensiz Tasarım (CWE-693 koruma mekanizması eksikliği) ve A02:2025 Güvenlik Yanlış Yapılandırması

| ID | Kontrol | Mod | Yöntem | Kurallar |
|---|---|---|---|---|
| HDR-01 | CSP tanımlı ve güçlü | pasif | Başlık var mı; `unsafe-inline` (nonce/hash yoksa), `unsafe-eval`, joker kaynak, `object-src`, `base-uri` | `missing_csp`, `weak_csp`, `csp_report_only` |
| HDR-02 | Clickjacking koruması | pasif | `X-Frame-Options` veya CSP `frame-ancestors` | `missing_frame_protection` |
| HDR-03 | `X-Content-Type-Options: nosniff` | pasif | Başlık kontrolü | `missing_nosniff` |
| HDR-04 | Referrer-Policy / Permissions-Policy | pasif | Başlık kontrolü | `missing_referrer_policy`, `missing_permissions_policy` |
| HDR-05 | Sürüm bilgisi gizli | pasif | `Server`, `X-Powered-By`, `X-AspNet-Version`; varsayılan hata sayfası imzası | `version_disclosure`, `default_error_page_version` |
| HDR-06 | CORS politikası kısıtlı | aktif (+pasif) | Ana sayfa ve API uç noktalarına `Origin: https://wqa-cors-probe.invalid` → yansıtılıyor mu, `credentials: true` var mı | `cors_origin_reflected`, `cors_wildcard_with_credentials`, `cors_wildcard` |

## Çerezler — OWASP A02:2025 / A01:2025

| ID | Kontrol | Mod | Yöntem | Kurallar |
|---|---|---|---|---|
| CK-01 | Secure bayrağı | pasif | Sayfa yüklenirken ve anonim ilk ziyarette gelen tüm `Set-Cookie` satırları ayrıştırılır | `cookie_missing_secure`, `cookie_samesite_none_insecure` |
| CK-02 | Oturum çerezlerinde HttpOnly | pasif | Ad desenine göre oturum çerezi (`sess`, `sid`, `token`, `PHPSESSID`, `JSESSIONID`…) | `cookie_missing_httponly` |
| CK-03 | SameSite özniteliği | pasif | `SameSite` var mı | `cookie_missing_samesite` |

## Kimlik doğrulama — OWASP A07:2025 Kimlik Doğrulama Hataları

| ID | Kontrol | Mod | Yöntem | Kurallar |
|---|---|---|---|---|
| AUTH-01 | MFA mevcut | pasif | Sayfa metinlerinde 2FA/MFA/TOTP/passkey/“doğrulama kodu” izi, `autocomplete="one-time-code"` alanı, aynı-site JS paketlerinde MFA akışı | `mfa_not_detected` (güven %60, manuel doğrulama notuyla) |
| AUTH-02 | Parola politikası | pasif + aktif | `minlength`/`pattern`, sayfada yazılı kural; aktif modda kayıt formuna `abc`, `12345`, `password` yazılıp alan doğrulaması okunur (**form gönderilmez**) | `weak_password_min_length` (<8), `weak_password_accepted_client`, `common_password_not_blocked`, `password_policy_not_visible` |
| AUTH-03 | Rate limiting | aktif | Rastgele, var olmayan kullanıcıyla N (varsayılan 8) başarısız giriş; HTTP 429, `Retry-After`, `RateLimit-Remaining: 0`, kilit mesajı veya CAPTCHA aranır | `no_login_rate_limiting` |
| AUTH-04 | Genel giriş hata mesajı | aktif | İlk denemenin mesajı “kullanıcı bulunamadı / parola yanlış” deseni içeriyor mu; `--known-user` verilirse var olan kullanıcı + yanlış parola yanıtı ile mesaj ve durum kodu karşılaştırılır | `login_error_reveals_account`, `user_enumeration_login` |
| AUTH-05 | Kimlik bilgileri güvenli taşınıyor | pasif | Parola formu `method=get` mi, `action` HTTP mi | `password_form_uses_get`, `credentials_over_http` |

## Hata yönetimi — OWASP A10:2025 İstisnai Durumların Yanlış Ele Alınması (CWE-209)

| ID | Kontrol | Mod | Yöntem | Kurallar |
|---|---|---|---|---|
| ERR-01 | Hata mesajları genel | aktif (+pasif) | Taranan HTML'de ve 3 tetikleme isteğinin (var olmayan yol, bozuk URL kodlaması, beklenmeyen karakter) yanıtında stack trace, Python/Java/.NET/PHP/Django/Laravel/Rails hata imzası, SQL hatası, sunucu dosya yolu | `verbose_error_message` |

## Seçili OWASP Top 10 zayıflıkları

| ID | Kontrol | OWASP 2025 | Mod | Yöntem | Kurallar |
|---|---|---|---|---|---|
| OWA-01 | SQL enjeksiyonu (hata tabanlı) yok | A05 | aktif | GET parametresine `'`, `')`, `"'`, `"` eklenir; temel yanıtta olmayan veritabanı hata imzası aranır | `sql_injection_error_based`, `input_causes_server_error` |
| OWA-02 | Yansıyan XSS yok | A05 | aktif | Parametreye zararsız `wqaXXXX"<wqaXXXX>` konur; HTML yanıtta `<wqaXXXX>` kaçışsız dönüyor mu | `reflected_xss` |
| OWA-03 | Açık yönlendirme yok | A01 | aktif | `redirect/next/url/to/return…` parametrelerine `https://wqa-redirect.invalid/` → `Location` dış alana gidiyor mu | `open_redirect` |
| OWA-04 | Hassas dosya/dizin açıkta değil | A01 | aktif (+pasif) | `/.env`, `/.git/HEAD`, `/backup.zip`, `/phpinfo.php`, `/server-status`, `/actuator/env`, `/ftp/`, `/uploads/`, `/backup/` — içerik imzasıyla doğrulanır (SPA'nın her yola 200 dönmesi yanlış pozitif üretmez) | `exposed_env_file`, `exposed_git_dir`, `exposed_backup`, `exposed_phpinfo`, `exposed_server_status`, `exposed_actuator`, `directory_listing` |
| OWA-05 | Kaynak kodda sır yok | A07 | pasif | AWS/Google/Stripe/Slack anahtarı, PEM özel anahtar desenleri (raporda maskelenir); hassas HTML yorumları | `exposed_secret`, `developer_comments_in_source` |
| OWA-06 | Bilinen açıklı kütüphane yok | A03 | pasif | Tarayıcıda `jQuery.fn.jquery`, `angular.version`, Bootstrap, Lodash sürümü + script adındaki sürüm; sürüm OSV.dev API'sinde sorgulanır, CVE kimlikleri ve CVSS puanı kayıttan alınır | `vulnerable_js_library` |
| OWA-07 | Üçüncü taraf script bütünlüğü | A08 | pasif | Farklı kökenli `<script src>` için `integrity` özniteliği | `third_party_script_without_sri` |
| OWA-08 | Formlarda CSRF koruması | A01 | pasif | POST formlarında `csrf/xsrf/token/authenticity` adlı gizli alan | `form_without_csrf_token` (güven %60) |

## Manuel tamamlanması gereken kontroller (araç kapsamı dışı)

Akademik raporda “otomatik testin tamamlayıcısı” olarak listelenmelidir:

- Oturum açıldıktan sonra MFA ayarlarının gerçekten çalıştığı (TOTP kurulum, yedek kodlar)
- Sunucu tarafı parola politikası (API'ye doğrudan istekle), parola sıfırlama akışında numaralandırma
- Oturum süresi / oturum sabitleme (session fixation), çıkışta oturumun sunucuda sonlanması
- Yetkilendirme (IDOR, yatay/dikey yetki yükseltme), iş mantığı hataları
- POST gövdesi ve JSON API'lerde enjeksiyon, kör (blind) ve depolanan (stored) XSS/SQLi, DOM tabanlı XSS
- Dosya yükleme güvenliği, SSRF, XXE, deserialization
