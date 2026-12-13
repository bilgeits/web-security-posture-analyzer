# Kontrollü Hedeflerde Test Sonuçları

Test tarihi: 19 Kasım 2026, CVSS/OWASP 2025 puanlamasıyla yenileme: 9 Aralık 2026 · Aktif testler yalnızca yerel makinede (localhost) çalışan
kendi lab uygulamalarımızda yapıldı. İnternetteki gerçek sitelerde **yalnızca pasif**
değerlendirme yapıldı (bkz. bölüm 6); bu sitelere aktif test yapılmadı. LLM anahtarı olmadan
çalıştırıldı (açıklamalar statik bilgi tabanından), bu nedenle sonuçlar
deterministiktir ve yeniden üretilebilir.

## 1. Hedefler

| Hedef | Ne | Nasıl çalıştırıldı |
|---|---|---|
| Zayıf lab | Proje içinde yazılmış, kasıtlı olarak her kontrolü başarısız edecek mini uygulama (`test/security-labs.ts`) | `npm run lab` → http://localhost:4401 |
| Sağlam lab | Aynı uygulamanın düzeltilmiş hali; HTTPS (test sırasında üretilen lab CA'sı), tüm başlıklar, 5 denemede 429, MFA alanı | `npm run lab` → https://localhost:4402 |
| OWASP Juice Shop | Bilinçli olarak zafiyetli Node.js/Angular SPA | `docker run -p 3000:3000 bkimminich/juice-shop` |
| DVWA | Bilinçli olarak zafiyetli PHP/MySQL uygulaması, `security=low` | `docker run -p 8080:80 vulnerables/web-dvwa` → `/setup.php` ile veritabanı oluşturuldu, `admin/password` ile oturum açıldı |

## 2. Özet

| # | Hedef | Mod | Sayfa | Aktif istek | Skor | GEÇTİ | BAŞARISIZ | UYARI | N/A | TEST EDİLMEDİ |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | Zayıf lab | pasif | 4 | 0 | 50 (D) | 3 | 12 | 4 | 4 | 5 |
| 2 | Zayıf lab | aktif | 4 | 36 | 36 (F) | 0 | 20 | 4 | 4 | 0 |
| 3 | Sağlam lab | aktif | 4 | 29 | 100 (A) | 28 | 0 | 0 | 0 | 0 |
| 4 | Juice Shop | pasif | 1 | 0 | 66 (C)* | 12 | 3 | 1 | 7 | 5 |
| 5 | Juice Shop | aktif | 1 | 39 | 49 (D)* | 12 | 7 | 2 | 7 | 0 |
| 6 | DVWA (oturumlu) | aktif | 25 | 86 | 33 (F)* | 5 | 11 | 7 | 5 | 0 |

\* Juice Shop ve DVWA satırları 19 Kasım taramasından, **eski (CVSS öncesi) puanlamayla**dır. Bu iki hedef Docker
gerektirdiği için yeniden çalıştırılmadı; aynı komutlarla (bölüm 5) yeniden tarandığında skor ve BAŞARISIZ sayıları
değişecektir. Zayıf/sağlam lab ve gerçek siteler yeni puanlamayla yeniden tarandı.

**Puanlama değişikliğinin etkisi:** Önem derecesi artık CVSS v3.1 taban puanından gelir (9–10 Kritik, 7–8,9 Yüksek,
4–6,9 Orta, 0,1–3,9 Düşük). SRI'sız üçüncü taraf script (4,7), zayıf CSP (4,2) ve CSRF token'ı olmayan form (4,3) gibi
bulgular eski elle verilen ağırlıkta "küçük" iken CVSS'te "Orta" bandına düştüğü için kontrol listesinde UYARI yerine
BAŞARISIZ görünür. Permissions-Policy ve security.txt eksikliği ise CVSS'te 0,0 (doğrudan etki yok) olduğu için bilgi
düzeyine indi ve skoru etkilemez.

Gözlemler:
- **Pasif → aktif farkı** (1→2, 4→5): pasif mod tehlikeli bulguların (SQLi, XSS, açık `.env`, rate limit) hiçbirini göremez; aktif testler skoru 16-17 puan düşürür. Pasif modda bu kontroller yanlışlıkla “geçti” değil, **TEST EDİLMEDİ** olarak işaretlenir.
- **Ayırt edicilik** (2 ↔ 3): aynı uygulamanın zayıf ve düzeltilmiş hali 27 ve 100 puan alır; kontrol listesi 0/28'den 28/28'e çıkar.
- **Juice Shop'ta N/A = 7**: HTTP üzerinden sunulduğu için TLS-02…05 ve sunucu hiç `Set-Cookie` göndermediği (oturum token'ı `localStorage`'da) için CK-01…03 uygulanamaz.
- Etik bütçe: en kalabalık tarama (DVWA, 25 sayfa) 86 aktif istekte kaldı (üst sınır 150).

## 3. Doğruluk: beklenen ve yakalanan zafiyetler

### Zayıf lab (kasıtlı yerleştirilen 20 zafiyet)

`test/security.test.ts` her birini ayrı test olarak doğrular — **20/20 yakalandı**:
HTTPS yok, CSP yok, clickjacking koruması yok, sürüm sızıntısı, CORS Origin yansıtma,
HttpOnly/SameSite yok, rate limit yok, kullanıcıyı ele veren hata mesajı, minlength=4,
MFA yok, stack trace, SQL hatası, yansıyan XSS, açık yönlendirme, açık `.env`, dizin listeleme,
jQuery 1.12.4, SRI yok, CSRF token yok.

### Sağlam lab (yanlış pozitif testi)

22 kural için “üretilmemeli” testi — **0 yanlış pozitif**. Rate limit (6. denemede HTTP 429
+ `Retry-After: 900`) ve MFA (OTP alanı) olumlu tespit edildi.

### OWASP Juice Shop

| Bilinen zafiyet | Sonuç | Kanıt |
|---|---|---|
| Arama uç noktasında SQL enjeksiyonu (`/rest/products/search?q=`) | ✅ yakalandı | `SQLITE_ERROR` imzası, HTTP 500 |
| Giriş denemelerinde rate limit yok | ✅ yakalandı | 8 denemede yalnızca 401, 429 yok |
| Zayıf parola politikası (5-40 karakter) | ✅ yakalandı | `minlength=5`, “password” kabul edildi |
| `/ftp` dizin listeleme | ✅ yakalandı | `listing directory /ftp` |
| Stack trace sızıntısı | ✅ yakalandı | `URIError ... /juice-shop/node_modules/express/lib/router/layer.js` |
| CSP yok, CORS `*` | ✅ yakalandı | başlıklar |
| Genel giriş hata mesajı | ✅ doğru (geçti) | “Invalid email or password.” var olan/olmayan kullanıcı için aynı |
| MFA desteği (2FA ayarı oturum sonrası) | ✅ doğru (geçti) | JS paketinde `two-factor`, giriş sayfasında “Passkey” |
| DOM tabanlı XSS (`/#/search?q=`) | ❌ kaçırıldı | İstemci tarafı yönlendirme; araç yalnızca sunucu yanıtını inceler |
| Giriş formunda SQLi (`' OR 1=1--`) | ❌ kapsam dışı | POST/JSON gövdesi test edilmez (bilinçli: veri değiştirme riski) |
| JWT zayıflıkları, IDOR, depolanan XSS | ❌ kapsam dışı | Oturum sonrası / iş mantığı |

### DVWA (security=low, oturumlu tarama)

| Bilinen zafiyet | Sonuç | Kanıt |
|---|---|---|
| SQL Injection (`/vulnerabilities/sqli/?id=`) | ✅ yakalandı | “You have an error in your SQL syntax” |
| Reflected XSS (`/vulnerabilities/xss_r/?name=`) | ✅ yakalandı | işaretçi etiket kaçışsız yansıdı |
| Brute force (rate limit yok) | ✅ yakalandı | 8 denemede kilit/429 yok |
| Brute force sayfasında parolanın GET ile gönderimi | ✅ yakalandı | `password_form_uses_get` |
| phpinfo.php açıkta | ✅ yakalandı | “PHP Version” |
| PHPSESSID HttpOnly/SameSite yok, CSP/XFO yok, Apache sürümü | ✅ yakalandı | başlıklar ve Set-Cookie |
| Genel giriş hata mesajı | ✅ doğru (geçti) | “Login failed” her iki durumda aynı |
| Command Injection, File Upload, File Inclusion, Stored XSS, CSRF (POST) | ❌ kapsam dışı | POST formları gönderilmez; LFI/komut enjeksiyonu yükü bilinçli olarak eklenmedi |
| Blind SQLi | ❌ kaçırıldı | Hata tabanlı yöntem kör SQLi'yi göremez |

**Özet:** iki bilinen-zafiyetli üründe aracın kapsamına giren 15 kontrol satırının
15'i doğru sonuçlandı (12 zafiyet grubu yakalandı, 3 kontrol doğru şekilde “geçti”). Kapsam dışı veya
istemci tarafı 5 zafiyet grubu kaçırıldı; bunlar raporun “Kısıtlamalar” bölümünde
ve [kisitlamalar-ve-oneriler.md](kisitlamalar-ve-oneriler.md) dosyasında açıklandı.
Sağlam lab'da yanlış pozitif oranı %0.

## 4. Etik koruma testleri

| Test | Sonuç |
|---|---|
| Pasif modda aktif istek sayısı | 0 (zayıf lab ve Juice Shop pasif taramaları) |
| İzin beyanı olmadan lab hedefinde aktif test | reddedildi |
| İzin beyanı ile kapsam dışı genel alan adında aktif test | reddedildi (`ornek-banka.com`) |
| `ornek.com.evil.net` gibi benzer alan adı hilesi | reddedildi |
| Kapsam dışı URL'e prober isteği | gönderilmedi, denetim kaydına bile girmedi |
| Bütçe aşımı | 2 bütçeli prober 5 istekte 2'de durdu |
| DVWA'da oturum kapatma / veritabanı sıfırlama linkleri | izlenmedi (`logout`, `setup.php`, `security.php` filtrelendi) |
| DVWA'da parola değiştirme formu (CSRF sayfası) | parametre testine alınmadı |

## 5. Yeniden üretme

```bash
npm test                                   # 122 test, ~1-2 dk
npm run lab &                              # zayıf :4401, sağlam :4402 (CA yolu ekrana yazılır)
npm run scan -- http://localhost:4401 --authorized --known-user alice --out sonuc/zayif
npm run scan -- https://localhost:4402 --authorized --ca-file <CA yolu> --out sonuc/saglam

docker run -d -p 3000:3000 bkimminich/juice-shop
npm run scan -- http://localhost:3000 --authorized \
  --login-url "http://localhost:3000/#/login" --register-url "http://localhost:3000/#/register" \
  --known-user admin@juice-sh.op --out sonuc/juice

docker run -d -p 8080:80 vulnerables/web-dvwa     # tarayıcıda /setup.php → Create Database
# admin/password ile giriş yap, tarayıcıdan PHPSESSID değerini kopyala
npm run scan -- http://localhost:8080/ --authorized --ignore-robots \
  --cookie "PHPSESSID=<değer>; security=low" --login-url http://localhost:8080/login.php \
  --known-user admin --max-pages 25 --out sonuc/dvwa
```

Her taramanın HTML/PDF raporu, `sonuc.json` (tüm bulgular + denetim kaydı) ve
`kontrol-listesi.csv` dosyası `test-sonuclari/` klasöründedir.

## 6. Gerçek sitelerde pasif değerlendirme

Yetki olmadan bir siteye giriş denemesi, SQLi/XSS işaretçisi veya gizli dosya taraması
göndermek, zararsız olsa bile izinsiz erişim girişimi sayılabilir (TCK 243-244, KVKK).
Bu nedenle gerçek sitelerde araç **varsayılan pasif modda** (`--authorized` olmadan)
çalıştırıldı: sayfalar normal bir ziyaretçi gibi açıldı, yalnızca sunucunun herkese
gönderdiği başlıklar, çerezler, HTML ve JavaScript okundu. robots.txt'ye uyuldu, form
gönderilmedi, en fazla 8 sayfa gezildi. Denetim kaydında (audit) tek bir aktif istek yoktur.

```bash
npm run scan -- https://www.python.org --max-pages 8 --out sonuc/python   # --authorized YOK
```

| # | Site | Tür | Sayfa | Skor | GEÇTİ | BAŞARISIZ | UYARI | N/A | TEST EDİLMEDİ |
|---|---|---|---|---|---|---|---|---|---|
| 7 | www.mozilla.org | Kurumsal / yazılım | 8 | 83 (B) | 12 | 3 | 1 | 7 | 5 |
| 8 | tr.wikipedia.org | Ansiklopedi | 8 | 84 (B) | 15 | 2 | 2 | 4 | 5 |
| 9 | www.python.org (giriş + kayıt sayfası dahil) | Topluluk / yazılım | 8 | 65 (C) | 14 | 4 | 3 | 0 | 7 |
| 10 | www.itu.edu.tr | Üniversite | 8 | 66 (C) | 10 | 5 | 1 | 7 | 5 |
| 11 | www.turkiye.gov.tr | Kamu | 8 | 79 (B) | 13 | 4 | 1 | 5 | 5 |
| 12 | www.bbc.com | Haber | 8 | 81 (B) | 11 | 3 | 1 | 8 | 5 |
| 13 | www.ntv.com.tr | Haber | 8 | 77 (B) | 12 | 4 | 2 | 5 | 5 |
| 14 | www.amazon.com.tr | E-ticaret | 8 | 80 (B) | 11 | 2 | 2 | 8 | 5 |

(9 Aralık 2026 pasif taraması, CVSS v3.1 puanlaması. Sayfa içerikleri ve tarayıcının ulaştığı sayfalar ilk taramadan
farklı olabileceği için GEÇTİ/N/A sayıları küçük farklar gösterir.)

### Öne çıkan bulgular

| Site | BAŞARISIZ kontroller | Kanıt |
|---|---|---|
| python.org | HDR-01 CSP yok (yalnızca `Report-Only`), OWA-06 eski kütüphane, AUTH-01 MFA izi yok, OWA-07 SRI yok | jQuery **1.8.2**: OSV.dev 5 açık döndürdü (CVE-2012-6708, CVE-2015-9251, CVE-2019-11358, CVE-2020-11023, CVE-2020-7656), en yüksek CVSS 6,9 (Orta); MFA bulgusu %60 güvenli, manuel doğrulama gerekir |
| itu.edu.tr | HDR-01 CSP yok, HDR-05 sürüm sızıntısı, OWA-06 eski kütüphaneler, OWA-07, OWA-08 | OSV.dev: jQuery 3.3.1 (3 CVE, en yüksek 6,9), Bootstrap 3.3.7 (7 CVE, 6,4), **Lodash 4.17.10 (8 CVE, en yüksek CVSS 9,1 Kritik: CVE-2019-10744 prototype pollution)**; `Server` başlığında sürüm |
| turkiye.gov.tr | TLS-04 HSTS yok, HDR-02 clickjacking koruması yok | Yanıtta `Strict-Transport-Security` ve `X-Frame-Options`/`frame-ancestors` yok; CSP var ama `https:` joker kaynaklı |
| ntv.com.tr | TLS-04 HSTS yok, HDR-01 CSP yok, HDR-02 clickjacking | Tarayıcının aldığı sayfa yanıtlarında üç başlık da yok |
| tr.wikipedia.org | HDR-02 clickjacking koruması yok | XFO ve `frame-ancestors` yok (Wikimedia'nın bilinçli tercihi olabilir); HSTS preload ve CSP var |
| bbc.com | HDR-01 CSP yok | HSTS, XFO, nosniff var |
| mozilla.org, amazon.com.tr | yok | Yalnızca küçük uyarılar: zayıf CSP, SRI'sız üçüncü taraf script, Permissions/Referrer-Policy eksikliği |

Bulgular `curl -I` ile elle de doğrulandı (ör. turkiye.gov.tr'de HSTS/XFO yok, Wikipedia'da
`frame-ancestors` yok, BBC'de HSTS + XFO var).

### Gözlemler
- **En sık eksik:** Permissions-Policy (8 sitenin 7'si), SRI'sız üçüncü taraf script (7/8), CSP yok veya zayıf (8/8).
- **Eski JS kütüphanesi** iki sitede bulundu (python.org, itu.edu.tr). Sürüm OSV.dev veritabanında sorgulandı ve CVE kimlikleri ile resmi CVSS puanları rapora doğrudan aktarıldı; bu, pasif modun tek başına somut, doğrulanabilir CVE eşlemesi üretebildiğini gösterir.
- **Kimlik doğrulama kontrolleri** yalnızca giriş/kayıt sayfası bulunan sitelerde (Wikipedia, python.org) değerlendirilebildi; diğerlerinde N/A çıktı.
- **TEST EDİLMEDİ = 5–7:** SQLi, XSS ve açık yönlendirme (OWA-01…03) aktif test gerektirdiği için bilinçli olarak çalıştırılmadı; TLS-02/03 de vekil nedeniyle ölçülemedi (aşağıdaki not), toplam 5. Giriş formu bulunan sitelerde (Wikipedia, python.org, Amazon) rate limit ve kullanıcı numaralandırma (AUTH-03/04) da çalıştırılmadığı için sayı 7'dir; giriş formu olmayan sitelerde bu ikisi N/A çıkar.
- Trendyol, Hepsiburada, n11, Çiçeksepeti ve GitHub, bulut sunucusundan gelen otomatik trafiği bot korumasıyla (HTTP 403) reddetti; bu siteler taranamadı. Bu da aracın kısıtlamalarından biridir (aracı bypass denemesi yapmaz).

### Ölçüm ortamı notu
Taramalar, dış trafiği zorunlu bir HTTPS vekilinden (TLS'i yeniden sonlandıran kurumsal tip
proxy) geçen bir bulut ortamında yapıldı. Bu durumda sertifika ve TLS sürümü hedef sitenin
değil vekilin değeri olacağından araç bunu algılar ve **TLS-02/03'ü "TEST EDİLMEDİ"** olarak
işaretler (yanlış GEÇTİ üretmez); HTTP→HTTPS yönlendirme testi de atlanır. HSTS ve diğer
başlıklar sunucunun kendi yanıtından okunur. Normal bir bilgisayarda (vekil yok) aynı komut
TLS kontrollerini de çalıştırır.

Her sitenin HTML/PDF raporu, `sonuc.json` ve `kontrol-listesi.csv` dosyası
`test-sonuclari/07-…` ile `14-…` klasörlerindedir.
