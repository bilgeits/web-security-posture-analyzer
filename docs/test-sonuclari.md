# Kontrollü Hedeflerde Test Sonuçları

Test tarihi: 19 Kasım 2026 · Tüm hedefler yerel makinede (localhost) çalıştırıldı,
internete açık hiçbir sisteme aktif test yapılmadı. LLM anahtarı olmadan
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
| 1 | Zayıf lab | pasif | 4 | 0 | 43 (D) | 3 | 9 | 7 | 4 | 5 |
| 2 | Zayıf lab | aktif | 4 | 36 | 27 (F) | 0 | 17 | 7 | 4 | 0 |
| 3 | Sağlam lab | aktif | 4 | 29 | 100 (A) | 28 | 0 | 0 | 0 | 0 |
| 4 | Juice Shop | pasif | 1 | 0 | 66 (C) | 12 | 3 | 1 | 7 | 5 |
| 5 | Juice Shop | aktif | 1 | 39 | 49 (D) | 12 | 7 | 2 | 7 | 0 |
| 6 | DVWA (oturumlu) | aktif | 25 | 86 | 33 (F) | 5 | 11 | 7 | 5 | 0 |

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
