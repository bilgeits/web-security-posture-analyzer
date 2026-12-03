# Kısıtlamalar ve Öneriler

## Kısıtlamalar

### Kapsam
1. **Kara kutu, oturumsuz varsayılan.** Araç dışarıdan çalışır. `--cookie` ile oturumlu tarama yapılabilse de yetkilendirme (IDOR, yatay/dikey yetki yükseltme), iş mantığı ve çok adımlı akışlar test edilmez (OWASP A01'in büyük kısmı, A04).
2. **Yalnızca GET parametreleri.** XSS/SQLi testleri POST gövdesine ve JSON API'lere uygulanmaz. Bu bilinçli bir etik tercihtir (POST çoğunlukla veri değiştirir) ama Juice Shop giriş SQLi'si gibi önemli açıkları kaçırır.
3. **Hata/yansıma tabanlı tespit.** Kör (blind/time-based) SQLi, depolanan (stored) XSS ve DOM tabanlı XSS görülmez. Bulgu yokluğu açık yokluğu anlamına gelmez.
4. **SSRF, XXE, dosya yükleme, deserialization, komut enjeksiyonu** test edilmez.

### Doğruluk
5. **MFA tespiti sezgiseldir.** Metin, OTP alanı ve JS paketlerinde anahtar kelime aranır. JS paketinde “two-factor” geçmesi MFA'nın gerçekten zorunlu olduğunu göstermez; bulunamaması da yokluğunu kanıtlamaz (bulgu %60 güvenle ve manuel doğrulama notuyla raporlanır).
6. **Parola politikası istemci tarafında ölçülür.** Sunucu tarafı kural doğrulanmaz, çünkü bu gerçek hesap açmayı gerektirir.
7. **Rate limit testi sınırlıdır.** Varsayılan 8 (en fazla 20) deneme yapılır; 10. denemeden sonra devreye giren bir sınırlama “yok” görünür. IP bazlı ve hesap bazlı sınırlama ayırt edilmez.
8. **TLS eski protokol testi** istemcinin OpenSSL derlemesine bağlıdır; istemcide TLS 1.0/1.1 kapalıysa yanlış negatif oluşabilir. Şifre takımı (cipher suite) zayıflıkları ayrıntılı incelenmez.
9. **Oturum çerezi tespiti ada dayalıdır** (`sid`, `token`, `PHPSESSID`…); alışılmadık adlı bir oturum çerezi “küçük” önemde raporlanabilir. `localStorage`'da tutulan token'lar (Juice Shop) çerez kontrolünün dışında kalır.
10. **SPA'larda sayfa keşfi zayıftır.** Hash tabanlı yönlendirme (`/#/login`) crawler'a görünmez; `--login-url`/`--register-url` ile verilmesi gerekir.
11. **LLM açıklamaları** kanıta dayalı istenir ve şemaya bağlanır, ancak hatalı veya genel olabilir. Düzeltmeler bir geliştirici tarafından gözden geçirilmeden uygulanmamalıdır. LLM yoksa statik bilgi tabanı kullanılır; bu durumda öneriler kanıta özel değildir.
12. **Skor görecelidir.** Ağırlıklar ve doyum eğrisi uzman görüşüyle seçilmiştir (CVSS değildir). Skor, önceliklendirme ve karşılaştırma için kullanılmalı; resmi sızma testi veya uyumluluk sertifikası yerine geçmez.

### Etik / operasyonel
13. Yetki kontrolü **beyana dayalıdır**: `--scope` ile girilen alan adının gerçekten size ait olduğunu CLI doğrulayamaz (web platformunda meta etiketiyle doğrulama zorunludur). Yazılı izin olmadan lab dışı hedefte aktif mod kullanılmamalıdır.
14. Aktif testler hedefin loglarında başarısız giriş ve hata kayıtları bırakır; hedefin WAF/IDS sistemi alarm üretebilir.

## Öneriler

### Hedef uygulamalar için (test sonuçlarından çıkan ortak düzeltmeler)
1. **HTTPS + HSTS** — Üç lab hedefinin üçü de HTTP'ydi. Ters vekil (nginx/Caddy) ile TLS sonlandırması ve `Strict-Transport-Security` en yüksek getirili tek adımdır.
2. **Güvenlik başlıklarını tek noktada** (ters vekil veya `helmet`) uygulayın; CSP'yi önce `Report-Only` ile başlatın.
3. **Parametreli sorgu** — SQLi her iki zafiyetli üründe bulundu; ORM bağlama/hazır ifade dışında sorgu kurulmamalı.
4. **Giriş hız sınırlaması** (IP + hesap bazlı, 429 + `Retry-After`) ve **MFA** (en az yönetici hesapları için zorunlu).
5. **NIST SP 800-63B parola politikası:** en az 8 (tercihen 12+) karakter, sızmış parola listesi kontrolü, karmaşıklık kuralı yerine uzunluk.
6. **Merkezi hata yakalayıcı:** kullanıcıya genel mesaj + hata kimliği, ayrıntı yalnızca sunucu loguna.
7. **Çerezler:** `HttpOnly; Secure; SameSite=Lax` varsayılan olsun.

### Araç için gelecek çalışmalar
1. **Kimliği doğrulanmış tarama akışı:** çerez yerine kayıtlı bir giriş betiği (Playwright storage state) ve oturum sonrası MFA/oturum yönetimi kontrolleri.
2. **POST/JSON desteği** — yalnızca lab modunda, idempotent olduğu bilinen uç noktalar için ve OpenAPI tanımından beslenerek.
3. **Kör SQLi ve DOM XSS** — zaman tabanlı ölçüm (dikkatli bütçeyle) ve tarayıcı içinde `location.hash` kaynaklı DOM sink izleme.
4. **Bağımlılık analizi:** tespit edilen kütüphane sürümlerini OSV/NVD veritabanıyla eşleme (şu an küçük, elle tutulan bir liste var).
5. **CVSS 3.1/4.0 tabanlı puanlama** seçeneği ve OWASP ASVS seviyesine göre rapor.
6. **LLM değerlendirmesi:** LLM ve statik bilgi tabanı açıklamalarının uzman puanlamasıyla karşılaştırılması (doğruluk, uygulanabilirlik, halüsinasyon oranı).
7. **CI entegrasyonu:** `sonuc.json` üzerinden eşik tabanlı başarısızlık (ör. BAŞARISIZ kontrol varsa build kırılsın) ve önceki taramayla fark raporu (kod tabanında `diffScans` hazır).
8. **OWASP Top 10 2025** eşlemesine geçiş.
