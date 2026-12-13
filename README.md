# AI-Assisted Ethical Hacker — Web Security Posture Analyzer

**Yetkili / lab web uygulamaları** için hafif, savunma amaçlı güvenlik durum
değerlendirme aracı. Temel güvenlik kontrollerini (HTTPS/TLS, güvenlik
başlıkları, çerez bayrakları, rate limiting, genel hata mesajları, MFA,
parola politikası, seçili OWASP Top 10 zayıflıkları) otomatik test eder,
**güvenlik skoru + 28 maddelik kontrol listesi + kanıtlı rapor** üretir;
bulguları bir LLM yorumlayıp düzeltme (remediation) önerisi yazar.
Model eğitimi yoktur: alan bilgisi statik bir bilgi tabanında, yorum LLM'dedir.

> Bu proje mevcut **Web QA AI** kod tabanından (satın alma butonu, görsel oran,
> yükleme hatası gibi kalite kontrolleri yapan tarayıcı) türetilmiştir. Tarayıcı
> altyapısı, crawler, skor motoru, rapor ve etik korumalar korunmuş; kontroller
> güvenlik odağına göre yeniden yazılmıştır. Eski QA kontrolleri `--profile full`
> ile hâlâ çalışır.

```
URL → crawler (Playwright) → pasif kontroller ──┐
                         └→ [yetki + kapsam] → aktif kontroller (bütçeli, denetim kaydı)
                                                 ↓
         bulgular → gruplama → skor + kontrol listesi → LLM / bilgi tabanı düzeltme önerisi
                                                 ↓
                      HTML + PDF rapor · JSON · kontrol-listesi.csv · bildirim e-postası
```

## Arayüz ile kullanım (önerilen)

Windows'ta proje klasöründeki **`arayuz-baslat.bat`** dosyasına çift tıklayın
(ilk açılışta paketleri kendisi kurar) ya da terminalde:

```bash
npm run arayuz               # http://localhost:4500 tarayıcıda açılır
```

- Site adresini yapıştırıp **Taramayı başlat**: ilerleme canlı görünür, bitince
  skor, 28 satırlık kontrol listesi, bulgular ve (aktif modda) hedefe gönderilen
  her istek sekmelerde listelenir; **Raporu aç / PDF** ile rapor açılır.
- Zayıf lab (:4401) ve sağlam lab (:4402) arayüzle birlikte otomatik başlar.
  Juice Shop (:3000) ve DVWA (:8080) Docker ile çalıştırılır; arayüz açık olup
  olmadıklarını ve başlatma komutunu gösterir.
- "Misafir olarak aç" her test ortamını normal ziyaretçi görünümünde açar.
- Aktif test kutusu yalnızca localhost/lab adreslerinde açılır; sunucu tarafında
  da aynı kapsam kuralı uygulanır (gerçek sitede kutu işaretlense bile 0 aktif istek).
- Raporlar `./raporlar/<hedef>-<tarih>/` altına yazılır ve arayüzde listelenir.
  Windows'ta Git ile gelen OpenSSL otomatik bulunur (sağlam lab HTTPS için).

## Hızlı başlangıç (komut satırı)

```bash
npm install && npx playwright install chromium
npm test                     # 137 test; ağ ve API anahtarı gerekmez

# Pasif değerlendirme (her siteye uygun: yalnızca normal ziyaretçinin gördüğü okunur)
npm run scan -- https://ornek.com

# Kontrollü hedefler
npm run lab                  # zayıf lab :4401 (HTTP) + sağlam lab :4402 (HTTPS)
npm run scan -- http://localhost:4401 --authorized --known-user alice
```

Çıktılar (`./guvenlik-raporu/`): `guvenlik-raporu.html`, `guvenlik-raporu.pdf`,
`sonuc.json`, `kontrol-listesi.csv`, `bildirim-epostasi.txt`.

`ANTHROPIC_API_KEY` yoksa açıklamalar statik bilgi tabanından gelir; varsa LLM
kanıta göre kişiselleştirir (`AI_MODEL` ile model seçilebilir).

## Pasif ve aktif mod

| | Pasif (varsayılan) | Aktif (`--authorized`) |
|---|---|---|
| Ne yapar | Sayfaları normal ziyaretçi gibi açar; başlık, çerez, TLS el sıkışması, HTML, JS paketleri okunur | Pasife ek olarak: gizli dosya denemesi, başarısız giriş denemeleri, hata tetikleme, zararsız XSS/SQLi işaretçileri, CORS testi |
| Hedef | Her site | **Yalnızca** lab/yerel adres (localhost, 10.x, 192.168.x, *.lab, *.test…) veya `--scope` / `AUTHORIZED_TARGETS` ile yetkilendirilmiş alan adı |
| İstek | Tarama kadar | + en fazla 150 aktif istek, istekler arası ≥120 ms |

### Etik korumalar (kod içinde zorunlu)

- **İki anahtar kuralı:** aktif test için hem yetki beyanı (`--authorized`) hem de kapsam (lab adresi ya da açık izin listesi) gerekir — `src/security/scope.ts`
- **Tek çıkış kapısı:** tüm aktif istekler `ActiveProber` üzerinden gider; kapsam dışı URL'e istek gönderilmez, bütçe aşılmaz, her istek **denetim kaydına** yazılır ve raporda gösterilir — `src/security/prober.ts`
- **Veri değiştirmez:** kayıt formu doldurulur ama **gönderilmez**; giriş denemeleri rastgele, var olmayan kullanıcıyla yapılır (hesap kilitlenmez); `logout/delete/reset/setup/password` içeren linklere ve parametrelere dokunulmaz
- **Zararsız işaretçiler:** XSS testi `<wqaXXXX>` etiketi (script yok), SQLi testi yalnızca tırnak karakteri (veri okuma yok)
- **robots.txt'e uyulur**; yalnızca yetkili modda `--ignore-robots` ile kapatılabilir
- Platform modunda alan adı sahipliği doğrulanmadan tarama başlamaz; sızan anahtarlar raporda maskelenir

## Puanlama ve zafiyet kimliklerinin kaynakları

| Kimlik | Kaynak | Kodda |
|---|---|---|
| Risk kategorisi | [OWASP Top 10:2025](https://owasp.org/Top10/2025/) (2021 karşılığı ayrıca gösterilir). Kategori, OWASP'ın her kategori için yayımladığı CWE listesinden atanır; 56 kuraldan 17'sinde CWE bu listelerde olmadığı (ya da kuralın CWE'si olmadığı) için kategori, OWASP tanımına göre atanmıştır (`owaspBasis: "tanim"`). | `src/security/standards.ts`, `src/security/remediation.ts` |
| Zayıflık türü | [MITRE CWE](https://cwe.mitre.org/) | `remediation.ts` (`cwe`) |
| Kütüphane açıkları (CVE/GHSA) | [OSV.dev](https://osv.dev/) canlı API'si (GitHub Advisory Database + NVD) | `src/security/osv.ts` |
| Şiddet puanı | [CVSS v3.1](https://www.first.org/cvss/v3.1/specification-document) (FIRST). Kütüphane açıklarında OSV kaydının vektörü, diğer bulgularda kural başına gerekçeli vektör | `src/security/cvss.ts`, `severity.ts`, `remediation.ts` (`cvss`, `cvssWhy`) |

Skor: bulgu cezası = CVSS × (1 + log10(sayfa)) × güven; genel skor = 100·K/(K+ceza), K = 80
(`src/scoring.ts`). Önem derecesi CVSS nitel ölçeğidir (Kritik/Yüksek/Orta/Düşük). OWASP A09:2025
(Loglama ve Alarm) dışarıdan ölçülemediği için raporda "kapsam dışı" yazılır. Testlerde
`OSV_OFFLINE=1` ile yerel yedek listeye düşülür (ağdan bağımsız, tekrarlanabilir sonuç).

## Kontrol kapsamı

| Kategori | Kontroller | OWASP Top 10:2025 |
|---|---|---|
| **HTTPS / TLS** | HTTPS zorunluluğu, HTTP→HTTPS yönlendirme, sertifika güveni/süresi, TLS 1.0/1.1 desteği, HSTS kalitesi, karışık içerik | A04, A06, A07 |
| **Güvenlik başlıkları** | CSP (varlık + zayıflık analizi), XFO/frame-ancestors, nosniff, Referrer/Permissions-Policy, sürüm sızıntısı, auth sayfası önbelleği, CORS yansıtma (aktif) | A02, A06, A01 |
| **Çerezler** | Secure, HttpOnly (oturum çerezleri), SameSite, SameSite=None+Secure | A02, A01 |
| **Kimlik doğrulama** | MFA izleri (sayfa metni, OTP alanı, JS paketleri), parola politikası (minlength + zayıf/yaygın parola istemci doğrulaması), **rate limiting** (N başarısız giriş → 429/Retry-After/kilit/CAPTCHA), **genel hata mesajı** / kullanıcı numaralandırma, parolanın GET/HTTP ile gönderimi | A07, A06, A04 |
| **Hata yönetimi** | Stack trace, debug sayfası, SQL hatası, iç dosya yolu (pasif + 404/bozuk girdi tetikleme) | A10 |
| **OWASP seçkisi** | Hata tabanlı SQLi, yansıyan XSS, açık yönlendirme, `.env`/`.git`/yedek/phpinfo/actuator, dizin listeleme, sızmış anahtar, eski JS kütüphanesi (OSV.dev), SRI, CSRF token | A01, A02, A03, A05, A07, A08 |

Ayrıntılı kontrol listesi: [docs/guvenlik-kontrol-listesi.md](docs/guvenlik-kontrol-listesi.md)

## Kontrollü hedeflerde test sonuçları

| Hedef | Mod | Skor | Geçti / Başarısız / Uyarı |
|---|---|---|---|
| Zayıf lab (fixture) | pasif | 50 (D) | 3 / 12 / 4 |
| Zayıf lab (fixture) | aktif | 36 (F) | 0 / 20 / 4 |
| Sağlam lab (fixture, HTTPS) | aktif | 100 (A) | 28 / 0 / 0 |
| OWASP Juice Shop | pasif | 66 (C)* | 12 / 3 / 1 |
| OWASP Juice Shop | aktif | 49 (D)* | 12 / 7 / 2 |
| DVWA (oturumlu, security=low) | aktif | 33 (F)* | 5 / 11 / 7 |

\* Eski (CVSS öncesi) puanlamayla; Docker gerektirdiği için yeniden taranmadı.

**Gerçek siteler (yalnızca pasif, `--authorized` yok):**

| Site | Skor | Geçti / Başarısız / Uyarı |
|---|---|---|
| tr.wikipedia.org | 84 (B) | 15 / 2 / 2 |
| www.mozilla.org | 83 (B) | 12 / 3 / 1 |
| www.bbc.com | 81 (B) | 11 / 3 / 1 |
| www.amazon.com.tr | 80 (B) | 11 / 2 / 2 |
| www.turkiye.gov.tr | 79 (B) | 13 / 4 / 1 |
| www.ntv.com.tr | 77 (B) | 12 / 4 / 2 |
| www.itu.edu.tr | 66 (C) | 10 / 5 / 1 |
| www.python.org | 65 (C) | 14 / 4 / 3 |

Ayrıntılar, yakalanan/kaçırılan zafiyetler ve yeniden üretme adımları:
[docs/test-sonuclari.md](docs/test-sonuclari.md) ·
Kısıtlamalar ve öneriler: [docs/kisitlamalar-ve-oneriler.md](docs/kisitlamalar-ve-oneriler.md)

## CLI seçenekleri

```
--authorized            Aktif mod (yalnızca kapsamdaki hedefte etkin olur)
--scope a.com,b.com     Lab dışı yetkili alan adları
--login-url / --register-url   SPA'larda giriş/kayıt sayfası (örn. http://localhost:3000/#/login)
--known-user <kullanıcı>       Lab'da var olan kullanıcı → numaralandırma karşılaştırması
--attempts <n>          Rate limit deneme sayısı (varsayılan 8, en fazla 20)
--cookie "a=b; c=d"     Oturum açılmış lab taraması (çerez yalnızca hedefe gider; giriş denemeleri anonim)
--ignore-robots         (yalnızca --authorized ile) robots.txt'yi yok say
--ca-file <pem>         Lab CA'sını güvenilir say
--checks tls,headers,cookies,auth,errors,owasp
--max-pages <n>         (varsayılan 15)
```

## Mimari ve kod haritası

| Dosya | Sorumluluk |
|---|---|
| `src/worker/pipeline.ts` | Tarama hattı: crawl → sayfa kontrolleri → site kontrolleri → skor → kontrol listesi → AI |
| `src/security/scope.ts` | Yetki kapsamı kararı (lab adresi / izin listesi) |
| `src/security/prober.ts` | Aktif isteklerin tek kapısı: kapsam, bütçe, hız, denetim kaydı |
| `src/security/collect.ts` | Sayfa yüklenirken pasif veri toplama (Set-Cookie, XHR, form, script) |
| `src/checks/sec-tls.ts` | HTTPS/TLS |
| `src/checks/sec-headers.ts` | Güvenlik başlıkları, CSP analizi, CORS |
| `src/checks/sec-cookies.ts` | Çerez bayrakları |
| `src/checks/sec-auth.ts` | MFA, parola politikası, rate limiting, genel hata mesajı |
| `src/checks/sec-errors.ts` | Ayrıntılı hata mesajı imzaları |
| `src/checks/sec-owasp.ts` | SQLi, XSS, açık yönlendirme, hassas dosya, eski kütüphane, SRI, CSRF |
| `src/security/controls.ts` | 28 maddelik kontrol listesi ve PASS/FAIL/WARN/N/A değerlendirmesi |
| `src/security/remediation.ts` | Statik düzeltme bilgi tabanı (OWASP + CWE eşlemesi) |
| `src/scoring.ts` | Önem ağırlıklı, doyumlu skor ve harf notu |
| `src/ai/explain.ts`, `src/ai/summary.ts` | LLM ile bulgu yorumlama, düzeltme önerisi, yönetici özeti |
| `src/report/render.ts` | HTML/PDF rapor (kapsam, kontrol listesi, bulgular, denetim kaydı, kısıtlamalar) |
| `test/security-labs.ts` | Zayıf ve sağlam lab uygulamaları (kontrollü hedefler) |
| `test/security.test.ts` | Doğru pozitif / yanlış pozitif / etik koruma testleri |

Web platformu (Fastify + BullMQ + PostgreSQL) eski projeden aynen devralındı;
`npm run dev:server` / `dev:worker` ile çalışır, doğrulanmış alan adı aktif
test kapsamına otomatik eklenir.

## Skorlama

Her bulgu grubunun cezası = CVSS v3.1 taban puanı × (1 + log10(sayfa)) × güven oranı. CVSS, kütüphane
bulgularında OSV.dev kaydından, diğerlerinde kuralın gerekçeli vektöründen gelir. Toplam ceza `100·K/(K+ceza)`
doyum eğrisiyle 0-100 skora çevrilir (genel K=80, kategori K=40). Harf notu: A≥90, B≥75, C≥60, D≥40, F.
