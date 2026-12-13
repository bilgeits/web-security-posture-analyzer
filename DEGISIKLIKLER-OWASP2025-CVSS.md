# Değişiklikler: OWASP Top 10:2025 + CVSS v3.1 + OSV.dev (9 Aralık 2026)

## Yeni dosyalar
- `src/security/standards.ts`: tüm kaynakların listesi (OWASP 2025/2021, MITRE CWE, OSV.dev, GitHub Advisory DB, NVD, FIRST CVSS 3.1) + OWASP 2025 kategori adları + A09 kapsam dışı açıklaması
- `src/security/cvss.ts`: FIRST CVSS v3.1 taban puanı formülü
- `src/security/osv.ts`: OSV.dev API sorgusu (kütüphane sürümü → CVE/GHSA + CVSS)
- `src/security/severity.ts`: önem derecesini CVSS puanından türetir
- `test/standards.test.ts`: CVSS, OSV ayrıştırma ve bilgi tabanı dayanak testleri

## Değişen dosyalar
- `src/security/remediation.ts`: 56 kuralın hepsi OWASP 2025 kodu + 2021 karşılığı + dayanak (CWE listesi/tanım) + CVSS v3.1 vektörü + vektör gerekçesi
- `src/security/controls.ts`: 28 kontrol OWASP 2025 kodu + 2021 karşılığı
- `src/checks/sec-owasp.ts`: eski kütüphane bulgusu OSV.dev'den; ulaşılamazsa yerel yedek liste
- `src/scoring.ts`: ceza = CVSS puanı × (1 + log10(sayfa)) × güven; etiketler Kritik/Yüksek/Orta/Düşük
- `src/worker/pipeline.ts`: gruplamadan önce CVSS uygulanır
- `src/report/render.ts`: bulgu kartında CVSS kutusu (puan, vektör, kaynak, gerekçe, CVE/GHSA bağlantıları); kontrol listesinde "2021 karşılığı" sütunu; yeni bölümler: OWASP Top 10:2025 kapsamı, Puanlama yöntemi, Kaynaklar ve standartlar
- `src/ui/page.html`, `src/ui/server.ts`: arayüzde CVSS sütunu ve yeni etiketler
- `src/checks/sec-*.ts` başlık yorumları 2025'e güncellendi
- `docs/*.md`, `README.md`: 2025 kodları, yeni skorlar, kaynak tablosu
- `test-sonuclari/`: lab ve gerçek site raporları yeni puanlamayla yeniden üretildi (Juice Shop/DVWA hariç, Docker gerekli)
