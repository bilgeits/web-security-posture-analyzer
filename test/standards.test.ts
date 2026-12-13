import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { cvss3BaseScore } from "../src/security/cvss.js";
import { parseOsv, worstScore } from "../src/security/osv.js";
import { KB } from "../src/security/remediation.js";
import { applyCvss, severityFromCvss } from "../src/security/severity.js";
import { CONTROLS } from "../src/security/controls.js";
import { OWASP_2021, OWASP_2025, SOURCES } from "../src/security/standards.js";

/**
 * Standartlara dayanak testleri:
 *  - CVSS v3.1 hesaplayıcısı FIRST'ün yayımladığı örnek puanları üretmeli
 *  - OSV yanıtı doğru ayrıştırılmalı (CVE takma adları, en kötü kayıt)
 *  - Bilgi tabanındaki her kuralın geçerli bir OWASP 2025 kodu, CWE'si ve
 *    hesaplanabilir CVSS vektörü olmalı
 */

describe("CVSS v3.1 taban puanı (FIRST)", () => {
  const cases: Array<[string, number, string]> = [
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "Kritik"],
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "Orta"],
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N", 8.2, "Yüksek"],
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5, "Yüksek"],
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3, "Orta"],
    ["CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 8.8, "Yüksek"],
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0, "Yok"],
  ];
  for (const [v, score, rating] of cases) {
    it(`${v} → ${score}`, () => {
      const r = cvss3BaseScore(v);
      assert.ok(r);
      assert.equal(r.score, score);
      assert.equal(r.rating, rating);
    });
  }
  it("geçersiz vektörü reddeder", () => {
    assert.equal(cvss3BaseScore("CVSS:3.1/AV:X"), null);
  });
  it("önem derecesi CVSS nitel ölçeğini izler", () => {
    assert.equal(severityFromCvss(9.8), "blocker");
    assert.equal(severityFromCvss(7.0), "critical");
    assert.equal(severityFromCvss(4.0), "major");
    assert.equal(severityFromCvss(3.9), "minor");
    assert.equal(severityFromCvss(0), "info");
  });
});

describe("OSV.dev yanıt ayrıştırma", () => {
  const sample = [
    {
      id: "GHSA-gxr4-xjj5-5px2",
      summary: "Potential XSS vulnerability in jQuery",
      aliases: ["CVE-2020-11022"],
      severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N" }],
    },
    {
      id: "GHSA-6c3j-c64m-qhgq",
      summary: "XSS in jQuery as used in Drupal, Backdrop CMS, and other products",
      aliases: ["CVE-2019-11358"],
      severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N" }],
    },
    { id: "GHSA-xxxx-only-text", aliases: [], database_specific: { severity: "MODERATE" } },
  ];
  it("CVE takma adlarını ve en yüksek CVSS'i bulur", () => {
    const r = parseOsv("jquery", "1.8.2", sample);
    assert.equal(r.vulns.length, 3);
    assert.deepEqual(r.vulns[0]!.cves, ["CVE-2020-11022"]);
    assert.equal(r.worst?.id, "GHSA-6c3j-c64m-qhgq");
    assert.equal(worstScore(r).score, 6.1);
    assert.match(r.vulns[0]!.url, /^https:\/\/osv\.dev\/vulnerability\//);
  });
  it("vektörsüz kayıtta GitHub nitel şiddetine düşer", () => {
    const r = parseOsv("jquery", "1.0.0", [sample[2]!]);
    assert.equal(worstScore(r).score, 4.0);
  });
});

describe("Bilgi tabanının standartlara dayanağı", () => {
  it("her kuralın OWASP 2025 kodu, 2021 karşılığı, dayanağı (CWE/tanım) ve geçerli CVSS vektörü var", () => {
    for (const [rule, kb] of Object.entries(KB)) {
      const code = kb.owasp.slice(0, 3);
      assert.ok(OWASP_2025[code], `${rule}: OWASP 2025 kodu geçersiz (${kb.owasp})`);
      assert.ok(kb.owasp.includes(":2025"), `${rule}: 2025 etiketi yok`);
      assert.ok(OWASP_2021[kb.owasp2021.slice(0, 3)], `${rule}: 2021 karşılığı geçersiz`);
      // Kategori CWE listesinden atandıysa CWE zorunlu; tanıma göre atandıysa CWE olmayabilir
      if (kb.owaspBasis === "cwe") assert.match(kb.cwe ?? "", /^CWE-\d+/, `${rule}: CWE yok`);
      else assert.equal(kb.owaspBasis, "tanim", `${rule}: dayanak belirtilmemiş`);
      assert.ok(cvss3BaseScore(kb.cvss), `${rule}: CVSS vektörü hesaplanamadı`);
      assert.ok(kb.cvssWhy && kb.cvssWhy.length > 10, `${rule}: CVSS gerekçesi yok`);
    }
  });
  it("kontrol listesi satırları 2025 ve 2021 kodlarını taşır", () => {
    for (const c of CONTROLS) {
      assert.ok(OWASP_2025[c.owasp], `${c.id}: ${c.owasp}`);
      assert.ok(OWASP_2021[c.owasp2021], `${c.id}: ${c.owasp2021}`);
    }
  });
  it("kaynak listesindeki her kayıt https bağlantısı içerir", () => {
    for (const s of SOURCES) assert.match(s.url, /^https:\/\//);
  });
  it("applyCvss bulgunun önem derecesini CVSS'ten türetir", () => {
    const f = [{ rule: "sql_injection_error_based", severity: "minor", category: "owasp", url: "x", confidence: 1, evidence: {} }] as never[];
    applyCvss(f);
    const out = f[0] as unknown as { severity: string; cvss: { score: number; source: string } };
    assert.equal(out.cvss.score, 9.8);
    assert.equal(out.cvss.source, "kb");
    assert.equal(out.severity, "blocker");
  });
});
