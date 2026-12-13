import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import { analyzeCsp } from "../src/checks/sec-headers.js";
import { parseSetCookie } from "../src/checks/sec-cookies.js";
import { outdatedLibraries } from "../src/checks/sec-owasp.js";
import { CONTROLS } from "../src/security/controls.js";
import { ActiveProber } from "../src/security/prober.js";
import { KB } from "../src/security/remediation.js";
import { decideActiveScope, isLabHost } from "../src/security/scope.js";
import { runScan, type PipelineResult } from "../src/worker/pipeline.js";
import { startHardenedLab, startWeakLab, type Lab } from "./security-labs.js";

// Testler ağdan bağımsız ve tekrarlanabilir olsun: OSV.dev yerine yerel listeye düş.
process.env.OSV_OFFLINE ??= "1";

/**
 * Güvenlik analizörünün kontrollü hedeflerde doğrulanması.
 *
 *  - ZAYIF lab: her kontrolün beklenen bulguyu üretmesi (doğru pozitif)
 *  - SAĞLAM lab: aynı kontrollerin bulgu üretMEMESİ (yanlış pozitif yok)
 *  - Etik korumalar: pasif modda tek bir aktif istek bile gitmemesi,
 *    kapsam dışı hedefte aktif testin reddedilmesi
 *
 * Ağ ve AI anahtarı gerekmez.
 */

const base = {
  profile: "active" as const,
  checks: [],
  maxPages: 8,
  language: "tr" as const,
  submitForms: false,
  respectRobots: true,
};

describe("güvenlik analizörü — kontrollü hedefler", () => {
  let weak: Lab;
  let hard: Lab;
  let weakActive: PipelineResult;
  let weakPassive: PipelineResult;
  let hardActive: PipelineResult;

  before(async () => {
    weak = await startWeakLab();
    hard = await startHardenedLab();
    weakActive = await runScan({ ...base, scanId: "weak-active", baseUrl: weak.url, allowIntrusive: true, knownUser: "alice" });
    weakPassive = await runScan({ ...base, profile: "passive", scanId: "weak-passive", baseUrl: weak.url, allowIntrusive: false });
    hardActive = await runScan({ ...base, scanId: "hard-active", baseUrl: hard.url, allowIntrusive: true, caFile: hard.caFile });
  });

  after(async () => {
    await weak.close();
    await hard.close();
  });

  const rules = (r: PipelineResult) => new Set(r.groups.map((g) => g.rule));
  const status = (r: PipelineResult, id: string) => r.checklist.find((c) => c.id === id)?.status;

  describe("zayıf lab: beklenen bulgular üretiliyor", () => {
    const expected: Array<[string, string]> = [
      ["site_not_https", "HTTPS yok"],
      ["missing_csp", "CSP yok"],
      ["missing_frame_protection", "clickjacking koruması yok"],
      ["version_disclosure", "sürüm sızıntısı"],
      ["cors_origin_reflected", "CORS Origin yansıtma"],
      ["cookie_missing_httponly", "HttpOnly yok"],
      ["cookie_missing_samesite", "SameSite yok"],
      ["no_login_rate_limiting", "rate limit yok"],
      ["login_error_reveals_account", "kullanıcıyı ele veren hata mesajı"],
      ["weak_password_min_length", "minlength=4"],
      ["mfa_not_detected", "MFA yok"],
      ["verbose_error_message", "stack trace"],
      ["sql_injection_error_based", "SQL hata imzası"],
      ["reflected_xss", "yansıyan XSS"],
      ["open_redirect", "açık yönlendirme"],
      ["exposed_env_file", ".env açıkta"],
      ["directory_listing", "dizin listeleme"],
      ["vulnerable_js_library", "jQuery 1.12.4"],
      ["third_party_script_without_sri", "SRI yok"],
      ["form_without_csrf_token", "CSRF token yok"],
    ];
    for (const [rule, why] of expected) {
      it(`${rule} (${why})`, () => assert.ok(rules(weakActive).has(rule), `bulunanlar: ${[...rules(weakActive)].join(", ")}`));
    }

    it("skor düşük ve kontrol listesinde çoğunluk BAŞARISIZ", () => {
      assert.ok(weakActive.score.score < 45, `skor ${weakActive.score.score}`);
      assert.ok(weakActive.checklist.filter((c) => c.status === "FAIL").length >= 12);
    });
  });

  describe("sağlam lab: yanlış pozitif yok", () => {
    const mustNot = [
      "site_not_https", "tls_cert_untrusted", "missing_hsts", "missing_csp", "weak_csp", "missing_frame_protection",
      "cookie_missing_httponly", "cookie_missing_secure", "cookie_missing_samesite", "no_login_rate_limiting",
      "login_error_reveals_account", "weak_password_min_length", "mfa_not_detected", "verbose_error_message",
      "sql_injection_error_based", "reflected_xss", "open_redirect", "exposed_env_file", "directory_listing",
      "version_disclosure", "cors_origin_reflected", "form_without_csrf_token",
    ];
    for (const rule of mustNot) {
      it(`${rule} üretilmiyor`, () => assert.ok(!rules(hardActive).has(rule), `beklenmeyen bulgu: ${rule}`));
    }
    it("rate limit ve MFA olumlu tespit ediliyor", () => {
      assert.equal(status(hardActive, "AUTH-03"), "PASS");
      assert.equal(status(hardActive, "AUTH-01"), "PASS");
    });
    it("skor yüksek (≥ 85)", () => assert.ok(hardActive.score.score >= 85, `skor ${hardActive.score.score}`));
  });

  describe("etik korumalar", () => {
    it("pasif modda hedefe HİÇ aktif istek gönderilmiyor", () => {
      assert.equal(weakPassive.audit.length, 0);
      assert.equal(weakPassive.scope.allowed, false);
    });
    it("pasif modda aktif kontroller TEST EDİLMEDİ olarak işaretleniyor", () => {
      for (const id of ["AUTH-03", "AUTH-04", "OWA-01", "OWA-02", "OWA-03"]) {
        assert.equal(status(weakPassive, id), "NOT_TESTED", id);
      }
    });
    it("pasif modda bile pasif bulgular yakalanıyor", () => {
      assert.ok(rules(weakPassive).has("missing_csp"));
      assert.ok(rules(weakPassive).has("cookie_missing_httponly"));
      assert.ok(!rules(weakPassive).has("sql_injection_error_based"));
    });
    it("aktif modda her istek denetim kaydında ve bütçe içinde", () => {
      assert.ok(weakActive.audit.length > 0);
      assert.ok(weakActive.audit.length <= 150);
      assert.ok(weakActive.audit.every((a) => new URL(a.url).hostname === "localhost"));
    });
    it("rate limit testi en fazla yapılandırılan deneme sayısı kadar giriş yapıyor", () => {
      const logins = weakActive.audit.filter((a) => a.check === "auth/login-probe");
      assert.ok(logins.length <= 9, `giriş denemesi: ${logins.length}`); // 8 + 1 known-user
    });
  });
});

describe("yetki kapsamı (scope)", () => {
  it("lab adresleri tanınıyor", () => {
    for (const h of ["localhost", "127.0.0.1", "10.0.0.5", "192.168.1.10", "172.20.0.2", "juice.lab", "app.test", "::1"]) {
      assert.ok(isLabHost(h), h);
    }
    for (const h of ["example.com", "8.8.8.8", "172.32.0.1", "google.com"]) assert.ok(!isLabHost(h), h);
  });
  it("izin beyanı yoksa lab hedefinde bile aktif test yok", () => {
    assert.equal(decideActiveScope("http://localhost:3000", false).allowed, false);
  });
  it("izin beyanı olsa da kapsam dışı genel alan adında aktif test yok", () => {
    assert.equal(decideActiveScope("https://ornek-banka.com", true).allowed, false);
  });
  it("--scope ile açıkça yetkilendirilen alan adı (ve alt alan adları) kabul ediliyor", () => {
    assert.equal(decideActiveScope("https://staging.ornek.com", true, ["ornek.com"]).allowed, true);
    assert.equal(decideActiveScope("https://ornek.com.evil.net", true, ["ornek.com"]).allowed, false);
  });
  it("prober kapsam dışı URL'e istek göndermiyor", async () => {
    const p = new ActiveProber("http://localhost:1");
    const r = await p.fetch("test", "https://example.com/", "kapsam dışı deneme");
    assert.equal(r, null);
    assert.equal(p.audit.length, 0);
  });
  it("prober bütçeyi aşmıyor", async () => {
    const p = new ActiveProber("http://localhost:1", [], 2, 0);
    for (let i = 0; i < 5; i++) await p.reserve("test", "GET", "http://localhost:1/", "bütçe");
    assert.equal(p.audit.length, 2);
  });
});

describe("yardımcı ayrıştırıcılar", () => {
  it("Set-Cookie bayrakları", () => {
    const c = parseSetCookie("sid=1; Path=/; HttpOnly; Secure; SameSite=Strict")!;
    assert.deepEqual([c.name, c.httpOnly, c.secure, c.sameSite], ["sid", true, true, "Strict"]);
    assert.equal(parseSetCookie("a=b")!.httpOnly, false);
  });
  it("CSP zayıflık analizi", () => {
    assert.ok(analyzeCsp("script-src 'self' 'unsafe-inline' 'unsafe-eval'").length >= 2);
    assert.deepEqual(analyzeCsp("default-src 'self'; object-src 'none'; base-uri 'self'"), []);
  });
  it("eski kütüphane tespiti", () => {
    assert.equal(outdatedLibraries([{ name: "jquery", version: "3.4.1" }], []).length, 1);
    assert.equal(outdatedLibraries([{ name: "jquery", version: "3.7.1" }], []).length, 0);
    assert.equal(outdatedLibraries([], ["https://cdn/jquery-1.12.4.min.js"]).length, 1);
  });
  it("kontrol listesindeki her kural için düzeltme bilgisi var", () => {
    const missing = CONTROLS.flatMap((c) => c.failRules).filter((r) => !KB[r]);
    assert.deepEqual(missing, []);
  });
});
