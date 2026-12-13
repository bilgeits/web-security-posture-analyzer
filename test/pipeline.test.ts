import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import type { Server } from "node:http";
import { runScan } from "../src/worker/pipeline.js";
import type { PipelineResult } from "../src/worker/pipeline.js";
import { startFixtureSite } from "./fixture-site.js";

// Testler ağdan bağımsız ve tekrarlanabilir olsun: OSV.dev yerine yerel listeye düş.
process.env.OSV_OFFLINE ??= "1";

/**
 * Uçtan uca doğrulama: kasıtlı hatalarla dolu yerel siteyi tarayıp
 * beklenen bulguların üretildiğini kontrol eder.
 *
 * Bu test AI gerektirmez (ANTHROPIC_API_KEY yoksa şablon özet kullanılır),
 * ağ erişimi gerektirmez ve deterministiktir.
 */

describe("tarama hattı", () => {
  let server: Server;
  let baseUrl: string;
  let result: PipelineResult;

  before(async () => {
    const fixture = await startFixtureSite();
    server = fixture.server;
    baseUrl = fixture.url;

    result = await runScan({
      scanId: "test-scan",
      baseUrl,
      profile: "full",
      checks: ["seo", "links", "content", "mobile", "forms", "launch", "legal", "security", "analytics"],
      maxPages: 10,
      language: "tr",
      submitForms: false,
      respectRobots: true,
      allowIntrusive: false,
    });
  });

  after(() => {
    server.close();
  });

  const hasRule = (rule: string): boolean => result.groups.some((g) => g.rule === rule);
  const ruleList = () => result.groups.map((g) => g.rule).sort().join(", ");

  it("birden fazla sayfa tarar", () => {
    assert.ok(result.pagesScanned.length >= 4, `taranan sayfa: ${result.pagesScanned.length}`);
  });

  it("skor üretir ve düşük çıkar (site kasıtlı bozuk)", () => {
    assert.ok(result.score.score >= 0 && result.score.score <= 100);
    assert.ok(result.score.score < 60, `beklenen düşük skor, gelen: ${result.score.score}`);
    assert.ok(["C", "D", "F"].includes(result.score.grade), `not: ${result.score.grade}`);
  });

  describe("SEO kontrolleri", () => {
    it("eksik title yakalar", () => assert.ok(hasRule("missing_title"), ruleList()));
    it("eksik h1 yakalar", () => assert.ok(hasRule("missing_h1"), ruleList()));
    it("alt metni olmayan görselleri yakalar", () =>
      assert.ok(hasRule("images_without_alt"), ruleList()));
    it("yinelenen title yakalar", () => assert.ok(hasRule("duplicate_title"), ruleList()));
  });

  describe("bağlantı kontrolleri", () => {
    it("kırık iç link yakalar", () => assert.ok(hasRule("broken_link"), ruleList()));
    it("boş (#) link yakalar", () => assert.ok(hasRule("placeholder_link"), ruleList()));
  });

  describe("mobil kontrolleri", () => {
    it("eksik viewport meta yakalar", () =>
      assert.ok(hasRule("missing_viewport_meta"), ruleList()));
    it("yatay taşma yakalar", () => assert.ok(hasRule("horizontal_overflow"), ruleList()));
  });

  describe("içerik kontrolleri", () => {
    it("lorem ipsum yakalar", () => assert.ok(hasRule("placeholder_content"), ruleList()));
    it("test iletişim bilgisi yakalar", () => assert.ok(hasRule("test_contact_info"), ruleList()));
    it("bozuk görsel yakalar", () => assert.ok(hasRule("broken_images"), ruleList()));
    it("tutarsız telefon numarası yakalar", () =>
      assert.ok(hasRule("inconsistent_phone_numbers"), ruleList()));
  });

  describe("teslim öncesi kontroller (farklılaştırıcı)", () => {
    it("staging URL yakalar", () => assert.ok(hasRule("staging_url_in_source"), ruleList()));
    it("sızmış gizli anahtar (secret) yakalar", () =>
      assert.ok(hasRule("secret_key_exposed"), ruleList()));
    it("test modu bayrağı yakalar", () => assert.ok(hasRule("test_mode_in_production"), ruleList()));
    it("geliştirici yorumu yakalar", () =>
      assert.ok(hasRule("developer_comments_in_source"), ruleList()));
  });

  describe("form kontrolleri", () => {
    it("güvensiz form action yakalar", () =>
      assert.ok(hasRule("insecure_form_action"), ruleList()));
    it("etiketsiz alan yakalar", () => assert.ok(hasRule("input_without_label"), ruleList()));
    it("yanlış input tipi yakalar", () => assert.ok(hasRule("wrong_input_type"), ruleList()));
    it("KVKK onay kutusu eksikliğini yakalar", () =>
      assert.ok(hasRule("missing_kvkk_consent"), ruleList()));
  });

  describe("yasal kontroller (farklılaştırıcı)", () => {
    it("çok kısa yasal metin yakalar", () =>
      assert.ok(hasRule("policy_page_too_short"), ruleList()));
  });

  describe("analitik kontrolleri (farklılaştırıcı)", () => {
    it("analitik kurulu olmadığını yakalar", () =>
      assert.ok(hasRule("no_analytics_installed"), ruleList()));
  });

  describe("güvenlik kontrolleri", () => {
    it("eksik güvenlik başlıklarını yakalar", () =>
      assert.ok(hasRule("missing_csp") || hasRule("missing_nosniff"), ruleList()));
  });

  describe("gruplama ve önceliklendirme", () => {
    it("aynı kuralı tek grupta toplar", () => {
      const keys = result.groups.map((g) => g.key);
      assert.equal(new Set(keys).size, keys.length, "yinelenen grup anahtarı var");
    });

    it("öncelik skoruna göre sıralar", () => {
      const scores = result.groups.map((g) => g.priorityScore);
      const sorted = [...scores].sort((a, b) => b - a);
      assert.deepEqual(scores, sorted);
    });

    it("kategori skorları üretir", () => {
      assert.ok(result.score.categoryScores.seo < 100);
      assert.ok(result.score.categoryScores.content < 100);
    });
  });

  describe("rapor metinleri", () => {
    it("özet üretir", () => assert.ok(result.summary.summary.length > 40));
    it("müşteri e-postası üretir", () => {
      assert.ok(result.summary.clientEmail.length > 60);
      assert.match(result.summary.clientEmail, /\[AJANS\]/);
    });
  });
});
