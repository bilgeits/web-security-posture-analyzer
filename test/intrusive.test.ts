import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import type { Server } from "node:http";
import { runScan } from "../src/worker/pipeline.js";
import { startFixtureSite } from "./fixture-site.js";

// Testler ağdan bağımsız ve tekrarlanabilir olsun: OSV.dev yerine yerel listeye düş.
process.env.OSV_OFFLINE ??= "1";

/**
 * Müdahaleci kontrollerin izin kapısına saygı gösterdiğini doğrular.
 *
 * Fixture site /.env dosyasını açıkta bırakıyor. Bu bir "gizli yol" —
 * sitenin normal ziyaretçiye sunmadığı bir kaynak. allowIntrusive KAPALIYKEN
 * tarayıcı bunu HİÇ denememeli (bulgu üretmemeli); AÇIKKEN yakalamalı.
 *
 * Bu, ürünün "sahipsiz siteye güvenlik taraması yapma" sözünün testidir.
 */
describe("müdahaleci kontrol izni", () => {
  let server: Server;
  let baseUrl: string;

  before(async () => {
    const fixture = await startFixtureSite();
    server = fixture.server;
    baseUrl = fixture.url;
  });

  after(() => server.close());

  const scan = (allowIntrusive: boolean) =>
    runScan({
      scanId: `intrusive-${allowIntrusive}`,
      baseUrl,
      profile: "full",
      checks: ["security"],
      maxPages: 3,
      language: "tr",
      submitForms: false,
      respectRobots: true,
      allowIntrusive,
    });

  it("varsayılan (kapalı) modda gizli dosyayı DENEMEZ", async () => {
    const result = await scan(false);
    const found = result.groups.some((g) => g.rule === "exposed_env_file");
    assert.equal(found, false, "allowIntrusive kapalıyken /.env denenmemeliydi");
  });

  it("pasif güvenlik kontrolleri kapalı modda da çalışır", async () => {
    // Güvenlik başlıkları ziyaretçinin normalde aldığı yanıtta görünür → pasif
    const result = await scan(false);
    const hasPassive = result.groups.some((g) =>
      ["missing_csp", "missing_hsts", "missing_nosniff", "site_not_https"].includes(g.rule),
    );
    assert.ok(hasPassive, "pasif başlık kontrolleri kapalı modda da üretilmeliydi");
  });

  it("açık modda gizli dosyayı yakalar", async () => {
    const result = await scan(true);
    const found = result.groups.some((g) => g.rule === "exposed_env_file");
    assert.ok(found, "allowIntrusive açıkken /.env yakalanmalıydı");
  });
});
