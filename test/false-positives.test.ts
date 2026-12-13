import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import type { Server } from "node:http";
import { runScan } from "../src/worker/pipeline.js";
import type { PipelineResult } from "../src/worker/pipeline.js";
import { isSharedHost, isPreviewHost } from "../src/checks/launch.js";
import { startFixtureSite } from "./fixture-site.js";

// Testler ağdan bağımsız ve tekrarlanabilir olsun: OSV.dev yerine yerel listeye düş.
process.env.OSV_OFFLINE ??= "1";

/**
 * decisionai-fawn.vercel.app taramasından çıkan yanlış-pozitifleri kilitleyen
 * regresyon testleri. Her biri gerçek bir hatayı temsil ediyor.
 */

describe("paylaşımlı/önizleme host tespiti", () => {
  it("vercel.app ve benzerlerini paylaşımlı host sayar", () => {
    assert.ok(isSharedHost("decisionai-fawn.vercel.app"));
    assert.ok(isSharedHost("app.netlify.app"));
    assert.ok(isSharedHost("site.pages.dev"));
    assert.ok(isSharedHost("user.github.io"));
  });
  it("özel domain'i paylaşımlı saymaz", () => {
    assert.equal(isSharedHost("ornek.com"), false);
    assert.equal(isSharedHost("magaza.com.tr"), false);
  });
  it("isPreviewHost hem origin hem hostname kabul eder", () => {
    assert.ok(isPreviewHost("https://x.vercel.app/dashboard"));
    assert.ok(isPreviewHost("x.vercel.app"));
    assert.equal(isPreviewHost("https://ornek.com"), false);
  });
});

/**
 * Publishable (pk_) anahtarları "sızmış secret" gibi engelleyici saymamalı;
 * secret (sk_) anahtarları saymalı. Fixture artık sk_live içeriyor.
 */
describe("anahtar sınıflandırması", () => {
  let server: Server;
  let result: PipelineResult;

  before(async () => {
    const fixture = await startFixtureSite();
    server = fixture.server;
    result = await runScan({
      scanId: "fp-test",
      baseUrl: fixture.url,
      profile: "full",
      checks: ["launch", "seo", "content", "legal"],
      maxPages: 10,
      language: "tr",
      submitForms: false,
      respectRobots: true,
      allowIntrusive: false,
    });
  });
  after(() => server.close());

  it("gerçek secret key'i engelleyici olarak yakalar", () => {
    const secret = result.groups.find((g) => g.rule === "secret_key_exposed");
    assert.ok(secret, "sk_live anahtarı secret_key_exposed üretmeliydi");
    assert.equal(secret!.severity, "blocker");
  });

  it("eski hatalı 'test_credentials_in_production (Stripe)' kuralını ÜRETMEZ", () => {
    // Bu kural publishable key'i Stripe blocker'ı sanıyordu — artık olmamalı
    assert.equal(
      result.groups.some((g) => g.rule === "test_credentials_in_production"),
      false,
    );
  });
});

/**
 * clerk publishable key'i olan bir sayfa: publishable key sızıntı DEĞİL.
 * ÖZEL domain'de en fazla düşük-güvenli minor "test_instance_key",
 * PREVIEW domain'de hiç bulgu olmamalı.
 */
describe("publishable key davranışı", () => {
  const CLERK_PK = "pk_test_aW5mb3JtZWQtZ25hdC03MC5jbGVyay5hY2NvdW50cy5kZXYk";

  it("özel domainde düşük güvenli minor üretir, blocker üretmez", async () => {
    const { launchPageCheck } = await import("../src/checks/launch.js");
    const html = `<html><head><title>x</title></head><body>
      <script>window.CLERK="${CLERK_PK}"</script></body></html>`;
    const ctx = fakePageCtx("https://ozeldomain.com/", html);
    const findings = await launchPageCheck.run(ctx, fakeOpts());

    assert.equal(
      findings.some((f) => f.severity === "blocker"),
      false,
      "publishable key blocker üretmemeli",
    );
    const inst = findings.find((f) => f.rule === "test_instance_key");
    assert.ok(inst, "test_instance_key minor bulgusu bekleniyordu");
    assert.equal(inst!.severity, "minor");
    assert.ok((inst!.confidence ?? 1) < 0.8, "düşük güvenli olmalı");
    // Servisi doğru tespit etmeli (Clerk, Stripe değil)
    assert.match(JSON.stringify(inst!.evidence), /Clerk/);
  });

  it("vercel.app önizleme domaininde hiç bulgu üretmez", async () => {
    const { launchPageCheck } = await import("../src/checks/launch.js");
    const html = `<html><head><title>x</title></head><body>
      <script>window.CLERK="${CLERK_PK}"</script></body></html>`;
    const ctx = fakePageCtx("https://x.vercel.app/", html);
    const findings = await launchPageCheck.run(ctx, fakeOpts());
    assert.equal(
      findings.some((f) => f.rule === "test_instance_key"),
      false,
      "önizleme domaininde dev anahtarı normaldir, raporlanmamalı",
    );
  });
});

/* ------------------------------------------------------------------ */

function fakePageCtx(url: string, html: string): never {
  return {
    url,
    html,
    page: null,
    status: 200,
    headers: {},
    consoleErrors: [],
    failedRequests: [],
    tech: { cms: "unknown", tags: {}, ecommerce: false, frameworks: [] },
    links: [],
    loadTimeMs: 100,
    pages: [url],
  } as never;
}


function fakeOpts(): never {
  return {
    baseUrl: "https://x", profile: "full", checks: [], maxPages: 10,
    language: "tr", submitForms: false, respectRobots: true, allowIntrusive: false,
  } as never;
}
