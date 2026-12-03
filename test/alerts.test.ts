import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import { PrismaClient } from "@prisma/client";
import { hashPassword, verifyPassword, validatePassword } from "../src/auth/password.js";

/**
 * Alarm ve e-posta akışının gerçek veritabanına karşı entegrasyon testi.
 *
 * DATABASE_URL tanımlı değilse tüm suite atlanır (CI'da Postgres olmayabilir).
 * Çalıştırmak için:
 *   DATABASE_URL=postgresql://... node --test --import tsx test/alerts.test.ts
 */

const hasDb = Boolean(process.env.DATABASE_URL);

describe("şifre hashleme", () => {
  it("doğru şifreyi doğrular, yanlışı reddeder", async () => {
    const hash = await hashPassword("GizliSifre123");
    assert.ok(await verifyPassword("GizliSifre123", hash));
    assert.equal(await verifyPassword("YanlisSifre123", hash), false);
  });

  it("her hash farklı salt kullanır", async () => {
    const a = await hashPassword("ayni-sifre-1");
    const b = await hashPassword("ayni-sifre-1");
    assert.notEqual(a, b);
  });

  it("bozuk hash formatını güvenle reddeder", async () => {
    assert.equal(await verifyPassword("x", "cop-veri"), false);
    assert.equal(await verifyPassword("x", ""), false);
  });

  it("zayıf şifreleri yakalar", () => {
    assert.ok(validatePassword("kisa1"));
    assert.ok(validatePassword("sadeceharfler"));
    assert.ok(validatePassword("12345678"));
    assert.equal(validatePassword("Gecerli123"), null);
  });
});

describe("alarm akışı (DB)", { skip: hasDb ? false : "DATABASE_URL yok" }, () => {
  let prisma: PrismaClient;
  let evaluateAlerts: typeof import("../src/alerts/evaluate.js").evaluateAlerts;
  let agencyId: string;
  let projectId: string;

  before(async () => {
    prisma = new PrismaClient();
    // Log sürücüsü zorla (gerçek e-posta gönderme)
    delete process.env.RESEND_API_KEY;
    delete process.env.SMTP_HOST;
    ({ evaluateAlerts } = await import("../src/alerts/evaluate.js"));

    const agency = await prisma.agency.create({
      data: { name: "Test Ajans", email: `t${Date.now()}@x.com`, apiKey: `k${Date.now()}` },
    });
    agencyId = agency.id;
    const project = await prisma.project.create({
      data: {
        agencyId,
        name: "Test Site",
        baseUrl: "https://test.example",
        alertMinSeverity: "critical",
        recipients: {
          create: [
            { email: "kritik@test.com", minSeverity: "critical" },
            { email: "sadece-blocker@test.com", minSeverity: "blocker" },
          ],
        },
      },
    });
    projectId = project.id;
  });

  after(async () => {
    await prisma.agency.delete({ where: { id: agencyId } }).catch(() => {});
    await prisma.$disconnect();
  });

  const group = (rule: string, severity: string, category = "security", pages = 2) => ({
    key: `${category}:${rule}`,
    category: category as never,
    rule,
    severity: severity as never,
    pages: Array.from({ length: pages }, (_, i) => `https://test.example/p${i}`),
    evidence: [{}],
    confidence: 1,
    priorityScore: 5,
    isQuickWin: false,
    ai: { rule, title: `${rule} başlığı`, impact: "etki", fix: "düzelt", effort: "orta" as const, businessImpact: 4, likelyFalsePositive: false },
  });

  it("eşiği aşan bulgu için alarm üretir ve e-posta kaydeder", async () => {
    const scan = await prisma.scan.create({ data: { projectId, profile: "full", status: "DONE" } });

    const result = await evaluateAlerts({
      scanId: scan.id,
      projectId,
      score: 40,
      grade: "F",
      groups: [group("exposed_env_file", "blocker"), group("broken_link", "major")],
    });

    // blocker alarm üretmeli, major (eşik critical) üretmemeli
    assert.equal(result.created, 1, "sadece blocker alarm üretmeliydi");

    const alerts = await prisma.alert.findMany({ where: { projectId } });
    assert.equal(alerts.length, 1);
    assert.equal(alerts[0]!.severity, "blocker");

    // Her iki alıcı da blocker eşiğini karşılar → 2 e-posta
    assert.equal(result.notified, 2, "iki alıcıya da gitmeliydi");
    const emails = await prisma.sentEmail.findMany({ where: { alertId: alerts[0]!.id } });
    assert.equal(emails.length, 2);
    assert.ok(emails.every((e) => e.status === "sent"));
  });

  it("aynı kural için tekrar e-posta göndermez (spam önleme)", async () => {
    const before = await prisma.sentEmail.count({ where: { alert: { projectId } } });

    const scan = await prisma.scan.create({ data: { projectId, profile: "full", status: "DONE" } });
    const result = await evaluateAlerts({
      scanId: scan.id,
      projectId,
      score: 40,
      grade: "F",
      groups: [group("exposed_env_file", "blocker")], // aynı kural, hâlâ açık
    });

    assert.equal(result.created, 0, "zaten açık alarm için yeni kayıt olmamalı");
    const after = await prisma.sentEmail.count({ where: { alert: { projectId } } });
    assert.equal(after, before, "tekrar e-posta gönderilmemeliydi");
  });

  it("bulgu kaybolunca alarmı çözülmüş işaretler", async () => {
    const scan = await prisma.scan.create({ data: { projectId, profile: "full", status: "DONE" } });
    const result = await evaluateAlerts({
      scanId: scan.id,
      projectId,
      score: 85,
      grade: "B",
      groups: [], // sorun çözülmüş
    });

    assert.equal(result.resolved, 1, "açık alarm çözülmüş olmalıydı");
    const open = await prisma.alert.count({
      where: { projectId, status: { in: ["NEW", "NOTIFIED"] } },
    });
    assert.equal(open, 0);
  });

  it("düşük güvenli bulgu alarm üretmez", async () => {
    const scan = await prisma.scan.create({ data: { projectId, profile: "full", status: "DONE" } });
    const lowConf = { ...group("supheli", "blocker"), confidence: 0.4 };
    const result = await evaluateAlerts({
      scanId: scan.id,
      projectId,
      score: 50,
      grade: "D",
      groups: [lowConf],
    });
    assert.equal(result.created, 0, "0.6 altı güvenli bulgu alarm üretmemeli");
  });
});
