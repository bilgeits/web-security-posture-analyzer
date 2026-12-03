import { prisma } from "../db.js";
import { logger } from "../logger.js";
import { sendEmail } from "../email/sender.js";
import { alertEmail } from "../email/templates.js";
import { CATEGORY_LABELS, SEVERITY_LABELS, type PrioritizedGroup } from "../scoring.js";
import type { Category, Severity } from "../types.js";

const SEVERITY_RANK: Record<Severity, number> = {
  info: 0,
  minor: 1,
  major: 2,
  critical: 3,
  blocker: 4,
};

/** DB'den gelen string önem derecesini güvenle sıraya çevirir. */
function rankOf(severity: string): number {
  return SEVERITY_RANK[severity as Severity] ?? SEVERITY_RANK.critical;
}

/**
 * Tarama sonrası alarm değerlendirmesi.
 *
 * Akış:
 *  1. Projenin alertMinSeverity eşiğini aşan bulguları al
 *  2. Her biri için Alert kaydı oluştur
 *  3. Bir önceki taramada olup bu taramada olmayan alarmları RESOLVED yap
 *  4. Yeni/kötüleşen alarmları, önem eşiğini karşılayan alıcılara e-posta ile bildir
 *
 * Gürültü kontrolü: aynı kural için zaten NEW/NOTIFIED bir alarm varsa
 * yeniden e-posta atmıyoruz — spam olmasın.
 */
export async function evaluateAlerts(input: {
  scanId: string;
  projectId: string;
  score: number;
  grade: string;
  groups: PrioritizedGroup[];
}): Promise<{ created: number; resolved: number; notified: number }> {
  const project = await prisma.project.findUnique({
    where: { id: input.projectId },
    include: {
      recipients: { where: { active: true } },
      agency: { select: { name: true } },
    },
  });
  if (!project) return { created: 0, resolved: 0, notified: 0 };

  const threshold = rankOf(project.alertMinSeverity);

  // 1) Eşiği aşan bulgular (info hariç, düşük güvenli olanlar hariç)
  const alerting = input.groups.filter(
    (g) => SEVERITY_RANK[g.severity] >= threshold && g.severity !== "info" && g.confidence >= 0.6,
  );

  // Bu projede halihazırda açık olan alarmlar (kural bazında)
  const openAlerts = await prisma.alert.findMany({
    where: { projectId: input.projectId, status: { in: ["NEW", "NOTIFIED"] } },
  });
  const openByRule = new Map(openAlerts.map((a) => [ruleKeyFromTitle(a), a]));

  let created = 0;
  let resolved = 0;
  let notified = 0;
  const toNotify: Array<{ alertId: string; group: PrioritizedGroup }> = [];

  // 2) Her aşan bulgu için alarm
  const seenRules = new Set<string>();
  for (const g of alerting) {
    seenRules.add(g.key);
    const existing = openByRule.get(g.key);

    if (existing) {
      // Zaten açık alarm var — kötüleştiyse güncelle ama tekrar e-posta atma
      continue;
    }

    const alert = await prisma.alert.create({
      data: {
        projectId: input.projectId,
        scanId: input.scanId,
        severity: g.severity,
        title: `${g.key}::${g.ai?.title ?? g.rule}`,
        summary: buildSummary(g),
        findingCount: g.pages.length,
        status: "NEW",
      },
    });
    created++;
    toNotify.push({ alertId: alert.id, group: g });
  }

  // 3) Artık görünmeyen alarmları çözülmüş işaretle
  for (const alert of openAlerts) {
    if (!seenRules.has(ruleKeyFromTitle(alert))) {
      await prisma.alert.update({ where: { id: alert.id }, data: { status: "RESOLVED" } });
      resolved++;
    }
  }

  // 4) E-posta bildirimi
  for (const { alertId, group } of toNotify) {
    const recipients = project.recipients.filter(
      (r) => SEVERITY_RANK[group.severity] >= rankOf(r.minSeverity),
    );
    if (recipients.length === 0) continue;

    const { subject, html, text } = alertEmail({
      agencyName: project.agency.name,
      projectName: project.name,
      baseUrl: project.baseUrl,
      severity: group.severity,
      severityLabel: SEVERITY_LABELS[group.severity],
      category: CATEGORY_LABELS[group.category as Category] ?? group.category,
      title: group.ai?.title ?? group.rule,
      impact: group.ai?.impact,
      fix: group.ai?.fix,
      affectedPages: group.pages.length,
      score: input.score,
      grade: input.grade,
    });

    let sent = 0;
    for (const r of recipients) {
      const result = await sendEmail({ to: r.email, subject, html, text, alertId });
      if (result.ok) sent++;
    }

    await prisma.alert.update({
      where: { id: alertId },
      data: { status: sent > 0 ? "NOTIFIED" : "NEW", notifiedCount: sent },
    });
    notified += sent;
  }

  logger.info({ scanId: input.scanId, created, resolved, notified }, "alarm değerlendirmesi tamamlandı");
  return { created, resolved, notified };
}

/* ------------------------------------------------------------------ */

/** Alarm başlığı "category:rule::İnsan Başlığı" formatında saklanır. */
function ruleKeyFromTitle(alert: { title: string }): string {
  return alert.title.split("::")[0] ?? alert.title;
}

/** Panelde gösterilecek insan-okunur başlık. */
export function displayTitle(alert: { title: string }): string {
  const parts = alert.title.split("::");
  return parts[1] ?? parts[0] ?? alert.title;
}

function buildSummary(g: PrioritizedGroup): string {
  const lines = [
    g.ai?.impact ?? `${g.rule} kuralı ${g.pages.length} sayfada tetiklendi.`,
    g.ai?.fix ? `\nÖneri: ${g.ai.fix}` : "",
    `\nEtkilenen sayfalar: ${g.pages.slice(0, 5).join(", ")}${g.pages.length > 5 ? " …" : ""}`,
  ];
  return lines.filter(Boolean).join("");
}
