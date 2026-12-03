import type { Severity } from "../types.js";

const SEVERITY_COLOR: Record<Severity, string> = {
  blocker: "#7f1d1d",
  critical: "#dc2626",
  major: "#ea580c",
  minor: "#ca8a04",
  info: "#64748b",
};

export interface AlertEmailInput {
  agencyName: string;
  projectName: string;
  baseUrl: string;
  severity: Severity;
  severityLabel: string;
  category: string;
  title: string;
  impact?: string;
  fix?: string;
  affectedPages: number;
  score: number;
  grade: string;
}

/** Bir alarm için e-posta metni (HTML + düz metin). */
export function alertEmail(a: AlertEmailInput): { subject: string; html: string; text: string } {
  const color = SEVERITY_COLOR[a.severity];
  const subject = `[${a.severityLabel}] ${a.projectName}: ${a.title}`;

  const text = [
    `${a.projectName} sitesinde ${a.severityLabel.toLowerCase()} seviyesinde bir sorun tespit edildi.`,
    ``,
    `Sorun: ${a.title}`,
    `Kategori: ${a.category}`,
    a.impact ? `\nEtki: ${a.impact}` : "",
    a.fix ? `\nÖneri: ${a.fix}` : "",
    ``,
    `Etkilenen sayfa sayısı: ${a.affectedPages}`,
    `Site genel skoru: ${a.score}/100 (${a.grade})`,
    ``,
    `— ${a.agencyName}`,
  ]
    .filter((l) => l !== undefined)
    .join("\n");

  const html = `<!doctype html><html><body style="margin:0;background:#f1f5f9;padding:24px;
font-family:-apple-system,Segoe UI,Roboto,sans-serif;color:#0f172a">
<div style="max-width:560px;margin:0 auto;background:#fff;border-radius:12px;overflow:hidden;
border:1px solid #e2e8f0">
  <div style="background:${color};color:#fff;padding:16px 24px;font-weight:700;font-size:14px;
letter-spacing:.3px">${esc(a.severityLabel.toUpperCase())} ALARM</div>
  <div style="padding:24px">
    <p style="margin:0 0 4px;color:#64748b;font-size:13px">${esc(a.projectName)} · ${esc(a.baseUrl)}</p>
    <h1 style="margin:0 0 16px;font-size:20px">${esc(a.title)}</h1>
    ${a.impact ? `<p style="margin:0 0 16px;line-height:1.6">${esc(a.impact)}</p>` : ""}
    ${
      a.fix
        ? `<div style="background:#f0fdf4;border:1px solid #bbf7d0;border-radius:8px;padding:12px 16px;
margin:0 0 16px"><strong style="color:#15803d">Öneri:</strong> ${esc(a.fix)}</div>`
        : ""
    }
    <table style="width:100%;font-size:13px;color:#64748b;border-top:1px solid #e2e8f0;margin-top:8px">
      <tr><td style="padding:8px 0">Kategori</td><td style="text-align:right;color:#0f172a">${esc(a.category)}</td></tr>
      <tr><td style="padding:8px 0">Etkilenen sayfa</td><td style="text-align:right;color:#0f172a">${a.affectedPages}</td></tr>
      <tr><td style="padding:8px 0">Site skoru</td><td style="text-align:right;color:#0f172a">${a.score}/100 (${esc(a.grade)})</td></tr>
    </table>
  </div>
  <div style="padding:16px 24px;background:#f8fafc;color:#94a3b8;font-size:12px;
border-top:1px solid #e2e8f0">Bu bildirim ${esc(a.agencyName)} adına otomatik gönderilmiştir.</div>
</div>
</body></html>`;

  return { subject, html, text };
}

/** Hoş geldin / hesap doğrulama e-postası (ileride kullanım için). */
export function welcomeEmail(name: string, agencyName: string): { subject: string; html: string; text: string } {
  const subject = `${agencyName} · Web QA hesabınız hazır`;
  const text = `Merhaba ${name},\n\n${agencyName} için Web QA hesabınız oluşturuldu. Panele giriş yapıp ilk sitenizi ekleyebilirsiniz.`;
  const html = `<p>Merhaba ${esc(name)},</p><p>${esc(agencyName)} için Web QA hesabınız oluşturuldu.</p>`;
  return { subject, html, text };
}

function esc(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}
