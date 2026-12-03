import { config } from "../config.js";
import { prisma } from "../db.js";
import { logger } from "../logger.js";

export interface EmailMessage {
  to: string;
  subject: string;
  html: string;
  text: string;
  alertId?: string;
}

interface EmailDriver {
  readonly name: string;
  send(msg: EmailMessage): Promise<void>;
}

/**
 * Log sürücüsü (varsayılan): e-postayı göndermez, loglar.
 * Geliştirmede ve ağ kısıtlı ortamlarda kullanılır — DB'deki SentEmail
 * kaydı yine oluşur, böylece panelde "gönderildi" olarak görünür.
 */
class LogDriver implements EmailDriver {
  readonly name = "log";
  async send(msg: EmailMessage): Promise<void> {
    logger.info({ to: msg.to, subject: msg.subject }, "[e-posta:log] gönderildi (gerçekte gönderilmedi)");
  }
}

/**
 * SMTP sürücüsü: nodemailer'ı dinamik yükler (isteğe bağlı bağımlılık).
 * SMTP_* ortam değişkenleri tanımlıysa devreye girer.
 */
class SmtpDriver implements EmailDriver {
  readonly name = "smtp";
  private transporter: unknown;

  private async getTransporter() {
    if (!this.transporter) {
      const nodemailer = await import("nodemailer" as string);
      this.transporter = nodemailer.createTransport({
        host: config.SMTP_HOST,
        port: config.SMTP_PORT,
        secure: config.SMTP_PORT === 465,
        auth: config.SMTP_USER ? { user: config.SMTP_USER, pass: config.SMTP_PASS } : undefined,
      });
    }
    return this.transporter;
  }

  async send(msg: EmailMessage): Promise<void> {
    const transporter = (await this.getTransporter()) as {
      sendMail: (opts: Record<string, unknown>) => Promise<unknown>;
    };
    await transporter.sendMail({
      from: config.SMTP_FROM,
      to: msg.to,
      subject: msg.subject,
      text: msg.text,
      html: msg.html,
    });
  }
}

/**
 * Resend sürücüsü: HTTP API, ek bağımlılık gerekmez.
 * RESEND_API_KEY tanımlıysa devreye girer.
 */
class ResendDriver implements EmailDriver {
  readonly name = "resend";
  async send(msg: EmailMessage): Promise<void> {
    const res = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${config.RESEND_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        from: config.SMTP_FROM,
        to: msg.to,
        subject: msg.subject,
        html: msg.html,
        text: msg.text,
      }),
      signal: AbortSignal.timeout(20_000),
    });
    if (!res.ok) {
      throw new Error(`Resend hatası ${res.status}: ${(await res.text()).slice(0, 200)}`);
    }
  }
}

function selectDriver(): EmailDriver {
  if (config.RESEND_API_KEY) return new ResendDriver();
  if (config.SMTP_HOST) return new SmtpDriver();
  return new LogDriver();
}

const driver = selectDriver();

/**
 * E-postayı gönderir ve her denemeyi SentEmail olarak kaydeder.
 * Gönderim başarısız olsa bile alarm akışı durmaz — kayıt "failed" olur.
 */
export async function sendEmail(msg: EmailMessage): Promise<{ ok: boolean; id: string }> {
  const record = await prisma.sentEmail.create({
    data: {
      alertId: msg.alertId ?? null,
      to: msg.to,
      subject: msg.subject,
      body: msg.text,
      driver: driver.name,
      status: "queued",
    },
  });

  try {
    await driver.send(msg);
    await prisma.sentEmail.update({
      where: { id: record.id },
      data: { status: "sent", sentAt: new Date() },
    });
    return { ok: true, id: record.id };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    logger.error({ to: msg.to, err: message }, "e-posta gönderilemedi");
    await prisma.sentEmail.update({
      where: { id: record.id },
      data: { status: "failed", error: message.slice(0, 500) },
    });
    return { ok: false, id: record.id };
  }
}

export function activeEmailDriver(): string {
  return driver.name;
}
