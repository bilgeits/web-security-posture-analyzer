import { createHash } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { config } from "./config.js";

/**
 * Artefakt deposu (ekran görüntüsü, PDF rapor).
 * Yerel sürücü geliştirme için; üretimde S3/R2 sürücüsü kullanılır.
 */
export interface Storage {
  put(key: string, data: Buffer, contentType: string): Promise<string>;
  get(key: string): Promise<Buffer | null>;
  urlFor(key: string): string;
}

class LocalStorage implements Storage {
  private readonly root = resolve(config.STORAGE_LOCAL_DIR);

  async put(key: string, data: Buffer): Promise<string> {
    const path = this.pathFor(key);
    await mkdir(dirname(path), { recursive: true });
    await writeFile(path, data);
    return this.urlFor(key);
  }

  async get(key: string): Promise<Buffer | null> {
    try {
      return await readFile(this.pathFor(key));
    } catch {
      return null;
    }
  }

  urlFor(key: string): string {
    return `${config.PUBLIC_BASE_URL}/artifacts/${key}`;
  }

  /** Yol enjeksiyonuna karşı: anahtar kök dizinin dışına çıkamaz. */
  private pathFor(key: string): string {
    const safe = key.replace(/\.\./g, "").replace(/^\/+/, "");
    const path = join(this.root, safe);
    if (!path.startsWith(this.root)) throw new Error(`Geçersiz artefakt anahtarı: ${key}`);
    return path;
  }
}

/**
 * S3 uyumlu depolama (AWS S3, Cloudflare R2, MinIO).
 * @aws-sdk/client-s3 bağımlılığını isteğe bağlı tutmak için dinamik import.
 */
class S3Storage implements Storage {
  private client: unknown;

  private async getClient() {
    if (!this.client) {
      const { S3Client } = await import("@aws-sdk/client-s3" as string);
      this.client = new S3Client({
        region: config.S3_REGION,
        endpoint: config.S3_ENDPOINT || undefined,
        credentials: {
          accessKeyId: config.S3_ACCESS_KEY_ID!,
          secretAccessKey: config.S3_SECRET_ACCESS_KEY!,
        },
      });
    }
    return this.client;
  }

  async put(key: string, data: Buffer, contentType: string): Promise<string> {
    const { PutObjectCommand } = await import("@aws-sdk/client-s3" as string);
    const client = (await this.getClient()) as { send: (c: unknown) => Promise<unknown> };
    await client.send(
      new PutObjectCommand({ Bucket: config.S3_BUCKET, Key: key, Body: data, ContentType: contentType }),
    );
    return this.urlFor(key);
  }

  async get(key: string): Promise<Buffer | null> {
    try {
      const { GetObjectCommand } = await import("@aws-sdk/client-s3" as string);
      const client = (await this.getClient()) as { send: (c: unknown) => Promise<any> };
      const res = await client.send(new GetObjectCommand({ Bucket: config.S3_BUCKET, Key: key }));
      const chunks: Buffer[] = [];
      for await (const chunk of res.Body) chunks.push(Buffer.from(chunk));
      return Buffer.concat(chunks);
    } catch {
      return null;
    }
  }

  urlFor(key: string): string {
    if (config.S3_ENDPOINT) return `${config.S3_ENDPOINT}/${config.S3_BUCKET}/${key}`;
    return `https://${config.S3_BUCKET}.s3.${config.S3_REGION}.amazonaws.com/${key}`;
  }
}

export const storage: Storage = config.STORAGE_DRIVER === "s3" ? new S3Storage() : new LocalStorage();

/** URL'den kararlı bir dosya adı üretir (görsel regresyon eşleştirmesi için). */
export function artifactKey(scanId: string, url: string, suffix: string): string {
  const hash = createHash("sha1").update(url).digest("hex").slice(0, 12);
  return `scans/${scanId}/${hash}-${suffix}`;
}
