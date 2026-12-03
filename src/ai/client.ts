import Anthropic from "@anthropic-ai/sdk";
import { config } from "../config.js";
import { logger } from "../logger.js";

let client: Anthropic | null = null;

export function anthropic(): Anthropic {
  if (!client) {
    if (!config.ANTHROPIC_API_KEY) {
      throw new Error("ANTHROPIC_API_KEY tanımlı değil — AI katmanı çalışamaz");
    }
    client = new Anthropic({ apiKey: config.ANTHROPIC_API_KEY });
  }
  return client;
}

export function aiAvailable(): boolean {
  return Boolean(config.ANTHROPIC_API_KEY);
}

/** Model kimliği ortam değişkeniyle değiştirilebilir (ör. daha ucuz bir model). */
export const MODEL = process.env.AI_MODEL || "claude-opus-5-5";

/**
 * Yapılandırılmış çıktı (`output_config.format`) API'de destekleniyor ama
 * kurulu SDK sürümünün tipleri henüz içermiyor. Tip güvenliğini burada tek
 * noktada bırakıyoruz — çağrı yerleri temiz kalıyor. SDK güncellenince bu
 * sarmalayıcı silinip doğrudan `messages.create` çağrılabilir.
 */
export interface StructuredRequest {
  model: string;
  max_tokens: number;
  system: Array<{ type: "text"; text: string; cache_control?: { type: "ephemeral" } }>;
  messages: Array<{ role: "user" | "assistant"; content: string }>;
  schema: Record<string, unknown>;
}

export async function createStructured(req: StructuredRequest): Promise<Anthropic.Message> {
  const { schema, ...rest } = req;
  const params = {
    ...rest,
    output_config: { format: { type: "json_schema", schema } },
  } as unknown as Anthropic.MessageCreateParamsNonStreaming;

  return anthropic().messages.create(params);
}

/** Yanıttaki ilk metin bloğunu döndürür; reddedilmişse hata fırlatır. */
export function textOf(response: Anthropic.Message): string {
  if (response.stop_reason === "refusal") {
    throw new Error("AI isteği güvenlik nedeniyle reddetti");
  }
  const block = response.content.find((b) => b.type === "text");
  if (!block || block.type !== "text") {
    throw new Error("AI yanıtında metin bloğu yok");
  }
  return block.text;
}

/** Yapılandırılmış JSON çıktısını güvenle çözer. */
export function parseJson<T>(raw: string, label: string): T {
  try {
    return JSON.parse(raw) as T;
  } catch (err) {
    logger.error({ label, raw: raw.slice(0, 400) }, "AI JSON çıktısı çözülemedi");
    throw new Error(`${label}: AI çıktısı geçerli JSON değil`);
  }
}
