import pixelmatch from "pixelmatch";
import { PNG } from "pngjs";
import { config } from "../config.js";
import type { Finding, PageContext } from "../types.js";
import { artifactKey, storage } from "../storage.js";
import { finding } from "./helpers.js";

/**
 * FARKLILAŞTIRICI: Görsel regresyon.
 *
 * "Geçen ay çalışan sayfa bu ay bozuldu" ajansın en zor tespit ettiği durum.
 * Her taramada tam sayfa ekran görüntüsü alıyoruz; bir sonraki taramada
 * öncekiyle piksel bazlı karşılaştırıp değişen bölgeleri gösteriyoruz.
 *
 * Not: Karusel, reklam ve tarih gösteren alanlar her taramada değişir.
 * %2'nin altındaki farkı gürültü sayıyoruz ve maskeleme desteği veriyoruz.
 */

const NOISE_THRESHOLD_PERCENT = 2;
const PIXEL_THRESHOLD = 0.15; // pixelmatch renk toleransı

export interface VisualCaptureResult {
  key: string;
  finding?: Finding;
}

/**
 * Sayfanın tam boy ekran görüntüsünü alır; baseline varsa karşılaştırır.
 * Pipeline bunu doğrudan çağırır (PageCheck arayüzüne sığmıyor çünkü
 * baseline scanId'e ihtiyaç duyuyor).
 */
export async function captureAndCompare(
  ctx: PageContext,
  scanId: string,
  baselineScanId?: string,
): Promise<VisualCaptureResult> {
  const key = artifactKey(scanId, ctx.url, "full.png");

  // Animasyonları durdur ki iki tarama arasında yapay fark oluşmasın
  await ctx.page
    .addStyleTag({
      content: `*, *::before, *::after {
        animation-duration: 0s !important;
        animation-delay: 0s !important;
        transition-duration: 0s !important;
        transition-delay: 0s !important;
        caret-color: transparent !important;
      }`,
    })
    .catch(() => {});

  // Lazy-load görselleri tetikle
  await ctx.page
    .evaluate(async () => {
      await new Promise<void>((resolve) => {
        let total = 0;
        const step = 400;
        const timer = setInterval(() => {
          window.scrollBy(0, step);
          total += step;
          if (total >= document.body.scrollHeight) {
            clearInterval(timer);
            window.scrollTo(0, 0);
            resolve();
          }
        }, 50);
        setTimeout(() => {
          clearInterval(timer);
          window.scrollTo(0, 0);
          resolve();
        }, 4000);
      });
    })
    .catch(() => {});

  await ctx.page.waitForTimeout(400);

  let shot: Buffer;
  try {
    shot = await ctx.page.screenshot({ fullPage: true, type: "png", timeout: 20_000 });
  } catch {
    return { key: "" };
  }

  await storage.put(key, shot, "image/png");

  if (!baselineScanId) return { key };

  const baselineKey = artifactKey(baselineScanId, ctx.url, "full.png");
  const baseline = await storage.get(baselineKey);
  if (!baseline) return { key };

  const diff = compare(baseline, shot);
  if (!diff) return { key };

  if (diff.diffPercent >= NOISE_THRESHOLD_PERCENT) {
    const diffKey = artifactKey(scanId, ctx.url, "diff.png");
    await storage.put(diffKey, diff.image, "image/png");

    return {
      key,
      finding: finding(
        "visual",
        "visual_regression",
        diff.diffPercent > 15 ? "critical" : "major",
        ctx.url,
        {
          diffPercent: Number(diff.diffPercent.toFixed(2)),
          changedPixels: diff.changedPixels,
          dimensionChanged: diff.dimensionChanged,
          baselineUrl: storage.urlFor(baselineKey),
          currentUrl: storage.urlFor(key),
          diffUrl: storage.urlFor(diffKey),
          note: "Sayfanın görünümü önceki taramaya göre değişti — kırmızı bölgeler farkı gösteriyor",
        },
        { screenshot: diffKey, confidence: diff.dimensionChanged ? 0.6 : 0.9 },
      ),
    };
  }

  return { key };
}

/* ------------------------------------------------------------------ */

interface DiffResult {
  diffPercent: number;
  changedPixels: number;
  image: Buffer;
  dimensionChanged: boolean;
}

function compare(baselineBuf: Buffer, currentBuf: Buffer): DiffResult | null {
  let baseline: PNG;
  let current: PNG;
  try {
    baseline = PNG.sync.read(baselineBuf);
    current = PNG.sync.read(currentBuf);
  } catch {
    return null;
  }

  const dimensionChanged = baseline.width !== current.width || baseline.height !== current.height;

  // Farklı boyutları ortak tuvalde karşılaştır (sayfa uzamış olabilir)
  const width = Math.min(baseline.width, current.width);
  const height = Math.min(baseline.height, current.height);
  if (width === 0 || height === 0) return null;

  const a = crop(baseline, width, height);
  const b = crop(current, width, height);
  const diff = new PNG({ width, height });

  const changedPixels = pixelmatch(a.data, b.data, diff.data, width, height, {
    threshold: PIXEL_THRESHOLD,
    includeAA: false,
    alpha: 0.3,
    diffColor: [255, 0, 0],
  });

  return {
    changedPixels,
    diffPercent: (changedPixels / (width * height)) * 100,
    image: PNG.sync.write(diff),
    dimensionChanged,
  };
}

function crop(png: PNG, width: number, height: number): PNG {
  if (png.width === width && png.height === height) return png;
  const out = new PNG({ width, height });
  PNG.bitblt(png, out, 0, 0, width, height, 0, 0);
  return out;
}

export const VISUAL_CONFIG = {
  noiseThresholdPercent: NOISE_THRESHOLD_PERCENT,
  pixelThreshold: PIXEL_THRESHOLD,
  userAgent: config.USER_AGENT,
};
