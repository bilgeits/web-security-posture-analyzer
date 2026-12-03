import { launchBrowser } from "../browser.js";
import { config } from "../config.js";
import { logger } from "../logger.js";
import { renderReportHtml, type ReportData } from "./render.js";

/**
 * HTML raporu PDF'e basar.
 *
 * Ayrı bir PDF kütüphanesi kullanmıyoruz — Playwright zaten kurulu ve
 * tarayıcının kendi baskı motoru CSS'i en doğru yorumlayan seçenek.
 */
export async function renderReportPdf(data: ReportData): Promise<Buffer> {
  const html = renderReportHtml(data);
  const browser = await launchBrowser({ headless: true });

  try {
    const page = await browser.newPage();
    await page.setContent(html, { waitUntil: "networkidle", timeout: 30_000 });

    // Logo uzak sunucudan geliyorsa yüklenmesini bekle
    await page
      .waitForFunction(() => Array.from(document.images).every((img) => img.complete), { timeout: 8_000 })
      .catch(() => logger.debug("rapor görselleri zaman aşımına uğradı, yine de basılıyor"));

    return await page.pdf({
      format: "A4",
      printBackground: true,
      margin: { top: "16mm", bottom: "16mm", left: "14mm", right: "14mm" },
      displayHeaderFooter: true,
      headerTemplate: "<div></div>",
      footerTemplate: `
        <div style="width:100%;font-size:9px;color:#94a3b8;padding:0 14mm;
                    display:flex;justify-content:space-between;font-family:sans-serif">
          <span>${escapeHtml(data.project.baseUrl)}</span>
          <span><span class="pageNumber"></span> / <span class="totalPages"></span></span>
        </div>`,
    });
  } finally {
    await browser.close().catch(() => {});
  }
}

function escapeHtml(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

export { renderReportHtml };
export const REPORT_BASE_URL = config.PUBLIC_BASE_URL;
