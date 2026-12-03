import { CATEGORY_LABELS, SEVERITY_LABELS } from "../scoring.js";
import type { PrioritizedGroup, ScanDiff } from "../scoring.js";
import type { AuditEntry, Category, Severity, TechFingerprint } from "../types.js";
import { OWASP_TITLES, checklistStats, type ChecklistRow, type ControlStatus } from "../security/controls.js";

export interface ReportData {
  agency: { name: string; logoUrl?: string | null; brandHex: string; website?: string | null };
  project: { name: string; clientName?: string | null; baseUrl: string };
  scan: {
    id: string;
    profileLabel: string;
    scannedAt: string;
    pagesScanned: number;
    durationMs: number;
  };
  score: number;
  grade: string;
  categoryScores: Record<Category, number>;
  counts: Record<Severity, number>;
  summary: string;
  topPriorities: string[];
  groups: PrioritizedGroup[];
  tech: TechFingerprint;
  diff?: ScanDiff | null;
  publicUrl?: string;
  /* --- Güvenlik durum raporu alanları --- */
  checklist?: ChecklistRow[];
  scope?: { allowed: boolean; reason: string };
  audit?: AuditEntry[];
  categoriesRun?: Category[];
  mode?: "passive" | "active";
}

const STATUS_STYLE: Record<ControlStatus, { label: string; bg: string; fg: string }> = {
  PASS: { label: "GEÇTİ", bg: "#dcfce7", fg: "#166534" },
  FAIL: { label: "BAŞARISIZ", bg: "#fee2e2", fg: "#991b1b" },
  WARN: { label: "UYARI", bg: "#fef9c3", fg: "#854d0e" },
  MANUAL: { label: "MANUEL", bg: "#e0e7ff", fg: "#3730a3" },
  "N/A": { label: "UYGULANAMAZ", bg: "#f1f5f9", fg: "#475569" },
  NOT_TESTED: { label: "TEST EDİLMEDİ", bg: "#f1f5f9", fg: "#94a3b8" },
};

const SEVERITY_COLOR: Record<Severity, string> = {
  blocker: "#7f1d1d",
  critical: "#dc2626",
  major: "#ea580c",
  minor: "#ca8a04",
  info: "#64748b",
};

/**
 * White-label HTML rapor.
 *
 * Tek dosya, gömülü CSS, dış bağımlılık yok — hem tarayıcıda paylaşılabilir
 * hem de Playwright ile doğrudan PDF'e basılabilir.
 */
export function renderReportHtml(d: ReportData): string {
  const scoreColor = d.score >= 75 ? "#16a34a" : d.score >= 50 ? "#ea580c" : "#dc2626";
  const visible = d.groups.filter((g) => g.severity !== "info");
  const informational = d.groups.filter((g) => g.severity === "info");
  const lowConfidence = visible.filter((g) => g.confidence < 0.6);
  const confident = visible.filter((g) => g.confidence >= 0.6);

  return `<!doctype html>
<html lang="tr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(d.project.name)} — Web Güvenlik Durum Raporu</title>
<style>
  :root {
    --brand: ${esc(d.agency.brandHex)};
    --ink: #0f172a;
    --muted: #64748b;
    --line: #e2e8f0;
    --bg-soft: #f8fafc;
  }
  @page { size: A4; margin: 16mm 14mm; }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font: 14px/1.65 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", sans-serif;
    color: var(--ink);
    background: #fff;
  }
  .wrap { max-width: 900px; margin: 0 auto; padding: 32px 24px 64px; }

  header {
    display: flex; justify-content: space-between; align-items: flex-start; gap: 24px;
    border-bottom: 3px solid var(--brand); padding-bottom: 20px; margin-bottom: 28px;
  }
  .logo { max-height: 48px; max-width: 200px; }
  .agency-name { font-size: 18px; font-weight: 700; color: var(--brand); }
  h1 { font-size: 22px; margin: 10px 0 4px; }
  .meta { font-size: 12.5px; color: var(--muted); }
  .meta a { color: var(--muted); }

  .scorebox { text-align: center; flex-shrink: 0; }
  .score { font-size: 56px; font-weight: 800; line-height: 1; color: ${scoreColor}; }
  .grade {
    display: inline-block; margin-top: 6px; padding: 2px 12px; border-radius: 999px;
    background: ${scoreColor}; color: #fff; font-weight: 700; font-size: 13px;
  }

  .summary {
    background: var(--bg-soft); border-left: 4px solid var(--brand);
    padding: 18px 22px; border-radius: 0 8px 8px 0; margin-bottom: 28px; font-size: 14.5px;
  }

  .counts { display: flex; gap: 10px; flex-wrap: wrap; margin-bottom: 28px; }
  .count-card {
    flex: 1; min-width: 96px; border: 1px solid var(--line); border-radius: 8px;
    padding: 12px 14px; text-align: center;
  }
  .count-card .n { font-size: 24px; font-weight: 700; line-height: 1.2; }
  .count-card .l { font-size: 11.5px; color: var(--muted); text-transform: uppercase; letter-spacing: .4px; }

  h2 {
    font-size: 16px; margin: 34px 0 14px; padding-bottom: 8px;
    border-bottom: 1px solid var(--line); page-break-after: avoid;
  }
  h3 { font-size: 14px; margin: 0 0 8px; }

  .priorities { background: #fffbeb; border: 1px solid #fde68a; border-radius: 8px; padding: 16px 20px; }
  .priorities ol { margin: 8px 0 0; padding-left: 20px; }
  .priorities li { margin-bottom: 6px; }

  .bars { display: grid; grid-template-columns: 1fr 1fr; gap: 8px 24px; }
  .bar-row { display: flex; align-items: center; gap: 10px; font-size: 13px; }
  .bar-label { flex: 0 0 42%; color: var(--muted); }
  .bar-track { flex: 1; height: 7px; background: var(--line); border-radius: 4px; overflow: hidden; }
  .bar-fill { height: 100%; border-radius: 4px; }
  .bar-value { flex: 0 0 34px; text-align: right; font-variant-numeric: tabular-nums; font-weight: 600; }

  .item {
    border: 1px solid var(--line); border-left-width: 4px; border-radius: 8px;
    padding: 16px 18px; margin-bottom: 14px; page-break-inside: avoid;
  }
  .item-head { display: flex; align-items: baseline; gap: 10px; flex-wrap: wrap; margin-bottom: 10px; }
  .badge {
    color: #fff; font-size: 10px; font-weight: 700; padding: 3px 9px;
    border-radius: 999px; letter-spacing: .5px; white-space: nowrap;
  }
  .tag {
    font-size: 11px; color: var(--muted); background: var(--bg-soft);
    padding: 2px 8px; border-radius: 4px;
  }
  .impact { margin: 0 0 12px; }
  .fix {
    background: #f0fdf4; border: 1px solid #bbf7d0; border-radius: 6px;
    padding: 11px 14px; font-size: 13.5px;
  }
  .fix strong { color: #15803d; }
  pre {
    background: #0f172a; color: #e2e8f0; padding: 12px 14px; border-radius: 6px;
    font-size: 12px; overflow-x: auto; margin: 10px 0 0;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  }
  .pages { font-size: 12px; color: var(--muted); margin-top: 10px; }
  .pages code { background: var(--bg-soft); padding: 1px 5px; border-radius: 3px; font-size: 11.5px; }
  details { margin-top: 10px; }
  summary { cursor: pointer; font-size: 12.5px; color: var(--muted); }
  .evidence {
    background: var(--bg-soft); border-radius: 6px; padding: 10px 12px; margin-top: 8px;
    font-size: 11.5px; font-family: ui-monospace, monospace; white-space: pre-wrap;
    word-break: break-word; max-height: 260px; overflow: auto;
  }

  .diff-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; }
  .diff-card { border: 1px solid var(--line); border-radius: 8px; padding: 14px; }
  .diff-card .n { font-size: 22px; font-weight: 700; }

  .note {
    font-size: 12.5px; color: var(--muted); background: var(--bg-soft);
    padding: 12px 14px; border-radius: 6px; margin-top: 10px;
  }

  table.cl { width: 100%; border-collapse: collapse; font-size: 12.5px; margin-top: 8px; }
  table.cl th { text-align: left; color: var(--muted); font-weight: 600; border-bottom: 2px solid var(--line); padding: 6px 8px; }
  table.cl td { border-bottom: 1px solid var(--line); padding: 6px 8px; vertical-align: top; }
  table.cl tr { page-break-inside: avoid; }
  table.audit td.url { font-family: ui-monospace, monospace; font-size: 11px; word-break: break-all; }
  .st { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 10.5px; font-weight: 700; white-space: nowrap; }

  footer {
    margin-top: 48px; padding-top: 18px; border-top: 1px solid var(--line);
    font-size: 11.5px; color: var(--muted); display: flex; justify-content: space-between;
  }

  @media print {
    .wrap { padding: 0; max-width: none; }
    details { display: none; }
  }
  @media (max-width: 640px) {
    .bars { grid-template-columns: 1fr; }
    .diff-grid { grid-template-columns: 1fr; }
    header { flex-direction: column; }
  }
</style>
</head>
<body>
<div class="wrap">

  <header>
    <div>
      ${
        d.agency.logoUrl
          ? `<img class="logo" src="${esc(d.agency.logoUrl)}" alt="${esc(d.agency.name)}">`
          : `<div class="agency-name">${esc(d.agency.name)}</div>`
      }
      <h1>Web Güvenlik Durum Raporu</h1>
      <div class="meta">
        <strong>${esc(d.project.name)}</strong>${d.project.clientName ? ` · ${esc(d.project.clientName)}` : ""}<br>
        ${esc(d.project.baseUrl)}<br>
        ${esc(d.scan.scannedAt)} · ${d.scan.pagesScanned} sayfa · ${esc(d.scan.profileLabel)}
      </div>
    </div>
    <div class="scorebox">
      <div class="score">${d.score}</div>
      <div class="meta">/ 100</div>
      <div class="grade">${esc(d.grade)}</div>
    </div>
  </header>

  <div class="summary">${esc(d.summary)}</div>

  <div class="counts">
    ${(["blocker", "critical", "major", "minor"] as Severity[])
      .map(
        (s) => `<div class="count-card">
          <div class="n" style="color:${SEVERITY_COLOR[s]}">${d.counts[s] ?? 0}</div>
          <div class="l">${SEVERITY_LABELS[s]}</div>
        </div>`,
      )
      .join("")}
  </div>

  ${
    d.topPriorities.length > 0
      ? `<div class="priorities">
          <h3 style="margin-bottom:4px">Öncelikli düzeltmeler</h3>
          <ol>${d.topPriorities.map((p) => `<li>${esc(p)}</li>`).join("")}</ol>
        </div>`
      : ""
  }

  ${d.diff ? renderDiff(d.diff) : ""}

  ${renderScope(d)}

  ${d.checklist ? renderChecklist(d.checklist) : ""}

  <h2>Alan bazlı güvenlik skoru</h2>
  <div class="bars">
    ${Object.entries(d.categoryScores)
      .filter(([cat]) => (d.categoriesRun ? d.categoriesRun.includes(cat as Category) : d.groups.some((g) => g.category === cat)))
      .sort(([, a], [, b]) => a - b)
      .map(([cat, score]) => {
        const color = score >= 75 ? "#16a34a" : score >= 50 ? "#ea580c" : "#dc2626";
        return `<div class="bar-row">
          <div class="bar-label">${CATEGORY_LABELS[cat as Category] ?? cat}</div>
          <div class="bar-track"><div class="bar-fill" style="width:${score}%;background:${color}"></div></div>
          <div class="bar-value">${score}</div>
        </div>`;
      })
      .join("")}
  </div>

  <h2>Bulgular (${confident.length})</h2>
  ${confident.length === 0 ? `<p class="note">Bu kategoride bulgu yok. Tebrikler.</p>` : ""}
  ${confident.map(renderItem).join("")}

  ${
    lowConfidence.length > 0
      ? `<h2>Gözden geçirilmesi önerilenler (${lowConfidence.length})</h2>
         <p class="note">Aşağıdaki bulgular otomatik tespit edildi ancak kasıtlı bir tercih olabilir.
         Yayınlamadan önce doğrulamanızı öneririz.</p>
         ${lowConfidence.map(renderItem).join("")}`
      : ""
  }

  ${
    informational.length > 0
      ? `<h2>Teknik envanter ve olumlu gözlemler</h2>${informational.map(renderInfo).join("")}`
      : ""
  }

  ${d.audit && d.audit.length > 0 ? renderAudit(d.audit) : ""}

  ${d.checklist ? renderLimitations() : ""}

  <footer>
    <div>Bu rapor <strong>${esc(d.agency.name)}</strong> tarafından hazırlanmıştır.</div>
    <div>Tarama süresi: ${Math.round(d.scan.durationMs / 1000)} sn</div>
  </footer>

</div>
</body>
</html>`;
}

/* ------------------------------------------------------------------ */

function renderItem(g: PrioritizedGroup): string {
  const color = SEVERITY_COLOR[g.severity];
  const title = g.ai?.title ?? humanizeRule(g.rule);
  const effortLabel = { dusuk: "Düşük efor", orta: "Orta efor", yuksek: "Yüksek efor" };

  return `<div class="item" style="border-left-color:${color}">
    <div class="item-head">
      <span class="badge" style="background:${color}">${SEVERITY_LABELS[g.severity]}</span>
      <h3 style="margin:0">${esc(title)}</h3>
      <span class="tag">${CATEGORY_LABELS[g.category] ?? g.category}</span>
      ${g.ai?.effort ? `<span class="tag">${effortLabel[g.ai.effort]}</span>` : ""}
      ${g.isQuickWin ? `<span class="tag" style="background:#dcfce7;color:#15803d">Hızlı kazanım</span>` : ""}
      ${g.ai?.owasp ? `<span class="tag" style="background:#ede9fe;color:#5b21b6">OWASP ${esc(g.ai.owasp.split(" ")[0])}</span>` : ""}
      ${g.ai?.cwe ? `<span class="tag">${esc(g.ai.cwe)}</span>` : ""}
      ${g.confidence < 1 ? `<span class="tag">güven ${Math.round(g.confidence * 100)}%</span>` : ""}
    </div>

    ${g.ai?.impact ? `<p class="impact">${esc(g.ai.impact)}</p>` : ""}

    ${
      g.ai?.fix
        ? `<div class="fix"><strong>Düzeltme:</strong> ${esc(g.ai.fix)}
             ${g.ai.codeSnippet ? `<pre>${esc(g.ai.codeSnippet)}</pre>` : ""}
           </div>`
        : ""
    }

    <div class="pages">
      Etkilenen sayfa: <strong>${g.pages.length}</strong>
      ${g.pages
        .slice(0, 3)
        .map((p) => `<code>${esc(shortenUrl(p))}</code>`)
        .join(" ")}
      ${g.pages.length > 3 ? `<span> ve ${g.pages.length - 3} sayfa daha</span>` : ""}
    </div>

    ${g.ai?.source ? `<div class="pages">Açıklama kaynağı: ${g.ai.source === "ai" ? "LLM (kanıta göre üretildi)" : "statik düzeltme bilgi tabanı"}</div>` : ""}
    <details open>
      <summary>Teknik kanıt</summary>
      <div class="evidence">${esc(JSON.stringify(g.evidence[0] ?? {}, null, 2))}</div>
    </details>
  </div>`;
}

function renderInfo(g: PrioritizedGroup): string {
  return `<div class="item" style="border-left-color:${SEVERITY_COLOR.info}">
    <div class="item-head">
      <h3 style="margin:0">${esc(g.ai?.title ?? humanizeRule(g.rule))}</h3>
      <span class="tag">${CATEGORY_LABELS[g.category] ?? g.category}</span>
    </div>
    <div class="evidence">${esc(JSON.stringify(g.evidence[0] ?? {}, null, 2))}</div>
  </div>`;
}

function renderDiff(diff: ScanDiff): string {
  const sign = diff.scoreDelta > 0 ? "+" : "";
  const color = diff.scoreDelta > 0 ? "#16a34a" : diff.scoreDelta < 0 ? "#dc2626" : "#64748b";

  return `<h2>Önceki taramaya göre</h2>
  <div class="diff-grid">
    <div class="diff-card">
      <div class="n" style="color:${color}">${sign}${diff.scoreDelta}</div>
      <div class="l" style="font-size:12px;color:#64748b">Skor değişimi</div>
    </div>
    <div class="diff-card">
      <div class="n" style="color:#16a34a">${diff.fixed.length}</div>
      <div class="l" style="font-size:12px;color:#64748b">Çözülen sorun</div>
    </div>
    <div class="diff-card">
      <div class="n" style="color:#dc2626">${diff.introduced.length}</div>
      <div class="l" style="font-size:12px;color:#64748b">Yeni çıkan sorun</div>
    </div>
  </div>
  ${
    diff.introduced.length > 0
      ? `<div class="note"><strong>Yeni çıkanlar:</strong> ${diff.introduced
          .slice(0, 5)
          .map((g) => esc(humanizeRule(g.rule)))
          .join(", ")}</div>`
      : ""
  }`;
}

/* ------------------------------------------------------------------ */
/* Güvenlik raporu bölümleri                                           */
/* ------------------------------------------------------------------ */

function renderScope(d: ReportData): string {
  if (!d.scope) return "";
  const active = d.mode === "active" && d.scope.allowed;
  return `<h2>Kapsam ve yetki</h2>
  <div class="note" style="margin-top:0">
    <strong>Mod:</strong> ${active ? "AKTİF (yetkili hedef)" : "PASİF"} ·
    <strong>Hedef:</strong> ${esc(d.project.baseUrl)} ·
    <strong>Aktif istek sayısı:</strong> ${d.audit?.length ?? 0}<br>
    ${esc(d.scope.reason)}<br>
    Bu değerlendirme savunma amaçlıdır; yalnızca sahibi olunan veya yazılı izin alınmış / lab ortamındaki
    uygulamalarda yapılmalıdır. Aktif testlerde veri değiştiren işlem yapılmaz, form gönderimi (giriş
    denemeleri hariç) yapılmaz, istek sayısı bütçe ile sınırlıdır.
  </div>`;
}

function renderChecklist(rows: ChecklistRow[]): string {
  const st = checklistStats(rows);
  const tested = rows.length - st.NOT_TESTED - st["N/A"];
  return `<h2>Güvenlik kontrol listesi (${rows.length} kontrol)</h2>
  <div class="counts">
    ${(["PASS", "FAIL", "WARN", "MANUAL", "N/A", "NOT_TESTED"] as ControlStatus[])
      .map((k) => `<div class="count-card"><div class="n" style="color:${STATUS_STYLE[k].fg}">${st[k]}</div><div class="l">${STATUS_STYLE[k].label}</div></div>`)
      .join("")}
  </div>
  <p class="note" style="margin-top:0">Uygulanabilir ${tested} kontrolün ${st.PASS}'i geçti
   (%${tested > 0 ? Math.round((st.PASS / tested) * 100) : 0}).</p>
  <table class="cl">
    <thead><tr><th>ID</th><th>Kontrol</th><th>OWASP</th><th>Mod</th><th>Durum</th></tr></thead>
    <tbody>
      ${rows
        .map(
          (r) => `<tr>
        <td><code>${r.id}</code></td>
        <td>${esc(r.title)}${r.evidenceRules.length ? `<div class="pages">${r.evidenceRules.map((x) => `<code>${esc(x)}</code>`).join(" ")}</div>` : ""}</td>
        <td title="${esc(OWASP_TITLES[r.owasp] ?? "")}">${r.owasp}</td>
        <td>${r.mode}</td>
        <td><span class="st" style="background:${STATUS_STYLE[r.status].bg};color:${STATUS_STYLE[r.status].fg}">${STATUS_STYLE[r.status].label}</span></td>
      </tr>`,
        )
        .join("")}
    </tbody>
  </table>`;
}

function renderAudit(audit: AuditEntry[]): string {
  const shown = audit.slice(0, 80);
  return `<h2>Aktif test denetim kaydı (${audit.length} istek)</h2>
  <p class="note" style="margin-top:0">Hedefe gönderilen her aktif istek aşağıdadır. Bu kayıt, testin kapsam içinde
  ve ölçülü kaldığının kanıtıdır.</p>
  <table class="cl audit">
    <thead><tr><th>#</th><th>Kontrol</th><th>Yöntem</th><th>URL</th><th>Amaç</th><th>Durum</th></tr></thead>
    <tbody>${shown
      .map(
        (a, i) => `<tr><td>${i + 1}</td><td><code>${esc(a.check)}</code></td><td>${esc(a.method)}</td>
        <td class="url">${esc(shortenUrl(a.url, 60))}</td><td>${esc(a.purpose)}</td><td>${a.status ?? "—"}</td></tr>`,
      )
      .join("")}</tbody>
  </table>
  ${audit.length > shown.length ? `<p class="note">… ve ${audit.length - shown.length} istek daha (tamamı sonuc.json içinde).</p>` : ""}`;
}

function renderLimitations(): string {
  return `<h2>Kısıtlamalar</h2>
  <ul class="note" style="margin-top:0;padding-left:28px">
    <li>Araç dışarıdan (kara kutu) çalışır; oturum açıldıktan sonraki sayfalar, yetkilendirme (IDOR) ve iş mantığı hataları test edilmez.</li>
    <li>MFA ve parola politikası dışarıdan görülebilen izlerle değerlendirilir; sunucu tarafı kural doğrulanmaz, kesin sonuç için manuel test gerekir.</li>
    <li>Rate limiting sınırlı sayıda (varsayılan 8) deneme ile ölçülür; daha yüksek eşikli sınırlamalar "yok" olarak görünebilir.</li>
    <li>XSS/SQLi testleri yalnızca GET parametrelerinde, hata/yansıma tabanlıdır; kör (blind) ve depolanan (stored) türler kapsam dışıdır. Bulgu yokluğu açık yokluğu anlamına gelmez.</li>
    <li>TLS eski protokol testi istemci OpenSSL derlemesine bağlıdır; TLS 1.0/1.1 istemcide kapalıysa yanlış negatif oluşabilir.</li>
    <li>LLM tarafından üretilen açıklamalar kanıta dayalıdır ancak hatalı olabilir; düzeltme uygulanmadan önce bir geliştirici tarafından gözden geçirilmelidir.</li>
    <li>Skor, göreli bir önceliklendirme göstergesidir; resmi bir sızma testi veya uyumluluk sertifikası yerine geçmez.</li>
  </ul>`;
}

function esc(s: unknown): string {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function shortenUrl(url: string, max = 40): string {
  try {
    const u = new URL(url);
    const path = (u.pathname === "/" ? "/" : u.pathname) + (max > 40 ? u.search + u.hash : "");
    return path.length > max ? path.slice(0, max) + "…" : path;
  } catch {
    return url.slice(0, max);
  }
}

/** AI açıklaması yoksa kural adını okunabilir hale getir. */
function humanizeRule(rule: string): string {
  const map: Record<string, string> = {
    broken_link: "Kırık bağlantı",
    placeholder_link: "Boş bağlantı",
    missing_title: "Sayfa başlığı eksik",
    missing_meta_description: "Meta açıklama eksik",
    missing_h1: "H1 başlığı eksik",
    horizontal_overflow: "Mobilde yatay taşma",
    missing_viewport_meta: "Mobil viewport etiketi eksik",
    images_without_alt: "Görsellerde alt metni eksik",
    placeholder_content: "Şablon metni temizlenmemiş",
    staging_url_in_source: "Geliştirme adresi kaynak kodda kalmış",
    noindex_on_live_page: "Sayfa arama motorlarına kapalı",
    no_analytics_installed: "Analitik kurulu değil",
    missing_privacy_policy: "Gizlilik metni yok",
    visual_regression: "Görsel değişiklik tespit edildi",
    tls_configuration: "TLS bağlantı bilgisi",
    hsts_without_subdomains: "HSTS alt alan adlarını kapsamıyor",
    cookie_inventory: "Çerez envanteri",
    no_cookies_observed: "Çerez gözlenmedi",
    mfa_indicators_found: "MFA izleri bulundu",
    login_form_not_found: "Giriş formu bulunamadı",
    registration_form_not_found: "Kayıt formu bulunamadı",
    password_policy_observed: "Gözlenen parola politikası",
    login_rate_limit_detected: "Giriş hız sınırlaması tespit edildi",
    generic_login_error: "Giriş hata mesajı genel",
    soft_404: "Var olmayan yol 200 döndürüyor",
    no_injection_targets: "Enjeksiyon testi için parametre bulunamadı",
    exposed_api_docs: "API dokümantasyonu herkese açık",
    missing_security_txt: "security.txt yok",
    missing_permissions_policy: "Permissions-Policy eksik",
  };
  return map[rule] ?? rule.replace(/_/g, " ").replace(/^\w/, (c) => c.toUpperCase());
}
