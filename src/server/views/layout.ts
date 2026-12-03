import type { SessionUser } from "../../auth/session.js";

export function esc(s: unknown): string {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

interface LayoutOptions {
  title: string;
  user?: SessionUser;
  active?: "dashboard" | "alerts" | "settings";
  body: string;
  /** Sayfaya özel ek stil veya script */
  head?: string;
}

/** Tüm panel sayfalarının ortak kabuğu. */
export function layout(o: LayoutOptions): string {
  const nav = o.user
    ? `<nav class="nav">
        <a href="/dashboard" class="brand">Web QA</a>
        <div class="nav-links">
          <a href="/dashboard" class="${o.active === "dashboard" ? "active" : ""}">Siteler</a>
          <a href="/alerts" class="${o.active === "alerts" ? "active" : ""}">
            Alarmlar${o.user ? `<span id="alert-badge"></span>` : ""}
          </a>
          <a href="/settings" class="${o.active === "settings" ? "active" : ""}">Ayarlar</a>
        </div>
        <div class="nav-user">
          <span>${esc(o.user.name)}</span>
          <form method="post" action="/logout" style="display:inline">
            <button type="submit" class="link-btn">Çıkış</button>
          </form>
        </div>
      </nav>`
    : "";

  return `<!doctype html>
<html lang="tr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(o.title)} · Web QA</title>
<style>
  :root {
    --brand:#2563eb; --brand-dark:#1d4ed8;
    --ink:#0f172a; --muted:#64748b; --line:#e2e8f0; --bg:#f8fafc; --card:#fff;
    --ok:#16a34a; --warn:#ea580c; --bad:#dc2626;
  }
  * { box-sizing:border-box; }
  body { margin:0; font:14px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
    color:var(--ink); background:var(--bg); }
  a { color:var(--brand); text-decoration:none; }
  a:hover { text-decoration:underline; }

  .nav { display:flex; align-items:center; gap:24px; background:var(--card);
    border-bottom:1px solid var(--line); padding:0 24px; height:56px; position:sticky; top:0; z-index:10; }
  .brand { font-weight:800; font-size:16px; color:var(--ink); }
  .nav-links { display:flex; gap:20px; flex:1; }
  .nav-links a { color:var(--muted); font-weight:500; padding:18px 0; border-bottom:2px solid transparent; }
  .nav-links a.active { color:var(--ink); border-bottom-color:var(--brand); }
  .nav-user { display:flex; align-items:center; gap:12px; color:var(--muted); font-size:13px; }
  .link-btn { background:none; border:none; color:var(--muted); cursor:pointer; font:inherit; padding:0; }
  .link-btn:hover { color:var(--bad); }
  #alert-badge:not(:empty) { background:var(--bad); color:#fff; font-size:11px; font-weight:700;
    padding:1px 6px; border-radius:999px; margin-left:5px; }

  .wrap { max-width:1080px; margin:0 auto; padding:28px 24px 64px; }
  .page-head { display:flex; justify-content:space-between; align-items:center; margin-bottom:24px; gap:16px; flex-wrap:wrap; }
  h1 { font-size:22px; margin:0; }
  h2 { font-size:16px; margin:28px 0 12px; }
  .muted { color:var(--muted); }

  .card { background:var(--card); border:1px solid var(--line); border-radius:12px; padding:20px; }
  .grid { display:grid; gap:16px; }
  .grid-3 { grid-template-columns:repeat(auto-fill,minmax(300px,1fr)); }

  .btn { display:inline-block; background:var(--brand); color:#fff; border:none; border-radius:8px;
    padding:9px 16px; font:inherit; font-weight:600; cursor:pointer; text-decoration:none; }
  .btn:hover { background:var(--brand-dark); text-decoration:none; }
  .btn-sm { padding:6px 12px; font-size:13px; }
  .btn-ghost { background:var(--bg); color:var(--ink); border:1px solid var(--line); }
  .btn-danger { background:var(--bad); }

  input, select { width:100%; padding:9px 12px; border:1px solid var(--line); border-radius:8px;
    font:inherit; background:#fff; }
  label { display:block; font-size:13px; font-weight:600; margin:0 0 6px; }
  .field { margin-bottom:16px; }
  form.inline { display:flex; gap:8px; align-items:flex-end; flex-wrap:wrap; }

  table { width:100%; border-collapse:collapse; }
  th { text-align:left; font-size:12px; text-transform:uppercase; letter-spacing:.4px; color:var(--muted);
    padding:8px 12px; border-bottom:1px solid var(--line); }
  td { padding:12px; border-bottom:1px solid var(--line); }
  tr:last-child td { border-bottom:none; }

  .score-badge { display:inline-flex; align-items:center; justify-content:center; width:44px; height:44px;
    border-radius:10px; font-weight:800; font-size:16px; color:#fff; }
  .pill { display:inline-block; padding:2px 9px; border-radius:999px; font-size:11px; font-weight:700;
    letter-spacing:.3px; color:#fff; }
  .flash { padding:12px 16px; border-radius:8px; margin-bottom:20px; font-size:14px; }
  .flash-error { background:#fef2f2; color:#991b1b; border:1px solid #fecaca; }
  .flash-ok { background:#f0fdf4; color:#166534; border:1px solid #bbf7d0; }

  .auth-wrap { max-width:400px; margin:8vh auto; padding:0 20px; }
  .auth-card { background:var(--card); border:1px solid var(--line); border-radius:14px; padding:32px; }
  .auth-logo { font-weight:800; font-size:20px; text-align:center; margin-bottom:4px; }
  .empty { text-align:center; padding:48px 24px; color:var(--muted); }
</style>
${o.head ?? ""}
</head>
<body>
${nav}
<div class="wrap">
${o.body}
</div>
${o.user ? alertBadgeScript() : ""}
</body>
</html>`;
}

/** Navbar'daki açık alarm sayısını periyodik günceller. */
function alertBadgeScript(): string {
  return `<script>
(function(){
  function refresh(){
    fetch('/api/alerts/count',{headers:{accept:'application/json'}})
      .then(function(r){return r.ok?r.json():null})
      .then(function(d){
        if(!d) return;
        var el=document.getElementById('alert-badge');
        if(el) el.textContent = d.open>0 ? d.open : '';
      }).catch(function(){});
  }
  refresh(); setInterval(refresh,30000);
})();
</script>`;
}

/* --- Ortak parçalar --- */

export function scoreColor(score: number | null): string {
  if (score === null) return "#94a3b8";
  return score >= 75 ? "#16a34a" : score >= 50 ? "#ea580c" : "#dc2626";
}

export function severityColor(sev: string): string {
  return { blocker: "#7f1d1d", critical: "#dc2626", major: "#ea580c", minor: "#ca8a04", info: "#64748b" }[sev] ?? "#64748b";
}

export function timeAgo(date: Date | string | null): string {
  if (!date) return "—";
  const d = typeof date === "string" ? new Date(date) : date;
  const sec = Math.floor((Date.now() - d.getTime()) / 1000);
  if (sec < 60) return "az önce";
  if (sec < 3600) return `${Math.floor(sec / 60)} dk önce`;
  if (sec < 86400) return `${Math.floor(sec / 3600)} saat önce`;
  if (sec < 2592000) return `${Math.floor(sec / 86400)} gün önce`;
  return d.toLocaleDateString("tr-TR");
}
