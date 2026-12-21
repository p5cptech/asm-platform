import { useEffect, useMemo, useState, type FormEvent } from "react";
import {
  Bug,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  Crosshair,
  Download,
  ExternalLink,
  FileJson,
  FileSpreadsheet,
  FileText,
  Flame,
  Globe2,
  Layers3,
  ListChecks,
  Plus,
  Radar,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
  Target,
  Zap,
} from "lucide-react";
import { api, apiBlob } from "./api";
import {
  cn,
  dateShort,
  timeAgo,
  displayType,
  Badge,
  HttpStatus,
  EmptyState,
  PageHeader,
  DataTable,
  Modal,
  TechIcon,
  downloadBlob,
} from "./ui";

type Notify = (s: string, type?: "success" | "error") => void;
const SEVERITIES = [
  "critical",
  "high",
  "medium",
  "low",
  "informational",
  "unknown",
] as const;

/* ------------------------------------------------------------------ helpers */
export function toCsv(
  rows: any[],
  columns: { key: string; label: string; value?: (r: any) => any }[],
) {
  const quote = (v: any) => `"${String(v ?? "").replace(/"/g, '""')}"`;
  return [
    columns.map((c) => quote(c.label)).join(","),
    ...rows.map((r) =>
      columns.map((c) => quote(c.value ? c.value(r) : r[c.key])).join(","),
    ),
  ].join("\r\n");
}
export const esc = (v: any) =>
  String(v ?? "—").replace(
    /[&<>"']/g,
    (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        c
      ]!,
  );
const stamp = () => new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-");
function saveBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}
function sevRank(s: string) {
  return (
    ({ critical: 0, high: 1, medium: 2, low: 3, informational: 4 } as any)[s] ??
    5
  );
}

/** Opens a consistent, print-ready security report (Save as PDF from the print dialog). */
export function openPrintReport(
  title: string,
  subtitle: string,
  kpis: [string, any][],
  sections: { heading: string; html: string }[],
) {
  const generated = new Date().toLocaleString("en-GB");
  const html = `<!doctype html><html><head><meta charset="utf-8"><title>${esc(title)}</title><style>
@page {
  size:A4 landscape;
  margin:14mm 12mm 14mm;
}
* {
  box-sizing:border-box;
}
body {
  font:10px/1.55 Inter,Arial,sans-serif;
  color:#20242b;
  background:#fff;
  margin:0;
  padding:0;
  -webkit-print-color-adjust:exact;
  print-color-adjust:exact;
}
.cover {
  min-height:150mm;
  background:#101216;
  color:#fff;
  padding:24mm 20mm 18mm;
  position:relative;
  overflow:hidden;
  page-break-after:always;
  border-top:4px solid #ed2933;
}
.cover:after {
  content:"";
  position:absolute;
  right:-38mm;
  top:-30mm;
  width:110mm;
  height:110mm;
  border:1px solid #ffffff16;
  border-radius:50%;
  box-shadow:0 0 0 16mm #ffffff06,0 0 0 32mm #ffffff04;
}
.brand {
  display:flex;
  align-items:center;
  gap:12px;
  font-size:12px;
  font-weight:650;
  letter-spacing:.04em;
  color:#fff;
}
.brand-mark {
  width:42px;
  height:42px;
  border-radius:50%;
  display:grid;
  place-items:center;
  background:#ed1c2a;
  color:#fff;
  font-style:italic;
  font-weight:900;
  letter-spacing:-.08em;
  font-size:15px;
}
.brand-name {
  max-width:230px;
  line-height:1.2;
}
.cover h1 {
  font-size:31px;
  line-height:1.15;
  max-width:175mm;
  margin:29mm 0 9px;
  letter-spacing:-.02em;
}
.cover p {
  max-width:165mm;
  color:#bbc0c9;
  font-size:12px;
  margin:0;
}
.cover-meta {
  position:absolute;
  bottom:18mm;
  left:20mm;
  right:20mm;
  display:flex;
  gap:26px;
  border-top:1px solid #ffffff24;
  padding-top:12px;
}
.cover-meta span {
  display:block;
  color:#9097a2;
  font-size:8px;
  text-transform:uppercase;
  letter-spacing:.12em;
  margin-bottom:4px;
}
.cover-meta strong {
  font-size:11px;
  color:#f2f3f5;
  font-weight:600;
}
.contents {
  page-break-after:always;
  padding:4mm 2mm;
}
.eyebrow {
  color:#d6323b;
  font-size:8px;
  font-weight:700;
  letter-spacing:.16em;
  text-transform:uppercase;
}
.contents h2 {
  font-size:23px;
  margin:7px 0 18px;
  color:#15171b;
}
.contents ol {
  list-style:none;
  counter-reset:contents;
  padding:0;
  margin:0;
  max-width:190mm;
}
.contents li {
  counter-increment:contents;
  display:flex;
  align-items:center;
  gap:12px;
  padding:10px 0;
  border-bottom:1px solid #e5e6e8;
  color:#30343a;
  font-size:11px;
}
.contents li:before {
  content:counter(contents,decimal-leading-zero);
  color:#d6323b;
  font-weight:700;
  font-size:9px;
  letter-spacing:.08em;
}
.kpis {
  display:grid;
  grid-template-columns:repeat(4,minmax(0,1fr));
  gap:9px;
  margin:14px 0 20px;
}
.kpi {
  padding:12px 13px;
  background:#f7f7f8;
  border:1px solid #e4e5e7;
  border-top:2px solid #e12d37;
  min-height:56px;
}
.kpi strong {
  display:block;
  font-size:20px;
  color:#131519;
  line-height:1.1;
}
.kpi span {
  display:block;
  margin-top:6px;
  font-size:8px;
  color:#737983;
  text-transform:uppercase;
  letter-spacing:.08em;
}
.section {
  margin:20px 0 0;
  break-inside:auto;
}
.section h2 {
  font-size:14px;
  color:#17191d;
  border-bottom:1px solid #d9dade;
  padding:0 0 7px;
  margin:0 0 10px;
  break-after:avoid;
}
.section p {
  margin:0 0 9px;
}
.section table {
  break-inside:auto;
}
table {
  width:100%;
  border-collapse:collapse;
  margin:0 0 8px;
}
thead {
  display:table-header-group;
}
tr {
  break-inside:avoid;
}
th {
  background:#17191d;
  color:#fff;
  text-align:left;
  font-size:7.5px;
  letter-spacing:.08em;
  text-transform:uppercase;
  padding:8px 7px;
}
td {
  border-bottom:1px solid #e4e5e7;
  padding:7px;
  vertical-align:top;
  word-break:break-word;
  font-size:8.5px;
}
tr:nth-child(even) td {
  background:#f7f7f8;
}
.sev {
  display:inline-block;
  padding:2px 7px;
  border-radius:10px;
  font-size:7px;
  font-weight:700;
  text-transform:uppercase;
  color:#fff;
  background:#747983;
}
.sev.critical {
  background:#b3122a;
}
.sev.high {
  background:#df4a31;
}
.sev.medium {
  background:#bd8111;
}
.sev.low {
  background:#337dbc;
}
.foot {
  margin-top:24px;
  color:#777d86;
  font-size:7.5px;
  border-top:1px solid #dedfe1;
  padding-top:8px;
}
.note {
  padding:9px 11px;
  background:#f8f2e6;
  border-left:3px solid #d5a139;
  color:#4a402d;
}
</style></head><body><section class="cover"><div class="brand"><span class="brand-mark">ADR</span><span class="brand-name">Attack Surface Management</span></div><h1>${esc(title)}</h1><p>${esc(subtitle)}</p><div class="cover-meta"><div><span>Report date</span><strong>${esc(generated)}</strong></div><div><span>Report type</span><strong>Security assessment</strong></div><div><span>Classification</span><strong>Confidential</strong></div></div></section>
<section class="contents"><span class="eyebrow">ADR · Security Report</span><h2>Contents</h2><ol>${sections.map((s) => `<li>${esc(s.heading)}</li>`).join("")}</ol><p class="foot">Generated ${esc(generated)} · Findings represent recorded assessment evidence at export time.</p></section>
${kpis.length ? `<div class="kpis">${kpis.map(([k, v]) => `<div class="kpi"><strong>${esc(v)}</strong><span>${esc(k)}</span></div>`).join("")}</div>` : ""}
${sections.map((s) => `<section class="section"><h2>${esc(s.heading)}</h2>${s.html}</section>`).join("")}
<div class="foot">Confidential · Attack Surface Management · Generated from recorded scan evidence. TLS verification reflects successful HTTPS observations or explicit TLS service fingerprints.</div>
<script>window.onload=()=>setTimeout(()=>window.print(),350)</script></body></html>`;
  const w = window.open("", "_blank");
  if (!w) {
    alert("Allow pop-ups to generate the PDF report.");
    return;
  }
  w.document.open();
  w.document.write(html);
  w.document.close();
}
export const sevPill = (s: string) =>
  `<span class="sev ${esc(s)}">${esc(s || "unknown")}</span>`;
export function htmlTable(rows: any[], cols: [string, (r: any) => string][]) {
  if (!rows.length) return '<p style="color:#8a96a8">No records.</p>';
  return `<table><thead><tr>${cols.map((c) => `<th>${esc(c[0])}</th>`).join("")}</tr></thead><tbody>${rows.map((r) => `<tr>${cols.map((c) => `<td>${c[1](r)}</td>`).join("")}</tr>`).join("")}</tbody></table>`;
}

function SeverityStack({ counts }: { counts: Record<string, number> }) {
  const total = Object.values(counts).reduce((a, b) => a + b, 0);
  return (
    <div className="sev-stack-wrap">
      <div className="sev-stack">
        {SEVERITIES.filter((s) => counts[s]).map((s) => (
          <span
            key={s}
            className={cn("sev-seg", s)}
            style={{ width: `${(counts[s] / Math.max(total, 1)) * 100}%` }}
            title={`${displayType(s)}: ${counts[s]}`}
          />
        ))}
        {!total && <span className="sev-seg empty" style={{ width: "100%" }} />}
      </div>
      <div className="sev-legend">
        {SEVERITIES.filter((s) => s !== "unknown" || counts[s]).map((s) => (
          <span key={s}>
            <i className={cn("sev-dot", s)} />
            {displayType(s)} <b>{counts[s] || 0}</b>
          </span>
        ))}
      </div>
    </div>
  );
}

/* ------------------------------------------------------- Technologies tab */
export function TechStackCompact({
  assets,
  onRecord,
  onOpenAsset,
}: {
  assets: any[];
  onRecord: () => void;
  onOpenAsset: (id: number) => void;
}) {
  const [q, setQ] = useState("");
  const [category, setCategory] = useState("all");
  const [open, setOpen] = useState<Record<number, boolean>>({});
  const [cve, setCve] = useState<Record<string, any>>({});
  const [cveDetail, setCveDetail] = useState<any>(null);
  const hosts = useMemo(
    () =>
      assets
        .filter((a) => (a.technologies || []).length)
        .map((a) => ({
          ...a,
          techs: (a.technologies || []).filter(
            (t: any) => category === "all" || t.category === category,
          ),
        }))
        .filter(
          (a) =>
            a.techs.length &&
            `${a.value} ${a.techs.map((t: any) => `${t.vendor} ${t.product} ${t.version} ${t.category}`).join(" ")}`
              .toLowerCase()
              .includes(q.toLowerCase()),
        )
        .sort((a, b) => a.value.localeCompare(b.value)),
    [assets, q, category],
  );
  const categories = useMemo(
    () =>
      Array.from(
        new Set(
          assets
            .flatMap((a) => (a.technologies || []).map((t: any) => t.category))
            .filter(Boolean),
        ),
      ).sort() as string[],
    [assets],
  );
  const total = hosts.reduce((n, h) => n + h.techs.length, 0);
  const checkCves = async (t: any) => {
    const key = `${t.product}|${t.version}`;
    setCve((c) => ({ ...c, [key]: { loading: true } }));
    try {
      const r = await api<any>(
        `/api/v1/threat-hunt/technology-cves?product=${encodeURIComponent(t.product || t.vendor)}&version=${encodeURIComponent(t.version || "")}&vendor=${encodeURIComponent(t.vendor || "")}&limit=200`,
      );
      setCve((c) => ({ ...c, [key]: r }));
    } catch (e: any) {
      setCve((c) => ({ ...c, [key]: { error: e.message } }));
    }
  };
  return (
    <section className="panel table-panel">
      <div className="panel-heading">
        <div>
          <h3>Technology Inventory by Subdomain</h3>
          <p>
            One compact row per hostname · click a row for versions, confidence,
            evidence and CVE exposure.
          </p>
        </div>
        <div className="report-actions">
          <span className="panel-total">
            {hosts.length} HOSTS · {total} TECH
          </span>
          <button
            className="button button-outline button-sm"
            disabled={!assets.length}
            onClick={onRecord}
          >
            <Plus size={13} /> Record technology
          </button>
        </div>
      </div>
      <div className="toolbar inline-toolbar group-filter-bar">
        <div className="search-box">
          <Search size={14} />
          <input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Search hostname, technology or version"
          />
        </div>
        <select
          className="filter-select"
          value={category}
          onChange={(e) => setCategory(e.target.value)}
        >
          <option value="all">All categories</option>
          {categories.map((c) => (
            <option key={c} value={c}>
              {c}
            </option>
          ))}
        </select>
      </div>
      {!hosts.length ? (
        <EmptyState
          title="No technology evidence"
          detail="Run WhatWeb / HTTP fingerprinting (Full Scan) to populate technology names and detected versions."
        />
      ) : (
        <div className="tech-rows">
          {hosts.map((h) => {
            const isOpen = !!open[h.id];
            return (
              <div className={cn("tech-row", isOpen && "open")} key={h.id}>
                <button
                  className="tech-row-head"
                  onClick={() => setOpen((o) => ({ ...o, [h.id]: !o[h.id] }))}
                  aria-expanded={isOpen}
                >
                  <span className="tech-row-host mono" title={h.value}>
                    {h.value}
                  </span>
                  <span className="tech-chips">
                    {h.techs.slice(0, 8).map((t: any, i: number) => (
                      <span
                        className="tech-chip"
                        key={i}
                        title={`${t.vendor ? t.vendor + " " : ""}${t.product} ${t.version || ""} · ${t.category}`}
                      >
                        <TechIcon product={t.product || t.vendor || ""} />
                        <span>{t.product || t.vendor}</span>
                        {t.version && <em>{t.version}</em>}
                      </span>
                    ))}
                    {h.techs.length > 8 && (
                      <span className="tech-chip more">
                        +{h.techs.length - 8}
                      </span>
                    )}
                  </span>
                  <span className="tech-count">{h.techs.length}</span>
                  <ChevronDown size={14} className="tech-row-chevron" />
                </button>
                {isOpen && (
                  <div className="tech-row-body">
                    <div className="tech-row-meta">
                      <span>
                        <Globe2 size={12} /> HTTP{" "}
                        <HttpStatus value={h.http_status} />
                      </span>
                      <span className="mono">
                        {h.ip_address || "IP not resolved"}
                      </span>
                      <span>Last seen {timeAgo(h.last_seen)}</span>
                      <button
                        className="text-link"
                        onClick={() => onOpenAsset(h.id)}
                      >
                        Open host details <ChevronRight size={12} />
                      </button>
                    </div>
                    <table className="tech-detail-table">
                      <thead>
                        <tr>
                          <th>Technology</th>
                          <th>Version</th>
                          <th>Category</th>
                          <th>Confidence</th>
                          <th>Source / evidence</th>
                          <th>CVE exposure</th>
                        </tr>
                      </thead>
                      <tbody>
                        {h.techs.map((t: any, i: number) => {
                          const key = `${t.product}|${t.version}`;
                          const res = cve[key];
                          const ev = t.evidence || {};
                          const evText = Object.entries(ev)
                            .filter(([k]) => k !== "source")
                            .slice(0, 4)
                            .map(
                              ([k, v]) =>
                                `${k}: ${typeof v === "object" ? JSON.stringify(v) : v}`,
                            )
                            .join(" · ");
                          return (
                            <tr key={i}>
                              <td>
                                <span className="tech-chip static">
                                  <TechIcon
                                    product={t.product || t.vendor || ""}
                                  />
                                  <span>{t.product}</span>
                                </span>
                                {t.duplicates_merged > 0 && (
                                  <small
                                    className="cell-sub"
                                    title={`Merged ${t.duplicates_merged} duplicate observation(s)`}
                                  >
                                    merged: {(t.raw_names || []).join(", ")}
                                  </small>
                                )}
                              </td>
                              <td className="mono">{t.version || "—"}</td>
                              <td>
                                <span className="mini-tag">
                                  {t.category || "Other"}
                                </span>
                              </td>
                              <td>
                                <Badge
                                  value={t.confidence || "observed"}
                                  kind="status"
                                />
                              </td>
                              <td>
                                <div className="evidence-cell">
                                  <strong>
                                    {displayType(
                                      t.source || ev.source || "unknown",
                                    )}
                                  </strong>
                                  {evText && (
                                    <small className="mono">{evText}</small>
                                  )}
                                  {t.observed_at && (
                                    <small>
                                      Observed {dateShort(t.observed_at)}
                                    </small>
                                  )}
                                </div>
                              </td>
                              <td>
                                {!t.version ? (
                                  <span className="muted-text">
                                    Version unknown
                                  </span>
                                ) : !res ? (
                                  <button
                                    className="button button-quiet button-sm"
                                    onClick={() => checkCves(t)}
                                  >
                                    <Crosshair size={12} /> Check CVEs
                                  </button>
                                ) : res.loading ? (
                                  <span className="muted-text">Checking…</span>
                                ) : res.error ? (
                                  <span className="inline-warning">
                                    {res.error}
                                  </span>
                                ) : (
                                  <button
                                    className={cn(
                                      "cve-count-pill",
                                      res.total
                                        ? res.severity?.critical
                                          ? "critical"
                                          : res.severity?.high
                                            ? "high"
                                            : "medium"
                                        : "none",
                                    )}
                                    onClick={() => setCveDetail(res)}
                                  >
                                    {res.total} CVE{res.total === 1 ? "" : "s"}
                                    {res.kev ? ` · ${res.kev} KEV` : ""}{" "}
                                    <ChevronRight size={11} />
                                  </button>
                                )}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
      {cveDetail && (
        <Modal
          title={`${cveDetail.product} ${cveDetail.version} — ${cveDetail.total} CVEs`}
          subtitle={`Local catalogue · CPE ${cveDetail.cpe_pairs.join(", ")} · ${cveDetail.mode === "branch" ? `any ${cveDetail.version}.x release` : "exact version"}`}
          onClose={() => setCveDetail(null)}
          wide
        >
          <div className="form-body">
            <TechCveResult result={cveDetail} />
          </div>
        </Modal>
      )}
    </section>
  );
}

/* ------------------------------------------------------------- URLs tab */
const EXT_GROUPS: { key: string; label: string; exts: string[] }[] = [
  { key: "js", label: "JavaScript", exts: ["js", "mjs", "cjs", "map"] },
  { key: "json", label: "JSON", exts: ["json"] },
  { key: "css", label: "CSS", exts: ["css"] },
  {
    key: "img",
    label: "Images",
    exts: ["png", "jpg", "jpeg", "svg", "webp", "gif", "ico", "bmp", "avif"],
  },
  {
    key: "doc",
    label: "Documents",
    exts: [
      "pdf",
      "doc",
      "docx",
      "xls",
      "xlsx",
      "ppt",
      "pptx",
      "csv",
      "txt",
      "rtf",
      "odt",
    ],
  },
  { key: "font", label: "Fonts", exts: ["woff", "woff2", "ttf", "otf", "eot"] },
];
export function urlExtension(url: string) {
  try {
    const last = new URL(url).pathname.split("/").pop() || "";
    const i = last.lastIndexOf(".");
    return i > 0 ? last.slice(i + 1).toLowerCase() : "";
  } catch {
    return "";
  }
}
export function extGroup(url: string) {
  const ext = urlExtension(url);
  return EXT_GROUPS.find((g) => g.exts.includes(ext))?.key || "other";
}
function normUrl(u: string) {
  try {
    const x = new URL(u);
    x.hash = "";
    return x.toString().toLowerCase();
  } catch {
    return u.trim().toLowerCase();
  }
}

export function UrlInventory({
  groupId,
  urls,
  notify,
  initialExtension = "all",
}: {
  groupId: number;
  urls: any[];
  notify: Notify;
  initialExtension?: string;
}) {
  const [q, setQ] = useState("");
  const [source, setSource] = useState("all");
  const [ext, setExt] = useState(initialExtension);
  const [selected, setSelected] = useState<Set<number>>(new Set());
  const [limit, setLimit] = useState(300);
  const [busy, setBusy] = useState<string>("");
  const deduped = useMemo(() => {
    const seen = new Map<string, any>();
    for (const u of urls) {
      const k = normUrl(u.url);
      if (!seen.has(k))
        seen.set(k, {
          ...u,
          ext: urlExtension(u.url),
          group: extGroup(u.url),
          dupes: 0,
        });
      else seen.get(k).dupes++;
    }
    return [...seen.values()];
  }, [urls]);
  const duplicateCount = urls.length - deduped.length;
  const base = deduped.filter(
    (r) =>
      `${r.url} ${r.asset} ${r.source} ${r.status_code}`
        .toLowerCase()
        .includes(q.toLowerCase()) &&
      (source === "all" || r.source === source),
  );
  const counts = useMemo(() => {
    const c: Record<string, number> = { all: base.length };
    base.forEach((r) => {
      c[r.group] = (c[r.group] || 0) + 1;
    });
    return c;
  }, [base]);
  const rows = base.filter((r) => ext === "all" || r.group === ext);
  const allSelected = rows.length > 0 && rows.every((r) => selected.has(r.id));
  useEffect(() => {
    setSelected(new Set());
  }, [groupId]);
  const toggle = (id: number) =>
    setSelected((s) => {
      const n = new Set(s);
      n.has(id) ? n.delete(id) : n.add(id);
      return n;
    });
  const toggleAll = () =>
    setSelected((s) => {
      const n = new Set(s);
      if (allSelected) rows.forEach((r) => n.delete(r.id));
      else rows.slice(0, 200).forEach((r) => n.add(r.id));
      return n;
    });
  const download = async (ids: number[], label: string) => {
    if (!ids.length) return;
    if (ids.length > 200) {
      notify("Select at most 200 files per download", "error");
      return;
    }
    setBusy(label);
    try {
      const { blob, filename, headers } = await apiBlob(
        `/api/v1/asset-groups/${groupId}/urls/download`,
        { method: "POST", body: JSON.stringify({ url_ids: ids }) },
      );
      saveBlob(blob, filename);
      const ok = headers.get("X-ASM-Downloaded"),
        failed = Number(headers.get("X-ASM-Failed") || 0),
        skipped = Number(headers.get("X-ASM-Skipped") || 0);
      notify(
        ids.length === 1
          ? `Downloaded ${filename}`
          : `ZIP ready: ${ok} downloaded${failed ? `, ${failed} failed` : ""}${skipped ? `, ${skipped} skipped` : ""} (see _manifest.json)`,
        failed && !Number(ok) ? "error" : "success",
      );
    } catch (e: any) {
      notify(e.message, "error");
    } finally {
      setBusy("");
    }
  };
  const exportList = (format: "csv" | "txt") => {
    const list = selected.size
      ? deduped.filter((r) => selected.has(r.id))
      : rows;
    const name = `asset-group-${groupId}-urls-${ext}-${stamp()}`;
    if (format === "txt")
      downloadBlob(
        `${name}.txt`,
        list.map((r) => r.url).join("\n"),
        "text/plain;charset=utf-8",
      );
    else
      downloadBlob(
        `${name}.csv`,
        toCsv(list, [
          { key: "url", label: "URL" },
          { key: "asset", label: "Host" },
          { key: "ext", label: "Extension" },
          {
            key: "group",
            label: "Type",
            value: (r) =>
              EXT_GROUPS.find((g) => g.key === r.group)?.label || "Other",
          },
          { key: "source", label: "Source" },
          { key: "status_code", label: "HTTP" },
          { key: "content_type", label: "Content-Type" },
          { key: "last_seen", label: "Last Seen" },
        ]),
        "text/csv;charset=utf-8",
      );
    notify(`Exported ${list.length} URL(s) as ${format.toUpperCase()}`);
  };
  return (
    <section className="panel table-panel">
      <div className="panel-heading">
        <div>
          <h3>
            {initialExtension === "js"
              ? "Discovered JavaScript Files"
              : initialExtension === "json"
                ? "Discovered JSON Files"
                : "Discovered URLs & Endpoints"}
          </h3>
          <p>
            In-scope URLs from HTTP probes, crawlers, page source and archives ·
            downloads are fetched server-side and only from authorized root
            domains.
          </p>
        </div>
        <span className="panel-total">
          {rows.length} URLS
          {duplicateCount ? ` · ${duplicateCount} DUPLICATES MERGED` : ""}
        </span>
      </div>
      <div className="ext-filter">
        {[
          { key: "all", label: "All" },
          ...EXT_GROUPS,
          { key: "other", label: "Other" },
        ].map((g) => (
          <button
            key={g.key}
            className={cn(
              "ext-chip",
              ext === g.key && "active",
              `ext-${g.key}`,
            )}
            onClick={() => {
              setExt(g.key);
              setLimit(300);
            }}
          >
            {g.label}
            <b>{counts[g.key] || 0}</b>
          </button>
        ))}
      </div>
      <div className="toolbar inline-toolbar group-filter-bar url-toolbar">
        <div className="search-box">
          <Search size={14} />
          <input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Search URL, hostname or source"
          />
        </div>
        <select
          className="filter-select"
          value={source}
          onChange={(e) => setSource(e.target.value)}
        >
          <option value="all">All sources</option>
          {Array.from(new Set(urls.map((r: any) => r.source))).map((v: any) => (
            <option key={v} value={v}>
              {displayType(v)}
            </option>
          ))}
        </select>
        <div className="url-actions">
          <button
            className="button button-primary button-sm"
            disabled={!selected.size || !!busy}
            onClick={() => download([...selected], "selected")}
          >
            <Download size={13} />{" "}
            {busy === "selected"
              ? "Preparing ZIP…"
              : `Download Selected${selected.size ? ` (${selected.size})` : ""}`}
          </button>
          <button
            className="button button-outline button-sm"
            disabled={!rows.length}
            onClick={() => exportList("csv")}
          >
            <FileSpreadsheet size={13} /> Export CSV
          </button>
          <button
            className="button button-quiet button-sm"
            disabled={!rows.length}
            onClick={() => exportList("txt")}
          >
            <FileText size={13} /> Export TXT
          </button>
        </div>
      </div>
      {!rows.length ? (
        <EmptyState
          title="No URLs match"
          detail="Run Full Scan to seed URLs per HTTP-live host; crawlers and archive sources add more endpoints."
        />
      ) : (
        <div className="table-wrap">
          <table className="url-table">
            <thead>
              <tr>
                <th style={{ width: 34 }}>
                  <input
                    type="checkbox"
                    checked={allSelected}
                    onChange={toggleAll}
                    aria-label="Select all visible URLs"
                  />
                </th>
                <th>URL</th>
                <th>Type</th>
                <th>Host</th>
                <th>Source</th>
                <th>HTTP</th>
                <th>Last Seen</th>
                <th style={{ width: 110 }}></th>
              </tr>
            </thead>
            <tbody>
              {rows.slice(0, limit).map((r) => (
                <tr
                  key={r.id}
                  className={selected.has(r.id) ? "row-selected" : undefined}
                >
                  <td>
                    <input
                      type="checkbox"
                      checked={selected.has(r.id)}
                      onChange={() => toggle(r.id)}
                      aria-label={`Select ${r.url}`}
                    />
                  </td>
                  <td>
                    <a
                      className="url-cell mono"
                      href={r.url}
                      target="_blank"
                      rel="noreferrer"
                    >
                      {r.url} <ExternalLink size={11} />
                    </a>
                    {r.dupes > 0 && (
                      <small className="cell-sub">
                        {r.dupes} duplicate record(s) merged
                      </small>
                    )}
                  </td>
                  <td>
                    <span className={cn("ext-tag", `ext-${r.group}`)}>
                      {r.ext || "—"}
                    </span>
                  </td>
                  <td>
                    <span className="mono">{r.asset}</span>
                  </td>
                  <td>{displayType(r.source)}</td>
                  <td>
                    <HttpStatus value={r.status_code} />
                  </td>
                  <td className="muted-text">{timeAgo(r.last_seen)}</td>
                  <td>
                    <button
                      className="button button-quiet button-sm"
                      disabled={!!busy}
                      onClick={() => download([r.id], `one-${r.id}`)}
                    >
                      <Download size={12} />{" "}
                      {busy === `one-${r.id}` ? "…" : "Download"}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {rows.length > limit && (
            <div className="load-more">
              <button
                className="button button-quiet button-sm"
                onClick={() => setLimit((l) => l + 300)}
              >
                Show more ({rows.length - limit} remaining)
              </button>
            </div>
          )}
        </div>
      )}
    </section>
  );
}

/* --------------------------------------------- Technology → CVE lookup */
export function TechCveResult({
  result,
  onOpenCve,
}: {
  result: any;
  onOpenCve?: (id: string) => void;
}) {
  const exportCsv = () =>
    downloadBlob(
      `cve-${result.product}-${result.version || "all"}-${stamp()}.csv`,
      toCsv(result.items, [
        { key: "canonical_id", label: "CVE" },
        { key: "severity", label: "Severity" },
        { key: "cvss_score", label: "CVSS" },
        { key: "is_kev", label: "CISA KEV" },
        { key: "exploit_available", label: "Public exploit" },
        { key: "epss_score", label: "EPSS" },
        { key: "matched_cpe", label: "Matched CPE" },
        {
          key: "range",
          label: "Affected range",
          value: (r) =>
            Object.entries(r.affected_range || {})
              .map(([k, v]) => `${k}=${v}`)
              .join(" "),
        },
        { key: "title", label: "Title" },
      ]),
      "text/csv;charset=utf-8",
    );
  return (
    <div className="cve-result">
      <div className="cve-kpis">
        <div className="cve-kpi big">
          <span>Total CVEs</span>
          <strong>{result.total}</strong>
          <small>
            {result.product} {result.version || "(all versions)"}
          </small>
        </div>
        <div className="cve-kpi critical">
          <span>Critical</span>
          <strong>{result.severity?.critical || 0}</strong>
        </div>
        <div className="cve-kpi high">
          <span>High</span>
          <strong>{result.severity?.high || 0}</strong>
        </div>
        <div className="cve-kpi medium">
          <span>Medium</span>
          <strong>{result.severity?.medium || 0}</strong>
        </div>
        <div className="cve-kpi low">
          <span>Low</span>
          <strong>{result.severity?.low || 0}</strong>
        </div>
        <div className="cve-kpi">
          <span>CISA KEV</span>
          <strong>{result.kev}</strong>
        </div>
        <div className="cve-kpi">
          <span>Public exploit</span>
          <strong>{result.exploit_available}</strong>
        </div>
        <div className="cve-kpi">
          <span>Max CVSS</span>
          <strong>{result.max_cvss ?? "—"}</strong>
        </div>
      </div>
      <div className="cve-result-bar">
        <span className="muted-text">
          CPE: <span className="mono">{result.cpe_pairs.join(", ")}</span> ·{" "}
          {result.mode === "branch"
            ? `branch match (any ${result.version}.x)`
            : "exact version match"}{" "}
          · showing {result.returned}
        </span>
        <button
          className="button button-outline button-sm"
          disabled={!result.items.length}
          onClick={exportCsv}
        >
          <FileSpreadsheet size={13} /> Export CSV
        </button>
      </div>
      <DataTable
        rows={result.items}
        onRowClick={onOpenCve ? (r) => onOpenCve(r.canonical_id) : undefined}
        columns={[
          {
            key: "canonical_id",
            label: "CVE",
            render: (r) => (
              <strong className="mono table-strong">{r.canonical_id}</strong>
            ),
          },
          {
            key: "severity",
            label: "Severity",
            render: (r) => (
              <Badge value={r.severity || "unknown"} kind="severity" />
            ),
          },
          {
            key: "cvss_score",
            label: "CVSS",
            render: (r) => (
              <span className={cn("cvss-num", r.severity)}>
                {r.cvss_score ?? "—"}
              </span>
            ),
          },
          {
            key: "flags",
            label: "Signals",
            render: (r) => (
              <div className="signal-row">
                {r.is_kev && <span className="signal kev">KEV</span>}
                {r.exploit_available && (
                  <span className="signal exploit">Exploit</span>
                )}
                {r.epss_score != null && (
                  <span className="signal">
                    EPSS {(r.epss_score * 100).toFixed(1)}%
                  </span>
                )}
              </div>
            ),
          },
          {
            key: "range",
            label: "Affected",
            render: (r) => (
              <span className="mono muted-text">
                {Object.entries(r.affected_range || {})
                  .map(
                    ([k, v]) =>
                      `${k.replace("version", "").replace("Including", "≤").replace("Excluding", "<")} ${v}`,
                  )
                  .join(" · ") ||
                  (r.matched_cpe || "").split(":")[5] ||
                  "—"}
              </span>
            ),
          },
          {
            key: "title",
            label: "Summary",
            render: (r) => (
              <span className="truncate-cell">{r.description || r.title}</span>
            ),
          },
        ]}
        emptyTitle="No CVEs in the local catalogue"
        emptyDetail="Try a different version (e.g. 1.17 instead of 1.17.10), or sync NVD intelligence."
      />
    </div>
  );
}

export function TechCveLookup({
  onOpenCve,
}: {
  onOpenCve: (id: string) => void;
}) {
  const [product, setProduct] = useState("");
  const [version, setVersion] = useState("");
  const [mode, setMode] = useState("auto");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState<any>(null);
  const run = async (p = product, v = version, m = mode) => {
    if (!p.trim()) return;
    setBusy(true);
    setError("");
    try {
      setResult(
        await api<any>(
          `/api/v1/threat-hunt/technology-cves?product=${encodeURIComponent(p.trim())}&version=${encodeURIComponent(v.trim())}&mode=${m}&limit=500`,
        ),
      );
    } catch (e: any) {
      setError(e.message);
      setResult(null);
    } finally {
      setBusy(false);
    }
  };
  const quick = [
    ["php", "5.3"],
    ["nginx", "1.17"],
    ["apache", "2.4.49"],
    ["openssh", "7.4"],
    ["wordpress", "5.0"],
    ["jquery", "1.12"],
  ];
  return (
    <section className="panel tech-cve-lookup">
      <div className="panel-heading">
        <div>
          <h3>
            <Crosshair size={15} className="heading-icon" /> Technology → CVE
            Lookup
          </h3>
          <p>
            Which CVEs affect a product/version? Matches NVD affected CPE ranges
            in the local catalogue. A two-part version (5.3) checks every 5.3.x
            release.
          </p>
        </div>
        <span className="panel-total">CPE RANGE ENGINE</span>
      </div>
      <form
        className="lookup-form"
        onSubmit={(e: FormEvent) => {
          e.preventDefault();
          run();
        }}
      >
        <div className="global-search-input">
          <Server size={15} />
          <input
            value={product}
            onChange={(e) => setProduct(e.target.value)}
            placeholder="Product (php, nginx, apache, iis, openssh…)"
            aria-label="Product"
          />
        </div>
        <div className="global-search-input version-input">
          <input
            value={version}
            onChange={(e) => setVersion(e.target.value)}
            placeholder="Version (5.3 / 1.17.10)"
            aria-label="Version"
          />
        </div>
        <select
          className="filter-select"
          value={mode}
          onChange={(e) => setMode(e.target.value)}
        >
          <option value="auto">Auto match</option>
          <option value="branch">Branch (x.y.*)</option>
          <option value="exact">Exact version</option>
        </select>
        <button
          className="button button-primary"
          disabled={busy || !product.trim()}
        >
          {busy ? (
            "Matching…"
          ) : (
            <>
              <Search size={14} /> Find CVEs
            </>
          )}
        </button>
      </form>
      <div className="quick-chips">
        {quick.map(([p, v]) => (
          <button
            key={p + v}
            type="button"
            className="quick-chip"
            onClick={() => {
              setProduct(p);
              setVersion(v);
              run(p, v, mode);
            }}
          >
            {p} {v}
          </button>
        ))}
      </div>
      {error && <div className="inline-warning">{error}</div>}
      {result && <TechCveResult result={result} onOpenCve={onOpenCve} />}
    </section>
  );
}

/* ------------------------------------- Global search non-intel detail */
export function SearchResultDetail({
  row,
  onClose,
  onOpenCve,
}: {
  row: any;
  onClose: () => void;
  onOpenCve: (id: string) => void;
}) {
  const [data, setData] = useState<any>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    const path =
      row._group === "findings"
        ? `/api/v1/findings/${row.id}`
        : row._group === "technologies"
          ? `/api/v1/assets/${row.asset_id}`
          : `/api/v1/assets/${row.id}`;
    api<any>(path)
      .then(setData)
      .catch((e) => setError(e.message));
  }, [row]);
  const title =
    row._group === "findings"
      ? data?.title || row.title
      : row._group === "technologies"
        ? `${row.title} on ${data?.value || "asset"}`
        : data?.value || row.identifier;
  return (
    <Modal
      title={title || "Details"}
      subtitle={`${row.type} · global Threat Hunt search result`}
      onClose={onClose}
      wide
    >
      <div className="form-body">
        {error && <div className="inline-warning">{error}</div>}
        {!data && !error && <div className="muted-text">Loading…</div>}
        {data && row._group === "findings" && (
          <>
            <div className="group-detail-stats">
              <div>
                <small>SEVERITY</small>
                <Badge value={data.severity} kind="severity" />
              </div>
              <div>
                <small>STATUS</small>
                <Badge value={data.status} kind="status" />
              </div>
              <div>
                <small>ASSET</small>
                <strong className="mono">{data.asset}</strong>
              </div>
              <div>
                <small>SOURCE</small>
                <strong>{data.source}</strong>
              </div>
              <div>
                <small>LAST SEEN</small>
                <strong>{dateShort(data.last_seen)}</strong>
              </div>
            </div>
            <section className="panel">
              <div className="panel-heading">
                <h3>Description</h3>
              </div>
              <p className="section-description">
                {data.description || "No description recorded."}
              </p>
            </section>
            {(data.evidence?.cve_ids || []).length > 0 && (
              <section className="panel">
                <div className="panel-heading">
                  <h3>Referenced CVEs</h3>
                </div>
                <div className="tag-list">
                  {data.evidence.cve_ids.map((c: string) => (
                    <button
                      key={c}
                      className="code-chip clickable"
                      onClick={() => onOpenCve(c)}
                    >
                      {c}
                    </button>
                  ))}
                </div>
              </section>
            )}
            <section className="panel">
              <div className="panel-heading">
                <h3>Evidence</h3>
              </div>
              <pre className="evidence-pre">
                {JSON.stringify(data.evidence || {}, null, 2)}
              </pre>
            </section>
          </>
        )}
        {data && row._group !== "findings" && (
          <>
            <div className="group-detail-stats">
              <div>
                <small>STATUS</small>
                <Badge value={data.status} kind="status" />
              </div>
              <div>
                <small>HTTP</small>
                <strong>{data.http_status || "—"}</strong>
              </div>
              <div>
                <small>IP ADDRESS</small>
                <strong className="mono">{data.ip_address || "—"}</strong>
              </div>
              <div>
                <small>GROUPS</small>
                <strong>
                  {(data.groups || []).map((g: any) => g.name).join(", ") ||
                    "—"}
                </strong>
              </div>
              <div>
                <small>FINDINGS</small>
                <strong>{data.vulnerability_count ?? 0}</strong>
              </div>
            </div>
            <section className="panel">
              <div className="panel-heading">
                <h3>Technology Stack</h3>
              </div>
              <DataTable
                rows={(data.technologies || []).map((t: any, i: number) => ({
                  ...t,
                  id: i,
                  _hit:
                    row._group === "technologies" &&
                    `${t.product} ${t.version}`.trim() === row.title,
                }))}
                columns={[
                  {
                    key: "product",
                    label: "Technology",
                    render: (r) => (
                      <span className={cn("tech-chip static", r._hit && "hit")}>
                        <TechIcon product={r.product || ""} />
                        <span>{r.product}</span>
                        {r.version && <em>{r.version}</em>}
                      </span>
                    ),
                  },
                  { key: "category", label: "Category" },
                  {
                    key: "confidence",
                    label: "Confidence",
                    render: (r) => <Badge value={r.confidence} kind="status" />,
                  },
                  { key: "source", label: "Source" },
                ]}
                emptyTitle="No technologies recorded"
              />
            </section>
            <section className="panel">
              <div className="panel-heading">
                <h3>Services & Open Ports</h3>
              </div>
              <DataTable
                rows={data.services || []}
                columns={[
                  { key: "port", label: "Port" },
                  { key: "protocol", label: "Protocol" },
                  { key: "service_name", label: "Service" },
                  { key: "product", label: "Product" },
                  { key: "version", label: "Version" },
                ]}
                emptyTitle="No open services recorded"
              />
            </section>
            <section className="panel">
              <div className="panel-heading">
                <h3>Findings</h3>
              </div>
              <DataTable
                rows={data.findings || []}
                columns={[
                  {
                    key: "severity",
                    label: "Severity",
                    render: (r) => <Badge value={r.severity} kind="severity" />,
                  },
                  { key: "title", label: "Finding" },
                  { key: "source", label: "Source" },
                  {
                    key: "status",
                    label: "Status",
                    render: (r) => <Badge value={r.status} kind="status" />,
                  },
                ]}
                emptyTitle="No findings for this asset"
              />
            </section>
          </>
        )}
      </div>
    </Modal>
  );
}

/* --------------------------------------------------- Vulnerabilities */
export function exportVulnerabilities(
  rows: any[],
  format: "csv" | "json" | "pdf",
) {
  const name = `adr-vulnerabilities-${stamp()}`;
  if (format === "json")
    return downloadBlob(
      `${name}.json`,
      JSON.stringify(
        {
          generated_at: new Date().toISOString(),
          total: rows.length,
          vulnerabilities: rows,
        },
        null,
        2,
      ),
      "application/json",
    );
  if (format === "csv")
    return downloadBlob(
      `${name}.csv`,
      toCsv(rows, [
        { key: "cve_id", label: "CVE" },
        { key: "severity", label: "Severity" },
        { key: "cvss_score", label: "CVSS" },
        { key: "asset", label: "Asset" },
        { key: "detection_type", label: "Detection" },
        { key: "detected_by", label: "Detected by" },
        { key: "observed_technology", label: "Observed technology" },
        { key: "is_kev", label: "CISA KEV" },
        { key: "exploit_available", label: "Public exploit" },
        { key: "epss_score", label: "EPSS" },
        { key: "threat_hunt_match", label: "Threat Hunt" },
        { key: "status", label: "Status" },
        { key: "confidence", label: "Confidence" },
        { key: "title", label: "Title" },
        { key: "last_seen", label: "Last seen" },
      ]),
      "text/csv;charset=utf-8",
    );
  const sev: Record<string, number> = {};
  rows.forEach((r) => {
    sev[r.severity] = (sev[r.severity] || 0) + 1;
  });
  const sorted = [...rows].sort(
    (a, b) =>
      sevRank(a.severity) - sevRank(b.severity) ||
      (b.cvss_score || 0) - (a.cvss_score || 0),
  );
  openPrintReport(
    "Vulnerability Report",
    "Scanner-detected CVEs and Threat Hunt technology correlations across authorized assets",
    [
      ["Detections", rows.length],
      ["Unique CVEs", new Set(rows.map((r) => r.cve_id)).size],
      ["Critical", sev.critical || 0],
      ["High", sev.high || 0],
      ["CISA KEV", rows.filter((r) => r.is_kev).length],
      ["Assets affected", new Set(rows.map((r) => r.asset)).size],
    ],
    [
      {
        heading: "Detected vulnerabilities",
        html: htmlTable(sorted, [
          ["Severity", (r) => sevPill(r.severity)],
          ["CVE", (r) => `<b>${esc(r.cve_id)}</b>`],
          ["CVSS", (r) => esc(r.cvss_score)],
          ["Asset", (r) => esc(r.asset)],
          [
            "Detection",
            (r) =>
              esc(
                r.detection_type === "technology_correlation"
                  ? `Tech correlation · ${r.observed_technology || ""}`
                  : `Scanner · ${r.detected_by}`,
              ),
          ],
          ["KEV", (r) => (r.is_kev ? "Yes" : "—")],
          ["Status", (r) => esc(displayType(r.status))],
          ["Title", (r) => esc(r.title)],
        ]),
      },
    ],
  );
}

function srcOf(r: any): string {
  return r.detection_type === "technology_correlation"
    ? r.observed_source === "service"
      ? "service"
      : "technology"
    : "scanner";
}
function SourceTag({ r }: { r: any }) {
  const k = srcOf(r);
  return (
    <span
      className={cn("detect-tag", k)}
      title={r.observed_source_detail || r.detected_by}
    >
      {k === "service"
        ? `Service · ${r.observed_source_detail || ""}`
        : k === "technology"
          ? `Technology · ${r.observed_source_detail || ""}`
          : displayType(r.detected_by || "scanner")}
    </span>
  );
}

export function VulnerabilitiesPage({
  rows,
  groups = [],
  onRefresh,
  notify,
}: {
  rows: any[];
  groups?: any[];
  onRefresh: () => void;
  notify: Notify;
}) {
  const [picked, setPicked] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState("all");
  const [kev, setKev] = useState("all");
  const [detection, setDetection] = useState("all");
  const [statusFilter, setStatusFilter] = useState("open");
  const [groupFilter, setGroupFilter] = useState("all");
  const [viewMode, setViewMode] = useState<"version" | "domain" | "table">(
    "version",
  );
  const [openDomains, setOpenDomains] = useState<Record<string, boolean>>({});
  const [rebuilding, setRebuilding] = useState(false);
  const [detail, setDetail] = useState<any>(null);
  const [intel, setIntel] = useState<any>(null);
  const [intelError, setIntelError] = useState("");
  const [lookupCve, setLookupCve] = useState<any>(null);
  const filtered = rows
    .filter(
      (r) =>
        `${r.cve_id} ${r.title} ${r.asset} ${r.observed_technology || ""}`
          .toLowerCase()
          .includes(query.toLowerCase()) &&
        (severity === "all" || r.severity === severity) &&
        (kev === "all" || String(!!r.is_kev) === kev) &&
        (detection === "all" || srcOf(r) === detection) &&
        (statusFilter === "all" ||
          (statusFilter === "open"
            ? !["resolved", "false_positive", "accepted_risk"].includes(
                r.status,
              )
            : r.status === statusFilter)) &&
        (groupFilter === "all" || r.group_name === groupFilter),
    )
    .sort(
      (a, b) =>
        sevRank(a.severity) - sevRank(b.severity) ||
        Number(b.is_kev) - Number(a.is_kev) ||
        (b.cvss_score || 0) - (a.cvss_score || 0),
    );
  const groupNames = Array.from(
    new Set(rows.map((r) => r.group_name || "Ungrouped")),
  ).sort();
  const byDomain = Object.entries(
    filtered.reduce((acc: any, r) => {
      const g = r.group_name || "Ungrouped";
      ((acc[g] ||= {})[r.asset] ||= []).push(r);
      return acc;
    }, {}),
  ) as [string, Record<string, any[]>][];
  const versionKey = (r: any) =>
    r.observed_technology ||
    (srcOf(r) === "scanner" ? "Scanner detections" : "Unattributed");
  const byVersion = (
    Object.entries(
      filtered.reduce((acc: any, r) => {
        (acc[versionKey(r)] ||= []).push(r);
        return acc;
      }, {}),
    ) as [string, any[]][]
  ).sort((a, b) => {
    const w = (l: any[]) =>
      l.reduce((n, r) => n + (5 - Math.min(4, sevRank(r.severity))) ** 3, 0);
    return w(b[1]) - w(a[1]);
  });
  // Collapse host-multiplied detections to unique CVEs so headline numbers reflect real exposure, not per-host rows.
  const dedupeByCve = (list: any[]) => {
    const m = new Map<string, any>();
    for (const r of list) {
      const p = m.get(r.cve_id);
      if (
        !p ||
        sevRank(r.severity) < sevRank(p.severity) ||
        (sevRank(r.severity) === sevRank(p.severity) &&
          (r.cvss_score || 0) > (p.cvss_score || 0))
      )
        m.set(r.cve_id, r);
    }
    return [...m.values()];
  };
  // Keep the hero and its supporting metrics scoped to the selected Asset
  // Group. The row list can contain detections from every group at once.
  const groupRows = rows.filter(
    (r) =>
      (groupFilter === "all" || r.group_name === groupFilter) &&
      (statusFilter === "all" ||
        (statusFilter === "open"
          ? !["resolved", "false_positive", "accepted_risk"].includes(r.status)
          : r.status === statusFilter)),
  );
  const affectedHostCount = new Set(groupRows.map((r) => r.asset)).size;
  const uniqRowsAll = dedupeByCve(groupRows);
  const sevChipCounts: Record<string, number> = {};
  uniqRowsAll.forEach((r) => {
    sevChipCounts[r.severity] = (sevChipCounts[r.severity] || 0) + 1;
  });
  const rebuild = async () => {
    setRebuilding(true);
    try {
      const r = await api<any>(
        `/api/v1/vulnerabilities/rebuild${groupFilter !== "all" ? `?group_id=${groups.find((g) => g.name === groupFilter)?.id ?? rows.find((x) => x.group_name === groupFilter)?.group_id ?? ""}` : ""}`,
        { method: "POST" },
      );
      notify(
        `Rebuilt from Services & Technologies: ${r.observations} product versions on ${r.assets_reviewed} assets → +${r.matches_added} new, ${r.matches_updated} updated, ${r.matches_removed} removed`,
      );
      onRefresh();
    } catch (e: any) {
      notify(e.message, "error");
    } finally {
      setRebuilding(false);
    }
  };
  const sevCounts: Record<string, number> = {};
  uniqRowsAll.forEach((r) => {
    sevCounts[r.severity || "unknown"] =
      (sevCounts[r.severity || "unknown"] || 0) + 1;
  });
  const uniqueCves = uniqRowsAll.length;
  const kevCount = uniqRowsAll.filter((r) => r.is_kev).length;
  const exploitCount = uniqRowsAll.filter((r) => r.exploit_available).length;
  const scannerCount = uniqRowsAll.filter(
    (r) => (r.detection_type || "scanner") === "scanner",
  ).length;
  const serviceCount = new Set(
    groupRows.filter((r) => srcOf(r) === "service").map((r) => r.cve_id),
  ).size;
  const techCount = new Set(
    groupRows.filter((r) => srcOf(r) === "technology").map((r) => r.cve_id),
  ).size;
  // Affected assets ranked by their count of unique CVEs.
  const topAssets = Object.entries(
    groupRows.reduce(
      (acc: any, r) => {
        (acc[r.asset] ||= new Set()).add(r.cve_id);
        return acc;
      },
      {} as Record<string, Set<string>>,
    ),
  )
    .map(([a, s]) => [a, (s as Set<string>).size] as [string, number])
    .sort((a, b) => b[1] - a[1])
    .slice(0, 6);
  const topTech = Object.entries(
    groupRows
      .filter((r) => r.observed_technology)
      .reduce(
        (acc: any, r) => {
          (acc[r.observed_technology] ||= new Set()).add(r.cve_id);
          return acc;
        },
        {} as Record<string, Set<string>>,
      ),
  )
    .map(([t, s]) => [t, (s as Set<string>).size] as [string, number])
    .sort((a, b) => b[1] - a[1])
    .slice(0, 6);
  const openDetail = async (row: any) => {
    setDetail(row);
    setIntel(null);
    setIntelError("");
    try {
      setIntel(
        await api<any>(
          `/api/v1/threat-hunt/cves/${encodeURIComponent(row.cve_id)}`,
        ),
      );
    } catch (e: any) {
      setIntelError(e.message);
    }
  };
  const acknowledgeVersion = async (list: any[]) => {
    const ids = [
      ...new Set(
        list
          .filter((r) => r.match_id && r.status !== "accepted_risk")
          .map((r) => Number(r.match_id)),
      ),
    ];
    if (!ids.length) return;
    const note = window.prompt(
      "Catatan penerimaan risiko (mis. versi terikat vendor / rencana mitigasi):",
    );
    if (note === null) return;
    if (note.trim().length < 5) {
      notify("Add a short rationale before acknowledging the risk", "error");
      return;
    }
    try {
      const result = await api<any>("/api/v1/threat-hunt/matches/bulk-status", {
        method: "PATCH",
        body: JSON.stringify({ match_ids: ids, status: "accepted_risk", note }),
      });
      notify(`${result.updated} technology CVE matches acknowledged`);
      onRefresh();
    } catch (e: any) {
      notify(e.message, "error");
    }
  };
  const reopenVersion = async (list: any[]) => {
    const ids = [
      ...new Set(
        list
          .filter((r) => r.match_id && r.status === "accepted_risk")
          .map((r) => Number(r.match_id)),
      ),
    ];
    if (!ids.length) return;
    try {
      const result = await api<any>("/api/v1/threat-hunt/matches/bulk-status", {
        method: "PATCH",
        body: JSON.stringify({ match_ids: ids, status: "needs_validation" }),
      });
      notify(`${result.updated} acknowledged matches returned to open review`);
      onRefresh();
    } catch (e: any) {
      notify(e.message, "error");
    }
  };
  const correlate = async () => {
    try {
      await api("/api/v1/intel/correlate", { method: "POST" });
      notify(
        "Threat Hunt correlation queued — technology matches will appear here when it completes",
      );
    } catch (e: any) {
      notify(e.message, "error");
    }
  };
  const isOpen = (r: any) =>
    !["resolved", "false_positive", "accepted_risk"].includes(r.status);
  const cards = [
    ...groups.map((g) => ({
      key: g.name,
      name: g.name,
      assets: g.asset_count ?? 0,
      status: g.scope_status || "open",
      list: rows.filter(
        (r) =>
          (r.group_id ?? null) === g.id ||
          (!r.group_id && r.group_name === g.name),
      ),
    })),
    ...(rows.some((r) => !r.group_id) &&
    !groups.some((g) => g.name === "Ungrouped")
      ? [
          {
            key: "Ungrouped",
            name: "Ungrouped",
            assets: new Set(rows.filter((r) => !r.group_id).map((r) => r.asset))
              .size,
            status: "no group",
            list: rows.filter((r) => !r.group_id),
          },
        ]
      : []),
  ];
  const pick = (name: string | null) => {
    setPicked(name);
    setGroupFilter(name ?? "all");
    setOpenDomains({});
  };

  if (picked === null)
    return (
      <div className="vgroup-page">
        <div className="vgroup-header">
          <h1>Vulnerabilities</h1>
          <p>Choose an asset group to view its vulnerabilities.</p>
        </div>
        {!cards.length ? (
          <EmptyState
            title="No asset groups yet"
            detail="Run a Full Scan on an authorized root domain. Its Asset Group will appear here with vulnerabilities derived from Services and Technologies."
            icon={Layers3}
          />
        ) : (
          <div className="vgroup-grid">
            {cards.map((c) => {
              // Count vulnerable product/version entries (the rows shown in the
              // detail list), split into open vs acknowledged — not raw CVEs.
              const entries = new Map<string, any[]>();
              c.list.forEach((r) => {
                const k = versionKey(r);
                if (!entries.has(k)) entries.set(k, []);
                entries.get(k)!.push(r);
              });
              let openCount = 0;
              let ackCount = 0;
              const sc: Record<string, number> = {};
              entries.forEach((list) => {
                const openRows = list.filter(isOpen);
                if (openRows.length) {
                  openCount++;
                  const worst = openRows.reduce((w, r) =>
                    sevRank(r.severity) < sevRank(w.severity) ? r : w,
                  );
                  sc[worst.severity] = (sc[worst.severity] || 0) + 1;
                } else if (list.some((r) => r.status === "accepted_risk")) {
                  ackCount++;
                }
              });
              const total = openCount + ackCount;
              return (
                <button
                  key={c.key}
                  className="vgroup-card"
                  onClick={() => pick(c.name)}
                >
                  <span className="vgroup-name mono">{c.name}</span>
                  <span className="vgroup-meta">
                    {c.assets} assets <i>·</i> {displayType(c.status)}
                  </span>
                  <span className="vgroup-count">{total}</span>
                  <span className="vgroup-label">VULNERABILITIES</span>
                  <span className="vgroup-split">
                    <b>{openCount}</b> open
                    {ackCount > 0 && (
                      <>
                        {" · "}
                        <b>{ackCount}</b> acknowledged
                      </>
                    )}
                  </span>
                  {openCount > 0 && (
                    <span className="vgroup-bar">
                      {[
                        "critical",
                        "high",
                        "medium",
                        "low",
                        "informational",
                        "unknown",
                      ]
                        .filter((k) => sc[k])
                        .map((k) => (
                          <i
                            key={k}
                            className={cn("sev-seg", k)}
                            style={{ width: `${(sc[k] / total) * 100}%` }}
                            title={`${displayType(k)}: ${sc[k]}`}
                          />
                        ))}
                    </span>
                  )}
                  <ChevronRight size={16} className="vgroup-chevron" />
                </button>
              );
            })}
          </div>
        )}
      </div>
    );

  return (
    <>
      <div className="detail-back">
        <button className="back-link" onClick={() => pick(null)}>
          <ChevronLeft size={14} /> Vulnerabilities
        </button>
        <span>/</span>
        <span>{picked}</span>
      </div>
      <PageHeader
        title={picked}
        subtitle="CVEs derived from this Asset Group's Services and Technologies (per domain), plus scanner-confirmed detections"
        right={
          <>
            <div className="export-group">
              <span>Export</span>
              <button
                className="button button-quiet button-sm"
                disabled={!filtered.length}
                onClick={() => exportVulnerabilities(filtered, "csv")}
              >
                <FileSpreadsheet size={13} /> CSV
              </button>
              <button
                className="button button-quiet button-sm"
                disabled={!filtered.length}
                onClick={() => exportVulnerabilities(filtered, "json")}
              >
                <FileJson size={13} /> JSON
              </button>
              <button
                className="button button-quiet button-sm"
                disabled={!filtered.length}
                onClick={() => exportVulnerabilities(filtered, "pdf")}
              >
                <FileText size={13} /> PDF
              </button>
            </div>
            <button
              className="button button-primary"
              disabled={rebuilding}
              onClick={rebuild}
            >
              <Radar size={14} className={rebuilding ? "spin" : ""} />{" "}
              {rebuilding
                ? "Rebuilding…"
                : "Rebuild from Services & Technologies"}
            </button>
            <button className="button button-quiet" onClick={onRefresh}>
              <RefreshCw size={14} /> Refresh
            </button>
          </>
        }
      />
      <div className="vuln-hero">
        <div className="vuln-hero-main">
          <div className="vuln-hero-title">
            <span className="hero-icon">
              <ShieldAlert size={18} />
            </span>
            <div>
              <small>
                {statusFilter === "accepted_risk"
                  ? "ACCEPTED RISK"
                  : statusFilter === "all"
                    ? "ALL STATUSES"
                    : "OPEN EXPOSURE"}
              </small>
              <strong>{uniqueCves} unique CVEs</strong>
              <span className="hero-sub">
                across {affectedHostCount} affected host
                {affectedHostCount === 1 ? "" : "s"} in {picked}
              </span>
            </div>
          </div>
          <SeverityStack counts={sevCounts} />
          <div className="vuln-split">
            <div>
              <i className="dot scanner" />
              Scanner <b>{scannerCount}</b>
            </div>
            <div>
              <i className="dot service" />
              From Services <b>{serviceCount}</b>
            </div>
            <div>
              <i className="dot correlation" />
              From Technologies <b>{techCount}</b>
            </div>
            <div>
              <Flame size={12} />
              CISA KEV <b>{kevCount}</b>
            </div>
            <div>
              <Zap size={12} />
              Public exploit <b>{exploitCount}</b>
            </div>
          </div>
        </div>
        <div className="vuln-hero-side">
          <div>
            <small>TOP AFFECTED ASSETS</small>
            {topAssets.length ? (
              topAssets.map(([a, n]) => (
                <div className="rank-row" key={a}>
                  <span className="mono">{a}</span>
                  <b>{n}</b>
                </div>
              ))
            ) : (
              <span className="muted-text">—</span>
            )}
          </div>
          <div>
            <small>VULNERABLE TECHNOLOGY</small>
            {topTech.length ? (
              topTech.map(([t, n]) => (
                <div className="rank-row" key={t}>
                  <span className="tech-chip static">
                    <TechIcon product={t.split(" ")[0]} />
                    <span>{t}</span>
                  </span>
                  <b>{n}</b>
                </div>
              ))
            ) : (
              <span className="muted-text">No technology correlations yet</span>
            )}
          </div>
        </div>
      </div>
      <div className="toolbar">
        <div className="search-box">
          <Search size={14} />
          <input
            placeholder="Search CVE, title, asset or technology"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>
        <select
          className="filter-select"
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
        >
          <option value="open">Open only</option>
          <option value="accepted_risk">Acknowledged risk</option>
          <option value="all">All statuses</option>
        </select>
        <select
          className="filter-select"
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
        >
          <option value="all">All severities</option>
          {SEVERITIES.map((s) => (
            <option key={s} value={s}>
              {displayType(s)}
            </option>
          ))}
        </select>
        <select
          className="filter-select"
          value={detection}
          onChange={(e) => setDetection(e.target.value)}
        >
          <option value="all">All sources</option>
          <option value="service">Services (Nmap versions)</option>
          <option value="technology">Technologies (fingerprints)</option>
          <option value="scanner">Scanner detections (Nuclei)</option>
        </select>
        <div className="seg-toggle">
          <button
            className={viewMode === "version" ? "active" : ""}
            onClick={() => setViewMode("version")}
          >
            By service version
          </button>
          <button
            className={viewMode === "domain" ? "active" : ""}
            onClick={() => setViewMode("domain")}
          >
            By domain
          </button>
          <button
            className={viewMode === "table" ? "active" : ""}
            onClick={() => setViewMode("table")}
          >
            All CVEs
          </button>
        </div>
        <select
          className="filter-select"
          value={kev}
          onChange={(e) => setKev(e.target.value)}
        >
          <option value="all">All CVEs</option>
          <option value="true">CISA KEV only</option>
          <option value="false">Not in KEV</option>
        </select>
        <div className="toolbar-meta">{dedupeByCve(filtered).length} CVEs</div>
      </div>
      <div className="sev-chip-row">
        {["all", "critical", "high", "medium", "low"].map((k) => (
          <button
            key={k}
            className={cn("sev-chip", k, severity === k && "active")}
            onClick={() => setSeverity(k)}
          >
            {k !== "all" && <i />}
            {k === "all" ? "All" : displayType(k)}
            <b>
              {k === "all"
                ? Object.values(sevChipCounts).reduce((a, b) => a + b, 0)
                : sevChipCounts[k] || 0}
            </b>
          </button>
        ))}
      </div>
      <section className="panel table-panel">
        <div className="panel-heading">
          <div>
            <h3>Detected CVEs</h3>
            <p>
              Click a row for full Threat Hunt intelligence, affected CPE and
              detection evidence.
            </p>
          </div>
          <span className="panel-total">
            {dedupeByCve(filtered).length} UNIQUE CVEs
          </span>
        </div>
        {!rows.length ? (
          <div className="vuln-empty">
            <EmptyState
              title="No vulnerabilities recorded yet"
              detail="CVEs are derived from the product versions in each Asset Group's Services and Technologies tabs, plus Nuclei detections. Run a Full Scan, then click Rebuild."
              icon={Bug}
            />
            <div className="vuln-empty-actions">
              <button
                className="button button-primary"
                disabled={rebuilding}
                onClick={rebuild}
              >
                <Radar size={14} /> Rebuild from Services & Technologies
              </button>
              <button
                className="button button-outline"
                onClick={() => setLookupCve(true)}
              >
                <Crosshair size={14} /> Look up a technology version
              </button>
            </div>
          </div>
        ) : viewMode === "version" ? (
          <div className="version-groups">
            {byVersion.map(([ver, list]) => {
              const key = `v|${ver}`;
              const isOpen = !!openDomains[key];
              // One row per unique CVE for this product version; a CVE seen on several hosts is collapsed with its affected-host list.
              const byCve = new Map<string, any>();
              for (const r of list) {
                const prev = byCve.get(r.cve_id);
                if (!prev) {
                  byCve.set(r.cve_id, { ...r, hosts: [r.asset] });
                } else {
                  if (!prev.hosts.includes(r.asset)) prev.hosts.push(r.asset);
                  if (
                    sevRank(r.severity) < sevRank(prev.severity) ||
                    (sevRank(r.severity) === sevRank(prev.severity) &&
                      (r.cvss_score || 0) > (prev.cvss_score || 0))
                  )
                    byCve.set(r.cve_id, { ...r, hosts: prev.hosts });
                }
              }
              const uniqRows = [...byCve.values()].sort(
                (a, b) =>
                  sevRank(a.severity) - sevRank(b.severity) ||
                  (b.cvss_score || 0) - (a.cvss_score || 0),
              );
              const sc: Record<string, number> = {};
              uniqRows.forEach((r) => {
                sc[r.severity] = (sc[r.severity] || 0) + 1;
              });
              const hosts = Array.from(new Set(list.map((r) => r.asset)));
              const details = Array.from(
                new Set(
                  list.map((r) => r.observed_source_detail).filter(Boolean),
                ),
              ) as string[];
              const srcs = Array.from(new Set(list.map(srcOf)));
              const uniq = uniqRows.length;
              const kevN = uniqRows.filter((r) => r.is_kev).length;
              const expN = uniqRows.filter((r) => r.exploit_available).length;
              const maxCvss = Math.max(
                0,
                ...uniqRows.map((r) => r.cvss_score || 0),
              );
              const top = uniqRows[0];
              return (
                <div className={cn("version-card", isOpen && "open")} key={key}>
                  <button
                    className="version-head"
                    onClick={() =>
                      setOpenDomains((o) => ({ ...o, [key]: !o[key] }))
                    }
                  >
                    <span className="version-icon">
                      <TechIcon product={ver.split(" ")[0]} />
                    </span>
                    <span className="version-main">
                      <strong>{ver}</strong>
                      <small>
                        {srcs
                          .map((x) =>
                            x === "service"
                              ? "Service (Nmap)"
                              : x === "technology"
                                ? "Technology fingerprint"
                                : "Scanner",
                          )
                          .join(" + ")}
                        {details.length
                          ? ` · ${details.slice(0, 3).join(", ")}${details.length > 3 ? "…" : ""}`
                          : ""}
                      </small>
                      <span className="version-hosts">
                        {hosts.slice(0, 4).map((h) => (
                          <span className="mono" key={h}>
                            {h}
                          </span>
                        ))}
                        {hosts.length > 4 && (
                          <span>+{hosts.length - 4} more</span>
                        )}
                      </span>
                    </span>
                    <span className="version-top">
                      <small>WORST</small>
                      <span className="mono">{top?.cve_id}</span>
                      <span className={cn("cvss-num", top?.severity)}>
                        CVSS {maxCvss || "—"}
                      </span>
                    </span>
                    <span className="sev-mini">
                      {["critical", "high", "medium", "low"].map((k) => (
                        <span
                          key={k}
                          className={cn("sev-count", k, !sc[k] && "zero")}
                          title={displayType(k)}
                        >
                          {sc[k] || 0}
                        </span>
                      ))}
                    </span>
                    <span className="version-stats">
                      <b>{uniq}</b>
                      <small>
                        CVEs · {hosts.length} host{hosts.length > 1 ? "s" : ""}
                      </small>
                      {(kevN > 0 || expN > 0) && (
                        <span className="signal-row">
                          {kevN > 0 && (
                            <span className="signal kev">KEV {kevN}</span>
                          )}
                          {expN > 0 && (
                            <span className="signal exploit">
                              Exploit {expN}
                            </span>
                          )}
                        </span>
                      )}
                    </span>
                    <ChevronDown size={14} className="tech-row-chevron" />
                  </button>
                  {isOpen && (
                    <div className="tech-row-body">
                      {list.some((r) => r.match_id) && (
                        <div className="panel-heading">
                          <div>
                            <h3>Version risk decision</h3>
                            <p>
                              Acknowledged CVEs are excluded from open exposure
                              counts and retained for review.
                            </p>
                          </div>
                          <div className="table-actions">
                            {list.some(
                              (r) => r.match_id && r.status !== "accepted_risk",
                            ) && (
                              <button
                                className="button button-outline button-sm"
                                onClick={() => acknowledgeVersion(list)}
                              >
                                Acknowledge version CVEs
                              </button>
                            )}
                            {list.some(
                              (r) => r.match_id && r.status === "accepted_risk",
                            ) && (
                              <button
                                className="button button-quiet button-sm"
                                onClick={() => reopenVersion(list)}
                              >
                                Reopen acknowledged CVEs
                              </button>
                            )}
                          </div>
                        </div>
                      )}
                      <DataTable
                        rows={uniqRows}
                        onRowClick={openDetail}
                        columns={[
                          {
                            key: "severity",
                            label: "Severity",
                            render: (r) => (
                              <Badge value={r.severity} kind="severity" />
                            ),
                          },
                          {
                            key: "cve_id",
                            label: "CVE",
                            render: (r) => (
                              <div className="truncate-cell">
                                <strong className="mono table-strong">
                                  {r.cve_id}
                                </strong>
                                <small className="cell-sub">{r.title}</small>
                              </div>
                            ),
                          },
                          {
                            key: "hosts",
                            label: "Affected hosts",
                            render: (r) => (
                              <span className="mono" title={r.hosts.join(", ")}>
                                {r.hosts.length === 1
                                  ? r.hosts[0]
                                  : `${r.hosts[0]} +${r.hosts.length - 1}`}
                              </span>
                            ),
                          },
                          {
                            key: "where",
                            label: "Port / evidence",
                            render: (r) => (
                              <span className="mono muted-text">
                                {r.observed_source_detail ||
                                  r.template_id ||
                                  "—"}
                              </span>
                            ),
                          },
                          {
                            key: "cvss_score",
                            label: "CVSS",
                            render: (r) => (
                              <span className={cn("cvss-num", r.severity)}>
                                {r.cvss_score ?? "—"}
                              </span>
                            ),
                          },
                          {
                            key: "signals",
                            label: "Signals",
                            render: (r) => (
                              <div className="signal-row">
                                {r.is_kev && (
                                  <span className="signal kev">KEV</span>
                                )}
                                {r.exploit_available && (
                                  <span className="signal exploit">
                                    Exploit
                                  </span>
                                )}
                                {r.epss_score != null && (
                                  <span className="signal">
                                    EPSS {(r.epss_score * 100).toFixed(1)}%
                                  </span>
                                )}
                              </div>
                            ),
                          },
                          {
                            key: "status",
                            label: "Status",
                            render: (r) => (
                              <Badge value={r.status} kind="status" />
                            ),
                          },
                        ]}
                      />
                    </div>
                  )}
                </div>
              );
            })}
            {!byVersion.length && (
              <EmptyState
                title="No CVEs match the filters"
                detail="Adjust the source or severity filters."
              />
            )}
          </div>
        ) : viewMode === "domain" ? (
          <div className="domain-groups">
            {byDomain.map(([group, domains]) => (
              <div className="domain-group" key={group}>
                <div className="domain-group-head">
                  <Layers3 size={14} />
                  <b>{group}</b>
                  <span>
                    {Object.keys(domains).length} domains ·{" "}
                    {Object.values(domains).reduce((n, l) => n + l.length, 0)}{" "}
                    CVEs
                  </span>
                </div>
                {Object.entries(domains)
                  .sort((a, b) => b[1].length - a[1].length)
                  .map(([domain, list]) => {
                    const key = `${group}|${domain}`;
                    const isOpen = !!openDomains[key];
                    const sc: Record<string, number> = {};
                    list.forEach((r) => {
                      sc[r.severity] = (sc[r.severity] || 0) + 1;
                    });
                    const sources = Array.from(
                      new Set(
                        list
                          .map((r) => r.observed_technology || r.detected_by)
                          .filter(Boolean),
                      ),
                    );
                    return (
                      <div
                        className={cn("tech-row", isOpen && "open")}
                        key={key}
                      >
                        <button
                          className="tech-row-head domain-row-head"
                          onClick={() =>
                            setOpenDomains((o) => ({ ...o, [key]: !o[key] }))
                          }
                        >
                          <span className="tech-row-host mono">{domain}</span>
                          <span className="sev-mini">
                            {["critical", "high", "medium", "low"].map((k) => (
                              <span
                                key={k}
                                className={cn("sev-count", k, !sc[k] && "zero")}
                              >
                                {sc[k] || 0}
                              </span>
                            ))}
                          </span>
                          <span className="tech-chips">
                            {sources.slice(0, 5).map((t) => (
                              <span className="tech-chip" key={t}>
                                <TechIcon product={String(t).split(" ")[0]} />
                                <span>{t}</span>
                              </span>
                            ))}
                          </span>
                          <span className="tech-count">{list.length}</span>
                          <ChevronDown size={14} className="tech-row-chevron" />
                        </button>
                        {isOpen && (
                          <div className="tech-row-body">
                            <DataTable
                              rows={list}
                              onRowClick={openDetail}
                              columns={[
                                {
                                  key: "severity",
                                  label: "Severity",
                                  render: (r) => (
                                    <Badge value={r.severity} kind="severity" />
                                  ),
                                },
                                {
                                  key: "cve_id",
                                  label: "CVE",
                                  render: (r) => (
                                    <strong className="mono table-strong">
                                      {r.cve_id}
                                    </strong>
                                  ),
                                },
                                {
                                  key: "cvss_score",
                                  label: "CVSS",
                                  render: (r) => (
                                    <span
                                      className={cn("cvss-num", r.severity)}
                                    >
                                      {r.cvss_score ?? "—"}
                                    </span>
                                  ),
                                },
                                {
                                  key: "src",
                                  label: "Source",
                                  render: (r) => <SourceTag r={r} />,
                                },
                                {
                                  key: "observed",
                                  label: "Observed",
                                  render: (r) => (
                                    <span className="mono">
                                      {r.observed_technology ||
                                        r.template_id ||
                                        "—"}
                                    </span>
                                  ),
                                },
                                {
                                  key: "signals",
                                  label: "Signals",
                                  render: (r) => (
                                    <div className="signal-row">
                                      {r.is_kev && (
                                        <span className="signal kev">KEV</span>
                                      )}
                                      {r.exploit_available && (
                                        <span className="signal exploit">
                                          Exploit
                                        </span>
                                      )}
                                      {r.epss_score != null && (
                                        <span className="signal">
                                          EPSS {(r.epss_score * 100).toFixed(1)}
                                          %
                                        </span>
                                      )}
                                    </div>
                                  ),
                                },
                                {
                                  key: "title",
                                  label: "Summary",
                                  render: (r) => (
                                    <span className="truncate-cell">
                                      {r.title}
                                    </span>
                                  ),
                                },
                              ]}
                            />
                          </div>
                        )}
                      </div>
                    );
                  })}
              </div>
            ))}
            {!byDomain.length && (
              <EmptyState
                title="No CVEs match the filters"
                detail="Adjust the asset group, source or severity filters."
              />
            )}
          </div>
        ) : (
          <DataTable
            rows={filtered}
            onRowClick={openDetail}
            columns={[
              {
                key: "severity",
                label: "Severity",
                render: (r) => <Badge value={r.severity} kind="severity" />,
              },
              {
                key: "cve_id",
                label: "CVE",
                render: (r) => (
                  <strong className="mono table-strong">{r.cve_id}</strong>
                ),
              },
              {
                key: "title",
                label: "Finding",
                render: (r) => (
                  <div className="truncate-cell">
                    <strong>{r.title || "—"}</strong>
                    <small className="cell-sub">
                      {r.observed_technology
                        ? `Observed ${r.observed_technology}`
                        : r.template_id || r.detected_by}
                    </small>
                  </div>
                ),
              },
              {
                key: "asset",
                label: "Asset",
                render: (r) => <span className="mono">{r.asset}</span>,
              },
              {
                key: "group_name",
                label: "Asset Group",
                render: (r) => (
                  <span className="muted-text">{r.group_name}</span>
                ),
              },
              {
                key: "detection_type",
                label: "Source",
                render: (r) => <SourceTag r={r} />,
              },
              {
                key: "cvss_score",
                label: "CVSS",
                render: (r) => (
                  <span className={cn("cvss-num", r.severity)}>
                    {r.cvss_score ?? "—"}
                  </span>
                ),
              },
              {
                key: "signals",
                label: "Signals",
                render: (r) => (
                  <div className="signal-row">
                    {r.is_kev && <span className="signal kev">KEV</span>}
                    {r.exploit_available && (
                      <span className="signal exploit">Exploit</span>
                    )}
                    {r.epss_score != null && (
                      <span className="signal">
                        EPSS {(r.epss_score * 100).toFixed(1)}%
                      </span>
                    )}
                    {!r.is_kev &&
                      !r.exploit_available &&
                      r.epss_score == null && (
                        <span className="muted-text">—</span>
                      )}
                  </div>
                ),
              },
              {
                key: "threat_hunt_match",
                label: "Threat Hunt",
                render: (r) => (
                  <Badge
                    value={r.threat_hunt_match || "not_matched"}
                    kind="status"
                  />
                ),
              },
              {
                key: "last_seen",
                label: "Last Seen",
                render: (r) => (
                  <span className="muted-text">{timeAgo(r.last_seen)}</span>
                ),
              },
              {
                key: "status",
                label: "Status",
                render: (r) => <Badge value={r.status} kind="status" />,
              },
            ]}
          />
        )}
      </section>
      {detail && (
        <Modal
          title={`${detail.cve_id} · ${detail.asset}`}
          subtitle={
            detail.detection_type === "technology_correlation"
              ? "Technology/version correlation · analyst validation required"
              : `Scanner detection · ${displayType(detail.detected_by)}`
          }
          onClose={() => setDetail(null)}
          wide
        >
          <div className="form-body">
            <div className="group-detail-stats">
              <div>
                <small>SEVERITY</small>
                <Badge value={detail.severity} kind="severity" />
              </div>
              <div>
                <small>CVSS</small>
                <strong>{intel?.cvss_score ?? detail.cvss_score ?? "—"}</strong>
              </div>
              <div>
                <small>EPSS</small>
                <strong>
                  {detail.epss_score != null
                    ? `${(detail.epss_score * 100).toFixed(2)}%`
                    : "—"}
                </strong>
              </div>
              <div>
                <small>CISA KEV</small>
                <strong>
                  {detail.is_kev
                    ? `Listed ${intel?.kev_date_added || ""}`
                    : "No"}
                </strong>
              </div>
              <div>
                <small>EXPLOIT</small>
                <strong>{detail.exploit_available ? "Public" : "—"}</strong>
              </div>
              <div>
                <small>CONFIDENCE</small>
                <Badge value={detail.confidence || "observed"} kind="status" />
              </div>
            </div>
            <section className="panel">
              <div className="panel-heading">
                <h3>{intel?.title || detail.title}</h3>
              </div>
              <p className="section-description">
                {intel?.description ||
                  detail.description ||
                  (intelError
                    ? `Threat Hunt record not available: ${intelError}`
                    : "Loading intelligence…")}
              </p>
              {intel?.cvss_vector && (
                <div className="tag-list">
                  <span className="code-chip">{intel.cvss_vector}</span>
                  {intel.cwe && <span className="code-chip">{intel.cwe}</span>}
                </div>
              )}
            </section>
            <div className="dashboard-grid two-col">
              <section className="panel">
                <div className="panel-heading">
                  <h3>Detection evidence</h3>
                </div>
                <div className="info-list">
                  <div>
                    <span>Asset</span>
                    <strong className="mono">{detail.asset}</strong>
                  </div>
                  <div>
                    <span>Detection</span>
                    <strong>
                      {detail.detection_type === "technology_correlation"
                        ? "Threat Hunt technology correlation"
                        : displayType(detail.detected_by)}
                    </strong>
                  </div>
                  {detail.observed_technology && (
                    <div>
                      <span>Observed technology</span>
                      <strong className="mono">
                        {detail.observed_technology}
                      </strong>
                    </div>
                  )}
                  {detail.matched_cpe && (
                    <div>
                      <span>Matched CPE</span>
                      <strong className="mono">{detail.matched_cpe}</strong>
                    </div>
                  )}
                  {detail.template_id &&
                    detail.detection_type !== "technology_correlation" && (
                      <div>
                        <span>Template</span>
                        <strong className="mono">{detail.template_id}</strong>
                      </div>
                    )}
                  <div>
                    <span>First seen</span>
                    <strong>{dateShort(detail.first_seen)}</strong>
                  </div>
                  <div>
                    <span>Last seen</span>
                    <strong>{dateShort(detail.last_seen)}</strong>
                  </div>
                </div>
              </section>
              <section className="panel">
                <div className="panel-heading">
                  <h3>References</h3>
                </div>
                <div className="ref-list">
                  {(intel?.references || [])
                    .slice(0, 12)
                    .map((ref: any, i: number) => {
                      const url = typeof ref === "string" ? ref : ref.url;
                      return url ? (
                        <a
                          key={i}
                          href={url}
                          target="_blank"
                          rel="noreferrer"
                          className="url-cell mono"
                        >
                          {url} <ExternalLink size={11} />
                        </a>
                      ) : null;
                    })}
                  {(intel?.exploit_references || [])
                    .slice(0, 6)
                    .map((ref: any, i: number) => {
                      const url = typeof ref === "string" ? ref : ref.url;
                      return url ? (
                        <a
                          key={`x${i}`}
                          href={url}
                          target="_blank"
                          rel="noreferrer"
                          className="url-cell mono exploit-ref"
                        >
                          ⚡ {url} <ExternalLink size={11} />
                        </a>
                      ) : null;
                    })}
                  {intel && !(intel.references || []).length && (
                    <span className="muted-text">No references recorded.</span>
                  )}
                </div>
              </section>
            </div>
            <section className="panel">
              <div className="panel-heading">
                <h3>Raw evidence</h3>
              </div>
              <pre className="evidence-pre">
                {JSON.stringify(detail.evidence || {}, null, 2)}
              </pre>
            </section>
          </div>
        </Modal>
      )}
      {lookupCve && (
        <Modal
          title="Technology → CVE Lookup"
          subtitle="Query the local Threat Hunt catalogue by product and version"
          onClose={() => setLookupCve(null)}
          wide
        >
          <div className="form-body">
            <TechCveLookup
              onOpenCve={(id) => {
                setLookupCve(null);
                openDetail({
                  cve_id: id,
                  asset: "catalogue lookup",
                  severity: "unknown",
                  detection_type: "lookup",
                  evidence: {},
                });
              }}
            />
          </div>
        </Modal>
      )}
    </>
  );
}

/* ------------------------------------------------------------ Reports */
type ReportEntry = {
  id: string;
  name: string;
  format: string;
  created_at: string;
  records: number;
};
const HISTORY_KEY = "adr-report-history";
function readHistory(): ReportEntry[] {
  try {
    return JSON.parse(localStorage.getItem(HISTORY_KEY) || "[]");
  } catch {
    return [];
  }
}
function pushHistory(entry: ReportEntry) {
  try {
    localStorage.setItem(
      HISTORY_KEY,
      JSON.stringify([entry, ...readHistory()].slice(0, 50)),
    );
  } catch {
    /* storage unavailable */
  }
}

export function ReportsPage({ notify }: { notify: Notify }) {
  const [history, setHistory] = useState<ReportEntry[]>(readHistory);
  const [busy, setBusy] = useState("");
  const record = (name: string, format: string, records: number) => {
    pushHistory({
      id: `${Date.now()}`,
      name,
      format,
      created_at: new Date().toISOString(),
      records,
    });
    setHistory(readHistory());
  };
  const run = async (
    key: string,
    fn: () => Promise<[string, string, number]>,
  ) => {
    setBusy(key);
    try {
      const [name, format, n] = await fn();
      record(name, format, n);
      notify(`${name} (${format.toUpperCase()}) generated`);
    } catch (e: any) {
      notify(e.message, "error");
    } finally {
      setBusy("");
    }
  };
  const executive = async (): Promise<[string, string, number]> => {
    const [dash, vulns, groups, findings] = await Promise.all([
      api<any>("/api/v1/dashboard/summary"),
      api<any[]>("/api/v1/vulnerabilities"),
      api<any[]>("/api/v1/asset-groups"),
      api<any[]>("/api/v1/findings"),
    ]);
    const sev = dash?.severity || {};
    const topVulns = [...vulns]
      .sort(
        (a, b) =>
          sevRank(a.severity) - sevRank(b.severity) ||
          (b.cvss_score || 0) - (a.cvss_score || 0),
      )
      .slice(0, 25);
    openPrintReport(
      "Executive Security Summary",
      "External attack surface posture, exposure and prioritized remediation",
      [
        ["Total assets", dash?.total_assets ?? 0],
        ["Alive hosts", dash?.live_assets ?? 0],
        ["Asset groups", groups.length],
        ["Open findings", dash?.open_vulnerabilities ?? 0],
        ["CVE detections", vulns.length],
        ["CISA KEV", vulns.filter((v) => v.is_kev).length],
      ],
      [
        {
          heading: "Open findings by severity",
          html: htmlTable(
            ["critical", "high", "medium", "low", "informational"].map((k) => ({
              k,
              n: sev[k] || 0,
            })),
            [
              ["Severity", (r) => sevPill(r.k)],
              ["Open findings", (r) => esc(r.n)],
            ],
          ),
        },
        {
          heading: "Top prioritized vulnerabilities",
          html: htmlTable(topVulns, [
            ["Severity", (r) => sevPill(r.severity)],
            ["CVE", (r) => `<b>${esc(r.cve_id)}</b>`],
            ["CVSS", (r) => esc(r.cvss_score)],
            ["Asset", (r) => esc(r.asset)],
            ["KEV", (r) => (r.is_kev ? "Yes" : "—")],
            [
              "Detection",
              (r) =>
                esc(
                  r.detection_type === "technology_correlation"
                    ? `Tech · ${r.observed_technology || ""}`
                    : r.detected_by,
                ),
            ],
          ]),
        },
        {
          heading: "Asset groups",
          html: htmlTable(groups, [
            ["Group", (r) => `<b>${esc(r.name)}</b>`],
            [
              "Root domains",
              (r) =>
                esc((r.root_domains || []).map((x: any) => x.value).join(", ")),
            ],
            ["Assets", (r) => esc(r.asset_count)],
            ["Live", (r) => esc(r.live_count)],
            ["Findings", (r) => esc(r.findings_count)],
            ["Last scan", (r) => esc(dateShort(r.last_scanned_at))],
          ]),
        },
        {
          heading: "Recent findings",
          html: htmlTable(findings.slice(0, 40), [
            ["Severity", (r) => sevPill(r.severity)],
            ["Finding", (r) => esc(r.title)],
            ["Asset", (r) => esc(r.asset)],
            ["Category", (r) => esc(displayType(r.category))],
            ["Status", (r) => esc(displayType(r.status))],
          ]),
        },
      ],
    );
    return [
      "Executive Security Summary",
      "pdf",
      vulns.length + findings.length,
    ];
  };
  const vulnReport =
    (format: "csv" | "json" | "pdf") =>
    async (): Promise<[string, string, number]> => {
      const rows = await api<any[]>("/api/v1/vulnerabilities");
      exportVulnerabilities(rows, format);
      return ["Vulnerability Report", format, rows.length];
    };
  const assetReport =
    (format: "csv" | "pdf") => async (): Promise<[string, string, number]> => {
      const rows = await api<any[]>("/api/v1/assets");
      const tech = (r: any) =>
        (r.technologies || [])
          .map((t: any) => `${t.product}${t.version ? " " + t.version : ""}`)
          .join(", ");
      const ports = (r: any) =>
        (r.services || []).map((s: any) => `${s.port}/${s.protocol}`).join(" ");
      if (format === "csv")
        downloadBlob(
          `adr-asset-inventory-${stamp()}.csv`,
          toCsv(rows, [
            { key: "value", label: "Hostname" },
            { key: "asset_type", label: "Type" },
            { key: "status", label: "Status" },
            { key: "http_status", label: "HTTP" },
            { key: "ip_address", label: "IP" },
            { key: "title", label: "Title" },
            { key: "ports", label: "Ports", value: ports },
            { key: "tech", label: "Technologies", value: tech },
            {
              key: "missing",
              label: "Missing security headers",
              value: (r) => (r.missing_http_security_headers || []).join(" "),
            },
            { key: "vulnerability_count", label: "Open findings" },
            { key: "last_seen", label: "Last seen" },
          ]),
          "text/csv;charset=utf-8",
        );
      else
        openPrintReport(
          "Asset & Technology Inventory",
          "Hostnames, services and fingerprinted technology stack",
          [
            ["Assets", rows.length],
            ["Live", rows.filter((r) => r.status === "http_live").length],
            [
              "With technologies",
              rows.filter((r) => (r.technologies || []).length).length,
            ],
            [
              "Open findings",
              rows.reduce((n, r) => n + (r.vulnerability_count || 0), 0),
            ],
          ],
          [
            {
              heading: "Inventory",
              html: htmlTable(rows, [
                ["Hostname", (r) => `<b>${esc(r.value)}</b>`],
                ["Status", (r) => esc(displayType(r.status))],
                ["HTTP", (r) => esc(r.http_status)],
                ["IP", (r) => esc(r.ip_address)],
                ["Ports", (r) => esc(ports(r))],
                ["Technology", (r) => esc(tech(r))],
                ["Findings", (r) => esc(r.vulnerability_count)],
              ]),
            },
          ],
        );
      return ["Asset & Technology Inventory", format, rows.length];
    };
  const findingsCsv = async (): Promise<[string, string, number]> => {
    const rows = await api<any[]>("/api/v1/findings");
    downloadBlob(
      `adr-findings-${stamp()}.csv`,
      toCsv(rows, [
        { key: "severity", label: "Severity" },
        { key: "title", label: "Title" },
        { key: "asset", label: "Asset" },
        { key: "category", label: "Category" },
        { key: "source", label: "Source" },
        { key: "confidence", label: "Confidence" },
        { key: "status", label: "Status" },
        { key: "first_seen", label: "First seen" },
        { key: "last_seen", label: "Last seen" },
      ]),
      "text/csv;charset=utf-8",
    );
    return ["Findings Register", "csv", rows.length];
  };
  const intelJson = async (): Promise<[string, string, number]> => {
    const [summary, matches] = await Promise.all([
      api<any>("/api/v1/threat-hunt/summary"),
      api<any[]>("/api/v1/threat-hunt/matches"),
    ]);
    downloadBlob(
      `adr-threat-hunt-${stamp()}.json`,
      JSON.stringify(
        {
          generated_at: new Date().toISOString(),
          summary,
          asset_matches: matches,
        },
        null,
        2,
      ),
      "application/json",
    );
    return ["Threat Hunt Intelligence", "json", matches.length];
  };
  const cards: {
    key: string;
    title: string;
    detail: string;
    icon: any;
    actions: [string, () => Promise<[string, string, number]>][];
  }[] = [
    {
      key: "exec",
      title: "Executive Security Summary",
      detail:
        "Posture KPIs, severity breakdown, top prioritized CVEs and asset groups — board-ready PDF.",
      icon: FileText,
      actions: [["PDF", executive]],
    },
    {
      key: "vuln",
      title: "Vulnerability Report",
      detail:
        "Every scanner detection and technology-correlated CVE with CVSS, EPSS, KEV and evidence.",
      icon: ShieldAlert,
      actions: [
        ["PDF", vulnReport("pdf")],
        ["CSV", vulnReport("csv")],
        ["JSON", vulnReport("json")],
      ],
    },
    {
      key: "asset",
      title: "Asset & Technology Inventory",
      detail:
        "Hostnames, IPs, open ports, technology stack and missing security headers.",
      icon: Layers3,
      actions: [
        ["PDF", assetReport("pdf")],
        ["CSV", assetReport("csv")],
      ],
    },
    {
      key: "find",
      title: "Findings Register",
      detail:
        "Full register of findings across categories with status for remediation tracking.",
      icon: ListChecks,
      actions: [["CSV", findingsCsv]],
    },
    {
      key: "intel",
      title: "Threat Hunt Intelligence",
      detail:
        "Catalogue coverage and every asset ↔ CVE correlation match as machine-readable JSON.",
      icon: Target,
      actions: [["JSON", intelJson]],
    },
  ];
  return (
    <>
      <PageHeader
        title="Reports"
        subtitle="Generate and export executive, technical and inventory reports from recorded ASM evidence"
      />
      <div className="report-grid">
        {cards.map((c) => {
          const Icon = c.icon;
          return (
            <div className="report-card" key={c.key}>
              <div className="report-card-icon">
                <Icon size={18} />
              </div>
              <h3>{c.title}</h3>
              <p>{c.detail}</p>
              <div className="report-card-actions">
                {c.actions.map(([fmt, fn]) => (
                  <button
                    key={fmt}
                    className={cn(
                      "button button-sm",
                      fmt === "PDF" ? "button-primary" : "button-outline",
                    )}
                    disabled={!!busy}
                    onClick={() => run(`${c.key}-${fmt}`, fn)}
                  >
                    <Download size={12} />{" "}
                    {busy === `${c.key}-${fmt}` ? "Generating…" : fmt}
                  </button>
                ))}
              </div>
            </div>
          );
        })}
      </div>
      <section className="panel table-panel">
        <div className="panel-heading">
          <div>
            <h3>Report History</h3>
            <p>
              Reports generated from this browser. PDF reports open a print view
              — choose “Save as PDF”.
            </p>
          </div>
          <div className="report-actions">
            <span className="panel-total">{history.length} REPORTS</span>
            {history.length > 0 && (
              <button
                className="button button-quiet button-sm"
                onClick={() => {
                  try {
                    localStorage.removeItem(HISTORY_KEY);
                  } catch {
                    /* ignore */
                  }
                  setHistory([]);
                }}
              >
                Clear
              </button>
            )}
          </div>
        </div>
        <DataTable
          rows={history}
          columns={[
            {
              key: "name",
              label: "Report",
              render: (r) => <strong className="table-strong">{r.name}</strong>,
            },
            {
              key: "format",
              label: "Format",
              render: (r) => (
                <span className="code-chip">{r.format.toUpperCase()}</span>
              ),
            },
            { key: "records", label: "Records" },
            {
              key: "created_at",
              label: "Generated",
              render: (r) => dateShort(r.created_at),
            },
          ]}
          emptyTitle="No reports generated yet"
          emptyDetail="Pick a report above to generate your first export."
        />
      </section>
    </>
  );
}

/* ------------------------------------------------- Services per host */
export function ServicesByHost({
  assets,
  onOpenAsset,
}: {
  assets: any[];
  onOpenAsset: (id: number) => void;
}) {
  const [q, setQ] = useState("");
  const [filter, setFilter] = useState("all");
  const [open, setOpen] = useState<Record<number, boolean>>({});
  const hosts = assets
    .filter((a) => a.asset_type !== "root_domain" || (a.services || []).length)
    .map((a) => ({
      ...a,
      svc: [...(a.services || [])].sort((x: any, y: any) => x.port - y.port),
    }))
    .filter((a) =>
      `${a.value} ${a.ip_address || ""} ${a.svc.map((s: any) => `${s.port} ${s.service_name} ${s.product} ${s.version}`).join(" ")}`
        .toLowerCase()
        .includes(q.toLowerCase()),
    )
    .filter(
      (a) =>
        filter === "all" ||
        (filter === "open"
          ? a.svc.length > 0
          : filter === "none"
            ? a.svc.length === 0 && a.ip_address
            : !a.ip_address),
    )
    .sort(
      (a, b) => b.svc.length - a.svc.length || a.value.localeCompare(b.value),
    );
  const totalPorts = hosts.reduce((n, h) => n + h.svc.length, 0);
  const allOpen = hosts.length > 0 && hosts.every((h) => open[h.id]);
  return (
    <section className="panel table-panel">
      <div className="panel-heading">
        <div>
          <h3>Services per Host</h3>
          <p>
            Every subdomain with its open ports and service versions (Nmap
            default TCP ports). Click a host to see the full service list.
          </p>
        </div>
        <div className="report-actions">
          <span className="panel-total">
            {hosts.length} HOSTS · {totalPorts} OPEN PORTS
          </span>
          <button
            className="button button-quiet button-sm"
            onClick={() =>
              setOpen(
                allOpen
                  ? {}
                  : Object.fromEntries(hosts.map((h) => [h.id, true])),
              )
            }
          >
            {allOpen ? "Collapse all" : "Expand all"}
          </button>
        </div>
      </div>
      <div className="toolbar inline-toolbar group-filter-bar">
        <div className="search-box">
          <Search size={14} />
          <input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Search hostname, IP, port, service or version"
          />
        </div>
        <select
          className="filter-select"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
        >
          <option value="all">All hosts</option>
          <option value="open">Open services found</option>
          <option value="none">No open services</option>
          <option value="unresolved">No resolved IP</option>
        </select>
      </div>
      {!hosts.length ? (
        <EmptyState
          title="No hosts match"
          detail="Run a Full Scan to enumerate services on authorized subdomains."
        />
      ) : (
        <div className="tech-rows">
          {hosts.map((h) => {
            const isOpen = !!open[h.id];
            return (
              <div className={cn("tech-row", isOpen && "open")} key={h.id}>
                <button
                  className="tech-row-head svc-row-head"
                  onClick={() => setOpen((o) => ({ ...o, [h.id]: !o[h.id] }))}
                  aria-expanded={isOpen}
                >
                  <span className="tech-row-host mono" title={h.value}>
                    {h.value}
                  </span>
                  <span className="mono muted-text svc-ip">
                    {h.ip_address || "not resolved"}
                  </span>
                  <span className="port-chips">
                    {h.svc.slice(0, 12).map((s: any) => (
                      <span
                        className="port-chip"
                        key={`${s.port}/${s.protocol}`}
                        title={`${s.service_name} ${s.product || ""} ${s.version || ""}`}
                      >
                        {s.port}
                        <em>{s.product || s.service_name}</em>
                      </span>
                    ))}
                    {h.svc.length > 12 && (
                      <span className="port-chip more">
                        +{h.svc.length - 12}
                      </span>
                    )}
                    {!h.svc.length && (
                      <span className="muted-text">
                        {h.ip_address
                          ? "no open service evidence"
                          : "not eligible for Nmap (no IP)"}
                      </span>
                    )}
                  </span>
                  <span className="tech-count">{h.svc.length}</span>
                  <ChevronDown size={14} className="tech-row-chevron" />
                </button>
                {isOpen && (
                  <div className="tech-row-body">
                    <div className="tech-row-meta">
                      <span>
                        <Globe2 size={12} /> HTTP{" "}
                        <HttpStatus value={h.http_status} />
                      </span>
                      <span>
                        Status <Badge value={h.status} kind="status" />
                      </span>
                      <span>Last seen {timeAgo(h.last_seen)}</span>
                      <button
                        className="text-link"
                        onClick={() => onOpenAsset(h.id)}
                      >
                        Open host details <ChevronRight size={12} />
                      </button>
                    </div>
                    {h.svc.length ? (
                      <table className="tech-detail-table">
                        <thead>
                          <tr>
                            <th>Port</th>
                            <th>Service</th>
                            <th>Product</th>
                            <th>Version</th>
                            <th>Observed</th>
                          </tr>
                        </thead>
                        <tbody>
                          {h.svc.map((s: any) => (
                            <tr key={`${s.port}/${s.protocol}`}>
                              <td>
                                <span className="code-chip">
                                  {s.port}/{s.protocol}
                                </span>
                              </td>
                              <td>{s.service_name || "—"}</td>
                              <td>
                                {s.product ? (
                                  <span className="tech-chip static">
                                    <TechIcon product={s.product} />
                                    <span>{s.product}</span>
                                  </span>
                                ) : (
                                  "—"
                                )}
                              </td>
                              <td className="mono">{s.version || "—"}</td>
                              <td className="muted-text">
                                {s.observed_at ? dateShort(s.observed_at) : "—"}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    ) : (
                      <div className="obs-none">
                        No open service records for this host.
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}
