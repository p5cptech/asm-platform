import { useEffect, useState } from "react";
import {
  FileText,
  Plus,
  Trash2,
  Download,
  RefreshCw,
  Wand2,
  Image as ImageIcon,
  ShieldCheck,
  ClipboardList,
} from "lucide-react";
import { api, apiBlob } from "./api";
import { Badge, EmptyState, PageHeader, dateShort } from "./ui";

const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const METHODOLOGIES = ["OWASP", "PTES", "NIST SP 800-115", "OSSTMM"];

const emptyFinding = () => ({
  title: "",
  severity: "medium",
  cvss: "",
  asset: "",
  cwe: "",
  status: "Open",
  description: "",
  impact: "",
  steps: "",
  recommendation: "",
  references: "",
  poc_images: [] as string[],
});

function readFileAsDataURL(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => resolve(String(r.result));
    r.onerror = reject;
    r.readAsDataURL(file);
  });
}

export function VaptPage({
  role,
  notify,
  groups,
}: {
  role: string;
  notify: (s: string, type?: "success" | "error") => void;
  groups: any[];
}) {
  const canWrite = ["admin", "analyst", "network_operator"].includes(role);
  const [meta, setMeta] = useState<any>({
    client: "",
    project: "",
    version: "1.0",
    prepared_by: "",
    classification: "Confidential",
    report_date: new Date().toISOString().slice(0, 10),
    test_start: "",
    test_end: "",
    methodology: ["OWASP"],
  });
  const [scope, setScope] = useState<any>({ in_scope: "", out_scope: "" });
  const [execSummary, setExecSummary] = useState("");
  const [conclusion, setConclusion] = useState("");
  const [tools, setTools] = useState("");
  const [disclaimer, setDisclaimer] = useState("");
  const [findings, setFindings] = useState<any[]>([]);
  const [templates, setTemplates] = useState<any[]>([]);
  const [history, setHistory] = useState<any[]>([]);
  const [prefillGroup, setPrefillGroup] = useState("");
  const [linkedGroup, setLinkedGroup] = useState<{ id: number; name: string } | null>(null);
  const [busy, setBusy] = useState(false);

  const loadHistory = async () => {
    try {
      setHistory(await api<any[]>("/api/v1/vapt/reports"));
    } catch (e: any) {
      notify(e.message, "error");
    }
  };
  useEffect(() => {
    loadHistory();
    api<any>("/api/v1/vapt/templates")
      .then((r) => setTemplates(r.templates || []))
      .catch(() => {});
  }, []);

  const setF = (i: number, patch: any) =>
    setFindings((fs) => fs.map((f, idx) => (idx === i ? { ...f, ...patch } : f)));
  const removeF = (i: number) =>
    setFindings((fs) => fs.filter((_, idx) => idx !== i));
  const addPoc = async (i: number, files: FileList | null) => {
    if (!files) return;
    const urls: string[] = [];
    for (const f of Array.from(files).slice(0, 10)) {
      try {
        urls.push(await readFileAsDataURL(f));
      } catch {
        /* skip */
      }
    }
    setFindings((fs) =>
      fs.map((f, idx) =>
        idx === i ? { ...f, poc_images: [...f.poc_images, ...urls].slice(0, 10) } : f,
      ),
    );
  };

  const importFromGroup = async () => {
    if (!prefillGroup) return;
    try {
      const r = await api<any>(`/api/v1/vapt/prefill?group_id=${prefillGroup}`);
      if (!r.findings?.length) {
        notify("No open findings in that group", "error");
        return;
      }
      setFindings((fs) => [...fs, ...r.findings]);
      const g = groups.find((x) => String(x.id) === prefillGroup);
      if (g) {
        setLinkedGroup({ id: g.id, name: g.name });
        if (!meta.client) setMeta((m: any) => ({ ...m, client: g.name }));
      }
      notify(`Imported ${r.findings.length} findings`);
    } catch (e: any) {
      notify(e.message, "error");
    }
  };
  const addTemplate = (t: any) => {
    setFindings((fs) => [
      ...fs,
      {
        ...emptyFinding(),
        title: t.title || "",
        severity: (t.severity || "medium").toLowerCase(),
        cvss: t.cvss || "",
        cwe: t.cwe || "",
        status: t.status || "Open",
        description: t.description || "",
        impact: t.impact || "",
        steps: t.steps || "",
        recommendation: t.recommendation || "",
        references: t.references || "",
      },
    ]);
  };

  const generate = async () => {
    if (!meta.client.trim() && !findings.length) {
      notify("Add a client name or at least one finding", "error");
      return;
    }
    setBusy(true);
    try {
      const res = await api<any>("/api/v1/vapt/generate", {
        method: "POST",
        body: JSON.stringify({
          title: meta.client ? `${meta.client} VAPT Report` : "VAPT Report",
          meta,
          scope,
          exec_summary: execSummary,
          findings,
          conclusion,
          tools_used: tools,
          disclaimer,
          group_id: linkedGroup?.id ?? null,
          group_name: linkedGroup?.name ?? "",
        }),
      });
      notify(`Report generated · ${res.finding_count} findings`);
      await download(res.id, res.filename);
      loadHistory();
    } catch (e: any) {
      notify(e.message, "error");
    } finally {
      setBusy(false);
    }
  };

  const createWorkItems = async () => {
    if (!findings.length) return;
    try {
      const res = await api<any>("/api/v1/vapt/workitems", {
        method: "POST",
        body: JSON.stringify({ group_id: linkedGroup?.id ?? null, findings }),
      });
      notify(
        res.created
          ? `Created ${res.created} work items (${res.keys.join(", ")})`
          : "No new work items (already linked)",
      );
    } catch (e: any) {
      notify(e.message, "error");
    }
  };

  const download = async (id: number, filename: string) => {
    try {
      const { blob } = await apiBlob(`/api/v1/vapt/reports/${id}/download`);
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename || "VAPT_Report.pdf";
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (e: any) {
      notify(e.message, "error");
    }
  };

  const toggleMethod = (m: string) =>
    setMeta((meta: any) => ({
      ...meta,
      methodology: meta.methodology.includes(m)
        ? meta.methodology.filter((x: string) => x !== m)
        : [...meta.methodology, m],
    }));

  return (
    <>
      <PageHeader
        title="VAPT Report"
        subtitle="Compose a professional VAPT PDF (ADR branded) from your findings — import, add PoC screenshots, generate and download"
        right={
          <>
            {canWrite && (
              <button
                className="button button-primary"
                disabled={busy}
                onClick={generate}
              >
                <FileText size={14} className={busy ? "spin" : ""} />{" "}
                {busy ? "Generating…" : "Generate PDF"}
              </button>
            )}
            <button className="button button-quiet" onClick={loadHistory}>
              <RefreshCw size={14} /> Refresh
            </button>
          </>
        }
      />

      {!canWrite && (
        <p className="muted-text">
          Your role is read-only — you can download existing reports below.
        </p>
      )}

      {canWrite && (
        <>
          <section className="panel vapt-section">
            <div className="panel-heading">
              <h3>Report information</h3>
            </div>
            <div className="vapt-grid">
              <label>
                Client
                <input
                  value={meta.client}
                  onChange={(e) => setMeta({ ...meta, client: e.target.value })}
                />
              </label>
              <label>
                Project
                <input
                  value={meta.project}
                  onChange={(e) => setMeta({ ...meta, project: e.target.value })}
                />
              </label>
              <label>
                Version
                <input
                  value={meta.version}
                  onChange={(e) => setMeta({ ...meta, version: e.target.value })}
                />
              </label>
              <label>
                Prepared by
                <input
                  value={meta.prepared_by}
                  onChange={(e) =>
                    setMeta({ ...meta, prepared_by: e.target.value })
                  }
                />
              </label>
              <label>
                Report date
                <input
                  type="date"
                  value={meta.report_date}
                  onChange={(e) =>
                    setMeta({ ...meta, report_date: e.target.value })
                  }
                />
              </label>
              <label>
                Classification
                <select
                  value={meta.classification}
                  onChange={(e) =>
                    setMeta({ ...meta, classification: e.target.value })
                  }
                >
                  {["Confidential", "Internal", "Public", "Restricted"].map(
                    (c) => (
                      <option key={c}>{c}</option>
                    ),
                  )}
                </select>
              </label>
              <label>
                Test start
                <input
                  type="date"
                  value={meta.test_start}
                  onChange={(e) =>
                    setMeta({ ...meta, test_start: e.target.value })
                  }
                />
              </label>
              <label>
                Test end
                <input
                  type="date"
                  value={meta.test_end}
                  onChange={(e) => setMeta({ ...meta, test_end: e.target.value })}
                />
              </label>
            </div>
            <div className="vapt-methods">
              <span>Methodology:</span>
              {METHODOLOGIES.map((m) => (
                <label key={m} className="check-inline">
                  <input
                    type="checkbox"
                    checked={meta.methodology.includes(m)}
                    onChange={() => toggleMethod(m)}
                  />
                  {m}
                </label>
              ))}
            </div>
          </section>

          <section className="panel vapt-section">
            <div className="panel-heading">
              <h3>Executive summary & scope</h3>
            </div>
            <label className="block-label">
              Executive summary
              <textarea
                rows={3}
                value={execSummary}
                onChange={(e) => setExecSummary(e.target.value)}
              />
            </label>
            <div className="vapt-grid two">
              <label>
                In scope
                <textarea
                  rows={2}
                  value={scope.in_scope}
                  onChange={(e) =>
                    setScope({ ...scope, in_scope: e.target.value })
                  }
                />
              </label>
              <label>
                Out of scope
                <textarea
                  rows={2}
                  value={scope.out_scope}
                  onChange={(e) =>
                    setScope({ ...scope, out_scope: e.target.value })
                  }
                />
              </label>
            </div>
          </section>

          <section className="panel vapt-section">
            <div className="panel-heading">
              <div>
                <h3>Findings ({findings.length})</h3>
                <p>Import from an asset group, add from a template, or add manually.</p>
              </div>
            </div>
            <div className="vapt-import">
              <select
                className="filter-select"
                value={prefillGroup}
                onChange={(e) => setPrefillGroup(e.target.value)}
              >
                <option value="">Import from asset group…</option>
                {groups.map((g) => (
                  <option key={g.id} value={g.id}>
                    {g.name}
                  </option>
                ))}
              </select>
              <button
                className="button button-quiet button-sm"
                disabled={!prefillGroup}
                onClick={importFromGroup}
              >
                <Wand2 size={13} /> Import findings
              </button>
              {templates.length > 0 && (
                <select
                  className="filter-select"
                  value=""
                  onChange={(e) => {
                    const t = templates[Number(e.target.value)];
                    if (t) addTemplate(t);
                  }}
                >
                  <option value="">Add from template…</option>
                  {templates.map((t, i) => (
                    <option key={i} value={i}>
                      {t.title}
                    </option>
                  ))}
                </select>
              )}
              <button
                className="button button-quiet button-sm"
                onClick={() => setFindings((fs) => [...fs, emptyFinding()])}
              >
                <Plus size={13} /> Add finding
              </button>
              {findings.length > 0 && (
                <button
                  className="button button-quiet button-sm"
                  onClick={createWorkItems}
                  title="Create internal work items on the Projects board"
                >
                  <ClipboardList size={13} /> Create work items
                </button>
              )}
            </div>

            {!findings.length ? (
              <EmptyState
                title="No findings added"
                detail="Import from a group or add a finding to include it in the report."
                icon={ShieldCheck}
              />
            ) : (
              <div className="vapt-findings">
                {findings.map((f, i) => (
                  <div className="vapt-finding" key={i}>
                    <div className="vapt-finding-head">
                      <Badge value={f.severity} kind="severity" />
                      <input
                        className="vapt-f-title"
                        placeholder="Finding title"
                        value={f.title}
                        onChange={(e) => setF(i, { title: e.target.value })}
                      />
                      <button
                        className="button button-quiet button-sm danger"
                        onClick={() => removeF(i)}
                      >
                        <Trash2 size={13} />
                      </button>
                    </div>
                    <div className="vapt-grid four">
                      <label>
                        Severity
                        <select
                          value={f.severity}
                          onChange={(e) => setF(i, { severity: e.target.value })}
                        >
                          {SEVERITIES.map((s) => (
                            <option key={s} value={s}>
                              {s}
                            </option>
                          ))}
                        </select>
                      </label>
                      <label>
                        CVSS
                        <input
                          value={f.cvss}
                          onChange={(e) => setF(i, { cvss: e.target.value })}
                        />
                      </label>
                      <label>
                        CWE / CVE
                        <input
                          value={f.cwe}
                          onChange={(e) => setF(i, { cwe: e.target.value })}
                        />
                      </label>
                      <label>
                        Status
                        <input
                          value={f.status}
                          onChange={(e) => setF(i, { status: e.target.value })}
                        />
                      </label>
                    </div>
                    <label className="block-label">
                      Affected asset
                      <input
                        value={f.asset}
                        onChange={(e) => setF(i, { asset: e.target.value })}
                      />
                    </label>
                    <div className="vapt-grid two">
                      <label>
                        Description
                        <textarea
                          rows={2}
                          value={f.description}
                          onChange={(e) =>
                            setF(i, { description: e.target.value })
                          }
                        />
                      </label>
                      <label>
                        Impact
                        <textarea
                          rows={2}
                          value={f.impact}
                          onChange={(e) => setF(i, { impact: e.target.value })}
                        />
                      </label>
                      <label>
                        Steps to reproduce
                        <textarea
                          rows={2}
                          value={f.steps}
                          onChange={(e) => setF(i, { steps: e.target.value })}
                        />
                      </label>
                      <label>
                        Recommendation
                        <textarea
                          rows={2}
                          value={f.recommendation}
                          onChange={(e) =>
                            setF(i, { recommendation: e.target.value })
                          }
                        />
                      </label>
                    </div>
                    <div className="vapt-poc">
                      <label className="button button-quiet button-sm">
                        <ImageIcon size={13} /> Add PoC screenshot
                        <input
                          type="file"
                          accept="image/*"
                          multiple
                          hidden
                          onChange={(e) => addPoc(i, e.target.files)}
                        />
                      </label>
                      {f.poc_images.length > 0 && (
                        <div className="vapt-poc-thumbs">
                          {f.poc_images.map((src: string, j: number) => (
                            <div className="vapt-thumb" key={j}>
                              <img src={src} alt={`PoC ${j + 1}`} />
                              <button
                                onClick={() =>
                                  setF(i, {
                                    poc_images: f.poc_images.filter(
                                      (_: string, k: number) => k !== j,
                                    ),
                                  })
                                }
                              >
                                ×
                              </button>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>

          <section className="panel vapt-section">
            <div className="panel-heading">
              <h3>Conclusion & appendix</h3>
            </div>
            <label className="block-label">
              Conclusion
              <textarea
                rows={2}
                value={conclusion}
                onChange={(e) => setConclusion(e.target.value)}
              />
            </label>
            <div className="vapt-grid two">
              <label>
                Tools used
                <textarea
                  rows={2}
                  value={tools}
                  onChange={(e) => setTools(e.target.value)}
                />
              </label>
              <label>
                Disclaimer
                <textarea
                  rows={2}
                  value={disclaimer}
                  onChange={(e) => setDisclaimer(e.target.value)}
                />
              </label>
            </div>
          </section>
        </>
      )}

      <section className="panel vapt-section">
        <div className="panel-heading">
          <h3>Report history</h3>
        </div>
        {!history.length ? (
          <EmptyState
            title="No reports generated yet"
            detail="Generated VAPT PDFs appear here for re-download."
            icon={FileText}
          />
        ) : (
          <div className="vapt-history">
            {history.map((r) => (
              <div className="vapt-hist-row" key={r.id}>
                <div className="vapt-hist-main">
                  <strong>{r.title}</strong>
                  <small>
                    {r.client} · {r.finding_count} findings · {r.classification} ·{" "}
                    {dateShort(r.created_at)} · {r.created_by}
                    {r.group_name ? ` · group: ${r.group_name}` : ""}
                  </small>
                </div>
                <div className="vapt-hist-sev">
                  {Object.entries(r.severity_summary || {}).map(([k, v]) => (
                    <span key={k} className={`sev-mini ${k}`}>
                      {k[0].toUpperCase()}
                      {String(v)}
                    </span>
                  ))}
                </div>
                <button
                  className="button button-quiet button-sm"
                  onClick={() => download(r.id, r.filename)}
                >
                  <Download size={13} /> PDF
                </button>
              </div>
            ))}
          </div>
        )}
      </section>
    </>
  );
}
