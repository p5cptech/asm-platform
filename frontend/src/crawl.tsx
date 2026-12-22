import { useState } from "react";
import { Radar, RefreshCw, ExternalLink, Search } from "lucide-react";
import { api } from "./api";
import { EmptyState, PageHeader } from "./ui";

export function CrawlPage({
  role,
  notify,
  groups,
}: {
  role: string;
  notify: (s: string, type?: "success" | "error") => void;
  groups: any[];
}) {
  const canWrite = ["admin", "analyst", "network_operator"].includes(role);
  const [groupId, setGroupId] = useState("");
  const [target, setTarget] = useState("");
  const [depth, setDepth] = useState(3);
  const [duration, setDuration] = useState(60);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<any>(null);
  const [filter, setFilter] = useState("");

  const run = async () => {
    if (!groupId) {
      notify("Select an asset group first", "error");
      return;
    }
    setBusy(true);
    setResult(null);
    try {
      const res = await api<any>("/api/v1/crawl", {
        method: "POST",
        body: JSON.stringify({
          group_id: Number(groupId),
          target: target.trim(),
          depth,
          duration_seconds: duration,
        }),
      });
      setResult(res);
      notify(
        `Crawl done · ${res.total} URLs found · ${res.stored} new saved to inventory`,
      );
    } catch (e: any) {
      notify(e.message || "Crawl failed", "error");
    } finally {
      setBusy(false);
    }
  };

  const urls: string[] = result?.urls || [];
  const shown = filter
    ? urls.filter((u) => u.toLowerCase().includes(filter.toLowerCase()))
    : urls;

  return (
    <div className="page">
      <PageHeader
        title="Web Crawler"
        subtitle="On-demand Katana crawl of an authorized target — discovers pages, JavaScript endpoints and sitemap links, and feeds them into the URL inventory."
        right={<Radar size={20} />}
      />

      <div className="panel crawl-form">
        <div className="crawl-grid">
          <label>
            Asset group
            <select value={groupId} onChange={(e) => setGroupId(e.target.value)}>
              <option value="">Select group…</option>
              {groups.map((g) => (
                <option key={g.id} value={g.id}>
                  {g.name}
                </option>
              ))}
            </select>
          </label>
          <label>
            Target <span className="muted">(optional — defaults to group root)</span>
            <input
              value={target}
              placeholder="adr-group.com or https://adr-group.com"
              onChange={(e) => setTarget(e.target.value)}
            />
          </label>
          <label>
            Crawl depth
            <select value={depth} onChange={(e) => setDepth(Number(e.target.value))}>
              {[1, 2, 3, 4, 5, 6].map((d) => (
                <option key={d} value={d}>
                  {d}
                </option>
              ))}
            </select>
          </label>
          <label>
            Max duration
            <select
              value={duration}
              onChange={(e) => setDuration(Number(e.target.value))}
            >
              <option value={30}>30 seconds</option>
              <option value={60}>1 minute</option>
              <option value={120}>2 minutes</option>
              <option value={180}>3 minutes</option>
              <option value={300}>5 minutes</option>
            </select>
          </label>
        </div>
        <div className="crawl-actions">
          <button
            className="button button-primary"
            onClick={run}
            disabled={busy || !canWrite}
            title={canWrite ? "" : "Requires Analyst, Network Operator or Admin"}
          >
            {busy ? <RefreshCw size={14} className="spin" /> : <Search size={14} />}
            {busy ? "Crawling…" : "Crawl"}
          </button>
          {!canWrite && (
            <span className="muted">Read-only role — crawling disabled</span>
          )}
        </div>
      </div>

      {result && (
        <div className="panel crawl-results">
          <div className="crawl-summary">
            <div>
              <b>{result.total}</b> URLs discovered
            </div>
            <div>
              <b>{result.in_scope}</b> in scope
            </div>
            <div>
              <span className="sev-mini low">{result.stored} new saved</span>
            </div>
            <div className="muted">target: {result.target}</div>
            <input
              className="crawl-filter"
              placeholder="Filter URLs…"
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
            />
          </div>
          {shown.length ? (
            <ul className="crawl-list">
              {shown.map((u) => (
                <li key={u}>
                  <a href={u} target="_blank" rel="noreferrer">
                    {u} <ExternalLink size={11} />
                  </a>
                </li>
              ))}
            </ul>
          ) : (
            <EmptyState title="No URLs match the filter" detail="Try a different search term." />
          )}
        </div>
      )}

      {!result && !busy && (
        <EmptyState
          title="No crawl yet"
          detail="Pick an authorized asset group and run a crawl to discover URLs."
        />
      )}
    </div>
  );
}
