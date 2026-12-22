import { useEffect, useState } from "react";
import {
  LayoutDashboard,
  Columns3,
  List as ListIcon,
  FileText,
  CalendarRange,
  BarChart3,
  Plus,
  RefreshCw,
  Trash2,
  Bug,
  Zap,
  CheckSquare,
  AlertTriangle,
  Link2,
  Clock,
  ArrowRightLeft,
  ClipboardList,
} from "lucide-react";
import { api } from "./api";
import {
  cn,
  Badge,
  DataTable,
  EmptyState,
  Modal,
  PageHeader,
  dateShort,
  displayType,
  timeAgo,
} from "./ui";

const STATUSES = [
  { key: "todo", label: "To Do", color: "#3b82f6" },
  { key: "in_progress", label: "In Progress", color: "#f59e0b" },
  { key: "in_review", label: "In Review", color: "#a855f7" },
  { key: "done", label: "Done", color: "#22c55e" },
];
const STATUS_COLOR: Record<string, string> = Object.fromEntries(
  STATUSES.map((s) => [s.key, s.color]),
);
const TYPES = ["task", "bug", "vuln", "incident"];
const TYPE_COLOR: Record<string, string> = {
  task: "#3b82f6",
  bug: "#ef4444",
  vuln: "#d97706",
  incident: "#a855f7",
};
const PRIORITIES = ["critical", "high", "medium", "low"];
const PRIORITY_COLOR: Record<string, string> = {
  critical: "#dc2626",
  high: "#ea580c",
  medium: "#ca8a04",
  low: "#64748b",
};

const FORM_TEMPLATES = [
  {
    key: "task",
    label: "Task",
    icon: CheckSquare,
    item_type: "task",
    priority: "medium",
    description:
      "## Objective\n\n## Acceptance criteria\n- [ ] \n\n## Notes\n",
  },
  {
    key: "bug",
    label: "Bug report",
    icon: Bug,
    item_type: "bug",
    priority: "high",
    description:
      "## Summary\n\n## Steps to reproduce\n1. \n\n## Expected vs actual\n\n## Environment\n",
  },
  {
    key: "vuln",
    label: "Vulnerability",
    icon: Zap,
    item_type: "vuln",
    priority: "high",
    description:
      "## Vulnerability\n\n## Affected asset / service\n\n## Severity & CVSS\n\n## Remediation\n",
  },
  {
    key: "incident",
    label: "Incident report",
    icon: AlertTriangle,
    item_type: "incident",
    priority: "critical",
    description:
      "## Incident summary\n\n## Impact\n\n## Timeline\n\n## Containment & recovery\n",
  },
  {
    key: "change",
    label: "Change request",
    icon: ArrowRightLeft,
    item_type: "task",
    priority: "medium",
    description:
      "## Change description\n\n## Reason\n\n## Rollback plan\n\n## Approvers\n",
  },
];

function typeIcon(t: string) {
  if (t === "bug") return <Bug size={13} className="wi-type bug" />;
  if (t === "vuln") return <Zap size={13} className="wi-type vuln" />;
  if (t === "incident")
    return <AlertTriangle size={13} className="wi-type incident" />;
  return <CheckSquare size={13} className="wi-type task" />;
}

const CAN = (role: string) =>
  ["admin", "analyst", "network_operator"].includes(role);

const withinDays = (iso: string | null, days: number) => {
  if (!iso) return false;
  const t = new Date(iso).getTime();
  const now = Date.now();
  return t >= now - days * 864e5 && t <= now;
};
const dueWithin = (iso: string | null, days: number) => {
  if (!iso) return false;
  const t = new Date(iso).getTime();
  const now = Date.now();
  return t >= now && t <= now + days * 864e5;
};

/* ---------- lightweight SVG charts ---------- */
function Donut({
  segments,
  total,
  caption,
}: {
  segments: { label: string; value: number; color: string }[];
  total: number;
  caption?: string;
}) {
  const r = 52;
  const C = 2 * Math.PI * r;
  let off = 0;
  const sum = segments.reduce((a, s) => a + s.value, 0) || 1;
  return (
    <div className="donut-wrap">
      <svg viewBox="0 0 140 140" className="donut">
        <circle cx="70" cy="70" r={r} className="donut-track" />
        {segments
          .filter((s) => s.value > 0)
          .map((s) => {
            const len = (s.value / sum) * C;
            const el = (
              <circle
                key={s.label}
                cx="70"
                cy="70"
                r={r}
                fill="none"
                stroke={s.color}
                strokeWidth="16"
                strokeDasharray={`${len} ${C - len}`}
                strokeDashoffset={-off}
                transform="rotate(-90 70 70)"
              />
            );
            off += len;
            return el;
          })}
        <text x="70" y="66" className="donut-num">
          {total}
        </text>
        <text x="70" y="84" className="donut-cap">
          {caption || "Total"}
        </text>
      </svg>
      <div className="donut-legend">
        {segments.map((s) => (
          <div key={s.label}>
            <i style={{ background: s.color }} />
            {s.label} <b>{s.value}</b>
          </div>
        ))}
      </div>
    </div>
  );
}

function MiniBars({
  bars,
}: {
  bars: { label: string; value: number }[];
}) {
  const max = Math.max(1, ...bars.map((b) => b.value));
  return (
    <div className="minibars">
      {bars.map((b) => (
        <div className="minibar" key={b.label}>
          <div className="minibar-track">
            <div
              className="minibar-fill"
              style={{ height: `${(b.value / max) * 100}%` }}
              title={`${b.label}: ${b.value}`}
            />
          </div>
          <span className="minibar-val">{b.value || ""}</span>
          <span className="minibar-label">{b.label}</span>
        </div>
      ))}
    </div>
  );
}

function segCounts(items: any[], field: string, palette: Record<string, string>, order: string[]) {
  const c: Record<string, number> = {};
  items.forEach((w) => {
    c[w[field]] = (c[w[field]] || 0) + 1;
  });
  return order
    .filter((k) => c[k])
    .map((k) => ({ label: displayType(k), value: c[k], color: palette[k] || "#64748b" }));
}

export function ProjectsPage({
  role,
  notify,
}: {
  role: string;
  notify: (s: string, type?: "success" | "error") => void;
}) {
  const [tab, setTab] = useState<
    "summary" | "list" | "board" | "forms" | "timeline" | "reports"
  >("summary");
  const [data, setData] = useState<any>(null);
  const [query, setQuery] = useState("");
  const [editing, setEditing] = useState<any>(null);
  const canWrite = CAN(role);

  const load = async () => {
    try {
      setData(await api<any>("/api/v1/workitems"));
    } catch (e: any) {
      notify(e.message, "error");
    }
  };
  useEffect(() => {
    load();
  }, []);

  const all: any[] = data?.items || [];
  const items = all.filter((w) =>
    `${w.key} ${w.title} ${w.assignee}`
      .toLowerCase()
      .includes(query.toLowerCase()),
  );
  const blank = {
    title: "",
    item_type: "task",
    status: "todo",
    priority: "medium",
    assignee: "",
    description: "",
    due_date: "",
  };

  const save = async () => {
    if (!editing?.title?.trim()) return;
    try {
      const payload = {
        title: editing.title,
        item_type: editing.item_type,
        status: editing.status,
        priority: editing.priority,
        assignee: editing.assignee,
        description: editing.description,
        due_date: editing.due_date || null,
      };
      if (editing.id)
        await api(`/api/v1/workitems/${editing.id}`, {
          method: "PATCH",
          body: JSON.stringify(payload),
        });
      else
        await api("/api/v1/workitems", {
          method: "POST",
          body: JSON.stringify(payload),
        });
      setEditing(null);
      notify("Work item saved");
      load();
    } catch (e: any) {
      notify(e.message, "error");
    }
  };
  const setStatus = async (w: any, status: string) => {
    try {
      await api(`/api/v1/workitems/${w.id}`, {
        method: "PATCH",
        body: JSON.stringify({ status }),
      });
      load();
    } catch (e: any) {
      notify(e.message, "error");
    }
  };
  const remove = async (id: number) => {
    try {
      await api(`/api/v1/workitems/${id}`, { method: "DELETE" });
      notify("Work item deleted");
      setEditing(null);
      load();
    } catch (e: any) {
      notify(e.message, "error");
    }
  };
  const openTemplate = (t: any) => {
    if (!canWrite) {
      notify("Creating work items requires Analyst/Operator/Admin role", "error");
      return;
    }
    setEditing({
      ...blank,
      item_type: t.item_type,
      priority: t.priority,
      description: t.description,
      title: "",
      _template: t.label,
    });
  };

  const TABS = [
    { key: "summary", label: "Summary", icon: LayoutDashboard },
    { key: "list", label: "List", icon: ListIcon },
    { key: "board", label: "Board", icon: Columns3 },
    { key: "forms", label: "Forms", icon: FileText },
    { key: "timeline", label: "Timeline", icon: CalendarRange },
    { key: "reports", label: "Reports", icon: BarChart3 },
  ] as const;

  return (
    <>
      <PageHeader
        title="Projects"
        subtitle="Internal work management — summary, board, timeline and reports, linked to findings"
        right={
          <>
            {canWrite && (
              <button
                className="button button-primary"
                onClick={() => setEditing({ ...blank })}
              >
                <Plus size={14} /> New work item
              </button>
            )}
            <button className="button button-quiet" onClick={load}>
              <RefreshCw size={14} /> Refresh
            </button>
          </>
        }
      />
      <div className="seg-tabs project-tabs">
        {TABS.map((t) => (
          <button
            key={t.key}
            className={cn("seg-tab", tab === t.key && "active")}
            onClick={() => setTab(t.key)}
          >
            <t.icon size={14} /> {t.label}
          </button>
        ))}
      </div>

      {tab === "summary" && <SummaryTab items={all} />}
      {tab === "list" && (
        <ListTab
          items={items}
          query={query}
          setQuery={setQuery}
          canWrite={canWrite}
          onOpen={(w: any) => setEditing({ ...w, due_date: w.due_date ? w.due_date.slice(0, 10) : "" })}
          onStatus={setStatus}
          summary={data?.summary}
        />
      )}
      {tab === "board" && (
        <BoardTab
          items={items}
          query={query}
          setQuery={setQuery}
          onOpen={(w: any) => setEditing({ ...w, due_date: w.due_date ? w.due_date.slice(0, 10) : "" })}
          canWrite={canWrite}
          onNew={() => setEditing({ ...blank })}
        />
      )}
      {tab === "forms" && <FormsTab onPick={openTemplate} canWrite={canWrite} />}
      {tab === "timeline" && <TimelineTab items={all} />}
      {tab === "reports" && <ReportsTab items={all} />}

      {editing && (
        <WorkItemModal
          editing={editing}
          setEditing={setEditing}
          canWrite={canWrite}
          onSave={save}
          onDelete={remove}
        />
      )}
    </>
  );
}

/* ---------------------------------------------------------------- Summary */
function SummaryTab({ items }: { items: any[] }) {
  const created7 = items.filter((w) => withinDays(w.created_at, 7)).length;
  const updated7 = items.filter((w) => withinDays(w.updated_at, 7)).length;
  const completed7 = items.filter(
    (w) => w.status === "done" && withinDays(w.resolved_at, 7),
  ).length;
  const dueSoon = items.filter(
    (w) => w.status !== "done" && dueWithin(w.due_date, 7),
  ).length;
  const statusSegs = segCounts(items, "status", STATUS_COLOR, STATUSES.map((s) => s.key));
  const typeSegs = segCounts(items, "item_type", TYPE_COLOR, TYPES);
  const prioSegs = segCounts(items, "priority", PRIORITY_COLOR, PRIORITIES);
  const recent = [...items]
    .sort((a, b) => +new Date(b.updated_at) - +new Date(a.updated_at))
    .slice(0, 7);
  if (!items.length)
    return (
      <EmptyState
        title="No work items yet"
        detail="Create a work item or file a ticket from a finding to populate the dashboard."
        icon={LayoutDashboard}
      />
    );
  return (
    <>
      <div className="coverage-kpis">
        <div className="panel coverage-gauge">
          <small>Completed</small>
          <strong className="gauge-num">{completed7}</strong>
          <small>in the last 7 days</small>
        </div>
        <div className="panel coverage-gauge">
          <small>Updated</small>
          <strong className="gauge-num">{updated7}</strong>
          <small>in the last 7 days</small>
        </div>
        <div className="panel coverage-gauge">
          <small>Created</small>
          <strong className="gauge-num">{created7}</strong>
          <small>in the last 7 days</small>
        </div>
        <div className="panel coverage-gauge">
          <small>Due soon</small>
          <strong className={cn("gauge-num", dueSoon > 0 && "low")}>
            {dueSoon}
          </strong>
          <small>in the next 7 days</small>
        </div>
      </div>
      <div className="summary-grid">
        <section className="panel">
          <div className="panel-heading">
            <h3>Status overview</h3>
          </div>
          <Donut segments={statusSegs} total={items.length} caption="Work items" />
        </section>
        <section className="panel">
          <div className="panel-heading">
            <h3>Recent activity</h3>
          </div>
          <div className="activity-feed">
            {recent.map((w) => (
              <div className="activity-row" key={w.id}>
                <span className="wi-key mono">
                  {typeIcon(w.item_type)} {w.key}
                </span>
                <span className="activity-title">{w.title}</span>
                <Badge value={displayType(w.status)} kind="status" />
                <span className="activity-when">{timeAgo(w.updated_at)}</span>
              </div>
            ))}
          </div>
        </section>
        <section className="panel">
          <div className="panel-heading">
            <h3>Types of work</h3>
          </div>
          <Donut segments={typeSegs} total={items.length} caption="Types" />
        </section>
        <section className="panel">
          <div className="panel-heading">
            <h3>Priority breakdown</h3>
          </div>
          <div className="prio-bars">
            {prioSegs.length ? (
              prioSegs.map((s) => {
                const pct = (s.value / items.length) * 100;
                return (
                  <div className="prio-bar-row" key={s.label}>
                    <span className="prio-bar-label">{s.label}</span>
                    <div className="prio-bar-track">
                      <div
                        className="prio-bar-fill"
                        style={{ width: `${pct}%`, background: s.color }}
                      />
                    </div>
                    <b>{s.value}</b>
                  </div>
                );
              })
            ) : (
              <span className="muted-text">No data</span>
            )}
          </div>
        </section>
      </div>
    </>
  );
}

/* ---------------------------------------------------------------- List */
function ListTab({
  items,
  query,
  setQuery,
  canWrite,
  onOpen,
  onStatus,
  summary,
}: any) {
  return (
    <>
      <div className="wi-toolbar">
        <input
          className="wi-search"
          placeholder="Search key, title or assignee"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
        <div className="wi-counts">
          {STATUSES.map((s) => (
            <span key={s.key}>
              {s.label} <b>{summary?.[s.key] ?? 0}</b>
            </span>
          ))}
        </div>
      </div>
      {!items.length ? (
        <EmptyState title="No work items" detail="" icon={ListIcon} />
      ) : (
        <section className="panel table-panel">
          <DataTable
            rows={items}
            onRowClick={(w: any) => onOpen(w)}
            columns={[
              {
                key: "key",
                label: "Key",
                render: (w: any) => (
                  <span className="wi-key mono">
                    {typeIcon(w.item_type)} {w.key}
                  </span>
                ),
              },
              { key: "title", label: "Title" },
              {
                key: "priority",
                label: "Priority",
                render: (w: any) => <Badge value={w.priority} kind="severity" />,
              },
              {
                key: "assignee",
                label: "Assignee",
                render: (w: any) =>
                  w.assignee || <span className="muted-text">Unassigned</span>,
              },
              {
                key: "due_date",
                label: "Due",
                render: (w: any) =>
                  w.due_date ? dateShort(w.due_date) : <span className="muted-text">—</span>,
              },
              {
                key: "status",
                label: "Status",
                render: (w: any) =>
                  canWrite ? (
                    <select
                      className="filter-select sm"
                      value={w.status}
                      onClick={(e) => e.stopPropagation()}
                      onChange={(e) => onStatus(w, e.target.value)}
                    >
                      {STATUSES.map((s) => (
                        <option key={s.key} value={s.key}>
                          {s.label}
                        </option>
                      ))}
                    </select>
                  ) : (
                    <Badge value={displayType(w.status)} kind="status" />
                  ),
              },
            ]}
          />
        </section>
      )}
    </>
  );
}

/* ---------------------------------------------------------------- Board */
function BoardTab({ items, query, setQuery, onOpen }: any) {
  return (
    <>
      <div className="wi-toolbar">
        <input
          className="wi-search"
          placeholder="Search key, title or assignee"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
      </div>
      <div className="wi-board">
        {STATUSES.map((col) => {
          const list = items.filter((w: any) => w.status === col.key);
          return (
            <div className="wi-col" key={col.key}>
              <div className="wi-col-head">
                <span>
                  <i
                    className="col-dot"
                    style={{ background: col.color }}
                  />{" "}
                  {col.label}
                </span>
                <b>{list.length}</b>
              </div>
              <div className="wi-col-body">
                {list.map((w: any) => (
                  <button
                    className="wi-card"
                    key={w.id}
                    onClick={() => onOpen(w)}
                  >
                    <div className="wi-card-title">{w.title}</div>
                    <div className="wi-card-meta">
                      <span className="wi-key mono">
                        {typeIcon(w.item_type)} {w.key}
                      </span>
                      <Badge value={w.priority} kind="severity" />
                    </div>
                    <div className="wi-card-foot">
                      <span className="wi-assignee">
                        {w.assignee || "Unassigned"}
                      </span>
                      {w.finding_id && (
                        <span className="wi-link" title="Linked to a finding">
                          <Link2 size={11} /> #{w.finding_id}
                        </span>
                      )}
                    </div>
                  </button>
                ))}
                {!list.length && <div className="wi-col-empty">—</div>}
              </div>
            </div>
          );
        })}
      </div>
    </>
  );
}

/* ---------------------------------------------------------------- Forms */
function FormsTab({ onPick, canWrite }: any) {
  return (
    <>
      <div className="panel-heading" style={{ border: 0 }}>
        <div>
          <h3>Create from a template</h3>
          <p>
            Start a work item from a structured template. Fields pre-fill; adjust
            before saving.
          </p>
        </div>
      </div>
      {!canWrite && (
        <p className="muted-text">
          Your role is read-only. Ask an Analyst, Operator or Admin to create
          items.
        </p>
      )}
      <div className="forms-grid">
        {FORM_TEMPLATES.map((t) => (
          <button className="form-card" key={t.key} onClick={() => onPick(t)}>
            <span className="form-card-ico">
              <t.icon size={20} />
            </span>
            <strong>{t.label}</strong>
            <span className="form-card-type">
              {displayType(t.item_type)} · {displayType(t.priority)}
            </span>
          </button>
        ))}
      </div>
    </>
  );
}

/* ---------------------------------------------------------------- Timeline */
function TimelineTab({ items }: { items: any[] }) {
  const withDates = items.map((w) => {
    const start = new Date(w.created_at);
    const end = w.due_date
      ? new Date(w.due_date)
      : w.resolved_at
        ? new Date(w.resolved_at)
        : new Date(+start + 7 * 864e5);
    return { ...w, _start: start, _end: end > start ? end : new Date(+start + 2 * 864e5) };
  });
  if (!withDates.length)
    return <EmptyState title="Nothing to schedule" detail="" icon={CalendarRange} />;
  const min = new Date(Math.min(...withDates.map((w) => +w._start)));
  const max = new Date(Math.max(...withDates.map((w) => +w._end)));
  // build month buckets
  const months: { label: string; start: number; end: number }[] = [];
  const cur = new Date(min.getFullYear(), min.getMonth(), 1);
  const stop = new Date(max.getFullYear(), max.getMonth() + 1, 1);
  while (cur < stop) {
    const s = new Date(cur.getFullYear(), cur.getMonth(), 1);
    const e = new Date(cur.getFullYear(), cur.getMonth() + 1, 1);
    months.push({
      label: s.toLocaleString(undefined, { month: "short", year: "2-digit" }),
      start: +s,
      end: +e,
    });
    cur.setMonth(cur.getMonth() + 1);
  }
  const span = months[months.length - 1].end - months[0].start;
  const left = (t: number) => ((t - months[0].start) / span) * 100;
  return (
    <section className="panel timeline-panel">
      <div className="timeline-head">
        <div className="timeline-row-label">Work</div>
        <div className="timeline-months">
          {months.map((m) => (
            <div
              className="timeline-month"
              key={m.label}
              style={{ width: `${((m.end - m.start) / span) * 100}%` }}
            >
              {m.label}
            </div>
          ))}
        </div>
      </div>
      <div className="timeline-body">
        {withDates
          .sort((a, b) => +a._start - +b._start)
          .map((w) => {
            const l = left(+w._start);
            const width = Math.max(2, left(+w._end) - l);
            return (
              <div className="timeline-row" key={w.id}>
                <div className="timeline-row-label" title={w.title}>
                  <span className="wi-key mono">
                    {typeIcon(w.item_type)} {w.key}
                  </span>
                </div>
                <div className="timeline-track">
                  <div
                    className="timeline-bar"
                    style={{
                      left: `${l}%`,
                      width: `${width}%`,
                      background: STATUS_COLOR[w.status],
                    }}
                    title={`${w.title}\n${dateShort(w.created_at)} → ${dateShort(
                      w.due_date || w.resolved_at || "",
                    )}`}
                  >
                    <span>{w.title}</span>
                  </div>
                </div>
              </div>
            );
          })}
      </div>
    </section>
  );
}

/* ---------------------------------------------------------------- Reports */
function ReportsTab({ items }: { items: any[] }) {
  if (!items.length)
    return <EmptyState title="No data to report" detail="" icon={BarChart3} />;
  const byAssignee = (() => {
    const c: Record<string, number> = {};
    items.forEach((w) => {
      const k = w.assignee || "Unassigned";
      c[k] = (c[k] || 0) + 1;
    });
    const palette = ["#3b82f6", "#22c55e", "#a855f7", "#f59e0b", "#ef4444", "#64748b"];
    return Object.entries(c)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 6)
      .map(([label, value], i) => ({ label, value, color: palette[i % palette.length] }));
  })();
  // creation trend: last 8 weeks
  const weeks: { label: string; value: number }[] = [];
  for (let i = 7; i >= 0; i--) {
    const end = Date.now() - i * 7 * 864e5;
    const start = end - 7 * 864e5;
    const n = items.filter((w) => {
      const t = +new Date(w.created_at);
      return t > start && t <= end;
    }).length;
    const d = new Date(end);
    weeks.push({
      label: `${d.getMonth() + 1}/${d.getDate()}`,
      value: n,
    });
  }
  const doneTimes = items
    .filter((w) => w.status === "done" && w.resolved_at)
    .map((w) => (+new Date(w.resolved_at) - +new Date(w.created_at)) / 864e5)
    .filter((d) => d >= 0);
  const cycle = doneTimes.length
    ? (doneTimes.reduce((a, b) => a + b, 0) / doneTimes.length).toFixed(1)
    : "—";
  return (
    <div className="summary-grid">
      <section className="panel">
        <div className="panel-heading">
          <h3>Work items by status</h3>
        </div>
        <Donut
          segments={segCounts(items, "status", STATUS_COLOR, STATUSES.map((s) => s.key))}
          total={items.length}
        />
      </section>
      <section className="panel">
        <div className="panel-heading">
          <h3>Work items by type</h3>
        </div>
        <Donut
          segments={segCounts(items, "item_type", TYPE_COLOR, TYPES)}
          total={items.length}
        />
      </section>
      <section className="panel">
        <div className="panel-heading">
          <h3>Work items by assignee</h3>
        </div>
        <Donut segments={byAssignee} total={items.length} caption="People" />
      </section>
      <section className="panel">
        <div className="panel-heading">
          <h3>Creation trend (8 weeks)</h3>
        </div>
        <MiniBars bars={weeks} />
      </section>
      <section className="panel report-cycle">
        <div className="panel-heading">
          <h3>Cycle time</h3>
        </div>
        <div className="cycle-val">
          <Clock size={22} />
          <strong>{cycle}</strong>
          <small>avg days to Done · {doneTimes.length} completed</small>
        </div>
      </section>
    </div>
  );
}

/* ---------------------------------------------------------------- Modal */
function WorkItemModal({ editing, setEditing, canWrite, onSave, onDelete }: any) {
  return (
    <Modal
      title={
        editing.id
          ? `${editing.key} · ${editing.title}`
          : editing._template
            ? `New ${editing._template}`
            : "New work item"
      }
      subtitle={editing.id ? "Edit work item" : "Create a work item"}
      onClose={() => setEditing(null)}
    >
      <div className="form-body">
        <label>
          Title
          <input
            value={editing.title}
            onChange={(e) => setEditing({ ...editing, title: e.target.value })}
            autoFocus
            disabled={!canWrite}
          />
        </label>
        <div className="smtp-grid">
          <label>
            Type
            <select
              value={editing.item_type}
              onChange={(e) =>
                setEditing({ ...editing, item_type: e.target.value })
              }
              disabled={!canWrite}
            >
              {TYPES.map((t) => (
                <option key={t} value={t}>
                  {displayType(t)}
                </option>
              ))}
            </select>
          </label>
          <label>
            Priority
            <select
              value={editing.priority}
              onChange={(e) =>
                setEditing({ ...editing, priority: e.target.value })
              }
              disabled={!canWrite}
            >
              {PRIORITIES.map((p) => (
                <option key={p} value={p}>
                  {displayType(p)}
                </option>
              ))}
            </select>
          </label>
          <label>
            Status
            <select
              value={editing.status}
              onChange={(e) =>
                setEditing({ ...editing, status: e.target.value })
              }
              disabled={!canWrite}
            >
              {STATUSES.map((s) => (
                <option key={s.key} value={s.key}>
                  {s.label}
                </option>
              ))}
            </select>
          </label>
          <label>
            Assignee
            <input
              value={editing.assignee}
              onChange={(e) =>
                setEditing({ ...editing, assignee: e.target.value })
              }
              placeholder="username or team"
              disabled={!canWrite}
            />
          </label>
          <label>
            Due date
            <input
              type="date"
              value={editing.due_date || ""}
              onChange={(e) =>
                setEditing({ ...editing, due_date: e.target.value })
              }
              disabled={!canWrite}
            />
          </label>
        </div>
        <label>
          Description
          <textarea
            rows={6}
            value={editing.description || ""}
            onChange={(e) =>
              setEditing({ ...editing, description: e.target.value })
            }
            disabled={!canWrite}
          />
        </label>
        {editing.finding_id && (
          <p className="muted-text">
            <Link2 size={12} /> Linked to finding #{editing.finding_id}
            {editing.external_ref ? ` · external ${editing.external_ref}` : ""}
          </p>
        )}
        {canWrite && (
          <div className="modal-actions">
            {editing.id && (
              <button
                className="button button-quiet danger"
                onClick={() => onDelete(editing.id)}
              >
                <Trash2 size={13} /> Delete
              </button>
            )}
            <button
              className="button button-quiet"
              onClick={() => setEditing(null)}
            >
              Cancel
            </button>
            <button
              className="button button-primary"
              disabled={!editing.title.trim()}
              onClick={onSave}
            >
              Save
            </button>
          </div>
        )}
      </div>
    </Modal>
  );
}
