import { useEffect, useState } from "react";
import {
  Columns3,
  List as ListIcon,
  Plus,
  RefreshCw,
  Trash2,
  Bug,
  Zap,
  CheckSquare,
  AlertTriangle,
  Link2,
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
} from "./ui";

const STATUSES = [
  { key: "todo", label: "To Do" },
  { key: "in_progress", label: "In Progress" },
  { key: "in_review", label: "In Review" },
  { key: "done", label: "Done" },
];
const TYPES = ["task", "bug", "vuln", "incident"];
const PRIORITIES = ["low", "medium", "high", "critical"];

function typeIcon(t: string) {
  if (t === "bug") return <Bug size={13} className="wi-type bug" />;
  if (t === "vuln") return <Zap size={13} className="wi-type vuln" />;
  if (t === "incident") return <AlertTriangle size={13} className="wi-type incident" />;
  return <CheckSquare size={13} className="wi-type task" />;
}

const CAN = (role: string) =>
  ["admin", "analyst", "network_operator"].includes(role);

export function ProjectsPage({
  role,
  notify,
}: {
  role: string;
  notify: (s: string, type?: "success" | "error") => void;
}) {
  const [tab, setTab] = useState<"board" | "list">("board");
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

  const items: any[] = (data?.items || []).filter((w: any) =>
    `${w.key} ${w.title} ${w.assignee}`.toLowerCase().includes(query.toLowerCase()),
  );
  const blank = {
    title: "",
    item_type: "task",
    status: "todo",
    priority: "medium",
    assignee: "",
    description: "",
  };

  const save = async () => {
    if (!editing?.title?.trim()) return;
    try {
      if (editing.id) {
        const { title, item_type, status, priority, assignee, description } = editing;
        await api(`/api/v1/workitems/${editing.id}`, {
          method: "PATCH",
          body: JSON.stringify({ title, item_type, status, priority, assignee, description }),
        });
      } else {
        await api("/api/v1/workitems", { method: "POST", body: JSON.stringify(editing) });
      }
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

  return (
    <>
      <PageHeader
        title="Projects"
        subtitle="Internal work board for remediation tracking — tasks, bugs and vulnerabilities, linked to findings"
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
      <div className="wi-toolbar">
        <div className="seg-tabs">
          <button
            className={cn("seg-tab", tab === "board" && "active")}
            onClick={() => setTab("board")}
          >
            <Columns3 size={14} /> Board
          </button>
          <button
            className={cn("seg-tab", tab === "list" && "active")}
            onClick={() => setTab("list")}
          >
            <ListIcon size={14} /> List
          </button>
        </div>
        <input
          className="wi-search"
          placeholder="Search key, title or assignee"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
        <div className="wi-counts">
          {STATUSES.map((s) => (
            <span key={s.key}>
              {s.label} <b>{data?.summary?.[s.key] ?? 0}</b>
            </span>
          ))}
        </div>
      </div>

      {!items.length ? (
        <EmptyState
          title="No work items yet"
          detail={
            canWrite
              ? "Create a work item, or file a ticket from a finding to populate the board."
              : "No work items have been created yet."
          }
          icon={Columns3}
        />
      ) : tab === "board" ? (
        <div className="wi-board">
          {STATUSES.map((col) => {
            const list = items.filter((w) => w.status === col.key);
            return (
              <div className="wi-col" key={col.key}>
                <div className="wi-col-head">
                  <span>{col.label}</span>
                  <b>{list.length}</b>
                </div>
                <div className="wi-col-body">
                  {list.map((w) => (
                    <button
                      className="wi-card"
                      key={w.id}
                      onClick={() => setEditing({ ...w })}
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
      ) : (
        <section className="panel table-panel">
          <DataTable
            rows={items}
            onRowClick={(w: any) => setEditing({ ...w })}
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
                key: "status",
                label: "Status",
                render: (w: any) =>
                  canWrite ? (
                    <select
                      className="filter-select sm"
                      value={w.status}
                      onClick={(e) => e.stopPropagation()}
                      onChange={(e) => setStatus(w, e.target.value)}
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
              {
                key: "created_at",
                label: "Created",
                render: (w: any) => dateShort(w.created_at),
              },
            ]}
          />
        </section>
      )}

      {editing && (
        <Modal
          title={editing.id ? `${editing.key} · ${editing.title}` : "New work item"}
          subtitle={editing.id ? "Edit work item" : "Create a work item on the board"}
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
            </div>
            <label>
              Description
              <textarea
                rows={4}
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
                    onClick={() => remove(editing.id)}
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
                  onClick={save}
                >
                  Save
                </button>
              </div>
            )}
          </div>
        </Modal>
      )}
    </>
  );
}
