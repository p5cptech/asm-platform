import { type ReactNode, type CSSProperties } from "react";
import { Database, Search, X } from "lucide-react";

export function cn(...values: (string | false | null | undefined)[]) {
  return values.filter(Boolean).join(" ");
}
export function dateShort(value?: string) {
  if (!value) return "—";
  const d = new Date(value);
  return Number.isNaN(d.getTime())
    ? "—"
    : d.toLocaleString("en-GB", {
        day: "2-digit",
        month: "short",
        hour: "2-digit",
        minute: "2-digit",
      });
}
export function timeAgo(value?: string) {
  if (!value) return "—";
  const seconds = Math.max(
    0,
    Math.floor((Date.now() - new Date(value).getTime()) / 1000),
  );
  if (seconds < 60) return `${seconds}s ago`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  return `${Math.floor(seconds / 86400)}d ago`;
}
export function displayType(value: string) {
  return (value || "")
    .replaceAll("_", " ")
    .replace(/\b\w/g, (c) => c.toUpperCase());
}

export function Badge({
  value,
  kind = "neutral",
}: {
  value: string;
  kind?: "severity" | "status" | "neutral";
}) {
  const v = (value || "unknown").toLowerCase().replaceAll(" ", "_");
  return (
    <span className={cn("badge", kind, v)}>
      {displayType(value || "unknown")}
    </span>
  );
}

export function HttpStatus({ value }: { value?: number | null }) {
  if (!value) return <span className="http-status unknown">—</span>;
  const family =
    value >= 500
      ? "server-error"
      : value >= 400
        ? "client-error"
        : value >= 300
          ? "redirect"
          : value >= 200
            ? "success"
            : "unknown";
  return <span className={cn("http-status", family)}>{value}</span>;
}

export function GroupFilterBar({
  query,
  setQuery,
  placeholder,
  filter,
  setFilter,
  options,
  count,
  countLabel = "records",
}: {
  query: string;
  setQuery: (v: string) => void;
  placeholder: string;
  filter: string;
  setFilter: (v: string) => void;
  options: { value: string; label: string }[];
  count: number;
  countLabel?: string;
}) {
  return (
    <div className="toolbar inline-toolbar group-filter-bar">
      <div className="search-box">
        <Search size={14} />
        <input
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder={placeholder}
        />
      </div>
      {options.length > 0 && (
        <select
          className="filter-select"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
        >
          {options.map((o) => (
            <option key={o.value} value={o.value}>
              {o.label}
            </option>
          ))}
        </select>
      )}
      <span className="toolbar-meta">
        {count} {countLabel}
      </span>
    </div>
  );
}

export function EmptyState({
  title,
  detail,
  icon: Icon = Database,
}: {
  title: string;
  detail: string;
  icon?: any;
}) {
  return (
    <div className="empty-state">
      <div className="empty-icon">
        <Icon size={18} />
      </div>
      <div className="empty-title">{title}</div>
      <div className="empty-detail">{detail}</div>
    </div>
  );
}

export function PageHeader({
  title,
  subtitle,
  right,
}: {
  title: string;
  subtitle: string;
  right?: ReactNode;
}) {
  return (
    <div className="page-header">
      <div>
        <div className="eyebrow">ADR / OPERATIONS</div>
        <h1>{title}</h1>
        <p>{subtitle}</p>
      </div>
      {right && <div className="page-header-actions">{right}</div>}
    </div>
  );
}

export function StatCard({
  label,
  value,
  note,
  icon: Icon,
  tone = "red",
  onClick,
}: {
  label: string;
  value: string | number;
  note: string;
  icon: any;
  tone?: string;
  onClick?: () => void;
}) {
  return (
    <button className="stat-card" onClick={onClick} type="button">
      <div className="stat-top">
        <span>{label}</span>
        <span className={cn("stat-icon", tone)}>
          <Icon size={16} />
        </span>
      </div>
      <div className="stat-value">{value}</div>
      <div className="stat-note">{note}</div>
    </button>
  );
}

export function DataTable({
  columns,
  rows,
  emptyTitle = "No records found",
  emptyDetail = "Data will appear here when available.",
  onRowClick,
}: {
  columns: {
    key: string;
    label: string;
    render?: (row: any) => ReactNode;
    width?: string;
  }[];
  rows: any[];
  emptyTitle?: string;
  emptyDetail?: string;
  onRowClick?: (row: any) => void;
}) {
  if (!rows?.length)
    return <EmptyState title={emptyTitle} detail={emptyDetail} />;
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            {columns.map((col) => (
              <th key={col.key} style={{ width: col.width }}>
                {col.label}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, i) => (
            <tr
              key={row.id ?? i}
              className={onRowClick ? "table-row-clickable" : undefined}
              onClick={onRowClick ? () => onRowClick(row) : undefined}
            >
              {columns.map((col) => (
                <td key={col.key}>
                  {col.render ? col.render(row) : (row[col.key] ?? "—")}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function Modal({
  title,
  subtitle,
  onClose,
  children,
  wide = false,
}: {
  title: string;
  subtitle?: string;
  onClose: () => void;
  children: ReactNode;
  wide?: boolean;
}) {
  return (
    <div
      className="modal-backdrop"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className={cn("modal", wide && "modal-wide")}>
        <div className="modal-header">
          <div>
            <h2>{title}</h2>
            {subtitle && <p>{subtitle}</p>}
          </div>
          <button className="icon-button" onClick={onClose}>
            <X size={17} />
          </button>
        </div>
        {children}
      </div>
    </div>
  );
}

export const TECH_ICON_MAP: Record<string, { slug: string; color: string }> = {
  cloudflare: { slug: "cloudflare", color: "rgb(246, 130, 31)" },
  apache: { slug: "apache", color: "rgb(210, 33, 40)" },
  nginx: { slug: "nginx", color: "rgb(0, 150, 57)" },
  wordpress: { slug: "wordpress", color: "rgb(33, 117, 155)" },
  php: { slug: "php", color: "rgb(119, 123, 180)" },
  react: { slug: "react", color: "rgb(97, 218, 251)" },
  laravel: { slug: "laravel", color: "rgb(255, 45, 32)" },
  mysql: { slug: "mysql", color: "rgb(0, 117, 143)" },
  postgresql: { slug: "postgresql", color: "rgb(65, 105, 145)" },
  bootstrap: { slug: "bootstrap", color: "rgb(121, 82, 179)" },
  jquery: { slug: "jquery", color: "rgb(7, 105, 173)" },
  nodejs: { slug: "nodedotjs", color: "rgb(90, 161, 75)" },
  javascript: { slug: "javascript", color: "rgb(247, 223, 30)" },
  python: { slug: "python", color: "rgb(55, 118, 171)" },
  microsoftiis: { slug: "internetexplorer", color: "rgb(0, 120, 215)" },
  openssl: { slug: "openssl", color: "rgb(114, 143, 165)" },
  drupal: { slug: "drupal", color: "rgb(6, 120, 190)" },
  joomla: { slug: "joomla", color: "rgb(80, 140, 190)" },
  express: { slug: "express", color: "rgb(220, 220, 220)" },
  redis: { slug: "redis", color: "rgb(220, 55, 50)" },
  mongodb: { slug: "mongodb", color: "rgb(71, 162, 72)" },
  grafana: { slug: "grafana", color: "rgb(240, 100, 40)" },
  cloudinary: { slug: "cloudinary", color: "rgb(52, 119, 229)" },
  tomcat: { slug: "apachetomcat", color: "rgb(220, 145, 50)" },
  "google analytics": { slug: "googleanalytics", color: "rgb(229, 160, 0)" },
};
export function TechIcon({ product }: { product: string }) {
  const key = product.toLowerCase().replace(/[^a-z0-9]/g, "");
  const entry =
    TECH_ICON_MAP[key] ||
    Object.entries(TECH_ICON_MAP).find(([name]) =>
      key.includes(name.replace(/[^a-z0-9]/g, "")),
    )?.[1];
  if (!entry)
    return (
      <span className="tech-mark" aria-hidden="true">
        {product.slice(0, 1).toUpperCase() || "?"}
      </span>
    );
  const style = {
    backgroundColor: entry.color,
    maskImage: `url(https://cdn.jsdelivr.net/npm/simple-icons@13/icons/${entry.slug}.svg)`,
    WebkitMaskImage: `url(https://cdn.jsdelivr.net/npm/simple-icons@13/icons/${entry.slug}.svg)`,
  } as CSSProperties;
  return (
    <span
      className="tech-brand-icon"
      style={style}
      title={product}
      aria-label={`${product} icon`}
    />
  );
}

export function downloadBlob(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}
