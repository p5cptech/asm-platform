import { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  ChevronDown,
  FileSpreadsheet,
  FileText,
  KeyRound,
  Radio,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
  Crosshair,
  Flame,
  Zap,
} from "lucide-react";
import { api } from "./api";
import {
  cn,
  dateShort,
  timeAgo,
  displayType,
  Badge,
  EmptyState,
  DataTable,
  Modal,
  downloadBlob,
} from "./ui";
import { openPrintReport, htmlTable, esc, sevPill, toCsv } from "./features";

type Notify = (s: string, type?: "success" | "error") => void;
const SEV_ORDER: Record<string, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
  informational: 4,
};

function scopeName(scopes: any[], id: number) {
  const s = scopes.find((x: any) => x.id === id);
  return s?.description || s?.cidr || `Scope #${id}`;
}
function targetDescription(scopes: any[], scopeId: number, ip: string) {
  return (
    (scopes.find((x: any) => x.id === scopeId)?.targets || []).find(
      (t: any) => t.ip === ip,
    )?.description || ""
  );
}

/** Latest SNMP probe result per IP (assessments are newest-first from the API). */
export function latestSnmpByIp(assessments: any[]) {
  const map = new Map<string, any>();
  for (const a of [...assessments].sort((x, y) => y.id - x.id)) {
    for (const r of a.summary?.snmp_audit?.per_ip_results || []) {
      if (!map.has(r.ip_address))
        map.set(r.ip_address, {
          ...r,
          community: r.community || "public",
          assessment_id: a.id,
          scope_id: a.scope_id,
          checked_at: a.finished_at || a.created_at,
        });
    }
  }
  return map;
}
function latestVendorByIp(assessments: any[]) {
  const map = new Map<string, any>();
  for (const a of [...assessments].sort((x, y) => y.id - x.id))
    for (const r of a.summary?.vendor_audit_per_ip || [])
      if (!map.has(r.ip_address))
        map.set(r.ip_address, {
          ...r,
          assessment_id: a.id,
          scope_id: a.scope_id,
        });
  return map;
}

function CommunityChip({ row }: { row: any }) {
  if (!row) return <span className="muted-text">not tested</span>;
  const accepted = row.accepted || row.status === "accepted";
  return (
    <span
      className={cn("community-chip", accepted ? "exposed" : "tested")}
      title={
        accepted
          ? "Read access verified with SNMP GET. Write access was not tested."
          : "Community tested; device did not answer"
      }
    >
      <KeyRound size={11} />
      {row.community || "public"}
      <em>{accepted ? "READ ACCESS" : displayType(row.status || "tested")}</em>
    </span>
  );
}

/* ----------------------------------------------------------- Inventory */
export function NetworkInventory({
  inventory,
  assessments,
  scopes,
}: {
  inventory: any[];
  assessments: any[];
  scopes: any[];
}) {
  const [q, setQ] = useState("");
  const [open, setOpen] = useState<Record<number, boolean>>({});
  const [deviceSnmp, setDeviceSnmp] = useState<{
    ip: string;
    snmp: any;
  } | null>(null);
  const snmp = useMemo(() => latestSnmpByIp(assessments), [assessments]);
  const vendor = useMemo(() => latestVendorByIp(assessments), [assessments]);
  const rows = inventory.filter((d) =>
    `${d.ip_address} ${d.hostname} ${d.vendor} ${d.os_name} ${(d.services || []).map((s: any) => `${s.port} ${s.service_name} ${s.product}`).join(" ")}`
      .toLowerCase()
      .includes(q.toLowerCase()),
  );
  const totalServices = inventory.reduce(
    (n, d) => n + (d.services || []).length,
    0,
  );
  const svcRows = inventory.flatMap((d) =>
    (d.services || []).length
      ? d.services.map((s: any) => ({
          ip_address: d.ip_address,
          hostname: d.hostname || "",
          vendor: d.vendor || "",
          os_name: d.os_name || "",
          port: `${s.port}/${s.protocol}`,
          service: s.service_name || "",
          product: [s.product, s.version].filter(Boolean).join(" "),
          snmp: (d.snmp?.communities || [])
            .map((c: any) => c.community)
            .join(" "),
        }))
      : [
          {
            ip_address: d.ip_address,
            hostname: d.hostname || "",
            vendor: d.vendor || "",
            os_name: d.os_name || "",
            port: "",
            service: "no open ports",
            product: "",
            snmp: (d.snmp?.communities || [])
              .map((c: any) => c.community)
              .join(" "),
          },
        ],
  );
  const exportInventoryCsv = () =>
    downloadBlob(
      `adr-network-inventory-${new Date().toISOString().slice(0, 10)}.csv`,
      toCsv(svcRows, [
        { key: "ip_address", label: "IP address" },
        { key: "hostname", label: "Hostname" },
        { key: "vendor", label: "Vendor" },
        { key: "os_name", label: "OS" },
        { key: "port", label: "Port" },
        { key: "service", label: "Service" },
        { key: "product", label: "Product / Version" },
        { key: "snmp", label: "SNMP communities" },
      ]),
      "text/csv",
    );
  const exportInventoryPdf = () =>
    openPrintReport(
      "Network — Device & Service Inventory",
      `${inventory.length} devices · ${totalServices} open services · exported ${new Date().toLocaleString()}`,
      [
        ["Devices", inventory.length],
        ["Open services", totalServices],
        ["SNMP-read devices", inventory.filter((d) => d.snmp).length],
      ],
      [
        {
          heading: "Device & service inventory",
          html: htmlTable(svcRows, [
            ["IP", (r) => `<b>${esc(r.ip_address)}</b>`],
            ["Hostname", (r) => esc(r.hostname || "—")],
            ["Vendor", (r) => esc(r.vendor || "—")],
            ["OS", (r) => esc(r.os_name || "—")],
            ["Port", (r) => esc(r.port || "—")],
            ["Service", (r) => esc(r.service)],
            ["Product / Version", (r) => esc(r.product || "—")],
            ["SNMP", (r) => esc(r.snmp || "—")],
          ]),
        },
      ],
    );
  return (
    <section className="panel table-panel">
      <div className="panel-heading">
        <div>
          <h3>Network Device Inventory</h3>
          <p>
            One row per device · click to see every open port, service version,
            SNMP and vendor audit result.
          </p>
        </div>
        <div className="report-actions">
          <div className="export-group">
            <span>Export</span>
            <button
              className="button button-quiet button-sm"
              disabled={!inventory.length}
              onClick={exportInventoryCsv}
            >
              <FileSpreadsheet size={13} /> CSV
            </button>
            <button
              className="button button-quiet button-sm"
              disabled={!inventory.length}
              onClick={exportInventoryPdf}
            >
              <FileText size={13} /> PDF
            </button>
          </div>
          <span className="panel-total">
            {inventory.length} DEVICES · {totalServices} SERVICES
          </span>
        </div>
      </div>
      <div className="toolbar inline-toolbar">
        <div className="search-box">
          <Search size={14} />
          <input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Search IP, hostname, vendor, port or service"
          />
        </div>
      </div>
      {!rows.length ? (
        <EmptyState
          title="No network devices discovered"
          detail="Run an authorized Network Discovery assessment."
          icon={Server}
        />
      ) : (
        <div className="device-rows">
          {rows.map((d) => {
            const isOpen = !!open[d.id];
            const s = snmp.get(d.ip_address);
            const v = vendor.get(d.ip_address);
            const desc = targetDescription(scopes, d.scope_id, d.ip_address);
            return (
              <div className={cn("device-row", isOpen && "open")} key={d.id}>
                <button
                  className="device-row-head"
                  onClick={() => setOpen((o) => ({ ...o, [d.id]: !o[d.id] }))}
                >
                  <span className="device-ip">
                    <Server size={13} />
                    <strong className="mono">{d.ip_address}</strong>
                  </span>
                  <span className="device-id">
                    <b>{d.hostname || desc || "—"}</b>
                    <small>
                      {[d.vendor, d.os_name].filter(Boolean).join(" · ") ||
                        "Vendor not identified"}
                    </small>
                  </span>
                  <span className="port-chips">
                    {(d.services || []).slice(0, 10).map((x: any) => (
                      <span
                        className="port-chip"
                        key={`${x.port}/${x.protocol}`}
                        title={`${x.service_name} ${x.product || ""} ${x.version || ""}`}
                      >
                        {x.port}
                        <em>{x.service_name}</em>
                      </span>
                    ))}
                    {(d.services || []).length > 10 && (
                      <span className="port-chip more">
                        +{d.services.length - 10}
                      </span>
                    )}
                    {!(d.services || []).length && (
                      <span className="muted-text">no open ports</span>
                    )}
                  </span>
                  <span className="device-snmp">
                    <CommunityChip row={s} />
                  </span>
                  <ChevronDown size={14} className="tech-row-chevron" />
                </button>
                {isOpen && (
                  <div className="device-row-body">
                    <div className="device-facts">
                      <div>
                        <small>Scope</small>
                        <b>{scopeName(scopes, d.scope_id)}</b>
                      </div>
                      <div>
                        <small>Description</small>
                        <b>{desc || "—"}</b>
                      </div>
                      <div>
                        <small>Vendor / platform</small>
                        <b>{d.vendor || "—"}</b>
                      </div>
                      <div>
                        <small>OS guess</small>
                        <b>{d.os_name || "—"}</b>
                      </div>
                      <div>
                        <small>Last seen</small>
                        <b>{timeAgo(d.last_seen)}</b>
                      </div>
                    </div>
                    {d.snmp && (
                      <div className="device-snmp-banner">
                        <div className="community-list sm">
                          <Radio size={13} />
                          <span className="muted-text">SNMP:</span>
                          {(d.snmp.communities || []).map((c: any) => (
                            <span
                              key={c.community}
                              className={cn(
                                "community-chip",
                                c.is_default && "exposed",
                              )}
                            >
                              <KeyRound size={11} />
                              {c.community} <em>{c.version}</em>
                            </span>
                          ))}
                          {d.snmp.system?.vendor && (
                            <span className="mini-tag">
                              {d.snmp.system.vendor}
                            </span>
                          )}
                        </div>
                        <button
                          className="button button-outline button-sm"
                          onClick={() =>
                            setDeviceSnmp({ ip: d.ip_address, snmp: d.snmp })
                          }
                        >
                          Full SNMP details ({(d.snmp.interfaces || []).length}{" "}
                          ifaces · {(d.snmp.hardware || []).length} hw)
                        </button>
                      </div>
                    )}
                    <table className="tech-detail-table">
                      <thead>
                        <tr>
                          <th>Port</th>
                          <th>Service</th>
                          <th>Product</th>
                          <th>Version</th>
                          <th>State</th>
                        </tr>
                      </thead>
                      <tbody>
                        {(d.services || []).map((x: any) => (
                          <tr key={`${x.port}/${x.protocol}`}>
                            <td>
                              <span className="code-chip">
                                {x.port}/{x.protocol}
                              </span>
                            </td>
                            <td>{x.service_name || "—"}</td>
                            <td>{x.product || "—"}</td>
                            <td className="mono">{x.version || "—"}</td>
                            <td>
                              <Badge value={x.state || "open"} kind="status" />
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                    {(s || v) && (
                      <div className="device-audit-grid">
                        {s && (
                          <div className="audit-box">
                            <h4>
                              <Radio size={13} /> SNMP access
                            </h4>
                            <div className="kv">
                              <span>Access verified</span>
                              <b className="snmp-access-level">READ</b>
                            </div>
                            <div className="kv">
                              <span>Community</span>
                              <CommunityChip row={s} />
                            </div>
                            <div className="kv">
                              <span>Protocol</span>
                              <b>{s.protocol || "SNMPv2c"}</b>
                            </div>
                            <small className="snmp-access-note">
                              Write access was not tested.
                            </small>
                            {s.sys_descr && (
                              <div className="kv">
                                <span>sysDescr</span>
                                <b className="mono">{s.sys_descr}</b>
                              </div>
                            )}
                            <div className="kv">
                              <span>Checked</span>
                              <b>
                                {dateShort(s.checked_at)} · #{s.assessment_id}
                              </b>
                            </div>
                          </div>
                        )}
                        {v && (
                          <div className="audit-box">
                            <h4>
                              <ShieldAlert size={13} /> Vendor audit
                            </h4>
                            {(v.observations || []).length ? (
                              v.observations.map((o: any, i: number) => (
                                <div className="obs-line" key={i}>
                                  <Badge
                                    value={o.severity || "info"}
                                    kind="severity"
                                  />
                                  <span>{o.title}</span>
                                </div>
                              ))
                            ) : (
                              <span className="muted-text">
                                No vendor-specific observation
                              </span>
                            )}
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
      {deviceSnmp && (
        <DeviceSnmpModal
          ip={deviceSnmp.ip}
          snmp={deviceSnmp.snmp}
          onClose={() => setDeviceSnmp(null)}
        />
      )}
    </section>
  );
}

/* -------------------------------------------------------- Vendor audit */
export function VendorAudit({
  assessments,
  scopes,
  onExport,
}: {
  assessments: any[];
  scopes: any[];
  onExport: () => void;
}) {
  const [q, setQ] = useState("");
  const rows = [...latestVendorByIp(assessments).values()]
    .filter((r) =>
      `${r.ip_address} ${r.hostname} ${r.vendor} ${(r.observations || []).map((o: any) => o.title).join(" ")}`
        .toLowerCase()
        .includes(q.toLowerCase()),
    )
    .sort(
      (a, b) =>
        Math.min(
          ...(a.observations || []).map((o: any) => SEV_ORDER[o.severity] ?? 5),
          9,
        ) -
        Math.min(
          ...(b.observations || []).map((o: any) => SEV_ORDER[o.severity] ?? 5),
          9,
        ),
    );
  const withObs = rows.filter((r) => (r.observations || []).length).length;
  const vendorFlat = rows.flatMap((r) =>
    (r.observations || []).length
      ? r.observations.map((o: any) => ({
          ip_address: r.ip_address,
          hostname: r.hostname || "",
          vendor: r.vendor || "",
          severity: o.severity || "info",
          title: o.title,
          recommendation: o.recommendation || "",
        }))
      : [
          {
            ip_address: r.ip_address,
            hostname: r.hostname || "",
            vendor: r.vendor || "",
            severity: "informational",
            title: "No vendor-specific observation",
            recommendation: "",
          },
        ],
  );
  const exportVendorCsv = () =>
    downloadBlob(
      `adr-vendor-audit-${new Date().toISOString().slice(0, 10)}.csv`,
      toCsv(vendorFlat, [
        { key: "ip_address", label: "IP address" },
        { key: "hostname", label: "Hostname" },
        { key: "vendor", label: "Vendor" },
        { key: "severity", label: "Severity" },
        { key: "title", label: "Observation" },
        { key: "recommendation", label: "Recommendation" },
      ]),
      "text/csv",
    );
  const exportVendorPdf = () =>
    openPrintReport(
      "Network — Vendor Security Audit",
      `${rows.length} devices · ${withObs} with observations · exported ${new Date().toLocaleString()}`,
      [
        ["Devices", rows.length],
        ["With observations", withObs],
        [
          "Critical/High",
          vendorFlat.filter((x) => ["critical", "high"].includes(x.severity))
            .length,
        ],
      ],
      [
        {
          heading: "Vendor security observations",
          html: htmlTable(vendorFlat, [
            ["IP", (r) => `<b>${esc(r.ip_address)}</b>`],
            ["Hostname", (r) => esc(r.hostname || "—")],
            ["Vendor", (r) => esc(r.vendor || "—")],
            [
              "Severity",
              (r) =>
                sevPill(r.severity === "info" ? "informational" : r.severity),
            ],
            ["Observation", (r) => esc(r.title)],
            ["Recommendation", (r) => esc(r.recommendation || "—")],
          ]),
        },
      ],
    );
  return (
    <section className="panel table-panel">
      <div className="panel-heading">
        <div>
          <h3>Vendor Security Audit</h3>
          <p>
            Latest result per device. Passive checks from service banners and
            exposed management ports — not a configuration compliance
            attestation.
          </p>
        </div>
        <div className="report-actions">
          <div className="export-group">
            <span>Export</span>
            <button
              className="button button-quiet button-sm"
              disabled={!rows.length}
              onClick={exportVendorCsv}
            >
              <FileSpreadsheet size={13} /> CSV
            </button>
            <button
              className="button button-quiet button-sm"
              disabled={!rows.length}
              onClick={exportVendorPdf}
            >
              <FileText size={13} /> PDF
            </button>
          </div>
          <button
            className="button button-outline button-sm"
            onClick={onExport}
          >
            <FileText size={13} /> Full Network PDF
          </button>
          <span className="panel-total">
            {rows.length} DEVICES · {withObs} WITH OBSERVATIONS
          </span>
        </div>
      </div>
      <div className="toolbar inline-toolbar">
        <div className="search-box">
          <Search size={14} />
          <input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Search IP, hostname, vendor or observation"
          />
        </div>
      </div>
      {!rows.length ? (
        <EmptyState
          title="No vendor audit observations"
          detail="Run a network assessment to inspect exposed management services and vendor fingerprints."
        />
      ) : (
        <div className="audit-cards">
          {rows.map((r) => (
            <div className="audit-card" key={r.ip_address}>
              <div className="audit-card-head">
                <div>
                  <strong className="mono">{r.ip_address}</strong>
                  <small>
                    {[
                      r.hostname,
                      targetDescription(scopes, r.scope_id, r.ip_address),
                    ]
                      .filter(Boolean)
                      .join(" · ") || scopeName(scopes, r.scope_id)}
                  </small>
                </div>
                <div className="audit-card-tags">
                  {r.vendor && <span className="mini-tag">{r.vendor}</span>}
                  <Badge value={r.status || "reviewed"} kind="status" />
                </div>
              </div>
              {(r.observations || []).length ? (
                <div className="obs-list">
                  {r.observations.map((o: any, i: number) => (
                    <div className={cn("obs-item", o.severity)} key={i}>
                      <div className="obs-title">
                        <Badge value={o.severity || "info"} kind="severity" />
                        <b>{o.title}</b>
                      </div>
                      {o.recommendation && <p>{o.recommendation}</p>}
                    </div>
                  ))}
                </div>
              ) : (
                <div className="obs-none">
                  No vendor-specific observation for the exposed services.
                </div>
              )}
              <div className="port-chips">
                {(r.services || []).map((x: any) => (
                  <span
                    className="port-chip"
                    key={`${x.port}/${x.protocol}`}
                    title={`${x.product || ""} ${x.version || ""}`}
                  >
                    {x.port}
                    <em>{x.product || x.service_name}</em>
                  </span>
                ))}
              </div>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}

/* ----------------------------------------------------------- SNMP audit */
export function DeviceSnmpModal({
  ip,
  snmp,
  onClose,
}: {
  ip: string;
  snmp: any;
  onClose: () => void;
}) {
  const [sec, setSec] = useState("System");
  const [rawOidSearch, setRawOidSearch] = useState("");
  const [rawOidLimit, setRawOidLimit] = useState(100);
  const sys = snmp.system || {};
  const detectedModel =
    snmp.hardware?.find((item: any) => item.model)?.model || sys.model || "";
  const vendorMib = (snmp.vendor_mib || []).filter(
    (row: any) =>
      !String(row.value || "").includes(
        "No more variables left in this MIB View",
      ),
  );
  const matchingVendorOids = vendorMib.filter((row: any) =>
    `${row.oid} ${row.value}`
      .toLowerCase()
      .includes(rawOidSearch.toLowerCase()),
  );
  const softwareInventory = snmp.resources?.software_inventory || [];
  const sections = [
    "System",
    `Interfaces (${(snmp.interfaces || []).length})`,
    `IP addresses (${(snmp.ip_addresses || []).length})`,
    `ARP / neighbours (${(snmp.arp || []).length + (snmp.neighbors || []).length})`,
    `Hardware (${(snmp.hardware || []).length})`,
    `Software / firmware (${softwareInventory.length})`,
    `Vendor summary (${vendorMib.length})`,
  ];
  const cur = sec.split(" (")[0];
  return (
    <Modal
      title={`SNMP device information · ${ip}`}
      subtitle={
        [sys.sysName, sys.vendor, sys.sysDescr].filter(Boolean).join(" · ") ||
        "Collected over SNMP"
      }
      onClose={onClose}
      wide
    >
      <div className="form-body">
        <div className="community-list">
          {(snmp.communities || []).map((c: any, i: number) => (
            <span
              key={i}
              className={cn("community-chip big", c.is_default && "exposed")}
            >
              <KeyRound size={13} />
              {c.community} <em>{c.version}</em>
              {c.is_default && " · default"}
            </span>
          ))}
          {snmp.collected_at && (
            <span className="muted-text">
              read {dateShort(snmp.collected_at)}
            </span>
          )}
        </div>
        <div className="seg-toggle snmp-sec">
          {sections.map((s) => (
            <button
              key={s}
              className={cur === s.split(" (")[0] ? "active" : ""}
              onClick={() => setSec(s)}
            >
              {s}
            </button>
          ))}
        </div>
        {cur === "System" && (
          <div className="snmp-kv-grid">
            {[
              ["System name", sys.sysName],
              ["Vendor", sys.vendor],
              ["Model / Series", detectedModel],
              ["Description", sys.sysDescr],
              ["Object ID", sys.sysObjectID],
              ["Contact", sys.sysContact],
              ["Location", sys.sysLocation],
              ["Uptime", sys.uptime_human || sys.sysUpTime],
              ["RouterOS version", sys.routeros_version],
            ]
              .filter(([, v]) => v)
              .map(([k, v]) => (
                <div key={k as string}>
                  <small>{k}</small>
                  <b className={k === "Object ID" ? "mono" : ""}>
                    {v as string}
                  </b>
                </div>
              ))}
          </div>
        )}
        {cur === "Interfaces" &&
          ((snmp.interfaces || []).length ? (
            <table className="tech-detail-table">
              <thead>
                <tr>
                  <th>#</th>
                  <th>Name</th>
                  <th>Description / alias</th>
                  <th>Type</th>
                  <th>MAC</th>
                  <th>Admin</th>
                  <th>Oper</th>
                  <th>Speed</th>
                  <th>MTU</th>
                  <th>In / out octets</th>
                </tr>
              </thead>
              <tbody>
                {snmp.interfaces.map((x: any) => (
                  <tr key={x.index}>
                    <td className="mono">{x.index}</td>
                    <td>
                      <b>{x.name}</b>
                    </td>
                    <td className="muted-text">
                      {[x.description, x.alias].filter(Boolean).join(" · ") ||
                        "—"}
                    </td>
                    <td>{x.type}</td>
                    <td className="mono">{x.mac || "—"}</td>
                    <td>
                      <Badge value={x.admin_status} kind="status" />
                    </td>
                    <td>
                      <Badge
                        value={x.oper_status}
                        kind={x.oper_status === "up" ? "status" : "severity"}
                      />
                    </td>
                    <td>{x.speed_mbps ? `${x.speed_mbps} Mbps` : "—"}</td>
                    <td>{x.mtu || "—"}</td>
                    <td className="mono">
                      {x.in_octets || "—"} / {x.out_octets || "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <EmptyState
              title="No interface table"
              detail="The device did not expose IF-MIB over this community."
            />
          ))}
        {cur === "IP addresses" &&
          ((snmp.ip_addresses || []).length ? (
            <table className="tech-detail-table">
              <thead>
                <tr>
                  <th>IPv4 address</th>
                  <th>Netmask</th>
                  <th>ifIndex</th>
                </tr>
              </thead>
              <tbody>
                {snmp.ip_addresses.map((x: any, i: number) => (
                  <tr key={i}>
                    <td className="mono">
                      <b>{x.ip}</b>
                    </td>
                    <td className="mono">{x.netmask || "—"}</td>
                    <td className="mono">{x.if_index || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <EmptyState
              title="No IP table"
              detail="No ipAddrTable entries were returned."
            />
          ))}
        {cur === "ARP / neighbours" && (
          <>
            {(snmp.arp || []).length ? (
              <table className="tech-detail-table">
                <thead>
                  <tr>
                    <th>Neighbour IP</th>
                    <th>MAC</th>
                    <th>ifIndex</th>
                  </tr>
                </thead>
                <tbody>
                  {snmp.arp.map((x: any, i: number) => (
                    <tr key={i}>
                      <td className="mono">{x.ip}</td>
                      <td className="mono">{x.mac}</td>
                      <td className="mono">{x.if_index}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <EmptyState
                title="No ARP cache"
                detail="No ipNetToMedia entries were returned."
              />
            )}
            {(snmp.neighbors || []).length > 0 && (
              <table className="tech-detail-table">
                <thead>
                  <tr>
                    <th>Protocol</th>
                    <th>Remote system</th>
                    <th>Remote port</th>
                  </tr>
                </thead>
                <tbody>
                  {snmp.neighbors.map((x: any, i: number) => (
                    <tr key={i}>
                      <td>
                        <Badge value={x.protocol} kind="neutral" />
                      </td>
                      <td>
                        <b>{x.remote_system}</b>
                      </td>
                      <td className="mono">{x.remote_port}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </>
        )}
        {cur === "Hardware" &&
          ((snmp.hardware || []).length ? (
            <table className="tech-detail-table">
              <thead>
                <tr>
                  <th>Component</th>
                  <th>Description</th>
                  <th>Class</th>
                  <th>Manufacturer</th>
                  <th>Model</th>
                  <th>Serial</th>
                  <th>Hardware rev.</th>
                  <th>Firmware</th>
                  <th>Software rev.</th>
                </tr>
              </thead>
              <tbody>
                {snmp.hardware.map((x: any, i: number) => (
                  <tr key={i}>
                    <td>
                      <b>{x.name || "—"}</b>
                    </td>
                    <td>{x.description || "—"}</td>
                    <td>{x.class || "—"}</td>
                    <td>{x.manufacturer || "—"}</td>
                    <td>{x.model || "—"}</td>
                    <td className="mono">{x.serial || "—"}</td>
                    <td>{x.hardware_revision || "—"}</td>
                    <td className="mono">{x.firmware || "—"}</td>
                    <td className="mono">{x.software_revision || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <EmptyState
              title="No hardware inventory"
              detail="The device did not expose ENTITY-MIB."
            />
          ))}
        {cur.startsWith("Software / firmware") &&
          (softwareInventory.length ? (
            <table className="tech-detail-table">
              <thead>
                <tr>
                  <th>Source</th>
                  <th>Component / software</th>
                  <th>Model</th>
                  <th>Software version</th>
                  <th>Firmware version</th>
                  <th>Hardware revision</th>
                  <th>Software ID / type</th>
                  <th>Installed</th>
                </tr>
              </thead>
              <tbody>
                {softwareInventory.map((x: any, i: number) => (
                  <tr key={i}>
                    <td>{x.source || "—"}</td>
                    <td>
                      <b>{x.name || "—"}</b>
                    </td>
                    <td>{x.model || "—"}</td>
                    <td className="mono">{x.software_version || "—"}</td>
                    <td className="mono">{x.firmware_version || "—"}</td>
                    <td>{x.hardware_revision || "—"}</td>
                    <td className="mono">
                      {[x.software_id, x.type].filter(Boolean).join(" · ") ||
                        "—"}
                    </td>
                    <td>{x.installed_date || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <EmptyState
              title="No software or firmware version exposed"
              detail="The device did not return HOST-RESOURCES-MIB installed software or ENTITY-MIB revision fields. Check vendor-specific OIDs below and allow the SNMP read community to access those MIBs."
            />
          ))}
        {cur === "Vendor summary" && (
          <>
            <p className="muted-text">
              Ringkasan menampilkan field yang berhasil dikenali. Data OID
              mentah tersedia di bagian bawah bila diperlukan.
            </p>
            <div className="snmp-kv-grid">
              {[
                ["Vendor", sys.vendor],
                ["Model / Series", detectedModel],
                [
                  "Software / firmware",
                  sys.routeros_version ||
                    softwareInventory
                      .map((x: any) => x.software_version || x.firmware_version)
                      .filter(Boolean)
                      .join(", "),
                ],
                ["System description", sys.sysDescr],
                ["sysObjectID", sys.sysObjectID],
                ["Enterprise tree", snmp.vendor_oid_root],
              ]
                .filter(([, v]) => v)
                .map(([k, v]) => (
                  <div key={k as string}>
                    <small>{k}</small>
                    <b
                      className={
                        ["sysObjectID", "Enterprise tree"].includes(k as string)
                          ? "mono"
                          : ""
                      }
                    >
                      {v as string}
                    </b>
                  </div>
                ))}
            </div>
            {snmp.vendor_mib_truncated && (
              <div className="callout warning-callout">
                <AlertTriangle size={14} />
                <span>
                  Pengambilan mencapai batas 2.000 OID; data vendor mungkin
                  belum lengkap.
                </span>
              </div>
            )}
            {vendorMib.length ? (
              <details className="snmp-raw-details">
                <summary>
                  Lihat nilai vendor mentah ({vendorMib.length})
                </summary>
                <p className="muted-text">
                  Kolom OID disembunyikan. Arahkan kursor ke nilai untuk melihat
                  OID-nya. Baris “No more variables left” disembunyikan.
                </p>
                <div className="search-box">
                  <Search size={14} />
                  <input
                    value={rawOidSearch}
                    onChange={(e) => {
                      setRawOidSearch(e.target.value);
                      setRawOidLimit(100);
                    }}
                    placeholder="Cari nilai atau OID"
                  />
                </div>
                <table className="tech-detail-table">
                  <thead>
                    <tr>
                      <th>Value</th>
                    </tr>
                  </thead>
                  <tbody>
                    {matchingVendorOids
                      .slice(0, rawOidLimit)
                      .map((x: any, i: number) => (
                        <tr key={`${x.oid}-${i}`}>
                          <td className="mono" title={`OID: ${x.oid}`}>
                            {x.value || "—"}
                          </td>
                        </tr>
                      ))}
                  </tbody>
                </table>
                {matchingVendorOids.length > rawOidLimit && (
                  <button
                    className="button button-outline button-sm"
                    onClick={() => setRawOidLimit((value) => value + 100)}
                  >
                    Tampilkan 100 berikutnya (
                    {matchingVendorOids.length - rawOidLimit} tersisa)
                  </button>
                )}
                {!matchingVendorOids.length && (
                  <p className="muted-text">
                    Tidak ada nilai yang cocok dengan pencarian.
                  </p>
                )}
              </details>
            ) : (
              <EmptyState
                title="Tidak ada OID vendor yang terbaca"
                detail="Perangkat tidak mengekspos nilai pada enterprise subtree, atau pengumpulan detail penuh tidak aktif."
              />
            )}
          </>
        )}
        {(snmp.errors || []).length > 0 && (
          <div className="callout warning-callout">
            <AlertTriangle size={14} />
            <span>{snmp.errors.join("; ")}</span>
          </div>
        )}
      </div>
    </Modal>
  );
}

export function SnmpAudit({
  scopes,
  inventory,
  role,
  notify,
  onRefresh,
}: {
  scopes: any[];
  inventory: any[];
  role: string;
  notify: Notify;
  onRefresh: () => void;
}) {
  const [audits, setAudits] = useState<any[]>([]);
  const [active, setActive] = useState<any>(null);
  const [detail, setDetail] = useState<{ ip: string; snmp: any } | null>(null);
  const [scopeId, setScopeId] = useState("");
  const [target, setTarget] = useState("");
  const [communities, setCommunities] = useState("");
  const [collect, setCollect] = useState(true);
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const canWrite = ["admin", "network_operator"].includes(role);
  const authorizedScopes = scopes.filter((s) => s.status === "authorized");
  const load = async (selectId?: number) => {
    try {
      const rows = await api<any[]>("/api/v1/network/snmp-audits");
      setAudits(rows);
      const id = selectId ?? active?.id ?? rows[0]?.id;
      if (id) setActive(await api<any>(`/api/v1/network/snmp-audits/${id}`));
    } catch (e: any) {
      notify(e.message, "error");
    }
  };
  useEffect(() => {
    load();
  }, []);
  // Poll while a job is running.
  useEffect(() => {
    if (!active || !["queued", "running"].includes(active.status)) return;
    const t = setInterval(() => load(active.id), 3000);
    return () => clearInterval(t);
  }, [active?.id, active?.status]);
  const launch = async () => {
    if (!scopeId || !confirmed) return;
    setBusy(true);
    try {
      const r = await api<any>("/api/v1/network/snmp-audits", {
        method: "POST",
        body: JSON.stringify({
          scope_id: Number(scopeId),
          target,
          communities,
          collect_details: collect,
          authorized: true,
        }),
      });
      notify(`SNMP audit queued (${r.candidate_count} community strings)`);
      setCommunities("");
      setConfirmed(false);
      await load(r.id);
      onRefresh();
    } catch (e: any) {
      notify(e.message, "error");
    } finally {
      setBusy(false);
    }
  };
  const sum = active?.summary || {};
  const deviceDetails = sum.device_details || [];
  const snmpByIp = new Map<string, any>(
    deviceDetails.map((d: any) => [d.ip_address, d]),
  );
  const inventorySnmpByIp = new Map<string, any>(
    (inventory || [])
      .filter((d: any) => d.snmp)
      .map((d: any) => [d.ip_address, d.snmp]),
  );
  const openRouterDetails = (row: any) => {
    const historical = snmpByIp.get(row.ip_address);
    const stored = inventorySnmpByIp.get(row.ip_address);
    const fallback = {
      system: {
        sysName: row.hostname,
        vendor: row.vendor,
        sysDescr: row.sys_descr,
        routeros_version: row.routeros_version,
      },
      communities: (row.communities || []).map((community: string) => ({
        community,
        version: "SNMP",
        is_default: DEFAULTS.has(community),
      })),
      interfaces: [],
      ip_addresses: [],
      arp: [],
      neighbors: [],
      hardware: [],
      resources: {},
      errors: [],
    };
    setDetail({ ip: row.ip_address, snmp: historical || stored || fallback });
  };
  const report = sum.community_report || [];
  const deviceDetailsByIp = new Map<string, any>(
    deviceDetails.map((d: any) => [d.ip_address, d]),
  );
  const snmpDevRows = (sum.devices || []).map((d: any) => {
    const detail = deviceDetailsByIp.get(d.ip_address);
    const hardware =
      detail?.hardware || inventorySnmpByIp.get(d.ip_address)?.hardware || [];
    const softwareRows =
      detail?.resources?.software_inventory ||
      inventorySnmpByIp.get(d.ip_address)?.resources?.software_inventory ||
      [];
    const softwareVersions = [
      ...new Set([
        ...hardware.map((item: any) => item.software_revision).filter(Boolean),
        ...softwareRows
          .map((item: any) => item.software_version)
          .filter(Boolean),
      ]),
    ].join("; ");
    const firmwareVersions = [
      ...new Set([
        ...hardware.map((item: any) => item.firmware).filter(Boolean),
        ...softwareRows
          .map((item: any) => item.firmware_version)
          .filter(Boolean),
      ]),
    ].join("; ");
    const model =
      d.model || hardware.find((item: any) => item.model)?.model || "";
    const sysObjectID =
      d.sys_object_id ||
      detail?.sys_object_id ||
      detail?.system?.sysObjectID ||
      "";
    return {
      ip_address: d.ip_address,
      hostname: d.hostname || "",
      vendor: d.vendor || "",
      model,
      sys_object_id: sysObjectID,
      sys_descr: d.sys_descr || detail?.system?.sysDescr || "",
      routeros_version:
        d.routeros_version || detail?.system?.routeros_version || "",
      software_version: softwareVersions,
      firmware_version: firmwareVersions,
      access: "READ verified (write untested)",
      communities: (d.communities || []).join(" "),
      default_community: d.default_community ? "YES" : "no",
      interfaces: d.interface_count,
      neighbours: d.neighbor_count,
    };
  });
  const exportSnmpCsv = () =>
    downloadBlob(
      `adr-snmp-audit-${active?.id || ""}-${new Date().toISOString().slice(0, 10)}.csv`,
      toCsv(snmpDevRows, [
        { key: "ip_address", label: "IP address" },
        { key: "hostname", label: "Hostname" },
        { key: "vendor", label: "Vendor" },
        { key: "model", label: "Model / Series" },
        { key: "sys_object_id", label: "sysObjectID" },
        { key: "sys_descr", label: "System Description" },
        { key: "routeros_version", label: "RouterOS Version" },
        { key: "software_version", label: "Software Version" },
        { key: "firmware_version", label: "Firmware Version" },
        { key: "communities", label: "SNMP Community" },
      ]),
      "text/csv",
    );
  const deviceReportSections = deviceDetails.flatMap((d: any) => {
    const table = (
      heading: string,
      rows: any[],
      cols: [string, (r: any) => string][],
    ) => ({
      heading: `${d.hostname || "Router"} · ${d.ip_address} — ${heading}`,
      html: rows.length
        ? htmlTable(rows, cols)
        : "<p>No values were returned by the device for this section.</p>",
    });
    const kvRows = (obj: Record<string, unknown>) =>
      Object.entries(obj || {}).map(([field, value]) => ({
        field,
        value: String(value ?? ""),
      }));
    return [
      table("System", kvRows(d.system), [
        ["Field", (r) => esc(r.field)],
        ["Value", (r) => esc(r.value)],
      ]),
      table("Interfaces", d.interfaces || [], [
        ["ifIndex", (r) => esc(r.index)],
        ["Name", (r) => esc(r.name)],
        [
          "Description / alias",
          (r) =>
            esc([r.description, r.alias].filter(Boolean).join(" · ") || "—"),
        ],
        ["Type", (r) => esc(r.type)],
        ["MAC", (r) => esc(r.mac || "—")],
        [
          "Admin / oper",
          (r) => esc(`${r.admin_status || "—"} / ${r.oper_status || "—"}`),
        ],
        ["Speed", (r) => esc(r.speed_mbps ? `${r.speed_mbps} Mbps` : "—")],
        ["MTU", (r) => esc(r.mtu || "—")],
        [
          "In / out octets",
          (r) => esc(`${r.in_octets || "—"} / ${r.out_octets || "—"}`),
        ],
      ]),
      table("IPv4 addresses", d.ip_addresses || [], [
        ["Address", (r) => esc(r.ip)],
        ["Netmask", (r) => esc(r.netmask || "—")],
        ["ifIndex", (r) => esc(r.if_index || "—")],
      ]),
      table("ARP table", d.arp || [], [
        ["Neighbour IP", (r) => esc(r.ip)],
        ["MAC", (r) => esc(r.mac)],
        ["ifIndex", (r) => esc(r.if_index)],
      ]),
      table("Neighbours", d.neighbors || [], [
        ["Protocol", (r) => esc(r.protocol)],
        ["Remote system", (r) => esc(r.remote_system)],
        ["Remote port", (r) => esc(r.remote_port || "—")],
      ]),
      table("Hardware inventory", d.hardware || [], [
        ["Component", (r) => esc(r.name || "—")],
        ["Description", (r) => esc(r.description || "—")],
        ["Class", (r) => esc(r.class || "—")],
        ["Manufacturer", (r) => esc(r.manufacturer || "—")],
        ["Model", (r) => esc(r.model || "—")],
        ["Serial", (r) => esc(r.serial || "—")],
        ["Hardware rev.", (r) => esc(r.hardware_revision || "—")],
        ["Firmware", (r) => esc(r.firmware || "—")],
        ["Software rev.", (r) => esc(r.software_revision || "—")],
      ]),
      table(
        "Software & firmware inventory",
        d.resources?.software_inventory || [],
        [
          ["Source", (r) => esc(r.source || "—")],
          ["Component / software", (r) => esc(r.name || "—")],
          ["Model", (r) => esc(r.model || "—")],
          ["Software version", (r) => esc(r.software_version || "—")],
          ["Firmware version", (r) => esc(r.firmware_version || "—")],
          ["Hardware revision", (r) => esc(r.hardware_revision || "—")],
          [
            "Software ID / type",
            (r) =>
              esc([r.software_id, r.type].filter(Boolean).join(" · ") || "—"),
          ],
          ["Installed", (r) => esc(r.installed_date || "—")],
        ],
      ),
      table(
        "Vendor OID collection summary",
        [
          {
            root: d.vendor_oid_root || "—",
            count: (d.vendor_mib || []).length,
            limit: d.vendor_mib_truncated
              ? "Reached 2,000 OID limit"
              : "Collection completed",
          },
        ],
        [
          ["Enterprise tree", (r) => esc(r.root)],
          ["Values collected", (r) => esc(r.count)],
          ["Status", (r) => esc(r.limit)],
        ],
      ),
      ...(Object.keys(d.resources || {}).length
        ? [
            table("Resources", kvRows(d.resources), [
              ["Resource", (r) => esc(r.field)],
              ["Value", (r) => esc(r.value)],
            ]),
          ]
        : []),
      ...((d.errors || []).length
        ? [
            table(
              "Collection notes",
              (d.errors || []).map((message: string) => ({ message })),
              [["Note", (r) => esc(r.message)]],
            ),
          ]
        : []),
    ];
  });
  const exportSnmpPdf = () =>
    openPrintReport(
      "Network — SNMP Community Audit",
      `Audit #${active?.id} · ${sum.hosts_responded || 0}/${sum.hosts_tested || 0} responded · exported ${new Date().toLocaleString()}`,
      [
        ["Hosts tested", sum.hosts_tested || 0],
        ["Responded", sum.hosts_responded || 0],
        ["On default community", sum.default_community_hosts || 0],
        ["Communities in use", (sum.communities_found || []).length],
      ],
      [
        {
          heading: "Community strings in use",
          html: htmlTable(report, [
            [
              "Community",
              (r) =>
                `<b>${esc(r.community)}</b>${r.is_default ? " (default)" : ""}`,
            ],
            ["Access confirmed", () => "Read only · write not tested"],
            ["Default", (r) => (r.is_default ? "YES" : "no")],
            ["Hosts", (r) => esc((r.hosts || []).length)],
            ["Host list", (r) => esc((r.hosts || []).join(", "))],
          ]),
        },
        {
          heading: "Device summary",
          html: htmlTable(snmpDevRows, [
            ["IP", (r) => `<b>${esc(r.ip_address)}</b>`],
            ["Hostname", (r) => esc(r.hostname || "—")],
            ["Vendor", (r) => esc(r.vendor || "—")],
            ["Model / Series", (r) => esc(r.model || "—")],
            ["sysObjectID", (r) => esc(r.sys_object_id || "—")],
            ["Verified SNMP access", (r) => esc(r.access)],
            ["Communities", (r) => esc(r.communities)],
            [
              "Default?",
              (r) => (r.default_community === "YES" ? sevPill("high") : "no"),
            ],
            ["Ifaces", (r) => esc(r.interfaces)],
            ["Neighbours", (r) => esc(r.neighbours)],
            ["System description", (r) => esc(r.sys_descr || "—")],
            ["RouterOS version", (r) => esc(r.routeros_version || "—")],
          ]),
        },
        ...(deviceReportSections.length
          ? deviceReportSections
          : [
              {
                heading: "Per-router details",
                html: "<p>Full device details were not captured in this audit. Run a new SNMP audit with “Collect full device information” enabled.</p>",
              },
            ]),
      ],
    );
  return (
    <>
      {canWrite && (
        <section className="panel">
          <div className="panel-heading">
            <div>
              <h3>
                <Radio size={15} /> Run SNMP Audit
              </h3>
              <p>
                Read-only SNMP (GET / GETBULK) against an administrator-approved
                scope. Enter the community strings your devices use —{" "}
                <b>public</b> and <b>private</b> are always tried so default
                communities are flagged.
              </p>
            </div>
          </div>
          <div className="form-body">
            <div className="form-grid">
              <label>
                Authorized scope
                <select
                  value={scopeId}
                  onChange={(e) => {
                    setScopeId(e.target.value);
                    const s = authorizedScopes.find(
                      (x) => String(x.id) === e.target.value,
                    );
                    setTarget(
                      s
                        ? s.cidr ||
                            (s.targets || []).map((t: any) => t.ip).join(", ")
                        : "",
                    );
                  }}
                >
                  <option value="">Select scope</option>
                  {authorizedScopes.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.description || s.cidr || `Scope #${s.id}`}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                Targets (within scope)
                <input
                  value={target}
                  onChange={(e) => setTarget(e.target.value)}
                  placeholder="10.0.0.0/24 or 10.0.0.1, 10.0.0.2"
                />
              </label>
            </div>
            <label>
              SNMP community strings
              <textarea
                value={communities}
                onChange={(e) => setCommunities(e.target.value)}
                rows={2}
                placeholder="One per line or comma separated — e.g. your-org-ro, your-org-rw"
              />
              <small>
                Stored only for the duration of the job, then cleared. Max 40
                strings.
              </small>
            </label>
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={collect}
                onChange={(e) => setCollect(e.target.checked)}
              />{" "}
              Collect full device information (system identity, interfaces, IPs,
              ARP, neighbours, hardware, software/firmware revisions, installed
              software where exposed, and up to 2,000 vendor OIDs)
            </label>
            <label className="checkbox-line">
              <input
                type="checkbox"
                checked={confirmed}
                onChange={(e) => setConfirmed(e.target.checked)}
              />{" "}
              I confirm these addresses are authorized for SNMP polling under
              this scope.
            </label>
            <button
              className="button button-primary"
              disabled={!scopeId || !confirmed || busy}
              onClick={launch}
            >
              <Radio size={14} /> {busy ? "Queuing…" : "Start SNMP audit"}
            </button>
          </div>
        </section>
      )}

      {active && (
        <>
          <div className="snmp-hero">
            <div className="snmp-kpi">
              <small>Hosts tested</small>
              <strong>{sum.hosts_tested ?? "—"}</strong>
            </div>
            <div className="snmp-kpi">
              <small>Responded to SNMP</small>
              <strong>{sum.hosts_responded ?? "—"}</strong>
            </div>
            <div className="snmp-kpi danger">
              <small>On a default community</small>
              <strong>{sum.default_community_hosts ?? 0}</strong>
            </div>
            <div className="snmp-kpi wide">
              <small>Community strings in use</small>
              <div className="community-list">
                {report.length ? (
                  report.map((c: any) => (
                    <span
                      key={c.community}
                      className={cn(
                        "community-chip big",
                        c.is_default && "exposed",
                      )}
                    >
                      <KeyRound size={13} />
                      {c.community} <em>{c.hosts.length}</em>
                    </span>
                  ))
                ) : (
                  <span className="muted-text">
                    {["queued", "running"].includes(active.status)
                      ? `Running… ${active.progress}%`
                      : "None responded"}
                  </span>
                )}
              </div>
            </div>
          </div>
          {["queued", "running"].includes(active.status) && (
            <div className="callout subtle-callout">
              <RefreshCw size={14} className="spin" />
              <span>
                Audit {active.status} — {active.progress}% ·{" "}
                {(active.logs || []).slice(-1)[0]?.message || "starting"}
              </span>
            </div>
          )}
          {active.status === "failed" && (
            <div className="callout warning-callout">
              <AlertTriangle size={14} />
              <span>{active.error_message || "SNMP audit failed"}</span>
            </div>
          )}

          <section className="panel table-panel">
            <div className="panel-heading">
              <div>
                <h3>Devices &amp; SNMP Communities</h3>
                <p>
                  Click any router row or use “View details” to inspect its SNMP
                  information.
                </p>
              </div>
              <div className="approval-controls">
                <div className="export-group">
                  <span>Export</span>
                  <button
                    className="button button-quiet button-sm"
                    disabled={!(sum.devices || []).length}
                    onClick={exportSnmpCsv}
                  >
                    <FileSpreadsheet size={13} /> CSV
                  </button>
                  <button
                    className="button button-quiet button-sm"
                    disabled={!(sum.devices || []).length}
                    onClick={exportSnmpPdf}
                  >
                    <FileText size={13} /> PDF
                  </button>
                </div>
                <select
                  className="filter-select"
                  value={active.id}
                  onChange={(e) => load(Number(e.target.value))}
                >
                  {audits.map((a) => (
                    <option key={a.id} value={a.id}>
                      #{a.id} · {dateShort(a.created_at)} · {a.status}
                    </option>
                  ))}
                </select>
                <button
                  className="button button-quiet button-sm"
                  onClick={() => load(active.id)}
                >
                  <RefreshCw size={13} /> Refresh
                </button>
              </div>
            </div>
            <DataTable
              rows={sum.devices || []}
              onRowClick={openRouterDetails}
              columns={[
                {
                  key: "ip_address",
                  label: "Device",
                  render: (r: any) => (
                    <div>
                      <strong className="mono">{r.ip_address}</strong>
                      <small className="cell-sub">
                        {r.hostname ||
                          targetDescription(
                            scopes,
                            active.scope_id,
                            r.ip_address,
                          ) ||
                          "—"}
                      </small>
                    </div>
                  ),
                },
                {
                  key: "vendor",
                  label: "Vendor",
                  render: (r: any) => r.vendor || "—",
                },
                {
                  key: "model",
                  label: "Model / Series",
                  render: (r: any) => (
                    <span
                      title={
                        r.sys_object_id
                          ? `sysObjectID: ${r.sys_object_id}`
                          : undefined
                      }
                    >
                      {r.model || "Not exposed by SNMP"}
                    </span>
                  ),
                },
                {
                  key: "sys_descr",
                  label: "System description",
                  render: (r: any) => (
                    <span
                      className="mono muted-text truncate-cell"
                      title={r.sys_descr}
                    >
                      {r.sys_descr || "—"}
                    </span>
                  ),
                },
                {
                  key: "routeros_version",
                  label: "RouterOS",
                  render: (r: any) =>
                    r.routeros_version ? (
                      <span className="code-chip">{r.routeros_version}</span>
                    ) : (
                      "—"
                    ),
                },
                {
                  key: "communities",
                  label: "Communities",
                  render: (r: any) => (
                    <div className="community-list sm">
                      {(r.communities || []).map((c: string) => (
                        <span
                          key={c}
                          className={cn(
                            "community-chip",
                            DEFAULTS.has(c) && "exposed",
                          )}
                        >
                          <KeyRound size={11} />
                          {c}
                        </span>
                      ))}
                    </div>
                  ),
                },
                {
                  key: "access",
                  label: "SNMP access",
                  render: () => (
                    <div className="snmp-access-cell">
                      <Badge value="READ verified" kind="status" />
                      <small>Write untested</small>
                    </div>
                  ),
                },
                {
                  key: "interface_count",
                  label: "Info",
                  render: (r: any) => (
                    <span className="muted-text">
                      {r.interface_count} ifaces · {r.neighbor_count} nbrs
                    </span>
                  ),
                },
                {
                  key: "detail",
                  label: "",
                  render: (r: any) => (
                    <button
                      className="button button-outline button-sm"
                      onClick={(e) => {
                        e.stopPropagation();
                        openRouterDetails(r);
                      }}
                    >
                      View details
                    </button>
                  ),
                },
              ]}
              emptyTitle={
                active.status === "completed"
                  ? "No device responded to SNMP"
                  : "Audit in progress"
              }
              emptyDetail={
                active.status === "completed"
                  ? "No host answered any of the supplied community strings. This does not prove SNMP is disabled."
                  : "Device results will appear as the audit runs."
              }
            />
            {sum.default_community_hosts > 0 && (
              <div className="callout warning-callout snmp-advice">
                <AlertTriangle size={14} />
                <span>
                  {sum.default_community_hosts} device(s) answer on a default
                  community (public/private). Replace them with long random
                  values, restrict SNMP to the NMS with an ACL, and migrate to
                  SNMPv3 (authPriv).
                </span>
              </div>
            )}
          </section>
        </>
      )}
      {!active && (
        <EmptyState
          title="No SNMP audits yet"
          detail={
            canWrite
              ? "Launch a read-only SNMP audit above to read community strings and device information."
              : "No SNMP audit has been run. Ask a Network Operator to launch one."
          }
          icon={Radio}
        />
      )}
      {detail && (
        <DeviceSnmpModal
          ip={detail.ip}
          snmp={detail.snmp}
          onClose={() => setDetail(null)}
        />
      )}
    </>
  );
}
const DEFAULTS = new Set(["public", "private"]);

/* ---------------------------------------------------- Network Threat Hunt */
export function NetworkThreatHunt({
  scopes,
  role,
  notify,
}: {
  scopes: any[];
  role: string;
  notify: Notify;
}) {
  const [data, setData] = useState<any>(null);
  const [scopeId, setScopeId] = useState("");
  const [busy, setBusy] = useState(false);
  const [query, setQuery] = useState("");
  const [sev, setSev] = useState("all");
  const [open, setOpen] = useState<Record<number, boolean>>({});
  const canWrite = ["admin", "network_operator"].includes(role);
  const load = async () => {
    try {
      setData(
        await api<any>(
          `/api/v1/network/threat-hunt${scopeId ? `?scope_id=${scopeId}` : ""}`,
        ),
      );
    } catch (e: any) {
      notify(e.message, "error");
    }
  };
  useEffect(() => {
    load();
  }, [scopeId]);
  const correlate = async () => {
    setBusy(true);
    try {
      const r = await api<any>(
        `/api/v1/network/threat-hunt/correlate${scopeId ? `?scope_id=${scopeId}` : ""}`,
        { method: "POST" },
      );
      notify(
        `Mapped ${r.services_matched} service versions on ${r.devices_reviewed} devices → +${r.matches_added} new, ${r.matches_updated} updated, ${r.matches_removed} removed`,
      );
      await load();
    } catch (e: any) {
      notify(e.message, "error");
    } finally {
      setBusy(false);
    }
  };
  const s = data?.summary || {};
  const devices = (data?.devices || []).filter((d: any) => d.cve_count > 0);
  const match = (d: any) =>
    `${d.ip_address} ${d.hostname} ${d.vendor}`
      .toLowerCase()
      .includes(query.toLowerCase());
  const rows = devices.filter(match);
  const flat = devices.flatMap((d: any) =>
    (d.items || []).map((c: any) => ({ ...c, ip_address: d.ip_address, hostname: d.hostname })),
  );
  const exportCsv = () =>
    downloadBlob(
      `adr-network-threat-hunt-${new Date().toISOString().slice(0, 10)}.csv`,
      toCsv(flat, [
        { key: "ip_address", label: "IP address" },
        { key: "hostname", label: "Hostname" },
        { key: "cve_id", label: "CVE" },
        { key: "severity", label: "Severity" },
        { key: "cvss_score", label: "CVSS" },
        { key: "product", label: "Product" },
        { key: "version", label: "Version" },
        { key: "port", label: "Port" },
        { key: "is_kev", label: "KEV", value: (r) => (r.is_kev ? "YES" : "") },
        {
          key: "exploit_available",
          label: "Exploit",
          value: (r) => (r.exploit_available ? "YES" : ""),
        },
        { key: "title", label: "Title" },
      ]),
      "text/csv",
    );
  const exportPdf = () =>
    openPrintReport(
      "Network — Threat Hunt (service CVE exposure)",
      `${s.unique_cves || 0} unique CVEs on ${s.devices_with_cves || 0} devices · exported ${new Date().toLocaleString()}`,
      [
        ["Devices with CVEs", s.devices_with_cves || 0],
        ["Unique CVEs", s.unique_cves || 0],
        ["Critical", s.critical || 0],
        ["High", s.high || 0],
        ["CISA KEV", s.kev || 0],
        ["Public exploit", s.exploit_available || 0],
      ],
      [
        {
          heading: "Network device CVE exposure",
          html: htmlTable(flat, [
            ["IP", (r) => `<b>${esc(r.ip_address)}</b>`],
            ["Hostname", (r) => esc(r.hostname || "—")],
            ["CVE", (r) => `<b>${esc(r.cve_id)}</b>`],
            ["Severity", (r) => sevPill(r.severity)],
            ["CVSS", (r) => esc(r.cvss_score ?? "—")],
            ["Service", (r) => esc(`${r.product} ${r.version} (${r.port})`)],
            ["KEV", (r) => (r.is_kev ? "YES" : "")],
            ["Exploit", (r) => (r.exploit_available ? "YES" : "")],
          ]),
        },
      ],
    );
  const sevRank: Record<string, number> = {
    critical: 0,
    high: 1,
    medium: 2,
    low: 3,
  };
  return (
    <>
      <div className="snmp-hero">
        <div className="snmp-kpi">
          <small>Devices with CVEs</small>
          <strong>{s.devices_with_cves ?? "—"}</strong>
        </div>
        <div className="snmp-kpi">
          <small>Unique CVEs</small>
          <strong>{s.unique_cves ?? "—"}</strong>
        </div>
        <div className="snmp-kpi danger">
          <small>Critical / High</small>
          <strong>
            {(s.critical || 0) + (s.high || 0)}
          </strong>
        </div>
        <div className="snmp-kpi wide">
          <small>Priority signals</small>
          <div className="community-list">
            <span className="community-chip big exposed">
              <Flame size={13} />
              CISA KEV {s.kev || 0}
            </span>
            <span className="community-chip big">
              <Zap size={13} />
              Public exploit {s.exploit_available || 0}
            </span>
          </div>
        </div>
      </div>
      <section className="panel table-panel">
        <div className="panel-heading">
          <div>
            <h3>
              <Crosshair size={15} /> Network Threat Hunt
            </h3>
            <p>
              CVEs mapped from each device's Nmap service versions against the
              local Threat Hunt catalogue. Click a device for its matched CVEs.
            </p>
          </div>
          <div className="approval-controls">
            <select
              className="filter-select"
              value={scopeId}
              onChange={(e) => setScopeId(e.target.value)}
            >
              <option value="">All scopes</option>
              {scopes
                .filter((x) => x.status === "authorized")
                .map((x) => (
                  <option key={x.id} value={x.id}>
                    {x.description || x.cidr || `Scope #${x.id}`}
                  </option>
                ))}
            </select>
            <div className="export-group">
              <span>Export</span>
              <button
                className="button button-quiet button-sm"
                disabled={!flat.length}
                onClick={exportCsv}
              >
                <FileSpreadsheet size={13} /> CSV
              </button>
              <button
                className="button button-quiet button-sm"
                disabled={!flat.length}
                onClick={exportPdf}
              >
                <FileText size={13} /> PDF
              </button>
            </div>
            {canWrite && (
              <button
                className="button button-primary button-sm"
                disabled={busy}
                onClick={correlate}
              >
                <Crosshair size={13} className={busy ? "spin" : ""} />{" "}
                {busy ? "Mapping…" : "Map service versions → CVE"}
              </button>
            )}
            <button
              className="button button-quiet button-sm"
              onClick={load}
            >
              <RefreshCw size={13} /> Refresh
            </button>
          </div>
        </div>
        <div className="toolbar inline-toolbar">
          <div className="search-box">
            <Search size={14} />
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search IP, hostname or vendor"
            />
          </div>
          <select
            className="filter-select"
            value={sev}
            onChange={(e) => setSev(e.target.value)}
          >
            <option value="all">All severities</option>
            {["critical", "high", "medium", "low"].map((k) => (
              <option key={k} value={k}>
                {displayType(k)}
              </option>
            ))}
          </select>
        </div>
        {!rows.length ? (
          <EmptyState
            title="No network CVEs mapped yet"
            detail={
              canWrite
                ? "Run an authorized network assessment to collect service versions, then click “Map service versions → CVE”."
                : "No network device CVEs have been mapped. Ask a Network Operator to run the mapping."
            }
            icon={Crosshair}
          />
        ) : (
          <div className="device-rows">
            {rows.map((d: any) => {
              const isOpen = !!open[d.device_id];
              const items = (d.items || []).filter(
                (c: any) => sev === "all" || c.severity === sev,
              );
              return (
                <div
                  className={cn("device-row", isOpen && "open")}
                  key={d.device_id}
                >
                  <button
                    className="device-row-head"
                    onClick={() =>
                      setOpen((o) => ({ ...o, [d.device_id]: !o[d.device_id] }))
                    }
                  >
                    <span className="device-ip">
                      <Server size={13} />
                      <strong className="mono">{d.ip_address}</strong>
                    </span>
                    <span className="device-id">
                      <b>{d.hostname || "—"}</b>
                      <small>{d.vendor || "Vendor not identified"}</small>
                    </span>
                    <span className="sev-mini">
                      {["critical", "high", "medium", "low"].map((k) => (
                        <span
                          key={k}
                          className={cn(
                            "sev-count",
                            k,
                            !d.severity?.[k] && "zero",
                          )}
                          title={displayType(k)}
                        >
                          {d.severity?.[k] || 0}
                        </span>
                      ))}
                    </span>
                    <span className="signal-row">
                      {d.kev > 0 && <span className="signal kev">KEV {d.kev}</span>}
                      {d.exploit > 0 && (
                        <span className="signal exploit">Exploit {d.exploit}</span>
                      )}
                    </span>
                    <span className="tech-count">{d.unique_cves}</span>
                    <ChevronDown size={14} className="tech-row-chevron" />
                  </button>
                  {isOpen && (
                    <div className="device-row-body">
                      <DataTable
                        rows={items.sort(
                          (a: any, b: any) =>
                            (sevRank[a.severity] ?? 5) -
                              (sevRank[b.severity] ?? 5) ||
                            (b.cvss_score || 0) - (a.cvss_score || 0),
                        )}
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
                            key: "service",
                            label: "Service",
                            render: (r) => (
                              <span className="mono muted-text">
                                {r.product} {r.version} · {r.port}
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
                        ]}
                      />
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>
    </>
  );
}

/* ---------------------------------------------------- Snapshot comparison */
export function SnapshotCompare({
  snapshots,
  scopes,
}: {
  snapshots: any[];
  scopes: any[];
}) {
  const sorted = [...snapshots].sort((a, b) => b.id - a.id);
  const [targetId, setTargetId] = useState<string>(
    sorted[0] ? String(sorted[0].id) : "",
  );
  const [baseId, setBaseId] = useState<string>(
    sorted[1] ? String(sorted[1].id) : "",
  );
  const [diff, setDiff] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const label = (s: any) =>
    `NET-${String(s.id).padStart(5, "0")} · ${dateShort(s.created_at)} · ${
      scopes.find((x: any) => x.id === s.scope_id)?.description ||
      scopes.find((x: any) => x.id === s.scope_id)?.cidr ||
      `Scope #${s.scope_id}`
    }`;
  const compare = async () => {
    if (!baseId || !targetId || baseId === targetId) {
      setErr("Pick two different snapshots");
      return;
    }
    setErr("");
    setBusy(true);
    try {
      setDiff(
        await api<any>(
          `/api/v1/network/snapshots/compare?base_id=${baseId}&target_id=${targetId}`,
        ),
      );
    } catch (e: any) {
      setErr(e.message);
    } finally {
      setBusy(false);
    }
  };
  const svcLine = (s: any) =>
    `${s.port}/${s.protocol} ${s.service_name || ""} ${s.product || ""} ${s.version || ""}`.trim();
  if (!snapshots.length) return null;
  const sum = diff?.summary;
  return (
    <section className="panel" style={{ padding: "16px 18px", marginBottom: 16 }}>
      <div className="panel-heading" style={{ border: 0, paddingBottom: 10 }}>
        <div>
          <h3>Compare snapshots</h3>
          <p>Diff devices and open services between two point-in-time captures.</p>
        </div>
      </div>
      <div className="compare-controls">
        <label>
          <small>Baseline (older)</small>
          <select value={baseId} onChange={(e) => setBaseId(e.target.value)}>
            <option value="">—</option>
            {sorted.map((s) => (
              <option key={s.id} value={s.id}>
                {label(s)}
              </option>
            ))}
          </select>
        </label>
        <span className="compare-arrow">→</span>
        <label>
          <small>Compare to (newer)</small>
          <select value={targetId} onChange={(e) => setTargetId(e.target.value)}>
            <option value="">—</option>
            {sorted.map((s) => (
              <option key={s.id} value={s.id}>
                {label(s)}
              </option>
            ))}
          </select>
        </label>
        <button
          className="button button-primary button-sm"
          disabled={busy}
          onClick={compare}
        >
          <RefreshCw size={13} className={busy ? "spin" : ""} /> Compare
        </button>
      </div>
      {err && <div className="form-error">{err}</div>}
      {sum && (
        <>
          <div className="compare-summary">
            <span className="community-chip big new">
              +{sum.new_devices} devices
            </span>
            <span className="community-chip big removed">
              −{sum.removed_devices} devices
            </span>
            <span className="community-chip big">
              {sum.changed_devices} changed
            </span>
            <span className="community-chip big new">
              +{sum.new_services} services
            </span>
            <span className="community-chip big removed">
              −{sum.removed_services} services
            </span>
          </div>
          {diff.new_devices.length > 0 && (
            <div className="compare-block">
              <h4 className="compare-h new">New devices</h4>
              {diff.new_devices.map((d: any) => (
                <div className="compare-item" key={d.ip_address}>
                  <strong className="mono">{d.ip_address}</strong>
                  <span>{d.hostname || d.vendor || "—"}</span>
                  <small>{(d.services || []).length} services</small>
                </div>
              ))}
            </div>
          )}
          {diff.removed_devices.length > 0 && (
            <div className="compare-block">
              <h4 className="compare-h removed">Removed devices</h4>
              {diff.removed_devices.map((d: any) => (
                <div className="compare-item" key={d.ip_address}>
                  <strong className="mono">{d.ip_address}</strong>
                  <span>{d.hostname || d.vendor || "—"}</span>
                </div>
              ))}
            </div>
          )}
          {diff.changed_devices.length > 0 && (
            <div className="compare-block">
              <h4 className="compare-h">Changed devices</h4>
              {diff.changed_devices.map((d: any) => (
                <div className="compare-change" key={d.ip_address}>
                  <strong className="mono">
                    {d.ip_address}
                    {d.hostname ? ` (${d.hostname})` : ""}
                  </strong>
                  {d.new_services.map((s: any, i: number) => (
                    <div className="compare-line new" key={`n${i}`}>
                      + {svcLine(s)}
                    </div>
                  ))}
                  {d.removed_services.map((s: any, i: number) => (
                    <div className="compare-line removed" key={`r${i}`}>
                      − {svcLine(s)}
                    </div>
                  ))}
                  {d.version_changes.map((v: any, i: number) => (
                    <div className="compare-line" key={`v${i}`}>
                      ~ {v.service}: {v.before || "—"} → {v.after || "—"}
                    </div>
                  ))}
                </div>
              ))}
            </div>
          )}
          {!diff.new_devices.length &&
            !diff.removed_devices.length &&
            !diff.changed_devices.length && (
              <p className="muted-text" style={{ marginTop: 10 }}>
                No differences between these snapshots.
              </p>
            )}
        </>
      )}
    </section>
  );
}

/* ---------------------------------------------------- Network drift timeline */
export function NetworkDrift({ scopes }: { scopes: any[] }) {
  const [data, setData] = useState<any>(null);
  const [scopeId, setScopeId] = useState("");
  const load = async () => {
    try {
      setData(
        await api<any>(
          `/api/v1/network/drift${scopeId ? `?scope_id=${scopeId}` : ""}`,
        ),
      );
    } catch {
      setData({ summary: {}, events: [] });
    }
  };
  useEffect(() => {
    load();
  }, [scopeId]);
  const sum = data?.summary || {};
  const events = data?.events || [];
  return (
    <>
      <div className="snmp-hero">
        <div className="snmp-kpi">
          <small>Drift events</small>
          <strong>{sum.events ?? "—"}</strong>
        </div>
        <div className="snmp-kpi danger">
          <small>Services opened</small>
          <strong>{sum.services_opened ?? "—"}</strong>
        </div>
        <div className="snmp-kpi">
          <small>Services closed</small>
          <strong>{sum.services_closed ?? "—"}</strong>
        </div>
        <div className="snmp-kpi">
          <small>New devices</small>
          <strong>{sum.devices_added ?? "—"}</strong>
        </div>
      </div>
      <section className="panel table-panel">
        <div className="panel-heading">
          <div>
            <h3>Exposure drift timeline</h3>
            <p>Service and device changes detected between consecutive snapshots.</p>
          </div>
          <select
            className="filter-select"
            value={scopeId}
            onChange={(e) => setScopeId(e.target.value)}
          >
            <option value="">All scopes</option>
            {scopes
              .filter((x) => x.status === "authorized")
              .map((x) => (
                <option key={x.id} value={x.id}>
                  {x.description || x.cidr || `Scope #${x.id}`}
                </option>
              ))}
          </select>
        </div>
        {!events.length ? (
          <EmptyState
            title="No drift detected"
            detail="Run at least two network assessments on a scope to see exposure changes over time."
            icon={AlertTriangle}
          />
        ) : (
          <div className="drift-timeline">
            {events.map((e: any, i: number) => (
              <div className="drift-event" key={i}>
                <div className="drift-when">
                  <strong>{dateShort(e.at)}</strong>
                  <small>
                    snapshot NET-{String(e.snapshot).padStart(5, "0")}
                  </small>
                </div>
                <div className="drift-body">
                  <div className="compare-summary">
                    {e.new_devices.length > 0 && (
                      <span className="community-chip big new">
                        +{e.new_devices.length} devices
                      </span>
                    )}
                    {e.removed_devices.length > 0 && (
                      <span className="community-chip big removed">
                        −{e.removed_devices.length} devices
                      </span>
                    )}
                    {e.services_opened > 0 && (
                      <span className="community-chip big new">
                        +{e.services_opened} services
                      </span>
                    )}
                    {e.services_closed > 0 && (
                      <span className="community-chip big removed">
                        −{e.services_closed} services
                      </span>
                    )}
                  </div>
                  {e.service_changes.map((c: any, j: number) => (
                    <div
                      className={cn(
                        "compare-line",
                        c.change === "opened" ? "new" : "removed",
                      )}
                      key={j}
                    >
                      {c.change === "opened" ? "+" : "−"} {c.ip_address} {c.service}
                    </div>
                  ))}
                </div>
              </div>
            ))}
          </div>
        )}
      </section>
    </>
  );
}
