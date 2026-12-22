import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type FormEvent,
  type ReactNode,
  type CSSProperties,
  type MouseEvent as ReactMouseEvent,
} from "react";
import {
  Activity,
  AlertCircle,
  AlertTriangle,
  ArrowDownRight,
  ArrowUpRight,
  Boxes,
  Bug,
  CalendarClock,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  CircleHelp,
  Clock3,
  Command,
  Database,
  Download,
  ExternalLink,
  FileSpreadsheet,
  FileText,
  Filter,
  Globe2,
  Layers3,
  LockKeyhole,
  LogOut,
  Menu,
  Plus,
  Radar,
  RefreshCw,
  Search,
  Server,
  Settings2,
  Shield,
  Network,
  Users,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  SquareArrowOutUpRight,
  Terminal,
  Trash2,
  Wifi,
  X,
  Zap,
  Crosshair,
  Flame,
  Gauge,
  Bell,
  Send,
  UserPlus,
  KeyRound,
  Inbox,
  ThumbsUp,
  ThumbsDown,
  Columns3,
} from "lucide-react";
import { api, getApiToken, setApiToken } from "./api";
import {
  cn,
  dateShort,
  timeAgo,
  displayType,
  Badge,
  HttpStatus,
  GroupFilterBar,
  EmptyState,
  PageHeader,
  StatCard,
  DataTable,
  Modal,
  TechIcon,
  downloadBlob,
} from "./ui";
import {
  NetworkInventory,
  VendorAudit,
  SnmpAudit,
  NetworkThreatHunt,
  SnapshotCompare,
  NetworkDrift,
} from "./network";
import { ProjectsPage } from "./projects";
import { CrawlPage } from "./crawl";
import { VaptPage } from "./vapt";
import {
  ServicesByHost,
  TechStackCompact,
  UrlInventory,
  VulnerabilitiesPage,
  TechCveLookup,
  SearchResultDetail,
  ReportsPage,
  openPrintReport,
  htmlTable,
  esc,
  sevPill,
  toCsv,
} from "./features";

type View =
  | "Dashboard"
  | "Asset Groups"
  | "All Findings"
  | "Fix These First"
  | "SLA & Remediation"
  | "New CVEs"
  | "Vulnerabilities"
  | "Incidents"
  | "Projects"
  | "Web Crawler"
  | "Resolved"
  | "Threat Hunt"
  | "Scan Management"
  | "Scan Health"
  | "Object Registry"
  | "TLS & Certs"
  | "DNS & Discovery"
  | "Coverage"
  | "Report History"
  | "Settings"
  | "Notifications"
  | "Ticketing"
  | "VAPT Report"
  | "Activity"
  | "Network"
  | "User & RBAC";

// Certificate dates may be ISO (from the TLS probe) or human strings (SSLScan);
// format the former with an explicit year (validity years matter), pass the latter through.
function fmtCertDate(v: any): string {
  if (!v) return "—";
  if (typeof v !== "string" || !v.includes("T")) return String(v);
  const d = new Date(v);
  if (isNaN(d.getTime())) return v;
  return d.toLocaleString("en-GB", {
    day: "2-digit",
    month: "short",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

type Group = {
  id: number;
  name: string;
  owner: string;
  criticality: string;
  description: string;
  root_domains: any[];
  asset_count: number;
  live_count: number;
  findings_count: number;
  scan_count?: number;
  last_scanned_at?: string;
  scope_status: string;
  created_at?: string;
};
type Tool = {
  key: string;
  name: string;
  category: string;
  binary: string;
  mode: string;
  description: string;
  installed: boolean;
};
type Job = {
  id: number;
  job_type: string;
  tool_name: string;
  group_id: number | null;
  target: string;
  status: string;
  result_summary: any;
  error_message: string;
  created_at: string;
  started_at?: string;
  finished_at?: string;
};

const navMain: { label: View; icon: any }[] = [
  { label: "Dashboard", icon: Radar },
  { label: "Asset Groups", icon: Layers3 },
  { label: "Network", icon: Network },
  { label: "All Findings", icon: Activity },
  { label: "Vulnerabilities", icon: Bug },
  { label: "Incidents", icon: ShieldAlert },
  { label: "Resolved", icon: CheckCircle2 },
  { label: "Threat Hunt", icon: Shield },
  { label: "Scan Management", icon: Terminal },
  { label: "Report History", icon: FileText },
];

// Grouped horizontal top-navigation (ADR SOC shell style).
type NavItem = { label: View; icon: any; adminOnly?: boolean };
const navGroups: {
  label: string;
  icon: any;
  single?: View;
  items?: NavItem[];
}[] = [
  { label: "Dashboard", icon: Radar, single: "Dashboard" },
  {
    label: "Aset & Jaringan",
    icon: Layers3,
    items: [
      { label: "Asset Groups", icon: Layers3 },
      { label: "Network", icon: Network },
      { label: "Object Registry", icon: Inbox },
      { label: "TLS & Certs", icon: KeyRound },
      { label: "DNS & Discovery", icon: Globe2 },
      { label: "Web Crawler", icon: Radar },
    ],
  },
  {
    label: "Findings",
    icon: Activity,
    items: [
      { label: "Fix These First", icon: Flame },
      { label: "SLA & Remediation", icon: Gauge },
      { label: "New CVEs", icon: Zap },
      { label: "All Findings", icon: Activity },
      { label: "Vulnerabilities", icon: Bug },
      { label: "Incidents", icon: ShieldAlert },
      { label: "Resolved", icon: CheckCircle2 },
    ],
  },
  { label: "Projects", icon: Columns3, single: "Projects" },
  {
    label: "Security & Labs",
    icon: Shield,
    items: [
      { label: "Threat Hunt", icon: Shield },
      { label: "Scan Management", icon: Terminal },
      { label: "Scan Health", icon: Activity },
    ],
  },
  {
    label: "Reports",
    icon: FileText,
    items: [
      { label: "Coverage", icon: Gauge },
      { label: "VAPT Report", icon: FileText },
      { label: "Report History", icon: FileText },
      { label: "Activity", icon: Activity },
    ],
  },
  {
    label: "Admin",
    icon: Settings2,
    items: [
      { label: "Settings", icon: Settings2 },
      { label: "Notifications", icon: Bell, adminOnly: true },
      { label: "Ticketing", icon: Send, adminOnly: true },
      { label: "User & RBAC", icon: Users, adminOnly: true },
    ],
  },
];

const TECH_CATEGORIES = [
  "CMS",
  "Message boards",
  "Database managers",
  "Documentation tools",
  "Widgets",
  "Ecommerce",
  "Photo galleries",
  "Wikis",
  "Hosting panels",
  "Analytics",
  "Blogs",
  "JavaScript frameworks",
  "Issue trackers",
  "Video players",
  "Comment systems",
  "Security",
  "Font scripts",
  "Web frameworks",
  "Miscellaneous",
  "Editor",
  "LMS",
  "Web servers",
  "Caching",
  "Rich text editors",
  "JavaScript graphics",
  "Mobile frameworks",
  "Programming languages",
  "Operating systems",
  "Search engines",
  "Webmail",
  "CDN",
  "Marketing automation",
  "Web server extensions",
  "Databases",
  "Maps",
  "Advertising",
  "Network services",
  "Media servers",
  "Webcams",
  "Payment processors",
  "Tag managers",
  "CI",
];

const actions = [
  {
    label: "Full Scan",
    type: "full_scan",
    description: "Discover assets and update service inventory",
  },
  {
    label: "Vulnerability Scan",
    type: "vulnerability_scan",
    description: "Run the safe vulnerability assessment profile",
  },
  {
    label: "Incident Check",
    type: "incident_check",
    description: "Review connected security telemetry",
  },
  {
    label: "Threat Hunt",
    type: "threat_hunt",
    description: "Correlate updated intelligence with inventory",
  },
];

function App() {
  const [view, setView] = useState<View>("Dashboard");
  const [openTabs, setOpenTabs] = useState<View[]>(["Dashboard"]);
  const [authUser, setAuthUser] = useState<any>(null);
  const [authChecked, setAuthChecked] = useState(false);
  const [networkScopes, setNetworkScopes] = useState<any[]>([]);
  const [networkAssessments, setNetworkAssessments] = useState<any[]>([]);
  const [networkInventory, setNetworkInventory] = useState<any[]>([]);
  const [credentialAssessments, setCredentialAssessments] = useState<any[]>([]);
  const [trafficCaptures, setTrafficCaptures] = useState<any[]>([]);
  const [networkSnapshots, setNetworkSnapshots] = useState<any[]>([]);
  const [users, setUsers] = useState<any[]>([]);
  const [groups, setGroups] = useState<Group[]>([]);
  const [dashboard, setDashboard] = useState<any>(null);
  const [findings, setFindings] = useState<any[]>([]);
  const [prioritization, setPrioritization] = useState<any>(null);
  const [cveReplay, setCveReplay] = useState<any>(null);
  const [coverage, setCoverage] = useState<any>(null);
  const [scanHealth, setScanHealth] = useState<any>(null);
  const [registry, setRegistry] = useState<any>(null);
  const [tlsData, setTlsData] = useState<any>(null);
  const [dnsData, setDnsData] = useState<any>(null);
  const [slaData, setSlaData] = useState<any>(null);
  const [vulnerabilities, setVulnerabilities] = useState<any[]>([]); // External CVE catalogue for Threat Hunt
  const [detectedVulnerabilities, setDetectedVulnerabilities] = useState<any[]>(
    [],
  ); // Scanner-confirmed CVE detections
  const [incidents, setIncidents] = useState<any[]>([]);
  const [sources, setSources] = useState<any[]>([]);
  const [matches, setMatches] = useState<any[]>([]);
  const [tools, setTools] = useState<Tool[]>([]);
  const [jobs, setJobs] = useState<Job[]>([]);
  const [schedules, setSchedules] = useState<any[]>([]);
  const [scheduleModal, setScheduleModal] = useState(false);
  const [activity, setActivity] = useState<any[]>([]);
  const [selectedGroup, setSelectedGroup] = useState<Group | null>(null);
  const [groupAssets, setGroupAssets] = useState<any[]>([]);
  const [selectedJob, setSelectedJob] = useState<any>(null);
  const scanLastLogIdRef = useRef(0);
  const [scanModal, setScanModal] = useState<string | null>(null);
  const [scanPresetGroupId, setScanPresetGroupId] = useState<
    number | undefined
  >(undefined);
  const [newIncidentOpen, setNewIncidentOpen] = useState(false);
  const [actionOpen, setActionOpen] = useState(false);
  const [tokenModal, setTokenModal] = useState(false);
  const [tokenDraft, setTokenDraft] = useState(getApiToken());
  const [globalSearch, setGlobalSearch] = useState("");
  const [loading, setLoading] = useState(false);
  const [apiConnected, setApiConnected] = useState(false);
  const [notice, setNotice] = useState<{
    type: "success" | "error";
    text: string;
  } | null>(null);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [openMenu, setOpenMenu] = useState<string | null>(null);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(
    () => localStorage.getItem("adr-sidebar-collapsed") === "1",
  );
  const toggleSidebar = () =>
    setSidebarCollapsed((v) => {
      const n = !v;
      localStorage.setItem("adr-sidebar-collapsed", n ? "1" : "0");
      return n;
    });

  const notify = (text: string, type: "success" | "error" = "success") => {
    setNotice({ type, text });
    window.setTimeout(() => setNotice(null), 4500);
  };

  const loadBase = useCallback(async () => {
    try {
      const [g, t, s] = await Promise.all([
        api<Group[]>("/api/v1/asset-groups"),
        api<Tool[]>("/api/v1/tools"),
        api<any[]>("/api/v1/intel/sources"),
      ]);
      setGroups(g);
      setTools(t);
      setSources(s);
      setApiConnected(true);
      return true;
    } catch (error: any) {
      setApiConnected(false);
      if (!String(error.message).includes("Authentication required"))
        notify(error.message, "error");
      return false;
    }
  }, []);

  const loadView = useCallback(
    async (target: View = view) => {
      setLoading(true);
      try {
        if (target === "Dashboard") {
          const data = await api<any>("/api/v1/dashboard/summary");
          setDashboard(data);
        } else if (target === "Asset Groups") {
          setGroups(await api<Group[]>("/api/v1/asset-groups"));
        } else if (target === "All Findings" || target === "Resolved") {
          const data = await api<any[]>("/api/v1/findings");
          setFindings(
            target === "Resolved"
              ? data.filter((x) =>
                  ["resolved", "false_positive", "accepted_risk"].includes(
                    x.status,
                  ),
                )
              : data.filter(
                  (x) =>
                    !["resolved", "false_positive", "accepted_risk"].includes(
                      x.status,
                    ),
                ),
          );
        } else if (target === "Fix These First") {
          setPrioritization(await api<any>("/api/v1/prioritization"));
        } else if (target === "SLA & Remediation") {
          setSlaData(await api<any>("/api/v1/sla"));
        } else if (target === "New CVEs") {
          setCveReplay(await api<any>("/api/v1/cve-replay"));
        } else if (target === "Coverage") {
          setCoverage(await api<any>("/api/v1/coverage"));
        } else if (target === "Scan Health") {
          setScanHealth(await api<any>("/api/v1/scan-health"));
        } else if (target === "Object Registry") {
          setRegistry(await api<any>("/api/v1/registry"));
        } else if (target === "TLS & Certs") {
          setTlsData(await api<any>("/api/v1/tls"));
        } else if (target === "DNS & Discovery") {
          setDnsData(await api<any>("/api/v1/dns"));
        } else if (target === "Vulnerabilities") {
          setDetectedVulnerabilities(
            await api<any[]>("/api/v1/vulnerabilities"),
          );
        } else if (target === "Incidents") {
          setIncidents(await api<any[]>("/api/v1/incidents"));
        } else if (target === "Threat Hunt") {
          const [src, m] = await Promise.all([
            api<any[]>("/api/v1/intel/sources"),
            api<any[]>("/api/v1/threat-hunt/matches"),
          ]);
          setSources(src);
          setMatches(m);
        } else if (target === "Scan Management") {
          const [j, t, g, sc] = await Promise.all([
            api<Job[]>("/api/v1/scans"),
            api<Tool[]>("/api/v1/tools"),
            api<Group[]>("/api/v1/asset-groups"),
            api<any[]>("/api/v1/schedules"),
          ]);
          setJobs(j);
          setTools(t);
          setGroups(g);
          setSchedules(sc);
        } else if (target === "Network") {
          const [sc, na, inv, ca, tc, ns] = await Promise.all([
            api<any[]>("/api/v1/network/scopes"),
            api<any[]>("/api/v1/network/assessments"),
            api<any[]>("/api/v1/network/inventory"),
            api<any[]>("/api/v1/network/credential-assessments"),
            api<any[]>("/api/v1/network/traffic-captures"),
            api<any[]>("/api/v1/network/snapshots"),
          ]);
          setNetworkScopes(sc);
          setNetworkAssessments(na);
          setNetworkInventory(inv);
          setCredentialAssessments(ca);
          setTrafficCaptures(tc);
          setNetworkSnapshots(ns);
        } else if (target === "User & RBAC") {
          setUsers(await api<any[]>("/api/v1/auth/users"));
        } else if (target === "Settings") {
          const [s, t, a] = await Promise.all([
            api<any[]>("/api/v1/intel/sources"),
            api<Tool[]>("/api/v1/tools"),
            api<any[]>("/api/v1/activity"),
          ]);
          setSources(s);
          setTools(t);
          setActivity(a);
        } else if (target === "Activity") {
          setActivity(await api<any[]>("/api/v1/activity"));
        } else if (target === "Report History") {
          // Report generation is intentionally shown as an empty, honest state until enabled.
        }
      } catch (error: any) {
        notify(error.message, "error");
      } finally {
        setLoading(false);
      }
    },
    [view],
  );

  useEffect(() => {
    api<any>("/api/v1/auth/me")
      .then(setAuthUser)
      .catch(() => setAuthUser(null))
      .finally(() => setAuthChecked(true));
  }, []);
  useEffect(() => {
    if (authUser) loadBase().then(() => loadView("Dashboard"));
  }, [authUser?.id]);
  useEffect(() => {
    if (authUser) loadView(view);
  }, [view, authUser?.id]);
  useEffect(() => {
    if (view !== "Dashboard" || selectedGroup) return;
    const timer = window.setInterval(async () => {
      try {
        setDashboard(await api<any>("/api/v1/dashboard/summary"));
      } catch {
        /* keep last snapshot */
      }
    }, 5000);
    return () => window.clearInterval(timer);
  }, [view, selectedGroup?.id]);
  useEffect(() => {
    if (selectedGroup) {
      api<any[]>(`/api/v1/asset-groups/${selectedGroup.id}/assets`)
        .then(setGroupAssets)
        .catch((e) => notify(e.message, "error"));
    }
  }, [selectedGroup]);
  useEffect(() => {
    if (!selectedJob) return;
    const timer = window.setInterval(async () => {
      try {
        const afterLogId = scanLastLogIdRef.current;
        const data = await api<any>(
          `/api/v1/scans/${selectedJob.id}?after_log_id=${afterLogId}`,
        );
        const newLogs = data.logs || [];
        if (newLogs.length)
          scanLastLogIdRef.current = Math.max(
            scanLastLogIdRef.current,
            ...newLogs.map((log: any) => Number(log.id) || 0),
          );
        setSelectedJob((previous: any) => {
          const previousLogs =
            previous?.id === data.id ? previous.logs || [] : [];
          const mergedLogs = [...previousLogs, ...newLogs];
          return { ...data, logs: mergedLogs };
        });
        if (
          ["completed", "failed", "cancelled", "queue_error"].includes(
            data.status,
          )
        ) {
          clearInterval(timer);
          setJobs((prev) =>
            prev.map((j) => (j.id === data.id ? { ...j, ...data } : j)),
          );
          await loadBase();
          if (selectedGroup?.id) {
            const [freshGroup, freshAssets] = await Promise.all([
              api<Group>(`/api/v1/asset-groups/${selectedGroup.id}`),
              api<any[]>(`/api/v1/asset-groups/${selectedGroup.id}/assets`),
            ]);
            setSelectedGroup(freshGroup);
            setGroupAssets(freshAssets);
          }
          await loadView("Scan Management");
        }
      } catch {
        /* keep the last visible execution state */
      }
    }, 1500);
    return () => clearInterval(timer);
  }, [selectedJob?.id, selectedJob?.status, selectedGroup?.id]);

  const navigate = (target: View) => {
    setSelectedGroup(null);
    setView(target);
    setOpenTabs((tabs) => (tabs.includes(target) ? tabs : [...tabs, target]));
    setMobileNavOpen(false);
    setOpenMenu(null);
  };
  const closeTab = (target: View, e?: ReactMouseEvent) => {
    e?.stopPropagation();
    setOpenTabs((tabs) => {
      const next = tabs.filter((t) => t !== target);
      if (target === view) {
        const idx = tabs.indexOf(target);
        const fallback = next[idx - 1] || next[0] || "Dashboard";
        setView(fallback);
        if (!next.length) return ["Dashboard"];
      }
      return next.length ? next : ["Dashboard"];
    });
  };
  useEffect(() => {
    if (!openMenu) return;
    const close = (e: MouseEvent) => {
      if (!(e.target as HTMLElement).closest(".topnav-group")) setOpenMenu(null);
    };
    document.addEventListener("click", close);
    return () => document.removeEventListener("click", close);
  }, [openMenu]);
  const refresh = async () => {
    await loadBase();
    await loadView(view);
    if (selectedGroup)
      api<any[]>(`/api/v1/asset-groups/${selectedGroup.id}/assets`)
        .then(setGroupAssets)
        .catch(() => undefined);
  };

  const startJob = async (form: any) => {
    try {
      const result = await api<any>("/api/v1/scans", {
        method: "POST",
        body: JSON.stringify(form),
      });
      setScanModal(null);
      setScanPresetGroupId(undefined);
      setSelectedGroup(null);
      setView("Scan Management");
      await loadView("Scan Management");
      const job = await api<any>(`/api/v1/scans/${result.id}`);
      scanLastLogIdRef.current = Math.max(
        0,
        ...(job.logs || []).map((log: any) => Number(log.id) || 0),
      );
      setSelectedJob(job);
      notify(`Job #${result.id} queued`);
    } catch (e: any) {
      notify(e.message, "error");
    }
  };

  const handleLogin = (user: any) => {
    setAuthUser(user);
    setView("Dashboard");
  };
  const handleLogout = async () => {
    try {
      await api("/api/v1/auth/logout", { method: "POST" });
    } catch {
      /* local token is still cleared */
    }
    setApiToken("");
    setTokenDraft("");
    setAuthUser(null);
    setSelectedGroup(null);
    setView("Dashboard");
  };

  const startSync = async (source = "all") => {
    try {
      await api("/api/v1/intel/sync?source_key=" + encodeURIComponent(source), {
        method: "POST",
      });
      notify(
        source === "all"
          ? "Intelligence synchronization queued"
          : `${source} synchronization queued`,
      );
      await loadView("Threat Hunt");
    } catch (e: any) {
      notify(e.message, "error");
    }
  };

  const cancelScanJob = async (job: any) => {
    if (
      !window.confirm(
        `Cancel scan job #${job.id} (${job.target || "workflow"})? The active CLI process will be terminated.`,
      )
    )
      return;
    try {
      await api(`/api/v1/scans/${job.id}/cancel`, { method: "POST" });
      notify(`Scan job #${job.id} cancellation requested`);
      await refresh();
    } catch (e: any) {
      notify(e.message, "error");
    }
  };

  const createSchedule = async (form: any) => {
    try {
      await api("/api/v1/schedules", {
        method: "POST",
        body: JSON.stringify(form),
      });
      setScheduleModal(false);
      await loadView("Scan Management");
      notify("Scan schedule created");
    } catch (e: any) {
      notify(e.message, "error");
    }
  };
  const toggleSchedule = async (row: any, enabled: boolean) => {
    try {
      await api(`/api/v1/schedules/${row.id}`, {
        method: "PATCH",
        body: JSON.stringify({ enabled }),
      });
      await loadView("Scan Management");
      notify(enabled ? "Schedule enabled" : "Schedule paused");
    } catch (e: any) {
      notify(e.message, "error");
    }
  };
  const deleteSchedule = async (row: any) => {
    if (!window.confirm(`Delete schedule \"${row.name}\"?`)) return;
    try {
      await api(`/api/v1/schedules/${row.id}`, { method: "DELETE" });
      await loadView("Scan Management");
      notify("Schedule deleted");
    } catch (e: any) {
      notify(e.message, "error");
    }
  };

  const runCorrelation = async () => {
    try {
      await api("/api/v1/intel/correlate", { method: "POST" });
      notify("Asset correlation queued");
    } catch (e: any) {
      notify(e.message, "error");
    }
  };

  const body = selectedGroup ? (
    <GroupDetail
      group={selectedGroup}
      assets={groupAssets}
      onBack={() => {
        setSelectedGroup(null);
        loadBase();
      }}
      onScan={(type) => {
        setScanPresetGroupId(selectedGroup.id);
        setScanModal(type);
      }}
      onRefresh={() =>
        api<any[]>(`/api/v1/asset-groups/${selectedGroup.id}/assets`).then(
          setGroupAssets,
        )
      }
      onCancelJob={cancelScanJob}
      notify={notify}
      role={authUser?.role || "viewer"}
    />
  ) : view === "Dashboard" ? (
    <Dashboard data={dashboard} onNavigate={navigate} />
  ) : view === "Asset Groups" ? (
    <AssetGroups
      groups={groups}
      onOpen={(g) => setSelectedGroup(g)}
      onRefresh={refresh}
    />
  ) : view === "Network" ? (
    <NetworkPage
      scopes={networkScopes}
      assessments={networkAssessments}
      inventory={networkInventory}
      credentials={credentialAssessments}
      captures={trafficCaptures}
      snapshots={networkSnapshots}
      role={authUser?.role || "viewer"}
      onRefresh={() => loadView("Network")}
      notify={notify}
    />
  ) : view === "User & RBAC" ? (
    <UsersPage
      users={users}
      onRefresh={() => loadView("User & RBAC")}
      notify={notify}
    />
  ) : view === "Notifications" ? (
    <NotificationsPage notify={notify} />
  ) : view === "Ticketing" ? (
    <TicketingPage notify={notify} />
  ) : view === "SLA & Remediation" ? (
    <SlaPage
      data={slaData}
      onRefresh={() => loadView("SLA & Remediation")}
      onOpenFindings={() => navigate("All Findings")}
    />
  ) : view === "Coverage" ? (
    <CoveragePage
      data={coverage}
      onRefresh={() => loadView("Coverage")}
      onNavigate={navigate}
    />
  ) : view === "Scan Health" ? (
    <ScanHealthPage
      data={scanHealth}
      onRefresh={() => loadView("Scan Health")}
      onNavigate={navigate}
    />
  ) : view === "Object Registry" ? (
    <RegistryPage
      data={registry}
      onRefresh={() => loadView("Object Registry")}
    />
  ) : view === "TLS & Certs" ? (
    <TlsPage
      data={tlsData}
      role={authUser?.role || "viewer"}
      onRefresh={() => loadView("TLS & Certs")}
      notify={notify}
    />
  ) : view === "DNS & Discovery" ? (
    <DnsPage
      data={dnsData}
      role={authUser?.role || "viewer"}
      onRefresh={() => loadView("DNS & Discovery")}
      notify={notify}
    />
  ) : view === "Fix These First" ? (
    <PrioritizationPage
      data={prioritization}
      onRefresh={() => loadView("Fix These First")}
      onOpenVulns={() => navigate("Vulnerabilities")}
    />
  ) : view === "New CVEs" ? (
    <NewCvesPage
      data={cveReplay}
      role={authUser?.role || "viewer"}
      onRefresh={() => loadView("New CVEs")}
      notify={notify}
    />
  ) : view === "All Findings" ? (
    <FindingsPage
      rows={findings}
      resolved={false}
      onRefresh={refresh}
      notify={notify}
    />
  ) : view === "Resolved" ? (
    <FindingsPage
      rows={findings}
      resolved
      onRefresh={refresh}
      notify={notify}
    />
  ) : view === "Vulnerabilities" ? (
    <VulnerabilitiesPage
      rows={detectedVulnerabilities}
      groups={groups}
      onRefresh={refresh}
      notify={notify}
    />
  ) : view === "Incidents" ? (
    <IncidentsPage
      rows={incidents}
      onCreate={() => setNewIncidentOpen(true)}
      onRefresh={refresh}
      notify={notify}
    />
  ) : view === "Projects" ? (
    <ProjectsPage role={authUser?.role || "viewer"} notify={notify} />
  ) : view === "Web Crawler" ? (
    <CrawlPage
      role={authUser?.role || "viewer"}
      notify={notify}
      groups={groups}
    />
  ) : view === "VAPT Report" ? (
    <VaptPage
      role={authUser?.role || "viewer"}
      notify={notify}
      groups={groups}
    />
  ) : view === "Threat Hunt" ? (
    <ThreatHuntPage
      sources={sources}
      matches={matches}
      vulnerabilities={vulnerabilities}
      onSync={startSync}
      onCorrelate={runCorrelation}
      onRefresh={refresh}
    />
  ) : view === "Scan Management" ? (
    <ScanPage
      groups={groups}
      tools={tools}
      jobs={jobs}
      schedules={schedules}
      role={authUser?.role || "viewer"}
      onCancelJob={cancelScanJob}
      onRefresh={refresh}
      onRunTool={startJob}
      onCreateSchedule={() => setScheduleModal(true)}
      onToggleSchedule={toggleSchedule}
      onDeleteSchedule={deleteSchedule}
      onSelectJob={async (j: Job) => {
        const job = await api<any>(`/api/v1/scans/${j.id}`);
        scanLastLogIdRef.current = Math.max(
          0,
          ...(job.logs || []).map((log: any) => Number(log.id) || 0),
        );
        setSelectedJob(job);
      }}
    />
  ) : view === "Report History" ? (
    <ReportsPage notify={notify} />
  ) : view === "Activity" ? (
    <ActivityPage rows={activity} onRefresh={refresh} />
  ) : (
    <SettingsPage
      sources={sources}
      tools={tools}
      activity={activity}
      onSync={startSync}
      onRefresh={refresh}
      onToken={() => setTokenModal(true)}
    />
  );

  if (!authChecked)
    return (
      <div className="auth-loading">ADR / Initializing secure session…</div>
    );
  if (!authUser) return <LoginPage onLogin={handleLogin} />;

  return (
    <div className="app-shell app-shell-topnav">
      <header className="topnav">
        <div className="topnav-brand">
          <div className="brand-mark brand-image">
            <span>ADR</span>
            <img
              src="/adr-logo.png?v=2"
              alt="ADR"
              onError={(e) => {
                e.currentTarget.style.display = "none";
              }}
            />
          </div>
          <div className="brand-text">
            <strong>Attack Surface</strong>
            <small>Management</small>
          </div>
        </div>
        <button
          className="mobile-menu icon-button"
          onClick={() => setMobileNavOpen(!mobileNavOpen)}
        >
          <Menu size={18} />
        </button>
        <nav className={cn("topnav-menu", mobileNavOpen && "mobile-open")}>
          {navGroups.map((group) => {
            const Icon = group.icon;
            if (group.single) {
              return (
                <button
                  key={group.label}
                  className={cn(
                    "topnav-link",
                    view === group.single && !selectedGroup && "active",
                  )}
                  onClick={() => navigate(group.single as View)}
                >
                  <Icon size={15} strokeWidth={1.9} />
                  <span>{group.label}</span>
                </button>
              );
            }
            const items = (group.items || []).filter(
              (it) => !it.adminOnly || authUser?.role === "admin",
            );
            if (!items.length) return null;
            const groupActive =
              !selectedGroup && items.some((it) => it.label === view);
            const isOpen = openMenu === group.label;
            return (
              <div
                key={group.label}
                className={cn("topnav-group", isOpen && "open")}
              >
                <button
                  className={cn("topnav-link", groupActive && "active")}
                  onClick={() => setOpenMenu(isOpen ? null : group.label)}
                >
                  <Icon size={15} strokeWidth={1.9} />
                  <span>{group.label}</span>
                  <ChevronDown size={13} className="topnav-caret" />
                </button>
                {isOpen && (
                  <div className="topnav-dropdown">
                    {items.map((it) => {
                      const ItemIcon = it.icon;
                      return (
                        <button
                          key={it.label}
                          className={cn(
                            "topnav-dropdown-item",
                            view === it.label && !selectedGroup && "active",
                          )}
                          onClick={() => navigate(it.label)}
                        >
                          <ItemIcon size={15} />
                          <span>{it.label}</span>
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>
            );
          })}
        </nav>
        <div className="topnav-right">
          <div className="topnav-action-wrap">
            <button
              className={cn("add-button", actionOpen && "open")}
              onClick={() => setActionOpen(!actionOpen)}
            >
              <Plus size={15} />
              <span>Add</span>
              <ChevronDown size={13} className="add-chevron" />
            </button>
            {actionOpen && (
              <div className="action-menu">
                {actions.map((a) => (
                  <button
                    key={a.type}
                    onClick={() => {
                      setActionOpen(false);
                      setScanPresetGroupId(undefined);
                      setScanModal(a.type);
                    }}
                  >
                    <span>{a.label}</span>
                    <small>{a.description}</small>
                  </button>
                ))}
                <button
                  onClick={() => {
                    setActionOpen(false);
                    navigate("Scan Management");
                  }}
                >
                  <span>Individual Tool</span>
                  <small>Run one registered CLI tool</small>
                </button>
              </div>
            )}
          </div>
          <div className="system-status">
            <span className={cn("status-dot", !apiConnected && "offline")} />{" "}
            {apiConnected ? "API connected" : "API unavailable"}
          </div>
          <button className="button button-quiet button-sm" onClick={refresh}>
            <RefreshCw size={13} className={loading ? "spin" : ""} /> Refresh
          </button>
          <div className="topnav-account">
            <div className="avatar">
              {String(authUser?.username || "A")
                .slice(0, 2)
                .toUpperCase()}
            </div>
            <div className="account-info">
              <strong>{authUser?.username || "Operator"}</strong>
              <small>{displayType(authUser?.role || "viewer")}</small>
            </div>
            <button
              className="logout-icon"
              title="Sign out"
              onClick={handleLogout}
            >
              <LogOut size={15} />
            </button>
          </div>
        </div>
      </header>
      <div className="doc-tabs" role="tablist">
        {openTabs.map((t) => (
          <div
            key={t}
            role="tab"
            aria-selected={t === view}
            className={cn("doc-tab", t === view && "active")}
            onClick={() => navigate(t)}
          >
            <span className="doc-tab-label">{t}</span>
            {openTabs.length > 1 && (
              <button
                className="doc-tab-close"
                aria-label={`Close ${t}`}
                onClick={(e) => closeTab(t, e)}
              >
                <X size={12} />
              </button>
            )}
          </div>
        ))}
      </div>
      <main className="main-content">
        <div className="content-area">{body}</div>
      </main>
      {scanModal && (
        <ScanModal
          type={scanModal}
          groups={groups}
          tools={tools}
          initialGroupId={scanPresetGroupId}
          onClose={() => {
            setScanModal(null);
            setScanPresetGroupId(undefined);
          }}
          onSubmit={startJob}
        />
      )}
      {scheduleModal && (
        <ScheduleModal
          groups={groups}
          onClose={() => setScheduleModal(false)}
          onSubmit={createSchedule}
        />
      )}
      {newIncidentOpen && (
        <IncidentModal
          onClose={() => setNewIncidentOpen(false)}
          onSubmit={async (form) => {
            try {
              await api("/api/v1/incidents", {
                method: "POST",
                body: JSON.stringify(form),
              });
              setNewIncidentOpen(false);
              await loadView("Incidents");
              notify("Incident created");
            } catch (e: any) {
              notify(e.message, "error");
            }
          }}
        />
      )}
      {selectedJob && (
        <JobDrawer
          job={selectedJob}
          onClose={() => {
            setSelectedJob(null);
            scanLastLogIdRef.current = 0;
          }}
        />
      )}
      {tokenModal && (
        <TokenModal
          initial={tokenDraft}
          onClose={() => setTokenModal(false)}
          onSave={async (token) => {
            setApiToken(token);
            setTokenDraft(token);
            setTokenModal(false);
            try {
              setAuthUser(await api<any>("/api/v1/auth/me"));
              await refresh();
            } catch (e: any) {
              setApiToken("");
              setAuthUser(null);
              notify(e.message, "error");
            }
          }}
        />
      )}
      {notice && (
        <div className={cn("toast", notice.type)}>
          {notice.type === "success" ? (
            <CheckCircle2 size={16} />
          ) : (
            <AlertCircle size={16} />
          )}
          {notice.text}
          <button onClick={() => setNotice(null)}>
            <X size={14} />
          </button>
        </div>
      )}
    </div>
  );
}

function Dashboard({
  data,
  onNavigate,
}: {
  data: any;
  onNavigate: (v: View) => void;
}) {
  const severities = [
    "critical",
    "high",
    "medium",
    "low",
    "informational",
  ] as const;
  const severity = data?.severity;
  const totalSeverity = severities.reduce(
    (total, key) => total + (severity?.[key] ?? 0),
    0,
  );
  const categories: { name: string; count: number }[] = data?.categories ?? [];
  const maxCategoryCount = Math.max(
    1,
    ...categories.map((category) => category.count),
  );
  const priorityFindings = data?.priority_findings;
  const findings = priorityFindings ?? data?.recent_findings ?? [];
  const runningJobs = data?.running_jobs ?? [];
  const runningJobIds = new Set(runningJobs.map((job: Job) => job.id));
  const recentJobs = (data?.recent_jobs ?? []).filter(
    (job: Job) => !runningJobIds.has(job.id),
  );

  return (
    <div className="dashboard-overview">
      <div className="page-header">
        <div>
          <h1>Attack Surface Overview</h1>
          {data?.updated_at && <p>Updated {timeAgo(data.updated_at)}</p>}
        </div>
        <div className="page-header-actions">
          <button
            className="button button-primary"
            onClick={() => onNavigate("All Findings")}
          >
            Review findings <ChevronRight size={15} />
          </button>
        </div>
      </div>

      <div className="stats-grid four-stats">
        <StatCard
          label="Total Assets"
          value={data?.total_assets ?? "—"}
          note="Across your asset groups"
          icon={Globe2}
          onClick={() => onNavigate("Asset Groups")}
        />
        <StatCard
          label="Live Hosts"
          value={data?.live_assets ?? "—"}
          note="HTTP 2xx–3xx responses"
          icon={Wifi}
          onClick={() => onNavigate("Asset Groups")}
        />
        <StatCard
          label="Open Findings"
          value={data?.open_vulnerabilities ?? "—"}
          note="Across all severity levels"
          icon={ShieldAlert}
          onClick={() => onNavigate("All Findings")}
        />
        <StatCard
          label="Critical Findings"
          value={severity?.critical ?? "—"}
          note="Open findings rated critical"
          icon={AlertTriangle}
          tone={severity?.critical > 0 ? "critical" : "muted"}
          onClick={() => onNavigate("All Findings")}
        />
      </div>

      <div className="dashboard-primary">
        <section
          className="panel dashboard-findings"
          aria-labelledby="dashboard-findings-heading"
        >
          <div className="panel-heading">
            <div>
              <h3 id="dashboard-findings-heading">
                {priorityFindings ? "Priority Findings" : "Recent Findings"}
              </h3>
              <p>
                {priorityFindings
                  ? "Open critical and high-severity findings"
                  : "Latest observations across the inventory"}
              </p>
            </div>
          </div>
          {data ? (
            <DataTable
              rows={findings}
              columns={[
                {
                  key: "title",
                  label: "Finding",
                  render: (r) => (
                    <div>
                      <strong className="table-strong">{r.title}</strong>
                      <small className="cell-sub mono">{r.asset || "—"}</small>
                    </div>
                  ),
                },
                {
                  key: "severity",
                  label: "Severity",
                  render: (r) => <Badge value={r.severity} kind="severity" />,
                },
                {
                  key: "status",
                  label: "Status",
                  render: (r) => <Badge value={r.status} kind="status" />,
                },
                {
                  key: "last_seen",
                  label: "Last Seen",
                  render: (r) => (
                    <span className="muted-text">{timeAgo(r.last_seen)}</span>
                  ),
                },
              ]}
              emptyTitle={
                priorityFindings
                  ? "No priority findings"
                  : "No findings recorded"
              }
              emptyDetail={
                priorityFindings
                  ? "No open critical or high-severity findings."
                  : "Discovery and assessment results will appear here."
              }
            />
          ) : (
            <p className="dashboard-data-placeholder">
              Findings data is pending.
            </p>
          )}
        </section>

        <section
          className="panel dashboard-activity"
          aria-labelledby="dashboard-activity-heading"
        >
          <div className="panel-heading">
            <h3 id="dashboard-activity-heading">Scan Activity</h3>
            <button
              className="text-link"
              onClick={() => onNavigate("Scan Management")}
            >
              View jobs <ChevronRight size={13} />
            </button>
          </div>
          <div className="activity-mini-list">
            {runningJobs.length > 0 && <h4>Active jobs</h4>}
            {runningJobs.map((job: Job & { current_stage?: string }) => (
              <DashboardJob key={job.id} job={job} active />
            ))}
            {recentJobs.length > 0 && <h4>Recent jobs</h4>}
            {recentJobs.map((job: Job & { current_stage?: string }) => (
              <DashboardJob key={job.id} job={job} />
            ))}
            {data && !runningJobs.length && !recentJobs.length && (
              <EmptyState
                title="No scan activity"
                detail="Execution history will appear here."
                icon={Terminal}
              />
            )}
          </div>
          {!data && (
            <p className="dashboard-data-placeholder">
              Activity data is pending.
            </p>
          )}
        </section>
      </div>

      {data && (
        <div className="dashboard-secondary">
          <div className="dashboard-grid two-col">
            <section className="panel">
              <div className="panel-heading">
                <h3>Open Findings by Severity</h3>
                <span className="panel-total">{totalSeverity} total</span>
              </div>
              <div className="severity-bars">
                {severities.map((key) => {
                  const count = severity?.[key] ?? 0;
                  return (
                    <div className="severity-row" key={key}>
                      <div className="severity-label">
                        <Badge value={key} kind="severity" />
                        <strong>{count}</strong>
                      </div>
                      <div className="bar-track" aria-hidden="true">
                        <div
                          className={cn("bar-fill", key)}
                          style={{
                            width: `${totalSeverity ? (count / totalSeverity) * 100 : 0}%`,
                          }}
                        />
                      </div>
                    </div>
                  );
                })}
              </div>
            </section>
            <section className="panel">
              <div className="panel-heading">
                <h3>Findings by Category</h3>
                <span className="panel-total">
                  {categories.reduce(
                    (total, category) => total + category.count,
                    0,
                  )}{" "}
                  total
                </span>
              </div>
              {categories.length ? (
                <div className="category-bars">
                  {categories.slice(0, 5).map((category) => (
                    <div className="category-row" key={category.name}>
                      <div className="category-meta">
                        <span>{displayType(category.name)}</span>
                        <strong>{category.count}</strong>
                      </div>
                      <div className="bar-track" aria-hidden="true">
                        <div
                          className="bar-fill"
                          style={{
                            width: `${(category.count / maxCategoryCount) * 100}%`,
                          }}
                        />
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <EmptyState
                  title="No categorized findings"
                  detail="Results will appear after discovery and assessment."
                  icon={Filter}
                />
              )}
            </section>
          </div>

          <div className="dashboard-grid two-col">
            <section className="panel">
              <div className="panel-heading">
                <h3>Workspace Summary</h3>
              </div>
              <div className="info-list">
                <div>
                  <button
                    className="text-link"
                    onClick={() => onNavigate("Asset Groups")}
                  >
                    Asset groups <ChevronRight size={13} />
                  </button>
                  <strong>{data.asset_groups ?? "—"}</strong>
                </div>
                <div>
                  <button
                    className="text-link"
                    onClick={() => onNavigate("Incidents")}
                  >
                    Open incidents <ChevronRight size={13} />
                  </button>
                  <strong>{data.open_incidents ?? "—"}</strong>
                </div>
                <div>
                  <button
                    className="text-link"
                    onClick={() => onNavigate("Scan Management")}
                  >
                    Scans this week <ChevronRight size={13} />
                  </button>
                  <strong>{data.scans_this_week ?? "—"}</strong>
                </div>
              </div>
            </section>
            <section className="panel">
              <div className="panel-heading">
                <h3>Intelligence Sources</h3>
                <button
                  className="text-link"
                  onClick={() => onNavigate("Threat Hunt")}
                >
                  View sources <ChevronRight size={13} />
                </button>
              </div>
              <div className="source-mini-list">
                {(data.intel_sources || []).slice(0, 5).map((source: any) => (
                  <div key={source.key} className="source-mini">
                    <span
                      className={cn(
                        "health-dot",
                        source.status === "healthy"
                          ? "good"
                          : source.status === "failed"
                            ? "bad"
                            : "idle",
                      )}
                    />
                    <span>{source.name}</span>
                    <small>
                      {source.last_success_at
                        ? timeAgo(source.last_success_at)
                        : displayType(source.status)}
                    </small>
                  </div>
                ))}
              </div>
            </section>
          </div>
        </div>
      )}
    </div>
  );
}

function DashboardJob({
  job,
  active = false,
}: {
  job: Job & { current_stage?: string };
  active?: boolean;
}) {
  const timestamp = active ? job.started_at : job.created_at;
  return (
    <div className="activity-mini">
      <span className="mini-job-icon">
        <Terminal size={14} />
      </span>
      <div>
        <strong>
          #{job.id} · {displayType(job.job_type)}
        </strong>
        <small>{job.target || "Asset group workflow"}</small>
        <small>
          {[
            displayType(job.current_stage || "workflow"),
            timestamp && dateShort(timestamp),
          ]
            .filter(Boolean)
            .join(" · ")}
        </small>
      </div>
      <Badge value={job.status} kind="status" />
    </div>
  );
}

function AssetGroups({
  groups,
  onOpen,
  onRefresh,
}: {
  groups: Group[];
  onOpen: (g: Group) => void;
  onRefresh: () => void;
}) {
  const [query, setQuery] = useState("");
  const rows = groups.filter((g) =>
    `${g.name} ${g.owner} ${g.root_domains.map((x) => x.value).join(" ")}`
      .toLowerCase()
      .includes(query.toLowerCase()),
  );
  return (
    <>
      <PageHeader
        title="Asset Groups"
        subtitle="Automatically generated from reconnaissance results and scan history"
        right={
          <button className="button button-quiet" onClick={onRefresh}>
            <RefreshCw size={14} /> Refresh
          </button>
        }
      />
      <div className="callout subtle-callout">
        <Globe2 size={16} />
        <span>
          Asset Groups are created automatically when a root domain is scanned.
          Discovered subdomains, services and related observations are
          correlated into the existing root-domain group.
        </span>
      </div>
      <div className="toolbar">
        <div className="search-box">
          <Search size={15} />
          <input
            placeholder="Search groups or root domains"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>
        <div className="toolbar-meta">{groups.length} asset groups</div>
      </div>
      {rows.length ? (
        <div className="group-grid">
          {rows.map((group) => (
            <button
              className="group-card"
              key={group.id}
              onClick={() => onOpen(group)}
            >
              <div className="group-card-top">
                <span className="group-symbol">
                  <Layers3 size={17} />
                </span>
                <Badge value={group.scope_status} kind="status" />
              </div>
              <h3>{group.name}</h3>
              <div className="group-root-list">
                {group.root_domains.map((root) => (
                  <div key={root.id}>
                    <Globe2 size={12} />
                    <span>{root.value}</span>
                    <i
                      className={cn(
                        "health-dot",
                        root.status === "authorized" ? "good" : "idle",
                      )}
                    />
                  </div>
                ))}
              </div>
              <div className="group-metrics">
                <div>
                  <strong>{group.asset_count}</strong>
                  <small>Assets</small>
                </div>
                <div>
                  <strong>{group.live_count}</strong>
                  <small>Live hosts</small>
                </div>
                <div>
                  <strong>{group.findings_count}</strong>
                  <small>Findings</small>
                </div>
              </div>
              <div className="group-card-footer">
                <span>
                  {group.scan_count ?? 0} scans · Last{" "}
                  {timeAgo(group.last_scanned_at)}
                </span>
                <span>
                  Details <ChevronRight size={13} />
                </span>
              </div>
            </button>
          ))}
        </div>
      ) : (
        <EmptyState
          title="No asset groups discovered"
          detail="Run a Full Scan with an authorized root domain. The Asset Group will be generated automatically from the scan history."
          icon={Layers3}
        />
      )}
    </>
  );
}

function GroupDetail({
  group,
  assets,
  onBack,
  onScan,
  onRefresh,
  onCancelJob,
  notify,
  role,
}: {
  group: Group;
  assets: any[];
  onBack: () => void;
  onScan: (t: string) => void;
  onRefresh: () => void;
  onCancelJob: (job: any) => void;
  notify: (s: string, type?: "success" | "error") => void;
  role: string;
}) {
  const [tab, setTab] = useState("Subdomains");
  const [criticality, setCriticality] = useState(group.criticality || "medium");
  const [criticalityBusy, setCriticalityBusy] = useState(false);
  const [techOpen, setTechOpen] = useState(false);
  const [scanHistory, setScanHistory] = useState<any[]>([]);
  const [q, setQ] = useState("");
  const [filterValue, setFilterValue] = useState("all");
  const [serviceHostFilter, setServiceHostFilter] = useState("all");
  const [urls, setUrls] = useState<any[]>([]);
  const [directories, setDirectories] = useState<any[]>([]);
  const [groupFindings, setGroupFindings] = useState<any[]>([]);
  const [findingSummary, setFindingSummary] = useState<any>(null);
  const [report, setReport] = useState<any>(null);
  const [assetDetail, setAssetDetail] = useState<any>(null);
  const [snapshots, setSnapshots] = useState<any[]>([]);
  const [deleteCandidate, setDeleteCandidate] = useState<any>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);
  const [deleteGroupOpen, setDeleteGroupOpen] = useState(false);
  const [deleteGroupBusy, setDeleteGroupBusy] = useState(false);
  const [directScanOpen, setDirectScanOpen] = useState(false);
  const [directTargets, setDirectTargets] = useState("");
  const [directAuthorized, setDirectAuthorized] = useState(false);
  const [directBusy, setDirectBusy] = useState(false);
  useEffect(
    () => setCriticality(group.criticality || "medium"),
    [group.id, group.criticality],
  );
  useEffect(() => {
    setFindingSummary(null);
    api<any>(`/api/v1/asset-groups/${group.id}/findings-summary`)
      .then(setFindingSummary)
      .catch((e) => notify(e.message, "error"));
  }, [group.id, group.last_scanned_at]);
  const saveCriticality = async (value: string) => {
    const previous = criticality;
    setCriticality(value);
    setCriticalityBusy(true);
    try {
      await api(`/api/v1/asset-groups/${group.id}`, {
        method: "PATCH",
        body: JSON.stringify({ criticality: value }),
      });
      notify("Asset group criticality updated");
    } catch (e: any) {
      setCriticality(previous);
      notify(e.message, "error");
    } finally {
      setCriticalityBusy(false);
    }
  };
  const openAsset = async (assetId: number) => {
    try {
      setAssetDetail(await api<any>(`/api/v1/assets/${assetId}`));
    } catch (e: any) {
      notify(e.message, "error");
    }
  };
  const subdomains = assets.filter((a) => a.asset_type !== "root_domain");
  const filtered = subdomains.filter(
    (a) =>
      `${a.value} ${(a.missing_http_security_headers || []).join(" ")}`
        .toLowerCase()
        .includes(q.toLowerCase()) &&
      (filterValue === "all" ||
        (filterValue === "alive"
          ? a.status === "http_live"
          : filterValue === "dead"
            ? a.status !== "http_live"
            : filterValue === "missing_headers"
              ? (a.missing_http_security_headers || []).length > 0
              : filterValue === "headers_ok"
                ? (a.missing_http_security_headers || []).length === 0 &&
                  (a.http_security_headers || []).length > 0
                : String(a.http_status || "") === filterValue)),
  );
  useEffect(() => {
    setQ("");
    setFilterValue("all");
    setServiceHostFilter("all");
  }, [tab]);
  useEffect(() => {
    if (tab === "URLs")
      api<any[]>(`/api/v1/asset-groups/${group.id}/urls`)
        .then(setUrls)
        .catch((e) => notify(e.message, "error"));
    if (tab === "Directories")
      Promise.all([
        api<any[]>(`/api/v1/asset-groups/${group.id}/urls?source=dirsearch`),
        api<any[]>(`/api/v1/asset-groups/${group.id}/urls?source=ffuf`),
      ])
        .then(([a, b]) => setDirectories([...a, ...b]))
        .catch((e) => notify(e.message, "error"));
    if (tab === "Findings" || tab === "Report")
      api<any[]>(`/api/v1/asset-groups/${group.id}/findings`)
        .then(setGroupFindings)
        .catch((e) => notify(e.message, "error"));
    if (tab === "Scan History" || tab === "Directories")
      api<any[]>(`/api/v1/asset-groups/${group.id}/scans`)
        .then(setScanHistory)
        .catch((e) => notify(e.message, "error"));
    if (tab === "Report")
      api<any[]>(`/api/v1/asset-groups/${group.id}/snapshots`)
        .then(setSnapshots)
        .catch((e) => notify(e.message, "error"));
    if (tab === "Report")
      api<any>(`/api/v1/asset-groups/${group.id}/report`)
        .then(setReport)
        .catch((e) => notify(e.message, "error"));
  }, [tab, group.id, group.last_scanned_at]);
  const services = assets.flatMap((a) =>
    (a.services || []).map((s: any) => ({ ...s, host: a.value })),
  );
  const [tlsScanning, setTlsScanning] = useState(false);
  const scanGroupTls = async () => {
    setTlsScanning(true);
    try {
      const r = await api<any>(`/api/v1/tls/collect?group_id=${group.id}`, {
        method: "POST",
      });
      notify(
        `TLS scan: ${r.checked} checked · ${r.valid} valid · ${r.expiring} expiring · ${r.expired} expired · ${r.errors} errors`,
      );
      // Refresh the report hosts so the TLS column and detail modal update.
      api<any>(`/api/v1/asset-groups/${group.id}/report`)
        .then(setReport)
        .catch(() => {});
      onRefresh();
    } catch (e: any) {
      notify(e.message, "error");
    } finally {
      setTlsScanning(false);
    }
  };
  const filteredServices = services.filter(
    (r: any) =>
      `${r.host} ${r.service_name} ${r.product} ${r.version} ${r.port}`
        .toLowerCase()
        .includes(q.toLowerCase()) &&
      (filterValue === "all" || r.protocol === filterValue),
  );
  const filteredUrls = urls.filter(
    (r: any) =>
      `${r.url} ${r.asset} ${r.source} ${r.status_code}`
        .toLowerCase()
        .includes(q.toLowerCase()) &&
      (filterValue === "all" || r.source === filterValue),
  );
  const urlHostCoverage = assets
    .filter(
      (a: any) => a.asset_type !== "root_domain" && a.status === "http_live",
    )
    .map((a: any) => {
      const rows = urls.filter(
        (row: any) =>
          String(row.asset || "").toLowerCase() ===
          String(a.value || "").toLowerCase(),
      );
      return {
        id: a.id,
        hostname: a.value,
        http_status: a.http_status,
        url_count: rows.length,
        sources:
          [...new Set(rows.map((row: any) => row.source).filter(Boolean))].join(
            ", ",
          ) || "URL seed missing",
        sample_url: rows[0]?.url || "—",
      };
    })
    .filter((row: any) =>
      `${row.hostname} ${row.sources} ${row.sample_url}`
        .toLowerCase()
        .includes(q.toLowerCase()),
    );
  const urlHostsWithRows = urlHostCoverage.filter(
    (row: any) => row.url_count > 0,
  ).length;
  const filteredDirectories = directories.filter(
    (r: any) =>
      `${r.url} ${r.asset} ${r.status_code}`
        .toLowerCase()
        .includes(q.toLowerCase()) &&
      (filterValue === "all" ||
        (filterValue === "success"
          ? r.status_code >= 200 && r.status_code < 300
          : filterValue === "redirect"
            ? r.status_code >= 300 && r.status_code < 400
            : filterValue === "client"
              ? r.status_code >= 400 && r.status_code < 500
              : filterValue === "server"
                ? r.status_code >= 500
                : true)),
  );
  const latestFullScan = [...scanHistory]
    .filter((row: any) => row.job_type === "full_scan")
    .sort((a: any, b: any) => b.id - a.id)[0];
  const directoryDiscovery =
    latestFullScan?.result_summary?.directory_discovery || null;
  const directoryRunByHost = new Map(
    (directoryDiscovery?.per_host || []).map((row: any) => [
      String(row.hostname || "").toLowerCase(),
      row,
    ]),
  );
  const directoryHostCoverage = assets
    .filter(
      (a: any) => a.asset_type !== "root_domain" && a.status === "http_live",
    )
    .map((a: any) => {
      const pathCount = directories.filter(
        (row: any) =>
          String(row.asset || "").toLowerCase() ===
          String(a.value || "").toLowerCase(),
      ).length;
      const run: any = directoryRunByHost.get(
        String(a.value || "").toLowerCase(),
      );
      return {
        id: a.id,
        hostname: a.value,
        http_status: a.http_status,
        path_count: pathCount,
        result: run?.result || (pathCount ? "hits" : "not_in_latest_run"),
        dirsearch: run?.dirsearch || "—",
        ffuf: run?.ffuf || "—",
      };
    })
    .filter((row: any) =>
      `${row.hostname} ${row.result}`.toLowerCase().includes(q.toLowerCase()),
    );
  // Keep every subdomain in the host-level Services inventory. The service
  // detail table below is intentionally limited to actual open-port records;
  // otherwise hosts with no open ports appear to have disappeared.
  const serviceHostCoverage = subdomains
    .map((a: any) => {
      const rows = a.services || [];
      const nmapResult = !a.ip_address
        ? "No resolved IP — not eligible for Nmap IP scan"
        : rows.length
          ? "Open service evidence recorded"
          : "No open service evidence recorded";
      return {
        id: a.id,
        hostname: a.value,
        ip_address: a.ip_address || "Not resolved",
        http_status: a.http_status || "—",
        service_count: rows.length,
        nmap_result: nmapResult,
        services:
          rows
            .map((x: any) =>
              `${x.port}/${x.protocol} ${x.service_name} ${x.product || ""} ${x.version || ""}`.trim(),
            )
            .join(" · ") || "—",
      };
    })
    .filter((row: any) =>
      `${row.hostname} ${row.ip_address} ${row.nmap_result} ${row.services}`
        .toLowerCase()
        .includes(q.toLowerCase()),
    );
  const filteredServiceHostCoverage = serviceHostCoverage.filter(
    (row: any) =>
      serviceHostFilter === "all" ||
      (serviceHostFilter === "open" && row.service_count > 0) ||
      (serviceHostFilter === "none" && row.service_count === 0) ||
      (serviceHostFilter === "unresolved" && row.ip_address === "Not resolved"),
  );
  const technologyRows = assets
    .flatMap((a) =>
      (a.technologies || []).map((t: any, i: number) => ({
        ...t,
        id: `${a.id}-${i}`,
        host: a.value,
      })),
    )
    .filter(
      (r: any) =>
        `${r.host} ${r.vendor} ${r.product} ${r.version} ${r.category}`
          .toLowerCase()
          .includes(q.toLowerCase()) &&
        (filterValue === "all" || r.category === filterValue),
    );
  const filteredFindings = groupFindings.filter(
    (r: any) =>
      `${r.title} ${r.asset} ${r.source} ${r.category}`
        .toLowerCase()
        .includes(q.toLowerCase()) &&
      (filterValue === "all" || r.severity === filterValue),
  );
  const filteredReportHosts = (report?.hosts || []).filter(
    (r: any) =>
      `${r.hostname} ${r.root_domain} ${r.title} ${r.technology_stack} ${(r.missing_http_security_headers || []).join(" ")}`
        .toLowerCase()
        .includes(q.toLowerCase()) &&
      (filterValue === "all" ||
        (filterValue === "alive"
          ? r.alive
          : filterValue === "dead"
            ? !r.alive
            : filterValue === "2xx"
              ? r.http_status >= 200 && r.http_status < 300
              : filterValue === "3xx"
                ? r.http_status >= 300 && r.http_status < 400
                : filterValue === "4xx"
                  ? r.http_status >= 400 && r.http_status < 500
                  : filterValue === "5xx"
                    ? r.http_status >= 500
                    : true)),
  );
  const rootDomainList = group.root_domains.map((x) => x.value).join(", ");
  const handleCancelScanJob = async (job: any) => {
    await onCancelJob(job);
    try {
      setScanHistory(
        await api<any[]>(`/api/v1/asset-groups/${group.id}/scans`),
      );
    } catch {
      /* retain current history */
    }
  };

  return (
    <>
      <div className="detail-back">
        <button className="back-link" onClick={onBack}>
          <ChevronLeft size={14} /> Asset Groups
        </button>
        <span>/</span>
        <span>{group.name}</span>
      </div>
      <PageHeader
        title={group.name}
        subtitle={`Asset group · ${rootDomainList}`}
        right={
          <>
            {role === "admin" && (
              <button
                className="button button-danger"
                onClick={() => setDeleteGroupOpen(true)}
              >
                <Trash2 size={14} /> Delete Asset Group
              </button>
            )}
            <button className="button button-quiet" onClick={onRefresh}>
              <RefreshCw size={14} /> Refresh
            </button>
            {tab === "Subdomains" && (
              <button
                className="button button-outline"
                disabled={tlsScanning}
                onClick={scanGroupTls}
                title="Probe HTTPS certificates for this group's hosts"
              >
                <KeyRound size={14} className={tlsScanning ? "spin" : ""} />{" "}
                {tlsScanning ? "Scanning TLS…" : "Scan TLS"}
              </button>
            )}
            <button
              className="button button-outline"
              onClick={() => {
                const discovered = [
                  ...new Set(subdomains.map((a) => a.value).filter(Boolean)),
                ];
                setDirectTargets(discovered.slice(0, 100).join("\n"));
                setDirectAuthorized(false);
                setDirectScanOpen(true);
                if (discovered.length > 100)
                  notify(
                    "Loaded the first 100 discovered subdomains; the direct scan limit is 100 per job",
                  );
              }}
            >
              <Plus size={14} /> Direct Subdomain Scan
            </button>
            <button
              className="button button-outline"
              onClick={() => onScan("vulnerability_scan")}
            >
              <Shield size={14} /> Vulnerability Scan
            </button>
            <button
              className="button button-primary"
              onClick={() => onScan("full_scan")}
            >
              <Radar size={14} /> Full Scan
            </button>
          </>
        }
      />
      <div className="group-detail-stats">
        <div>
          <small>ROOT DOMAINS</small>
          <strong>{group.root_domains.length}</strong>
        </div>
        <div>
          <small>DISCOVERED ASSETS</small>
          <strong>{group.asset_count}</strong>
        </div>
        <div>
          <small>LIVE HOSTS</small>
          <strong>{group.live_count}</strong>
        </div>
        <div>
          <small>OPEN FINDINGS</small>
          <strong>{group.findings_count}</strong>
        </div>
        <div>
          <small>SCOPE</small>
          <Badge value={group.scope_status} kind="status" />
        </div>
      </div>
      <section className="panel group-findings-summary">
        <div className="panel-heading">
          <div>
            <h3>Findings Summary</h3>
            <p>
              Active findings only; resolved, false positive, and accepted risk
              items are excluded.
            </p>
          </div>
          <span className="panel-total">
            {findingSummary?.active_findings ?? group.findings_count} OPEN
            FINDINGS
          </span>
        </div>
        <div className="stats-grid">
          <StatCard
            label="Open findings"
            value={findingSummary?.active_findings ?? group.findings_count}
            note="Current actionable findings"
            icon={ShieldAlert}
          />
          <StatCard
            label="Affected assets"
            value={`${findingSummary?.affected_assets ?? 0}/${findingSummary?.total_assets ?? group.asset_count}`}
            note={`${findingSummary?.clean_assets ?? group.asset_count} without open findings`}
            icon={Globe2}
            tone="muted"
          />
          <StatCard
            label="Critical + High"
            value={findingSummary?.critical_high ?? 0}
            note="Highest priority"
            icon={AlertTriangle}
          />
          <StatCard
            label="Medium"
            value={findingSummary?.severity?.medium ?? 0}
            note="Open findings"
            icon={Shield}
            tone="muted"
          />
          <StatCard
            label="Low"
            value={findingSummary?.severity?.low ?? 0}
            note="Open findings"
            icon={Activity}
            tone="muted"
          />
        </div>
      </section>
      <div className="tabs">
        {[
          "Overview",
          "Report",
          "Subdomains",
          "Services",
          "URLs",
          "Directories",
          "Technologies",
          "Findings",
          "Scan History",
          "Scope",
        ].map((t) => (
          <button
            className={tab === t ? "selected" : ""}
            onClick={() => setTab(t)}
            key={t}
          >
            {t}
          </button>
        ))}
      </div>
      {tab === "Overview" && (
        <div className="dashboard-grid two-col">
          <section className="panel">
            <div className="panel-heading">
              <h3>Group Information</h3>
            </div>
            <div className="info-list">
              <div>
                <span>Owner</span>
                <strong>{group.owner || "Not assigned"}</strong>
              </div>
              <div>
                <span>Criticality</span>
                {role === "admin" || role === "analyst" ? (
                  <select
                    aria-label="Asset group criticality"
                    value={criticality}
                    disabled={criticalityBusy}
                    onChange={(e) => saveCriticality(e.target.value)}
                  >
                    <option value="critical">Critical</option>
                    <option value="high">High</option>
                    <option value="medium">Medium</option>
                    <option value="low">Low</option>
                  </select>
                ) : (
                  <Badge value={criticality} kind="severity" />
                )}
              </div>
              <div>
                <span>Created</span>
                <strong>{dateShort(group.created_at)}</strong>
              </div>
              <div>
                <span>Scope status</span>
                <Badge value={group.scope_status} kind="status" />
              </div>
              <div>
                <span>Description</span>
                <strong>{group.description || "—"}</strong>
              </div>
            </div>
          </section>
          <section className="panel">
            <div className="panel-heading">
              <h3>Root Domains</h3>
            </div>
            {group.root_domains.map((root) => (
              <div className="scope-row" key={root.id}>
                <Globe2 size={15} />
                <div>
                  <strong>{root.value}</strong>
                  <small>
                    {root.authorization_reference ||
                      "Authorization reference not supplied"}
                  </small>
                </div>
                <Badge value={root.status} kind="status" />
              </div>
            ))}
          </section>
        </div>
      )}
      {tab === "Report" && report && (
        <>
          <section className="panel report-intro">
            <div className="panel-heading">
              <div>
                <h3>Asset Group Security Report</h3>
                <p>
                  Executive summary, risk profile, service inventory and change
                  history · generated from persisted assessment evidence
                </p>
              </div>
              <button
                className="button button-primary"
                onClick={() =>
                  exportGroupPdf(
                    { ...group, criticality },
                    report,
                    assets,
                    snapshots,
                    groupFindings,
                  )
                }
              >
                <FileText size={14} /> Export professional PDF
              </button>
            </div>
            <div className="info-list">
              <div>
                <span>Asset Group</span>
                <strong>{group.name}</strong>
              </div>
              <div>
                <span>Authorized roots</span>
                <strong>
                  {group.root_domains.map((r: any) => r.value).join(", ") ||
                    "—"}
                </strong>
              </div>
              <div>
                <span>Generated</span>
                <strong>{dateShort(new Date().toISOString())}</strong>
              </div>
            </div>
          </section>
          <div className="stats-grid">
            <StatCard
              label="Assets"
              value={report.summary.assets}
              note="Inventory hostnames"
              icon={Globe2}
              tone="muted"
            />
            <StatCard
              label="Alive 2xx–3xx"
              value={report.summary.alive_subdomains}
              note="Responsive web hosts"
              icon={Wifi}
              tone="muted"
            />
            <StatCard
              label="TLS / SSL"
              value={report.summary.tls_hosts}
              note="Verified HTTPS / TLS evidence"
              icon={LockKeyhole}
              tone="muted"
            />
            <StatCard
              label="CDN"
              value={report.summary.cdn_hosts}
              note="CDN fingerprints"
              icon={Layers3}
              tone="muted"
            />
            <StatCard
              label="Vulnerable Assets"
              value={report.summary.vulnerable_assets}
              note="Assets with open findings"
              icon={ShieldAlert}
            />
          </div>
          <section className="panel table-panel">
            <div className="panel-heading">
              <div>
                <h3>Domain Registry Expiration</h3>
                <p>
                  Registration expiry dates from RDAP, the structured WHOIS
                  registry data source.
                </p>
              </div>
            </div>
            <DataTable
              rows={report.domains || []}
              columns={[
                {
                  key: "domain",
                  label: "Domain",
                  render: (r) => <strong className="mono">{r.domain}</strong>,
                },
                { key: "registrar", label: "Registrar" },
                {
                  key: "expiration_date",
                  label: "Registry Expiration",
                  render: (r) =>
                    r.expiration_date
                      ? dateShort(r.expiration_date)
                      : r.status === "unavailable"
                        ? "Lookup unavailable"
                        : "Not provided",
                },
                {
                  key: "status",
                  label: "Lookup",
                  render: (r) => (
                    <Badge
                      value={r.status}
                      kind={r.status === "available" ? "status" : "neutral"}
                    />
                  ),
                },
              ]}
              emptyTitle="No domain registry data"
              emptyDetail="No authorized root domains are available for lookup."
            />
          </section>
          <div className="dashboard-grid two-col">
            <section className="panel">
              <div className="panel-heading">
                <div>
                  <h3>Severity Breakdown</h3>
                  <p>Open findings linked to this asset group</p>
                </div>
              </div>
              <div className="severity-bars">
                {(["critical", "high", "medium", "low"] as const).map((k) => (
                  <div className="severity-row" key={k}>
                    <div className="severity-label">
                      <Badge value={k} kind="severity" />
                      <strong>{report.summary.severity[k] || 0}</strong>
                    </div>
                    <div className="bar-track">
                      <div
                        className={cn("bar-fill", k)}
                        style={{
                          width: `${report.summary.findings ? Math.max((report.summary.severity[k] / report.summary.findings) * 100, report.summary.severity[k] ? 3 : 0) : 0}%`,
                        }}
                      />
                    </div>
                  </div>
                ))}
              </div>
            </section>
            <section className="panel">
              <div className="panel-heading">
                <div>
                  <h3>Asset Summary</h3>
                  <p>Discovery and exposure indicators</p>
                </div>
              </div>
              <div className="info-list">
                <div>
                  <span>DNS-resolved assets</span>
                  <strong>{report.summary.dns_records}</strong>
                </div>
                <div>
                  <span>Findings / vulnerabilities</span>
                  <strong>{report.summary.findings}</strong>
                </div>
                <div>
                  <span>Incidents (workspace)</span>
                  <strong>{report.summary.incidents}</strong>
                </div>
                <div>
                  <span>Unique technologies</span>
                  <strong>{report.summary.unique_technologies}</strong>
                </div>
                <div>
                  <span>Discovered URLs</span>
                  <strong>{report.summary.urls}</strong>
                </div>
                <div>
                  <span>Directories</span>
                  <strong>{report.summary.directories}</strong>
                </div>
              </div>
            </section>
          </div>
          <div className="dashboard-grid two-col">
            <section className="panel">
              <div className="panel-heading">
                <h3>Open Ports</h3>
              </div>
              <div className="info-list">
                {Object.entries(report.summary.ports || {}).map(
                  ([port, count]) => (
                    <div key={port}>
                      <span className="mono">{port}</span>
                      <strong>{String(count)}</strong>
                    </div>
                  ),
                )}
              </div>
            </section>
            <section className="panel">
              <div className="panel-heading">
                <h3>Technology Fingerprints</h3>
              </div>
              <div className="tag-list">
                {(report.summary.technologies || []).map((t: string) => (
                  <span className="code-chip" key={t}>
                    {t}
                  </span>
                ))}
              </div>
            </section>
          </div>
          <section className="panel table-panel">
            <div className="panel-heading">
              <div>
                <h3>Change History / Snapshots</h3>
                <p>
                  Immutable inventory snapshots captured after each completed
                  scan; compare hostname, IP, HTTP, services, technologies and
                  vulnerabilities.
                </p>
              </div>
              <span className="panel-total">{snapshots.length} SNAPSHOTS</span>
            </div>
            <DataTable
              rows={snapshots}
              columns={[
                {
                  key: "id",
                  label: "Snapshot",
                  render: (r) => <strong className="mono">#{r.id}</strong>,
                },
                { key: "root_domain", label: "Root Domain" },
                {
                  key: "captured_at",
                  label: "Captured",
                  render: (r) => dateShort(r.captured_at),
                },
                {
                  key: "new",
                  label: "New Hosts",
                  render: (r) => (
                    <Badge
                      value={String(r.changes?.new_hostnames?.length || 0)}
                      kind="status"
                    />
                  ),
                },
                {
                  key: "removed",
                  label: "Removed",
                  render: (r) => (
                    <Badge
                      value={String(r.changes?.removed_hostnames?.length || 0)}
                      kind="severity"
                    />
                  ),
                },
                {
                  key: "changed",
                  label: "Changed Hosts",
                  render: (r) => (
                    <Badge
                      value={String(r.changes?.changed_hosts?.length || 0)}
                      kind="neutral"
                    />
                  ),
                },
                {
                  key: "scan_job_id",
                  label: "Scan Job",
                  render: (r) => (r.scan_job_id ? `#${r.scan_job_id}` : "—"),
                },
              ]}
              emptyTitle="No snapshots yet"
              emptyDetail="A snapshot is stored automatically after each completed scan."
            />
          </section>
          <section className="panel table-panel">
            <div className="panel-heading">
              <div>
                <h3>{rootDomainList || group.name} — Hostname Inventory</h3>
                <p>
                  Hostname, HTTP status, services, technology stack, TLS and CDN
                  evidence · select a row for full details
                </p>
              </div>
              <div className="report-actions">
                <span className="panel-total">
                  {filteredReportHosts.length} HOSTS
                </span>
              </div>
            </div>
            <GroupFilterBar
              query={q}
              setQuery={setQ}
              placeholder="Search hostname, root domain or technology"
              filter={filterValue}
              setFilter={setFilterValue}
              options={[
                { value: "all", label: "All HTTP statuses" },
                { value: "alive", label: "Alive only" },
                { value: "dead", label: "Not alive" },
                { value: "2xx", label: "2xx Success" },
                { value: "3xx", label: "3xx Redirect" },
                { value: "4xx", label: "4xx Client error" },
                { value: "5xx", label: "5xx Server error" },
              ]}
              count={filteredReportHosts.length}
              countLabel="hosts"
            />
            <DataTable
              rows={filteredReportHosts}
              onRowClick={(r) => openAsset(r.id)}
              columns={[
                {
                  key: "hostname",
                  label: "Hostname",
                  render: (r) => (
                    <strong className="mono table-strong">{r.hostname}</strong>
                  ),
                },
                {
                  key: "root_domain",
                  label: "Root Domain",
                  render: (r) => (
                    <span className="mono muted-text">{r.root_domain}</span>
                  ),
                },
                { key: "title", label: "Title" },
                {
                  key: "http_status",
                  label: "HTTP",
                  render: (r) => <HttpStatus value={r.http_status} />,
                },
                {
                  key: "port_labels",
                  label: "Ports",
                  render: (r) => (r.port_labels || []).join(", ") || "—",
                },
                {
                  key: "technology_stack",
                  label: "Technology Stack",
                  render: (r) => <span>{r.technology_stack || "—"}</span>,
                },
                {
                  key: "tls",
                  label: "TLS",
                  render: (r) =>
                    r.tls_status === "verified" ? (
                      <Badge value="verified" kind="status" />
                    ) : r.tls_status === "port_open_unverified" ? (
                      <Badge value="port only" kind="neutral" />
                    ) : (
                      <span className="muted-text">—</span>
                    ),
                },
                { key: "vulnerability_count", label: "Vulns" },
                {
                  key: "tls_details",
                  label: "TLS versions / cert",
                  render: (r) => (
                    <span>
                      {(r.tls_details?.protocols || []).join(", ") || "—"}
                      {r.tls_details?.certificate_valid_until
                        ? ` · expires ${dateShort(r.tls_details.certificate_valid_until)}`
                        : ""}
                    </span>
                  ),
                },
                {
                  key: "cdn_fingerprints",
                  label: "CDN",
                  render: (r) => (
                    <span>{(r.cdn_fingerprints || []).join(", ") || "—"}</span>
                  ),
                },
              ]}
              emptyTitle="No host records"
              emptyDetail="Run Full Scan to populate the report."
            />
          </section>
        </>
      )}
      {tab === "Subdomains" && (
        <section className="panel table-panel">
          <div className="panel-heading">
            <div>
              <h3>Subdomain Inventory</h3>
              <p>
                Hosts discovered by reconnaissance · HTTP header gaps are shown
                here per subdomain
              </p>
            </div>
            <span className="panel-total">{filtered.length} HOSTS</span>
          </div>
          <GroupFilterBar
            query={q}
            setQuery={setQ}
            placeholder="Search hostname or missing header"
            filter={filterValue}
            setFilter={setFilterValue}
            options={[
              { value: "all", label: "All statuses" },
              { value: "alive", label: "Alive only" },
              { value: "dead", label: "Not live" },
              {
                value: "missing_headers",
                label: "Has missing security headers",
              },
              { value: "headers_ok", label: "All headers observed" },
            ]}
            count={filtered.length}
            countLabel="hosts"
          />
          <DataTable
            rows={filtered}
            onRowClick={(r) => openAsset(r.id)}
            columns={[
              {
                key: "value",
                label: "Hostname",
                render: (r) => (
                  <strong className="mono table-strong">{r.value}</strong>
                ),
              },
              {
                key: "status",
                label: "Status",
                render: (r) => <Badge value={r.status} kind="status" />,
              },
              {
                key: "http_status",
                label: "HTTP",
                render: (r) => <HttpStatus value={r.http_status} />,
              },
              {
                key: "ip_address",
                label: "IP Address",
                render: (r) => (
                  <span className="mono muted-text">{r.ip_address || "—"}</span>
                ),
              },
              {
                key: "technologies",
                label: "Technologies",
                render: (r) => (
                  <span>
                    {(r.technologies || [])
                      .slice(0, 3)
                      .map(
                        (x: any) =>
                          `${x.product}${x.version ? ` ${x.version}` : ""}`,
                      )
                      .join(", ") || "—"}
                  </span>
                ),
              },
              {
                key: "missing_http_security_headers",
                label: "Missing HTTP Security Headers",
                render: (r) =>
                  (r.missing_http_security_headers || []).length ? (
                    <div className="header-gap-list">
                      {r.missing_http_security_headers.map((h: string) => (
                        <span className="badge warning" key={h}>
                          {h}
                        </span>
                      ))}
                    </div>
                  ) : (
                    <Badge
                      value={
                        (r.http_security_headers || []).length
                          ? "no missing headers"
                          : "not assessed"
                      }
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
            ]}
            emptyTitle="No subdomains discovered"
            emptyDetail="Run an authorized Full Scan to populate this inventory."
          />
        </section>
      )}
      {tab === "Services" && (
        <ServicesByHost assets={assets} onOpenAsset={openAsset} />
      )}
      {tab === "URLs" && (
        <>
          <section className="panel table-panel">
            <div className="panel-heading">
              <div>
                <h3>URL Host Coverage</h3>
                <p>
                  Every HTTP-live subdomain is listed. A canonical root URL is
                  retained even when crawlers or archive sources return no
                  additional endpoints.
                </p>
              </div>
              <span className="panel-total">
                {urlHostsWithRows}/{urlHostCoverage.length} HOSTS WITH URLS
              </span>
            </div>
            <div className="info-list">
              <div>
                <span>HTTP-live subdomains</span>
                <strong>{urlHostCoverage.length}</strong>
              </div>
              <div>
                <span>Subdomains represented in URL inventory</span>
                <strong>{urlHostsWithRows}</strong>
              </div>
              <div>
                <span>Hosts missing URL inventory rows</span>
                <strong>{urlHostCoverage.length - urlHostsWithRows}</strong>
              </div>
            </div>
            <DataTable
              rows={urlHostCoverage}
              onRowClick={(r) => openAsset(r.id)}
              columns={[
                {
                  key: "hostname",
                  label: "Hostname",
                  render: (r) => <strong className="mono">{r.hostname}</strong>,
                },
                {
                  key: "http_status",
                  label: "HTTP",
                  render: (r) => <HttpStatus value={r.http_status} />,
                },
                {
                  key: "url_count",
                  label: "URLs",
                  render: (r) => (
                    <Badge
                      value={String(r.url_count)}
                      kind={r.url_count ? "status" : "neutral"}
                    />
                  ),
                },
                { key: "sources", label: "Sources" },
                {
                  key: "sample_url",
                  label: "Sample URL",
                  render: (r) => <span className="mono">{r.sample_url}</span>,
                },
              ]}
              emptyTitle="No HTTP-live hosts"
              emptyDetail="Run Full Scan to probe authorized subdomains and seed their URL inventory."
            />
          </section>
          <UrlInventory groupId={group.id} urls={urls} notify={notify} />
        </>
      )}
      {tab === "Directories" && (
        <>
          <section className="panel table-panel">
            <div className="panel-heading">
              <div>
                <h3>Directory Scan Host Coverage</h3>
                <p>
                  Every HTTP-live hostname is listed. “No Hits” means the
                  discovery tool completed without returning a path; “Failed”
                  indicates a retry is needed.
                </p>
              </div>
              <span className="panel-total">
                {directoryDiscovery?.hosts_targeted ??
                  directoryHostCoverage.length}{" "}
                TARGETED
              </span>
            </div>
            <div className="info-list">
              <div>
                <span>Hosts targeted in latest Full Scan</span>
                <strong>{directoryDiscovery?.hosts_targeted ?? "—"}</strong>
              </div>
              <div>
                <span>Hosts completed</span>
                <strong>{directoryDiscovery?.hosts_completed ?? "—"}</strong>
              </div>
              <div>
                <span>Hosts with path hits</span>
                <strong>{directoryDiscovery?.hosts_with_hits ?? "—"}</strong>
              </div>
              <div>
                <span>Hosts without path hits</span>
                <strong>{directoryDiscovery?.hosts_without_hits ?? "—"}</strong>
              </div>
              <div>
                <span>Hosts failed</span>
                <strong>{directoryDiscovery?.hosts_failed ?? "—"}</strong>
              </div>
            </div>
            <DataTable
              rows={directoryHostCoverage}
              onRowClick={(r) => openAsset(r.id)}
              columns={[
                {
                  key: "hostname",
                  label: "Hostname",
                  render: (r) => <strong className="mono">{r.hostname}</strong>,
                },
                {
                  key: "http_status",
                  label: "HTTP",
                  render: (r) => <HttpStatus value={r.http_status} />,
                },
                {
                  key: "result",
                  label: "Directory result",
                  render: (r) => (
                    <Badge
                      value={r.result}
                      kind={
                        r.result === "hits"
                          ? "status"
                          : r.result === "failed"
                            ? "severity"
                            : "neutral"
                      }
                    />
                  ),
                },
                { key: "path_count", label: "Paths found" },
                { key: "dirsearch", label: "Dirsearch" },
                { key: "ffuf", label: "FFUF fallback" },
              ]}
              emptyTitle="No HTTP-live hosts"
              emptyDetail="Run Full Scan to identify hosts eligible for directory discovery."
            />
          </section>
          <section className="panel table-panel">
            <div className="panel-heading">
              <div>
                <h3>Discovered Directories & Files</h3>
                <p>
                  Positive path matches returned by Dirsearch / FFUF. Hosts with
                  zero matches remain visible in the coverage table above.
                </p>
              </div>
              <span className="panel-total">
                {filteredDirectories.length} PATHS
              </span>
            </div>
            <GroupFilterBar
              query={q}
              setQuery={setQ}
              placeholder="Search path or hostname"
              filter={filterValue}
              setFilter={setFilterValue}
              options={[
                { value: "all", label: "All HTTP statuses" },
                { value: "success", label: "2xx · Success" },
                { value: "redirect", label: "3xx · Redirect" },
                { value: "client", label: "4xx · Client error" },
                { value: "server", label: "5xx · Server error" },
              ]}
              count={filteredDirectories.length}
              countLabel="paths"
            />
            <DataTable
              rows={filteredDirectories}
              columns={[
                {
                  key: "url",
                  label: "Discovered Path",
                  render: (r) => (
                    <a
                      className="url-cell mono"
                      href={r.url}
                      target="_blank"
                      rel="noreferrer"
                    >
                      {r.url} <ExternalLink size={11} />
                    </a>
                  ),
                },
                {
                  key: "asset",
                  label: "Host",
                  render: (r) => <span className="mono">{r.asset}</span>,
                },
                {
                  key: "status_code",
                  label: "HTTP Status",
                  render: (r) => <HttpStatus value={r.status_code} />,
                },
                {
                  key: "last_seen",
                  label: "Last Seen",
                  render: (r) => timeAgo(r.last_seen),
                },
              ]}
              emptyTitle="No directories or files discovered"
              emptyDetail="The coverage table above shows which hosts were attempted and whether any paths were returned."
            />
          </section>
        </>
      )}
      {tab === "Technologies" && (
        <TechStackCompact
          assets={assets}
          onRecord={() => setTechOpen(true)}
          onOpenAsset={openAsset}
        />
      )}
      {tab === "Findings" && (
        <section className="panel table-panel">
          <div className="panel-heading">
            <div>
              <h3>Group Findings</h3>
              <p>
                Scanner observations linked to assets in this root-domain group
              </p>
            </div>
            <span className="panel-total">
              {filteredFindings.length} FINDINGS
            </span>
          </div>
          <GroupFilterBar
            query={q}
            setQuery={setQ}
            placeholder="Search finding, hostname or source"
            filter={filterValue}
            setFilter={setFilterValue}
            options={[
              { value: "all", label: "All severities" },
              ...["critical", "high", "medium", "low", "informational"].map(
                (v) => ({ value: v, label: displayType(v) }),
              ),
            ]}
            count={filteredFindings.length}
            countLabel="findings"
          />
          <DataTable
            rows={filteredFindings}
            columns={[
              {
                key: "severity",
                label: "Severity",
                render: (r) => <Badge value={r.severity} kind="severity" />,
              },
              {
                key: "title",
                label: "Finding",
                render: (r) => (
                  <div>
                    <strong className="table-strong">{r.title}</strong>
                    <small className="cell-sub">
                      {r.source} · {r.confidence}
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
                key: "category",
                label: "Category",
                render: (r) => displayType(r.category),
              },
              {
                key: "last_seen",
                label: "Last Seen",
                render: (r) => timeAgo(r.last_seen),
              },
              {
                key: "status",
                label: "Status",
                render: (r) => <Badge value={r.status} kind="status" />,
              },
            ]}
            emptyTitle="No findings detected for this group"
            emptyDetail="Nuclei and approved discovery checks will populate this list when they return validated observations."
          />
        </section>
      )}
      {tab === "Scan History" && (
        <section className="panel table-panel">
          <div className="panel-heading">
            <div>
              <h3>Scan History</h3>
              <p>
                Execution history associated with this automatically generated
                Asset Group
              </p>
            </div>
            <span className="panel-total">
              {
                scanHistory.filter(
                  (r: any) =>
                    `${r.job_type} ${r.target} ${r.status}`
                      .toLowerCase()
                      .includes(q.toLowerCase()) &&
                    (filterValue === "all" || r.status === filterValue),
                ).length
              }{" "}
              JOBS
            </span>
          </div>
          <GroupFilterBar
            query={q}
            setQuery={setQ}
            placeholder="Search scan type, target or status"
            filter={filterValue}
            setFilter={setFilterValue}
            options={[
              { value: "all", label: "All statuses" },
              ...Array.from(new Set(scanHistory.map((r: any) => r.status))).map(
                (v: any) => ({ value: v, label: displayType(v) }),
              ),
            ]}
            count={
              scanHistory.filter(
                (r: any) =>
                  `${r.job_type} ${r.target} ${r.status}`
                    .toLowerCase()
                    .includes(q.toLowerCase()) &&
                  (filterValue === "all" || r.status === filterValue),
              ).length
            }
            countLabel="jobs"
          />
          <DataTable
            rows={scanHistory.filter(
              (r: any) =>
                `${r.job_type} ${r.target} ${r.status}`
                  .toLowerCase()
                  .includes(q.toLowerCase()) &&
                (filterValue === "all" || r.status === filterValue),
            )}
            columns={[
              {
                key: "id",
                label: "Job ID",
                render: (r) => <strong className="mono">#{r.id}</strong>,
              },
              {
                key: "job_type",
                label: "Scan Type",
                render: (r) => displayType(r.job_type),
              },
              {
                key: "target",
                label: "Target",
                render: (r) => (
                  <span className="mono">{r.target || group.name}</span>
                ),
              },
              {
                key: "created_at",
                label: "Submitted",
                render: (r) => dateShort(r.created_at),
              },
              {
                key: "finished_at",
                label: "Finished",
                render: (r) => dateShort(r.finished_at),
              },
              {
                key: "status",
                label: "Status",
                render: (r) => <Badge value={r.status} kind="status" />,
              },
              ...(role === "admin"
                ? [
                    {
                      key: "actions",
                      label: "Admin Action",
                      render: (r: any) => (
                        <div className="table-actions">
                          {["queued", "running"].includes(r.status) ? (
                            <button
                              className="button button-danger button-sm"
                              onClick={() => handleCancelScanJob(r)}
                            >
                              <X size={12} /> Cancel
                            </button>
                          ) : (
                            <button
                              className="button button-danger button-sm"
                              onClick={() => setDeleteCandidate(r)}
                            >
                              <Trash2 size={12} /> Delete
                            </button>
                          )}
                        </div>
                      ),
                    },
                  ]
                : []),
            ]}
            emptyTitle="No scan history"
            emptyDetail="Scan jobs linked to this root domain will be shown here."
          />
        </section>
      )}
      {tab === "Scope" && (
        <section className="panel">
          <div className="panel-heading">
            <h3>Authorized Scope</h3>
            <Badge value={group.scope_status} kind="status" />
          </div>
          <p className="section-description">
            Only root domains with an active authorized status can be used to
            launch scanning jobs. Subdomains must match a complete DNS label
            suffix. Third-party CNAME targets are not automatically added to
            scope.
          </p>
          <GroupFilterBar
            query={q}
            setQuery={setQ}
            placeholder="Search root domain or authorization reference"
            filter={filterValue}
            setFilter={setFilterValue}
            options={[
              { value: "all", label: "All scope states" },
              { value: "authorized", label: "Authorized" },
              { value: "pending", label: "Pending" },
              { value: "revoked", label: "Revoked" },
            ]}
            count={
              group.root_domains.filter(
                (r: any) =>
                  `${r.value} ${r.authorization_reference}`
                    .toLowerCase()
                    .includes(q.toLowerCase()) &&
                  (filterValue === "all" || r.status === filterValue),
              ).length
            }
            countLabel="domains"
          />
          {group.root_domains
            .filter(
              (r: any) =>
                `${r.value} ${r.authorization_reference}`
                  .toLowerCase()
                  .includes(q.toLowerCase()) &&
                (filterValue === "all" || r.status === filterValue),
            )
            .map((root) => (
              <div className="scope-row" key={root.id}>
                <Globe2 size={15} />
                <div>
                  <strong>{root.value}</strong>
                  <small>
                    Reference: {root.authorization_reference || "Not provided"}
                  </small>
                </div>
                <Badge value={root.status} kind="status" />
              </div>
            ))}
        </section>
      )}

      {deleteGroupOpen && (
        <Modal
          title="Delete Asset Group?"
          subtitle="Administrator confirmation required · permanent operation"
          onClose={() => !deleteGroupBusy && setDeleteGroupOpen(false)}
        >
          <div className="form-body">
            <div className="callout warning-callout">
              <AlertTriangle size={16} />
              <span>
                This permanently deletes the Asset Group, its scope entries,
                snapshots, scan history, schedules, and assets that are not
                shared with another group. Assets shared with other groups are
                retained. This action cannot be undone.
              </span>
            </div>
            <div className="info-list">
              <div>
                <span>Asset Group</span>
                <strong className="mono">{group.name}</strong>
              </div>
              <div>
                <span>Root domains</span>
                <strong>{group.root_domains.length}</strong>
              </div>
              <div>
                <span>Discovered assets</span>
                <strong>{group.asset_count}</strong>
              </div>
              <div>
                <span>Scan history</span>
                <strong>{group.scan_count ?? "—"}</strong>
              </div>
            </div>
            <div className="modal-actions">
              <button
                className="button button-quiet"
                disabled={deleteGroupBusy}
                onClick={() => setDeleteGroupOpen(false)}
              >
                Cancel
              </button>
              <button
                className="button button-danger"
                disabled={deleteGroupBusy}
                onClick={async () => {
                  setDeleteGroupBusy(true);
                  try {
                    await api(`/api/v1/asset-groups/${group.id}`, {
                      method: "DELETE",
                    });
                    notify(`Asset Group ${group.name} deleted`);
                    setDeleteGroupOpen(false);
                    onBack();
                  } catch (e: any) {
                    notify(e.message, "error");
                  } finally {
                    setDeleteGroupBusy(false);
                  }
                }}
              >
                <Trash2 size={13} />{" "}
                {deleteGroupBusy ? "Deleting…" : "Confirm Delete Asset Group"}
              </button>
            </div>
          </div>
        </Modal>
      )}
      {directScanOpen && (
        <Modal
          title="Direct Subdomain Scan"
          subtitle="The discovered subdomain list is prefilled; edit it before queuing if needed."
          onClose={() => !directBusy && setDirectScanOpen(false)}
        >
          <form
            className="form-body"
            onSubmit={async (e) => {
              e.preventDefault();
              const targets = [
                ...new Set(
                  directTargets
                    .split(/\r?\n/)
                    .map((x) => x.trim())
                    .filter(Boolean),
                ),
              ];
              if (!targets.length) {
                notify("Enter at least one hostname", "error");
                return;
              }
              setDirectBusy(true);
              try {
                const result = await api<any>(
                  `/api/v1/asset-groups/${group.id}/scan-targets`,
                  {
                    method: "POST",
                    body: JSON.stringify({
                      targets,
                      authorized: directAuthorized,
                    }),
                  },
                );
                notify(
                  `Direct scan queued for ${result.target_count} hostname(s)`,
                );
                setDirectScanOpen(false);
                setDirectTargets("");
                setDirectAuthorized(false);
                setTab("Scan History");
                api<any[]>(`/api/v1/asset-groups/${group.id}/scans`).then(
                  setScanHistory,
                );
              } catch (e: any) {
                notify(e.message, "error");
              } finally {
                setDirectBusy(false);
              }
            }}
          >
            <label>
              Subdomains to scan
              <textarea
                rows={7}
                value={directTargets}
                onChange={(e) => setDirectTargets(e.target.value)}
                placeholder={
                  "mail.example.com\nvpn.example.com\ndev.example.com"
                }
              />
              <small>
                One hostname per line. Up to 100. Targets must belong to an
                authorized root domain in this Asset Group.
              </small>
            </label>
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={directAuthorized}
                onChange={(e) => setDirectAuthorized(e.target.checked)}
              />{" "}
              I confirm these hostnames are authorized for active security
              assessment.
            </label>
            <div className="modal-actions">
              <button
                type="button"
                className="button button-quiet"
                onClick={() => setDirectScanOpen(false)}
              >
                Cancel
              </button>
              <button
                className="button button-primary"
                disabled={
                  directBusy || !directAuthorized || !directTargets.trim()
                }
              >
                <Radar size={13} />{" "}
                {directBusy ? "Queueing…" : "Start Direct Scan"}
              </button>
            </div>
          </form>
        </Modal>
      )}
      {deleteCandidate && (
        <Modal
          title="Delete scan history?"
          subtitle="Administrator confirmation required"
          onClose={() => !deleteBusy && setDeleteCandidate(null)}
        >
          <div className="form-body">
            <div className="callout warning-callout">
              <AlertTriangle size={16} />
              <span>
                This permanently removes the selected scan job, its execution
                logs and raw scan artifacts. Domain assets and independent
                snapshots are retained.
              </span>
            </div>
            <div className="info-list">
              <div>
                <span>Target</span>
                <strong className="mono">
                  {deleteCandidate.target || group.name}
                </strong>
              </div>
              <div>
                <span>Scan</span>
                <strong>
                  #{deleteCandidate.id} ·{" "}
                  {displayType(deleteCandidate.job_type)}
                </strong>
              </div>
              <div>
                <span>Submitted</span>
                <strong>{dateShort(deleteCandidate.created_at)}</strong>
              </div>
              <div>
                <span>Status</span>
                <Badge value={deleteCandidate.status} kind="status" />
              </div>
            </div>
            <div className="modal-actions">
              <button
                className="button button-quiet"
                disabled={deleteBusy}
                onClick={() => setDeleteCandidate(null)}
              >
                Cancel
              </button>
              <button
                className="button button-danger"
                disabled={deleteBusy}
                onClick={async () => {
                  setDeleteBusy(true);
                  try {
                    await api(`/api/v1/scan-jobs/${deleteCandidate.id}`, {
                      method: "DELETE",
                    });
                    setScanHistory((rows) =>
                      rows.filter((x) => x.id !== deleteCandidate.id),
                    );
                    notify(
                      "Scan history deleted; domain inventory and snapshots retained",
                    );
                    setDeleteCandidate(null);
                  } catch (e: any) {
                    notify(e.message, "error");
                  } finally {
                    setDeleteBusy(false);
                  }
                }}
              >
                <Trash2 size={13} />{" "}
                {deleteBusy ? "Deleting…" : "Confirm Delete"}
              </button>
            </div>
          </div>
        </Modal>
      )}
      {assetDetail && (
        <Modal
          title={assetDetail.value}
          subtitle="Hostname / asset technical details"
          onClose={() => setAssetDetail(null)}
          wide
        >
          <div className="form-body">
            <div className="group-detail-stats">
              <div>
                <small>STATUS</small>
                <Badge value={assetDetail.status} kind="status" />
              </div>
              <div>
                <small>HTTP</small>
                <strong>{assetDetail.http_status || "—"}</strong>
              </div>
              <div>
                <small>IP ADDRESS</small>
                <strong className="mono">
                  {assetDetail.ip_address || "—"}
                </strong>
              </div>
              <div>
                <small>FINDINGS</small>
                <strong>
                  {assetDetail.vulnerability_count ??
                    (assetDetail.findings || []).filter(
                      (f: any) =>
                        ![
                          "resolved",
                          "false_positive",
                          "accepted_risk",
                        ].includes(f.status),
                    ).length}
                </strong>
              </div>
            </div>
            <section className="panel">
              <div className="panel-heading">
                <h3>Overview</h3>
              </div>
              <div className="info-list">
                <div>
                  <span>IP addresses</span>
                  <strong className="mono">
                    {(assetDetail.ip_address || "—").split(",").join(", ")}
                  </strong>
                </div>
                <div>
                  <span>CDN</span>
                  <strong>
                    {assetDetail.cdn_fingerprints?.length
                      ? assetDetail.cdn_fingerprints.join(", ")
                      : "Not detected"}
                  </strong>
                </div>
                <div>
                  <span>Server</span>
                  <strong className="mono">
                    {assetDetail.tls_server || assetDetail.web_server || "—"}
                  </strong>
                </div>
                <div>
                  <span>TLS versions</span>
                  <strong>
                    {(assetDetail.tls_details?.protocols || []).join(", ") ||
                      (assetDetail.tls_status === "verified"
                        ? "TLS observed; version unavailable"
                        : "Not observed")}
                  </strong>
                </div>
                <div>
                  <span>Certificate</span>
                  <strong>
                    {assetDetail.tls_details?.certificate_self_signed ===
                    true ? (
                      <Badge value="Self-signed" kind="severity" />
                    ) : assetDetail.tls_details?.certificate_self_signed ===
                      false ? (
                      <Badge value="CA-issued" kind="status" />
                    ) : (
                      <Badge value="Not assessed" kind="neutral" />
                    )}
                  </strong>
                </div>
                <div>
                  <span>Subject</span>
                  <strong>
                    {assetDetail.tls_details?.certificate_subject || "—"}
                  </strong>
                </div>
                <div>
                  <span>Issuer</span>
                  <strong>
                    {assetDetail.tls_details?.certificate_issuer || "—"}
                  </strong>
                </div>
                <div>
                  <span>Valid from</span>
                  <strong>
                    {fmtCertDate(
                      assetDetail.tls_details?.certificate_valid_from,
                    )}
                  </strong>
                </div>
                <div>
                  <span>Valid until</span>
                  <strong>
                    {fmtCertDate(
                      assetDetail.tls_details?.certificate_valid_until,
                    )}
                  </strong>
                </div>
                <div>
                  <span>Signature / key</span>
                  <strong>
                    {[
                      assetDetail.tls_details?.certificate_signature,
                      assetDetail.tls_details?.certificate_key,
                    ]
                      .filter(Boolean)
                      .join(" · ") || "—"}
                  </strong>
                </div>
                <div>
                  <span>Evidence</span>
                  <strong>
                    {assetDetail.tls_details?.source ||
                      assetDetail.tls_evidence ||
                      "No SSLScan certificate evidence recorded"}
                  </strong>
                </div>
              </div>
            </section>
            <section className="panel">
              <div className="panel-heading">
                <h3>Technology Stack</h3>
              </div>
              <DataTable
                rows={assetDetail.technologies || []}
                columns={[
                  { key: "vendor", label: "Vendor" },
                  { key: "product", label: "Product" },
                  { key: "version", label: "Version" },
                  { key: "confidence", label: "Confidence" },
                ]}
              />
            </section>
            <section className="panel">
              <div className="panel-heading">
                <h3>Services & Open Ports</h3>
              </div>
              <DataTable
                rows={assetDetail.services || []}
                columns={[
                  { key: "port", label: "Port" },
                  { key: "protocol", label: "Protocol" },
                  { key: "service_name", label: "Service" },
                  { key: "product", label: "Product" },
                  { key: "version", label: "Version" },
                ]}
              />
            </section>
            <section className="panel">
              <div className="panel-heading">
                <div>
                  <h3>HTTP Security Headers</h3>
                  <p>
                    Missing headers are gaps to review, not automatically
                    confirmed vulnerabilities.
                  </p>
                </div>
                <span className="panel-total">
                  {(assetDetail.missing_http_security_headers || []).length}{" "}
                  MISSING
                </span>
              </div>
              <DataTable
                rows={assetDetail.http_security_headers || []}
                columns={[
                  { key: "header_name", label: "Header" },
                  {
                    key: "header_value",
                    label: "Observed Value",
                    render: (r) =>
                      r.present ? (
                        <span className="mono">{r.header_value}</span>
                      ) : (
                        <Badge value="Missing" kind="status" />
                      ),
                  },
                  { key: "source", label: "Source" },
                  {
                    key: "observed_at",
                    label: "Observed",
                    render: (r) => dateShort(r.observed_at),
                  },
                ]}
                emptyTitle="No HTTP header assessment"
                emptyDetail="HTTP security headers are collected by HTTP probing during a Full Scan."
              />
            </section>
            <section className="panel">
              <div className="panel-heading">
                <h3>Findings</h3>
              </div>
              <DataTable
                rows={assetDetail.findings || []}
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
              />
            </section>
          </div>
        </Modal>
      )}
      {techOpen && (
        <AddTechnologyModal
          assets={assets}
          onClose={() => setTechOpen(false)}
          onSubmit={async (form: any) => {
            try {
              await api(`/api/v1/assets/${form.asset_id}/technologies`, {
                method: "POST",
                body: JSON.stringify({
                  vendor: form.vendor,
                  product: form.product,
                  version: form.version,
                  confidence: form.confidence,
                  evidence_note: form.evidence_note,
                }),
              });
              setTechOpen(false);
              onRefresh();
              notify("Technology evidence recorded");
            } catch (e: any) {
              notify(e.message, "error");
            }
          }}
        />
      )}
    </>
  );
}

function AddTechnologyModal({
  assets,
  onClose,
  onSubmit,
}: {
  assets: any[];
  onClose: () => void;
  onSubmit: (f: any) => void;
}) {
  const [assetId, setAssetId] = useState(String(assets[0]?.id || ""));
  const [vendor, setVendor] = useState("");
  const [product, setProduct] = useState("");
  const [version, setVersion] = useState("");
  const [confidence, setConfidence] = useState("confirmed");
  const [evidence, setEvidence] = useState(
    "Verified from service inventory or vendor documentation",
  );
  return (
    <Modal
      title="Record technology evidence"
      subtitle="Use exact vendor, product and version information where available."
      onClose={onClose}
    >
      <div className="form-body">
        <label>
          Asset
          <select value={assetId} onChange={(e) => setAssetId(e.target.value)}>
            {assets.map((a) => (
              <option value={a.id} key={a.id}>
                {a.value}
              </option>
            ))}
          </select>
        </label>
        <div className="form-grid">
          <label>
            Vendor
            <input
              value={vendor}
              onChange={(e) => setVendor(e.target.value)}
              placeholder="Apache"
            />
          </label>
          <label>
            Product
            <input
              value={product}
              onChange={(e) => setProduct(e.target.value)}
              placeholder="HTTP Server"
            />
          </label>
        </div>
        <label>
          Version
          <input
            value={version}
            onChange={(e) => setVersion(e.target.value)}
            placeholder="2.4.58"
          />
        </label>
        <label>
          Evidence confidence
          <select
            value={confidence}
            onChange={(e) => setConfidence(e.target.value)}
          >
            <option value="confirmed">Confirmed</option>
            <option value="probable">Probable</option>
            <option value="potential">Potential</option>
          </select>
        </label>
        <label>
          Evidence note
          <textarea
            rows={2}
            value={evidence}
            onChange={(e) => setEvidence(e.target.value)}
          />
        </label>
        <div className="form-note">
          This evidence is used by the Threat Hunt correlation engine. Incorrect
          product/version details can create false matches.
        </div>
        <div className="modal-actions">
          <button className="button button-quiet" onClick={onClose}>
            Cancel
          </button>
          <button
            className="button button-primary"
            disabled={!assetId || !product.trim()}
            onClick={() =>
              onSubmit({
                asset_id: Number(assetId),
                vendor,
                product,
                version,
                confidence,
                evidence_note: evidence,
              })
            }
          >
            Save evidence
          </button>
        </div>
      </div>
    </Modal>
  );
}

function TlsPage({
  data,
  role,
  onRefresh,
  notify,
}: {
  data: any;
  role: string;
  onRefresh: () => void;
  notify: (s: string, type?: "success" | "error") => void;
}) {
  const [busy, setBusy] = useState(false);
  const [query, setQuery] = useState("");
  const canRun = ["admin", "analyst", "network_operator"].includes(role);
  const s = data?.summary || {};
  const certs = (data?.certificates || []).filter((c: any) =>
    `${c.host} ${c.issuer} ${c.subject_cn}`
      .toLowerCase()
      .includes(query.toLowerCase()),
  );
  const run = async () => {
    setBusy(true);
    try {
      const r = await api<any>("/api/v1/tls/collect", { method: "POST" });
      notify(
        `TLS scan: ${r.checked} checked · ${r.expired} expired · ${r.expiring} expiring · ${r.errors} errors`,
      );
      onRefresh();
    } catch (e: any) {
      notify(e.message, "error");
    } finally {
      setBusy(false);
    }
  };
  const statusKind = (st: string) =>
    st === "expired" || st === "error" ? "severity" : st === "expiring" ? "severity" : "status";
  return (
    <>
      <PageHeader
        title="TLS & Certificates"
        subtitle="Certificate inventory for HTTPS assets — expiry, issuer, self-signed and hostname-mismatch detection"
        right={
          <>
            {canRun && (
              <button
                className="button button-primary"
                disabled={busy}
                onClick={run}
              >
                <KeyRound size={14} className={busy ? "spin" : ""} />{" "}
                {busy ? "Scanning…" : "Scan certificates"}
              </button>
            )}
            <button className="button button-quiet" onClick={onRefresh}>
              <RefreshCw size={14} /> Refresh
            </button>
          </>
        }
      />
      {!data?.certificates?.length ? (
        <EmptyState
          title="No certificates collected"
          detail={
            canRun
              ? "Click “Scan certificates” to inspect TLS on your HTTPS assets (read-only handshake)."
              : "No certificates have been collected yet."
          }
          icon={KeyRound}
        />
      ) : (
        <>
          <div className="coverage-kpis">
            <div className="panel coverage-gauge">
              <small>Certificates</small>
              <strong className="gauge-num">{s.total}</strong>
            </div>
            <div className="panel coverage-gauge">
              <small>Expired</small>
              <strong className={cn("gauge-num", s.expired > 0 && "low")}>
                {s.expired}
              </strong>
            </div>
            <div className="panel coverage-gauge">
              <small>Expiring ≤30d</small>
              <strong className={cn("gauge-num", s.expiring > 0 && "low")}>
                {s.expiring}
              </strong>
            </div>
            <div className="panel coverage-gauge">
              <small>Self-signed / mismatch</small>
              <strong className="gauge-num">
                {s.self_signed} / {s.mismatch}
              </strong>
            </div>
          </div>
          <div className="toolbar inline-toolbar">
            <div className="search-box">
              <Search size={14} />
              <input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search host or issuer"
              />
            </div>
          </div>
          <section className="panel table-panel">
            <DataTable
              rows={certs}
              columns={[
                {
                  key: "status",
                  label: "Status",
                  render: (r: any) => (
                    <Badge value={r.status} kind={statusKind(r.status)} />
                  ),
                },
                {
                  key: "host",
                  label: "Host",
                  render: (r: any) => (
                    <strong className="mono table-strong">
                      {r.host}:{r.port}
                    </strong>
                  ),
                },
                {
                  key: "days_to_expiry",
                  label: "Expiry",
                  render: (r: any) =>
                    r.days_to_expiry == null ? (
                      r.error ? (
                        <span className="muted-text">{r.error}</span>
                      ) : (
                        "—"
                      )
                    ) : (
                      <span
                        className={cn(
                          "cvss-num",
                          r.days_to_expiry < 0
                            ? "critical"
                            : r.days_to_expiry <= 30
                              ? "high"
                              : "",
                        )}
                      >
                        {r.days_to_expiry < 0
                          ? `expired ${-r.days_to_expiry}d ago`
                          : `${r.days_to_expiry}d`}
                      </span>
                    ),
                },
                { key: "issuer", label: "Issuer" },
                {
                  key: "flags",
                  label: "Flags",
                  render: (r: any) => (
                    <div className="signal-row">
                      {r.self_signed && (
                        <span className="signal exploit">self-signed</span>
                      )}
                      {!r.hostname_match && r.status !== "error" && (
                        <span className="signal kev">name mismatch</span>
                      )}
                      {r.tls_version && (
                        <span className="signal">{r.tls_version}</span>
                      )}
                    </div>
                  ),
                },
              ]}
            />
          </section>
        </>
      )}
    </>
  );
}

function DnsPage({
  data,
  role,
  onRefresh,
  notify,
}: {
  data: any;
  role: string;
  onRefresh: () => void;
  notify: (s: string, type?: "success" | "error") => void;
}) {
  const [busy, setBusy] = useState(false);
  const [domain, setDomain] = useState("");
  const [discovered, setDiscovered] = useState<any>(null);
  const canRun = ["admin", "analyst", "network_operator"].includes(role);
  const s = data?.summary || {};
  const resolve = async () => {
    setBusy(true);
    try {
      const r = await api<any>("/api/v1/dns/collect", { method: "POST" });
      notify(
        `DNS: ${r.resolved} resolved · ${r.dangling} dangling of ${r.hosts} hosts`,
      );
      onRefresh();
    } catch (e: any) {
      notify(e.message, "error");
    } finally {
      setBusy(false);
    }
  };
  const discover = async () => {
    if (!domain.trim()) return;
    setBusy(true);
    try {
      const r = await api<any>(
        `/api/v1/dns/discover?domain=${encodeURIComponent(domain.trim())}`,
        { method: "POST" },
      );
      setDiscovered(r);
      if (r.error) notify(`Discovery error: ${r.error}`, "error");
      else
        notify(
          `crt.sh: ${r.subdomains.length} subdomains (${r.new.length} not in inventory)`,
        );
    } catch (e: any) {
      notify(e.message, "error");
    } finally {
      setBusy(false);
    }
  };
  return (
    <>
      <PageHeader
        title="DNS & Discovery"
        subtitle="Resolve known hosts (detect dangling DNS) and discover subdomains via certificate transparency"
        right={
          <>
            {canRun && (
              <button
                className="button button-primary"
                disabled={busy}
                onClick={resolve}
              >
                <Globe2 size={14} className={busy ? "spin" : ""} />{" "}
                {busy ? "Resolving…" : "Resolve hosts"}
              </button>
            )}
            <button className="button button-quiet" onClick={onRefresh}>
              <RefreshCw size={14} /> Refresh
            </button>
          </>
        }
      />
      {canRun && (
        <section className="panel" style={{ padding: "14px 16px", marginBottom: 16 }}>
          <div className="panel-heading" style={{ border: 0, paddingBottom: 8 }}>
            <div>
              <h3>Subdomain discovery (crt.sh)</h3>
              <p>
                Queries public certificate-transparency logs for a domain you
                own. This is an external lookup.
              </p>
            </div>
          </div>
          <div className="compare-controls">
            <input
              value={domain}
              onChange={(e) => setDomain(e.target.value)}
              placeholder="example.com"
              style={{ minWidth: 240 }}
            />
            <button
              className="button button-primary button-sm"
              disabled={busy || !domain.trim()}
              onClick={discover}
            >
              <Search size={13} /> Discover
            </button>
          </div>
          {discovered && !discovered.error && (
            <div style={{ marginTop: 12 }}>
              <div className="compare-summary">
                <span className="community-chip big">
                  {discovered.subdomains.length} found
                </span>
                <span className="community-chip big new">
                  {discovered.new.length} new
                </span>
              </div>
              <div className="dns-discovered">
                {discovered.subdomains.map((d: string) => (
                  <span
                    className={cn(
                      "factor-chip",
                      discovered.new.includes(d) && "is-new",
                    )}
                    key={d}
                  >
                    {d}
                  </span>
                ))}
              </div>
            </div>
          )}
        </section>
      )}
      <div className="coverage-kpis">
        <div className="panel coverage-gauge">
          <small>Hosts resolved</small>
          <strong className="gauge-num">{s.resolved ?? "—"}</strong>
        </div>
        <div className="panel coverage-gauge">
          <small>Dangling (unresolved)</small>
          <strong className={cn("gauge-num", (s.dangling || 0) > 0 && "low")}>
            {s.dangling ?? "—"}
          </strong>
        </div>
        <div className="panel coverage-gauge">
          <small>Total hosts</small>
          <strong className="gauge-num">{s.hosts ?? "—"}</strong>
        </div>
      </div>
      <section className="panel table-panel" style={{ marginTop: 16 }}>
        <DataTable
          rows={data?.hosts || []}
          columns={[
            {
              key: "host",
              label: "Host",
              render: (r: any) => (
                <strong className="mono table-strong">{r.host}</strong>
              ),
            },
            {
              key: "resolved",
              label: "Resolution",
              render: (r: any) => (
                <Badge
                  value={r.resolved ? "resolved" : "dangling"}
                  kind={r.resolved ? "status" : "severity"}
                />
              ),
            },
            {
              key: "records",
              label: "Records",
              render: (r: any) => (
                <span className="mono muted-text">
                  {(r.records || []).map((x: any) => x.value).join(", ") || "—"}
                </span>
              ),
            },
          ]}
          emptyTitle="No DNS data"
          emptyDetail="Click “Resolve hosts” to resolve your known assets."
        />
      </section>
    </>
  );
}

function ScanHealthPage({
  data,
  onRefresh,
  onNavigate,
}: {
  data: any;
  onRefresh: () => void;
  onNavigate: (v: View) => void;
}) {
  if (!data)
    return (
      <>
        <PageHeader
          title="Scan Health"
          subtitle="Operational health of scans, schedules and intelligence feeds"
          right={
            <button className="button button-quiet" onClick={onRefresh}>
              <RefreshCw size={14} /> Refresh
            </button>
          }
        />
        <EmptyState title="Loading…" detail="" icon={Activity} />
      </>
    );
  const j = data.jobs_7d;
  const rateClass =
    j.success_rate == null
      ? ""
      : j.success_rate >= 80
        ? ""
        : "low";
  return (
    <>
      <PageHeader
        title="Scan Health"
        subtitle="Operational health of scans, schedules and intelligence feeds (last 7 days)"
        right={
          <>
            <button
              className="button button-quiet"
              onClick={() => onNavigate("Scan Management")}
            >
              <Terminal size={14} /> Scans
            </button>
            <button className="button button-quiet" onClick={onRefresh}>
              <RefreshCw size={14} /> Refresh
            </button>
          </>
        }
      />
      <div className="coverage-kpis">
        <div className="panel coverage-gauge">
          <small>Success rate (7d)</small>
          <strong className={cn("gauge-num", rateClass)}>
            {j.success_rate == null ? "—" : `${j.success_rate}%`}
          </strong>
          <small>
            {j.completed} ok · {j.failed} failed · {j.total} total
          </small>
        </div>
        <div className="panel coverage-gauge">
          <small>Running now</small>
          <strong className="gauge-num">{data.running.length}</strong>
          <small>{data.stuck.length} stuck &gt;3h</small>
        </div>
        <div className="panel coverage-gauge">
          <small>Schedules</small>
          <strong className={cn("gauge-num", data.schedules.overdue > 0 && "low")}>
            {data.schedules.enabled}
          </strong>
          <small>{data.schedules.overdue} overdue</small>
        </div>
        <div className="panel coverage-gauge">
          <small>Intel feeds</small>
          <strong className={cn("gauge-num", data.sources.stale > 0 && "low")}>
            {data.sources.total - data.sources.stale}/{data.sources.total}
          </strong>
          <small>
            {data.sources.stale} stale · replay{" "}
            {data.last_replay_at ? timeAgo(data.last_replay_at) : "never"}
          </small>
        </div>
      </div>
      {data.stuck.length > 0 && (
        <div className="callout" style={{ marginTop: 14 }}>
          <AlertTriangle size={16} />
          <span>
            {data.stuck.length} scan(s) running longer than 3 hours — they may be
            stuck.
          </span>
        </div>
      )}
      <section className="panel table-panel" style={{ marginTop: 14 }}>
        <div className="panel-heading">
          <h3>Running jobs</h3>
        </div>
        <DataTable
          rows={data.running}
          columns={[
            {
              key: "id",
              label: "Job",
              render: (r: any) => <span className="mono">#{r.id}</span>,
            },
            {
              key: "job_type",
              label: "Type",
              render: (r: any) => displayType(r.job_type),
            },
            { key: "target", label: "Target" },
            {
              key: "started_at",
              label: "Started",
              render: (r: any) => (r.started_at ? timeAgo(r.started_at) : "—"),
            },
          ]}
          emptyTitle="No running scans"
          emptyDetail="All scan workers are idle."
        />
      </section>
      <section className="panel table-panel" style={{ marginTop: 14 }}>
        <div className="panel-heading">
          <h3>Recent failures</h3>
        </div>
        <DataTable
          rows={data.recent_failures}
          columns={[
            {
              key: "created_at",
              label: "When",
              render: (r: any) => timeAgo(r.created_at),
            },
            {
              key: "job_type",
              label: "Type",
              render: (r: any) => displayType(r.job_type),
            },
            { key: "target", label: "Target" },
            {
              key: "error_message",
              label: "Error",
              render: (r: any) => (
                <span className="muted-text">{r.error_message || "—"}</span>
              ),
            },
          ]}
          emptyTitle="No recent failures"
          emptyDetail="No failed scans in recent history."
        />
      </section>
      <section className="panel table-panel" style={{ marginTop: 14 }}>
        <div className="panel-heading">
          <h3>Intelligence feeds</h3>
        </div>
        <DataTable
          rows={data.sources.list}
          columns={[
            { key: "name", label: "Source" },
            {
              key: "status",
              label: "Status",
              render: (r: any) => (
                <Badge
                  value={r.stale ? "stale" : r.enabled ? "ok" : "disabled"}
                  kind={r.stale ? "severity" : "status"}
                />
              ),
            },
            {
              key: "last_success_at",
              label: "Last success",
              render: (r: any) =>
                r.last_success_at ? timeAgo(r.last_success_at) : "never",
            },
            { key: "records_added", label: "Records" },
            {
              key: "error_message",
              label: "Error",
              render: (r: any) => (
                <span className="muted-text">{r.error_message || "—"}</span>
              ),
            },
          ]}
          emptyTitle="No feeds"
          emptyDetail="No intelligence sources configured."
        />
      </section>
    </>
  );
}

function RegistryPage({
  data,
  onRefresh,
}: {
  data: any;
  onRefresh: () => void;
}) {
  const [tab, setTab] = useState<"hosts" | "services" | "technologies">("hosts");
  const [query, setQuery] = useState("");
  const s = data?.summary || {};
  const filt = (arr: any[], fields: string[]) =>
    (arr || []).filter((x) =>
      fields
        .map((f) => String(x[f] || ""))
        .join(" ")
        .toLowerCase()
        .includes(query.toLowerCase()),
    );
  return (
    <>
      <PageHeader
        title="Object Registry"
        subtitle="Deduplicated catalogue of every host, service and technology observed across the attack surface"
        right={
          <button className="button button-quiet" onClick={onRefresh}>
            <RefreshCw size={14} /> Refresh
          </button>
        }
      />
      <div className="tabs">
        {(["hosts", "services", "technologies"] as const).map((t) => (
          <button
            key={t}
            className={tab === t ? "selected" : ""}
            onClick={() => setTab(t)}
          >
            {displayType(t)} ({s[t] ?? 0})
          </button>
        ))}
      </div>
      <div className="toolbar inline-toolbar">
        <div className="search-box">
          <Search size={14} />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={`Search ${tab}`}
          />
        </div>
      </div>
      <section className="panel table-panel">
        {tab === "hosts" && (
          <DataTable
            rows={filt(data?.hosts, ["name", "ip_address"])}
            columns={[
              {
                key: "name",
                label: "Host",
                render: (r: any) => (
                  <strong className="mono table-strong">{r.name}</strong>
                ),
              },
              {
                key: "ip_address",
                label: "IP",
                render: (r: any) => (
                  <span className="mono">{r.ip_address || "—"}</span>
                ),
              },
              {
                key: "kind",
                label: "Source",
                render: (r: any) => <Badge value={r.kind} kind="status" />,
              },
              {
                key: "asset_type",
                label: "Type",
                render: (r: any) => displayType(r.asset_type),
              },
              {
                key: "last_seen",
                label: "Last seen",
                render: (r: any) => (r.last_seen ? timeAgo(r.last_seen) : "—"),
              },
            ]}
            emptyTitle="No hosts"
            emptyDetail="Run discovery to populate the registry."
          />
        )}
        {tab === "services" && (
          <DataTable
            rows={filt(data?.services, ["product", "version"])}
            columns={[
              {
                key: "product",
                label: "Product",
                render: (r: any) => (
                  <strong className="table-strong">{r.product}</strong>
                ),
              },
              {
                key: "version",
                label: "Version",
                render: (r: any) => (
                  <span className="mono">{r.version || "—"}</span>
                ),
              },
              {
                key: "count",
                label: "Occurrences",
                render: (r: any) => r.count,
              },
              {
                key: "kinds",
                label: "Source",
                render: (r: any) => (r.kinds || []).join(", "),
              },
              {
                key: "hosts",
                label: "Sample hosts",
                render: (r: any) => (
                  <span className="muted-text mono">
                    {(r.hosts || []).slice(0, 5).join(", ")}
                  </span>
                ),
              },
            ]}
            emptyTitle="No services"
            emptyDetail="Service versions appear here after scans."
          />
        )}
        {tab === "technologies" && (
          <DataTable
            rows={filt(data?.technologies, ["product", "version", "vendor"])}
            columns={[
              {
                key: "product",
                label: "Technology",
                render: (r: any) => (
                  <strong className="table-strong">{r.product}</strong>
                ),
              },
              {
                key: "version",
                label: "Version",
                render: (r: any) => (
                  <span className="mono">{r.version || "—"}</span>
                ),
              },
              { key: "vendor", label: "Vendor" },
              { key: "count", label: "Occurrences" },
            ]}
            emptyTitle="No technologies"
            emptyDetail="Detected technologies appear here after web discovery."
          />
        )}
      </section>
    </>
  );
}

function CoveragePage({
  data,
  onRefresh,
  onNavigate,
}: {
  data: any;
  onRefresh: () => void;
  onNavigate: (v: View) => void;
}) {
  if (!data)
    return (
      <>
        <PageHeader
          title="Coverage"
          subtitle="Scan and assessment coverage across your attack surface"
          right={
            <button className="button button-quiet" onClick={onRefresh}>
              <RefreshCw size={14} /> Refresh
            </button>
          }
        />
        <EmptyState
          title="Loading coverage…"
          detail="Aggregating scan and assessment history."
          icon={Gauge}
        />
      </>
    );
  const stateBadge = (s: string) =>
    s === "never" ? "severity" : s === "stale" ? "severity" : "status";
  const bar = (c: any) => {
    const t = Math.max(1, c.groups_total ?? c.scopes_total ?? 1);
    return (
      <div className="coverage-bar">
        <span className="seg current" style={{ flex: c.current }} />
        <span className="seg stale" style={{ flex: c.stale }} />
        <span className="seg never" style={{ flex: c.never }} />
        <span className="seg empty" style={{ flex: Math.max(0, t - c.current - c.stale - c.never) }} />
      </div>
    );
  };
  return (
    <>
      <PageHeader
        title="Coverage"
        subtitle={`How much of your attack surface is actively scanned (stale = not scanned in ${data.stale_days} days)`}
        right={
          <button className="button button-quiet" onClick={onRefresh}>
            <RefreshCw size={14} /> Refresh
          </button>
        }
      />
      <div className="coverage-kpis">
        <div className="panel coverage-gauge">
          <small>Overall coverage</small>
          <strong className={cn("gauge-num", data.overall_coverage_pct < 50 && "low")}>
            {data.overall_coverage_pct}%
          </strong>
          <small>{data.web.groups_total + data.network.scopes_total} scopes total</small>
        </div>
        <div className="panel coverage-gauge">
          <small>Web asset groups</small>
          <strong className={cn("gauge-num", data.web.coverage_pct < 50 && "low")}>
            {data.web.coverage_pct}%
          </strong>
          {bar(data.web)}
          <small>
            {data.web.current} current · {data.web.stale} stale · {data.web.never} never
          </small>
        </div>
        <div className="panel coverage-gauge">
          <small>Network scopes</small>
          <strong className={cn("gauge-num", data.network.coverage_pct < 50 && "low")}>
            {data.network.coverage_pct}%
          </strong>
          {bar(data.network)}
          <small>
            {data.network.current} current · {data.network.stale} stale ·{" "}
            {data.network.never} never
          </small>
        </div>
        <div className="panel coverage-gauge">
          <small>Assets</small>
          <strong className="gauge-num">{data.assets.total}</strong>
          <small>
            {data.assets.stale} stale · {data.assets.with_findings} with findings ·{" "}
            {data.assets.with_cves} with CVEs
          </small>
        </div>
      </div>
      <section className="panel table-panel" style={{ marginTop: 18 }}>
        <div className="panel-heading">
          <h3>
            <Layers3 size={15} className="heading-icon" /> Web asset groups
          </h3>
          <button
            className="button button-quiet button-sm"
            onClick={() => onNavigate("Asset Groups")}
          >
            Open Asset Groups
          </button>
        </div>
        <DataTable
          rows={data.web.groups}
          columns={[
            { key: "name", label: "Group" },
            {
              key: "criticality",
              label: "Criticality",
              render: (r: any) => displayType(r.criticality),
            },
            {
              key: "last_scan",
              label: "Last scan",
              render: (r: any) =>
                r.last_scan ? `${r.days_ago}d ago` : "never scanned",
            },
            {
              key: "state",
              label: "Coverage",
              render: (r: any) => (
                <Badge value={r.state} kind={stateBadge(r.state)} />
              ),
            },
          ]}
          emptyTitle="No asset groups"
          emptyDetail="Create and scan asset groups to build coverage."
        />
      </section>
      <section className="panel table-panel" style={{ marginTop: 16 }}>
        <div className="panel-heading">
          <h3>
            <Network size={15} className="heading-icon" /> Network scopes
          </h3>
          <button
            className="button button-quiet button-sm"
            onClick={() => onNavigate("Network")}
          >
            Open Network
          </button>
        </div>
        <DataTable
          rows={data.network.scopes}
          columns={[
            { key: "name", label: "Scope" },
            {
              key: "cidr",
              label: "Range",
              render: (r: any) => (
                <span className="mono">{r.cidr || "—"}</span>
              ),
            },
            {
              key: "last_assessment",
              label: "Last assessment",
              render: (r: any) =>
                r.last_assessment ? `${r.days_ago}d ago` : "never assessed",
            },
            {
              key: "state",
              label: "Coverage",
              render: (r: any) => (
                <Badge value={r.state} kind={stateBadge(r.state)} />
              ),
            },
          ]}
          emptyTitle="No authorized scopes"
          emptyDetail="Authorize a network scope to track its coverage."
        />
      </section>
    </>
  );
}

function SlaPage({
  data,
  onRefresh,
  onOpenFindings,
}: {
  data: any;
  onRefresh: () => void;
  onOpenFindings: () => void;
}) {
  if (!data)
    return (
      <>
        <PageHeader
          title="SLA & Remediation"
          subtitle="Remediation deadlines and overdue findings by severity"
          right={
            <button className="button button-quiet" onClick={onRefresh}>
              <RefreshCw size={14} /> Refresh
            </button>
          }
        />
        <EmptyState title="Loading…" detail="" icon={Gauge} />
      </>
    );
  const s = data.summary;
  const sev = ["critical", "high", "medium", "low", "informational"];
  return (
    <>
      <PageHeader
        title="SLA & Remediation"
        subtitle="Remediation deadlines by severity (critical 7d · high 14d · medium 30d · low 60d) and overdue tracking"
        right={
          <button className="button button-quiet" onClick={onRefresh}>
            <RefreshCw size={14} /> Refresh
          </button>
        }
      />
      <div className="coverage-kpis">
        <div className="panel coverage-gauge">
          <small>Open findings</small>
          <strong className="gauge-num">{s.open}</strong>
        </div>
        <div className="panel coverage-gauge">
          <small>Overdue</small>
          <strong className={cn("gauge-num", s.overdue > 0 && "low")}>
            {s.overdue}
          </strong>
        </div>
        <div className="panel coverage-gauge">
          <small>Due ≤3 days</small>
          <strong className={cn("gauge-num", s.due_soon > 0 && "low")}>
            {s.due_soon}
          </strong>
        </div>
        <div className="panel coverage-gauge">
          <small>MTTR</small>
          <strong className="gauge-num">
            {s.mttr_days == null ? "—" : `${s.mttr_days}d`}
          </strong>
          <small>{s.resolved_count} resolved</small>
        </div>
      </div>
      <section className="panel table-panel" style={{ marginTop: 16 }}>
        <div className="panel-heading">
          <h3>By severity</h3>
        </div>
        <DataTable
          rows={sev
            .filter((k) => data.by_severity[k])
            .map((k) => ({ severity: k, ...data.by_severity[k], sla: data.sla_days[k] }))}
          columns={[
            {
              key: "severity",
              label: "Severity",
              render: (r: any) => <Badge value={r.severity} kind="severity" />,
            },
            {
              key: "sla",
              label: "SLA",
              render: (r: any) => (r.sla ? `${r.sla} days` : "—"),
            },
            { key: "total", label: "Open" },
            {
              key: "overdue",
              label: "Overdue",
              render: (r: any) => (
                <span className={cn(r.overdue > 0 && "cvss-num critical")}>
                  {r.overdue}
                </span>
              ),
            },
          ]}
          emptyTitle="No open findings"
          emptyDetail="Nothing is currently open."
        />
      </section>
      <section className="panel table-panel" style={{ marginTop: 16 }}>
        <div className="panel-heading">
          <h3>Overdue findings</h3>
          <button
            className="button button-quiet button-sm"
            onClick={onOpenFindings}
          >
            Open All Findings
          </button>
        </div>
        <DataTable
          rows={data.overdue_items}
          columns={[
            {
              key: "severity",
              label: "Severity",
              render: (r: any) => <Badge value={r.severity} kind="severity" />,
            },
            { key: "title", label: "Finding" },
            {
              key: "assignee",
              label: "Assignee",
              render: (r: any) => r.assignee || <span className="muted-text">unassigned</span>,
            },
            {
              key: "age_days",
              label: "Age",
              render: (r: any) => `${r.age_days}d`,
            },
            {
              key: "ticket_url",
              label: "Ticket",
              render: (r: any) =>
                r.ticket_url ? (
                  <a href={r.ticket_url} target="_blank" rel="noreferrer">
                    open
                  </a>
                ) : (
                  <span className="muted-text">—</span>
                ),
            },
          ]}
          emptyTitle="Nothing overdue"
          emptyDetail="All open findings are within their SLA."
        />
      </section>
    </>
  );
}

function TicketingPage({
  notify,
}: {
  notify: (s: string, type?: "success" | "error") => void;
}) {
  const [items, setItems] = useState<any[]>([]);
  const [editing, setEditing] = useState<any>(null);
  const blank = { name: "", provider: "webhook", config: {} as any, enabled: true };
  const load = async () => {
    try {
      setItems(await api<any[]>("/api/v1/ticketing/integrations"));
    } catch (e: any) {
      notify(e.message, "error");
    }
  };
  useEffect(() => {
    load();
  }, []);
  const setCfg = (k: string, v: any) =>
    setEditing((f: any) => ({ ...f, config: { ...f.config, [k]: v } }));
  const save = async () => {
    if (!editing?.name?.trim()) return;
    try {
      const body = JSON.stringify(editing);
      if (editing.id)
        await api(`/api/v1/ticketing/integrations/${editing.id}`, {
          method: "PUT",
          body,
        });
      else
        await api("/api/v1/ticketing/integrations", { method: "POST", body });
      setEditing(null);
      notify("Integration saved");
      load();
    } catch (e: any) {
      notify(e.message, "error");
    }
  };
  const remove = async (id: number) => {
    try {
      await api(`/api/v1/ticketing/integrations/${id}`, { method: "DELETE" });
      notify("Integration deleted");
      load();
    } catch (e: any) {
      notify(e.message, "error");
    }
  };
  return (
    <>
      <PageHeader
        title="Ticketing"
        subtitle="Push findings to your issue tracker (generic webhook, GitHub Issues or Jira). Create tickets from the Findings page."
        right={
          <>
            <button
              className="button button-primary"
              onClick={() => setEditing({ ...blank })}
            >
              <Plus size={14} /> Add integration
            </button>
            <button className="button button-quiet" onClick={load}>
              <RefreshCw size={14} /> Refresh
            </button>
          </>
        }
      />
      {!items.length ? (
        <EmptyState
          title="No ticketing integration"
          detail="Add a GitHub, Jira or generic webhook integration to file findings as tickets."
          icon={Send}
        />
      ) : (
        <div className="channel-grid">
          {items.map((c) => (
            <div className="panel channel-card" key={c.id}>
              <div className="channel-head">
                <div>
                  <strong>{c.name}</strong>
                  <Badge value={c.provider} kind="status" />
                </div>
                <span
                  className={cn("health-dot", c.enabled ? "good" : "idle")}
                />
              </div>
              <small className="channel-target mono">
                {c.provider === "github"
                  ? c.config.repo || "(no repo)"
                  : c.provider === "jira"
                    ? `${c.config.base_url || ""} · ${c.config.project_key || ""}`
                    : c.config.url || "(no URL)"}
              </small>
              {c.last_status && (
                <small className="cell-sub">Last: {c.last_status}</small>
              )}
              <div className="channel-actions">
                <button
                  className="button button-quiet button-sm"
                  onClick={() =>
                    setEditing({ ...c, config: { ...(c.config || {}), token: "" } })
                  }
                >
                  <Settings2 size={13} /> Edit
                </button>
                <button
                  className="button button-quiet button-sm danger"
                  onClick={() => remove(c.id)}
                >
                  <Trash2 size={13} />
                </button>
              </div>
            </div>
          ))}
        </div>
      )}
      {editing && (
        <Modal
          title={editing.id ? "Edit integration" : "Add integration"}
          subtitle="Credentials are stored for your own tracker and never exposed back."
          onClose={() => setEditing(null)}
        >
          <div className="form-body">
            <label>
              Name
              <input
                value={editing.name}
                onChange={(e) =>
                  setEditing({ ...editing, name: e.target.value })
                }
              />
            </label>
            <label>
              Provider
              <select
                value={editing.provider}
                onChange={(e) =>
                  setEditing({ ...editing, provider: e.target.value })
                }
              >
                <option value="webhook">Generic webhook</option>
                <option value="github">GitHub Issues</option>
                <option value="jira">Jira</option>
              </select>
            </label>
            {editing.provider === "webhook" && (
              <label>
                Webhook URL
                <input
                  value={editing.config.url || ""}
                  onChange={(e) => setCfg("url", e.target.value)}
                  placeholder="https://…"
                />
              </label>
            )}
            {editing.provider === "github" && (
              <div className="smtp-grid">
                <label>
                  Repository (owner/name)
                  <input
                    value={editing.config.repo || ""}
                    onChange={(e) => setCfg("repo", e.target.value)}
                    placeholder="acme/infra"
                  />
                </label>
                <label>
                  Token
                  <input
                    type="password"
                    value={editing.config.token || ""}
                    onChange={(e) => setCfg("token", e.target.value)}
                    placeholder={editing.id ? "(unchanged)" : ""}
                  />
                </label>
              </div>
            )}
            {editing.provider === "jira" && (
              <div className="smtp-grid">
                <label>
                  Base URL
                  <input
                    value={editing.config.base_url || ""}
                    onChange={(e) => setCfg("base_url", e.target.value)}
                    placeholder="https://acme.atlassian.net"
                  />
                </label>
                <label>
                  Project key
                  <input
                    value={editing.config.project_key || ""}
                    onChange={(e) => setCfg("project_key", e.target.value)}
                    placeholder="SEC"
                  />
                </label>
                <label>
                  Email
                  <input
                    value={editing.config.email || ""}
                    onChange={(e) => setCfg("email", e.target.value)}
                  />
                </label>
                <label>
                  API token
                  <input
                    type="password"
                    value={editing.config.token || ""}
                    onChange={(e) => setCfg("token", e.target.value)}
                    placeholder={editing.id ? "(unchanged)" : ""}
                  />
                </label>
              </div>
            )}
            <label className="checkbox-label">
              <input
                type="checkbox"
                checked={editing.enabled}
                onChange={(e) =>
                  setEditing({ ...editing, enabled: e.target.checked })
                }
              />
              Enabled
            </label>
            <div className="modal-actions">
              <button
                className="button button-quiet"
                onClick={() => setEditing(null)}
              >
                Cancel
              </button>
              <button
                className="button button-primary"
                disabled={!editing.name.trim()}
                onClick={save}
              >
                Save
              </button>
            </div>
          </div>
        </Modal>
      )}
    </>
  );
}

function NotificationsPage({
  notify,
}: {
  notify: (s: string, type?: "success" | "error") => void;
}) {
  const [channels, setChannels] = useState<any[]>([]);
  const [logs, setLogs] = useState<any[]>([]);
  const [events, setEvents] = useState<any[]>([]);
  const [editing, setEditing] = useState<any>(null);
  const blank = {
    name: "",
    channel_type: "webhook",
    target: "",
    events: [] as string[],
    config: {} as any,
    enabled: true,
  };
  const load = async () => {
    try {
      const [c, l, e] = await Promise.all([
        api<any[]>("/api/v1/notifications/channels"),
        api<any[]>("/api/v1/notifications/logs"),
        api<any[]>("/api/v1/notifications/events"),
      ]);
      setChannels(c);
      setLogs(l);
      setEvents(e);
    } catch (err: any) {
      notify(err.message, "error");
    }
  };
  useEffect(() => {
    load();
  }, []);
  const save = async () => {
    if (!editing?.name?.trim()) return;
    try {
      const body = JSON.stringify(editing);
      if (editing.id) {
        await api(`/api/v1/notifications/channels/${editing.id}`, {
          method: "PUT",
          body,
        });
      } else {
        await api("/api/v1/notifications/channels", { method: "POST", body });
      }
      setEditing(null);
      notify("Channel saved");
      load();
    } catch (e: any) {
      notify(e.message, "error");
    }
  };
  const remove = async (id: number) => {
    try {
      await api(`/api/v1/notifications/channels/${id}`, { method: "DELETE" });
      notify("Channel deleted");
      load();
    } catch (e: any) {
      notify(e.message, "error");
    }
  };
  const test = async (id: number) => {
    try {
      const r = await api<any>(`/api/v1/notifications/channels/${id}/test`, {
        method: "POST",
      });
      notify(
        r.ok ? `Test sent: ${r.detail}` : `Test failed: ${r.detail}`,
        r.ok ? "success" : "error",
      );
      load();
    } catch (e: any) {
      notify(e.message, "error");
    }
  };
  const toggleEvent = (k: string) =>
    setEditing((f: any) => ({
      ...f,
      events: f.events.includes(k)
        ? f.events.filter((x: string) => x !== k)
        : [...f.events, k],
    }));
  const setCfg = (k: string, v: any) =>
    setEditing((f: any) => ({ ...f, config: { ...f.config, [k]: v } }));
  return (
    <>
      <PageHeader
        title="Notifications"
        subtitle="Send high-signal alerts (new CISA KEV, new critical CVE, new exposure) to webhook, Slack or email"
        right={
          <>
            <button
              className="button button-primary"
              onClick={() => setEditing({ ...blank })}
            >
              <Plus size={14} /> Add channel
            </button>
            <button className="button button-quiet" onClick={load}>
              <RefreshCw size={14} /> Refresh
            </button>
          </>
        }
      />
      {!channels.length ? (
        <EmptyState
          title="No notification channels"
          detail="Add a webhook, Slack or email channel to receive alerts when new KEV/critical CVEs or exposures appear."
          icon={Bell}
        />
      ) : (
        <div className="channel-grid">
          {channels.map((c) => (
            <div className="panel channel-card" key={c.id}>
              <div className="channel-head">
                <div>
                  <strong>{c.name}</strong>
                  <Badge value={c.channel_type} kind="status" />
                </div>
                <span
                  className={cn("health-dot", c.enabled ? "good" : "idle")}
                  title={c.enabled ? "Enabled" : "Disabled"}
                />
              </div>
              <small className="channel-target mono">
                {c.channel_type === "email"
                  ? c.target || "(no recipients)"
                  : c.target || "(no URL)"}
              </small>
              <div className="channel-events">
                {(c.events?.length ? c.events : ["all events"]).map(
                  (e: string) => (
                    <span className="factor-chip" key={e}>
                      {events.find((x) => x.key === e)?.label || e}
                    </span>
                  ),
                )}
              </div>
              {c.last_status && (
                <small className="cell-sub">Last: {c.last_status}</small>
              )}
              <div className="channel-actions">
                <button
                  className="button button-quiet button-sm"
                  onClick={() => test(c.id)}
                >
                  <Send size={13} /> Test
                </button>
                <button
                  className="button button-quiet button-sm"
                  onClick={() =>
                    setEditing({
                      ...c,
                      config: { ...(c.config || {}), smtp_password: "" },
                    })
                  }
                >
                  <Settings2 size={13} /> Edit
                </button>
                <button
                  className="button button-quiet button-sm danger"
                  onClick={() => remove(c.id)}
                >
                  <Trash2 size={13} />
                </button>
              </div>
            </div>
          ))}
        </div>
      )}
      <section className="panel table-panel" style={{ marginTop: 20 }}>
        <div className="panel-heading">
          <h3>
            <FileText size={15} className="heading-icon" /> Delivery log
          </h3>
        </div>
        <DataTable
          rows={logs}
          columns={[
            {
              key: "created_at",
              label: "Time",
              render: (r: any) => timeAgo(r.created_at),
            },
            { key: "channel_name", label: "Channel" },
            {
              key: "event_type",
              label: "Event",
              render: (r: any) => displayType(r.event_type),
            },
            {
              key: "status",
              label: "Status",
              render: (r: any) => (
                <Badge
                  value={r.status}
                  kind={r.status === "failed" ? "severity" : "status"}
                />
              ),
            },
            { key: "detail", label: "Detail" },
          ]}
          emptyTitle="No deliveries yet"
          emptyDetail="Sent and failed alerts will appear here."
        />
      </section>
      {editing && (
        <Modal
          title={editing.id ? "Edit channel" : "Add channel"}
          subtitle="Alerts are sent only to destinations you configure here."
          onClose={() => setEditing(null)}
        >
          <div className="form-body">
            <label>
              Name
              <input
                value={editing.name}
                onChange={(e) =>
                  setEditing({ ...editing, name: e.target.value })
                }
                placeholder="SOC Slack / On-call email"
              />
            </label>
            <label>
              Channel type
              <select
                value={editing.channel_type}
                onChange={(e) =>
                  setEditing({ ...editing, channel_type: e.target.value })
                }
              >
                <option value="webhook">Generic webhook (JSON)</option>
                <option value="slack">Slack webhook</option>
                <option value="email">Email (SMTP)</option>
              </select>
            </label>
            <label>
              {editing.channel_type === "email"
                ? "Recipients (comma-separated)"
                : "Webhook URL"}
              <input
                value={editing.target}
                onChange={(e) =>
                  setEditing({ ...editing, target: e.target.value })
                }
                placeholder={
                  editing.channel_type === "email"
                    ? "soc@example.com, oncall@example.com"
                    : "https://hooks.slack.com/services/…"
                }
              />
            </label>
            {editing.channel_type === "email" && (
              <div className="smtp-grid">
                <label>
                  SMTP host
                  <input
                    value={editing.config.smtp_host || ""}
                    onChange={(e) => setCfg("smtp_host", e.target.value)}
                  />
                </label>
                <label>
                  Port
                  <input
                    type="number"
                    value={editing.config.smtp_port || ""}
                    onChange={(e) => setCfg("smtp_port", e.target.value)}
                    placeholder="587"
                  />
                </label>
                <label>
                  Username
                  <input
                    value={editing.config.smtp_user || ""}
                    onChange={(e) => setCfg("smtp_user", e.target.value)}
                  />
                </label>
                <label>
                  Password
                  <input
                    type="password"
                    value={editing.config.smtp_password || ""}
                    onChange={(e) => setCfg("smtp_password", e.target.value)}
                    placeholder={editing.id ? "(unchanged)" : ""}
                  />
                </label>
                <label>
                  From address
                  <input
                    value={editing.config.from || ""}
                    onChange={(e) => setCfg("from", e.target.value)}
                  />
                </label>
                <label className="checkbox-label">
                  <input
                    type="checkbox"
                    checked={!!editing.config.smtp_ssl}
                    onChange={(e) => setCfg("smtp_ssl", e.target.checked)}
                  />
                  Use SSL (port 465)
                </label>
              </div>
            )}
            <div className="form-field">
              <span className="form-label">Alert on</span>
              <div className="event-checks">
                {events.map((ev) => (
                  <label className="checkbox-label" key={ev.key}>
                    <input
                      type="checkbox"
                      checked={editing.events.includes(ev.key)}
                      onChange={() => toggleEvent(ev.key)}
                    />
                    {ev.label}
                  </label>
                ))}
              </div>
              <small className="cell-sub">
                Leave all unchecked to receive every event type.
              </small>
            </div>
            <label className="checkbox-label">
              <input
                type="checkbox"
                checked={editing.enabled}
                onChange={(e) =>
                  setEditing({ ...editing, enabled: e.target.checked })
                }
              />
              Enabled
            </label>
            <div className="modal-actions">
              <button
                className="button button-quiet"
                onClick={() => setEditing(null)}
              >
                Cancel
              </button>
              <button
                className="button button-primary"
                disabled={!editing.name.trim()}
                onClick={save}
              >
                Save channel
              </button>
            </div>
          </div>
        </Modal>
      )}
    </>
  );
}

function NewCvesPage({
  data,
  role,
  onRefresh,
  notify,
}: {
  data: any;
  role: string;
  onRefresh: () => void;
  notify: (s: string, type?: "success" | "error") => void;
}) {
  const [busy, setBusy] = useState(false);
  const [query, setQuery] = useState("");
  const canRun = ["admin", "analyst", "network_operator"].includes(role);
  const s = data?.summary;
  const items: any[] = data?.new_cves || [];
  const rows = items.filter((c) =>
    `${c.asset} ${c.ip_address} ${c.cve_id} ${c.title}`
      .toLowerCase()
      .includes(query.toLowerCase()),
  );
  const run = async () => {
    setBusy(true);
    try {
      const r = await api<any>("/api/v1/cve-replay", { method: "POST" });
      notify(
        `Replay done: ${r.summary.new_matches} new matches (${r.summary.new_unique_cves} CVEs, ${r.summary.new_kev} KEV) across ${r.summary.assets_reviewed} assets + ${r.summary.devices_reviewed} devices`,
      );
      onRefresh();
    } catch (e: any) {
      notify(e.message, "error");
    } finally {
      setBusy(false);
    }
  };
  return (
    <>
      <PageHeader
        title="New CVEs"
        subtitle="Re-correlate existing inventory with the latest catalogue (no re-scan) to surface newly-published CVEs on known assets"
        right={
          <>
            {canRun && (
              <button
                className="button button-primary"
                disabled={busy}
                onClick={run}
              >
                <Zap size={14} className={busy ? "spin" : ""} />{" "}
                {busy ? "Replaying…" : "Replay now"}
              </button>
            )}
            <button className="button button-quiet" onClick={onRefresh}>
              <RefreshCw size={14} /> Refresh
            </button>
          </>
        }
      />
      {!s ? (
        <EmptyState
          title="No replay has run yet"
          detail={
            canRun
              ? "Click “Replay now” to re-check your inventory against the current CVE catalogue. This also runs automatically after each scheduled intelligence sync."
              : "No replay has run yet. It runs automatically after each scheduled intelligence sync."
          }
          icon={Zap}
        />
      ) : (
        <>
          <div className="snmp-hero">
            <div className="snmp-kpi">
              <small>New matches</small>
              <strong>{s.new_matches}</strong>
            </div>
            <div className="snmp-kpi">
              <small>New unique CVEs</small>
              <strong>{s.new_unique_cves}</strong>
            </div>
            <div className="snmp-kpi danger">
              <small>New KEV</small>
              <strong>{s.new_kev}</strong>
            </div>
            <div className="snmp-kpi wide">
              <small>
                Last replay{" "}
                {s.ran_at ? `· ${new Date(s.ran_at).toLocaleString()}` : ""}
              </small>
              <div className="community-list">
                <span className="community-chip big">
                  {s.assets_reviewed} web assets · {s.devices_reviewed} devices
                  reviewed
                </span>
                <span className="community-chip big">
                  <Zap size={13} />
                  {s.new_exploit} with public exploit
                </span>
              </div>
            </div>
          </div>
          <div className="toolbar inline-toolbar">
            <div className="search-box">
              <Search size={14} />
              <input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search asset, IP or CVE"
              />
            </div>
            <div className="toolbar-meta">{rows.length} new CVE matches</div>
          </div>
          <section className="panel table-panel">
            <DataTable
              rows={rows}
              columns={[
                {
                  key: "severity",
                  label: "Severity",
                  render: (r: any) => (
                    <Badge value={r.severity} kind="severity" />
                  ),
                },
                {
                  key: "cve_id",
                  label: "CVE",
                  render: (r: any) => (
                    <div className="truncate-cell">
                      <strong className="mono table-strong">{r.cve_id}</strong>
                      <small className="cell-sub">{r.title}</small>
                    </div>
                  ),
                },
                {
                  key: "asset",
                  label: "Affected asset",
                  render: (r: any) => (
                    <div className="affected-cell">
                      <span className="mono">{r.asset}</span>
                      {r.ip_address && r.ip_address !== r.asset && (
                        <small className="mono cell-sub">{r.ip_address}</small>
                      )}
                      <small className="cell-sub">{displayType(r.kind)}</small>
                    </div>
                  ),
                },
                {
                  key: "cvss_score",
                  label: "CVSS",
                  render: (r: any) => (
                    <span className={cn("cvss-num", r.severity)}>
                      {r.cvss_score ?? "—"}
                    </span>
                  ),
                },
                {
                  key: "signals",
                  label: "Signals",
                  render: (r: any) => (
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
              ]}
              emptyTitle="No new CVEs"
              emptyDetail="The last replay found no newly-published CVEs affecting known inventory."
            />
          </section>
        </>
      )}
    </>
  );
}

function PrioritizationPage({
  data,
  onRefresh,
  onOpenVulns,
}: {
  data: any;
  onRefresh: () => void;
  onOpenVulns: () => void;
}) {
  const [query, setQuery] = useState("");
  const [band, setBand] = useState("all");
  const [open, setOpen] = useState<Record<string, boolean>>({});
  const s = data?.summary || {};
  const items: any[] = data?.items || [];
  const rows = items.filter(
    (it) =>
      (band === "all" || it.priority === band) &&
      `${it.name} ${it.ip_address} ${it.exposure}`
        .toLowerCase()
        .includes(query.toLowerCase()),
  );
  const keyOf = (it: any) => `${it.kind}-${it.asset_id ?? it.device_id}`;
  return (
    <>
      <PageHeader
        title="Fix These First"
        subtitle="Affected assets ranked by exploitability-aware risk score (CVSS + KEV + EPSS + exposure + criticality)"
        right={
          <button className="button button-quiet" onClick={onRefresh}>
            <RefreshCw size={14} /> Refresh
          </button>
        }
      />
      <div className="snmp-hero">
        <div className="snmp-kpi">
          <small>Affected assets</small>
          <strong>{s.total_assets ?? "—"}</strong>
        </div>
        <div className="snmp-kpi danger">
          <small>Critical priority</small>
          <strong>{s.critical ?? "—"}</strong>
        </div>
        <div className="snmp-kpi">
          <small>High priority</small>
          <strong>{s.high ?? "—"}</strong>
        </div>
        <div className="snmp-kpi wide">
          <small>Top drivers</small>
          <div className="community-list">
            <span className="community-chip big exposed">
              <Flame size={13} />
              KEV on {s.kev_assets || 0} assets
            </span>
            <span className="community-chip big">
              <Zap size={13} />
              Exploit on {s.exploit_assets || 0}
            </span>
            <span className="community-chip big">
              <Globe2 size={13} />
              {s.internet_facing || 0} internet-facing
            </span>
          </div>
        </div>
      </div>
      <div className="toolbar inline-toolbar">
        <div className="search-box">
          <Search size={14} />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search asset, IP or exposure"
          />
        </div>
        <select
          className="filter-select"
          value={band}
          onChange={(e) => setBand(e.target.value)}
        >
          <option value="all">All priorities</option>
          {["critical", "high", "medium", "low"].map((b) => (
            <option key={b} value={b}>
              {displayType(b)}
            </option>
          ))}
        </select>
        <button className="button button-quiet button-sm" onClick={onOpenVulns}>
          <Bug size={13} /> All CVEs
        </button>
        <div className="toolbar-meta">{rows.length} assets</div>
      </div>
      <section className="panel table-panel">
        {!rows.length ? (
          <EmptyState
            title="Nothing to prioritize yet"
            detail="Run web discovery / vulnerability scans and the network Threat Hunt mapping, then affected assets are ranked here."
            icon={Gauge}
          />
        ) : (
          <div className="device-rows">
            {rows.map((it) => {
              const k = keyOf(it);
              const isOpen = !!open[k];
              return (
                <div
                  className={cn("device-row prio-row", isOpen && "open")}
                  key={k}
                >
                  <button
                    className="device-row-head"
                    onClick={() => setOpen((o) => ({ ...o, [k]: !o[k] }))}
                  >
                    <span className={cn("risk-score", it.priority)}>
                      {it.risk_score}
                    </span>
                    <span className="device-id">
                      <b>{it.name}</b>
                      <small>
                        {it.ip_address ? `${it.ip_address} · ` : ""}
                        {it.exposure} · {displayType(it.kind)}
                      </small>
                    </span>
                    <span className="prio-factors">
                      {(it.factors || []).slice(0, 4).map((f: string, i: number) => (
                        <span className="factor-chip" key={i}>
                          {f}
                        </span>
                      ))}
                    </span>
                    <span className="signal-row">
                      {it.kev > 0 && (
                        <span className="signal kev">KEV {it.kev}</span>
                      )}
                      {it.exploit > 0 && (
                        <span className="signal exploit">Exploit {it.exploit}</span>
                      )}
                    </span>
                    <span className="tech-count">{it.cve_count}</span>
                    <Badge value={it.priority} kind="severity" />
                    <ChevronDown size={14} className="tech-row-chevron" />
                  </button>
                  {isOpen && (
                    <div className="device-row-body">
                      <DataTable
                        rows={it.top_cves || []}
                        columns={[
                          {
                            key: "severity",
                            label: "Severity",
                            render: (r: any) => (
                              <Badge value={r.severity} kind="severity" />
                            ),
                          },
                          {
                            key: "cve_id",
                            label: "CVE",
                            render: (r: any) => (
                              <div className="truncate-cell">
                                <strong className="mono table-strong">
                                  {r.cve_id}
                                </strong>
                                <small className="cell-sub">{r.title}</small>
                              </div>
                            ),
                          },
                          {
                            key: "cvss_score",
                            label: "CVSS",
                            render: (r: any) => (
                              <span className={cn("cvss-num", r.severity)}>
                                {r.cvss_score ?? "—"}
                              </span>
                            ),
                          },
                          {
                            key: "signals",
                            label: "Signals",
                            render: (r: any) => (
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

function FindingsPage({
  rows,
  resolved,
  onRefresh,
  notify,
}: {
  rows: any[];
  resolved: boolean;
  onRefresh: () => void;
  notify: (s: string, type?: "success" | "error") => void;
}) {
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState("all");
  const affectedOf = (r: any) =>
    r.affected && r.affected !== "—"
      ? r.affected
      : r.host || r.ip_address || r.asset || "—";
  const filtered = rows.filter(
    (r) =>
      `${r.title} ${r.asset} ${affectedOf(r)} ${r.ip_address || ""} ${r.category}`
        .toLowerCase()
        .includes(query.toLowerCase()) &&
      (severity === "all" || r.severity === severity),
  );
  const [evidenceRow, setEvidenceRow] = useState<any>(null);
  const [assignRow, setAssignRow] = useState<any>(null);
  const [assignName, setAssignName] = useState("");
  const assign = async () => {
    if (!assignRow) return;
    try {
      await api(`/api/v1/findings/${assignRow.id}/assign`, {
        method: "PATCH",
        body: JSON.stringify({ assignee: assignName.trim() }),
      });
      setAssignRow(null);
      notify("Owner updated");
      onRefresh();
    } catch (e: any) {
      notify(e.message, "error");
    }
  };
  const [ticketTargets, setTicketTargets] = useState<any[]>([]);
  const [ticketPickRow, setTicketPickRow] = useState<any>(null);
  useEffect(() => {
    api<any[]>("/api/v1/ticketing/targets")
      .then(setTicketTargets)
      .catch(() => setTicketTargets([]));
  }, []);
  const fileTicket = async (r: any, integrationId?: number) => {
    setTicketPickRow(null);
    try {
      const res = await api<any>(
        `/api/v1/findings/${r.id}/ticket${integrationId ? `?integration_id=${integrationId}` : ""}`,
        { method: "POST" },
      );
      notify(
        res.work_item_key
          ? `${res.work_item_key} created${res.ticket_ref ? ` · external ${res.ticket_ref}` : ""}`
          : "Ticket filed",
      );
      onRefresh();
    } catch (e: any) {
      notify(e.message, "error");
    }
  };
  const onFileClick = (r: any) => {
    // Always creates an internal work item; an external mirror is optional.
    if (ticketTargets.length <= 1) fileTicket(r, ticketTargets[0]?.id);
    else setTicketPickRow(r);
  };
  const [riskRow, setRiskRow] = useState<any>(null);
  const [riskReason, setRiskReason] = useState("");
  const [riskUntil, setRiskUntil] = useState("");
  const update = async (id: number, status: string, extra: any = {}) => {
    try {
      await api(`/api/v1/findings/${id}`, {
        method: "PATCH",
        body: JSON.stringify({ status, ...extra }),
      });
      notify(`Finding marked ${displayType(status)}`);
      onRefresh();
    } catch (e: any) {
      notify(e.message, "error");
    }
  };
  const onStatusChange = (r: any, status: string) => {
    if (status === "accepted_risk") {
      setRiskRow(r);
      setRiskReason(r.risk_reason || "");
      setRiskUntil(r.risk_valid_until ? r.risk_valid_until.slice(0, 10) : "");
    } else {
      update(r.id, status);
    }
  };
  const submitRisk = async () => {
    if (!riskRow || !riskReason.trim()) return;
    await update(riskRow.id, "accepted_risk", {
      risk_reason: riskReason.trim(),
      risk_valid_until: riskUntil || null,
    });
    setRiskRow(null);
    setRiskReason("");
    setRiskUntil("");
  };
  const title = resolved ? "Resolved Findings" : "All Findings";
  const exportCsv = () => {
    const csv = toCsv(filtered, [
      { key: "severity", label: "Severity" },
      { key: "title", label: "Finding" },
      { key: "affected", label: "Affected host / IP", value: affectedOf },
      { key: "ip_address", label: "IP address" },
      { key: "category", label: "Category" },
      { key: "source", label: "Source" },
      { key: "confidence", label: "Confidence" },
      { key: "status", label: "Status" },
      { key: "first_seen", label: "First seen" },
      { key: "last_seen", label: "Last seen" },
    ]);
    downloadBlob(
      `adr-${resolved ? "resolved" : "findings"}-${new Date().toISOString().slice(0, 10)}.csv`,
      csv,
      "text/csv",
    );
  };
  const exportPdf = () =>
    openPrintReport(
      title,
      `${filtered.length} findings · exported ${new Date().toLocaleString()}`,
      [
        ["Total findings", filtered.length],
        ["Critical", filtered.filter((r) => r.severity === "critical").length],
        ["High", filtered.filter((r) => r.severity === "high").length],
        ["Medium", filtered.filter((r) => r.severity === "medium").length],
        ["Low", filtered.filter((r) => r.severity === "low").length],
      ],
      [
        {
          heading: "Findings",
          html: htmlTable(filtered, [
            ["Severity", (r) => sevPill(r.severity)],
            ["Finding", (r) => `<b>${esc(r.title)}</b>`],
            ["Affected host / IP", (r) => esc(affectedOf(r))],
            ["Category", (r) => esc(displayType(r.category))],
            ["Source", (r) => esc(r.source)],
            ["Status", (r) => esc(displayType(r.status))],
            ["Last seen", (r) => esc(dateShort(r.last_seen))],
          ]),
        },
      ],
    );
  return (
    <>
      <PageHeader
        title={title}
        subtitle={
          resolved
            ? "Historical findings and closure status"
            : "Unified security observations from discovery, assessment and intelligence"
        }
        right={
          <>
            <div className="export-group">
              <span>Export</span>
              <button
                className="button button-quiet button-sm"
                disabled={!filtered.length}
                onClick={exportCsv}
              >
                <FileText size={13} /> CSV
              </button>
              <button
                className="button button-quiet button-sm"
                disabled={!filtered.length}
                onClick={exportPdf}
              >
                <FileText size={13} /> PDF
              </button>
            </div>
            <button className="button button-quiet" onClick={onRefresh}>
              <RefreshCw size={14} /> Refresh
            </button>
          </>
        }
      />
      <div className="toolbar">
        <div className="search-box">
          <Search size={14} />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search title, host, IP or category"
          />
        </div>
        <select
          className="filter-select"
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
        >
          <option value="all">All severities</option>
          {["critical", "high", "medium", "low", "informational"].map((s) => (
            <option key={s} value={s}>
              {displayType(s)}
            </option>
          ))}
        </select>
        <div className="toolbar-meta">{filtered.length} records</div>
      </div>
      <section className="panel table-panel">
        <DataTable
          rows={filtered}
          columns={[
            {
              key: "severity",
              label: "Severity",
              render: (r) => <Badge value={r.severity} kind="severity" />,
            },
            {
              key: "title",
              label: "Finding",
              render: (r) => (
                <div>
                  <strong className="table-strong">{r.title}</strong>
                  <small className="cell-sub">
                    {r.source} · {r.confidence} confidence
                  </small>
                </div>
              ),
            },
            {
              key: "affected",
              label: "Affected host / IP",
              render: (r) => {
                const a = affectedOf(r);
                return a === "—" ? (
                  <span className="muted-text">—</span>
                ) : (
                  <div className="affected-cell">
                    <span className="mono">{r.host || r.asset}</span>
                    {r.ip_address && r.ip_address !== (r.host || r.asset) && (
                      <small className="mono cell-sub">{r.ip_address}</small>
                    )}
                    {!r.host && !r.asset && <span className="mono">{a}</span>}
                  </div>
                );
              },
            },
            {
              key: "category",
              label: "Category",
              render: (r) => displayType(r.category),
            },
            {
              key: "last_seen",
              label: "Last Seen",
              render: (r) => timeAgo(r.last_seen),
            },
            {
              key: "status",
              label: "Status",
              render: (r) =>
                r.status === "accepted_risk" ? (
                  <div className="risk-cell">
                    <Badge
                      value={r.risk_expired ? "acceptance expired" : "accepted risk"}
                      kind={r.risk_expired ? "severity" : "status"}
                    />
                    <small
                      className="cell-sub"
                      title={r.risk_reason}
                    >
                      {r.risk_valid_until
                        ? `until ${dateShort(r.risk_valid_until)}`
                        : "no expiry"}
                      {r.risk_accepted_by ? ` · ${r.risk_accepted_by}` : ""}
                    </small>
                  </div>
                ) : (
                  <Badge value={r.status} kind="status" />
                ),
            },
            {
              key: "sla",
              label: "SLA",
              render: (r) =>
                r.due_at ? (
                  <span
                    className={cn(
                      "cvss-num",
                      r.overdue
                        ? "critical"
                        : r.days_remaining != null && r.days_remaining <= 3
                          ? "high"
                          : "",
                    )}
                    title={`Due ${dateShort(r.due_at)}`}
                  >
                    {r.overdue
                      ? `overdue ${-r.days_remaining}d`
                      : `${r.days_remaining}d left`}
                  </span>
                ) : (
                  <span className="muted-text">—</span>
                ),
            },
            {
              key: "assignee",
              label: "Owner",
              render: (r) => (
                <button
                  className="button button-quiet button-sm"
                  onClick={() => {
                    setAssignRow(r);
                    setAssignName(r.assignee || "");
                  }}
                >
                  {r.assignee || "Assign"}
                </button>
              ),
            },
            {
              key: "ticket",
              label: "Ticket",
              render: (r) =>
                r.work_item_key ? (
                  <span className="ticket-cell">
                    <span className="wi-key mono" title="Internal work item">
                      {r.work_item_key}
                    </span>
                    {r.ticket_url || r.ticket_ref ? (
                      <a
                        href={r.ticket_url || "#"}
                        target="_blank"
                        rel="noreferrer"
                        className="mono ext-ref"
                        title="External ticket"
                      >
                        {r.ticket_ref || "open"}
                      </a>
                    ) : null}
                  </span>
                ) : (
                  <button
                    className="button button-quiet button-sm"
                    onClick={() => onFileClick(r)}
                  >
                    <Send size={13} /> File
                  </button>
                ),
            },
            {
              key: "evidence",
              label: "Evidence",
              render: (r) => (
                <button
                  className="button button-quiet button-sm"
                  onClick={() => setEvidenceRow(r)}
                >
                  <FileText size={13} /> View
                </button>
              ),
            },
            {
              key: "actions",
              label: "Action",
              render: (r) => (
                <select
                  className="table-select"
                  value={r.status}
                  onChange={(e) => onStatusChange(r, e.target.value)}
                >
                  <option value="new">New</option>
                  <option value="needs_validation">Needs validation</option>
                  <option value="confirmed">Confirmed</option>
                  <option value="in_progress">In progress</option>
                  <option value="accepted_risk">Accepted risk</option>
                  <option value="false_positive">False positive</option>
                  <option value="resolved">Resolved</option>
                  <option value="reopened">Reopened</option>
                </select>
              ),
            },
          ]}
          emptyTitle={resolved ? "No resolved findings" : "No open findings"}
          emptyDetail={
            resolved
              ? "Closed findings will be retained here for audit and historical review."
              : "No findings match the current filters."
          }
        />
      </section>
      {ticketPickRow && (
        <Modal
          title="Choose ticket destination"
          subtitle={ticketPickRow.title}
          onClose={() => setTicketPickRow(null)}
        >
          <div className="form-body">
            <p className="muted-text">
              Several integrations are enabled — pick where to file this finding.
            </p>
            <div className="channel-grid">
              {ticketTargets.map((t) => (
                <button
                  key={t.id}
                  className="panel channel-card"
                  style={{ textAlign: "left", cursor: "pointer" }}
                  onClick={() => fileTicket(ticketPickRow, t.id)}
                >
                  <div className="channel-head">
                    <strong>{t.name}</strong>
                    <Badge value={t.provider} kind="status" />
                  </div>
                </button>
              ))}
            </div>
            <div className="modal-actions">
              <button
                className="button button-quiet"
                onClick={() => setTicketPickRow(null)}
              >
                Cancel
              </button>
            </div>
          </div>
        </Modal>
      )}
      {assignRow && (
        <Modal
          title="Assign owner"
          subtitle={assignRow.title}
          onClose={() => setAssignRow(null)}
        >
          <div className="form-body">
            <label>
              Assignee
              <input
                value={assignName}
                onChange={(e) => setAssignName(e.target.value)}
                placeholder="username or team"
                autoFocus
              />
            </label>
            <div className="modal-actions">
              <button
                className="button button-quiet"
                onClick={() => setAssignRow(null)}
              >
                Cancel
              </button>
              <button className="button button-primary" onClick={assign}>
                Save owner
              </button>
            </div>
          </div>
        </Modal>
      )}
      {evidenceRow && (
        <Modal
          title={`Evidence · ${evidenceRow.title}`}
          subtitle={`${evidenceRow.source} · ${evidenceRow.confidence} confidence · ${displayType(evidenceRow.category)}`}
          onClose={() => setEvidenceRow(null)}
        >
          <div className="form-body">
            <div className="req-detail">
              <div>
                <small>SEVERITY</small>
                <Badge value={evidenceRow.severity} kind="severity" />
              </div>
              <div>
                <small>AFFECTED</small>
                <strong className="mono">{affectedOf(evidenceRow)}</strong>
              </div>
              <div>
                <small>STATUS</small>
                <Badge value={evidenceRow.status} kind="status" />
              </div>
            </div>
            {evidenceRow.description && (
              <div className="evidence-block">
                <span className="form-label">Description</span>
                <p>{evidenceRow.description}</p>
              </div>
            )}
            <div className="evidence-block">
              <span className="form-label">Raw evidence</span>
              <pre className="evidence-json">
                {JSON.stringify(evidenceRow.evidence || {}, null, 2)}
              </pre>
            </div>
            <div className="modal-actions">
              <button
                className="button button-quiet"
                onClick={() =>
                  downloadBlob(
                    `evidence-finding-${evidenceRow.id}.json`,
                    JSON.stringify(evidenceRow, null, 2),
                    "application/json",
                  )
                }
              >
                <FileText size={13} /> Export JSON
              </button>
              <button
                className="button button-primary"
                onClick={() => setEvidenceRow(null)}
              >
                Close
              </button>
            </div>
          </div>
        </Modal>
      )}
      {riskRow && (
        <Modal
          title={`Accept risk · ${riskRow.title}`}
          subtitle="Record who accepts this risk, why, and for how long. The finding re-opens automatically when the acceptance expires."
          onClose={() => setRiskRow(null)}
        >
          <div className="form-body">
            <div className="req-detail">
              <div>
                <small>FINDING</small>
                <strong>{riskRow.title}</strong>
              </div>
              <div>
                <small>SEVERITY</small>
                <Badge value={riskRow.severity} kind="severity" />
              </div>
              <div>
                <small>AFFECTED</small>
                <strong className="mono">{affectedOf(riskRow)}</strong>
              </div>
            </div>
            <label>
              Justification
              <textarea
                value={riskReason}
                onChange={(e) => setRiskReason(e.target.value)}
                rows={3}
                placeholder="Compensating controls, business reason, approval reference…"
                required
              />
            </label>
            <label>
              Acceptance valid until (optional)
              <input
                type="date"
                value={riskUntil}
                onChange={(e) => setRiskUntil(e.target.value)}
                min={new Date(Date.now() + 86400000).toISOString().slice(0, 10)}
              />
              <small>
                Leave empty for an open-ended acceptance. With a date, the finding
                re-opens automatically after it passes.
              </small>
            </label>
            <div className="modal-actions">
              <button
                className="button button-quiet"
                onClick={() => setRiskRow(null)}
              >
                Cancel
              </button>
              <button
                className="button button-primary"
                disabled={!riskReason.trim()}
                onClick={submitRisk}
              >
                Accept risk
              </button>
            </div>
          </div>
        </Modal>
      )}
    </>
  );
}

function ThreatHuntPage({
  sources,
  matches,
  onSync,
  onCorrelate,
  onRefresh,
}: {
  sources: any[];
  matches: any[];
  vulnerabilities: any[];
  onSync: (source?: string) => void;
  onCorrelate: () => void;
  onRefresh: () => void;
}) {
  const [summary, setSummary] = useState<any>({});
  const [cvePage, setCvePage] = useState<any>({
    items: [],
    total: 0,
    pages: 0,
    page: 1,
  });
  const [exploitPage, setExploitPage] = useState<any>({
    items: [],
    total: 0,
    pages: 0,
    page: 1,
  });
  const [threatPage, setThreatPage] = useState<any>({
    items: [],
    total: 0,
    pages: 0,
    page: 1,
  });
  const [tab, setTab] = useState<
    "cves" | "advisories" | "exploits" | "iocs" | "attack"
  >("cves");
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState("all");
  const [kev, setKev] = useState("all");
  const [kind, setKind] = useState("exploit");
  const [platform, setPlatform] = useState("");
  const [exploitType, setExploitType] = useState("all");
  const [verified, setVerified] = useState("all");
  const [hasApp, setHasApp] = useState("all");
  const [page, setPage] = useState(1);
  const [detail, setDetail] = useState<any>(null);
  const [detailType, setDetailType] = useState<
    "cve" | "exploit" | "threat" | null
  >(null);
  const [detailError, setDetailError] = useState("");
  const [loadError, setLoadError] = useState("");
  const [refreshing, setRefreshing] = useState(false);
  const [globalQuery, setGlobalQuery] = useState("");
  const [globalResults, setGlobalResults] = useState<any>(null);
  const [globalBusy, setGlobalBusy] = useState(false);
  const [globalError, setGlobalError] = useState("");
  const [searchDetail, setSearchDetail] = useState<any>(null);

  useEffect(() => {
    let alive = true;
    const load = async () => {
      try {
        setRefreshing(true);
        const summaryData = await api<any>("/api/v1/threat-hunt/summary");
        if (!alive) return;
        setSummary(summaryData);
        if (tab === "cves" || tab === "advisories") {
          const params = new URLSearchParams({
            page: String(page),
            page_size: "15",
            record_type: tab === "advisories" ? "advisory" : "cve",
          });
          if (query.trim()) params.set("q", query.trim());
          if (severity !== "all") params.set("severity", severity);
          if (kev !== "all" && tab === "cves") params.set("kev", kev);
          const result = await api<any>(
            `/api/v1/threat-hunt/catalog?${params.toString()}`,
          );
          if (alive) setCvePage(result);
        } else if (tab === "exploits") {
          const params = new URLSearchParams({
            page: String(page),
            page_size: "15",
            kind,
          });
          if (query.trim()) params.set("q", query.trim());
          if (platform.trim()) params.set("platform", platform.trim());
          if (exploitType !== "all") params.set("exploit_type", exploitType);
          if (verified !== "all") params.set("verified", verified);
          if (hasApp !== "all") params.set("has_app", hasApp);
          const result = await api<any>(
            `/api/v1/threat-hunt/exploits?${params.toString()}`,
          );
          if (alive) setExploitPage(result);
        } else {
          const params = new URLSearchParams({
            page: String(page),
            page_size: "15",
            record_type: tab === "iocs" ? "ioc" : "attack",
          });
          if (query.trim()) params.set("q", query.trim());
          const result = await api<any>(
            `/api/v1/threat-hunt/records?${params.toString()}`,
          );
          if (alive) setThreatPage(result);
        }
        if (alive) setLoadError("");
      } catch (error: any) {
        if (alive)
          setLoadError(error?.message || "Could not load intelligence records");
      } finally {
        if (alive) setRefreshing(false);
      }
    };
    const debounce = window.setTimeout(load, 250);
    const poll = window.setInterval(load, 30000);
    return () => {
      alive = false;
      window.clearTimeout(debounce);
      window.clearInterval(poll);
    };
  }, [
    tab,
    query,
    severity,
    kev,
    kind,
    platform,
    exploitType,
    verified,
    hasApp,
    page,
    sources.length,
  ]);

  const openCve = async (row: any) => {
    try {
      setDetailError("");
      const data = await api<any>(
        `/api/v1/threat-hunt/cves/${encodeURIComponent(row.canonical_id)}`,
      );
      setDetail(data);
      setDetailType("cve");
    } catch (error: any) {
      setDetailError(error?.message || "Unable to load CVE details");
    }
  };
  const openExploit = async (row: any) => {
    try {
      setDetailError("");
      const data = await api<any>(
        `/api/v1/threat-hunt/exploits/${encodeURIComponent(row.edb_id)}`,
      );
      setDetail(data);
      setDetailType("exploit");
    } catch (error: any) {
      setDetailError(error?.message || "Unable to load Exploit-DB details");
    }
  };
  const openThreatRecord = async (row: any) => {
    try {
      setDetailError("");
      const data = await api<any>(`/api/v1/threat-hunt/records/${row.id}`);
      setDetail(data);
      setDetailType("threat");
    } catch (error: any) {
      setDetailError(
        error?.message || "Unable to load threat intelligence details",
      );
    }
  };
  const runGlobalSearch = async (e: FormEvent) => {
    e.preventDefault();
    if (globalQuery.trim().length < 2) {
      setGlobalError("Enter at least two characters.");
      return;
    }
    setGlobalBusy(true);
    setGlobalError("");
    try {
      setGlobalResults(
        await api<any>(
          `/api/v1/threat-hunt/search-all?q=${encodeURIComponent(globalQuery.trim())}`,
        ),
      );
    } catch (error: any) {
      setGlobalError(error.message || "Search failed");
      setGlobalResults(null);
    } finally {
      setGlobalBusy(false);
    }
  };
  const openSearchResult = (group: string, row: any) => {
    if (group === "cves_advisories" || group === "technology_cves")
      return openCve({ canonical_id: row.identifier });
    if (group === "exploits_shellcode")
      return openExploit({ edb_id: row.identifier });
    if (group === "ioc_attack") return openThreatRecord({ id: row.id });
    setSearchDetail({ ...row, _group: group });
  };
  const GROUP_LABELS: Record<string, string> = {
    technology_cves: "Technology version → CVE",
    cves_advisories: "CVE / Advisories",
    exploits_shellcode: "Exploit-DB / Shellcode",
    ioc_attack: "IOC / ATT&CK",
    assets: "Assets",
    technologies: "Technologies",
    findings: "Findings",
  };
  const sourcesWithMeta = summary.sources || sources;
  const cveRecords = summary.cve_records ?? 0;
  const advisoryRecords = summary.advisory_records ?? 0;
  const kevCount = summary.kev_records ?? 0;
  const exploitCount =
    (summary.exploit_records ?? 0) + (summary.shellcode_records ?? 0);
  const verifiedCount = summary.verified_exploit_records ?? 0;
  const isCveTab = tab === "cves" || tab === "advisories";
  const isExploitTab = tab === "exploits";
  const shownItems = isCveTab
    ? cvePage.items || []
    : isExploitTab
      ? exploitPage.items || []
      : threatPage.items || [];
  const shownTotal = isCveTab
    ? cvePage.total || 0
    : isExploitTab
      ? exploitPage.total || 0
      : threatPage.total || 0;
  const pages = isCveTab
    ? cvePage.pages || 0
    : isExploitTab
      ? exploitPage.pages || 0
      : threatPage.pages || 0;

  return (
    <>
      <PageHeader
        title="Threat Hunt"
        subtitle="Global vulnerability and exploit intelligence catalogue"
        right={
          <>
            <button
              className="button button-quiet"
              onClick={() => {
                onRefresh();
                setPage(1);
              }}
            >
              <RefreshCw size={14} /> Refresh
            </button>
            <button className="button button-outline" onClick={onCorrelate}>
              <Radar size={14} /> Re-run correlation
            </button>
            <button
              className="button button-primary"
              onClick={() => {
                onSync("all");
                window.setTimeout(() => onRefresh(), 1500);
              }}
            >
              <RefreshCw size={14} /> Sync all sources
            </button>
          </>
        }
      />
      <div className="posture-banner clear">
        <span className="posture-icon">
          <Database size={15} />
        </span>
        <span>
          Threat Hunt is the external intelligence catalogue. A CVE becomes a
          Vulnerability finding only after a scanner detects it on an
          inventoried asset. Public exploit availability and known exploitation
          are tracked separately.
        </span>
        <button onClick={() => onSync("all")}>
          Run sync <ChevronRight size={14} />
        </button>
      </div>
      <section className="panel threat-global-search">
        <div className="panel-heading">
          <div>
            <h3>Global Threat Hunt Search</h3>
            <p>
              One query searches CVE, advisories, Exploit-DB, shellcode, IOC,
              ATT&CK, assets, technologies and findings.
            </p>
          </div>
          <span className="panel-total">ONE INPUT · ALL DATA</span>
        </div>
        <form className="global-search-form" onSubmit={runGlobalSearch}>
          <div className="global-search-input">
            <Search size={17} />
            <input
              value={globalQuery}
              onChange={(e) => setGlobalQuery(e.target.value)}
              placeholder="Search CVE, product, version, IP, domain, IOC, exploit, ATT&CK ID…"
              aria-label="Search all threat hunt data"
            />
          </div>
          <button
            className="button button-primary"
            disabled={globalBusy || globalQuery.trim().length < 2}
          >
            {globalBusy ? "Searching…" : "Search all data"}
          </button>
          <button
            type="button"
            className="button button-quiet"
            onClick={() => {
              setGlobalQuery("");
              setGlobalResults(null);
              setGlobalError("");
            }}
          >
            Clear
          </button>
        </form>
        {globalError && <div className="inline-warning">{globalError}</div>}
        {globalResults && (
          <div className="global-search-results">
            <div className="search-result-summary">
              <strong>{globalResults.total} matches</strong>
              <span>for “{globalResults.query}”</span>
              {Object.entries(globalResults.counts || {}).map(([k, v]: any) => (
                <Badge
                  key={k}
                  value={`${k.replaceAll("_", " ")}: ${v}`}
                  kind="status"
                />
              ))}
            </div>
            {globalResults.technology_lookup && (
              <div className="search-tech-summary">
                <Crosshair size={15} />
                <div>
                  <strong>
                    {globalResults.technology_lookup.product}{" "}
                    {globalResults.technology_lookup.version} is affected by{" "}
                    {globalResults.technology_lookup.total} CVEs
                  </strong>
                  <small>
                    {["critical", "high", "medium", "low"]
                      .map(
                        (k) =>
                          `${displayType(k)} ${globalResults.technology_lookup.severity?.[k] || 0}`,
                      )
                      .join(" · ")}{" "}
                    · KEV {globalResults.technology_lookup.kev} · exploit{" "}
                    {globalResults.technology_lookup.exploit_available} · max
                    CVSS {globalResults.technology_lookup.max_cvss ?? "—"} · CPE{" "}
                    {globalResults.technology_lookup.cpe_pairs.join(", ")}
                  </small>
                </div>
              </div>
            )}
            {[
              "technology_cves",
              "cves_advisories",
              "exploits_shellcode",
              "ioc_attack",
              "assets",
              "technologies",
              "findings",
            ]
              .map(
                (key) =>
                  [key, (globalResults.groups || {})[key]] as [string, any],
              )
              .filter(([_, rows]: any) => (rows || []).length > 0)
              .map(([key, rows]: any) => (
                <section className="search-result-group" key={key}>
                  <h4>
                    {GROUP_LABELS[key] ||
                      String(key).replaceAll("_", " ").toUpperCase()}{" "}
                    <span>{rows.length} · click a row for details</span>
                  </h4>
                  <DataTable
                    rows={rows.map((r: any, i: number) => ({
                      ...r,
                      _rowKey: `${key}-${r.id ?? i}`,
                    }))}
                    onRowClick={(r: any) => openSearchResult(key, r)}
                    columns={[
                      { key: "type", label: "Type" },
                      {
                        key: "identifier",
                        label: "Identifier",
                        render: (r) => (
                          <strong className="mono">
                            {r.identifier || "—"}
                          </strong>
                        ),
                      },
                      { key: "title", label: "Result" },
                      {
                        key: "severity",
                        label: "Severity",
                        render: (r) =>
                          r.severity ? (
                            <Badge value={r.severity} kind="severity" />
                          ) : (
                            "—"
                          ),
                      },
                      {
                        key: "status",
                        label: "Status",
                        render: (r) =>
                          r.status ? (
                            <Badge value={r.status} kind="status" />
                          ) : (
                            "—"
                          ),
                      },
                      {
                        key: "platform",
                        label: "Platform",
                        render: (r) =>
                          r.platform || r.record_type || r.vendor || "—",
                      },
                    ]}
                  />
                </section>
              ))}
            {globalResults.total === 0 && (
              <EmptyState
                title="No matching data"
                detail="No matching records were found across the local threat-intelligence and asset inventory."
              />
            )}
          </div>
        )}
      </section>
      <TechCveLookup onOpenCve={(id) => openCve({ canonical_id: id })} />
      <div className="stats-grid four-stats">
        <StatCard
          label="CVE Records"
          value={cveRecords.toLocaleString()}
          note="All imported canonical CVEs"
          icon={Database}
          tone="muted"
        />
        <StatCard
          label="CISA KEV"
          value={kevCount.toLocaleString()}
          note="Known exploited vulnerabilities"
          icon={AlertTriangle}
        />
        <StatCard
          label="Exploit-DB Records"
          value={exploitCount.toLocaleString()}
          note="Open complete Exploit-DB catalogue"
          icon={Bug}
          tone="muted"
          onClick={() => {
            setTab("exploits");
            setPage(1);
          }}
        />
        <StatCard
          label="Verified Entries"
          value={verifiedCount.toLocaleString()}
          note={`${summary.shellcode_records || 0} shellcode records stored separately`}
          icon={CheckCircle2}
          tone="muted"
        />
        <StatCard
          label="IOC Records"
          value={Number(summary.ioc_records || 0).toLocaleString()}
          note="Feodo Tracker, ThreatFox and URLhaus"
          icon={ShieldAlert}
          tone="muted"
          onClick={() => {
            setTab("iocs");
            setPage(1);
          }}
        />
        <StatCard
          label="ATT&CK Objects"
          value={Number(summary.attack_records || 0).toLocaleString()}
          note="Enterprise, Mobile and ICS knowledge base"
          icon={Radar}
          tone="muted"
          onClick={() => {
            setTab("attack");
            setPage(1);
          }}
        />
      </div>
      <div className="dashboard-grid two-col">
        <section className="panel">
          <div className="panel-heading">
            <div>
              <h3>Intelligence Sources</h3>
              <p>
                {
                  sourcesWithMeta.filter((s: any) => s.status === "healthy")
                    .length
                }{" "}
                of {sourcesWithMeta.length} sources healthy
              </p>
            </div>
            <span className="panel-total">DAILY SYNC</span>
          </div>
          <div className="source-list">
            {sourcesWithMeta.map((s: any) => (
              <div className="source-row" key={s.key}>
                <div className="source-brand">
                  <span
                    className={cn(
                      "health-dot",
                      s.status === "healthy"
                        ? "good"
                        : s.status === "failed"
                          ? "bad"
                          : "idle",
                    )}
                  />
                  <div>
                    <strong>{s.name}</strong>
                    <small>{s.source_type}</small>
                  </div>
                </div>
                <div className="source-row-meta">
                  <Badge value={s.status || "unknown"} kind="status" />
                  <small>
                    {s.last_success_at
                      ? `Updated ${timeAgo(s.last_success_at)}`
                      : s.error_message || "Not synchronized"}
                  </small>
                  {(s.metadata?.records_total ??
                    s.metadata?.full_catalog_records ??
                    s.metadata?.advisories_indexed) != null && (
                    <small>
                      {Number(
                        s.metadata.records_total ??
                          s.metadata.full_catalog_records ??
                          s.metadata.advisories_indexed,
                      ).toLocaleString()}{" "}
                      upstream records
                    </small>
                  )}
                  {(s.metadata?.last_sync_pages ??
                    s.metadata?.last_pages_fetched) != null && (
                    <small>
                      {Number(
                        s.metadata.last_sync_pages ??
                          s.metadata.last_pages_fetched,
                      ).toLocaleString()}{" "}
                      API pages ·{" "}
                      {s.metadata.last_sync_mode ||
                        s.metadata.sync_mode ||
                        "latest run"}
                    </small>
                  )}
                  {s.metadata?.matched_local_cves != null && (
                    <small>
                      {Number(s.metadata.matched_local_cves).toLocaleString()}{" "}
                      local CVEs enriched ·{" "}
                      {Number(s.metadata.daily_feed_rows || 0).toLocaleString()}{" "}
                      rows in daily feed
                    </small>
                  )}
                  {s.error_message && (
                    <small className="source-error" title={s.error_message}>
                      {s.error_message.slice(0, 100)}
                    </small>
                  )}
                </div>
                <button
                  className="icon-button source-sync"
                  title={`Sync ${s.name}`}
                  onClick={() => onSync(s.key)}
                >
                  <RefreshCw size={14} />
                </button>
              </div>
            ))}
          </div>
          <div className="panel-footer-note">
            Exploit-DB records are searchable independently from CVEs. A record
            without a CVE is still retained in the Exploit Database tab. EPSS is
            refreshed daily; NVD and GitHub use full baseline plus incremental
            updates.
          </div>
        </section>
        <section className="panel">
          <div className="panel-heading">
            <div>
              <h3>Asset Correlation</h3>
              <p>Potential product/version exposure against known assets</p>
            </div>
            <span className="panel-total">{matches.length} MATCHES</span>
          </div>
          <div className="match-summary">
            <div>
              <span className="summary-number">{matches.length}</span>
              <small>Potential matches</small>
            </div>
            <div>
              <span className="summary-number red-number">
                {
                  matches.filter(
                    (m) => m.priority === "critical" || m.priority === "high",
                  ).length
                }
              </span>
              <small>High priority</small>
            </div>
            <div>
              <span className="summary-number">
                {matches.filter((m) => m.confidence === "confirmed").length}
              </span>
              <small>Confirmed</small>
            </div>
          </div>
          <div className="callout info-callout">
            <CircleHelp size={15} />
            <span>
              Correlation is an exposure lead based on product/version evidence;
              it is not a scanner-confirmed vulnerability.
            </span>
          </div>
          <button
            className="button button-outline button-full"
            onClick={onCorrelate}
          >
            Run asset correlation <ArrowUpRight size={14} />
          </button>
        </section>
      </div>
      <section className="panel table-panel intelligence-library">
        <div className="panel-heading">
          <div>
            <h3>Intelligence Library</h3>
            <p>Global vulnerability, exploit, IOC and ATT&CK records</p>
          </div>
          <span className="panel-total">
            {shownTotal.toLocaleString()} RECORDS
          </span>
        </div>
        <div className="intel-tabs">
          <button
            className={tab === "cves" ? "active" : ""}
            onClick={() => {
              setTab("cves");
              setPage(1);
            }}
          >
            CVE Catalogue <span>{cveRecords.toLocaleString()}</span>
          </button>
          <button
            className={tab === "advisories" ? "active" : ""}
            onClick={() => {
              setTab("advisories");
              setPage(1);
            }}
          >
            Other Advisories <span>{advisoryRecords.toLocaleString()}</span>
          </button>
          <button
            className={tab === "exploits" ? "active" : ""}
            onClick={() => {
              setTab("exploits");
              setPage(1);
            }}
          >
            Exploit Database <span>{exploitCount.toLocaleString()}</span>
          </button>
          <button
            className={tab === "iocs" ? "active" : ""}
            onClick={() => {
              setTab("iocs");
              setPage(1);
            }}
          >
            IOCs{" "}
            <span>{Number(summary.ioc_records || 0).toLocaleString()}</span>
          </button>
          <button
            className={tab === "attack" ? "active" : ""}
            onClick={() => {
              setTab("attack");
              setPage(1);
            }}
          >
            MITRE ATT&amp;CK{" "}
            <span>{Number(summary.attack_records || 0).toLocaleString()}</span>
          </button>
        </div>
        {tab === "cves" && (
          <div className="panel-footer-note cve-catalog-hint">
            This tab shows canonical CVE records, not every Exploit-DB entry.
            Open{" "}
            <button
              className="inline-text-button"
              onClick={() => {
                setTab("exploits");
                setPage(1);
              }}
            >
              Exploit Database
            </button>{" "}
            to browse the full EDB catalogue, including records that do not
            carry a CVE identifier.
          </div>
        )}
        <div className="toolbar intelligence-toolbar">
          <div className="search-box">
            <Search size={14} />
            <input
              placeholder={
                tab === "cves"
                  ? "Search CVE ID, product, description or source"
                  : tab === "advisories"
                    ? "Search GHSA, package, advisory description or source"
                    : tab === "exploits"
                      ? "Search EDB ID, RouterOS, product, title, author or platform"
                      : tab === "iocs"
                        ? "Search IP, URL, domain, hash, malware family or source"
                        : "Search ATT&CK ID, technique, group, malware or tactic"
              }
              value={query}
              onChange={(e) => {
                setQuery(e.target.value);
                setPage(1);
              }}
            />
          </div>
          {isCveTab ? (
            <>
              <select
                className="filter-select"
                value={severity}
                onChange={(e) => {
                  setSeverity(e.target.value);
                  setPage(1);
                }}
              >
                <option value="all">All severities</option>
                {[
                  "critical",
                  "high",
                  "medium",
                  "low",
                  "informational",
                  "unknown",
                ].map((s) => (
                  <option key={s} value={s}>
                    {displayType(s)}
                  </option>
                ))}
              </select>
              {tab === "cves" && (
                <select
                  className="filter-select"
                  value={kev}
                  onChange={(e) => {
                    setKev(e.target.value);
                    setPage(1);
                  }}
                >
                  <option value="all">All CVEs</option>
                  <option value="true">CISA KEV only</option>
                  <option value="false">Not in KEV</option>
                </select>
              )}
            </>
          ) : isExploitTab ? (
            <>
              <select
                className="filter-select"
                value={kind}
                onChange={(e) => {
                  setKind(e.target.value);
                  setPage(1);
                }}
              >
                <option value="exploit">Exploits</option>
                <option value="shellcode">Shellcodes</option>
              </select>
              {kind === "exploit" && (
                <select
                  className="filter-select"
                  value={exploitType}
                  onChange={(e) => {
                    setExploitType(e.target.value);
                    setPage(1);
                  }}
                >
                  <option value="all">All exploit types</option>
                  <option value="remote">Remote</option>
                  <option value="webapps">WebApps</option>
                  <option value="local">Local</option>
                  <option value="dos">DoS</option>
                  <option value="hardware">Hardware</option>
                </select>
              )}
              <select
                className="filter-select"
                value={verified}
                onChange={(e) => {
                  setVerified(e.target.value);
                  setPage(1);
                }}
              >
                <option value="all">Verified + unverified</option>
                <option value="true">Verified only</option>
                <option value="false">Unverified only</option>
              </select>
              <select
                className="filter-select"
                value={hasApp}
                onChange={(e) => {
                  setHasApp(e.target.value);
                  setPage(1);
                }}
              >
                <option value="all">With / without app</option>
                <option value="true">Has application link</option>
                <option value="false">No application link</option>
              </select>
              <input
                className="filter-input"
                placeholder="Platform"
                value={platform}
                onChange={(e) => {
                  setPlatform(e.target.value);
                  setPage(1);
                }}
              />
            </>
          ) : (
            <span className="filter-help">
              {tab === "iocs"
                ? "Indicators are external threat leads; validate with internal telemetry."
                : "ATT&CK objects are knowledge-base records, not detections."}
            </span>
          )}
        </div>
        {loadError && (
          <div className="callout error-callout">
            <AlertCircle size={15} />
            {loadError}
          </div>
        )}
        {isCveTab ? (
          <DataTable
            rows={shownItems}
            onRowClick={openCve}
            columns={[
              {
                key: "canonical_id",
                label: tab === "advisories" ? "Advisory ID" : "CVE ID",
                render: (r) => (
                  <strong className="mono table-strong">
                    {r.canonical_id}
                  </strong>
                ),
              },
              {
                key: "title",
                label: "Description",
                render: (r) => (
                  <div className="truncate-cell">
                    <strong>{r.title || "—"}</strong>
                    <small className="cell-sub">
                      {(r.sources || []).join(" · ")}
                    </small>
                  </div>
                ),
              },
              {
                key: "severity",
                label: "Severity",
                render: (r) => <Badge value={r.severity} kind="severity" />,
              },
              {
                key: "cvss_score",
                label: "CVSS",
                render: (r) => r.cvss_score ?? "—",
              },
              {
                key: "is_kev",
                label: "CISA KEV",
                render: (r) =>
                  r.is_kev ? <Badge value="Listed" kind="status" /> : "—",
              },
              {
                key: "epss_score",
                label: "EPSS",
                render: (r) =>
                  r.epss_score != null
                    ? `${(r.epss_score * 100).toFixed(1)}%`
                    : "—",
              },
              {
                key: "exploit_available",
                label: "Public Exploit",
                render: (r) =>
                  r.exploit_available ? (
                    <span className="text-red">
                      <Check size={13} /> {r.exploit_count || "Available"}
                    </span>
                  ) : (
                    "—"
                  ),
              },
              {
                key: "updated_at",
                label: "Updated",
                render: (r) => timeAgo(r.updated_at),
              },
              {
                key: "detail",
                label: "Detail",
                render: (r) => (
                  <button
                    className="text-link"
                    onClick={(e) => {
                      e.stopPropagation();
                      openCve(r);
                    }}
                  >
                    View <ChevronRight size={12} />
                  </button>
                ),
              },
            ]}
            emptyTitle={
              tab === "advisories"
                ? "No advisory records"
                : "No CVE intelligence records"
            }
            emptyDetail={
              tab === "advisories"
                ? "GitHub-reviewed advisories without a CVE identifier will appear here after sync."
                : "Run a full NVD baseline sync, then search again."
            }
          />
        ) : isExploitTab ? (
          <DataTable
            rows={shownItems}
            onRowClick={openExploit}
            columns={[
              {
                key: "date_published",
                label: "Date",
                render: (r) => r.date_published || "—",
              },
              {
                key: "download",
                label: "D",
                render: (r) =>
                  r.has_download ? (
                    <a
                      className="table-icon-link"
                      href={r.download_url}
                      target="_blank"
                      rel="noreferrer"
                      title={`Download EDB-${r.edb_id}`}
                      onClick={(e) => e.stopPropagation()}
                    >
                      <Download size={14} />
                    </a>
                  ) : (
                    "—"
                  ),
              },
              {
                key: "has_app",
                label: "A",
                render: (r) =>
                  r.has_app ? (
                    <a
                      className="table-icon-link"
                      href={r.application_url}
                      target="_blank"
                      rel="noreferrer"
                      title="Affected application reference"
                      onClick={(e) => e.stopPropagation()}
                    >
                      <ExternalLink size={13} />
                    </a>
                  ) : (
                    "—"
                  ),
              },
              {
                key: "verified",
                label: "V",
                render: (r) =>
                  r.verified ? (
                    <span
                      className="verified-mark"
                      title="Verified by Exploit-DB"
                    >
                      ✓
                    </span>
                  ) : (
                    <span
                      className="unverified-mark"
                      title="Not marked verified"
                    >
                      ×
                    </span>
                  ),
              },
              {
                key: "title",
                label: "Exploit Title",
                render: (r) => (
                  <div className="truncate-cell">
                    <strong>{r.title}</strong>
                    <small className="cell-sub">
                      {(r.cves || []).join(" · ") ||
                        "No CVE reference in source metadata"}
                    </small>
                  </div>
                ),
              },
              {
                key: "type",
                label: "Type",
                render: (r) => displayType(r.type || "—"),
              },
              { key: "platform", label: "Platform" },
              { key: "author", label: "Author" },
              {
                key: "edb_id",
                label: "EDB-ID",
                render: (r) => (
                  <strong className="mono table-strong">{r.edb_id}</strong>
                ),
              },
              {
                key: "detail",
                label: "Detail",
                render: (r) => (
                  <button
                    className="text-link"
                    onClick={(e) => {
                      e.stopPropagation();
                      openExploit(r);
                    }}
                  >
                    View <ChevronRight size={12} />
                  </button>
                ),
              },
            ]}
            emptyTitle="No Exploit-DB records"
            emptyDetail="The complete Exploit-DB metadata CSV must be imported successfully from the daily source sync."
          />
        ) : isExploitTab ? null : (
          <DataTable
            rows={shownItems}
            onRowClick={openThreatRecord}
            columns={[
              {
                key: "source_key",
                label: "Source",
                render: (r) => displayType(r.source_key),
              },
              {
                key: "external_id",
                label: tab === "attack" ? "ATT&CK ID" : "Indicator ID",
                render: (r) => (
                  <strong className="mono table-strong">{r.external_id}</strong>
                ),
              },
              {
                key: "name",
                label:
                  tab === "attack" ? "Name / Technique" : "Threat / Malware",
                render: (r) => (
                  <div className="truncate-cell">
                    <strong>{r.name || "—"}</strong>
                    <small className="cell-sub">
                      {r.description || r.indicator_value || "—"}
                    </small>
                  </div>
                ),
              },
              {
                key: "indicator_value",
                label: tab === "iocs" ? "Indicator" : "Platform / Matrix",
                render: (r) => (
                  <span className="mono">
                    {tab === "iocs"
                      ? `${r.indicator_type || "indicator"}: ${r.indicator_value || "—"}`
                      : r.metadata?.matrix ||
                        (r.metadata?.platforms || []).join(", ") ||
                        "—"}
                  </span>
                ),
              },
              {
                key: "severity",
                label: "Severity",
                render: (r) => (
                  <Badge
                    value={r.severity || "informational"}
                    kind="severity"
                  />
                ),
              },
              {
                key: "confidence",
                label: "Confidence",
                render: (r) => displayType(r.confidence || "unknown"),
              },
              {
                key: "last_seen",
                label: "Last seen",
                render: (r) => dateShort(r.last_seen || r.synced_at),
              },
              {
                key: "detail",
                label: "Detail",
                render: (r) => (
                  <button
                    className="text-link"
                    onClick={(e) => {
                      e.stopPropagation();
                      openThreatRecord(r);
                    }}
                  >
                    View <ChevronRight size={12} />
                  </button>
                ),
              },
            ]}
            emptyTitle={
              tab === "iocs" ? "No IOC records" : "No MITRE ATT&CK objects"
            }
            emptyDetail={
              tab === "iocs"
                ? "Configure ABUSECH_AUTH_KEY for ThreatFox and URLhaus; Feodo Tracker is public."
                : "Run the MITRE ATT&CK synchronization to import Enterprise, Mobile and ICS objects."
            }
          />
        )}
        <div className="intel-pagination">
          <span>
            Showing {shownItems.length ? (page - 1) * 15 + 1 : 0}–
            {Math.min(page * 15, shownTotal)} of {shownTotal.toLocaleString()}{" "}
            records
          </span>
          <div>
            <button
              className="button button-quiet button-sm"
              disabled={page <= 1 || refreshing}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
            >
              Previous
            </button>
            <span>
              Page {page} of {Math.max(1, pages)}
            </span>
            <button
              className="button button-quiet button-sm"
              disabled={page >= pages || refreshing}
              onClick={() => setPage((p) => p + 1)}
            >
              Next
            </button>
          </div>
        </div>
      </section>
      <section className="panel table-panel">
        <div className="panel-heading">
          <div>
            <h3>Asset Correlation Matches</h3>
            <p>
              Potential affected assets derived from product/version
              intelligence, separate from scan detections
            </p>
          </div>
          <span className="panel-total">{matches.length} TOTAL</span>
        </div>
        <DataTable
          rows={matches}
          columns={[
            {
              key: "priority",
              label: "Priority",
              render: (r) => <Badge value={r.priority} kind="severity" />,
            },
            {
              key: "cve",
              label: "CVE",
              render: (r) => (
                <div>
                  <strong className="mono table-strong">{r.cve}</strong>
                  <small className="cell-sub">{r.title}</small>
                </div>
              ),
            },
            {
              key: "asset",
              label: "Asset",
              render: (r) => <span className="mono">{r.asset}</span>,
            },
            {
              key: "severity",
              label: "CVSS Severity",
              render: (r) => <Badge value={r.severity} kind="severity" />,
            },
            {
              key: "kev",
              label: "KEV",
              render: (r) =>
                r.kev ? <Badge value="Yes" kind="status" /> : "—",
            },
            {
              key: "confidence",
              label: "Confidence",
              render: (r) => <Badge value={r.confidence} kind="status" />,
            },
            {
              key: "status",
              label: "Status",
              render: (r) => <Badge value={r.status} kind="status" />,
            },
          ]}
          emptyTitle="No asset correlation matches"
          emptyDetail="Correlations will appear when product and version evidence matches affected-product data from the intelligence catalogue."
        />
      </section>

      {detail && detailType === "cve" && (
        <Modal
          title={`${detail.canonical_id} · ${detail.title || "Intelligence details"}`}
          subtitle="Canonical CVE/advisory intelligence record · external references link to source evidence"
          onClose={() => {
            setDetail(null);
            setDetailType(null);
          }}
          wide
        >
          <div className="detail-body">
            <div className="detail-stat-grid">
              <div>
                <small>CVSS</small>
                <strong>
                  {detail.cvss_score ?? "—"} ·{" "}
                  {displayType(detail.cvss_severity || "unknown")}
                </strong>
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
                <strong>{detail.is_kev ? "Listed" : "Not listed"}</strong>
              </div>
              <div>
                <small>Public Exploit</small>
                <strong>
                  {detail.exploit_available
                    ? `${(detail.exploit_references || []).length} reference(s)`
                    : "No EDB reference"}
                </strong>
              </div>
            </div>
            <div className="detail-section">
              <h3>Description</h3>
              <p>
                {detail.description ||
                  "No description provided by connected sources."}
              </p>
            </div>
            {detail.intel_details?.nvd && (
              <div className="detail-section">
                <h3>NVD record metadata</h3>
                <dl>
                  <dt>Vulnerability status</dt>
                  <dd>{detail.intel_details.nvd.vuln_status || "—"}</dd>
                  <dt>Source identifier</dt>
                  <dd>{detail.intel_details.nvd.source_identifier || "—"}</dd>
                </dl>
              </div>
            )}
            <div className="detail-grid-two">
              <div className="detail-section">
                <h3>Technical details</h3>
                <dl>
                  <dt>CVSS vector</dt>
                  <dd className="mono">{detail.cvss_vector || "—"}</dd>
                  <dt>CWE</dt>
                  <dd>{detail.cwe || "—"}</dd>
                  <dt>Published</dt>
                  <dd>{detail.published_at || "—"}</dd>
                  <dt>Last modified</dt>
                  <dd>{detail.modified_at || "—"}</dd>
                  <dt>EPSS percentile</dt>
                  <dd>
                    {detail.epss_percentile != null
                      ? `${(detail.epss_percentile * 100).toFixed(2)}%`
                      : "—"}
                  </dd>
                  <dt>Sources</dt>
                  <dd>{(detail.sources || []).join(", ") || "—"}</dd>
                </dl>
              </div>
              <div className="detail-section">
                <h3>CISA KEV details</h3>
                {detail.is_kev ? (
                  <dl>
                    <dt>Date added</dt>
                    <dd>{detail.kev_date_added || "—"}</dd>
                    <dt>Vendor / Product</dt>
                    <dd>
                      {detail.intel_details?.cisa_kev?.vendor_project || "—"} /{" "}
                      {detail.intel_details?.cisa_kev?.product || "—"}
                    </dd>
                    <dt>Required action</dt>
                    <dd>
                      {detail.intel_details?.cisa_kev?.required_action || "—"}
                    </dd>
                    <dt>Due date</dt>
                    <dd>{detail.intel_details?.cisa_kev?.due_date || "—"}</dd>
                    <dt>Ransomware use</dt>
                    <dd>
                      {detail.intel_details?.cisa_kev
                        ?.known_ransomware_campaign_use || "—"}
                    </dd>
                  </dl>
                ) : (
                  <p>This CVE is not currently listed in CISA KEV.</p>
                )}
              </div>
            </div>
            {detail.intel_details?.github_advisory?.affected_packages?.length >
              0 && (
              <div className="detail-section">
                <h3>Affected packages and version ranges</h3>
                <div className="detail-list">
                  {detail.intel_details.github_advisory.affected_packages.map(
                    (pkg: any, i: number) => (
                      <div key={i}>
                        <strong>
                          {pkg.ecosystem || "Unknown ecosystem"} ·{" "}
                          {pkg.name || "Unknown package"}
                        </strong>
                        <small>
                          Vulnerable:{" "}
                          {pkg.vulnerable_version_range || "Not specified"} ·
                          First patched:{" "}
                          {pkg.first_patched_version || "Not specified"}
                        </small>
                      </div>
                    ),
                  )}
                </div>
              </div>
            )}
            <div className="detail-section">
              <h3>Affected product configurations (CPE)</h3>
              {(detail.cpe_matches || []).length ? (
                <div className="detail-list">
                  {detail.cpe_matches.slice(0, 100).map((c: any, i: number) => (
                    <div key={i}>
                      <code>{c.criteria}</code>
                      <small>
                        Start:{" "}
                        {c.versionStartIncluding ||
                          c.versionStartExcluding ||
                          "—"}{" "}
                        · End:{" "}
                        {c.versionEndIncluding || c.versionEndExcluding || "—"}
                      </small>
                    </div>
                  ))}
                </div>
              ) : (
                <p>No affected CPE configuration has been supplied by NVD.</p>
              )}
            </div>
            <div className="detail-grid-two">
              <div className="detail-section">
                <h3>Exploit references</h3>
                {(detail.exploit_references || []).length ? (
                  <div className="detail-list">
                    {detail.exploit_references.map((ref: any, i: number) => (
                      <div key={i}>
                        <a
                          href={
                            ref.url ||
                            `https://www.exploit-db.com/exploits/${ref.id}`
                          }
                          target="_blank"
                          rel="noreferrer"
                        >
                          EDB-{ref.id} · {ref.title || "Exploit record"}{" "}
                          <ExternalLink size={11} />
                        </a>
                        <small>
                          {ref.platform || "Unknown platform"} ·{" "}
                          {ref.type || "Unknown type"} ·{" "}
                          {ref.verified ? "Verified" : "Unverified"}
                        </small>
                      </div>
                    ))}
                  </div>
                ) : (
                  <p>No linked public exploit references.</p>
                )}
              </div>
              <div className="detail-section">
                <h3>References</h3>
                {(detail.references || []).length ? (
                  <div className="detail-list">
                    {detail.references
                      .slice(0, 30)
                      .map((ref: any, i: number) => (
                        <div key={i}>
                          <a href={ref.url} target="_blank" rel="noreferrer">
                            {ref.url} <ExternalLink size={11} />
                          </a>
                          <small>
                            {[ref.source, ...(ref.tags || [])]
                              .filter(Boolean)
                              .join(" · ")}
                          </small>
                        </div>
                      ))}
                  </div>
                ) : (
                  <p>No external references supplied.</p>
                )}
              </div>
            </div>
            <div className="detail-section">
              <h3>Potential asset correlations</h3>
              {(detail.matched_assets || []).length ? (
                <div className="detail-list">
                  {detail.matched_assets.map((m: any, i: number) => (
                    <div key={i}>
                      <strong>{m.asset}</strong>
                      <small>
                        {m.priority} · {m.confidence} · {m.status} · {m.reason}
                      </small>
                    </div>
                  ))}
                </div>
              ) : (
                <p>
                  No inventory assets have been matched to this CVE. A global
                  CVE record is not a scanner detection.
                </p>
              )}
            </div>
          </div>
        </Modal>
      )}
      {detail && detailType === "exploit" && (
        <Modal
          title={`EDB-${detail.edb_id} · ${detail.title}`}
          subtitle="Exploit-DB catalogue metadata · exploit payloads are not executed by ADR ASM"
          onClose={() => {
            setDetail(null);
            setDetailType(null);
          }}
          wide
        >
          <div className="detail-body">
            <div className="detail-stat-grid">
              <div>
                <small>Published</small>
                <strong>{detail.date_published || "—"}</strong>
              </div>
              <div>
                <small>Type</small>
                <strong>{displayType(detail.type || "—")}</strong>
              </div>
              <div>
                <small>Platform</small>
                <strong>{detail.platform || "—"}</strong>
              </div>
              <div>
                <small>Verification</small>
                <strong>{detail.verified ? "Verified" : "Not verified"}</strong>
              </div>
            </div>
            <div className="detail-grid-two">
              <div className="detail-section">
                <h3>Record details</h3>
                <dl>
                  <dt>EDB-ID</dt>
                  <dd>{detail.edb_id}</dd>
                  <dt>Author</dt>
                  <dd>{detail.author || "—"}</dd>
                  <dt>Port</dt>
                  <dd>{detail.port || "—"}</dd>
                  <dt>File path</dt>
                  <dd className="mono">{detail.file_path || "—"}</dd>
                  <dt>Date added</dt>
                  <dd>{detail.date_added || "—"}</dd>
                  <dt>Date updated</dt>
                  <dd>{detail.date_updated || "—"}</dd>
                  <dt>Record type</dt>
                  <dd>{displayType(detail.record_kind)}</dd>
                  <dt>Original codes</dt>
                  <dd className="mono">{detail.codes || "—"}</dd>
                </dl>
              </div>
              <div className="detail-section">
                <h3>Related identifiers</h3>
                <dl>
                  <dt>CVEs</dt>
                  <dd>
                    {(detail.cves || []).join(", ") ||
                      "No CVE linked in source record"}
                  </dd>
                  <dt>Tags</dt>
                  <dd>{(detail.tags || []).join(", ") || "—"}</dd>
                  <dt>Aliases</dt>
                  <dd>{(detail.aliases || []).join(", ") || "—"}</dd>
                  <dt>Has application link</dt>
                  <dd>{detail.has_app ? "Yes" : "No"}</dd>
                </dl>
                <div className="detail-actions">
                  <a
                    className="button button-primary"
                    href={detail.source_url}
                    target="_blank"
                    rel="noreferrer"
                  >
                    Open Exploit-DB record <ExternalLink size={13} />
                  </a>
                  {detail.has_download && (
                    <a
                      className="button button-outline"
                      href={detail.download_url}
                      target="_blank"
                      rel="noreferrer"
                    >
                      <Download size={13} /> Download entry
                    </a>
                  )}
                  {detail.application_url && (
                    <a
                      className="button button-outline"
                      href={detail.application_url}
                      target="_blank"
                      rel="noreferrer"
                    >
                      Affected application <ExternalLink size={13} />
                    </a>
                  )}
                </div>
              </div>
            </div>
            {detail.source_record &&
              Object.keys(detail.source_record).length > 0 && (
                <div className="detail-section">
                  <h3>Original Exploit-DB source metadata</h3>
                  <p className="detail-muted">
                    All fields below are retained from the upstream Exploit-DB
                    catalogue CSV. Exploit payloads are not copied into the ASM
                    database.
                  </p>
                  <div className="source-metadata-grid">
                    {Object.entries(detail.source_record).map(
                      ([key, value]) => (
                        <div key={key}>
                          <small>{displayType(key)}</small>
                          <span>{String(value ?? "") || "—"}</span>
                        </div>
                      ),
                    )}
                  </div>
                </div>
              )}
            {detail.screenshot_url && (
              <div className="detail-section">
                <h3>Source screenshot</h3>
                <a
                  href={detail.screenshot_url}
                  target="_blank"
                  rel="noreferrer"
                >
                  Open screenshot reference <ExternalLink size={11} />
                </a>
              </div>
            )}
          </div>
        </Modal>
      )}
      {detail && detailType === "threat" && (
        <Modal
          title={`${detail.external_id} · ${detail.name || "Threat intelligence record"}`}
          subtitle={`${displayType(detail.source_key)} · ${displayType(detail.record_type)}`}
          onClose={() => {
            setDetail(null);
            setDetailType(null);
          }}
          wide
        >
          <div className="detail-body">
            <div className="detail-stat-grid">
              <div>
                <small>Source</small>
                <strong>{displayType(detail.source_key)}</strong>
              </div>
              <div>
                <small>Type</small>
                <strong>{displayType(detail.record_type)}</strong>
              </div>
              <div>
                <small>Severity</small>
                <strong>{displayType(detail.severity || "unknown")}</strong>
              </div>
              <div>
                <small>Confidence</small>
                <strong>{displayType(detail.confidence || "unknown")}</strong>
              </div>
            </div>
            {detail.indicator_value && (
              <div className="detail-section">
                <h3>Indicator</h3>
                <p className="mono">
                  {detail.indicator_type}: {detail.indicator_value}
                </p>
              </div>
            )}
            <div className="detail-section">
              <h3>Description</h3>
              <p>
                {detail.description || "No description supplied by source."}
              </p>
            </div>
            <div className="detail-grid-two">
              <div className="detail-section">
                <h3>Record metadata</h3>
                <dl>
                  <dt>External ID</dt>
                  <dd className="mono">{detail.external_id}</dd>
                  <dt>First seen</dt>
                  <dd>{detail.first_seen || "—"}</dd>
                  <dt>Last seen</dt>
                  <dd>{detail.last_seen || "—"}</dd>
                  <dt>Synced</dt>
                  <dd>{detail.synced_at || "—"}</dd>
                  <dt>Tags</dt>
                  <dd>{(detail.tags || []).join(", ") || "—"}</dd>
                </dl>
              </div>
              <div className="detail-section">
                <h3>Source references</h3>
                {(detail.references || []).length ? (
                  <div className="detail-list">
                    {detail.references.map((ref: any, i: number) => (
                      <div key={i}>
                        <a href={ref.url} target="_blank" rel="noreferrer">
                          {ref.url || ref.source || "Reference"}{" "}
                          <ExternalLink size={11} />
                        </a>
                        <small>{ref.source || ""}</small>
                      </div>
                    ))}
                  </div>
                ) : (
                  <p>No external references supplied.</p>
                )}
                {detail.source_url && (
                  <a
                    className="button button-outline"
                    href={detail.source_url}
                    target="_blank"
                    rel="noreferrer"
                  >
                    Open source <ExternalLink size={12} />
                  </a>
                )}
              </div>
            </div>
            <div className="detail-section">
              <h3>Source metadata</h3>
              <pre className="json-preview">
                {JSON.stringify(detail.metadata || {}, null, 2)}
              </pre>
            </div>
          </div>
        </Modal>
      )}
      {searchDetail && (
        <SearchResultDetail
          row={searchDetail}
          onClose={() => setSearchDetail(null)}
          onOpenCve={(id) => {
            setSearchDetail(null);
            openCve({ canonical_id: id });
          }}
        />
      )}
      {detailError && (
        <div className="toast toast-error">
          {detailError}
          <button onClick={() => setDetailError("")}>
            <X size={13} />
          </button>
        </div>
      )}
    </>
  );
}

function ScanPage({
  groups,
  tools,
  jobs,
  schedules,
  role,
  onCancelJob,
  onRefresh,
  onRunTool,
  onSelectJob,
  onCreateSchedule,
  onToggleSchedule,
  onDeleteSchedule,
}: {
  groups: Group[];
  tools: Tool[];
  jobs: Job[];
  schedules: any[];
  role: string;
  onCancelJob: (job: any) => void;
  onRefresh: () => void;
  onRunTool: (f: any) => void;
  onSelectJob: (j: Job) => void;
  onCreateSchedule: () => void;
  onToggleSchedule: (row: any, enabled: boolean) => void;
  onDeleteSchedule: (row: any) => void;
}) {
  const [groupId, setGroupId] = useState(String(groups[0]?.id || ""));
  const [target, setTarget] = useState(
    groups[0]?.root_domains?.find((r: any) => r.status === "authorized")
      ?.value || "",
  );
  const [tool, setTool] = useState("subfinder");
  const [rate, setRate] = useState("5");
  useEffect(() => {
    if (!groupId && groups[0]) setGroupId(String(groups[0].id));
  }, [groups]);
  const group = groups.find((g) => String(g.id) === groupId);
  const availableTools = tools.filter((t) => t.installed);
  const groupedTools = tools.reduce((acc: any, t) => {
    (acc[t.category] ||= []).push(t);
    return acc;
  }, {});
  useEffect(() => {
    if (
      !schedules.some((s) => ["queued", "running"].includes(s.last_job_status))
    )
      return;
    const timer = window.setInterval(onRefresh, 3000);
    return () => window.clearInterval(timer);
  }, [schedules, onRefresh]);
  return (
    <>
      <PageHeader
        title="Scan Management"
        subtitle="Launch approved scan profiles, run individual tools and review execution history"
        right={
          <>
            <button className="button button-quiet" onClick={onRefresh}>
              <RefreshCw size={14} /> Refresh
            </button>
            <button
              className="button button-primary"
              onClick={onCreateSchedule}
            >
              <CalendarClock size={14} /> New Schedule
            </button>
          </>
        }
      />
      <div className="scan-launch-grid">
        <section className="panel launch-panel">
          <div className="panel-heading">
            <div>
              <h3>Individual Tool Execution</h3>
              <p>Run a registered CLI tool against an authorized target</p>
            </div>
            <span className="panel-tag">
              <Terminal size={13} /> CLI RUNNER
            </span>
          </div>
          <div className="form-body compact-form">
            <label>
              Asset group
              <select
                value={groupId}
                onChange={(e) => {
                  setGroupId(e.target.value);
                  const g = groups.find((x) => String(x.id) === e.target.value);
                  setTarget(
                    g?.root_domains?.find((r: any) => r.status === "authorized")
                      ?.value || "",
                  );
                }}
              >
                <option value="">Select asset group</option>
                {groups.map((g) => (
                  <option value={g.id} key={g.id}>
                    {g.name}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Authorized target
              <input
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                placeholder="api.example.com"
              />
            </label>
            <label>
              Tool
              <select value={tool} onChange={(e) => setTool(e.target.value)}>
                {tools.map((t) => (
                  <option key={t.key} value={t.key}>
                    {t.name} {t.installed ? "" : "(not installed)"}
                  </option>
                ))}
              </select>
            </label>
            <div className="form-grid">
              <label>
                Rate limit
                <select value={rate} onChange={(e) => setRate(e.target.value)}>
                  <option value="1">1 request / second</option>
                  <option value="5">5 requests / second</option>
                  <option value="10">10 requests / second</option>
                  <option value="20">20 requests / second</option>
                </select>
              </label>
              <div className="field-static">
                <span>Execution profile</span>
                <strong>Scope-enforced</strong>
              </div>
            </div>
            <div className="form-note">
              <LockKeyhole size={13} /> The API validates target membership
              against an active authorized root before dispatch.
            </div>
            <button
              className="button button-primary button-full"
              disabled={
                !groupId ||
                !target ||
                !tools.find((t) => t.key === tool)?.installed
              }
              onClick={() =>
                onRunTool({
                  job_type: "tool",
                  group_id: Number(groupId),
                  target,
                  tool_name: tool,
                  parameters: { rate_limit: Number(rate) },
                })
              }
            >
              <Terminal size={14} /> Execute tool
            </button>
          </div>
        </section>
        <section className="panel profiles-panel">
          <div className="panel-heading">
            <div>
              <h3>Scan Profiles</h3>
              <p>Standardized workflows for recurring security operations</p>
            </div>
          </div>
          <div className="profile-list">
            <div className="profile-row">
              <span className="profile-icon">
                <Radar size={17} />
              </span>
              <div>
                <strong>Full Scan</strong>
                <small>
                  Passive discovery, HTTP probing and Nmap top-100 port/service
                  discovery
                </small>
              </div>
              <span className="profile-steps">3 stages</span>
            </div>
            <div className="profile-row">
              <span className="profile-icon">
                <Shield size={17} />
              </span>
              <div>
                <strong>Vulnerability Scan</strong>
                <small>Safe Nuclei checks against inventoried live hosts</small>
              </div>
              <span className="profile-steps">1 stage</span>
            </div>
            <div className="profile-row">
              <span className="profile-icon">
                <Activity size={17} />
              </span>
              <div>
                <strong>Incident Check</strong>
                <small>Requires Wazuh, SIEM or EDR telemetry integration</small>
              </div>
              <span className="profile-steps muted">Integration</span>
            </div>
            <div className="profile-row">
              <span className="profile-icon">
                <Database size={17} />
              </span>
              <div>
                <strong>Threat Hunt</strong>
                <small>
                  Correlates intelligence records with asset evidence
                </small>
              </div>
              <span className="profile-steps">Local data</span>
            </div>
          </div>
          <div className="panel-footer-note">
            Install the relevant CLI binaries on the scanner worker. Unavailable
            tools are identified in the tool registry.
          </div>
        </section>
      </div>
      <section className="panel table-panel tools-panel">
        <div className="panel-heading">
          <div>
            <h3>Tool Registry</h3>
            <p>Installed binary health and execution mode</p>
          </div>
          <span className="panel-total">
            {availableTools.length}/{tools.length} AVAILABLE
          </span>
        </div>
        <div className="tool-registry-grid">
          {Object.entries(groupedTools).map(([category, list]: any) => (
            <div className="tool-category" key={category}>
              <div className="tool-category-heading">{category}</div>
              {list.map((t: Tool) => (
                <div className="tool-row" key={t.key}>
                  <div>
                    <strong>{t.name}</strong>
                    <small>{t.description}</small>
                  </div>
                  <div className="tool-row-state">
                    <Badge value={t.mode} kind="neutral" />
                    <span
                      className={cn(
                        "health-dot",
                        t.installed ? "good" : "idle",
                      )}
                    />
                    <small>{t.installed ? "Installed" : "Missing"}</small>
                  </div>
                </div>
              ))}
            </div>
          ))}
        </div>
      </section>
      <section className="panel table-panel">
        <div className="panel-heading">
          <div>
            <h3>Scheduled Scans</h3>
            <p>Recurring authorized workflows · timezone aware</p>
          </div>
          <button className="text-link" onClick={onCreateSchedule}>
            <Plus size={12} /> Add schedule
          </button>
        </div>
        <DataTable
          rows={schedules}
          columns={[
            {
              key: "name",
              label: "Schedule",
              render: (r) => <strong className="table-strong">{r.name}</strong>,
            },
            { key: "group_name", label: "Asset Group" },
            {
              key: "job_type",
              label: "Profile",
              render: (r) => displayType(r.job_type),
            },
            {
              key: "cron_expression",
              label: "Cron",
              render: (r) => <span className="mono">{r.cron_expression}</span>,
            },
            { key: "timezone_name", label: "Timezone" },
            {
              key: "next_run_at",
              label: "Next Run",
              render: (r) => dateShort(r.next_run_at),
            },
            {
              key: "last_job_status",
              label: "Latest run progress",
              render: (r) =>
                r.last_job_id ? (
                  <div className="schedule-progress">
                    <div>
                      <Badge
                        value={r.last_job_status || "queued"}
                        kind="status"
                      />
                      <span>
                        {r.last_job_progress == null
                          ? r.last_job_stage || "In progress"
                          : `${r.last_job_progress}%`}
                      </span>
                    </div>
                    <div className="schedule-progress-track">
                      <i
                        className={
                          r.last_job_progress == null ? "indeterminate" : ""
                        }
                        style={{
                          width:
                            r.last_job_progress == null
                              ? "35%"
                              : `${r.last_job_progress}%`,
                        }}
                      />
                    </div>
                    {r.last_job_stage && (
                      <small>
                        #{r.last_job_id} · {r.last_job_stage}
                      </small>
                    )}
                  </div>
                ) : (
                  <span className="muted-text">No runs yet</span>
                ),
            },
            {
              key: "enabled",
              label: "Status",
              render: (r) => (
                <Badge value={r.enabled ? "enabled" : "paused"} kind="status" />
              ),
            },
            {
              key: "actions",
              label: "Actions",
              render: (r) => (
                <div className="table-actions">
                  <button
                    className="text-link"
                    onClick={() => onToggleSchedule(r, !r.enabled)}
                  >
                    {r.enabled ? "Pause" : "Enable"}
                  </button>
                  <button
                    className="icon-button"
                    onClick={() => onDeleteSchedule(r)}
                    title="Delete schedule"
                  >
                    <Trash2 size={13} />
                  </button>
                </div>
              ),
            },
          ]}
          emptyTitle="No scheduled scans"
          emptyDetail="Create a recurring scan profile for an authorized asset group."
        />
      </section>
      <section className="panel table-panel">
        <div className="panel-heading">
          <div>
            <h3>Execution History</h3>
            <p>Recent scan and tool jobs</p>
          </div>
          <button className="text-link" onClick={onRefresh}>
            Refresh <RefreshCw size={12} />
          </button>
        </div>
        <DataTable
          rows={jobs}
          columns={[
            {
              key: "id",
              label: "Job ID",
              render: (r) => <strong className="mono">#{r.id}</strong>,
            },
            {
              key: "job_type",
              label: "Type",
              render: (r) => displayType(r.job_type),
            },
            {
              key: "tool_name",
              label: "Tool",
              render: (r) => (r.job_type === "tool" ? r.tool_name : "Workflow"),
            },
            {
              key: "target",
              label: "Target",
              render: (r) => (
                <span className="mono">
                  {r.target || `Group #${r.group_id}`}
                </span>
              ),
            },
            {
              key: "created_at",
              label: "Submitted",
              render: (r) => dateShort(r.created_at),
            },
            {
              key: "status",
              label: "Status",
              render: (r) => <Badge value={r.status} kind="status" />,
            },
            {
              key: "open",
              label: "",
              render: (r) => (
                <div className="table-actions">
                  {role === "admin" &&
                    ["queued", "running"].includes(r.status) && (
                      <button
                        className="button button-danger button-sm"
                        onClick={() => onCancelJob(r)}
                      >
                        <X size={12} /> Cancel
                      </button>
                    )}
                  <button className="text-link" onClick={() => onSelectJob(r)}>
                    Console <ChevronRight size={13} />
                  </button>
                </div>
              ),
            },
          ]}
          emptyTitle="No execution jobs"
          emptyDetail="Jobs will appear here after launching a scan or individual tool."
        />
      </section>
    </>
  );
}

function ScanModal({
  type,
  groups,
  tools,
  initialGroupId,
  onClose,
  onSubmit,
}: {
  type: string;
  groups: Group[];
  tools: Tool[];
  initialGroupId?: number;
  onClose: () => void;
  onSubmit: (f: any) => void;
}) {
  const [groupId, setGroupId] = useState(
    initialGroupId ? String(initialGroupId) : "",
  );
  const [target, setTarget] = useState("");
  const [additionalTargets, setAdditionalTargets] = useState("");
  const [profile, setProfile] = useState("standard");
  const [authorized, setAuthorized] = useState(false);
  const [authorizationReference, setAuthorizationReference] = useState("");
  const group = groups.find((g) => String(g.id) === groupId);
  useEffect(() => {
    if (group) {
      setTarget(
        group.root_domains?.find((r: any) => r.status === "authorized")
          ?.value || "",
      );
      setAuthorized(true);
    } else if (!groupId) {
      setTarget("");
      setAuthorized(false);
    }
  }, [groupId]);
  const action = actions.find((a) => a.type === type);
  const fullScan = type === "full_scan";
  const existingGroupValid =
    !!group && group.root_domains.some((r: any) => r.status === "authorized");
  const newTargetValid = fullScan && !groupId && !!target.trim() && authorized;
  const valid = fullScan
    ? groupId
      ? existingGroupValid && !!target.trim()
      : newTargetValid
    : existingGroupValid;
  const submit = () =>
    onSubmit({
      job_type: type,
      ...(groupId ? { group_id: Number(groupId) } : {}),
      target: target.trim(),
      ...(fullScan && additionalTargets.trim()
        ? {
            parameters: {
              profile,
              additional_targets: additionalTargets
                .split(/[\n,]+/)
                .map((x) => x.trim())
                .filter(Boolean),
            },
          }
        : { parameters: { profile } }),
      authorized: groupId ? true : authorized,
      authorization_reference: authorizationReference,
    });

  return (
    <Modal
      title={action?.label || "New scan"}
      subtitle={action?.description}
      onClose={onClose}
    >
      <div className="form-body">
        {fullScan ? (
          <>
            <label>
              Existing asset group{" "}
              <select
                value={groupId}
                onChange={(e) => setGroupId(e.target.value)}
              >
                <option value="">New root-domain discovery</option>
                {groups.map((g) => (
                  <option value={g.id} key={g.id}>
                    {g.name}
                  </option>
                ))}
              </select>
              <small>
                Select an existing group to update its inventory, or leave this
                as a new discovery. New Asset Groups are generated automatically
                from scan history.
              </small>
            </label>
            <label>
              Root domain
              <input
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                placeholder="example.com"
                autoFocus={!initialGroupId}
              />
            </label>
            <label>
              Subdomain tambahan (opsional)
              <textarea
                rows={3}
                value={additionalTargets}
                onChange={(e) => setAdditionalTargets(e.target.value)}
                placeholder={"api.example.com\nmail.example.com"}
              />
              <small>
                Satu hostname per baris atau pisahkan dengan koma. Hanya
                subdomain dalam root domain yang diotorisasi yang diterima.
              </small>
            </label>
            {!groupId && (
              <>
                <label>
                  Authorization reference{" "}
                  <input
                    value={authorizationReference}
                    onChange={(e) => setAuthorizationReference(e.target.value)}
                    placeholder="Change request / approval reference"
                  />
                </label>
                <label className="checkbox-line">
                  <input
                    type="checkbox"
                    checked={authorized}
                    onChange={(e) => setAuthorized(e.target.checked)}
                  />
                  <span>
                    I confirm this root domain is authorized for security
                    assessment.
                  </span>
                </label>
              </>
            )}
            <label>
              Scan profile
              <select
                value={profile}
                onChange={(e) => setProfile(e.target.value)}
              >
                <option value="standard">
                  Standard ASM — passive discovery, HTTP crawling,
                  service/version detection and safe vulnerability checks
                </option>
              </select>
            </label>
            {!groupId && !authorized && (
              <div className="inline-warning">
                Authorization confirmation is required before active scanning
                can be queued.
              </div>
            )}
          </>
        ) : (
          <>
            <label>
              Asset group
              <select
                value={groupId}
                onChange={(e) => setGroupId(e.target.value)}
              >
                <option value="">Select group</option>
                {groups.map((g) => (
                  <option value={g.id} key={g.id}>
                    {g.name}
                  </option>
                ))}
              </select>
            </label>
            {type === "incident_check" && (
              <div className="callout warning-callout">
                <AlertTriangle size={15} />
                <span>
                  Incident Check requires a configured telemetry integration.
                  The job will not claim to detect incidents without connected
                  data.
                </span>
              </div>
            )}
            {type === "threat_hunt" && (
              <div className="form-note">
                This action re-runs local asset-to-intelligence correlation. It
                does not execute exploits or proof-of-concept code.
              </div>
            )}
          </>
        )}
        <div className="form-note">
          <LockKeyhole size={13} /> Only explicitly authorized root domains and
          their in-scope subdomains are eligible. Scope is validated again by
          the worker.
        </div>
        {!valid && !fullScan && (
          <div className="inline-warning">
            Select an asset group with an active authorized root domain.
          </div>
        )}
        <div className="modal-actions">
          <button className="button button-quiet" onClick={onClose}>
            Cancel
          </button>
          <button
            className="button button-primary"
            disabled={!valid}
            onClick={submit}
          >
            Queue job <ArrowUpRight size={14} />
          </button>
        </div>
      </div>
    </Modal>
  );
}

function ScheduleModal({
  groups,
  onClose,
  onSubmit,
}: {
  groups: Group[];
  onClose: () => void;
  onSubmit: (f: any) => void;
}) {
  const [name, setName] = useState("Weekly ASM - Corporate");
  const [groupId, setGroupId] = useState(String(groups[0]?.id || ""));
  const [jobType, setJobType] = useState("full_scan");
  const [cron, setCron] = useState("0 2 * * 1");
  const [timezone, setTimezone] = useState("Asia/Jakarta");
  const group = groups.find((g) => String(g.id) === groupId);
  const authorized = !!group?.root_domains?.some(
    (r: any) => r.status === "authorized",
  );
  return (
    <Modal
      title="Create scan schedule"
      subtitle="Schedule recurring workflows for an authorized asset group."
      onClose={onClose}
    >
      <div className="form-body">
        <label>
          Schedule name
          <input value={name} onChange={(e) => setName(e.target.value)} />
        </label>
        <label>
          Asset group
          <select value={groupId} onChange={(e) => setGroupId(e.target.value)}>
            <option value="">Select group</option>
            {groups.map((g) => (
              <option value={g.id} key={g.id}>
                {g.name}
              </option>
            ))}
          </select>
        </label>
        <label>
          Scan profile
          <select value={jobType} onChange={(e) => setJobType(e.target.value)}>
            <option value="full_scan">Full Scan</option>
            <option value="vulnerability_scan">Vulnerability Scan</option>
          </select>
        </label>
        <label>
          Cron expression
          <input value={cron} onChange={(e) => setCron(e.target.value)} />
          <small>Example: 0 2 * * 1 = every Monday at 02:00.</small>
        </label>
        <label>
          Timezone
          <select
            value={timezone}
            onChange={(e) => setTimezone(e.target.value)}
          >
            <option value="Asia/Jakarta">Asia/Jakarta (WIB)</option>
            <option value="Asia/Makassar">Asia/Makassar (WITA)</option>
            <option value="Asia/Jayapura">Asia/Jayapura (WIT)</option>
            <option value="UTC">UTC</option>
          </select>
        </label>
        {!authorized && (
          <div className="inline-warning">
            The selected group has no active authorized root domain.
          </div>
        )}
        <div className="form-note">
          <CalendarClock size={13} /> The scheduler checks due jobs every
          minute. The next execution time is calculated in the selected
          timezone.
        </div>
        <div className="modal-actions">
          <button className="button button-quiet" onClick={onClose}>
            Cancel
          </button>
          <button
            className="button button-primary"
            disabled={!name.trim() || !groupId || !authorized}
            onClick={() =>
              onSubmit({
                name,
                group_id: Number(groupId),
                job_type: jobType,
                cron_expression: cron,
                timezone_name: timezone,
                enabled: true,
              })
            }
          >
            Create schedule
          </button>
        </div>
      </div>
    </Modal>
  );
}

function exportJobOutput(job: any, format: "txt" | "csv" | "json") {
  const logs = [...(job.logs || [])].sort(
    (a: any, b: any) => Number(a.id) - Number(b.id),
  );
  const base = `adr-${job.tool_name || job.job_type || "scan"}-job-${job.id}`;
  if (format === "json")
    downloadBlob(
      `${base}.json`,
      JSON.stringify(
        {
          job: {
            id: job.id,
            job_type: job.job_type,
            tool_name: job.tool_name,
            target: job.target,
            status: job.status,
            started_at: job.started_at,
            finished_at: job.finished_at,
            result_summary: job.result_summary,
            error_message: job.error_message,
          },
          logs,
        },
        null,
        2,
      ),
      "application/json",
    );
  else if (format === "csv") {
    const quote = (v: any) => `"${String(v ?? "").replace(/"/g, '""')}"`;
    downloadBlob(
      `${base}.csv`,
      [
        "id,timestamp,level,message",
        ...logs.map((l: any) =>
          [l.id, l.timestamp, l.level, l.message].map(quote).join(","),
        ),
      ].join("\r\n"),
      "text/csv;charset=utf-8",
    );
  } else
    downloadBlob(
      `${base}.txt`,
      [
        `ADR ASM — Execution Output`,
        `Job: #${job.id}`,
        `Tool: ${job.tool_name || job.job_type}`,
        `Target: ${job.target || "—"}`,
        `Status: ${job.status}`,
        `Started: ${job.started_at || job.created_at || "—"}`,
        `Finished: ${job.finished_at || "—"}`,
        "",
        ...logs.map(
          (l: any) =>
            `[${l.timestamp || ""}] [${l.level || "INFO"}] ${l.message || ""}`,
        ),
        job.error_message ? `\nERROR: ${job.error_message}` : "",
      ].join("\n"),
      "text/plain;charset=utf-8",
    );
}
function exportGroupPdf(
  group: any,
  report: any,
  assets: any[],
  snapshots: any[],
  findings: any[],
) {
  const hosts =
    report?.hosts ||
    assets
      .filter((a: any) => a.asset_type !== "root_domain")
      .map((a: any) => ({
        hostname: a.value,
        root_domain: group.name,
        http_status: a.http_status,
        ip_address: a.ip_address,
        technology_stack: (a.technologies || [])
          .map(
            (t: any) =>
              `${t.product || t.vendor}${t.version ? ` ${t.version}` : ""}`,
          )
          .join(", "),
        port_labels: (a.services || [])
          .map((s: any) => `${s.port}/${s.protocol}`)
          .join(", "),
        tls_status: a.tls ? "verified" : "not_observed",
        tls_evidence: "",
        tls_details: { protocols: [] },
        cdn_fingerprints: [],
        vulnerability_count: a.vulnerability_count || 0,
        alive: a.status === "http_live",
      }));
  const summary = report?.summary || {};
  const active = (findings || []).filter(
    (f: any) =>
      !["resolved", "false_positive", "accepted_risk"].includes(f.status),
  );
  const severity = summary.severity || {};
  const roots = (group.root_domains || [])
    .map((r: any) => `${r.value} (${r.status})`)
    .join(", ");
  const technologyRows = (summary.technologies || []).map(
    (technology: string) => ({ technology }),
  );
  const snapshotRows = (snapshots || []).map((s: any) => ({
    ...s,
    new_count: s.changes?.new_hostnames?.length || 0,
    removed_count: s.changes?.removed_hostnames?.length || 0,
    changed_count: s.changes?.changed_hosts?.length || 0,
  }));
  const severityOrder: Record<string, number> = {
    critical: 0,
    high: 1,
    medium: 2,
    low: 3,
  };
  const findingRows = [...(findings || [])].sort(
    (a: any, b: any) =>
      (severityOrder[a.severity] ?? 4) - (severityOrder[b.severity] ?? 4),
  );
  openPrintReport(
    "Asset Group Security Assessment",
    `${group.name} · professional attack surface and exposure report`,
    [
      ["Assets in scope", summary.assets ?? hosts.length],
      [
        "HTTP responsive",
        summary.alive_subdomains ?? hosts.filter((h: any) => h.alive).length,
      ],
      [
        "Verified TLS",
        summary.tls_hosts ??
          hosts.filter((h: any) => h.tls_status === "verified").length,
      ],
      ["Open findings", active.length],
      ["Critical / High", (severity.critical || 0) + (severity.high || 0)],
      ["Technologies", summary.unique_technologies ?? technologyRows.length],
      ["URLs", summary.urls ?? 0],
      ["Snapshots", snapshots.length],
    ],
    [
      {
        heading: "Executive Summary",
        html: `<p>This assessment presents the attack surface recorded for <b>${esc(group.name)}</b>. It covers ${esc(summary.assets ?? hosts.length)} inventoried assets, ${esc(summary.alive_subdomains ?? 0)} responsive web hosts, and ${esc(active.length)} open findings. Prioritize Critical and High findings, validate version-based exposure against vendor advisories, and track accepted risks with a named rationale and review date.</p><p class="note">Data is generated from the latest persisted scan and inventory records. A missing observation means the feature was not observed or assessed; it does not prove absence.</p>`,
      },
      {
        heading: "Scope & Assessment Method",
        html: `<table><tbody><tr><th>Asset Group</th><td>${esc(group.name)}</td></tr><tr><th>Owner</th><td>${esc(group.owner || "Not assigned")}</td></tr><tr><th>Criticality</th><td>${esc(group.criticality || "Not classified")}</td></tr><tr><th>Authorized roots</th><td>${esc(roots || "No active root scope")}</td></tr><tr><th>Evidence sources</th><td>Authorized Full Scan, HTTP probing, service/version discovery, TLS/SSH audit, technology fingerprinting, URL crawling and vulnerability correlation.</td></tr><tr><th>Generated</th><td>${esc(new Date().toLocaleString())}</td></tr></tbody></table><p class="note">Active testing must remain within approved scope. Technology/CVE correlations indicate potential exposure and require version-level validation.</p>`,
      },
      {
        heading: "Risk Profile",
        html: `<table><thead><tr><th>Severity</th><th>Open findings</th></tr></thead><tbody>${["critical", "high", "medium", "low"].map((k) => `<tr><td>${sevPill(k)}</td><td>${esc(severity[k] || 0)}</td></tr>`).join("")}</tbody></table><p>Ports observed: ${esc(
          Object.entries(summary.ports || {})
            .map(([p, n]) => `${p} (${n})`)
            .join(" · ") || "None recorded",
        )}.</p>`,
      },
      {
        heading: "Prioritized Findings",
        html: htmlTable(findingRows.slice(0, 500), [
          ["Severity", (r) => sevPill(r.severity)],
          ["Finding", (r) => esc(r.title)],
          ["Asset", (r) => esc(r.asset || r.host)],
          ["Category", (r) => esc(r.category)],
          ["Source", (r) => esc(r.source)],
          ["Status", (r) => esc(r.status)],
          [
            "Evidence",
            (r) => esc(JSON.stringify(r.evidence || {}).slice(0, 500)),
          ],
        ]),
      },
      {
        heading: "Domain Registry (RDAP / WHOIS)",
        html: htmlTable(report?.domains || [], [
          ["Domain", (r) => esc(r.domain)],
          ["Registrar", (r) => esc(r.registrar)],
          [
            "Registry expiration",
            (r) =>
              esc(
                r.expiration_date
                  ? new Date(r.expiration_date).toLocaleDateString()
                  : r.status === "unavailable"
                    ? "Lookup unavailable"
                    : "Not supplied by registry",
              ),
          ],
          ["Lookup status", (r) => esc(r.status)],
        ]),
      },
      {
        heading: "Asset & Service Inventory",
        html: htmlTable(hosts, [
          ["Hostname", (r) => `<span class="mono">${esc(r.hostname)}</span>`],
          ["Root domain", (r) => esc(r.root_domain)],
          ["HTTP", (r) => esc(r.http_status)],
          ["IP address", (r) => esc(r.ip_address)],
          ["Open ports", (r) => esc(r.port_labels)],
          ["Technology stack", (r) => esc(r.technology_stack)],
          [
            "TLS versions",
            (r) =>
              esc(
                (r.tls_details?.protocols || []).join(", ") || "Not observed",
              ),
          ],
          [
            "Certificate subject",
            (r) => esc(r.tls_details?.certificate_subject),
          ],
          ["Certificate issuer", (r) => esc(r.tls_details?.certificate_issuer)],
          [
            "Certificate expires",
            (r) => esc(r.tls_details?.certificate_valid_until),
          ],
          [
            "Self-signed certificate",
            (r) =>
              esc(
                r.tls_details?.certificate_self_signed === true
                  ? "Yes"
                  : r.tls_details?.certificate_self_signed === false
                    ? "No"
                    : "Not assessed",
              ),
          ],
          [
            "CDN fingerprints",
            (r) => esc((r.cdn_fingerprints || []).join(", ") || "Not detected"),
          ],
          ["TLS evidence", (r) => esc(r.tls_evidence)],
          ["Open findings", (r) => esc(r.vulnerability_count || 0)],
        ]),
      },
      {
        heading: "Technology Landscape",
        html: htmlTable(technologyRows, [
          ["Observed technology / version", (r) => esc(r.technology)],
        ]),
      },
      {
        heading: "Change History",
        html: htmlTable(snapshotRows.slice(0, 200), [
          ["Snapshot", (r) => esc(r.id || r.snapshot_number)],
          ["Root domain", (r) => esc(r.root_domain)],
          ["Captured", (r) => esc(r.created_at || r.captured_at)],
          ["New hosts", (r) => esc(r.new_count)],
          ["Removed hosts", (r) => esc(r.removed_count)],
          ["Changed hosts", (r) => esc(r.changed_count)],
          ["Scan job", (r) => esc(r.scan_job_id ? `#${r.scan_job_id}` : "—")],
        ]),
      },
    ],
  );
}
function JobDrawer({ job, onClose }: { job: any; onClose: () => void }) {
  const logs = [...(job.logs || [])].sort(
    (a: any, b: any) => Number(b.id) - Number(a.id),
  );
  return (
    <div
      className="drawer-backdrop"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <aside className="job-drawer">
        <div className="drawer-header">
          <div>
            <span className="eyebrow">EXECUTION CONSOLE</span>
            <h2>Job #{job.id}</h2>
            <p>
              {displayType(job.job_type)} · {job.tool_name || "workflow"}
            </p>
          </div>
          <div className="drawer-head-actions">
            <button
              className="button button-outline button-sm"
              onClick={() => exportJobOutput(job, "txt")}
            >
              TXT
            </button>
            <button
              className="button button-outline button-sm"
              onClick={() => exportJobOutput(job, "csv")}
            >
              CSV
            </button>
            <button
              className="button button-outline button-sm"
              onClick={() => exportJobOutput(job, "json")}
            >
              JSON
            </button>
            <button className="icon-button" onClick={onClose}>
              <X size={17} />
            </button>
          </div>
        </div>
        <div className="drawer-meta">
          <div>
            <small>STATUS</small>
            <Badge value={job.status} kind="status" />
          </div>
          <div>
            <small>TARGET</small>
            <strong className="mono">
              {job.target || "Asset group workflow"}
            </strong>
          </div>
          <div>
            <small>STARTED</small>
            <strong>{dateShort(job.started_at || job.created_at)}</strong>
          </div>
        </div>
        {job.error_message && (
          <div className="inline-warning">{job.error_message}</div>
        )}
        <div className="console-heading">
          <span>
            <span className="console-dot" /> LIVE OUTPUT
          </span>
          <span>{logs.length} lines</span>
        </div>
        <div className="console-output">
          {logs.length ? (
            logs.map((l: any) => (
              <div className="console-line" key={l.id}>
                <span className="console-time">{dateShort(l.timestamp)}</span>
                <span className={cn("console-level", l.level.toLowerCase())}>
                  {l.level}
                </span>
                <span>{l.message}</span>
              </div>
            ))
          ) : (
            <div className="console-empty">Waiting for worker output…</div>
          )}
        </div>
        <div className="drawer-footer">
          <span>
            {job.finished_at
              ? `Finished ${dateShort(job.finished_at)}`
              : "Execution state refreshes automatically"}
          </span>
          <Badge value={job.status} kind="status" />
        </div>
      </aside>
    </div>
  );
}

function IncidentsPage({
  rows,
  onCreate,
  onRefresh,
  notify,
}: {
  rows: any[];
  onCreate: () => void;
  onRefresh: () => void;
  notify: (s: string, type?: "success" | "error") => void;
}) {
  const update = async (id: number, status: string) => {
    try {
      await api(`/api/v1/incidents/${id}`, {
        method: "PATCH",
        body: JSON.stringify({ status }),
      });
      notify("Incident updated");
      onRefresh();
    } catch (e: any) {
      notify(e.message, "error");
    }
  };
  return (
    <>
      <PageHeader
        title="Incidents"
        subtitle="Track investigation cases from connected security telemetry and analyst review"
        right={
          <>
            <button className="button button-quiet" onClick={onRefresh}>
              <RefreshCw size={14} /> Refresh
            </button>
            <button className="button button-primary" onClick={onCreate}>
              <Plus size={14} /> New Incident
            </button>
          </>
        }
      />
      <div className="callout subtle-callout">
        <ShieldAlert size={15} />
        <span>
          Incident detection requires telemetry integrations such as Wazuh,
          SIEM, EDR, firewall or IDS/IPS. Manually created cases are tracked
          independently.
        </span>
      </div>
      <section className="panel table-panel">
        <DataTable
          rows={rows}
          columns={[
            {
              key: "id",
              label: "Incident ID",
              render: (r) => (
                <strong className="mono">
                  INC-{String(r.id).padStart(5, "0")}
                </strong>
              ),
            },
            {
              key: "title",
              label: "Incident",
              render: (r) => (
                <div>
                  <strong>{r.title}</strong>
                  <small className="cell-sub">
                    {r.description || r.source}
                  </small>
                </div>
              ),
            },
            {
              key: "severity",
              label: "Severity",
              render: (r) => <Badge value={r.severity} kind="severity" />,
            },
            { key: "source", label: "Source" },
            {
              key: "owner",
              label: "Owner",
              render: (r) => r.owner || "Unassigned",
            },
            {
              key: "created_at",
              label: "Created",
              render: (r) => dateShort(r.created_at),
            },
            {
              key: "status",
              label: "Status",
              render: (r) => (
                <select
                  className="table-select"
                  value={r.status}
                  onChange={(e) => update(r.id, e.target.value)}
                >
                  {[
                    "new",
                    "triage",
                    "investigating",
                    "contained",
                    "eradication",
                    "recovery",
                    "closed",
                    "reopened",
                  ].map((s) => (
                    <option value={s} key={s}>
                      {displayType(s)}
                    </option>
                  ))}
                </select>
              ),
            },
          ]}
          emptyTitle="No incidents"
          emptyDetail="Connected security events and manually created cases will be listed here."
        />
      </section>
    </>
  );
}

function IncidentModal({
  onClose,
  onSubmit,
}: {
  onClose: () => void;
  onSubmit: (f: any) => void;
}) {
  const [title, setTitle] = useState("");
  const [severity, setSeverity] = useState("medium");
  const [source, setSource] = useState("manual");
  const [owner, setOwner] = useState("");
  const [description, setDescription] = useState("");
  return (
    <Modal
      title="Create incident"
      subtitle="Create an investigation record for analyst tracking."
      onClose={onClose}
    >
      <div className="form-body">
        <label>
          Incident title
          <input
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            placeholder="Suspicious activity on public-facing host"
          />
        </label>
        <div className="form-grid">
          <label>
            Severity
            <select
              value={severity}
              onChange={(e) => setSeverity(e.target.value)}
            >
              {["critical", "high", "medium", "low"].map((s) => (
                <option key={s} value={s}>
                  {displayType(s)}
                </option>
              ))}
            </select>
          </label>
          <label>
            Source
            <select value={source} onChange={(e) => setSource(e.target.value)}>
              <option value="manual">Manual</option>
              <option value="wazuh">Wazuh</option>
              <option value="siem">SIEM</option>
              <option value="edr">EDR</option>
              <option value="firewall">Firewall</option>
            </select>
          </label>
        </div>
        <label>
          Assigned owner
          <input
            value={owner}
            onChange={(e) => setOwner(e.target.value)}
            placeholder="Analyst name"
          />
        </label>
        <label>
          Description
          <textarea
            rows={3}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="Initial context and evidence reference"
          />
        </label>
        <div className="modal-actions">
          <button className="button button-quiet" onClick={onClose}>
            Cancel
          </button>
          <button
            className="button button-primary"
            disabled={!title.trim()}
            onClick={() =>
              onSubmit({ title, severity, source, owner, description })
            }
          >
            Create incident
          </button>
        </div>
      </div>
    </Modal>
  );
}

function ActivityPage({
  rows,
  onRefresh,
}: {
  rows: any[];
  onRefresh: () => void;
}) {
  const [query, setQuery] = useState("");
  const [action, setAction] = useState("all");
  const actions = Array.from(new Set(rows.map((r) => r.action))).sort();
  const filtered = rows.filter(
    (r) =>
      (action === "all" || r.action === action) &&
      `${r.actor} ${r.action} ${r.resource_type} ${r.resource_id} ${JSON.stringify(r.details || {})}`
        .toLowerCase()
        .includes(query.toLowerCase()),
  );
  const exportCsv = () =>
    downloadBlob(
      `adr-audit-log-${new Date().toISOString().slice(0, 10)}.csv`,
      toCsv(filtered, [
        { key: "created_at", label: "Time" },
        { key: "actor", label: "Actor" },
        { key: "action", label: "Action" },
        { key: "resource_type", label: "Resource" },
        { key: "resource_id", label: "Reference" },
        {
          key: "details",
          label: "Details",
          value: (r) => JSON.stringify(r.details || {}),
        },
      ]),
      "text/csv",
    );
  return (
    <>
      <PageHeader
        title="Activity & Audit"
        subtitle="Operational actions and system changes recorded by the platform"
        right={
          <>
            <button
              className="button button-quiet"
              disabled={!filtered.length}
              onClick={exportCsv}
            >
              <FileSpreadsheet size={14} /> CSV
            </button>
            <button className="button button-quiet" onClick={onRefresh}>
              <RefreshCw size={14} /> Refresh
            </button>
          </>
        }
      />
      <div className="toolbar">
        <div className="search-box">
          <Search size={14} />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search actor, action, reference or details"
          />
        </div>
        <select
          className="filter-select"
          value={action}
          onChange={(e) => setAction(e.target.value)}
        >
          <option value="all">All actions</option>
          {actions.map((a) => (
            <option key={a} value={a}>
              {displayType(a)}
            </option>
          ))}
        </select>
        <div className="toolbar-meta">{filtered.length} records</div>
      </div>
      <section className="panel table-panel">
        <DataTable
          rows={filtered}
          columns={[
            {
              key: "created_at",
              label: "Time",
              render: (r) => dateShort(r.created_at),
            },
            { key: "actor", label: "Actor" },
            {
              key: "action",
              label: "Action",
              render: (r) => displayType(r.action),
            },
            { key: "resource_type", label: "Resource" },
            {
              key: "resource_id",
              label: "Reference",
              render: (r) => (
                <span className="mono">{r.resource_id || "—"}</span>
              ),
            },
            {
              key: "details",
              label: "Details",
              render: (r) => (
                <span className="muted-text">
                  {JSON.stringify(r.details || {})}
                </span>
              ),
            },
          ]}
          emptyTitle="No activity recorded"
          emptyDetail="Administrative and operational actions will be recorded here."
        />
      </section>
    </>
  );
}

function SettingsPage({
  sources,
  tools,
  activity,
  onSync,
  onRefresh,
  onToken,
}: {
  sources: any[];
  tools: Tool[];
  activity: any[];
  onSync: (key?: string) => void;
  onRefresh: () => void;
  onToken: () => void;
}) {
  return (
    <>
      <PageHeader
        title="Settings"
        subtitle="Platform connectivity, intelligence feeds and scanner runtime configuration"
        right={
          <button className="button button-quiet" onClick={onRefresh}>
            <RefreshCw size={14} /> Refresh
          </button>
        }
      />
      <div className="settings-grid">
        <section className="panel">
          <div className="panel-heading">
            <div>
              <h3>Intelligence Sources</h3>
              <p>Daily synchronization health</p>
            </div>
            <button
              className="button button-outline button-sm"
              onClick={() => onSync("all")}
            >
              Sync all
            </button>
          </div>
          <div className="settings-list">
            {sources.map((s) => (
              <div className="settings-row" key={s.key}>
                <div>
                  <strong>{s.name}</strong>
                  <small>
                    {s.last_success_at
                      ? `Last success ${dateShort(s.last_success_at)}`
                      : s.error_message || "Not synchronized yet"}
                  </small>
                </div>
                <Badge value={s.status} kind="status" />
                <button
                  className="icon-button"
                  title="Sync source"
                  onClick={() => onSync(s.key)}
                >
                  <RefreshCw size={13} />
                </button>
              </div>
            ))}
          </div>
        </section>
        <section className="panel">
          <div className="panel-heading">
            <div>
              <h3>Scanner Runtime</h3>
              <p>CLI availability on the execution worker</p>
            </div>
            <span className="panel-total">
              {tools.filter((t) => t.installed).length}/{tools.length}
            </span>
          </div>
          <div className="settings-list">
            {tools.map((t) => (
              <div className="settings-row" key={t.key}>
                <div>
                  <strong>{t.name}</strong>
                  <small>
                    {t.binary} · {t.category}
                  </small>
                </div>
                <Badge
                  value={t.installed ? "installed" : "missing"}
                  kind="status"
                />
              </div>
            ))}
          </div>
        </section>
        <section className="panel settings-wide">
          <div className="panel-heading">
            <div>
              <h3>Access & API</h3>
              <p>Local operator access configuration</p>
            </div>
          </div>
          <div className="setting-access">
            <div className="setting-access-icon">
              <LockKeyhole size={17} />
            </div>
            <div>
              <strong>Administrator API token</strong>
              <small>
                Break-glass administrator token for API access and first-user
                bootstrap. Prefer named accounts for day-to-day work.
              </small>
            </div>
            <button
              className="button button-outline button-sm"
              onClick={onToken}
            >
              Configure token
            </button>
          </div>
          <div className="callout subtle-callout">
            <ShieldCheck size={15} />
            <span>
              API-enforced RBAC is enabled: Administrator, Network Operator,
              Analyst and Viewer. Passwords are stored as salted PBKDF2 hashes
              and sessions expire according to AUTH_SESSION_HOURS.
            </span>
          </div>
        </section>
      </div>
    </>
  );
}

function LoginPage({ onLogin }: { onLogin: (user: any) => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [apiToken, setApiTokenDraft] = useState("");
  const [mode, setMode] = useState<"user" | "token" | "register" | "reset">(
    "user",
  );
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState<any>(null);
  // Registration / reset fields
  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState("");
  const [reason, setReason] = useState("");
  const [reqRole, setReqRole] = useState("viewer");
  const [confirmPassword, setConfirmPassword] = useState("");
  useEffect(() => {
    api<any>("/api/v1/auth/status")
      .then(setStatus)
      .catch(() => setStatus(null));
  }, []);
  const go = (m: typeof mode) => {
    setMode(m);
    setError("");
    setNotice("");
  };
  const submitUser = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    setApiToken("");
    try {
      const result = await api<any>("/api/v1/auth/login", {
        method: "POST",
        body: JSON.stringify({ username, password }),
      });
      setApiToken(result.access_token);
      onLogin(result.user);
    } catch (e: any) {
      setError(e.message || "Login failed");
    } finally {
      setBusy(false);
    }
  };
  const submitToken = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    setApiToken(apiToken);
    try {
      const user = await api<any>("/api/v1/auth/me");
      onLogin(user);
    } catch (e: any) {
      setApiToken("");
      setError(e.message || "Invalid API token");
    } finally {
      setBusy(false);
    }
  };
  const submitRegister = async (e: FormEvent) => {
    e.preventDefault();
    setError("");
    setNotice("");
    if (password !== confirmPassword) {
      setError("Passwords do not match");
      return;
    }
    setBusy(true);
    try {
      const r = await api<any>("/api/v1/auth/register-requests", {
        method: "POST",
        body: JSON.stringify({
          username,
          password,
          full_name: fullName,
          email,
          reason,
          requested_role: reqRole,
        }),
      });
      setNotice(
        r.message || "Registration submitted for administrator approval.",
      );
      setPassword("");
      setConfirmPassword("");
      setReason("");
      go("user");
      setNotice(
        r.message ||
          "Registration submitted. An administrator must approve it before you can sign in.",
      );
    } catch (e: any) {
      setError(e.message || "Could not submit registration");
    } finally {
      setBusy(false);
    }
  };
  const submitReset = async (e: FormEvent) => {
    e.preventDefault();
    setError("");
    setNotice("");
    if (password !== confirmPassword) {
      setError("Passwords do not match");
      return;
    }
    setBusy(true);
    try {
      const r = await api<any>("/api/v1/auth/reset-requests", {
        method: "POST",
        body: JSON.stringify({ username, new_password: password, reason }),
      });
      setPassword("");
      setConfirmPassword("");
      go("user");
      setNotice(
        r.message ||
          "If the account exists, the reset request was sent to an administrator.",
      );
    } catch (e: any) {
      setError(e.message || "Could not submit reset request");
    } finally {
      setBusy(false);
    }
  };
  const title =
    mode === "register"
      ? "Request an account"
      : mode === "reset"
        ? "Request a password reset"
        : "Secure sign in";
  const subtitle =
    mode === "register"
      ? "Submit your details. An administrator approves every new account before it becomes active."
      : mode === "reset"
        ? "Choose a new password. It is applied only after an administrator approves the request."
        : "Authenticate to access the ADR operations workspace.";
  return (
    <div className="login-shell">
      <div className="login-card">
        <div className="login-brand">
          <div className="brand-mark brand-image">
            <span>ADR</span>
            <img
              src="/adr-logo.png?v=2"
              alt="ADR"
              onError={(e) => {
                e.currentTarget.style.display = "none";
              }}
            />
          </div>
          <div>
            <strong>ADR</strong>
            <small>ATTACK SURFACE MANAGEMENT</small>
          </div>
        </div>
        <div className="login-heading">
          <h1>{title}</h1>
          <p>{subtitle}</p>
        </div>
        {notice && (
          <div className="callout success-callout">
            <CheckCircle2 size={15} />
            <span>{notice}</span>
          </div>
        )}
        {mode === "user" && (
          <form className="form-body" onSubmit={submitUser}>
            <label>
              Username
              <input
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                autoComplete="username"
                required
                autoFocus
              />
            </label>
            <label>
              Password
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                autoComplete="current-password"
                required
              />
            </label>
            {error && <div className="inline-warning">{error}</div>}
            <button
              className="button button-primary login-submit"
              disabled={busy || !username || !password}
            >
              {busy ? "Signing in…" : "Sign in"}
            </button>
            <div className="login-links">
              <button
                type="button"
                className="text-button"
                onClick={() => go("register")}
              >
                <UserPlus size={13} /> Request an account
              </button>
              <button
                type="button"
                className="text-button"
                onClick={() => go("reset")}
              >
                <KeyRound size={13} /> Forgot password
              </button>
            </div>
            <button
              type="button"
              className="text-button"
              onClick={() => go("token")}
            >
              Use administrator API token
            </button>
          </form>
        )}
        {mode === "token" && (
          <form className="form-body" onSubmit={submitToken}>
            <label>
              ASM API Token
              <input
                type="password"
                value={apiToken}
                onChange={(e) => setApiTokenDraft(e.target.value)}
                autoComplete="off"
                required
                autoFocus
              />
            </label>
            {error && <div className="inline-warning">{error}</div>}
            <button
              className="button button-primary login-submit"
              disabled={busy || !apiToken}
            >
              {busy ? "Verifying…" : "Continue as administrator"}
            </button>
            <button
              type="button"
              className="text-button"
              onClick={() => go("user")}
            >
              Back to user sign in
            </button>
          </form>
        )}
        {mode === "register" && (
          <form className="form-body" onSubmit={submitRegister}>
            <div className="form-grid">
              <label>
                Username
                <input
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  minLength={3}
                  maxLength={80}
                  pattern="[A-Za-z0-9_.\-]+"
                  autoComplete="username"
                  required
                  autoFocus
                />
              </label>
              <label>
                Full name
                <input
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  minLength={2}
                  required
                />
              </label>
            </div>
            <label>
              Email (optional)
              <input
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                autoComplete="email"
              />
            </label>
            <div className="form-grid">
              <label>
                Password
                <input
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  minLength={12}
                  autoComplete="new-password"
                  required
                />
              </label>
              <label>
                Confirm password
                <input
                  type="password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  minLength={12}
                  autoComplete="new-password"
                  required
                />
              </label>
            </div>
            <label>
              Requested role
              <select
                value={reqRole}
                onChange={(e) => setReqRole(e.target.value)}
              >
                <option value="viewer">Viewer — read-only</option>
                <option value="analyst">Analyst — scans & findings</option>
                <option value="network_operator">
                  Network Operator — network & scans
                </option>
              </select>
              <small>
                The administrator confirms the final role on approval.
              </small>
            </label>
            <label>
              Reason for access
              <textarea
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                minLength={5}
                maxLength={1000}
                rows={2}
                placeholder="Team, purpose, who can vouch for you"
                required
              />
            </label>
            {error && <div className="inline-warning">{error}</div>}
            <button
              className="button button-primary login-submit"
              disabled={busy || password.length < 12 || !reason}
            >
              {busy ? "Submitting…" : "Submit for approval"}
            </button>
            <button
              type="button"
              className="text-button"
              onClick={() => go("user")}
            >
              Back to sign in
            </button>
          </form>
        )}
        {mode === "reset" && (
          <form className="form-body" onSubmit={submitReset}>
            <label>
              Username
              <input
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                autoComplete="username"
                required
                autoFocus
              />
            </label>
            <div className="form-grid">
              <label>
                New password
                <input
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  minLength={12}
                  autoComplete="new-password"
                  required
                />
              </label>
              <label>
                Confirm password
                <input
                  type="password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  minLength={12}
                  autoComplete="new-password"
                  required
                />
              </label>
            </div>
            <label>
              Note to administrator (optional)
              <textarea
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                maxLength={1000}
                rows={2}
                placeholder="Why you need the reset"
              />
            </label>
            {error && <div className="inline-warning">{error}</div>}
            <div className="callout subtle-callout">
              <ShieldCheck size={15} />
              <span>
                Your current password keeps working until an administrator
                approves this request.
              </span>
            </div>
            <button
              className="button button-primary login-submit"
              disabled={busy || !username || password.length < 12}
            >
              {busy ? "Submitting…" : "Request reset"}
            </button>
            <button
              type="button"
              className="text-button"
              onClick={() => go("user")}
            >
              Back to sign in
            </button>
          </form>
        )}
        {status?.bootstrap_required &&
          mode !== "register" &&
          mode !== "reset" && (
            <div className="callout subtle-callout">
              <ShieldCheck size={15} />
              <span>
                No user accounts exist yet. Sign in with the configured
                administrator API token, then create named users under User &
                RBAC.
              </span>
            </div>
          )}
        <div className="login-footer">
          Session-based access · Role-based permissions · Passwords are stored
          as salted PBKDF2 hashes
        </div>
      </div>
    </div>
  );
}

function UsersPage({
  users,
  onRefresh,
  notify,
}: {
  users: any[];
  onRefresh: () => void;
  notify: (s: string, type?: "success" | "error") => void;
}) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState("viewer");
  const [busy, setBusy] = useState(false);
  const roles = [
    {
      value: "admin",
      label: "Administrator",
      description:
        "Full access, user management, scope approval and all assessments.",
    },
    {
      value: "network_operator",
      label: "Network Operator",
      description:
        "Use administrator-approved scopes, run Nmap, bounded traffic capture and credential assessments.",
    },
    {
      value: "analyst",
      label: "Analyst",
      description:
        "Read inventory, run ASM scans, synchronize threat intelligence and update findings.",
    },
    {
      value: "viewer",
      label: "Viewer",
      description: "Read-only access to dashboards, inventories and reports.",
    },
  ];
  const accessByRole: Record<string, string[]> = {
    admin: [
      "Dashboard & reports",
      "Run ASM scans",
      "Network scans & SNMP",
      "Approve network scopes",
      "Manage users & roles",
      "Manage schedules & findings",
    ],
    network_operator: [
      "Dashboard & reports",
      "Run ASM scans",
      "Network scans & SNMP",
      "Use approved scopes",
      "Manage schedules & findings",
    ],
    analyst: [
      "Dashboard & reports",
      "Run ASM scans",
      "Threat intelligence",
      "Update findings & incidents",
    ],
    viewer: ["Dashboard & reports", "View inventories & reports"],
  };
  const create = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      await api("/api/v1/auth/users", {
        method: "POST",
        body: JSON.stringify({ username, password, role }),
      });
      setUsername("");
      setPassword("");
      setRole("viewer");
      notify("User created");
      onRefresh();
    } catch (e: any) {
      notify(e.message, "error");
    } finally {
      setBusy(false);
    }
  };
  const update = async (user: any, patch: any) => {
    try {
      await api(`/api/v1/auth/users/${user.id}`, {
        method: "PATCH",
        body: JSON.stringify(patch),
      });
      notify(`Updated ${user.username}`);
      onRefresh();
    } catch (e: any) {
      notify(e.message, "error");
    }
  };
  const [requests, setRequests] = useState<any[]>([]);
  const [reqStatus, setReqStatus] = useState("pending");
  const [pendingCount, setPendingCount] = useState(0);
  const [decision, setDecision] = useState<any>(null);
  const [decisionRole, setDecisionRole] = useState("viewer");
  const [decisionNote, setDecisionNote] = useState("");
  const loadRequests = useCallback(
    async (s = reqStatus) => {
      try {
        const r = await api<any>(`/api/v1/auth/users/requests?status=${s}`);
        setRequests(r.items || []);
        setPendingCount(r.pending || 0);
      } catch (e: any) {
        notify(e.message, "error");
      }
    },
    [reqStatus, notify],
  );
  useEffect(() => {
    loadRequests();
  }, [loadRequests]);
  const openDecision = (req: any) => {
    setDecision(req);
    setDecisionRole(req.requested_role || "viewer");
    setDecisionNote("");
  };
  const act = async (verb: "approve" | "reject") => {
    if (!decision) return;
    try {
      const body: any = { note: decisionNote };
      if (verb === "approve" && decision.request_type === "register")
        body.role = decisionRole;
      const r = await api<any>(
        `/api/v1/auth/users/requests/${decision.id}/${verb}`,
        { method: "POST", body: JSON.stringify(body) },
      );
      notify(
        verb === "approve"
          ? decision.request_type === "register"
            ? `Account ${decision.username} created (${r.role})`
            : `Password reset applied for ${decision.username}`
          : `Request from ${decision.username} rejected`,
      );
      setDecision(null);
      loadRequests();
      onRefresh();
    } catch (e: any) {
      notify(e.message, "error");
    }
  };
  const reqRoles = [
    ["viewer", "Viewer"],
    ["analyst", "Analyst"],
    ["network_operator", "Network Operator"],
    ["admin", "Administrator"],
  ];
  return (
    <>
      <PageHeader
        title="User & RBAC"
        subtitle="Manage named accounts, role assignments and least-privilege access."
        right={
          pendingCount > 0 ? (
            <span className="pending-pill">
              <Inbox size={13} /> {pendingCount} awaiting approval
            </span>
          ) : undefined
        }
      />
      <section className="panel table-panel approval-panel">
        <div className="panel-heading">
          <div>
            <h3>
              <Inbox size={15} /> Account & Password Requests
            </h3>
            <p>
              Self-service registrations and password resets. Nothing takes
              effect until you approve it.
            </p>
          </div>
          <div className="approval-controls">
            <select
              className="filter-select"
              value={reqStatus}
              onChange={(e) => {
                setReqStatus(e.target.value);
                loadRequests(e.target.value);
              }}
            >
              <option value="pending">Pending</option>
              <option value="approved">Approved</option>
              <option value="rejected">Rejected</option>
              <option value="all">All</option>
            </select>
            <button
              className="button button-quiet button-sm"
              onClick={() => loadRequests()}
            >
              <RefreshCw size={13} /> Refresh
            </button>
          </div>
        </div>
        <DataTable
          rows={requests}
          columns={[
            {
              key: "request_type",
              label: "Type",
              render: (r: any) =>
                r.request_type === "register" ? (
                  <span className="req-type reg">
                    <UserPlus size={12} /> Registration
                  </span>
                ) : (
                  <span className="req-type reset">
                    <KeyRound size={12} /> Password reset
                  </span>
                ),
            },
            {
              key: "username",
              label: "User",
              render: (r: any) => (
                <div className="truncate-cell">
                  <strong>{r.username}</strong>
                  <small className="cell-sub">
                    {r.full_name ||
                      (r.user_exists
                        ? `existing · ${r.current_role || ""}`
                        : "new account")}
                    {r.email ? ` · ${r.email}` : ""}
                  </small>
                </div>
              ),
            },
            {
              key: "requested_role",
              label: "Role",
              render: (r: any) =>
                r.request_type === "register" ? (
                  <Badge value={r.requested_role} kind="status" />
                ) : (
                  <span className="muted-text">{r.current_role || "—"}</span>
                ),
            },
            {
              key: "reason",
              label: "Reason",
              render: (r: any) => (
                <span className="truncate-cell" title={r.reason}>
                  {r.reason || "—"}
                </span>
              ),
            },
            {
              key: "created_at",
              label: "Submitted",
              render: (r: any) => (
                <span className="muted-text">{timeAgo(r.created_at)}</span>
              ),
            },
            {
              key: "status",
              label: "Status",
              render: (r: any) =>
                r.status === "pending" ? (
                  <div className="approval-actions">
                    <button
                      className="button button-primary button-sm"
                      onClick={() => openDecision(r)}
                    >
                      <ThumbsUp size={13} /> Review
                    </button>
                  </div>
                ) : (
                  <Badge value={r.status} kind="status" />
                ),
            },
          ]}
          emptyTitle="No requests"
          emptyDetail={
            reqStatus === "pending"
              ? "There are no account or password requests waiting for approval."
              : "No requests match this filter."
          }
        />
      </section>
      {decision && (
        <Modal
          title={
            decision.request_type === "register"
              ? `Approve registration · ${decision.username}`
              : `Approve password reset · ${decision.username}`
          }
          subtitle={
            decision.request_type === "register"
              ? "A new account will be created with the role you choose."
              : "The user's password will be replaced and all their sessions signed out."
          }
          onClose={() => setDecision(null)}
        >
          <div className="form-body">
            <div className="req-detail">
              <div>
                <small>USERNAME</small>
                <strong>{decision.username}</strong>
              </div>
              {decision.full_name && (
                <div>
                  <small>FULL NAME</small>
                  <strong>{decision.full_name}</strong>
                </div>
              )}
              {decision.email && (
                <div>
                  <small>EMAIL</small>
                  <strong>{decision.email}</strong>
                </div>
              )}
              <div>
                <small>SUBMITTED</small>
                <strong>{dateShort(decision.created_at)}</strong>
              </div>
              <div>
                <small>FROM IP</small>
                <strong className="mono">{decision.client_ip || "—"}</strong>
              </div>
              {decision.request_type === "password_reset" && (
                <div>
                  <small>ACCOUNT</small>
                  <strong>
                    {decision.user_exists
                      ? `exists (${decision.current_role})`
                      : "no longer exists"}
                  </strong>
                </div>
              )}
            </div>
            {decision.reason && (
              <label>
                Reason given
                <textarea value={decision.reason} readOnly rows={2} />
              </label>
            )}
            {decision.request_type === "register" && (
              <label>
                Assign role
                <select
                  value={decisionRole}
                  onChange={(e) => setDecisionRole(e.target.value)}
                >
                  {reqRoles.map(([v, l]) => (
                    <option key={v} value={v}>
                      {l}
                    </option>
                  ))}
                </select>
                <small>
                  Grant the least privilege needed. Requested:{" "}
                  {displayType(decision.requested_role)}.
                </small>
              </label>
            )}
            <label>
              Review note (optional)
              <input
                value={decisionNote}
                onChange={(e) => setDecisionNote(e.target.value)}
                placeholder="Recorded in the audit log"
              />
            </label>
            <div className="modal-actions">
              <button
                className="button button-outline"
                onClick={() => act("reject")}
              >
                <ThumbsDown size={14} /> Reject
              </button>
              <button
                className="button button-primary"
                onClick={() => act("approve")}
              >
                <ThumbsUp size={14} />{" "}
                {decision.request_type === "register"
                  ? "Approve & create account"
                  : "Approve & reset password"}
              </button>
            </div>
          </div>
        </Modal>
      )}
      <div className="dashboard-grid two-col">
        <section className="panel">
          <div className="panel-heading">
            <div>
              <h3>Create User</h3>
              <p>Passwords require at least 12 characters.</p>
            </div>
          </div>
          <form className="form-body" onSubmit={create}>
            <label>
              Username
              <input
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                minLength={3}
                maxLength={80}
                required
              />
            </label>
            <label>
              Temporary password
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                minLength={12}
                required
              />
              <small>
                Password is hashed server-side and is never shown again.
              </small>
            </label>
            <label>
              Role
              <select value={role} onChange={(e) => setRole(e.target.value)}>
                {roles.map((r) => (
                  <option value={r.value} key={r.value}>
                    {r.label}
                  </option>
                ))}
              </select>
            </label>
            <button
              className="button button-primary"
              disabled={busy || username.length < 3 || password.length < 12}
            >
              <Plus size={14} /> Create user
            </button>
          </form>
        </section>
        <section className="panel">
          <div className="panel-heading">
            <div>
              <h3>Role Matrix</h3>
              <p>
                Permissions are enforced by the API, not only by the interface.
              </p>
            </div>
          </div>
          <div className="role-matrix">
            {roles.map((r) => (
              <div className="role-matrix-row" key={r.value}>
                <Badge value={r.value} kind="status" />
                <span>{r.description}</span>
              </div>
            ))}
          </div>
        </section>
      </div>
      <section className="panel table-panel">
        <div className="panel-heading">
          <div>
            <h3>Accounts & access checklist</h3>
            <p>
              {users.length} users · checked items are allowed by the assigned
              role
            </p>
          </div>
          <button className="button button-quiet button-sm" onClick={onRefresh}>
            <RefreshCw size={13} /> Refresh
          </button>
        </div>
        <DataTable
          rows={users}
          columns={[
            {
              key: "username",
              label: "Username",
              render: (r) => <strong>{r.username}</strong>,
            },
            {
              key: "role",
              label: "Role",
              render: (r) => (
                <select
                  className="table-select"
                  value={r.role}
                  onChange={(e) => update(r, { role: e.target.value })}
                >
                  {roles.map((x) => (
                    <option value={x.value} key={x.value}>
                      {x.label}
                    </option>
                  ))}
                </select>
              ),
            },
            {
              key: "access",
              label: "Access checklist",
              render: (r) => (
                <div className="user-access-checklist">
                  {(accessByRole[r.role] || []).map((item) => (
                    <span key={item}>
                      <Check size={11} />
                      {item}
                    </span>
                  ))}
                </div>
              ),
            },
            {
              key: "active",
              label: "Account",
              render: (r) => (
                <button
                  className={cn(
                    "button button-sm",
                    r.active ? "button-outline" : "button-quiet",
                  )}
                  onClick={() => update(r, { active: !r.active })}
                >
                  {r.active ? "Active · Disable" : "Disabled · Enable"}
                </button>
              ),
            },
            {
              key: "created_at",
              label: "Created",
              render: (r) => dateShort(r.created_at),
            },
          ]}
          emptyTitle="No user accounts"
          emptyDetail="Use the administrator API token to create the first named account."
        />
      </section>
    </>
  );
}

function NetworkPage({
  scopes,
  assessments,
  inventory,
  credentials,
  captures,
  snapshots,
  role,
  onRefresh,
  notify,
}: {
  scopes: any[];
  assessments: any[];
  inventory: any[];
  credentials: any[];
  captures: any[];
  snapshots: any[];
  role: string;
  onRefresh: () => void;
  notify: (s: string, type?: "success" | "error") => void;
}) {
  const [tab, setTab] = useState("Overview");
  const [cidr, setCidr] = useState("");
  const [scopeTargetsText, setScopeTargetsText] = useState("");
  const [scopeDescription, setScopeDescription] = useState("");
  const [authorizationReference, setAuthorizationReference] = useState("");
  const [scopeConfirmed, setScopeConfirmed] = useState(false);
  const [scopeVisibility, setScopeVisibility] = useState<"public" | "private">(
    "private",
  );
  const [scopeRequests, setScopeRequests] = useState<any[]>([]);
  const [scopeDelete, setScopeDelete] = useState<any | null>(null);
  const [scopeDeleteBusy, setScopeDeleteBusy] = useState(false);
  const [selectedSnapshot, setSelectedSnapshot] = useState<any | null>(null);
  const [scopeId, setScopeId] = useState("");
  const [target, setTarget] = useState("");
  const [networkConfirmed, setNetworkConfirmed] = useState(false);
  const [snmpPublicCheck, setSnmpPublicCheck] = useState(false);
  const [captureTarget, setCaptureTarget] = useState("");
  const [captureDuration, setCaptureDuration] = useState("1800");
  const [historyAction, setHistoryAction] = useState<{
    kind: "cancel" | "delete";
    row: any;
  } | null>(null);
  const [historyActionBusy, setHistoryActionBusy] = useState(false);
  const confirmNetworkHistoryAction = async () => {
    if (!historyAction) return;
    const { kind, row } = historyAction;
    setHistoryActionBusy(true);
    try {
      const path =
        kind === "cancel"
          ? `/api/v1/network/assessments/${row.id}/cancel`
          : `/api/v1/network/assessments/${row.id}`;
      await api(path, { method: kind === "cancel" ? "POST" : "DELETE" });
      notify(
        kind === "cancel"
          ? `Network scan #${row.id} cancelled`
          : `Network scan #${row.id} history deleted`,
      );
      setHistoryAction(null);
      onRefresh();
    } catch (e: any) {
      notify(e.message, "error");
    } finally {
      setHistoryActionBusy(false);
    }
  };
  const [captureConfirmed, setCaptureConfirmed] = useState(false);
  const [credentialTarget, setCredentialTarget] = useState("");
  const [protocol, setProtocol] = useState("ssh");
  const [port, setPort] = useState("22");
  const [timeout, setTimeoutValue] = useState("10");
  const [delay, setDelay] = useState("5");
  const [maxAttempts, setMaxAttempts] = useState("1");
  const [usernames, setUsernames] = useState("admin");
  const [passwords, setPasswords] = useState("");
  const [credentialConfirmed, setCredentialConfirmed] = useState(false);
  const [credentialReference, setCredentialReference] = useState("");
  const [busy, setBusy] = useState(false);
  const activeScope = scopes.find((s) => String(s.id) === scopeId) || scopes[0];
  const uniqueLines = (value: string) => [
    ...new Set(
      value
        .split(/\r?\n/)
        .map((x) => x.trim())
        .filter(Boolean),
    ),
  ];
  const userCount = uniqueLines(usernames).length;
  const passCount = uniqueLines(passwords).length;
  const canAdminNetwork = ["admin", "network_operator"].includes(role);
  const canApproveScope = role === "admin";
  const canCredential = ["admin", "network_operator"].includes(role);
  const [scopeRequestError, setScopeRequestError] = useState("");
  const loadScopeRequests = async (quiet = false) => {
    try {
      setScopeRequests(await api<any[]>("/api/v1/network/scope-requests"));
      setScopeRequestError("");
    } catch (e: any) {
      setScopeRequestError(e.message || "Could not load scope requests");
      if (!quiet) notify(e.message || "Could not load scope requests", "error");
    }
  };
  useEffect(() => {
    void loadScopeRequests(true);
    const timer = window.setInterval(
      () => {
        void loadScopeRequests(true);
      },
      canApproveScope ? 5000 : 30000,
    );
    return () => window.clearInterval(timer);
  }, [role]);
  useEffect(() => {
    if (!scopeId && scopes.length) {
      setScopeId(String(scopes[0].id));
      setTarget(
        (scopes[0].targets || []).length
          ? scopes[0].targets.map((x: any) => x.ip).join(",")
          : scopes[0].cidr || "",
      );
      setCredentialTarget("");
      setCredentialReference(scopes[0].authorization_reference || "");
    }
  }, [scopes, scopeId]);
  useEffect(() => {
    const running = [...assessments, ...credentials].some((x) =>
      ["queued", "running"].includes(x.status),
    );
    if (!running) return;
    const t = window.setInterval(onRefresh, 2500);
    return () => clearInterval(t);
  }, [assessments, credentials, onRefresh]);
  const addScope = async (e: FormEvent) => {
    e.preventDefault();
    const parsedTargets = scopeTargetsText
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean)
      .map((line) => {
        const [ip, ...desc] = line.split(/[|,]/);
        return { ip: ip.trim(), description: desc.join(",").trim() };
      });
    // Match backend behavior: duplicate IP entries are collapsed before save.
    const targetMap = new Map<string, { ip: string; description: string }>();
    for (const target of parsedTargets)
      targetMap.set(target.ip.toLowerCase(), target);
    const targets = [...targetMap.values()];
    if (targets.length > 65536) {
      notify(
        `Daftar target scope mendukung maksimal 65.536 IP unik. CIDR scope dapat mencakup jaringan yang lebih besar.`,
        "error",
      );
      return;
    }
    setBusy(true);
    try {
      await api(
        role === "admin"
          ? "/api/v1/network/scopes"
          : "/api/v1/network/scope-requests",
        {
          method: "POST",
          body: JSON.stringify({
            cidr,
            targets,
            description: scopeDescription,
            authorization_reference: authorizationReference,
            authorized: scopeConfirmed,
            visibility: scopeVisibility,
          }),
        },
      );
      setScopeConfirmed(false);
      setScopeTargetsText("");
      notify(
        role === "admin"
          ? "Network scope added"
          : "Scope request sent to administrator",
      );
      void loadScopeRequests(true);
      onRefresh();
    } catch (e: any) {
      notify(e.message, "error");
    } finally {
      setBusy(false);
    }
  };
  const reviewScopeRequest = async (
    id: number,
    decision: "approve" | "reject",
  ) => {
    try {
      await api(`/api/v1/network/scope-requests/${id}/${decision}`, {
        method: "POST",
      });
      notify(`Scope request ${decision}d`);
      void loadScopeRequests(true);
      onRefresh();
    } catch (e: any) {
      notify(e.message, "error");
    }
  };
  const deleteScope = async () => {
    if (!scopeDelete) return;
    setScopeDeleteBusy(true);
    try {
      await api(`/api/v1/network/scopes/${scopeDelete.id}`, {
        method: "DELETE",
      });
      notify(
        `Scope ${scopeDelete.description || scopeDelete.cidr || `#${scopeDelete.id}`} deleted`,
      );
      setScopeDelete(null);
      if (String(scopeDelete.id) === scopeId) setScopeId("");
      onRefresh();
    } catch (e: any) {
      notify(e.message, "error");
    } finally {
      setScopeDeleteBusy(false);
    }
  };
  const runNetwork = async (e: FormEvent) => {
    e.preventDefault();
    if (!activeScope) return;
    setBusy(true);
    try {
      await api("/api/v1/network/assessments", {
        method: "POST",
        body: JSON.stringify({
          scope_id: Number(scopeId || activeScope.id),
          target:
            target ||
            ((activeScope.targets || []).length
              ? activeScope.targets.map((x: any) => x.ip).join(",")
              : activeScope.cidr),
          authorized: networkConfirmed,
          snmp_public_check: snmpPublicCheck,
        }),
      });
      setNetworkConfirmed(false);
      setSnmpPublicCheck(false);
      notify("Network assessment queued");
      setTab("History");
      onRefresh();
    } catch (e: any) {
      notify(e.message, "error");
    } finally {
      setBusy(false);
    }
  };
  const runCapture = async (e: FormEvent) => {
    e.preventDefault();
    if (!activeScope) return;
    setBusy(true);
    try {
      await api("/api/v1/network/traffic-captures", {
        method: "POST",
        body: JSON.stringify({
          scope_id: Number(scopeId || activeScope.id),
          target:
            captureTarget ||
            activeScope.cidr ||
            (activeScope.targets || [])[0]?.ip,
          duration_seconds: Number(captureDuration),
          authorized: captureConfirmed,
        }),
      });
      setCaptureConfirmed(false);
      notify(
        "Traffic capture queued for up to 30 minutes with full packet capture.",
      );
      onRefresh();
    } catch (e: any) {
      notify(e.message, "error");
    } finally {
      setBusy(false);
    }
  };
  const runCredential = async (e: FormEvent) => {
    e.preventDefault();
    if (!activeScope) return;
    const users = uniqueLines(usernames),
      passes = uniqueLines(passwords);
    if (users.length !== passes.length) {
      notify(
        "Username and password lists must have equal line counts. Each line is one approved pair; mass Cartesian spraying is disabled.",
        "error",
      );
      return;
    }
    if (!users.length || users.length > 5) {
      notify("Enter between 1 and 5 approved test-account pairs.", "error");
      return;
    }
    setBusy(true);
    try {
      await api("/api/v1/network/credential-assessments", {
        method: "POST",
        body: JSON.stringify({
          scope_id: Number(scopeId || activeScope.id),
          target: credentialTarget,
          protocol,
          port: Number(port),
          timeout_seconds: Number(timeout),
          delay_seconds: Number(delay),
          max_attempts: Number(maxAttempts),
          usernames: users.join("\n"),
          passwords: passes.join("\n"),
          authorized: credentialConfirmed,
          authorization_reference: credentialReference,
        }),
      });
      setPasswords("");
      setCredentialConfirmed(false);
      notify(
        "Credential assessment queued. Secret values are not stored in the database or report.",
      );
      setTab("Credential Security Assessment");
      onRefresh();
    } catch (e: any) {
      notify(e.message, "error");
    } finally {
      setBusy(false);
    }
  };
  const statusBadge = (value: string) => <Badge value={value} kind="status" />;
  const downloadCapture = async (row: any) => {
    try {
      const token = getApiToken();
      const response = await fetch(
        `/api/v1/network/traffic-captures/${row.id}/download`,
        { headers: token ? { "X-ASM-Token": token } : {} },
      );
      if (!response.ok)
        throw new Error(
          (await response.text()).slice(0, 300) || "Capture download failed",
        );
      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `adr-network-capture-${row.id}.pcap`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
    } catch (e: any) {
      notify(e.message || "Could not download PCAP", "error");
    }
  };
  const flatServices = inventory.flatMap((d) =>
    (d.services || []).map((s: any) => ({
      ...s,
      ip_address: d.ip_address,
      hostname: d.hostname,
      vendor: d.vendor,
      os_name: d.os_name,
    })),
  );
  const exportNetworkReport = async () => {
    if (!activeScope) {
      notify("Select a network scope first", "error");
      return;
    }
    try {
      const report = await api<any>(
        `/api/v1/network/scopes/${activeScope.id}/report`,
      );
      const inventoryRows = report.inventory.flatMap((d: any) =>
        d.services.map((x: any) => ({
          ip: d.ip_address,
          description: d.description,
          hostname: d.hostname,
          vendor: d.vendor,
          port: `${x.port}/${x.protocol}`,
          service: x.service_name,
          product: [x.product, x.version].filter(Boolean).join(" "),
        })),
      );
      const vendorRows = report.assessments.flatMap((a: any) =>
        (a.summary.vendor_audit_per_ip || []).map((x: any) => ({
          assessment: a.id,
          ip: x.ip_address,
          hostname: x.hostname,
          vendor: x.vendor,
          status: x.status,
          observations:
            (x.observations || [])
              .map((o: any) => `${o.severity || "info"}: ${o.title}`)
              .join("; ") || "No vendor-specific observation",
          recommendations:
            (x.observations || [])
              .map((o: any) => o.recommendation)
              .filter(Boolean)
              .join("; ") || "—",
          services: (x.services || [])
            .map(
              (v: any) =>
                `${v.port}/${v.protocol} ${v.product || v.service_name} ${v.version || ""}`,
            )
            .join("; "),
        })),
      );
      const snmpRows = report.assessments.flatMap((a: any) =>
        (a.summary.snmp_audit?.per_ip_results || []).map((x: any) => ({
          assessment: a.id,
          ip: x.ip_address,
          protocol: x.protocol || "SNMPv2c",
          community: `${x.community || "public"}${x.accepted || x.status === "accepted" ? " (accepted)" : ""}`,
          status: x.status,
          result: [
            x.title,
            x.sys_descr,
            x.routeros_version ? `RouterOS ${x.routeros_version}` : "",
          ]
            .filter(Boolean)
            .join(" — "),
        })),
      );
      const snapRows = report.snapshots.map((x: any) => ({
        id: `NET-${String(x.id).padStart(5, "0")}`,
        assessment: x.assessment_id,
        captured: x.created_at,
        hosts: x.summary.hosts_up || 0,
        services: x.summary.open_services || 0,
      }));
      const targetRows = (report.scope.targets || []).map((x: any) => ({
        ip: x.ip,
        description: x.description || "",
      }));
      const esc = (v: any) =>
        String(v ?? "—").replace(
          /[&<>"']/g,
          (c) =>
            ({
              "&": "&amp;",
              "<": "&lt;",
              ">": "&gt;",
              '"': "&quot;",
              "'": "&#39;",
            })[c]!,
        );
      const services = report.inventory.reduce(
        (n: number, d: any) => n + d.services.length,
        0,
      );
      openPrintReport(
        "Network Security Assessment",
        `Authorized scope ${report.scope.description || report.scope.cidr || "IP scope"} · ${report.scope.authorization_reference || "authorization reference not recorded"}`,
        [
          ["Devices", report.inventory.length],
          ["Open services", services],
          ["Assessments", report.assessments.length],
          ["Snapshots", report.snapshots.length],
        ],
        [
          {
            heading: "Scope & Method",
            html: `<p>Assessment evidence is point-in-time and limited to the configured authorized targets and scanner visibility. Vendor observations are based on service fingerprints. SNMP checks are read-only and limited to the configured probe.</p>`,
          },
          {
            heading: "Authorized IP Scope",
            html: htmlTable(targetRows, [
              ["IP address", (r) => esc(r.ip)],
              ["Description", (r) => esc(r.description)],
            ]),
          },
          {
            heading: "Network Device & Service Inventory",
            html: htmlTable(inventoryRows, [
              ["IP", (r) => esc(r.ip)],
              ["Description", (r) => esc(r.description)],
              ["Hostname", (r) => esc(r.hostname)],
              ["Vendor", (r) => esc(r.vendor)],
              ["Port", (r) => esc(r.port)],
              ["Service", (r) => esc(r.service)],
              ["Product / version", (r) => esc(r.product)],
            ]),
          },
          {
            heading: "Vendor Security Audit — Per IP",
            html: htmlTable(vendorRows, [
              ["Assessment", (r) => esc(r.assessment)],
              ["IP", (r) => esc(r.ip)],
              ["Hostname", (r) => esc(r.hostname)],
              ["Vendor", (r) => esc(r.vendor)],
              ["Status", (r) => esc(r.status)],
              ["Observations", (r) => esc(r.observations)],
              ["Recommendations", (r) => esc(r.recommendations)],
              ["Observed services", (r) => esc(r.services)],
            ]),
          },
          {
            heading: "SNMP Security Audit — Per IP",
            html: htmlTable(snmpRows, [
              ["Assessment", (r) => esc(r.assessment)],
              ["IP", (r) => esc(r.ip)],
              ["Protocol", (r) => esc(r.protocol)],
              ["Community", (r) => esc(r.community)],
              ["Status", (r) => esc(r.status)],
              ["Result", (r) => esc(r.result)],
            ]),
          },
          {
            heading: "Assessment Snapshot History",
            html: htmlTable(snapRows, [
              ["Snapshot", (r) => esc(r.id)],
              ["Assessment", (r) => esc(r.assessment)],
              ["Captured", (r) => esc(r.captured)],
              ["Hosts up", (r) => esc(r.hosts)],
              ["Open services", (r) => esc(r.services)],
            ]),
          },
        ],
      );
    } catch (e: any) {
      notify(e.message || "Network report export failed", "error");
    }
  };

  // Per-section exports.
  const scopeRows = scopes.flatMap((s) =>
    (s.targets || []).length
      ? s.targets.map((t: any) => ({
          scope: s.description || s.cidr || `Scope #${s.id}`,
          cidr: s.cidr || "",
          ip: t.ip,
          description: t.description || "",
          authorization_reference: s.authorization_reference,
          approved_by: s.approved_by,
          status: s.status,
        }))
      : [
          {
            scope: s.description || s.cidr || `Scope #${s.id}`,
            cidr: s.cidr || "",
            ip: s.cidr || "",
            description: s.description || "",
            authorization_reference: s.authorization_reference,
            approved_by: s.approved_by,
            status: s.status,
          },
        ],
  );
  const exportScopesCsv = () =>
    downloadBlob(
      `adr-network-scopes-${new Date().toISOString().slice(0, 10)}.csv`,
      toCsv(scopeRows, [
        { key: "scope", label: "Scope" },
        { key: "cidr", label: "CIDR" },
        { key: "ip", label: "IP / Target" },
        { key: "description", label: "Description" },
        { key: "authorization_reference", label: "Authorization" },
        { key: "approved_by", label: "Approved by" },
        { key: "status", label: "Status" },
      ]),
      "text/csv",
    );
  const exportScopesPdf = () =>
    openPrintReport(
      "Network — Authorized Scopes",
      `${scopes.length} scopes · ${scopeRows.length} targets · exported ${new Date().toLocaleString()}`,
      [
        [
          "Authorized scopes",
          scopes.filter((s) => s.status === "authorized").length,
        ],
        ["Total scopes", scopes.length],
        ["IP targets", scopeRows.length],
      ],
      [
        {
          heading: "Authorized network scopes",
          html: htmlTable(scopeRows, [
            ["Scope", (r) => esc(r.scope)],
            ["CIDR", (r) => esc(r.cidr || "—")],
            ["IP / Target", (r) => esc(r.ip)],
            ["Description", (r) => esc(r.description)],
            ["Authorization", (r) => esc(r.authorization_reference)],
            ["Approved by", (r) => esc(r.approved_by)],
            ["Status", (r) => esc(displayType(r.status))],
          ]),
        },
      ],
    );
  const credRows = credentials.map((c: any) => ({
    id: c.id,
    target: c.target,
    service: `${(c.protocol || "").toUpperCase()}:${c.port}`,
    status: c.status,
    accounts_tested: c.accounts_tested,
    successful: c.successful,
    risk_level: c.risk_level || "pending",
    accounts: (c.results || [])
      .map((x: any) => `${x.username}: ${x.status}`)
      .join(" · "),
    created_at: c.created_at,
  }));
  const exportCredentialsCsv = () =>
    downloadBlob(
      `adr-credential-assessments-${new Date().toISOString().slice(0, 10)}.csv`,
      toCsv(credRows, [
        { key: "id", label: "ID" },
        { key: "target", label: "Target" },
        { key: "service", label: "Service" },
        { key: "status", label: "Status" },
        { key: "accounts_tested", label: "Accounts tested" },
        { key: "successful", label: "Successful" },
        { key: "risk_level", label: "Risk" },
        { key: "accounts", label: "Approved accounts (no passwords)" },
      ]),
      "text/csv",
    );
  const exportCredentialsPdf = () =>
    openPrintReport(
      "Network — Credential Security Assessment",
      `${credentials.length} assessments · exported ${new Date().toLocaleString()} · password values are never exported`,
      [
        ["Assessments", credentials.length],
        [
          "With successful login",
          credentials.filter((c: any) => c.successful).length,
        ],
      ],
      [
        {
          heading: "Credential assessment results",
          html: htmlTable(credRows, [
            ["ID", (r) => esc("#" + r.id)],
            ["Target", (r) => esc(r.target)],
            ["Service", (r) => esc(r.service)],
            ["Status", (r) => esc(displayType(r.status))],
            ["Accounts tested", (r) => esc(r.accounts_tested)],
            ["Successful", (r) => esc(r.successful)],
            ["Risk", (r) => sevPill(r.risk_level)],
            ["Approved accounts", (r) => esc(r.accounts || "—")],
          ]),
        },
      ],
    );
  const exportBtns = (csv: () => void, pdf: () => void, disabled = false) => (
    <div className="export-group">
      <span>Export</span>
      <button
        className="button button-quiet button-sm"
        disabled={disabled}
        onClick={csv}
      >
        <FileSpreadsheet size={13} /> CSV
      </button>
      <button
        className="button button-quiet button-sm"
        disabled={disabled}
        onClick={pdf}
      >
        <FileText size={13} /> PDF
      </button>
    </div>
  );
  return (
    <>
      <PageHeader
        title="Network ASM"
        subtitle="Authorized network discovery, device identification, service enumeration and credential security assessment."
        right={
          <button className="button button-quiet" onClick={onRefresh}>
            <RefreshCw size={14} /> Refresh
          </button>
        }
      />
      <div className="tabs">
        {[
          "Overview",
          "Scopes",
          "Inventory",
          "Vendor Audit",
          "SNMP Audit",
          "Threat Hunt",
          "Snapshots",
          "Drift",
          "History",
          "Credential Security Assessment",
        ].map((t) => (
          <button
            className={tab === t ? "selected" : ""}
            key={t}
            onClick={() => setTab(t)}
          >
            {t}
          </button>
        ))}
      </div>
      {tab === "Overview" && (
        <>
          <div className="stats-grid">
            <StatCard
              label="Authorized Scopes"
              value={scopes.filter((s) => s.status === "authorized").length}
              note="Approved CIDR entries"
              icon={ShieldCheck}
              tone="muted"
            />
            <StatCard
              label="Network Devices"
              value={inventory.length}
              note="Discovered hosts"
              icon={Server}
            />
            <StatCard
              label="Open Services"
              value={flatServices.length}
              note="Version observations"
              icon={Network}
              tone="muted"
            />
            <StatCard
              label="Credential Assessments"
              value={credentials.length}
              note="Bounded approved-account tests"
              icon={LockKeyhole}
              tone="muted"
            />
          </div>
          <div className="dashboard-grid two-col">
            <section className="panel">
              <div className="panel-heading">
                <h3>Network Discovery</h3>
              </div>
              {canAdminNetwork ? (
                <form className="form-body" onSubmit={runNetwork}>
                  <label>
                    Authorized network scope
                    <select
                      value={scopeId}
                      onChange={(e) => {
                        setScopeId(e.target.value);
                        const s = scopes.find(
                          (x) => String(x.id) === e.target.value,
                        );
                        setTarget(
                          (s?.targets || []).length
                            ? s.targets.map((x: any) => x.ip).join(",")
                            : s?.cidr || "",
                        );
                      }}
                    >
                      <option value="">Select scope</option>
                      {scopes
                        .filter((s) => s.status === "authorized")
                        .map((s) => (
                          <option value={s.id} key={s.id}>
                            {s.cidr || `${(s.targets || []).length} IP targets`}{" "}
                            · {s.authorization_reference}
                          </option>
                        ))}
                    </select>
                  </label>
                  <label>
                    Target IP / CIDR
                    <input
                      value={target}
                      onChange={(e) => setTarget(e.target.value)}
                      placeholder={activeScope?.cidr || "Authorized IP or CIDR"}
                    />
                    <small>
                      Must be a subnet or address inside the selected scope.
                      Maximum 256 addresses per job.
                    </small>
                  </label>
                  <label className="checkbox-row">
                    <input
                      type="checkbox"
                      checked={networkConfirmed}
                      onChange={(e) => setNetworkConfirmed(e.target.checked)}
                    />{" "}
                    I confirm this is an authorized network assessment.
                  </label>
                  <label className="checkbox-row">
                    <input
                      type="checkbox"
                      checked={snmpPublicCheck}
                      onChange={(e) => setSnmpPublicCheck(e.target.checked)}
                    />{" "}
                    Also perform a read-only SNMPv2c check for the default{" "}
                    <code>public</code> community against every Nmap-up host in
                    this authorized target. There is no separate 64-host SNMP
                    cap; the overall assessment target remains limited to 256
                    addresses.
                  </label>
                  <button
                    className="button button-primary"
                    disabled={busy || !activeScope || !networkConfirmed}
                  >
                    Run Nmap Service Enumeration
                  </button>
                </form>
              ) : (
                <EmptyState
                  title="Insufficient role"
                  detail="Network Operator or Administrator role is required to launch scans."
                />
              )}
            </section>
            <section className="panel">
              <div className="panel-heading">
                <h3>Network Workflow</h3>
              </div>
              <div className="network-flow">
                {[
                  "Network Discovery",
                  "Device Identification",
                  "Service Enumeration",
                  "SNMP Security Audit",
                  "Credential Security Assessment",
                  "Vendor Security Audit",
                  "Risk Assessment & Reporting",
                ].map((x, i) => (
                  <div className="network-flow-step" key={x}>
                    <span>{String(i + 1).padStart(2, "0")}</span>
                    <strong>{x}</strong>
                    {i < 6 && <ChevronDown size={13} />}
                  </div>
                ))}
              </div>
              <div className="callout warning-callout">
                <AlertTriangle size={14} />
                <span>
                  Scans run only inside approved CIDR scopes or explicitly
                  listed IP targets. Network ASM uses{" "}
                  <code>-sV -v -p- --open</code> to scan TCP ports 1–65535 and
                  report open ports only.
                </span>
              </div>
            </section>
          </div>
        </>
      )}
      {tab === "Scopes" && (
        <>
          <div className="dashboard-grid two-col">
            <section className="panel">
              <div className="panel-heading">
                <h3>
                  {canApproveScope
                    ? "Create Network Scope"
                    : "Request Network Scope"}
                </h3>
                <p>
                  {canApproveScope
                    ? "Create an authorized scope and choose who can use it."
                    : "Submit a scope request for administrator review. Approved public scopes are available to all users."}
                </p>
              </div>
              <form className="form-body" onSubmit={addScope}>
                <label>
                  Network / CIDR (optional)
                  <input
                    value={cidr}
                    onChange={(e) => setCidr(e.target.value)}
                    placeholder="10.10.0.0/24 — leave blank for IP list only"
                  />
                </label>
                <label>
                  Individual IP list{" "}
                  <small>One entry per line: IP address | Description</small>
                  <textarea
                    rows={6}
                    value={scopeTargetsText}
                    onChange={(e) => setScopeTargetsText(e.target.value)}
                    placeholder={
                      "192.168.10.1 | Core Router\n192.168.10.10 | Primary Firewall\n192.168.10.20 | Distribution Switch"
                    }
                  />
                </label>
                <label>
                  Scope description
                  <input
                    value={scopeDescription}
                    onChange={(e) => setScopeDescription(e.target.value)}
                    placeholder="Jakarta HQ infrastructure"
                  />
                </label>
                <label>
                  Authorization Reference
                  <input
                    value={authorizationReference}
                    onChange={(e) => setAuthorizationReference(e.target.value)}
                    placeholder="CHG-2026-001 / written approval"
                    required
                  />
                </label>
                {canApproveScope && (
                  <label className="checkbox-row">
                    <input
                      type="checkbox"
                      checked={scopeVisibility === "public"}
                      onChange={(e) =>
                        setScopeVisibility(
                          e.target.checked ? "public" : "private",
                        )
                      }
                    />{" "}
                    Public scope — available to all user levels. Unchecked
                    scopes stay private to this administrator.
                  </label>
                )}
                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    checked={scopeConfirmed}
                    onChange={(e) => setScopeConfirmed(e.target.checked)}
                  />{" "}
                  I own these assets or have written authorization to assess
                  them.
                </label>
                <button
                  className="button button-primary"
                  disabled={
                    busy ||
                    !scopeConfirmed ||
                    authorizationReference.trim().length < 3 ||
                    (!cidr.trim() && !scopeTargetsText.trim())
                  }
                >
                  {canApproveScope ? "Create Scope" : "Submit Request"}
                </button>
              </form>
            </section>
            <section className="panel table-panel">
              <div className="panel-heading">
                <div>
                  <h3>
                    {canApproveScope
                      ? "Network Scopes"
                      : "Available Network Scopes"}
                  </h3>
                  <p>
                    {scopes.length} scopes · {scopeRows.length} targets
                  </p>
                </div>
                {exportBtns(exportScopesCsv, exportScopesPdf, !scopes.length)}
              </div>
              <DataTable
                rows={scopes}
                columns={[
                  {
                    key: "cidr",
                    label: "CIDR / IP Targets",
                    render: (r) => (
                      <div>
                        <strong className="mono">
                          {r.cidr ||
                            `${(r.targets || []).length} individual IPs`}
                        </strong>
                        {r.description && (
                          <small className="muted-text">{r.description}</small>
                        )}
                        {(r.targets || []).map((x: any) => (
                          <small key={x.ip} className="muted-text mono">
                            {x.ip} — {x.description}
                          </small>
                        ))}
                      </div>
                    ),
                  },
                  {
                    key: "visibility",
                    label: "Visibility",
                    render: (r) => displayType(r.visibility || "private"),
                  },
                  { key: "authorization_reference", label: "Authorization" },
                  { key: "approved_by", label: "Approved By" },
                  {
                    key: "status",
                    label: "Status",
                    render: (r) => statusBadge(r.status),
                  },
                  ...(canApproveScope
                    ? [
                        {
                          key: "actions",
                          label: "Actions",
                          render: (r: any) => (
                            <button
                              className="button button-danger button-sm"
                              onClick={(e: any) => {
                                e.stopPropagation();
                                setScopeDelete(r);
                              }}
                            >
                              <Trash2 size={12} /> Delete
                            </button>
                          ),
                        },
                      ]
                    : []),
                ]}
                emptyTitle="No network scopes"
                emptyDetail="No public or personally owned scopes are available."
              />
            </section>
          </div>
          <section className="panel table-panel">
            <div className="panel-heading">
              <div>
                <h3>
                  {canApproveScope ? "Scope Requests" : "My Scope Requests"}
                </h3>
                <p>
                  {canApproveScope
                    ? "Review requests submitted by all user levels."
                    : "Track administrator decisions on your requests."}
                </p>
              </div>
              <div className="report-actions">
                <span className="panel-total">
                  {scopeRequests.filter((x) => x.status === "pending").length}{" "}
                  PENDING
                </span>
                <button
                  className="button button-quiet button-sm"
                  onClick={() => void loadScopeRequests()}
                >
                  <RefreshCw size={13} /> Refresh
                </button>
              </div>
            </div>
            {scopeRequestError && (
              <p className="form-note" style={{ color: "var(--red)" }}>
                Could not refresh scope requests: {scopeRequestError}
              </p>
            )}
            <DataTable
              rows={scopeRequests}
              columns={[
                { key: "requested_by", label: "Requested By" },
                {
                  key: "cidr",
                  label: "CIDR / Targets",
                  render: (r) => (
                    <span className="mono">
                      {r.cidr || `${(r.targets || []).length} individual IPs`}
                    </span>
                  ),
                },
                { key: "description", label: "Description" },
                { key: "authorization_reference", label: "Authorization" },
                {
                  key: "created_at",
                  label: "Submitted",
                  render: (r) => dateShort(r.created_at),
                },
                {
                  key: "status",
                  label: "Status",
                  render: (r) => statusBadge(r.status),
                },
                {
                  key: "actions",
                  label: "Review",
                  render: (r) =>
                    canApproveScope && r.status === "pending" ? (
                      <div className="table-actions">
                        <button
                          className="button button-primary button-sm"
                          onClick={() => reviewScopeRequest(r.id, "approve")}
                        >
                          <Check size={12} /> Approve
                        </button>
                        <button
                          className="button button-outline button-sm"
                          onClick={() => reviewScopeRequest(r.id, "reject")}
                        >
                          <X size={12} /> Reject
                        </button>
                      </div>
                    ) : (
                      r.reviewed_by || "—"
                    ),
                },
              ]}
              emptyTitle="No scope requests"
              emptyDetail="New user requests will appear here."
            />
          </section>
        </>
      )}
      {tab === "Inventory" && (
        <NetworkInventory
          inventory={inventory}
          assessments={assessments}
          scopes={scopes}
        />
      )}
      {tab === "Vendor Audit" && (
        <VendorAudit
          assessments={assessments}
          scopes={scopes}
          onExport={exportNetworkReport}
        />
      )}
      {tab === "SNMP Audit" && (
        <SnmpAudit
          scopes={scopes}
          inventory={inventory}
          role={role}
          notify={notify}
          onRefresh={onRefresh}
        />
      )}
      {tab === "Threat Hunt" && (
        <NetworkThreatHunt scopes={scopes} role={role} notify={notify} />
      )}
      {tab === "Drift" && <NetworkDrift scopes={scopes} />}
      {tab === "Snapshots" && (
        <>
          <SnapshotCompare snapshots={snapshots} scopes={scopes} />
          <section className="panel table-panel">
            <div className="panel-heading">
              <div>
                <h3>Network Assessment Snapshots</h3>
                <p>
                  Click a snapshot row to inspect its new and resolved devices
                  and services.
                </p>
              </div>
              <span className="panel-total">{snapshots.length} SNAPSHOTS</span>
            </div>
            <DataTable
              rows={snapshots}
              onRowClick={setSelectedSnapshot}
              columns={[
                {
                  key: "id",
                  label: "Snapshot",
                  render: (r) => (
                    <strong className="mono">
                      NET-{String(r.id).padStart(5, "0")}
                    </strong>
                  ),
                },
                {
                  key: "scope_id",
                  label: "Scope",
                  render: (r) =>
                    scopes.find((s: any) => s.id === r.scope_id)?.description ||
                    scopes.find((s: any) => s.id === r.scope_id)?.cidr ||
                    `Scope #${r.scope_id}`,
                },
                {
                  key: "assessment_id",
                  label: "Assessment",
                  render: (r) => `#${r.assessment_id}`,
                },
                {
                  key: "summary",
                  label: "Inventory",
                  render: (r) =>
                    `${r.summary?.hosts_up || 0} hosts · ${r.summary?.open_services || 0} services`,
                },
                {
                  key: "created_at",
                  label: "Captured",
                  render: (r) => dateShort(r.created_at),
                },
                {
                  key: "changes",
                  label: "New / Resolved",
                  render: (r) => {
                    const c = r.summary?.changes;
                    if (!c)
                      return <span className="muted-text">Not recorded</span>;
                    return (
                      <div className="network-change-pills">
                        <span className="new">
                          +
                          {(c.new_devices || []).length +
                            (c.new_services || []).length}{" "}
                          new
                        </span>
                        <span className="resolved">
                          −
                          {(c.resolved_devices || []).length +
                            (c.resolved_services || []).length}{" "}
                          resolved
                        </span>
                        <small>Click row for details</small>
                      </div>
                    );
                  },
                },
              ]}
              emptyTitle="No network snapshots"
              emptyDetail="A snapshot is automatically recorded after each completed Network Assessment."
            />
          </section>
        </>
      )}
      {tab === "History" && (
        <section className="panel table-panel">
          <div className="panel-heading">
            <h3>Network Assessment History</h3>
            <span className="panel-total">{assessments.length} JOBS</span>
          </div>
          <DataTable
            rows={assessments}
            columns={[
              {
                key: "id",
                label: "ID",
                render: (r) => <strong className="mono">#{r.id}</strong>,
              },
              { key: "target", label: "Target" },
              {
                key: "status",
                label: "Status",
                render: (r) => statusBadge(r.status),
              },
              {
                key: "progress",
                label: "Progress",
                render: (r) => (
                  <div className="network-progress">
                    <div>
                      <strong>{r.progress || 0}%</strong>
                      <small>
                        {r.status === "queued"
                          ? "Waiting for worker"
                          : r.status === "running"
                            ? r.progress < 65
                              ? "Nmap service enumeration"
                              : r.progress < 85
                                ? "Parsing device inventory"
                                : r.progress < 95
                                  ? "SNMP checks"
                                  : "Finalizing results"
                            : r.status === "completed"
                              ? "Completed"
                              : r.status}
                      </small>
                    </div>
                    <span className="network-progress-track">
                      <i
                        style={{
                          width: `${Math.max(0, Math.min(100, Number(r.progress) || 0))}%`,
                        }}
                      />
                    </span>
                  </div>
                ),
              },
              {
                key: "changes",
                label: "New / Resolved",
                render: (r) => {
                  const c = r.summary?.changes;
                  if (!c)
                    return <span className="muted-text">Not recorded</span>;
                  const added = [
                    ...(c.new_devices || []).map(
                      (ip: string) => `device ${ip}`,
                    ),
                    ...(c.new_services || []).map(
                      (x: any) => `${x.ip_address} ${x.port}/${x.protocol}`,
                    ),
                  ];
                  const removed = [
                    ...(c.resolved_devices || []).map(
                      (ip: string) => `device ${ip}`,
                    ),
                    ...(c.resolved_services || []).map(
                      (x: any) => `${x.ip_address} ${x.port}/${x.protocol}`,
                    ),
                  ];
                  return (
                    <div className="network-change-pills">
                      <div>
                        <span className="new">+{added.length} new</span>
                        {added.length > 0 && (
                          <small title={added.join(", ")}>
                            {added.slice(0, 3).join(", ")}
                            {added.length > 3 ? "…" : ""}
                          </small>
                        )}
                      </div>
                      <div>
                        <span className="resolved">
                          −{removed.length} resolved
                        </span>
                        {removed.length > 0 && (
                          <small title={removed.join(", ")}>
                            {removed.slice(0, 3).join(", ")}
                            {removed.length > 3 ? "…" : ""}
                          </small>
                        )}
                      </div>
                    </div>
                  );
                },
              },
              {
                key: "risk",
                label: "Risk",
                render: (r) => (
                  <Badge
                    value={r.summary?.risk_level || "pending"}
                    kind="severity"
                  />
                ),
              },
              {
                key: "summary",
                label: "Results",
                render: (r) =>
                  `${r.summary?.hosts_up || 0} hosts · ${r.summary?.open_services || 0} services`,
              },
              {
                key: "created_at",
                label: "Created",
                render: (r) => dateShort(r.created_at),
              },
              {
                key: "error_message",
                label: "Error",
                render: (r) => r.error_message || "—",
              },
              {
                key: "actions",
                label: "Actions",
                render: (r) => (
                  <div className="table-actions">
                    {canAdminNetwork &&
                      ["queued", "running"].includes(r.status) && (
                        <button
                          className="button button-danger button-sm"
                          onClick={() =>
                            setHistoryAction({ kind: "cancel", row: r })
                          }
                          title="Cancel network scan"
                        >
                          <X size={12} /> Cancel
                        </button>
                      )}
                    {role === "admin" &&
                      !["queued", "running"].includes(r.status) && (
                        <button
                          className="button button-quiet button-sm"
                          onClick={() =>
                            setHistoryAction({ kind: "delete", row: r })
                          }
                          title="Delete network scan history"
                        >
                          <Trash2 size={12} /> Delete history
                        </button>
                      )}
                  </div>
                ),
              },
            ]}
            emptyTitle="No network assessments yet"
            emptyDetail="Network Nmap jobs appear here."
          />
        </section>
      )}
      {tab === "Credential Security Assessment" && (
        <>
          <section className="panel">
            <div className="panel-heading">
              <div>
                <h3>MODULE 08 — Credential Security Assessment (Hydra)</h3>
                <p>
                  Controlled validation of administrator-approved test accounts
                  only.
                </p>
              </div>
              <Badge value="guarded execution" kind="status" />
            </div>
            <div className="callout warning-callout">
              <AlertTriangle size={15} />
              <span>
                Safety controls: maximum 5 explicit account pairs, one-to-one
                username/password matching (no Cartesian password spraying), one
                worker thread, minimum 5-second delay, active approved CIDR
                scope, and password values are ephemeral only.
              </span>
            </div>
            {canCredential ? (
              <form className="form-body" onSubmit={runCredential}>
                <div className="form-grid">
                  <label>
                    Authorized Network Scope
                    <select
                      value={scopeId}
                      onChange={(e) => {
                        setScopeId(e.target.value);
                        const s = scopes.find(
                          (x) => String(x.id) === e.target.value,
                        );
                        setCredentialReference(
                          s?.authorization_reference || "",
                        );
                      }}
                      required
                    >
                      <option value="">Select scope</option>
                      {scopes
                        .filter((s) => s.status === "authorized")
                        .map((s) => (
                          <option key={s.id} value={s.id}>
                            {s.cidr}
                          </option>
                        ))}
                    </select>
                  </label>
                  <label>
                    Discovered Network Device
                    <select
                      value={credentialTarget}
                      onChange={(e) => setCredentialTarget(e.target.value)}
                    >
                      <option value="">Enter target IP manually</option>
                      {inventory.map((d: any) => (
                        <option key={d.id} value={d.ip_address}>
                          {d.ip_address}
                          {d.hostname ? ` · ${d.hostname}` : ""}
                          {d.vendor ? ` · ${d.vendor}` : ""}
                        </option>
                      ))}
                    </select>
                    <input
                      value={credentialTarget}
                      onChange={(e) => setCredentialTarget(e.target.value)}
                      placeholder="192.168.1.1"
                      required
                    />
                    <small>
                      Choose a previously enumerated device or enter an approved
                      IP manually. HTTP/HTTPS profile currently checks HTTP GET
                      authentication (typically Basic Auth), not complex HTML
                      login forms.
                    </small>
                  </label>
                </div>
                <div className="form-grid">
                  <label>
                    Protocol
                    <select
                      value={protocol}
                      onChange={(e) => {
                        setProtocol(e.target.value);
                        setPort(
                          (
                            {
                              ssh: "22",
                              telnet: "23",
                              ftp: "21",
                              http: "80",
                              https: "443",
                            } as any
                          )[e.target.value],
                        );
                      }}
                    >
                      {["ssh", "telnet", "ftp", "http", "https"].map((x) => (
                        <option value={x} key={x}>
                          {x.toUpperCase()}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label>
                    Port
                    <input
                      type="number"
                      min="1"
                      max="65535"
                      value={port}
                      onChange={(e) => setPort(e.target.value)}
                    />
                  </label>
                </div>
                <div className="form-grid three-col">
                  <label>
                    Timeout (sec)
                    <input
                      type="number"
                      min="3"
                      max="15"
                      value={timeout}
                      onChange={(e) => setTimeoutValue(e.target.value)}
                    />
                  </label>
                  <label>
                    Delay (sec)
                    <input
                      type="number"
                      min="5"
                      max="30"
                      value={delay}
                      onChange={(e) => setDelay(e.target.value)}
                    />
                  </label>
                  <label>
                    Threads
                    <input type="number" value="1" readOnly disabled />
                  </label>
                </div>
                <label>
                  Authorization Reference
                  <input
                    value={credentialReference}
                    onChange={(e) => setCredentialReference(e.target.value)}
                    required
                  />
                </label>
                <div className="form-grid">
                  <label>
                    Username List{" "}
                    <span className="field-count">{userCount} unique</span>
                    <textarea
                      rows={7}
                      value={usernames}
                      onChange={(e) => setUsernames(e.target.value)}
                      placeholder={"admin\noperator"}
                      required
                    />
                    <input
                      type="file"
                      accept=".txt,text/plain"
                      onChange={async (e) => {
                        const f = e.target.files?.[0];
                        if (f) setUsernames(await f.text());
                      }}
                    />
                    <div className="field-actions">
                      <button
                        type="button"
                        className="button button-quiet button-sm"
                        onClick={() =>
                          setUsernames(uniqueLines(usernames).join("\n"))
                        }
                      >
                        Remove Duplicates
                      </button>
                      <button
                        type="button"
                        className="button button-quiet button-sm"
                        onClick={() => setUsernames("")}
                      >
                        Clear
                      </button>
                    </div>
                  </label>
                  <label>
                    Password List{" "}
                    <span className="field-count">{passCount} unique</span>
                    <textarea
                      rows={7}
                      value={passwords}
                      onChange={(e) => setPasswords(e.target.value)}
                      placeholder={"one approved password per username"}
                      required
                    />
                    <input
                      type="file"
                      accept=".txt,text/plain"
                      onChange={async (e) => {
                        const f = e.target.files?.[0];
                        if (f) setPasswords(await f.text());
                      }}
                    />
                    <div className="field-actions">
                      <button
                        type="button"
                        className="button button-quiet button-sm"
                        onClick={() =>
                          setPasswords(uniqueLines(passwords).join("\n"))
                        }
                      >
                        Remove Duplicates
                      </button>
                      <button
                        type="button"
                        className="button button-quiet button-sm"
                        onClick={() => setPasswords("")}
                      >
                        Clear
                      </button>
                    </div>
                  </label>
                </div>
                <div className="form-grid">
                  <label>
                    Test Mode
                    <select
                      value={userCount === 1 ? "single" : "approved"}
                      disabled
                    >
                      <option value="single">Single Account</option>
                      <option value="approved">Approved Account List</option>
                    </select>
                  </label>
                  <label>
                    Max Attempts
                    <input
                      type="number"
                      min="1"
                      max={Math.min(userCount, 5)}
                      value={maxAttempts}
                      onChange={(e) => setMaxAttempts(e.target.value)}
                    />
                    <small>
                      Cannot exceed the number of paired approved accounts.
                    </small>
                  </label>
                </div>
                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    checked={credentialConfirmed}
                    onChange={(e) => setCredentialConfirmed(e.target.checked)}
                  />{" "}
                  I confirm that these are approved test accounts and the device
                  owner authorized this exact assessment.
                </label>
                <div className="form-note">
                  <LockKeyhole size={13} /> Passwords are written to a mode-0600
                  temporary file shared only with the worker, removed after
                  execution, and never stored in database rows, logs, or
                  reports.
                </div>
                <button
                  className="button button-primary"
                  disabled={
                    busy ||
                    !activeScope ||
                    !credentialTarget ||
                    !credentialConfirmed ||
                    !userCount ||
                    userCount !== passCount ||
                    userCount > 5 ||
                    Number(maxAttempts) < 1 ||
                    Number(maxAttempts) > userCount
                  }
                >
                  {busy ? "Queuing…" : "Run Credential Security Assessment"}
                </button>
              </form>
            ) : (
              <EmptyState
                title="Insufficient role"
                detail="Network Operator or Administrator role is required for credential assessments."
              />
            )}
          </section>
          <section className="panel table-panel">
            <div className="panel-heading">
              <div>
                <h3>Credential Assessment Results</h3>
                <p>Passwords are never returned or persisted.</p>
              </div>
              <div className="report-actions">
                {exportBtns(
                  exportCredentialsCsv,
                  exportCredentialsPdf,
                  !credentials.length,
                )}
                <span className="panel-total">
                  {credentials.length} ASSESSMENTS
                </span>
              </div>
            </div>
            <DataTable
              rows={credentials}
              columns={[
                { key: "id", label: "ID", render: (r) => `#${r.id}` },
                { key: "target", label: "Target" },
                {
                  key: "protocol",
                  label: "Service",
                  render: (r) => `${r.protocol?.toUpperCase()}:${r.port}`,
                },
                {
                  key: "status",
                  label: "Status",
                  render: (r) => statusBadge(r.status),
                },
                { key: "accounts_tested", label: "Accounts Tested" },
                {
                  key: "successful",
                  label: "Successful",
                  render: (r) => (
                    <Badge
                      value={String(r.successful)}
                      kind={r.successful ? "severity" : "status"}
                    />
                  ),
                },
                {
                  key: "risk_level",
                  label: "Risk",
                  render: (r) => (
                    <Badge value={r.risk_level || "pending"} kind="severity" />
                  ),
                },
                {
                  key: "results",
                  label: "Approved Accounts",
                  render: (r) =>
                    (r.results || [])
                      .map((x: any) => `${x.username}: ${x.status}`)
                      .join(" · ") || "—",
                },
                {
                  key: "error_message",
                  label: "Error",
                  render: (r) => r.error_message || "—",
                },
              ]}
              emptyTitle="No credential assessments"
              emptyDetail="Use approved account pairs against an authorized target to start an assessment."
            />
          </section>
        </>
      )}
      {scopeDelete && (
        <Modal
          title="Delete network scope?"
          subtitle="Administrator action · scope and associated records will be removed"
          onClose={() => !scopeDeleteBusy && setScopeDelete(null)}
        >
          <div className="form-body">
            <div className="callout warning-callout">
              <AlertTriangle size={15} />
              <span>
                This permanently deletes the scope, its assessment and snapshot
                history, device/service inventory, audit records, and saved
                traffic capture files. Active jobs must finish or be cancelled
                first.
              </span>
            </div>
            <div className="info-list">
              <div>
                <span>Scope</span>
                <strong>
                  {scopeDelete.description ||
                    scopeDelete.cidr ||
                    `#${scopeDelete.id}`}
                </strong>
              </div>
              <div>
                <span>CIDR / targets</span>
                <strong className="mono">
                  {scopeDelete.cidr ||
                    `${(scopeDelete.targets || []).length} individual IPs`}
                </strong>
              </div>
              <div>
                <span>Visibility</span>
                <strong>
                  {displayType(scopeDelete.visibility || "private")}
                </strong>
              </div>
            </div>
            <div className="modal-actions">
              <button
                className="button button-quiet"
                disabled={scopeDeleteBusy}
                onClick={() => setScopeDelete(null)}
              >
                Cancel
              </button>
              <button
                className="button button-danger"
                disabled={scopeDeleteBusy}
                onClick={deleteScope}
              >
                <Trash2 size={13} />{" "}
                {scopeDeleteBusy ? "Deleting…" : "Confirm Delete Scope"}
              </button>
            </div>
          </div>
        </Modal>
      )}
      {selectedSnapshot && (
        <Modal
          title={`Snapshot NET-${String(selectedSnapshot.id).padStart(5, "0")} · Changes`}
          subtitle={`${scopes.find((s: any) => s.id === selectedSnapshot.scope_id)?.description || scopes.find((s: any) => s.id === selectedSnapshot.scope_id)?.cidr || `Scope #${selectedSnapshot.scope_id}`} · ${dateShort(selectedSnapshot.created_at)}`}
          onClose={() => setSelectedSnapshot(null)}
        >
          <div className="form-body snapshot-change-details">
            {(() => {
              const c = selectedSnapshot.summary?.changes || {};
              const groups = [
                [
                  "New devices",
                  (c.new_devices || []).map((ip: string) => ({
                    id: ip,
                    ip_address: ip,
                  })),
                  [{ key: "ip_address", label: "IP address" }],
                ],
                [
                  "Resolved devices",
                  (c.resolved_devices || []).map((ip: string) => ({
                    id: ip,
                    ip_address: ip,
                  })),
                  [{ key: "ip_address", label: "IP address" }],
                ],
                [
                  "New services",
                  (c.new_services || []).map((x: any, i: number) => ({
                    ...x,
                    id: `${x.ip_address}-${x.port}-${x.protocol}-${i}`,
                  })),
                  [
                    { key: "ip_address", label: "IP address" },
                    { key: "port", label: "Port" },
                    { key: "protocol", label: "Protocol" },
                  ],
                ],
                [
                  "Resolved services",
                  (c.resolved_services || []).map((x: any, i: number) => ({
                    ...x,
                    id: `${x.ip_address}-${x.port}-${x.protocol}-${i}`,
                  })),
                  [
                    { key: "ip_address", label: "IP address" },
                    { key: "port", label: "Port" },
                    { key: "protocol", label: "Protocol" },
                  ],
                ],
              ] as any[];
              return groups.map(([title, rows, columns]) => (
                <section className="panel table-panel" key={title}>
                  <div className="panel-heading">
                    <h3>{title}</h3>
                    <span className="panel-total">{rows.length}</span>
                  </div>
                  <DataTable
                    rows={rows}
                    columns={columns}
                    emptyTitle={`No ${title.toLowerCase()}`}
                    emptyDetail="There are no changes in this category for the selected snapshot."
                  />
                </section>
              ));
            })()}
            <div className="modal-actions">
              <button
                className="button button-quiet"
                onClick={() => setSelectedSnapshot(null)}
              >
                Close
              </button>
            </div>
          </div>
        </Modal>
      )}
      {historyAction && (
        <Modal
          title={
            historyAction.kind === "cancel"
              ? `Cancel Network scan #${historyAction.row.id}?`
              : `Delete Network scan history #${historyAction.row.id}?`
          }
          subtitle={
            historyAction.kind === "cancel"
              ? "The active Nmap task will be stopped and marked cancelled."
              : "The assessment and its snapshot record will be removed. Discovered device inventory will remain."
          }
          onClose={() => !historyActionBusy && setHistoryAction(null)}
        >
          <div className="form-body">
            <div className="callout warning-callout">
              <AlertTriangle size={15} />
              <span>
                {historyAction.kind === "cancel"
                  ? "This stops the queued or running scan."
                  : "This action cannot be undone."}
              </span>
            </div>
            <div className="modal-actions">
              <button
                className="button button-quiet"
                disabled={historyActionBusy}
                onClick={() => setHistoryAction(null)}
              >
                Keep history
              </button>
              <button
                className="button button-danger"
                disabled={historyActionBusy}
                onClick={confirmNetworkHistoryAction}
              >
                {historyAction.kind === "cancel" ? (
                  <X size={13} />
                ) : (
                  <Trash2 size={13} />
                )}{" "}
                {historyActionBusy
                  ? "Working…"
                  : historyAction.kind === "cancel"
                    ? "Cancel scan"
                    : "Delete history"}
              </button>
            </div>
          </div>
        </Modal>
      )}
    </>
  );
}

function TokenModal({
  initial,
  onClose,
  onSave,
}: {
  initial: string;
  onClose: () => void;
  onSave: (v: string) => void;
}) {
  const [value, setValue] = useState(initial);
  return (
    <Modal
      title="API access token"
      subtitle="Enter the ASM_API_TOKEN configured on the backend. Leave empty only for isolated local development."
      onClose={onClose}
    >
      <div className="form-body">
        <label>
          API token
          <input
            type="password"
            value={value}
            onChange={(e) => setValue(e.target.value)}
            placeholder="Backend API token"
            autoFocus
          />
        </label>
        <div className="modal-actions">
          <button className="button button-quiet" onClick={onClose}>
            Cancel
          </button>
          <button
            className="button button-primary"
            onClick={() => onSave(value)}
          >
            Save token
          </button>
        </div>
      </div>
    </Modal>
  );
}

export default App;
