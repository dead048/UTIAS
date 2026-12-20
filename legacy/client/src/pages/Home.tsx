import { useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  Bell,
  Check,
  ChevronDown,
  CircleHelp,
  Clock3,
  Database,
  Download,
  FileText,
  Filter,
  Globe2,
  Hash,
  LayoutDashboard,
  LockKeyhole,
  Menu,
  Network,
  Plus,
  RefreshCw,
  Search,
  Server,
  ShieldCheck,
  Signal,
  SlidersHorizontal,
  Sparkles,
  Target,
  X,
} from "lucide-react";
import { toast } from "sonner";
import { trpc } from "@/lib/trpc";

type Severity = "Critical" | "High" | "Medium" | "Low";
type IocType = "IPv4" | "Domain" | "URL" | "Hash";

type Indicator = {
  id: string;
  type: IocType;
  value: string;
  severity: Severity;
  confidence: number;
  score: number;
  source: string;
  seen: string;
  tags: string[];
};

const indicators: Indicator[] = [
  { id: "ioc-1048", type: "IPv4", value: "185.220.101.44", severity: "Critical", confidence: 97, score: 96, source: "OTX · 3 feeds", seen: "2 min ago", tags: ["tor-exit", "c2"] },
  { id: "ioc-1047", type: "Domain", value: "cdn-updates-secure.com", severity: "High", confidence: 91, score: 88, source: "URLhaus", seen: "11 min ago", tags: ["phishing", "credential-theft"] },
  { id: "ioc-1046", type: "Hash", value: "b7e3…91a2", severity: "High", confidence: 89, score: 82, source: "MISP · 2 feeds", seen: "24 min ago", tags: ["ransomware", "lockbit"] },
  { id: "ioc-1045", type: "URL", value: "hxxp://login-verification[.]net/a", severity: "Medium", confidence: 76, score: 67, source: "PhishTank", seen: "41 min ago", tags: ["brand-abuse"] },
  { id: "ioc-1044", type: "IPv4", value: "45.9.148.112", severity: "Medium", confidence: 71, score: 61, source: "AbuseIPDB", seen: "1 hr ago", tags: ["brute-force"] },
  { id: "ioc-1043", type: "Domain", value: "sync-node-cache.io", severity: "Low", confidence: 48, score: 34, source: "Internal DNS", seen: "2 hr ago", tags: ["newly-seen"] },
];

const alerts = [
  { id: "ALT-2084", title: "Possible C2 beacon detected", detail: "185.220.101.44 contacted 14 endpoints", severity: "Critical" as Severity, time: "2 min ago", open: true },
  { id: "ALT-2083", title: "Credential phishing cluster", detail: "3 domains share the same redirect chain", severity: "High" as Severity, time: "18 min ago", open: true },
  { id: "ALT-2082", title: "Unusual outbound DNS volume", detail: "Resolver traffic +38% above baseline", severity: "Medium" as Severity, time: "54 min ago", open: false },
];

const severityClass: Record<Severity, string> = {
  Critical: "critical",
  High: "high",
  Medium: "medium",
  Low: "low",
};

function Badge({ children, tone }: { children: React.ReactNode; tone: string }) {
  return <span className={`status-badge ${tone}`}>{children}</span>;
}

function MetricCard({ label, value, change, icon: Icon, tone = "cyan" }: { label: string; value: string; change: string; icon: typeof Activity; tone?: string }) {
  return (
    <article className={`metric-card metric-${tone}`}>
      <div className="metric-topline"><span>{label}</span><Icon size={16} /></div>
      <div className="metric-value">{value}</div>
      <div className="metric-foot"><span className="trend-up">↗ {change}</span><span>vs last 24h</span></div>
      <div className="metric-spark"><i /><i /><i /><i /><i /><i /><i /></div>
    </article>
  );
}

export default function Home() {
  const auth = trpc.auth.me.useQuery();
  const workspace = trpc.workspace.current.useQuery(undefined, { enabled: Boolean(auth.data) });
  const ingestDemo = trpc.intelligence.ingestDemo.useMutation({
    onSuccess: result => toast.success("Demo intelligence ingested", { description: `${result.inserted} new · ${result.deduplicated} deduplicated · ${result.alertsCreated} alerts created` }),
    onError: error => toast.error("Ingestion failed", { description: error.message }),
  });
  const generateReport = trpc.reports.generate.useMutation({
    onSuccess: result => {
      const blob = new Blob([result.content], { type: result.format === "csv" ? "text/csv" : result.format === "json" ? "application/json" : "text/markdown" });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = `utias-report.${result.format === "markdown" ? "md" : result.format}`;
      anchor.click();
      URL.revokeObjectURL(url);
      toast.success("Report generated", { description: `${result.format.toUpperCase()} report saved to your downloads.` });
    },
    onError: error => toast.error("Report generation failed", { description: error.message }),
  });
  const [activeNav, setActiveNav] = useState("Overview");
  const [query, setQuery] = useState("");
  const [filterOpen, setFilterOpen] = useState(false);
  const [severityFilter, setSeverityFilter] = useState<Severity | "All">("All");
  const [acked, setAcked] = useState<string[]>([]);
  const [mobileNav, setMobileNav] = useState(false);

  const filtered = useMemo(() => indicators.filter((item) => {
    const matchesQuery = `${item.value} ${item.type} ${item.source} ${item.tags.join(" ")}`.toLowerCase().includes(query.toLowerCase());
    return matchesQuery && (severityFilter === "All" || item.severity === severityFilter);
  }), [query, severityFilter]);

  const acknowledge = (id: string) => {
    setAcked((current) => current.includes(id) ? current : [...current, id]);
    toast.success(`${id} acknowledged`, { description: "The alert is now assigned to your triage queue." });
  };

  const exportData = () => {
    const blob = new Blob([JSON.stringify(filtered, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = "utias-indicators.json";
    anchor.click();
    URL.revokeObjectURL(url);
    toast.success("Export prepared", { description: `${filtered.length} indicators exported as JSON.` });
  };

  return (
    <div className="app-shell">
      <aside className={`sidebar ${mobileNav ? "sidebar-open" : ""}`}>
        <div className="brand"><div className="brand-mark"><Signal size={22} /></div><div><strong>UTIAS</strong><span>Threat intelligence</span></div><button className="close-mobile" onClick={() => setMobileNav(false)}><X size={18} /></button></div>
        <div className="workspace-switcher"><div className="workspace-avatar">{workspace.data?.workspace.name.slice(0, 2).toUpperCase() ?? "AC"}</div><div><span>{auth.data ? "Authenticated workspace" : "Demo workspace"}</span><strong>{workspace.data?.workspace.name ?? "Acme Corp SOC"}</strong></div><ChevronDown size={15} /></div>
        <nav className="nav-group"><p>Workspace</p>{[
          ["Overview", LayoutDashboard], ["Indicators", Target], ["Correlations", Network], ["Alerts", Bell],
        ].map(([label, Icon]) => <button key={label as string} className={activeNav === label ? "nav-item active" : "nav-item"} onClick={() => { setActiveNav(label as string); setMobileNav(false); }}><Icon size={17} /><span>{label as string}</span>{label === "Alerts" && <em>3</em>}</button>)}</nav>
        <nav className="nav-group"><p>Operations</p>{[["Data sources", Database], ["Reports", Download], ["Settings", SlidersHorizontal]].map(([label, Icon]) => <button key={label as string} className={activeNav === label ? "nav-item active" : "nav-item"} onClick={() => { setActiveNav(label as string); setMobileNav(false); }}><Icon size={17} /><span>{label as string}</span></button>)}</nav>
        <div className="sidebar-bottom"><div className="system-status"><span className="pulse-dot" /><div><strong>All systems nominal</strong><span>Last checked 32 sec ago</span></div></div><button className="help-button"><CircleHelp size={16} /> Help & documentation</button></div>
      </aside>

      {mobileNav && <button className="mobile-scrim" onClick={() => setMobileNav(false)} aria-label="Close navigation" />}
      <main className="main-content">
        <header className="topbar"><div className="topbar-left"><button className="mobile-menu" onClick={() => setMobileNav(true)}><Menu size={20} /></button><div><p className="eyebrow">SECURITY OPERATIONS / {activeNav.toUpperCase()}</p><h1>{activeNav === "Overview" ? "Threat surface, in one view." : activeNav}</h1></div></div><div className="topbar-actions"><button className="icon-button" aria-label="Notifications"><Bell size={18} /><span className="notification-dot" /></button><div className="user-chip"><div className="user-avatar">AB</div><div><strong>Ansh Bhabhor</strong><span>Administrator</span></div><ChevronDown size={15} /></div></div></header>

        <section className="content-wrap">
        <div className="command-bar"><div className="live-indicator"><span className="pulse-dot" /> Live monitoring <span className="divider" /> <span className="muted">Updated just now</span></div><div className="command-actions"><button className="button secondary" disabled={ingestDemo.isPending} onClick={() => { if (!workspace.data) { toast.info("Sign in to ingest", { description: "The demo dashboard is public, but ingestion requires an authenticated workspace." }); return; } ingestDemo.mutate({ workspaceId: workspace.data.workspace.id }); }}><RefreshCw size={15} className={ingestDemo.isPending ? "spin" : ""} /> {ingestDemo.isPending ? "Syncing" : "Refresh"}</button><button className="button primary" onClick={() => toast.info("Connector setup", { description: "Live connectors are kept server-side and are planned for the next phase." })}><Plus size={15} /> Add source</button></div></div>

          <div className="metric-grid"><MetricCard label="Monitored indicators" value="12,847" change="8.4%" icon={Target} /><MetricCard label="Critical & high risk" value="128" change="12.1%" icon={AlertTriangle} tone="coral" /><MetricCard label="Open alerts" value="24" change="3.2%" icon={Bell} tone="amber" /><MetricCard label="Source health" value="98.6%" change="0.6%" icon={ShieldCheck} tone="green" /></div>

          <div className="section-heading"><div><p className="eyebrow">PRIORITY QUEUE</p><h2>Needs your attention</h2></div><button className="text-button" onClick={() => setActiveNav("Alerts")}>View all alerts <ArrowUpRight size={15} /></button></div>
          <div className="alert-grid">{alerts.map((alert) => { const isAcked = acked.includes(alert.id); return <article className={`alert-card ${severityClass[alert.severity]} ${isAcked ? "acknowledged" : ""}`} key={alert.id}><div className="alert-card-head"><Badge tone={severityClass[alert.severity]}>{isAcked ? "Acknowledged" : alert.severity}</Badge><span>{alert.time}</span></div><h3>{alert.title}</h3><p>{alert.detail}</p><div className="alert-card-foot"><span className="mono">{alert.id}</span>{isAcked ? <span className="resolved"><Check size={14} /> In queue</span> : <button className="small-action" onClick={() => acknowledge(alert.id)}>Acknowledge <ArrowUpRight size={13} /></button>}</div></article>; })}</div>

          <div className="section-heading inventory-heading"><div><p className="eyebrow">NORMALIZED INTELLIGENCE</p><h2>Latest indicators</h2></div><div className="heading-actions"><button className="button secondary" onClick={exportData}><Download size={15} /> Export JSON</button><button className="button secondary" onClick={() => { if (!workspace.data) { toast.info("Sign in to generate reports", { description: "Reports are scoped to an authenticated workspace." }); return; } generateReport.mutate({ workspaceId: workspace.data.workspace.id, format: "markdown" }); }}><FileText size={15} /> {generateReport.isPending ? "Generating" : "Report"}</button><button className="button secondary"><Filter size={15} /> Saved views</button></div></div>
          <section className="table-card"><div className="table-toolbar"><div className="search-box"><Search size={16} /><input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search indicators, sources, or tags" aria-label="Search indicators" /></div><div className="filter-wrap"><button className={`filter-button ${filterOpen ? "selected" : ""}`} onClick={() => setFilterOpen(!filterOpen)}><SlidersHorizontal size={15} /> Filter {severityFilter !== "All" && <span className="filter-count">1</span>}</button>{filterOpen && <div className="filter-menu"><span>Risk level</span>{(["All", "Critical", "High", "Medium", "Low"] as const).map((option) => <button key={option} className={severityFilter === option ? "chosen" : ""} onClick={() => { setSeverityFilter(option); setFilterOpen(false); }}>{option}{severityFilter === option && <Check size={14} />}</button>)}</div>}</div></div><div className="table-scroll"><table><thead><tr><th>Indicator</th><th>Risk</th><th>Confidence</th><th>Source</th><th>Last seen</th><th /></tr></thead><tbody>{filtered.map((item) => <tr key={item.id}><td><div className="indicator-cell"><div className={`type-icon ${item.type.toLowerCase()}`}>{item.type === "IPv4" ? <Globe2 size={15} /> : item.type === "Hash" ? <Hash size={15} /> : <Network size={15} />}</div><div><strong className="mono">{item.value}</strong><span>{item.type} <i>·</i> {item.tags.join(" · ")}</span></div></div></td><td><div className="risk-cell"><Badge tone={severityClass[item.severity]}>{item.severity}</Badge><div className="risk-track"><span className={severityClass[item.severity]} style={{ width: `${item.score}%` }} /></div><strong>{item.score}</strong></div></td><td><div className="confidence"><span>{item.confidence}%</span><div className="confidence-track"><i style={{ width: `${item.confidence}%` }} /></div></div></td><td><span className="source-label"><Server size={13} /> {item.source}</span></td><td><span className="last-seen"><Clock3 size={13} /> {item.seen}</span></td><td><button className="row-action" onClick={() => toast.info("Indicator details", { description: `${item.value} · ${item.source} · score ${item.score}/100` })}><ArrowUpRight size={16} /></button></td></tr>)}</tbody></table>{filtered.length === 0 && <div className="empty-state"><Search size={22} /><strong>No indicators match</strong><span>Try a different search or risk filter.</span></div>}</div><div className="table-footer"><span>Showing {filtered.length} of 12,847 indicators</span><span><LockKeyhole size={13} /> Demo data is safe to share</span></div></section>

          <footer className="page-footer"><div><span className="footer-mark"><Signal size={14} /></span><strong>UTIAS</strong><span>Unified Threat Intelligence Aggregation System</span></div><span>v0.1.0 · Deterministic demo environment</span></footer>
        </section>
      </main>
    </div>
  );
}
