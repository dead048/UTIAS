import { createContext, useContext, useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import {
  X,
  Search,
  ChevronDown,
  LoaderCircle,
  Inbox,
  ArrowRight,
  TriangleAlert,
} from "lucide-react";
import Papa from "papaparse";
export type Row = Record<string, any>;
export const AppContext = createContext<any>(null);
export const useApp = () => useContext(AppContext);
export const labels: Row = {
  overview: "Overview",
  iocs: "IOC Intelligence",
  alerts: "Alerts",
  incidents: "Incidents",
  actors: "Threat Actors",
  malware: "Malware Families",
  campaigns: "Campaigns",
  correlations: "Correlations",
  watchlists: "Watchlists",
  "data-sources": "Data Sources",
  jobs: "Ingestion Jobs",
  reports: "Reports",
  detections: "Internal Detection",
  connections: "Connections",
  administration: "Administration",
  "audit-logs": "Audit Logs",
  health: "System Health",
  users: "Users",
  roles: "Roles",
  keys: "API Keys",
  schedules: "Schedules",
  profile: "My profile",
};
export const one: Row = {
  iocs: "IOC",
  alerts: "alert",
  incidents: "incident",
  actors: "threat actor",
  malware: "malware family",
  campaigns: "campaign",
  watchlists: "watchlist",
  "data-sources": "data source",
  jobs: "job",
  reports: "report",
  users: "user",
  roles: "role",
  keys: "API key",
  schedules: "schedule",
  searches: "search",
};
export const perms: Row = {
  iocs: "intel",
  alerts: "alerts",
  incidents: "incidents",
  actors: "intel",
  malware: "intel",
  campaigns: "intel",
  watchlists: "watch",
  "data-sources": "sources",
  jobs: "sources",
  reports: "reports",
  detections: "detect",
  connections: "admin",
  administration: "admin",
  "audit-logs": "audit",
  health: "health",
  roles: "admin",
  users: "admin",
  keys: "admin",
  schedules: "reports",
  searches: "read",
};
export const levels = ["Critical", "High", "Medium", "Low", "Informational"];
export const verdicts = ["Unknown", "Malicious", "Suspicious", "Benign"];
export const states: Row = {
  alerts: [
    "New",
    "In Review",
    "Escalated",
    "Resolved",
    "Dismissed",
    "False Positive",
  ],
  incidents: [
    "Open",
    "Investigating",
    "Contained",
    "Eradication in Progress",
    "Recovery in Progress",
    "Resolved",
    "Closed",
  ],
  iocs: ["Active", "Suppressed", "Archived"],
  campaigns: ["Active", "Paused", "Completed"],
  watchlists: ["Active", "Paused"],
  "data-sources": ["Enabled", "Disabled"],
  schedules: ["Active", "Paused"],
};
export const reports: Row = {
  iocs: "IOC summary",
  alerts: "Alert summary",
  incidents: "Incident report",
  actors: "Threat actor report",
  malware: "Malware profile",
  campaigns: "Campaign report",
  "data-sources": "Data-source health",
  detections: "Internal detection",
  watchlists: "Watchlist activity",
};
export const num = (x: number) => x.toLocaleString("en-US");
export function ago(t: number) {
  if (!t) return "—";
  const n = Math.max(0, Date.now() / 1000 - t);
  return n < 60
    ? "Just now"
    : n < 3600
      ? Math.floor(n / 60) + "m ago"
      : n < 86400
        ? Math.floor(n / 3600) + "h ago"
        : Math.floor(n / 86400) + "d ago";
}
export function date(t: number, full = false) {
  if (!t) return "—";
  return new Date(t * 1000).toLocaleString(
    localStorage.df === "DD/MM" ? "en-GB" : "en-US",
    {
      month: localStorage.df === "DD/MM" ? "2-digit" : "short",
      day: "numeric",
      timeZone: localStorage.zone || "UTC",
      ...(full ? { year: "numeric", hour: "2-digit", minute: "2-digit" } : {}),
    },
  );
}
export function title(s: string) {
  return s
    .replace(/([a-z])([A-Z])/g, "$1 $2")
    .replace(/^./, (c) => c.toUpperCase());
}
export const pretty = (v: any): string =>
  v == null || v === ""
    ? "—"
    : Array.isArray(v)
      ? v.join(", ") || "—"
      : typeof v === "object"
        ? JSON.stringify(v)
        : typeof v === "boolean"
          ? v
            ? "Yes"
            : "No"
          : String(v);
let refreshing: Promise<Response> | null = null;
export async function api(
  path: string,
  data?: any,
  method = data === undefined ? "GET" : "POST",
  retry = true,
): Promise<any> {
  const res = await fetch("/api/" + path, {
    method,
    headers: { "Content-Type": "application/json" },
    body: data === undefined ? undefined : JSON.stringify(data),
  });
  if (
    res.status === 401 &&
    retry &&
    (!path.startsWith("auth/") || path === "auth/me")
  ) {
    const r = await (refreshing ??= fetch("/api/auth/refresh", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    }).finally(() => (refreshing = null)));
    if (r.ok) return api(path, data, method, false);
    if (path !== "auth/me") window.dispatchEvent(new Event("expired"));
  }
  const x = await res.json().catch(() => ({}));
  if (!res.ok)
    throw Error(
      typeof x.detail === "string"
        ? x.detail
        : "Unable to complete the request",
    );
  return x;
}
export function query(path: string, interval?: number) {
  return useQuery({
    queryKey: [path],
    queryFn: () => api(path),
    refetchInterval: interval || false,
    retry: false,
  });
}
export function save(data: any, name: string, type = "json") {
  const body =
    data instanceof Blob
      ? data
      : new Blob(
          [
            type === "csv"
              ? Papa.unparse(data, { escapeFormulae: true })
              : JSON.stringify(data, null, 2),
          ],
          { type: type === "csv" ? "text/csv" : "application/json" },
        );
  const el = document.createElement("a");
  el.href = URL.createObjectURL(body);
  el.download = "UTIAS-" + name + "." + type;
  el.click();
  setTimeout(() => URL.revokeObjectURL(el.href), 2000);
}
export function Logo() {
  return (
    <Link className="brand" to="/">
      <svg width="33" height="37" viewBox="0 0 36 40" fill="none">
        <path fill="#589fff" d="M18 1 34 7v10l-6 3v-9L18 7 8 11v9l-6-3V7z" />
        <path
          fill="#317bea"
          d="M2 20l7 4c2 4 5 6 9 9 4-3 7-5 9-9l7-4c-1 8-9 15-16 19C11 35 3 28 2 20"
        />
        <path fill="#92c7ff" d="M12 14l6-3 6 3v7l-6 6-6-6z" />
      </svg>
      <b>UTIAS</b>
    </Link>
  );
}
export function Badge({ v }: { v: string }) {
  return (
    <span
      className={
        "badge " +
        (levels.includes(v) ? "severity " : "") +
        v?.replaceAll(" ", "").toLowerCase()
      }
    >
      {levels.includes(v) ? (
        <span aria-hidden="true" className="signal">
          {[0, 1, 2, 3].map((i) => (
            <i
              key={i}
              style={{
                opacity: i < Math.max(1, 4 - levels.indexOf(v)) ? 1 : 0.22,
              }}
            />
          ))}
        </span>
      ) : (
        <i />
      )}
      {v || "—"}
    </span>
  );
}
export function Empty({ text = "No matching records", children }: any) {
  return (
    <div className="empty">
      <Inbox />
      {text}
      {children}
    </div>
  );
}
export function Loading({ q }: any) {
  return q?.error ? (
    <div className="empty">
      <TriangleAlert />
      {q.error.message}
      <button onClick={() => q.refetch()}>Retry</button>
    </div>
  ) : (
    <div className="loading">
      <LoaderCircle className="spin" /> Loading…
    </div>
  );
}
export function Modal({ name, children, close, wide = false }: any) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    ref.current?.showModal();
    return () => ref.current?.close();
  }, []);
  return (
    <dialog
      ref={ref}
      className={wide ? "wide" : ""}
      onCancel={(e) => {
        e.preventDefault();
        close();
      }}
      onMouseDown={(e) => {
        if (e.target === ref.current) close();
      }}
    >
      <div>
        <div className="modalhead">
          <h2>{name}</h2>
          <button className="icon" aria-label="Close" onClick={close}>
            <X />
          </button>
        </div>
        {children}
      </div>
    </dialog>
  );
}
export function Menu({ label, children, align = "", style = "" }: any) {
  const [open, toggle] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    function away(e: any) {
      if (!ref.current?.contains(e.target) || e.key === "Escape") toggle(false);
    }
    document.addEventListener("mousedown", away);
    document.addEventListener("keydown", away);
    return () => {
      document.removeEventListener("mousedown", away);
      document.removeEventListener("keydown", away);
    };
  }, []);
  return (
    <div ref={ref} className="menu">
      <button
        className={style}
        aria-expanded={open}
        onClick={() => toggle(!open)}
      >
        {label}
        {!style.includes("icon") && <ChevronDown size={14} />}
      </button>
      {open && (
        <div className={"popover " + align} onClick={() => toggle(false)}>
          {children}
        </div>
      )}
    </div>
  );
}
export function SearchBox({
  value,
  set,
  placeholder = "Search records…",
}: any) {
  return (
    <label className="search">
      <Search />
      <input
        aria-label={placeholder}
        value={value}
        placeholder={placeholder}
        onChange={(e) => set(e.target.value)}
      />
      {value && (
        <button className="icon" onClick={() => set("")}>
          <X />
        </button>
      )}
    </label>
  );
}
export function Go({ to, children }: any) {
  return (
    <Link className="go" to={to}>
      {children || "View all"} <ArrowRight size={14} />
    </Link>
  );
}
export function confirmAction(msg: string) {
  return window.confirm(msg);
}
export const path = (r: any) => "/" + r.kind + "/" + r.id;
export const uniq = (a: any[]) => Array.from(new Set(a.filter(Boolean)));
export function counts(a: any[], attr: string): [string, number][] {
  const m = new Map<string, number>();
  for (const x of a) {
    const v = typeof x === "string" ? x : x[attr];
    if (v) m.set(v, (m.get(v) || 0) + 1);
  }
  return [...m].sort((a, b) => b[1] - a[1]);
}
