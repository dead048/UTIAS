import { Connections } from "./Connections";
import { createRoot } from "react-dom/client";
import { useEffect, useState, useRef } from "react";
import {
  BrowserRouter,
  Link,
  NavLink,
  useNavigate,
  useLocation,
} from "react-router-dom";
import {
  useQuery,
  QueryClient,
  QueryClientProvider,
} from "@tanstack/react-query";
import {
  LayoutDashboard,
  Fingerprint,
  Bell,
  BriefcaseBusiness,
  UserRoundSearch,
  Bug,
  Crosshair,
  Network,
  Bookmark,
  Database,
  Workflow,
  FileChartColumn,
  ScanLine,
  Settings,
  ScrollText,
  Activity,
  Search,
  Sun,
  Moon,
  Building2,
  ChevronRight,
  PanelLeftClose,
  PanelLeftOpen,
  Menu as Bars,
  LogOut,
  User,
  Check,
  FlaskConical,
  ShieldCheck,
  X,
  Command,
  LoaderCircle,
  ChevronsUpDown,
  ShieldAlert,
  RadioTower,
  BookOpen,
} from "lucide-react";
import "@fontsource-variable/inter";
import "./style.css";
import {
  api,
  query,
  AppContext,
  labels,
  perms,
  Logo,
  Empty,
  Loading,
  Menu,
  ago,
  path,
  Modal,
} from "./core";
import { Form } from "./Forms";
import { Table } from "./Table";
import { Overview } from "./Overview";
import { Detail, Graph, SettingsPage, Profile, Health } from "./Pages";
const client = new QueryClient({
  defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false } },
});
const navs = [
  ["Monitoring", ["overview", "iocs", "alerts", "incidents"]],
  [
    "Intelligence",
    ["actors", "malware", "campaigns", "correlations", "watchlists"],
  ],
  ["Operations", ["data-sources", "jobs", "detections", "reports"]],
  ["System", ["connections", "administration", "audit-logs", "health"]],
] as [string, string[]][];
const icons = {
  overview: LayoutDashboard,
  iocs: Fingerprint,
  alerts: Bell,
  incidents: BriefcaseBusiness,
  actors: UserRoundSearch,
  malware: Bug,
  campaigns: Crosshair,
  correlations: Network,
  watchlists: Bookmark,
  "data-sources": Database,
  jobs: Workflow,
  detections: ScanLine,
  reports: FileChartColumn,
  administration: Settings,
  connections: RadioTower,
  "audit-logs": ScrollText,
  health: Activity,
};
function Login({ mode, user, success, screen }: any) {
  const [stage, set] = useState(user?.must ? "password" : screen),
    [error, err] = useState(""),
    [busy, wait] = useState(false);
  const [data, values] = useState<any>({ email: "", password: "" });
  const titles = {
    login: "Sign in to UTIAS",
    "forgot-password": "Reset access",
    "reset-password": "Choose a new password",
    password: "Change your temporary password",
    "verify-2fa": "Two-factor authentication",
  };
  async function submit(e?, preset?) {
    e?.preventDefault();
    err("");
    wait(true);
    try {
      const answer = await api("auth/" + stage, preset || data);
      if (answer.challenge) {
        values({ challenge: answer.challenge });
        set("verify-2fa");
      } else if (stage === "forgot-password") {
        values({ token: answer.demoToken || "" });
        set("reset-password");
      } else if (stage === "reset-password") {
        values({});
        set("login");
      } else if (answer.must) {
        values({});
        set("password");
      } else success(answer);
    } catch (e: any) {
      err(e.message);
    } finally {
      wait(false);
    }
  }
  return (
    <div className="auth">
      <section className="card">
        <Logo />
        <h1>{titles[stage]}</h1>
        {stage === "reset-password" && (
          <p>
            {mode.demo
              ? "Demo reset code prefilled for known accounts."
              : "Use the code sent to your email."}
          </p>
        )}
        <form className="stack" onSubmit={submit}>
          {(
            {
              login: ["email", "password"],
              "forgot-password": ["email"],
              "reset-password": ["token", "password"],
              "verify-2fa": ["code"],
              password: ["current", "password"],
            }[stage] || []
          ).map((k) => (
            <label key={k}>
              {
                {
                  email: "Email address",
                  current: "Temporary password",
                  password:
                    stage === "login"
                      ? "Password"
                      : "New password (12+ characters)",
                  token: "Reset code",
                  code: "Authenticator code",
                }[k]
              }
              <input
                required
                type={
                  k === "email"
                    ? "email"
                    : ["current", "password"].includes(k)
                      ? "password"
                      : "text"
                }
                value={data[k] || ""}
                onChange={(e) => values({ ...data, [k]: e.target.value })}
              />
            </label>
          ))}
          {stage === "login" && (
            <div className="row between">
              <label className="check">
                <input
                  type="checkbox"
                  onChange={(e) =>
                    values({ ...data, remember: e.target.checked })
                  }
                />
                Remember me
              </label>
              <button
                type="button"
                className="plain accent"
                onClick={() => set("forgot-password")}
              >
                Forgot password?
              </button>
            </div>
          )}
          {error && <span className="error">{error}</span>}
          <button disabled={busy} className="primary">
            {busy ? (
              <LoaderCircle className="spin" />
            ) : stage === "login" ? (
              "Sign in"
            ) : (
              "Continue"
            )}
          </button>
          {stage !== "login" && stage !== "password" && (
            <button
              type="button"
              onClick={() => {
                set("login");
                values({});
                err("");
              }}
            >
              Back to sign in
            </button>
          )}
        </form>
        {mode.demo && stage === "login" && (
          <div className="demoentry">
            <small>DEMO ACCESS</small>
            <div className="row">
              {["Admin", "Analyst", "Viewer"].map((k) => (
                <button
                  key={k}
                  disabled={busy}
                  onClick={() =>
                    submit(null, {
                      email: k.toLowerCase() + "@utias.local",
                      password: "ChangeMe123!",
                    })
                  }
                >
                  {k}
                </button>
              ))}
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
function Console({ logout }: any) {
  const route = useLocation(),
    navigate = useNavigate(),
    [routeName = "overview", id] = route.pathname.split("/").filter(Boolean);
  const k = routeName === "system-health" ? "health" : routeName;
  const [small, shrink] = useState(localStorage.small === "1"),
    [mobile, open] = useState(false),
    [light, theme] = useState(localStorage.theme === "light"),
    [form, modal] = useState<any>(),
    [info, about] = useState(false),
    [msg, message] = useState(""),
    [search, find] = useState(""),
    [focus, show] = useState(false);
  const ref = useRef<HTMLInputElement>(null),
    timer = useRef<any>(null);
  const data = query("workspace", k === "jobs" ? 3000 : 60000),
    ws = data.data;
  function toast(m) {
    clearTimeout(timer.current);
    message(m);
    timer.current = setTimeout(() => message(""), 3800);
  }
  const reload = () => client.invalidateQueries();
  async function mutate(url, p = {}, method = "POST") {
    try {
      const result = await api(url, p, method);
      await reload();
      toast(
        method === "DELETE" ? "Record removed" : result.test || "Changes saved",
      );
      return result;
    } catch (e: any) {
      toast(e.message);
      throw e;
    }
  }
  useEffect(() => {
    document.documentElement.className = light ? "light" : "";
    localStorage.theme = light ? "light" : "dark";
  }, [light]);
  useEffect(() => {
    window.scrollTo(0, 0);
    open(false);
    show(false);
    modal(null);
    find("");
    document.title = (labels[k] || "Workspace") + " · UTIAS";
  }, [route.pathname]);
  useEffect(() => {
    function key(e) {
      if ((e.metaKey || e.ctrlKey) && e.key === "k") {
        e.preventDefault();
        ref.current?.focus();
      }
      if (e.key === "Escape") {
        show(false);
        open(false);
        ref.current?.blur();
      }
    }
    document.addEventListener("keydown", key);
    const stream = new EventSource("/api/events");
    let last = "";
    stream.onmessage = (e) => {
      if (last && last !== e.data) reload();
      last = e.data;
    };
    return () => {
      stream.close();
      document.removeEventListener("keydown", key);
    };
  }, []);
  const lookup = useQuery({
    queryKey: ["lookup", search],
    queryFn: () => api("iocs?limit=6&q=" + encodeURIComponent(search)),
    enabled: !!ws && focus && !!search,
  });
  if (!ws) return <Loading q={data} />;
  const me = ws.me,
    can = (p: string) => me.permissions.includes(p);
  localStorage.zone = me.config.timezone;
  localStorage.df = me.config.dateFormat;
  const denied = (x) =>
    [
      "administration",
      "connections",
      "audit-logs",
      "health",
      "jobs",
      "data-sources",
      "schedules",
    ].includes(x) && !can(perms[x]);
  const notifications = ws.notifications.filter((x) => x.status === "Unread");
  const all = Object.values(ws)
    .filter(Array.isArray)
    .flat()
    .filter((x) => x?.kind && !["notifications", "searches"].includes(x.kind));
  const matches = lookup.data?.items || [],
    count = ws.newAlerts;
  const current = denied(k) ? (
    <Empty text="Your role does not have access to this page." />
  ) : k === "overview" ? (
    <Overview />
  ) : k === "correlations" ? (
    <Graph key={route.search} />
  ) : k === "connections" ? (
    <Connections />
  ) : k === "administration" ? (
    <SettingsPage />
  ) : k === "profile" ? (
    <Profile />
  ) : k === "health" ? (
    <Health />
  ) : !labels[k] || ["users", "roles", "keys"].includes(k) ? (
    <Empty text="Page not found">
      <Link to="/">Return to overview</Link>
    </Empty>
  ) : id ? (
    <Detail key={id} kind={k} id={id} />
  ) : (
    <Table key={k} kind={k} />
  );
  return (
    <AppContext.Provider
      value={{
        ws,
        can,
        mutate,
        modal,
        toast,
        reload,
        fetching: data.isFetching,
        updated: data.dataUpdatedAt,
        all,
      }}
    >
      <div
        className={
          "shell " + (small ? "small " : "") + (mobile ? "mobile" : "")
        }
      >
        {mobile && <div className="shade" onClick={() => open(false)} />}
        <aside>
          <div className="brandrow">
            <Logo />
            <button
              aria-label="Toggle sidebar"
              className="icon"
              onClick={() => {
                if (mobile) open(false);
                else {
                  localStorage.small = small ? "0" : "1";
                  shrink(!small);
                }
              }}
            >
              {small ? <PanelLeftOpen /> : <PanelLeftClose />}
            </button>
          </div>
          <nav>
            {navs.map(
              ([title, items]) =>
                items.some((x) => !denied(x)) && (
                  <div key={title}>
                    <small>{title}</small>
                    {items
                      .filter((x) => !denied(x))
                      .map((x) => {
                        const Icon = icons[x];
                        return (
                          <NavLink
                            title={labels[x]}
                            key={x}
                            to={
                              x === "overview"
                                ? "/"
                                : x === "health"
                                  ? "/system-health"
                                  : "/" + x
                            }
                          >
                            <Icon />
                            <span>{labels[x]}</span>
                            {x === "alerts" && !!count && <b>{count}</b>}
                          </NavLink>
                        );
                      })}
                  </div>
                ),
            )}
          </nav>
          <button className="mode" onClick={() => about(true)}>
            {me.demo ? <FlaskConical /> : <ShieldCheck />}
            <span>{me.demo ? "Demo mode" : "Workspace info"}</span>
            <ChevronRight />
          </button>
        </aside>
        <div className="workspace">
          <div className="topbar">
            <button
              className="icon hamburger"
              aria-label="Navigation menu"
              onClick={() => open(!mobile)}
            >
              <Bars />
            </button>
            <div className="global">
              <form
                className="search"
                onSubmit={(e) => {
                  e.preventDefault();
                  show(false);
                  ref.current?.blur();
                  navigate("/iocs?q=" + encodeURIComponent(search));
                }}
              >
                <Search />
                <input
                  ref={ref}
                  value={search}
                  onChange={(e) => find(e.target.value)}
                  onFocus={() => show(true)}
                  onBlur={() => setTimeout(() => show(false), 180)}
                  placeholder={
                    window.innerWidth < 600
                      ? "Search IOCs…"
                      : "Search IOCs, domains, IPs, hashes…"
                  }
                  aria-label="Global IOC search"
                />
                <kbd>
                  <Command size={12} /> K
                </kbd>
              </form>
              {focus && (
                <div className="popover left">
                  {matches.map((x) => (
                    <Link key={x.id} to={path(x)}>
                      <Fingerprint />
                      <span className="clip">{x.name}</span>
                      <em>{x.type}</em>
                    </Link>
                  ))}
                  <Link to={"/iocs?q=" + encodeURIComponent(search)}>
                    View all results <ChevronRight />
                  </Link>
                </div>
              )}
            </div>
            <span className="grow" />
            <Menu
              style="org plain"
              label={
                <>
                  {me.config.logo ? (
                    <img src={me.config.logo} alt="" width="21" height="21" />
                  ) : (
                    <Building2 />
                  )}
                  {me.org}
                </>
              }
            >
              <strong>Organization</strong>
              <button onClick={() => about(true)}>
                <Check />
                {me.org}
              </button>
              {can("admin") && (
                <Link to="/administration">Organization settings</Link>
              )}
            </Menu>
            <span className="divider" />
            <button
              className="icon"
              aria-label="Switch theme"
              onClick={() => theme(!light)}
            >
              {light ? <Moon /> : <Sun />}
            </button>
            <Menu
              style="icon bell"
              label={
                <>
                  <Bell aria-label="Notifications" />
                  {!!notifications.length && me.config.notifications && <i />}
                </>
              }
            >
              <strong>Notifications</strong>
              {!!notifications.length && (
                <button
                  onClick={() =>
                    mutate("notifications/bulk-update", {
                      ids: notifications.map((n) => n.id),
                      status: "Read",
                    })
                  }
                >
                  Mark all read
                </button>
              )}
              {ws.notifications.slice(0, 12).map((n) => (
                <button
                  key={n.id}
                  onClick={() => {
                    const x = all.find((y) => y.id === n.target);
                    mutate(
                      "notifications/" + n.id,
                      { status: "Read" },
                      "PATCH",
                    );
                    if (x) navigate(path(x));
                    else if (n.target && n.resource)
                      navigate("/" + n.resource + "/" + n.target);
                  }}
                >
                  <span className={n.status === "Unread" ? "accent" : ""}>
                    {n.name}
                  </span>
                  <em>{ago(n.created)}</em>
                </button>
              ))}
              {!ws.notifications.length && <Empty />}
            </Menu>
            <Menu
              style="profile plain"
              label={
                <span className="avatar">
                  {me.name
                    .split(" ")
                    .map((x) => x[0])
                    .join("")
                    .slice(0, 2)}
                </span>
              }
            >
              <strong>
                {me.name}
                <em>{me.role}</em>
              </strong>
              <Link to="/profile">
                <User />
                My profile
              </Link>
              <button onClick={logout}>
                <LogOut />
                Sign out
              </button>
            </Menu>
          </div>
          <main>
            {k !== "overview" && (
              <div className="crumb">
                <Link to="/">Overview</Link>
                <ChevronRight />
                <Link to={k === "health" ? "/system-health" : "/" + k}>
                  {labels[k]}
                </Link>
                {id && (
                  <>
                    {" "}
                    <ChevronRight />
                    Details
                  </>
                )}
              </div>
            )}
            {data.error && <Loading q={data} />}
            {current}
          </main>
        </div>
        {form && <Form info={form} close={() => modal(null)} />}
        {info && (
          <Modal name={me.org} close={() => about(false)}>
            <div className="pad stack">
              <h3>Unified Threat Intelligence Aggregation System</h3>
              {me.demo && (
                <p>
                  Demo mode uses simulated intelligence and enrichment. Changes
                  are saved in this shared demo workspace. Use synthetic data
                  only.
                </p>
              )}
              <span>
                {me.name} · {me.role}
              </span>
              <a className="button" target="_blank" href="/docs">
                API documentation
              </a>
            </div>
          </Modal>
        )}
        {msg && (
          <div role="status" className="toast">
            {msg}
          </div>
        )}
      </div>
    </AppContext.Provider>
  );
}
function App() {
  const [auth, set] = useState<any>(),
    [mode, config] = useState<any>(),
    [error, err] = useState("");
  const navigate = useNavigate();
  const screen = location.pathname.split("/")[1],
    special = ["login", "forgot-password", "reset-password"].includes(screen);
  function expire() {
    localStorage.out = "1";
    client.clear();
    set(null);
    navigate("/login");
  }
  async function init() {
    try {
      const m = await api("auth/mode");
      config(m);
      if (special) {
        set(null);
        return;
      }
      try {
        set(await api("auth/me"));
      } catch {
        if (m.preview && !localStorage.out) {
          try {
            set(
              await api("auth/login", {
                email: "admin@utias.local",
                password: "ChangeMe123!",
              }),
            );
            return;
          } catch {}
        }
        set(null);
      }
    } catch (e: any) {
      err(e.message);
    }
  }
  useEffect(() => {
    init();
    window.addEventListener("expired", expire);
    return () => window.removeEventListener("expired", expire);
  }, []);
  if (error)
    return (
      <Empty text={error}>
        <button onClick={() => location.reload()}>Retry</button>
      </Empty>
    );
  if (auth === undefined) return <Loading />;
  if (!auth || auth.must)
    return (
      <Login
        screen={special ? screen : "login"}
        user={auth}
        mode={mode}
        success={(u) => {
          localStorage.out = "";
          client.clear();
          set(u);
          if (special) navigate("/");
        }}
      />
    );
  return (
    <Console
      logout={async () => {
        await api("auth/logout", {});
        expire();
      }}
    />
  );
}
createRoot(document.getElementById("root")!).render(
  <QueryClientProvider client={client}>
    <BrowserRouter>
      <App />
    </BrowserRouter>
  </QueryClientProvider>,
);
