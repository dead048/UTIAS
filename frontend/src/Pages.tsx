import { useQuery } from "@tanstack/react-query";
import { useState, useRef } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import {
  Activity,
  ArrowUpRight,
  Bell,
  Bookmark,
  BriefcaseBusiness,
  CheckCircle,
  Clipboard,
  Download,
  FileDown,
  Flag,
  Link2,
  Maximize,
  Minus,
  Network,
  Pencil,
  Play,
  Plus,
  RefreshCw,
  Send,
  ShieldAlert,
  Trash2,
  X,
  ZoomIn,
  ZoomOut,
  Clock,
  Check,
} from "lucide-react";
import {
  api,
  query,
  useApp,
  Menu,
  Badge,
  Empty,
  Loading,
  Modal,
  perms,
  states,
  labels,
  one,
  levels,
  reports,
  ago,
  date,
  path,
  pretty,
  save,
  title,
  confirmAction,
  verdicts,
  counts,
} from "./core";
import { Table } from "./Table";
function Details({ r }: any) {
  const { all } = useApp();
  const ignore = [
    "id",
    "kind",
    "timeline",
    "relationships",
    "preview",
    "name",
    "reasons",
    "observations",
    "ownerId",
    "authorId",
    "enrichment",
    "tags",
    "items",
    "spec",
    "filters",
    "status",
    "severity",
  ];
  return (
    <dl>
      {Object.entries(r)
        .filter(([k]) => !ignore.includes(k))
        .map(([k, v]) => {
          const linked =
            typeof v === "string" && v.length === 36
              ? all.find((x) => x.id === v)
              : null;
          return (
            <div key={k}>
              <dt>{title(k)}</dt>
              <dd>
                {linked ? (
                  <Link to={path(linked)}>{linked.name}</Link>
                ) : typeof v === "number" && v > 1000000000 ? (
                  date(v, true)
                ) : (
                  pretty(v)
                )}
              </dd>
            </div>
          );
        })}
    </dl>
  );
}
export function Detail({ kind: k, id }: any) {
  const { ws: w, can, mutate, modal, toast, all } = useApp(),
    nav = useNavigate(),
    url = k + "/" + id;
  const q = query(url, k === "jobs" ? 2500 : 0),
    r = q.data;
  const [tag, tags] = useState(""),
    [note, text] = useState(""),
    [type, method] = useState("notes"),
    [pending, set] = useState(false);
  if (!r) return <Loading q={q} />;
  const access = can(perms[k]),
    ioc = k === "iocs",
    alert = k === "alerts",
    incident = k === "incidents",
    watch = k === "watchlists",
    source = k === "data-sources",
    job = k === "jobs",
    report = k === "reports";
  function form(mode?, kind = k, initial?) {
    modal({ kind, record: mode || kind === k ? r : null, initial, mode });
  }
  async function act(action, p = {}, confirm = "") {
    if (confirm && !confirmAction(confirm)) return;
    set(true);
    try {
      const x = await mutate(
        url + (action ? "/" + action : ""),
        p,
        action ? "POST" : "PATCH",
      );
      if (action === "sync") nav(path(x));
    } finally {
      set(false);
    }
  }
  async function remove() {
    if (confirmAction("Delete " + r.name + "?")) {
      await mutate(url, {}, "DELETE");
      nav("/" + k);
    }
  }
  const edit = access && !["iocs", "reports", "jobs", "detections"].includes(k);
  return (
    <>
      <header className="detailtitle">
        <div>
          <div className="row">
            <Badge v={r.status} />
            {r.severity && <Badge v={r.severity} />}
            <span className="mutetext">{r.type}</span>
          </div>
          <h1>{r.name}</h1>
          <button
            className="plain muted"
            onClick={() =>
              navigator.clipboard.writeText(r.id).then(() => toast("ID copied"))
            }
          >
            <Clipboard />
            {r.id}
          </button>
        </div>
        <div className="row tools">
          {edit && (
            <button onClick={() => form()}>
              <Pencil />
              Edit
            </button>
          )}
          {access && states[k] && (
            <Menu label="Change status">
              {states[k].map((x) => (
                <button
                  key={x}
                  onClick={() =>
                    act(
                      "",
                      { status: x },
                      [
                        "Closed",
                        "Suppressed",
                        "False Positive",
                        "Disabled",
                        "Dismissed",
                      ].includes(x)
                        ? "Set status to " + x + "?"
                        : "",
                    )
                  }
                >
                  {x}
                </button>
              ))}
            </Menu>
          )}
          {can("reports") &&
            reports[k] &&
            (w.me.role !== "Incident Responder" ||
              ["incidents", "alerts"].includes(k)) && (
              <button
                className="primary"
                onClick={() =>
                  modal({
                    kind: "reports",
                    initial: {
                      name: r.name + " · " + reports[k],
                      target: r.id,
                      type: reports[k],
                    },
                  })
                }
              >
                <FileDown />
                Generate report
              </button>
            )}
          {((ioc && access && can("delete")) ||
            ((source || watch || report) && access)) && (
            <button className="danger" title="Delete" onClick={remove}>
              <Trash2 />
            </button>
          )}
        </div>
      </header>
      <div className="actions">
        {ioc && (
          <>
            <button
              onClick={() =>
                navigator.clipboard
                  .writeText(r.name)
                  .then(() => toast("IOC copied"))
              }
            >
              <Clipboard />
              Copy IOC
            </button>
            {access && (
              <>
                <button
                  className="primary"
                  disabled={pending}
                  title={
                    r.context
                      ? "Feed observations"
                      : w.me.demo
                        ? "Demo provider"
                        : "Use imported feed metadata"
                  }
                  onClick={() => act("enrich")}
                >
                  <RefreshCw />
                  Re-enrich IOC
                </button>
                <Menu align="left" label={"Verdict · " + r.verdict}>
                  {verdicts.map((v) => (
                    <button
                      key={v}
                      onClick={() =>
                        act("verdict", { verdict: v }, "Mark as " + v + "?")
                      }
                    >
                      {v}
                    </button>
                  ))}
                </Menu>
                <button
                  onClick={() =>
                    act(
                      "feedback",
                      { body: "Analyst flagged a false positive" },
                      "Submit false-positive feedback?",
                    )
                  }
                >
                  <Flag />
                  False positive
                </button>
              </>
            )}
            {can("alerts") && (
              <button
                onClick={() =>
                  form(null, "alerts", {
                    ioc: id,
                    indicator: r.name,
                    name: "Review " + r.name,
                    severity: r.severity,
                  })
                }
              >
                <Bell />
                Create alert
              </button>
            )}
            {can("incidents") && (
              <button
                onClick={() =>
                  form(null, "incidents", {
                    links: [id],
                    name: "Review " + r.name,
                    severity: r.severity,
                  })
                }
              >
                <BriefcaseBusiness />
                Create incident
              </button>
            )}
          </>
        )}
        {can("watch") &&
          ["iocs", "actors", "malware", "campaigns"].includes(k) && (
            <button
              onClick={() =>
                w.watchlists.length
                  ? form("watch")
                  : modal({ kind: "watchlists", initial: { items: [id] } })
              }
            >
              <Bookmark />
              Add to watchlist
            </button>
          )}
        {access && (alert || incident) && (
          <button onClick={() => form("assign")}>Assign</button>
        )}
        {alert && access && (
          <>
            {!r.incident && can("incidents") && (
              <>
                <button className="primary" onClick={() => form("escalate")}>
                  <ArrowUpRight />
                  Escalate to incident
                </button>
                {w.incidents.length > 0 && (
                  <button onClick={() => form("attach")}>
                    Link to incident
                  </button>
                )}
              </>
            )}
            <button
              onClick={() =>
                act("", {
                  snooze:
                    r.snooze > Date.now() / 1000
                      ? 0
                      : Math.floor(Date.now() / 1000) + 3600,
                })
              }
            >
              <Clock />
              {r.snooze > Date.now() / 1000 ? "Unsnooze" : "Snooze 1h"}
            </button>
            <button onClick={() => act("resolve", {}, "Resolve alert?")}>
              Resolve
            </button>
          </>
        )}
        {incident && (
          <>
            {access && (
              <button
                onClick={() =>
                  act(
                    "",
                    { status: r.status === "Closed" ? "Open" : "Closed" },
                    "Change incident status?",
                  )
                }
              >
                {r.status === "Closed" ? "Reopen" : "Close incident"}
              </button>
            )}
            {can("reports") &&
              ["pdf", "json"].map((f) => (
                <a
                  className="button"
                  href={"/api/" + url + "/report?format=" + f}
                  key={f}
                >
                  Export {f.toUpperCase()}
                </a>
              ))}
          </>
        )}
        {access && k === "detections" && can("alerts") && (
          <button
            onClick={() =>
              act(
                "",
                { status: "False Positive" },
                "Mark this detection and its linked alert as false positives?",
              )
            }
          >
            Mark false positive
          </button>
        )}
        {source && (
          <>
            <button disabled={pending} onClick={() => act("test")}>
              Test connection
            </button>
            <button
              className="primary"
              disabled={r.status !== "Enabled" || pending}
              onClick={() => act("sync")}
            >
              <Play />
              Sync now
            </button>
          </>
        )}
        {job && ["Queued", "Failed", "Cancelled"].includes(r.status) && (
          <button
            onClick={() =>
              act(
                r.status === "Queued" ? "cancel" : "retry",
                {},
                "Confirm job action?",
              )
            }
          >
            {r.status === "Queued" ? "Cancel" : "Retry"}
          </button>
        )}
        {report && (
          <>
            {["pdf", "csv", "json"].map((f) => (
              <a
                className="button"
                key={f}
                href={"/api/" + url + "/download?format=" + f}
              >
                <Download />
                {f.toUpperCase()}
              </a>
            ))}
            {access && (
              <button
                onClick={() =>
                  act(
                    "email",
                    {},
                    "Send to " +
                      w.me.email +
                      "?" +
                      (w.me.demo ? " (Demo delivery)" : ""),
                  )
                }
              >
                <Send />
                Email me
              </button>
            )}
          </>
        )}
        {!report && (
          <button
            onClick={async () => {
              await api("export/" + k + "/log/record", {});
              save(r, k);
            }}
          >
            <Download />
            JSON
          </button>
        )}
      </div>
      {report && (
        <section className="card pad stack">
          <h2>Report preview</h2>
          <div className="mutetext">
            {r.preview.organization} · {r.preview.generated}
          </div>
          <b>{r.preview.summary}</b>
          <p>{r.preview.recommendation}</p>
          <div className="row tools">
            {Object.entries(r.preview.counts).map(([x, n]) => (
              <span key={x}>
                <Badge v={x} /> {String(n)}
              </span>
            ))}
          </div>
          <div className="scroll">
            <table>
              <thead>
                <tr>
                  <th>First 20 records</th>
                  <th>Status</th>
                  <th>Severity</th>
                </tr>
              </thead>
              <tbody>
                {r.preview.rows.map((x) => (
                  <tr key={x.id}>
                    <td>{x.name}</td>
                    <td>{x.status}</td>
                    <td>{x.severity}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
      <div className="detailgrid">
        <div className="stack">
          {ioc && (
            <section className="card pad stack">
              <div className="between row">
                <h2>Risk assessment</h2>
                <strong className={"score " + r.severity.toLowerCase()}>
                  {r.score} / 100
                </strong>
              </div>
              <div className="risk">
                {Object.entries(r.reasons).map(([x, n]) => (
                  <div key={x}>
                    <span>{x}</span>
                    <progress
                      max={Math.max(24, Number(n))}
                      value={Math.max(0, Number(n))}
                    />
                    <b>
                      {Number(n) > 0 ? "+" : ""}
                      {String(n)}
                    </b>
                  </div>
                ))}
              </div>
              <small>Weighted points · rounded to the nearest integer</small>
              {!!r.observations?.length && (
                <>
                  <h2>Provider history</h2>
                  {r.observations.map((x, i) => (
                    <div className="connection" key={i}>
                      <div>
                        <b>{x.source}</b>
                        <small>
                          {date(x.checked || x.created, true)} ·{" "}
                          {x.reputation || "Unknown"}{" "}
                          {x.confidence
                            ? " · " + x.confidence + "% confidence"
                            : ""}
                        </small>
                      </div>
                      <Badge v={x.status || "Recorded"} />
                    </div>
                  ))}
                </>
              )}
              <div className="chips">
                {r.tags.map((t) => (
                  <button
                    disabled={!access}
                    key={t}
                    onClick={() =>
                      act(
                        "",
                        { tags: r.tags.filter((x) => x !== t) },
                        "Remove tag?",
                      )
                    }
                  >
                    {t} {access ? "×" : ""}
                  </button>
                ))}
              </div>
              {access && (
                <form
                  className="row"
                  onSubmit={async (e) => {
                    e.preventDefault();
                    await act("tags", { tags: tag });
                    tags("");
                  }}
                >
                  <input
                    required
                    placeholder="New tag"
                    value={tag}
                    onChange={(e) => tags(e.target.value)}
                  />
                  <button>Add tag</button>
                </form>
              )}
            </section>
          )}
          <section className="card pad">
            <h2>{job ? "Job results" : "Overview"}</h2>
            <Details r={r} />
          </section>
          {ioc && (
            <section className="card pad">
              <h2>Enrichment</h2>
              {r.enrichment ? (
                <Details r={r.enrichment} />
              ) : (
                <Empty text="No enrichment recorded" />
              )}
            </section>
          )}
          {watch && (
            <section className="card pad stack">
              <h2>Watched items</h2>
              {r.items.map((i) => {
                const x = all.find((y) => y.id === i);
                return (
                  <div key={i} className="row between">
                    {x ? <Link to={path(x)}>{x.name}</Link> : i}
                    {access && (
                      <button
                        onClick={() =>
                          act(
                            "",
                            { items: r.items.filter((z) => z !== i) },
                            "Remove watchlist item?",
                          )
                        }
                      >
                        <X />
                      </button>
                    )}
                  </div>
                );
              })}
            </section>
          )}
        </div>
        <div className="stack">
          {!report && !job && !source && (
            <section className="card pad stack">
              <div className="row between">
                <h2>Relationships</h2>
                <Link className="go" to={"/correlations?root=" + id}>
                  <Network />
                  Explore
                </Link>
              </div>
              {access &&
                [
                  "incidents",
                  "actors",
                  "malware",
                  "campaigns",
                  "iocs",
                ].includes(k) && (
                  <button onClick={() => form("link")}>
                    <Link2 />
                    Link records
                  </button>
                )}
              {r.relationships.length ? (
                r.relationships.slice(0, 8).map((x, i) => (
                  <Link className="row between" key={i} to={path(x)}>
                    <span className="clip">{x.name}</span>
                    <em>
                      {x.reason} · {x.confidence}%
                    </em>
                  </Link>
                ))
              ) : (
                <Empty text="No relationships" />
              )}
            </section>
          )}
          <section className="card pad stack">
            <h2>{job ? "Job log" : "Activity timeline"}</h2>
            {access && !report && !job && (
              <form
                className="stack"
                onSubmit={async (e) => {
                  e.preventDefault();
                  await act(type, { body: note });
                  text("");
                }}
              >
                {incident && (
                  <select
                    aria-label="Event type"
                    value={type}
                    onChange={(e) => method(e.target.value)}
                  >
                    {["notes", "evidence", "timeline", "remediation"].map(
                      (k) => (
                        <option key={k} value={k}>
                          {title(k)}
                        </option>
                      ),
                    )}
                  </select>
                )}
                <textarea
                  required
                  value={note}
                  onChange={(e) => text(e.target.value)}
                  placeholder={
                    type === "evidence"
                      ? "Evidence reference or description"
                      : "Add a note…"
                  }
                />
                <button>
                  Add{" "}
                  {type === "notes"
                    ? "note"
                    : type === "timeline"
                      ? "timeline event"
                      : type}
                </button>
              </form>
            )}
            <div className="timeline">
              {job && (
                <div>
                  {r.status} · Attempt {r.attempt} · {r.progress}% {r.error}
                </div>
              )}
              {r.timeline.map((e, i) => (
                <div key={i}>
                  <b>{e.title}</b>
                  <p>{e.body}</p>
                  <em>
                    {e.actor} · {date(e.created, true)}
                  </em>
                </div>
              ))}
            </div>
          </section>
        </div>
      </div>
    </>
  );
}
export function Graph() {
  const { all, ws: w } = useApp(),
    [f, params] = useSearchParams();
  const [scale, zoom] = useState(1),
    [x, move] = useState([0, 0]),
    [kind, set] = useState(""),
    [edge, reason] = useState(""),
    [timeline, mode] = useState(false),
    [filter, search] = useState("");
  const ref = useRef<SVGSVGElement>(null),
    drag = useRef<any>(null);
  const pool = all.filter((x) =>
    [
      "actors",
      "campaigns",
      "iocs",
      "malware",
      "incidents",
      "alerts",
      "detections",
      "watchlists",
    ].includes(x.kind),
  );
  const target = f.get("root"),
    cached = pool.find((x) => x.id === target);
  const selected = useQuery({
    queryKey: ["graphroot", target],
    queryFn: () =>
      api("lookups/records?root=" + encodeURIComponent(target || "")),
    enabled: !!target && !cached,
  });
  const matches = useQuery({
    queryKey: ["graphfind", filter],
    queryFn: () => api("lookups/records?q=" + encodeURIComponent(filter)),
    enabled: !!filter,
  });
  const root = target ? cached || selected.data?.[0] : w.actors[0] || pool[0];
  const q = query(
    root ? root.kind + "/" + root.id + "/relationships" : "dashboard/summary",
  );
  if (!root && target && !selected.data) return <Loading q={selected} />;
  if (!root)
    return (
      <Empty text={target ? "Record unavailable" : "Create a record first"} />
    );
  if (!q.data) return <Loading q={q} />;
  const data = q.data
    .filter(
      (x) => (!kind || kind === x.kind) && (!edge || x.reason.includes(edge)),
    )
    .slice(0, 14);
  const colors = [
    "#579fff",
    "#29cabd",
    "#fbad51",
    "#f3708c",
    "#6ca9ff",
    "#28bfcf",
  ];
  const options = (filter ? matches.data || [] : pool)
    .filter((x) => x.name.toLowerCase().includes(filter.toLowerCase()))
    .slice(0, 100);
  function expand(i) {
    params({ root: i });
  }
  async function png() {
    const svg = ref.current!;
    const img = new Image();
    img.src =
      "data:image/svg+xml;charset=utf-8," +
      encodeURIComponent(new XMLSerializer().serializeToString(svg));
    await img.decode();
    const canvas = document.createElement("canvas");
    canvas.width = 1800;
    canvas.height = 1100;
    const ctx = canvas.getContext("2d")!;
    ctx.fillStyle = "#111521";
    ctx.fillRect(0, 0, 1800, 1100);
    ctx.drawImage(img, 0, 0, 1800, 1100);
    canvas.toBlob((b) => save(b, "graph", "png"));
  }
  return (
    <>
      <header>
        <h1>Correlations</h1>
        <div className="row">
          <button onClick={() => mode(!timeline)}>
            {timeline ? "Graph" : "Timeline"}
          </button>
          <button onClick={() => save({ root, data }, "graph")}>JSON</button>
          {!timeline && <button onClick={png}>PNG</button>}
        </div>
      </header>
      <section className="card pad stack">
        <div className="toolbar">
          <input
            placeholder="Find a node…"
            value={filter}
            onChange={(e) => search(e.target.value)}
          />
          <select
            aria-label="Root node"
            value={root.id}
            onChange={(e) => expand(e.target.value)}
          >
            {[root, ...options.filter((x) => x.id !== root.id)].map((x) => (
              <option key={x.id} value={x.id}>
                {x.name}
              </option>
            ))}
          </select>
          <select
            aria-label="Node type"
            value={kind}
            onChange={(e) => set(e.target.value)}
          >
            <option value="">All nodes</option>
            {Array.from(new Set<string>(q.data.map((x) => x.kind))).map((x) => (
              <option value={x} key={x}>
                {labels[x]}
              </option>
            ))}
          </select>
          <select
            aria-label="Edge type"
            value={edge}
            onChange={(e) => reason(e.target.value)}
          >
            <option value="">All relationships</option>
            {Array.from(
              new Set<string>(q.data.flatMap((x) => x.reason.split(" + "))),
            ).map((x) => (
              <option key={x}>{x}</option>
            ))}
          </select>
          {!timeline && (
            <>
              <button
                aria-label="Zoom out"
                onClick={() => zoom(Math.max(0.5, scale - 0.2))}
              >
                <ZoomOut />
              </button>
              <button
                aria-label="Zoom in"
                onClick={() => zoom(Math.min(3, scale + 0.2))}
              >
                <ZoomIn />
              </button>
            </>
          )}
        </div>
        <Link className="accent" to={path(root)}>
          Open {root.name} ↗
        </Link>
        {!data.length ? (
          <Empty text="No related nodes" />
        ) : timeline ? (
          <div className="timeline">
            {[...data]
              .sort((a, b) => b.created - a.created)
              .map((x) => (
                <div key={x.id}>
                  <Link to={path(x)}>{x.name}</Link> · {x.reason} ·{" "}
                  {date(x.created, true)}
                </div>
              ))}
          </div>
        ) : (
          <>
            <svg
              ref={ref}
              className="graph"
              viewBox="0 0 900 550"
              width="900"
              height="550"
              onPointerDown={(e) => {
                drag.current = [e.clientX - x[0], e.clientY - x[1]];
              }}
              onPointerMove={(e) => {
                if (drag.current && e.buttons)
                  move([
                    e.clientX - drag.current[0],
                    e.clientY - drag.current[1],
                  ]);
              }}
              onPointerUp={() => (drag.current = null)}
            >
              <g
                transform={
                  "translate(" +
                  (450 + x[0]) +
                  "," +
                  (275 + x[1]) +
                  ") scale(" +
                  scale +
                  ")"
                }
                fontFamily="sans-serif"
                fontSize="12"
                textAnchor="middle"
                fill="#e8e9ff"
              >
                {data.map((z, i) => {
                  const angle = (i * 2 * Math.PI) / data.length,
                    a = Math.cos(angle) * 323,
                    b = Math.sin(angle) * 218,
                    c = colors[i % colors.length];
                  return (
                    <g key={z.id}>
                      <line x2={a} y2={b} stroke={c} opacity=".6" />
                      <text x={a * 0.63} y={b * 0.63} fill="#e5e5fa">
                        {z.confidence}%
                      </text>
                      <g
                        role="button"
                        tabIndex={0}
                        onClick={() => expand(z.id)}
                        onKeyDown={(e) => e.key === "Enter" && expand(z.id)}
                      >
                        <title>{z.reason + " · " + z.name}</title>
                        <circle cx={a} cy={b} r={14} fill={c} />
                        <text x={a} y={b + 32}>
                          {z.name.slice(0, 22)}
                        </text>
                      </g>
                    </g>
                  );
                })}
                <circle r="32" fill="#2668b8" />
                <text y={4}>{root.kind.toUpperCase()}</text>
                <text y={50}>{root.name.slice(0, 28)}</text>
              </g>
            </svg>
            <span className="mutetext">
              Select a node to expand it. Edge labels show confidence. Showing
              up to 14 connections.
            </span>
            <div className="grid3">
              {data.map((z, i) => (
                <Link className="clip" key={z.id} to={path(z)}>
                  <span style={{ color: colors[i % 6] }}>● {z.reason}</span> ·{" "}
                  {z.name}
                </Link>
              ))}
            </div>
          </>
        )}
      </section>
    </>
  );
}
export function Health() {
  const q = query("system/health", 12000),
    { ws } = useApp();
  return (
    <>
      <header>
        <h1>System Health</h1>
        <button onClick={() => q.refetch()}>
          <RefreshCw />
          Refresh
        </button>
      </header>
      {!q.data ? (
        <Loading q={q} />
      ) : (
        <div className="grid3">
          {Object.entries(q.data).map(([k, v]) => (
            <section className="card pad stack" key={k}>
              <span className="mutetext">{k}</span>
              <h2>{pretty(v)}</h2>
            </section>
          ))}
          {ws["data-sources"].map((x) => (
            <Link key={x.id} className="card pad row between" to={path(x)}>
              {x.name}
              <Badge v={x.health} />
            </Link>
          ))}
        </div>
      )}
    </>
  );
}
export function Profile() {
  const { ws, mutate } = useApp(),
    [key, set] = useState("");
  return (
    <>
      <header>
        <h1>My profile</h1>
      </header>
      <div className="detailgrid">
        <section className="card pad stack">
          <h2>{ws.me.name}</h2>
          <p>
            {ws.me.email} · {ws.me.role}
          </p>
          <h3>Change password</h3>
          <form
            className="stack"
            onSubmit={async (e) => {
              e.preventDefault();
              const f = e.currentTarget;
              await mutate(
                "auth/password",
                Object.fromEntries(new FormData(f)),
              );
              f.reset();
            }}
          >
            <label>
              Current password
              <input name="current" type="password" required />
            </label>
            <label>
              New password
              <input name="password" type="password" minLength={12} required />
            </label>
            <button>Change password</button>
          </form>
        </section>
        <section className="card pad stack">
          <h2>Two-factor authentication</h2>
          <Badge v={ws.me.totp ? "Enabled" : "Disabled"} />
          <form
            className="stack"
            onSubmit={async (e) => {
              e.preventDefault();
              const f = e.currentTarget;
              const x = await mutate(
                "auth/totp",
                Object.fromEntries(new FormData(f)),
              );
              set(x.key || "");
              if (!x.key) f.reset();
            }}
          >
            <label>
              Password
              <input name="password" required type="password" />
            </label>
            {key && (
              <>
                Add this secret to your authenticator app<code>{key}</code>
              </>
            )}
            {(key || ws.me.totp) && (
              <label>
                Authenticator code
                <input name="code" required />
              </label>
            )}
            <button>
              {ws.me.totp
                ? "Disable"
                : key
                  ? "Confirm setup"
                  : "Set up authenticator"}
            </button>
          </form>
        </section>
      </div>
    </>
  );
}
export function SettingsPage() {
  const { ws, mutate } = useApp(),
    [tab, set] = useState("users"),
    [v, change] = useState({ ...ws.me.config, name: ws.me.org });
  const roles = query("roles?limit=500"),
    users = query("users?limit=500"),
    keys = query("keys");
  const queryMap = { roles, users, keys };
  const selected = queryMap[tab];
  return (
    <>
      <header>
        <h1>Administration</h1>
      </header>
      <div className="tabs">
        {["users", "roles", "keys", "Organization", "Scoring"].map((x) => (
          <button
            key={x}
            className={tab === x ? "selected" : ""}
            onClick={() => set(x)}
          >
            {labels[x] || x}
          </button>
        ))}
      </div>
      {selected ? (
        selected.data && roles.data ? (
          <Table
            key={tab}
            kind={tab}
            custom={selected.data.items}
            admin={{ roles: roles.data.items, permissions: ws.me.permissions }}
          />
        ) : (
          <Loading q={selected} />
        )
      ) : (
        <section className="card pad stack settings">
          <h2>
            {tab === "Scoring"
              ? "Risk scoring weights"
              : "Organization and system settings"}
          </h2>
          <form
            className="stack"
            onSubmit={async (e) => {
              e.preventDefault();
              if (
                confirmAction("Apply these settings across the organization?")
              )
                await mutate("settings", v);
            }}
          >
            <div className="fields">
              {Object.entries(tab === "Scoring" ? v.weights : v)
                .filter(([x]) => !["weights", "cleanup", "logo"].includes(x))
                .map(([x, n]) => {
                  const onChange = (e) => {
                    const y =
                      typeof n === "number"
                        ? +e.target.value
                        : typeof n === "boolean"
                          ? e.target.checked
                          : e.target.value;
                    change(
                      tab === "Scoring"
                        ? { ...v, weights: { ...v.weights, [x]: y } }
                        : { ...v, [x]: y },
                    );
                  };
                  return (
                    <label key={x}>
                      {{
                        retention: "Archived IOC retention (days)",
                        attempts: "Failed logins before lockout",
                        rate: "Requests per minute",
                        threshold: "Detection threshold",
                        maxUpload: "Maximum upload (MB)",
                        poll: "Default polling (minutes)",
                        retries: "Job retries",
                      }[x] || title(x)}
                      {["defaultSeverity", "dateFormat"].includes(x) ? (
                        <select value={String(n)} onChange={onChange}>
                          {(x === "dateFormat"
                            ? ["MMM DD", "DD/MM"]
                            : levels
                          ).map((y) => (
                            <option key={y}>{y}</option>
                          ))}
                        </select>
                      ) : typeof n === "boolean" ? (
                        <input
                          checked={n}
                          onChange={onChange}
                          type="checkbox"
                        />
                      ) : (
                        <input
                          value={String(n)}
                          required
                          type={typeof n === "number" ? "number" : "text"}
                          onChange={onChange}
                        />
                      )}
                    </label>
                  );
                })}
            </div>
            {tab === "Organization" && (
              <label>
                Organization logo · PNG or JPEG, up to 100 KB
                <input
                  type="file"
                  accept="image/png,image/jpeg"
                  onChange={(e) => {
                    const file = e.target.files?.[0];
                    if (!file) return;
                    if (
                      file.size > 102400 ||
                      !["image/png", "image/jpeg"].includes(file.type)
                    ) {
                      alert("Choose a PNG or JPEG up to 100 KB");
                      return;
                    }
                    const reader = new FileReader();
                    reader.onload = () => change({ ...v, logo: reader.result });
                    reader.readAsDataURL(file);
                  }}
                />
                {v.logo && (
                  <button
                    type="button"
                    onClick={() => change({ ...v, logo: "" })}
                  >
                    Remove logo
                  </button>
                )}
              </label>
            )}
            <button className="primary">Save settings</button>
          </form>
        </section>
      )}
    </>
  );
}
