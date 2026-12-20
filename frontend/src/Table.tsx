import { useQuery } from "@tanstack/react-query";
import { Loading } from "./core";
import { useState, useEffect } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import {
  Plus,
  Download,
  Upload as Up,
  SlidersHorizontal,
  ArrowDownUp,
  ChevronLeft,
  ChevronRight,
  Pencil,
  Trash2,
  MoreHorizontal,
  Bookmark,
  Play,
  RotateCcw,
  Copy,
  UserX,
} from "lucide-react";
import {
  useApp,
  Badge,
  Menu,
  SearchBox,
  Empty,
  ago,
  date,
  pretty,
  num,
  api,
  save,
  title,
  labels,
  one,
  states,
  uniq,
  perms,
  confirmAction,
  path,
  Modal,
} from "./core";
import { Upload } from "./Forms";
const columns = {
  iocs: "name type score severity confidence reputation status last first sources alerts tags",
  alerts:
    "name severity status indicator owner created rule source asset confidence type id",
  incidents: "name severity status priority owner team created type assets id",
  actors: "name region motivation sectors confidence updated tags",
  malware: "name category platforms techniques updated",
  campaigns: "name status sectors confidence start end updated",
  watchlists: "name status threshold matches items notify updated",
  "data-sources": "name type status health success total poll endpoint",
  jobs: "name task status progress fetched added changed failed created duration",
  reports: "name type status count author created",
  schedules: "name days status next",
  detections:
    "name severity asset event source score confidence status alertStatus created",
  users: "name email role status last",
  roles: "name permissions builtin",
  keys: "name created expires",
  "audit-logs":
    "created actor action resource target result ip agent request_id",
};
const filters = {
  iocs: "type severity reputation status sources tags country",
  alerts: "severity status rule type owner source",
  incidents: "severity status owner priority team",
  actors: "region motivation tags",
  malware: "category platforms",
  campaigns: "status sectors",
  watchlists: "status",
  "data-sources": "type status",
  jobs: "name status task",
  reports: "type author",
  detections: "severity source status asset",
  "audit-logs": "actor action resource result",
};
const names = {
  iocs: "Indicator",
  alerts: "Alert",
  incidents: "Incident",
  detections: "Matched IOC",
  jobs: "Job / source",
};
const headings = {
  first: "First seen",
  last: "Last seen",
  success: "Last sync",
  score: "Risk score",
  poll: "Interval",
  created: "Created",
  alerts: "Alerts",
  asset: "Affected asset",
  indicator: "Matched IOC",
  items: "Items",
  builtin: "Built-in",
  target: "Resource ID",
};
export function Table({ kind: k, custom, admin }: any) {
  const { ws: w, can, mutate, modal, toast, reload } = useApp();
  const nav = useNavigate(),
    [searchParams, setParams] = useSearchParams();
  const [page, pageSet] = useState(0),
    [size, resize] = useState(15),
    [sort, order] = useState(""),
    [asc, dir] = useState(true),
    [sel, select] = useState<string[]>([]),
    [show, filtersOpen] = useState(false),
    [upload, open] = useState(false),
    [audit, inspect] = useState<any>();
  const access = can(perms[k]),
    bulk = access && ["alerts", "iocs"].includes(k);
  const f = Object.fromEntries(searchParams),
    query = f.q || "";
  const change = (key, v) => {
    const x = new URLSearchParams(searchParams);
    v ? x.set(key, v) : x.delete(key);
    setParams(x, { replace: true });
  };
  useEffect(() => {
    pageSet(0);
    select([]);
  }, [searchParams, k]);
  const fields = columns[k].split(" "),
    source = custom || w[k] || [];
  const value = (r, c) =>
    c === "alerts"
      ? (r.alerts ?? w.alerts.filter((x) => x.ioc === r.id).length)
      : c === "alertStatus"
        ? (r.alertStatus ?? w.alerts.find((x) => x.id === r.alert)?.status)
        : c === "duration" && r.end
          ? r.end - (r.start || r.created) + "s"
          : c === "role"
            ? admin?.roles.find((x) => x.id === r.role)?.name
            : r[c];
  const remote = !admin;
  const facets = useQuery({
    queryKey: ["facets", k],
    queryFn: () => api("lookups/filters/" + k),
    enabled: remote && show,
  });
  const endpoint = (number, limit) =>
    k +
    "?" +
    new URLSearchParams({
      ...f,
      page: String(number),
      limit: String(limit),
      sort: sort || "created",
      order: sort && asc ? "asc" : "desc",
    });
  const url = endpoint(page + 1, size),
    result = useQuery({
      queryKey: [url],
      queryFn: () => api(url),
      enabled: remote,
      retry: false,
      refetchInterval: k === "jobs" ? 3000 : 60000,
    });
  let data = remote
    ? result.data?.items || []
    : source.filter((r) =>
        Object.values(r).join(" ").toLowerCase().includes(query.toLowerCase()),
      );
  useEffect(() => {
    if (remote && result.data && page > 0 && !result.data.items.length)
      pageSet(Math.max(0, Math.ceil(result.data.total / size) - 1));
  }, [remote, result.data, page, size]);
  if (sort && !remote)
    data = [...data].sort(
      (a, b) =>
        pretty(value(a, sort)).localeCompare(
          pretty(value(b, sort)),
          undefined,
          { numeric: true },
        ) * (asc ? 1 : -1),
    );
  const total = remote ? result.data?.total || 0 : data.length,
    p = Math.min(page, Math.max(0, Math.ceil(total / size) - 1)),
    items = remote ? data : data.slice(p * size, (p + 1) * size);
  const all = items.length > 0 && items.every((x) => sel.includes(x.id));
  function edit(r?, mode?) {
    modal({ kind: k, record: r, mode, ...admin });
  }
  async function remove(r) {
    if (confirmAction("Delete " + r.name + "?"))
      await mutate(k + "/" + r.id, {}, "DELETE");
  }
  async function exportRows(format) {
    try {
      const records = remote ? [] : [...data];
      if (remote)
        for (let n = 1; n <= Math.ceil(total / 500); n++) {
          const chunk = await api(endpoint(n, 500));
          records.push(...chunk.items);
          if (chunk.items.length < 500) break;
        }
      await api("export/" + k + "/log/record", {});
      save(
        sel.length ? records.filter((x) => sel.includes(x.id)) : records,
        k,
        format,
      );
    } catch (error: any) {
      toast(error.message);
    }
  }
  async function batch(action, payload = {}) {
    if (!confirmAction("Update " + sel.length + " selected records?")) return;
    await mutate(k + "/bulk-update", { ids: sel, action, ...payload });
    select([]);
  }
  function cell(r, c) {
    const x = value(r, c);
    if (!x && x !== 0) return "—";
    if (c === "name") {
      const internal = admin || k === "schedules";
      return internal ? (
        <b>{x}</b>
      ) : (
        <Link to={path(r)} className="clip strong" title={x}>
          {x}
        </Link>
      );
    }
    if (
      [
        "status",
        "severity",
        "health",
        "result",
        "reputation",
        "alertStatus",
      ].includes(c)
    )
      return <Badge v={x} />;
    if (
      [
        "last",
        "first",
        "created",
        "updated",
        "success",
        "next",
        "expires",
      ].includes(c)
    )
      return (
        <span title={date(x, true)}>
          {["next", "expires"].includes(c) ? date(x, true) : ago(x)}
        </span>
      );
    if (c === "progress") return <progress max="100" value={x} />;
    if (c === "score")
      return <b className={"score " + r.severity?.toLowerCase()}>{x}</b>;
    if (c === "confidence") return x + "%";
    if (c === "items") return x.length;
    if (c === "poll") return x + " min";
    if (c === "indicator") return <Link to={"/iocs/" + r.ioc}>{x}</Link>;
    return (
      <span className="clip" title={pretty(x)}>
        {pretty(x)}
      </span>
    );
  }
  const grant =
    access && !["jobs", "schedules", "detections", "audit-logs"].includes(k);
  return (
    <>
      <header>
        {!admin && (
          <div className="row">
            <h1>{labels[k]}</h1>
            <span className="count">{num(total)}</span>
          </div>
        )}
        <div className="row tools">
          {access && ["iocs", "detections"].includes(k) && (
            <button
              className={k === "detections" ? "primary" : ""}
              onClick={() => open(true)}
            >
              <Up />
              {k === "iocs" ? "Import" : "Upload logs"}
            </button>
          )}
          {k === "jobs" && access && (
            <button className="primary" onClick={() => edit(null, "run")}>
              <Play />
              Run job
            </button>
          )}
          {k === "reports" && access && (
            <Link className="button" to="/schedules">
              Schedules
            </Link>
          )}
          {grant && (
            <button className="primary" onClick={() => edit()}>
              <Plus />
              {k === "reports" ? "Generate report" : "Create " + one[k]}
            </button>
          )}
        </div>
      </header>
      <section className="card tablecard">
        <div className="toolbar">
          <SearchBox
            value={query}
            set={(v) => change("q", v)}
            placeholder={"Search " + labels[k].toLowerCase() + "…"}
          />
          <button
            onClick={() => filtersOpen(!show)}
            className={show ? "selected" : ""}
          >
            <SlidersHorizontal />
            Filters
          </button>
          {k === "iocs" && (
            <Menu
              label={
                <>
                  <Bookmark />
                  Saved
                </>
              }
              align="left"
            >
              <button
                onClick={() =>
                  modal({
                    kind: "searches",
                    initial: { query: searchParams.toString() },
                  })
                }
              >
                Save current filters
              </button>
              {w.searches.map((x) => (
                <div className="row" key={x.id}>
                  <button onClick={() => setParams(x.query)}>{x.name}</button>
                  <button
                    aria-label="Remove search"
                    onClick={() =>
                      confirmAction("Delete search?") &&
                      mutate("searches/" + x.id, {}, "DELETE")
                    }
                  >
                    <Trash2 />
                  </button>
                </div>
              ))}
            </Menu>
          )}
          <span className="grow" />
          <Menu
            label={
              <>
                <Download />
                Export
              </>
            }
          >
            {["csv", "json"].map((x) => (
              <button key={x} onClick={() => exportRows(x)}>
                {x.toUpperCase()} · {sel.length || total} records
              </button>
            ))}
          </Menu>
        </div>
        {show && (
          <div className="filters">
            {(filters[k] || "")
              .split(" ")
              .filter(Boolean)
              .map((key) => (
                <label key={key}>
                  {key === "name" ? "Source" : title(key)}
                  <select
                    value={f[key] || ""}
                    onChange={(e) => change(key, e.target.value)}
                  >
                    <option value="">All</option>
                    {uniq([
                      ...(facets.data?.[key] || source.flatMap((r) => r[key])),
                      f[key],
                    ]).map((x) => (
                      <option key={x}>{x}</option>
                    ))}
                  </select>
                </label>
              ))}
            {["after", "before", ...(k === "iocs" ? ["seen", "min"] : [])].map(
              (x) => (
                <label key={x}>
                  {
                    {
                      after: "Created from",
                      before: "Created through",
                      seen: "Last seen from",
                      min: "Min. confidence",
                    }[x]
                  }
                  <input
                    type={x === "min" ? "number" : "date"}
                    min="0"
                    max={x === "min" ? 100 : undefined}
                    value={f[x] || ""}
                    onChange={(e) => change(x, e.target.value)}
                  />
                </label>
              ),
            )}
            {k === "iocs" && (
              <label className="check">
                <input
                  type="checkbox"
                  checked={!!f.exact}
                  onChange={(e) =>
                    change("exact", e.target.checked ? "yes" : "")
                  }
                />
                Exact value
              </label>
            )}
          </div>
        )}
        {Object.keys(f).length > 0 && (
          <div className="chips">
            {Object.entries(f).map(([key, x]) => (
              <button key={key} onClick={() => change(key, "")}>
                {key} · {x} ×
              </button>
            ))}
            <button className="plain" onClick={() => setParams({})}>
              Clear all
            </button>
          </div>
        )}
        {!!sel.length && (
          <div className="toolbar">
            {sel.length} selected{" "}
            <Menu label="Set status" align="left">
              {states[k].map((x) => (
                <button key={x} onClick={() => batch("edit", { status: x })}>
                  {x}
                </button>
              ))}
            </Menu>
            {k === "iocs" ? (
              <>
                <button
                  onClick={() => {
                    const t = prompt("Add tags, separated by commas");
                    if (t) batch("tags", { tags: t });
                  }}
                >
                  Add tags
                </button>
                <button
                  disabled={sel.length > 25}
                  title="Process up to 25 IOCs in the background"
                  onClick={() => batch("queue-enrichment")}
                >
                  Queue enrichment
                </button>
                {can("delete") && (
                  <button
                    className="danger"
                    onClick={() =>
                      confirmAction("Delete selected IOCs?") && batch("delete")
                    }
                  >
                    Delete
                  </button>
                )}
              </>
            ) : (
              <Menu label="Assign" align="left">
                {w.people.map((x) => (
                  <button key={x} onClick={() => batch("assign", { owner: x })}>
                    {x}
                  </button>
                ))}
              </Menu>
            )}
            <button onClick={() => select([])}>Clear</button>
          </div>
        )}
        <div className="scroll">
          <table>
            <thead>
              <tr>
                {bulk && (
                  <th>
                    <input
                      aria-label="Select page"
                      type="checkbox"
                      checked={all}
                      onChange={() =>
                        select(
                          all
                            ? sel.filter((i) => !items.some((r) => r.id === i))
                            : uniq([...sel, ...items.map((x) => x.id)]),
                        )
                      }
                    />
                  </th>
                )}
                {fields.map((c) => (
                  <th key={c}>
                    <button
                      className="plain"
                      onClick={() => {
                        order(c);
                        dir(sort === c ? !asc : true);
                      }}
                    >
                      {(c === "name" && names[k]) || headings[c] || title(c)}
                      <ArrowDownUp size={12} />
                    </button>
                  </th>
                ))}
                <th />
              </tr>
            </thead>
            <tbody>
              {items.map((r) => (
                <tr key={r.id}>
                  {bulk && (
                    <td>
                      <input
                        type="checkbox"
                        aria-label={"Select " + r.name}
                        checked={sel.includes(r.id)}
                        onChange={() =>
                          select(
                            sel.includes(r.id)
                              ? sel.filter((x) => x !== r.id)
                              : [...sel, r.id],
                          )
                        }
                      />
                    </td>
                  )}
                  {fields.map((c) => (
                    <td key={c}>{cell(r, c)}</td>
                  ))}
                  <td>
                    <div className="row">
                      {admin || k === "schedules" ? (
                        <>
                          {k === "users" && (
                            <>
                              <button onClick={() => edit(r, "reset")}>
                                Reset
                              </button>
                              <button
                                onClick={() =>
                                  confirmAction("Force logout?") &&
                                  mutate("users/" + r.id + "/logout", {})
                                }
                              >
                                Force logout
                              </button>
                            </>
                          )}
                          {k === "roles" && (
                            <button
                              title="Clone role"
                              onClick={() =>
                                modal({
                                  kind: k,
                                  initial: {
                                    name: r.name + " copy",
                                    permissions: r.permissions,
                                  },
                                  ...admin,
                                })
                              }
                            >
                              <Copy />
                            </button>
                          )}
                          {k !== "keys" &&
                            !(
                              k === "roles" &&
                              [
                                "Super Administrator",
                                "Incident Responder",
                              ].includes(r.name)
                            ) && (
                              <button title="Edit" onClick={() => edit(r)}>
                                <Pencil />
                              </button>
                            )}
                          {k !== "users" && !r.builtin && (
                            <button title="Delete" onClick={() => remove(r)}>
                              <Trash2 />
                            </button>
                          )}
                        </>
                      ) : k === "audit-logs" ? (
                        <button onClick={() => inspect(r)}>Inspect</button>
                      ) : (
                        <Link to={path(r)} aria-label="Details">
                          <ChevronRight />
                        </Link>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {remote && !result.data ? (
          <Loading q={result} />
        ) : (
          !total && (
            <Empty
              text={
                Object.keys(f).length
                  ? "No records match your filters"
                  : "No records yet"
              }
            >
              {Object.keys(f).length > 0 && (
                <button onClick={() => setParams({})}>Reset filters</button>
              )}
            </Empty>
          )
        )}
        <footer>
          <span>
            {total ? p * size + 1 : 0}–{Math.min((p + 1) * size, total)} of{" "}
            {num(total)}
          </span>
          <span className="grow" />
          <select
            aria-label="Rows per page"
            value={size}
            onChange={(e) => {
              resize(+e.target.value);
              pageSet(0);
            }}
          >
            {[15, 30, 60, 100].map((n) => (
              <option key={n} value={n}>
                {n} rows
              </option>
            ))}
          </select>
          <button
            disabled={!p}
            aria-label="Previous page"
            onClick={() => pageSet(p - 1)}
          >
            <ChevronLeft />
          </button>
          <button
            disabled={(p + 1) * size >= total}
            aria-label="Next page"
            onClick={() => pageSet(p + 1)}
          >
            <ChevronRight />
          </button>
        </footer>
      </section>
      {upload && <Upload kind={k} close={() => open(false)} />}
      {audit && (
        <Modal name="Audit event" close={() => inspect(null)}>
          <div className="pad stack">
            {Object.entries(audit).map(([k, v]) => (
              <div key={k}>
                {title(k)} · {pretty(v)}
              </div>
            ))}
          </div>
        </Modal>
      )}
    </>
  );
}
