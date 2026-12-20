import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import {
  Database,
  ShieldAlert,
  BriefcaseBusiness,
  CalendarDays,
  RefreshCw,
  Download,
  ArrowUpRight,
  ArrowDownRight,
  RadioTower,
  Globe,
  Monitor,
  Layers,
  FileKey,
  ExternalLink,
  ChevronRight,
  Maximize2,
  Activity,
  Plus,
  TriangleAlert,
  Hash,
  Link2,
  ScanLine,
} from "lucide-react";
import {
  Area,
  AreaChart,
  ResponsiveContainer,
  CartesianGrid,
  XAxis,
  YAxis,
  Tooltip,
  PieChart,
  Pie,
  Cell,
} from "recharts";
import {
  ago,
  Badge,
  date,
  num,
  useApp,
  Menu,
  Go,
  Empty,
  query,
  Loading,
  Modal,
  path,
  levels,
} from "./core";
import dots from "./map.json";
const colors = [
  "#549eff",
  "#2fc4af",
  "#85b5dc",
  "#ffb45b",
  "#8e97a6",
  "#6ad4fc",
  "#97a6bd",
];
const geo = {
  "United States": [-99, 38],
  China: [105, 35],
  Russia: [90, 58],
  Germany: [10, 51],
  Brazil: [-53, -10],
  Netherlands: [5, 52],
  "United Kingdom": [-5, 55],
  India: [78, 22],
  Canada: [-115, 55],
  Australia: [134, -25],
  Japan: [139, 36],
  "South Africa": [24, -30],
  France: [2, 44],
  Singapore: [103, 2],
  Mexico: [-104, 22],
  Indonesia: [119, -7],
  Spain: [-5, 40],
  Sweden: [17, 64],
};
function World({ data }: any) {
  const [focus, set] = useState("");
  const nav = useNavigate();
  return (
    <div className="world">
      <svg viewBox="0 0 500 224" role="group" aria-label="Country distribution">
        <path
          d={dots}
          stroke="var(--land)"
          strokeWidth="2.65"
          strokeLinecap="round"
          fill="none"
        />
        {data.map(([k, c], i) => {
          if (!geo[k]) return null;
          const [lon, lat] = geo[k],
            r = 2.7 + (4 * c) / data[0][1];
          const color = i < 3 ? "#ff6367" : i < 7 ? "#ffac4b" : "#529bff";
          return (
            <g
              key={k}
              role="link"
              tabIndex={0}
              aria-label={k + " " + c}
              transform={
                "translate(" +
                (lon + 180) * 1.39 +
                "," +
                (83 - lat) * 1.56 +
                ")"
              }
              onMouseEnter={() => set(k)}
              onMouseLeave={() => set("")}
              onFocus={() => set(k)}
              onBlur={() => set("")}
              onClick={() => nav("/iocs?country=" + encodeURIComponent(k))}
              onKeyDown={(e) =>
                e.key === "Enter" &&
                nav("/iocs?country=" + encodeURIComponent(k))
              }
              fill={color}
            >
              <circle r={r * 3} opacity=".12" />
              <circle r={r * 1.85} opacity=".24" stroke={color} />
              <circle r={r * 0.88} stroke="white" strokeWidth=".6" />
            </g>
          );
        })}
      </svg>
      {focus && (
        <span className="mapTip">
          {focus} · {data.find((a) => a[0] === focus)?.[1]} IOCs
        </span>
      )}
    </div>
  );
}
function Metric({ name, icon: Icon, color, to, days, stats }: any) {
  const { total, recent, old, spark: seriesData } = stats;
  const diff = recent - old,
    Up = diff >= 0 ? ArrowUpRight : ArrowDownRight;
  return (
    <Link className="metric" to={to} style={{ "--accent": color } as any}>
      <div className="row">
        <span className="tile">
          <Icon size={17} />
        </span>
        {name}
      </div>
      <div className="metricValue">{num(total)}</div>
      <div
        className={"delta " + (diff < 0 ? "loss" : "")}
        title={"New in period: " + recent + " · Prior period: " + old}
      >
        <Up size={14} />
        {old ? Math.abs((diff / old) * 100).toFixed(1) + "%" : Math.abs(diff)}
        <em>vs prior {days === 1 ? "24h" : days + "d"}</em>
      </div>
      <div className="spark">
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart
            data={seriesData}
            margin={{ top: 4, right: 1, bottom: 0, left: 1 }}
          >
            <defs>
              <linearGradient
                id={Icon.displayName + "g"}
                x1="0"
                x2="0"
                y1="0"
                y2="1"
              >
                <stop offset="0%" stopColor={color} stopOpacity={0.36} />
                <stop offset="100%" stopColor={color} stopOpacity={0} />
              </linearGradient>
            </defs>
            <Area
              dataKey="Total"
              stroke={color}
              strokeWidth={1.5}
              type="linear"
              isAnimationActive={false}
              fill={"url(#" + Icon.displayName + "g)"}
            />
          </AreaChart>
        </ResponsiveContainer>
      </div>
    </Link>
  );
}
function Trend({ data, days }: any) {
  const [hidden, set] = useState<string[]>([]);
  const count = (k) => data.reduce((n, r) => n + r[k], 0);
  const format = (v: number) =>
    days === 1
      ? new Date(v * 1000).toLocaleTimeString("en-US", { hour: "numeric" })
      : date(v);
  return (
    <section className="card trend">
      <div className="cardhead">
        <h2>IOC volume</h2>
        <div className="row legend">
          {["Total", "Malicious"].map((s, i) => (
            <button
              key={s}
              className={"plain " + (hidden.includes(s) ? "muted" : "")}
              onClick={() =>
                set(hidden.includes(s) ? hidden.filter((k) => k !== s) : [s])
              }
            >
              <i style={{ background: i ? colors[1] : colors[0] }} />
              {i ? "Malicious" : "All IOCs"}
              <b className="mono">{num(count(s))}</b>
            </button>
          ))}
        </div>
      </div>
      {count("Total") ? (
        <div className="plot">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart
              data={data}
              margin={{ top: 9, right: 12, left: -15, bottom: 0 }}
            >
              <defs>
                {colors.slice(0, 2).map((c, i) => (
                  <linearGradient
                    key={i}
                    id={"area" + i}
                    x1="0"
                    x2="0"
                    y1="0"
                    y2="1"
                  >
                    <stop offset="0%" stopColor={c} stopOpacity={0.38} />
                    <stop offset="100%" stopColor={c} stopOpacity={0.015} />
                  </linearGradient>
                ))}
              </defs>
              <CartesianGrid
                vertical={false}
                stroke="var(--line)"
                strokeDasharray="4 4"
              />
              <XAxis
                dataKey="time"
                tickFormatter={format}
                interval={
                  window.innerWidth < 600
                    ? days === 7
                      ? 15
                      : days === 1
                        ? 5
                        : 14
                    : days === 7
                      ? 7
                      : days === 1
                        ? 3
                        : 9
                }
                tickMargin={12}
                axisLine={false}
                tickLine={false}
                minTickGap={5}
                padding={{ left: 8, right: 3 }}
              />
              <YAxis
                axisLine={false}
                tickLine={false}
                width={51}
                tickMargin={9}
                allowDecimals={false}
              />
              <Tooltip
                labelFormatter={(v) => date(Number(v), true)}
                contentStyle={{
                  background: "var(--panel)",
                  border: "1px solid var(--line)",
                  borderRadius: 8,
                }}
              />
              {["Total", "Malicious"].map((s, i) => (
                <Area
                  key={s}
                  type="linear"
                  hide={hidden.includes(s)}
                  dataKey={s}
                  isAnimationActive={false}
                  stroke={colors[i]}
                  strokeWidth={1.9}
                  fill={"url(#area" + i + ")"}
                  activeDot={{ r: 4 }}
                />
              ))}
            </AreaChart>
          </ResponsiveContainer>
        </div>
      ) : (
        <Empty />
      )}
    </section>
  );
}
function List({ name, data, to }: any) {
  return (
    <section className="card compact">
      <div className="cardhead">
        <h2>{name}</h2>
        <Go to={to} />
      </div>
      {data.length ? (
        data.slice(0, 5).map(([k, v, url], i) => (
          <Link className="listrow" key={i} to={url || to}>
            <span className="clip">{k}</span>
            {typeof v === "number" ? (
              <>
                <div className="bar">
                  <i
                    style={{
                      width:
                        (100 * v) / Math.max(...data.map((a) => a[1]), 1) + "%",
                      background: colors[i % 5],
                    }}
                  />
                </div>
                {v}
              </>
            ) : (
              v
            )}
          </Link>
        ))
      ) : (
        <Empty />
      )}
    </section>
  );
}
export function Overview() {
  const { ws: w, can, modal, reload, fetching, updated } = useApp();
  const [days, setDays] = useState(7);
  const [big, max] = useState(false);
  const alerts = w.alerts;
  const sources = w["data-sources"];
  const [panel, setPanel] = useState(localStorage.layout || "Activity");
  const dashboard = query("overview?days=" + days, 60000),
    d = dashboard.data;
  if (!d) return <Loading q={dashboard} />;
  const { countries, types } = d;
  return (
    <>
      <header>
        <div className="row">
          <h1>Overview</h1>
          <span className="live">
            <i />
            Updated {new Date(updated).toISOString().slice(11, 19)} UTC
          </span>
        </div>
        <div className="row tools">
          <Menu
            label={
              <>
                <CalendarDays />
                {days === 1 ? "Last 24 hours" : "Last " + days + " days"}
              </>
            }
          >
            {[1, 7, 30].map((d) => (
              <button key={d} onClick={() => setDays(d)}>
                {d === 1 ? "Last 24 hours" : "Last " + d + " days"}
              </button>
            ))}
          </Menu>
          <button
            className="square"
            aria-label="Refresh"
            title="Refresh dashboard"
            onClick={() => reload()}
          >
            <RefreshCw className={fetching ? "spin" : ""} />
          </button>
          {can("reports") && w.me.role !== "Incident Responder" && (
            <button
              className="primary"
              onClick={() =>
                modal({
                  kind: "reports",
                  initial: {
                    type: "Executive summary",
                    start: new Date(Date.now() - days * 86400000)
                      .toISOString()
                      .slice(0, 10),
                  },
                })
              }
            >
              <Download />
              Export report
            </button>
          )}
        </div>
      </header>
      <div className="metrics card">
        <Metric
          name="Total IOCs"
          icon={Database}
          stats={d.metrics[0]}
          days={days}
          color="#549eff"
          to="/iocs"
        />
        <Metric
          name="New IOCs (24h)"
          icon={RadioTower}
          stats={d.metrics[1]}
          days={1}
          color="#31c4ae"
          to="/iocs?hours=24"
        />
        <Metric
          name="Critical alerts"
          icon={ShieldAlert}
          stats={d.metrics[2]}
          days={days}
          color="#fa7076"
          to="/alerts?severity=Critical&active=yes"
        />
        <Metric
          name="Open incidents"
          icon={BriefcaseBusiness}
          stats={d.metrics[3]}
          days={days}
          color="#ffac54"
          to="/incidents?active=yes"
        />
      </div>
      <div className="dashboard">
        <Trend data={d.series} days={days} />
        <section className="card origin">
          <div className="cardhead">
            <h2>Threat origins</h2>
            <button
              className="icon"
              title="Expand map"
              aria-label="Expand map"
              onClick={() => max(true)}
            >
              <Maximize2 />
            </button>
          </div>
          {countries.length ? (
            <>
              <World data={countries} />
              <div className="mapkey">
                {["High", "Medium", "Low"].map((x, i) => (
                  <span
                    key={x}
                    title={
                      [
                        "Top 3 countries by volume",
                        "Ranked 4 to 7 by volume",
                        "Other countries",
                      ][i]
                    }
                  >
                    <i
                      style={{
                        background: ["#ff6367", "#ffac4b", "#529bff"][i],
                      }}
                    />
                    {x}
                  </span>
                ))}
              </div>
            </>
          ) : (
            <Empty text="No locations reported" />
          )}
        </section>
        <section className="card recents">
          <div className="cardhead">
            <h2>Recent alerts</h2>
            <Go to="/alerts" />
          </div>
          <div className="scroll">
            <table>
              <thead>
                <tr>
                  <th>Alert</th>
                  <th className="indicator">Indicator</th>
                  <th>Severity</th>
                  <th>Status</th>
                  <th>Time</th>
                </tr>
              </thead>
              <tbody>
                {alerts
                  .filter((x) => !(x.snooze > Date.now() / 1000))
                  .slice(0, 6)
                  .map((r, i) => (
                    <tr key={r.id}>
                      <td>
                        <Link className="row" to={path(r)}>
                          <span className="clip">{r.name}</span>
                        </Link>
                      </td>
                      <td className="indicator">
                        <Link
                          className="clip mono"
                          to={"/iocs/" + r.ioc}
                          title={r.indicator}
                        >
                          {r.indicator}
                        </Link>
                      </td>
                      <td>
                        <Badge v={r.severity} />
                      </td>
                      <td>
                        <Badge v={r.status} />
                      </td>
                      <td title={date(r.created, true)}>{ago(r.created)}</td>
                    </tr>
                  ))}
              </tbody>
            </table>
          </div>
          {!alerts.length && <Empty />}
        </section>
        <section className="card distribution">
          <div className="cardhead">
            <h2>IOC distribution</h2>
            <Go to="/iocs">Details</Go>
          </div>
          {d.metrics[0].total ? (
            <div className="breakdown">
              <div className="segments">
                {types.map(([k, n], i) => (
                  <span
                    key={k}
                    title={k + " · " + num(n)}
                    style={{ flex: n, background: colors[i] }}
                  />
                ))}
              </div>
              <table>
                <thead>
                  <tr>
                    <th>Type</th>
                    <th>Count</th>
                    <th>Share</th>
                  </tr>
                </thead>
                <tbody>
                  {types.map(([k, n], i) => (
                    <tr key={k}>
                      <td>
                        <Link
                          className="row"
                          to={"/iocs?group=" + encodeURIComponent(k)}
                        >
                          <i style={{ background: colors[i] }} />
                          {k}
                        </Link>
                      </td>
                      <td className="mono">{num(n)}</td>
                      <td className="mono">
                        {((100 * n) / d.metrics[0].total).toFixed(1)}%
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <Empty />
          )}
        </section>
      </div>
      <div className="subhead">
        <h2>Intelligence breakdown</h2>
        <div className="tabs">
          {["Activity", "Risk", "Sources"].map((x) => (
            <button
              className={panel === x ? "selected" : ""}
              key={x}
              onClick={() => {
                setPanel(x);
                localStorage.layout = x;
              }}
            >
              {x}
            </button>
          ))}
        </div>
      </div>
      <div className="grid3">
        {panel === "Activity" ? (
          <>
            {["actor", "malware", "campaign"].map((x, i) => (
              <List
                key={x}
                name={
                  [
                    "Top threat actors",
                    "Top malware families",
                    "Active campaigns",
                  ][i]
                }
                data={d.profiles[x]}
                to={["/actors", "/malware", "/campaigns"][i]}
              />
            ))}
            <List name="Targeted assets" data={d.assets} to="/detections" />
            <List
              name="Watchlist matches"
              data={w.watchlists.map((x) => [x.name, x.matches, path(x)])}
              to="/watchlists"
            />
            <List
              name="Recently investigated"
              to="/iocs"
              data={(w.recentRecords || []).map((x) => [
                x.name,
                <Badge v={x.severity} />,
                path(x),
              ])}
            />
          </>
        ) : panel === "Risk" ? (
          <>
            <List
              name="Malicious indicators"
              data={d.malicious}
              to="/iocs?reputation=Malicious"
            />
            <List name="Severity distribution" data={d.severity} to="/iocs" />
            <List
              name={"Scores · avg " + d.average.toFixed(1)}
              data={levels.map((k, i) => [
                80 - i * 20 + "–" + (i ? 99 - i * 20 : 100),
                d.severity.find(([level]) => level === k)?.[1] || 0,
              ])}
              to="/iocs"
            />
            <List
              name="Critical alerts"
              data={d.critical.map((x) => [x.name, ago(x.created), path(x)])}
              to="/alerts?severity=Critical"
            />
            <List
              name="Alerts by date"
              data={d.alertDays.map((x) => [date(x.time), x.Total])}
              to="/alerts"
            />
            <List name="Top countries" data={d.origins} to="/iocs" />
          </>
        ) : (
          <>
            {can("sources") && (
              <>
                <List
                  name={
                    "Sources · " +
                    sources.filter(
                      (x) => x.status === "Enabled" && x.health !== "Error",
                    ).length +
                    " enabled"
                  }
                  data={sources.map((x) => [
                    x.name,
                    x.health + " · " + ago(x.success),
                    path(x),
                  ])}
                  to="/data-sources"
                />
                <List
                  name="Latest ingestion jobs"
                  data={w.jobs.map((x) => [
                    x.name,
                    <Badge v={x.status} />,
                    path(x),
                  ])}
                  to="/jobs"
                />
              </>
            )}
            <List
              name={"Detection matches · " + d.detections}
              data={d.sources}
              to="/detections"
            />
          </>
        )}
      </div>
      {big && (
        <Modal
          name="Threat origins by IOC volume"
          wide
          close={() => max(false)}
        >
          <div className="pad">
            <World data={countries} />
            <div className="grid3">
              {countries.map(([k, n]) => (
                <Link key={k} to={"/iocs?country=" + k}>
                  {k} · {n}
                </Link>
              ))}
            </div>
          </div>
        </Modal>
      )}
    </>
  );
}
