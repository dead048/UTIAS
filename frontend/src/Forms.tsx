import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { useNavigate } from "react-router-dom";
import Papa from "papaparse";
import { FileUp, LoaderCircle } from "lucide-react";
import {
  useApp,
  Modal,
  api,
  one,
  levels,
  states,
  reports,
  title,
  verdicts,
  pretty,
  confirmAction,
  labels,
} from "./core";
const definitions = {
  iocs: "value* type confidence reputation severity tags",
  alerts: "name* ioc* severity asset owner rule description",
  incidents:
    "name* severity priority status type owner team source assets description links containment remediation resolution",
  actors:
    "name* aliases region motivation sectors confidence references tags description links",
  malware:
    "name* aliases category platforms techniques firstSeen lastSeen references tags description links",
  campaigns:
    "name* status start end sectors regions confidence references tags description links",
  watchlists: "name* threshold notify items assetsList description",
  "data-sources": "name* type status endpoint poll reliability",
  reports: "type* name start end severity sections schedule days email",
  users: "name* email* role* active password*",
  roles: "name* permissions",
  keys: "name*",
  searches: "name*",
  schedules: "status",
};
export const typeOptions = [
  "Auto",
  "IPv4",
  "IPv6",
  "Domain",
  "URL",
  "MD5",
  "SHA-1",
  "SHA-256",
  "Email",
  "Certificate",
  "ASN",
  "CVE",
];
const fieldNames = {
  value: "IOC value",
  ioc: "Matched IOC",
  owner: "Assigned analyst",
  poll: "Polling interval (minutes)",
  assetsList: "Other values or assets (comma separated)",
  notify: "In-app notifications",
  threshold: "Minimum risk score",
  endpoint: "Feed alias (leave blank for demo)",
  schedule: "Schedule repeat reports",
  days: "Repeat every (days)",
  email: "Email",
  password: "Temporary password",
  references: "References",
  items: "Watched records",
  links: "Link related records",
  name: "Name",
  sections: "PDF sections",
  description: "Description",
  confidence: "Confidence (%)",
};
export function Multi({ options, selected, set, label, scope, exclude }: any) {
  const [q, search] = useState("");
  const candidate = useQuery({
    queryKey: ["links", scope, q],
    queryFn: () =>
      api("lookups/records?scope=" + scope + "&q=" + encodeURIComponent(q)),
    enabled: !!q && !!scope,
  });
  const list =
    scope && q
      ? (candidate.data || [])
          .filter((x) => x.id !== exclude)
          .map((x) => [x.id, labels[x.kind] + " · " + x.name])
      : options;
  return (
    <div className="multi">
      <span>
        {label} · {selected.length} selected
      </span>
      {(scope || options.length > 12) && (
        <input
          placeholder="Find records…"
          value={q}
          onChange={(e) => search(e.target.value)}
        />
      )}
      <div>
        {list
          .filter((x) => x[1].toLowerCase().includes(q.toLowerCase()))
          .sort(
            (a, b) =>
              Number(selected.includes(b[0])) - Number(selected.includes(a[0])),
          )
          .slice(0, 80)
          .map(([id, name]) => (
            <label key={id}>
              <input
                type="checkbox"
                checked={selected.includes(id)}
                onChange={(e) =>
                  set(
                    e.target.checked
                      ? [...selected, id]
                      : selected.filter((v) => v !== id),
                  )
                }
              />
              {name}
            </label>
          ))}
      </div>
    </div>
  );
}
export function Form({ info, close }: any) {
  const { ws: w, mutate, can, toast } = useApp();
  const nav = useNavigate();
  const { kind: k, record: r, initial: init, mode } = info;
  const me = w.me,
    c = me.config;
  const [lookup, findIoc] = useState("");
  const candidates = useQuery({
    queryKey: ["ioc-picker", lookup],
    queryFn: () => api("iocs?limit=30&q=" + encodeURIComponent(lookup)),
    enabled: k === "alerts" && !!lookup,
  });
  const choices = candidates.data?.items || w.iocs;
  const restricted = me.role === "Incident Responder";
  const associations = [
    "actors",
    "malware",
    "campaigns",
    "iocs",
    ...(k === "watchlists" ? [] : ["alerts", "incidents"]),
  ]
    .flatMap((x) => w[x])
    .filter((x) => x.id !== r?.id);
  const [v, set] = useState<any>(() => ({
    confidence: 80,
    severity: ["incidents", "alerts", "iocs"].includes(k)
      ? c.defaultSeverity
      : "",
    reputation: "Unknown",
    priority: "P2",
    owner: "",
    team: "Security Operations",
    poll: c.poll,
    reliability: 80,
    threshold: c.threshold,
    notify: true,
    type:
      (
        {
          iocs: "Auto",
          reports: restricted ? "Alert summary" : "Threat landscape",
          "data-sources": me.demo ? "Demo" : "JSON",
        } as any
      )[k] || "",
    status: states[k]?.[0],
    sections: ["Summary", "Risk", "Records"],
    days: 7,
    permissions: ["read"],
    active: true,
    ...r,
    ...init,
    ...(k === "watchlists"
      ? {
          items: (r?.items || init?.items || []).filter((i) =>
            associations.some((x) => x.id === i),
          ),
          assetsList: (r?.items || [])
            .filter((i) => !associations.some((x) => x.id === i))
            .join(", "),
        }
      : {}),
  }));
  const [err, error] = useState(""),
    [busy, wait] = useState(false),
    [key, keySet] = useState("");
  const change = (f, x) => set((prev) => ({ ...prev, [f]: x }));
  const options = {
    severity: levels,
    reputation: verdicts,
    status: states[k],
    owner: w.people,
    type: (
      {
        iocs: typeOptions,
        reports: restricted
          ? ["Alert summary", "Incident report"]
          : [
              ...Object.values(reports),
              "Threat landscape",
              "Executive summary",
            ],
        "data-sources": [
          ...(me.demo ? ["Demo"] : []),
          "CSV",
          "JSON",
          "MISP",
          "OpenCTI",
          "STIX/TAXII",
          "URLhaus",
          "MalwareBazaar",
          "Abuse.ch",
          "Internal REST",
          "Manual upload",
        ],
      } as any
    )[k],
    priority: ["P1", "P2", "P3", "P4"],
    role: info.roles?.map((x) => [x.id, x.name]),
    watch: w.watchlists.map((x) => [x.id, x.name]),
    incident: w.incidents.map((x) => [x.id, x.name]),
    sourceId: w["data-sources"]
      .filter((x) => x.status === "Enabled")
      .map((x) => [x.id, x.name]),
  };
  const special = {
    escalate: "name* owner",
    link: "links",
    watch: "watch*",
    reset: "password*",
    assign: "owner",
    run: "sourceId*",
    attach: "incident*",
  };
  let fields = (special[mode] || definitions[k])
    .split(" ")
    .filter(
      (f) =>
        !(r && f === "password*" && mode !== "reset") &&
        !(r && k === "alerts" && f === "ioc*") &&
        !(r && k === "incidents" && f === "links" && mode !== "link") &&
        !(k === "reports" && !v.schedule && ["days", "email"].includes(f)),
    );
  const heading =
    info.title ||
    (
      {
        escalate: "Escalate to incident",
        link: "Link records",
        watch: "Add to watchlist",
        reset: "Reset password",
        assign: "Assign analyst",
        run: "Run ingestion job",
        attach: "Link to incident",
      } as any
    )[mode] ||
    (r ? "Edit " : k === "reports" ? "Generate " : "Create ") + one[k];
  async function submit(e) {
    e.preventDefault();
    error("");
    wait(true);
    try {
      const data: any = {};
      for (let f of fields) {
        f = f.replace("*", "");
        if (v[f] != null) data[f] = v[f];
      }
      if (k === "alerts" && !mode && !r && !v.ioc && lookup)
        data.ioc = v.ioc = choices.find((i) => i.name === lookup)?.id;
      if (k === "alerts" && !mode && !r && !v.ioc)
        throw Error("Select an existing IOC");
      if (k === "watchlists" && !mode) {
        data.items = [
          ...(v.items || []),
          ...v.assetsList
            .split(",")
            .map((x) => x.trim())
            .filter(Boolean),
        ];
      }
      if (v.end && v.start > v.end)
        throw Error("End date must follow the start date");
      let url = k + (r ? "/" + r.id : ""),
        method = r ? "PATCH" : "POST";
      if (mode === "watch") {
        const x = w.watchlists.find((x) => x.id === v.watch);
        url = "watchlists/" + x.id;
        data.items = [...x.items, r.id];
      }
      if (mode === "attach") {
        url = "incidents/" + v.incident;
        data.links = [r.id];
      }
      if (mode === "run") {
        url = "data-sources/" + v.sourceId + "/sync";
        method = "POST";
      }
      if (mode === "reset" || mode === "escalate") {
        url += "/" + mode;
        method = "POST";
      }
      if (k === "reports") {
        if (v.target && v.type !== init.type)
          throw Error("Use Reports to select a different report type");
        data.name = v.name || c.reportTitle + " · " + v.type;
        if (v.target) data.target = v.target;
        if (!v.sections.length) throw Error("Select at least one PDF section");
        if (v.schedule && data.email && data.email !== me.email)
          throw Error("Use your own account email");
      }
      if (k === "searches") data.query = init.query;
      if (
        (k === "roles" ||
          mode === "reset" ||
          data.status === "Closed" ||
          data.status === "Suppressed") &&
        !confirmAction("Confirm " + heading.toLowerCase() + "?")
      )
        return;
      const res = await mutate(url, data, method);
      if (v.schedule && k === "reports") await mutate("schedules", data);
      if (res.token) {
        keySet(res.token);
        return;
      }
      close();
      if (mode === "run") nav("/jobs");
      else if (mode === "escalate") nav("/incidents/" + res.id);
      else if (!r && res.id && !["users", "roles", "searches"].includes(k))
        nav("/" + k + "/" + res.id);
    } catch (e: any) {
      error(e.message);
    } finally {
      wait(false);
    }
  }
  return (
    <Modal close={close} name={heading}>
      {key ? (
        <div className="pad stack">
          Copy this key now. It expires in 90 days.<code>{key}</code>
          <button
            onClick={() =>
              navigator.clipboard.writeText(key).then(() => toast("Copied"))
            }
          >
            Copy key
          </button>
        </div>
      ) : (
        <form onSubmit={submit}>
          <div className="fields">
            {fields.map((raw) => {
              const f = raw.replace("*", ""),
                required = f !== raw,
                x = v[f] ?? "",
                opts = options[f],
                label =
                  (f === "name" &&
                  ["alerts", "incidents", "reports"].includes(k)
                    ? "Title"
                    : f === "email" && k === "reports"
                      ? "Send to my email (optional)"
                      : fieldNames[f] || title(f)) + (required ? " *" : "");
              const props = {
                required,
                value: x,
                onChange: (e) => change(f, e.target.value),
              };
              if (["links", "items", "permissions", "sections"].includes(f)) {
                const opts =
                  f === "permissions"
                    ? info.permissions.map((x) => [x, title(x)])
                    : f === "sections"
                      ? ["Summary", "Risk", "Records"].map((x) => [x, x])
                      : associations.map((x) => [
                          x.id,
                          labels[x.kind] + " · " + x.name,
                        ]);
                return (
                  <Multi
                    key={f}
                    options={opts}
                    scope={["links", "items"].includes(f) ? k : ""}
                    exclude={r?.id}
                    selected={v[f] || []}
                    set={(y) => change(f, y)}
                    label={label}
                  />
                );
              }
              if (["notify", "schedule", "active"].includes(f))
                return (
                  <label className="check" key={f}>
                    <input
                      type="checkbox"
                      checked={!!x}
                      onChange={(e) => change(f, e.target.checked)}
                    />
                    {label}
                  </label>
                );
              const long = [
                "description",
                "resolution",
                "remediation",
              ].includes(f);
              const numeric = [
                "threshold",
                "poll",
                "days",
                "confidence",
                "reliability",
              ].includes(f);
              return (
                <label
                  key={f}
                  className={
                    long ||
                    [
                      "name",
                      "value",
                      "assetsList",
                      "ioc",
                      "endpoint",
                      "tags",
                    ].includes(f)
                      ? "full"
                      : ""
                  }
                >
                  {label}
                  {opts ? (
                    <select {...props}>
                      {(required || !x || f === "owner" || k === "reports") && (
                        <option value="">
                          {f === "owner"
                            ? "Unassigned"
                            : f === "severity"
                              ? "Any severity"
                              : "Select…"}
                        </option>
                      )}
                      {opts.map((o) => (
                        <option
                          key={Array.isArray(o) ? o[0] : o}
                          value={Array.isArray(o) ? o[0] : o}
                        >
                          {Array.isArray(o) ? o[1] : o}
                        </option>
                      ))}
                    </select>
                  ) : f === "ioc" ? (
                    <>
                      <input
                        required
                        list="indicators"
                        defaultValue={
                          init?.indicator ||
                          w.iocs.find((i) => i.id === x)?.name
                        }
                        onChange={(e) => {
                          findIoc(e.target.value);
                          change(
                            f,
                            choices.find((i) => i.name === e.target.value)?.id,
                          );
                        }}
                        placeholder="Search by exact IOC value"
                      />
                      <datalist id="indicators">
                        {choices.map((i) => (
                          <option value={i.name} key={i.id} />
                        ))}
                      </datalist>
                    </>
                  ) : long ? (
                    <textarea {...props} />
                  ) : (
                    <input
                      {...props}
                      type={
                        numeric
                          ? "number"
                          : ["start", "end", "firstSeen", "lastSeen"].includes(
                                f,
                              )
                            ? "date"
                            : ["email", "password"].includes(f)
                              ? f
                              : "text"
                      }
                      min={
                        numeric
                          ? ["days", "poll"].includes(f)
                            ? 1
                            : 0
                          : undefined
                      }
                      max={
                        numeric
                          ? f === "poll"
                            ? 43200
                            : f === "days"
                              ? 365
                              : 100
                          : undefined
                      }
                      minLength={f === "password" ? 12 : undefined}
                      placeholder={
                        f === "tags"
                          ? "Comma-separated tags"
                          : f === "password"
                            ? "At least 12 characters"
                            : f === "endpoint"
                              ? "e.g. TEAM_FEED"
                              : f === "value"
                                ? "IP, domain, URL, hash or other IOC"
                                : f === "name" && k === "reports"
                                  ? v.type
                                  : ""
                      }
                    />
                  )}
                </label>
              );
            })}
          </div>
          {err && <p className="error">{err}</p>}
          <footer>
            <button type="button" onClick={close}>
              Cancel
            </button>
            <button disabled={busy} className="primary">
              {busy ? (
                <>
                  <LoaderCircle className="spin" />
                  Working…
                </>
              ) : r && !mode ? (
                "Save changes"
              ) : (
                heading
              )}
            </button>
          </footer>
        </form>
      )}
    </Modal>
  );
}
export function Upload({ kind, close }: any) {
  const { mutate, ws } = useApp(),
    log = kind === "detections";
  const [rows, set] = useState<any[]>([]),
    [err, error] = useState(""),
    [result, done] = useState<any>(),
    [mapping, map] = useState<any>({}),
    [source, choose] = useState("DNS"),
    [busy, wait] = useState(false);
  async function parse(file) {
    error("");
    set([]);
    try {
      if (
        !file ||
        !/\.(csv|json)$/i.test(file.name) ||
        ![
          "text/plain",
          "text/csv",
          "application/json",
          "application/vnd.ms-excel",
          "",
        ].includes(file.type)
      )
        throw Error("Choose CSV or JSON");
      if (file.size > ws.me.config.maxUpload * 1048576)
        throw Error("File exceeds upload limit");
      const raw = await file.text();
      const a = file.name.toLowerCase().endsWith(".csv")
        ? Papa.parse(raw, { header: true, skipEmptyLines: true }).data
        : JSON.parse(raw);
      if (!Array.isArray(a) || !a.length)
        throw Error("Use a JSON array or CSV with headers");
      const items = a.map((v) => (typeof v === "string" ? { value: v } : v));
      const keys = Object.keys(items[0]);
      map(
        Object.fromEntries(
          ["value", "asset", "timestamp", "event"].map((k) => [
            k,
            keys.find((s) => s.toLowerCase() === k) ||
              (k === "value" ? keys[0] : ""),
          ]),
        ),
      );
      set(items);
    } catch (e: any) {
      error(e.message);
    }
  }
  async function run() {
    wait(true);
    try {
      const items = rows.map((x) => ({
        ...x,
        ...Object.fromEntries(
          Object.entries(mapping).map(([k, v]) => [k, x[String(v)]]),
        ),
      }));
      done(
        await mutate(
          log ? "detections" : "iocs/bulk-import",
          log ? { events: items, source } : { items },
        ),
      );
    } catch (e: any) {
      error(e.message);
    } finally {
      wait(false);
    }
  }
  return (
    <Modal
      name={log ? "Match internal telemetry" : "Import IOCs"}
      close={close}
    >
      <div className="pad stack">
        {result ? (
          <>
            <h3>
              {log
                ? result.matches + " matches from " + result.fetched + " events"
                : result.added +
                  " added · " +
                  result.changed +
                  " updated · " +
                  result.failed +
                  " rejected"}
            </h3>
            {result.errors?.map((e) => (
              <span key={e}>{e}</span>
            ))}
            <button onClick={close}>Done</button>
          </>
        ) : (
          <>
            <div className="mutetext">
              CSV with headers or a JSON array · Up to{" "}
              {log ? "5,000 events" : "2,000 indicators"} and{" "}
              {ws.me.config.maxUpload} MB.
            </div>
            <code>
              {log
                ? "value,asset,event\n192.0.2.42,FIN-04,Connection"
                : "value,confidence,tags\nexample.test,85,review"}
            </code>
            {log && (
              <label>
                Log source
                <select value={source} onChange={(e) => choose(e.target.value)}>
                  {[
                    "DNS",
                    "Proxy",
                    "Firewall",
                    "Web access",
                    "Endpoint",
                    "Email",
                    "Authentication",
                  ].map((v) => (
                    <option key={v}>{v}</option>
                  ))}
                </select>
              </label>
            )}
            <input
              type="file"
              accept=".json,.csv"
              onChange={(e) => parse(e.target.files?.[0])}
            />
            {rows.length > 0 && (
              <>
                {rows.length} rows
                {(log
                  ? ["value", "asset", "timestamp", "event"]
                  : ["value"]
                ).map((k) => (
                  <label key={k}>
                    {title(k)} column
                    <select
                      value={mapping[k]}
                      onChange={(e) => map({ ...mapping, [k]: e.target.value })}
                    >
                      {k !== "value" && <option value="">None</option>}
                      {Object.keys(rows[0]).map((x) => (
                        <option key={x}>{x}</option>
                      ))}
                    </select>
                  </label>
                ))}
              </>
            )}
            {err && <p className="error">{err}</p>}
            <button
              disabled={busy || !rows.length}
              className="primary"
              onClick={run}
            >
              {busy ? "Processing…" : log ? "Match indicators" : "Import"}
            </button>
          </>
        )}
      </div>
    </Modal>
  );
}
