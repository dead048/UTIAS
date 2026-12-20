import { useState } from "react";
import { Link } from "react-router-dom";
import { RefreshCw, Plus } from "lucide-react";
import { query, api, Loading, useApp, ago, num, Modal, date } from "./core";
import "./connections.css";

function Line({ name, detail, children }: any) {
  return (
    <div className="connection">
      <div>
        <b>{name}</b>
        <small>{detail}</small>
      </div>
      <div>{children}</div>
    </div>
  );
}
export function Connections() {
  const { ws, modal, mutate, toast, can } = useApp(),
    q = query("operations/connections", 10000),
    d = q.data;
  const [checking, setChecking] = useState(false),
    [feeds, setFeeds] = useState<any[]>([]),
    [name, setName] = useState(""),
    [token, setToken] = useState("");
  if (!d) return <Loading q={q} />;
  const demo = ws.me.demo;
  async function check() {
    setChecking(true);
    try {
      setFeeds(await api("operations/check", {}));
    } catch (e: any) {
      toast(e.message);
    } finally {
      setChecking(false);
    }
  }
  async function issue(e) {
    e.preventDefault();
    const x = await mutate("operations/collector", { name });
    setToken(x.token);
    setName("");
  }
  return (
    <>
      <header>
        <h1>Connections</h1>
        <button onClick={check} disabled={checking}>
          <RefreshCw className={checking ? "spin" : ""} />
          {checking ? "Checking…" : "Check public feeds"}
        </button>
      </header>
      {demo && (
        <p className="connectionNotice">
          Demo workspace · Feed checks show public counts only. Use synthetic
          collector events. Live enrichment and outbound delivery are disabled.
        </p>
      )}
      <div className="integrations">
        <section className="card pad">
          <h2>Public reputation feeds</h2>
          <p>Checks download published lists. Indicator values stay local.</p>
          {d.public.map((x) => {
            const result = feeds.find((y) => y.alias === x.alias),
              importable = x.alias !== "PHISHING" && can("sources") && !demo,
              source = ws["data-sources"].find((y) => y.endpoint === x.alias);
            return (
              <Line
                key={x.name}
                name={x.name}
                detail={
                  result
                    ? (result.count !== undefined
                        ? num(result.count) + " entries"
                        : result.status) +
                      " · " +
                      date(result.checked, true)
                    : "No check this session"
                }
              >
                {source ? (
                  <Link className="go" to={"/data-sources/" + source.id}>
                    Open source
                  </Link>
                ) : importable ? (
                  <button
                    onClick={() =>
                      modal({
                        kind: "data-sources",
                        initial: {
                          name: x.name,
                          endpoint: x.alias,
                          type: "JSON",
                        },
                      })
                    }
                  >
                    Add source
                  </button>
                ) : x.enabled ? (
                  "Enabled"
                ) : (
                  "Inactive"
                )}
              </Line>
            );
          })}
        </section>
        <section className="card pad">
          <h2>Vendor enrichment</h2>
          <p>
            Set server credentials and allow lookups to share eligible
            indicators with a provider.
          </p>
          {d.vendors.map((x) => (
            <Line key={x.name} name={x.name} detail={x.variable}>
              {x.enabled ? "Enabled" : x.configured ? "Disabled" : "No key"}
            </Line>
          ))}
        </section>
        <section className="card pad">
          <h2>Log collectors</h2>
          <p>
            Use a dedicated token for each authorized log export. Tokens expire
            after 90 days.
          </p>
          {can("detect") && (
            <form className="row" onSubmit={issue}>
              <input
                required
                value={name}
                maxLength={80}
                onChange={(e) => setName(e.target.value)}
                placeholder="Collector name"
                aria-label="Collector name"
              />
              <button>
                <Plus />
                Issue token
              </button>
            </form>
          )}
          {d.collectors.map((x) => (
            <Line
              key={x.id}
              name={x.name}
              detail={"Expires " + date(x.expires, true)}
            >
              <button
                className="danger"
                onClick={() => {
                  if (confirm("Revoke access for " + x.name + "?"))
                    mutate("operations/collector", { revoke: x.id });
                }}
              >
                Revoke
              </button>
            </Line>
          ))}
          {d.batches.length > 0 && <h3>Latest batches</h3>}
          {d.batches.map((x) => (
            <Line
              key={x.id}
              name={x.name}
              detail={ago(x.created) + " · " + x.matches + " matches"}
            >
              {can("sources") ? (
                <Link className="go" to={"/jobs/" + x.id}>
                  {x.status}
                </Link>
              ) : (
                x.status
              )}
            </Line>
          ))}
        </section>
        <section className="card pad">
          <h2>Notification channels</h2>
          <p>
            Send record IDs and severity only. Configure destinations on the
            server first.
          </p>
          {d.channels.map((x) => (
            <Line key={x.name} name={x.name} detail={x.variable}>
              {!x.configured && !x.enabled ? (
                "Unconfigured"
              ) : (
                <button
                  disabled={demo}
                  onClick={() =>
                    mutate("operations/channels", {
                      name: x.name,
                      enabled: !x.enabled,
                    })
                  }
                >
                  {x.enabled ? "Disable" : "Enable"}
                </button>
              )}
            </Line>
          ))}
        </section>
        <section className="card pad">
          <h2>Recovery</h2>
          <Line name="Encrypted snapshots" detail="BACKUP_KEY">
            {d.backup ? "Enabled" : "Unconfigured"}
          </Line>
          <Line
            name="Last verified backup"
            detail={
              d.lastBackup
                ? date(d.lastBackup, true)
                : "No verified snapshot recorded"
            }
          >
            {d.lastBackup && ago(d.lastBackup)}
          </Line>
        </section>
        <section className="card pad">
          <h2>Delivery history</h2>
          {!d.delivery.length && <p>No deliveries have been queued.</p>}
          {d.delivery.map((x) => (
            <Line
              key={x.id}
              name={x.channel + " · " + x.status}
              detail={
                ago(x.created) +
                " · Attempts " +
                x.attempts +
                " " +
                (x.error || "")
              }
            >
              {x.status === "Failed" && (
                <button
                  onClick={() => mutate("operations/retry", { id: x.id })}
                >
                  Retry
                </button>
              )}
            </Line>
          ))}
        </section>
      </div>
      {token && (
        <Modal name="Collector token" close={() => setToken("")}>
          <div className="stack pad">
            <p>
              Save this token now. Set UTIAS_COLLECTOR_TOKEN on the collector
              host. The token will only appear once.
            </p>
            <input
              aria-label="Collector token"
              readOnly
              onFocus={(e) => e.target.select()}
              value={token}
            />
            <button onClick={() => setToken("")}>Done</button>
          </div>
        </Modal>
      )}
    </>
  );
}
