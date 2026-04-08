import { useCallback, useEffect, useMemo, useRef, useState } from "react";

/* ── constants ─────────────────────────────────────────────── */
const API   = import.meta.env.VITE_API_BASE  || "http://127.0.0.1:8080";
const WS    = import.meta.env.VITE_WS_BASE   || "ws://127.0.0.1:8765";
const TOKEN = import.meta.env.VITE_API_TOKEN  || "";
const VERSION = "3.0.0";

/* ── tiny api helper ───────────────────────────────────────── */
const hdrs = () => {
  const h = { "Content-Type": "application/json" };
  if (TOKEN) h.Authorization = `Bearer ${TOKEN}`;
  return h;
};
const api = {
  get:  (p)    => fetch(`${API}${p}`, { headers: hdrs() }).then(r => {
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    return r.json();
  }),
  post: (p, b) => fetch(`${API}${p}`, { method:"POST", headers: hdrs(), body: JSON.stringify(b) }).then(r => {
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    return r.json();
  }),
  del:  (p)    => fetch(`${API}${p}`, { method:"DELETE", headers: hdrs() }).then(r => {
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    return r.json();
  }),
};

/* ── helpers ───────────────────────────────────────────────── */
const fmtTime = iso => {
  if (!iso) return "--:--:--";
  const d = new Date(iso);
  return isNaN(d) ? "--:--:--" : d.toLocaleTimeString([], { hour:"2-digit", minute:"2-digit", second:"2-digit" });
};
const fmtBytes = b => {
  if (b < 1024) return `${b} B`;
  if (b < 1048576) return `${(b/1024).toFixed(1)} KB`;
  if (b < 1073741824) return `${(b/1048576).toFixed(1)} MB`;
  return `${(b/1073741824).toFixed(2)} GB`;
};
const fmtUptime = s => {
  if (!s) return "0s";
  const h = Math.floor(s/3600), m = Math.floor((s%3600)/60), sec = Math.floor(s%60);
  return [h&&`${h}h`, m&&`${m}m`, `${sec}s`].filter(Boolean).join(" ");
};
const cls = (...args) => args.filter(Boolean).join(" ");

/* ── icons ─────────────────────────────────────────────────── */
const ICONS = {
  dashboard:    "M3 13h8V3H3v10zm0 8h8v-6H3v6zm10 0h8V11h-8v10zm0-18v6h8V3h-8z",
    virustotal:   "M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm-2 15l-5-5 1.41-1.41L10 14.17l7.59-7.59L19 8l-9 9z",
  connections:  "M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm-1 17.93c-3.95-.49-7-3.85-7-7.93 0-.62.08-1.21.21-1.79L9 15v1c0 1.1.9 2 2 2v1.93zm6.9-2.54c-.26-.81-1-1.39-1.9-1.39h-1v-3c0-.55-.45-1-1-1H8v-2h2c.55 0 1-.45 1-1V7h2c1.1 0 2-.9 2-2v-.41c2.93 1.19 5 4.06 5 7.41 0 2.08-.8 3.97-2.1 5.39z",
  events:       "M15 1H9v2h6V1zm-4 13h2V8h-2v6zm8.03-6.61 1.42-1.42c-.43-.51-.9-.99-1.41-1.41l-1.42 1.42A8.962 8.962 0 0 0 12 4c-4.97 0-9 4.03-9 9s4.03 9 9 9 9-4.03 9-9c0-2.12-.74-4.07-1.97-5.61zM12 20c-3.87 0-7-3.13-7-7s3.13-7 7-7 7 3.13 7 7-3.13 7-7 7z",
  rules:        "M12 1 3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4zm0 10.99h7c-.53 4.12-3.28 7.79-7 8.94V12H5V6.3l7-3.11v8.8z",
  allowlist:    "M9 16.17 4.83 12l-1.42 1.41L9 19 21 7l-1.41-1.41z",
  blocklist:    "M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zM4 12c0-4.42 3.58-8 8-8 1.85 0 3.55.63 4.9 1.69L5.69 16.9A7.902 7.902 0 0 1 4 12zm8 8c-1.85 0-3.55-.63-4.9-1.69L18.31 7.1A7.902 7.902 0 0 1 20 12c0 4.42-3.58 8-8 8z",
  alerts:       "M12 22c1.1 0 2-.9 2-2h-4c0 1.1.89 2 2 2zm6-6v-5c0-3.07-1.64-5.64-4.5-6.32V4c0-.83-.67-1.5-1.5-1.5s-1.5.67-1.5 1.5v.68C7.63 5.36 6 7.92 6 11v5l-2 2v1h16v-1l-2-2z",
  bandwidth:    "M20 2H4c-1.1 0-2 .9-2 2v12c0 1.1.9 2 2 2h14l4 4V4c0-1.1-.9-2-2-2zm-2 12H6v-2h12v2zm0-3H6V9h12v2zm0-3H6V6h12v2z",
  profiles:     "M12 12c2.21 0 4-1.79 4-4s-1.79-4-4-4-4 1.79-4 4 1.79 4 4 4zm0 2c-2.67 0-8 1.34-8 4v2h16v-2c0-2.66-5.33-4-8-4z",
  reputation:   "M11.99 2C6.47 2 2 6.48 2 12s4.47 10 9.99 10C17.52 22 22 17.52 22 12S17.52 2 11.99 2zM12 20c-4.42 0-8-3.58-8-8s3.58-8 8-8 8 3.58 8 8-3.58 8-8 8zm.5-13H11v6l5.25 3.15.75-1.23-4.5-2.67z",
  settings:     "M19.14 12.94c.04-.3.06-.61.06-.94 0-.32-.02-.64-.07-.94l2.03-1.58a.49.49 0 0 0 .12-.61l-1.92-3.32a.488.488 0 0 0-.59-.22l-2.39.96c-.5-.38-1.03-.7-1.62-.94l-.36-2.54c-.04-.24-.24-.41-.48-.41h-3.84c-.24 0-.43.17-.47.41l-.36 2.54c-.59.24-1.13.57-1.62.94l-2.39-.96c-.22-.08-.47 0-.59.22L2.74 8.87c-.12.21-.08.47.12.61l2.03 1.58c-.05.3-.09.63-.09.94s.02.64.07.94l-2.03 1.58a.49.49 0 0 0-.12.61l1.92 3.32c.12.22.37.29.59.22l2.39-.96c.5.38 1.03.7 1.62.94l.36 2.54c.05.24.24.41.48.41h3.84c.24 0 .44-.17.47-.41l.36-2.54c.59-.24 1.13-.56 1.62-.94l2.39.96c.22.08.47 0 .59-.22l1.92-3.32c.12-.22.07-.47-.12-.61l-2.01-1.58zM12 15.6c-1.98 0-3.6-1.62-3.6-3.6s1.62-3.6 3.6-3.6 3.6 1.62 3.6 3.6-1.62 3.6-3.6 3.6z",
};

const Icon = ({ name, size = 20 }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="currentColor">
    <path d={ICONS[name] || ""} />
  </svg>
);

/* ── NAV items ─────────────────────────────────────────────── */
const NAV = [
  { id: "dashboard",    label: "Dashboard",    icon: "dashboard" },
  { id: "connections",  label: "Connections",   icon: "connections" },
  { id: "events",       label: "Events",        icon: "events" },
  { id: "rules",        label: "Rules",         icon: "rules" },
  { id: "allowlist",    label: "Allowlist",     icon: "allowlist" },
  { id: "blocklist",    label: "Blocklist",     icon: "blocklist" },
  { id: "alerts",       label: "Alerts",        icon: "alerts" },
  { id: "bandwidth",    label: "Bandwidth",     icon: "bandwidth" },
  { id: "profiles",     label: "Profiles",      icon: "profiles" },
  { id: "reputation",   label: "Reputation",    icon: "reputation" },
  { id: "virustotal",  label: "VirusTotal",  icon: "virustotal" },
  { id: "settings",     label: "Settings",      icon: "settings" },
];

/* ── hook: periodic fetch ──────────────────────────────────── */
function usePoll(path, interval = 5000) {
  const [data, setData] = useState(null);
  const [err, setErr]   = useState(null);
  const refresh = useCallback(() => {
    api.get(path).then(setData).catch(setErr);
  }, [path]);
  useEffect(() => {
    refresh();
    const id = setInterval(refresh, interval);
    return () => clearInterval(id);
  }, [refresh, interval]);
  return { data, err, refresh };
}

/* ════════════════════════════════════════════════════════════
   PAGE COMPONENTS
   ════════════════════════════════════════════════════════════ */

/* ── Dashboard ─────────────────────────────────────────────── */
function DashboardPage({ stats, events, conn }) {
  const s = stats || {};
  const cards = [
    { label: "Packets Inspected", value: (s.packets_inspected||0).toLocaleString(), color: "blue" },
    { label: "Threats Detected",  value: s.threats_detected||0,  color: "red" },
    { label: "Anomalies",         value: s.anomalies_detected||0, color: "orange" },
    { label: "Active Connections", value: s.active_connections||0, color: "cyan" },
    { label: "Rate Limited",      value: s.rate_limited||0,       color: "yellow" },
    { label: "Rule Hits",         value: s.rule_hits||0,          color: "purple" },
    { label: "Integrity Fails",   value: s.integrity_failures||0, color: "red" },
    { label: "Correlation Alerts", value: s.correlation_alerts||0, color: "orange" },
    { label: "Cache Hit Rate",    value: `${s.cache_hit_rate||0}%`, color: "green" },
    { label: "ML Trained",        value: s.ml_trained ? "Yes" : "No", color: s.ml_trained ? "green" : "dim" },
    { label: "ML Samples",        value: s.ml_samples||0,         color: "blue" },
    { label: "Uptime",            value: fmtUptime(s.uptime_s),   color: "green" },
  ];

  const topCountries = Object.entries(s.top_countries || {}).slice(0, 8);
  const topAllowed   = Object.entries(s.top_allowed || {}).sort((a,b) => b[1]-a[1]).slice(0, 6);
  const topBlocked   = Object.entries(s.top_blocked || {}).sort((a,b) => b[1]-a[1]).slice(0, 6);
  const protocols    = Object.entries(s.protocols || {});
  const dpiProtos    = Object.entries(s.dpi_protocols || {});
  const recentThreats = events.filter(e => e.threat_score >= 50).slice(0, 5);

  return (
    <div className="page">
      <h2 className="page-title">Dashboard</h2>
      <div className="stat-cards">
        {cards.map(c => (
          <div className={cls("stat-card", `border-${c.color}`)} key={c.label}>
            <span className="stat-card-label">{c.label}</span>
            <span className={cls("stat-card-value", `text-${c.color}`)}>{c.value}</span>
          </div>
        ))}
      </div>

      <div className="row-2">
        <div className="card">
          <h3>Top Allowed Processes</h3>
          {topAllowed.length === 0 && <p className="muted">No data yet</p>}
          {topAllowed.map(([name, count]) => (
            <div className="bar-row" key={name}>
              <span className="bar-label">{name}</span>
              <div className="bar-track">
                <div className="bar-fill green" style={{ width: `${Math.min(100, (count / (topAllowed[0]?.[1]||1)) * 100)}%` }} />
              </div>
              <span className="bar-value">{count.toLocaleString()}</span>
            </div>
          ))}
        </div>
        <div className="card">
          <h3>Top Blocked Processes</h3>
          {topBlocked.length === 0 && <p className="muted">No data yet</p>}
          {topBlocked.map(([name, count]) => (
            <div className="bar-row" key={name}>
              <span className="bar-label">{name}</span>
              <div className="bar-track">
                <div className="bar-fill red" style={{ width: `${Math.min(100, (count / (topBlocked[0]?.[1]||1)) * 100)}%` }} />
              </div>
              <span className="bar-value">{count.toLocaleString()}</span>
            </div>
          ))}
        </div>
      </div>

      <div className="row-3">
        <div className="card">
          <h3>Protocols</h3>
          {protocols.map(([p, c]) => (
            <div className="kv-row" key={p}><span>{p}</span><span className="mono">{c.toLocaleString()}</span></div>
          ))}
          {protocols.length === 0 && <p className="muted">No data</p>}
        </div>
        <div className="card">
          <h3>DPI Protocols</h3>
          {dpiProtos.map(([p, c]) => (
            <div className="kv-row" key={p}><span>{p}</span><span className="mono">{c.toLocaleString()}</span></div>
          ))}
          {dpiProtos.length === 0 && <p className="muted">No data</p>}
        </div>
        <div className="card">
          <h3>Top Countries</h3>
          {topCountries.map(([co, c]) => (
            <div className="kv-row" key={co}><span>{co}</span><span className="mono">{c.toLocaleString()}</span></div>
          ))}
          {topCountries.length === 0 && <p className="muted">No data</p>}
        </div>
      </div>

      <div className="card">
        <h3>Recent High-Threat Events</h3>
        {recentThreats.length === 0 && <p className="muted">No threats yet — that's good!</p>}
        <div className="mini-table">
          {recentThreats.map((e, i) => (
            <div className="mini-row" key={i}>
              <span className="mono">{fmtTime(e.timestamp)}</span>
              <span>{e.process_name}</span>
              <span>{e.dst_ip}:{e.dst_port}</span>
              <span className="text-red">{Math.round(e.threat_score)}%</span>
              <span className="text-red">{e.action}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

/* ── Connections ────────────────────────────────────────────── */
function ConnectionsPage() {
  const { data, refresh } = usePoll("/api/connections", 3000);
  const conns = data?.connections || [];
  return (
    <div className="page">
      <div className="page-head">
        <h2 className="page-title">Live Connections</h2>
        <button className="btn-sm" onClick={refresh}>Refresh</button>
      </div>
      <p className="muted">{conns.length} active connections tracked</p>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Process</th><th>PID</th><th>Proto</th><th>Source</th>
              <th>Destination</th><th>State</th><th>Bytes</th><th>Pkts</th>
              <th>Age</th><th>Idle</th>
            </tr>
          </thead>
          <tbody>
            {conns.map((c, i) => (
              <tr key={i} className={c.state === "ESTABLISHED" ? "" : "row-dim"}>
                <td className="mono">{c.process}</td>
                <td>{c.pid}</td>
                <td>{c.proto}</td>
                <td className="mono">{c.src}</td>
                <td className="mono">{c.dst}</td>
                <td><span className={cls("state-badge", c.state.toLowerCase())}>{c.state}</span></td>
                <td className="mono">{fmtBytes(c.bytes_sent)}</td>
                <td>{c.packets}</td>
                <td>{c.age_s}s</td>
                <td>{c.idle_s}s</td>
              </tr>
            ))}
            {conns.length === 0 && (
              <tr><td colSpan={10} className="muted center">No connections</td></tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

/* ── Events ────────────────────────────────────────────────── */
function EventsPage({ events }) {
  const [tab, setTab] = useState("all");
  const [search, setSearch] = useState("");
  const filtered = useMemo(() => {
    let list = events;
    if (tab === "allowed") list = list.filter(e => e.action === "ALLOWED");
    else if (tab === "blocked") list = list.filter(e => e.action?.startsWith("BLOCKED"));
    else if (tab === "threats") list = list.filter(e => e.threat_score >= 50);
    if (search) {
      const q = search.toLowerCase();
      list = list.filter(e =>
        e.process_name?.toLowerCase().includes(q) ||
        e.dst_ip?.includes(q) ||
        e.action?.toLowerCase().includes(q)
      );
    }
    return list;
  }, [events, tab, search]);

  return (
    <div className="page">
      <h2 className="page-title">Activity Stream</h2>
      <div className="toolbar">
        <div className="tab-bar">
          {["all","allowed","blocked","threats"].map(t => (
            <button key={t} className={cls("tab-btn", tab===t && "active")} onClick={() => setTab(t)}>
              {t.charAt(0).toUpperCase()+t.slice(1)}
            </button>
          ))}
        </div>
        <input className="search-input" placeholder="Search process, IP, action…" value={search} onChange={e => setSearch(e.target.value)} />
      </div>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Time</th><th>Process</th><th>PID</th><th>Protocol</th>
              <th>Destination</th><th>Country</th><th>Threat</th><th>Action</th>
            </tr>
          </thead>
          <tbody>
            {filtered.slice(0, 200).map((e, i) => (
              <tr key={`${e.event_id||e.timestamp}-${i}`}>
                <td className="mono">{fmtTime(e.timestamp)}</td>
                <td className="mono">{e.process_name}</td>
                <td>{e.pid}</td>
                <td>{e.protocol}{e.conn_state ? ` [${e.conn_state}]` : ""}</td>
                <td className="mono">{e.dst_ip}:{e.dst_port}</td>
                <td>{e.country || "--"}</td>
                <td className={e.threat_score >= 50 ? "text-red" : e.threat_score > 0 ? "text-yellow" : ""}>
                  {e.threat_score ? `${Math.round(e.threat_score)}%` : "--"}
                </td>
                <td>
                  <span className={cls("action-badge", e.action === "ALLOWED" ? "allowed" : e.action?.startsWith("BLOCKED") ? "blocked" : "warn")}>
                    {e.action}
                  </span>
                </td>
              </tr>
            ))}
            {filtered.length === 0 && (
              <tr><td colSpan={8} className="muted center">No matching events</td></tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

/* ── Rules ──────────────────────────────────────────────────── */
function RulesPage() {
  const { data, refresh } = usePoll("/api/rules", 8000);
  const rules = data?.rules || [];
  const [show, setShow] = useState(false);
  const [form, setForm] = useState({ name:"", action:"block", direction:"outbound", priority:100, dst_ports:"", dst_ips:"", processes:"", countries:"", schedule_start:"", schedule_end:"", description:"" });

  const set = (k,v) => setForm(f => ({...f, [k]: v}));

  const submit = async () => {
    const body = {
      name: form.name, action: form.action, direction: form.direction,
      priority: Number(form.priority),
      dst_ports: form.dst_ports ? form.dst_ports.split(",").map(Number) : [],
      dst_ips: form.dst_ips ? form.dst_ips.split(",").map(s => s.trim()) : [],
      processes: form.processes ? form.processes.split(",").map(s => s.trim()) : [],
      countries: form.countries ? form.countries.split(",").map(s => s.trim().toUpperCase()) : [],
      schedule_start: form.schedule_start || null,
      schedule_end: form.schedule_end || null,
      description: form.description,
    };
    await api.post("/api/rules", body);
    setShow(false);
    setForm({ name:"", action:"block", direction:"outbound", priority:100, dst_ports:"", dst_ips:"", processes:"", countries:"", schedule_start:"", schedule_end:"", description:"" });
    refresh();
  };

  const remove = async (id) => { await api.del(`/api/rules/${id}`); refresh(); };

  return (
    <div className="page">
      <div className="page-head">
        <h2 className="page-title">Firewall Rules</h2>
        <button className="btn-primary" onClick={() => setShow(!show)}>{show ? "Cancel" : "+ New Rule"}</button>
      </div>
      {show && (
        <div className="card form-card">
          <div className="form-grid">
            <label>Name <input value={form.name} onChange={e => set("name", e.target.value)} /></label>
            <label>Action
              <select value={form.action} onChange={e => set("action", e.target.value)}>
                <option value="block">Block</option><option value="allow">Allow</option><option value="alert">Alert Only</option>
              </select>
            </label>
            <label>Direction
              <select value={form.direction} onChange={e => set("direction", e.target.value)}>
                <option value="outbound">Outbound</option><option value="inbound">Inbound</option><option value="both">Both</option>
              </select>
            </label>
            <label>Priority <input type="number" value={form.priority} onChange={e => set("priority", e.target.value)} /></label>
            <label>Dest Ports <input placeholder="80,443,8080" value={form.dst_ports} onChange={e => set("dst_ports", e.target.value)} /></label>
            <label>Dest IPs/CIDRs <input placeholder="10.0.0.0/8, 1.2.3.4" value={form.dst_ips} onChange={e => set("dst_ips", e.target.value)} /></label>
            <label>Processes <input placeholder="curl.exe, wget" value={form.processes} onChange={e => set("processes", e.target.value)} /></label>
            <label>Countries <input placeholder="CN, RU" value={form.countries} onChange={e => set("countries", e.target.value)} /></label>
            <label>Schedule Start <input type="time" value={form.schedule_start} onChange={e => set("schedule_start", e.target.value)} /></label>
            <label>Schedule End <input type="time" value={form.schedule_end} onChange={e => set("schedule_end", e.target.value)} /></label>
            <label className="span-2">Description <input value={form.description} onChange={e => set("description", e.target.value)} /></label>
          </div>
          <button className="btn-primary mt" onClick={submit}>Create Rule</button>
        </div>
      )}
      <div className="table-wrap">
        <table>
          <thead>
            <tr><th>Name</th><th>Action</th><th>Dir</th><th>Priority</th><th>Ports</th><th>Processes</th><th>Countries</th><th>Hits</th><th>Enabled</th><th></th></tr>
          </thead>
          <tbody>
            {rules.map(r => (
              <tr key={r.rule_id}>
                <td>{r.name}</td>
                <td><span className={cls("action-badge", r.action==="block"?"blocked":r.action==="allow"?"allowed":"warn")}>{r.action}</span></td>
                <td>{r.direction}</td><td>{r.priority}</td>
                <td className="mono">{(r.dst_ports||[]).join(", ") || "--"}</td>
                <td className="mono">{(r.processes||[]).join(", ") || "--"}</td>
                <td>{(r.countries||[]).join(", ") || "--"}</td>
                <td>{r.hit_count}</td><td>{r.enabled ? "✓" : "✗"}</td>
                <td><button className="btn-danger-sm" onClick={() => remove(r.rule_id)}>Delete</button></td>
              </tr>
            ))}
            {rules.length === 0 && <tr><td colSpan={10} className="muted center">No rules defined</td></tr>}
          </tbody>
        </table>
      </div>
    </div>
  );
}

/* ── Allowlist ─────────────────────────────────────────────── */
function AllowlistPage() {
  const [list, setList] = useState([]);
  const [draft, setDraft] = useState("");
  useEffect(() => { api.get("/api/allowlist").then(d => setList(d.allowlist||[])).catch(() => {}); }, []);

  const add = async () => {
    if (!draft.trim()) return;
    const d = await api.post("/api/allowlist", { process: draft.trim() });
    setList(d.allowlist || list);
    setDraft("");
  };
  const remove = async (name) => {
    const d = await api.del(`/api/allowlist/${encodeURIComponent(name)}`);
    setList(d.allowlist || list.filter(x => x !== name));
  };

  return (
    <div className="page">
      <h2 className="page-title">Process Allowlist</h2>
      <p className="muted">Processes here are always permitted to make outbound connections.</p>
      <div className="inline-form">
        <input value={draft} onChange={e => setDraft(e.target.value)} placeholder="e.g. brave.exe" onKeyDown={e => e.key==="Enter" && add()} />
        <button className="btn-primary" onClick={add}>Add</button>
      </div>
      <div className="pill-grid">
        {list.map(item => (
          <div className="pill" key={item}>
            <span>{item}</span>
            <button onClick={() => remove(item)} title="Remove">×</button>
          </div>
        ))}
        {list.length === 0 && <p className="muted">Allowlist is empty</p>}
      </div>
    </div>
  );
}

/* ── Blocklist ─────────────────────────────────────────────── */
function BlocklistPage() {
  const [tab, setTab] = useState("ips");
  const [ips, setIps] = useState([]);
  const [domains, setDomains] = useState([]);
  const [draftIp, setDraftIp] = useState("");
  const [draftDomain, setDraftDomain] = useState("");

  useEffect(() => {
    api.get("/api/blocklist/ips").then(d => setIps(d.ips || [])).catch(() => {});
    api.get("/api/blocklist/domains").then(d => setDomains(d.domains || [])).catch(() => {});
  }, []);

  const addIp = async () => {
    if (!draftIp.trim()) return;
    await api.post("/api/blocklist/ips", { ip: draftIp.trim() });
    setDraftIp("");
    api.get("/api/blocklist/ips").then(d => setIps(d.ips || []));
  };
  const removeIp = async (ip) => {
    await api.del(`/api/blocklist/ips/${encodeURIComponent(ip)}`);
    setIps(prev => prev.filter(x => x.ip !== ip));
  };
  const addDomain = async () => {
    if (!draftDomain.trim()) return;
    await api.post("/api/blocklist/domains", { domain: draftDomain.trim() });
    setDraftDomain("");
    api.get("/api/blocklist/domains").then(d => setDomains(d.domains || []));
  };
  const removeDomain = async (domain) => {
    await api.del(`/api/blocklist/domains/${encodeURIComponent(domain)}`);
    setDomains(prev => prev.filter(x => x.domain !== domain));
  };

  return (
    <div className="page">
      <h2 className="page-title">Blocklist</h2>
      <div className="tab-bar mb">
        <button className={cls("tab-btn", tab==="ips" && "active")} onClick={() => setTab("ips")}>Malicious IPs</button>
        <button className={cls("tab-btn", tab==="domains" && "active")} onClick={() => setTab("domains")}>Blocked Domains</button>
      </div>
      {tab === "ips" && <>
        <div className="inline-form">
          <input value={draftIp} onChange={e => setDraftIp(e.target.value)} placeholder="e.g. 45.33.32.156" onKeyDown={e => e.key==="Enter" && addIp()} />
          <button className="btn-primary" onClick={addIp}>Block IP</button>
        </div>
        <div className="table-wrap">
          <table>
            <thead><tr><th>IP</th><th>Source</th><th>Category</th><th>Severity</th><th>Added</th><th></th></tr></thead>
            <tbody>
              {ips.map((r, i) => (
                <tr key={i}>
                  <td className="mono">{r.ip}</td><td>{r.source}</td><td>{r.category}</td>
                  <td>{r.severity}</td><td className="mono">{r.added_date?.slice(0,10)}</td>
                  <td><button className="btn-danger-sm" onClick={() => removeIp(r.ip)}>Remove</button></td>
                </tr>
              ))}
              {ips.length === 0 && <tr><td colSpan={6} className="muted center">No blocked IPs</td></tr>}
            </tbody>
          </table>
        </div>
      </>}
      {tab === "domains" && <>
        <div className="inline-form">
          <input value={draftDomain} onChange={e => setDraftDomain(e.target.value)} placeholder="e.g. malware.example.com" onKeyDown={e => e.key==="Enter" && addDomain()} />
          <button className="btn-primary" onClick={addDomain}>Block Domain</button>
        </div>
        <div className="table-wrap">
          <table>
            <thead><tr><th>Domain</th><th>Source</th><th>Category</th><th>Added</th><th></th></tr></thead>
            <tbody>
              {domains.map((r, i) => (
                <tr key={i}>
                  <td className="mono">{r.domain}</td><td>{r.source}</td><td>{r.category}</td>
                  <td className="mono">{r.added_date?.slice(0,10)}</td>
                  <td><button className="btn-danger-sm" onClick={() => removeDomain(r.domain)}>Remove</button></td>
                </tr>
              ))}
              {domains.length === 0 && <tr><td colSpan={5} className="muted center">No blocked domains</td></tr>}
            </tbody>
          </table>
        </div>
      </>}
    </div>
  );
}

/* ── Alerts ────────────────────────────────────────────────── */
function AlertsPage() {
  const { data, refresh } = usePoll("/api/alerts?limit=100", 5000);
  const alerts = data?.alerts || [];
  const ack = async (id) => { await api.post("/api/alerts/acknowledge", { alert_id: id }); refresh(); };
  const sevColor = s => ({ 0:"blue", 1:"cyan", 2:"yellow", 3:"red", 4:"red" }[s] || "dim");
  const sevName  = s => (["INFO","LOW","MEDIUM","HIGH","CRITICAL"][s] || "?");

  return (
    <div className="page">
      <div className="page-head">
        <h2 className="page-title">Alerts</h2>
        <button className="btn-sm" onClick={refresh}>Refresh</button>
      </div>
      <div className="alert-list">
        {alerts.map(a => (
          <div className={cls("alert-card", `border-${sevColor(a.severity)}`, a.acknowledged && "ack")} key={a.alert_id}>
            <div className="alert-top">
              <span className={cls("sev-badge", `bg-${sevColor(a.severity)}`)}>{sevName(a.severity)}</span>
              <span className="mono">{fmtTime(a.timestamp)}</span>
            </div>
            <p className="alert-title">{a.title}</p>
            <p className="alert-msg">{a.message}</p>
            <div className="alert-foot">
              {a.tags?.map(t => <span className="tag" key={t}>{t}</span>)}
              {!a.acknowledged && <button className="btn-sm" onClick={() => ack(a.alert_id)}>Acknowledge</button>}
              {a.acknowledged && <span className="muted">Acknowledged</span>}
            </div>
          </div>
        ))}
        {alerts.length === 0 && <p className="muted">No alerts — system is healthy</p>}
      </div>
    </div>
  );
}

/* ── Bandwidth ─────────────────────────────────────────────── */
function BandwidthPage() {
  const { data, refresh } = usePoll("/api/bandwidth", 4000);
  const procs = data?.top_processes || [];
  const ips   = data?.top_ips || [];
  const maxP  = procs[0]?.[1] || 1;
  const maxI  = ips[0]?.[1] || 1;

  return (
    <div className="page">
      <div className="page-head">
        <h2 className="page-title">Bandwidth Monitor</h2>
        <button className="btn-sm" onClick={refresh}>Refresh</button>
      </div>
      <div className="row-2">
        <div className="card">
          <h3>Top Processes (last 60 s)</h3>
          {procs.map(([name, bytes]) => (
            <div className="bar-row" key={name}>
              <span className="bar-label mono">{name}</span>
              <div className="bar-track"><div className="bar-fill cyan" style={{ width:`${(bytes/maxP)*100}%` }} /></div>
              <span className="bar-value">{fmtBytes(bytes)}</span>
            </div>
          ))}
          {procs.length === 0 && <p className="muted">No data</p>}
        </div>
        <div className="card">
          <h3>Top Destination IPs (last 60 s)</h3>
          {ips.map(([ip, bytes]) => (
            <div className="bar-row" key={ip}>
              <span className="bar-label mono">{ip}</span>
              <div className="bar-track"><div className="bar-fill purple" style={{ width:`${(bytes/maxI)*100}%` }} /></div>
              <span className="bar-value">{fmtBytes(bytes)}</span>
            </div>
          ))}
          {ips.length === 0 && <p className="muted">No data</p>}
        </div>
      </div>
    </div>
  );
}

/* ── Profiles ──────────────────────────────────────────────── */
function ProfilesPage() {
  const { data, refresh } = usePoll("/api/profiles", 8000);
  const profiles = data?.profiles || {};
  const entries = Object.entries(profiles);

  return (
    <div className="page">
      <div className="page-head">
        <h2 className="page-title">Process Profiles</h2>
        <button className="btn-sm" onClick={refresh}>Refresh</button>
      </div>
      <p className="muted">Behavioural baseline per process: unique destinations, protocols, data volume.</p>
      <div className="profile-grid">
        {entries.map(([name, p]) => (
          <div className="card profile-card" key={name}>
            <h3 className="mono">{name}</h3>
            <div className="kv-row"><span>Total bytes</span><span className="mono">{fmtBytes(p.total_bytes)}</span></div>
            <div className="kv-row"><span>Packets</span><span className="mono">{p.total_packets?.toLocaleString()}</span></div>
            <div className="kv-row"><span>Unique IPs</span><span className="mono">{p.unique_ips}</span></div>
            <div className="kv-row"><span>Unique ports</span><span className="mono">{p.unique_ports}</span></div>
            <div className="kv-row"><span>Avg packet</span><span className="mono">{fmtBytes(Math.round(p.avg_packet_size||0))}</span></div>
            <div className="kv-row"><span>Protocols</span><span className="mono">{Object.keys(p.protocols||{}).join(", ")||"--"}</span></div>
            <div className="kv-row"><span>Countries</span><span className="mono">{Object.keys(p.countries||{}).join(", ")||"--"}</span></div>
            <div className="kv-row"><span>First seen</span><span className="mono">{p.first_seen?.slice(11,19)||"--"}</span></div>
          </div>
        ))}
        {entries.length === 0 && <p className="muted">No profiles yet</p>}
      </div>
    </div>
  );
}

/* ── Reputation ────────────────────────────────────────────── */
function ReputationPage() {
  const { data, refresh } = usePoll("/api/reputation?limit=50", 8000);
  const reps = data?.reputation || [];
  const repColor = s => s < 20 ? "red" : s < 40 ? "orange" : s < 60 ? "yellow" : "green";

  return (
    <div className="page">
      <div className="page-head">
        <h2 className="page-title">IP Reputation</h2>
        <button className="btn-sm" onClick={refresh}>Refresh</button>
      </div>
      <p className="muted">Dynamic scores: 0 = malicious, 100 = trusted. IPs below threshold are auto-blocked.</p>
      <div className="table-wrap">
        <table>
          <thead><tr><th>IP</th><th>Score</th><th>Hits</th><th>Last Seen</th><th>Bar</th></tr></thead>
          <tbody>
            {reps.map((r, i) => (
              <tr key={i}>
                <td className="mono">{r.ip}</td>
                <td className={`text-${repColor(r.score)}`}>{r.score?.toFixed(1)}</td>
                <td>{r.hits}</td>
                <td className="mono">{r.last_seen?.slice(11,19) || "--"}</td>
                <td>
                  <div className="bar-track narrow">
                    <div className={cls("bar-fill", repColor(r.score))} style={{ width:`${r.score}%` }} />
                  </div>
                </td>
              </tr>
            ))}
            {reps.length === 0 && <tr><td colSpan={5} className="muted center">No data</td></tr>}
          </tbody>
        </table>
      </div>
    </div>
  );
}

/* ── VirusTotal Scanner ────────────────────────────────────── */
function VirusTotalPage() {
  const { data, refresh } = usePoll("/api/virustotal/scans?limit=50", 3000);
  const { data: vtStats } = usePoll("/api/virustotal/stats", 5000);
  const scans = data?.scans || [];
  const stats = vtStats || {};
  const [target, setTarget] = useState("");
  const [scanning, setScanning] = useState(false);

  const submitScan = async () => {
    if (!target.trim()) return;
    setScanning(true);
    try {
      await api.post("/api/virustotal/scan", { target: target.trim() });
      setTarget("");
      setTimeout(refresh, 2000);
    } catch (err) {
      console.error("VT scan failed:", err);
    }
    setScanning(false);
  };

  const malColor = (mal) => {
    if (mal >= 5) return "red";
    if (mal >= 1) return "orange";
    return "green";
  };

  return (
    <div className="page">
      <div className="page-head">
        <h2 className="page-title">🛡️ VirusTotal Scanner</h2>
        <button className="btn-sm" onClick={refresh}>Refresh</button>
      </div>

      {/* Stats Cards */}
      <div className="stat-cards">
        <div className="stat-card border-blue">
          <span className="stat-card-label">Total Scanned</span>
          <span className="stat-card-value text-blue">{stats.total_scanned || 0}</span>
        </div>
        <div className="stat-card border-red">
          <span className="stat-card-label">Malicious Found</span>
          <span className="stat-card-value text-red">{stats.malicious_found || 0}</span>
        </div>
        <div className="stat-card border-yellow">
          <span className="stat-card-label">Queue Size</span>
          <span className="stat-card-value text-yellow">{stats.queue_size || 0}</span>
        </div>
        <div className={cls("stat-card", stats.enabled ? "border-green" : "border-red")}>
          <span className="stat-card-label">Scanner</span>
          <span className={cls("stat-card-value", stats.enabled ? "text-green" : "text-red")}>
            {stats.enabled ? "Active" : "Disabled"}
          </span>
        </div>
      </div>

      {/* Manual Scan */}
      <div className="card">
        <h3>Manual Scan</h3>
        <p className="muted">Enter an IP, domain, or URL to scan against VirusTotal (70+ antivirus engines)</p>
        <div className="inline-form">
          <input
            value={target}
            onChange={e => setTarget(e.target.value)}
            placeholder="e.g. 45.33.32.156 or evil-site.com or https://example.com/malware"
            onKeyDown={e => e.key === "Enter" && submitScan()}
            style={{ flex: 1 }}
          />
          <button
            className="btn-primary"
            onClick={submitScan}
            disabled={scanning}
          >
            {scanning ? "Scanning…" : "Scan"}
          </button>
        </div>
      </div>

      {/* Scan Results Table */}
      <div className="card">
        <h3>Recent Scan Results</h3>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Target</th>
                <th>Type</th>
                <th>Malicious</th>
                <th>Suspicious</th>
                <th>Harmless</th>
                <th>Total</th>
                <th>Verdict</th>
                <th>Threat</th>
                <th>Scanned</th>
              </tr>
            </thead>
            <tbody>
              {scans.map((s, i) => (
                <tr key={i}>
                  <td className="mono">{s.target}</td>
                  <td>
                    <span className={cls("action-badge",
                      s.target_type === "ip" ? "allowed" :
                      s.target_type === "domain" ? "warn" : "blocked"
                    )}>
                      {s.target_type?.toUpperCase()}
                    </span>
                  </td>
                  <td className={`text-${malColor(s.malicious)}`}>
                    {s.malicious}
                  </td>
                  <td className={s.suspicious > 0 ? "text-yellow" : ""}>
                    {s.suspicious}
                  </td>
                  <td className="text-green">{s.harmless}</td>
                  <td>{s.total}</td>
                  <td>
                    {s.malicious >= 5 ? (
                      <span className="action-badge blocked">MALICIOUS</span>
                    ) : s.malicious >= 1 ? (
                      <span className="action-badge warn">SUSPICIOUS</span>
                    ) : (
                      <span className="action-badge allowed">CLEAN</span>
                    )}
                  </td>
                  <td className="mono text-red">
                    {s.threat_label || "—"}
                  </td>
                  <td className="mono">
                    {s.scan_date?.slice(11, 19) || "--"}
                  </td>
                </tr>
              ))}
              {scans.length === 0 && (
                <tr>
                  <td colSpan={9} className="muted center">
                    No scans yet. Enter a target above or wait for auto-scanning.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
/* ── Settings (FIXED — auto-refresh every 2s, persists across tabs) ── */
function SettingsPage() {
  const [config, setConfig] = useState(null);
  const [saved, setSaved] = useState(false);
  const [error, setError] = useState(null);

  // Load config initially and auto-refresh every 2 seconds
  const loadConfig = useCallback(() => {
    api.get("/api/config")
      .then(d => {
        if (d && d.config) {
          setConfig(d.config);
          setError(null);
        }
      })
      .catch(err => {
        console.error("Failed to load config:", err);
        setError("Failed to connect to backend. Is main.py running?");
      });
  }, []);

  useEffect(() => {
    loadConfig();
    const id = setInterval(loadConfig, 2000);
    return () => clearInterval(id);
  }, [loadConfig]);

  const toggle = (section, key) => {
    setConfig(c => {
      if (!c) return c;
      const sec = c[section] || {};
      return { ...c, [section]: { ...sec, [key]: !sec[key] } };
    });
    setSaved(false);
  };

  const save = async () => {
    try {
      await api.post("/api/config", config);
      setSaved(true);
      setTimeout(() => setSaved(false), 2000);
    } catch (err) {
      console.error("Failed to save config:", err);
      setError("Failed to save. Check backend connection.");
    }
  };

  const retrain = async () => {
    try { await api.post("/api/ml/retrain", {}); } catch {}
  };
  const flushPcap = async () => {
    try { await api.post("/api/pcap/flush", {}); } catch {}
  };

  if (error && !config) return (
    <div className="page">
      <h2 className="page-title">Settings</h2>
      <div className="card">
        <p className="text-red">{error}</p>
        <button className="btn-primary mt" onClick={loadConfig}>Retry</button>
      </div>
    </div>
  );

  if (!config) return (
    <div className="page">
      <h2 className="page-title">Settings</h2>
      <p className="muted">Loading config…</p>
    </div>
  );

  const sections = [
    { key:"threat_detection", label:"Threat Detection", toggles:[["enabled","Enabled"]] },
    { key:"ml_anomaly_detection", label:"ML Anomaly Detection", toggles:[["enabled","Enabled"],["auto_block","Auto Block"]] },
    { key:"geoip_blocking", label:"GeoIP Blocking", toggles:[["enabled","Enabled"]] },
    { key:"dns_filtering", label:"DNS Filtering", toggles:[["enabled","Enabled"]] },
    { key:"rate_limit", label:"Rate Limiting", toggles:[["enabled","Enabled"]] },
    { key:"bandwidth", label:"Bandwidth Monitor", toggles:[["enabled","Enabled"]] },
    { key:"reputation", label:"Reputation Engine", toggles:[["enabled","Enabled"]] },
    { key:"virustotal", label:"VirusTotal Scanner", toggles:[["enabled","Enabled"],["scan_all_connections","Scan All Connections"]] },
    { key:"integrity_check", label:"Integrity Checker", toggles:[["enabled","Enabled"]] },
    { key:"dpi", label:"Deep Packet Inspection", toggles:[["enabled","Enabled"]] },
    { key:"correlation", label:"Event Correlation", toggles:[["enabled","Enabled"]] },
    { key:"logging", label:"Logging", toggles:[["enabled","Enabled"]] },
  ];

  return (
    <div className="page">
      <div className="page-head">
        <h2 className="page-title">Settings</h2>
        <div className="btn-group">
          <button className="btn-sm" onClick={retrain}>Retrain ML</button>
          <button className="btn-sm" onClick={flushPcap}>Flush PCAP</button>
          <button className="btn-primary" onClick={save}>
            {saved ? "✓ Saved" : "Save Config"}
          </button>
        </div>
      </div>
      {error && <p className="text-yellow">{error}</p>}
      <div className="settings-grid">
        {sections.map(s => {
          const sec = config[s.key] || {};
          return (
            <div className="card" key={s.key}>
              <h3>{s.label}</h3>
              {s.toggles.map(([k, label]) => (
                <div className="toggle-row" key={k}>
                  <span>{label}</span>
                  <button
                    className={cls("toggle", sec[k] && "on")}
                    onClick={() => toggle(s.key, k)}
                  >
                    <span className="toggle-knob" />
                  </button>
                </div>
              ))}
            </div>
          );
        })}
      </div>
    </div>
  );
}

/* ════════════════════════════════════════════════════════════
   ROOT APP
   ════════════════════════════════════════════════════════════ */
export default function App() {
  const [page, setPage]     = useState("dashboard");
  const [conn, setConn]     = useState("disconnected");
  const [events, setEvents] = useState([]);
  const [stats, setStats]   = useState({});
  const [sidebarOpen, setSidebarOpen] = useState(true);
  const statsRef = useRef(stats);

  useEffect(() => { statsRef.current = stats; }, [stats]);

  /* ── WebSocket with auto-reconnect ─────────────────────── */
  useEffect(() => {
    let ws;
    let retryTimer;
    let alive = true;

    const connect = () => {
      if (!alive) return;
      try { ws = new WebSocket(WS); } catch { return; }
      setConn("connecting");

      ws.onopen = () => setConn("connected");
      ws.onclose = () => {
        setConn("disconnected");
        if (alive) retryTimer = setTimeout(connect, 3000);
      };
      ws.onerror = () => { try { ws.close(); } catch {} };

      ws.onmessage = (msg) => {
        try {
          const p = JSON.parse(msg.data);
          if (p.type === "snapshot") {
            if (p.stats && typeof p.stats === "object" && Object.keys(p.stats).length > 0) {
              setStats(prev => ({ ...prev, ...p.stats }));
            }
            return;
          }
          if (p.timestamp && p.process_name) {
            setEvents(prev => [p, ...prev].slice(0, 500));
          }
        } catch { /* ignore */ }
      };
    };

    connect();
    return () => { alive = false; clearTimeout(retryTimer); try { ws?.close(); } catch {} };
  }, []);

  /* ── Periodic stats refresh ────────────────────────────── */
  useEffect(() => {
    const id = setInterval(() => {
      api.get("/api/stats")
        .then(data => {
          if (data && typeof data === "object" && ("packets_inspected" in data || "version" in data)) {
            setStats(prev => ({ ...prev, ...data }));
          }
        })
        .catch(() => {});
    }, 10000);
    return () => clearInterval(id);
  }, []);

  const renderPage = () => {
    switch (page) {
      case "dashboard":   return <DashboardPage stats={stats} events={events} conn={conn} />;
      case "connections":  return <ConnectionsPage />;
      case "events":       return <EventsPage events={events} />;
      case "rules":        return <RulesPage />;
      case "allowlist":    return <AllowlistPage />;
      case "blocklist":    return <BlocklistPage />;
      case "alerts":       return <AlertsPage />;
      case "bandwidth":    return <BandwidthPage />;
      case "profiles":     return <ProfilesPage />;
      case "reputation":   return <ReputationPage />;
      case "settings":     return <SettingsPage />;
      case "virustotal":   return <VirusTotalPage />;
      default:             return <DashboardPage stats={stats} events={events} conn={conn} />;
    }
  };

  return (
    <div className="app-layout">
      <aside className={cls("sidebar", !sidebarOpen && "collapsed")}>
        <div className="sidebar-brand">
          <div className="logo-mark">🛡️</div>
          {sidebarOpen && <div><p className="brand-name">PulseWall</p><p className="brand-ver">v{VERSION}</p></div>}
          <button className="hamburger" onClick={() => setSidebarOpen(o => !o)}>☰</button>
        </div>
        <nav className="sidebar-nav">
          {NAV.map(n => (
            <button key={n.id} className={cls("nav-item", page === n.id && "active")} onClick={() => setPage(n.id)} title={n.label}>
              <Icon name={n.icon} size={18} />
              {sidebarOpen && <span>{n.label}</span>}
            </button>
          ))}
        </nav>
        <div className="sidebar-footer">
          <div className={cls("conn-dot", conn)} />
          {sidebarOpen && <span className="conn-label">{conn === "connected" ? "Live" : conn === "connecting" ? "Connecting…" : "Offline"}</span>}
        </div>
      </aside>

      <main className="main-content">
        <header className="topbar">
          <h1 className="topbar-title">{NAV.find(n => n.id === page)?.label || "Dashboard"}</h1>
          <div className={cls("status-pill", conn)}>
            <span className="status-dot" />
            {conn === "connected" ? "Live Protection" : "Disconnected"}
          </div>
        </header>
        <div className="content-scroll">
          {renderPage()}
        </div>
      </main>
    </div>
  );
}