/* MrMonitor dashboard — vanilla JS + Chart.js */
(() => {
  "use strict";

  const state = {
    token: localStorage.getItem("sme_token") || "",
    user: localStorage.getItem("sme_user") || "",
    role: localStorage.getItem("sme_role") || "",
    flags: JSON.parse(localStorage.getItem("sme_flags") || "{}"),
    view: "overview", devices: [], alerts: [], overview: null,
    selected: null, currentDevice: null, charts: {}, ws: null,
    wsStatus: "connecting", lastDataAt: null, deviceTab: "live",
    tableDevices: [], tableType: "user",
  };

  const $ = (sel, root = document) => root.querySelector(sel);
  const el = (tag, attrs = {}, ...children) => {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (k === "class") node.className = v;
      else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2), v);
      else if (v !== null && v !== undefined && v !== false) node.setAttribute(k, v);
    }
    for (const child of children.flat()) {
      if (child === null || child === undefined || child === false) continue;
      node.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return node;
  };

  async function api(path, options = {}) {
    const headers = Object.assign({ "Content-Type": "application/json" }, options.headers || {});
    if (state.token) headers.Authorization = `Bearer ${state.token}`;
    const res = await fetch(`/api/v1${path}`, { ...options, headers });
    if (res.status === 401) { logout(); throw new Error("unauthorized"); }
    if (!res.ok) {
      let detail = res.statusText;
      try { detail = (await res.json()).detail || detail; } catch (_) {}
      throw new Error(detail);
    }
    return res.status === 204 ? null : res.json();
  }

  const fmtBytes = (n) => {
    if (n === null || n === undefined) return "—";
    const units = ["B", "KB", "MB", "GB", "TB"]; let i = 0, v = Number(n);
    while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
    return `${v.toFixed(v >= 10 || i === 0 ? 0 : 1)} ${units[i]}`;
  };
  const fmtRate = (n) => (n === null || n === undefined ? "—" : `${fmtBytes(n)}/s`);
  const fmtAge = (s) => {
    if (s === null || s === undefined) return "never";
    if (s < 60) return `${Math.max(0, Math.round(s))}s ago`;
    if (s < 3600) return `${Math.round(s / 60)}m ago`;
    if (s < 86400) return `${Math.round(s / 3600)}h ago`;
    return `${Math.round(s / 86400)}d ago`;
  };
  const metric = (d, key, field) => {
    const c = d.metrics && d.metrics[key];
    if (!c || c.status !== "ok" || !c.data) return null;
    const v = c.data[field];
    return typeof v === "number" ? v : null;
  };
  const worstDisk = (d) => {
    const c = d.metrics && d.metrics.disk;
    if (!c || c.status !== "ok" || !c.data || !c.data.volumes) return null;
    return c.data.volumes.reduce((a, v) => (a === null || v.percent > a.percent ? v : a), null);
  };
  const statusLabel = (s) => ({ online: "Online", stale: "Stale", offline: "Offline", shutdown: "Shutdown", sleeping: "Sleeping", maintenance: "Maintenance", unknown: "Unknown" }[s] || s);
  const barClass = (p) => (p >= 90 ? "crit" : p >= 75 ? "warn" : "");
  const badge = (text, kind) => el("span", { class: `badge ${kind || ""}` }, text);
  const statusDot = (s) => el("span", { class: `dot ${s}`, title: statusLabel(s) });

  function toast(message, kind = "") {
    const node = el("div", { class: `toast ${kind}` }, message);
    $("#toasts").append(node);
    setTimeout(() => node.remove(), 7000);
  }

  function confirmDialog(title, body, label = "Confirm") {
    return new Promise((resolve) => {
      const close = (v) => { root.remove(); resolve(v); };
      const root = el("div", { class: "modal-backdrop" },
        el("div", { class: "modal" },
          el("h3", {}, title),
          el("div", { class: "muted" }, body),
          el("div", { class: "actions" },
            el("button", { class: "btn ghost", onclick: () => close(false) }, "Cancel"),
            el("button", { class: "btn primary", onclick: () => close(true) }, label))));
      $("#modal-root").append(root);
    });
  }

  function promptDialog(title, label) {
    return new Promise((resolve) => {
      const input = el("input", { type: "password", style: "width:100%;margin-top:10px" });
      const close = (v) => { root.remove(); resolve(v); };
      const root = el("div", { class: "modal-backdrop" },
        el("div", { class: "modal" },
          el("h3", {}, title),
          el("div", { class: "muted" }, label), input,
          el("div", { class: "actions" },
            el("button", { class: "btn ghost", onclick: () => close(null) }, "Cancel"),
            el("button", { class: "btn primary", onclick: () => close(input.value) }, "Set"))));
      $("#modal-root").append(root);
      input.focus();
    });
  }

  const can = (flag) => !!(state.flags && state.flags[flag]);

  function applyRoleVisibility() {
    const accounts = $("#nav-accounts");
    if (accounts) accounts.classList.toggle("hidden", !can("can_manage_users"));
    const audit = $("#nav-audit");
    if (audit) audit.classList.toggle("hidden", !(state.role === "admin" || state.role === "operator"));
  }

  function showLogin() { $("#login-screen").classList.remove("hidden"); $("#app").classList.add("hidden"); }
  async function refreshMe() {
    try {
      const me = await api("/auth/me");
      state.role = me.role || ""; state.flags = me.flags || {};
      localStorage.setItem("sme_role", state.role); localStorage.setItem("sme_flags", JSON.stringify(state.flags));
      applyRoleVisibility();
    } catch (err) { /* token invalid: login flow handles it */ }
  }

  setInterval(async () => {
    if (!state.token) return;
    try {
      const r = await api("/auth/refresh", { method: "POST" });
      state.token = r.token; localStorage.setItem("sme_token", r.token);
    } catch (err) { /* expired: next api call returns to login */ }
  }, 10 * 60 * 1000);

  function showApp() { $("#login-screen").classList.add("hidden"); $("#app").classList.remove("hidden"); applyRoleVisibility(); refreshMe(); connectWs(); }
  function logout() {
    state.token = ""; state.user = "";
    localStorage.removeItem("sme_token"); localStorage.removeItem("sme_user");
    if (state.ws) { try { state.ws.close(); } catch (_) {} state.ws = null; }
    showLogin();
  }

  $("#login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("#login-error").textContent = "";
    try {
      // raw fetch: api() treats any 401 as an expired session, but login needs the detail text
      const res = await fetch("/api/v1/auth/login", { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: $("#username").value, password: $("#password").value, otp: $("#otp").value || null }) });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        if (data.detail === "otp_required") { $("#otp-field").classList.remove("hidden"); $("#otp").focus(); $("#login-error").textContent = "Enter the code from your authenticator app."; return; }
        throw new Error(data.detail === "invalid_otp" ? "wrong or already used code" : (data.detail === "invalid_credentials" ? "wrong username or password" : (data.detail || res.statusText)));
      }
      state.token = data.token; state.user = data.username;
      state.role = data.role || ""; state.flags = data.flags || {};
      localStorage.setItem("sme_token", data.token); localStorage.setItem("sme_user", data.username);
      localStorage.setItem("sme_role", state.role); localStorage.setItem("sme_flags", JSON.stringify(state.flags));
      if (data.must_change_password) toast("Default password in use — change it in Settings.", "warn");
      showApp(); navigate(location.hash || "#/overview");
    } catch (err) { $("#login-error").textContent = "Sign-in failed: " + err.message; }
  });
  $("#logout-btn").addEventListener("click", logout);

  function connectWs() {
    if (!state.token) return;
    const proto = location.protocol === "https:" ? "wss" : "ws";
    const ws = new WebSocket(`${proto}://${location.host}/ws/dashboard?token=${encodeURIComponent(state.token)}`);
    state.ws = ws;
    ws.onopen = () => { state.wsStatus = "live"; renderConn(); };
    ws.onclose = () => { state.wsStatus = "reconnecting"; renderConn(); if (state.token) setTimeout(connectWs, 3000); };
    ws.onmessage = (ev) => {
      let msg; try { msg = JSON.parse(ev.data); } catch (_) { return; }
      if (msg.type === "device_update") applyDeviceUpdate(msg.device);
      else if (msg.type === "status_changes") refreshCurrentView();
      else if (msg.type === "alert") { toast(`${msg.alert.severity.toUpperCase()}: ${msg.alert.hostname} — ${msg.alert.message}`, msg.alert.severity === "critical" ? "crit" : "warn"); refreshCurrentView(); }
      else if (msg.type === "alert_resolved") refreshCurrentView();
    };
  }
  function renderConn() {
    const node = $("#conn-state");
    node.textContent = state.wsStatus === "live" ? "live" : state.wsStatus;
    node.style.color = state.wsStatus === "live" ? "var(--ok)" : "var(--warn)";
  }
  function applyDeviceUpdate(update) {
    const d = state.devices.find((x) => x.id === update.device_id);
    if (!d) return;
    d.metrics = update.metrics || d.metrics;
    d.agent = update.agent || d.agent;
    if (state.view === "servers" || state.view === "users") renderDeviceTable();
    if (state.view === "device" && state.selected === d.id) { state.currentDevice = { ...state.currentDevice, metrics: d.metrics }; }
  }

  const views = {};

  function card(label, value, hint, onclick) {
    return el("div", { class: `card ${onclick ? "clickable" : ""}`, onclick: onclick || undefined },
      el("div", { class: "label" }, label), el("div", { class: "value" }, value),
      hint ? el("div", { class: "hint" }, hint) : null);
  }
  const hostnameOf = (id) => { const d = state.devices.find((x) => x.id === id); return d ? d.display_name : id.slice(0, 8); };

  function pctCell(value) {
    if (value === null || value === undefined) return el("span", { class: "muted" }, "unknown");
    return el("div", { class: "metric-cell" },
      el("div", { class: `bar ${barClass(value)}` }, el("span", { style: `width:${Math.min(100, value)}%` })),
      el("span", { class: "pct" }, `${value.toFixed(0)}%`));
  }

  views.overview = async () => {
    const [overview, devices, alerts] = await Promise.all([api("/overview"), api("/devices"), api("/alerts?state=open&limit=8")]);
    state.overview = overview; state.devices = devices.devices; state.alerts = alerts.alerts;
    const servers = devices.devices.filter((d) => d.type === "server");
    const users = devices.devices.filter((d) => d.type === "user");
    const count = (list, s) => list.filter((d) => d.status === s).length;
    return el("div", {},
      el("h1", {}, "Overview"),
      el("div", { class: "sub" }, `Updated ${new Date().toLocaleTimeString()} · ${devices.count} devices · servers 24/7, users shift-aware`),
      el("div", { class: "grid cards", style: "margin-top:16px" },
        card("Servers online", `${count(servers, "online")}/${servers.length}`, "24/7 group", () => navigate("#/servers")),
        card("Users online", `${count(users, "online")}/${users.length}`, "work hours", () => navigate("#/users")),
        card("Offline", String(count(devices.devices, "offline")), "past threshold", () => navigate("#/servers")),
        card("Stale", String(count(devices.devices, "stale")), "15 s to threshold", null),
        card("Open alerts", String(overview.open_alerts), "unacknowledged", () => navigate("#/alerts")),
        card("Agents connected", String(devices.devices.filter((d) => d.connected).length), "live WebSocket", null)),
      el("div", { class: "split", style: "margin-top:16px" },
        el("div", { class: "card" }, el("h2", {}, "Fleet"), deviceMiniTable(devices.devices.slice(0, 12))),
        el("div", { class: "card" }, el("h2", {}, "Recent events"),
          overview.recent_events.length === 0 ? el("div", { class: "empty" }, "No events yet.") :
            overview.recent_events.map((e) => el("div", { class: "event-row" },
              el("span", { class: "when" }, new Date(e.ts).toLocaleTimeString()),
              el("span", { class: "badge info" }, e.event_type),
              el("span", { class: "muted" }, hostnameOf(e.device_id)))))));
  };

  function deviceMiniTable(devices) {
    if (!devices.length) return el("div", { class: "empty" }, "No devices enrolled yet.");
    return el("table", {},
      el("thead", {}, el("tr", {}, el("th", {}, "Device"), el("th", {}, "Status"), el("th", {}, "CPU"), el("th", {}, "Last seen"))),
      el("tbody", {}, devices.map((d) => el("tr", { onclick: () => navigate(`#/device/${d.id}`) },
        el("td", {}, statusDot(d.status), d.display_name),
        el("td", {}, badge(statusLabel(d.status), d.status === "online" ? "ok" : d.status === "offline" ? "crit" : d.status === "stale" ? "warn" : "")),
        el("td", { class: "num" }, pctCell(metric(d, "cpu", "percent"))),
        el("td", { class: "age" }, fmtAge(d.age_s))))));
  }

  views.servers = () => deviceListView("server", "Servers");
  views.users = () => deviceListView("user", "Users");

  async function deviceListView(type, title) {
    const qIn = el("input", { type: "search", placeholder: "Search name or IP…", id: "device-search" });
    const groupIn = el("input", { type: "search", placeholder: "Group…", style: "width:130px" });
    const osIn = el("input", { type: "search", placeholder: "OS…", style: "width:110px" });
    const statusSel = el("select", { id: "status-filter", onchange: () => filterTable() },
      ["all", "online", "stale", "offline", "shutdown", "maintenance", "unknown"].map((s) => el("option", { value: s }, s === "all" ? "All statuses" : statusLabel(s))));
    const load = async () => {
      const params = new URLSearchParams({ type });
      if (qIn.value.trim()) params.set("q", qIn.value.trim());
      if (groupIn.value.trim()) params.set("group", groupIn.value.trim());
      if (osIn.value.trim()) params.set("os_name", osIn.value.trim());
      const data = await api(`/devices?${params}`);
      state.devices = mergeDevices(state.devices, data.devices);
      state.tableDevices = data.devices; state.tableType = type;
      const card = $("#device-table-card");
      if (card) card.replaceChildren(buildDeviceTable(state.tableDevices));
      const note = $("#device-count-note");
      if (note) note.textContent = `${data.count} matching · live pushes every 5 s`;
    };
    let debounce;
    const queue = () => { clearTimeout(debounce); debounce = setTimeout(() => load().catch((err) => toast(err.message, "crit")), 300); };
    [qIn, groupIn, osIn].forEach((i) => i.addEventListener("input", queue));
    const data = await api(`/devices?type=${type}`);
    state.devices = mergeDevices(state.devices, data.devices);
    state.tableDevices = data.devices; state.tableType = type;
    const otBtn = type === "user" ? el("button", { class: "btn", id: "bulk-overtime-btn", onclick: bulkOvertime },
      "Overtime for all PCs…") : null;
    return el("div", {},
      el("h1", {}, title),
      el("div", { class: "sub", id: "device-count-note" }, `${data.count} enrolled · live pushes every 5 s`),
      el("div", { class: "toolbar" }, qIn, groupIn, osIn, statusSel, otBtn),
      el("div", { class: "card", id: "device-table-card" }, buildDeviceTable(data.devices)));
  }
  function mergeDevices(existing, incoming) {
    const map = new Map(existing.map((d) => [d.id, d]));
    incoming.forEach((d) => map.set(d.id, { ...(map.get(d.id) || {}), ...d }));
    return [...map.values()];
  }
  function renderDeviceTable() {
    const card = $("#device-table-card");
    if (!card) return;
    card.replaceChildren(buildDeviceTable(state.tableDevices));
  }
  function filterTable() {
    const status = ($("#status-filter") || {}).value || "all";
    const list = state.tableDevices.filter((d) => status === "all" || d.status === status);
    $("#device-table-card").replaceChildren(buildDeviceTable(list));
  }
  function buildDeviceTable(devices) {
    if (!devices.length) return el("div", { class: "empty" }, "No devices.");
    return el("table", {},
      el("thead", {}, el("tr", {}, ["Status", "Device", "IP", "OS", "CPU", "RAM", "Disk", "Last seen", "Agent"].map((h) => el("th", {}, h)))),
      el("tbody", {}, devices.map((d) => {
        const disk = worstDisk(d);
        return el("tr", { onclick: () => navigate(`#/device/${d.id}`) },
          el("td", {}, statusDot(d.status), el("span", { class: "muted" }, statusLabel(d.status))),
          el("td", {}, el("strong", {}, d.display_name), d.group ? el("div", { class: "age" }, d.group) : null),
          el("td", { class: "num" }, d.ip_address || "—"),
          el("td", { class: "muted" }, `${d.os || "?"} ${d.os_version || ""}`.trim()),
          el("td", {}, pctCell(metric(d, "cpu", "percent"))),
          el("td", {}, pctCell(metric(d, "memory", "percent"))),
          el("td", {}, pctCell(disk ? disk.percent : null)),
          el("td", { class: "age" }, fmtAge(d.age_s)),
          el("td", {}, badge(d.connected ? "connected" : "disconnected", d.connected ? "ok" : "")));
      })));
  }

  views.alerts = async (openId) => {
    const stateSel = el("select", {}, ["", "open", "ack", "resolved"].map((v) => el("option", { value: v }, v || "any state")));
    const sevSel = el("select", {}, ["", "critical", "warning", "info"].map((v) => el("option", { value: v }, v || "any severity")));
    const ruleIn = el("input", { type: "text", placeholder: "rule (e.g. cpu_high)", style: "width:180px" });
    const sinceSel = el("select", {}, [["", "any time"], ["60", "last hour"], ["1440", "last 24 h"], ["10080", "last 7 days"]].map(([v, l]) => el("option", { value: v }, l)));
    const holder = el("div", {});
    const incidentBox = el("div", {});
    const showIncident = async (a) => {
      try {
        const r = await api(`/alerts/${a.id}/incident?minutes=30`);
        const list = (title, items) => el("div", { style: "margin-top:8px" }, el("h3", {}, title),
          items.length ? el("table", {}, el("tbody", {}, items.map((i) => el("tr", {},
            el("td", { class: "age" }, new Date(i.ts).toLocaleTimeString()), el("td", {}, i.kind || ""), el("td", {}, i.title), el("td", { class: "muted" }, i.device_id === a.device_id ? "" : (i.hostname || i.device_id || "")))))) :
            el("div", { class: "muted" }, "Nothing recorded in this window."));
        incidentBox.replaceChildren(el("div", { class: "card", style: "margin-top:10px" },
          el("h2", {}, `Incident view: ${a.rule} on ${a.hostname}`),
          el("div", { class: "muted" }, `30 minutes before and after ${new Date(r.alert.opened_at).toLocaleString()}`),
          list("This device", r.device), list("Same group", r.group),
          el("button", { class: "btn", style: "margin-top:8px", onclick: () => incidentBox.replaceChildren() }, "Close")));
        incidentBox.scrollIntoView();
      } catch (e) { toast(e.message); }
    };
    const load = async () => {
      const params = new URLSearchParams({ limit: "200" });
      if (stateSel.value) params.set("state", stateSel.value);
      if (sevSel.value) params.set("severity", sevSel.value);
      if (ruleIn.value.trim()) params.set("rule", ruleIn.value.trim());
      if (sinceSel.value) params.set("since_minutes", sinceSel.value);
      const data = await api(`/alerts?${params}`);
      state.alerts = data.alerts;
      const sub = $("#alerts-sub");
      if (sub) sub.textContent = `${data.alerts.filter((a) => a.state === "open").length} open · ${data.alerts.length} shown`;
      holder.replaceChildren(
        data.alerts.length === 0 ? el("div", { class: "empty" }, "No alerts match.") :
          el("table", {},
            el("thead", {}, el("tr", {}, ["Severity", "Device", "Rule", "Message", "Opened", "State", ""].map((h) => el("th", {}, h)))),
            el("tbody", {}, data.alerts.map((a) => el("tr", {},
              el("td", {}, badge(a.severity, a.severity === "critical" ? "crit" : a.severity === "warning" ? "warn" : "info")),
              el("td", {}, el("a", { href: `#/device/${a.device_id}` }, a.hostname)),
              el("td", { class: "muted" }, a.rule), el("td", {}, a.message),
              el("td", { class: "age" }, new Date(a.opened_at).toLocaleString()),
              el("td", {}, badge(a.state, a.state === "open" ? "crit" : a.state === "ack" ? "warn" : "ok")),
              el("td", {}, el("button", { class: "btn", onclick: (e) => { e.stopPropagation(); showIncident(a); } }, "Incident"),
                a.state === "open" ? el("button", { class: "btn", style: "margin-left:6px", onclick: async (e) => { e.stopPropagation(); await api(`/alerts/${a.id}/ack`, { method: "POST" }); toast(`Alert ${a.id} acknowledged`); load(); } }, "Acknowledge") : ""))))));
    };
    const apply = el("button", { class: "btn", onclick: load }, "Filter");
    [stateSel, sevSel, sinceSel].forEach((s) => s.addEventListener("change", load));
    ruleIn.addEventListener("keydown", (e) => { if (e.key === "Enter") load(); });
    await load();
    if (openId && /^\d+$/.test(openId)) {   // deep link: #/alerts/<id> opens that alert's incident view
      const a = state.alerts.find((x) => String(x.id) === openId);
      if (a) showIncident(a);
    }
    return el("div", {},
      el("h1", {}, "Alerts"),
      el("div", { class: "sub", id: "alerts-sub" }, ""),
      el("div", { class: "toolbar", style: "margin-top:10px" }, stateSel, sevSel, ruleIn, sinceSel, apply),
      el("div", { class: "card", style: "margin-top:10px" }, holder), incidentBox);
  };

  views.digests = async () => {
    const data = await api("/digests?limit=14");
    return el("div", {},
      el("h1", {}, "Morning digests"),
      el("p", { class: "muted" }, "Created every day at 07:30 Cairo time, stored here, and sent by email and Telegram."),
      data.digests.length === 0 ? el("div", { class: "empty" }, "No digest yet. The first one is created at 07:30 Cairo time.") :
        data.digests.map((d) => el("div", { class: "card", style: "margin-top:12px" },
          el("div", { class: "toolbar", style: "justify-content:space-between" },
            el("h2", {}, d.date),
            el("div", {}, d.delayed ? badge("late", "warn") : "", " ", d.all_clear ? badge("all clear", "ok") : badge("has issues", "crit"),
              " ", ...Object.entries(d.delivery).map(([c, r]) => el("span", { class: "age" }, ` ${c}: ${r} `)))),
          el("pre", { style: "white-space:pre-wrap;margin:8px 0 0" }, d.body))));
  };

  // ---- Security posture (spec 20.2): fleet page and per-device detail, #/posture and #/posture/<id>
  const scoreBadge = (score) => score === null || score === undefined ? badge("unknown", "info")
    : badge(`${Math.round(score)} / 100`, score >= 80 ? "ok" : score >= 60 ? "warn" : "crit");
  const sparkline = (points, w = 180, h = 36) => {
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("width", w); svg.setAttribute("height", h); svg.setAttribute("viewBox", `0 0 ${w} ${h}`);
    if (points.length < 2) return el("span", { class: "muted" }, "not enough history yet");
    const pts = points.map((v, i) => `${(i / (points.length - 1) * (w - 4) + 2).toFixed(1)},${(h - 2 - (v / 100) * (h - 4)).toFixed(1)}`);
    const line = document.createElementNS(ns, "polyline");
    line.setAttribute("points", pts.join(" ")); line.setAttribute("fill", "none");
    line.setAttribute("stroke", "currentColor"); line.setAttribute("stroke-width", "2");
    svg.append(line);
    return svg;
  };

  views.posture = async (deviceId) => {
    if (deviceId) return postureDevice(deviceId);
    const data = await api("/posture?days=30");
    const avgCard = (type, title) => {
      const a = data.averages[type] || {};
      const series = data.trend.filter((t) => t.type === type).map((t) => t.average);
      return el("div", { class: "card", style: "flex:1;min-width:240px" },
        el("h2", {}, title),
        el("div", { style: "font-size:28px;margin:6px 0" }, a.average === null || a.average === undefined ? "unknown" : `${a.average}`),
        el("div", { class: "muted" }, `${a.scored || 0} of ${a.devices || 0} devices scored`),
        el("div", { style: "margin-top:8px" }, sparkline(series)));
    };
    return el("div", {},
      el("h1", {}, "Security posture"),
      el("p", { class: "muted" }, "Score 0 to 100 per device. Checks that cannot be read are left out of the score and lower the coverage figure; they are never counted as passed. Worst devices first."),
      el("div", { style: "display:flex;gap:12px;flex-wrap:wrap;margin-bottom:12px" }, avgCard("server", "Servers, average"), avgCard("user", "Users, average")),
      el("div", { class: "card" }, data.devices.length === 0 ? el("div", { class: "empty" }, "No devices yet.") :
        el("table", {},
          el("thead", {}, el("tr", {}, ["Device", "Type", "Score", "Coverage", "Main problems"].map((h) => el("th", {}, h)))),
          el("tbody", {}, data.devices.map((d) => el("tr", { class: "clickable", onclick: () => { location.hash = `#/posture/${d.device_id}`; } },
            el("td", {}, d.display_name || d.hostname), el("td", {}, d.type),
            el("td", {}, scoreBadge(d.score)),
            el("td", { class: "muted" }, d.coverage === null || d.coverage === undefined ? "no data" : `${Math.round(d.coverage)}%`),
            el("td", { class: "muted" }, d.failing.length ? d.failing.join(", ") : (d.score === null ? "nothing readable yet" : "none"))))))));
  };

  async function postureDevice(deviceId) {
    const d = await api(`/devices/${deviceId}/posture?days=60`);
    const back = el("a", { href: "#/posture" }, "← All devices");
    if (!d.latest) return el("div", {}, back, el("h1", {}, d.hostname), el("div", { class: "card" }, el("div", { class: "empty" }, "No posture score yet. It is computed every 10 minutes while the device reports data.")));
    const L = d.latest;
    const stBadge = (s) => badge(s === "n/a" ? "n/a" : s, s === "pass" ? "ok" : s === "fail" ? "crit" : "info");
    return el("div", {}, back,
      el("h1", {}, `${d.hostname} `, scoreBadge(L.score)),
      el("p", { class: "muted" }, `Coverage ${Math.round(L.coverage)}% of applicable checks. Computed ${new Date(L.computed_at).toLocaleString()}. Not a formal CIS assessment.`),
      el("div", { class: "card", style: "margin-bottom:12px" }, el("h2", {}, "History"), sparkline(d.history.filter((h) => h.score !== null).map((h) => h.score), 360, 48)),
      L.deductions.length ? el("div", { class: "card", style: "margin-bottom:12px" }, el("h2", {}, "Why points were lost"),
        el("table", {}, el("thead", {}, el("tr", {}, ["Check", "Points", "Evidence", "How to fix"].map((h) => el("th", {}, h)))),
          el("tbody", {}, L.deductions.map((x) => el("tr", {}, el("td", {}, x.title, x.critical ? " " : "", x.critical ? badge("critical", "crit") : ""),
            el("td", {}, `-${x.points}`), el("td", { class: "muted" }, x.evidence), el("td", {}, x.fix)))))) : "",
      el("div", { class: "card" }, el("h2", {}, "All checks"),
        el("table", {}, el("thead", {}, el("tr", {}, ["Category", "Check", "Status", "Evidence"].map((h) => el("th", {}, h)))),
          el("tbody", {}, L.checks.map((c) => el("tr", {}, el("td", {}, c.category), el("td", {}, c.title), el("td", {}, stBadge(c.status)), el("td", { class: "muted" }, c.evidence)))))));
  }

  views.prtg = async () => {
    const area = el("textarea", { rows: "8", style: "width:100%", placeholder: "Paste the PRTG device list CSV here (needs a Device/Name column and/or Host/IP column)" });
    const file = el("input", { type: "file", accept: ".csv,text/csv,text/plain" });
    file.addEventListener("change", async () => { if (file.files[0]) area.value = await file.files[0].text(); });
    const out = el("div", {});
    const tbl = (head, rows) => el("table", {}, el("thead", {}, el("tr", {}, head.map((h) => el("th", {}, h)))), el("tbody", {}, rows));
    const run = async () => {
      try {
        const r = await api("/prtg-compare", { method: "POST", body: JSON.stringify({ csv: area.value }) });
        out.replaceChildren(
          el("p", { class: "muted" }, `${r.prtg_rows} PRTG row(s): ${r.matched} have a MrMonitor agent, ${r.missing_agent.length} do not. ${r.not_in_prtg.length} agent(s) are not in the PRTG list.`),
          el("h2", {}, "In PRTG, no agent yet"),
          r.missing_agent.length ? tbl(["Name", "Host"], r.missing_agent.map((x) => el("tr", {}, el("td", {}, x.name), el("td", {}, x.host)))) : el("div", { class: "empty" }, "None."),
          el("h2", {}, "Agent, not in PRTG"),
          r.not_in_prtg.length ? tbl(["Host", "Type"], r.not_in_prtg.map((x) => el("tr", { class: "clickable", onclick: () => { location.hash = `#/device/${x.device_id}`; } }, el("td", {}, x.hostname), el("td", {}, x.type)))) : el("div", { class: "empty" }, "None."));
      } catch (e) { out.replaceChildren(el("div", { class: "empty" }, e.message)); }
    };
    return el("div", {}, el("h1", {}, "PRTG comparison"),
      el("p", { class: "muted" }, "Read-only. Export your PRTG device list as CSV and compare it with the enrolled agents. Nothing is created or changed."),
      file, area, el("div", { style: "margin:8px 0" }, el("button", { class: "btn", onclick: run }, "Compare")), out);
  };

  views.search = async () => {
    const fields = [["software", "Software name"], ["software_version", "Version starts with"], ["publisher", "Publisher"],
      ["port", "Listening port"], ["process", "Running process"], ["service", "Service"], ["service_state", "Service state (e.g. stopped)"],
      ["os_contains", "OS contains"], ["os_build_below", "Windows build below (e.g. 19045)"], ["group", "Group"]];
    const inputs = {};
    const typeSel = el("select", {}, [["", "any type"], ["server", "servers"], ["user", "users"]].map(([v, l]) => el("option", { value: v }, l)));
    const holder = el("div", {});
    const savedBox = el("div", { style: "margin-top:12px" });
    const collect = () => {
      const f = {};
      for (const [k] of fields) { const v = inputs[k].value.trim(); if (v) f[k] = (k === "port" || k === "os_build_below") ? Number(v) : v; }
      if (typeSel.value) f.device_type = typeSel.value;
      return f;
    };
    const fill = (f) => { for (const [k] of fields) inputs[k].value = f[k] === undefined ? "" : f[k]; typeSel.value = f.device_type || ""; };
    const run = async () => {
      try {
        const r = await api("/fleet-search", { method: "POST", body: JSON.stringify(collect()) });
        holder.replaceChildren(
          el("p", { class: "muted" }, `${r.total} device(s).` + (r.truncated ? " List truncated, narrow the filter." : "")),
          r.no_live_data.length ? el("p", { class: "muted" }, `No live data to check ports, processes or services on: ${r.no_live_data.join(", ")}`) : "",
          (r.os_unknown || []).length ? el("p", { class: "muted" }, `OS build unknown (not checked): ${r.os_unknown.join(", ")}`) : "",
          r.rows.length ? el("table", {}, el("thead", {}, el("tr", {}, ["Device", "Type", "Group", "OS", "Evidence"].map((h) => el("th", {}, h)))),
            el("tbody", {}, r.rows.map((d) => el("tr", { class: "clickable", onclick: () => { location.hash = `#/device/${d.device_id}/live`; } },
              el("td", {}, d.display_name || d.hostname), el("td", {}, d.type), el("td", {}, d.group || ""), el("td", { class: "muted" }, d.os || ""),
              el("td", { class: "muted" }, d.evidence.join("; ")))))) : el("div", { class: "empty" }, "No devices match."));
      } catch (e) { holder.replaceChildren(el("div", { class: "empty" }, e.message)); }
    };
    const exportCsv = async () => {
      const res = await fetch("/api/v1/fleet-search/export.csv", { method: "POST", headers: { "Content-Type": "application/json", Authorization: `Bearer ${state.token}` }, body: JSON.stringify(collect()) });
      if (!res.ok) { holder.replaceChildren(el("div", { class: "empty" }, "Export failed: give at least one filter.")); return; }
      const url = URL.createObjectURL(await res.blob());
      const a = el("a", { href: url, download: "fleet-search.csv" }); document.body.append(a); a.click(); a.remove(); URL.revokeObjectURL(url);
    };
    const loadSaved = async () => {
      const d = await api("/saved-searches");
      savedBox.replaceChildren(el("h2", {}, "Saved searches"), d.saved.length ? el("div", {}, d.saved.map((x) => el("div", { style: "display:flex;gap:8px;margin:4px 0" },
        el("button", { class: "btn", onclick: () => { fill(x.filter); run(); } }, x.name),
        el("button", { class: "btn danger", onclick: async () => { await api(`/saved-searches/${x.id}`, { method: "DELETE" }); loadSaved(); } }, "Delete")))) : el("div", { class: "muted" }, "None yet."));
    };
    const save = async () => {
      const name = prompt("Name for this search?"); if (!name) return;
      try { await api("/saved-searches", { method: "POST", body: JSON.stringify({ name, filter: collect() }) }); loadSaved(); }
      catch (e) { holder.replaceChildren(el("div", { class: "empty" }, e.message)); }
    };
    fields.forEach(([k, label]) => { inputs[k] = el("input", { placeholder: label, style: "width:200px" }); inputs[k].addEventListener("keydown", (e) => { if (e.key === "Enter") run(); }); });
    loadSaved();
    return el("div", {}, el("h1", {}, "Fleet search"),
      el("p", { class: "muted" }, "All filled fields must match on the same device. Software comes from the last inventory; ports, processes and services from each device's latest live data. Every search is written to the audit log."),
      el("div", { class: "card" },
        el("div", { class: "toolbar", style: "margin:0 0 12px;flex-wrap:wrap" }, fields.map(([k]) => inputs[k]), typeSel),
        el("div", { class: "toolbar", style: "margin:0" },
          el("button", { class: "btn", onclick: run }, "Search"), el("button", { class: "btn", onclick: exportCsv }, "Export CSV"), el("button", { class: "btn", onclick: save }, "Save search")),
        savedBox), el("div", { class: "card", style: "margin-top:12px" }, holder));
  };

  views.audit = async () => {
    const actionIn = el("input", { placeholder: "action (e.g. login, report_download)", style: "width:230px" });
    const actorIn = el("input", { placeholder: "actor", style: "width:140px" });
    const resultSel = el("select", {},
      ["", "ok", "failed", "rate_limited"].map((v) => el("option", { value: v }, v || "any result")));
    const holder = el("div", {});
    const load = async () => {
      const params = new URLSearchParams({ limit: "200" });
      if (actionIn.value.trim()) params.set("action", actionIn.value.trim());
      if (actorIn.value.trim()) params.set("actor", actorIn.value.trim());
      if (resultSel.value) params.set("result", resultSel.value);
      const data = await api(`/audit?${params}`);
      holder.replaceChildren(
        data.entries.length === 0 ? el("div", { class: "empty" }, "Nothing matches.") :
          el("table", {},
            el("thead", {}, el("tr", {}, ["Time", "Actor", "Type", "Action", "Target", "Result", "IP"].map((h) => el("th", {}, h)))),
            el("tbody", {}, data.entries.map((a) => el("tr", {},
              el("td", { class: "age" }, new Date(a.ts).toLocaleString()),
              el("td", {}, a.actor), el("td", { class: "muted" }, a.actor_type),
              el("td", {}, a.action), el("td", { class: "muted" }, a.target || "—"),
              el("td", {}, badge(a.result, a.result === "ok" ? "ok" : "warn")),
              el("td", { class: "age" }, a.ip || "—"))))));
    };
    const apply = el("button", { class: "btn", onclick: load }, "Filter");
    [actionIn, actorIn].forEach((i) => i.addEventListener("keydown", (e) => { if (e.key === "Enter") load(); }));
    await load();
    return el("div", {},
      el("h1", {}, "Audit log"),
      el("div", { class: "sub" }, "Append-only record of every state-changing action."),
      el("div", { class: "toolbar", style: "margin-top:10px" }, actionIn, actorIn, resultSel, apply),
      el("div", { class: "card", style: "margin-top:10px" }, holder));
  };

  views.accounts = async () => {
    await refreshMe();
    if (!can("can_manage_users")) return el("div", { class: "card" }, el("div", { class: "empty" }, "Account management requires the admin role."));
    const data = await api("/users");
    const nameIn = el("input", { placeholder: "username", style: "width:180px" });
    const passIn = el("input", { placeholder: "temporary password (12+ chars)", type: "password", style: "width:220px" });
    const roleSel = el("select", {}, data.roles.map((r) => el("option", { value: r }, r)));
    const addBtn = el("button", { class: "btn primary", onclick: async () => {
      try {
        await api("/users", { method: "POST", body: JSON.stringify({ username: nameIn.value, password: passIn.value, role: roleSel.value }) });
        toast(`User ${nameIn.value} created (must change password on first sign-in)`);
        refreshCurrentView();
      } catch (err) { toast("Create failed: " + err.message, "crit"); }
    } }, "Add user");
    return el("div", {},
      el("h1", {}, "Accounts"),
      el("div", { class: "sub" }, "Roles: admin (everything) · operator (control machines) · viewer (read-only). Overrides set per user."),
      el("div", { class: "card", style: "margin-top:16px" }, el("h2", {}, "Add user"),
        el("div", { class: "controls" }, nameIn, passIn, roleSel, addBtn)),
      el("div", { class: "card", style: "margin-top:14px" },
        el("table", {},
          el("thead", {}, el("tr", {}, ["User", "Role", "Flags", "Active", "Last sign-in", ""].map((h) => el("th", {}, h)))),
          el("tbody", {}, data.users.map((u) => {
            const roleSel2 = el("select", { onchange: async (e) => {
              try { await api(`/users/${u.id}`, { method: "PUT", body: JSON.stringify({ role: e.target.value }) }); toast(`${u.username} is now ${e.target.value}`); }
              catch (err) { toast("Role change failed: " + err.message, "crit"); refreshCurrentView(); }
            } }, data.roles.map((r) => el("option", { value: r, selected: u.role === r ? true : undefined }, r)));
            const activeBtn = el("button", { class: "btn", onclick: async () => {
              try { await api(`/users/${u.id}`, { method: "PUT", body: JSON.stringify({ active: !u.active }) }); toast(`${u.username} ${u.active ? "deactivated" : "activated"}`); refreshCurrentView(); }
              catch (err) { toast("Failed: " + err.message, "crit"); }
            } }, u.active ? "Deactivate" : "Activate");
            const resetBtn = el("button", { class: "btn", onclick: async () => {
              const pw = await promptDialog("Reset password", `New temporary password for ${u.username} (12+ chars):`);
              if (!pw) return;
              try { await api(`/users/${u.id}/reset-password`, { method: "POST", body: JSON.stringify({ password: pw }) }); toast("Password reset; user must change it on next sign-in"); }
              catch (err) { toast("Reset failed: " + err.message, "crit"); }
            } }, "Reset password");
            const flagList = Object.entries(u.flags).filter(([, v]) => v).map(([k]) => k.replace("can_", "")).join(", ");
            return el("tr", {},
              el("td", {}, u.username, u.must_change_password ? el("span", { class: "hint" }, " (must change pw)") : ""),
              el("td", {}, roleSel2),
              el("td", { class: "muted", style: "max-width:280px" }, flagList || "read-only"),
              el("td", {}, badge(u.active ? "active" : "disabled", u.active ? "ok" : "crit")),
              el("td", { class: "age" }, u.last_login ? new Date(u.last_login).toLocaleString() : "never"),
              el("td", { style: "white-space:nowrap" }, activeBtn, " ", resetBtn));
          })))));
  };

  function notificationsCard(n) {
    const fields = [
      ["smtp_host", "SMTP host (smtp.gmail.com)", "text"], ["smtp_port", "SMTP port (587)", "number"],
      ["smtp_user", "SMTP user (Gmail address)", "text"], ["smtp_password", "SMTP app password", "password"],
      ["smtp_from", "From address", "text"], ["alert_email_to", "Alert recipients (comma separated)", "text"],
      ["telegram_bot_token", "Telegram bot token", "password"], ["telegram_chat_id", "Telegram chat id", "text"]];
    const isSecret = (k) => k === "smtp_password" || k === "telegram_bot_token";
    const inputs = fields.map(([k, label, type]) => el("div", { class: "field" },
      el("label", {}, label, isSecret(k) ? el("span", { class: "muted" }, n[k] === "set" ? "  (saved, leave blank to keep)" : "  (not set)") : ""),
      el("input", { type, dataset: { nkey: k }, autocomplete: "off", value: isSecret(k) ? "" : (n[k] ?? "") })));
    const collect = () => {
      const payload = {};
      document.querySelectorAll("#notif-fields input").forEach((i) => {
        const k = i.dataset.nkey;
        if (isSecret(k) && i.value === "") return;
        payload[k] = k === "smtp_port" ? Number(i.value) : i.value;
      });
      return payload;
    };
    const test = async (channel) => {
      try {
        const r = await api("/settings/notifications/test", { method: "POST", body: JSON.stringify({ channel }) });
        toast(`${channel} test: ${r.result}`, r.result === "sent" ? "" : "crit");
      } catch (err) { toast("Test failed: " + err.message, "crit"); }
    };
    return el("div", { class: "card" },
      el("h2", {}, "Notifications"),
      el("p", { class: "muted" }, "Secrets are encrypted on the server and never shown again. Save first, then send a test."),
      el("div", { id: "notif-fields" }, inputs),
      el("div", { class: "toolbar" },
        el("button", { class: "btn primary", onclick: async () => {
          try { await api("/settings/notifications", { method: "PUT", body: JSON.stringify(collect()) }); toast("Notification settings saved"); navigate(location.hash); }
          catch (err) { toast("Save failed: " + err.message, "crit"); }
        } }, "Save"),
        el("button", { class: "btn", onclick: () => test("email") }, "Send test email"),
        el("button", { class: "btn", onclick: () => test("telegram") }, "Send test Telegram")));
  }

  views.settings = async () => {
    const codes = await api("/enrollment-codes");
    const th = await api("/settings/thresholds");
    const notif = can("can_manage_settings") ? await api("/settings/notifications").catch(() => null) : null;
    const schedule = await api("/schedule").catch(() => null);
    setTimeout(() => {
      const box = $("#th-fields");
      if (box) box.replaceChildren(...Object.entries(th.thresholds).map(([key, meta]) =>
        el("div", { class: "field" },
          el("label", {}, meta.label),
          typeof meta.value === "number"
            ? el("input", { type: "number", step: "any", value: meta.value, dataset: { key } })
            : el("input", { type: "text", value: meta.value, placeholder: "22:00-05:00", dataset: { key } }))));
    }, 0);
    return el("div", {},
      el("h1", {}, "Settings"),
      el("div", { class: "grid", style: "grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); margin-top:16px" },
        el("div", { class: "card" },
          el("h2", {}, "Agent enrollment"),
          el("p", { class: "muted" }, "Single-use code, valid 24 h. On the endpoint: agent install --server-url <this server> --code <CODE>"),
          el("div", { class: "toolbar" },
            el("select", { id: "enroll-type" }, el("option", { value: "user" }, "User PC"), el("option", { value: "server" }, "Server")),
            el("input", { id: "enroll-group", type: "text", placeholder: "Group", value: "Ungrouped" }),
            el("button", { class: "btn primary", onclick: async () => {
              const data = await api("/enrollment-codes", { method: "POST", body: JSON.stringify({ type: $("#enroll-type").value, group: $("#enroll-group").value || "Ungrouped" }) });
              $("#enroll-output").replaceChildren(el("div", { class: "code-box" }, data.code), el("div", { class: "age", style: "margin-top:8px" }, `Expires ${new Date(data.expires_at).toLocaleString()}`));
              toast("Enrollment code created");
            } }, "Generate code")),
          el("div", { id: "enroll-output" }),
          el("h2", { style: "margin-top:22px" }, "Recent codes"),
          codes.codes.length === 0 ? el("div", { class: "empty" }, "None yet.") :
            el("table", {}, el("thead", {}, el("tr", {}, ["Group", "Type", "Created", "Used"].map((h) => el("th", {}, h)))),
              el("tbody", {}, codes.codes.slice(0, 8).map((c) => el("tr", {},
                el("td", {}, c.group), el("td", {}, c.type),
                el("td", { class: "age" }, new Date(c.created_at).toLocaleString()),
                el("td", {}, c.used_at ? badge("used", "ok") : badge("unused", ""))))))),
        el("div", { class: "card" },
          el("h2", {}, "Alert thresholds"),
          el("p", { class: "muted" }, "Applied within 30 s. Changes are recorded in the audit log."),
          el("div", { id: "th-fields" }, "Loading…"),
          el("button", { class: "btn primary", onclick: async () => {
            const payload = {};
            document.querySelectorAll("#th-fields input").forEach((i) => { payload[i.dataset.key] = i.value; });
            try {
              await api("/settings/thresholds", { method: "PUT", body: JSON.stringify(payload) });
              toast("Thresholds saved");
            } catch (err) { toast("Save failed: " + err.message, "crit"); }
          } }, "Save thresholds")),
        schedule ? scheduleCard(schedule) : "",
        notif ? notificationsCard(notif) : "",
        el("div", { class: "card" },
          el("h2", {}, "Agent uninstall password"),
          el("p", { class: "muted" }, "Required to uninstall an agent remotely. Stored as a hash only; leave empty to clear."),
          el("input", { type: "password", id: "uninstall-pw", placeholder: "New uninstall password" }),
          el("button", { class: "btn primary", style: "margin-left:8px", onclick: async () => {
            try {
              await api("/settings/thresholds", { method: "PUT",
                body: JSON.stringify({ uninstall_password: $("#uninstall-pw").value }) });
              $("#uninstall-pw").value = "";
              toast("Uninstall password updated");
            } catch (err) { toast("Save failed: " + err.message, "crit"); }
          } }, "Set password")),
        el("div", { class: "card" },
          el("h2", {}, "Telegram confirmation PIN"),
          el("p", { class: "muted" }, "With a PIN set, the bot asks for /confirm <PIN> (within 60 s) before reboot, maintenance and overtime. Three wrong PINs lock the bot. 6 to 12 digits, stored as a hash only; leave empty to clear. Reboot always asks for /confirm, PIN or not."),
          el("input", { type: "password", id: "bot-pin", inputmode: "numeric", placeholder: "New PIN (6 to 12 digits)" }),
          el("button", { class: "btn primary", style: "margin-left:8px", onclick: async () => {
            try {
              await api("/settings/thresholds", { method: "PUT", body: JSON.stringify({ bot_pin: $("#bot-pin").value }) });
              $("#bot-pin").value = "";
              toast("Telegram PIN updated");
            } catch (err) { toast("Save failed: " + err.message, "crit"); }
          } }, "Set PIN")),
        el("div", { class: "card" },
          el("h2", {}, "Account"),
          el("div", { class: "field" }, el("label", {}, "Current password"), el("input", { id: "cur-pass", type: "password" })),
          el("div", { class: "field" }, el("label", {}, "New password (min 12 characters)"), el("input", { id: "new-pass", type: "password" })),
          el("button", { class: "btn primary", onclick: async () => {
            try { await api("/auth/change-password", { method: "POST", body: JSON.stringify({ current_password: $("#cur-pass").value, new_password: $("#new-pass").value }) }); toast("Password changed"); }
            catch (err) { toast("Change failed: " + err.message, "crit"); }
          } }, "Change password"),
          el("h2", { style: "margin-top:22px" }, "Two-factor authentication"),
          el("p", { class: "muted" }, "TOTP (Google Authenticator, Microsoft Authenticator, Aegis...)."),
          el("div", { id: "tfa-box" }, el("button", { class: "btn", onclick: async () => {
            try {
              const r = await api("/auth/2fa/setup", { method: "POST", body: "{}" });
              $("#tfa-box").replaceChildren(
                el("p", {}, "Add this key in your authenticator app, then enter a code to confirm:"),
                el("div", { class: "code-box" }, r.secret),
                el("div", { class: "age" }, r.otpauth_uri),
                el("div", { class: "field" }, el("label", {}, "Code"), el("input", { id: "tfa-code", inputmode: "numeric", maxlength: "7" })),
                el("button", { class: "btn primary", onclick: async () => {
                  try { await api("/auth/2fa/enable", { method: "POST", body: JSON.stringify({ otp: $("#tfa-code").value }) }); toast("2FA enabled"); navigate(location.hash); }
                  catch (err) { toast("Code rejected: " + err.message, "crit"); }
                } }, "Enable 2FA"));
            } catch (err) { toast(err.message === "already_enabled" ? "2FA is already enabled" : "Setup failed: " + err.message, "crit"); }
          } }, "Set up 2FA")),
          el("h2", { style: "margin-top:22px" }, "Server"),
          el("div", { class: "kv", style: "margin-top:10px" },
            el("div", { class: "k" }, "Timezone"), el("div", {}, "Africa/Cairo display · UTC storage"),
            el("div", { class: "k" }, "Signed in as"), el("div", {}, state.user),
            el("div", { class: "k" }, "Version"), el("div", {}, "0.1.0 · Phase 1")))));
  };

  function scheduleCard(schedule) {
    const g = schedule.global;
    const canEdit = can("can_manage_settings");
    const ovRow = (o) => el("tr", {},
      el("td", {}, o.scope_type), el("td", {}, o.scope_key),
      el("td", {}, o.workdays || "—"), el("td", {}, `${o.start || "—"}–${o.end || "—"}`),
      el("td", {}, canEdit ? el("button", { class: "btn ghost", onclick: async () => {
        if (!await confirmDialog("Remove override", `Remove the ${o.scope_type} override for ${o.scope_key}?`, "Remove")) return;
        try {
          await api(`/schedule/overrides/${o.scope_type}/${encodeURIComponent(o.scope_key)}`, { method: "DELETE" });
          toast("Override removed"); refreshCurrentView();
        } catch (err) { toast("Remove failed: " + err.message, "crit"); }
      } }, "Remove") : ""));
    return el("div", { class: "card" },
      el("h2", {}, "Shift schedule"),
      el("p", { class: "muted" }, "Drives work hours vs after hours for user PCs, the digest window and the overtime auto-mark. Times are in the shift timezone"
        + (g.overnight ? "; this shift crosses midnight." : ".")),
      el("div", { class: "grid", style: "grid-template-columns: repeat(auto-fit, minmax(150px, 1fr))" },
        el("div", { class: "field" }, el("label", {}, "Work days"), el("input", { type: "text", id: "sch-workdays", value: g.workdays })),
        el("div", { class: "field" }, el("label", {}, "Start"), el("input", { type: "text", id: "sch-start", value: g.start, placeholder: "09:00" })),
        el("div", { class: "field" }, el("label", {}, "End"), el("input", { type: "text", id: "sch-end", value: g.end, placeholder: "16:30" })),
        el("div", { class: "field" }, el("label", {}, "Timezone"), el("input", { type: "text", id: "sch-tz", value: g.timezone }))),
      el("div", { class: "field" }, el("label", {}, "Holidays (JSON array of YYYY-MM-DD)"),
        el("input", { type: "text", id: "sch-holidays", value: JSON.stringify(g.holidays) })),
      el("div", { class: "field" }, el("label", {}, "Heavy-task window for user PCs (HH:MM-HH:MM, empty = any time)"),
        el("input", { type: "text", id: "sch-heavy", value: (g.raw || {}).heavy_window || "", placeholder: "22:00-05:00" }),
        el("div", { class: "muted", style: "margin-top:6px" }, "Updates search and inventory refresh run only in this window. Agents pick it up when they reconnect.")),
      canEdit ? el("button", { class: "btn primary", onclick: async () => {
        try {
          await api("/schedule", { method: "PUT", body: JSON.stringify({
            shift_workdays: $("#sch-workdays").value, shift_start: $("#sch-start").value,
            shift_end: $("#sch-end").value, shift_timezone: $("#sch-tz").value,
            shift_holidays: $("#sch-holidays").value, heavy_window: $("#sch-heavy").value.trim() }) });
          toast("Shift schedule saved"); refreshCurrentView();
        } catch (err) { toast("Save failed: " + err.message, "crit"); }
      } }, "Save schedule") : "",
      canEdit ? el("div", { style: "margin-top:18px" },
        el("h3", {}, "Per-device and per-group overrides"),
        el("p", { class: "muted" }, "Leave a field empty to inherit it from the global schedule (a device also inherits from its group)."),
        el("div", { class: "grid", style: "grid-template-columns: repeat(auto-fit, minmax(130px, 1fr))" },
          el("div", { class: "field" }, el("label", {}, "Scope"),
            el("select", { id: "ov-type" }, el("option", { value: "group" }, "Group"), el("option", { value: "device" }, "Device"))),
          el("div", { class: "field" }, el("label", {}, "Group name or device id"), el("input", { type: "text", id: "ov-key" })),
          el("div", { class: "field" }, el("label", {}, "Work days"), el("input", { type: "text", id: "ov-workdays", placeholder: "Sun,Mon,Tue,Wed,Thu" })),
          el("div", { class: "field" }, el("label", {}, "Start"), el("input", { type: "text", id: "ov-start", placeholder: "07:00" })),
          el("div", { class: "field" }, el("label", {}, "End"), el("input", { type: "text", id: "ov-end", placeholder: "15:00" }))),
        el("button", { class: "btn", onclick: async () => {
          try {
            await api("/schedule/overrides", { method: "POST", body: JSON.stringify({
              scope_type: $("#ov-type").value, scope_key: $("#ov-key").value.trim(),
              workdays: $("#ov-workdays").value.trim() || null, start: $("#ov-start").value.trim() || null,
              end: $("#ov-end").value.trim() || null }) });
            toast("Override saved"); refreshCurrentView();
          } catch (err) { toast("Save failed: " + err.message, "crit"); }
        } }, "Save override")) : "",
      schedule.overrides.length === 0 ? el("div", { class: "empty", style: "margin-top:12px" }, "No overrides: every device uses the global schedule.")
        : el("table", { style: "margin-top:12px" },
            el("thead", {}, el("tr", {}, ["Scope", "Target", "Work days", "Shift", ""].map((h) => el("th", {}, h)))),
            el("tbody", {}, schedule.overrides.map(ovRow))));
  }

  // Tell the server a device page is open so its agent is boosted to fast heartbeats.
  setInterval(() => {
    if (state.view === "device" && state.selected && state.ws && state.ws.readyState === 1) {
      try { state.ws.send(JSON.stringify({ type: "watch", device_id: state.selected })); } catch (_) {}
    }
  }, 20000);
  views.device = async (deviceId) => {
    state.selected = deviceId;
    if (state.ws && state.ws.readyState === 1) { try { state.ws.send(JSON.stringify({ type: "watch", device_id: deviceId })); } catch (_) {} }
    const [device, commands] = await Promise.all([api(`/devices/${deviceId}`), api(`/devices/${deviceId}/commands?limit=10`)]);
    state.currentDevice = device;
    const tabs = ["live", "processes", "services", "ports", "updates", "licenses", "security", "inventory", "events", "timeline", "commands"];
    return el("div", {},
      el("div", { class: "toolbar", style: "justify-content:space-between" },
        el("div", {}, el("h1", {}, device.display_name),
          el("div", { class: "sub" }, `${device.type} · ${device.group} · ${device.os || "?"} ${device.os_version || ""} · ${device.ip_address || "no ip"}`
            + (device.overtime_until ? ` · overtime until ${new Date(device.overtime_until).toLocaleString()}` : ""))),
        el("div", { class: "controls" },
          el("button", { class: "btn", onclick: () => pingDevice(deviceId) }, "Ping"),
          can("can_command") ? el("button", { class: "btn", onclick: () => sendCommand(deviceId, "agent.refresh", {}, "Refresh agent data") }, "Refresh now") : "",
          can("can_maintenance") ? el("button", { class: "btn", onclick: () => setMaintenance(deviceId) }, "Maintenance 1h") : "",
          can("can_maintenance") ? el("button", { class: "btn", onclick: () => toggleOvertime(deviceId) },
            device.overtime_until ? "Clear overtime" : "Overtime 2h") : "",
          can("can_reboot") ? el("button", { class: "btn danger", onclick: async () => {
            const typed = prompt(`Restart ${device.display_name}? Type the exact hostname (${device.hostname}) to confirm. The machine restarts after a 60 second countdown.`);
            if (typed === null) return;
            sendCommand(deviceId, "system.reboot", { confirm_hostname: typed }, "Restart machine");
          } }, "Restart") : "")),
      el("div", { class: "card", id: "device-status-card" }, statusStrip(device)),
      el("div", { class: "tabs" }, tabs.map((t) => el("button", { class: state.deviceTab === t ? "active" : "", onclick: (e) => {
        state.deviceTab = t;
        [...e.target.parentNode.children].forEach((b) => b.classList.remove("active"));
        e.target.classList.add("active");
        renderDeviceTab(deviceId, t);
      } }, t[0].toUpperCase() + t.slice(1)))),
      el("div", { id: "device-tab-body" }, deviceTabBody(device, state.deviceTab, commands)));
  };

  function statusStrip(device) {
    const items = [
      ["Status", el("span", {}, statusDot(device.status), statusLabel(device.status))],
      ["Last seen", el("span", { class: "age" }, fmtAge(device.age_s))],
      ["Agent", device.agent && device.agent.version ? `v${device.agent.version}` : "unknown"],
      ["Connected", device.connected ? "yes" : "no"],
      ["Uptime", device.metrics && device.metrics.uptime && device.metrics.uptime.data ? `${Math.round(device.metrics.uptime.data.seconds / 3600)}h` : "—"],
    ];
    return el("div", { class: "grid", style: "grid-template-columns: repeat(auto-fit, minmax(150px,1fr))" },
      items.map(([k, v]) => el("div", {}, el("div", { class: "label" }, k), el("div", { style: "margin-top:4px" }, v))));
  }

  function gaugeCard(label, value) {
    return el("div", { class: "card" }, el("div", { class: "label" }, label),
      el("div", { class: "value" }, value === null || value === undefined ? "unknown" : `${value.toFixed(1)}%`),
      el("div", { style: "margin-top:8px" }, pctCell(value)));
  }

  function deviceTabBody(device, tab, commands) {
    if (tab === "live") {
      const disk = worstDisk(device);
      return el("div", {},
        el("div", { class: "grid cards" },
          gaugeCard("CPU", metric(device, "cpu", "percent")),
          gaugeCard("RAM", metric(device, "memory", "percent")),
          gaugeCard("Disk", disk ? disk.percent : null),
          el("div", { class: "card" }, el("div", { class: "label" }, "Network"),
            el("div", { class: "value", style: "font-size:18px" }, `${fmtRate(metric(device, "network", "rx_bps"))} ↓`),
            el("div", { class: "hint" }, `${fmtRate(metric(device, "network", "tx_bps"))} ↑`)),
          el("div", { class: "card" }, el("div", { class: "label" }, "Disk I/O"),
            el("div", { class: "value", style: "font-size:18px" }, `${fmtRate(metric(device, "disk_io", "read_bps"))} read`),
            el("div", { class: "hint" }, `${fmtRate(metric(device, "disk_io", "write_bps"))} write`))),
        el("div", { class: "card", style: "margin-top:14px" },
          el("div", { style: "display:flex;align-items:center;gap:10px" },
            el("h2", { style: "margin:0" }, "History"),
            el("select", { id: "chart-range", onchange: (e) => { state.chartMinutes = Number(e.target.value); drawLiveChart(deviceId); } },
              [[15, "15 minutes"], [60, "1 hour"], [360, "6 hours"], [1440, "24 hours"], [10080, "7 days"]]
                .map(([v, label]) => el("option", { value: v, selected: (state.chartMinutes || 15) === v ? true : undefined }, label))),
            el("span", { class: "muted", id: "chart-note" }, "")),
          el("div", { class: "chart-wrap" }, el("canvas", { id: "chart-live" }))));
    }
    if (tab === "processes") {
      const col = device.metrics && device.metrics.processes;
      const top = device.metrics && device.metrics.top_processes && device.metrics.top_processes.data;
      const full = col && col.data && col.data.processes;
      const killable = can("can_kill");
      const renderRows = (rows) => rows.slice(0, 500).map((p) => el("tr", {},
        el("td", { class: "num" }, p.pid), el("td", {}, p.name),
        el("td", { class: "muted" }, p.user || ""),
        el("td", { class: "num" }, `${(p.cpu || 0).toFixed(1)}%`), el("td", { class: "num" }, fmtBytes(p.ram)),
        killable ? el("td", {}, el("button", { class: "btn danger", onclick: () => killProcess(device.id, p) }, "Kill")) : ""));
      if (!full || !full.length) {
        if (!top) return el("div", { class: "card" }, el("div", { class: "empty" },
          col && col.reason ? `Processes unavailable: ${col.reason}` : "No process data yet."));
        return el("div", { class: "card" }, el("h2", {}, "Top processes by CPU"),
          el("table", {}, el("thead", {}, el("tr", {}, ["PID", "Name", "CPU", "RAM", ""].map((h) => el("th", {}, h)))),
            el("tbody", {}, (top.by_cpu || []).map((p) => el("tr", {},
              el("td", { class: "num" }, p.pid), el("td", {}, p.name),
              el("td", { class: "num" }, `${p.cpu.toFixed(1)}%`), el("td", { class: "num" }, fmtBytes(p.ram)), el("td", {}))))));
      }
      const searchIn = el("input", { placeholder: "search name / user / pid", style: "width:260px",
        oninput: (e) => {
          const q = e.target.value.toLowerCase();
          const rows = full.filter((p) => !q || (p.name || "").toLowerCase().includes(q)
            || (p.user || "").toLowerCase().includes(q) || String(p.pid) === q);
          tbody.replaceChildren(...renderRows(rows));
        } });
      const tbody = el("tbody", {}, renderRows(full));
      return el("div", { class: "card" },
        el("div", { style: "display:flex;justify-content:space-between;align-items:center" },
          el("h2", {}, `Processes (${full.length})`), searchIn),
        killable ? el("div", { class: "hint", style: "margin-bottom:8px" },
          "Kill sends a signed, audited process.kill command (PID + start-time checked on the agent).") : "",
        el("table", {}, el("thead", {}, el("tr", {},
          ["PID", "Name", "User", "CPU", "RAM", ""].map((h) => el("th", {}, h)))), tbody));
    }
    if (tab === "services") {
      const col = device.metrics && device.metrics.services;
      if (!col || !col.data) return el("div", { class: "card" }, el("div", { class: "empty" },
        col && col.reason ? `Services unavailable: ${col.reason}` : "No services data yet (medium tier collects every 60 s)."));
      const rows = (col.data.services || []).slice(0, 500);
      const manageable = can("can_manage_services");
      return el("div", { class: "card" }, el("h2", {}, `Services (${rows.length})`),
        el("table", {}, el("thead", {}, el("tr", {}, ["Name", "Display", "State", ""].map((h) => el("th", {}, h)))),
          el("tbody", {}, rows.map((sv) => el("tr", {},
            el("td", {}, sv.name), el("td", { class: "muted" }, sv.display || ""),
            el("td", {}, badge(sv.state, sv.state === "running" ? "ok" : sv.state === "stopped" ? "crit" : "warn")),
            manageable ? el("td", { style: "white-space:nowrap" },
              sv.state !== "running" ? el("button", { class: "btn", onclick: () => sendCommand(device.id, "service.start", { name: sv.name }, `Start service ${sv.name}`) }, "Start") : "",
              sv.state === "running" ? el("button", { class: "btn", onclick: () => sendCommand(device.id, "service.stop", { name: sv.name }, `Stop service ${sv.name}`) }, "Stop") : "",
              el("button", { class: "btn", onclick: () => sendCommand(device.id, "service.restart", { name: sv.name }, `Restart service ${sv.name}`) }, "Restart")) : "")))));
    }
    if (tab === "ports") {
      const col = device.metrics && device.metrics.ports;
      if (!col || !col.data) return el("div", { class: "card" }, el("div", { class: "empty" },
        col && col.reason ? `Ports unavailable: ${col.reason}` : "No ports data yet (medium tier collects every 60 s)."));
      const rows = (col.data.ports || []).slice(0, 500);
      return el("div", { class: "card" }, el("h2", {}, `Listening ports (${rows.length})`),
        el("table", {}, el("thead", {}, el("tr", {}, ["Port", "Address", "PID"].map((h) => el("th", {}, h)))),
          el("tbody", {}, rows.map((pt) => el("tr", {},
            el("td", { class: "num" }, pt.port), el("td", {}, pt.address), el("td", { class: "num" }, pt.pid))))));
    }
    if (tab === "licenses") {
      const col = device.metrics && device.metrics.licenses;
      if (!col || !col.data) return el("div", { class: "card" }, el("div", { class: "empty" },
        col && col.reason ? `Licenses ${col.status}: ${col.reason}` : "No license data yet (collected hourly)."));
      const rows = col.data.products || [];
      const cd = (p) => {
        if (p.status === "not_installed") return "not installed";
        if (p.status === "unknown") return "unknown";
        if (p.days_remaining === null || p.days_remaining === undefined) return p.status === "licensed" ? "perpetual (no expiry)" : "—";
        if (p.days_remaining <= 0) return "EXPIRED";
        const d = Math.floor(p.days_remaining), h = Math.round((p.days_remaining - d) * 24);
        return `${d} days ${h} h left`;
      };
      const tone = (p) => p.status === "expired" ? "crit" : p.status === "licensed" ? ((p.days_remaining !== null && p.days_remaining <= 30) ? "warn" : "ok") : p.status === "grace" ? "warn" : "info";
      return el("div", { class: "card" }, el("h2", {}, "Windows and Office activation"),
        el("table", {}, el("thead", {}, el("tr", {}, ["Product", "Status", "Channel", "Time left", "Expires", "Note"].map((h) => el("th", {}, h)))),
          el("tbody", {}, rows.map((p) => el("tr", {},
            el("td", {}, p.product === "windows" ? "Windows" : "Office"), el("td", {}, badge(p.status, tone(p))),
            el("td", {}, p.channel || "—"), el("td", { class: "num" }, cd(p)),
            el("td", { class: "age" }, p.expires_at ? new Date(p.expires_at).toLocaleString() : "—"),
            el("td", { class: "muted" }, p.reason || ""))))),
        el("div", { class: "hint", style: "margin-top:8px" }, "KMS activations are 180-day windows that renew automatically; alerts fire at 30 days or less (warning) and when expired (critical). Per-user Microsoft 365 licenses cannot be read from the service and show as unknown."));
    }
    if (tab === "security") {
      const col = device.metrics && device.metrics.security;
      if (!col || !col.data) return el("div", { class: "card" }, el("div", { class: "empty" },
        col && col.reason ? `Security status ${col.status}: ${col.reason}` : "No security data yet (Windows agents report every 5 minutes)."));
      const d = col.data;
      const yn = (v, goodWhenTrue = true) => v === null || v === undefined ? badge("unknown", "info") :
        badge(v ? "on" : "OFF", (v === goodWhenTrue) ? "ok" : "crit");
      const fw = d.firewall || {};
      return el("div", { class: "card" }, el("h2", {}, "Security status"),
        el("div", { class: "kv" },
          el("div", { class: "k" }, "Antivirus"), el("div", {}, yn(d.antivirus)),
          el("div", { class: "k" }, "Real-time protection"), el("div", {}, yn(d.realtime_protection)),
          el("div", { class: "k" }, "Signatures"), el("div", {}, d.signature_age_days === null || d.signature_age_days === undefined ? badge("unknown", "info") : `${d.signature_age_days} days old`),
          ...["domain", "private", "public"].flatMap((k) => [el("div", { class: "k" }, `Firewall ${k}`), el("div", {}, yn(fw[k]))])),
        (d.notes || []).length ? el("div", { class: "hint", style: "margin-top:8px" }, d.notes.join(" · ")) : "",
        can("can_remediate") ? el("div", { style: "margin-top:10px;display:flex;gap:8px;flex-wrap:wrap" },
          el("button", { class: "btn", onclick: () => sendCommand(device.id, "defender.scan", { scan_type: "quick" }, "Quick scan (Defender)") }, "Quick scan"),
          el("button", { class: "btn", onclick: () => sendCommand(device.id, "defender.scan", { scan_type: "full" }, "Full scan (Defender, can take hours)") }, "Full scan"),
          el("button", { class: "btn", onclick: () => sendCommand(device.id, "defender.update_signatures", {}, "Update Defender signatures") }, "Update signatures")) : "");
    }
    if (tab === "timeline") return el("div", { class: "card" }, el("div", { class: "empty" }, "Loading timeline…"));
    if (tab === "events") return el("div", { class: "card", id: "device-events" }, el("div", { class: "empty" }, "Loading events…"));
    if (tab === "commands") {
      if (!commands.commands.length) return el("div", { class: "card" }, el("div", { class: "empty" }, "No commands issued to this device yet."));
      return el("div", { class: "card" }, el("table", {},
        el("thead", {}, el("tr", {}, ["Issued", "Type", "Status", "By", "Result"].map((h) => el("th", {}, h)))),
        el("tbody", {}, commands.commands.map((c) => el("tr", {},
          el("td", { class: "age" }, new Date(c.issued_at).toLocaleString()), el("td", {}, c.type),
          el("td", {}, badge(c.status, c.status === "done" ? "ok" : (c.status === "failed" || c.status === "rejected") ? "crit" : "warn")),
          el("td", { class: "muted" }, c.issued_by),
          el("td", { class: "muted" }, JSON.stringify(c.result || {}).slice(0, 120)))))));
    }
    return el("div", {});
  }

  function timelineRows(items) {
    if (!items.length) return el("div", { class: "empty" }, "Nothing recorded in this window.");
    return el("div", {}, items.map((i) => el("div", { class: "event-row" },
      el("span", { class: "when" }, new Date(i.ts).toLocaleString()),
      el("span", { class: `badge ${i.severity === "critical" ? "crit" : i.severity === "warning" ? "warn" : "info"}` }, i.kind),
      el("span", {}, i.hostname ? `${i.hostname}: ` : "", i.title))));
  }

  async function renderDeviceTab(deviceId, tab) {
    const body = $("#device-tab-body");
    if (tab === "timeline") {
      const rangeSel = el("select", {}, [["1", "last hour"], ["24", "last 24 h"], ["168", "last 7 days"]].map(([v, l], n) => el("option", { value: v, selected: n === 1 }, l)));
      const jump = el("input", { type: "datetime-local", title: "Jump to time: shows 30 minutes either side" });
      const holder = el("div", {});
      const load = async () => {
        const q = new URLSearchParams({ limit: "300" });
        if (jump.value) {
          const c = new Date(jump.value);
          q.set("start", new Date(c.getTime() - 30 * 60000).toISOString());
          q.set("end", new Date(c.getTime() + 30 * 60000).toISOString());
        } else {
          q.set("start", new Date(Date.now() - Number(rangeSel.value) * 3600000).toISOString());
        }
        const data = await api(`/devices/${deviceId}/timeline?${q}`);
        holder.replaceChildren(el("p", { class: "muted" }, data.note), timelineRows(data.items));
      };
      rangeSel.addEventListener("change", () => { jump.value = ""; load(); });
      jump.addEventListener("change", load);
      body.replaceChildren(el("div", { class: "card" }, el("div", { class: "toolbar", style: "margin:0 0 12px" }, rangeSel, jump), holder));
      await load();
      return;
    }
    if (tab === "events") {
      const typeIn = el("input", { placeholder: "type (e.g. software_installed)", style: "width:220px" });
      const sinceSel = el("select", {}, [["", "any time"], ["60", "last hour"], ["1440", "last 24 h"], ["10080", "last 7 days"]].map(([v, l]) => el("option", { value: v }, l)));
      const holder = el("div", {});
      const load = async () => {
        const params = new URLSearchParams({ limit: "100" });
        if (typeIn.value.trim()) params.set("event_type", typeIn.value.trim());
        if (sinceSel.value) params.set("since_minutes", sinceSel.value);
        const data = await api(`/devices/${deviceId}/events?${params}`);
        holder.replaceChildren(data.events.length === 0 ? el("div", { class: "empty" }, "No events.") :
          el("div", {}, data.events.map((e) => el("div", { class: "event-row" },
            el("span", { class: "when" }, new Date(e.ts).toLocaleTimeString()),
            el("span", { class: "badge info" }, e.event_type),
            el("span", { class: "muted" }, JSON.stringify(e.data || {}).slice(0, 140))))));
      };
      const apply = el("button", { class: "btn", onclick: load }, "Filter");
      sinceSel.addEventListener("change", load);
      typeIn.addEventListener("keydown", (e) => { if (e.key === "Enter") load(); });
      body.replaceChildren(el("div", { class: "card" },
        el("div", { class: "toolbar", style: "margin:0 0 12px" }, typeIn, sinceSel, apply), holder));
      await load();
      return;
    }
    if (tab === "commands") {
      const commands = await api(`/devices/${deviceId}/commands?limit=10`);
      body.replaceChildren(deviceTabBody(state.currentDevice, "commands", commands));
      return;
    }
    if (tab === "updates") {
      const data = await api(`/devices/${deviceId}/updates`);
      const snap = data.snapshot;
      if (!snap) {
        body.replaceChildren(el("div", { class: "card" }, el("div", { class: "empty" },
          "No update data yet. Windows agents check Windows Update every 4 hours; on-demand: send inventory.refresh.")));
        return;
      }
      const mgmt = snap.management || {};
      const cards = [el("div", { class: "card" },
        el("h2", {}, `Pending updates (${snap.pending_count})`),
        el("div", { class: "hint" }, `Collected ${snap.collected_at ? new Date(snap.collected_at).toLocaleString() : "unknown"}` +
          (snap.search_duration_s !== null && snap.search_duration_s !== undefined ? `, search took ${snap.search_duration_s}s` : "")),
        mgmt.managed_by === "wsus" ? el("div", { class: "hint", style: "margin-top:6px" },
          `Managed by WSUS (${mgmt.wsus_server || "server unknown"}): approvals happen on the WSUS server, MrMonitor is report-only here.`) :
          el("div", { class: "hint", style: "margin-top:6px" }, "Updates come from Windows Update directly."),
        mgmt.auto_install === true ? el("div", { class: "hint" }, "Automatic installation is enabled by policy.") : ""),
      ];
      if (can("can_remediate") && snap.pending_count > 0 && mgmt.managed_by !== "wsus") cards.push(
        el("div", { class: "card" },
          el("button", { class: "btn danger", onclick: () => {
            const dev = state.currentDevice || {};
            const typed = prompt(`Install all ${snap.pending_count} pending updates on ${dev.display_name || dev.hostname}? Type the exact hostname (${dev.hostname}) to confirm. The machine never reboots automatically.`);
            if (typed === null) return;
            sendCommand(deviceId, "updates.install", { confirm_hostname: typed }, "Install pending updates");
          } }, "Install all pending updates"),
          el("div", { class: "hint", style: "margin-top:6px" },
            "Downloads and installs via Windows Update. If an updates window is configured in Settings, installs outside it are refused. A required reboot is reported, never done automatically.")));
      if (snap.overflow) cards.push(el("div", { class: "card" }, el("div", { class: "empty" },
        `${snap.overflow} further updates did not fit the payload and are not shown.`)));
      if (snap.pending_count > 0) cards.push(el("div", { class: "card" }, el("table", {},
        el("thead", {}, el("tr", {}, ["Update", "KB", "Severity", "Size", "Reboot"].map((h) => el("th", {}, h)))),
        el("tbody", {}, (snap.updates || []).map((u) => el("tr", {},
          el("td", {}, u.title), el("td", { class: "muted" }, u.kb || "\u2014"),
          el("td", {}, badge(u.severity, u.severity === "Critical" ? "crit" : u.severity === "Important" ? "warn" : "info")),
          el("td", { class: "num" }, u.size_mb ? `${u.size_mb} MB` : "\u2014"),
          el("td", {}, u.reboot_required ? badge("reboot", "warn") : "")))))));
      else cards.push(el("div", { class: "card" }, el("div", { class: "empty" }, "No pending updates.")));
      body.replaceChildren(...cards);
      return;
    }
    if (tab === "inventory") {
      const data = await api(`/devices/${deviceId}/inventory`);
      const snap = data.snapshot;
      if (!snap) {
        body.replaceChildren(el("div", { class: "card" }, el("div", { class: "empty" },
          "No inventory yet. Agents collect hardware and installed software daily; on-demand: send inventory.refresh.")));
        return;
      }
      const hw = snap.hardware || {};
      const hwRows = [["Manufacturer", hw.manufacturer], ["Model", hw.model], ["Serial", hw.serial_number],
        ["CPU", hw.cpu ? `${hw.cpu.name} (${hw.cpu.cores || "?"}C/${hw.cpu.logical_processors || "?"}T)` : null],
        ["RAM", hw.total_ram_bytes ? fmtBytes(hw.total_ram_bytes) : null]].filter((r) => r[1]);
      const cards = [el("div", { class: "card" }, el("h2", {}, "Hardware"),
        el("div", { class: "hint" }, `Collected ${snap.collected_at ? new Date(snap.collected_at).toLocaleString() : "unknown"}`),
        hwRows.length ? el("table", {}, el("tbody", {}, hwRows.map((r) => el("tr", {},
          el("td", { class: "muted", style: "width:140px" }, r[0]), el("td", {}, String(r[1])))))) :
          el("div", { class: "empty" }, "No hardware details reported."),
        (hw.memory_modules || []).length ? el("div", { class: "hint", style: "margin-top:6px" },
          "Memory: " + hw.memory_modules.map((m) => `${fmtBytes(m.bytes || 0)}${m.speed_mts ? " @ " + m.speed_mts + " MT/s" : ""}`).join(" + ")) : "")];
      const notes = [];
      if (snap.skipped_update_entries) notes.push(`${snap.skipped_update_entries} Windows-update/hotfix entries are counted but not listed as software.`);
      if (snap.overflow) notes.push(`${snap.overflow} programs did not fit the payload and are not shown.`);
      cards.push(el("div", { class: "card" }, el("h2", {}, `Installed software (${snap.software_count})`),
        ...notes.map((n) => el("div", { class: "hint" }, n)),
        (snap.software || []).length ? el("table", {},
          el("thead", {}, el("tr", {}, ["Name", "Version", "Publisher", "Installed"].map((h) => el("th", {}, h)))),
          el("tbody", {}, (snap.software || []).slice(0, 500).map((s) => el("tr", {},
            el("td", {}, s.name), el("td", { class: "muted" }, s.version || ""),
            el("td", { class: "muted" }, s.publisher || ""),
            el("td", { class: "muted" }, s.install_date || ""))))) :
          el("div", { class: "empty" }, "No software reported.")));
      if ((data.diffs || []).length) cards.push(el("div", { class: "card" }, el("h2", {}, "Recent changes"),
        data.diffs.map((e) => el("div", { class: "event-row" },
          el("span", { class: "when" }, new Date(e.ts).toLocaleString()),
          el("span", { class: "badge " + (e.event_type === "software_installed" ? "ok" : "warn") },
            e.event_type === "software_installed" ? "installed" : "removed"),
          el("span", { class: "muted" }, `${(e.data || {}).name || ""} ${(e.data || {}).version || ""}`)))));
      body.replaceChildren(...cards);
      return;
    }
    body.replaceChildren(deviceTabBody(state.currentDevice, tab));
    if (tab === "live") drawLiveChart(deviceId);
  }

  async function drawLiveChart(deviceId) {
    const canvas = $("#chart-live");
    if (!canvas || typeof Chart === "undefined") return;
    const minutes = state.chartMinutes || 15;
    const history = await api(`/devices/${deviceId}/history?minutes=${minutes}`);
    const points = history.points.slice(-500);
    const note = $("#chart-note");
    if (note) {
      const gaps = points.filter((p) => p.cpu === null).length;
      note.textContent = history.bucketed
        ? `bucketed (${history.bucket_seconds}s per point) - ${gaps} empty buckets shown as gaps, never interpolated`
        : (gaps ? `${gaps} empty points shown as gaps` : "");
    }
    if (state.charts.live) state.charts.live.destroy();
    const textColor = getComputedStyle(document.body).getPropertyValue("--text-dim").trim() || "#8b98a9";
    state.charts.live = new Chart(canvas, {
      type: "line",
      data: {
        labels: points.map((p) => new Date(p.t).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" })),
        datasets: [
          { label: "CPU %", data: points.map((p) => p.cpu), borderColor: "#3b82f6", backgroundColor: "rgba(59,130,246,.12)", fill: true, tension: .3, pointRadius: 0, spanGaps: false },
          { label: "RAM %", data: points.map((p) => p.ram), borderColor: "#22c55e", backgroundColor: "rgba(34,197,94,.10)", fill: true, tension: .3, pointRadius: 0, spanGaps: false },
        ],
      },
      options: {
        responsive: true, maintainAspectRatio: false, animation: false,
        interaction: { mode: "index", intersect: false },
        scales: {
          y: { min: 0, max: 100, ticks: { color: textColor }, grid: { color: "rgba(140,150,170,.12)" } },
          x: { ticks: { color: textColor, maxTicksLimit: 8 }, grid: { display: false } },
        },
        plugins: { legend: { labels: { color: textColor, boxWidth: 10 } } },
      },
    });
  }

  async function pingDevice(deviceId) {
    const r = await api(`/devices/${deviceId}/ping`, { method: "POST" });
    toast(`Ping: ${r.classification.replaceAll("_", " ")} (icmp=${r.icmp}, agent=${r.agent_online})`);
  }
  async function sendCommand(deviceId, type, params, label) {
    const go = await confirmDialog(label || type, `Send "${type}"? Commands are signed, expire in 60 s, and are audited.`, "Send");
    if (!go) return;
    try {
      const res = await api(`/devices/${deviceId}/commands`, { method: "POST", body: JSON.stringify({ type, params }) });
      toast(res.delivered ? `Command delivered (${res.command_id})` : `Queued — device offline (${res.command_id})`, res.delivered ? "" : "warn");
    } catch (err) { toast("Command failed: " + err.message, "crit"); }
  }
  async function killProcess(deviceId, proc) {
    const go = await confirmDialog("Kill process",
      `Kill ${proc.name} (PID ${proc.pid})? The agent verifies PID + start time and audits the result.`, "Kill");
    if (!go) return;
    try {
      const res = await api(`/devices/${deviceId}/commands`, { method: "POST",
        body: JSON.stringify({ type: "process.kill", params: { pid: proc.pid, create_time: proc.create_time || 0 } }) });
      toast(res.delivered ? `Kill sent for PID ${proc.pid}` : `Queued - device offline`, res.delivered ? "" : "warn");
    } catch (err) { toast("Kill failed: " + err.message, "crit"); }
  }
  async function setMaintenance(deviceId) {
    const go = await confirmDialog("Maintenance mode", "Suppress alerts for 60 minutes? Events are still recorded.", "Enable");
    if (!go) return;
    const res = await api(`/devices/${deviceId}/maintenance`, { method: "POST", body: JSON.stringify({ minutes: 60 }) });
    toast(`Maintenance until ${new Date(res.maintenance_until).toLocaleTimeString()}`);
  }

  async function bulkOvertime() {
    const hours = await promptChoice("Overtime for all PCs", "How long should every user PC stay in work-hours mode?",
      [["1", "1 hour"], ["2", "2 hours"], ["4", "4 hours"], ["8", "8 hours"]], "2");
    if (!hours) return;
    try {
      const res = await api("/overtime", { method: "POST", body: JSON.stringify({ minutes: Number(hours) * 60, all_devices: true }) });
      toast(`${res.count} PCs on overtime until ${new Date(res.overtime_until).toLocaleString()}`);
      refreshCurrentView();
    } catch (err) {
      toast(err.message, "crit");
    }
  }

  function promptChoice(title, body, options, initial) {
    const sel = el("select", {}, options.map(([v, l]) => el("option", { value: v, selected: v === initial }, l)));
    return confirmDialog(title, el("div", {}, el("p", {}, body), sel), "Mark overtime").then((go) => (go ? sel.value : null));
  }

  async function toggleOvertime(deviceId) {
    const device = state.currentDevice || {};
    if (device.overtime_until) {
      const go = await confirmDialog("Clear overtime", "Monitor this PC on the normal shift schedule again?", "Clear");
      if (!go) return;
      await api(`/devices/${deviceId}/overtime`, { method: "DELETE" });
      toast("Overtime cleared");
    } else {
      const go = await confirmDialog("Overtime", "Mark this PC overtime for 2 hours? It is monitored in work-hours mode and noted in the digest.", "Mark overtime");
      if (!go) return;
      const res = await api(`/devices/${deviceId}/overtime`, { method: "POST", body: JSON.stringify({ minutes: 120 }) });
      toast(`Overtime until ${new Date(res.overtime_until).toLocaleString()}`);
    }
    refreshCurrentView();
  }

  $("#pingall-btn").addEventListener("click", async () => {
    const btn = $("#pingall-btn");
    btn.disabled = true; btn.textContent = "Pinging…";
    try {
      const res = await api("/ping-all", { method: "POST" });
      const summary = Object.entries(res.summary).map(([k, v]) => `${v} ${k.replaceAll("_", " ")}`).join(" · ");
      toast(`Ping All: ${res.count} devices — ${summary || "none"}`);
    } catch (err) { toast("Ping All failed: " + err.message, "crit"); }
    finally { btn.disabled = false; btn.textContent = "Ping All"; }
  });
  $("#refresh-btn").addEventListener("click", () => refreshCurrentView());
  $("#theme-toggle").addEventListener("click", () => {
    const html = document.documentElement;
    html.dataset.theme = html.dataset.theme === "dark" ? "light" : "dark";
    localStorage.setItem("sme_theme", html.dataset.theme);
    refreshCurrentView();
  });


  views.reports = async () => {
    const wrap = el("div", {});
    const periods = [["1d", "1 day"], ["3d", "3 days"], ["1w", "1 week"], ["2w", "2 weeks"],
                     ["1m", "1 month"], ["3m", "3 months"], ["6m", "6 months"], ["custom", "Custom range"]];
    const periodSel = el("select", { id: "rep-period" },
      periods.map(([v, label]) => el("option", { value: v }, label)));
    const startIn = el("input", { type: "date", id: "rep-start", style: "display:none" });
    const endIn = el("input", { type: "date", id: "rep-end", style: "display:none" });
    periodSel.addEventListener("change", () => {
      const custom = periodSel.value === "custom";
      startIn.style.display = custom ? "" : "none";
      endIn.style.display = custom ? "" : "none";
      if (custom) {
        const today = new Date();
        const weekAgo = new Date(today.getTime() - 7 * 86400000);
        if (!endIn.value) endIn.value = today.toISOString().slice(0, 10);
        if (!startIn.value) startIn.value = weekAgo.toISOString().slice(0, 10);
      }
    });
    const devBox = el("div", { id: "rep-devices", class: "rep-devices" }, "Loading devices…");
    const status = el("div", { class: "empty", style: "display:none" });
    const dl = el("button", { class: "btn primary" }, "Download PDF report");
    dl.addEventListener("click", async () => {
      status.style.display = "none";
      const checked = [...devBox.querySelectorAll("input[type=checkbox]:checked")].map((c) => c.value);
      const params = new URLSearchParams({ period: periodSel.value });
      if (checked.length && checked.length < devBox.querySelectorAll("input[type=checkbox]").length)
        params.set("devices", checked.join(","));
      if (periodSel.value === "custom") {
        if (!startIn.value || !endIn.value) { status.textContent = "Pick both dates for a custom range."; status.style.display = ""; return; }
        params.set("start", startIn.value); params.set("end", endIn.value);
      }
      dl.disabled = true; dl.textContent = "Building report…";
      try {
        const res = await fetch(`/api/v1/reports/fleet.pdf?${params}`, { headers: { Authorization: `Bearer ${state.token}` } });
        if (!res.ok) {
          let detail = res.statusText;
          try { detail = (await res.json()).detail || detail; } catch (_) {}
          throw new Error(detail);
        }
        const blob = await res.blob();
        const a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = `mrmonitor-report-${new Date().toISOString().slice(0, 10)}.pdf`;
        a.click();
        URL.revokeObjectURL(a.href);
      } catch (err) {
        status.textContent = `Report failed: ${err.message}`;
        status.style.display = "";
      } finally {
        dl.disabled = false; dl.textContent = "Download PDF report";
      }
    });
    wrap.appendChild(el("div", { class: "card" },
      el("h2", {}, "Reports"),
      el("p", { class: "muted" }, "Fleet PDF: device selection and period. Downloads are recorded in the audit log."),
      el("div", { class: "rep-controls" }, periodSel, startIn, endIn, dl),
      status,
      el("h3", {}, "Devices"),
      devBox));
    try {
      const data = await api("/devices");
      const items = data.devices.map((d) =>
        el("label", { class: "rep-device" },
          el("input", { type: "checkbox", value: d.id, checked: true }),
          ` ${d.display_name || d.hostname} (${d.type})`));
      devBox.replaceChildren(...items,
        el("div", { class: "muted", style: "margin-top:6px" }, "All checked = whole fleet. Uncheck some to report on a subset."));
    } catch (err) {
      devBox.textContent = `Could not load devices: ${err.message}`;
    }
    return wrap;
  };

  // ---------------------------------------------------------- global search
  const SEARCH_LABELS = {
    devices: "Devices", software: "Software", alerts: "Alerts", processes: "Processes",
    services: "Services", ports: "Listening ports", licenses: "Licenses", users: "Users",
    audit: "Audit log", events: "Events", commands: "Commands",
  };
  let searchItems = [];
  let searchActive = -1;
  let searchSeq = 0;

  function hideSearch() {
    const box = $("#search-results");
    if (box) box.classList.add("hidden");
    searchItems = []; searchActive = -1;
  }

  function renderSearchResults(payload) {
    const box = $("#search-results");
    if (!box) return;
    searchItems = []; searchActive = -1;
    const parts = [];
    for (const [kind, group] of Object.entries(payload.groups || {})) {
      parts.push(el("div", { class: "group-label" }, SEARCH_LABELS[kind] || kind, " ",
        el("span", { class: "count" }, group.truncated ? `${group.results.length} of ${group.total}` : String(group.total))));
      for (const item of group.results) {
        const btn = el("button", { class: "search-item", type: "button", onclick: () => {
          hideSearch(); $("#global-search").value = ""; navigate(item.url);
        } },
          el("div", { class: "title" }, item.title),
          el("div", { class: "subtitle" }, item.subtitle || ""));
        btn._url = item.url;
        searchItems.push(btn);
        parts.push(btn);
      }
    }
    if (!parts.length) parts.push(el("div", { class: "search-empty" }, "No matches."));
    box.replaceChildren(...parts);
    box.classList.remove("hidden");
  }

  async function runGlobalSearch(q) {
    const seq = ++searchSeq;
    try {
      const payload = await api(`/search?q=${encodeURIComponent(q)}&limit=8`);
      if (seq === searchSeq) renderSearchResults(payload);
    } catch (_) { if (seq === searchSeq) hideSearch(); }
  }

  function moveSearchActive(delta) {
    if (!searchItems.length) return;
    searchActive = (searchActive + delta + searchItems.length) % searchItems.length;
    searchItems.forEach((b, i) => b.classList.toggle("active", i === searchActive));
    searchItems[searchActive].scrollIntoView({ block: "nearest" });
  }

  function setupGlobalSearch() {
    const input = $("#global-search");
    if (!input) return;
    let debounce;
    input.addEventListener("input", () => {
      clearTimeout(debounce);
      const q = input.value.trim();
      if (!q) { hideSearch(); return; }
      debounce = setTimeout(() => runGlobalSearch(q), 250);
    });
    input.addEventListener("keydown", (e) => {
      if (e.key === "Escape") { input.value = ""; hideSearch(); input.blur(); }
      else if (e.key === "ArrowDown") { e.preventDefault(); moveSearchActive(1); }
      else if (e.key === "ArrowUp") { e.preventDefault(); moveSearchActive(-1); }
      else if (e.key === "Enter" && searchActive >= 0 && searchItems[searchActive]) {
        e.preventDefault();
        const url = searchItems[searchActive]._url;
        hideSearch(); input.value = ""; navigate(url);
      }
    });
    input.addEventListener("focus", () => { if (input.value.trim()) runGlobalSearch(input.value.trim()); });
    document.addEventListener("keydown", (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault(); input.focus(); input.select();
      }
    });
    document.addEventListener("click", (e) => {
      if (e.target.closest && !e.target.closest(".search-wrap")) hideSearch();
    });
  }

  async function navigate(hash) {
    const parts = (hash || "#/overview").replace(/^#\/?/, "").split("/");
    const view = parts[0] || "overview";
    state.view = view;
    if (view === "device" && parts[2]) state.deviceTab = parts[2];  // deep-linkable tab
    document.querySelectorAll("#nav a").forEach((a) => a.classList.toggle("active", a.dataset.view === view));
    const container = $("#view");
    try {
      const node = view === "device" ? await views.device(parts[1]) : await (views[view] || views.overview)(parts[1]);
      container.replaceChildren(node);
      if (view === "device" && state.deviceTab === "live") drawLiveChart(parts[1]);
      if (view === "device" && ["events", "timeline", "commands", "updates", "inventory"].includes(state.deviceTab)) renderDeviceTab(parts[1], state.deviceTab);
      state.lastDataAt = Date.now();
    } catch (err) {
      container.replaceChildren(el("div", { class: "card" }, el("div", { class: "empty" }, `Failed to load: ${err.message}`)));
    }
  }
  function refreshCurrentView() {
    if (state.view === "device" && state.selected) navigate(`#/device/${state.selected}`);
    else navigate(location.hash || "#/overview");
  }
  setupGlobalSearch();
  window.addEventListener("hashchange", () => navigate(location.hash));

  const savedTheme = localStorage.getItem("sme_theme");
  if (savedTheme) document.documentElement.dataset.theme = savedTheme;

  (async function boot() {
    const urlToken = new URLSearchParams(location.search).get("token");
    if (urlToken) { state.token = urlToken; localStorage.setItem("sme_token", urlToken);
      // Do not leave the token in the address bar, browser history or a copied link.
      try { history.replaceState(null, "", location.pathname + location.hash); } catch (_) {} }
    if (!state.token) { showLogin(); return; }
    try { await api("/overview"); showApp(); navigate(location.hash || "#/overview"); }
    catch (_) { showLogin(); }
  })();
})();
