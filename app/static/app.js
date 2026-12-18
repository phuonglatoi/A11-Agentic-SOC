const state = {
  token: localStorage.getItem("a11_soc_admin_token") || "",
  alerts: [],
  events: [],
  sources: [],
  incidents: [],
  actions: [],
  audit: [],
  stats: {},
  runtime: {},
  stream: null,
  streamRetryTimer: null,
  streamReconnectAttempts: 0,
  refreshInFlight: false,
};

const $ = (selector) => document.querySelector(selector);
const $$ = (selector) => [...document.querySelectorAll(selector)];
const toastState = { last: new Map(), maxVisible: 2 };
const esc = (value) => String(value ?? "").replace(/[&<>"']/g, (char) => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#039;",
}[char]));

function formatTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? esc(value) : new Intl.DateTimeFormat("vi-VN", {
    hour: "2-digit", minute: "2-digit", second: "2-digit", day: "2-digit", month: "2-digit",
  }).format(date);
}

function ago(value) {
  const seconds = Math.max(0, Math.floor((Date.now() - new Date(value).getTime()) / 1000));
  if (seconds < 60) return `${seconds}s ago`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  return formatTime(value);
}

async function api(path, options = {}) {
  const timeoutMs = options.timeoutMs || 15000;
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), timeoutMs);
  const headers = { ...(options.headers || {}) };
  if (state.token) headers.Authorization = `Bearer ${state.token}`;
  if (options.body && typeof options.body !== "string") {
    headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(options.body);
  }
  try {
    const response = await fetch(path, { ...options, headers, signal: controller.signal });
    if (response.status === 401) {
      lockConsole("Token không hợp lệ hoặc đã thay đổi.");
      throw new Error("Unauthorized");
    }
    if (!response.ok) {
      const error = await response.json().catch(() => ({ detail: response.statusText }));
      throw new Error(error.detail || "Request failed");
    }
    const contentType = response.headers.get("content-type") || "";
    return contentType.includes("application/json") ? response.json() : response.text();
  } catch (error) {
    if (error.name === "AbortError") {
      throw new Error("A11 SOC API phản hồi quá lâu. Kiểm tra docker compose logs --tail=80 api.");
    }
    throw error;
  } finally {
    clearTimeout(timeoutId);
  }
}

function toast(message, type = "") {
  const normalized = `${type}:${message}`;
  const now = Date.now();
  if ((toastState.last.get(normalized) || 0) > now - 6000) return;
  toastState.last.set(normalized, now);
  const item = document.createElement("div");
  item.className = `toast ${type}`;
  const compactMessage = String(message ?? "");
  item.textContent = compactMessage.length > 118 ? `${compactMessage.slice(0, 115)}…` : compactMessage;
  $("#toastStack").append(item);
  const items = $$("#toastStack .toast");
  while (items.length > toastState.maxVisible) {
    items.shift().remove();
  }
  setTimeout(() => item.remove(), type === "error" ? 4800 : 2800);
}

function lockConsole(message = "") {
  if (state.stream) state.stream.close();
  state.stream = null;
  if (state.streamRetryTimer) clearTimeout(state.streamRetryTimer);
  state.streamRetryTimer = null;
  state.token = "";
  localStorage.removeItem("a11_soc_admin_token");
  $("#authError").textContent = message;
  const dialog = $("#authDialog");
  if (!dialog) return;
  if (typeof dialog.showModal === "function") {
    if (!dialog.open) dialog.showModal();
  } else {
    dialog.setAttribute("open", "");
  }
}

async function authenticate(token) {
  state.token = token;
  try {
    await api("/api/v1/runtime");
    localStorage.setItem("a11_soc_admin_token", token);
    $("#authDialog").close();
    $("#authError").textContent = "";
    await refreshAll(true);
    connectStream();
  } catch (error) {
    state.token = "";
    lockConsole("Không thể xác thực. Kiểm tra token và dịch vụ.");
  }
}

async function refreshAll(silent = false) {
  if (!state.token) return lockConsole();
  if (state.refreshInFlight) return;
  state.refreshInFlight = true;
  try {
    const source = $("#eventSourceFilter")?.value || "";
    const [alerts, events, sources, incidents, actions, audit, stats, runtime] = await Promise.all([
      api("/api/v1/alerts?limit=200"),
      api(`/api/v1/events?limit=200${source ? `&source=${encodeURIComponent(source)}` : ""}`),
      api("/api/v1/sources"),
      api("/api/v1/incidents?limit=100"),
      api("/api/v1/actions?limit=100"),
      api("/api/v1/audit?limit=100"),
      api("/api/v1/stats"),
      api("/api/v1/runtime"),
    ]);
    Object.assign(state, { alerts, events, sources, incidents, actions, audit, stats, runtime });
    render();
    if (!silent) toast("Console synchronized", "success");
  } catch (error) {
    render();
    if (error.message !== "Unauthorized") toast(error.message, "error");
  } finally {
    state.refreshInFlight = false;
  }
}

async function connectStream() {
  if (!state.token) return;
  if (state.streamRetryTimer) clearTimeout(state.streamRetryTimer);
  state.streamRetryTimer = null;
  if (state.stream) state.stream.close();
  state.stream = null;
  let streamTicket;
  try {
    streamTicket = await api("/api/v1/stream-ticket", { method: "POST" });
  } catch (error) {
    scheduleStreamReconnect();
    return;
  }
  const url = `/api/v1/stream?ticket=${encodeURIComponent(streamTicket.ticket)}`;
  const source = new EventSource(url);
  state.stream = source;
  source.onopen = () => {
    state.streamReconnectAttempts = 0;
    $("#streamPulse").className = "pulse online";
    $("#streamLabel").textContent = "Live stream";
  };
  source.onerror = () => {
    if (state.stream !== source) return;
    source.close();
    state.stream = null;
    $("#streamPulse").className = "pulse offline";
    $("#streamLabel").textContent = "Reconnecting";
    scheduleStreamReconnect();
  };
  source.onmessage = async (message) => {
    let event;
    try {
      event = JSON.parse(message.data);
    } catch {
      return;
    }
    if (event.type === "heartbeat") return;
    if (event.type === "alert") {
      const index = state.alerts.findIndex((item) => item.id === event.data.id);
      if (index >= 0) state.alerts[index] = event.data;
      else state.alerts.unshift(event.data);
      const severity = String(event.data.severity || "").toLowerCase();
      if (["high", "critical"].includes(severity)) {
        toast(`${event.data.severity.toUpperCase()} · ${event.data.title}`, severity);
      }
      renderAlerts();
    }
    await refreshAll(true);
  };
}

function scheduleStreamReconnect() {
  if (!state.token || state.streamRetryTimer) return;
  $("#streamPulse").className = "pulse offline";
  $("#streamLabel").textContent = "Reconnecting";
  const delay = Math.min(1000 * (2 ** state.streamReconnectAttempts), 30000);
  state.streamReconnectAttempts = Math.min(state.streamReconnectAttempts + 1, 5);
  state.streamRetryTimer = setTimeout(() => {
    state.streamRetryTimer = null;
    connectStream();
  }, delay);
}

function render() {
  $("#bootNotice")?.classList.add("hidden");
  renderRuntime();
  renderStats();
  renderSources();
  renderActivityCharts();
  renderAlerts();
  renderEvents();
  renderIncidents();
  renderActions();
  renderAudit();
}

function renderActivityCharts() {
  if (!$("#activityChart") || !$("#activityHeatmap")) return;
  const now = Date.now();
  const windowMs = 24 * 60 * 60 * 1000;
  const bucketMs = windowMs / 12;
  const eventBuckets = Array(12).fill(0);
  const alertBuckets = Array(12).fill(0);
  let eventsInWindow = 0;

  for (const event of state.events || []) {
    const timestamp = new Date(event.received_at).getTime();
    const age = now - timestamp;
    if (!Number.isFinite(timestamp) || age < 0 || age >= windowMs) continue;
    const index = 11 - Math.floor(age / bucketMs);
    eventBuckets[index] += 1;
    eventsInWindow += 1;
  }
  for (const alert of state.alerts || []) {
    if (!["high", "critical"].includes(String(alert.severity || "").toLowerCase())) continue;
    const timestamp = new Date(alert.last_seen).getTime();
    const age = now - timestamp;
    if (!Number.isFinite(timestamp) || age < 0 || age >= windowMs) continue;
    alertBuckets[11 - Math.floor(age / bucketMs)] += 1;
  }

  const maxValue = Math.max(1, ...eventBuckets, ...alertBuckets);
  const x = (index) => 48 + index * 47;
  const y = (value) => 142 - (value / maxValue) * 112;
  const makeLine = (values) => values.map((value, index) => `${index ? "L" : "M"}${x(index)},${y(value)}`).join(" ");
  const eventLine = makeLine(eventBuckets);
  const eventArea = `${eventLine} L${x(11)},148 L${x(0)},148 Z`;
  const alertLine = makeLine(alertBuckets);
  const tickValues = [0, Math.ceil(maxValue / 2), maxValue];
  const ticks = tickValues.map((value) => {
    const yy = y(value);
    return `<line x1="44" y1="${yy}" x2="574" y2="${yy}" class="chart-gridline"/><text x="34" y="${yy + 4}" text-anchor="end" class="chart-tick">${value}</text>`;
  }).join("");
  const pointDots = eventBuckets.map((value, index) =>
    `<circle cx="${x(index)}" cy="${y(value)}" r="3" class="event-point"><title>${value} events</title></circle>`
  ).join("");
  const timeLabels = [0, 2, 4, 6, 8, 10, 11].map((index) => {
    const date = new Date(now - (11 - index) * bucketMs);
    const label = date.toLocaleTimeString("vi-VN", { hour: "2-digit", minute: "2-digit" });
    return `<text x="${x(index)}" y="169" text-anchor="middle" class="chart-tick">${label}</text>`;
  }).join("");
  const eventLabel = (count) => `${count.toLocaleString("vi-VN")} ${count === 1 ? "event" : "events"}`;
  $("#activityTrendSummary").textContent = eventLabel(eventsInWindow);
  $("#activityChart").innerHTML = `<svg viewBox="0 0 600 180" preserveAspectRatio="none" aria-hidden="true">
    <defs><linearGradient id="eventAreaFill" x1="0" x2="0" y1="0" y2="1"><stop offset="0" stop-color="#9675f5" stop-opacity=".34"/><stop offset="1" stop-color="#9675f5" stop-opacity="0"/></linearGradient></defs>
    ${ticks}<path d="${eventArea}" class="event-area"/><path d="${eventLine}" class="event-line"/><path d="${alertLine}" class="alert-line"/>${pointDots}${timeLabels}
  </svg>`;

  const today = new Date();
  today.setHours(0, 0, 0, 0);
  const days = Array.from({ length: 7 }, (_, index) => {
    const date = new Date(today.getTime() - (6 - index) * 86400000);
    return { date, label: date.toLocaleDateString("vi-VN", { weekday: "short" }), values: Array(12).fill(0) };
  });
  let eventsThisWeek = 0;
  for (const event of state.events || []) {
    const timestamp = new Date(event.received_at).getTime();
    if (!Number.isFinite(timestamp)) continue;
    const date = new Date(timestamp);
    date.setHours(0, 0, 0, 0);
    const daysAgo = Math.round((today.getTime() - date.getTime()) / 86400000);
    if (daysAgo < 0 || daysAgo > 6) continue;
    const dayIndex = 6 - daysAgo;
    days[dayIndex].values[Math.min(11, Math.floor(new Date(timestamp).getHours() / 2))] += 1;
    eventsThisWeek += 1;
  }
  const heatMax = Math.max(1, ...days.flatMap((day) => day.values));
  const tones = ["#292832", "#40365e", "#5a4788", "#775bb4", "#9a79e6"];
  const rows = days.map((day) => `<div class="heat-row"><span class="heat-day">${esc(day.label)}</span>${day.values.map((count, index) => {
    const level = count ? Math.min(4, Math.max(1, Math.ceil((count / heatMax) * 4))) : 0;
    const startHour = String(index * 2).padStart(2, "0");
    return `<i class="heat-cell" style="--heat-color:${tones[level]}" title="${esc(day.label)} ${startHour}:00 · ${count} events"></i>`;
  }).join("")}</div>`).join("");
  const hours = Array.from({ length: 12 }, (_, index) => index * 2).map((hour) =>
    `<span>${String(hour).padStart(2, "0")}</span>`
  ).join("");
  $("#heatmapSummary").textContent = eventLabel(eventsThisWeek);
  $("#activityHeatmap").innerHTML = `<div class="heat-hour-labels"><span></span>${hours}</div>${rows}`;
}

function renderRuntime() {
  const llm = state.runtime.ollama_enabled;
  const ml = state.runtime.ml_detector?.enabled;
  $("#engineMode").textContent = llm
    ? `${state.runtime.ollama_model.toUpperCase()} + ${ml ? "ML + " : ""}RAG`
    : `RULES + ${ml ? "ML + " : ""}RAG`;
  $("#responseMode").textContent = String(state.runtime.response_mode || "dry_run").toUpperCase();
  const syslog = state.runtime.syslog || {};
  const queue = syslog.queue || {};
  $("#syslogStatus").textContent = syslog.enabled
    ? `${syslog.port}/UDP · RX ${queue.received ?? 0} · DROP ${queue.dropped ?? 0}`
    : "OFF";
  const warnings = state.runtime.warnings || [];
  $("#warningBanner").classList.toggle("hidden", !warnings.length);
  $("#warningBanner").textContent = warnings.join(" ");
}

function renderSources() {
  const sources = state.sources || [];
  const sourceLabels = {
    opnsense: "OPNsense Firewall", apache: "Apache Web", suricata: "Suricata IDS",
    windows: "Windows Events", ubuntu: "Ubuntu / Linux", generic: "Generic / Unmapped",
  };
  $("#sourceSummaryCount").textContent = `${sources.length} nguồn có dữ liệu`;
  $("#navEventCount").textContent = state.stats.security_events ?? sources.reduce((n, item) => n + item.events, 0);
  const sourceCards = $("#sourceCards");
  if (sources.length) {
    sourceCards.innerHTML = sources.map((item) => `
      <button class="source-card" data-source="${esc(item.source)}" title="Mở event từ nguồn ${esc(item.source)}">
        <span class="source-led"></span><span class="source-card-copy"><b>${esc(sourceLabels[item.source] || item.source)}</b><small>${esc(item.source)}</small></span>
        <strong>${Number(item.events).toLocaleString("vi-VN")}</strong><span class="source-last">${ago(item.last_seen)}</span>
      </button>`).join("");
  } else {
    sourceCards.innerHTML = `<div class="source-none"><b>Chưa có security event nào trong cơ sở dữ liệu.</b><span>Kiểm tra UDP Syslog counter bên cạnh; nếu RX tăng nhưng bảng này vẫn rỗng thì worker/pipeline cần xem trong API logs.</span></div>`;
  }
  $$("#sourceCards [data-source]").forEach((button) => button.onclick = () => {
    switchView("events");
    $("#eventSourceFilter").value = button.dataset.source;
    refreshAll(true);
  });

  const syslog = state.runtime.syslog || {};
  const queue = syslog.queue || {};
  const received = Number(queue.received || 0);
  const processed = Number(queue.processed || 0);
  const dropped = Number(queue.dropped || 0);
  const failed = Number(queue.failed || 0);
  $("#syslogCounters").innerHTML = [
    ["Đã nhận", received], ["Đã xử lý", processed], ["Đang chờ", `${queue.queue_size ?? 0} / ${queue.queue_maxsize ?? 0}`], ["Bị rơi", dropped], ["Lỗi xử lý", failed],
  ].map(([label, value]) => `<div class="syslog-counter"><span>${label}</span><strong>${Number.isFinite(value) ? Number(value).toLocaleString("vi-VN") : esc(value)}</strong></div>`).join("");
  const lastReceived = queue.last_received_at;
  const recentlyActive = lastReceived && (Date.now() - new Date(lastReceived).getTime()) < 60000;
  const badge = $("#syslogLiveBadge");
  badge.className = `source-state ${!syslog.enabled ? "off" : recentlyActive ? "live" : "idle"}`;
  badge.textContent = !syslog.enabled ? "Tắt" : recentlyActive ? "Đang nhận log" : received ? "Đang nghe · chưa có log mới" : "Đang nghe · chưa nhận log";
  $("#syslogLastSeen").textContent = lastReceived
    ? `Datagram gần nhất: ${formatTime(lastReceived)}`
    : `Chưa nhận datagram trong lần chạy API này · UDP/${syslog.port || 5514}`;

  const sourceFilter = $("#eventSourceFilter");
  const selectedSource = sourceFilter.value;
  const options = sources.map((item) => `<option value="${esc(item.source)}">${esc(sourceLabels[item.source] || item.source)} (${Number(item.events).toLocaleString("vi-VN")})</option>`).join("");
  sourceFilter.innerHTML = `<option value="">Tất cả nguồn</option>${options}`;
  if (sources.some((item) => item.source === selectedSource)) sourceFilter.value = selectedSource;
}

function renderEvents() {
  const events = state.events || [];
  $("#eventRows").innerHTML = events.map((event) => {
    const rawText = typeof event.raw_event === "string" ? event.raw_event : JSON.stringify(event.raw_event || {});
    const preview = rawText.length > 180 ? `${rawText.slice(0, 177)}…` : rawText;
    return `<tr data-event-id="${esc(event.id)}">
      <td>${formatTime(event.received_at)}</td>
      <td><span class="event-source">${esc(event.source)}</span></td>
      <td>${esc(event.event_type)}</td>
      <td><button class="event-alert-link" data-alert-id="${esc(event.alert_id)}">${esc(event.alert_id)}</button></td>
      <td><code class="event-preview">${esc(preview)}</code></td>
      <td><button class="event-inspect" data-inspect-event="${esc(event.id)}">Chi tiết</button></td>
    </tr>`;
  }).join("");
  $("#eventResultCount").textContent = `${events.length} bản ghi gần nhất`;
  $("#eventEmpty").classList.toggle("hidden", events.length > 0);
  $$('[data-inspect-event]').forEach((button) => button.onclick = () => openEvent(button.dataset.inspectEvent));
  $$("[data-alert-id]").forEach((button) => button.onclick = (event) => {
    event.stopPropagation();
    switchView("alerts");
    openAlert(button.dataset.alertId);
  });
}

function openEvent(id) {
  const event = state.events.find((item) => item.id === id);
  if (!event) return;
  $("#detailContent").innerHTML = `<div class="detail-body event-detail">
    <p class="eyebrow">RAW EVENT / ${esc(event.id)}</p><h2>${esc(event.source)} · ${esc(event.event_type)}</h2>
    <div class="detail-grid"><div><span>Received at</span><strong>${formatTime(event.received_at)}</strong></div><div><span>Event timestamp</span><strong>${formatTime(event.event_timestamp)}</strong></div><div><span>Linked alert</span><strong>${esc(event.alert_id)}</strong></div></div>
    <div class="detail-section"><h3>Raw evidence</h3><pre class="evidence-box">${esc(JSON.stringify(event.raw_event, null, 2))}</pre></div>
    <div class="detail-section"><h3>Normalized event</h3><pre class="evidence-box">${esc(JSON.stringify(event.normalized_event, null, 2))}</pre></div>
  </div>`;
  $("#detailDialog").showModal();
}

function renderStats() {
  const counts = state.stats.alerts_by_severity || {};
  const total = Object.values(counts).reduce((sum, value) => sum + value, 0);
  $("#metricCritical").textContent = counts.critical || 0;
  $("#metricHigh").textContent = counts.high || 0;
  $("#metricIncidents").textContent = state.stats.open_incidents || 0;
  $("#metricActions").textContent = state.stats.pending_actions || 0;
  $("#metricTotal").textContent = total.toLocaleString("vi-VN");
  $("#metricEvents").textContent = Number(state.stats.correlated_events || 0).toLocaleString("vi-VN");
  $("#navAlertCount").textContent = total.toLocaleString("vi-VN");
  $("#navActionCount").textContent = state.stats.pending_actions || 0;

  const evCount = state.events.length || state.stats.correlated_events || 0;
  const incCount = state.stats.open_incidents || 0;
  const actCount = state.stats.pending_actions || 0;
  if ($("#pipeMetricEvents")) $("#pipeMetricEvents").textContent = evCount;
  if ($("#pipeMetricAlerts")) $("#pipeMetricAlerts").textContent = total;
  if ($("#pipeMetricIncidents")) $("#pipeMetricIncidents").textContent = incCount;
  if ($("#pipeMetricActions")) $("#pipeMetricActions").textContent = actCount;

  if ($("#pipeStatEvents")) $("#pipeStatEvents").textContent = evCount;
  if ($("#pipeStatAlerts")) $("#pipeStatAlerts").textContent = total;
  if ($("#pipeStatIncidents")) $("#pipeStatIncidents").textContent = incCount;
  if ($("#pipeStatActions")) $("#pipeStatActions").textContent = actCount;
  const config = [
    ["critical", "#dc2626"], ["high", "#ea580c"], ["medium", "#d97706"], ["low", "#0284c7"],
  ];
  let cursor = 0;
  const segments = config.map(([name, color]) => {
    const start = cursor;
    cursor += total ? ((counts[name] || 0) / total) * 100 : 0;
    return `${color} ${start}% ${cursor}%`;
  });
  $("#severityDonut").style.background = total
    ? `conic-gradient(${segments.join(",")})`
    : "conic-gradient(#e2e8f0 0 100%)";
  $("#severityLegend").innerHTML = config.map(([name, color]) => `
    <div class="legend-row" style="--legend:${color}"><i></i><span>${name}</span><b>${counts[name] || 0}</b></div>
  `).join("");
}

function severityBadge(severity) {
  return `<span class="severity ${esc(severity)}">${esc(severity)}</span>`;
}

function mitreText(alert) {
  return (alert.mitre || []).slice(0, 2).map((item) => `<span class="mitre-chip">${esc(item.id)}</span>`).join(" ") || "—";
}

function alertClassification(alert) {
  const prediction = alert.triage?.ml_prediction || alert.normalized_event?.ml_prediction || {};
  const attackType = alert.attack_type || prediction.attack_type;
  const eventType = alert.event_type || alert.normalized_event?.event_type || "unclassified";
  const confidence = Number(prediction.confidence || alert.ml_confidence || 0);
  const isGeneric = eventType.startsWith("generic.");
  if (!isGeneric && prediction.enabled && prediction.status === "ok" &&
      confidence >= 0.65 && attackType && attackType !== "unknown" && attackType !== "benign") {
    return `<span class="classification-chip ml">ML · ${esc(attackType)}</span>`;
  }
  if (!isGeneric && attackType && attackType !== "unknown" && attackType !== "benign" && confidence > 0) {
    return `<span class="classification-chip rule">ML candidate · ${esc(attackType)} · ${Math.round(confidence * 100)}%</span>`;
  }
  return `<span class="classification-chip rule">Rule / event · ${esc(eventType)}</span>`;
}

function overviewRow(alert) {
  return `<tr data-id="${esc(alert.id)}">
    <td>${severityBadge(alert.severity)}</td>
    <td><span class="cell-title">${esc(alert.title)}</span><span class="cell-sub">${alertClassification(alert)} · ${esc(alert.id)}</span></td>
    <td><span class="cell-title">${esc(alert.src_ip || "unknown")}</span><span class="cell-sub">→ ${esc(alert.asset || alert.dst_ip || "unmapped")}</span></td>
    <td>${mitreText(alert)}</td><td>×${alert.event_count}</td><td>${ago(alert.last_seen)}</td>
  </tr>`;
}

function fullAlertRow(alert) {
  const direction = String(alert.normalized_event?.firewall_direction || "").toUpperCase();
  const action = String(alert.normalized_event?.firewall_action || "").toUpperCase();
  const sourceAsset = alert.enrichment?.source_asset?.name || "unmapped source";
  const trafficContext = [sourceAsset, action, direction].filter(Boolean).join(" · ");
  return `<tr data-id="${esc(alert.id)}">
    <td>${severityBadge(alert.severity)}</td>
    <td><span class="cell-title">${esc(alert.title)}</span><span class="cell-sub">${alertClassification(alert)}<br>${esc(alert.id)}</span></td>
    <td><span class="cell-title">${esc(alert.src_ip || "—")}</span><span class="cell-sub">${esc(trafficContext)}</span></td>
    <td><span class="cell-title">${esc(alert.dst_ip || "—")}${alert.dst_port ? `:${esc(alert.dst_port)}` : ""}</span><span class="cell-sub">→ ${esc(alert.asset || "unmapped")}</span></td>
    <td>${Math.round(alert.confidence * 100)}%</td><td><span class="status-chip">${esc(alert.status)}</span></td><td>${ago(alert.last_seen)}</td>
  </tr>`;
}

function renderAlerts() {
  const overview = state.alerts.slice(0, 7);
  $("#overviewAlertRows").innerHTML = overview.map(overviewRow).join("");
  $("#overviewEmpty").classList.toggle("hidden", overview.length > 0);
  const severity = $("#severityFilter").value;
  const status = $("#statusFilter").value;
  const filtered = state.alerts.filter((alert) => (!severity || alert.severity === severity) && (!status || alert.status === status));
  $("#alertRows").innerHTML = filtered.map(fullAlertRow).join("");
  $("#alertEmpty").classList.toggle("hidden", filtered.length > 0);
  $$("#overviewAlertRows tr, #alertRows tr").forEach((row) => row.onclick = () => openAlert(row.dataset.id));
}

function openAlert(id) {
  const alert = state.alerts.find((item) => item.id === id);
  if (!alert) return;
  const reasons = (alert.triage?.reasons || []).map((item) => `<li>${esc(item)}</li>`).join("");
  const recommendations = (alert.recommendations || []).map((item) => `<li>${esc(item)}</li>`).join("");
  const knowledge = (alert.triage?.knowledge || []).map((item) => `<li><b>${esc(item.name)}</b> · score ${esc(item.score)}<br>${esc(item.excerpt)}</li>`).join("");
  const ml = alert.triage?.ml_prediction || alert.normalized_event?.ml_prediction || {};
  const mlSection = ml.enabled ? `
    <details class="detail-section analysis-section" open>
      <summary><span>ML model prediction</span><span class="summary-meta">${esc(ml.attack_type || "unknown")} · ${Math.round((ml.confidence || 0) * 100)}%</span></summary>
      <div class="section-content"><p>This is a model prediction, not the alert severity or an automatic response decision.</p>
        <div class="prediction-grid"><div><span>Predicted class</span><b>${esc(ml.attack_type || "unknown")}</b></div><div><span>Model confidence</span><b>${Math.round((ml.confidence || 0) * 100)}%</b></div><div><span>Model version</span><b>${esc(ml.model_version || "unknown")}</b></div></div>
        <pre class="evidence-box">${esc(JSON.stringify(ml.top_labels || [], null, 2))}</pre>
      </div>
    </details>
  ` : `<div class="detail-section"><h3>ML model prediction</h3><p>Không có dự đoán ML cho alert này. Phân loại đang hiển thị dựa trên loại sự kiện/rule.</p></div>`;
  $("#detailContent").innerHTML = `<div class="detail-body">
    <div class="detail-title-row"><p class="eyebrow">ALERT INVESTIGATION / ${esc(alert.id)}</p><h2>${esc(alert.title)}</h2>${severityBadge(alert.severity)}</div>
    <div class="classification-summary"><div><span>Attack classification</span>${alertClassification(alert)}</div><div><span>Alert confidence</span><strong>${Math.round(alert.confidence * 100)}%</strong><small>Điểm tin cậy của alert pipeline</small></div></div>
    <div class="detail-grid">
      <div><span>Status</span><strong>${esc(alert.status)}</strong></div><div><span>Confidence</span><strong>${Math.round(alert.confidence * 100)}%</strong></div>
      <div><span>Events</span><strong>${alert.event_count}</strong></div><div><span>Last seen</span><strong>${formatTime(alert.last_seen)}</strong></div>
      <div><span>Source IP / Asset</span><strong>${esc(alert.src_ip || "—")} · ${esc(alert.enrichment?.source_asset?.name || "unmapped")}</strong></div><div><span>Destination</span><strong>${esc(alert.dst_ip || "—")}</strong></div>
      <div><span>Asset</span><strong>${esc(alert.asset || "unmapped")}</strong></div><div><span>Engine</span><strong>${esc(alert.ai_analysis?.engine || "deterministic")}</strong></div>
      <div><span>Firewall action</span><strong>${esc(alert.normalized_event?.firewall_action || "—")}</strong></div><div><span>Traffic direction</span><strong>${esc(alert.normalized_event?.firewall_direction || "—")}</strong></div>
    </div>
    <details class="detail-section analysis-section" open><summary><span>Assessment / nhận định</span><span class="summary-meta">${esc(alert.ai_analysis?.engine || "deterministic")}</span></summary><div class="section-content"><p>${esc(alert.description)}</p><ul>${reasons}</ul></div></details>
    ${mlSection}
    <details class="detail-section analysis-section"><summary><span>MITRE ATT&CK mapping</span><span class="summary-meta">${(alert.mitre || []).length ? `${alert.mitre.length} technique(s)` : "Not mapped"}</span></summary><div class="section-content"><p>${(alert.mitre || []).map((item) => `${esc(item.id)} · ${esc(item.name)}`).join("<br>") || "Not mapped"}</p></div></details>
    <details class="detail-section analysis-section"><summary><span>Playbook context / RAG</span><span class="summary-meta">${(alert.triage?.knowledge || []).length} match(es)</span></summary><div class="section-content"><ul>${knowledge || "<li>No matching playbook excerpt.</li>"}</ul></div></details>
    <details class="detail-section analysis-section"><summary><span>Recommended next steps</span><span class="summary-meta">${(alert.recommendations || []).length} item(s)</span></summary><div class="section-content"><ul>${recommendations || "<li>No recommendation available.</li>"}</ul></div></details>
    <details class="detail-section analysis-section"><summary><span>Evidence / raw and normalized event</span><span class="summary-meta">JSON</span></summary><div class="section-content"><pre class="evidence-box">${esc(JSON.stringify({ normalized: alert.normalized_event, raw: alert.raw_event, enrichment: alert.enrichment }, null, 2))}</pre></div></details>
  </div>`;
  $("#detailDialog").showModal();
}

function renderIncidents() {
  $("#incidentCards").innerHTML = state.incidents.map((incident) => `
    <article class="panel incident-card">
      <div class="card-top"><span class="mono-id">${esc(incident.id)}</span>${severityBadge(incident.priority)}</div>
      <h3>${esc(incident.title)}</h3><p>${esc(incident.summary)}</p>
      <div class="incident-meta"><div><span>Status</span><b>${esc(incident.status)}</b></div><div><span>Opened</span><b>${formatTime(incident.created_at)}</b></div></div>
      <a class="report-link" href="/api/v1/incidents/${encodeURIComponent(incident.id)}/report" data-report="${esc(incident.id)}">View generated report →</a>
    </article>
  `).join("");
  $("#incidentEmpty").classList.toggle("hidden", state.incidents.length > 0);
  $$("[data-report]").forEach((link) => link.onclick = async (event) => {
    event.preventDefault();
    try {
      const report = await api(`/api/v1/incidents/${link.dataset.report}/report`);
      $("#detailContent").innerHTML = `<div class="detail-body"><p class="eyebrow">AUTOMATED INCIDENT REPORT</p><pre class="evidence-box" style="max-height:none">${esc(report)}</pre></div>`;
      $("#detailDialog").showModal();
    } catch (error) { toast(error.message, "error"); }
  });
}

function actionLabel(type) {
  return ({ block_ip: "Add IP to firewall blocklist", isolate_host: "Isolate endpoint", notify_soc: "Notify SOC" })[type] || type;
}

function renderActions() {
  const pending = state.actions.filter((action) => action.status === "pending");
  $("#actionCards").innerHTML = pending.map((action) => `
    <article class="panel action-card"><div class="action-main"><div>
      <p class="eyebrow">${esc(action.id)} / ${esc(action.alert_id)}</p><h3>${esc(actionLabel(action.action_type))}</h3>
      <div class="action-target">TARGET · ${esc(action.target || "—")}</div>
      <div class="action-context"><span class="risk-chip">RISK ${esc(action.risk)}</span><span class="status-chip">${esc(action.status)}</span></div>
    </div><div class="action-buttons">
      <button class="button secondary" data-decision="reject" data-action="${esc(action.id)}">Reject</button>
      <button class="button danger" data-decision="approve" data-action="${esc(action.id)}">Approve</button>
    </div></div></article>
  `).join("");
  $("#actionEmpty").classList.toggle("hidden", pending.length > 0);
  $$("#actionCards [data-decision]").forEach((button) => button.onclick = () => openDecision(button.dataset.action, button.dataset.decision));
}

function openDecision(actionId, decision) {
  const action = state.actions.find((item) => item.id === actionId);
  $("#decisionActionId").value = actionId;
  $("#decisionValue").value = decision;
  $("#decisionTitle").textContent = decision === "approve" ? "Approve response action" : "Reject response action";
  $("#decisionWarning").textContent = decision === "approve"
    ? `${actionLabel(action.action_type)} will run through ${String(state.runtime.response_mode).toUpperCase()} mode against ${action.target}.`
    : "The action will be closed without execution.";
  $("#decisionSubmit").className = decision === "approve" ? "button danger" : "button primary";
  $("#decisionSubmit").textContent = decision === "approve" ? "Approve & execute" : "Confirm rejection";
  $("#decisionDialog").showModal();
}

async function submitDecision() {
  const actionId = $("#decisionActionId").value;
  const decision = $("#decisionValue").value;
  try {
    await api(`/api/v1/actions/${encodeURIComponent(actionId)}/decision`, {
      method: "POST",
      body: { decision, analyst: $("#analystInput").value, reason: $("#decisionReason").value },
    });
    $("#decisionDialog").close();
    $("#decisionReason").value = "";
    toast(`Action ${decision === "approve" ? "executed" : "rejected"} and audited`, "success");
    await refreshAll(true);
  } catch (error) { toast(error.message, "error"); }
}

function renderAudit() {
  $("#auditRows").innerHTML = state.audit.map((item) => `<tr>
    <td>${formatTime(item.created_at)}</td><td>${esc(item.actor)}</td><td><span class="cell-title">${esc(item.action)}</span></td>
    <td><span class="cell-sub">${esc(item.object_type)} / ${esc(item.object_id)}</span></td><td><span class="outcome">${esc(item.outcome)}</span></td>
  </tr>`).join("");
}

function switchView(view) {
  const labels = {
    overview: ["TỔNG QUAN", "Giám sát an ninh mạng"],
    pipeline: ["LUỒNG XỬ LÝ", "Kiến trúc xử lý dữ liệu A11 SOC"],
    alerts: ["CẢNH BÁO", "Danh sách cảnh báo (Alert Queue)"],
    events: ["LOG GỐC", "Nhật ký sự kiện gốc (Raw Events)"],
    incidents: ["SỰ CỐ", "Hồ sơ sự cố (Active Incidents)"],
    response: ["PHÊ DUYỆT HITL", "Hàng đợi phê duyệt phản ứng"],
    audit: ["KIỂM TOÁN", "Nhật ký kiểm toán (Audit Trail)"],
  };
  $$(".view").forEach((item) => item.classList.toggle("active", item.id === `view-${view}`));
  $$(".nav-item").forEach((item) => item.classList.toggle("active", item.dataset.view === view));
  $("#currentViewLabel").textContent = labels[view] ? labels[view][0] : view.toUpperCase();
  $("#pageTitle").textContent = labels[view] ? labels[view][1] : "A11 Agentic SOC";
}

async function generateDemo() {
  const button = $("#demoButton");
  button.disabled = true; button.textContent = "Đang chạy…";
  try {
    const result = await api("/api/v1/demo/generate", { method: "POST", timeoutMs: 20000 });
    toast(`Đã nạp ${result.generated} sự kiện thử nghiệm`, "success");
    await refreshAll(true);
  } catch (error) { toast(error.message, "error"); }
  finally { button.disabled = false; button.textContent = "Chạy kịch bản thử"; }
}

$("#authForm").addEventListener("submit", (event) => { event.preventDefault(); authenticate($("#tokenInput").value); });
$("#logoutButton").onclick = () => lockConsole();
$("#refreshButton").onclick = () => refreshAll();
$("#demoButton").onclick = generateDemo;
const pipeDemo = $("#pipeRunDemoBtn");
if (pipeDemo) pipeDemo.onclick = generateDemo;
$("#detailClose").onclick = () => $("#detailDialog").close();
$("#severityFilter").onchange = renderAlerts;
$("#statusFilter").onchange = renderAlerts;
$("#eventSourceFilter").onchange = () => refreshAll(true);
$("#decisionCancel").onclick = () => $("#decisionDialog").close();
$("#decisionForm").addEventListener("submit", (event) => { event.preventDefault(); submitDecision(); });
$$(".nav-item").forEach((button) => button.onclick = () => switchView(button.dataset.view));
$$("[data-jump]").forEach((button) => button.onclick = () => switchView(button.dataset.jump));

function startDashboard() {
  render();
  setInterval(() => { $("#clock").textContent = new Date().toLocaleTimeString("vi-VN"); }, 1000);
  setInterval(() => {
    if (state.token && document.visibilityState === "visible") refreshAll(true);
  }, 5000);
  $("#clock").textContent = new Date().toLocaleTimeString("vi-VN");
  if (state.token) authenticate(state.token);
  else lockConsole("Nhập SOC_ADMIN_TOKEN để mở dashboard.");
}

startDashboard();
