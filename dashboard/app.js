"use strict";
const $ = (id) => document.getElementById(id);
const clean = (id) => $(id).replaceChildren();
const encode = encodeURIComponent;
const text = (value) =>
  value == null ? "—" : typeof value === "object" ? JSON.stringify(value) : String(value);
const parse = (json) =>
  JSON.parse(json, (key, value, context) =>
    typeof value === "number" && Number.isInteger(value) && !Number.isSafeInteger(value)
      ? (context?.source ?? "precision_unavailable")
      : value,
  );
const element = (name, content) => {
  const node = document.createElement(name);
  node.textContent = content;
  return node;
};
function eventDetails(label, execution) {
  const tid = execution?.thread_id;
  if (!Number.isInteger(tid) || tid < 1 || tid > 0x7fffffff) return label;
  const details = document.createElement("details");
  const summary = element("summary", text(label));
  summary.setAttribute("aria-label", "Event details · " + text(label));
  details.append(summary, element("div", "執行緒 " + tid));
  return details;
}
function table(id, headings, rows, empty) {
  clean(id);
  if (!rows.length) {
    $(id).append(element("p", empty));
    return;
  }
  const wrap = element("div", "");
  wrap.className = "table-wrap";
  const grid = element("table", "");
  const head = grid.createTHead().insertRow();
  for (const h of headings) head.append(element("th", h));
  const body = grid.createTBody();
  for (const row of rows) {
    const tr = body.insertRow();
    for (const item of row) tr.insertCell().append(item instanceof Node ? item : text(item));
  }
  wrap.append(grid);
  $(id).append(wrap);
}
let token, identity, build, field, available, selectedSession;
let applications = [];
const controllers = new Map();
function renew(key) {
  controllers.get(key)?.abort();
  const ctrl = new AbortController();
  controllers.set(key, ctrl);
  return ctrl.signal;
}
function errorMessage(e) {
  if (e.name !== "AbortError") $("notice").textContent = e.message;
}
async function call(path, { method = "GET", data, signal, stream = false, cursor } = {}) {
  const headers = {
    Authorization: "Bearer " + token,
    Accept: stream ? "text/event-stream" : "application/json",
  };
  if (data) headers["Content-Type"] = "application/json";
  if (cursor) headers["Last-Event-ID"] = cursor;
  const response = await fetch("/api/v1" + path, {
    method,
    headers,
    signal,
    redirect: "error",
    credentials: "omit",
    cache: "no-store",
    body: data && JSON.stringify(data),
  });
  if (!response.ok) {
    const payload = await response.json().catch(() => ({}));
    const error = new Error(payload.error || "HTTP " + response.status);
    error.status = response.status;
    throw error;
  }
  if (stream) {
    if (!response.headers.get("content-type")?.startsWith("text/event-stream"))
      throw new Error("invalid_response");
    return response.body;
  }
  return parse(await response.text());
}
function disconnect() {
  for (const ctrl of controllers.values()) ctrl.abort();
  token = identity = build = field = selectedSession = null;
  applications = [];
  available = false;
  $("auditFilter").reset();
  $("requestFilter").value = "";
  $("workspace").hidden = $("logout").hidden = $("current").hidden = true;
  $("connect").hidden = false;
  $("identity").textContent = $("notice").textContent = $("token").value = "";
  for (const id of [
    "application",
    "build",
    "location",
    "field",
    "source",
    "events",
    "spans",
    "records",
    "sessions",
    "process",
    "revision",
    "stream",
    "report",
    "availability",
  ])
    clean(id);
}
$("logout").onclick = disconnect;
$("login").onsubmit = async (event) => {
  event.preventDefault();
  const credential = $("token").value.trim();
  disconnect();
  token = credential;
  const signal = renew("login");
  try {
    const [user, apps] = await Promise.all([call("/me", { signal }), call("/applications", { signal })]);
    signal.throwIfAborted();
    identity = user;
    applications = apps;
    $("identity").textContent = identity.actor + " · " + identity.role;
    document.querySelector('[data-view="audit"]').hidden = identity.role !== "admin";
    $("connect").hidden = true;
    $("workspace").hidden = $("logout").hidden = false;
    for (const id of new Set(applications.map((a) => a.application_id)))
      $("application").add(new Option(id, id));
    await selectApplication();
  } catch (e) {
    if (!signal.aborted) {
      disconnect();
      errorMessage(e);
    }
  }
};
function selectApplication() {
  clean("build");
  for (const app of applications.filter((a) => a.application_id === $("application").value)) {
    $("build").add(new Option(app.build_id, app.build_id));
  }
  return selectBuild();
}
$("application").onchange = selectApplication;
$("build").onchange = selectBuild;
async function selectBuild() {
  const signal = renew("build");
  renew("resolve");
  renew("session");
  renew("view");
  renew("start");
  build = field = selectedSession = null;
  available = false;
  $("current").hidden = true;
  $("start").disabled = true;
  for (const id of [
    "availability",
    "process",
    "location",
    "field",
    "source",
    "revision",
    "notice",
    "spans",
    "sessions",
    "records",
  ])
    clean(id);
  switchView("capture");
  const app = $("application").value;
  if (!app) {
    $("process").textContent = "No authorized applications.";
    return;
  }
  try {
    const info = await call("/builds/" + encode(app), { signal });
    signal.throwIfAborted();
    if (info.application_id !== app || info.build_id !== $("build").value)
      throw new Error("build_mismatch");
    build = info;
    $("process").textContent = "PID " + text(build.pid) + " · " + build.application_id;
    const labels = new Set();
    for (const [i, f] of build.fields.entries()) {
      const label = locationLabel(f);
      if (!labels.has(label)) $("location").add(new Option(label, i));
      labels.add(label);
    }
    selectLocation();
    if (!info.source_sha256 || !info.source_revision) throw new Error("No verified source registered.");
    const src = await call("/source/" + encode(app), { signal });
    const digest = [
      ...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(src.source))),
    ]
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
    signal.throwIfAborted();
    if (
      typeof src.source !== "string" ||
      src.source_revision !== info.source_revision ||
      digest !== info.source_sha256 ||
      digest !== src.sha256
    )
      throw new Error("Source digest or revision mismatch.");
    $("revision").textContent = "Revision " + info.source_revision;
    const lines = new Map();
    for (const [i, f] of info.fields.entries())
      if (f.location.kind === "source_line" && !lines.has(f.location.line))
        lines.set(f.location.line, i);
    const fragment = document.createDocumentFragment();
    for (const [i, code] of src.source.split("\n").entries()) {
      const row = element("div", "");
      row.className = "code";
      row.dataset.line = i + 1;
      const index = lines.get(i + 1);
      const number = element(index == null ? "span" : "button", i + 1);
      if (index != null) {
        number.setAttribute("aria-label", "Select line " + (i + 1));
        number.onclick = () => {
          $("location").value = index;
          selectLocation();
        };
      }
      row.append(number, element("code", code));
      fragment.append(row);
    }
    $("source").append(fragment);
    markLine();
  } catch (e) {
    if (!signal.aborted) $("revision").textContent = e.message;
  }
}
function locationLabel(f) {
  return (
    f.function +
    " · " +
    (f.location.kind === "source_line" ? "line " + f.location.line : f.location.kind)
  );
}
function markLine() {
  $("source").querySelector(".selected")?.classList.remove("selected");
  if (Number.isSafeInteger(field?.location.line))
    $("source")
      .querySelector('[data-line="' + field.location.line + '"]')
      ?.classList.add("selected");
}
function selectLocation() {
  clean("field");
  const chosen = build?.fields[$("location").value];
  if (chosen) {
    for (const [i, f] of build.fields.entries()) {
      if (locationLabel(f) === locationLabel(chosen)) $("field").add(new Option(f.variable, i));
    }
  }
  resolve();
}
$("location").onchange = selectLocation;
$("field").onchange = resolve;
async function resolve() {
  const signal = renew("resolve");
  available = false;
  $("start").disabled = true;
  field = build?.fields[$("field").value];
  markLine();
  if (!field) {
    $("availability").textContent = "No authorized fields.";
    return;
  }
  $("availability").textContent = "Checking availability…";
  try {
    const result = await call("/probes/resolve", { method: "POST", data: field, signal });
    signal.throwIfAborted();
    available = result.status === "available" && identity.role !== "viewer";
    $("availability").textContent = "Authorized · " + text(result.status) + " · " + text(result.type);
    $("start").disabled = !available;
  } catch (e) {
    if (!signal.aborted) $("availability").textContent = e.message;
  }
}
$("inspect").onsubmit = async (event) => {
  event.preventDefault();
  if (!available || $("start").disabled) return;
  $("start").disabled = true;
  clean("notice");
  const selected = field,
    signal = renew("start");
  try {
    const result = await call("/sessions", {
      method: "POST",
      data: { ...field, duration_seconds: $("ttl").valueAsNumber, max_events: 100 },
      signal,
    });
    signal.throwIfAborted();
    openSession(result);
  } catch (e) {
    if (!signal.aborted) errorMessage(e);
  } finally {
    if (!signal.aborted && field === selected) $("start").disabled = !available;
  }
};
function report(session) {
  const detach =
    session.probe_detached === true
      ? "detached"
      : session.probe_detached === false
        ? "detach unconfirmed"
        : "detach unknown";
  $("report").textContent = [session.session_id, session.status, session.reason, detach]
    .filter((x) => x != null)
    .join(" · ");
  $("cancel").disabled =
    identity.role === "viewer" ||
    session.probe_detached === true ||
    ["stopping", "failed"].includes(session.status);
}
function openSession(session) {
  const signal = renew("session");
  selectedSession = session.session_id;
  const rows = [];
  $("current").hidden = false;
  clean("notice");
  clean("stream");
  report(session);
  function add(event) {
    const result = event.result;
    rows.push([
      eventDetails(event.timestamp_ns, event.execution),
      event.function,
      result?.status,
      result?.status === "captured" ? result.value : null,
    ]);
  }
  let empty = session.reason === "no_hits" ? "no_hits" : "Waiting for events…";
  function render() {
    table("events", ["Timestamp (ns)", "Function", "Result", "Value"], rows, empty);
  }
  function expired() {
    rows.length = 0;
    empty = "Capture retention expired";
    render();
    $("stream").textContent = "Stream ended";
  }
  if (session.retention_expired === true) return expired();
  if (session.probe_detached === true || session.status === "failed") {
    if (session.reason !== "no_hits") empty = "No retained events";
    for (const event of session.events ?? []) add(event);
    if (session.dropped > 0) rows.push([null, null, "gap", session.dropped + " dropped"]);
    render();
    return;
  }
  table(
    "events",
    ["Timestamp (ns)", "Function", "Result", "Value"],
    rows,
    session.events?.length ? "Loading events…" : empty,
  );
  let cursor = "";
  async function watch() {
    try {
      const body = await call("/sessions/" + encode(session.session_id) + "/events", {
        signal,
        stream: true,
        cursor,
      });
      const reader = body.pipeThrough(new TextDecoderStream()).getReader();
      let buffer = "";
      $("stream").textContent = "Live";
      try {
        for (;;) {
          const { value, done } = await reader.read();
          if (done) break;
          signal.throwIfAborted();
          buffer += value;
          let boundary;
          while ((boundary = /\r?\n\r?\n/.exec(buffer))) {
            const block = buffer.slice(0, boundary.index);
            buffer = buffer.slice(boundary.index + boundary[0].length);
            const lines = block.split(/\r?\n/);
            const attr = (key) =>
              lines
                .filter((l) => l.startsWith(key + ":"))
                .map((l) => l.slice(key.length + 1).replace(/^ /, ""))
                .join("\n");
            const data = attr("data");
            if (!data) continue;
            const id = attr("id");
            if (id && cursor && /^\d+$/.test(id) && /^\d+$/.test(cursor) && BigInt(id) <= BigInt(cursor))
              continue;
            const event = parse(data);
            switch (attr("event")) {
              case "capture":
                add(event);
                render();
                break;
              case "gap":
                if (event.reason === "retention_expired") return expired();
                rows.push([null, null, "gap", text(event.dropped) + " dropped"]);
                render();
                break;
              case "status":
                report(event);
                if (event.retention_expired === true) return expired();
                if (event.reason === "no_hits") { empty = "no_hits"; render(); }
                if (event.probe_detached === true || event.status === "failed") {
                  $("stream").textContent = "Stream ended";
                  return;
                }
                break;
            }
            if (id) cursor = id;
          }
          if (buffer.length > 1024 * 1024) throw new Error("invalid_frame");
        }
      } finally {
        await reader.cancel().catch(() => {});
      }
    } catch (e) {
      if (signal.aborted) return;
      if (e.status >= 400 && e.status < 500) {
        if (e.status === 400) {
          try {
            const current = await call("/sessions/" + encode(session.session_id), { signal });
            signal.throwIfAborted();
            if (current.retention_expired === true) return expired();
          } catch (refreshError) {
            if (signal.aborted) return;
            e = refreshError;
          }
        }
        $("stream").textContent = e.message;
        if ([401, 403, 404].includes(e.status)) {
          clean("events");
          $("cancel").disabled = true;
        }
        return;
      }
    }
    if (!signal.aborted) {
      $("stream").textContent = "Disconnected · reconnecting";
      setTimeout(() => {
        if (!signal.aborted) watch();
      }, 1000);
    }
  }
  watch();
}
$("cancel").onclick = async () => {
  const signal = controllers.get("session").signal;
  $("cancel").disabled = true;
  try {
    const result = await call("/sessions/" + encode(selectedSession), { method: "DELETE", signal });
    signal.throwIfAborted();
    if (result.probe_detached === true) openSession(result);
    else report(result);
  } catch (e) {
    if (!signal.aborted) {
      errorMessage(e);
      $("cancel").disabled = false;
    }
  }
};
function switchView(name) {
  renew("view");
  for (const b of document.querySelectorAll("nav button")) {
    const active = b.dataset.view === name;
    $(b.dataset.view).hidden = !active;
    if (active) b.setAttribute("aria-current", "page");
    else b.removeAttribute("aria-current");
  }
  clean("notice");
  if (name === "timeline") spanPage = 0;
  if (name === "audit") auditBefore = null;
  if (name !== "capture") loadView(name);
}
for (const b of document.querySelectorAll("nav button")) b.onclick = () => switchView(b.dataset.view);
let spanPage = 0;
let auditBefore = null;
function showTimeline(rows) {
  const start = spanPage * 100;
  $("pages").hidden = start === 0 && rows.length <= 100;
  $("spanRange").textContent = start + 1 + "–" + (start + Math.min(100, rows.length));
  $("prevSpans").disabled = start === 0;
  $("nextSpans").disabled = rows.length <= 100;
  table(
    "spans",
    ["Request", "Span", "Operation", "Phase", "Elapsed (µs)", "HTTP", "Query fingerprint"],
    rows
      .slice(0, 100)
      .map((s) => [
        s.request_id ?? "unknown",
        eventDetails(s.span_id, s.execution),
        s.operation,
        s.phase,
        s.elapsed_us,
        s.http_status,
        s.query_fingerprint,
      ]),
    "No matching spans.",
  );
}
$("requestFilter").oninput = () => {
  spanPage = 0;
  loadView("timeline");
};
$("prevSpans").onclick = () => {
  spanPage--;
  loadView("timeline");
};
$("nextSpans").onclick = () => {
  spanPage++;
  loadView("timeline");
};
async function loadView(name) {
  const signal = renew("view");
  try {
    if (name === "probes") {
      const sessions = await call("/sessions", { signal });
      signal.throwIfAborted();
      table(
        "sessions",
        ["Session", "Application", "Function", "Field", "State", ""],
        sessions.map((s) => {
          const inspect = element("button", "Inspect");
          inspect.onclick = async () => {
            try {
              const snapshot = await call("/sessions/" + encode(s.session_id), { signal });
              signal.throwIfAborted();
              openSession(snapshot);
            } catch (e) {
              if (!signal.aborted) errorMessage(e);
            }
          };
          return [s.session_id, s.application_id, s.function, s.variable, s.status, inspect];
        }),
        "No sessions.",
      );
    } else if (name === "timeline") {
      clean("notice");
      clean("spans");
      $("pages").hidden = true;
      const requestId = $("requestFilter").value.trim();
      if (requestId && requestId !== "unknown" && !/^[1-9][0-9]*$/.test(requestId)) {
        throw new Error("Enter a positive request ID or unknown.");
      }
      const query = new URLSearchParams({
        application_id: $("application").value,
        offset: String(spanPage * 100),
        limit: "101",
      });
      if (requestId) query.set("request_id", requestId);
      const rows = await call("/timeline?" + query, { signal });
      signal.throwIfAborted();
      showTimeline(rows);
    } else {
      $("olderAudit").hidden = true;
      const query = new URLSearchParams({ limit: "101" });
      if (auditBefore) query.set("before", auditBefore);
      for (const key of ["actor", "target", "since", "until"])
        if ($(key).value) {
          query.set(
            key,
            ["since", "until"].includes(key)
              ? String(Math.floor(Date.parse($(key).value) / 1000))
              : $(key).value,
          );
        }
      const rows = await call("/audit?" + query, { signal });
      signal.throwIfAborted();
      table(
        "records",
        [
          "Time",
          "Actor",
          "Target",
          "Action",
          "Session",
          "Approver",
          "Capture plan",
          "Usage",
          "Stop reason",
        ],
        rows.slice(0, 100).map((r) => {
          const d = r.details ?? {};
          const plan = [
            d.function,
            d.variable,
            d.location &&
              (d.location.kind === "source_line" ? "line " + d.location.line : d.location.kind),
            d.duration_seconds != null && d.duration_seconds + " s TTL",
            d.max_events != null && d.max_events + " events",
          ].filter(Boolean);
          const usage = [
            d.captured != null && d.captured + " captured",
            d.dropped != null && d.dropped + " dropped",
          ].filter(Boolean);
          return [
            new Date(r.at * 1000).toLocaleString(),
            r.actor,
            r.target,
            r.action,
            d.session_id,
            d.approver,
            plan.join(" · ") || null,
            usage.join(" · ") || null,
            d.reason,
          ];
        }),
        "No matching audit records.",
      );
      $("olderAudit").hidden = rows.length <= 100;
      $("olderAudit").onclick = () => {
        auditBefore = rows[99].id;
        loadView("audit");
      };
    }
  } catch (e) {
    if (!signal.aborted) {
      clean({ probes: "sessions", timeline: "spans", audit: "records" }[name]);
      errorMessage(e);
    }
  }
}
$("reloadProbes").onclick = () => loadView("probes");
$("reloadTimeline").onclick = () => loadView("timeline");
$("auditFilter").onsubmit = (event) => {
  auditBefore = null;
  event.preventDefault();
  loadView("audit");
};
