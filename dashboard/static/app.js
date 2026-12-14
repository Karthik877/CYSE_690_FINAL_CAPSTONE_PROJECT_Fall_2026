"use strict";

const SVG_NS = "http://www.w3.org/2000/svg";
const REFRESH_MS = 60000;
const METHOD_LABELS = { tls_sni: "TLS SNI", quic_sni: "QUIC SNI", dns_query: "DNS query" };
const USAGE_LABELS = { api: "API", web: "Web chat" };
const SIGNAL_LABELS = {
  blocked_provider: "Blocked provider",
  unapproved_provider: "Unapproved provider",
  usage_increase: "Usage increase",
  off_hours: "Off hours",
  provider_switching: "Provider switching",
  upload_limit: "Upload limit",
};
const tooltip = document.getElementById("tooltip");

function el(tag, attrs = {}, text) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
  if (text !== undefined) node.textContent = text;
  return node;
}

function svgEl(tag, attrs = {}, text) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
  if (text !== undefined) node.textContent = text;
  return node;
}

function niceMax(v) {
  if (v <= 4) return 4;
  const mag = 10 ** Math.floor(Math.log10(v));
  for (const m of [1, 2, 2.5, 5, 10]) {
    if (m * mag >= v) return m * mag;
  }
  return 10 * mag;
}

// Rounded top corners only, so the bar stays flat on the baseline.
function barPath(x, y, w, h, r) {
  r = Math.min(r, w / 2, h);
  return `M${x},${y + h}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h}Z`;
}

function hBarPath(x, y, w, h, r) {
  r = Math.min(r, h / 2, w);
  return `M${x},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h - r}Q${x + w},${y + h} ${x + w - r},${y + h}H${x}Z`;
}

function showTip(evt, lines) {
  tooltip.replaceChildren(...lines.map((line, i) => el("div", i === 0 ? { class: "tip-head" } : {}, line)));
  tooltip.hidden = false;
  const pad = 12;
  const { innerWidth: w } = window;
  const rect = tooltip.getBoundingClientRect();
  let x = evt.clientX + pad;
  if (x + rect.width > w - 8) x = evt.clientX - rect.width - pad;
  tooltip.style.left = `${x}px`;
  tooltip.style.top = `${evt.clientY + pad}px`;
}

function hideTip() {
  tooltip.hidden = true;
}

function attachTip(target, lines) {
  target.addEventListener("mousemove", (e) => showTip(e, lines));
  target.addEventListener("mouseleave", hideTip);
}

function hourLabel(h) {
  const suffix = h < 12 ? "a" : "p";
  const h12 = h % 12 === 0 ? 12 : h % 12;
  return `${h12}${suffix}`;
}

function renderHourChart(byHour, workHours, tz) {
  const container = document.getElementById("hour-chart");
  const [start, end] = workHours;
  document.getElementById("hour-sub").textContent =
    `Local time (${tz}). Working hours ${start}:00 to ${end}:00.`;
  const legend = document.getElementById("hour-legend");
  const work = el("span");
  work.append(el("i", { class: "swatch work" }), "Working hours");
  const after = el("span");
  after.append(el("i", { class: "swatch after" }), "After hours");
  legend.replaceChildren(work, after);

  const total = byHour.reduce((a, b) => a + b, 0);
  if (!total) {
    container.replaceChildren(el("p", { class: "empty" }, "No events in this range"));
    return;
  }

  const W = 640, H = 240, m = { t: 12, r: 8, b: 26, l: 36 };
  const iw = W - m.l - m.r, ih = H - m.t - m.b;
  const max = niceMax(Math.max(...byHour));
  const slot = iw / 24, gap = 2, bw = slot - gap;
  const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Calls by hour of day" });

  for (let i = 0; i <= 4; i++) {
    const v = (max / 4) * i;
    const y = m.t + ih - (v / max) * ih;
    svg.append(svgEl("line", { class: i === 0 ? "baseline" : "gridline", x1: m.l, x2: W - m.r, y1: y, y2: y }));
    svg.append(svgEl("text", { class: "tick", x: m.l - 6, y: y + 4, "text-anchor": "end" }, Number.isInteger(v) ? v : v.toFixed(1)));
  }

  byHour.forEach((count, h) => {
    const x = m.l + h * slot + gap / 2;
    const after = h < start || h >= end;
    if (count > 0) {
      const bh = Math.max((count / max) * ih, 1);
      svg.append(svgEl("path", { class: after ? "bar-after" : "bar-work", d: barPath(x, m.t + ih - bh, bw, bh, 4) }));
    }
    if (h % 3 === 0) {
      svg.append(svgEl("text", { class: "tick", x: x + bw / 2, y: H - 8, "text-anchor": "middle" }, hourLabel(h)));
    }
    const hit = svgEl("rect", { class: "hit", x: m.l + h * slot, y: m.t, width: slot, height: ih });
    attachTip(hit, [
      `${String(h).padStart(2, "0")}:00 to ${String(h).padStart(2, "0")}:59`,
      `${count} call${count === 1 ? "" : "s"}`,
      after ? "After hours" : "Working hours",
    ]);
    svg.append(hit);
  });

  container.replaceChildren(svg);
}

function renderProviderChart(providers) {
  const container = document.getElementById("provider-chart");
  if (!providers.length) {
    container.replaceChildren(el("p", { class: "empty" }, "No events in this range"));
    return;
  }
  const rowH = 28, labelW = 110, valueW = 48, W = 640;
  const H = providers.length * rowH + 4;
  const iw = W - labelW - valueW;
  const max = Math.max(...providers.map((p) => p.count));
  const total = providers.reduce((a, p) => a + p.count, 0);
  const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Calls by provider" });

  svg.append(svgEl("line", { class: "baseline", x1: labelW, x2: labelW, y1: 0, y2: H }));
  providers.forEach((p, i) => {
    const y = i * rowH + 4;
    const bh = rowH - 10;
    const bw = Math.max((p.count / max) * iw, 2);
    svg.append(svgEl("text", { class: "label", x: labelW - 8, y: y + bh / 2 + 4, "text-anchor": "end" }, p.provider));
    svg.append(svgEl("path", { class: "bar-provider", d: hBarPath(labelW, y, bw, bh, 4) }));
    svg.append(svgEl("text", { class: "value", x: labelW + bw + 6, y: y + bh / 2 + 4 }, p.count));
    const hit = svgEl("rect", { class: "hit", x: 0, y: y - 2, width: W, height: rowH });
    attachTip(hit, [p.provider, `${p.count} call${p.count === 1 ? "" : "s"}`, `${((p.count / total) * 100).toFixed(1)}% of events`]);
    svg.append(hit);
  });
  container.replaceChildren(svg);
}

function formatBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 ** 2) return `${(n / 1024).toFixed(0)} KB`;
  if (n < 1024 ** 3) return `${(n / 1024 ** 2).toFixed(1)} MB`;
  return `${(n / 1024 ** 3).toFixed(2)} GB`;
}

function severityCell(severity) {
  const td = el("td");
  td.append(el("span", { class: `sev sev-${severity}` }, severity));
  return td;
}

function basisLabel(status, days) {
  if (status === "baseline") return days ? `Own baseline (${days} days)` : "Own baseline";
  return "Fixed thresholds";
}

function renderModel(model, retention) {
  const parts = [];
  if (model.baseline) {
    const built = model.baseline.built;
    const origin = built
      ? `built ${built.trigger === "scheduled" ? "on schedule" : "by an admin"} ` +
        `${timeFmt.format(new Date(built.built_at))} from stored data, ${built.start} to ${built.end}`
      : `uploaded ${timeFmt.format(new Date(model.baseline.uploaded_at))}`;
    parts.push(
      `Per-user baselines loaded for ${model.baseline.sources.toLocaleString()} source IPs (${origin}). ` +
      `Sources with fewer than ${model.min_baseline_days} active days use fixed thresholds.`,
    );
  } else {
    parts.push("No baseline uploaded: every source is scored with fixed organization-wide thresholds.");
  }
  if (model.policy) {
    const unlisted = model.policy.unlisted === "flag" ? "unlisted providers are flagged" : "unlisted providers are allowed";
    parts.push(`Provider policy loaded (uploaded ${timeFmt.format(new Date(model.policy.uploaded_at))}); ${unlisted}.`);
  } else {
    parts.push("No provider policy uploaded.");
  }
  parts.push(retention.days
    ? `Records older than ${retention.days} days are deleted.`
    : "Records are kept indefinitely.");
  document.getElementById("model").textContent = parts.join(" ");
}

// Results of per-alert triage, kept across the page's one-minute refreshes.
const alertTriage = new Map();
let triageConfig = null;
let shownAlerts = { alerts: [], high: [], tz: "UTC" };

// Redraws both alert tables, so a triage answer or prompt list opened in one shows in the other too.
// Columns in the two alert tables, for rows that span the whole table.
const ALERT_COLS = 10;
// What an analyst can decide when closing an alert.
const RESOLUTIONS = [
  ["TRUE_POSITIVE", "True positive", "Real unauthorized or risky use"],
  ["BENIGN", "Benign", "Real activity, but allowed or harmless"],
  ["FALSE_POSITIVE", "False positive", "The detector was wrong"],
];
const RESOLUTION_LABELS = Object.fromEntries(RESOLUTIONS.map(([value, label]) => [value, label]));
// Open close or reopen forms, by alert key, with what has been chosen so far (kept across refreshes).
const alertForms = new Map();

function alertStatusCell(a) {
  const key = alertKey(a);
  const td = el("td");
  const action = a.closed ? "reopen" : "close";
  if (a.closed) {
    const when = new Date(a.closed.at);
    const title = `Closed ${Number.isNaN(when.getTime()) ? a.closed.at : timeFmt.format(when)}`
      + (a.closed.note ? `: ${a.closed.note}` : "");
    const label = RESOLUTION_LABELS[a.closed.resolution] ?? "Closed";
    td.append(el("span", { class: "closed-by", title }, `${label}, closed by ${a.closed.by_name}`), " ");
  }
  const button = el("button", { type: "button", class: "small" }, a.closed ? "Reopen" : "Close");
  button.addEventListener("click", () => {
    if (alertForms.get(key)?.action === action) alertForms.delete(key);
    else alertForms.set(key, { action, resolution: "", note: "", error: "", sending: false });
    redrawAlerts();
  });
  td.append(button);
  return td;
}

function alertFormRow(a) {
  const key = alertKey(a);
  const form = alertForms.get(key);
  const closing = form.action === "close";
  const td = el("td", { colspan: ALERT_COLS, class: "alert-triage alert-form" });
  const note = el("input", {
    type: "text", maxlength: "500", "aria-label": "Note",
    placeholder: closing ? "Note (optional): approved project, false positive..." : "Note (optional): why it's reopened",
  });
  note.value = form.note;
  note.addEventListener("input", () => { form.note = note.value; });
  const choices = el("fieldset", { class: "resolution" });
  if (closing) {
    choices.append(el("legend", {}, "Resolution"));
    for (const [value, label, help] of RESOLUTIONS) {
      const input = el("input", { type: "radio", name: `resolution-${key}`, value });
      input.checked = form.resolution === value;
      input.addEventListener("change", () => {
        form.resolution = value;
        form.error = "";
        td.querySelector(".status.error")?.remove();
      });
      const option = el("label", { title: help });
      option.append(input, ` ${label}`);
      choices.append(option);
    }
  }
  const confirm = el("button", { type: "button", class: "small primary" },
    form.sending ? "Saving..." : closing ? "Close alert" : "Reopen alert");
  confirm.disabled = form.sending;
  confirm.addEventListener("click", () => submitAlertForm(a));
  const cancel = el("button", { type: "button", class: "small" }, "Cancel");
  cancel.addEventListener("click", () => { alertForms.delete(key); redrawAlerts(); });
  td.append(
    el("p", {}, `${closing ? "Close" : "Reopen"} this alert. The account you signed in with, the time, `
      + `${closing ? "the resolution, " : ""}and the note go in the alert log.`),
  );
  if (closing) td.append(choices);
  td.append(note, " ", confirm, " ", cancel);
  if (form.error) td.append(el("p", { class: "status error" }, form.error));
  const tr = el("tr");
  tr.append(td);
  return tr;
}

async function submitAlertForm(a) {
  const key = alertKey(a);
  const form = alertForms.get(key);
  if (form.action === "close" && !form.resolution) {
    form.error = "Choose a resolution: true positive, benign, or false positive.";
    redrawAlerts();
    return;
  }
  form.sending = true;
  form.error = "";
  redrawAlerts();
  try {
    const res = await fetch(new URL(`/api/alerts/${form.action}`, window.location.origin), {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        timestamp: a.timestamp, src_ip: a.src_ip, signal: a.signal, note: form.note.trim(),
        ...(form.action === "close" ? { resolution: form.resolution } : {}),
      }),
    });
    if (sentToLogin(res)) return;
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    alertForms.delete(key);
    await load();
  } catch (err) {
    form.sending = false;
    form.error = `Could not save: ${err.message}`;
    redrawAlerts();
  }
}

function redrawAlerts() {
  renderAlerts(shownAlerts.alerts, shownAlerts.tz, shownAlerts.high);
}

function alertKey(a) {
  return `${a.timestamp}|${a.src_ip}|${a.signal}`;
}

function alertTriageRow(key) {
  return triageResultRow(alertTriage.get(key), ALERT_COLS,
    "Sending this alert and its context (IP addresses replaced by labels) to the LLM...");
}

// The answer to a one-item triage (an alert or a source's day), shown under its row.
function triageResultRow(entry, colspan, runningText) {
  const td = el("td", { colspan, class: "alert-triage" });
  if (entry.state === "running") {
    td.textContent = runningText;
  } else if (entry.state === "unavailable") {
    td.append(el("p", { class: "status" },
      "LLM triage is not set up. An admin can add an LLM under Settings, LLM triage, and choose it for single-item triage."));
  } else if (entry.state === "error") {
    td.append(el("p", { class: "status error" }, `Triage failed: ${entry.error}`));
  } else {
    const { report, meta } = entry.data;
    const head = el("p", { class: "triage-head" });
    head.append(el("span", { class: `sev sev-${report.priority.toUpperCase()}` }, report.priority.toUpperCase()));
    if (report.likely_benign) head.append(el("span", { class: "triage-benign" }, " likely benign"));
    td.append(head, el("p", {}, report.assessment));
    for (const [title, key2] of [["Evidence", "evidence"], ["Questions to resolve", "questions_to_resolve"]]) {
      if (!report[key2].length) continue;
      const ul = el("ul");
      ul.append(...report[key2].map((line) => el("li", {}, line)));
      td.append(el("p", { class: "triage-label" }, title), ul);
    }
    td.append(
      el("p", { class: "triage-action" }, `Next step: ${report.recommended_action}`),
      el("p", { class: "card-sub" },
        `AI-generated by ${meta.profile ?? meta.model} (${meta.model}) at ${timeFmt.format(new Date(meta.generated_at))}; verify before acting.`),
    );
  }
  const tr = el("tr", { class: "alert-triage-row" });
  tr.append(td);
  return tr;
}

// The sign-in expired or was ended elsewhere: go to the login page instead of showing an error.
function sentToLogin(res) {
  if (res.status !== 401) return false;
  window.location.assign("/login");
  return true;
}

async function triageAlert(a) {
  const key = alertKey(a);
  if (!triageConfig) {
    alertTriage.set(key, { state: "unavailable" });
    redrawAlerts();
    return;
  }
  alertTriage.set(key, { state: "running" });
  redrawAlerts();
  try {
    const res = await fetch(new URL("/api/triage/alert", window.location.origin), {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ timestamp: a.timestamp, src_ip: a.src_ip, signal: a.signal, profile: chosenProfile() }),
    });
    if (sentToLogin(res)) return;
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    alertTriage.set(key, { state: "done", data });
  } catch (err) {
    alertTriage.set(key, { state: "error", error: err.message });
  }
  redrawAlerts();
}

const alertPrompts = new Map();

async function toggleAlertPrompts(a) {
  const key = alertKey(a);
  if (alertPrompts.has(key)) {
    alertPrompts.delete(key);
    redrawAlerts();
    return;
  }
  alertPrompts.set(key, { state: "running" });
  redrawAlerts();
  try {
    const url = new URL("/api/alerts/prompts", window.location.origin);
    url.searchParams.set("src_ip", a.src_ip);
    url.searchParams.set("timestamp", a.timestamp);
    url.searchParams.set("signal", a.signal);
    url.searchParams.set("provider", a.provider ?? "");
    const res = await fetch(url, { credentials: "same-origin" });
    if (sentToLogin(res)) return;
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    alertPrompts.set(key, { state: "done", data });
  } catch (err) {
    alertPrompts.set(key, { state: "error", error: err.message });
  }
  redrawAlerts();
}

function alertPromptsRow(key, tz) {
  const entry = alertPrompts.get(key);
  const td = el("td", { colspan: ALERT_COLS, class: "alert-triage" });
  if (entry.state === "running") {
    td.textContent = "Loading prompts...";
  } else if (entry.state === "error") {
    td.append(el("p", { class: "status error" }, `Could not load prompts: ${entry.error}`));
  } else {
    const { prompts, total, minutes_before: before, minutes_after: after } = entry.data;
    const shown = total > prompts.length ? `Latest ${prompts.length} of ${total} exchanges` : `${total} ${total === 1 ? "exchange" : "exchanges"}`;
    td.append(el("p", { class: "card-sub" },
      `${shown} from this IP address, from ${before} minutes before this alert to ${after} minutes after. A possible match by address and time, not proof that a prompt caused the alert.`));
    const fmt = tzFormat(tz);
    const table = el("table");
    const rows = el("tbody");
    rows.append(...prompts.map((p) => {
      const tr = el("tr");
      tr.append(
        el("td", { class: "mono" }, fmt.format(new Date(p.captured_at))),
        el("td", {}, SITE_LABELS[p.site] ?? p.site),
        severityCell(p.severity),
        findingsCell(p.findings),
        exchangeCell(p),
      );
      return tr;
    }));
    table.append(rows);
    td.append(table);
  }
  const tr = el("tr", { class: "alert-triage-row" });
  tr.append(td);
  return tr;
}

function alertPromptsCell(a) {
  const td = el("td");
  if (!a.prompts.count) return td;
  const open = alertPrompts.has(alertKey(a));
  const button = el("button", { type: "button", class: "small", "aria-expanded": String(open) },
    `${a.prompts.count} ${a.prompts.count === 1 ? "prompt" : "prompts"}`);
  button.addEventListener("click", () => toggleAlertPrompts(a));
  td.append(button);
  if (a.prompts.severity !== "NONE") td.append(" ", el("span", { class: `sev sev-${a.prompts.severity}` }, a.prompts.severity));
  return td;
}

function renderAlerts(alerts, tz, high = []) {
  shownAlerts = { alerts, high, tz };
  // Closed alerts are hidden from both tables unless "Show closed alerts" is ticked.
  const showClosed = document.getElementById("show-closed").checked;
  const visible = (list) => (showClosed ? list : list.filter((a) => !a.closed));
  renderAlertRows(document.getElementById("alerts"), visible(alerts), tz,
    alerts.length ? "Every alert in this range is closed" : "No alerts in this range");
  renderAlertRows(document.getElementById("high-alerts"), visible(high), tz,
    high.length ? "Every high severity alert in this range is closed" : "No high severity alerts in this range");
  const highClosed = high.filter((a) => a.closed).length;
  document.getElementById("high-alerts-count").textContent =
    high.length ? `${high.length} in this range` + (highClosed ? `, ${highClosed} closed` : "") : "";
}

function renderAlertRows(body, alerts, tz, emptyText) {
  if (!alerts.length) {
    body.replaceChildren(emptyRow(ALERT_COLS, emptyText));
    return;
  }
  const fmt = tzFormat(tz);
  body.replaceChildren(...alerts.flatMap((a) => {
    const d = new Date(a.timestamp);
    const key = alertKey(a);
    const tr = el("tr");
    const action = el("td");
    // Always shown, so the feature can be found before an LLM is set up; triageAlert explains what's missing.
    const running = alertTriage.get(key)?.state === "running";
    const button = el("button", { type: "button", class: "small" }, running ? "Triaging..." : "Triage");
    if (running) button.disabled = true;
    if (!triageConfig) button.title = "LLM triage is not set up yet";
    button.addEventListener("click", () => triageAlert(a));
    action.append(button);
    tr.append(
      el("td", { class: "mono" }, Number.isNaN(d.getTime()) ? a.timestamp : fmt.format(d)),
      el("td", { class: "mono" }, a.src_ip),
      severityCell(a.severity),
      el("td", {}, SIGNAL_LABELS[a.signal] ?? a.signal),
      el("td", {}, a.provider ?? ""),
      el("td", {}, basisLabel(a.baseline_status)),
      el("td", {}, a.reason),
      alertPromptsCell(a),
      alertStatusCell(a),
      action,
    );
    if (a.closed) tr.classList.add("closed-alert");
    const rows = [tr];
    if (alertForms.has(key)) rows.push(alertFormRow(a));
    if (alertPrompts.has(key)) rows.push(alertPromptsRow(key, tz));
    if (alertTriage.has(key)) rows.push(alertTriageRow(key));
    return rows;
  }));
}

// Results of per-source triage (one row of the risk ranking), kept across refreshes.
const sourceTriage = new Map();
let shownSources = [];

function sourceKey(s) {
  return `${s.src_ip}|${s.day}`;
}

async function triageSource(s) {
  const key = sourceKey(s);
  if (!triageConfig) {
    sourceTriage.set(key, { state: "unavailable" });
    renderSources(shownSources);
    return;
  }
  sourceTriage.set(key, { state: "running" });
  renderSources(shownSources);
  try {
    const res = await fetch(new URL("/api/triage/source", window.location.origin), {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ src_ip: s.src_ip, day: s.day, profile: chosenProfile() }),
    });
    if (sentToLogin(res)) return;
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    sourceTriage.set(key, { state: "done", data });
  } catch (err) {
    sourceTriage.set(key, { state: "error", error: err.message });
  }
  renderSources(shownSources);
}

function renderSources(sources) {
  shownSources = sources;
  const body = document.getElementById("sources");
  if (!sources.length) {
    body.replaceChildren(emptyRow(11, "No sources in this range"));
    return;
  }
  body.replaceChildren(...sources.flatMap((s) => {
    const key = sourceKey(s);
    const tr = el("tr");
    const action = el("td");
    // Shown even before an LLM is set up, like the alerts' buttons; triageSource explains what's missing.
    const running = sourceTriage.get(key)?.state === "running";
    const button = el("button", { type: "button", class: "small" }, running ? "Triaging..." : "Triage");
    if (running) button.disabled = true;
    if (!triageConfig) button.title = "LLM triage is not set up yet";
    button.addEventListener("click", () => triageSource(s));
    action.append(button);
    tr.append(
      el("td", { class: "mono" }, s.src_ip),
      el("td", { class: "mono" }, s.day),
      severityCell(s.severity),
      el("td", { class: "num" }, s.risk_score),
      el("td", { class: "num" }, s.total_calls),
      el("td", { class: "num" }, s.max_calls_in_window),
      el("td", { class: "num nowrap" }, `${formatBytes(s.bytes_up)} / ${formatBytes(s.bytes_down)}`),
      el("td", {}, basisLabel(s.baseline_status, s.baseline_days)),
      el("td", {}, s.providers.join(", ")),
      (() => { const td = el("td"); const ul = el("ul"); s.reasons.forEach((r) => ul.append(el("li", {}, r))); td.append(ul); return td; })(),
      action,
    );
    const rows = [tr];
    if (sourceTriage.has(key)) {
      rows.push(triageResultRow(sourceTriage.get(key), 11,
        "Sending this source's day, its baseline, and that day's alerts (IP addresses replaced by labels) to the LLM..."));
    }
    return rows;
  }));
}

const AGENT_SIGNAL_LABELS = {
  regular_timing: "Regular timing",
  high_frequency_burst: "Burst",
  sustained_activity: "Sustained rhythm",
  new_script_client: "New script client",
  script_increase: "More script use than usual",
  script_client: "Script client, no history",
};

let shownAgents = [];

function renderAgents(all) {
  shownAgents = all;
  const body = document.getElementById("agents");
  // Weak signals are mostly developers' scripts, so they're hidden unless asked for.
  const showAll = document.getElementById("agent-filter").value === "all";
  const agents = showAll ? all : all.filter((a) => a.agent_likely);
  if (!agents.length) {
    const weak = all.length;
    body.replaceChildren(emptyRow(7, weak && !showAll
      ? `No likely agents in this range; ${weak} weaker signal(s) under "All signals"`
      : "No agent signals in this range"));
    return;
  }
  body.replaceChildren(...agents.map((a) => {
    const tr = el("tr");
    const assessment = el("td");
    assessment.append(a.agent_likely
      ? el("span", { class: "sev sev-HIGH" }, "Likely agent")
      : el("span", { class: "sev sev-NONE" }, "Weak signal"));
    const evidence = el("td");
    const ul = el("ul");
    a.evidence.forEach((e) => ul.append(el("li", {}, e)));
    evidence.append(ul);
    tr.append(
      el("td", { class: "mono" }, a.src_ip),
      el("td", { class: "mono" }, a.day),
      assessment,
      el("td", { class: "num" }, a.score),
      el("td", {}, a.signals.map((s) => AGENT_SIGNAL_LABELS[s] ?? s).join(", ")),
      el("td", { class: "num" }, a.connections),
      evidence,
    );
    return tr;
  }));
}

const timeFmt = new Intl.DateTimeFormat(undefined, {
  year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit",
});

function tzFormat(tz) {
  return new Intl.DateTimeFormat(undefined, {
    timeZone: tz, year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit",
  });
}

function renderRecent(recent, tz) {
  const body = document.getElementById("recent");
  if (!recent.length) {
    body.replaceChildren(emptyRow(7, "No events in this range"));
    return;
  }
  const fmt = tzFormat(tz);
  body.replaceChildren(...recent.map((e) => {
    const d = new Date(e.timestamp);
    const tr = el("tr");
    tr.append(
      el("td", { class: "mono" }, Number.isNaN(d.getTime()) ? e.timestamp : fmt.format(d)),
      el("td", { class: "mono" }, e.src_ip),
      el("td", {}, e.provider),
      el("td", {}, USAGE_LABELS[e.usage_type] ?? e.usage_type),
      el("td", { class: "mono" }, e.hostname),
      el("td", {}, METHOD_LABELS[e.detection_method] ?? e.detection_method),
      el("td", { class: "mono" }, `${e.dst_ip}:${e.dst_port}`),
    );
    return tr;
  }));
}

const SITE_LABELS = { chatgpt: "ChatGPT", claude: "Claude", gemini: "Gemini" };
const PROMPT_PREVIEW_CHARS = 120;

function findingsCell(findings) {
  const td = el("td");
  if (!findings.length) {
    td.textContent = "None";
    return td;
  }
  const list = el("ul", { class: "findings" });
  for (const f of findings) {
    const where = f.where === "response" ? " (response)" : "";
    const count = f.count > 1 ? ` x${f.count}` : "";
    const li = el("li", {}, `${f.label}${count}${where}`);
    if (f.samples.length) li.append(el("span", { class: "mono card-sub" }, ` ${f.samples.join(", ")}`));
    list.append(li);
  }
  td.append(list);
  return td;
}

function exchangeCell(p) {
  const td = el("td", { class: "exchange" });
  if (!p.prompt) {
    // Stored under the findings-only policy: there is no text to show.
    td.append(el("span", { class: "card-sub" }, "Text not stored (findings only)"));
    return td;
  }
  const details = el("details");
  const preview = p.prompt.length > PROMPT_PREVIEW_CHARS ? `${p.prompt.slice(0, PROMPT_PREVIEW_CHARS)}...` : p.prompt;
  details.append(el("summary", {}, `User said: ${preview}`));
  details.append(el("h3", {}, "User said"), el("pre", {}, p.prompt));
  details.append(el("h3", {}, "LLM replied"), el("pre", {}, p.response || "(no response captured)"));
  if (p.page_url) details.append(el("p", { class: "card-sub mono" }, p.page_url));
  td.append(details);
  return td;
}

function renderPrompts(data, tz) {
  const sub = document.getElementById("prompts-sub");
  const body = document.getElementById("prompts");
  if (!data.enabled) {
    sub.textContent = "Prompt capture is off. Set DASHBOARD_PROMPT_TOKEN on the server and hand that token to employees who opt in with the browser extension.";
    body.replaceChildren(emptyRow(6, "Prompt capture is not enabled"));
    return;
  }
  const c = data.counts;
  const high = c.by_severity.HIGH ?? 0;
  const policy = data.policy;
  const paused = policy.capture === "paused" ? "Capture is paused under Settings; new exchanges are discarded. " : "";
  const stored = policy.storage === "findings_only" ? "Only findings are stored, not the text. " : "";
  const sites = policy.sites.length ? policy.sites.map((s) => SITE_LABELS[s] ?? s).join(", ") : "no sites";
  sub.textContent = `${paused}${c.records.toLocaleString()} exchanges from ${c.users} opted-in users in this range, ${high} high severity. ` +
    `${stored}Monitoring ${sites}; stored for ${data.retention_days} days. Findings come from pattern matching and are leads, not verdicts.`;
  if (!data.prompts.length) {
    body.replaceChildren(emptyRow(6, "No captured exchanges match this filter"));
    return;
  }
  const fmt = tzFormat(tz);
  body.replaceChildren(...data.prompts.map((p) => {
    const tr = el("tr");
    tr.append(
      el("td", { class: "mono" }, fmt.format(new Date(p.captured_at))),
      el("td", {}, p.user_name),
      el("td", {}, SITE_LABELS[p.site] ?? p.site),
      severityCell(p.severity),
      findingsCell(p.findings),
      exchangeCell(p),
    );
    return tr;
  }));
}

async function loadPrompts(hours, tz) {
  const url = new URL("/api/prompts", window.location.origin);
  if (hours !== "0") url.searchParams.set("hours", hours);
  url.searchParams.set("min_severity", document.getElementById("prompt-filter").value);
  try {
    const res = await fetch(url, { credentials: "same-origin" });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    renderPrompts(await res.json(), tz);
  } catch (err) {
    document.getElementById("prompts").replaceChildren(emptyRow(6, `Could not load prompts: ${err.message}`));
  }
}

function emptyRow(cols, text) {
  const tr = el("tr");
  tr.append(el("td", { colspan: cols, class: "empty" }, text));
  return tr;
}

const PROVIDER_HINTS = {
  anthropic: "Claude through Anthropic's API. Leave the model blank for claude-opus-5-5. The endpoint is only for a company gateway.",
  gemini: "Gemini through Google's API, with a key from Google AI Studio. Leave the model blank for gemini-3.8-flash.",
  "openai-compatible": "OpenAI, Azure OpenAI, a company gateway, or a local server such as Ollama (http://localhost:11434/v1). Model and endpoint are required; local servers usually need no key.",
};

let triageSettings = null;
let shownSettingsJson = "";
let editingProfile = null;
let adminTokenValue = "";

function profileName(id) {
  return triageSettings?.profiles.find((p) => p.id === id)?.name ?? "none";
}

function chosenProfile() {
  const select = document.getElementById("triage-profile");
  return select.hidden ? undefined : select.value;
}

function renderTriageAvailability(settings) {
  triageSettings = settings;
  triageConfig = settings && settings.available ? settings : null;
  if (triageConfig) {
    // Drop "not set up" notes from before an LLM was saved.
    for (const [key, entry] of alertTriage) if (entry.state === "unavailable") alertTriage.delete(key);
  }
  const select = document.getElementById("triage-profile");
  const label = document.getElementById("triage-profile-label");
  if (!triageConfig) {
    select.hidden = label.hidden = true;
    for (const scope of Object.keys(TRIAGE_ALL)) {
      const { button, sub } = triageAllParts(scope);
      button.disabled = true;
      sub.textContent = "LLM triage is not configured. An admin can add an LLM under Settings, LLM triage.";
    }
  } else {
    const pick = settings.viewers_choose && settings.profiles.length > 1;
    select.hidden = label.hidden = !pick;
    if (pick) {
      const current = select.value || settings.range_profile;
      select.replaceChildren(...settings.profiles.map((p) => {
        const opt = el("option", { value: p.id }, `${p.name} (${p.model})`);
        if (p.id === current) opt.selected = true;
        return opt;
      }));
    }
    const rangeLLM = pick ? "the LLM you pick" : profileName(settings.range_profile);
    const oneLLM = pick ? "the LLM you pick" : profileName(settings.alert_profile);
    for (const [scope, info] of Object.entries(TRIAGE_ALL)) {
      const { button, sub } = triageAllParts(scope);
      if (!button.dataset.running) button.disabled = false;
      sub.textContent =
        `"${info.label}" sends ${info.what} in the selected time range (up to 40 sources) to ${rangeLLM} in one request, ` +
        `so it is the slowest triage and uses the most tokens. To check one ${info.one}, use the Triage button on its row (${oneLLM}). ` +
        "Only aggregated findings are sent, with IP addresses replaced by labels; nothing is sent until you click.";
    }
  }
  renderSettings(settings);
}

// The two whole-range triage buttons: the real-time alerts card's and the risk ranking's.
const TRIAGE_ALL = {
  alerts: { label: "Triage all alerts", what: "every real-time alert", one: "alert", button: "#triage-alerts", box: "#triage-alerts" },
  sources: { label: "Triage all sources", what: "every flagged source in the risk ranking", one: "source", button: "#triage-sources", box: "#triage-sources" },
};

function triageAllParts(scope) {
  const info = TRIAGE_ALL[scope];
  const box = document.querySelector(info.box);
  return {
    button: document.querySelector(`${info.button} .triage-all-run`),
    sub: box.querySelector(".triage-all-sub"),
    status: box.querySelector(".triage-all-status"),
    output: box.querySelector(".triage-all-output"),
  };
}

function renderSettings(settings) {
  // Redraw only when something changed, so a minute's refresh doesn't reset what an admin is editing.
  const json = JSON.stringify(settings);
  if (json === shownSettingsJson) return;
  shownSettingsJson = json;
  if (!settings) return;

  const providerSelect = document.getElementById("pf-provider");
  if (!providerSelect.options.length) {
    providerSelect.append(...settings.providers.map((p) => el("option", { value: p.id }, p.label)));
    updateProviderHint();
  }

  const body = document.getElementById("profiles");
  if (!settings.profiles.length) {
    body.replaceChildren(emptyRow(6, "No LLMs saved yet"));
  } else {
    body.replaceChildren(...settings.profiles.map((p) => {
      const tr = el("tr");
      const keyText = {
        set: p.key_hint ? `Saved (ends ${p.key_hint})` : "Saved",
        none: "None",
        unreadable: "Unreadable: enter it again",
      }[p.key_status];
      const actions = el("td");
      if (p.read_only) {
        actions.append(el("span", { class: "card-sub" }, "From server settings"));
      } else {
        const edit = el("button", { type: "button", class: "small" }, "Edit");
        edit.addEventListener("click", () => startEditing(p));
        const remove = el("button", { type: "button", class: "small" }, "Delete");
        remove.addEventListener("click", () => deleteProfile(p));
        actions.append(edit, " ", remove);
      }
      tr.append(el("td", {}, p.name), el("td", {}, p.provider_label), el("td", { class: "mono" }, p.model),
        el("td", { class: "mono" }, p.endpoint), el("td", {}, keyText), actions);
      return tr;
    }));
  }

  for (const [id, current] of [["choice-range", settings.range_profile], ["choice-alert", settings.alert_profile]]) {
    const select = document.getElementById(id);
    if (!settings.profiles.length) {
      // An empty dropdown looks broken; say what fills it.
      select.replaceChildren(el("option", { value: "" }, "No LLMs saved yet: add one above"));
      select.disabled = true;
      continue;
    }
    select.disabled = false;
    select.replaceChildren(...settings.profiles.map((p) => {
      const opt = el("option", { value: p.id }, p.name);
      if (p.id === current) opt.selected = true;
      return opt;
    }));
  }
  document.getElementById("choice-viewers").checked = settings.viewers_choose;
}

function updateProviderHint() {
  const provider = document.getElementById("pf-provider").value;
  document.getElementById("pf-hint").textContent = PROVIDER_HINTS[provider] ?? "";
}

function startEditing(p) {
  editingProfile = p.id;
  document.getElementById("profile-form-title").textContent = `Edit ${p.name}`;
  document.getElementById("pf-name").value = p.name;
  document.getElementById("pf-provider").value = p.provider;
  document.getElementById("pf-model").value = p.model;
  document.getElementById("pf-base-url").value = p.endpoint === "provider default" ? "" : p.endpoint;
  document.getElementById("pf-key").value = "";
  document.getElementById("pf-key").placeholder = "Leave blank to keep the saved key";
  document.getElementById("pf-cancel").hidden = false;
  updateProviderHint();
}

function stopEditing() {
  editingProfile = null;
  document.getElementById("profile-form").reset();
  document.getElementById("profile-form-title").textContent = "Add an LLM";
  document.getElementById("pf-key").placeholder = "";
  document.getElementById("pf-cancel").hidden = true;
  updateProviderHint();
}

function settingsMessage(text, isError) {
  const status = document.getElementById("settings-status");
  status.classList.toggle("error", Boolean(isError));
  status.textContent = text;
}

async function adminRequest(method, path, body) {
  const token = adminToken();
  if (!token) throw new Error("enter the admin token first");
  const options = { method, headers: { Authorization: `Bearer ${token}` } };
  if (body !== undefined) {
    options.headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(body);
  }
  const res = await fetch(new URL(path, window.location.origin), options);
  const data = await res.json().catch(() => ({}));
  if (res.status === 401) throw new Error("the admin token was not accepted");
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

// Sensors tab: per-sensor upload tokens tied to the networks each sensor watches (threat model S1).
function renderSensors(data) {
  const body = document.getElementById("sensors");
  document.getElementById("sensors-state").textContent = data.shared_token_accepted
    ? "No sensor tokens yet: uploads use the shared DASHBOARD_INGEST_TOKEN."
    : "Per-sensor tokens are in use: the shared DASHBOARD_INGEST_TOKEN no longer uploads.";
  if (!data.sensors.length) {
    body.replaceChildren(emptyRow(7, "No sensors added"));
    return;
  }
  body.replaceChildren(...data.sensors.map((s) => {
    const remove = el("button", { type: "button", class: "small" }, "Remove");
    remove.addEventListener("click", () => removeSensor(s.name));
    const action = el("td");
    action.append(remove);
    const tr = el("tr");
    tr.append(
      el("td", { class: "mono" }, s.name),
      el("td", { class: "mono" }, s.networks.join(", ")),
      el("td", { class: "mono" }, `...${s.hint}`),
      el("td", {}, s.last_upload ? timeFmt.format(new Date(s.last_upload)) : "never"),
      el("td", { class: "num" }, s.uploads.toLocaleString()),
      el("td", { class: "num" }, s.records.toLocaleString()),
      action,
    );
    return tr;
  }));
}

async function loadSensors(quiet = false) {
  try {
    renderSensors(await adminRequest("GET", "/api/sensors"));
    if (!quiet) settingsMessage("");
  } catch (err) {
    settingsMessage(`Could not load sensors: ${err.message}`, true);
  }
}

async function addSensor(evt) {
  evt.preventDefault();
  const name = document.getElementById("sensor-name").value.trim();
  const networks = document.getElementById("sensor-networks").value;
  try {
    const data = await adminRequest("POST", "/api/sensors", { name, networks });
    document.getElementById("sensor-new-name").textContent = data.sensor.name;
    document.getElementById("sensor-new-value").textContent = data.token;
    document.getElementById("sensor-new-token").hidden = false;
    document.getElementById("sensor-form").reset();
    settingsMessage(`Added ${data.sensor.name}. Copy its token now; it won't be shown again.`);
    await loadSensors(true);
  } catch (err) {
    settingsMessage(`Could not add the sensor: ${err.message}`, true);
  }
}

async function removeSensor(name) {
  if (!window.confirm(`Remove ${name}? Its token stops working immediately.`)) return;
  try {
    await adminRequest("DELETE", `/api/sensors/${encodeURIComponent(name)}`);
    document.getElementById("sensor-new-token").hidden = true;
    settingsMessage(`Removed ${name}; its token no longer uploads.`);
    await loadSensors(true);
  } catch (err) {
    settingsMessage(`Could not remove the sensor: ${err.message}`, true);
  }
}

function renderEmployees(data) {
  const body = document.getElementById("employees");
  document.getElementById("employees-state").textContent = data.shared_token_accepted
    ? (data.shared_token_set
      ? "No employee tokens yet: browsers enroll with the shared DASHBOARD_PROMPT_TOKEN."
      : "No employee tokens yet, and DASHBOARD_PROMPT_TOKEN isn't set, so prompt capture is off until an employee is added.")
    : "Per-employee tokens are in use: the shared DASHBOARD_PROMPT_TOKEN no longer works.";
  if (!data.employees.length) {
    body.replaceChildren(emptyRow(7, "No employees added"));
    return;
  }
  body.replaceChildren(...data.employees.map((e) => {
    const remove = el("button", { type: "button", class: "small" }, "Remove");
    remove.addEventListener("click", () => removeEmployee(e.name));
    const action = el("td");
    action.append(remove);
    const tr = el("tr");
    tr.append(
      el("td", {}, e.name),
      el("td", { class: "mono" }, `...${e.hint}`),
      el("td", {}, timeFmt.format(new Date(e.created_at))),
      el("td", {}, e.last_upload ? timeFmt.format(new Date(e.last_upload)) : "never"),
      el("td", { class: "num" }, e.uploads.toLocaleString()),
      el("td", { class: "num" }, e.records.toLocaleString()),
      action,
    );
    return tr;
  }));
}

async function loadEmployees(quiet = false) {
  try {
    renderEmployees(await adminRequest("GET", "/api/employees"));
    if (!quiet) settingsMessage("");
  } catch (err) {
    settingsMessage(`Could not load employees: ${err.message}`, true);
  }
}

async function addEmployee(evt) {
  evt.preventDefault();
  const name = document.getElementById("employee-name").value.trim();
  try {
    const data = await adminRequest("POST", "/api/employees", { name });
    document.getElementById("employee-new-name").textContent = data.employee.name;
    document.getElementById("employee-new-value").textContent = data.token;
    document.getElementById("employee-new-token").hidden = false;
    document.getElementById("employee-form").reset();
    settingsMessage(`Added ${data.employee.name}. Copy their token now; it won't be shown again.`);
    await loadEmployees(true);
  } catch (err) {
    settingsMessage(`Could not add the employee: ${err.message}`, true);
  }
}

async function removeEmployee(name) {
  if (!window.confirm(`Remove ${name}? Their token stops working immediately.`)) return;
  try {
    await adminRequest("DELETE", `/api/employees/${encodeURIComponent(name)}`);
    document.getElementById("employee-new-token").hidden = true;
    settingsMessage(`Removed ${name}; their token no longer works.`);
    await loadEmployees(true);
  } catch (err) {
    settingsMessage(`Could not remove the employee: ${err.message}`, true);
  }
}

async function saveProfile(evt) {
  evt.preventDefault();
  const body = {
    name: document.getElementById("pf-name").value,
    provider: document.getElementById("pf-provider").value,
    model: document.getElementById("pf-model").value,
    base_url: document.getElementById("pf-base-url").value,
  };
  const key = document.getElementById("pf-key").value;
  if (key) body.api_key = key;
  try {
    const path = editingProfile ? `/api/triage/profiles/${encodeURIComponent(editingProfile)}` : "/api/triage/profiles";
    const saved = await adminRequest(editingProfile ? "PUT" : "POST", path, body);
    settingsMessage(`Saved ${saved.name}.`);
    stopEditing();
    load();
  } catch (err) {
    settingsMessage(`Could not save: ${err.message}`, true);
  } finally {
    document.getElementById("pf-key").value = "";
  }
}

async function deleteProfile(p) {
  if (!window.confirm(`Delete ${p.name}? Its saved API key is deleted too.`)) return;
  try {
    await adminRequest("DELETE", `/api/triage/profiles/${encodeURIComponent(p.id)}`);
    settingsMessage(`Deleted ${p.name}.`);
    if (editingProfile === p.id) stopEditing();
    load();
  } catch (err) {
    settingsMessage(`Could not delete: ${err.message}`, true);
  }
}

async function saveChoices(evt) {
  evt.preventDefault();
  try {
    await adminRequest("PUT", "/api/triage/settings", {
      range_profile: document.getElementById("choice-range").value || null,
      alert_profile: document.getElementById("choice-alert").value || null,
      viewers_choose: document.getElementById("choice-viewers").checked,
    });
    settingsMessage("Saved which LLM triage uses.");
    load();
  } catch (err) {
    settingsMessage(`Could not save: ${err.message}`, true);
  }
}

function renderTriage(output, outcome) {
  const { report, meta } = outcome;
  const level = report.overall_risk.toUpperCase();
  const summary = el("p", { class: "triage-summary" });
  summary.append(el("span", { class: `sev sev-${level}` }, `Overall ${level}`), " ", el("span", {}, report.summary));

  const list = el("div");
  list.replaceChildren(...report.priorities.map((item) => {
    const box = el("div", { class: `triage-item triage-${item.priority}` });
    const head = el("p", { class: "triage-head" });
    head.append(
      el("span", { class: `sev sev-${item.priority.toUpperCase()}` }, item.priority.toUpperCase()),
      el("strong", {}, ` ${item.src_ip || item.source}`),
    );
    if (item.likely_benign) head.append(el("span", { class: "triage-benign" }, " likely benign"));
    box.append(head, el("p", {}, item.assessment));
    if (item.evidence.length) {
      const ul = el("ul");
      ul.append(...item.evidence.map((e) => el("li", {}, e)));
      box.append(ul);
    }
    box.append(el("p", { class: "triage-action" }, `Next step: ${item.recommended_action}`));
    return box;
  }));

  const notes = el("div");
  for (const [title, key] of [["Patterns", "patterns"], ["Caveats", "caveats"]]) {
    if (!report[key] || !report[key].length) continue;
    const ul = el("ul");
    ul.append(...report[key].map((line) => el("li", {}, line)));
    notes.append(el("h3", {}, title), ul);
  }

  const what = meta.scope === "alerts"
    ? `${meta.alerts_sent} pseudonymized alert(s) from ${meta.sources_sent} source(s)`
    : `${meta.sources_sent} pseudonymized source(s)`;
  const metaText = meta.llm_called
    ? `AI-generated by ${meta.profile ?? meta.model} (${meta.model}) at ${timeFmt.format(new Date(meta.generated_at))} from ${what}. ` +
      "It can be wrong: verify against the table before acting."
    : "No LLM was called.";
  output.replaceChildren(summary, list, notes, el("p", { class: "card-sub" }, metaText));
  output.hidden = false;
}

async function runTriageAll(scope) {
  const info = TRIAGE_ALL[scope];
  const { button, status, output } = triageAllParts(scope);
  const range = document.getElementById("range");
  const hours = Number(range.value);
  const rangeName = range.selectedOptions[0] ? range.selectedOptions[0].textContent : "the selected range";
  // Whole-range triage is the costly one; make sure it isn't a mis-click meant for one row.
  const ok = window.confirm(
    `${info.label} sends ${info.what} in "${rangeName}" (up to 40 sources) to the LLM in one request. ` +
    `It can take a few minutes and uses far more tokens than triaging one ${info.one}.\n\n` +
    `To check a single ${info.one}, cancel and use the Triage button on its row.\n\nSend everything in this range?`
  );
  if (!ok) return;
  button.disabled = true;
  button.dataset.running = "1";
  button.textContent = "Triaging...";
  status.classList.remove("error");
  status.textContent = `Sending pseudonymized findings for "${rangeName}" to the LLM. This can take a few minutes...`;
  try {
    const res = await fetch(new URL("/api/triage", window.location.origin), {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ...(hours ? { hours } : {}), scope, profile: chosenProfile() }),
    });
    if (sentToLogin(res)) return;
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    renderTriage(output, data);
    status.textContent = "";
  } catch (err) {
    status.classList.add("error");
    status.textContent = `Triage failed: ${err.message}`;
  } finally {
    delete button.dataset.running;
    button.textContent = info.label;
    button.disabled = !triageConfig;
  }
}

let shownSettingsData = null;
let shownGenericJson = "";

function choiceLabel(value) {
  return value.charAt(0) + value.slice(1).toLowerCase();
}

function optionLabel(f, value) {
  return f.choice_labels?.[f.choices.indexOf(value)] ?? choiceLabel(value);
}

function settingInput(f, value) {
  const inputId = `gs-${f.key}`;
  if (f.kind === "choice") {
    const select = el("select", { id: inputId, name: f.key, "aria-describedby": `${inputId}-help` });
    select.append(...f.choices.map((c) => el("option", { value: c }, optionLabel(f, c))));
    select.value = value;
    return select;
  }
  const field = el("div", { class: "unit-field" });
  const input = el("input", {
    id: inputId, name: f.key, type: "number", min: f.minimum, max: f.maximum, step: 1, required: "",
    "aria-describedby": `${inputId}-help`,
  });
  input.value = value;
  field.append(input, el("span", { class: "card-sub" }, f.unit));
  return field;
}

// Builds every settings tab's form from the field list the server sends, so a new
// setting in dashboard/settings.py appears on its tab without changes here.
function renderGenericSettings(settings, retention) {
  const last = retention.last_run;
  document.getElementById("retention-note").textContent = last
    ? `Last cleanup ${timeFmt.format(new Date(last.at))}: deleted ${last.events_deleted.toLocaleString()} events and ` +
      `${last.flows_deleted.toLocaleString()} flow records older than ${timeFmt.format(new Date(last.cutoff))}. ` +
      "Cleanup runs at startup, every hour, and when the retention period is saved."
    : "No cleanup has run yet. Cleanup runs at startup, every hour, and when the retention period is saved.";
  // Redraw only when something changed, so a minute's refresh doesn't reset what an admin is typing.
  const json = JSON.stringify(settings);
  if (json === shownGenericJson) return;
  shownGenericJson = json;
  shownSettingsData = settings;
  for (const form of document.querySelectorAll("form.generic-settings")) {
    const fields = settings.fields.filter((f) => f.category === form.dataset.category);
    const nodes = [];
    let section = "";
    for (const f of fields) {
      if (f.section && f.section !== section) {
        section = f.section;
        nodes.push(el("h4", {}, section));
      }
      const row = el("div", { class: "form-row" });
      const inputId = `gs-${f.key}`;
      const defaultText = f.kind === "choice" ? optionLabel(f, f.default) : `${f.default} ${f.unit}`;
      row.append(el("label", { for: inputId }, f.label), settingInput(f, settings.values[f.key]),
        el("span", { class: "card-sub", id: `${inputId}-help` }, `${f.help} Default: ${defaultText}.`));
      nodes.push(row);
    }
    form.querySelector(".generic-fields").replaceChildren(...nodes);
  }
}

async function saveGenericSettings(evt) {
  evt.preventDefault();
  const form = evt.currentTarget;
  const body = {};
  for (const input of form.querySelectorAll("input[name], select[name]")) {
    body[input.name] = input.tagName === "SELECT" ? input.value : Number(input.value);
  }
  const retention = body.retention_days;
  const retentionChanged = retention !== undefined && retention !== shownSettingsData?.values.retention_days;
  if (retentionChanged && retention > 0 && !window.confirm(
    `Delete all events and flow records older than ${retention} days now? Deleted records can't be recovered.`)) return;
  try {
    const saved = await adminRequest("PUT", "/api/settings", body);
    const last = saved.retention.last_run;
    settingsMessage(retentionChanged && retention > 0 && last
      ? `Saved. Deleted ${last.events_deleted.toLocaleString()} events and ${last.flows_deleted.toLocaleString()} flow records.`
      : "Saved. Alerts on the page now use the new settings.");
    load();
  } catch (err) {
    settingsMessage(`Could not save: ${err.message}`, true);
  }
}

function localDate(tz, offsetDays = 0) {
  const d = new Date(Date.now() + offsetDays * 86400000);
  // en-CA formats as YYYY-MM-DD, the value a date input takes.
  return new Intl.DateTimeFormat("en-CA", { timeZone: tz }).format(d);
}

function shiftDate(iso, days) {
  const d = new Date(`${iso}T12:00:00Z`);
  d.setUTCDate(d.getUTCDate() + days);
  return d.toISOString().slice(0, 10);
}

function buildSummary(b) {
  const left = b.exclude_anomalies
    ? `${b.events_excluded.toLocaleString()} of ${b.events.toLocaleString()} events and ` +
      `${b.flows_excluded.toLocaleString()} of ${b.flows.toLocaleString()} connections left out as anomalous ` +
      `(judged against ${b.judged_against === "baseline" ? "the previous baseline" : "fixed thresholds"})`
    : `all ${b.events.toLocaleString()} events and ${b.flows.toLocaleString()} connections used`;
  return `${b.start} to ${b.end}: ${left}; ${b.sources.toLocaleString()} sources, ` +
    `${b.sources_usable.toLocaleString()} with enough active days to be scored against their baseline.`;
}

// Fills the Baselines tab's Build now defaults once, and describes the last builds.
function renderBaselineBuild(model, schedule, settings, tz) {
  const start = document.getElementById("bb-start");
  const end = document.getElementById("bb-end");
  if (!end.value) {
    end.value = localDate(tz, -1);
    start.value = shiftDate(end.value, 1 - settings.values.baseline_training_days);
    document.getElementById("bb-exclude").value = String(settings.values.baseline_exclude_anomalies === "EXCLUDE");
  }
  const notes = [];
  const built = model.baseline?.built;
  if (built) {
    notes.push(`Baselines in use were built ${built.trigger === "scheduled" ? "on schedule" : "by an admin"} ` +
      `${timeFmt.format(new Date(built.built_at))}, ${buildSummary(built)}`);
  } else if (model.baseline) {
    notes.push("Baselines in use were uploaded from a file.");
  } else {
    notes.push("No baselines yet: every source is scored with fixed thresholds.");
  }
  if (schedule) {
    notes.push(schedule.error
      ? `Last scheduled rebuild ${timeFmt.format(new Date(schedule.at))} failed: ${schedule.error}.`
      : `Last scheduled rebuild ${timeFmt.format(new Date(schedule.at))}, ${schedule.start} to ${schedule.end}.`);
  }
  document.getElementById("baseline-build-note").textContent = notes.join(" ");
}

async function buildBaselines(evt) {
  evt.preventDefault();
  const button = document.getElementById("bb-run");
  const body = {
    start: document.getElementById("bb-start").value,
    end: document.getElementById("bb-end").value,
    exclude_anomalies: document.getElementById("bb-exclude").value === "true",
  };
  if (!window.confirm(`Replace the baselines in use with ones built from ${body.start} to ${body.end}?`)) return;
  button.disabled = true;
  settingsMessage("Building baselines...");
  try {
    const built = await adminRequest("POST", "/api/baseline/build", body);
    settingsMessage(`Built. ${buildSummary(built)}`);
    load();
  } catch (err) {
    settingsMessage(`Could not build baselines: ${err.message}`, true);
  } finally {
    button.disabled = false;
  }
}

const SETTINGS_TAB_KEY = "settingsTab";

function selectSettingsTab(tab, focus = false) {
  for (const t of document.querySelectorAll('#settings-dialog [role="tab"]')) {
    const selected = t === tab;
    t.setAttribute("aria-selected", String(selected));
    t.tabIndex = selected ? 0 : -1;
    document.getElementById(t.getAttribute("aria-controls")).hidden = !selected;
  }
  if (focus) tab.focus();
  try {
    localStorage.setItem(SETTINGS_TAB_KEY, tab.id);
  } catch {
    // Storage can be unavailable; the tab just isn't remembered.
  }
}

function setUpSettingsTabs() {
  const tabs = [...document.querySelectorAll('#settings-dialog [role="tab"]')];
  for (const tab of tabs) {
    tab.addEventListener("click", () => selectSettingsTab(tab));
    tab.addEventListener("keydown", (e) => {
      const i = tabs.indexOf(tab);
      const next = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: tabs.length - 1 }[e.key];
      if (next === undefined) return;
      e.preventDefault();
      selectSettingsTab(tabs[(next + tabs.length) % tabs.length], true);
    });
  }
  let saved = null;
  try {
    saved = localStorage.getItem(SETTINGS_TAB_KEY);
  } catch {
    // Fall back to the first tab.
  }
  const start = tabs.find((t) => t.id === saved);
  if (start) selectSettingsTab(start);
}

function adminToken() {
  return adminTokenValue || document.getElementById("admin-token").value.trim();
}

// Settings open in their own browser tab: /settings serves this same page, which then shows only
// the Settings panel. The tab is named, so clicking Settings again reuses it.
const SETTINGS_PAGE = window.location.pathname === "/settings";
const SETTINGS_WINDOW = "llm-monitor-settings";

function openSettings() {
  const win = window.open("/settings", SETTINGS_WINDOW);
  if (win) win.focus();
}

function showSettingsPage() {
  document.body.classList.add("settings-page");
  document.title = "Settings - LLM Usage Monitor";
  document.getElementById("settings-dialog").show();
  loadPolicyEditor();
  // Refresh the dashboard that opened this tab when it closes, so saved changes show right away.
  window.addEventListener("pagehide", () => {
    try { window.opener?.load?.(); } catch { /* the dashboard window was closed or navigated away */ }
  });
}

function closeSettingsPage() {
  window.close();
  // window.close() only works for tabs a script opened; otherwise go back to the dashboard.
  window.location.href = "/";
}

// Provider policy editor. The editor holds one decision per provider and usage type in each scope,
// and converts to and from the policy file format (see sensor/policy.py) when loading and saving.
const POLICY_USAGE = ["api", "web"];
let policyProviders = [];
let policyEditor = null;
let policyDirty = false;

function scopeDecision(rules, provider, usage) {
  // Same order as the server: a provider:usage entry beats a plain provider entry.
  for (const entry of [`${provider}:${usage}`, provider]) {
    if ((rules.blocked || []).includes(entry)) return "blocked";
    if ((rules.approved || []).includes(entry)) return "approved";
  }
  return "";
}

function rulesToCells(rules) {
  const cells = {};
  for (const p of policyProviders) {
    cells[p.id] = {};
    for (const u of p.usage) cells[p.id][u] = scopeDecision(rules, p.id, u);
  }
  return cells;
}

function cellsToRules(cells) {
  const rules = { approved: [], blocked: [] };
  for (const p of policyProviders) {
    const values = p.usage.map((u) => cells[p.id][u]);
    if (values.length && values.every((v) => v && v === values[0])) {
      rules[values[0]].push(p.id);
    } else {
      p.usage.forEach((u, i) => { if (values[i]) rules[values[i]].push(`${p.id}:${u}`); });
    }
  }
  return rules;
}

function editorFromPolicy(policy) {
  const p = policy || {};
  return {
    unlisted: p.unlisted || "flag",
    org: rulesToCells(p),
    groups: Object.entries(p.groups || {}).map(([name, g]) => ({
      name, members: (g.members || []).join("\n"), cells: rulesToCells(g),
    })),
  };
}

function parseMembers(text) {
  return text.split(/[\s,]+/).filter(Boolean);
}

function policyFromEditor() {
  const policy = { unlisted: policyEditor.unlisted, ...cellsToRules(policyEditor.org) };
  if (policyEditor.groups.length) {
    policy.groups = {};
    for (const g of policyEditor.groups) {
      policy.groups[g.name.trim()] = { members: parseMembers(g.members), ...cellsToRules(g.cells) };
    }
  }
  return policy;
}

function markPolicyDirty() {
  policyDirty = true;
  document.getElementById("policy-json").textContent = JSON.stringify(policyFromEditor(), null, 2);
}

function policySelect(cells, providerId, usage, emptyLabel) {
  const select = el("select", { "aria-label": `${providerId} ${usage}` });
  for (const [value, label] of [["", emptyLabel], ["approved", "Approved"], ["blocked", "Blocked"]]) {
    select.append(el("option", { value }, label));
  }
  select.value = cells[providerId][usage];
  select.className = select.value;
  select.addEventListener("change", () => {
    cells[providerId][usage] = select.value;
    select.className = select.value;
    markPolicyDirty();
  });
  return select;
}

function policyRows(cells, emptyLabel) {
  return policyProviders.map((p) => {
    const tr = el("tr");
    tr.append(el("td", {}, p.name));
    for (const u of POLICY_USAGE) {
      const td = el("td");
      if (p.usage.includes(u)) {
        td.append(policySelect(cells, p.id, u, emptyLabel));
      } else {
        td.append(el("span", { class: "not-detected" }, u === "api" ? "No API" : "No chat site"));
      }
      tr.append(td);
    }
    return tr;
  });
}

function renderPolicyEditor() {
  const unlistedLabel = policyEditor.unlisted === "flag" ? "Not listed (flagged)" : "Not listed (allowed)";
  document.getElementById("policy-unlisted").value = policyEditor.unlisted;
  document.getElementById("policy-org").replaceChildren(...policyRows(policyEditor.org, unlistedLabel));

  const groups = document.getElementById("policy-groups");
  if (!policyEditor.groups.length) {
    groups.replaceChildren(el("p", { class: "card-sub" }, "No groups. Everyone follows the rules above."));
  } else {
    groups.replaceChildren(...policyEditor.groups.map((g, index) => {
      const box = el("div", { class: "policy-group" });
      const head = el("div", { class: "policy-group-head" });
      const name = el("input", { "aria-label": "Group name", placeholder: "Group name", maxlength: "60" });
      name.value = g.name;
      name.addEventListener("input", () => { g.name = name.value; markPolicyDirty(); });
      const remove = el("button", { type: "button", class: "small" }, "Remove group");
      remove.addEventListener("click", () => {
        policyEditor.groups.splice(index, 1);
        markPolicyDirty();
        renderPolicyEditor();
      });
      head.append(name, remove);
      const membersId = `policy-members-${index}`;
      const members = el("textarea", { id: membersId, placeholder: "10.0.2.15\n10.0.2.16", spellcheck: "false" });
      members.value = g.members;
      members.addEventListener("input", () => { g.members = members.value; markPolicyDirty(); });
      const table = el("table", { class: "policy-table" });
      const thead = el("thead");
      const headRow = el("tr");
      headRow.append(el("th", {}, "Provider"), el("th", {}, "API"), el("th", {}, "Browser chat"));
      thead.append(headRow);
      const tbody = el("tbody");
      tbody.append(...policyRows(g.cells, "Same as everyone"));
      table.append(thead, tbody);
      const wrap = el("div", { class: "table-wrap" });
      wrap.append(table);
      const details = el("details");
      details.append(el("summary", {}, "Provider rules for this group"), wrap);
      box.append(head, el("label", { for: membersId }, "Source IPs in this group, one per line"), members, details);
      return box;
    }));
  }
  document.getElementById("policy-json").textContent = JSON.stringify(policyFromEditor(), null, 2);
}

async function loadPolicyEditor() {
  const state = document.getElementById("policy-state");
  try {
    const res = await fetch(new URL("/api/policy", window.location.origin), { credentials: "same-origin" });
    if (sentToLogin(res)) return;
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    policyProviders = data.providers;
    policyEditor = editorFromPolicy(data.policy);
    policyDirty = false;
    state.classList.remove("error");
    state.textContent = data.policy
      ? `Policy last saved ${timeFmt.format(new Date(data.updated_at))}.`
      : "No policy saved yet. Until one is, provider choice is never flagged on its own.";
    renderPolicyEditor();
  } catch (err) {
    state.classList.add("error");
    state.textContent = `Could not load the policy: ${err.message}`;
  }
}

function newGroupCells() {
  const cells = {};
  for (const p of policyProviders) {
    cells[p.id] = {};
    for (const u of p.usage) cells[p.id][u] = "";
  }
  return cells;
}

async function savePolicy(evt) {
  evt.preventDefault();
  const names = policyEditor.groups.map((g) => g.name.trim());
  if (names.some((n) => !n)) return settingsMessage("Every group needs a name.", true);
  if (new Set(names).size !== names.length) return settingsMessage("Two groups have the same name.", true);
  try {
    await adminRequest("PUT", "/api/policy", policyFromEditor());
    settingsMessage("Saved the provider policy. Alerts on the page now use it.");
    await loadPolicyEditor();
    load();
  } catch (err) {
    settingsMessage(`Could not save the policy: ${err.message}`, true);
  }
}

async function removePolicy() {
  if (!window.confirm("Remove the provider policy? Provider choice will no longer be flagged on its own.")) return;
  try {
    await adminRequest("DELETE", "/api/policy");
    settingsMessage("Removed the provider policy.");
    await loadPolicyEditor();
    load();
  } catch (err) {
    settingsMessage(`Could not remove the policy: ${err.message}`, true);
  }
}

async function load() {
  const status = document.getElementById("status");
  const hours = document.getElementById("range").value;
  status.classList.remove("error");
  status.textContent = "Loading...";
  try {
    // location.origin drops any user:pass@ from the page URL, which fetch would otherwise reject.
    const url = new URL("/api/summary", window.location.origin);
    if (hours !== "0") url.searchParams.set("hours", hours);
    const res = await fetch(url, { credentials: "same-origin" });
    if (sentToLogin(res)) return;
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    document.getElementById("t-events").textContent = data.totals.events.toLocaleString();
    document.getElementById("t-sources").textContent = data.totals.sources.toLocaleString();
    document.getElementById("t-providers").textContent = data.totals.providers.toLocaleString();
    document.getElementById("t-high").textContent = data.totals.high.toLocaleString();
    document.getElementById("t-medium").textContent = `${data.totals.medium} medium`;
    document.getElementById("t-alerts").textContent = data.totals.alerts.toLocaleString();
    document.getElementById("t-alerts-high").textContent = `${data.totals.alerts_high} high`;
    document.getElementById("t-agents").textContent = data.totals.agents.toLocaleString();
    renderModel(data.model, data.retention);
    renderGenericSettings(data.settings, data.retention);
    renderBaselineBuild(data.model, data.baseline_schedule, data.settings, data.timezone);
    renderTriageAvailability(data.triage);
    renderAlerts(data.alerts, data.timezone, data.high_alerts ?? []);
    renderHourChart(data.by_hour, data.work_hours, data.timezone);
    renderProviderChart(data.providers);
    renderSources(data.sources);
    renderAgents(data.agents);
    renderRecent(data.recent, data.timezone);
    await loadPrompts(hours, data.timezone);
    status.textContent = `Updated ${timeFmt.format(new Date())}. Auto-refreshes every minute.`;
    // The live dot only shows while the latest refresh succeeded, so it never vouches for stale data.
    document.getElementById("live-dot").hidden = false;
  } catch (err) {
    document.getElementById("live-dot").hidden = true;
    status.classList.add("error");
    status.textContent = `Could not load data: ${err.message}`;
  }
}

document.getElementById("range").addEventListener("change", load);
document.getElementById("refresh").addEventListener("click", load);
document.getElementById("prompt-filter").addEventListener("change", load);
document.getElementById("agent-filter").addEventListener("change", () => renderAgents(shownAgents));
for (const scope of Object.keys(TRIAGE_ALL)) {
  triageAllParts(scope).button.addEventListener("click", () => runTriageAll(scope));
}
document.getElementById("profile-form").addEventListener("submit", saveProfile);
document.getElementById("pf-cancel").addEventListener("click", stopEditing);
document.getElementById("pf-provider").addEventListener("change", updateProviderHint);
document.getElementById("choices-form").addEventListener("submit", saveChoices);
document.getElementById("baseline-build-form").addEventListener("submit", buildBaselines);
document.getElementById("sensors-load").addEventListener("click", () => loadSensors());
document.getElementById("sensor-form").addEventListener("submit", addSensor);
document.getElementById("employees-load").addEventListener("click", () => loadEmployees());
document.getElementById("employee-form").addEventListener("submit", addEmployee);
for (const form of document.querySelectorAll("form.generic-settings")) form.addEventListener("submit", saveGenericSettings);
setUpSettingsTabs();
document.getElementById("open-settings").addEventListener("click", openSettings);
document.getElementById("open-alert-log").addEventListener("click", () => {
  const win = window.open("/alert-log", "llm-monitor-alert-log");
  if (win) win.focus();
});
document.getElementById("show-closed").addEventListener("change", redrawAlerts);
document.getElementById("policy-form").addEventListener("submit", savePolicy);
document.getElementById("policy-unlisted").addEventListener("change", (e) => {
  policyEditor.unlisted = e.target.value;
  markPolicyDirty();
  renderPolicyEditor();
});
document.getElementById("policy-add-group").addEventListener("click", () => {
  policyEditor.groups.push({ name: `group-${policyEditor.groups.length + 1}`, members: "", cells: newGroupCells() });
  markPolicyDirty();
  renderPolicyEditor();
  const details = document.querySelectorAll("#policy-groups details");
  details[details.length - 1].open = true;
});
document.getElementById("policy-discard").addEventListener("click", loadPolicyEditor);
document.getElementById("policy-remove").addEventListener("click", removePolicy);
document.getElementById("close-settings").addEventListener("click", closeSettingsPage);
document.getElementById("admin-token").addEventListener("change", (e) => {
  adminTokenValue = e.target.value.trim();
});
if (SETTINGS_PAGE) showSettingsPage();
load();
setInterval(load, REFRESH_MS);
