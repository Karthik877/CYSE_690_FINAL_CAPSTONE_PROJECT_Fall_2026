"use strict";

// The alert log page (/alert-log): every close and reopen, newest first, from GET /api/alerts/log.

const SIGNAL_LABELS = {
  blocked_provider: "Blocked provider",
  unapproved_provider: "Unapproved provider",
  usage_increase: "Usage increase",
  off_hours: "Off hours",
  provider_switching: "Provider switching",
  upload_limit: "Upload limit",
};
const RESOLUTION_LABELS = { TRUE_POSITIVE: "True positive", BENIGN: "Benign", FALSE_POSITIVE: "False positive" };

function el(tag, attrs = {}, text) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
  if (text !== undefined) node.textContent = text;
  return node;
}

function formatTime(fmt, value) {
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? value : fmt.format(d);
}

// The alert's columns, in the same order and format as the dashboard's real-time alerts table.
const ALERT_HEADINGS = ["Time", "Source IP", "Severity", "Signal", "Provider", "Scored against", "Reason"];

function basisLabel(status) {
  if (status === "baseline") return "Own baseline";
  if (status === "cold_start") return "Fixed thresholds";
  return "";
}

// The alert as one row of its own small table, so it reads exactly like the row it came from.
function alertTable(entry, alertFmt) {
  const severity = el("td");
  if (entry.severity) severity.append(el("span", { class: `sev sev-${entry.severity}` }, entry.severity));
  const row = el("tr");
  row.append(
    el("td", { class: "mono" }, formatTime(alertFmt, entry.alert_time)),
    el("td", { class: "mono" }, entry.src_ip),
    severity,
    el("td", {}, SIGNAL_LABELS[entry.signal] ?? entry.signal),
    el("td", {}, entry.provider ?? ""),
    el("td", {}, basisLabel(entry.baseline_status)),
    el("td", {}, entry.reason),
  );
  const head = el("tr");
  head.append(...ALERT_HEADINGS.map((h) => el("th", {}, h)));
  const thead = el("thead");
  thead.append(head);
  const tbody = el("tbody");
  tbody.append(row);
  const table = el("table", { class: "log-alert-table" });
  table.append(thead, tbody);
  return table;
}

// A label and value pair in the entry's top section.
function fact(label, value, valueClass = "") {
  const item = el("div", { class: "log-fact" });
  item.append(el("span", { class: "log-fact-label" }, label), el("span", { class: valueClass }, value || "None"));
  return item;
}

// One entry as a card: why the alert was closed or reopened on top, the alert itself underneath.
function card(entry, fmt, alertFmt) {
  const closed = entry.action === "closed";
  const top = el("div", { class: "log-section" });
  const heading = el("div", { class: "log-heading" });
  heading.append(el("span", { class: "log-section-label" }, closed ? "Closed" : "Reopened"));
  if (closed && entry.resolution) {
    heading.append(el("span", { class: `resolution resolution-${entry.resolution}` },
      RESOLUTION_LABELS[entry.resolution] ?? entry.resolution));
  }
  const facts = el("div", { class: "log-facts" });
  facts.append(
    fact("When", formatTime(fmt, entry.at), "mono"),
    fact("By", entry.by_name),
    fact("From", entry.client_ip, "mono"),
  );
  top.append(heading, facts, fact("Note", entry.note));

  const bottom = el("div", { class: "log-section log-alert-section" });
  const wrap = el("div", { class: "table-wrap" });
  wrap.append(alertTable(entry, alertFmt));
  bottom.append(el("div", { class: "log-section-label" }, "Alert"), wrap);

  const article = el("article", { class: `log-entry log-entry-${entry.action}` });
  article.append(top, bottom);
  return article;
}

async function load() {
  const status = document.getElementById("status");
  const body = document.getElementById("log");
  status.classList.remove("error");
  status.textContent = "Loading...";
  try {
    const res = await fetch(new URL("/api/alerts/log", window.location.origin), { credentials: "same-origin" });
    if (res.status === 401) {
      window.location.href = "/login";
      return;
    }
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    const fmt = new Intl.DateTimeFormat(undefined, {
      dateStyle: "medium", timeStyle: "medium", timeZone: data.timezone,
    });
    if (!data.actions.length) {
      body.replaceChildren(el("p", { class: "empty" }, "No alerts have been closed yet"));
    } else {
      // The same time format as the dashboard's alert tables.
      const alertFmt = new Intl.DateTimeFormat(undefined, {
        timeZone: data.timezone, year: "numeric", month: "short", day: "numeric",
        hour: "2-digit", minute: "2-digit", second: "2-digit",
      });
      body.replaceChildren(...data.actions.map((entry) => card(entry, fmt, alertFmt)));
    }
    const shown = data.actions.length >= data.limit ? ` Showing the newest ${data.limit}.` : "";
    status.textContent = `${data.actions.length} ${data.actions.length === 1 ? "entry" : "entries"}, `
      + `times in ${data.timezone}.${shown}`;
  } catch (err) {
    status.classList.add("error");
    status.textContent = `Could not load the alert log: ${err.message}`;
  }
}

document.getElementById("refresh").addEventListener("click", load);
load();
