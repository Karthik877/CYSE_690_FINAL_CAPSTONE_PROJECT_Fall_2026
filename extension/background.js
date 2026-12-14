// Queues captured exchanges and sends them to the dashboard. The queue lives in
// storage.local so nothing is lost when Chrome or Edge stops the service worker.

"use strict";

const QUEUE_LIMIT = 200; // oldest exchanges are dropped past this, so an unreachable dashboard can't fill the disk
const BATCH_SIZE = 50; // matches PROMPT_BATCH_LIMIT in dashboard/app.py
const RETRY_ALARM = "flush";

let flushing = false;
let queueChain = Promise.resolve();

// storage.local has no transactions, so every change to the queue runs one at a time.
function withQueue(fn) {
  const run = queueChain.then(async () => {
    const { queue = [] } = await chrome.storage.local.get("queue");
    const next = await fn(queue);
    if (next) await chrome.storage.local.set({ queue: next });
  });
  queueChain = run.catch(() => {});
  return run;
}

async function updateBadge() {
  const { settings, paused } = await chrome.storage.local.get(["settings", "paused"]);
  const text = !settings ? "" : paused ? "II" : "ON";
  await chrome.action.setBadgeText({ text });
  await chrome.action.setBadgeBackgroundColor({ color: paused ? "#8a938e" : "#005239" });
}

async function enqueue(record) {
  const { settings, paused } = await chrome.storage.local.get(["settings", "paused"]);
  if (!settings || paused) return; // opt-out or pause wins over anything a page sends
  // The popup's name, not anything from the page, says whose exchange this is.
  await withQueue((queue) => [...queue, { ...record, user: settings.user }].slice(-QUEUE_LIMIT));
  await flush();
}

async function setStatus(fields) {
  const { status = {} } = await chrome.storage.local.get("status");
  await chrome.storage.local.set({ status: { ...status, ...fields } });
}

async function flush() {
  if (flushing) return;
  flushing = true;
  try {
    for (;;) {
      const { settings, queue = [] } = await chrome.storage.local.get(["settings", "queue"]);
      if (!settings || !queue.length) return;
      const batch = queue.slice(0, BATCH_SIZE);
      let res;
      try {
        res = await fetch(new URL("/api/prompts", settings.dashboardUrl), {
          method: "POST",
          headers: { "Content-Type": "application/json", Authorization: `Bearer ${settings.token}` },
          body: JSON.stringify({ records: batch }),
        });
      } catch (err) {
        await setStatus({ lastError: `Dashboard unreachable: ${err.message}`, lastErrorAt: Date.now() });
        return;
      }
      if (res.status === 400) {
        // The dashboard rejected the data itself; retrying won't help.
        const body = await res.json().catch(() => ({}));
        await setStatus({ lastError: `Dashboard rejected ${batch.length} exchanges: ${body.error || "bad request"}`, lastErrorAt: Date.now() });
      } else if (!res.ok) {
        const reason = res.status === 401 ? "the enrollment token was not accepted" : `HTTP ${res.status}`;
        await setStatus({ lastError: `Upload failed: ${reason}`, lastErrorAt: Date.now() });
        return;
      } else {
        const { sent = 0 } = (await chrome.storage.local.get("status")).status || {};
        await setStatus({ sent: sent + batch.length, lastSentAt: Date.now(), lastError: null });
      }
      // Drop what was just handled; new captures may have been queued meanwhile.
      await withQueue((queue) => queue.slice(batch.length));
    }
  } finally {
    flushing = false;
  }
}

chrome.runtime.onMessage.addListener((message, sender) => {
  // Only this extension's own content scripts on the supported sites may queue exchanges.
  if (message?.type !== "capture" || sender.id !== chrome.runtime.id || !sender.tab) return;
  enqueue(message.record);
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === RETRY_ALARM) flush();
});

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && ("settings" in changes || "paused" in changes)) updateBadge();
});

chrome.runtime.onInstalled.addListener(() => {
  chrome.alarms.create(RETRY_ALARM, { periodInMinutes: 1 });
  updateBadge();
});

chrome.runtime.onStartup.addListener(() => {
  chrome.alarms.create(RETRY_ALARM, { periodInMinutes: 1 });
  updateBadge();
});
