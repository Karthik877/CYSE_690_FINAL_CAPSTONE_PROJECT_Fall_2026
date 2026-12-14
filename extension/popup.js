"use strict";

const $ = (id) => document.getElementById(id);

function showMessage(text) {
  $("message").textContent = text || "";
}

// HTTPS only, except a dashboard on this same machine for testing.
function dashboardOrigin(value) {
  let url;
  try {
    url = new URL(value.trim());
  } catch {
    throw new Error("Enter the full dashboard address, starting with https://");
  }
  const local = ["localhost", "127.0.0.1"].includes(url.hostname);
  if (url.protocol !== "https:" && !(local && url.protocol === "http:")) {
    throw new Error("The dashboard address must use https://");
  }
  return url.origin;
}

async function render() {
  const { settings, paused, queue = [], status = {} } = await chrome.storage.local.get(["settings", "paused", "queue", "status"]);
  $("enroll").hidden = Boolean(settings);
  $("enrolled").hidden = !settings;
  if (!settings) return;
  $("state").textContent = paused
    ? "Paused. Nothing is being captured."
    : "On. New ChatGPT, Claude, and Gemini exchanges are sent to the dashboard.";
  $("who").textContent = settings.user;
  $("where").textContent = settings.dashboardUrl;
  $("sent").textContent = `${status.sent || 0} exchanges${status.lastSentAt ? `, last ${new Date(status.lastSentAt).toLocaleString()}` : ""}`;
  $("queued").textContent = String(queue.length);
  $("kept").textContent = `${settings.retentionDays} days`;
  $("last-error").hidden = !status.lastError;
  $("last-error").textContent = status.lastError || "";
  $("pause").textContent = paused ? "Resume capturing" : "Pause capturing";
}

async function enroll(evt) {
  evt.preventDefault();
  showMessage("");
  const user = $("user").value.trim();
  const token = $("token").value.trim();
  let origin;
  try {
    origin = dashboardOrigin($("dashboard").value);
  } catch (err) {
    showMessage(err.message);
    return;
  }
  // Ask for access to this one dashboard only; the browser shows its own prompt.
  const granted = await chrome.permissions.request({ origins: [`${origin}/*`] });
  if (!granted) {
    showMessage("The extension needs permission to reach the dashboard to send exchanges.");
    return;
  }
  try {
    const res = await fetch(new URL("/api/prompts/check", origin), { headers: { Authorization: `Bearer ${token}` } });
    if (res.status === 401) throw new Error("The enrollment token was not accepted.");
    if (res.status === 503) throw new Error("Prompt capture is not enabled on this dashboard.");
    if (!res.ok) throw new Error(`The dashboard answered HTTP ${res.status}.`);
    const info = await res.json();
    await chrome.storage.local.set({
      // With a personal token the dashboard stores exchanges under the name registered to it, so show that one.
      settings: { user: info.user || user, dashboardUrl: origin, token, enrolledAt: new Date().toISOString(),
        retentionDays: info.retention_days },
      paused: false,
      queue: [],
      status: {},
    });
  } catch (err) {
    showMessage(err.message.startsWith("Failed to fetch") ? "Could not reach the dashboard at that address." : err.message);
    return;
  }
  $("token").value = "";
  render();
}

async function togglePause() {
  const { paused } = await chrome.storage.local.get("paused");
  await chrome.storage.local.set({ paused: !paused });
  render();
}

async function optOut() {
  const button = $("stop");
  // Click twice: the first click explains what happens.
  if (!button.dataset.confirm) {
    button.dataset.confirm = "1";
    button.textContent = "Click again to opt out";
    showMessage("This removes your name, the token, and any unsent exchanges from this browser.");
    return;
  }
  delete button.dataset.confirm;
  button.textContent = "Stop capturing and opt out";
  const { settings } = await chrome.storage.local.get("settings");
  await chrome.storage.local.remove(["settings", "paused", "queue", "status"]);
  if (settings) await chrome.permissions.remove({ origins: [`${settings.dashboardUrl}/*`] }).catch(() => {});
  showMessage("Opted out. Exchanges already sent stay on the dashboard until they expire; ask the security team to delete them sooner.");
  render();
}

$("enroll-form").addEventListener("submit", enroll);
$("pause").addEventListener("click", togglePause);
$("stop").addEventListener("click", optOut);
chrome.storage.onChanged.addListener(render);
render();
