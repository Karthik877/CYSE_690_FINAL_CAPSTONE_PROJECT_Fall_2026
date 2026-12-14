// Runs on ChatGPT, Claude, and Gemini. Does nothing until the user has opted in from the popup.

(function () {
  "use strict";

  const POLL_MS = 500;
  const adapter = PromptAdapters.forHost(location.hostname);
  if (!adapter) return;

  const tracker = new PromptCommon.PairTracker();
  let user = null;
  let active = false;
  let timer = null;

  function poll() {
    let pairs, busy;
    try {
      pairs = PromptCommon.pairTurns(adapter.readTurns());
      busy = adapter.isBusy();
    } catch {
      return; // the page is mid-render; try again next tick
    }
    const now = Date.now();
    for (const pair of tracker.update(pairs, busy, now)) {
      const record = PromptCommon.buildRecord({ user, site: adapter.site, href: location.href, pair, now });
      chrome.runtime.sendMessage({ type: "capture", record }).catch(() => {});
    }
  }

  function apply(settings, paused) {
    user = settings ? settings.user : null;
    const shouldRun = Boolean(settings) && !paused;
    if (shouldRun && !active) {
      // Read the page once before capturing, so what is already on screen counts as history.
      tracker.update(PromptCommon.pairTurns(adapter.readTurns()), adapter.isBusy(), Date.now());
      timer = setInterval(poll, POLL_MS);
    } else if (!shouldRun && active) {
      clearInterval(timer);
    }
    active = shouldRun;
  }

  chrome.storage.local.get(["settings", "paused"]).then((s) => apply(s.settings, s.paused));
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area !== "local" || !("settings" in changes || "paused" in changes)) return;
    chrome.storage.local.get(["settings", "paused"]).then((s) => apply(s.settings, s.paused));
  });
})();
