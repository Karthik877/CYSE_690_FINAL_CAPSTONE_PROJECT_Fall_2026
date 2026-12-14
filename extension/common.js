// Pure helpers shared by the content script and the Node tests (tests/extension/common.test.js).
// No DOM or chrome.* calls here, so the pairing logic can be tested without a browser.

(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.PromptCommon = factory();
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  const SETTLE_MS = 4000; // response unchanged this long, with no stop button, counts as finished
  const MAX_WAIT_MS = 5 * 60 * 1000; // give up waiting for the stop button after this
  const DROP_MISSING_MS = 30 * 1000; // a pending exchange that left the page (edited, deleted) is dropped

  function normalizeText(text) {
    return String(text ?? "")
      .replace(/ /g, " ")
      .replace(/[ \t]+\n/g, "\n")
      .replace(/\n{3,}/g, "\n\n")
      .trim();
  }

  // A message shown twice on the page ("X" then "X" again) becomes one copy. Only an exact
  // repeat split by whitespace in the middle counts, so ordinary text is left alone.
  function collapseRepeat(text) {
    const gaps = /\s+/g;
    let m;
    while ((m = gaps.exec(text))) {
      const start = m.index;
      const end = start + m[0].length;
      if (start * 2 + (end - start) > text.length) break;
      if (start * 2 + (end - start) === text.length && text.slice(0, start) === text.slice(end)) {
        return text.slice(0, start);
      }
    }
    return text;
  }

  // What the person typed, without text the site adds around it. `labels` are the page's
  // screen-reader-only labels inside the message (for example "You said"). Gemini also puts
  // "You said" and a second copy of the message in its user turns, so a leading "You said" is
  // dropped when what follows is that repeat; a prompt that really starts with "You said" stays.
  function cleanUserText(text, labels = []) {
    let t = normalizeText(text);
    for (const label of labels) {
      const l = normalizeText(label);
      if (l && t.startsWith(l)) t = t.slice(l.length).replace(/^[:\s]+/, "");
    }
    const prefix = t.match(/^You said:?\s+/);
    if (prefix) {
      const rest = t.slice(prefix[0].length);
      if (collapseRepeat(rest) !== rest) t = rest;
    }
    return collapseRepeat(t);
  }

  // FNV-1a, 32 bit. Only used to tell turns apart on the page, not for security.
  function hashText(text) {
    let h = 0x811c9dc5;
    for (let i = 0; i < text.length; i++) {
      h ^= text.charCodeAt(i);
      h = Math.imul(h, 0x01000193) >>> 0;
    }
    return h.toString(16).padStart(8, "0");
  }

  // turns: [{role: "user" | "assistant", text}] in page order.
  // Returns one exchange per user turn, with the assistant text that follows it.
  function pairTurns(turns) {
    const pairs = [];
    for (const turn of turns) {
      const text = normalizeText(turn.text);
      if (turn.role === "user") {
        if (text) pairs.push({ prompt: text, response: "" });
      } else if (pairs.length && text) {
        const last = pairs[pairs.length - 1];
        last.response = last.response ? `${last.response}\n\n${text}` : text;
      }
    }
    return pairs.map((p, i) => ({ ...p, key: `${i}:${hashText(p.prompt)}` }));
  }

  // Keep scheme, host, and path; drop query strings and fragments, which can carry tokens.
  function sanitizeUrl(href) {
    try {
      const u = new URL(href);
      return `${u.protocol}//${u.host}${u.pathname}`;
    } catch {
      return "";
    }
  }

  function buildRecord({ user, site, href, pair, now }) {
    return {
      user,
      site,
      captured_at: new Date(now).toISOString(),
      page_url: sanitizeUrl(href),
      prompt: pair.prompt,
      response: pair.response,
    };
  }

  // Decides when an exchange is finished and new.
  //
  // Only the last exchange on the page can be new, and only if it is first seen
  // unfinished (no response yet, or the stop button showing) and then seen
  // generating (stop button or streaming text). Conversations that load
  // already complete, such as history from before opt-in or an old chat
  // opened from the sidebar, are recorded as known and never sent.
  class PairTracker {
    constructor({ settleMs = SETTLE_MS, maxWaitMs = MAX_WAIT_MS, dropMissingMs = DROP_MISSING_MS } = {}) {
      this.settleMs = settleMs;
      this.maxWaitMs = maxWaitMs;
      this.dropMissingMs = dropMissingMs;
      this.known = new Set();
      this.pending = new Map();
    }

    // Returns the exchanges that just finished, ready to send.
    update(pairs, busy, now) {
      const done = [];
      const present = new Set();
      pairs.forEach((pair, i) => {
        present.add(pair.key);
        if (this.known.has(pair.key)) return;
        const isLast = i === pairs.length - 1;
        let entry = this.pending.get(pair.key);
        if (!entry) {
          // A new prompt is always the last exchange on the page.
          const unfinished = isLast && (!pair.response || busy);
          if (!unfinished) {
            this.known.add(pair.key);
            return;
          }
          entry = { response: pair.response, firstSeen: now, lastChange: now, lastSeen: now, changes: 0, sawBusy: false };
          this.pending.set(pair.key, entry);
        }
        entry.lastSeen = now;
        if (busy && isLast) entry.sawBusy = true;
        if (pair.response !== entry.response) {
          entry.response = pair.response;
          entry.lastChange = now;
          entry.changes += 1;
        }
        // History that renders the prompt a moment before its answer shows neither a stop button nor
        // streaming text, so it is never mistaken for a live exchange.
        const live = entry.sawBusy || entry.changes >= 2;
        const settled = pair.response && !(busy && isLast) && now - entry.lastChange >= this.settleMs;
        const timedOut = pair.response && now - entry.firstSeen >= this.maxWaitMs;
        if ((settled || timedOut) && !live) {
          this.pending.delete(pair.key);
          this.known.add(pair.key);
        } else if (settled || timedOut) {
          this.pending.delete(pair.key);
          this.known.add(pair.key);
          done.push({ prompt: pair.prompt, response: pair.response });
        }
      });
      for (const [key, entry] of this.pending) {
        if (!present.has(key) && now - entry.lastSeen >= this.dropMissingMs) this.pending.delete(key);
      }
      return done;
    }
  }

  return { normalizeText, cleanUserText, hashText, pairTurns, sanitizeUrl, buildRecord, PairTracker, SETTLE_MS };
});
