// How to read each chat site's page. These selectors follow the sites' current markup
// and will need updating when a site redesigns; see README.md.

(function (root) {
  "use strict";

  // Elements matching the selector, minus any nested inside another match.
  function outermost(selector) {
    const nodes = Array.from(document.querySelectorAll(selector));
    return nodes.filter((n) => !nodes.some((other) => other !== n && other.contains(n)));
  }

  function text(node) {
    return node ? node.innerText || node.textContent || "" : "";
  }

  // Screen-reader-only labels such as "You said", which innerText includes.
  const SCREEN_READER_ONLY = ".sr-only, .visually-hidden, .cdk-visually-hidden, [class*='visually-hidden']";

  // The prompt as typed: without screen-reader labels and without a second copy of the message.
  function userText(node, body = node) {
    const labels = Array.from(node.querySelectorAll(SCREEN_READER_ONLY), (l) => l.textContent || "");
    return root.PromptCommon.cleanUserText(text(body), labels);
  }

  const ADAPTERS = [
    {
      site: "chatgpt",
      hosts: ["chatgpt.com", "chat.openai.com"],
      readTurns() {
        return outermost("[data-message-author-role]").map((n) => {
          const user = n.getAttribute("data-message-author-role") === "user";
          return { role: user ? "user" : "assistant", text: user ? userText(n) : text(n) };
        });
      },
      isBusy() {
        return Boolean(document.querySelector('[data-testid="stop-button"], button[aria-label^="Stop"]'));
      },
    },
    {
      site: "claude",
      hosts: ["claude.ai"],
      readTurns() {
        return outermost('[data-testid="user-message"], .font-claude-response, .font-claude-message').map((n) => {
          const user = n.matches('[data-testid="user-message"]');
          return { role: user ? "user" : "assistant", text: user ? userText(n) : text(n) };
        });
      },
      isBusy() {
        return Boolean(document.querySelector('[data-is-streaming="true"], button[aria-label^="Stop"]'));
      },
    },
    {
      site: "gemini",
      hosts: ["gemini.google.com"],
      readTurns() {
        return outermost("user-query, model-response").map((n) => {
          const user = n.tagName.toLowerCase() === "user-query";
          const body = user ? n.querySelector(".query-text") : n.querySelector("message-content");
          return { role: user ? "user" : "assistant", text: user ? userText(n, body || n) : text(body || n) };
        });
      },
      isBusy() {
        return Boolean(document.querySelector('button[aria-label^="Stop"]'));
      },
    },
  ];

  root.PromptAdapters = {
    forHost(host) {
      return ADAPTERS.find((a) => a.hosts.includes(host)) || null;
    },
  };
})(self);
