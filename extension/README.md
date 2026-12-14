# LLM Prompt Monitor (opt-in browser extension)

A Chrome and Edge extension (Manifest V3) that employees can choose to install and turn on. Once they opt in, it reads each new prompt they send on ChatGPT, Claude, or Gemini, waits for the reply to finish, and sends the full prompt and reply to the dashboard (`POST /api/prompts`). The dashboard checks both for sensitive content (keys, passwords, personal data, internal addresses, source code, confidentiality markers, large pastes), checks prompts for requests to get around monitoring and for jailbreak phrasing, and shows the results to the SOC in the "Opt-in prompt monitoring" card.

This is the "Prompt Analysis" improvement from the project plan, done in the browser instead of a company LLM gateway. It sees what the network sensor can't: what was actually typed and returned, even over a VPN or encrypted DNS. It only covers people who opt in, on these three sites, in a browser with the extension, so it complements the sensor rather than replacing it.

## What it captures and when

- Nothing until the user opts in from the popup by entering their name, the dashboard address, and the enrollment token, and ticking the consent box. The popup lists what is captured, where it goes, how long it is kept, and how to stop.
- Only exchanges started after opt-in. Conversations already on screen, and old chats reopened from the sidebar, are recorded as history and never sent. An exchange counts as new only if it is the last one on the page, first appears without a finished reply, and is then seen generating (the site's stop button, or the reply text growing).
- An exchange is sent once the reply has stopped changing for 4 seconds and the stop button is gone, or after 5 minutes at most.
- Each record has the user's name (from the popup, never from the page), the site, the time, the page address without its query string or fragment, and the prompt and reply text. No cookies, account details, or files. The dashboard adds the IP address the upload came from, which is how exchanges are shown beside network alerts.
- Pause stops capture; "Stop capturing and opt out" also deletes the name, token, and any unsent exchanges from the browser. Exchanges already sent stay on the dashboard until the retention period ends; an admin can delete a user's exchanges sooner with `DELETE /api/prompts?user=...`.

## Install for testing (unpacked)

1. On the dashboard server, set `DASHBOARD_PROMPT_TOKEN` (see `dashboard/README.md`) and restart it.
2. In Chrome open `chrome://extensions`, or in Edge `edge://extensions`. Turn on Developer mode.
3. Click "Load unpacked" and choose this `extension/` folder.
4. Click the extension's icon, read the notice, and fill in your name, the dashboard address (for a local test, `http://127.0.0.1:8000`), and the enrollment token. The browser asks once for permission to reach that address.
5. The badge shows `ON` while capturing and `II` while paused. Send a prompt on one of the sites; it appears on the dashboard a few seconds after the reply finishes (choose "All exchanges" in the card's filter to see ones with no findings).

For a company rollout, Chrome and Edge can push the extension to managed browsers through group policy, but turning it on stays the user's choice.

The organization's rules live on the dashboard, under Settings, Prompt monitoring: capture can be paused, sites ignored, storage limited to findings without the text, the retention period changed, and each group of checks turned off or given a different severity. When capture is paused or a site is ignored, the dashboard accepts and discards what the extension sends, so nothing queues in the browser; the extension itself doesn't change. The retention period shown at opt-in comes from the dashboard's setting at that moment.

## Files

| File | Purpose |
|---|---|
| `manifest.json` | Sites the content scripts run on; the dashboard's address is an optional permission requested at opt-in |
| `common.js` | Pure logic: pairing turns into exchanges, deciding when an exchange is new and finished (`PairTracker`), and building records. Tested with `node --test tests/extension/` |
| `adapters.js` | How to find prompts, replies, and the stop button on each site |
| `content.js` | Reads the page every half second while capture is on and hands finished exchanges to the background worker |
| `background.js` | Queues exchanges in browser storage (up to 200), sends them in batches of up to 50, and retries every minute if the dashboard is unreachable |
| `popup.html`, `popup.js`, `popup.css` | Consent and opt-in, status, pause, and opt-out |

## Limitations

- The site readers in `adapters.js` depend on each site's page structure, which changes without notice. They were written against the sites' markup as of October 2026 and have not yet been tested against the live sites; when a site redesigns, capture for it stops silently until the selectors are updated. Text is read as displayed, so formatting can differ slightly from what was typed. Screen-reader-only labels (such as Gemini's "You said") are removed from prompts, and a prompt the page shows twice is kept once.
- A reply that finishes within half a second, with no stop button seen, is treated as history and not sent.
- With the shared enrollment token, every enrolled browser holds the same secret, so someone who has it could submit exchanges under any name. An admin can instead give each employee their own token (Settings, Prompt monitoring, Employee tokens): exchanges sent with it are stored under the name the admin registered, and the popup shows that name after opt-in. Once the first employee token exists, the shared token stops working. A personal token is still only as private as the browser it sits in: anyone with access to that browser profile can send exchanges as that person.
- A user can avoid capture by not opting in, pausing, using another browser or a private window without the extension, or using a different LLM site or app. It is a consent-based tool, not an enforcement control.
