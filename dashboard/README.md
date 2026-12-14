# LLM Usage Dashboard

A web dashboard for the sensor and behavior analytics model. Sensors push detected LLM API call events and flow records (bytes up and down) to it; it stores them and, on request, scores them with the uploaded per-user baselines and provider policy, showing:

- summary tiles (events, source IPs, providers, high-risk sources, real-time alerts, possible AI agents)
- which baseline and policy are loaded
- high severity alerts: the real-time alerts rated HIGH under Settings, Severity (for example, use of a blocked provider), in their own card at the top, with the same Prompts and Triage buttons; the summary sends them as `high_alerts`, separately from the newest-200 alert list, so older HIGH alerts aren't cut off
- real-time alerts, produced by replaying stored events and flows through `RealtimeScorer`, timed as a live sensor would have raised them
- calls by hour of day, split into working hours and after hours
- calls by provider
- a risk ranking with one row per source IP per local day, with severity, bytes up and down, whether the source was scored against its own baseline or fixed thresholds, signals, and reasons
- experimental agent detection: sources whose connection timing or script use looks automated, per source IP per local day (see [Agent detection](#agent-detection-experimental))
- the 100 most recent events, including whether each was an API call or a web chat site visit
- prompts and replies from employees who opted in with the browser extension (`extension/`), with the sensitive content found in them
- a Settings panel for the retention period, provider policy, severity, upload limits, baselines (built from stored data, by hand or on a schedule), prompt monitoring, and the LLMs used for triage

It is deployed on-premises: the app runs on an internal server behind the company firewall, next to the sensors, so monitoring data (internal IP addresses and who uses which AI tools) never leaves the internal network. It is a Flask app served by [Waitress](https://docs.pylonsproject.org/projects/waitress/), with data in a single SQLite file.

```
 sensors ──POST /api/events──┐
                             ▼
 SOC analysts ──HTTPS──▶ nginx (TLS, port 443) ──▶ dashboard.serve (127.0.0.1:8080) ──▶ SQLite
                └──────────── internal network only, behind the company firewall ─────────────┘
```

## Configuration

All settings come from environment variables. Since the page exposes internal IP addresses, the app refuses to start unless all three secrets are set to real values: none may be a placeholder such as `change-me`, the password must be at least 16 characters, the tokens at least 24, and the two tokens must differ.

| Variable | Required | Default | Purpose |
|---|---|---|---|
| `DASHBOARD_PASSWORD` | yes | | Password for viewing the dashboard, entered on its login page |
| `DASHBOARD_INGEST_TOKEN` | yes | | Shared bearer token sensors use to upload events until per-sensor tokens are added under Settings, Sensors (see [Sensor tokens](#sensor-tokens)); after that it no longer uploads. It can only add data |
| `DASHBOARD_ADMIN_TOKEN` | yes | | Bearer token for uploading or deleting baselines and the provider policy. Keep it off sensor machines: anyone holding it can change what gets flagged |
| `DASHBOARD_USER` | no | `soc` | Username for viewing the dashboard |
| `DASHBOARD_DB` | no | `dashboard.db` | SQLite database path |
| `DASHBOARD_TIMEZONE` | no | `America/New_York` | Timezone for working hours and day boundaries |
| `DASHBOARD_MAX_UPLOAD_MB` | no | `50` | Largest accepted upload; bigger captures should be converted to JSONL by the sensor first |
| `DASHBOARD_BEHIND_PROXY` | no | | Set to `1` when nginx or IIS terminates HTTPS in front of the app, so it trusts the proxy's forwarded headers and marks the session cookie Secure |
| `DASHBOARD_PROMPT_TOKEN` | no | (off) | Enrollment token for the opt-in browser extension. Prompt capture is off until it is set. At least 24 characters and different from the other two tokens |
| `DASHBOARD_PROMPT_RETENTION_DAYS` | no | `30` | Days captured prompts are kept, until an admin saves a period under Settings, Prompt monitoring |
| `DASHBOARD_SESSION_HOURS` | no | `12` | How long a sign-in lasts. Activity doesn't extend it |
| `DASHBOARD_RETENTION_DAYS` | no | `90` | Retention period until an admin saves one under Settings. `0` keeps everything |

Generate each secret separately with `python -c "import secrets; print(secrets.token_urlsafe(32))"`. Never commit them.

## Run locally

```bash
pip install -r dashboard/requirements.txt
export DASHBOARD_PASSWORD=... DASHBOARD_INGEST_TOKEN=... DASHBOARD_ADMIN_TOKEN=...
python -m dashboard.serve --port 8000
```

PowerShell: set the variables with `$env:DASHBOARD_PASSWORD = "..."`, `$env:DASHBOARD_INGEST_TOKEN = "..."`, and `$env:DASHBOARD_ADMIN_TOKEN = "..."`, then run the same `python -m dashboard.serve` command.

Open http://127.0.0.1:8000 and sign in on the login page as `soc` with the password. `python -m dashboard.serve --help` lists the options (`--host`, `--port`, `--threads`). It listens on `127.0.0.1` by default, so other machines can't reach it unless you pass `--host 0.0.0.0`; on a real server, keep the default and put a reverse proxy in front instead.

## Signing in

The dashboard has its own login page at `/login`. A successful sign-in sets a session cookie that is signed, `HttpOnly`, and `SameSite=Strict`, and that expires `DASHBOARD_SESSION_HOURS` after sign-in whether or not the page is in use. The signing key is derived from `DASHBOARD_ADMIN_TOKEN` and `DASHBOARD_PASSWORD`, so sessions survive a restart, and changing either one signs everyone out. After 10 failed sign-ins from one IP address within 15 minutes, that address is refused until the window passes. The Sign out button ends the session.

Scripts can still send the username and password with HTTP Basic auth (`curl -u soc:...`). The app never sends a Basic challenge, so browsers show the login page instead of their own popup. Wrong Basic credentials count toward the same limit as the login page, so Basic auth can't be used to guess the password instead: once an address reaches 10 failures in 15 minutes, both the login page and Basic auth from it get `429 Too Many Requests`, even with the right password, until the window passes (threat model S2).

## Deploy on-premises (Linux server)

Sample files are in [`deploy/`](../deploy): a systemd unit, an nginx config, and an environment file template. The steps below assume Ubuntu or Debian; other distributions differ only in package names.

**Server.** Any internal VM the sensors can reach. 2 CPUs and 4 GB of memory is plenty at class or small-company scale.

**1. Install the app** under a dedicated account with no login shell:

```bash
sudo apt install python3 python3-venv nginx git
sudo useradd --system --home /opt/llm-dashboard --shell /usr/sbin/nologin llmdash
sudo git clone https://gitlab.orc.gmu.edu/cyse690-claude-cult/capstone-project.git /opt/llm-dashboard
sudo python3 -m venv /opt/llm-dashboard/.venv
sudo /opt/llm-dashboard/.venv/bin/pip install -r /opt/llm-dashboard/dashboard/requirements.txt
sudo install -d -o llmdash -g llmdash -m 750 /var/lib/llm-dashboard
```

**2. Configure.** Copy `deploy/dashboard.env.example` to `/etc/llm-dashboard/dashboard.env`, fill in the three secrets, and restrict it so only root and the service can read it. The service won't start until the placeholders are replaced:

```bash
sudo install -d -m 750 /etc/llm-dashboard
sudo cp /opt/llm-dashboard/deploy/dashboard.env.example /etc/llm-dashboard/dashboard.env
sudo chown root:llmdash /etc/llm-dashboard/dashboard.env && sudo chmod 640 /etc/llm-dashboard/dashboard.env
sudo nano /etc/llm-dashboard/dashboard.env
```

**3. Run it as a service**, so it starts on boot and restarts after a crash:

```bash
sudo cp /opt/llm-dashboard/deploy/llm-dashboard.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now llm-dashboard
systemctl status llm-dashboard            # logs: journalctl -u llm-dashboard
```

**4. Put HTTPS in front with nginx.** The dashboard uses a password, and without HTTPS it crosses the network readable, even internally. Get a certificate for the server's internal name (e.g. `llm-monitor.corp.example.com`) from the company's internal certificate authority, then:

```bash
sudo cp /opt/llm-dashboard/deploy/nginx.conf /etc/nginx/sites-available/llm-dashboard
sudo nano /etc/nginx/sites-available/llm-dashboard       # server name and certificate paths
sudo ln -s /etc/nginx/sites-available/llm-dashboard /etc/nginx/sites-enabled/
sudo nginx -t && sudo systemctl reload nginx
```

**5. Restrict the network.** The app itself listens only on `127.0.0.1:8080`, so only nginx can reach it. On the host and network firewalls, allow port 443 from the internal network only, and nothing from the internet. `deploy/nginx.conf` accepts uploads to `/api/events` only from the sensor subnet and limits each address to 30 uploads a minute (bursts of 20 more pass); replace its example subnet, `10.20.0.0/16`, with your sensors' addresses before installing, or every upload is refused with 403. Add the address of any workstation that uploads test data. Without that rule, anyone who copies the ingest token can upload from anywhere on the network (threat model S1).

**6. Point the sensors at it.** Sensors upload to `https://llm-monitor.corp.example.com/api/events` as described below.

**7. Back up the database.** Everything is in `/var/lib/llm-dashboard/dashboard.db`. Copy it nightly with SQLite's online backup, which is safe while the dashboard is running:

```bash
sqlite3 /var/lib/llm-dashboard/dashboard.db ".backup '/backups/llm-dashboard-$(date +%F).db'"
```

**Updating.** `cd /opt/llm-dashboard && sudo git pull && sudo .venv/bin/pip install -r dashboard/requirements.txt && sudo systemctl restart llm-dashboard`.

### Windows Server

The same app runs on Windows: install Python, create a virtual environment, install `dashboard/requirements.txt`, and set the environment variables system-wide or for a service account. Run `python -m dashboard.serve` as a Windows service with a service wrapper such as [NSSM](https://nssm.cc/), and use IIS with URL Rewrite and Application Request Routing as the HTTPS reverse proxy in place of nginx, with `DASHBOARD_BEHIND_PROXY=1`.

### Next steps for a production deployment

- **Company sign-on.** Replace the shared viewer password with the company's identity provider (Microsoft Entra ID, Okta) so each analyst logs in individually and access is logged. This is usually added at the reverse proxy (for example with oauth2-proxy) rather than in the app.
- **Scale.** See the limitations below; at enterprise volume, events should be scored once as they arrive and stored in PostgreSQL.

## Sending events

`POST /api/events` with the ingest token. It accepts the sensor's JSONL output or a raw pcap. Re-sending the same events or flows is safe; duplicates are ignored. Events and flow records (`"record": "flow"`) are stored. Alert lines that live capture writes (`"record": "alert"`) are counted in `alerts_skipped` and not stored, since the dashboard computes its own alerts from the stored events with its current baseline and policy. Events from older sensor output without a `usage_type` field are stored as `api`, and without `client_fingerprint` and `client_type` as unfingerprinted. Records already older than the retention period are dropped on arrival and counted in `expired`.

Each record is checked before anything is stored, and one bad record refuses the whole upload with `400` and its line number, so forged or corrupted records can't slip in among good ones (threat model S1). A record must have valid source and destination IP addresses, a port from 0 to 65535, a provider the sensor knows (`sensor/providers.py`), `api` or `web` usage, a detection method the sensor writes (`tls_sni`, `quic_sni`, `dns_query`), non-negative byte and packet counts, a flow that doesn't end before it starts, a client type of `browser`, `script`, `unknown`, or none, a fingerprint in JA4 format if any, and no timestamp more than 5 minutes in the future. These checks stop records the sensor could never have written; they can't stop well-formed fake ones from someone holding the ingest token, which is what the sensor-subnet rule in `deploy/nginx.conf` is for.

### Sensor tokens

With only the shared `DASHBOARD_INGEST_TOKEN`, anyone who copies it off any sensor can upload well-formed events naming any machine in the company (threat model S1). Instead, give each sensor its own token under Settings, Sensors, with the networks it watches (for example `10.20.0.0/16`). The dashboard generates the token, shows it once, and keeps only its SHA-256 hash, so a lost token is replaced by removing the sensor and adding it again.

- An upload with a sensor's token is refused with `400` if any event or flow comes from a source IP outside that sensor's networks, and nothing in it is stored. A stolen token can only speak for the machines that sensor already sees.
- As soon as the first sensor is added, the shared token stops uploading (`401`, with a message saying so). Add every sensor at once, then switch each to its own token; one still on the shared token has its uploads refused until it's switched. Removing the last sensor turns the shared token back on.
- The tab lists each sensor's networks, the last four characters of its token, its last upload, and how many uploads and records it has sent.
- The same over the API, with the admin token: `GET /api/sensors`, `POST /api/sensors` with `{"name": "floor-2", "networks": ["10.20.0.0/16"]}` (the response holds the token, the only time it's returned), and `DELETE /api/sensors/<name>`.

Sensors send their token exactly as before, as `Authorization: Bearer <token>`; nothing changes on the sensor side.

## Settings and data retention

The Settings button in the header opens in a new browser tab (`/settings`, reused if already open) with every admin setting, split into tabs: General, Provider policy, Severity, Upload limits, Prompt monitoring, and LLM triage. The panel remembers the last tab opened in that browser. Anyone signed in can see the values; saving needs the admin token, typed once at the top of the panel and kept only until that tab is reloaded. Closing the Settings tab refreshes the dashboard tab that opened it.

General:

- **Data retention** (default 90 days, or `DASHBOARD_RETENTION_DAYS`): events and flow records older than this are deleted at startup, every hour while the dashboard runs, and immediately when the setting is saved. `0` keeps everything. The database is opened with SQLite's `secure_delete`, so deleted rows are overwritten in the file rather than left recoverable, and the write-ahead log is emptied after each cleanup. Backups made before a cleanup still hold the old records, so backups need their own retention period. Baselines and the provider policy aren't affected.

Severity: Low, Medium, or High for each kind of alert (blocked provider, unapproved provider, upload limit, usage increase, off hours, provider switching). The defaults reproduce the original scoring. The setting is both the severity a real-time alert of that kind gets and the points it adds to a source's daily risk score: High 70, Medium 40, Low 30, with 70 or more making a High day and 40 or more a Medium day. So two Low signals on one day make a Medium day. Changing a severity recalculates the page right away.

Risk points, in the same tab: "Points from" is Severity by default, which gives each signal the points above. Custom uses a points value set for each signal instead (0 to 100; defaults 70, 40, 70, 40, 30, and 30, in the order above). Custom points change only the daily risk score in the source risk ranking, with the same cutoffs (70 for High, 40 for Medium); real-time alerts keep the severity chosen for their signal, so the two settings don't override each other. A signal set to 0 points still raises real-time alerts but adds nothing to the daily score. The custom values are kept when switching back to Severity.

Upload limits: a daily cap, per source IP, on megabytes uploaded to browser chat sites and, separately, to LLM APIs, all providers combined. `0` (the default) means no cap. Going over raises an "Upload limit" alert as soon as the flow that crosses it arrives, and the `upload_limit` signal on that source's day, naming the providers and amounts. It applies to every source, with or without a baseline, and regardless of the provider policy, since a large upload to an approved provider can still be data leaving. Byte counts come from connection metadata and include TLS overhead, images, and attachments, so set the cap with headroom: in the simulated small company, the median source uploads 0.7 MB a day to chat sites and the busiest 5% of days reach about 20 MB.

Prompt monitoring: the organization's rules for the opt-in browser extension; see [Prompt monitoring policy](#prompt-monitoring-policy).

Also in the panel: **Provider policy** (see [Editing the provider policy](#editing-the-provider-policy)) and **LLM triage** (see [LLM triage](#llm-triage)).

Severity and upload limits are dashboard settings; the CLI's `--records` and `--pcap` scoring still uses the default severities and no upload limits.

Over the API: `GET /api/settings` (viewer) returns the values and their allowed ranges; `PUT /api/settings` with the admin token and a JSON body such as `{"retention_days": 30}` changes them.

**Adding a setting.** Settings are declared in `SETTINGS` in `dashboard/settings.py` with a label, help text, default, the tab it belongs on (`category`), and either a range and unit (`kind="int"`) or a list of `choices` (`kind="choice"`). The panel builds each tab's form from that list and saving validates against it, so a new setting needs an entry there and code that reads it with `DashboardSettings.get()`. A new tab also needs an entry in `CATEGORIES` and a tab and panel in `dashboard/static/index.html` with a `form.generic-settings` whose `data-category` matches.

```bash
# JSONL from the sensor (preferred: small)
python -m sensor.cli --pcap capture.pcap --output events.jsonl
curl -H "Authorization: Bearer $DASHBOARD_INGEST_TOKEN" \
     --data-binary @events.jsonl https://DASHBOARD_URL/api/events

# Or upload a pcap directly and let the server parse it (up to DASHBOARD_MAX_UPLOAD_MB)
curl -H "Authorization: Bearer $DASHBOARD_INGEST_TOKEN" \
     -H "Content-Type: application/vnd.tcpdump.pcap" \
     --data-binary @capture.pcap https://DASHBOARD_URL/api/events
```

PowerShell equivalent:

```powershell
Invoke-RestMethod -Method Post -Uri https://DASHBOARD_URL/api/events `
  -Headers @{ Authorization = "Bearer $env:DASHBOARD_INGEST_TOKEN" } `
  -ContentType "application/vnd.tcpdump.pcap" -InFile capture.pcap
```

## Closing alerts and the alert log

Each row in the high severity and real-time alert tables has a Status column with a Close button. Closing asks for a resolution and an optional note. The resolutions are True positive (real unauthorized or risky use), Benign (real activity, but allowed or harmless), and False positive (the detector was wrong). The dashboard records them with the signed-in account, the time, and the browser's IP address. Closed alerts are hidden from both tables; "Show closed alerts" on the real-time alerts card shows them again, marked with the resolution and account ("Benign, closed by soc") and a Reopen button, which takes an optional note. The high severity card's count says how many of its alerts are closed.

The "Alert log" button in the header opens `/alert-log` in its own tab: every close and reopen, newest first (up to 1,000), with the resolution, who, when, the note, the alert's time, source, signal, severity and reason, and the address it came from. Entries are never edited. They have their own retention period, "Alert log retention" under Settings, General: 0 (the default) keeps every entry as a complete audit trail, and any other value deletes entries older than that many days, checked at startup, hourly, and when settings are saved. It is separate from data retention, so the log can outlast the events behind its alerts.

Any signed-in viewer can close or reopen an alert; it is the SOC's daily work, not an admin setting. Alerts aren't stored, so a close is recorded against the alert's time, source IP, and signal, the same key the Triage button uses, and the server rescores the stored data to check the alert exists before recording anything. "Who" is the account signed in (the login session, or the HTTP Basic user for scripts), not a name anyone types. While the dashboard has one shared viewer account, every entry names that account (`soc` by default); individual accounts (threat model R1) would name each analyst, with no change to the log.

API: `POST /api/alerts/close` with `{"timestamp", "src_ip", "signal", "resolution", "note"}` (resolution `TRUE_POSITIVE`, `BENIGN`, or `FALSE_POSITIVE`; note optional, up to 500 characters) and `POST /api/alerts/reopen` with the same minus the resolution; `409` if the alert is already in that state, `404` if it isn't in the stored data. `GET /api/alerts/log` returns the log. Alerts in `/api/summary` carry `closed` (`at`, `by_name`, `note`, `resolution`) or `null`.

## Baselines and provider policy

Without a baseline, every source is scored with fixed organization-wide thresholds. Build baselines from the data already stored (below), or upload the same files the CLI's `--baseline` and `--policy` flags take, with the **admin token**. The ingest token is refused here, so a token copied from a sensor machine can't delete the policy or replace it with one that allows everything. Each upload replaces the previous one; `DELETE` on the same path removes it.

```bash
# Build baselines from saved sensor history (in the dashboard's timezone), then upload them
python -m sensor.cli --records history/*.jsonl --build-baseline baselines.json --timezone America/New_York
curl -X PUT -H "Authorization: Bearer $DASHBOARD_ADMIN_TOKEN" \
     --data-binary @baselines.json https://DASHBOARD_URL/api/baseline

# Provider policy (format in sensor/policy.py; example in config/policy.example.json)
curl -X PUT -H "Authorization: Bearer $DASHBOARD_ADMIN_TOKEN" \
     --data-binary @config/policy.json https://DASHBOARD_URL/api/policy
```

The baseline must have been built in the same timezone as `DASHBOARD_TIMEZONE`, or the upload is rejected, since day boundaries and usual hours would not line up. To try it with simulated data, `python -m sensor.simulate generate --company small --out-dir sim` writes `baselines.json` and `test.jsonl`; upload the first to `/api/baseline` and the second to `/api/events`.

### Building baselines from stored data

Under Settings, Baselines, an admin can build every source's baseline from the events and connections the dashboard already holds, instead of building a file with the CLI. Pick the first and last day of the training window (whole days in `DASHBOARD_TIMEZONE`, ending before today, at most 365 days) and whether to leave out anomalies. The build replaces the baseline in use, uploaded or built, and the page says where the current one came from. The same build is `POST /api/baseline/build` with the admin token and `{"start": "2026-10-12", "end": "2026-11-08", "exclude_anomalies": true}`; `GET /api/baseline/build` (viewer) reports the last build and the last scheduled one.

**Leaving out anomalies.** The training window is replayed through real-time scoring against the baseline in use (or fixed thresholds without one), the policy, and the upload limits. Every event or connection that raised or kept going an alert is left out: policy violations, usage spikes (every call past the spike, not only the one that alerted), upload limit overruns, switching spikes, and, for a source that already has a baseline, every call at an hour that baseline doesn't cover, even below the off-hours alert's count of 2 a day. The rest of each day stays, so a person's normal use on a bad day still counts. This makes baseline poisoning harder: misuse in the window isn't learned as normal, and a rebuild can't learn a new hour one call a day. Two exceptions: a provider new to a source is kept, since the provider policy is what decides whether a provider is allowed, and leaving it out would keep flagging a provider someone legitimately moved to; and a source with no baseline yet keeps its off-hours calls, since fixed working hours would strip a night-shift worker's normal hours from their first baseline. After a legitimate change, such as someone moving to a night shift, build once with every record.

**On a schedule.** "Rebuild baselines" (Off, Daily, Weekly) rebuilds over the last "Training window" days ending yesterday, with the "Anomalies" choice. Whether a rebuild is due is checked on uploads and page loads, like retention, and a due rebuild runs in the background; a failed one (for example, no data in the window) is recorded and tried again at the next interval. A scheduled rebuild replaces an uploaded baseline too. Each rebuild is judged against the baseline before it, so with anomalies left out, use that alerted against the old baseline doesn't become the new normal. Keep the training window within the retention period, or its oldest days will already be gone.

**Demo data.** `python -m sensor.demo_data --out demo.jsonl` writes 28 days of normal history and a test week with 12 simulated AI agents, all run through the real sensor and dated so the test week ends yesterday (about 3 minutes, about 50,000 records). Upload it to `/api/events`, build baselines from the baseline days it prints, and look at the test week.

### Editing the provider policy

Admins can also edit the policy under "Provider policy" in the Settings panel instead of uploading a file. The editor lists every provider the sensor recognizes, with separate choices for API calls and browser chat (Approved, Blocked, or Not listed), and only offers the usage types the sensor can see for that provider. "Providers not listed" sets whether anything left as Not listed is flagged or allowed. Groups give a set of source IPs their own rules; any provider a group leaves on "Same as everyone" falls back to the organization rule. Saving sends the same JSON as `PUT /api/policy` with the admin token, and "Policy as JSON" shows that file for use with the CLI's `--policy` flag. Alerts on the page use the new policy as soon as it is saved. Group members must be valid IP addresses, since a typo would otherwise match nothing.

"Blocked" means flagged, not stopped: the sensor only watches traffic. Use of a blocked provider raises a "Blocked provider" alert, and use of an unlisted provider when unlisted providers are flagged raises "Unapproved provider", whether or not that use is normal for the user. To actually stop use, block the same hostnames (listed in `sensor/providers.py`) at the firewall or web proxy.

## LLM triage

Triage lives in the two tables it covers, and runs only on request:

- **All alerts:** "Triage all alerts", at the bottom of the real-time alerts card, asks an LLM chosen by the organization to prioritize the real-time alerts in the selected range, grouped by source and signal: which machines to look at first, why, what the evidence is, what is likely benign, and what to check next. The answer appears below the button. `POST /api/triage` with `{"scope": "alerts"}`.
- **All sources:** "Triage all sources", at the bottom of the source risk ranking card, does the same for the flagged daily results in the ranking (signals, providers, call and upload totals, and daily reasons), without the real-time alerts. `POST /api/triage` with `{"scope": "sources"}`. Both "all" buttons ask for confirmation, naming the time range, before anything is sent. Without a scope, `POST /api/triage` sends both halves together, as the CLI's `--triage` does.
- **One alert:** each row in the real-time alerts table has a Triage button. The LLM assesses that alert using the source's baseline (its usual hours, typical volume, and normal providers), that day's activity, and its other alerts within 24 hours, and lists the questions that would confirm or rule it out. The answer appears under the alert. CLI: `--alerts` numbers the alerts, then `--triage-alert N`.
- **One source:** each row of the source risk ranking (one source on one day) has a Triage button. The LLM assesses that day using the source's baseline, the day's totals and reasons, and up to 20 of that source's real-time alerts that day, and answers in the same form as for one alert. `POST /api/triage/source` with `{"src_ip": ..., "day": "YYYY-MM-DD"}`.

Until an admin saves an LLM, the per-row Triage buttons are still shown, and clicking one explains how to set one up; the "all" buttons are disabled.

Triage is off until an LLM is configured, and nothing is sent until someone clicks.

**Choosing LLMs in the dashboard.** Under "LLM triage" in the Settings panel, admins can save as many LLMs as they like, each a provider (Claude, Gemini, or OpenAI-compatible), model, optional endpoint, and API key, and then choose:

- which saved LLM whole-range triage ("Triage all alerts" and "Triage all sources") uses, and which one single-alert and single-source triage use (they can differ), and
- whether viewers may pick any saved LLM from a dropdown for each triage. If not, the admin's choice is enforced on the server, not just hidden on the page.

Saving needs the admin token (`DASHBOARD_ADMIN_TOKEN`), typed into the page and kept only until the page is reloaded. Only admins can add LLMs because the endpoint decides where findings are sent: anyone who could set it could redirect them. API keys are write-only: they are encrypted in the database with a key derived from the admin token, never sent back to the browser, and shown only by their last four characters. Rotating the admin token makes saved keys unreadable, and the page marks them for re-entry. The same settings are available over the API with the admin token: `POST /api/triage/profiles`, `PUT` and `DELETE /api/triage/profiles/<id>`, and `PUT /api/triage/settings`.

The environment variables below still work: an LLM configured with them appears first in the list as a read-only "Server default".

| Variable | Default | Purpose |
|---|---|---|
| `TRIAGE_PROVIDER` | (off) | `anthropic` for Claude through Anthropic's API; `gemini` for Google's Gemini API; or `openai-compatible` for OpenAI, Azure OpenAI, a company LLM gateway, or a local model server such as Ollama or vLLM |
| `TRIAGE_MODEL` | `claude-opus-5-5` for `anthropic`, `gemini-3.8-flash` for `gemini` | Model name; required for `openai-compatible` |
| `TRIAGE_API_KEY` | | The organization's key. `ANTHROPIC_API_KEY` or `GEMINI_API_KEY` also work for those providers. Local servers usually need none |
| `TRIAGE_BASE_URL` | | Endpoint; required for `openai-compatible` (Ollama: `http://localhost:11434/v1`). For `anthropic`, a gateway that forwards to Anthropic. For `gemini`, defaults to Google's OpenAI-compatible endpoint |
| `TRIAGE_TIMEOUT` | `90` | Seconds to wait for an answer; keep it under nginx's 120-second `proxy_read_timeout` |

**Gemini.** `TRIAGE_PROVIDER=gemini` with a Gemini API key from Google AI Studio is all it takes. Requests go to Google's OpenAI-compatible Gemini endpoint (`https://generativelanguage.googleapis.com/v1beta/openai/`), so no Google SDK is needed. The default model is the one Google's documentation used as of October 2026; set `TRIAGE_MODEL` for another. If Gemini rejects part of the output schema, the request is retried in plain JSON mode and the answer is still checked.

**What leaves the server.** For whole-range triage, only aggregated findings, capped at the 40 highest-risk sources: for all alerts, each source's real-time alerts grouped by signal; for all sources, each flagged source's signals, providers, call and upload totals, and daily reasons. For one source's day: that day's totals and reasons, a summary of the source's baseline, and up to 20 of its alerts that day. Raw events, flows, and the recent-events list are never sent. Every IP address is replaced with a label such as `SRC-01` before sending, and mapped back on the server after the answer arrives. If nothing is flagged, no request is made. For one alert: the alert, a summary of that source's baseline, that day's totals and daily reasons, and up to 20 of its other alerts within 24 hours, with the same IP replacement. The server finds the alert again in the stored data instead of trusting alert text sent by the browser. Even pseudonymized, these findings describe employees' behavior, so a cloud provider should be approved by Compliance first; a local model keeps everything on the internal network. To review exactly what would be sent without sending it:

```bash
python -m sensor.cli --records today.jsonl --baseline baselines.json --policy policy.json --triage-preview
```

**The dashboard's own traffic will be detected.** Triage calls to a cloud LLM come from the dashboard server, which the sensor will report as LLM use, and the example policy flags unlisted providers. Add the dashboard server's IP to a policy group that approves the triage provider.

**Cost.** For the simulated small company (40 flagged sources), whole-range triage sends about 21,000 input tokens: roughly $0.09 per click on Claude Opus 5.5 before output. One alert is about 1.5 KB (around 400 tokens), a fraction of a cent. One triage runs at a time; a second click while one is running is refused.

**Reliability.** Requests ask for output matching a fixed JSON schema (Claude's structured outputs, or `response_format` on OpenAI-compatible servers, with plain JSON mode for servers that don't support schemas), and answers are checked before display. On Claude Opus 5.5 and other current models, requests use Anthropic's server-side fallback: if a safety classifier declines a security-related request, the API retries it on another model. The answer is AI-generated advice and can be wrong; the page labels it as such, and nothing acts on it automatically.

## Opt-in prompt monitoring

Employees who install the browser extension in `extension/` and opt in send the full text of each new prompt and reply on ChatGPT, Claude, and Gemini to the dashboard. `dashboard/prompt_analysis.py` scans both for:

- credentials and keys: AWS, Anthropic and OpenAI, GitHub, Google, Slack, Stripe live keys, Azure storage keys, cloud service account files, private keys, JSON Web Tokens, `Authorization: Bearer` headers, database connection strings with a password (`postgres://user:pass@host` and similar), pasted `.env` files with secret-looking variables (reported by variable name only), and `password=` style assignments
- US Social Security numbers and payment card numbers (checked with the Luhn checksum)
- email addresses, phone numbers, and internal IP addresses (10.x, 172.16-31.x, 192.168.x) and hostnames (`.internal`, `.corp`, `.intranet`, `.lan`)
- source code, confidentiality markers such as "internal use only", and prompts over 4,000 characters

Prompts, not replies, are also checked for requests to get around monitoring ("bypass the company proxy", "without my employer knowing", "disable the browser extension", "uninstall CrowdStrike") and for jailbreak phrasing ("ignore all previous instructions", "DAN mode"). Text one pattern matched is skipped by the more general ones after it, so a key is counted once.

Each exchange gets the highest severity among its findings: HIGH for secrets and sensitive personal data, MEDIUM for code, confidentiality markers, and requests to get around monitoring, LOW for contact details, internal addresses, jailbreak phrasing, and large pastes, NONE otherwise. The evasion check matches wording, not intent: "how do I turn off the VPN" is flagged even when it is an ordinary support question. Findings carry masked samples (`AKIA********`, `***6789`) so the table doesn't repeat the secret; the full text is one click away for the analyst.

The "Opt-in prompt monitoring" card lists exchanges with findings by default; its filter also shows high severity only or everything. Setup and the consent flow are described in `extension/README.md`.

| Endpoint | Auth | Purpose |
|---|---|---|
| `POST /api/prompts` | prompt token | Up to 50 exchanges as `{"records": [{"user", "site", "captured_at", "page_url", "prompt", "response"}]}`. `site` is `chatgpt`, `claude`, or `gemini`; prompts up to 100,000 characters, replies up to 200,000. Exact repeats are ignored |
| `GET /api/prompts/check` | prompt token | Lets the extension confirm the address and token at opt-in; returns the retention period |
| `GET /api/prompts` | viewer | `?hours=`, `?user=`, `?min_severity=NONE\|LOW\|MEDIUM\|HIGH`; newest first, up to 200 |
| `DELETE /api/prompts?user=NAME` | admin token | Deletes one person's exchanges, for example when they opt out and ask for removal |

**Prompts beside alerts.** The dashboard stores the IP address each upload came from, taken from the connection rather than the record. A real-time alert with exchanges from the same source IP, from 60 minutes before the alert to 5 minutes after, shows a button with the count and the worst severity; clicking it loads them from `GET /api/alerts/prompts` (viewer). Blocked and unapproved provider alerts only match that provider's site; other alerts match any site. These views leave out the person's name, so alerts stay per IP address, and the address isn't shown in the prompt list. That separation is a display choice, not anonymity: a viewer can find the same exchange in the prompt list by its time and text, and prompt text can name its author. Exchanges are never added to what LLM triage sends.

It is a possible match by address and time, not proof that a prompt caused an alert. It can be wrong when an address is reassigned or shared, or when queued exchanges are uploaded later from another network, and it never matches behind NAT or a VPN that changes the address. `DASHBOARD_BEHIND_PROXY=1` is needed behind nginx or IIS, or every upload appears to come from the proxy and nothing matches.

Only the site's own address and path are kept from `page_url`; query strings are dropped. Exchanges older than the prompt retention period are deleted whenever prompts are submitted or listed, and when the period is saved.

### Employee tokens

By default every enrolled browser uses the shared `DASHBOARD_PROMPT_TOKEN`, so anyone who has it can send exchanges under any name (threat model S1). Under Settings, Prompt monitoring, Employee tokens, an admin can instead add each employee who opts in. The dashboard generates that person's own token, shows it once, and keeps only its SHA-256 hash. Exchanges uploaded with it are stored under the name the admin registered, whatever name the extension sends, and the extension's popup shows that name after opt-in. The table lists each employee's token ending, when they were added, their last upload, and their upload and exchange counts.

As with sensor tokens, the shared token stops working as soon as the first employee token exists, so add everyone who has already enrolled and send each their token; a browser still on the shared token keeps its exchanges queued until it is re-enrolled. Removing the last employee turns the shared token back on. Employee tokens also turn capture on when `DASHBOARD_PROMPT_TOKEN` isn't set. A personal token is still only as private as the browser profile it sits in.

Admin API: `GET`, `POST /api/employees` (`{"name": "Dana Smith"}`), `DELETE /api/employees/<name>`. `GET /api/prompts/check` now also returns `user`, the registered name for an employee token or `null` for the shared one.

### Prompt monitoring policy

Admins set the rules under Settings, Prompt monitoring. They decide what the dashboard keeps and flags; none of them can capture anything from people who haven't opted in.

| Setting | Choices (default first) | Effect |
|---|---|---|
| Prompt capture | On, Paused | Paused accepts and discards everything the extension sends. The extension retries uploads the dashboard refuses, so refusing would pile exchanges up in employees' browsers; discarding doesn't. |
| What is stored | Full prompt and reply, Findings only | Findings only stores each exchange's findings with masked samples and leaves the prompt and reply empty, so analysts can see that an API key was pasted without being able to read the prompt. A hash of the text is kept so resent exchanges are still recognized as duplicates. |
| Prompt retention | 30 days (or `DASHBOARD_PROMPT_RETENTION_DAYS`), 1 to 3,650 | Exchanges older than this are deleted. The extension shows this period to employees when they opt in, so a change after opt-in should be announced to them. |
| ChatGPT, Claude, Gemini | Monitor, Ignore | Exchanges from an ignored site are discarded on arrival. |
| One setting per check group | Off, Low, Medium, High; defaults as listed above | The severity given to findings of that kind, or Off to drop them: credentials and keys, sensitive personal data, contact details, internal addresses, source code, confidentiality markers, large pastes, requests to avoid monitoring, jailbreak phrasing. |
| Large paste size | 4,000 characters, 500 to 100,000 | Prompts at least this long get a large paste finding. |

Changes apply to exchanges received after saving; stored exchanges keep the severity they were scored with, since under Findings only there is no text left to score again. `GET /api/prompts/check` reports the capture state, storage mode, monitored sites, and retention period, and `GET /api/prompts` includes them as `policy`. `POST /api/prompts` reports discarded exchanges in `discarded`. Deletions by retention or by `DELETE /api/prompts?user=` are overwritten in the database file and cleared from the write-ahead log, as for events.

This stores what employees typed into AI tools, which can include personal or confidential material, so Compliance and Legal should approve the notice text in the extension's popup and the retention period before a rollout. The pattern scan is explainable but shallow: it misses sensitive content it has no pattern for and can flag harmless text that looks like a key.

## Agent detection (experimental)

The "Possible AI agents" card runs `sensor/agent_detector.py`, the same detector as the CLI's `--agent-detection`, on every page load, one local day at a time for each source IP. Run over several days at once, the gaps between an agent's sessions make its rhythm look irregular, so per day is how it was measured (`python -m sensor.agent_eval`). Signals:

- timing, from connection start times: very even spacing, 10 or more connections in 60 seconds, and an even rhythm kept up for 30 minutes
- script use, from the TLS fingerprint the sensor attaches to each handshake: script connections a source with a fingerprinted baseline has never made (5 or more in a day), far more than its baseline, or, for a source with no fingerprinted history, script connections that count only together with a timing signal

A score of 60 or more is shown as "Likely agent", and the "Possible AI agents" tile counts those source IPs. The card shows likely agents by default; "All signals" adds weaker ones, which are mostly developers and API users running scripts. Script use is judged against the baselines uploaded to `/api/baseline`, so sources need baselines built from fingerprinted sensor output; without them, script use is only a supporting signal. The detector's thresholds were tuned on simulated agents, not real ones, and agents never raise real-time alerts or go to LLM triage.

## Known limitations

- Each page load reads all stored events and flows in the selected range and recomputes daily results and real-time alerts, so load time grows with the range. The page defaults to the last 7 days for that reason. In code review, "All time" over one week of the large simulated company (856,000 events) took about 62 seconds and 13 MB; a few weeks would pass the 120-second proxy timeout in `deploy/nginx.conf`. The longer-term fix is to score events once as they arrive and cache the results, with PostgreSQL in place of SQLite at enterprise volume.
- Waitress serves requests on threads in one process, and Python runs only one thread's code at a time, so two expensive page loads at once wait on each other. On Linux, running several worker processes (for example Gunicorn) behind nginx is the next step.
- With a time range selected, replay starts at local midnight of the range's first day, so a rolling 60-minute window that crosses that midnight starts empty.
- One shared viewer login. Per-user accounts through the company's identity provider would be the next step if the SOC needs audit trails.
- Building baselines reads the whole training window into memory and replays it, like a page load does, so at enterprise volume it should move to a separate job.
- LLM triage has been tested against a fake Claude client and a local fake OpenAI-compatible server, not yet against a live provider.
- The browser extension's site readers have not been tested against the live ChatGPT, Claude, and Gemini sites yet, and every enrolled browser shares one enrollment token, so submitted names are not proof of identity. See `extension/README.md`.
