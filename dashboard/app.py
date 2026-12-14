"""Web dashboard: ingests sensor events and flows, runs behavior analytics, and serves the SOC view.

Scoring uses the per-user baselines and provider policy uploaded to
/api/baseline and /api/policy, when present, the same way the CLI's
--baseline and --policy flags do. Real-time alerts come from replaying stored
events and flows through RealtimeScorer, so they appear for pcap and
simulated uploads as well as live captures, with the timestamps a live sensor
would have given them.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
import tempfile
import threading
from collections import Counter
from datetime import date, datetime, time, timedelta, timezone
from urllib.parse import urlsplit
from time import monotonic
from zoneinfo import ZoneInfo

from flask import Flask, Response, abort, jsonify, redirect, render_template, request, send_from_directory, session
from werkzeug.middleware.proxy_fix import ProxyFix

from dashboard import baseline_builder
from dashboard import settings as general_settings
from dashboard.llm_settings import SettingsError, TriageSettings
from dashboard.prompt_analysis import SEVERITY_ORDER, analyze
from dashboard.employee_tokens import EmployeeTokens
from dashboard.sensor_tokens import SensorTokenError, SensorTokens
from dashboard.storage import SQLiteStore
from sensor.agent_detector import AgentDetector
from sensor.analytics import SEVERITY_POINTS, SIGNAL_POINTS, BehaviorAnalyzer
from sensor.baseline import parse_baselines, parse_timestamp
from sensor.detector import ApiCallEvent
from sensor.fingerprint import BROWSER, SCRIPT, UNKNOWN
from sensor.flows import FLOW_METHODS, FlowRecord
from sensor.policy import ProviderPolicy
from sensor.providers import LLM_PROVIDERS, PROVIDER_NAMES, USAGE_TYPES
from sensor import triage
from sensor.realtime import RealtimeScorer, replay

PCAP_CONTENT_TYPES = {"application/vnd.tcpdump.pcap", "application/octet-stream"}
DEFAULT_MAX_UPLOAD_MB = 50
RECENT_EVENT_LIMIT = 100
ALERT_LIMIT = 200
# Closing alerts: the log page shows the newest actions; names and notes are capped to keep the log readable.
ALERT_LOG_LIMIT = 1000
ALERT_NOTE_MAX = 500
# What an analyst decided when closing an alert.
ALERT_RESOLUTIONS = ("TRUE_POSITIVE", "BENIGN", "FALSE_POSITIVE")
SEVERITY_RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}
AGENT_LIMIT = 200

# What a sensor upload may contain. Anyone holding the ingest token can upload, so records
# the sensor could never have written are refused rather than stored and scored.
DETECTION_METHODS = {*FLOW_METHODS, "dns_query"}
FLOW_PROTOCOLS = set(FLOW_METHODS.values())
CLIENT_TYPES = {"", BROWSER, SCRIPT, UNKNOWN}
JA4_PATTERN = re.compile(r"[tq][0-9a-z]{2}[di][0-9]{4}[0-9A-Za-z]{2}_[0-9a-f]{12}_[0-9a-f]{12}")
MAX_HOSTNAME_CHARS = 253
MAX_CLOCK_SKEW = timedelta(minutes=5)

# A rushed install must not run with the values from deploy/dashboard.env.example
# or other well-known placeholders.
PLACEHOLDER_SECRETS = {"change-me", "changeme", "password", "secret", "token", "admin"}
MIN_PASSWORD_LENGTH = 16
MIN_TOKEN_LENGTH = 24
DEFAULT_SESSION_HOURS = 12
# Failed sign-ins allowed per client IP within the window before the login form refuses more.
LOGIN_MAX_FAILURES = 10
LOGIN_FAILURE_WINDOW_SECONDS = 15 * 60
# How often the retention period is applied while the dashboard runs, besides startup and settings changes.
RETENTION_CHECK_SECONDS = 60 * 60

# Opt-in prompt capture (extension/). Sites the extension reads, by the hosts it runs on.
PROMPT_SITES = {
    "chatgpt": {"chatgpt.com", "chat.openai.com"},
    "claude": {"claude.ai"},
    "gemini": {"gemini.google.com"},
}
PROMPT_BATCH_LIMIT = 50
MAX_USER_CHARS = 100
MAX_PROMPT_CHARS = 100_000
MAX_RESPONSE_CHARS = 200_000
MAX_URL_CHARS = 500
PROMPT_LIST_LIMIT = 200
DEFAULT_PROMPT_RETENTION_DAYS = 30

# Exchanges shown beside an alert: same source IP, within the real-time scoring window before the
# alert, or just after it, since an exchange is only captured once the reply has finished.
ALERT_PROMPT_BEFORE = timedelta(minutes=60)
ALERT_PROMPT_AFTER = timedelta(minutes=5)
ALERT_PROMPT_LIMIT = 20
SITE_PROVIDERS = {"chatgpt": "openai", "claude": "anthropic", "gemini": "google"}
# These alerts are about one provider, so only that provider's site matches. The rest
# (usage, hours, switching, uploads) describe the source as a whole, so any site does.
PROVIDER_SIGNALS = {"blocked_provider", "unapproved_provider"}


def create_app(config: dict | None = None) -> Flask:
    app = Flask(__name__, static_folder="static")
    app.config.update(
        DB_PATH=os.environ.get("DASHBOARD_DB", "dashboard.db"),
        USERNAME=os.environ.get("DASHBOARD_USER", "soc"),
        PASSWORD=os.environ.get("DASHBOARD_PASSWORD"),
        INGEST_TOKEN=os.environ.get("DASHBOARD_INGEST_TOKEN"),
        # Separate from the ingest token every sensor holds, since baselines and the policy decide what gets flagged.
        ADMIN_TOKEN=os.environ.get("DASHBOARD_ADMIN_TOKEN"),
        TIMEZONE=os.environ.get("DASHBOARD_TIMEZONE", "America/New_York"),
        # Pcap uploads are parsed in memory; bigger captures should be converted to JSONL by the sensor first.
        MAX_CONTENT_LENGTH=int(os.environ.get("DASHBOARD_MAX_UPLOAD_MB", DEFAULT_MAX_UPLOAD_MB)) * 1024 * 1024,
        # Set when a reverse proxy (nginx, IIS) terminates HTTPS in front of the app.
        BEHIND_PROXY=os.environ.get("DASHBOARD_BEHIND_PROXY") == "1",
        # Held by every enrolled browser extension. Unset leaves prompt capture off.
        PROMPT_TOKEN=os.environ.get("DASHBOARD_PROMPT_TOKEN"),
        PROMPT_RETENTION_DAYS=int(os.environ.get("DASHBOARD_PROMPT_RETENTION_DAYS", DEFAULT_PROMPT_RETENTION_DAYS)),
        # A sign-in lasts this long and is not extended by activity, so a forgotten session still ends.
        SESSION_HOURS=float(os.environ.get("DASHBOARD_SESSION_HOURS", DEFAULT_SESSION_HOURS)),
        # Retention period until an admin saves one under Settings; 0 keeps everything.
        RETENTION_DAYS=int(os.environ.get("DASHBOARD_RETENTION_DAYS", general_settings.BY_KEY["retention_days"].default)),
        # Scheduled baseline rebuilds run in a background thread so the request that notices one is due isn't held up.
        BASELINE_BUILD_IN_BACKGROUND=True,
    )
    if config:
        app.config.update(config)
    if "TRIAGE" not in app.config:
        # LLM triage is off unless TRIAGE_PROVIDER is set; see sensor/triage.py.
        try:
            app.config["TRIAGE"] = triage.TriageConfig.from_env()
        except triage.TriageError as exc:
            raise RuntimeError(f"LLM triage settings: {exc}") from None
    # One triage request at a time, so repeated clicks don't multiply API spend.
    triage_lock = threading.Lock()

    # Fail closed: the dashboard exposes internal IPs, so it never runs without real credentials.
    _check_secrets(app.config)
    retention_field = general_settings.BY_KEY["retention_days"]
    # A negative period would put the cutoff in the future and delete everything.
    if not retention_field.minimum <= app.config["RETENTION_DAYS"] <= retention_field.maximum:
        raise RuntimeError(
            f"DASHBOARD_RETENTION_DAYS must be between {retention_field.minimum} and {retention_field.maximum}"
        )

    # Session cookies are signed with a key derived from the admin token and viewer password,
    # so sign-ins survive a restart and changing either one signs everyone out.
    app.secret_key = hmac.new(
        app.config["ADMIN_TOKEN"].encode(), b"session:" + app.config["PASSWORD"].encode(), hashlib.sha256
    ).digest()
    app.config.update(
        SESSION_COOKIE_NAME="llm_dashboard_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        # Browsers drop Secure cookies over plain HTTP, so only set it when HTTPS is in front.
        SESSION_COOKIE_SECURE=app.config["BEHIND_PROXY"],
        PERMANENT_SESSION_LIFETIME=timedelta(hours=app.config["SESSION_HOURS"]),
        # Flask checks the cookie's signed timestamp against the lifetime; not re-signing it
        # on every request keeps that timestamp at sign-in time.
        SESSION_REFRESH_EACH_REQUEST=False,
    )
    login_limiter = _LoginLimiter(LOGIN_MAX_FAILURES, LOGIN_FAILURE_WINDOW_SECONDS)

    if app.config["BEHIND_PROXY"]:
        # Trust one proxy's X-Forwarded-* headers so request.scheme and remote_addr reflect the real client.
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    store = SQLiteStore(app.config["DB_PATH"])
    llm_settings = TriageSettings(store, app.config["ADMIN_TOKEN"], app.config["TRIAGE"])
    sensor_tokens = SensorTokens(store)
    employee_tokens = EmployeeTokens(store)
    dashboard_settings = general_settings.DashboardSettings(store, {
        "retention_days": app.config["RETENTION_DAYS"],
        "prompt_retention_days": app.config["PROMPT_RETENTION_DAYS"],
    })
    retention_lock = threading.Lock()
    retention_state: dict = {"checked": None}

    def retention_cutoff() -> datetime | None:
        days = dashboard_settings.get()["retention_days"]
        return datetime.now(timezone.utc) - timedelta(days=days) if days > 0 else None

    def apply_retention(force: bool = False) -> None:
        """Delete records older than the retention period, at most once an hour unless forced."""
        with retention_lock:
            checked = retention_state["checked"]
            if not force and checked is not None and monotonic() - checked < RETENTION_CHECK_SECONDS:
                return
            retention_state["checked"] = monotonic()
            # The alert log has its own period, and runs even when data retention keeps everything.
            log_days = dashboard_settings.get()["alert_log_retention_days"]
            if log_days > 0:
                store.purge_alert_actions(datetime.now(timezone.utc) - timedelta(days=log_days))
            cutoff = retention_cutoff()
            if cutoff is None:
                return
            events, flows = store.delete_before(cutoff)
            store.put_config("retention_last_run", json.dumps({
                "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "cutoff": cutoff.isoformat(timespec="seconds"),
                "events_deleted": events,
                "flows_deleted": flows,
            }))

    def retention_status() -> dict:
        stored = store.get_config("retention_last_run")
        return {
            "days": dashboard_settings.get()["retention_days"],
            "last_run": json.loads(stored[0]) if stored else None,
        }

    apply_retention(force=True)

    # One baseline build at a time, whether an admin started it or the schedule did.
    build_lock = threading.Lock()

    def build_baselines_now(start: date, end: date, exclude_anomalies: bool, trigger: str) -> dict:
        analyzer, _ = load_analyzer()
        return baseline_builder.build(store, analyzer, app.config["TIMEZONE"], start, end, exclude_anomalies, trigger)

    def scheduled_build() -> None:
        values = dashboard_settings.get()
        try:
            analyzer, _ = load_analyzer()
            baseline_builder.run_scheduled(store, analyzer, app.config["TIMEZONE"], values["baseline_training_days"],
                                           values["baseline_exclude_anomalies"] == "EXCLUDE")
        finally:
            build_lock.release()

    def maybe_build_on_schedule() -> None:
        """Start a scheduled rebuild if one is due. Checked on uploads and page loads, like retention."""
        schedule = dashboard_settings.get()["baseline_schedule"]
        if not baseline_builder.schedule_due(store, schedule, datetime.now(timezone.utc)):
            return
        if not build_lock.acquire(blocking=False):
            return
        if app.config["BASELINE_BUILD_IN_BACKGROUND"]:
            threading.Thread(target=scheduled_build, name="baseline-schedule", daemon=True).start()
        else:
            scheduled_build()

    def valid_login(username: str, password: str) -> bool:
        # Evaluate both comparisons so timing doesn't reveal which one failed.
        user_ok = hmac.compare_digest(username, app.config["USERNAME"])
        password_ok = hmac.compare_digest(password, app.config["PASSWORD"])
        return user_ok and password_ok

    def signed_in() -> bool:
        if session.get("user") == app.config["USERNAME"]:
            return True
        # Scripts and curl can still send the password with HTTP Basic auth. Failures count
        # toward the same per-IP limit as the login form, so it can't be used to guess instead.
        auth = request.authorization
        if auth is None or auth.type != "basic":
            return False
        client_ip = request.remote_addr or ""
        if login_limiter.blocked(client_ip):
            abort(Response(json.dumps({"error": "too many failed sign-ins; wait 15 minutes"}), 429,
                           mimetype="application/json"))
        if not valid_login(auth.username or "", auth.password or ""):
            login_limiter.failed(client_ip)
            return False
        return True

    def require_viewer() -> None:
        if not signed_in():
            # No WWW-Authenticate header, so browsers show the login page instead of their own popup.
            abort(Response(json.dumps({"error": "sign in required"}), 401, mimetype="application/json"))

    def require_token(config_key: str) -> None:
        header = request.headers.get("Authorization", "")
        token = header.removeprefix("Bearer ").strip() if header.startswith("Bearer ") else ""
        if not hmac.compare_digest(token, app.config[config_key]):
            abort(401)

    def require_ingest_token() -> None:
        require_token("INGEST_TOKEN")

    def upload_sensor() -> dict | None:
        """Who may upload: the sensor whose own token was sent, or, before any sensor tokens exist, the shared token."""
        header = request.headers.get("Authorization", "")
        token = header.removeprefix("Bearer ").strip() if header.startswith("Bearer ") else ""
        if not sensor_tokens.active():
            require_ingest_token()
            return None
        sensor = sensor_tokens.match(token)
        if sensor is None:
            if token and hmac.compare_digest(token, app.config["INGEST_TOKEN"]):
                abort(Response(json.dumps({"error": "this dashboard uses per-sensor tokens, so the shared ingest "
                                                    "token no longer uploads; use this sensor's own token"}),
                               401, mimetype="application/json"))
            abort(401)
        return sensor

    def require_admin_token() -> None:
        require_token("ADMIN_TOKEN")

    def prompt_capture_enabled() -> bool:
        return bool(app.config.get("PROMPT_TOKEN")) or employee_tokens.active()

    def prompt_uploader() -> dict | None:
        """Who may send exchanges: the employee whose own token was sent, or, before any employee
        tokens exist, anyone with the shared enrollment token (then None)."""
        if not prompt_capture_enabled():
            abort(Response(json.dumps({"error": "prompt capture is not enabled"}), 503, mimetype="application/json"))
        if not employee_tokens.active():
            require_token("PROMPT_TOKEN")
            return None
        header = request.headers.get("Authorization", "")
        token = header.removeprefix("Bearer ").strip() if header.startswith("Bearer ") else ""
        employee = employee_tokens.match(token)
        if employee is None:
            shared = app.config.get("PROMPT_TOKEN")
            if token and shared and hmac.compare_digest(token, shared):
                abort(Response(json.dumps({"error": "this dashboard uses per-employee tokens, so the shared "
                                                    "enrollment token no longer works; ask for your own token"}),
                               401, mimetype="application/json"))
            abort(401)
        return employee

    def prompt_retention_days() -> int:
        # DASHBOARD_PROMPT_RETENTION_DAYS until an admin saves a period under Settings.
        return dashboard_settings.get()["prompt_retention_days"]

    def purge_old_prompts() -> None:
        store.purge_prompts(datetime.now(timezone.utc) - timedelta(days=prompt_retention_days()))

    def prompt_policy() -> dict:
        """The organization's prompt monitoring settings, as the extension and the page see them."""
        values = dashboard_settings.get()
        return {
            "capture": "paused" if values["prompt_capture"] == "PAUSED" else "on",
            "storage": "findings_only" if values["prompt_storage"] == "FINDINGS_ONLY" else "full_text",
            "sites": sorted(site for site in PROMPT_SITES if values[f"prompt_site_{site}"] == "MONITOR"),
        }

    def load_analyzer() -> tuple[BehaviorAnalyzer, dict]:
        """Build the analyzer from the stored baseline and policy, and describe them for the page."""
        baselines, policy = {}, None
        model: dict = {"baseline": None, "policy": None}
        stored = store.get_config("baseline")
        if stored:
            baselines, _ = parse_baselines(json.loads(stored[0]))
            model["baseline"] = {"sources": len(baselines), "uploaded_at": stored[1],
                                 "built": baseline_builder.last_build(store)}
        stored = store.get_config("policy")
        if stored:
            policy = ProviderPolicy.from_dict(json.loads(stored[0]))
            model["policy"] = {"uploaded_at": stored[1], "unlisted": policy.unlisted, "groups": len(policy.groups)}
        values = dashboard_settings.get()
        analyzer = BehaviorAnalyzer(
            timezone=app.config["TIMEZONE"],
            baselines=baselines,
            policy=policy,
            signal_points=general_settings.signal_points(values, SEVERITY_POINTS),
            signal_severities={signal: values[f"severity_{signal}"] for signal in SIGNAL_POINTS},
            upload_limits={
                "web": values["upload_limit_web_mb"] * 1024 * 1024,
                "api": values["upload_limit_api_mb"] * 1024 * 1024,
            },
        )
        model["min_baseline_days"] = analyzer.min_baseline_days
        return analyzer, model

    @app.after_request
    def security_headers(resp: Response) -> Response:
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:"
        )
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Strict-Transport-Security"] = "max-age=31536000"
        return resp

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    @app.get("/")
    def index():
        if not signed_in():
            return redirect("/login")
        return send_from_directory(app.static_folder, "index.html")

    @app.get("/alert-log")
    def alert_log_page():
        if not signed_in():
            return redirect("/login")
        return send_from_directory(app.static_folder, "alert-log.html")

    @app.get("/settings")
    def settings_page():
        # The same page, which shows only the Settings panel at this path (see app.js).
        if not signed_in():
            return redirect("/login")
        return send_from_directory(app.static_folder, "index.html")

    @app.get("/login")
    def login_page():
        if signed_in():
            return redirect("/")
        return render_template("login.html", error=None, username="")

    @app.post("/login")
    def login():
        client_ip = request.remote_addr or ""
        username = request.form.get("username", "")
        if login_limiter.blocked(client_ip):
            error = "Too many failed sign-ins. Wait 15 minutes and try again."
            return render_template("login.html", error=error, username=username), 429
        if not valid_login(username, request.form.get("password", "")):
            login_limiter.failed(client_ip)
            return render_template("login.html", error="Wrong username or password.", username=username), 401
        login_limiter.reset(client_ip)
        session.clear()
        session["user"] = app.config["USERNAME"]
        session.permanent = True
        # Always land on the dashboard; no redirect target is taken from the request.
        return redirect("/")

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect("/login")

    @app.post("/api/events")
    def ingest():
        sensor = upload_sensor()
        content_type = (request.content_type or "").split(";")[0].strip().lower()
        if content_type in PCAP_CONTENT_TYPES:
            events, flows = _records_from_pcap_bytes(request.get_data())
            alerts_skipped = 0
        else:
            events, flows, alerts_skipped = _records_from_jsonl(request.get_data(as_text=True))
        events = [_normalize(e) for e in events]
        flows = [_normalize_flow(f) for f in flows]
        if sensor is not None:
            # A sensor's token only speaks for the machines on the networks that sensor watches (threat model S1).
            stray = SensorTokens.outside(sensor, [e.src_ip for e in events] + [f.src_ip for f in flows])
            if stray is not None:
                _bad_request(f"src_ip {stray} is outside the networks of sensor {sensor['name']!r} "
                             f"({', '.join(sensor['networks'])}); nothing was stored")
        received, flows_received = len(events), len(flows)
        # Records already past the retention period would be deleted at the next cleanup anyway.
        cutoff = retention_cutoff()
        if cutoff is not None:
            cutoff_text = cutoff.isoformat()
            events = [e for e in events if e.timestamp >= cutoff_text]
            flows = [f for f in flows if f.end >= cutoff_text]
        inserted = store.insert(events)
        flows_inserted = store.insert_flows(flows)
        if sensor is not None:
            sensor_tokens.record_upload(sensor["name"], received + flows_received)
        apply_retention()
        maybe_build_on_schedule()
        return jsonify(
            received=received,
            inserted=inserted,
            duplicates=len(events) - inserted,
            flows_received=flows_received,
            flows_inserted=flows_inserted,
            alerts_skipped=alerts_skipped,
            expired=received - len(events) + flows_received - len(flows),
        )

    @app.get("/api/sensors")
    def list_sensors():
        require_admin_token()
        return jsonify(sensors=sensor_tokens.public(), shared_token_accepted=not sensor_tokens.active())

    @app.post("/api/sensors")
    def add_sensor():
        body = admin_json()
        try:
            sensor, token = sensor_tokens.add(body.get("name"), body.get("networks"))
        except SensorTokenError as exc:
            return jsonify(error=str(exc)), exc.status
        # The only time the token is returned; the dashboard keeps just its hash.
        return jsonify(sensor=sensor, token=token), 201

    @app.delete("/api/sensors/<name>")
    def remove_sensor(name: str):
        require_admin_token()
        return jsonify(deleted=sensor_tokens.remove(name))

    @app.get("/api/employees")
    def list_employees():
        require_admin_token()
        return jsonify(employees=employee_tokens.public(), shared_token_accepted=not employee_tokens.active(),
                       shared_token_set=bool(app.config.get("PROMPT_TOKEN")))

    @app.post("/api/employees")
    def add_employee():
        body = admin_json()
        try:
            employee, token = employee_tokens.add(body.get("name"))
        except SensorTokenError as exc:
            return jsonify(error=str(exc)), exc.status
        # The only time the token is returned; the dashboard keeps just its hash.
        return jsonify(employee=employee, token=token), 201

    @app.delete("/api/employees/<path:name>")
    def remove_employee(name: str):
        require_admin_token()
        return jsonify(deleted=employee_tokens.remove(name))

    @app.put("/api/baseline")
    def put_baseline():
        require_admin_token()
        body = request.get_data(as_text=True)
        try:
            baselines, tz = parse_baselines(json.loads(body))
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            _bad_request(f"invalid baseline file ({exc})")
        # Day boundaries and usual hours only line up if both use the same timezone.
        if tz != app.config["TIMEZONE"]:
            _bad_request(
                f"baseline was built in {tz} but the dashboard uses {app.config['TIMEZONE']}; "
                f"rebuild it with --timezone {app.config['TIMEZONE']}"
            )
        store.put_config("baseline", body)
        store.delete_config(baseline_builder.BUILD_CONFIG)
        return jsonify(sources=len(baselines), timezone=tz)

    @app.post("/api/baseline/build")
    def build_baseline():
        """Build baselines from stored data over the admin's training window, optionally without anomalies."""
        body = admin_json()
        try:
            start = date.fromisoformat(str(body.get("start")))
            end = date.fromisoformat(str(body.get("end")))
        except ValueError:
            _bad_request("start and end must be dates (YYYY-MM-DD)")
        exclude = body.get("exclude_anomalies", True)
        if not isinstance(exclude, bool):
            _bad_request("exclude_anomalies must be true or false")
        if end >= datetime.now(ZoneInfo(app.config["TIMEZONE"])).date():
            _bad_request("the training window must end before today, so it doesn't include the day being scored")
        if not build_lock.acquire(blocking=False):
            return jsonify(error="a baseline build is already running"), 409
        try:
            return jsonify(build_baselines_now(start, end, exclude, "manual"))
        except baseline_builder.BuildError as exc:
            _bad_request(str(exc))
        finally:
            build_lock.release()

    @app.get("/api/baseline/build")
    def baseline_build_status():
        require_viewer()
        return jsonify(last_build=baseline_builder.last_build(store),
                       last_scheduled=baseline_builder.last_scheduled(store))

    @app.get("/api/policy")
    def get_policy():
        """The stored policy for the Settings editor, with the providers it can name."""
        require_viewer()
        stored = store.get_config("policy")
        return jsonify(
            policy=json.loads(stored[0]) if stored else None,
            updated_at=stored[1] if stored else None,
            providers=[
                {
                    "id": name,
                    "name": PROVIDER_NAMES.get(name, name),
                    # Usage types the sensor can see for this provider; a rule for the other can never match.
                    "usage": [u for u in USAGE_TYPES if hosts[u]],
                }
                for name, hosts in sorted(LLM_PROVIDERS.items(), key=lambda p: PROVIDER_NAMES.get(p[0], p[0]).lower())
            ],
        )

    @app.put("/api/policy")
    def put_policy():
        require_admin_token()
        body = request.get_data(as_text=True)
        try:
            ProviderPolicy.from_dict(json.loads(body))
        except (ValueError, TypeError, AttributeError) as exc:
            _bad_request(f"invalid policy ({exc})")
        store.put_config("policy", body)
        return jsonify(status="ok")

    @app.delete("/api/baseline")
    def delete_baseline():
        require_admin_token()
        store.delete_config(baseline_builder.BUILD_CONFIG)
        return jsonify(deleted=store.delete_config("baseline"))

    @app.delete("/api/policy")
    def delete_policy():
        require_admin_token()
        return jsonify(deleted=store.delete_config("policy"))

    def score_range(hours: int | None, with_agents: bool = False):
        """Score the selected range the same way for the page and for triage."""
        since = datetime.now(timezone.utc) - timedelta(hours=hours) if hours and hours > 0 else None
        return score_since(since, with_agents)

    def score_since(since: datetime | None, with_agents: bool = False):
        tz = ZoneInfo(app.config["TIMEZONE"])
        # Scoring starts at local midnight of the range's first day, so daily totals
        # and real-time day-so-far counts aren't cut off partway through a day.
        scoring_since = (
            datetime.combine(since.astimezone(tz).date(), time.min, tz) if since is not None else None
        )
        scored_events = store.load(scoring_since)
        scored_flows = store.load_flows(scoring_since)
        # Stored timestamps are UTC ISO 8601, so string comparison orders them correctly.
        cutoff = since.isoformat() if since is not None else ""
        events = [e for e in scored_events if e.timestamp >= cutoff]

        analyzer, model = load_analyzer()
        alerts = sorted(
            (a for a in replay(scored_events, scored_flows, RealtimeScorer(analyzer)) if a.timestamp >= cutoff),
            key=lambda a: a.timestamp,
            reverse=True,
        )
        # Results are per source IP per local day, so one source can have several rows.
        results = sorted(
            analyzer.analyze(scored_events, scored_flows),
            key=lambda r: (r.risk_score, r.day, r.total_calls),
            reverse=True,
        )
        agents = detect_agents(scored_events, scored_flows, analyzer, tz) if with_agents else []
        return events, alerts, results, analyzer, model, tz, agents

    def detect_agents(events: list[ApiCallEvent], flows: list[FlowRecord], analyzer: BehaviorAnalyzer,
                      tz: ZoneInfo) -> list[dict]:
        """Experimental agent detection, per source IP per local day, for sources with any signal.

        One day at a time, like the risk ranking: over several days the gaps between
        an agent's sessions make its rhythm look irregular (sensor/agent_eval.py).
        Script use is judged against the same uploaded baselines as daily scoring.
        """
        detector = AgentDetector(baselines=analyzer.baselines, timezone=app.config["TIMEZONE"])
        days: dict[str, tuple[list[ApiCallEvent], list[FlowRecord]]] = {}
        for event in events:
            days.setdefault(_local_day(event.timestamp, tz), ([], []))[0].append(event)
        for flow in flows:
            days.setdefault(_local_day(flow.start, tz), ([], []))[1].append(flow)
        rows = [
            {
                "src_ip": r.src_ip,
                "day": day,
                "score": r.score,
                "agent_likely": r.agent_likely,
                "signals": r.signals,
                "evidence": r.evidence,
                "connections": r.flow_count,
                "events": r.event_count,
                "timing_source": r.timing_source,
            }
            for day, (day_events, day_flows) in days.items()
            for r in detector.analyze(day_events, day_flows)
            if r.signals
        ]
        rows.sort(key=lambda r: (r["agent_likely"], r["score"], r["day"]), reverse=True)
        return rows

    def pick_llm(kind: str, body: dict) -> tuple[str, triage.TriageConfig]:
        """The admin's default LLM for this kind of triage, or the viewer's pick when allowed."""
        requested = body.get("profile")
        if requested is not None and not isinstance(requested, str):
            _bad_request("profile must be a profile id")
        try:
            return llm_settings.resolve(kind, requested)
        except SettingsError as exc:
            abort(Response(json.dumps({"error": str(exc)}), exc.status, mimetype="application/json"))
        except triage.TriageError as exc:
            abort(Response(json.dumps({"error": str(exc)}), 502, mimetype="application/json"))

    def with_profile(outcome: dict, profile_id: str) -> dict:
        outcome["meta"]["profile"] = llm_settings.name_of(profile_id)
        return outcome

    def admin_json() -> dict:
        """Admin-token requests that change triage settings, with a JSON body."""
        require_admin_token()
        if not request.is_json:
            _bad_request("send a JSON body")
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            _bad_request("send a JSON object")
        return body

    def settings_response(action):
        try:
            result = action()
        except SettingsError as exc:
            return jsonify(error=str(exc)), exc.status
        return jsonify(result if result is not None else llm_settings.public())

    @app.get("/api/settings")
    def get_settings():
        require_viewer()
        return jsonify(dashboard_settings.public())

    @app.put("/api/settings")
    def update_settings():
        body = admin_json()
        try:
            dashboard_settings.update(body)
        except general_settings.SettingsError as exc:
            return jsonify(error=str(exc)), 400
        # Apply a shorter retention period right away rather than at the next hourly check.
        apply_retention(force=True)
        purge_old_prompts()
        return jsonify(dashboard_settings.public() | {"retention": retention_status()})

    @app.get("/api/triage/settings")
    def get_triage_settings():
        require_viewer()
        return jsonify(llm_settings.public())

    @app.post("/api/triage/profiles")
    def add_triage_profile():
        body = admin_json()
        return settings_response(lambda: llm_settings.save_profile(None, body))

    @app.put("/api/triage/profiles/<profile_id>")
    def update_triage_profile(profile_id: str):
        body = admin_json()
        return settings_response(lambda: llm_settings.save_profile(profile_id, body))

    @app.delete("/api/triage/profiles/<profile_id>")
    def delete_triage_profile(profile_id: str):
        require_admin_token()
        return settings_response(lambda: llm_settings.delete_profile(profile_id))

    @app.put("/api/triage/settings")
    def update_triage_settings():
        body = admin_json()
        return settings_response(lambda: llm_settings.update_choices(body))

    @app.post("/api/triage")
    def run_triage():
        require_viewer()
        # Requiring a JSON body means another website can't trigger triage (and API spend)
        # with a plain form post using the viewer's saved login.
        if not request.is_json:
            _bad_request("send a JSON body, e.g. {\"hours\": 168}")
        body = request.get_json(silent=True) or {}
        hours = body.get("hours")
        if hours is not None and (isinstance(hours, bool) or not isinstance(hours, int)):
            _bad_request("hours must be a whole number")
        # "alerts": the real-time alerts card's Triage all; "sources": the risk ranking's.
        scope = body.get("scope", "all")
        if scope not in triage.SCOPES:
            _bad_request(f"scope must be one of {', '.join(triage.SCOPES)}")
        profile_id, config = pick_llm("range", body)
        if not triage_lock.acquire(blocking=False):
            return jsonify(error="A triage request is already running; wait for it to finish"), 429
        try:
            _, alerts, results, _, _, _, _ = score_range(hours)
            return jsonify(with_profile(triage.run_triage(results, alerts, config, scope), profile_id))
        except triage.TriageError as exc:
            return jsonify(error=str(exc)), 502
        finally:
            triage_lock.release()

    def find_alert(body: dict):
        """The stored alert a request names by time, source IP, and signal, found again by rescoring."""
        key = tuple(body.get(k) for k in ("timestamp", "src_ip", "signal"))
        if not all(isinstance(v, str) and v for v in key):
            _bad_request("timestamp, src_ip, and signal are required")
        when = parse_timestamp(key[0])
        if when is None:
            _bad_request("timestamp is not a valid ISO 8601 time")
        _, alerts, *_ = score_since(when - timedelta(days=1))
        alert = next((a for a in alerts if (a.timestamp, a.src_ip, a.signal) == key), None)
        if alert is None:
            abort(Response(json.dumps({"error": "That alert was not found in the stored data"}), 404,
                           mimetype="application/json"))
        return key, alert

    def signed_in_user() -> str:
        """The account making this request: the session's, or the HTTP Basic user signed_in() already checked."""
        if session.get("user"):
            return session["user"]
        return request.authorization.username if request.authorization else ""

    def alert_action(action: str):
        require_viewer()
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            _bad_request("send a JSON body with timestamp, src_ip, and signal")
        note = body.get("note", "")
        if not isinstance(note, str) or len(note.strip()) > ALERT_NOTE_MAX:
            _bad_request(f"note must be text of at most {ALERT_NOTE_MAX} characters")
        resolution = ""
        if action == "closed":
            resolution = body.get("resolution")
            if resolution not in ALERT_RESOLUTIONS:
                _bad_request(f"resolution must be one of {', '.join(ALERT_RESOLUTIONS)}")
        key, alert = find_alert(body)
        is_closed = key in store.closed_alerts()
        if action == "closed" and is_closed:
            return jsonify(error="That alert is already closed"), 409
        if action == "reopened" and not is_closed:
            return jsonify(error="That alert is not closed"), 409
        entry = store.add_alert_action(action, alert.to_dict(), signed_in_user(), note.strip(),
                                       request.remote_addr or "", resolution)
        return jsonify(entry=entry)

    @app.post("/api/alerts/close")
    def close_alert():
        """Close one real-time alert. Any signed-in viewer can, since closing alerts is the SOC's daily work."""
        return alert_action("closed")

    @app.post("/api/alerts/reopen")
    def reopen_alert():
        return alert_action("reopened")

    @app.get("/api/alerts/log")
    def get_alert_log():
        require_viewer()
        return jsonify(actions=store.alert_log(ALERT_LOG_LIMIT), limit=ALERT_LOG_LIMIT, timezone=app.config["TIMEZONE"])

    @app.post("/api/triage/alert")
    def run_alert_triage():
        """Triage one real-time alert, identified by its time, source IP, and signal.

        The alert is found again by rescoring the stored data, rather than trusting
        alert text sent by the browser.
        """
        require_viewer()
        if not request.is_json:
            _bad_request("send a JSON body with timestamp, src_ip, and signal")
        body = request.get_json(silent=True) or {}
        key = tuple(body.get(k) for k in ("timestamp", "src_ip", "signal"))
        if not all(isinstance(v, str) and v for v in key):
            _bad_request("timestamp, src_ip, and signal are required")
        when = parse_timestamp(key[0])
        if when is None:
            _bad_request("timestamp is not a valid ISO 8601 time")
        profile_id, config = pick_llm("alert", body)
        if not triage_lock.acquire(blocking=False):
            return jsonify(error="A triage request is already running; wait for it to finish"), 429
        try:
            # From the day before, so the alert's other alerts in the previous 24 hours are included.
            _, alerts, results, analyzer, _, tz, _ = score_since(when - timedelta(days=1))
            alert = next((a for a in alerts if (a.timestamp, a.src_ip, a.signal) == key), None)
            if alert is None:
                return jsonify(error="That alert was not found in the stored data"), 404
            related = [
                a for a in alerts
                if a.src_ip == alert.src_ip and abs(parse_timestamp(a.timestamp) - when) <= timedelta(hours=24)
            ]
            day = when.astimezone(tz).date().isoformat()
            day_result = next((r for r in results if r.src_ip == alert.src_ip and r.day == day), None)
            baseline = analyzer.baselines.get(alert.src_ip)
            return jsonify(with_profile(
                triage.run_alert_triage(alert, related, day_result, baseline, config), profile_id))
        except triage.TriageError as exc:
            return jsonify(error=str(exc)), 502
        finally:
            triage_lock.release()

    @app.post("/api/triage/source")
    def run_source_triage():
        """Triage one row of the source risk ranking, identified by its source IP and local day.

        Like single-alert triage, the row is found again by rescoring the stored data.
        """
        require_viewer()
        if not request.is_json:
            _bad_request("send a JSON body with src_ip and day")
        body = request.get_json(silent=True) or {}
        src_ip, day = body.get("src_ip"), body.get("day")
        if not (isinstance(src_ip, str) and src_ip and isinstance(day, str) and day):
            _bad_request("src_ip and day are required")
        try:
            day_start = datetime.combine(datetime.strptime(day, "%Y-%m-%d").date(), time.min,
                                         ZoneInfo(app.config["TIMEZONE"]))
        except ValueError:
            _bad_request("day must be a date such as 2026-09-06")
        profile_id, config = pick_llm("alert", body)
        if not triage_lock.acquire(blocking=False):
            return jsonify(error="A triage request is already running; wait for it to finish"), 429
        try:
            _, alerts, results, analyzer, _, tz, _ = score_since(day_start)
            day_result = next((r for r in results if r.src_ip == src_ip and r.day == day), None)
            if day_result is None:
                return jsonify(error="That source and day were not found in the stored data"), 404
            day_alerts = [
                a for a in alerts
                if a.src_ip == src_ip and parse_timestamp(a.timestamp).astimezone(tz).date().isoformat() == day
            ]
            baseline = analyzer.baselines.get(src_ip)
            return jsonify(with_profile(
                triage.run_source_triage(day_result, day_alerts, baseline, config), profile_id))
        except triage.TriageError as exc:
            return jsonify(error=str(exc)), 502
        finally:
            triage_lock.release()

    @app.post("/api/prompts")
    def ingest_prompts():
        employee = prompt_uploader()
        body = request.get_json(silent=True)
        records = body.get("records") if isinstance(body, dict) else None
        if not isinstance(records, list) or not records:
            _bad_request('expected a JSON body {"records": [...]}')
        if len(records) > PROMPT_BATCH_LIMIT:
            _bad_request(f"at most {PROMPT_BATCH_LIMIT} records per request")
        # The address comes from the connection, never the record, so it can't be claimed by the sender.
        cleaned = [{**_clean_prompt_record(r), "src_ip": request.remote_addr or ""} for r in records]
        if employee:
            # With an employee's own token, the name is the one the admin registered, not what the extension sent.
            cleaned = [{**r, "user": employee["name"]} for r in cleaned]
            employee_tokens.record_upload(employee["name"], len(cleaned))
        purge_old_prompts()
        values = dashboard_settings.get()
        policy = prompt_policy()
        # Paused capture and ignored sites are accepted and discarded rather than refused: the
        # extension retries refused uploads, so they would pile up in employees' browsers.
        kept = [r for r in cleaned if policy["capture"] == "on" and r["site"] in policy["sites"]]
        severities = general_settings.prompt_check_severities(values)
        keep_text = policy["storage"] == "full_text"
        inserted, by_severity = 0, Counter()
        for record in kept:
            analysis = analyze(record["prompt"], record["response"], severities, values["prompt_large_paste_chars"])
            if store.insert_prompt(record, analysis, keep_text=keep_text):
                inserted += 1
                by_severity[analysis["severity"]] += 1
        return jsonify(received=len(cleaned), inserted=inserted, duplicates=len(kept) - inserted,
                       discarded=len(cleaned) - len(kept), by_severity=dict(by_severity))

    @app.get("/api/prompts/check")
    def check_prompt_token():
        # Lets the extension confirm the URL and token at opt-in and show the real retention period.
        employee = prompt_uploader()
        policy = prompt_policy()
        return jsonify(ok=True, retention_days=prompt_retention_days(), sites=policy["sites"],
                       capture=policy["capture"], storage=policy["storage"],
                       user=employee["name"] if employee else None)

    @app.get("/api/prompts")
    def list_prompts():
        require_viewer()
        purge_old_prompts()
        hours = request.args.get("hours", type=int)
        since = datetime.now(timezone.utc) - timedelta(hours=hours) if hours else None
        limit = max(1, min(request.args.get("limit", PROMPT_LIST_LIMIT, type=int), PROMPT_LIST_LIMIT))
        min_severity = request.args.get("min_severity", "NONE").upper()
        if min_severity not in SEVERITY_ORDER:
            _bad_request(f"min_severity must be one of {', '.join(SEVERITY_ORDER)}")
        rows = store.load_prompts(since, user=request.args.get("user") or None, limit=limit)
        rows = [r for r in rows if SEVERITY_ORDER.index(r["severity"]) >= SEVERITY_ORDER.index(min_severity)]
        return jsonify(
            enabled=prompt_capture_enabled(),
            retention_days=prompt_retention_days(),
            policy=prompt_policy(),
            counts=store.prompt_counts(since),
            prompts=rows,
        )

    @app.delete("/api/prompts")
    def delete_prompts():
        # Honors a user's request to have their captured prompts removed.
        require_admin_token()
        user = request.args.get("user", "").strip()
        if not user:
            _bad_request("user is required")
        return jsonify(deleted=store.delete_prompts(user))

    def alerts_with_prompts(alerts: list) -> list[dict]:
        """Alerts for the page, each with how many exchanges may relate to it. Not used for LLM triage."""
        shown = [a.to_dict() for a in alerts]
        closed = store.closed_alerts()
        for alert in shown:
            entry = closed.get((alert["timestamp"], alert["src_ip"], alert["signal"]))
            alert["closed"] = {k: entry[k] for k in ("at", "by_name", "note", "resolution")} if entry else None
        times = [parse_timestamp(a["timestamp"]) for a in shown]
        rows: dict[str, list[dict]] = {}
        if shown:
            nearby = store.load_prompts_near(sorted({a["src_ip"] for a in shown}),
                                             min(times) - ALERT_PROMPT_BEFORE, max(times) + ALERT_PROMPT_AFTER)
            for row in nearby:
                rows.setdefault(row["src_ip"], []).append(row)
        for alert, when in zip(shown, times):
            matched = [r for r in rows.get(alert["src_ip"], []) if _near_alert(r, when, alert["signal"], alert["provider"])]
            alert["prompts"] = {
                "count": len(matched),
                "severity": max((r["severity"] for r in matched), key=SEVERITY_ORDER.index, default="NONE"),
            }
        return shown

    @app.get("/api/alerts/prompts")
    def alert_prompts():
        """Exchanges that may relate to one alert. Same address and time, without the person's name."""
        require_viewer()
        purge_old_prompts()
        src_ip = request.args.get("src_ip", "")
        when = parse_timestamp(request.args.get("timestamp", ""))
        if not src_ip or when is None:
            _bad_request("src_ip and timestamp are required")
        signal, provider = request.args.get("signal", ""), request.args.get("provider", "")
        rows = store.load_prompts_near([src_ip], when - ALERT_PROMPT_BEFORE, when + ALERT_PROMPT_AFTER, with_text=True)
        matched = [r for r in rows if _near_alert(r, when, signal, provider)]
        return jsonify(total=len(matched), minutes_before=int(ALERT_PROMPT_BEFORE.total_seconds() // 60),
                       minutes_after=int(ALERT_PROMPT_AFTER.total_seconds() // 60),
                       prompts=[{k: v for k, v in r.items() if k != "src_ip"} for r in matched[:ALERT_PROMPT_LIMIT]])

    @app.get("/api/summary")
    def summary():
        require_viewer()
        apply_retention()
        maybe_build_on_schedule()
        events, alerts, results, analyzer, model, tz, agents = score_range(request.args.get("hours", type=int), with_agents=True)
        worst: dict[str, str] = {}
        for r in results:
            if SEVERITY_RANK[r.severity] > SEVERITY_RANK.get(worst.get(r.src_ip, ""), -1):
                worst[r.src_ip] = r.severity

        by_hour = [0] * 24
        for event in events:
            by_hour[datetime.fromisoformat(event.timestamp).astimezone(tz).hour] += 1

        providers = Counter(e.provider for e in events).most_common()
        recent = sorted(events, key=lambda e: e.timestamp, reverse=True)[:RECENT_EVENT_LIMIT]

        return jsonify(
            timezone=app.config["TIMEZONE"],
            work_hours=[analyzer.work_start_hour, analyzer.work_end_hour],
            model=model,
            triage=llm_settings.public(),
            settings=dashboard_settings.public(),
            retention=retention_status(),
            baseline_schedule=baseline_builder.last_scheduled(store),
            totals={
                "events": len(events),
                "sources": len(worst),
                "providers": len(providers),
                "high": sum(1 for s in worst.values() if s == "HIGH"),
                "medium": sum(1 for s in worst.values() if s == "MEDIUM"),
                "alerts": len(alerts),
                "alerts_high": sum(1 for a in alerts if a.severity == "HIGH"),
                "agents": len({a["src_ip"] for a in agents if a["agent_likely"]}),
            },
            by_hour=by_hour,
            providers=[{"provider": p, "count": c} for p, c in providers],
            sources=[r.to_dict() for r in results],
            alerts=alerts_with_prompts(alerts[:ALERT_LIMIT]),
            # Listed separately so older HIGH alerts past the newest ALERT_LIMIT still reach the page.
            high_alerts=alerts_with_prompts([a for a in alerts if a.severity == "HIGH"][:ALERT_LIMIT]),
            agents=agents[:AGENT_LIMIT],
            recent=[e.to_dict() for e in recent],
        )

    return app


def _check_secrets(config) -> None:
    """Refuse to start with missing, placeholder, short, or shared secrets."""
    secrets = (
        ("DASHBOARD_PASSWORD", config["PASSWORD"], MIN_PASSWORD_LENGTH),
        ("DASHBOARD_INGEST_TOKEN", config["INGEST_TOKEN"], MIN_TOKEN_LENGTH),
        ("DASHBOARD_ADMIN_TOKEN", config["ADMIN_TOKEN"], MIN_TOKEN_LENGTH),
    )
    problems = []
    for name, value, min_length in secrets:
        if not value:
            problems.append(f"{name} is not set")
        elif value.strip().lower() in PLACEHOLDER_SECRETS or value.lower().startswith("change-me"):
            problems.append(f"{name} is still a placeholder")
        elif len(value) < min_length:
            problems.append(f"{name} must be at least {min_length} characters")
    # The admin token must not leak along with the ingest token every sensor holds.
    if config["INGEST_TOKEN"] and config["INGEST_TOKEN"] == config["ADMIN_TOKEN"]:
        problems.append("DASHBOARD_ADMIN_TOKEN must differ from DASHBOARD_INGEST_TOKEN")
    # Optional, but when set it sits on every enrolled laptop, so it gets the same checks and must be unique.
    prompt_token = config.get("PROMPT_TOKEN")
    if prompt_token:
        if prompt_token.strip().lower() in PLACEHOLDER_SECRETS or prompt_token.lower().startswith("change-me"):
            problems.append("DASHBOARD_PROMPT_TOKEN is still a placeholder")
        elif len(prompt_token) < MIN_TOKEN_LENGTH:
            problems.append(f"DASHBOARD_PROMPT_TOKEN must be at least {MIN_TOKEN_LENGTH} characters")
        if prompt_token in (config["INGEST_TOKEN"], config["ADMIN_TOKEN"]):
            problems.append("DASHBOARD_PROMPT_TOKEN must differ from the ingest and admin tokens")
    if config.get("PROMPT_RETENTION_DAYS", DEFAULT_PROMPT_RETENTION_DAYS) < 1:
        problems.append("DASHBOARD_PROMPT_RETENTION_DAYS must be at least 1")
    if problems:
        raise RuntimeError(
            "; ".join(problems)
            + '. Generate values with: python -c "import secrets; print(secrets.token_urlsafe(32))"'
        )


class _LoginLimiter:
    """Counts failed sign-ins per client IP and blocks an IP that fails too often within the window."""

    def __init__(self, max_failures: int, window_seconds: float):
        self.max_failures = max_failures
        self.window = window_seconds
        self.failures: dict[str, list[float]] = {}
        self.lock = threading.Lock()

    def _recent(self, client_ip: str, now: float) -> list[float]:
        recent = [t for t in self.failures.get(client_ip, []) if now - t < self.window]
        if recent:
            self.failures[client_ip] = recent
        else:
            self.failures.pop(client_ip, None)
        return recent

    def blocked(self, client_ip: str) -> bool:
        with self.lock:
            return len(self._recent(client_ip, monotonic())) >= self.max_failures

    def failed(self, client_ip: str) -> None:
        with self.lock:
            now = monotonic()
            # Drop expired entries for every IP so the table can't grow without bound.
            for ip in list(self.failures):
                self._recent(ip, now)
            self.failures.setdefault(client_ip, []).append(now)

    def reset(self, client_ip: str) -> None:
        with self.lock:
            self.failures.pop(client_ip, None)


def _bad_request(message: str) -> None:
    abort(Response(json.dumps({"error": message}), 400, mimetype="application/json"))


def _near_alert(row: dict, when: datetime, signal: str, provider: str | None) -> bool:
    captured = parse_timestamp(row["captured_at"])
    if captured is None or not when - ALERT_PROMPT_BEFORE <= captured <= when + ALERT_PROMPT_AFTER:
        return False
    return signal not in PROVIDER_SIGNALS or SITE_PROVIDERS.get(row["site"]) == provider


def _clean_prompt_record(record) -> dict:
    """Validate one exchange from the extension and keep only the fields the dashboard stores."""
    if not isinstance(record, dict):
        _bad_request("each record must be an object")
    user = record.get("user")
    if not isinstance(user, str) or not 1 <= len(user.strip()) <= MAX_USER_CHARS:
        _bad_request(f"user must be 1 to {MAX_USER_CHARS} characters")
    site = record.get("site")
    if site not in PROMPT_SITES:
        _bad_request(f"site must be one of {', '.join(PROMPT_SITES)}")
    captured = parse_timestamp(record.get("captured_at")) if isinstance(record.get("captured_at"), str) else None
    if captured is None:
        _bad_request("captured_at must be an ISO 8601 timestamp")
    prompt, response = record.get("prompt"), record.get("response", "")
    if not isinstance(prompt, str) or not prompt.strip() or len(prompt) > MAX_PROMPT_CHARS:
        _bad_request(f"prompt must be 1 to {MAX_PROMPT_CHARS:,} characters")
    if not isinstance(response, str) or len(response) > MAX_RESPONSE_CHARS:
        _bad_request(f"response must be at most {MAX_RESPONSE_CHARS:,} characters")
    return {
        "user": user.strip(),
        "site": site,
        "captured_at": captured.astimezone(timezone.utc).isoformat(),
        "page_url": _clean_page_url(record.get("page_url"), site),
        "prompt": prompt,
        "response": response,
    }


def _clean_page_url(url, site: str) -> str:
    """Keep scheme, host, and path on the site's own hosts; drop query strings and anything else."""
    if not isinstance(url, str):
        return ""
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in PROMPT_SITES[site]:
        return ""
    return f"https://{parts.hostname}{parts.path}"[:MAX_URL_CHARS]


def _local_day(timestamp: str, tz: ZoneInfo) -> str:
    return datetime.fromisoformat(timestamp).astimezone(tz).date().isoformat()


def _check_addresses(src_ip: str, dst_ip: str, dst_port: int) -> None:
    for name, value in (("src_ip", src_ip), ("dst_ip", dst_ip)):
        try:
            ipaddress.ip_address(value)
        except ValueError:
            raise ValueError(f"{name} is not an IP address: {value!r}") from None
    if not 0 <= dst_port <= 65535:
        raise ValueError(f"dst_port out of range: {dst_port}")


def _check_destination(hostname: str, provider: str, usage_type: str) -> None:
    if not 1 <= len(hostname) <= MAX_HOSTNAME_CHARS:
        raise ValueError(f"hostname must be 1 to {MAX_HOSTNAME_CHARS} characters")
    if provider not in LLM_PROVIDERS:
        raise ValueError(f"unknown provider: {provider!r}")
    if usage_type not in USAGE_TYPES:
        raise ValueError(f"usage_type must be one of {', '.join(USAGE_TYPES)}")


def _validate_event(event: ApiCallEvent) -> None:
    """Reject an uploaded event the sensor could not have produced (threat model S1)."""
    _check_addresses(event.src_ip, event.dst_ip, event.dst_port)
    _check_destination(event.hostname, event.provider, event.usage_type)
    if event.detection_method not in DETECTION_METHODS:
        raise ValueError(f"detection_method must be one of {', '.join(sorted(DETECTION_METHODS))}")
    if event.packet_bytes < 0:
        raise ValueError("packet_bytes must not be negative")
    if event.client_type not in CLIENT_TYPES:
        raise ValueError(f"client_type must be empty or one of {', '.join(sorted(CLIENT_TYPES - {''}))}")
    if event.client_fingerprint and not JA4_PATTERN.fullmatch(event.client_fingerprint):
        raise ValueError(f"client_fingerprint is not a JA4 fingerprint: {event.client_fingerprint!r}")


def _validate_flow(flow: FlowRecord) -> None:
    _check_addresses(flow.src_ip, flow.dst_ip, flow.dst_port)
    _check_destination(flow.hostname, flow.provider, flow.usage_type)
    if flow.protocol not in FLOW_PROTOCOLS:
        raise ValueError(f"protocol must be one of {', '.join(sorted(FLOW_PROTOCOLS))}")
    if min(flow.bytes_up, flow.bytes_down, flow.packets) < 0:
        raise ValueError("byte and packet counts must not be negative")


def _not_future(when: datetime, text: str) -> None:
    # A future timestamp would sit in every range until that time came, and could
    # plant alerts ahead of time; a small allowance covers sensor clock drift.
    if when > datetime.now(timezone.utc) + MAX_CLOCK_SKEW:
        _bad_request(f"timestamp is in the future: {text!r}")


def _normalize(event: ApiCallEvent) -> ApiCallEvent:
    # Stored timestamps are always UTC ISO 8601 so string range filters compare correctly.
    parsed = parse_timestamp(event.timestamp)
    if parsed is None:
        _bad_request(f"invalid timestamp: {event.timestamp!r}")
    _not_future(parsed, event.timestamp)
    event.timestamp = parsed.astimezone(timezone.utc).isoformat()
    return event


def _normalize_flow(flow: FlowRecord) -> FlowRecord:
    start, end = parse_timestamp(flow.start), parse_timestamp(flow.end)
    if start is None or end is None:
        _bad_request(f"invalid flow timestamps: {flow.start!r}, {flow.end!r}")
    if end < start:
        _bad_request(f"flow ends before it starts: {flow.start!r}, {flow.end!r}")
    _not_future(end, flow.end)
    flow.start = start.astimezone(timezone.utc).isoformat()
    flow.end = end.astimezone(timezone.utc).isoformat()
    return flow


def _records_from_jsonl(body: str) -> tuple[list[ApiCallEvent], list[FlowRecord], int]:
    """Parse sensor JSONL into events and flows.

    Alert lines from live capture are counted and skipped: the dashboard
    produces its own alerts from the stored events with its current baseline
    and policy.
    """
    events = []
    flows = []
    alerts_skipped = 0
    for lineno, line in enumerate(body.splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
            kind = record.get("record", "event")
            if kind == "alert":
                alerts_skipped += 1
                continue
            if kind == "flow":
                flow = FlowRecord(
                    start=str(record["start"]),
                    end=str(record["end"]),
                    src_ip=str(record["src_ip"]),
                    dst_ip=str(record["dst_ip"]),
                    dst_port=int(record["dst_port"]),
                    protocol=str(record["protocol"]),
                    hostname=str(record["hostname"]),
                    provider=str(record["provider"]),
                    usage_type=str(record.get("usage_type", "api")),
                    bytes_up=int(record["bytes_up"]),
                    bytes_down=int(record["bytes_down"]),
                    packets=int(record["packets"]),
                )
                _validate_flow(flow)
                flows.append(flow)
                continue
            event = ApiCallEvent(
                timestamp=str(record["timestamp"]),
                src_ip=str(record["src_ip"]),
                dst_ip=str(record["dst_ip"]),
                dst_port=int(record["dst_port"]),
                hostname=str(record["hostname"]),
                provider=str(record["provider"]),
                # Events written before usage_type existed were API-only detections.
                usage_type=str(record.get("usage_type", "api")),
                detection_method=str(record["detection_method"]),
                packet_bytes=int(record["packet_bytes"]),
                # Sensor output from before TLS fingerprinting has neither field.
                client_fingerprint=str(record.get("client_fingerprint") or ""),
                client_type=str(record.get("client_type") or ""),
            )
            _validate_event(event)
            events.append(event)
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            _bad_request(f"line {lineno}: invalid record ({exc})")
    return events, flows, alerts_skipped


def _records_from_pcap_bytes(data: bytes) -> tuple[list[ApiCallEvent], list[FlowRecord]]:
    from scapy.error import Scapy_Exception

    from sensor.capture import events_from_pcap
    from sensor.flows import FlowTracker

    fd, path = tempfile.mkstemp(suffix=".pcap")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        flows: list[FlowRecord] = []
        events = list(events_from_pcap(path, flows=FlowTracker(), on_flow=flows.append))
        return events, flows
    except (Scapy_Exception, EOFError, ValueError):
        _bad_request("could not parse pcap")
    finally:
        os.unlink(path)
