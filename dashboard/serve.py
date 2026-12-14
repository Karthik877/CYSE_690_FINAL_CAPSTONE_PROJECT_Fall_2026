"""Runs the dashboard on an on-premises server with Waitress.

Settings come from the same DASHBOARD_* environment variables as the app
(see dashboard/README.md). By default it listens only on 127.0.0.1, so it is
reachable through the reverse proxy that handles HTTPS and not directly from
the network.

Example:
    python -m dashboard.serve --port 8080
"""

from __future__ import annotations

import argparse

from waitress import serve

from dashboard.app import create_app

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8080
DEFAULT_THREADS = 8


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="LLM usage dashboard server")
    parser.add_argument(
        "--host",
        default=DEFAULT_HOST,
        help=f"Address to listen on (default: {DEFAULT_HOST}; use 0.0.0.0 only without a reverse proxy)",
    )
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"Port to listen on (default: {DEFAULT_PORT})")
    parser.add_argument(
        "--threads",
        type=int,
        default=DEFAULT_THREADS,
        help=f"Worker threads for concurrent requests (default: {DEFAULT_THREADS})",
    )
    args = parser.parse_args(argv)

    try:
        app = create_app()
    except RuntimeError as exc:
        parser.error(str(exc))

    print(f"Serving the LLM usage dashboard on http://{args.host}:{args.port}", flush=True)
    serve(app, host=args.host, port=args.port, threads=args.threads)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
